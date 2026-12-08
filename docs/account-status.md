# Own-account status records

`/etc/shadow` is readable only by root, so an ordinary user's
`passwd -S` and `chage -l` could not answer even for their own account
(a2-006, a2-007). The `passwd` builtin now has root publish a small record
per account. A user reads only their own record. The password field is
never part of it.

## Commands

| Command | Who | What |
| --- | --- | --- |
| `passwd publish-status` | root only | Rewrite every record from `/etc/passwd` and `/etc/shadow`. |
| `passwd -S [USER]` | anyone | As before for root. For an ordinary user whose shadow open fails with `EACCES`, the caller's own verified record. |
| `passwd published-status [USER]` | caller's own account | `NAME STATE LAST MIN MAX WARN INACTIVE EXPIRE`, for `chage -l`. Exit 1: not the caller's account, or no record. Exit 3: stale or invalid record. |

Root's own `passwd -S` path is unchanged and still reads the shadow file.
An ordinary user asking about another account still gets
`Permission denied.`. If there is no record (or no record directory), the
user gets the same `Permission denied` as before. A record that is present
but fails a check gives `account status for NAME is out of date or invalid`
and exit 1. Nothing from that file is printed.

## Record

The directory is `/run/bash-os/account-status`. One file per account,
named after the account:

```
bashos-account-status 1
user NAME
uid UID
state P|L|NP
last DAYS
min DAYS
max DAYS
warn DAYS
inactive DAYS
expire DAYS
shadow DEV:INO:SIZE:MTIME.NSEC:CTIME.NSEC
```

`DAYS` is `-1` for an empty shadow field or a literal `-1` (root's
`passwd -S` and `chage -l` show the two the same way), or 1 to 9 decimal
digits. The state is `NP` for an empty password field, `L` for one
starting with `!` or `*`, and `P` otherwise. Root (uid 0) gets no record.

Account names follow the system's own rule, the one `useradd`, `usermod`
and `newusers` apply: letters, digits, `_` and `.`, then also `-`, an
optional final `$`, not all digits, not `.` or `..`, at most 32
characters (so `web.adm`, `Mix_Ed-1` and `host$` are published). The
writer and both readers use the same rule. A name outside it (possible
only with `--badname` or a direct edit), or a shadow row with a day field
that is not empty, `-1` or digits, gets no record; publication names each
one, prints `partly published; N accounts not published`, and exits 1.
The user keeps the original refusal. Passwd rows are taken as the reader
takes them: rows without a numeric uid and gid are skipped, and the first
row for a name wins even when that row gets no record (a later duplicate
`root` row gets nothing).

## Protection

- The record directory must be absolute, not a symlink, owned by root, and
  not writable by group or other. `/init` mounts it as its own tmpfs, mode
  0711, so readers can search it but not list it.
- Each record is `root:root`, mode 0440, one link, with the access ACL
  `user::r--`, `user:UID:r--`, `group::---`, `mask::r--`, `other::---`.
  Only that uid can open it. The owning group is root, so a primary group
  shared with other accounts (for example `users`) gives no access. The
  subject can neither write the record nor create entries in the
  directory.
- The reader opens the directory with `O_PATH|O_NOFOLLOW` and the record
  with `O_NOFOLLOW`. It requires a regular, root-owned, single-link, 0440
  file whose ACL is exactly the one above for the caller's uid. It parses
  every line strictly and in order, checks the name and uid against
  `/etc/passwd`, and compares the `shadow` line with a fresh `stat(2)` of
  the shadow file. `stat` needs no read permission on the file.

## Freshness

Any rewrite of the shadow file changes its identity line. A rename gives a
new inode; an in-place write changes size or mtime; chmod and chown change
ctime. Records from before the rewrite are then refused. This holds for
tools that do not republish too: they leave users with a refusal, never
with old data.

File times come from the kernel's coarse clock, so a change in the same
clock tick as a publication could leave every field of the identity line
as it was. The publisher therefore waits (at most a tick or two) until the
clock has passed the shadow file's ctime and mtime before it accepts the
identity; any later change then gets a newer ctime. Times more than a
second in the future (a clock set back) are not waited for.

Publication takes the cooperative account-directory lock (`flock` on the
directory of the shadow and passwd files) that the builtin's own writers
and the shell tools' `flock`-based writers use. It reads the shadow file
until `fstat` before the read, `fstat` after it and `stat` of the path all
agree and the clock has passed its times, giving up after 20 tries. It
writes each record to a `mkstemp` file (`+NAME.XXXXXX`; no account name
contains `+`) in the record directory, sets and reads back the ACL, checks
the owner/mode, `fsync`s it, and `rename`s it into place. A per-account
failure removes that account's record.

Publication replaces and removes only status data: a regular file whose
contents begin with the `bashos-account-status 1` line, under a
supported account name or a temp name. Records of accounts that no longer
exist and leftover temp files are removed. Anything else in the directory
(a foreign file, a directory, a symlink, a file in the place of an
account's record) is left as it is, reported as
`unexpected entry NAME left in DIR` or `DIR/NAME is not a status record`,
and publication exits 1.

## Which directory

- `/etc/passwd` and `/etc/shadow` always publish to, and are always read
  from, `/run/bash-os/account-status`. `BASHOS_ACCOUNT_STATUS_DIR` is
  ignored for them; `publish-status` says so. An exported variable cannot
  divert or prune during a real account change.
- Other account files (`PHCLIB_SHADOW`/`SHADOW_FILE`,
  `PHCLIB_PASSWD`/`PASSWD_FILE`; test fixtures) publish only when
  `BASHOS_ACCOUNT_STATUS_DIR` names their own directory, and never into
  the system directory under any path (checked by device and inode).
  `publish-status` without the variable exits 2.
- Readers run with the caller's own privileges. Whatever directory they
  look in, they accept only a root-owned 0440 record with the ACL for the
  caller's own uid, bound to the current shadow file.

If the filesystem rejects the ACL (`ENOTSUP`), every record is removed and
`publish-status` exits 3 with `DIR has no POSIX ACL support`. There is no
fallback to group or world read. A missing shadow file (after `pwunconv`)
removes every record.

After a `lock`, `unlock`, `expire`, `set`, `change`, `add`, `delete`,
`-l`, `-u`, `-e`, `-d` (alone or combined) or an aging option (`-n`,
`-x`, `-w`, `-i`) run as root, the builtin republishes, whether
the change committed or was refused and rolled back (for example
`unlock` of an empty or `*` password): the rollback snapshot hard-links
the account files, which changes the shadow file's ctime either way. It
republishes only when the record directory already exists, so the
standalone binary on another system creates nothing. A failed or partial
republish prints a warning. The account change stands, and readers refuse
the stale records.

## Residual limits

- Freshness is bound to the shadow file. A passwd-only edit by a tool that
  does not republish (a direct edit, or a failed republish) that moves
  account A to a new uid and gives A's old uid to account B lets B open
  A's record (state and aging fields only) until the next publication.
  `passwd -S` itself refuses it, because the name and uid no longer match.
  Every shipped passwd writer republishes.
- The identity is dev, inode, size, mtime and ctime. A later write that
  reuses the same inode with identical size and timestamps is not
  detected. With the clock wait above, that needs a filesystem with
  timestamps coarser than the kernel clock.
- `chpasswd` and `newusers` republish once per account and once at the
  end, so large batches rewrite every record many times.

## Tests

`tests/account-status-publisher.py --shell BASH [--baseline OLDBASH]
[--box BASHY_BOX/rootfs/bash-os --box-baseline OLD_TREE]` runs in a private
user and mount namespace, using the subordinate uid/gid range. It mounts
fixture `passwd`/`group`/`shadow` over `/etc`, mounts a tmpfs over `/run`,
and switches to inert fixture uids with `setpriv`. The password fields are
sentinel strings. It covers the record directory scope (foreign files,
directories and symlinks kept; fixture files refused in the system
directory; an exported override ignored for the system files), the name
rule, rolled-back mutations, and, with `--box`, the shell writers'
ordinary failure paths (a `mv`/`chmod` that fails once, injected through
`PATH`), `pwck` and `shadowconfig on`.
