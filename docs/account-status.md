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

The directory is `/run/bash-os/account-status`. Fixtures override it with
`BASHOS_ACCOUNT_STATUS_DIR`. One file per account, named after the account:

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

`DAYS` is `-1` for an empty shadow field, or 1 to 9 decimal digits. The
state is `NP` for an empty password field, `L` for one starting with `!`
or `*`, and `P` otherwise. Root (uid 0) gets no record. An account whose
name is not `[a-z_][a-z0-9_-]{0,31}`, or whose shadow row has a field that
is not empty or digits, gets no record, and publication exits 1 naming it.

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

Publication takes the cooperative account-directory lock (`flock` on the
directory of the shadow and passwd files) that the builtin's own writers
and the shell tools' `flock`-based writers use. It reads the shadow file
until `fstat` before the read, `fstat` after it and `stat` of the path all
agree, giving up after 20 tries. It writes each record to a `mkstemp` file
in the record directory, sets and reads back the ACL, checks the
owner/mode, `fsync`s it, and `rename`s it into place. Entries for accounts
that no longer exist, and any leftover temp files, are removed. A
per-account failure removes that account's record.

If the filesystem rejects the ACL (`ENOTSUP`), every record is removed and
`publish-status` exits 3 with `DIR has no POSIX ACL support`. There is no
fallback to group or world read. A missing shadow file (after `pwunconv`)
removes every record.

After a committed `lock`, `unlock`, `expire`, `set`, `change`, `add`,
`delete`, `-l`, `-u`, `-e` or `-d` run as root on `/etc/passwd` and
`/etc/shadow`, the builtin republishes. It does so only when the record
directory already exists, so the standalone binary on another system
creates nothing. A failed republish prints a warning. The account change
stands, and readers refuse the stale records.

## Tests

`tests/account-status-publisher.py --shell BASH [--baseline OLDBASH]
[--box BASHY_BOX/rootfs/bash-os --box-baseline OLD_TREE]` runs in a private
user and mount namespace, using the subordinate uid/gid range. It mounts
fixture `passwd`/`group`/`shadow` over `/etc`, mounts a tmpfs over `/run`,
and switches to inert fixture uids with `setpriv`. The password fields are
sentinel strings.
