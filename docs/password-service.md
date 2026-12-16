# The services for ordinary users

`/etc/shadow` is readable and the account files are writable only by root,
and Bash-OS has no setuid program. Two small root services do what the
setuid programs `passwd`, `chsh`, `chfn`, `gpasswd`, `su`, `newgrp` and `sg`
do on Debian (r134-a5-052):

| Service | Image name | Commands | It can |
| --- | --- | --- | --- |
| `passwd serve` | `bashpasswd` | `passwd`, `chsh`, `chfn`, `gpasswd` | change one field of an account file; it starts no program |
| `su --serve` | `bashsu` | `su`, `newgrp`, `sg` | start one program with other credentials; it writes no account file |

Root uses neither: its commands work without them.

The common part is `loadables/common/account-service.h`: who is asking, the
socket, the limits and the failure record. `account-fields.h` has `chsh`,
`chfn` and `gpasswd`, `su-session.h` has the second service.

## What both have in common

Each command keeps its dialog in the user's own process and sends the
service what it needs. If the service cannot be reached the command says so,
asks for no password and changes nothing.

The sockets, `/run/bash-os/passwd/socket` and `/run/bash-os/su/socket`, have
mode 0666, in directories of mode 0755 that only root can write. A client
sends nothing unless the kernel reports that root is listening.

- The caller is the one `/etc/passwd` entry with the uid that the kernel
  reports for the peer (`SO_PEERCRED`). No request says who sends it. Uid 0,
  the overflow uid 65534, a uid without an entry and a uid that several
  entries share are refused. So is a process that a setuid program would not
  have helped either: one whose real, effective and saved uids differ, one in
  another user namespace, or one with `no_new_privs`.
- A request is one structure of fixed size. Every length, number and padding
  byte is checked. The answer is two numbers, a code and a value. It never
  contains text.
- The service checks passwords itself. An empty or locked hash never
  verifies. After a wrong password the answer takes a second.
- Five wrong passwords within ten minutes stop a caller from guessing for 15
  minutes. Nobody can lock another user out with this. `passwd`, `chsh` and
  `chfn` ask only for the caller's own password and share login's record for
  that account. `su`, `newgrp` and `sg` count for each caller and target,
  in records (`su.CALLER.TARGET`, `group.CALLER.GID`) that login and `passwd`
  never read or write. Only one guess under a record is checked at a time.
- The listener reads nothing from a client. It forks one child per
  connection, at most 8 in total and one per uid, so one user cannot keep
  others out. A child that has not received a complete request after 10
  seconds is ended.
- Passwords are never in arguments, the environment, files or messages. The
  buffers are locked in memory, left out of core files and wiped. The child
  cannot write a core file. The kernel's socket buffer holds the request
  until it is read.

## `passwd serve`

A request names what is to be done, the new value and, for `gpasswd`, the
group. It carries no path or option. The service reads from the account
files, while they are locked, what the caller may do:

- `passwd`: the hash and the last-change day of the caller's own account.
- `chsh`: the caller's own shell, after their password, to a shell in
  `/etc/shells`. Nobody whose own shell is not listed there can change it.
- `chfn`: those parts of the caller's own finger information that
  `CHFN_RESTRICT` in `/etc/login.defs` names, after their password. Without
  that setting, none.
- `gpasswd`: the members and the password of a group, if `/etc/gshadow`
  names the caller as its administrator.

A new value with a `:`, a newline or another control character, or with a
`,` or `=` that would make it two parts, is refused. Only that field of that
line changes, through the same locked and checked rewrite that root's
`passwd` uses. Each change is logged to syslog (facility `authpriv`).

### Rules for a new password

They are those of Debian 13 (`passwd` 4.17 with `pam_unix`), compared with
the real program:

| Case | Message | Again? |
| --- | --- | --- |
| Wrong current password, locked password, expired account, inactive password | none | no |
| Changed less than `-n` days ago, unless the password has expired | `You must wait longer to change your password.` | no |
| Same as the current password | `The password has not been changed.` | yes |
| Shorter than 6 bytes (not for root) | `You must choose a longer password.` | yes |
| Longer than 511 bytes | `You must choose a shorter password.` | yes |

After three refused words, or a refusal that is final, `passwd` prints
`Authentication token manipulation error` and `password unchanged` and
returns 10. Debian 13 has no check for a similar, simple or palindromic
password, and neither has this.

Two things differ from Debian on purpose. An account with an empty password
cannot set its first one itself: root has to. And five wrong passwords lock
the account for 15 minutes.

## `su --serve`

Three processes work for one command:

1. The client: `su`, `newgrp` or `sg` in the caller's shell. It asks for the
   password, relays the terminal and returns the program's status.
2. The session: a child of the service. It is root until it has taken the
   new credentials, and leads the program's session after that.
3. The program: a child of the session.

### While the session is root

It reads one request of fixed size: `su` or `newgrp`, the name of an account
or group, and the password. With it come four descriptors: the caller's
current directory and standard input, output and error. They are passed on and
not used. No path, command, option or environment has been received yet, so
nothing of that can influence a process that has root's rights.

A second child reads `/etc/shadow` or `/etc/gshadow`, compares the password
and reports a code, so the session itself never holds a hash.

- `su`: the password of the account that the caller wants to be, whether or
  not that is root. Expired and inactive accounts and expired passwords are
  refused. `-g` and `-G` are only for root, so the service has no request for
  them. If the kernel authority (`/dev/bashos-auth*`) is there, it has to
  agree as well.
- `newgrp`, `sg`: a member of the group needs no password, also one listed
  only in `/etc/group`; anybody else needs the group's. Failures are counted
  for each caller and group. The uid and the supplementary groups stay the
  caller's own; the groups are read from the kernel (`SO_PEERGROUPS`). As in
  Debian 13 the new group is not added to them.

Then the session takes the caller's resource limits and priority, which it
also reads from the kernel, sets the groups, the gid and the uid in that
order, checks that they are set and that root's cannot be taken back, and
marks itself as not traceable. If any of this fails it ends without a word.
Only now does the client learn that the password was right.

### With the new credentials

Now the client sends options, arguments, environment and umask, at most
4 MiB. All of it is handled with the target's rights: opening files, entering
the directory, and looking up the shell.

- Environment: by the rules of Debian's `su`, `pam_env` and `login.defs`.
  What the dynamic loader drops for a setuid program (`LD_*`, `GCONV_PATH`,
  `TMPDIR` and others) never passes. If the target is root, neither do
  `BASH_ENV`, `ENV`, `PYTHONPATH` and the like, which Debian lets through.
- Shell: `-s`, and `$SHELL` with `-m`, count only if the target's own shell
  is in `/etc/shells`.
- All signals have their default action and none is blocked. Every
  descriptor above 2 is closed.

### Terminal

The caller's terminal belongs to the caller's session, so a shell that the
service starts gets a pseudo-terminal of its own and the client copies between
the two, with the caller's terminal in raw mode. This is so for `newgrp`,
`sg` and `su` without `-c`, if input and output are a terminal, and for
`su -P`. `^C` and `^Z` go through the inner terminal to the program, and the
window size follows. If the whole program stops, the client stops too, and
`fg` resumes both. The client puts the terminal's modes back whenever it
stops, ends or is told to end by a signal.

In all other cases, `su -c` among them, the program has the caller's
descriptors and no controlling terminal, as Debian's `su -c`. The kernel then
does not let it put input into the caller's terminal.

### The end

The program ends with the client: if the connection closes, or the client is
told to terminate, the program's process group gets `SIGHUP` (only if the
client is gone), `SIGTERM` and, 2 seconds later, `SIGKILL`. Otherwise a client can send
only `SIGCONT` to what `su` started. `newgrp` passes on the signals that it
gets, because the program runs as the same user. There can be 256 sessions,
32 for each user. Sessions that run are not ended when the service stops.

### Differences from Debian

- An empty password never passes.
- After an expired password `su` does not offer to set a new one. It refuses.
- Five wrong passwords stop the caller from using `su` to that account, or
  `newgrp` to that group, for 15 minutes. Other users, login, `passwd` and
  root are not affected.
- The program is a child of the service, not of the caller's shell. It is in
  the service's control group, and `ps` shows it there.
- `SO_PEERPIDFD` needs Linux 6.5. On an older kernel nothing is started.
