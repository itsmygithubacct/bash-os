# Changing one's own password

`/etc/shadow` is readable and writable only by root, and Bash-OS has no
setuid `passwd`. `passwd serve` is a small root service that lets an
ordinary user change their own password, as on Debian (r134-a5-052). The
image runs it as the `bashpasswd` service.

## How it works

`passwd` run by an ordinary user keeps the whole dialog in the user's
process. It sends the current password to the service before it asks for the
new one, and then both together. If the service cannot be reached, `passwd`
says so, asks for nothing, leaves the password as it was and returns 10.
Root does not use the service.

The service listens on `/run/bash-os/passwd/socket` (mode 0666) in a
directory of mode 0755 that only root can write. `passwd` sends nothing
unless the kernel reports that root is listening.

## Trust boundary

- The account is the one `/etc/passwd` entry with the uid that the kernel
  reports for the peer (`SO_PEERCRED`). A request carries no name, uid,
  path or option. Uid 0, the overflow uid 65534, a uid without an entry and
  a uid that several entries share are refused. So is a process whose real,
  effective and saved uids differ, or which is in another user namespace.
- The service verifies the current password itself, with the failure count
  and lockout that `passwd` already had. An empty or locked hash never
  verifies. After a wrong password the answer takes a second.
- It changes the hash and the last-change day of that account and nothing
  else, through the same locked and checked rewrite of the shadow file that
  root's `passwd` uses.
- A request is one structure of 4624 bytes: a magic number, the kind (check
  or change), two lengths and two zero-padded password fields. Anything else
  is refused. The answer is two numbers, a code and the seconds left of a
  lockout. It never contains text.
- The listener reads nothing from a client. It forks one child per
  connection, at most 8 in total and one per uid, so one user cannot keep
  others out. A child that has not received a complete request after 10
  seconds is ended.
- Passwords are never in arguments, the environment, files or messages. The
  buffers are locked in memory, left out of core files and wiped. The child
  cannot write a core file. The kernel's socket buffer holds the request
  until it is read.

Each change is logged to syslog as `password changed for NAME`
(facility `authpriv`).

## Rules for the change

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
cannot set its first one itself: root has to. And five wrong passwords within
ten minutes lock the account for `passwd` for 15 minutes.
