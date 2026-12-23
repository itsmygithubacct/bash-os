# sshd

`sshd run` is an ssh server. It speaks the SSH protocol and nothing else, and a
client has to log in before anything runs. `--encrypted` is accepted and has no
effect. Up to 0.1.7, `sshd run` without that word started a server with a
protocol of its own that ran the commands of every client without a login; that
protocol is gone from the server, and from `sftp` and `scp`. `ssh connect
--native` still speaks it, to reach such a server; there is none in this
project any more.

`sshd run -F FILE` reads a subset of an OpenSSH server configuration. `help
sshd` lists the directives this builtin accepts. A directive it does not
accept is an error, and the server does not start.

## Accounts that stay outside

The right key or password does not help when `/etc/shadow` says that the
account has expired, when its shell is no program, or when it is locked: when
there is a `!` with something behind it in place of the password, as `passwd
-l` leaves it, also `!*` for an account that has only a key.

A `!` alone, which `useradd` writes for an account without a password, does not
stop a key, and `passwd -l` changes nothing there: `usermod -e 1 NAME` closes
such an account. OpenSSH refuses a key there unless it uses PAM; with PAM, as
Debian sets it up, not even a locked password stops a key.

While `/etc/nologin` or `/run/nologin` exists only root can log in; the others
see what stands in it.

## How often and how long

A connection ends after six refused requests (`MaxAuthTries`) and when nobody
has logged in after 120 seconds (`LoginGraceTime`, 0 for no limit), the
defaults of OpenSSH. A client that offers many keys has to be told which one
to use, as there.

`MaxStartups START:RATE:FULL` limits the connections that have not logged in
yet, `10:30:100` by default: from ten on, 30 of a hundred new ones are turned
away, more and more of them up to a hundred, and then all. `MaxStartups N`
turns all away from `N` on. Whoever has logged in does not count.

With `--auth-fail-max N` an address that had `N` connections with a refused
login within `--auth-fail-window-sec` (60) is cut off for
`--auth-fail-cooldown-sec` (300). A login takes back what was counted for the
same account, and nothing of what was tried with others. Of an IPv6 address
the first 64 bits count, as one client can have all addresses behind them.
One connection is for one account: a client that changes the name in the
middle is turned away, as with OpenSSH.

## Who may write to the key file

The home, `.ssh` and `authorized_keys` have to belong to the user or root, and
nobody else may write to them; otherwise no key in the file counts. As with
Debian's sshd, the group may write when the user is the only one in it: each
account that has it in `/etc/passwd` and each name that `/etc/group` lists for
it has the uid of the user. All lines of `/etc/group` with that number count,
and a line without a clear number refuses.
Accounts from elsewhere are not seen: when `/etc/nsswitch.conf` names another
source than `files`, `compat` or `systemd` for `passwd`, `group` or
`initgroups`, such as `sss` or `ldap`, a group that may write is refused.
With `systemd` it is refused when there are user records, in `/etc/userdb`,
`/run/userdb`, `/run/host/userdb`, `/usr/local/lib/userdb` or
`/usr/lib/userdb`, when systemd-homed has a home, or when another service in
`/run/systemd/userdb` has accounts.

An ACL that lets a named user or a named group write refuses too. This is a
difference on purpose: Debian's sshd looks at the mode only and takes such a
file. An ACL that cannot be read refuses; a filesystem without ACLs has none.

A password of the group is not looked at, here or there: whoever knows it gets
into the group with `newgrp`. Give none to a group that may write to a home.

## Options before a key

In `authorized_keys` a key can have these, as in sshd(8): `command="..."`,
`from="..."`, `expiry-time="YYYYMMDD[HHMM[SS]][Z]"`, `restrict`, `[no-]pty`,
`[no-]agent-forwarding`, `[no-]port-forwarding`, `permitopen="HOST:PORT"`,
`permitlisten="[HOST:]PORT"` and `environment="NAME=VALUE"`. `restrict`
takes away all that a later option does not give back, and will also take away
what may be added here one day. A value stands in quotes; a key whose options have
one without is refused, as OpenSSH does it. They only restrict: what sshd_config does not
allow, such as forwarding by default, no key gets.

A program that `command=` names finds in `SSH_ORIGINAL_COMMAND` what the client
asked for; for a shell it is not set. `environment=` and `~/.ssh/environment`
count only with `PermitUserEnvironment yes`, or a list of the names that they
may set. As a name such as `LD_PRELOAD` or `BASH_ENV` leads around `command=`,
the default is `no`.

A session has the language that `/etc/environment` and `/etc/default/locale`
name (`LANG`, `LANGUAGE`, `LC_*`), as with Debian's PAM settings, and behind it
the one the client sends where `AcceptEnv` allows that. The language of the
server itself does not reach it, and other names in these files are not read.

`x11-forwarding`, `user-rc`, `tunnel=` and their `no-` forms are read and
change nothing, as this server has none of it. `no-touch-required` is read,
but the touch is asked for all the same; `verify-required` refuses a security
key, as the check for its PIN is missing here. A key with an option that is not
known or cannot be read does not count.

## The agent of the client

`AllowAgentForwarding yes` lets `ssh -A` offer the keys of the client's agent
to the programs of a session. Without that line it does not, unlike OpenSSH,
whose default is `yes`. While the session runs, everybody who can act as the
account, or as root, can use those keys.

## Subsystem

SFTP is not implicit. A client subsystem request is accepted only when a
`Subsystem` line names it:

```
Subsystem sftp internal-sftp
Subsystem sftp /usr/lib/openssh/sftp-server
```

`internal-sftp` is this build's SFTP server. It takes the options of
OpenSSH's `sftp-server` (`Subsystem sftp internal-sftp -R -l INFO`), and it
also answers for `/usr/lib/openssh/sftp-server` when that file does not exist.
Any other command is run by the shell of the account that has logged in, as
with OpenSSH, so quotes and variables are the shell's, and an account whose
shell is `nologin` does not get it. `internal-sftp` needs no shell and serves
such an account too. A request whose name has no `Subsystem` line is refused.
`Subsystem` is global; a `Match` block cannot set it. Of two lines with
the same name the first counts.

## Which value counts

As in OpenSSH, of a setting that stands more than once the first value counts,
with the files of an `Include` line read where it stands, in the order of their
names. A `Match` block that applies goes before the settings outside of all
blocks; of several that apply, the first with a value for a setting has it.
`AcceptEnv`, `HostKey` and `Subsystem` lines with other names add up.
The command line goes before the file. After SIGHUP the file is read afresh:
all of it is taken over, or nothing when something in it is wrong. Address,
port, host keys and algorithms stay until the next start.
`ListenAddress` and `Port` do not add up: this server has one address, the last.

`Match` knows `all`, `user LIST` and `address LIST`. A list has commas, `*` and
`?`, and `!` before what is excluded; for `address` also networks such as
`192.0.2.0/24`. A line that cannot be read ends the start of the server. The
same lists of addresses stand in `from="LIST"` in `authorized_keys`, where one
that cannot be read refuses the key. Host names are not looked up.

## How a command ends

A command that is ended by a signal is reported as such, so `ssh` ends with
status 255, as with OpenSSH. When the reader at the client goes away, the `ssh`
of this project tells the server, and the command gets a broken pipe. The
client of OpenSSH only tells servers that name themselves OpenSSH, which this
one does not: with it, `ssh HOST 'cat BIG' | head` reads to the end.

## Several sessions on one connection

A client can have ten commands, shells and subsystems open on one connection,
or as many as `MaxSessions` says, up to 100; one more is refused. All of them
and the forwarded connections, up to 64, are served at the same time. The name of a host to forward to is still looked up
one at a time: while a name server does not answer, the connection waits.
