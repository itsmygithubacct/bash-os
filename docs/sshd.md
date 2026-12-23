# sshd

`sshd run -F FILE` reads a subset of an OpenSSH server configuration. `help
sshd` lists the directives this builtin accepts. A directive it does not
accept is an error, and the server does not start.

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
Any other command is executed directly, with the channel on its standard
input, output and error, as the authenticated user. The user's shell does not
wrap that command. A request whose name has no `Subsystem` line is refused.
`Subsystem` is global; a `Match` block cannot set it. Repeating a name
replaces that name's command.

## How a command ends

A command that is ended by a signal is reported as such, so `ssh` ends with
status 255, as with OpenSSH. When the reader at the client goes away, the `ssh`
of this project tells the server, and the command gets a broken pipe. The
client of OpenSSH only tells servers that name themselves OpenSSH, which this
one does not: with it, `ssh HOST 'cat BIG' | head` reads to the end.

## Several sessions on one connection

A client can have ten commands, shells and subsystems open on one connection,
as with `MaxSessions 10` of OpenSSH; one more is refused. All of them and the
forwarded connections, up to 64, are served at the same time. There is no
`MaxSessions` directive. The name of a host to forward to is still looked up
one at a time: while a name server does not answer, the connection waits.
