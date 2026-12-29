"""How commands are typed at a target, and the private sockets of the panes."""
import json
import os
import re
import secrets
import socket

from settings import Problem

PIECE = 900                 # below the 4096 bytes that a terminal line can hold
COMMAND_LIMIT = 65536
MESSAGE_LIMIT = 32 << 20
PLAIN = re.compile(r'[A-Za-z0-9 ./_=:,+%@-]')


def check_command(command):
    raw = command.encode('utf-8', 'surrogateescape')
    if not command.strip():
        raise Problem('the command is empty')
    if b'\0' in raw:
        raise Problem('a command cannot contain a null character')
    if len(raw) > COMMAND_LIMIT:
        raise Problem(f'the command is longer than {COMMAND_LIMIT} bytes')


def pieces(command):
    """COMMAND as the insides of $'...' strings that hold only harmless characters."""
    out, now = [], ''
    for c in command:
        word = c if PLAIN.fullmatch(c) else ''.join(
            '\\x%02x' % b for b in c.encode('utf-8', 'surrogateescape'))
        if len(now) + len(word) > PIECE:
            out.append(now)
            now = ''
        now += word
    return out + [now]


def lines(ident, command, capture):
    """What is typed at a prompt, one line at a time. CAPTURE is None for live."""
    parts = pieces(command)
    out = [f" __t3_add {ident} {i} $'{p}'\r" for i, p in enumerate(parts)]
    # In both branches $? is the status of the command before.
    run = 'if __t3_was; then builtin eval -- "$__t3_run"; else builtin eval -- "$__t3_run"; fi'
    if capture is not None:
        run = '{ ' + run + '; } >|"$__t3_o" 2>|"$__t3_e" </dev/null'
    run = f' __t3_go {ident} {len(parts)} {"live" if capture is None else capture}; ' + run
    return [line.encode() for line in out + [run + '\r']]


def new_id(number):
    return f'{number}.{secrets.token_hex(4)}'


class Link:
    """One request to a pane, and its answers."""

    def __init__(self, path, request, timeout=5):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.buffer = bytearray()
        self.sock.settimeout(timeout)
        try:
            self.sock.connect(os.fspath(path))
            self.sock.sendall(json.dumps(request).encode() + b'\n')
        except OSError:
            self.sock.close()
            raise Problem('its pane is not running') from None

    def fileno(self):
        return self.sock.fileno()

    def read(self):
        """The answers that have arrived, or None after the last one."""
        try:
            data = self.sock.recv(1 << 18)
        except OSError:
            data = b''
        if not data:
            return None
        self.buffer += data
        if len(self.buffer) > MESSAGE_LIMIT:
            return None
        *whole, rest = self.buffer.split(b'\n')
        self.buffer = bytearray(rest)
        return [json.loads(line) for line in whole]

    def close(self):
        self.sock.close()


def ask(path, request, timeout=5):
    """The single answer to REQUEST."""
    link = Link(path, request, timeout)
    try:
        while True:
            got = link.read()
            if got is None:
                raise Problem('its pane did not answer')
            if got:
                return got[0]
    finally:
        link.close()
