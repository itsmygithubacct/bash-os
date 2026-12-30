#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Passwords asked for on the terminal: not shown, ^C is a letter, the terminal works again afterwards.

Usage: tests/hidden-password.py [BINARY]
Every command gets a new terminal of its own and talks to a server of this test.
"""

import base64
import os
import pty
import select
import socket
import subprocess
import sys
import threading
import time

binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else 'out/bash')
SHELL = [binary, '--norc', '--noprofile', '-c']
ENV = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C.UTF-8', 'HOME': '/nonexistent'}
checks = 0


def check(condition, *detail):
    global checks
    assert condition, detail
    checks += 1


class Server(threading.Thread):
    """Keeps the bytes that one client sends and answers with REPLY."""

    def __init__(self, reply=b''):
        super().__init__(daemon=True)
        self.socket = socket.create_server(('127.0.0.1', 0))
        self.port, self.reply, self.got = self.socket.getsockname()[1], reply, b''
        self.start()

    def run(self):
        client, _ = self.socket.accept()
        client.settimeout(2)
        try:
            self.got += client.recv(65536)
            client.sendall(self.reply)
            while more := client.recv(65536):
                self.got += more
        except OSError:
            pass
        client.close()


def typed(command, prompt, text):
    """Run COMMAND on a terminal, type TEXT after PROMPT; what the terminal shows, and whether it shows letters afterwards."""
    pid, terminal = pty.fork()
    if not pid:
        os.execve(binary, [*SHELL, command + '\nstty -a 2>&1 | grep -o -- "-\\?echo\\>"; exit 0'], ENV)
    shown, sent, end = b'', False, time.monotonic() + 20
    while time.monotonic() < end:
        if select.select([terminal], [], [], .1)[0]:
            try:
                data = os.read(terminal, 65536)
            except OSError:
                break
            if not data:
                break
            shown += data
        if not sent and prompt in shown:
            os.write(terminal, text)
            sent = True
    os.close(terminal)
    os.waitpid(pid, 0)
    check(sent, command, shown)
    return shown, shown.replace(b'\r', b'').rstrip().endswith(b'\necho')


server = Server()
shown, works = typed(f'ldap whoami --timeout 1000 -H ldap://127.0.0.1:{server.port} -D cn=x -W', b'Password: ', b'opensesame\n')
check(b'opensesame' not in shown, 'ldap shows the password', shown)
check(works, 'ldap leaves a terminal that shows nothing', shown)
server.join(5)
check(b'opensesame' in server.got, server.got)

# Without a terminal the password must not come from the data on standard input.
server = Server()
result = subprocess.run([*SHELL, f'ldap whoami --timeout 1000 -H ldap://127.0.0.1:{server.port} -D cn=x -W'], input=b'opensesame\n',
                        capture_output=True, env=ENV, start_new_session=True, timeout=20)
check(result.returncode and b'opensesame' not in server.got, result, server.got)

server = Server(b'HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n')
shown, works = typed(f'wget -q -O /dev/null --auth-no-challenge --user=u --ask-password http://127.0.0.1:{server.port}/', b'Password for user', b'open\x03sesame\n')
check(b'sesame' not in shown and works, shown)
server.join(5)
check(base64.b64encode(b'u:open\x03sesame') in server.got, server.got)

shown, works = typed('mkpasswd -5 -S abcdefgh', b'Password: ', b'open\x03sesame\n')
want = subprocess.run([*SHELL, r"mkpasswd -5 -S abcdefgh $'open\003sesame'"], capture_output=True, env=ENV, timeout=20).stdout.strip()
check(want.startswith(b'$1$') and want in shown and b'sesame' not in shown and works, want, shown)
print(f'{checks} checks passed')
