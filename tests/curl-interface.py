#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check that curl --interface never leaves by another route.

Usage: python3 tests/curl-interface.py [BINARY]
Runs in a network namespace of its own, where a bridge without an IPv4
address is the interface asked for and the server listens on the loopback
device. A system call filter refuses SO_BINDTODEVICE, as older kernels do to
ordinary users, so that curl has to go by the address of the interface.
"""

import ctypes
import os
from pathlib import Path
import platform
import socket
import struct
import subprocess
import sys
import threading

binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve())
NUMBERS = {'x86_64': (0xc000003e, 54), 'aarch64': (0xc00000b7, 208)}
if platform.machine() not in NUMBERS:
    print('curl-interface: SKIP, no system call filter for ' + platform.machine())
    sys.exit(0)
if len(sys.argv) < 3:
    trial = ['unshare', '-Urn', 'ip', 'link', 'add', 'bare', 'type', 'bridge']
    if subprocess.run(trial, capture_output=True).returncode:
        print('curl-interface: SKIP, no network namespace with a bridge')
        sys.exit(0)
    os.execvp('unshare', ['unshare', '-Urn', sys.executable, __file__, binary, 'inside'])


class Program(ctypes.Structure):
    _fields_ = [('count', ctypes.c_ushort), ('code', ctypes.c_void_p)]


def refuse():
    """Let setsockopt(SOL_SOCKET, SO_BINDTODEVICE) fail with EPERM."""
    arch, number = NUMBERS[platform.machine()]
    load, equal, ret = 0x20, 0x15, 0x06
    code = ctypes.create_string_buffer(b''.join(struct.pack('=HBBI', *line) for line in (
        (load, 0, 0, 4), (equal, 0, 6, arch), (load, 0, 0, 0), (equal, 0, 4, number),
        (load, 0, 0, 24), (equal, 0, 2, socket.SOL_SOCKET), (load, 0, 0, 32), (equal, 1, 0, 25),
        (ret, 0, 0, 0x7fff0000), (ret, 0, 0, 0x00050001))))
    libc = ctypes.CDLL(None)
    program = Program(10, ctypes.addressof(code))
    assert libc.prctl(38, 1, 0, 0, 0) == 0 and libc.prctl(22, 2, ctypes.byref(program), 0, 0) == 0


for command in ('link set lo up', 'link add bare type bridge', 'link set bare up',
                'link add full type bridge', 'addr add 10.9.9.1/24 dev full', 'link set full up'):
    subprocess.run(['ip', *command.split()], check=True)
arrived = []


def serve(family, host, port):
    listener = socket.socket(family)
    listener.bind((host, port))
    listener.listen(8)

    def loop():
        while True:
            peer, address = listener.accept()
            peer.recv(4096)
            arrived.append(address[0])
            peer.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n')
            peer.close()
    threading.Thread(target=loop, daemon=True).start()
    return listener.getsockname()[1]


port = serve(socket.AF_INET, '0.0.0.0', 0)
checks = 0
for interface, host, status, sources in (
        ('bare', '127.0.0.1', 45, []), ('if!bare', '127.0.0.1', 45, []), ('nosuch', '127.0.0.1', 45, []),
        ('full', '127.0.0.1', 0, ['10.9.9.1']), ('full', 'both.test', 0, ['10.9.9.1']),
        ('10.9.9.1', 'both.test', 0, ['10.9.9.1']), ('10.9.9.1', '[::1]', 7, []),
        ('lo', '127.0.0.1', 0, ['127.0.0.1'])):
    arrived.clear()
    result = subprocess.run([binary, '--norc', '-c', 'PATH=; curl "$@"', 'sh', '-sS', '-m', '5',
                             '--interface', interface, '--resolve', f'both.test:{port}:[::1],127.0.0.1',
                             f'http://{host}:{port}/'],
                            capture_output=True, text=True, timeout=20, preexec_fn=refuse, env={'LC_ALL': 'C'})
    assert (result.returncode, arrived) == (status, sources), (interface, host, result, arrived)
    checks += 1
print(f'curl-interface: {checks} checks passed')
