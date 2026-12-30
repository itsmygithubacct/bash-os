#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""First answers of a TLS server that a client has to refuse.

Usage: python3 tests/tls-server-hello.py [--show] [BINARY ...]

A server on a socket pair answers the ClientHello of `crypto tls connect' with
one message made by hand and then says no more. A client that takes the answer
waits for the next message and finds the end; one that refuses it sends an
alert, which is still in the clear at this point. Without a TLS 1.3 extension
the answer is one of TLS 1.2, and its version has to say so: a client that
takes 1.3 there goes on without the keys of either version (CVE-2026-115490).
A retry may name only a group that the client has offered (CVE-2026-25832).
Of the extensions that a client never sent, it takes the cookie of a retry and
no other (RFC 8446, 4.2).
--show prints what every shell does and checks nothing.
"""
import socket
import struct
import subprocess
import sys

RETRY = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')
ALERTS = {40: 'handshake failure', 47: 'illegal parameter', 50: 'decode error', 70: 'protocol version', 80: 'internal error',
          110: 'unsupported extension'}


def hello(version, suite, extensions=b'', random=bytes(range(32)), compression=0):
    """A ServerHello as a function of the client's session id."""
    def make(session):
        body = struct.pack('>H', version) + random + bytes([len(session)]) + session + struct.pack('>HB', suite, compression)
        if extensions:
            body += struct.pack('>H', len(extensions)) + extensions
        return b'\x02' + len(body).to_bytes(3, 'big') + body
    return make


VERSION_13 = struct.pack('>HHH', 43, 2, 0x304)


def retry(group, more=b''):
    return hello(0x303, 0x1301, VERSION_13 + struct.pack('>HHH', 51, 2, group) + more, RETRY)


AES_ECDSA, AES_13 = 0xc02b, 0x1301
CASES = [   # name, answer, the alert that has to come (None: the client goes on)
    ('TLS 1.2', hello(0x303, AES_ECDSA), None),
    ('TLS 1.3 in the version of a 1.2 answer', hello(0x304, AES_13), 70),
    ('the same with a cipher suite of 1.2', hello(0x304, AES_ECDSA), 70),
    ('a version above 1.3', hello(0x305, AES_13), 70),
    ('TLS 1.1', hello(0x302, AES_ECDSA), 70),
    ('SSL 3.0', hello(0x300, AES_ECDSA), 70),
    ('a cipher suite of 1.3 in a 1.2 answer', hello(0x303, AES_13), 40),
    ('a retry with P-384', retry(0x18), None),
    ('a retry with a group that was not offered', retry(0x1e), 47),
    ('a retry with a cookie', retry(0x18, struct.pack('>HHH', 44, 8, 6) + b'cookie'), None),
    ('a shared key that the client did not offer', hello(0x303, AES_13, VERSION_13 + struct.pack('>HHH', 41, 2, 0)), 110),
]


def read_exactly(sock, size):
    data = b''
    while len(data) < size:
        part = sock.recv(size - len(data))
        assert part, 'the client closed in the middle of its first message'
        data += part
    return data


def ask(binary, answer):
    """The alert that the client sends, or None, and whether it says anything else."""
    client, peer = socket.socketpair()
    with client, peer:
        peer.settimeout(10)
        fd = client.fileno()
        command = [binary, '--noprofile', '--norc', '-c', '"$@" <<< ping', 'fixture', 'crypto', 'tls', 'connect',
                   'unused.test:443', '--fd', str(fd), '--curl-status', '-s', 'relay.test', '-k']
        with subprocess.Popen(command, pass_fds=(fd,), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env={'LC_ALL': 'C', 'PATH': ''}) as p:
            client.close()
            try:
                kind, _, size = struct.unpack('>BHH', read_exactly(peer, 5))
                first = read_exactly(peer, size)
                assert kind == 22 and first[0] == 1, (kind, first[:4])
                session = first[39:39 + first[38]]
                message = answer(session)
                peer.sendall(struct.pack('>BHH', 22, 0x303, len(message)) + message)
                peer.shutdown(socket.SHUT_WR)
                rest = b''
                try:
                    while part := peer.recv(65536):
                        rest += part
                except ConnectionResetError:
                    pass
                out, err = p.communicate(timeout=10)
            finally:
                if p.poll() is None:
                    p.kill()
    alert, others = None, []
    while rest:
        kind, _, size = struct.unpack('>BHH', rest[:5])
        if kind == 21:
            alert = rest[6]
        elif kind != 20:
            others.append(rest[5])
        rest = rest[5 + size:]
    assert p.returncode > 0 and not out, (p.returncode, out, err)
    return alert, others


def main():
    arguments = sys.argv[1:]
    show = arguments[:1] == ['--show']
    failed = 0
    for binary in arguments[show:] or ['out/bash']:
        for name, answer, expected in CASES:
            alert, others = ask(binary, answer)
            good = alert == expected
            failed += not good
            said = 'goes on' if alert is None else f'refuses: {ALERTS.get(alert, alert)}'
            print(f'{"" if show else "ok    " if good else "FAIL  "}{name}: {said}{", sends message " + str(others) if others else ""}')
    if failed and not show:
        sys.exit(f'{failed} answers are not treated as they should be')


main()
