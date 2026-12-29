#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check query ordering, transport and name conversion against a local DNS peer."""
from pathlib import Path
import resource
import selectors
import socket
import struct
import subprocess
import sys
import tempfile
import threading


def name(label):
    return bytes([len(label)]) + label + b'\0'


def record(owner, kind, data):
    return owner + struct.pack('!HHIH', kind, 1, 60, len(data)) + data


class Peer:
    def __init__(self):
        self.addr = socket.inet_ntoa(struct.pack('!I', socket.INADDR_LOOPBACK))
        self.raw = socket.inet_aton(self.addr)
        self.selector = selectors.DefaultSelector()
        self.udp = socket.socket(type=socket.SOCK_DGRAM)
        self.udp.bind((self.addr, 0))
        self.port = str(self.udp.getsockname()[1])
        self.tcp = socket.socket()
        self.tcp.bind(self.udp.getsockname())
        self.tcp.listen()
        self.selector.register(self.udp, selectors.EVENT_READ)
        self.selector.register(self.tcp, selectors.EVENT_READ)
        self.queries = []
        self.connects = 0
        self.mode = ''
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            for key, _ in self.selector.select():
                if key.fileobj is self.udp:
                    data, sender = self.udp.recvfrom(65535)
                    self.udp.sendto(self.reply(data, False), sender)
                else:
                    conn, _ = self.tcp.accept()
                    self.connects += 1
                    conn.settimeout(5)
                    with conn, conn.makefile('rb') as stream:
                        while len(size := stream.read(2)) == 2:
                            msg = self.reply(stream.read(int.from_bytes(size, 'big')), True)
                            conn.sendall(struct.pack('!H', len(msg)) + msg)

    def reply(self, data, tcp):
        end = 12
        while data[end]:
            end += 1 + data[end]
        owner = data[12:end+1]
        kind = int.from_bytes(data[end+1:end+3], 'big')
        self.queries.append((tcp, owner, kind))
        flags = 0x8580
        answer = [record(owner, 1, self.raw)]
        if self.mode == 'truncate' and not tcp:
            flags |= 512
            answer = []
        elif self.mode == 'aliases' and kind == 1:
            # The last link arrives first.
            answer = [record(name(b'2'), 5, name(b'3')), record(owner, 5, name(b'2'))]
        elif self.mode == 'empty':
            answer = []
        elif self.mode == 'mx':
            answer = [record(owner, 15, b'\0\5' + encoded)]
        elif self.mode == 'text':
            answer = [record(owner, 16, encoded[:-1])]
        return (data[:2] + struct.pack('!5H', flags, 1, len(answer), 0, 0)
                + data[12:end+5] + b''.join(answer))


def ask(command, *args, mode='', batch=''):
    peer.mode = mode
    peer.queries.clear()
    peer.connects = 0
    if command == 'dig':
        args = ['@' + peer.addr, '-p', peer.port, '+time=2', '+tries=1', '+nocookie', '+nostats', '+nocmd', *args]
    elif command == 'host':
        args = ['-p', peer.port, '-W2', *args, peer.addr]
    else:
        args = ['-port=' + peer.port, '-timeout=2', '-retry=1', *args, peer.addr]
    p = subprocess.run([binary, '--norc', '-c', 'PATH=; builtin "$0" "$@"', command, *args],
                       input=batch.encode(), capture_output=True, timeout=8,
                       env={'HOME': home, 'LC_ALL': 'C.UTF-8'})
    assert (p.returncode, p.stderr) == (0, b''), (command, args, p)
    return p.stdout.decode()


if __name__ == '__main__':
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve()
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    peer = Peer()
    word = 'bücher'
    encoded = name(b'xn--bcher-kva')
    with tempfile.TemporaryDirectory() as home:
        assert ask('dig', '+idn', '+short', word, 'MX', mode='mx') == '5 ' + word + '.\n'
        assert peer.queries == [(False, encoded, 15)]
        ask('dig', '+domain=2', '+ndots=4', '+idn', 'ü' * 32 + '.')
        assert peer.queries == [(False, name(b'xn--td' + b'a' * 32), 1)]
        assert ask('dig', '+idnout', '+short', '1', 'TXT', mode='text') == '"xn--bcher-kva"\n'
        assert ask('dig', '+qr', 'local.').count('.local is reserved for Multicast DNS') == 2
        ask('dig', '-t', 'MX', '-x', peer.addr)
        assert peer.queries[0][2] == 15
        ask('dig', '+tcp', '+keepopen', '1', '2')
        assert peer.connects == 1 and len(peer.queries) == 2
        ask('dig', '-f', '-', batch='; skip\n1 % 2\n3\n')
        assert [q[1] for q in peer.queries] == [name(b'1'), name(b'3')]
        ask('host', '-t', 'ANY', '1')
        assert peer.queries == [(True, name(b'1'), 255)]
        for command, kinds in [('host', [1, 28, 15, 65]), ('nslookup', [1, 28])]:
            ask(command, '1', mode='aliases')
            assert peer.queries == [(False, name(b'1'), 1)] + [(False, name(b'3'), k) for k in kinds[1:]]
            ask(command, '1', mode='truncate')
            assert peer.queries == [(False, name(b'1'), 1)] + [(True, name(b'1'), k) for k in kinds]
        assert 'No answer' not in ask('nslookup', peer.addr, mode='empty')
    print('ok DNS query ordering, TCP, IDN and batch input')
