#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Answers over https that are cut off, by wget and curl.

Usage: python3 tests/tls-cut-off.py [BINARY]

TLS has a word for the end of what is sent. An answer that is over without it,
and has no length or last chunk either, can have been ended by anybody on the
way, and does not count as whole. Where a length or the last chunk settles it,
a server that just closes the connection is no error.
"""
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

BINARY = str(Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent/'out/bash').resolve())
DOCUMENT = b''.join(b'%07d\n' % i for i in range(5000))
mode, asked = {}, []


def answer(connection, context):
    try:
        with context.wrap_socket(connection, server_side=True) as s:
            request = b''
            while b'\r\n\r\n' not in request:
                more = s.recv(65536)
                if not more:
                    return
                request += more
            asked.append(request)
            whole = DOCUMENT
            cut = mode['cut'] and (mode['cut'] == 'always' or len(asked) == 1)
            head, at = b'HTTP/1.1 200 OK\r\n', re.search(rb'Range: bytes=(\d+)-', request)
            if at:
                head = b'HTTP/1.1 206 Part\r\nContent-Range: bytes %d-%d/%d\r\n' % (int(at[1]), len(whole) - 1, len(whole))
                whole = whole[int(at[1]):]
            part = whole[:len(whole) // 3] if cut else whole
            if mode['form'] == 'length':
                s.sendall(head + b'Content-Length: %d\r\n\r\n' % len(whole) + part)
            elif mode['form'] == 'chunks':
                s.sendall(head + b'Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n' % (len(part), part) + b'0\r\n\r\n' * (not cut))
            else:
                s.sendall(head + b'\r\n' + part)
            if mode['said']:
                s.unwrap()
    except (OSError, ssl.SSLError):
        pass


def serve(listener, context):
    while True:
        threading.Thread(target=answer, args=(listener.accept()[0], context), daemon=True).start()


failed = count = 0
with tempfile.TemporaryDirectory(prefix='tls-cut-off-') as top:
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                    '-keyout', f'{top}/key', '-out', f'{top}/ca', '-subj', '/CN=127.0.0.1',
                    '-addext', 'subjectAltName=IP:127.0.0.1'], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(f'{top}/ca', f'{top}/key')
    listener = socket.create_server(('127.0.0.1', 0))
    threading.Thread(target=serve, args=(listener, context), daemon=True).start()
    port = str(listener.getsockname()[1])
    commands = {
        'wget': ('wget -q -t 1 --ca-certificate="$CA" -O f "$URL"', 4),
        'wget to its output': ('wget -q -t 1 --ca-certificate="$CA" -O - "$URL" > f', 4),
        'wget again': ('wget -q -t 3 --waitretry=0 --ca-certificate="$CA" -O f "$URL"', 4),
        'curl': ('curl -s --cacert "$CA" -o f "$URL"', (18, 56)),
    }
    for form in 'length', 'chunks', 'none':
        for cut in '', 'once', 'always':
            for said in False, True:
                for name, (command, error) in commands.items():
                    if (cut == 'once' and name != 'wget again') or (form == 'none' and cut and said):
                        continue        # nothing tells that this one is cut
                    mode.update(form=form, cut=cut, said=said)
                    asked.clear()
                    folder = f'{top}/{count}'
                    os.mkdir(folder)
                    count += 1
                    got = subprocess.run([BINARY, '--norc', '--noprofile', '-c', command], cwd=folder, capture_output=True,
                                         stdin=subprocess.DEVNULL, timeout=60,
                                         env={'PATH': '/usr/bin:/bin', 'HOME': folder, 'LC_ALL': 'C', 'CA': f'{top}/ca',
                                              'URL': f'https://127.0.0.1:{port}/x'})
                    text = Path(folder, 'f').read_bytes() if Path(folder, 'f').exists() else b''
                    errors = error if isinstance(error, tuple) else (error,)
                    if form == 'none' and not said and not cut:
                        # A whole document, but nothing says so: all of it is kept, with an error.
                        good = got.returncode in errors and text == DOCUMENT
                    elif cut == 'always':
                        good = got.returncode in errors
                    else:
                        good = got.returncode == 0 and text == DOCUMENT
                    if not good:
                        failed += 1
                        print('FAIL', name, dict(mode), got.returncode, len(text), len(asked), got.stderr[-200:])
print(f'tls-cut-off: {count - failed} of {count} checks passed')
sys.exit(failed > 0)
