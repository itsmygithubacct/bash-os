#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""httpd accept takes header lines whose name is a token of RFC 9110 and
answers 400 to every other one. Usage: httpd-headers.py BASH"""
import re
import socket
import subprocess
import sys
import tempfile

GOOD = (b'Host: a', b'X-Y_z.1: v', b"!#$%&'*+-.^_`|~: v", b'Empty:', b'a:b:c', b'Content-Length: 2')
BAD = (b'no colon', b': v', b'Content-Length : 2', b' Content-Length: 2', b'\tfolded: x', b'a b: c', b'a(b): c',
       b'a/b: c', b'a@b: c', b'a\x01b: c', b'caf\xc3\xa9: c', b'"q": c')


def answer(shell, line, body):
    """The status that httpd sends for a request with this header LINE."""
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    run = subprocess.Popen(
        [shell, '--norc', '-c', f'httpd listen {port} -a 127.0.0.1 -H fd || exit 9; echo ready; '
         f'httpd accept "$fd" -H c -m m -p p -q q -B "{body}" -t 20 || exit 1; httpd reply "$c" -s 200 <<< ok'],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
    try:
        if run.stdout.readline() != b'ready\n':
            sys.exit('httpd-headers: cannot listen: ' + run.stderr.read().decode(errors='replace'))
        with socket.create_connection(('127.0.0.1', port), 20) as far:
            far.sendall(b'POST / HTTP/1.1\r\n' + line + b'\r\n\r\nok')
            far.shutdown(socket.SHUT_WR)
            got = b''
            while part := far.recv(4096):
                got += part
        run.wait(20)
    finally:
        run.kill()
        run.communicate()
    found = re.match(rb'HTTP/1\.[01] (\d+)', got)
    return found and int(found[1])


wrong = 0
with tempfile.TemporaryDirectory() as top:
    for lines, wanted in ((GOOD, 200), (BAD, 400)):
        for line in lines:
            status = answer(sys.argv[1], line, top + '/body')
            if status != wanted:
                wrong += 1
                print(f'httpd-headers: {line!r}: {status} instead of {wanted}')
print(f'httpd-headers: {len(GOOD) + len(BAD)} header lines, {wrong} wrong')
sys.exit(wrong != 0)
