#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check request targets, bodies on redirects, and Retry-After with a local peer."""
import http.server
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading


class Peer(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self):
        self.connection.settimeout(5)
        body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        if self.path.startswith('/to/'):
            self.send_response_only(int(self.path[4:]))
            self.send_header('Location', '/done')
            body = b''
        elif self.path == '/later':
            self.send_response_only(503)
            self.send_header('Retry-After', '120')
            body = b'later'
        else:
            self.send_response_only(200)
            body = b'|'.join([self.command.encode(), self.path.encode(), body])
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_PATCH = do_POST = reply


def main():
    shell = Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve()
    loopback = socket.inet_ntoa(struct.pack('!I', socket.INADDR_LOOPBACK))
    with tempfile.TemporaryDirectory() as work, http.server.HTTPServer((loopback, 0), Peer) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f'http://{loopback}:{server.server_port}'

        def check(want, path, *opts):
            proc = subprocess.run([shell, '--norc', '-c', 'PATH=; curl "$@"', 'test',
                                   '-q', '-sS', *opts, base + path],
                                  cwd=work, env={'LC_ALL': 'C'}, capture_output=True, timeout=10)
            assert (proc.returncode, proc.stdout, proc.stderr) == (0, want, b''), proc

        check(b'GET|/a%2Eb?q=/../|', '/sub/%2E./a%2Eb?q=/../')
        check(b'GET|/a/.%2e/b|/b', '/a/.%2e/b', '--path-as-is', '-w', '%{url.path}')
        check(b'POST|/send|a@b=c+d', '/send', '-d', '', '--data-urlencode', 'a@b=c d')
        check(b'GET|/send?x=1&y=%2f|x=1&y=%2f', '/send?x=1', '--url-query', 'y=/', '-w', '%{url.query}')
        for status in (301, 302, 303, 307, 308):
            target = '/to/' + str(status)
            check(b'PATCH|/done|' + (b'data' if status >= 307 else b''),
                  target, '-L', '-X', 'PATCH', '-d', 'data')
            if status < 307:
                check(b'POST|/done|data', target, '-L', '--post' + str(status), '-d', 'data')
        check(b'later0', '/later', '--retry', '1', '--retry-max-time', '5', '-w', '%{num_retries}')
        server.shutdown()


if __name__ == '__main__':
    main()
