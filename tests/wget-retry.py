#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""wget: a connection that breaks and is tried again leaves the whole document.

With --start-pos Debian's wget starts over at each try and keeps the pieces
twice, so this cannot be a comparison with it."""
import http.server
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading

BINARY = str(Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve())
DATA = b"".join(b"line %d\n" % i for i in range(2000))


class Handler(http.server.BaseHTTPRequestHandler):
    """/KIND/NAME breaks off after 3000 bytes, each time."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        kind = self.path.split("/")[1]
        asked = self.headers.get("Range")
        start = int(asked[6:].split("-")[0]) if asked and kind != "noranges" else 0
        self.send_response(206 if start else 200)
        if start:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, len(DATA) - 1, len(DATA)))
        if kind == "named":
            self.send_header("Content-Disposition", 'attachment; filename="f"')
        self.send_header("Content-Type", "text/html" if kind == "html" else "text/plain")
        self.send_header("Content-Length", str(len(DATA) - start))
        self.end_headers()
        # Without ranges the server gets a little further each time.
        self.server.count += 1
        self.wfile.write(DATA[start:][:3000 * (self.server.count if kind == "noranges" else 1)])


def main():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    cases = [(kind, options, old, name, start)
             for kind in ("ranges", "noranges")
             for old in (None, b"old\n")
             for options, name, start in (
                 ("", "f", 0), ("--start-pos=0", "f", 0), ("--start-pos=100", "f", 100),
                 ("--start-pos=100 -O out", "out", 100), ("--start-pos=100 -N", "f", 100))
             if old is None or options.endswith("-N")]
    cases += [("named", "--content-disposition", None, "f", 0), ("html", "-E", None, "f.html", 0),
              ("html", "-E -c", DATA[:500], "f.html", 0)]
    bad = 0
    for kind, options, old, name, start in cases:
        server.count = 0
        with tempfile.TemporaryDirectory(prefix="bash-os-wget-") as folder:
            if old is not None:
                Path(folder, "f").write_bytes(old)
            url = "http://127.0.0.1:%d/%s/f" % (server.server_port, kind)
            result = subprocess.run(
                [BINARY, "--noprofile", "--norc", "-c", "wget -q --waitretry=0 %s %s" % (options, url)],
                capture_output=True, timeout=60, stdin=subprocess.DEVNULL, cwd=folder,
                env={"PATH": "", "LC_ALL": "C", "HOME": folder})
            path = Path(folder, name)
            got = path.read_bytes() if path.exists() else None
            if result.returncode or got != DATA[start:]:
                bad += 1
                print("FAIL: wget %s (%s): status %d, %s of %d bytes, %s" % (
                    options, kind, result.returncode, "no file" if got is None else len(got),
                    len(DATA) - start, sorted(os.listdir(folder))))
    print("wget-retry: %d of %d failed" % (bad, len(cases)))
    return bad != 0


if __name__ == "__main__":
    sys.exit(main())
