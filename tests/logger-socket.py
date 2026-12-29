#!/usr/bin/env python3
"""Compare complete RFC 5424 frames on a private local socket."""
import os
import socket
import subprocess
import sys
import tempfile

shell = os.path.abspath(sys.argv[1])
with tempfile.TemporaryDirectory() as work, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
    server.settimeout(3)
    server.bind(os.path.join(work, "sock"))
    header = b'<135>1 - - t - - [origin a="b"] '
    for count in (False, True):
        args = ["logger", "-u", "sock", "--rfc5424=notime,nohost", "-t", "t", "-p", "128.7",
                "--sd-id", "origin", "--sd-param", 'a="b"', "-s", "-e"]
        if count:
            args.append("--octet-count")
        proc = subprocess.run([shell, "--noprofile", "--norc", "-c", 'builtin "$@"', "_", *args],
                              input=b"one\n\ntwo", capture_output=True, cwd=work, timeout=5)
        assert (proc.returncode, proc.stdout) == (0, b""), proc
        expected = b""
        for text in (b"one", b"two"):
            frame = header + text
            if count:
                frame = str(len(frame)).encode() + b" " + frame
            wire = server.recv(4096)
            assert wire == frame, (wire, frame)
            expected += frame + b"\n"
        assert proc.stderr == expected, proc
print("logger datagram checks passed")
