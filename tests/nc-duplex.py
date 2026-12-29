#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""A full output pipe must not block the other half of a stream."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading

binary = str(Path(sys.argv[1]).resolve())
payload = bytes(range(256)) * 16384
with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as server:
    server.bind(os.path.join(directory, "peer"))
    server.listen()
    server.settimeout(10)
    with tempfile.TemporaryFile() as source:
        source.write(payload)
        source.seek(0)
        proc = subprocess.Popen([binary, "-c", "PATH=; nc -NU peer"], cwd=directory, stdin=source,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            with server.accept()[0] as peer:
                peer.settimeout(10)
                result = []

                def send():
                    peer.sendall(payload[::-1])
                    peer.shutdown(socket.SHUT_WR)
                    result.append(True)

                writer = threading.Thread(target=send, daemon=True)
                writer.start()
                received = bytearray()
                while chunk := peer.recv(65536):
                    received.extend(chunk)
                    assert len(received) <= len(payload)
                assert received == payload
                output, errors = proc.communicate(timeout=10)
                writer.join(10)
                assert result and proc.returncode == 0 and not errors, (result, proc.returncode, errors)
                assert output == payload[::-1]
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
print("PASS nc transfers both streams with a blocked reader")
