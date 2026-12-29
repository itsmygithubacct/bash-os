#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run a batch against the server builtin using a quoted direct command."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile


def batch(shell, script):
    command = '"{}" --norc -c \'builtin sftp-server -R\' # ignored'.format(shell)
    process = subprocess.Popen(
        [shell, "--norc", "-c", 'builtin sftp -b - -D "$1"', "_", command],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True, env=dict(os.environ, LC_ALL="C", HOME=os.getcwd()))
    try:
        out, err = process.communicate(script, timeout=8)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        raise
    return process.returncode, out, err


shell = str(Path(sys.argv[1]).resolve())
with tempfile.TemporaryDirectory() as folder:
    os.chdir(folder)
    Path("one file").write_bytes(b"text\n")
    status, output, errors = batch(shell, b'@version\nls -1 o?e*\nget "one file" copy\nbye\n')
    assert status == 0 and not errors, (status, output, errors)
    assert output == (b'SFTP protocol version 3\nsftp> ls -1 o?e*\none file\n'
                      b'sftp> get "one file" copy\nsftp> bye\n'), output
    assert Path("copy").read_bytes() == b"text\n"
    status, output, errors = batch(shell, b'rm copy\nversion\n')
    assert status == 1 and b"Permission denied" in errors and b"version" not in output, (status, output, errors)
    assert Path("copy").exists()
    for bad in (b"#" * 9000, b"version\0quit", b"ls" + b" x" * 128):
        status, output, errors = batch(shell, bad + b"\nget copy extra\n")
        assert status == 1 and errors and not Path("extra").exists(), (status, errors)
