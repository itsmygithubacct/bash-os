#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Screen positions, line indexing and search in less. Pass the shell as argv[1]."""

import fcntl
import os
from pathlib import Path
import pty
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

SHELL = str(Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve())


def read_until(master, marker):
    data = bytearray()
    end = time.monotonic() + 10
    while marker not in data and len(data) < 262144:
        remaining = end - time.monotonic()
        if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
            break
        data.extend(os.read(master, 32768))
    assert marker in data, (marker, data[-400:])
    return data


def check(args, steps, history="-", pipe=False):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 9, 64, 0, 0))
    saved = termios.tcgetattr(slave)

    def terminal():
        os.setsid()
        fcntl.ioctl(1, termios.TIOCSCTTY, 0)

    env = dict(HOME=os.getcwd(), LC_ALL="C", TERM="xterm", LESSHISTFILE=history, PATH="")
    child = subprocess.Popen([SHELL, "-c", 'less -X "$@"', "sh", *args],
                             stdin=subprocess.PIPE if pipe else slave, stdout=slave, stderr=slave,
                             env=env, preexec_fn=terminal)
    try:
        for keys, marker, text in steps:
            if keys is None:
                child.stdin.close()
            elif isinstance(keys, str):
                if marker is None:
                    # Wait until less has taken this, so that the next text
                    # comes while it still gathers its first page.
                    child.stdin.write(keys.encode())
                    child.stdin.flush()
                    end = time.monotonic() + 10
                    while struct.unpack("i", fcntl.ioctl(child.stdin, termios.FIONREAD, b"0000"))[0]:
                        assert time.monotonic() < end, "less does not read its input"
                    continue
                child.stdin.write(keys.encode())
                child.stdin.flush()
            elif keys:
                os.write(master, keys)
            data = read_until(master, marker)
            assert text in data, (text, data[-400:])
        os.write(master, b"q")
        assert child.wait(timeout=5) == 0
        assert termios.tcgetattr(slave) == saved
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
        if child.stdin:
            child.stdin.close()
        os.close(master)
        os.close(slave)


with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    Path("text").write_bytes(b"0123456789abcd\n" * 60)
    check(["-j3", "-Ps%bt/%bm/%bj/%bb/%bB %lm/%lj ?ptyes:no.", "text"],
          [(b"", b"0/60/30/105/120 5/3 yes", b"0123456789abcd"),
           (b"G", b"780/840/810/885/900 57/55 yes", b"0123456789abcd")])
    check(["-n", "-Ps%l %L %d %D %P %c ?gknown:unknown.", "text"],
          [(b"", b"? ? ? ? ? 0 known", b"0123456789abcd")])
    with open("big", "wb") as out:
        for i in range(1, 20001):
            out.write(("%05d " % i).encode() + b"x" * 73 + b"\n")
        out.write(b"needle\n")
    check(["-NS", "-PsREADY", "big"],
          [(b"", b"READY", b"00001 "), (b"G", b"READY", b"20001"),
           (b"820g", b"READY", b"00820 "), (b"/needle\n", b"READY", b"needle")])
    Path("color").write_bytes(b"start\n" * 18 + b"ne\033[31med\033[mle\r\n")
    check(["-JR", "-PsROW%lt!", "color"],
          [(b"", b"ROW1!", b"start"), (b"/^needle$\n", b"ROW19!", b"*")])
    Path("search").write_bytes(b"alpha\nbeta\nana\n" * 60)
    check(["--no-histdups", "-PsREADY", "search"],
          [(b"", b"READY", b"alpha"), (b"/alpha\n", b"READY", b"alpha"),
           (b"/ana\n", b"READY", b"ana"), (b"&alpha\n", b"READY", b"alpha")],
          history="history")
    assert Path("history").read_bytes() == b'.less-history-file:\n.search\n"ana\n"alpha\n'
    # A history file that is a link stays one. The less of Debian replaces the link.
    os.symlink("history", "link")
    os.symlink("/dev/null", "none")
    os.symlink("made", "later")
    for name in ("link", "none", "later"):
        check(["-PsREADY", "search"], [(b"", b"READY", b"alpha"), (b"/beta\n", b"READY", b"beta")], history=name)
        assert Path(name).is_symlink(), name
    assert Path("made").read_bytes() == b'.less-history-file:\n.search\n"beta\n'
    assert os.readlink("none") == "/dev/null" and not list(Path(".").glob("*.??????"))
    assert Path("history").read_bytes() == b'.less-history-file:\n.search\n"ana\n"alpha\n"beta\n'
    check(["--intr=^T", "-PsREADY"], [("row\n", b"row", b"row"),
                                     (b"\x14", b"READY", b"READY")], pipe=True)
    check(["--exit-follow-on-close", "+F", "-PsREADY"],
          [("row\n" * 11 + "first\n", b"first", b"row"),
           ("newest\n", b"newest", b"newest"), (None, b"READY", b"READY")], pipe=True)
    check(["--exit-follow-on-close", "+F", "-PsREADY"],
          [("row\n", None, None), ("row\n" * 11 + "first\n", b"first", b"row"),
           (None, b"READY", b"READY")], pipe=True)
print("less index and prompts passed")
