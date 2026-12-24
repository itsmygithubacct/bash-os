#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""less: s NAME on piped input. The name is read as less 668 reads it, and a
file that is there already is not written over without a question.

Usage: python3 tests/less-save-pipe.py [BASH]
Where /usr/bin/less is there, it is asked too."""
import os
from pathlib import Path
import pty
import select
import sys
import tempfile
import time

CASES = [  # what is typed, step by step; the files afterwards ("old" is there before)
    (["s out\r"], {"out": "new", "old": "text"}),
    (["s  a b \r"], {"a b": "new", "old": "text"}),
    (['s"a b"\r'], {"a b": "new", "old": "text"}),
    (["s'a b'\r"], {"a b": "new", "old": "text"}),
    (["s~/x\r"], {"x": "new", "old": "text"}),
    (["sold\r", "o"], {"old": "new"}),
    (["s old\r", "a"], {"old": "textnew"}),
    (["sold\r", "d"], {"old": "text"}),
    (["sold\r", "Q"], {"old": "text"}),
    (["sold\r", "x", "D"], {"old": "text"}),
]


def session(argv, keys):
    with tempfile.TemporaryDirectory(prefix="less-save.") as d:
        Path(d, "old").write_text("text\n")
        pid, fd = pty.fork()
        if not pid:
            os.chdir(d)
            os.execve(argv[0], argv + ["echo new | less"], {
                "PATH": "/usr/bin:/bin", "HOME": d, "TERM": "xterm", "LC_ALL": "C.UTF-8", "LESSHISTFILE": "-"})

        def quiet(first):
            wait = first
            while select.select([fd], [], [], wait)[0]:
                try:
                    if not os.read(fd, 65536):
                        return
                except OSError:
                    return
                wait = 0.1
        quiet(3)
        for step in keys + ["q"]:
            try:
                os.write(fd, step.encode())
            except OSError:
                break
            quiet(0.3)
        end = time.monotonic() + 5
        while os.waitpid(pid, os.WNOHANG)[0] == 0:
            if time.monotonic() > end:
                os.kill(pid, 9)
                os.waitpid(pid, 0)
                break
            time.sleep(0.02)
        os.close(fd)
        return {p.name: p.read_text().replace("\n", "") for p in Path(d).iterdir()}


def main():
    ours = str(Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve())
    who = [("bash-os", [ours, "--noprofile", "--norc", "-c"])]
    if os.path.exists("/usr/bin/less"):
        who.append(("less", ["/bin/sh", "-c"]))
    bad = 0
    for name, argv in who:
        for keys, want in CASES:
            got = session(argv, keys)
            if got != want:
                bad += 1
                print(f"FAIL {name}: {keys!r}: want {want!r}, got {got!r}")
    print(f"less-save-pipe: {len(CASES)} cases, {bad} failures")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
