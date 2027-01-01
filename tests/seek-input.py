#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Byte counts and skips on sparse files, shared input and streams."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


binary = Path(sys.argv[1]).resolve()
checks = 0


def check(command, output, *, offset=None, position=None, data=None, error=b""):
    global checks
    with open("large", "rb", buffering=0) as stream:
        if offset is not None:
            stream.seek(offset)
        p = subprocess.run([binary, "--norc", "--noprofile", "-c", command],
                           stdin=stream if offset is not None else None,
                           input=data if offset is None else None, capture_output=True,
                           env={"LC_ALL": "C", "PATH": ""}, timeout=15)
        actual = (p.returncode, p.stdout, p.stderr)
        expected = (int(bool(error)), output, error)
        if actual != expected:
            raise AssertionError((command, offset, actual, expected))
        if position is not None and stream.tell() != position:
            raise AssertionError((command, offset, stream.tell(), position))
    checks += 1


def read_count():
    # Linux includes reaped children here. Compare a small input with a
    # larger one so the loader, emulator and shell startup cancel out.
    try:
        return int(Path("/proc/self/io").read_text().split("rchar:")[1].split()[0])
    except (OSError, IndexError, ValueError):
        return None


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    size = 16 * 1024 * 1024 + 7
    for path, length in (("small", 65536), ("large", size)):
        with open(path, "wb") as f:
            f.seek(length - 4)
            f.write(b"tail")
    Path("part").write_bytes(b"abc")
    Path("empty").touch()

    for command, result in (("wc -c", lambda n: f"{n}\n".encode()),
                            ("od -An -tx1 -N4 -j {skip}", lambda n: b" 74 61 69 6c\n")):
        reads = []
        for path, length in (("small", 65536), ("large", size)):
            before = read_count()
            check(command.format(skip=length - 4) + " < " + path, result(length))
            after = read_count()
            if before is not None and after is not None:
                reads.append(after - before)
        if len(reads) == 2 and reads[1] > reads[0] + 1024 * 1024:
            raise AssertionError((command, "read the skipped bytes", reads))

    for pos in (0, 1, size - 3, size, size + 4):
        check("wc -c", f"{max(size - pos, 0)}\n".encode(), offset=pos, position=max(pos, size))
    # A block-aligned length must not cause the initial offset to be
    # subtracted twice, or a seek past the end of the shared input.
    with open("large", "r+b") as f:
        f.truncate(size - 7)
    check("wc -c", f"{size - 7 - 4096}\n".encode(), offset=4096, position=size - 7)
    with open("large", "r+b") as f:
        f.seek(size - 4)
        f.write(b"tail")
    check("wc -cm", b"       5        5\n", offset=size - 5, position=size)
    check("wc -c", b"4\n", data=b"a\0c\n")
    check("wc -c < empty", b"0\n")
    check("wc -c < part; wc -c < large; wc -c < part", f"3\n{size}\n3\n".encode())
    check("od -An -tx1 -j 1 -N2", b" 61 69\n", offset=size - 4, position=size - 1)
    check(f"od -An -tx1 -j {size - 1} -N3 large empty part", b" 6c 61 62\n")
    check(f"od -An -tx1 -j {size + 1} -N2 large part", b" 62 63\n")
    check(f"od -An -tx1 -j {size + 1} -N2 - large part", b" 69 6c\n", data=b"abc")
    check(f"od -An -tx1 -j {size} -N1 large", b"")
    check(f"od -An -tx1 -j {size} -N1 - part", b" 61\n", offset=1, position=size + 1)
    check(f"od -An -tx1 -j {size + 1} -N1 - part", b" 62\n", offset=1, position=1)
    check(f"od -An -tx1 -j {size - 1} -N1 large missing", b" 6c\n")
    check(f"od -An -tx1 -j {size + 1} large", b"",
          error=b"od: cannot skip past end of combined input\n")
    check("od -An -tx1 -j 3 -N2 - - part", b" 62 63\n", data=b"xy")
    for path in (Path("/proc/version"), Path("/sys/devices/system/cpu/online")):
        if path.is_file() and os.access(path, os.R_OK):
            text = path.read_bytes()
            check(f"wc -c < {path}", f"{len(text)}\n".encode())
            check(f"od -An -tx1 -N1 -j 1 {path}", f" {text[1]:02x}\n".encode())
    os.chdir("/")

print(f"seek-input: {checks} passed")
