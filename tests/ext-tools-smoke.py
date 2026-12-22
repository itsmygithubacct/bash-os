#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The commands for ext2, ext3 and ext4: dumpe2fs, e2label.

Every step runs twice, with Debian's program and with bash-os, each on its own
copy of the same image files, which Debian's mke2fs makes in a temporary folder.
Compared are the output, the messages, the statuses and what became of the
image. Nothing is mounted and no device is opened.

usage: ext-tools-smoke.py [BASH_OS_BINARY]
"""
import difflib
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SEARCH = "/usr/sbin:/usr/bin:/sbin:/bin"
ENV = {"PATH": SEARCH, "LC_ALL": "C", "TZ": "UTC", "E2FSPROGS_FAKE_TIME": "1700000000"}
UUID = "11111111-2222-3333-4444-555555555555"
COMMANDS = ("dumpe2fs", "e2label")

IMAGES = {
    "e4": ("20M", "-t ext4 -L four"),
    "e3": ("12M", "-t ext3"),
    "e2": ("4M", "-t ext2 -b 2048"),
    "big": ("300M", "-t ext4 -b 4096 -m 1"),
    "narrow": ("20M", "-t ext4 -O ^64bit,^metadata_csum,uninit_bg"),
    "meta": ("100M", "-t ext4 -b 1024 -O meta_bg,^resize_inode"),
    "cluster": ("100M", "-t ext4 -O bigalloc -C 16384"),
    "quota": ("20M", "-t ext4 -O quota,project"),
    "two": ("40M", "-t ext4 -O sparse_super2 -E stride=16,stripe_width=64"),
    "names": ("20M", "-t ext4 -O encrypt,casefold,verity,inline_data"),
    "journal": ("4M", "-O journal_dev"),
}
# NAME: (image, [(offset, bytes)...])
DAMAGED = {
    "badsum": ("e4", [(1500, b"x")]),
    "nomagic": ("e4", [(1080, b"zz")]),
    "future": ("e3", [(1024 + 96, b"\0\0\0\x80")]),
    "group": ("e4", [(2060, b"\xff"), (2130, b"\7")]),
    "errors": ("e3", [(1024 + 58, b"\3"), (1024 + 60, b"\2"), (1024 + 68, b"\x80\x51\x01\0"), (1024 + 256, b"\xff\xff"), (1024 + 404, b"\5" + b"\1" * 80)]),
}

STEPS = {
    "dumpe2fs": [["dumpe2fs", *options, image] for image in [*IMAGES, *DAMAGED] for options in ([], ["-h"], ["-g"], ["-x"])]
    + [["dumpe2fs", *line.split()] for line in ("", "nosuch", "e4 e3", "-V", "-Z e4", "-b e4", "-m e4", "-f future", "-o x e4", "-o superblock=x e4",
                                                "-o blocksize=1024,superblock=8193 e4", "-o superblock=8193 -h e4", "-o superblock=5 e4", "/dev/null", ".")],
    "e2label": [["e2label", image] for image in [*IMAGES, *DAMAGED]] + [["e2label", image, "new name"] for image in [*IMAGES, *DAMAGED]]
    + [["e2label", *line.split()] for line in ("", "nosuch", "nosuch x", "a b c", "e4 much_too_long_a_label", "e4", "-x")] + [["e2label", "e3", ""], ["e2label", "e3"]],
}


def prepare(folder):
    folder.mkdir()
    for name, (size, options) in IMAGES.items():
        with open(folder / name, "wb") as image:
            image.truncate(int(size[:-1]) << 20)
        subprocess.run(["mke2fs", "-q", "-F", "-U", UUID, "-E", "hash_seed=" + UUID, *options.split(), name], cwd=folder, env=ENV,
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for name, (image, places) in DAMAGED.items():
        subprocess.run(["cp", "--sparse=always", image, name], cwd=folder, check=True)
        with open(folder / name, "r+b") as file:
            for offset, data in places:
                file.seek(offset)
                file.write(data)
    chance = random.Random(3)
    for number in range(24):
        name, source = f"r{number}", chance.choice(("e4", "e3", "e2", "narrow", "quota"))
        subprocess.run(["cp", "--sparse=always", source, name], cwd=folder, check=True)
        with open(folder / name, "r+b") as file:
            file.seek(1024 + chance.choice((chance.randrange(0, 360), chance.randrange(360, 660))))
            file.write(bytes([chance.choice((1, 2, 4, 16, 64, 255))]))
        STEPS["dumpe2fs"].append(["dumpe2fs", "-h", name])


def content(path):
    """The image, without the times of writing and the checksums over them."""
    data = path.read_bytes()
    out = bytearray(data)
    at = data.find(b"\x53\xef", 1024)
    while at >= 0:
        start = at - 56
        if start % 1024 == 0:
            out[start + 48:start + 52] = bytes(4)
            out[start + 1020:start + 1024] = bytes(4)
        at = data.find(b"\x53\xef", at + 2)
    return bytes(out)


def run(folder, binary, side, name):
    report = []
    for step in STEPS[name]:
        command = step if side == "ref" else [str(binary), "--norc", "--noprofile", "-c", 'BASHOS_SHIM_COMMAND=$0=$0; "$0" "$@"', *step]
        result = subprocess.run(["timeout", "-k", "2", "60", *command], cwd=folder, env=ENV, stdin=subprocess.DEVNULL, capture_output=True)
        text = f"## {' '.join(step)}\nstatus {result.returncode}\n" + result.stdout.decode("latin-1") + re.sub("(?m)^", "2: ", result.stderr.decode("latin-1"))
        # The time of the last write is that of the test.
        report.append(re.sub(r"(?m)^(Last write time: |Checksum:  ).*", r"\1", text))
    return "\n".join(report)


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()
    os.environ["PATH"] = SEARCH
    for name in COMMANDS:
        # Without this a command that the shell lacks would be Debian's on both sides.
        kind = subprocess.run([binary, "--norc", "--noprofile", "-c", 'type -t "$0"', name], capture_output=True, text=True).stdout
        if kind.strip() != "builtin":
            print(f"FAIL {name} is no builtin of {binary}")
            return 1
    missing = [name for name in ("mke2fs", *COMMANDS) if not shutil.which(name, path=SEARCH)]
    if missing:
        print("SKIP: not installed here:", *missing)
        return 0
    failed = 0
    with tempfile.TemporaryDirectory(prefix="ext-tools-", dir="/var/tmp") as scratch:
        base = Path(scratch)
        prepare(base / "images")
        jobs = [(side, name) for name in STEPS for side in ("ref", "new")]

        def job(what):
            side, name = what
            folder = base / f"{side}-{name}"
            subprocess.run(["cp", "-r", "--sparse=always", base / "images", folder], check=True)
            return run(folder, binary, side, name)

        with ThreadPoolExecutor(4) as pool:
            results = dict(zip(jobs, pool.map(job, jobs)))
        for name in STEPS:
            want, have = results["ref", name], results["new", name]
            changed = [f.name for f in (base / "images").iterdir() if content(base / f"ref-{name}" / f.name) != content(base / f"new-{name}" / f.name)]
            good = want == have and not changed and want.count("status 0") > 9
            failed += not good
            print("ok" if good else "FAIL", name, f"({len(STEPS[name])} commands)", *changed)
            if want != have:
                print("\n".join(difflib.unified_diff(want.split("\n"), have.split("\n"), "Debian", "bash-os", "", "", 2)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
