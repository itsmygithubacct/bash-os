#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check comm and join with too little memory to collate long lines.
Accept a correct result or an explicit error after a correct prefix.

Usage: collation-memory.py BINARY
"""
import locale
import os
import random
import resource
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

binary = os.path.abspath(sys.argv[1])
checks = failed = 0


def check(name, ok, detail=""):
    global checks, failed
    checks += 1
    if not ok:
        failed += 1
        print(f"FAIL {name} {detail}")


def run(script, kib=0):
    def prepare():
        if kib:
            resource.setrlimit(resource.RLIMIT_AS, (kib << 10, resource.getrlimit(resource.RLIMIT_AS)[1]))
    p = subprocess.run([binary, "--norc", "--noprofile", "-c", script], stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                       preexec_fn=prepare if kib else None, env={"PATH": "/usr/bin:/bin", "LC_ALL": "en_US.UTF-8"})
    return p.returncode, p.stdout, p.stderr


def judge(got, want):
    if got == want:
        return "right"
    said = got[2].lower()
    if got[0] > 0 and (b"memory" in said or b"cannot allocate" in said) and want[1].startswith(got[1]):
        return "said"
    return f"status {got[0]}, {len(got[1])} of {len(want[1])} bytes, {got[2][:60]}"


try:
    locale.setlocale(locale.LC_COLLATE, "en_US.UTF-8")
except locale.Error:
    print("SKIP collation-memory needs en_US.UTF-8")
    sys.exit(0)

with tempfile.TemporaryDirectory(prefix="collation-memory-") as folder:
    os.chdir(folder)
    r = random.Random(5)
    # So long that the copies for a comparison do not fit where the lines did.
    # In en_US "b" comes before "B", by bytes after it.
    stem = bytes(r.choice(b"abcdeABCDE.-_01") for _ in range(1 << 20))
    b, B = stem + b"b\n", stem + b"B\n"
    for name, text in (("one", b), ("other", B), ("both", b + B), ("short", b"1\n")):
        with open(name, "wb") as f:
            f.write(text)
    commands = {"comm one other": b + b"\t" + B, "comm --total other one": b"\t" + b + B + b"1\t1\t0\ttotal\n",
                "comm --check-order both short": b"\t1\n" + b + B, "comm -3 both other": b}
    b, B = stem + b"b", stem + b"B"
    for name, text in (("left", b + b" 1\n"), ("right", B + b" 2\n"),
                       ("pair", b + b" 3\n" + B + b" 4\n"), ("small", b"1 5\n")):
        with open(name, "wb") as f:
            f.write(text)
    commands.update({
        "join -a1 -a2 left right": b + b" 1\n" + B + b" 2\n",
        "join -i left right": b + b" 1 2\n",
        "join -i -v1 -v2 left right": b"",
        "join --check-order -a1 pair small": b + b" 3\n" + B + b" 4\n",
        "join -a1 pair right": b + b" 3\n" + B + b" 4 2\n",
    })

    # The least memory with which the shell starts, to 16 KiB.
    low, high = 1024, 1 << 21
    while high - low > 16:
        middle = (low + high) // 2
        low, high = (low, middle) if run(":", middle)[0] == 0 else (middle, high)
    steps = [*range(0, 14336, 256), 1 << 20]
    wanted = {c: run(c) for c in commands}

    def one(what):
        command, more = what
        return what, judge(run(f"ulimit -S -v {high + more}; {command}"), wanted[command])
    ends = {c: [] for c in commands}
    with ThreadPoolExecutor(3) as pool:
        for (command, more), end in pool.map(one, [(c, m) for c in commands for m in steps]):
            ends[command].append(end)
            check(f"{command}, {more} KiB more", end in ("right", "said"), end)
    for command, all_ends in ends.items():
        check(f"{command} is right with enough memory", wanted[command][0] == 0 and wanted[command][1] == commands[command] and all_ends[-1] == "right",
              str((wanted[command][0], len(wanted[command][1]), wanted[command][2][:80])))
        check(f"{command} has too little at first", all_ends[0] == "said", all_ends[0])
        # What failed once does not concern the next call in the same shell.
        got = run(f"ulimit -S -v {high}; {command} >part 2>said; echo $?; ulimit -S -v unlimited; {command}")
        check(f"{command} after a failure", got == (0, b"1\n" + commands[command], b"") or got == (0, b"2\n" + commands[command], b""), str((got[0], got[1][:2], got[2][:80])))
    os.chdir("/")

print(f"collation-memory: {checks} checks, {failed} failed")
sys.exit(failed != 0)
