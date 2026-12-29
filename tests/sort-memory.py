#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""sort with too little memory: the right result, or status 2 with a message and
the output file as it was. Never another order, a signal or a temporary file left.

Usage: sort-memory.py BINARY    scratch files only, in a folder of its own
"""
import collections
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


def run(script, kib=0, locale="C"):
    def prepare():
        if kib:
            resource.setrlimit(resource.RLIMIT_AS, (kib << 10, resource.getrlimit(resource.RLIMIT_AS)[1]))
    p = subprocess.run([binary, "--norc", "--noprofile", "-c", script], stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                       preexec_fn=prepare if kib else None, env={"PATH": "/usr/bin:/bin", "LC_ALL": locale})
    return p.returncode, p.stdout, p.stderr


def judge(got, want):
    if got == want:
        return "right"
    if got[0] == 2 and any(x in got[2].lower() for x in (b"memory exhausted", b"cannot allocate")):
        return "said" if not got[1] else "said after some output"
    return f"status {got[0]}, {len(got[1])} of {len(want[1])} bytes, {got[2][:80]}"


with tempfile.TemporaryDirectory(prefix="sort-memory-") as folder:
    os.chdir(folder)
    r = random.Random(3)

    # A few lines of 512 KiB: here it is the copies for a comparison that do not fit,
    # after the lines themselves did. The bytes alone would give other orders.
    stem = bytes(r.choice(b"abcdeABCDE.-_ 01") for _ in range(1 << 19))
    with open("long", "wb") as f:
        f.writelines(stem + end + b"\n" for end in (b"b10", b"B9", b"a2", b"C1", b"c1", b"A10", b"b9"))
    with open("zeros", "wb") as f:
        f.writelines(b"0" * (1 << 19) + end + b"\n" for end in (b"12", b"9", b"100", b"5"))
    with open("short", "wb") as f:
        f.writelines(b"%d %x\n" % (r.randrange(500), r.randrange(1 << 40)) for _ in range(40000))

    # The least memory with which the shell starts, to 16 KiB.
    low, high = 1024, 1 << 21
    while high - low > 16:
        middle = (low + high) // 2
        low, high = (low, middle) if run(":", middle)[0] == 0 else (middle, high)
    check("the shell starts", run(":", high)[0] == 0)

    works = run("printf '%s\\n' a B | sort", locale="en_US.UTF-8")[1] == b"a\nB\n"
    run("sort -Vf long >in-order")
    orders = [("C", "-s -k1,1n short"), ("C", "-S 200K short"), ("C", "-u -k1,1 short"), ("C", "-m short short"),
              ("C", "-Vf long"), ("C", "-g zeros"), ("C", "-S 1M -Vf long"), ("C", "-m -Vf long in-order"), ("C", "-c -Vf in-order"), ("C", "-u -Vf long in-order")]
    if works:
        orders += [("en_US.UTF-8", "long"), ("en_US.UTF-8", "-f long"), ("en_US.UTF-8", "-m -f long in-order")]
    else:
        print("no en_US.UTF-8 here: its orders are left out")
    os.mkdir("tmp")
    small = [0, 64, 128, 192, 256, 320, 384, 448, 512, 640, 768, 1024, 1280, 1536, 2048, 2560, 3072, 4096, 5120, 6144, 7168, 8192, 10240, 12288, 16384, 1 << 20]
    large = [0, *(x << 8 for x in range(1, 56, 3)), 1 << 20]

    def steps(order):
        return small if "short" in order else large

    def one(what):
        locale, order, more = what
        # The limit comes when the shell runs, so that only sort meets it.
        return what, judge(run(f"ulimit -S -v {high + more}; sort -T tmp {order}", locale=locale), wanted[locale, order])
    wanted = {(l, o): run(f"sort {o}", locale=l) for l, o in orders}
    ends = collections.defaultdict(list)
    with ThreadPoolExecutor(3) as pool:
        for (locale, order, more), end in pool.map(one, [(l, o, m) for l, o in orders for m in steps(o)]):
            ends[locale, order].append(end)
            merges = "-m" in order or "-S" in order or "-u" in order
            check(f"{locale} sort {order}, {more} KiB more", end in ("right", "said") or merges and end == "said after some output", end)
    for (locale, order), all_ends in ends.items():
        check(f"{locale} sort {order} has enough in the end", wanted[locale, order][0] == 0 and all_ends[-1] == "right", str(all_ends))
        if "-m short" not in order:
            check(f"{locale} sort {order} has too little at first", all_ends[0] == "said", str(all_ends))

    long_bytes = open("long", "rb").read()
    unique = run("sort -u -Vf long")
    merged = run("sort -m -Vf long in-order")
    check("unlimited -u and -m", unique[0] == 0 and merged[0] == 0, str((unique[0], merged[0])))
    # On any failure the named file must still hold the bytes it had before
    # sort opened it: another file, or the input itself.
    outputs = [
        ("-Vf long -o kept", "kept", b"kept\n", wanted["C", "-Vf long"][1]),
        ("-S 64K -Vf long -o kept", "kept", b"kept\n", wanted["C", "-Vf long"][1]),
        ("-u -S 64K -Vf long -o kept", "kept", b"kept\n", unique[1]),
        ("-m -Vf long in-order -o kept", "kept", b"kept\n", merged[1]),
        ("-Vf long -o long", "long", long_bytes, wanted["C", "-Vf long"][1]),
    ]
    for more in large:
        for command, target, original, success in outputs:
            with open("long", "wb") as f:
                f.write(long_bytes)
            with open(target, "wb") as f:
                f.write(original)
            got = run(f"ulimit -S -v {high + more}; sort {command}")
            now = open(target, "rb").read()
            check(f"{command}, {more} KiB more", now == (success if got[0] == 0 else original), str((got[0], len(now), got[2][:80])))
    check("no temporary file is left", not os.listdir("tmp"), str(os.listdir("tmp")))
    os.chdir("/")

print(f"sort-memory: {checks} checks, {failed} failed")
sys.exit(failed != 0)
