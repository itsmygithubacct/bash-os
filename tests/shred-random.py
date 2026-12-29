#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The random bytes of shred: never the same twice, in one shell, in subshells and in
shells that run at once; and what happens when the overwriting is stopped or fails.

Usage: shred-random.py BINARY    scratch files only, in a folder of its own
"""
import collections
import os
import resource
import signal
import subprocess
import sys
import tempfile
import time

binary = os.path.abspath(sys.argv[1])
checks = failed = 0
OLD = b"old text\n"


def check(name, ok, detail=""):
    global checks, failed
    checks += 1
    if not ok:
        failed += 1
        print(f"FAIL {name} {detail}")


def start(script, *args, limits=()):
    def prepare():
        for what, value in limits:
            resource.setrlimit(what, (value, resource.getrlimit(what)[1]))
    return subprocess.Popen([binary, "--norc", "--noprofile", "-c", script, "_", *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, preexec_fn=prepare, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})


def run(script, *args, **kwargs):
    p = start(script, *args, **kwargs)
    out, err = p.communicate(timeout=120)
    return p.returncode, out, err


def old(name, size):
    with open(name, "wb") as f:
        f.write((OLD * (size // len(OLD) + 1))[:size])


def read(name):
    with open(name, "rb") as f:
        return f.read()


seen = set()


def fresh(name, data):
    """DATA looks like noise, and no 16 bytes of it at a multiple of 16 were in any data before."""
    blocks = [data[i:i + 16] for i in range(0, len(data) - 15, 16)]
    count = collections.Counter(data)
    expected = len(data) / 256
    chi = sum((count[b] - expected) ** 2 / expected for b in range(256))
    # For 255 degrees of freedom: out of 10^12 samples of noise less than one is outside.
    check(f"{name}: noise", 100 < chi < 480, f"chi-square {chi:.0f}")
    check(f"{name}: not seen before", len(set(blocks)) == len(blocks) and seen.isdisjoint(blocks))
    seen.update(blocks)


with tempfile.TemporaryDirectory(prefix="shred-random-") as folder:
    os.chdir(folder)
    size = 1 << 20

    # Behaviour: one shell again and again, then its subshells at once, then shells at once.
    for i in range(12):
        old(f"f{i}", size)
    got = run("shred -n1 f0; shred -n1 f1; shred f2; (shred -n1 f3); (shred -n1 f4) & (shred -n1 f5) & (shred -n1 f6) & wait")
    check("one shell", got == (0, b"", b""), str(got))
    shells = [start('shred -n1 "$1"', f"f{i}") for i in range(7, 12)]
    check("shells at once", [p.communicate(timeout=60) + (p.returncode,) for p in shells] == [(b"", b"", 0)] * 5)
    for i in range(12):
        data = read(f"f{i}")
        check(f"file {i}: its size", len(data) == size)
        fresh(f"file {i}", data)
    old("small", 4096)
    check("sizes that are no whole blocks", run("for i in 1 2 3; do for s in 1 7 4095 65535 65537 131073; do cat small > x$i$s; shred -x -n1 -s $s x$i$s || echo $?; done; done") == (0, b"", b""))
    for s in (4095, 65535, 65537, 131073):
        fresh(f"{s} bytes", b"".join(read(f"x{i}{s}")[:s // 16 * 16] for i in (1, 2, 3)))
    old("zero", size)
    check("only zeros", run("shred -n0 -z zero")[0] == 0 and read("zero") == bytes(size))
    old("given", size)
    check("--random-source", run("shred -n2 --random-source=twice given", limits=())[0] != 0 and read("given") == (OLD * size)[:size])
    with open("twice", "wb") as f:
        f.write(read("f0") + read("f1"))
    check("--random-source in turn", run("shred -n2 --random-source=twice given")[0] == 0 and read("given") == read("f1"))

    # Resources: it needs no descriptor for the bytes, and one block of memory.
    old("few", size)
    check("few descriptors", run("shred -n1 few", limits=[(resource.RLIMIT_NOFILE, 4)]) == (0, b"", b""))
    fresh("few descriptors", read("few"))

    # Failures: what could not be overwritten is not removed.
    old("full", 4 * size)
    got = run('trap "" XFSZ; shred -n1 -u full; echo $?', limits=[(resource.RLIMIT_FSIZE, size)])
    data = read("full")
    check("no more than so much may be written", got[1] == b"1\n" and b"full" in got[2] and data[size:] == (OLD * size)[size:4 * size], str(got))
    fresh("the part before", data[:size])
    old("trapped", 48 * size)
    got = run('n=0; trap "n=1" USR1; (for ((i = 0; i < 300; i++)); do kill -USR1 $$; done) & shred -n1 trapped; echo $? $n; wait')
    check("signals that are trapped", got == (0, b"0 1\n", b""), str(got))
    data = read("trapped")
    check("and all is overwritten", len(data) == 48 * size and OLD * 2 not in data)
    old("stopped", 96 * size)
    begin = read("stopped")[:4096]
    p = start("shred -n 40 -u stopped; echo after")
    for _ in range(4000):
        with open("stopped", "rb") as f:
            if f.read(4096) != begin:
                break
        time.sleep(.001)
    p.terminate()
    out, err = p.communicate(timeout=60)
    check("SIGTERM in the middle", p.returncode == -signal.SIGTERM and out == b"", str((p.returncode, out, err)))
    check("the file is still there", os.path.getsize("stopped") == 96 * size)
    os.chdir("/")

print(f"shred-random: {checks} checks, {failed} failed")
sys.exit(failed != 0)
