#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""sort with several threads: the result is that of one thread, also when threads or
memory are refused, when many sorts run at once and when signals come.

Usage: sort-threads.py BINARY    scratch files only, in a folder of its own
"""
import os
import random
import resource
import signal
import subprocess
import sys
import tempfile
import time

binary = os.path.abspath(sys.argv[1])
cpus = sorted(os.sched_getaffinity(0))
checks = failed = 0


def check(name, ok, detail=""):
    global checks, failed
    checks += 1
    if not ok:
        failed += 1
        print(f"FAIL {name} {detail}")


def start(script, *args, limits=(), use=None, env=None, **kwargs):
    def prepare():
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        if use:
            os.sched_setaffinity(0, set(use))
        for what, value in limits:
            resource.setrlimit(what, (value, resource.getrlimit(what)[1]))
    return subprocess.Popen([binary, "--norc", "--noprofile", "-c", script, "_", *args], stdin=subprocess.DEVNULL, preexec_fn=prepare,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", **(env or {})}, **kwargs)


def run(script, *args, **kwargs):
    p = start(script, *args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    out, err = p.communicate(timeout=120)
    return p.returncode, out, err


def most_threads(script, *args, enough=99, **kwargs):
    """The most threads seen in some runs, until there are ENOUGH."""
    most = 0
    for _ in range(6):
        p = start(script, *args, stdout=subprocess.DEVNULL, **kwargs)
        while p.poll() is None:
            try:
                most = max(most, len(os.listdir(f"/proc/{p.pid}/task")))
            except OSError:
                pass
        if most >= enough:
            break
    return most


with tempfile.TemporaryDirectory(prefix="sort-threads-") as folder:
    os.chdir(folder)
    r = random.Random(1)
    lines = [b"%d %x.%d\n" % (r.randrange(5000), r.randrange(1 << 40), i) for i in range(150000)]
    with open("big", "wb") as f:
        f.writelines(lines)
    with open("less", "wb") as f:
        f.writelines(lines[:8191])
    big = os.stat("big").st_size

    # Behaviour: any number of threads gives what one gives, ties in the order of the input.
    one = {}
    for order in ("", "-s -k1,1n", "-u -k1,1", "-r -k2", "-V", "-R --random-source=big -k1,1 -s"):
        one[order] = run(f"sort --parallel=1 {order} big")
        check(f"one thread {order}", one[order][0] == 0 and one[order][1] and not one[order][2])
        for more in ("", "--parallel=2", "--parallel=3", "--parallel=7", "--parallel=4000000000"):
            check(f"{more} {order}", run(f"sort {more} {order} big") == one[order])
    check("whole lines", one[""][1] == b"".join(sorted(lines)))
    check("ties", one["-s -k1,1n"][1] == b"".join(sorted(lines, key=lambda x: int(x.split()[0]))))

    # Resources: no more threads than processors, 8, or what is asked for.
    limit = min(8, len(cpus))
    slow = "sort -k2 -k1 big"
    seen = most_threads(slow, enough=limit)
    check("threads by default", (seen > 1 or limit == 1) and seen <= limit, f"{seen} of {limit}")
    check("one processor", most_threads(slow, use=cpus[:1]) == 1)
    check("--parallel=1", most_threads("sort --parallel=1 -k2 -k1 big") == 1)
    check("OMP_NUM_THREADS=1", most_threads(slow, env={"OMP_NUM_THREADS": "1"}) == 1)
    check("few lines", most_threads("sort less") == 1)
    # A stack of 64 GiB does not fit into 4 GiB of addresses: no thread can start.
    none = [(resource.RLIMIT_STACK, 64 << 30), (resource.RLIMIT_AS, 4 << 30)]
    if resource.getrlimit(resource.RLIMIT_STACK)[1] == resource.RLIM_INFINITY:
        check("threads refused", run("sort -s -k1,1n big", limits=none) == one["-s -k1,1n"])
    # With less and less memory the result is right, or it is an error with a
    # message. A large shell does not even start with the least: then it ends as
    # it does for ":", and the limits below, from its own size up, are for sort.
    for mib in (400, 200, 100, 50, 30, 20):
        less = [(resource.RLIMIT_AS, mib << 20)]
        alone, got = run(":", limits=less), run("sort -s -k1,1n big", limits=less)
        if alone[0]:
            check(f"{mib} MiB of addresses, too few for the shell", got[0] == alone[0] and not got[1], str((alone[0], got[0], len(got[1]))))
        else:
            check(f"{mib} MiB of addresses", got == one["-s -k1,1n"] or got[0] > 0 and got[2] and not got[1], str((got[0], len(got[1]), got[2][:80])))
    # With little more memory than the shell itself needs to start, the result is
    # right, or it is an error with a message.
    def starts(mib):
        return run(":", limits=[(resource.RLIMIT_AS, mib << 20)])[0] == 0
    low, high = 1, 1024
    while low < high:
        middle = (low + high) // 2
        low, high = (low, middle) if starts(middle) else (middle + 1, high)
    ends = []
    for more in (1, 2, 4, 8, 12, 16, 24, 32, 64, 400):
        got = run("sort -s -k1,1n big", limits=[(resource.RLIMIT_AS, (low + more) << 20)])
        ends.append(got[0])
        check(f"{more} MiB more than the {low} MiB of the shell", got == one["-s -k1,1n"] or got[0] > 0 and got[2] and not got[1], str((got[0], len(got[1]), got[2][:80])))
    check("too little memory in one of them, enough in another", ends[0] > 0 and ends[-1] == 0, str(ends))

    # Many at once: in one shell, in pipes and in subshells.
    script = "for i in 1 2 3 4 5 6; do sort -s -k1,1n big > o$i & done; wait; (sort -r big | sort -s -k1,1n | sort) > p"
    check("many at once", run(script)[0] == 0)
    for i in range(1, 7):
        check(f"number {i}", open(f"o{i}", "rb").read() == one["-s -k1,1n"][1])
    check("pipes of sorts", open("p", "rb").read() == one[""][1])

    # Failures: a file that may not grow, and signals.
    got = run("sort big > part; echo $?", limits=[(resource.RLIMIT_FSIZE, big // 2)], env={"TRAP": ""})
    check("no room for the output", b"\n" in got[1] and got[1] != b"0\n" or got[0] != 0, str(got))
    got = run('n=0; trap "n=1" USR1; (for ((i = 0; i < 300; i++)); do kill -USR1 $$; done) & sort -s -k1,1n big big big > s; wait; echo $? $n')
    check("signals that are trapped", got[1] == b"0 1\n" and not got[2], str(got))
    check("and the result", open("s", "rb").read() == run("sort --parallel=1 -s -k1,1n big big big")[1])
    with open("huge", "wb") as f:
        for _ in range(12):
            f.writelines(lines)
    for number in (signal.SIGTERM, signal.SIGINT):
        with open("kept", "wb") as f:
            f.write(b"kept\n")
        p = start("sort -k2 -k1 huge -o kept; echo after", stdout=subprocess.PIPE)
        for _ in range(4000):
            if p.poll() is not None or len(os.listdir(f"/proc/{p.pid}/task")) > 1 or limit == 1 and time.sleep(.2) is None:
                break
            time.sleep(.0005)
        running = p.poll() is None
        os.kill(p.pid, number)
        begin = time.monotonic()
        out, _ = p.communicate(timeout=60)
        check(f"{number.name} in the middle", running and p.returncode == -number and out == b"", str((running, p.returncode, out)))
        check(f"{number.name} at once", time.monotonic() - begin < 5)
        check(f"{number.name} leaves the output file", open("kept", "rb").read() == b"kept\n")
    os.chdir("/")

print(f"sort-threads: {checks} checks, {failed} failed")
sys.exit(failed != 0)
