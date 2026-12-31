#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Scripts run by Bash-OS as sh behave as they do with Debian's dash.

tests/dash-scripts.cases holds the scripts. tests/dash-scripts.json holds the
output, the error output and the exit status dash 0.5.12-12 (Debian 13) gave.

    python3 tests/dash-scripts.py out/bash [PATTERN]
    python3 tests/dash-scripts.py --record /usr/bin/dash
"""
import concurrent.futures
import json
import os
import pty
import re
import resource
import select
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(HERE, "dash-scripts.cases")
EXPECTED = os.path.join(HERE, "dash-scripts.json")


def load_cases():
    """Return (name, script) pairs. A name may start with c: to pass the script
    to sh -c, or s: to pass it on standard input, instead of as a file. With t:
    the script runs on a terminal. With i: its lines are typed at an interactive
    sh; ^C, ^D and ^Z on a line of their own are those keys."""
    cases = []
    with open(CASES, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#### "):
                cases.append([line[5:].strip(), ""])
            elif cases:
                cases[-1][1] += line
    names = [name for name, _ in cases]
    assert len(names) == len(set(names)), "a case name is used twice"
    return cases


def run_terminal(shell, work, env, typed):
    """Run t.sh in WORK, or type TYPED, on a new terminal."""
    env = dict(env, PS1="$ ")
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(work)
        os.execve(shell, ["sh"] if typed else ["sh", "t.sh"], env)
    out = b""

    def read(seconds, done):
        """Read until DONE accepts the output; False at the end of it."""
        nonlocal out
        end = time.monotonic() + seconds
        while not done() and time.monotonic() < end:
            if select.select([fd], [], [], 0.05)[0]:
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    data = b""
                if not data:
                    return False
                out += data
        return True

    def prompted():
        """Is there a prompt since the last line? The terminal may echo a key behind it."""
        return re.search(rb"\$ (\^[CDZ])?$", out[start:])

    alive, start = True, 0
    for line in (typed or "").splitlines():
        key = {"^C": b"\x03", "^D": b"\x04", "^Z": b"\x1a"}.get(line)
        if key:
            alive = alive and read(0.5, lambda: False)
        else:
            alive = alive and read(10, prompted)
        if not alive:
            break
        start = len(out)
        os.write(fd, key or line.encode() + b"\n")
        # Wait for the echo, so that the next prompt is a new one.
        alive = read(2, lambda: len(out) >= start + (1 if key else len(line) + 2))
    if alive:
        alive = read(20, lambda: False)
    if alive:
        os.kill(pid, 9)
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    os.close(fd)
    out = re.sub(rb"\x1b\[\?2004[hl]\r?", b"", out)
    # The terminal may echo a key after the output it led to, and may lose the
    # echo of the last line when sh leaves.
    out = re.sub(rb"\^[CDZ]", b"", out)
    out = re.sub(rb"(?<=\n)\$ (exit( \d+)?\r\n)?$", b"", out)
    return "timeout" if alive else status, out.decode(errors="backslashreplace").replace("\r\n", "\n")


def no_core(text):
    """The words of a shell for a process that has left no core dump, padded as jobs does it."""
    return re.sub(r"Segmentation fault \(core dumped\)( (?=sh ))?",
                  lambda m: "Segmentation fault" + " " * 9 * bool(m[1]), text)


def run(shell, name, script):
    with tempfile.TemporaryDirectory() as top:
        top = os.path.realpath(top)
        bindir, work = top + "/bin", top + "/work"
        os.mkdir(bindir)
        os.mkdir(work)
        os.symlink(shell, bindir + "/sh")
        with open(work + "/t.sh", "w", encoding="utf-8") as f:
            f.write(script)
        args, stdin = ["sh", "t.sh"], b""
        if name.startswith("c:"):
            args = ["sh", "-c", script.rstrip("\n")]
        elif name.startswith("s:"):
            args, stdin = ["sh"], script.encode()
        env = {"PATH": bindir + ":/usr/bin:/bin", "HOME": work, "LANG": "C.UTF-8", "TERM": "dumb"}
        if name == "vars3":                       # it prints the zone date sees
            env["TZ"] = "UTC"
        if name[:2] in ("t:", "i:"):
            status, out = run_terminal(bindir + "/sh", work, env, script if name[0] == "i" else None)
            out = out.replace(work, "WORK").replace(bindir, "BIN")
            # In jobs -l the width of the process ID changes the spaces.
            out = re.sub(r"\b[0-9]{4,} +(\S+) {2,}", r"PID \1  ", out)
            out = re.sub(r"\b[0-9]{4,} {2,}", "PID  ", out)
            return [status, re.sub(r"\b[0-9]{4,}\b", "PID", out), ""]
        try:
            p = subprocess.run(args, executable=bindir + "/sh", cwd=work, env=env, input=stdin,
                               capture_output=True, timeout=30, start_new_session=True)
        except subprocess.TimeoutExpired:
            return ["timeout", "", ""]

    def text(data):
        data = data.decode(errors="backslashreplace")
        data = data.replace(work, "WORK").replace(bindir, "BIN")
        return re.sub("PPID='[0-9]+'", "PPID='1'", data)

    return [p.returncode, text(p.stdout), text(p.stderr)]


def main():
    # The record was made without core dumps; with them the shells say so. With 0 a program
    # named in core_pattern still gets one, with 1 nobody does; where the hard limit is 0,
    # as under sudo, that cannot be set: see no_core().
    hard = resource.getrlimit(resource.RLIMIT_CORE)[1]
    resource.setrlimit(resource.RLIMIT_CORE, (1 if hard else 0, hard))
    record = sys.argv[1] == "--record"
    shell = os.path.realpath(sys.argv[2] if record else sys.argv[1])
    pattern = "" if record else "".join(sys.argv[2:3])
    cases = [c for c in load_cases() if re.search(pattern, c[0])]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda c: run(shell, *c), cases))
    if record:
        with open(EXPECTED, "w", encoding="utf-8") as f:
            json.dump({c[0]: r for c, r in zip(cases, results)}, f, indent=0, ensure_ascii=False)
            f.write("\n")
        return 0
    with open(EXPECTED, encoding="utf-8") as f:
        expected = json.load(f)
    failed = 0
    for (name, script), got in zip(cases, results):
        got = [got[0], no_core(got[1]), no_core(got[2])]
        if got == expected[name]:
            continue
        failed += 1
        print(f"FAIL {name}\n{script.rstrip()}")
        for label, want, have in zip(("status", "stdout", "stderr"), expected[name], got):
            if want != have:
                print(f"  {label} dash: {want!r}\n  {label} ours: {have!r}")
    print(f"dash-scripts: {len(cases) - failed} of {len(cases)} pass")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
