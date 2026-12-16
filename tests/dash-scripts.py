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
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(HERE, "dash-scripts.cases")
EXPECTED = os.path.join(HERE, "dash-scripts.json")


def load_cases():
    """Return (name, script) pairs. A name may start with c: to pass the script
    to sh -c, or s: to pass it on standard input, instead of as a file."""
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
