#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""gzip, bzip2, xz, zstd and patch ended by a signal while they write.

The unfinished output has to be gone and the input as it was. A signal that is
ignored, or for which the shell has a trap, must not end the work.
Usage: compress-interrupt.py BASH"""
import os
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

BASH = os.path.abspath(sys.argv[1])
SIZE = 6_000_000
COMMANDS = {"gzip": "gzip -9 data", "bzip2": "bzip2 data", "xz": "xz -T1 data",
            "zstd": "zstd -q -19 --rm data",
            "patch": "patch -s data < <(printf '%s\\n' '--- data' '+++ data' '@@ -1 +1 @@' -0 +new)"}
BEFORE = {"end": "", "ignored": "trap '' INT TERM HUP; ", "trap": "trap 'echo TRAPPED' INT TERM HUP; "}
DATA = dict.fromkeys(COMMANDS, os.urandom(SIZE))
DATA["patch"] = b"".join(b"%d\n" % i for i in range(3_000_000))


def once(folder, name, how, number):
    """One run: what is wrong, or None when it ended before the signal."""
    path = os.path.join(folder, "data")
    with open(path, "wb") as f:
        f.write(DATA[name])
    shell = subprocess.Popen([BASH, "--norc", "-c", f"{BEFORE[how]}{COMMANDS[name]}; echo DONE $?"],
                             cwd=folder, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, start_new_session=True)
    try:
        limit = time.monotonic() + 30
        while len(os.listdir(folder)) < 2 and shell.poll() is None and time.monotonic() < limit:
            time.sleep(0.001)
        time.sleep(0.02)
        if shell.poll() is None:
            shell.send_signal(number)
        out = shell.communicate(timeout=60)[0].decode()
    finally:
        if shell.poll() is None:
            shell.kill()
            shell.wait()
    files = sorted(os.listdir(folder))
    if how != "end":
        if len(files) != 1 or (files == ["data"]) != (name == "patch") or not out.endswith("DONE 0\n"):
            return f"the work did not end well: {files} {out!r}"
        if ("TRAPPED" in out) != (how == "trap"):
            return f"trap: {out!r}"
        return ""
    if "DONE 0" in out:
        return None
    if files != ["data"]:
        return f"left behind: {files}"
    if open(path, "rb").read() != DATA[name]:
        return "the input changed"
    if shell.returncode != -number:
        return f"status {shell.returncode}, {out!r}"
    return ""


def case(arg):
    name, how, number = arg
    title = f"{name} {how} {signal.Signals(number).name}"
    for _ in range(5):
        with tempfile.TemporaryDirectory(prefix="bash-os-compress.") as folder:
            wrong = once(folder, name, how, number)
        if wrong is not None:
            return title, wrong
    return title, "always ended before the signal"


cases = [(n, "end", s) for n in COMMANDS for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)]
cases += [(n, h, signal.SIGTERM) for n in COMMANDS for h in ("ignored", "trap")]
failed = 0
with ThreadPoolExecutor(4) as pool:
    for title, wrong in pool.map(case, cases):
        print("  FAIL" if wrong else "  PASS", title, wrong)
        failed += bool(wrong)
print(f"compress-interrupt: {len(cases) - failed} passed, {failed} failed")
sys.exit(1 if failed else 0)
