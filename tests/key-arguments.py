#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Keys must not reach the arguments of another program, where every user can read them.

The shell is a copy that loses its permission to run once it has started, and PATH is
empty. A command that still works has therefore started no program at all."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()
rfc_key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def run_sealed(root, script):
    """What SCRIPT prints in a shell that can no longer start a program."""
    shell = root / "shell"
    shutil.copy(binary, shell)
    shell.chmod(0o700)
    process = subprocess.Popen([shell, "--noprofile", "--norc"], cwd=root, text=True,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env={"PATH": "", "LC_ALL": "C"})
    # The first line shows that the shell runs; only then can the file be sealed.
    process.stdin.write("echo ready\n")
    process.stdin.flush()
    if process.stdout.readline() != "ready\n":
        raise AssertionError(("the shell did not start", process.communicate(timeout=10)))
    shell.chmod(0)
    out, err = process.communicate("/proc/self/exe -c : 2>/dev/null; echo sealed $?\n" + script, timeout=30)
    first, _, rest = out.partition("\n")
    if first != "sealed 126":
        raise AssertionError(("a program could still be started", first))
    return process.returncode, rest, err


with tempfile.TemporaryDirectory(prefix="key-arguments-") as name:
    root = Path(name)
    actual = run_sealed(root, f"totp generate -k {rfc_key} -t 59 -d 8\n"
                              f"totp verify -k {rfc_key} -c 94287082 -t 59 -d 8 && echo good\n")
    if actual != (0, "94287082\ngood\n", ""):
        raise AssertionError(("totp", actual))

print("keys stay out of the arguments of other programs")
