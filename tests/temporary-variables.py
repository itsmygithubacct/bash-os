#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Variables set for one command (A=1 B=2 command) act as the same ones exported.

Usage: tests/temporary-variables.py [BINARY]
Each of these commands holds the value of one variable while it asks for the next."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()

CASES = [
    # name, variables, command, a text that the answer has to have
    ("git", "HOME=$PWD/../h XDG_CONFIG_HOME=$PWD/../x", "git check-attr -a f", "from-home: set"),
    ("wget", "HOME=$PWD/../h WGETRC=", "wget --spider", "bad_command_of_home"),
    ("make", "GNUMAKEFLAGS=-n MAKEFLAGS=-k", "make", "echo made"),
    ("iostat", "S_COLORS=always S_COLORS_SGR=N=35", "iostat -c 1 1", None),
]


def run(root, script):
    result = subprocess.run([binary, "--noprofile", "--norc", "-c", script], cwd=root / "repo", text=True,
                            capture_output=True, timeout=30, stdin=subprocess.DEVNULL,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "GIT_CONFIG_NOSYSTEM": "1"})
    return result.returncode, result.stdout, result.stderr


with tempfile.TemporaryDirectory(prefix="temporary-variables-") as name:
    root = Path(name)
    for folder in ("h", "x", "repo"):
        (root / folder).mkdir()
    (root / "h/attrs").write_text("* from-home\n")
    (root / "x/attrs").write_text("* from-xdg\n")
    (root / "h/.wgetrc").write_text("bad_command_of_home = 1\n")
    (root / "repo/f").write_text("a\n")
    (root / "repo/Makefile").write_text("all:\n\t@echo made\n")
    status, _, errors = run(root, "git init -q . && git config core.attributesfile '~/attrs'")
    if status:
        raise AssertionError(("git", errors))
    failed = 0
    for name, variables, command, part in CASES:
        exported = run(root, f"export {variables}; {command}")
        single = run(root, f"{variables} {command}")
        if name == "iostat":            # the numbers change; with colours or without does not
            exported, single = ((r[0], "\x1b[" in r[1], r[2]) for r in (exported, single))
            good = exported == single == (0, True, "")
        else:
            good = exported == single and part in single[1] + single[2]
        if not good:
            failed = 1
            print(f"{name}: exported {exported}, for one command {single}")
    # A value stays while others are asked for, and a new one is seen.
    status, out, errors = run(root, "for v in 1 2 3; do GNUMAKEFLAGS= MAKEFLAGS=-s X=$v make -e -f - "
                                    "<<< $'all:\\n\\techo $(X)'; done")
    if (status, out) != (0, "1\n2\n3\n"):
        failed = 1
        print("a new value is not seen:", status, repr(out), errors)
if failed:
    sys.exit(1)
print(f"{len(CASES) + 1} checks passed")
