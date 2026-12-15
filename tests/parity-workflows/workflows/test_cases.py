#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Smoke tests for the workflow corpus.

WORKFLOW_BASH selects the shell under test (default: bash from PATH).
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
CASES = sorted((HERE / "cases").glob("*.sh"))
BASH = shutil.which(os.environ.get("WORKFLOW_BASH", "bash"))
PRELUDE = re.compile(r"^# --- prelude .*?^# --- end prelude ---$", re.M | re.S)
NEED = re.compile(r"^  need ((?:[^\n]*\\\n)*[^\n]*)$", re.M)
STEP = re.compile(r"ok [a-z0-9-]+\Z")
MISSING = 77


def needs(text):
    return NEED.search(text)[1].replace("\\\n", " ").split()


def before_finish(text, line):
    """Insert a command immediately before the case reports its result."""
    changed, count = re.subn(r"^(  finish [a-z-]+)$", rf"  {line}\n\1", text, flags=re.M)
    assert count == 1
    return changed


class CorpusTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(BASH, "shell under test not found")
        holder = tempfile.TemporaryDirectory(prefix="workflow-test-")
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name).resolve()

    def run_case(self, text, name, shell=BASH, **extra):
        """Run from stdin in a fresh directory; return the process and leftovers."""
        root = self.root / name
        scratch = root / "scratch area"
        cwd = root / "cwd"
        scratch.mkdir(parents=True)
        cwd.mkdir()
        env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(root),
               "TMPDIR": str(scratch), **extra}
        proc = subprocess.run([os.path.abspath(shell), "-s"], input=text, text=True,
                              capture_output=True, cwd=cwd, env=env, timeout=120)
        return proc, [*scratch.iterdir(), *cwd.iterdir()]

    def require(self, proc):
        if proc.returncode == MISSING:
            self.skipTest(proc.stderr.strip())

    def test_structure(self):
        self.assertTrue(CASES)
        packages = json.loads((HERE / "packages.json").read_text())
        listed = [tool for tools in packages.values() for tool in tools]
        self.assertEqual(len(listed), len(set(listed)), "a tool has two packages")
        preludes, used = set(), set()
        for path in CASES:
            with self.subTest(case=path.stem):
                text = path.read_text()
                preludes.add(PRELUDE.search(text)[0])
                used.update(needs(text))
                self.assertIn(f"\n  finish {path.stem}\n", text)
                proc = subprocess.run([BASH, "-n"], input=text, text=True, capture_output=True)
                self.assertEqual((proc.returncode, proc.stderr), (0, ""))
        self.assertEqual(len(preludes), 1, "preludes have diverged")
        self.assertEqual(used, set(listed), "packages.json disagrees with need lines")

    def test_passes_and_ignores_ambient_state(self):
        for path in CASES:
            with self.subTest(case=path.stem):
                text = path.read_text()
                # Only declared tools are reachable in the second run.
                tools = self.root / path.stem / "tools"
                tools.mkdir(parents=True)
                for tool in needs(text):
                    if found := shutil.which(tool):
                        (tools / tool).symlink_to(os.path.abspath(found))
                runs = [
                    self.run_case(text, f"{path.stem}/first"),
                    self.run_case(text, f"{path.stem}/second", PATH=str(tools),
                                  TZ="Asia/Tokyo", LC_ALL="C.UTF-8", CDPATH="/",
                                  GIT_DIR="/nonexistent", MAKEFLAGS="-n",
                                  TAR_OPTIONS="--verbose"),
                ]
                self.require(runs[0][0])
                for proc, leftovers in runs:
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertEqual(proc.stderr, "")
                    self.assertEqual(leftovers, [])
                    self.assertNotIn(str(self.root), proc.stdout)
                    lines = proc.stdout.splitlines()
                    steps = [line for line in lines if line.startswith("ok ")]
                    self.assertTrue(all(STEP.match(line) for line in steps))
                    self.assertEqual(len(steps), len(set(steps)), "duplicate step name")
                    self.assertEqual(lines[-1], f"result {path.stem} steps={len(steps)} failed=0")
                self.assertEqual(runs[0][0].stdout, runs[1][0].stdout)

    def test_failed_assertion_is_reported(self):
        for path in CASES:
            with self.subTest(case=path.stem):
                text = before_finish(path.read_text(), "check sabotage wanted found")
                proc, leftovers = self.run_case(text, path.stem)
                self.require(proc)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn("\nnot ok sabotage expected=wanted actual=found\n", proc.stdout)
                self.assertTrue(proc.stdout.endswith(" failed=1\n"))
                self.assertEqual(leftovers, [])

    def test_termination_cleans_up(self):
        for path in CASES:
            with self.subTest(case=path.stem):
                text = before_finish(path.read_text(), "kill -TERM $$")
                proc, leftovers = self.run_case(text, path.stem)
                self.require(proc)
                self.assertEqual(proc.returncode, 143, proc.stdout + proc.stderr)
                self.assertNotIn("\nresult ", proc.stdout)
                self.assertEqual(leftovers, [])

    def test_missing_dependency_is_not_a_pass(self):
        # The system shell has no tool builtins that could satisfy a need line.
        for path in CASES:
            with self.subTest(case=path.stem):
                proc, leftovers = self.run_case(path.read_text(), path.stem,
                                                shell="/bin/bash", PATH="/nonexistent")
                self.assertEqual((proc.returncode, proc.stdout), (MISSING, ""))
                self.assertIn("missing dependency: ", proc.stderr)
                self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
