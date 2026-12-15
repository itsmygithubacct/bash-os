#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run the less workflows, and check that the replay driver itself can fail.

PARITY_SHELL selects the shell (default /bin/bash) and PARITY_LESS is auto,
builtin or external (default auto). A missing prerequisite is an error, not a skip.

Usage: [PARITY_SHELL=PATH] [PARITY_LESS=KIND] python3 test_replay.py [-v]
"""
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import less_cases  # noqa: E402
import replay  # noqa: E402

SHELL = os.environ.get("PARITY_SHELL", "/bin/bash")
LESS = os.environ.get("PARITY_LESS", "auto")


class Workflows(unittest.TestCase):
    def test_less_workflows(self):
        shell, less, prelude = replay.resolve(SHELL, LESS)
        for case in less_cases.cases(less):
            with self.subTest(case=case["id"], less=less):
                result = replay.run_case(shell, case, prelude)
                self.assertIsNone(result["error"], "\n".join(
                    [str(result["error"])] + [row for row in result["screen"] if row]))


class Definitions(unittest.TestCase):
    def test_cases_are_valid_and_unique(self):
        for less in ("builtin", "external"):
            cases = less_cases.cases(less)
            self.assertEqual(len({case["id"] for case in cases}), len(cases))
            for case in cases:
                with self.subTest(case=case["id"], less=less):
                    replay.check_case(case)

    def test_timed_steps_are_refused(self):
        for step in ({"settle_ms": 100}, {"quiet_ms": 100}):
            with self.subTest(step=step), self.assertRaises(ValueError):
                replay.check_case({"steps": [step]})


class Driver(unittest.TestCase):
    """Broken fixtures must be reported, within the time limit."""

    def run_script(self, script, steps=(), timeout=5):
        shell, _, _ = replay.resolve(SHELL, LESS)
        return replay.run_case(shell, {"id": "driver", "script": script, "steps": list(steps)},
                               timeout=timeout)

    def test_absent_text_times_out(self):
        started = time.monotonic()
        result = self.run_script("printf 'here\\n'; read -r _",
                                 [{"screen": {"contains": ["^here$"]}},
                                  {"screen": {"contains": ["^absent$"]}}], timeout=1)
        self.assertIn("step 1 screen", result["error"])
        self.assertIn("absent", result["error"])
        self.assertIn("here", result["screen"])
        self.assertLess(time.monotonic() - started, 5)

    def test_early_exit_is_reported(self):
        result = self.run_script(":", [{"screen": {"contains": ["^absent$"]}}])
        self.assertIn("process exited before step 0 screen", result["error"])

    def test_shell_that_stays_is_reported(self):
        result = self.run_script("read -r _", timeout=1)
        self.assertIn("the shell's exit", result["error"])

    def test_wrong_status_is_reported(self):
        self.assertEqual(self.run_script("exit 3")["error"], "shell status 3, expected 0")

    def test_changed_modes_are_reported(self):
        result = self.run_script("stty -echo")
        self.assertIn("terminal modes not restored: ECHO", result["error"])

    def test_resize_reaches_the_shell(self):
        result = self.run_script(
            "trap 'printf \"size=%s\\n\" \"$(stty size)\"' WINCH; printf 'start\\n'; read -r _; :",
            [{"screen": {"contains": ["^start$"]}}, {"resize": [9, 33]}, {"send": "\r"},
             {"screen": {"contains": ["size=9 33$"]}}])
        self.assertIsNone(result["error"])


class CommandLine(unittest.TestCase):
    def replay(self, *args):
        return subprocess.run([sys.executable, replay.__file__, *args], capture_output=True,
                              text=True, timeout=60)

    def test_missing_shell_is_a_setup_error(self):
        result = self.replay("./no-such-shell")
        self.assertEqual(result.returncode, 2)
        self.assertIn("not an executable file", result.stderr)

    def test_unknown_case_is_a_usage_error(self):
        result = self.replay("--less", LESS, "--case", "no-such-case", SHELL)
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown case: no-such-case", result.stderr)

    def test_single_case(self):
        result = self.replay("--less", LESS, "--case", "navigation-quit", SHELL)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 passed, 0 failed", result.stdout)


if __name__ == "__main__":
    unittest.main()
