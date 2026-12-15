#!/usr/bin/env python3
"""Tests for the timing harness.

Set TIMING_BASH to require full parity from a particular Bash. Without it, the
system Bash is used and its coprocess result may be either match or diverge.
"""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import runner  # noqa: E402

REQUIRED = os.environ.get("TIMING_BASH")
BASH = shutil.which(REQUIRED or "bash")
if REQUIRED and not BASH:
    sys.exit(f"TIMING_BASH is not executable: {REQUIRED}")
if BASH:
    BASH = os.path.abspath(BASH)


def log_for(events):
    rows = [("shell", "-", "fake"), *events, ("end", "-", "-")]
    return "".join(f"{n}\t1.{n:06}\t{event}\t{job}\t{status}\n"
                   for n, (event, job, status) in enumerate(rows, 1))


class FakeShell(unittest.TestCase):
    """Harness behavior, independent of any Bash's job semantics."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="bash-timing-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def shell(self, body):
        path = self.root / "shell"
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o700)
        return str(path)

    def replay(self, events):
        (self.root / "replay").write_text(log_for(events))
        return self.shell(f"cat '{self.root}/replay'\n")

    def diverging(self):
        return self.replay((*runner.EXPECTED["coproc-finished"][:-1],
                            ("wait-n", "coproc", 7)))

    def main(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = runner.main(list(args))
        return status, out.getvalue()

    def test_match(self):
        shell = self.replay(runner.EXPECTED["ordered-exits"])
        trial = runner.run_trial(shell, "ordered-exits")
        self.assertEqual((trial.verdict, trial.version), ("match", "fake"))

    def test_divergence_names_the_job(self):
        trial = runner.run_trial(self.diverging(), "coproc-finished")
        self.assertEqual(trial.verdict, "diverge")
        self.assertEqual(trial.sequence[-1], ("wait-n", "coproc", 7))

    def test_record_changes_only_the_exit_status(self):
        args = [self.diverging(), "--scenario", "coproc-finished",
                "--trials", "2", "--json"]
        status, output = self.main(*args)
        recorded_status, recorded = self.main(*args, "--record")
        self.assertEqual((status, recorded_status), (1, 0))
        for text in (output, recorded):
            result = json.loads(text)["results"][0]
            self.assertEqual(result["verdicts"], {"diverge": 2})
            self.assertTrue(result["stable"])

    def test_record_does_not_hide_errors(self):
        status, output = self.main(self.shell("exit 5\n"), "--record",
                                   "--scenario", "wait-n-p", "--trials", "3")
        self.assertEqual(status, 3)
        self.assertIn("1 error", output)    # stopped after the first
        self.assertIn("shell status 5", output)

    def test_stderr_is_an_error(self):
        (self.root / "replay").write_text(
            log_for(runner.EXPECTED["wait-n-p"]))
        shell = self.shell(f"cat '{self.root}/replay'\necho broken >&2\n")
        trial = runner.run_trial(shell, "wait-n-p")
        self.assertEqual((trial.verdict, trial.detail), ("error", "broken"))

    def test_timeout_kills_descendants(self):
        # The sleeps are only long-lived processes; nothing waits for them.
        pids = self.root / "pids"
        shell = self.shell(f"trap '' TERM\nsleep 120 &\n"
                           f"echo \"$$ $!\" >'{pids}'\nsleep 120\n")
        began = time.monotonic()
        trial = runner.run_trial(shell, "wait-n-p", timeout=1, cleanup=5)
        self.assertLess(time.monotonic() - began, 30)
        self.assertEqual(trial.verdict, "timeout")
        leader, _child = map(int, pids.read_text().split())
        self.assertEqual(runner.live_members(leader), [])

    def test_background_child_is_killed_after_normal_exit(self):
        pids = self.root / "pids"
        shell = self.shell(f"sleep 120 &\necho $$ >'{pids}'\nexit 0\n")
        trial = runner.run_trial(shell, "wait-n-p", cleanup=5)
        self.assertEqual(trial.verdict, "error")    # it wrote no log
        self.assertEqual(runner.live_members(int(pids.read_text())), [])

    def test_unstable_results_are_visible(self):
        good = runner.Trial("match", [])
        bad = runner.Trial("diverge", [
            {"us": 1, "event": "wait-n", "job": "coproc", "status": 7}])
        result = runner.summarize("coproc-racing", [good, bad, good])
        self.assertFalse(result["stable"])
        self.assertEqual(result["verdicts"], {"match": 2, "diverge": 1})
        self.assertIn("UNSTABLE", runner.render("fake", [result]))

    def test_malformed_logs(self):
        good = log_for([("wait-n", "beta", 12)])
        self.assertTrue(runner.parse_log(good)[2])
        for bad in ("", "junk\n", good.replace("2\t", "9\t", 1),
                    good + "4\t1.0\textra\t-\t-\n",
                    "".join(good.splitlines(True)[:-1])):
            with self.subTest(bad=bad):
                self.assertFalse(runner.parse_log(bad)[2])

    def test_load_workers_stop(self):
        with runner.cpu_load(2) as workers:
            self.assertEqual([w.poll() for w in workers], [None, None])
        self.assertTrue(all(w.returncode is not None for w in workers))

    def test_invalid_arguments(self):
        shell = self.shell("exit 0\n")
        for args in (["/nonexistent/bash"], [shell, "--trials", "0"],
                     [shell, "--load", "5"], [shell, "--timeout", "nan"],
                     [shell, "--scenario", "unknown"]):
            with (self.subTest(args=args), self.assertRaises(SystemExit) as end,
                  contextlib.redirect_stderr(io.StringIO())):
                runner.parse_args(args)
            self.assertEqual(end.exception.code, 2)


@unittest.skipUnless(BASH, "no Bash found")
class LiveBash(unittest.TestCase):
    def check(self, scenario, allowed=("match",)):
        for invocation in ("command", "file"):
            for number in range(3):
                with self.subTest(invocation=invocation, trial=number):
                    trial = runner.run_trial(BASH, scenario,
                                             invocation=invocation)
                    self.assertIn(trial.verdict, allowed,
                                  (trial.sequence, trial.detail))

    def test_common_scenarios(self):
        for scenario in runner.EXPECTED:
            if not scenario.startswith("coproc-"):
                with self.subTest(scenario=scenario):
                    self.check(scenario)

    def test_coproc_scenarios(self):
        allowed = ("match",) if REQUIRED else ("match", "diverge")
        for scenario in ("coproc-finished", "coproc-racing"):
            with self.subTest(scenario=scenario):
                self.check(scenario, allowed)

    def test_under_load(self):
        with runner.cpu_load(2):
            self.check("ordered-exits")


if __name__ == "__main__":
    unittest.main()
