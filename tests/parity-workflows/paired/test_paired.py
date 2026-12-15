#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Test paired.py with synthetic local adapters in temporary directories."""

import contextlib
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import paired  # noqa: E402


BASH = "/bin/bash --noprofile --norc"


def process_is_running(pid):
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return False
    return text.rpartition(")")[2].split()[0] != "Z"


class PairedTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="paired-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / "results"

    def script(self, text, name="case.sh"):
        path = self.root / name
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
        return path

    def adapter(self, body, name="adapter"):
        """Make an adapter whose body sees the status of the script as $rc."""
        path = self.root / name
        path.write_text(f"#!/bin/bash\n{BASH}\nrc=$?\n{body}\nexit \"$rc\"\n")
        path.chmod(0o755)
        return shlex.quote(str(path))

    def run_paired(self, *scripts, reference=BASH, candidate=BASH, options=()):
        before = set(self.output.glob("run-*"))
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            status = paired.main(["--reference", reference, "--candidate", candidate,
                                  "--output", str(self.output), *options,
                                  *map(str, scripts)])
        created = set(self.output.glob("run-*")) - before
        self.assertEqual(len(created), 1)
        result = created.pop()
        summary = json.loads((result / "summary.json").read_text())
        self.assertEqual(summary["success"], status == 0)
        return status, result, summary, stdout.getvalue()

    def status(self, directory):
        return json.loads((directory / "status.json").read_text())

    def test_workflow_rejects_matching_skips(self):
        status, _, summary, _ = self.run_paired(self.script("exit 77"), options=["--require-success"])
        self.assertEqual(status, 1)
        self.assertEqual(summary["scripts"][0]["flags"], ["nonzero-status"])

    def test_match_preserves_raw_bytes_and_status(self):
        data = b"printf 'a\\0b\\377'; printf 'err\\r\\n' >&2; exit 7"
        status, result, summary, text = self.run_paired(self.script(data))
        self.assertEqual(status, 0, text)
        self.assertEqual(summary["scripts"][0]["flags"], [])
        case = result / "001-case.sh"
        self.assertEqual((case / "script.sh").read_bytes(), data)
        for name in ("reference-1", "reference-2", "candidate-1"):
            self.assertEqual((case / name / "stdout").read_bytes(), b"a\0b\xff")
            self.assertEqual((case / name / "stderr").read_bytes(), b"err\r\n")
            self.assertEqual(self.status(case / name)["returncode"], 7)
            self.assertEqual(self.status(case / name)["completion"], "exited")

    def test_each_field_mismatch_is_reported(self):
        script = self.script("echo same\n")
        for field, body in (("stdout", "printf ' '"), ("stderr", "printf x >&2"),
                            ("returncode", "rc=4")):
            with self.subTest(field=field):
                status, _, summary, text = self.run_paired(
                    script, candidate=self.adapter(body, field))
                self.assertEqual(status, 1)
                report = summary["scripts"][0]
                self.assertEqual(report["flags"], ["mismatch"])
                self.assertEqual([item["fields"] for item in report["details"]["mismatch"]],
                                 [[field], [field]])
                self.assertIn("FAIL", text)

    def test_mismatch_does_not_stop_later_scripts(self):
        candidate = self.adapter("[[ -e differ ]] && echo extra")
        status, _, summary, _ = self.run_paired(
            self.script("touch differ", "a.sh"), self.script("echo ok", "b.sh"),
            candidate=candidate)
        self.assertEqual(status, 1)
        self.assertEqual([item["flags"] for item in summary["scripts"]], [["mismatch"], []])

    def flaky(self):
        counter = shlex.quote(str(self.root / "counter"))
        return self.adapter(f"printf x >>{counter}; wc -c <{counter}", "flaky")

    def test_reference_instability(self):
        status, _, summary, _ = self.run_paired(self.script("echo x"), reference=self.flaky())
        self.assertEqual(status, 1)
        report = summary["scripts"][0]
        self.assertEqual(report["flags"], ["reference-unstable", "mismatch"])
        self.assertEqual(report["details"]["reference-unstable"],
                         [{"left": "reference-1", "right": "reference-2",
                           "fields": ["stdout"]}])

    def test_candidate_repeat_reports_instability(self):
        status, result, summary, _ = self.run_paired(
            self.script("echo x"), candidate=self.flaky(), options=("--candidate-repeat", "3"))
        self.assertEqual(status, 1)
        report = summary["scripts"][0]
        self.assertEqual(report["flags"], ["candidate-unstable", "mismatch"])
        self.assertEqual(len(report["details"]["candidate-unstable"]), 3)
        self.assertEqual(len(report["details"]["mismatch"]), 6)
        self.assertTrue((result / "001-case.sh/candidate-3/stdout").is_file())

    def run_once(self, text, timeout):
        work = self.root / "work"
        work.mkdir()
        return paired.run_adapter(shlex.split(BASH), text.encode(), work, timeout)

    def test_equal_timeouts_fail_and_keep_partial_output(self):
        with mock.patch.object(paired, "GRACE", 0.3):
            status, result, summary, _ = self.run_paired(
                self.script("trap '' TERM\nprintf partial\nsleep 60\n"),
                options=("--timeout", "1.5"))
        self.assertEqual(status, 1)
        self.assertIn("incomplete", summary["scripts"][0]["flags"])
        self.assertEqual(len(summary["scripts"][0]["details"]["incomplete"]), 3)
        for name in ("reference-1", "reference-2", "candidate-1"):
            directory = result / "001-case.sh" / name
            self.assertEqual((directory / "stdout").read_bytes(), b"partial")
            self.assertEqual(self.status(directory)["completion"], "timeout")

    def test_timeout_kills_descendants(self):
        with mock.patch.object(paired, "GRACE", 0.3):
            run = self.run_once("trap '' TERM\nsleep 60 &\necho $!\nwait\n", 1.5)
        self.assertEqual(run.completion, "timeout")
        pid = int(run.stdout)
        deadline = time.monotonic() + 5
        while process_is_running(pid) and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(process_is_running(pid))

    def test_background_job_holding_output_is_a_timeout(self):
        run = self.run_once("echo done\nsleep 60 &\nexit 0\n", 1.5)
        self.assertEqual((run.completion, run.returncode, run.stdout), ("timeout", 0, b"done\n"))

    def test_signal_status(self):
        run = self.run_once("kill -KILL $$\n", 10)
        self.assertEqual((run.completion, run.returncode), ("signaled", -9))

    def test_unread_script_is_not_an_error(self):
        run = self.run_once("exit 3\n" + "# padding\n" * 200_000, 10)
        self.assertEqual((run.completion, run.returncode), ("exited", 3))

    def test_missing_adapter_is_incomplete(self):
        missing = shlex.quote(str(self.root / "missing"))
        status, _, summary, _ = self.run_paired(
            self.script("echo x"), reference=missing, candidate=missing)
        self.assertEqual(status, 1)
        report = summary["scripts"][0]
        self.assertEqual(report["flags"], ["incomplete"])
        self.assertTrue(all(item["completion"] == "spawn-error"
                            for item in report["details"]["incomplete"]))
        self.assertEqual(summary["metadata_complete"], {"reference": False, "candidate": False})

    def test_script_is_sent_verbatim_and_incomplete_metadata_fails(self):
        data = b"# no trailing newline, NUL \0 or CR \r"
        status, result, summary, _ = self.run_paired(
            self.script(data), reference="/bin/cat", candidate="/bin/cat")
        self.assertEqual((result / "001-case.sh/candidate-1/stdout").read_bytes(), data)
        self.assertEqual(summary["scripts"][0]["flags"], [])
        self.assertEqual(summary["metadata_complete"], {"reference": False, "candidate": False})
        self.assertEqual(status, 1)

    def test_metadata_is_captured_separately(self):
        status, result, summary, text = self.run_paired(
            self.script("echo x"), candidate=f"/usr/bin/env TZ=UTC-3 {BASH}",
            options=("--tool", "no-such-tool-for-paired"))
        self.assertEqual(status, 0, text)
        values = {}
        for side in ("reference", "candidate"):
            parsed = json.loads((result / "metadata" / side / "parsed.json").read_text())
            self.assertTrue(parsed["complete"])
            values[side] = parsed["values"]
            for key in ("os.kernel", "shell.version", "shell.sha256", "locale.settings",
                        "completion.progcomp", "tool.sed.version"):
                self.assertTrue(values[side].get(key), key)
            self.assertEqual(values[side]["env.LC_ALL"], "C")
            self.assertEqual(values[side]["tty.stdin"], "no")
            self.assertEqual(values[side]["tool.no-such-tool-for-paired.kind"], "missing")
        self.assertEqual(values["reference"]["env.TZ"], "UTC")
        self.assertEqual(values["candidate"]["env.TZ"], "UTC-3")
        self.assertIn("env.TZ", summary["metadata_differences"])
        self.assertIn("env.TZ", text)

    def test_runs_have_clean_directory_and_environment(self):
        hook = self.script("echo hook\n", "hook.sh")
        script = self.script(
            "shopt -s nullglob dotglob; files=(*); echo ${#files[@]}\n"
            "touch left; mkdir locked; chmod 0 locked\n"
            "pwd\n"
            "echo \"$LC_ALL $TZ ${BASH_ENV-unset}\"; umask\n"
            "[[ $PWD == \"$TMPDIR\" ]] && echo same\n"
            "type helper 2>/dev/null\n")
        with mock.patch.dict(os.environ, {"BASH_ENV": str(hook), "LC_ALL": "POSIX",
                                          "BASH_FUNC_helper%%": "() { :; }"}):
            status, result, _, text = self.run_paired(script)
        self.assertEqual(status, 0, text)
        lines = (result / "001-case.sh/candidate-1/stdout").read_text().splitlines()
        self.assertEqual(lines[0], "0")
        self.assertEqual(lines[2:], ["C UTC unset", "0022", "same"])
        self.assertFalse(Path(lines[1]).exists(), "temporary directory was not removed")

    def test_result_directories_are_unique(self):
        script = self.script("echo x")
        _, first, _, _ = self.run_paired(script, script)
        _, second, _, _ = self.run_paired(script)
        self.assertNotEqual(first, second)
        self.assertTrue((first / "001-case.sh").is_dir())
        self.assertTrue((first / "002-case.sh").is_dir())

    def test_usage_errors_run_nothing(self):
        script = str(self.script("echo x"))
        output = ["--output", str(self.output)]
        for arguments in (output, [script], [*output, "--timeout", "0", script],
                          [*output, "--timeout", "nan", script],
                          [*output, "--candidate-repeat", "0", script],
                          [*output, "--candidate", "bash '", script],
                          [*output, "--candidate", "", script],
                          [*output, "--tool", "a;b", script]):
            with self.subTest(arguments=arguments), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as raised:
                paired.main(arguments)
            self.assertEqual(raised.exception.code, 2)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(paired.main([*output, str(self.root / "absent.sh")]), 2)
        self.assertFalse(self.output.exists())

    def test_command_line_and_relative_adapter(self):
        self.adapter(":", "local-adapter")
        self.script("echo x")
        result = subprocess.run(
            [sys.executable, str(Path(paired.__file__).resolve()), "--reference", "bash",
             "--candidate", "./local-adapter", "--output", "results", "case.sh"],
            cwd=self.root, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("MATCH case.sh", result.stdout)


if __name__ == "__main__":
    unittest.main()
