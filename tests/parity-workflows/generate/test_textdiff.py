#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tests for textdiff.py. They need only /bin/bash and coreutils."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import textdiff as td  # noqa: E402

BASH = td.Shell("/bin/bash")


def simple(*stages, lines=("b", "a"), mode="file", locale="C", **kwargs):
    return td.Case(locale, mode, (td.Input("in1.txt", tuple(lines), **kwargs),), stages)


class Workspace(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="textdiff-test-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def fake(self, functions):
        """A Bash whose named tools are replaced by exported functions."""
        path = self.root / "fake-bash"
        path.write_text(f'#!/bin/bash\n{functions}\nexec /bin/bash "$@"\n')
        path.chmod(0o755)
        return td.Shell(str(path))

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = td.main([*map(str, args)])
        return status, out.getvalue(), err.getvalue()


class Generation(unittest.TestCase):
    def test_deterministic_and_independent_of_order(self):
        forward = [td.generate(7, n) for n in range(200)]
        backward = [td.generate(7, n) for n in reversed(range(200))]
        self.assertEqual(forward, backward[::-1])
        self.assertNotEqual(forward, [td.generate(8, n) for n in range(200)])

    def test_variety_and_bounds(self):
        cases = [td.generate(1, n, max_lines=6) for n in range(1000)]
        self.assertEqual({c.locale for c in cases}, {"C", "C.UTF-8"})
        self.assertEqual({c.mode for c in cases}, {"file", "redirect", "pipe"})
        self.assertEqual({s.tool for c in cases for s in c.stages}, set(td.TOOLS))
        self.assertTrue(any(i.missing for c in cases for i in c.inputs))
        self.assertTrue(any(not i.lines for c in cases for i in c.inputs))
        self.assertTrue(any(not line.isascii() for c in cases for i in c.inputs for line in i.lines))
        for case in cases:
            text = [line for item in case.inputs for line in item.lines]
            self.assertTrue(all(len(item.lines) <= 6 for item in case.inputs))
            self.assertFalse(any(char in line for line in text for char in "\0\r\n"))
            if case.locale == "C" or any(s.required[:1] in (("-b",), ("-c",)) for s in case.stages):
                self.assertTrue(all(line.isascii() for line in text))
            if case.stages[0].tool == "uniq":
                self.assertEqual(len(case.inputs), 1)       # a second one is an output file

    def test_tool_subset(self):
        tools = {s.tool for n in range(50) for s in td.generate(1, n, ("uniq",)).stages}
        self.assertEqual(tools, {"uniq"})


class Comparison(unittest.TestCase):
    def test_each_field(self):
        base = td.Result(0, b"x\n", b"")
        self.assertEqual(td.differences(base, base), ())
        self.assertEqual(td.differences(base, td.Result(1, b"x", b"e")), ("stdout", "stderr", "status"))
        hung = td.Result(None, b"partial", b"")
        self.assertEqual(td.differences(base, hung), ("timeout",))
        self.assertEqual(td.differences(hung, td.Result(None, b"", b"")), ())

    def test_stderr_policies(self):
        def compare(left, right, policy):
            return td.differences(td.Result(1, b"", left), td.Result(1, b"", right), policy)
        plain = b"cut: missing.txt: No such file or directory\n"
        builtin = b"bash: line 12: " + plain
        for prefixed in (builtin, b"/usr/bin/" + plain, b"bash: " + plain):
            self.assertEqual(compare(plain, prefixed, "message"), ())
            self.assertEqual(compare(plain, prefixed, "exact"), ("stderr",))
        self.assertEqual(compare(plain, b"cut: other\n", "message"), ("stderr",))
        self.assertEqual(compare(plain, b"cut: other\n", "presence"), ())
        self.assertEqual(compare(plain, b"", "presence"), ("stderr",))


class Execution(Workspace):
    def run_case(self, case, shell=BASH, timeout=10):
        return td.run_script(shell, td.render(case), timeout)

    def test_modes_agree(self):
        for mode in ("file", "redirect", "pipe"):
            with self.subTest(mode=mode):
                result = self.run_case(simple(td.Stage("sort"), mode=mode))
                self.assertEqual(result, td.Result(0, b"a\nb\n", b""))

    def test_fixture_bytes_survive_quoting(self):
        lines = ("it's", "", "a\tb  c", "$HOME `x` \\n %s", "-n", "café")
        paste = td.Stage("paste")                           # one operand: a plain copy
        result = self.run_case(simple(paste, lines=lines, locale="C.UTF-8"))
        self.assertEqual(result, td.Result(0, ("\n".join(lines) + "\n").encode(), b""))
        for lines in ((), ("only",), ("a", "b")):
            for newline in (True, False):
                body = "\n".join(lines) + ("\n" if lines and newline else "")
                with self.subTest(lines=lines, newline=newline):
                    path = self.root / "in1.txt"
                    item = td.Input("in1.txt", lines, newline)
                    script = "setup_failed() { exit 125; }\n" + td.fixture(item)
                    subprocess.run(["/bin/bash", "-s"], input=script.encode(), cwd=self.root,
                                   check=True, timeout=10)
                    self.assertEqual(path.read_bytes(), body.encode())

    def test_error_status_from_any_stage(self):
        missing = td.Case("C", "file", (td.Input("missing.txt", missing=True),),
                          (td.Stage("cut", ("-f", "1")), td.Stage("uniq")))
        result = self.run_case(missing)
        self.assertEqual((result.status, result.stdout), (1, b""))
        self.assertIn(b"missing.txt", result.stderr)

    def test_timeout_is_bounded_and_kills_the_group(self):
        marker = self.root / "survived"
        shell = self.fake(f"sort() {{ /usr/bin/sleep 3; echo late >'{marker}'; }}; export -f sort")
        start = time.monotonic()
        result = self.run_case(simple(td.Stage("sort")), shell, timeout=0.5)
        self.assertIsNone(result.status)
        self.assertLess(time.monotonic() - start, 2.5)
        time.sleep(max(0, start + 4 - time.monotonic()))
        self.assertFalse(marker.exists())

    def test_scripts_remove_their_fixtures(self):
        script = td.render(simple(td.Stage("sort")))
        subprocess.run(["/bin/bash", "-s"], input=script.encode(), check=True, timeout=10,
                       capture_output=True, env={**os.environ, "TMPDIR": str(self.root)})
        self.assertEqual(list(self.root.iterdir()), [])

    def test_setup_failure_is_not_a_result(self):
        script = td.render(simple(td.Stage("sort"))).replace("/usr/bin/mktemp", "/nonexistent/mktemp")
        with self.assertRaisesRegex(RuntimeError, "setup failed"):
            td.run_script(BASH, script, 10)


class Reduction(unittest.TestCase):
    def test_reaches_the_essential_parts(self):
        case = td.Case(
            "C.UTF-8", "pipe",
            (td.Input("in1.txt", ("fig,pear", "café", "plum,pear,kiwi"), False),
             td.Input("in2.txt", ("apple",))),
            (td.Stage("cut", ("-f", "1-"), (("-s",),)),
             td.Stage("sort", options=(("-n",), ("-r",), ("-k", "1,1"))),
             td.Stage("uniq", options=(("-c",),))))

        def interesting(candidate):
            return (any(("-r",) in s.options for s in candidate.stages)
                    and any("pear" in line for i in candidate.inputs for line in i.lines))
        expected = simple(td.Stage("sort", options=(("-r",),)), lines=("pear",))
        self.assertEqual(td.minimize(case, interesting), expected)

    def test_budget(self):
        calls = []
        case = td.generate(1, 0, max_lines=100)
        self.assertEqual(td.minimize(case, lambda c: calls.append(c), 10), case)
        self.assertLessEqual(len(calls), 10)

    def test_single_operand_tools_lose_extra_inputs(self):
        inputs = td.Input("in1.txt", ("a",)), td.Input("in2.txt", ("b",))
        for last in (td.Stage("uniq"), td.Stage("sort", options=(("-c",),))):
            case = td.Case("C", "file", inputs, (td.Stage("paste"), last))
            reduced = next(c for c in td.fewer_stages(case) if c.stages == (last,))
            self.assertEqual(reduced.inputs, inputs[:1])


class CommandLine(Workspace):
    def test_bash_agrees_with_itself(self):
        status, out, err = self.cli("--bash-b", "/bin/bash", "--cases", 60,
                                    "--output", self.root / "found")
        self.assertEqual((status, err), (0, ""), out)
        self.assertIn("60 cases, 0 differences", out)
        self.assertFalse((self.root / "found").exists())

    def test_deliberate_discrepancy_is_reduced_saved_and_replayed(self):
        fake = self.fake("uniq() { /usr/bin/uniq \"$@\" | /usr/bin/sed 's/pear/PEAR/'; }; export -f uniq")
        saved = []
        for name in ("first", "second"):
            directory = self.root / name
            status, out, err = self.cli(
                "--bash-b", fake.binary, "--tools", "uniq", "--cases", 200,
                "--reductions", 1500, "--max-findings", 1, "--output", directory)
            self.assertEqual((status, err), (1, ""), out)
            scripts = list(directory.iterdir())
            self.assertEqual(len(scripts), 1)
            saved.append((scripts[0].name, scripts[0].read_bytes()))
        self.assertEqual(saved[0], saved[1])                # same seed, same replay file

        script = saved[0][1]
        self.assertIn(b"\nprintf '%s\\n' pear >in1.txt ", script)
        self.assertIn(b"\n  uniq in1.txt\n", script)
        self.assertNotIn(str(self.root).encode(), script)   # no local paths
        outputs = [subprocess.run([binary, "--noprofile", "--norc", "-s"], input=script,
                                  capture_output=True, timeout=10, check=True).stdout
                   for binary in ("/bin/bash", fake.binary)]
        self.assertEqual(outputs, [b"pear\n", b"PEAR\n"])

    def test_status_and_stderr_discrepancies(self):
        for body, kind in (("return 3", "status"), ("echo 'sort: note' >&2", "stderr")):
            with self.subTest(kind=kind):
                fake = self.fake(f'sort() {{ /usr/bin/sort "$@"; {body}; }}; export -f sort')
                status, out, _ = self.cli("--bash-b", fake.binary, "--tools", "sort", "--cases", 20,
                                          "--max-findings", 1, "--output", self.root / kind)
                self.assertEqual(status, 1, out)
                self.assertRegex(out, rf"differs in: .*{kind}")

    def test_inconclusive_when_both_time_out(self):
        fake = self.fake("sort() { /usr/bin/sleep 30; }; export -f sort")
        status, out, _ = self.cli("--bash-a", fake.binary, "--bash-b", fake.binary, "--tools", "sort",
                                  "--case", 0, "--timeout", 1, "--output", self.root / "found")
        self.assertEqual(status, 2, out)
        self.assertIn("1 inconclusive", out)

    def test_preflight(self):
        status, _, err = self.cli("--bash-b", "/bin/bash", "--require-builtin-b", "--cases", 1)
        self.assertEqual(status, 2)
        self.assertIn("builtin", err)
        status, _, err = self.cli("--bash-b", "/bin/bash", "--path-b", "/nonexistent", "--cases", 1)
        self.assertEqual(status, 2)
        self.assertIn("shell B has no", err)


if __name__ == "__main__":
    unittest.main()
