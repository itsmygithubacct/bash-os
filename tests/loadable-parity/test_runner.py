#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Checks for isolation and honest classification in the fixture runner."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("runner", Path(__file__).with_name("runner.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.binary = Path(os.environ.get("BASHOS_TEST_BINARY", "out/bash-static")).resolve()

    def tearDown(self):
        self.tmp.cleanup()

    def test_plus_in_command_names(self):
        case = dict(id="symbols", kind="parity", purpose="C++ command name",
                    script="c++filt _Z1fv", requires=["c++filt"], expected_status=0,
                    stderr="empty")
        runner.validate(dict(version=1, loadable="c++filt", cases=[case]))
        for invalid in ("../c++filt", "c++filt/other", "+", "c" * 97):
            with self.assertRaises(ValueError):
                runner.validate(dict(version=1, loadable=invalid, cases=[case]))

    def test_schema_rejects_unverifiable_contracts_and_duplicate_ids(self):
        case = dict(id="a", kind="contract", purpose="contract", script="true",
                    expected_status=0, stderr="empty")
        with self.assertRaises(ValueError):
            runner.validate(dict(version=1, loadable="cat", cases=[case]))
        case["stdout"] = ""
        with self.assertRaises(ValueError):
            runner.validate(dict(version=1, loadable="cat", cases=[case, case]))
        with self.assertRaises(ValueError):
            runner.validate(dict(version=1, loadable="cat", coverage=[case], cases=[case]))
        case["timeout"] = 60
        with self.assertRaises(ValueError):
            runner.validate(dict(version=1, loadable="cat", cases=[case]))

    def test_cross_device_fixture_is_private_and_opt_in(self):
        case = dict(id="plain", kind="parity", purpose="default private tmp",
                    requires=["stat"], expected_status=0, stderr="empty",
                    script="[[ ! -e /tmp/rm-cross && ! -e /tmp/rm-otherfs ]]")
        with self.assertRaisesRegex(ValueError, "cross_device"):
            runner.validate(dict(version=1, loadable="rm",
                                 cases=[dict(case, cross_device="/tmp")]))
        mounted = dict(case, id="mounted", cross_device=True, script=r'''
parent=/tmp/rm-cross/parent
first=$parent/other
second=/tmp/rm-otherfs
p=$(stat -c %d "$parent")
a=$(stat -c %d "$first")
b=$(stat -c %d "$second")
[[ $p != "$a" && $p != "$b" && $a != "$b" ]]
for dir in "$first" "$second"; do
    [[ ! -e $dir/marker ]]
    echo private > "$dir/marker"
done''')
        suite = runner.validate(dict(version=1, loadable="rm", cases=[case, mounted]))
        result = runner.run_suite(suite, self.binary, self.root / "devices")
        self.assertEqual(result["summary"]["PASS"], 2)

    def test_user_without_an_account_is_opt_in(self):
        named = dict(id="named", kind="contract", purpose="the user has a name", script="id -un; id -gn",
                     expected_status=0, stdout="runner\nrunner\n", stderr="empty")
        with self.assertRaisesRegex(ValueError, "no_account"):
            runner.validate(dict(version=1, loadable="id", cases=[dict(named, no_account="yes")]))
        nameless = dict(id="nameless", kind="parity", purpose="only root has a line", requires=["id"], no_account=True,
                        script="id; cat /etc/passwd /etc/group; touch mine; [[ -O mine && -G mine && -O . ]]",
                        expected_status=0, stderr="empty")
        fixed = dict(nameless, id="fixed", kind="contract",
                     stdout="uid=1000 gid=1000 groups=1000\nroot:x:0:0:root:/root:/bin/bash\nroot:x:0:\n")
        suite = runner.validate(dict(version=1, loadable="id", cases=[named, nameless, fixed]))
        result = runner.run_suite(suite, self.binary, self.root / "accounts")
        self.assertEqual(result["summary"]["PASS"], 3, result)

    def test_cli_keeps_evidence_for_suites_with_the_same_loadable(self):
        case = dict(id="same-case", kind="contract", purpose="test fixture",
                    script="true", expected_status=0, stdout="", stderr="empty")
        fixtures = self.root / "fixtures"
        fixtures.mkdir()
        for name in ("original.json", "followup.json"):
            (fixtures / name).write_text(json.dumps(dict(version=1, loadable="cat", cases=[case])))
        output = self.root / "results"
        subprocess.run([sys.executable, str(Path(__file__).with_name("run.py")),
                        "--binary", str(self.binary), "--output", str(output), str(fixtures)],
                       check=True, capture_output=True)
        report = json.loads((output / "summary.json").read_text())
        self.assertEqual(report["summary"]["PASS"], 2)
        self.assertEqual({suite["fixture_name"] for suite in report["suites"]},
                         {"original.json", "followup.json"})
        evidence = {output / suite["evidence_directory"] for suite in report["suites"]}
        self.assertEqual(len(evidence), 2)
        self.assertTrue(all(path.is_dir() for path in evidence))

    def test_classifications_do_not_turn_absence_or_bad_oracles_into_passes(self):
        cases = [dict(id="pass", kind="parity", purpose="small ordinary input",
                      script="printf abc | cat", requires=["cat"], expected_status=0,
                      stderr="empty"),
                 dict(id="bad-oracle", kind="parity", purpose="invalid reference status",
                      script="false", requires=["cat"], expected_status=0, stderr="empty"),
                 dict(id="difference", kind="contract", purpose="independent mismatch",
                      script="printf actual", expected_status=0, stdout="expected", stderr="empty"),
                 dict(id="missing-oracle", kind="parity", purpose="absent comparator",
                      script="false", requires=["nonexistent-parity-oracle-47"], expected_status=0,
                      stderr="empty"),
                 dict(id="deferred", kind="deferred", purpose="do not execute a deferred fixture",
                      script="exit 99", reason="requires separate hardware"),
                 dict(id="migrated", kind="migrated", purpose="index an independently executed fixture",
                      script="exit 99", replacement_cases=[{"group": "terminal", "id": "example"}])]
        suite = runner.validate(dict(version=1, loadable="cat", cases=cases))
        result = runner.run_suite(suite, self.binary, self.root / "results")
        self.assertEqual(result["summary"], dict(PASS=1, FAIL=1, ERROR=1, SKIP=1, DEFERRED=1, MIGRATED=1))

    def test_isolation_has_private_network_processes_and_no_host_paths(self):
        # These are read-only observations, not attempts at privileged operations.
        code = r'''/usr/bin/python3 - <<'PY'
import os, pathlib
assert os.readlink('/proc/self/ns/net') != 'HOST_NETNS'
assert not pathlib.Path('/sys').exists()
assert not pathlib.Path('/run').exists()
assert not pathlib.Path('/home').exists()
assert not pathlib.Path('/dev/sda').exists()
assert not pathlib.Path('/dev/nvme0n1').exists()
assert 'CapEff:\t0000000000000000' in pathlib.Path('/proc/self/status').read_text()
assert len([p for p in pathlib.Path('/proc').iterdir() if p.name.isdecimal()]) < 12
assert all('rw' not in line.split()[5].split(',') for line in pathlib.Path('/proc/self/mountinfo').read_text().splitlines() if line.split()[4] in ('/usr', '/proc'))
print('isolated')
PY'''.replace("HOST_NETNS", os.readlink("/proc/self/ns/net"))
        case = dict(id="boundary", kind="contract", purpose="namespace boundary",
                    script=code, expected_status=0, stdout="isolated\n", stderr="empty")
        result = runner.run_suite(dict(version=1, loadable="cat", cases=[case]),
                                  self.binary, self.root / "boundary")
        self.assertEqual(result["summary"]["PASS"], 1)

    def test_optional_absence_is_a_skip(self):
        case = dict(id="absent", kind="contract", purpose="optional absence",
                    script="printf unexpected", expected_status=0, stdout="", stderr="empty")
        result = runner.run_suite(dict(version=1, loadable="nonexistent_loadable_47",
                                      optional=True, cases=[case]), self.binary, self.root / "optional")
        self.assertEqual(result["summary"]["SKIP"], 1)
        self.assertEqual(result["summary"]["PASS"], 0)


if __name__ == "__main__":
    unittest.main()
