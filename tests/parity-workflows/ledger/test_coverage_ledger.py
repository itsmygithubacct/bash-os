#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Data-only tests: synthetic evidence, no candidate or fixture execution."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import coverage_ledger as ledger  # noqa: E402

TOPIC = "example/old"


class LedgerChecks(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="coverage-ledger-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.repo = self.root / "repo"
        self.fixture = {"id": "replacement", "loadable": "example", "group": "shell", "driver": "plain",
                        "script": "printf expected", "expected_status": 0, "stdout": "expected"}
        self.case = {"id": "old", "kind": "deferred", "purpose": "Observe output", "reason": "Missing fixture"}
        reference = {"group": "shell", "id": "replacement", "assertion": "Expected output is compared",
                     "definition_sha256": ledger.digest(self.fixture)}
        self.requirements = [
            {"id": "r1", "behavior": "Expected output", "coverage": "covered", "evidence": [reference], "gap": ""},
            {"id": "r2", "behavior": "Expected cleanup", "coverage": "missing", "evidence": [], "gap": "No check"}]
        self.entry = {"topic": TOPIC, "original": self.case, "coverage": "partial", "migration": None,
                      "current_reason": self.case["reason"], "requirements": self.requirements}
        self.review = {"schema": 1, "original_count": 1, "entries": [self.entry],
                       "original_sha256": ledger.digest([{"topic": TOPIC, "case": self.case}])}
        self.write_repo()

    def write(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value))
        return path

    def write_repo(self, regression_cases=None, suite_cases=None):
        tests = self.repo / "tests"
        suite = {"version": 1, "loadable": "example"}
        self.write(tests / "parity-vm/suites/example.json", {"schema": 1, "cases": [self.fixture]})
        self.write(tests / "parity-vm/deferrals.json", self.review)
        self.write(tests / "loadable-parity/suites/example.json", {**suite, "cases": suite_cases or [self.case]})
        self.write(tests / "loadable-parity/regressions/example.json",
                   {**suite, "cases": regression_cases or [self.case]})

    def full_history(self):
        """Reduce the review to one fully mapped requirement."""
        self.requirements.pop()
        self.entry["coverage"] = "full"
        self.write_repo()

    def run_evidence(self, profile="standard", status="PASS", definition=None, **record):
        """Create the saved-run format that deferrals.load_run verifies."""
        base = self.root / profile
        run = base / "run"
        run.mkdir(parents=True)
        (base / "candidate").write_bytes(profile.encode())
        candidate = ledger.file_digest(base / "candidate")
        suite = json.dumps({"schema": 1, "cases": [definition or self.fixture]}).encode()
        with tarfile.open(run / "payload.tar", "w") as archive:
            member = tarfile.TarInfo("harness/suites/example.json")
            member.size = len(suite)
            archive.addfile(member, io.BytesIO(suite))
        with tarfile.open(run / "evidence.tar", "w"):
            pass
        self.write(run / "summary.json", {"binary_sha256": candidate, "cases": [
            {"group": "shell", "id": "replacement", "status": status, **record}]})
        self.write(run / "provenance.json", {
            "status": "completed", "candidate_unchanged": True, "prepared_unchanged": True,
            "candidate_matches_guest": True, "overlay_discarded": True, "candidate_sha256": candidate,
            "identity": {"host_shared_mounts": []}, "runtime_network": {"canary_accepted": 0},
            "payload_sha256": ledger.file_digest(run / "payload.tar"), "prepared_sha256": "0" * 64,
            "teardown": {}})
        return self.write(base / "run-evidence.json", {
            "schema": 1, "profile": profile, "candidate_sha256": candidate, "build": "static",
            "binary": "candidate", "runs": [{"name": profile + "-run", "path": "run", "groups": ["shell"]}]})

    def record(self, rid="r1", topic=TOPIC, case=None, requirement=None, **changes):
        (self.root / "artifact.txt").write_text("synthetic observation\n")
        requirement = requirement or next(r for r in self.requirements if r["id"] == rid)
        return {"topic": topic, "requirement": rid, "binding_sha256": ledger.binding(case or self.case, requirement),
                "status": "PASS", "coverage": "covered", "assertion": "Exact output is compared",
                "artifact": {"path": "artifact.txt",
                             "sha256": ledger.file_digest(self.root / "artifact.txt")}, **changes}

    def records(self, *records, profile="standard", name="records.json", candidate=None):
        candidate = candidate or hashlib.sha256(profile.encode()).hexdigest()
        return self.write(self.root / name, {"schema": 1, "profile": profile, "candidate_sha256": candidate,
                                             "records": list(records)})

    def build(self, **inputs):
        return ledger.build(self.repo, self.repo / "tests/parity-vm/deferrals.json", inputs, self.root / "out")

    def view(self, report, profile="standard", topic=TOPIC):
        entry = next(e for e in report["entries"] if e["topic"] == topic)
        return entry["profiles"][profile]

    def classes(self, report, profile="standard"):
        view = self.view(report, profile)
        return view["classification"], [r["classification"] for r in view["requirements"]]

    def status(self, report, requirement=0):
        return self.view(report)["requirements"][requirement]["evidence"][-1]["status"]

    def test_full_historical_mapping_is_not_a_result(self):
        self.full_history()
        report = self.build()
        self.assertTrue(report["historical"]["valid"])
        self.assertEqual(report["historical"]["coverage"], {"full": 1})
        for profile in ledger.PROFILES:
            self.assertEqual(report["profiles"][profile]["topics"],
                             {"passed": 0, "failed": 0, "partial": 0, "unsupported": 0, "unknown": 1})

    def test_saved_run_only_changes_its_own_profile(self):
        self.full_history()
        report = self.build(developer=[self.run_evidence("developer")])
        self.assertEqual(self.classes(report), ("unknown", ["unknown"]))
        self.assertEqual(self.classes(report, "developer"), ("passed", ["passed"]))
        self.assertEqual(self.view(report, "developer")["requirements"][0]["evidence"][0]["link"],
                         "../developer/run/summary.json")

    def test_profiles_can_disagree(self):
        self.full_history()
        report = self.build(standard=[self.run_evidence("standard", "FAIL")],
                            developer=[self.run_evidence("developer")])
        self.assertEqual(self.classes(report)[0], "failed")
        self.assertEqual(self.classes(report, "developer")[0], "passed")
        self.assertFalse(report["same_candidate_in_both_profiles"])

    def test_evidence_for_another_profile_or_candidate_is_rejected(self):
        path = self.records(self.record(), profile="developer")
        with self.assertRaisesRegex(ValueError, "another profile"):
            self.build(standard=[path])
        first = self.records(self.record())
        second = self.records(self.record("r2"), name="second.json", candidate="1" * 64)
        with self.assertRaisesRegex(ValueError, "mixes candidates"):
            self.build(standard=[first, second])

    def test_stale_run_definition_has_no_credit(self):
        self.full_history()
        report = self.build(standard=[self.run_evidence(definition={**self.fixture, "stdout": "older"})])
        self.assertEqual((self.classes(report)[0], self.status(report)), ("unknown", "STALE"))

    def test_stale_historical_mapping_has_no_credit(self):
        self.full_history()
        self.fixture["stdout"] = "changed after review"
        self.write_repo()
        report = self.build(standard=[self.run_evidence()])
        self.assertFalse(report["historical"]["valid"])
        self.assertEqual((self.classes(report)[0], self.status(report)), ("unknown", "STALE"))

    def test_stale_direct_record_has_no_credit(self):
        old = self.record(case={**self.case, "reason": "An earlier reason"})
        report = self.build(standard=[self.records(old)])
        self.assertEqual((self.classes(report)[0], self.status(report)), ("unknown", "STALE"))

    def test_partial_until_every_requirement_is_covered(self):
        run = self.run_evidence()
        self.assertEqual(self.classes(self.build(standard=[run])), ("partial", ["passed", "unknown"]))
        path = self.records(self.record("r2", coverage="partial"))
        self.assertEqual(self.classes(self.build(standard=[run, path])), ("partial", ["passed", "partial"]))
        path = self.records(self.record("r2"))
        self.assertEqual(self.classes(self.build(standard=[run, path])), ("passed", ["passed", "passed"]))

    def test_missing_assertion_or_artifact_has_no_credit(self):
        bad = {"path": "artifact.txt", "sha256": "0" * 64}
        for changes, expected in (({"assertion": " "}, "UNASSERTED"), ({"artifact": None}, "UNVERIFIED"),
                                  ({"artifact": bad}, "UNVERIFIED")):
            with self.subTest(expected=expected, changes=changes):
                report = self.build(standard=[self.records(self.record(**changes))])
                self.assertEqual((self.classes(report)[0], self.status(report)), ("unknown", expected))

    def test_failure_is_not_hidden_by_a_pass(self):
        report = self.build(standard=[self.run_evidence(),
                                      self.records(self.record(status="FAIL"), self.record("r2"))])
        self.assertEqual(self.classes(report), ("failed", ["failed", "passed"]))

    def test_error_prevents_a_pass(self):
        report = self.build(standard=[self.run_evidence(), self.records(self.record(status="ERROR"))])
        self.assertEqual(self.classes(report), ("partial", ["partial", "unknown"]))

    def test_unsupported_requires_an_explicit_candidate_limit(self):
        self.full_history()
        for number, (reason, expected) in enumerate((
                ("optional loadable is absent from this build", "unsupported"),
                ("guest kernel lacks seccomp user notification", "unknown"))):
            with self.subTest(reason=reason):
                path = self.run_evidence("standard", "SKIP", reason=reason)
                self.assertEqual(self.classes(self.build(standard=[path]))[0], expected)
                (self.root / "standard").rename(self.root / f"used-{number}")
        with self.assertRaisesRegex(ValueError, "needs a reason"):
            self.build(standard=[self.records(self.record(status="UNSUPPORTED"))])

    def test_duplicate_evidence_is_rejected(self):
        first = self.records(self.record())
        second = self.records(self.record(status="FAIL"), name="second.json")
        with self.assertRaisesRegex(ValueError, "duplicate evidence record"):
            self.build(standard=[first, second])
        run = json.loads(self.run_evidence().read_text())
        run["runs"].append({**run["runs"][0], "name": "again"})
        path = self.write(self.root / "standard/repeated.json", run)
        with self.assertRaisesRegex(ValueError, "ambiguous evidence"):
            self.build(standard=[path])

    def test_unknown_or_inexact_names_are_rejected(self):
        for changes in ({"topic": "example/ol"}, {"topic": "Example/old"}, {"requirement": "r3"}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "not a current|unknown req"):
                self.build(standard=[self.records({**self.record(), **changes})])

    def test_duplicate_regression_topic_is_rejected(self):
        source = self.repo / "tests/loadable-parity/regressions/example.json"
        source.with_name("second.json").write_text(source.read_text())
        with self.assertRaisesRegex(ValueError, "duplicate deferred topic"):
            self.build()

    def test_unreviewed_topic_cannot_pass(self):
        new = {**self.case, "id": "old-new"}
        self.write_repo([self.case, new])
        requirement = ledger.requirements_for(new, None)[0]
        record = self.record("unreviewed", "example/old-new", new, requirement)
        report = self.build(standard=[self.records(record)])
        self.assertEqual(self.view(report, topic="example/old-new")["classification"], "partial")
        self.assertEqual(report["historical"]["coverage"], {"partial": 1, "unmatched": 1})

    def test_changed_purpose_cannot_pass(self):
        self.full_history()
        changed = {**self.case, "purpose": "Observe output and timing"}
        self.write_repo([changed])
        report = self.build(standard=[self.run_evidence()])
        self.assertEqual(self.classes(report), ("partial", ["passed"]))

    def test_migrated_cases_are_counted_but_not_listed(self):
        migrated = {"id": "moved", "kind": "migrated", "purpose": "Moved"}
        self.write_repo([self.case, migrated])
        report = self.build()
        self.assertEqual((report["deferred_topics"], report["excluded_migrated_cases"]), (1, 1))

    def test_command_writes_both_formats_without_local_paths(self):
        evidence, output = self.run_evidence(), self.root / "out"
        arguments = ["--repo", str(self.repo), "--evidence", f"standard={evidence}", "--output", str(output)]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(ledger.main(arguments), 0)
            self.assertEqual(ledger.main(arguments), 2)
        report, page = (output / "ledger.json").read_text(), (output / "ledger.md").read_text()
        self.assertEqual(json.loads(report)["profiles"]["standard"]["topics"]["partial"], 1)
        self.assertIn("[shell/replacement](<../standard/run/summary.json>)", page)
        self.assertTrue((output / "../standard/run/summary.json").is_file())
        self.assertNotIn(str(self.root), report + page)

    def test_repository_topics_start_unknown(self):
        expected = set()
        for path in (ledger.REPO / "tests/loadable-parity/regressions").glob("*.json"):
            suite = json.loads(path.read_text())
            expected |= {suite["loadable"] + "/" + c["id"] for c in suite["cases"] if c["kind"] == "deferred"}
        report = ledger.build(ledger.REPO, ledger.REPO / "tests/parity-vm/deferrals.json", {}, self.root / "out")
        self.assertEqual({entry["topic"] for entry in report["entries"]}, expected)
        for data in report["profiles"].values():
            self.assertEqual(data["topics"]["unknown"], len(expected))


if __name__ == "__main__":
    unittest.main()
