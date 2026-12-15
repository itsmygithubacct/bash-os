#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Report current evidence for deferred regression topics, separately per profile.

This tool only reads data. The historical deferral review says which checks are
relevant to a topic; it never supplies a result. Only evidence files named on
the command line can change a topic from unknown.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import sys
import tarfile

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tests/parity-vm"))
import deferrals  # noqa: E402
from deferrals import check, digest, file_digest, key, read  # noqa: E402

PROFILES = ("standard", "developer")
CLASSES = ("passed", "failed", "partial", "unsupported", "unknown")
STATUSES = {"PASS", "FAIL", "ERROR", "SKIP", "UNSUPPORTED"}
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
# The existing runners use SKIP both for an absent loadable and for a missing
# oracle or guest feature. Only these reasons describe the candidate itself.
ABSENT = {"optional loadable is absent from this build",
          "loadable is not present in the candidate binary"}
EVIDENCE_KEYS = {"schema", "profile", "candidate_sha256", "build", "binary", "runs", "records"}
RECORD_KEYS = {"topic", "requirement", "binding_sha256", "status", "coverage",
               "assertion", "reason", "artifact"}


def text(value):
    return value.strip() if isinstance(value, str) else ""


def load_topics(repo):
    """Index current deferred regressions by their exact loadable/case topic."""
    topics, hashes, migrated = {}, {}, 0
    for path in sorted((repo / "tests/loadable-parity/regressions").glob("*.json")):
        suite = read(path)
        check(suite.get("version") == 1 and text(suite.get("loadable"))
              and isinstance(suite.get("cases"), list), "invalid regression suite: " + path.name)
        hashes[path.name] = file_digest(path)
        for case in suite["cases"]:
            migrated += case.get("kind") == "migrated"
            if case.get("kind") != "deferred":
                continue
            check(all(text(case.get(field)) for field in ("id", "purpose", "reason")),
                  "incomplete deferred case: " + path.name)
            topic = suite["loadable"] + "/" + case["id"]
            check(topic not in topics, "duplicate deferred topic: " + topic)
            topics[topic] = {"case": case, "fixture": path.name}
    check(topics, "no deferred regression topics found")
    return topics, hashes, migrated


def load_history(path, repo):
    """Return the review, its validation outcome, and current fixture definitions."""
    ledger = read(path)
    check(ledger.get("schema") == 1 and isinstance(ledger.get("entries"), list),
          "unsupported deferral ledger")
    entries = {}
    for entry in ledger["entries"]:
        check(entry["topic"] not in entries, "duplicate historical topic: " + entry["topic"])
        entries[entry["topic"]] = entry
    try:
        fixtures, outcome = deferrals.validate(ledger, repo), {"valid": True, "detail": ""}
    except ValueError as error:
        # Old mappings can be stale. Keep reporting, and let each stale
        # reference lose its credit individually in assess_mapped().
        outcome = {"valid": False, "detail": str(error)}
        try:
            fixtures = deferrals.definitions(repo)[0]
        except ValueError as invalid:
            # No VM definition may receive credit from an unverified index.
            # Keep the deferred inventory and separately bound direct records.
            fixtures = {}
            outcome["detail"] = "VM definitions unavailable: " + str(invalid)
    return entries, {**outcome, "file": Path(path).name, "sha256": file_digest(path)}, fixtures


def requirements_for(case, entry):
    if entry:
        return entry["requirements"]
    return [{"id": "unreviewed", "behavior": case["purpose"], "coverage": "missing", "evidence": [],
             "gap": "No exact historical topic; requirements have not been reviewed."}]


def binding(case, requirement):
    """Tie a direct record to the current deferral and the requirement it checks."""
    return digest({"case": case, "requirement": {name: requirement[name] for name in ("id", "behavior")}})


def make_link(target, output):
    """Link relative inputs only, so absolute local paths never enter a report."""
    return Path(os.path.relpath(target.resolve(), output.resolve())).as_posix()


def load_record(record, base, output, topics, history):
    check(isinstance(record, dict) and not set(record) - RECORD_KEYS, "invalid evidence record fields")
    topic, rid, status = record.get("topic"), record.get("requirement"), record.get("status")
    check(topic in topics, "not a current deferred regression topic: " + str(topic))
    case = topics[topic]["case"]
    requirement = {r["id"]: r for r in requirements_for(case, history.get(topic))}.get(rid)
    check(requirement is not None, f"unknown requirement: {topic} {rid}")
    check(status in STATUSES, f"invalid evidence status: {topic} {rid}")
    check(record.get("coverage") in {"covered", "partial"}, f"invalid evidence coverage: {topic} {rid}")
    check(status != "UNSUPPORTED" or text(record.get("reason")),
          f"unsupported evidence needs a reason: {topic} {rid}")
    artifact = record.get("artifact") or {}
    name = artifact.get("path", "")
    check(not name or (not Path(name).is_absolute() and ".." not in Path(name).parts),
          "artifact path must be relative to its evidence file: " + topic)
    target = base / name
    verified = bool(name) and target.is_file() and file_digest(target) == artifact.get("sha256")
    effective = status
    if record.get("binding_sha256") != binding(case, requirement):
        effective = "STALE"
    elif status != "FAIL" and not verified:
        effective = "UNVERIFIED"
    elif status == "PASS" and not text(record.get("assertion")):
        effective = "UNASSERTED"
    return (topic, rid), {
        "source": "record", "status": effective, "reported_status": status,
        "coverage": record["coverage"], "assertion": text(record.get("assertion")),
        "reason": text(record.get("reason")),
        "link": make_link(target, output) if verified else None,
        "artifact": Path(name).name, "artifact_sha256": artifact.get("sha256")}


def load_run(spec, evidence, base, output, repo):
    """Reuse the existing provenance, payload and candidate verification."""
    check(text(spec.get("name")), "each run needs a name")
    check(evidence.get("build") in {"static", "dynamic"} and text(evidence.get("binary")),
          "runs require build and binary")
    binary = base / evidence["binary"]
    check(file_digest(binary) == evidence["candidate_sha256"], "binary does not match candidate_sha256")
    if spec.get("evidence_format", "tput-physical-console-v1") != "tput-physical-console-v1":
        check(Path(evidence["binary"]).is_absolute() and evidence["binary"] == spec.get("core_binary_path"),
              "controller evidence requires the configured recorded core binary")
    link = None
    if "path" in spec:
        if not Path(spec["path"]).is_absolute():
            link = make_link(base / spec["path"] / "summary.json", output)
        spec = {**spec, "path": str(base / spec["path"])}
    selected, metadata = deferrals.load_run(spec, evidence["candidate_sha256"], evidence["build"], repo)
    run = {"name": spec["name"], "link": link, "selected_records": len(selected),
           "artifacts_sha256": metadata.get("artifacts_sha256", {})}
    return run, {key(item["record"]): {**item, "run": spec["name"], "link": link} for item in selected}, len(selected)


def load_profile(profile, paths, output, topics, history, repo):
    result = {"candidate_sha256": None, "evidence_files": [], "runs": [], "mapped": {}, "records": {}}
    for path in paths:
        evidence, base = read(path), Path(path).resolve().parent
        check(evidence.get("schema") == 1 and not set(evidence) - EVIDENCE_KEYS,
              "unsupported evidence file: " + Path(path).name)
        check(evidence.get("profile") == profile, "evidence belongs to another profile: " + Path(path).name)
        candidate = evidence.get("candidate_sha256")
        check(isinstance(candidate, str) and SHA256.match(candidate), "invalid candidate_sha256")
        check(result["candidate_sha256"] in {None, candidate}, "profile mixes candidates: " + profile)
        result["candidate_sha256"] = candidate
        result["evidence_files"].append({"file": Path(path).name, "sha256": file_digest(path)})
        for spec in evidence.get("runs", []):
            run, items, count = load_run(spec, evidence, base, output, repo)
            check(run["name"] not in {r["name"] for r in result["runs"]}, "duplicate run name: " + run["name"])
            repeated = items.keys() & result["mapped"].keys()
            check(len(items) == count and not repeated, "ambiguous evidence selection: " + run["name"])
            result["runs"].append(run)
            result["mapped"].update(items)
        for raw in evidence.get("records", []):
            name, record = load_record(raw, base, output, topics, history)
            check(name not in result["records"], "duplicate evidence record: " + " ".join(name))
            result["records"][name] = record
    return result


def mapping_state(reference, fixtures, sources):
    if reference["group"] == "reference":
        return "current" if reference.get("sources_sha256") == sources else "stale"
    if key(reference) not in fixtures:
        return "unknown"
    return "current" if reference.get("definition_sha256") == digest(fixtures[key(reference)]) else "stale"


def assess_mapped(topic, requirement, evidence, fixtures, sources):
    """Assess supplied results for historically mapped cases."""
    references = requirement["evidence"]
    states = [mapping_state(reference, fixtures, sources) for reference in references]
    usable = {key(r): evidence[key(r)] for r, state in zip(references, states)
              if state == "current" and key(r) in evidence}
    assessed = deferrals.assess(requirement, usable, fixtures, sources, topic=topic)
    rows = []
    for reference, state, seen in zip(references, states, assessed["evidence"]):
        item, status = evidence.get(key(reference)), seen["status"]
        record = item["record"] if item else {}
        if item and state != "current":
            status = "STALE"
        elif status == "SKIP" and record.get("reason") in ABSENT:
            status = "UNSUPPORTED"
        elif status == "PASS" and not text(reference.get("assertion")):
            status = "UNASSERTED"
        rows.append({"source": "mapped-case", "group": reference["group"], "id": reference["id"],
                     "mapping": state, "status": status, "reported_status": record.get("status"),
                     "assertion": text(reference.get("assertion")), "reason": text(record.get("reason")),
                     "run": item["run"] if item else None, "link": item["link"] if item else None})
    return rows, assessed["result"] == "PASS"


def classify_requirement(requirement, rows, mapped_complete, record):
    everything = rows + ([record] if record else [])
    supplied = [row["status"] for row in everything if row["status"] != "NOT_RUN"]
    if "FAIL" in supplied:
        return "failed"
    # Requirements with a fixed kernel control need deferrals.py's receipts.
    direct_complete = (record is not None and record["status"] == "PASS"
                       and record["coverage"] == "covered" and "control_support" not in requirement)
    if (mapped_complete or direct_complete) and all(status == "PASS" for status in supplied):
        return "passed"
    if "PASS" in supplied:
        return "partial"
    if supplied and set(supplied) == {"UNSUPPORTED"} and (record or len(supplied) == len(rows)):
        return "unsupported"
    return "unknown"


def classify_topic(results, limitations):
    states = {result["classification"] for result in results}
    if "failed" in states:
        return "failed"
    if states == {"passed"} and not limitations:
        return "passed"
    if states & {"passed", "partial"}:
        return "partial"
    return "unsupported" if states == {"unsupported"} else "unknown"


def build(repo, ledger_path, inputs, output):
    topics, hashes, migrated = load_topics(repo)
    history, validation, fixtures = load_history(ledger_path, repo)
    sources = deferrals.reference_sources(repo)
    profiles = {name: load_profile(name, inputs.get(name, []), output, topics, history, repo)
                for name in PROFILES}
    entries, mapped_names = [], set()
    for topic, current in sorted(topics.items()):
        case, old = current["case"], history.get(topic)
        requirements = requirements_for(case, old)
        limitations = []
        if not old:
            limitations.append("no exact historical topic")
        elif old["original"]["purpose"] != case["purpose"]:
            limitations.append("purpose differs from the reviewed historical scenario")
        mapped_names |= {key(reference) for r in requirements for reference in r["evidence"]}
        entry = {"topic": topic, "fixture": current["fixture"], "purpose": case["purpose"],
                 "reason": case["reason"], "limitations": limitations,
                 "historical": {"matched": bool(old), "coverage": old["coverage"] if old else None,
                                "migration": old.get("migration") if old else None,
                                "note": "Mapping metadata only; not current execution evidence."},
                 "requirements": [{"id": r["id"], "behavior": r["behavior"],
                                   "historical_coverage": r["coverage"], "gap": r.get("gap", ""),
                                   "binding_sha256": binding(case, r)} for r in requirements],
                 "profiles": {}}
        for name, profile in profiles.items():
            results = []
            for requirement in requirements:
                rows, complete = assess_mapped(topic, requirement, profile["mapped"], fixtures, sources)
                record = profile["records"].get((topic, requirement["id"]))
                results.append({"id": requirement["id"], "classification":
                                classify_requirement(requirement, rows, complete, record),
                                "evidence": rows + ([record] if record else [])})
            entry["profiles"][name] = {"classification": classify_topic(results, limitations),
                                       "requirements": results}
        entries.append(entry)
    summary = {}
    for name, profile in profiles.items():
        views = [entry["profiles"][name] for entry in entries]
        classes = Counter(view["classification"] for view in views)
        details = [r for view in views for r in view["requirements"]]
        required = Counter(r["classification"] for r in details)
        summary[name] = {
            "candidate_sha256": profile["candidate_sha256"], "evidence_files": profile["evidence_files"],
            "runs": profile["runs"], "topics": {c: classes[c] for c in CLASSES},
            "requirements": {c: required[c] for c in CLASSES},
            "observations": dict(sorted(Counter(row["status"] for r in details for row in r["evidence"]).items())),
            "unmatched_run_cases": len(profile["mapped"].keys() - mapped_names)}
    candidates = [p["candidate_sha256"] for p in profiles.values()]
    return {"schema": 1, "claim": "Evidence index, not complete parity qualification.",
            "counting": "Topics and requirements index existing checks; they are not additional test passes. "
                        "One case may appear under several requirements.",
            "deferred_topics": len(entries), "excluded_migrated_cases": migrated,
            "historical": {**validation,
                           "matched_topics": sum(e["historical"]["matched"] for e in entries),
                           "coverage": dict(sorted(Counter(e["historical"]["coverage"] or "unmatched"
                                                           for e in entries).items()))},
            "same_candidate_in_both_profiles": None not in candidates and len(set(candidates)) == 1,
            "regression_sha256": hashes, "profiles": summary, "entries": entries}


def cell(value):
    value = " ".join(str(value).split())
    for old, new in (("&", "&amp;"), ("<", "&lt;"), ("|", "\\|"), ("[", "\\["), ("]", "\\]")):
        value = value.replace(old, new)
    return value


def evidence_line(row):
    name = row["group"] + "/" + row["id"] if row["source"] == "mapped-case" else row["artifact"] or "no artifact"
    label = f"[{cell(name)}](<{row['link']}>)" if row["link"] else cell(name)
    note = row["reason"] if row["status"] in {"SKIP", "UNSUPPORTED", "ERROR"} else row["assertion"]
    return f"{row['status']} {label}" + (": " + cell(note) if note else "")


def markdown(report):
    old = report["historical"]
    lines = ["# Deferred regression coverage", "",
             f"{report['deferred_topics']} current deferred topics. {report['claim']} {report['counting']}", "",
             "## Current evidence", "",
             "| Profile | Candidate SHA-256 | " + " | ".join(CLASSES) + " |",
             "| --- | --- |" + " ---: |" * len(CLASSES)]
    for name, data in report["profiles"].items():
        lines.append(f"| {name} | {data['candidate_sha256'] or 'no evidence supplied'} | "
                     + " | ".join(str(data["topics"][c]) for c in CLASSES) + " |")
    if report["same_candidate_in_both_profiles"]:
        lines += ["", "**Both profiles name the same candidate SHA-256.** Check that this is intended."]
    lines += ["", "## Historical mappings (not results)", "",
              f"`{old['file']}` matches {old['matched_topics']} topics by exact name; coverage: "
              + ", ".join(f"{name} {count}" for name, count in old["coverage"].items()) + ".",
              "", "Ledger validation: " + ("current." if old["valid"] else "**stale or invalid:** " + cell(old["detail"])),
              "", "## Topics", "",
              "| Topic | Historical mapping | " + " | ".join(PROFILES) + " | Limitations |",
              "| --- | --- |" + " --- |" * (len(PROFILES) + 1)]
    for entry in report["entries"]:
        lines.append(f"| {cell(entry['topic'])} | {entry['historical']['coverage'] or 'unmatched'} | "
                     + " | ".join(entry["profiles"][p]["classification"] for p in PROFILES)
                     + f" | {cell('; '.join(entry['limitations']))} |")
    lines += ["", "## Supplied evidence", ""]
    empty = True
    for entry in report["entries"]:
        for profile in PROFILES:
            for result in entry["profiles"][profile]["requirements"]:
                rows = [row for row in result["evidence"] if row["status"] != "NOT_RUN"]
                if rows:
                    empty = False
                    lines.append(f"- {cell(entry['topic'])} {cell(result['id'])}, {profile}: "
                                 f"**{result['classification']}**")
                    lines += ["  - " + evidence_line(row) for row in rows]
    if empty:
        lines.append("None for these topics.")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=REPO)
    parser.add_argument("--ledger", type=Path, help="historical review (default: tests/parity-vm/deferrals.json)")
    parser.add_argument("--evidence", action="append", default=[], metavar="PROFILE=FILE",
                        help="explicit evidence for standard or developer; repeatable")
    parser.add_argument("--output", type=Path, required=True, help="new directory for ledger.json and ledger.md")
    args = parser.parse_args(argv)
    inputs = {}
    for value in args.evidence:
        profile, separator, name = value.partition("=")
        if profile not in PROFILES or not separator or not name:
            parser.error("--evidence must be standard=FILE or developer=FILE")
        inputs.setdefault(profile, []).append(Path(name))
    try:
        check(not os.path.lexists(args.output), "output already exists")
        report = build(args.repo.resolve(), args.ledger or args.repo / "tests/parity-vm/deferrals.json",
                       inputs, args.output)
        args.output.mkdir(parents=True)
        (args.output / "ledger.json").write_text(json.dumps(report, indent=2) + "\n")
        (args.output / "ledger.md").write_text(markdown(report))
    except (ValueError, KeyError, TypeError, AttributeError, OSError, tarfile.TarError) as error:
        print(f"coverage ledger: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    print(json.dumps({name: data["topics"] for name, data in report["profiles"].items()}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
