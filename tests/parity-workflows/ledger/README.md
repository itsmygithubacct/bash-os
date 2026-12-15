# Deferred coverage ledger

`coverage_ledger.py` lists every case that is currently `deferred` in
`tests/loadable-parity/regressions/*.json` and reports what explicit evidence
shows for the `standard` and `developer` profiles. It reads data only: it runs no
fixture, candidate or reference command.

## Usage

Run from the repository root with Python 3.11 or later. The output directory must
not exist.

```sh
python3 tests/parity-workflows/ledger/test_coverage_ledger.py

python3 tests/parity-workflows/ledger/coverage_ledger.py --output /tmp/coverage-ledger

python3 tests/parity-workflows/ledger/coverage_ledger.py \
  --evidence standard=results/standard.json \
  --evidence developer=results/developer.json \
  --output results/coverage-ledger
```

This writes `ledger.json` and `ledger.md`. `--evidence` can be repeated for a
profile if all its files name the same candidate. Without evidence, every topic
is `unknown`. Exit status 0 means that the report was written, even if it contains
failures; 2 means that an input was invalid and no report was completed.

`--ledger` selects another historical review, such as
`tests/parity-vm/deferrals-014.json`. The default is `deferrals.json`.

## Classifications

| Class | Meaning for a topic |
| --- | --- |
| `failed` | Current evidence contains a `FAIL`, even if other checks passed or are missing. |
| `passed` | Every reviewed requirement is covered by current, asserted `PASS` evidence. |
| `partial` | Something passed, but a requirement, reviewed mapping or matching purpose is missing. |
| `unsupported` | Evidence says the candidate does not provide any of the required behavior. |
| `unknown` | Everything else, including missing, skipped, errored or stale evidence. |

Historical coverage (`full`, `partial`, `none`) appears in separate fields. It
selects relevant checks and is never a result. Topics match by exact
`loadable/case` name. An unmatched topic, or one whose purpose has changed since
the review, cannot be `passed`. Counts index existing checks; do not add them to
test totals.

## Evidence files

Each file belongs to one profile and candidate:

```json
{
  "schema": 1,
  "profile": "standard",
  "candidate_sha256": "<64 hex digits>",
  "build": "static",
  "binary": "candidate",
  "runs": [
    {"name": "standard-shell", "path": "run", "groups": ["shell"]}
  ],
  "records": [
    {
      "topic": "timeout/deferred-preserve-status",
      "requirement": "r1",
      "binding_sha256": "<copy from ledger.json>",
      "status": "PASS",
      "coverage": "covered",
      "assertion": "What was compared, and with which oracle",
      "artifact": {"path": "timeout/result.json", "sha256": "<64 hex digits>"}
    }
  ]
}
```

- `runs` uses the run selections accepted by `tests/parity-vm/deferrals.py`,
  including its candidate, provenance and payload checks. It needs `build` and
  `binary`. Every run needs a unique `name`.
- `records` is for results from other workflows. `status` is `PASS`, `FAIL`,
  `ERROR`, `SKIP` or `UNSUPPORTED`; the last needs a `reason`. Use `coverage:
  "partial"` if the check does not cover the whole requirement.

Relative paths start at the evidence file. Duplicate results, unknown topics or
requirements, and evidence for another profile are errors. Some evidence is
listed but receives no credit: `STALE` (its definition or binding changed),
`UNVERIFIED` (missing or changed artifact) and `UNASSERTED` (a pass with no
assertion).

## Integration

1. Generate a ledger without evidence. Take requirement IDs and `binding_sha256`
   values from `entries[].requirements[]`.
2. Have each workflow write its artifact first, then one record per requirement
   with the hash of that artifact. Use one evidence file per workflow and profile.
3. Generate the report beside the evidence so that its relative links keep working
   when the directory is moved.
4. Keep the case deferred until the normal review updates it. This tool does not
   edit fixtures or the historical review.

## Limitations

- The repository does not define `standard` and `developer` build profiles. Here
  they are labels, and the evidence producer must use the right candidate. The
  report warns if both profiles name the same one.
- For `records`, the tool checks the artifact's hash, not its meaning. A reviewer
  must confirm that it supports the assertion and came from the named candidate.
- Fixed kernel-control requirements cannot pass here; use `deferrals.py` for them.
- If the historical review does not match the current fixtures, the report says so
  and gives its stale mappings no credit.
- Absolute run paths work, but their links are omitted to keep local paths out of
  reports. Run names, reasons and assertions are copied as written.
