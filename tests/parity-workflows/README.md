# Debian workflow comparisons

These checks complement the command fixtures in `tests/loadable-parity`. Run
them in an isolated workspace with Python 3.11 or later. Execute only trusted
scripts. The controller creates private working directories but does not
isolate a guest or restrict a script's permissions.

## Run the corpus

From the repository root, set `REFERENCE` and `CANDIDATE` to commands that
accept a Bash script on standard input and forward stdout, stderr and status.
For a local smoke test, use the absolute path of a built shell as the candidate.
For image qualification use separate disposable Debian 13 and Bash-OS guests,
a private work directory per invocation and matching unprivileged accounts.
Keep diagnostics from connection setup out of the command streams and use a
dedicated transport. Record guest image digests alongside the results.

```sh
p=tests/parity-workflows
out=$(mktemp -d)
python3 "$p/paired/paired.py" --reference "$REFERENCE" --candidate "$CANDIDATE" \
  --candidate-repeat 2 --require-success --tool git --tool make \
  --output "$out/pairs" "$p"/workflows/cases/*.sh
```

The [controller](paired/README.md) runs each reference twice. Inspect the
metadata differences, raw output and exit status in the run directory. A
nonzero exit, including a missing dependency, fails this invocation even if
both sides agree. The [corpus](workflows/README.md) checks merges, builds,
installation, archive restoration, log processing and job status. Matching
local runs alone cannot establish installed-image parity.

## Investigate differences

Use an absolute executable path for `SHELL_UNDER_TEST` on the test machine.
The [terminal checks](terminal/README.md) use the existing VM screen decoder
and require Debian's `python3-pyte`. Run the same checks with `/bin/bash`
and external less on the reference.

```sh
python3 "$p/terminal/replay.py" "$SHELL_UNDER_TEST" --less builtin
python3 "$p/generate/textdiff.py" --bash-a /bin/bash --bash-b "$SHELL_UNDER_TEST" \
  --require-builtin-b --seed 123 --cases 500 --output "$out/repros"
python3 "$p/timing/runner.py" "$SHELL_UNDER_TEST" --trials 25 --load 1 --json >"$out/jobs.json"
python3 "$p/ledger/coverage_ledger.py" --output "$out/coverage"
```

Replay [reduced scripts](generate/README.md) on both images before accepting
a finding. The [job checks](timing/README.md) assert a specific event order.
Use `--record` to observe a shell that may itself exhibit a known race.
[Coverage reports](ledger/README.md) start with unknown results. Supply
profile-specific receipts to claim coverage. A stale VM helper invalidates
the definitions index, so the report shows that error and gives no credit to
those mappings. Direct evidence remains separate.

## Test the drivers

```sh
for suite in paired workflows terminal generate timing ledger; do
  python3 -B -m unittest discover -s "$p/$suite" || exit 1
done
```
