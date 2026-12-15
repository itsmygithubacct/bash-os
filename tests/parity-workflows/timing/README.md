# Bash job timing

Runs small job-control scenarios in any Bash and compares the recorded event
sequence with the expected one. It needs Linux `/proc`, Python 3.11+ (standard
library only) and a Bash with `wait -n -p` (5.1 or later).

## Usage

From the repository root:

```sh
t=tests/parity-workflows/timing
python3 -B $t/runner.py out/bash
python3 -B $t/runner.py out/bash --trials 100 --load 2
python3 -B $t/runner.py /usr/bin/bash --record --json
python3 -B $t/runner.py out/bash --scenario coproc-finished --invocation file
```

`--load` starts 0–4 busy processes. `--timeout` limits each trial and
`--cleanup` limits killing it. `--invocation` selects `bash -c` (the default, as
in `tests/wait-completed-jobs.sh`) or a script file; Bash's job bookkeeping can
differ between them.

| Exit | Meaning |
| --- | --- |
| 0 | Every trial matched, or diverged with `--record` |
| 1 | At least one divergence |
| 2 | Bad arguments |
| 3 | Timeout, shell error, malformed log or failed cleanup, even with `--record` |

## Scenarios

| Name | Expected result |
| --- | --- |
| `wait-n-p` | The released job is selected while the other still runs; with no jobs left, status is 127 and the variable is unset |
| `coproc-finished` | Bare `wait` consumes an already reaped coprocess, so `wait -n -p` selects the new job |
| `coproc-racing` | The same, entering `wait` without checking whether the coprocess has exited |
| `ordered-exits` | Three jobs are selected in release order, not creation order |
| `retained-status` | Jobs reaped in one order keep their statuses for `wait PID` in another |
| `pipe-completion` | EOF from the producer does not complete a pipeline; its last process does. Status follows `pipefail` |

Each event has a sequence number, a time, a symbolic job and a status. Only
event, job and status are compared. Times are informational. JSON output holds
every trial; text output groups identical sequences and marks a scenario
`UNSTABLE` if its trials disagree.

Ordering comes from FIFO and pipe gates. "Reaped" is observed by polling
`kill -0`, which fails only after Bash has collected the child. Timeouts are
failure limits, never ordering.

## Original Debian Bash

The coprocess expectations are this project's, taken from
`tests/wait-completed-jobs.sh`. Original Bash may instead return the old
coprocess from `wait -n`, shown as `wait-n(coproc)=7`. That is reported as
`diverge`, never as a pass. `--record` changes only the exit status. No result
for any Bash version has been assumed or stored here.

## Tests

```sh
python3 -B tests/parity-workflows/timing/test_timing.py -v
TIMING_BASH=out/bash python3 -B tests/parity-workflows/timing/test_timing.py -v
```

The first form uses the system Bash and accepts either coprocess verdict. The
second requires `out/bash` to match everything.

## Integration

Nothing is wired in yet. To add it to `tests/run.sh`, follow its `check` lines:

```sh
check 'job completion order and status' python3 -B tests/parity-workflows/timing/runner.py out/bash --trials 20
```

Keep original Bash out of the pass/fail gate; run it separately with
`--record --json` and save the output.

## Limitations

- A gate fixes the order of releases, not the instant a child exits. A released
  child may finish just before or during `wait`; both must give the same result.
- Trials explore scheduling but cannot prove that a race is absent.
- Job control (`set -m`), interactive shells, stopped jobs and signals are not
  covered.
- Cleanup kills the trial's process group. It cannot find a process that moves
  to another group; the scenarios never do this.
- If the runner is killed with `SIGKILL`, gates expire on their own after about
  the trial timeout, but the temporary directory is left behind.
- A scenario stops at its first timeout, error or cleanup failure.
