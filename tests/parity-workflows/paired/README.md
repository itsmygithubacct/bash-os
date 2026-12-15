# Paired workflow runs

`paired.py` sends trusted, self-contained Bash scripts to a reference and a
candidate. It runs the reference twice and compares every candidate run with
both reference runs. Stdout, stderr and status must match exactly. It needs
only Python 3.11+, Bash and standard Debian 13 tools.

## Usage

From the repository root:

```sh
python3 tests/parity-workflows/paired/paired.py \
  --reference 'bash' --candidate 'bash' --output /tmp/paired-results SCRIPT...
```

| Option | Meaning |
| --- | --- |
| `--reference ARGV`, `--candidate ARGV` | Adapter command; default `/bin/bash` |
| `--output DIR` | Parent of the new result directory; required |
| `--candidate-repeat N` | Candidate runs per script; default 1 |
| `--require-success` | Fail on any nonzero script status, even if identical on both sides |
| `--timeout SECONDS` | Limit for each run and probe; default 60 |
| `--tool NAME` | Record another tool by running `NAME --version`; repeatable |

Exit status is 0 if everything matches, 1 for any mismatch, instability,
incomplete run or incomplete metadata, and 2 for usage or controller errors.
Ctrl-C gives 130.

## Adapters

An adapter is a command that runs the Bash script it receives on stdin, passes
stdout and stderr through separately, and returns the script's status. The
option value is split into an argv with shell quoting rules, but no shell runs
it. A relative program path is resolved from the caller's directory. Use
absolute paths for any other file arguments.

For a guest, supply a command that reaches an already running disposable guest
and runs `bash --noprofile --norc` there. Provisioning, resetting and connecting
to guests are outside this tool. Guest adapters should:

- not allocate a terminal, which merges the streams and changes line endings;
- set `LC_ALL`, `TZ`, the umask and a clean working directory in the guest;
- enforce their own limit inside the guest, because the controller can only
  kill the local adapter process.

Bash puts `$0` in its diagnostics. When stderr matters, give both shells the
same name:

```sh
python3 tests/parity-workflows/paired/paired.py --reference bash \
  --candidate "bash -c 'exec -a bash \"\$0\"' $PWD/out/bash" \
  --output /tmp/paired-results SCRIPT...
```

## Local environment

Each run starts in an empty temporary directory, always at the same path within
one invocation, which is also `TMPDIR`. These directories are removed at the
end. The controller sets `LC_ALL=C`, `TZ=UTC` and umask 022, and removes
variables that alter Bash startup, such as `BASH_ENV` and exported functions.
Other variables, including `HOME` and `PATH`, are inherited. To override a
value, use `env` in the adapter, for example `--candidate 'env LC_ALL=C.UTF-8 bash'`.

## Results

Each invocation creates `DIR/run-<UTC time>-<random>/`, readable only by its owner:

```text
provenance.json               adapters, script hashes, settings, controller
metadata/probe.sh             exact probe sent to both adapters
metadata/{reference,candidate}/   raw probe output, status.json, parsed.json
001-NAME/script.sh            exact script bytes
001-NAME/{reference-1,reference-2,candidate-1,...}/   stdout, stderr, status.json
001-NAME/comparison.json      flags and every differing pair
summary.json                  overall result and metadata differences
```

`returncode` is negative when a signal killed the adapter. `completion` is
`exited`, `signaled`, `timeout` or `spawn-error`. A missing `summary.json` means
the invocation did not finish.

The flags are `reference-unstable`, `candidate-unstable`, `mismatch` and
`incomplete`; only an empty list is a match. Equal timeouts are still
`incomplete`. An unstable reference also produces `mismatch`, since the
candidate cannot equal both runs.

Metadata covers the OS and kernel build, shell version and executable hash,
locale, time zone, programmable completion, terminal state and tool versions.
Differences between the two sides are printed and saved, but do not cause
failure by themselves.

## Limitations

- This is not a sandbox. Scripts have the caller's access, so run only trusted
  scripts.
- The script occupies stdin. A command in it that reads stdin consumes the rest
  of the script; give such commands `</dev/null` or a here-document.
- Only stdout, stderr and status are compared. Scripts must print any file
  state that matters.
- PIDs, times, random values and similar output are reported as differences.
  Two reference runs do not prove that a script is stable.
- Output is held in memory until a run ends.
- A process that leaves the adapter's process group can survive a timeout.
  Output written during the short shutdown period after a timeout is kept.
- A guest connection failure can look like a script exit status. Check stderr.
- Results include adapter arguments, paths and script output. Keep credentials
  out of them and review results before sharing.

## Tests and integration

```sh
python3 tests/parity-workflows/paired/test_paired.py
```

The tests use synthetic local adapters and temporary directories. To include
them in the suite, add this beside the other `check` lines in `tests/run.sh`:

```sh
check 'paired workflow controller' python3 tests/parity-workflows/paired/test_paired.py
```

A workflow suite can call `paired.py` with its scripts and use the exit status
directly. Choose a result directory outside the source tree.
