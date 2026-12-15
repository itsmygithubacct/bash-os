# Offline workflow corpus

Each `cases/*.sh` file is a complete script that takes no arguments and is meant
to be fed to the shell under test on standard input:

```sh
bash -s < cases/log-analysis.sh
```

| Case | Workflow |
| --- | --- |
| `git-branch-merge` | branches; clean, fast-forward, refused, aborted and resolved merges |
| `make-build-install` | build, incremental rebuild, test, install and uninstall in a private prefix |
| `backup-restore` | reproducible tar archive, links, permissions, byte comparison, damage repair |
| `log-analysis` | log merging, rejected records, awk reports, sorting, percentiles and a join |
| `jobs-pipelines` | `PIPESTATUS`, `pipefail`, parallel jobs, retries, FIFOs and signalled jobs |

## Output

Standard output is stable from run to run:

```text
ok STEP
not ok STEP expected=VALUE actual=VALUE
data NAME VALUE
fs LABEL dir MODE PATH
fs LABEL link PATH -> TARGET
fs LABEL file mode=MODE links=COUNT size=BYTES SHA256 PATH
result CASE steps=N failed=N
```

Expected values are written into the scripts. `data` and `fs` lines are extra
evidence for comparing two shells; they are not checked against stored values.
Failed steps do not stop a case. Standard error is empty on success.

Exit status: 0 all steps passed, 1 a step or the setup failed, 77 a dependency
is missing (named on standard error). Signals give 128 plus the signal number.
Treat 77 as not run, never as a pass. A missing `result` line means the case did
not finish.

## Dependencies

The `need` line in each case declares every command it uses and is checked
before anything is created. A shell builtin satisfies it. `packages.json` maps
those commands to Debian 13 packages; any `awk` will do in place of `mawk`. No
compiler is needed.

## Smoke tests

```sh
python3 -B test_cases.py -v
WORKFLOW_BASH=/path/to/bash python3 -B test_cases.py -v
```

They cover syntax, declarations, repeatability under a changed environment with
only the declared tools on `PATH`, failure reporting, and cleanup. Cases with
missing dependencies are skipped, so check for skips. They need Python 3.11+ and
a system `/bin/bash`.

## Integration

1. Run each case with the reference shell and with the candidate, using `bash -s`
   and the script on standard input.
2. Require exit status 0 from both, then compare standard output byte for byte.
3. Supply `PATH` and a writable `TMPDIR` (default `/tmp`), and apply a timeout to
   the whole process group. Keep the default disposition for `SIGPIPE` and
   `SIGTERM`; `jobs-pipelines` asserts on both.

## Limitations

- The scripts are not a sandbox. They write only to a private temporary directory,
  which is removed on exit and on HUP, INT or TERM, but not on KILL.
- The temporary directory must allow executables, FIFOs, symlinks, hard links and
  Unix modes, and must not impose default ACLs.
- `make` recipes and installed programs run under `/bin/sh`, so they use external
  tools from `PATH` even when the candidate has builtins of the same name.
- Ownership, extended attributes, ACLs, sparse files, remote Git operations and
  interactive job control are not covered.

To add a case, copy the prelude unchanged, keep `main </dev/null` as the last
line so that commands cannot consume the script, and update `packages.json`.
