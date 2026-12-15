# Terminal workflows

`replay.py` runs short `less` sessions on a local pseudo-terminal and checks the
decoded screen. It needs no VM and no root. It works with a shell that has a
builtin `less`, or with Bash and Debian's external `less`.

Requires Debian 13 with Python 3.11+, `bash`, `less`, `coreutils` and
`python3-pyte` (already in `tests/parity-debian/packages.list`).

## Usage

From the repository root:

```sh
cd tests/parity-workflows/terminal
python3 replay.py /bin/bash                              # Debian less
python3 replay.py --less builtin ../../../out/bash       # candidate builtin
python3 replay.py --less external ../../../out/bash      # candidate shell, Debian less
python3 replay.py --case resize-live /bin/bash           # one case
python3 replay.py --list /bin/bash

python3 test_replay.py -v                                # cases and driver tests
PARITY_SHELL=../../../out/bash PARITY_LESS=builtin python3 test_replay.py -v
```

`--less auto` (the default) uses whichever `less` the shell finds and prints which
one that was. Name the kind in automation, so that a missing builtin cannot fall
back to Debian's `less`. The exit status is 0 for success, 1 for a failed case and
2 for a setup or usage error. A failure prints the unmet condition and the screen.

## Cases

Single behaviours are already covered by `tests/less-*.py` and by the VM suites
`terminal.json`, `migration-terminal-less.json` and
`migration-terminal-less-options-repair.json`. These cases run them as sessions,
locally, and add what the last column names.

| Case | Adds to existing coverage |
| --- | --- |
| `navigation-quit` | one session of all movements, with the prompt row and exit status |
| `search-forward` | the search text on screen after each edit; `N` past the first match |
| `search-reverse` | an edited `?` pattern; `n` twice, then `N` |
| `search-cursor-edit` | default left-arrow editing inside the search text |
| `options-one-screen` | `-F` with `-N`, returning to the shell without a key |
| `options-combined` | `-F -N -S` together on a long file with a wide line |
| `option-n` | GNU `-N -n`; the builtin's `-n 10` overlaps a VM case |
| `resize-live` | width changes with `-S`, as well as height |
| `modes-restored` | non-default terminal modes survive `less` |
| `winch-trap-restored` | the trap before and after `less`, with a resize inside it |
| `read-e-after-less` | visible `read -e` editing after `less` has quit |

Every case also requires exit status 0, the original terminal modes and no
leftover processes.

## How waiting works

Cases may only send input, resize, and wait for a screen or terminal-mode
condition. `settle_ms` and `quiet_ms` steps are refused. Each wait ends as soon as
its condition holds, and the whole case has one limit (`--timeout`, 15 s by
default). A resize first reads pending output until 30 ms pass without any, so
that it is decoded at the old size; no check depends on that interval.

## Limitations

- The expected screens follow the existing suites' `less` 668 results and the GNU
  manual. Each run checks one shell; there is no side-by-side comparison.
- `-n` means different things: line numbers off in GNU `less`, page height in the
  builtin. `option-n` checks each meaning separately and does not claim parity.
- Only text, rows and terminal modes are checked, not colour or highlighting.
  pyte has no alternate screen, so restoring the previous screen is not checked.
- `TERM` is always `xterm-256color` and the locale is always `C.UTF-8`.
- `winch-trap-restored` clears its counter after `less`, because a resize inside
  `less` may or may not reach the shell's trap, depending on the kind of `less`.
- Shell job control is not covered here; see the `bash-job-*` cases in
  `terminal.json`.
- `run_case()` kills every remaining child of the calling process. Run it in a
  process with no other children, one case at a time.

## Integration

Nothing calls these tests yet. To add them to a runner, run `test_replay.py` once
with `/bin/bash` as the reference and once with the candidate. Check the reference
first: if it fails, fix the expectation or the environment before reading the
candidate's result.

To add a case, append it to `cases()` in `less_cases.py`. Follow each input with a
wait for something the previous screen did not show. The steps are valid VM suite
steps, so a case can move to `tests/parity-vm/suites/` once it has the metadata
required there (`loadable`, `group`, `driver`, `covers`).

The driver imports `terminal.py` and reuses its session, wait and cleanup
functions, so changes to those need a run of `test_replay.py`.
