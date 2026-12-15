# Seeded text-processing differential

`textdiff.py` generates ordinary `cut`, `sort`, `uniq` and `paste` pipelines and
runs each one under two Bash binaries. Stdout bytes, stderr and exit status must
match. It needs Python 3.11+, Bash and coreutils, and no privileges or network.

## Usage

From the repository root, comparing a build's builtins with the host's tools:

```sh
python3 tests/parity-workflows/generate/textdiff.py \
    --bash-a /bin/bash --bash-b out/bash --path-b '' --require-builtin-b \
    --seed 1 --cases 500 --output /tmp/textdiff-findings
```

The first two lines of output show how each shell resolves each tool. With
`--path-b ''` B cannot fall back to the host's programs, and
`--require-builtin-b` makes a tool that is not a builtin a setup error. Without
them, a B that lacks a builtin would just run the same host program as A.

| Option | Purpose |
| --- | --- |
| `--case N` | Run only case N. A case depends on the seed, `--tools` and `--max-lines`, not on earlier cases. |
| `--tools cut,sort` | Use a subset, for example to set aside a known difference. |
| `--stderr message` | Ignore only a shell or path prefix before the tool name (default). |
| `--stderr exact`, `presence` | Compare raw bytes, or only whether there was a diagnostic. |
| `--timeout`, `--reductions`, `--max-findings`, `--max-lines` | Bounds: 5 s per execution, 500 attempts, 5 findings, 12 lines. |
| `--dry-run` | Print the generated scripts without running them. |

Exit status is 0 for agreement, 1 for a difference, and 2 for a setup error or,
when no difference was found, a case that timed out in both shells.

## Replay

A difference is run again, then reduced by removing stages, files, lines,
options and characters while the same fields still differ. It is saved as
`seed-S-case-N.sh` in the output directory, replacing a file of the same name.
The script creates its own fixtures in a temporary directory and removes them:

```sh
f=/tmp/textdiff-findings/seed-1-case-42.sh
timeout 10 /bin/bash --noprofile --norc -s <"$f"
TEXTDIFF_PATH= timeout 10 out/bash --noprofile --norc -s <"$f"
```

`TEXTDIFF_PATH` is the replay's equivalent of `--path-a` and `--path-b`; unset,
it means `/usr/bin:/bin`. The header comments record the seed and both results.

## Tests

```sh
python3 tests/parity-workflows/generate/test_textdiff.py -v
```

The tests use `/bin/bash` and temporary wrappers around it whose `uniq` or `sort`
is deliberately wrong, so they need no build of this project.

## Limitations

- Inputs are small, valid text: no NUL, CR, invalid UTF-8 or long lines. Only `C`
  and `C.UTF-8` are used. Non-ASCII words are left out of pipelines that cut by
  byte, which would split them.
- The only error cases are a missing operand and `sort -c` disorder. Invalid
  options are not generated.
- `pipefail` reduces a pipeline to one status, so two different failing stages
  with the same status look alike.
- Wording is compared literally. GNU tools use curly quotes in `C.UTF-8`; a
  builtin that prints ASCII quotes there is reported, if a message has any.
- Reduction is greedy: the result is small, not necessarily the smallest. A
  timeout is reduced with at most 20 attempts.
- The seed is reproducible for one Python version and one revision of the
  generator. Keep the saved script, not the seed, as a regression.
- Binaries run as the current user with a time and file-size limit, not in a
  sandbox. Use trusted builds only.

## Integration

Run the test file in the ordinary Python test stage. After a build, add the usage
command with a fixed seed and a fresh output directory; keep that directory as
an artifact when the status is 1. Scheduled runs can vary `--seed` and log it.

To add a tool, write a function returning a `Stage` and add it to `TOOLS`. Put
arguments the tool cannot run without in `required` and removable groups in
`options`. If it accepts only one operand, handle it as `uniq` is handled in
`generate` and `fewer_stages`.
