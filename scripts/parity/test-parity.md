# Comparing commands with Debian

`test-parity.sh` starts the `bash-os-parity-test` tmux session if missing,
waits for the twin prompt and checks both Docker containers over SSH.
Run it without arguments to prepare the session. With a command, it sends
the command to the input pane and returns before the comparison finishes.

```sh
./scripts/parity/test-parity.sh 'some command'
```

After editing bash-os, run `./scripts/parity/rebuild-bash-os.sh` before
retesting. A successful rebuild clears both containers' shell state and
`/work` files. See [Rebuild after editing bash-os](#rebuild-after-editing-bash-os).

Use single quotes around the command so the local shell passes it intact. The
command runs in persistent Debian 13 and bash-os shells. It receives `/dev/null`
as stdin and is stopped after 60 seconds by default. Shell state and files in
`/work` persist between commands. `/work` is a tmpfs limited to 2 GB in each
container; it uses memory on the Docker host only as files fill it.

Only one caller works with the session at a time. While the twin builds its
images, which can take many minutes, a second `test-parity.sh` waits for the
first, up to `TWIN_READY_TIMEOUT`, without printing anything.

Check the tmux panes to see the live output:

```sh
tmux capture-pane -pt bash-os-parity-test -S -30
```

Lines typed in the input pane that start with `:` control the twin itself:

| Command | Effect |
| --- | --- |
| `:timeout SECONDS` | Change the timeout for the following commands |
| `:note TEXT` | Add a note to `commands.jsonl` and `differences.md` |
| `:diffs` | Count the commands that differed and name `differences.md` |
| `:reset` | Restart both shells; files in `/work` stay |
| `:show [N]` | Print both results of command N, by default the last |
| `:again` | Run the last command again |
| `:help` | List these commands |
| `:quit` | End the session |

When a command differs, the input pane prints a short diff under the
`differs` line, Debian's lines with `-` and bash-os's with `+`. The arrow keys
recall earlier commands, kept across sessions in `$TWIN_LOGS/.history`.

The wrapper uses the `twin` launcher beside it. The example above runs from
the repository root. Use `./test-parity.sh` from this directory.

## Run an agent beside the twin

`parity-agent.sh` opens a coding agent in a pane on the left half of the
`bash-os-parity-test` session, with the twin's three panes on the right, and
starts the twin when it is not running:

```sh
./scripts/parity/parity-agent.sh claude     # or codex, grok, pi
./scripts/parity/parity-agent.sh --loop codex
./scripts/parity/parity-agent.sh grok 'Start with the text tools.'
```

The agent gets `scripts/parity/agent-prompt.md`, with any extra words added:
read this guide and the commit rules, then repeat a cycle of probing with
`test-parity.sh`, recording a real difference in the tracking files, fixing
it, committing and pushing, rebuilding with `rebuild-bash-os.sh` and
confirming the fix. The agent runs with its approvals turned off, so use it
only in a checkout and on a host where that is acceptable.

By default the agent runs interactively and keeps going on its own. With
`--loop [N]` each cycle is a separate non-interactive run with fresh context,
N times or until `~/.local/projects/bash-os/agent.stop` exists (touch it to
stop after the current cycle). `--prompt FILE` replaces the prompt,
`--replace` closes an agent pane that is already open, and
`PARITY_AGENT_CMD` runs another program, with the prompt as its last
argument.

A rebuild or `twin stop` replaces only the twin's panes and leaves the agent
running. `test-parity.sh` finds the input pane by its title, so the agent
pane does not change how commands are sent.

## Rebuild after editing bash-os

Run these commands from the repository root to rebuild and try a command
against the new candidate.

```sh
./scripts/parity/rebuild-bash-os.sh
./scripts/parity/test-parity.sh 'printf "abcd" | basenc --z85'
```

The rebuild uses the checkout containing the wrapper. To use another checkout,
run `./scripts/parity/rebuild-bash-os.sh /path/to/checkout`. The snapshot uses
the current working files for candidate build inputs, including new nonignored
files in source directories such as `loadables/`. It leaves your staging area
and branch unchanged. Twin sends the snapshot to the configured Docker host
and runs Docker build even if the candidate tag exists. Docker can reuse layers.

Twin reuses the previous Debian image while `Dockerfile.parity`, its package
list and its package snapshot stay the same. Otherwise it builds a new one, which
takes longer. A failed build leaves the existing
session running. Once the build succeeds, twin replaces both containers,
**discarding shell state and temporary files in both /work directories**.
The wrapper waits for the new prompt and running containers. The pane title
shows `commit+snapshot`. The session log directory contains `build.log` and
`session.json` with the full snapshot ID.

### Old work on the build host

With `ARCHIVE_DIR` set, every rebuild ends by starting
[archive_old.py](archive_old.py) in the background on the Docker host. Stopped
containers and folders that match your patterns and were left alone for
`ARCHIVE_DAYS` are packed into `ARCHIVE_DIR`, compared with the archive, and only
then removed. `INDEX.tsv` there lists each archive with the command that
restores it. Twin images that no container uses, and twin build cache unused for
`ARCHIVE_CACHE_HOURS`, are deleted, since they can be built again. Nothing
happens when `ARCHIVE_DIR` is missing or is not on another disk.

```sh
./scripts/parity/archive_old.py --dry-run   # what would go
./scripts/parity/archive_old.py --log       # what went
```

## Commit rules

Before committing parity changes, read `~/.local/projects/bash-os/commit-rules.md`.
On a new installation, the first run of `test-parity.sh` or `twin` creates an
empty file there. Add your local commit rules to it. Existing rules are
preserved across runs and rebuilds.

## Local configuration

Copy [test-parity.config.example](test-parity.config.example) to
`~/.local/projects/bash-os/config` and edit the Bash assignments there.
Keep this file outside Git with permissions `600`. Supply these settings in
the file or through the environment.

| Variable | Value |
| --- | --- |
| `TWIN_HOST` | SSH host running Docker |
| `GATE` | Directory containing the clean checkout at `merge/os` |
| `TWIN_LOGS` | Local directory for twin session logs |
| `TWIN_READY_TIMEOUT` | Optional prompt wait in seconds, default 3600 |
| `TWIN_TIMEOUT` | Optional per-command timeout in seconds, default 60 |
| `TWIN_WORK_SIZE` | Optional size limit of each `/work` tmpfs, default `2g`; also `512m` or `10%` |
| `ARCHIVE_DIR` | Optional existing folder on another disk of the Docker host for old work |
| `ARCHIVE_DAYS` | Optional days without use before something counts as old, default 7 |
| `ARCHIVE_CONTAINERS`, `ARCHIVE_FOLDERS` | Optional patterns of container names, and of folders below the home folder there |
| `ARCHIVE_IMAGE` | Image with `tar` and `zstd`, needed for `ARCHIVE_FOLDERS` |
| `ARCHIVE_CACHE_HOURS` | Optional hours to keep unused twin build cache, default 24 |

The twin reads `TWIN_TIMEOUT` and `TWIN_WORK_SIZE` when it starts. To change
them, run `./twin stop SESSION` and start a new session.

## Verify a reported difference

The twin session writes its logs under `$TWIN_LOGS/<session>/`. Find the
active session ID in the tmux input pane title. `commands.jsonl` stores each
command and the full Debian and bash-os results as JSON. Each entry includes
`differs` (the differing fields), each side's `stdout`, `stderr` and `rc`, and
the command. `differences.md` contains a readable report for commands that
differed. The pane logs show output but may contain terminal formatting codes.

Only add reproducible behavioral mismatches to `parity_todo.json`. Two common
sources of expected differences are worth checking first.

- **Random output.** Two runs of `sort -R` can produce different orders even
  when both commands work correctly. Compare the sorted results to check that
  both preserved every input line, including duplicates. Also account for
  timestamps, process IDs and scheduling when comparing other commands.
- **Version branding.** The `--version` output intentionally identifies
  bash-os. Ignore wording that identifies the implementation. Still investigate
  unexpected behavior such as a nonzero exit status when Debian succeeds.

Repeat or reformulate the case to isolate any remaining difference, then
compare stdout, stderr and exit status in `commands.jsonl`.

## Track results

Run `./scripts/parity/twin list` from the repository root to see build
numbers alongside session IDs. The counter starts at 1 and lives in
`~/.local/projects/bash-os/current_build.json` with the revision, image IDs
and sessions for the current build.

When both shells start after an explicit rebuild, twin archives the previous
build's tracking files and starts two empty JSON arrays. This happens even
when Docker reuses the same images. An ordinary restart keeps the current
number and logs unless either image ID changes. Failed Docker builds leave
the counter and logs in place.

For example, after build 2 starts, find build 1 under
`~/.local/projects/bash-os/prior_builds/build-000001/`. It contains
`parity_todo.json`, `parity_complete.json` and `build.json`. Use the session
IDs in `build.json` to find the original command logs under `$TWIN_LOGS`.
Review archived todo entries when retesting fixes on a new build.

The personal tracking files are outside the git repository:

- `~/.local/projects/bash-os/parity_todo.json` — verified, deterministic
  parity differences that need investigation.
- `~/.local/projects/bash-os/parity_complete.json` — comparisons reviewed and
  determined not to be actionable parity differences, including incidental
  random variation.

Keep both files valid JSON arrays. For a todo entry, record the command, the
differing field, Debian and bash-os values, and a short explanation. If a
candidate difference turns out to be run-dependent or otherwise not a true
parity mismatch, move its record from `parity_todo.json` to
`parity_complete.json`.

## Notes

How commands are compared:

- Both shells call themselves `bash` in their messages, as a login shell
  would, so `bash: line 3: x: command not found` reads the same on both sides.
  Line numbers count the lines sent in the session and match while both shells
  have lived equally long.
- Output is compared byte for byte, by size and checksum. Bytes that are not
  UTF-8 appear as `\xNN` in the logs. Only the first MiB of each stream is
  logged; `commands.jsonl` then gives the full size as `stdout_bytes` or
  `stderr_bytes`.
- A command that passes the timeout is killed with everything it started. If
  its shell cannot go on, as with a builtin `sleep` or `read`, both shells
  restart, so the next command meets the same state on each side. When both
  sides time out, stderr is not compared: it holds the shells' own `Killed`
  job lines with process IDs. Variables and
  the current directory are lost; files in `/work` stay.

The twin compares the images built for the session's recorded commit. Confirm
the bash-os commit in the session header or `session.json` when the tested
version matters.

If either container has stopped or the launcher has exited, the wrapper
recreates the pair once. This discards both shells' state and temporary files
in `/work`. If SSH or Docker cannot report container status, the wrapper exits
with an error and leaves the session intact.
