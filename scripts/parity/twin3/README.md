# Comparing three shells

`twin3.py` opens one tmux window with a live shell of each target and a line
below that sends the same command to all three:

    +-------------------+---------------------------+
    |                   | Debian VM                 |
    |                   +---------------------------+
    |  coding agent     | Bash OS VM                |
    |                   +---------------------------+
    |                   | Bash OS Pogoplug hardware |
    +-------------------+---------------------------+
    | twin3> input bar                              |
    +-----------------------------------------------+

It is separate from [twin](../test-parity.md): it has its own tmux session
(`bash-os-parity-live`), settings, history and logs. It does not start an agent,
commit, push or look for differences by itself.

It needs Python 3.10, tmux 3.2 and an [adapter](#the-adapter), a program of
yours that reaches the three targets. There is no shell on this computer to
fall back to.

## Start

```sh
mkdir -p -m 700 ~/.local/projects/bash-os/twin3
cp scripts/parity/twin3/config.example.json ~/.local/projects/bash-os/twin3/config.json
chmod 600 ~/.local/projects/bash-os/twin3/config.json      # then edit it
scripts/parity/twin3/twin3.py
```

Running it again returns to the window and puts back panes that are gone.
`:detach` (or the tmux key) leaves everything running. `:quit` ends the three
connections and the agent, after a question.

## The input bar

A line goes to the shells of all targets. They keep their state, so `cd`,
variables and functions last. A command gets `/dev/null` as input, and its
output appears in the panes when it ends. Then the bar shows how the results
differ from Debian's: standard output, standard error and the exit status, byte
for byte.

A word after `:` is for the explorer:

| Command | Effect |
| --- | --- |
| `:status` | Targets, running source trees when known, agent, timeout and log |
| `:use NAME...`, `:use all` | Choose the targets of the next commands |
| `:timeout [SECONDS]` | Time limit of a command |
| `:paste` | Type several lines as one command, ended by a line with one dot |
| `:live COMMAND` | Run it on the terminals without comparing, for full-screen programs |
| `:again [N]` | Run the last command, or command N, again |
| `:show [N]`, `:diff [N]` | Complete results, or complete differences |
| `:review` | Commands that differed, and the notes |
| `:note [#N] TEXT` | Add a note, on command N |
| `:log [on\|off]` | Where the logs are; `off` keeps commands out of logs and history |
| `:interrupt [NAME...]` | Send Ctrl-C to targets |
| `:reconnect NAME...`, `:reconnect all` | Open new connections with new shells |
| `:reset [NAME...]` | The same, without a name for all targets in use |
| `:rebuild [bash-os\|pogo]` | Build the local snapshot for one or both, then reconnect |
| `:update` | Select the latest stable release on both Bash OS targets |
| `:update --dev` | Select the newest versioned development branch |
| `:update --twin` | Match the recorded twin build, even after further edits |
| `:agent [NAME\|stop]` | Choose, change or stop the coding agent |
| `:focus NAME`, `:zoom [NAME]`, `:layout` | Go to a pane, show it alone, put all back in place |

The names are `debian`, `bash-os` and `pogo`, and `agent` for the window
commands. `: something`, with a space, is the shell's own `:` command.

Ctrl-C clears the line. While a command runs, the first one interrupts it on
the targets and a second one stops waiting for them.

You can also click into a pane and type there. The bar sends nothing while a
target is busy or has unsent text in its pane, so that the three stay in step.

### What is never repeated

A command is sent once. If a connection ends or a command passes the timeout,
the bar says so and does not send it again. A connection that ended stays that
way until `:reconnect`, `:reset`, or a successful build. When a target may have
taken a command but did not confirm it, the bar says that, too.

After the timeout a command gets Ctrl-C, and Ctrl-\ if needed. One that ignores
both is reported as still running. `:reconnect` gets out of that.

### Rebuild and update

Output is shown in the bar and kept in the log folder. The sessions go on during
the build. Only if it succeeds are the changed targets connected again, which
gives them new shells. Debian and the agent are never touched. Ctrl-C asks the
adapter to stop. A successful command returns after the new shells are
ready. The adapter chooses one Git tree for both architectures. See
[Updating Bash OS](../../../docs/updates.md) for the build and delivery steps.

## The coding agent

The left pane is empty until you type `:agent NAME` with a name from `agents` in
the settings. The program starts in `workdir`, exactly with the arguments given
there and without a prompt. Changing or stopping a running agent asks first.
Nothing typed in the bar goes to the agent.

An agent, or a script, can use the same three shells:

```sh
scripts/parity/twin3/twin3.py run 'printf abcd | basenc --z85'
scripts/parity/twin3/twin3.py run --json --targets debian,pogo - <script.sh
```

Status 0 means that all results are the same, 1 that some differ or nothing was
sent, and 3 that a target did not finish, timed out or was interrupted. Partial
output is still available in `:show`. `status`, `rebuild`, `update` and
`stop` exist here as well, see `twin3.py --help`.

## Settings

A JSON file, `~/.local/projects/bash-os/twin3/config.json`, or the one given with
`--config` or `$TWIN3_CONFIG`. It must be yours and writable only by you, since
it names programs to run. Argument lists are used as they are: `~`, `$` and
quotes have no meaning. Keep it outside Git.

| Name | Value |
| --- | --- |
| `adapter` | Argument list of the adapter, starting with an absolute path |
| `agents` | Object of names and argument lists |
| `agent` | Name of the agent to start with the window, default `null` for none |
| `workdir` | Folder in which agents start, default your home |
| `labels` | Object with other titles for `debian`, `bash-os` or `pogo` |
| `timeout` | Seconds for a command, default 60 |
| `capture_bytes` | Bytes kept of each output, default 262144. All of it is compared by size and checksum |
| `bar_rows` | Height of the input bar, default 8, less in a small window |
| `session` | Name of the tmux session |
| `state_dir` | Folder for history, logs and sockets |
| `tmux_socket` | Name of a separate tmux server, default `null` for the usual one |

## Logs

Each opening has a folder in `logs` below `state_dir`, private to you.
`commands.jsonl` has every command with all results, `differences.md` the
readable report of those that differed, and there is one file for each build.
Control characters of the targets are written out as `\xNN`. What you type in a
pane is not logged. Commands and their output are, so use `:log off` before one
that contains a secret, or type it in the panes.

## The adapter

The explorer runs it directly, without a shell, with these words after the
arguments from the settings.

**`connect TARGET`** runs on a terminal of its own with two more environment
variables, `TWIN3_TOKEN` (32 hexadecimal digits, new each time) and `TWIN3_INIT`
(the path of [target-init.bash](target-init.bash)). It starts a new Bash on the
target, on a terminal there, equivalent to

```sh
env TWIN3_TOKEN=... bash --noprofile --rcfile target-init.bash -i
```

and passes bytes both ways unchanged, with its own terminal in raw mode as
`ssh -tt` does it. It ends when that shell ends or cannot be
reached, and never offers another one. The init file reports the token from
inside the target. Before that nothing typed is passed on, except Ctrl-C.

The adapter can set `TWIN3_TREE` to the 40 lowercase hexadecimal digits
of the Git tree that built the executable it starts. The init file reports
it once and unsets it. Both `:status` and the `status` command show this
value until the connection ends. Command logs include the tree IDs and
the explorer warns if the two Bash OS shells report different trees.
Selecting another build only changes the ID after a reconnect.

Output is collected in `/tmp/twin3-UID` on the target, or below the folder in
`TWIN3_SCRATCH` if the adapter sets that in the target's environment. A small
separate filesystem is best, since a command can fill it before its timeout.

**`rebuild all`**, **`rebuild bash-os`**, **`rebuild pogo`**, **`update all`**,
**`update all --dev`** and **`update all --twin`** get no terminal and no input.
The adapter must reject unavailable snapshots. `all` means both Bash OS
targets. Status 0 says that new connections get the new build. With any other
status the open connections must still work.

## Limits

- Commands may have up to 64 KiB.
- `set -x` also shows the line with which a command was started. It is the same
  on all targets.
- The shells are interactive: aliases work, and Debian's Bash also reads
  `/etc/bash.bashrc` before the init file.
- Line numbers in messages start at 1 for each command. For this the explorer
  adds a few characters to `PS1`, which `echo "$PS1"` shows.
- A command that replaces `PROMPT_COMMAND` hides the prompt from the explorer.
  The target then looks busy until `:reconnect`.
- Some results differ for good reasons: process numbers, times, random data, and
  the processor of the hardware. Repeat a command before you report it.

## Tests

`tests/parity-twin3/check.py` uses stand-ins for the adapter and the agents. It
starts shells, so run it only in a disposable VM.
