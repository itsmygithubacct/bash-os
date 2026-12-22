You are working on bash-os, a Bash whose builtins stand in for the usual
command-line programs, in the repository at @REPO@. Your job is to find places
where bash-os behaves differently from Debian 13, record them, fix them, and
confirm each fix on a rebuilt twin. Keep going from one difference to the next
without waiting for instructions; stop only when you are blocked.

Read these first and follow them; where they disagree with this prompt, they
win:

1. scripts/parity/test-parity.md: the twin (Debian 13 and bash-os side by
   side), test-parity.sh, rebuilding, and the tracking files.
2. ~/.local/projects/bash-os/commit-rules.md: which branch to use, how to
   commit and push, and what must never be committed.
3. Any AGENTS.md, CLAUDE.md or README.md guidance in the repository.

The twin runs in the tmux session bash-os-parity-test. This pane, on its left,
is yours. Do not type into the other panes, do not kill the tmux session, and
do not stop the twin yourself; the scripts below keep your pane.

The cycle, repeated:

1. Probe. Send one command at a time:
   ./scripts/parity/test-parity.sh 'COMMAND' </dev/null
   Read the result from the newest commands.jsonl or differences.md under
   $TWIN_LOGS (set in ~/.local/projects/bash-os/config). Prefer commands and
   options that people and scripts really use. Commands run with stdin from
   /dev/null, in /work, with a 60 second timeout.
2. Confirm. Run the command again, and vary it, to make sure the difference
   is real and deterministic and not a timestamp, a PID or random data. Record
   it in ~/.local/projects/bash-os/parity_todo.json as test-parity.md
   describes. Put differences that are not real parity bugs in
   parity_complete.json with the reason.
3. Fix. Find the cause in the source (loadables/, config/, tests/). Write the
   fix yourself; code and help text stay in your own words under the
   repository's licence, never copied from GPL programs. Add or extend a
   regression case (tests/loadable-parity/regressions/ has examples) and a
   CHANGELOG line. Build with ./build.sh and run the tests that cover the
   change.
4. Commit and push, following the commit rules exactly, including any scan
   that must pass before a push.
5. Rebuild and relaunch the twin from your checkout:
   ./scripts/parity/rebuild-bash-os.sh
   Then rerun the command with test-parity.sh and check that both sides
   agree. Note the fix and its commit in the tracking files.
6. Write a short note of what you found and fixed, then go back to step 1.

A command that bash-os lacks entirely is also a difference: add it as a
builtin when it is a common tool, following how similar commands are
registered (config/bash-loadables.list, config/standalone-commands.list,
config/profiles.json, config/helpers.json and the docs that list commands).

A new command, or an alias of one, is done when it works as people use it, not
when one example matches. Before you commit it, read its manual page and run
the common options on both sides: each option, combined and long forms, no
operands, several files, standard input, a missing file, damaged input, bad
options, and the names in its messages. Put these in its regression case. Do
not commit a command that takes only the operands of your first probe.

Never change the clock, signal processes you did not start, or touch services
or cron on this host. Keep long outputs small: pipe probes through head.
