# Anatomy of a loadable

bash has had loadable builtins since 2.0: a shared object that defines a
function and a table entry, which `enable -f` adds to the running shell.
bash-os takes the same file and compiles it *into* bash, so the command is
there before the first prompt with nothing on disk to load. This page walks
through one loadable, `docs/tutorial/greet.c`, and the three ways to run it.

```
$ greet -n 2 -u bash
hello, BASH
hello, BASH
$ help greet | head -1
greet: greet [-n TIMES] [-u] [NAME]
```

## The four parts of a builtin

Open [`docs/tutorial/greet.c`](tutorial/greet.c) alongside this guide.
The example shows the four parts of a typical loadable.

**1. The entry point** — `int greet_builtin (WORD_LIST *list)`. bash calls it
with the command's arguments as a linked list of words; `list->word->word` is
the first argument's text, `list->next` the rest. It runs *inside the shell
process*: no fork, no exec, `$?` is whatever it returns.

**2. Option parsing** — bash's own `internal_getopt (list, "n:u")` walks the
list like `getopt(3)`: a letter followed by `:` takes an argument, delivered
in `list_optarg`. After the loop, `loptend` is the list with the options
removed, so `list = loptend` leaves only the operands. `CASE_HELPOPT` makes
`--help` print the long documentation; `builtin_usage ()` prints the one-line
usage on a bad option, and `EX_USAGE` (2) is the conventional status for it.

**3. The work** — plain C. Output goes to the shell's `stdout`; flush it
before returning so it stays ordered with the script's own `echo`. Report
problems with `builtin_error ("...")`, which prefixes the builtin's name the
way bash does for its own commands.

**4. The status and the table entry** — the return value becomes `$?`;
`EXECUTION_SUCCESS` is 0 and `EXECUTION_FAILURE` is 1. `sh_chkwrite (status)`
turns a failed write on stdout (a closed pipe) into a failure. Then two
definitions bash looks for by name:

```c
char *greet_doc[] = { "Print a greeting.", "", "...", (char *)NULL };   /* help greet */
struct builtin greet_struct = {
  "greet", greet_builtin, BUILTIN_ENABLED, greet_doc, "greet [-n TIMES] [-u] [NAME]", 0
};
```

`enable -f` looks up `NAME_struct` in the shared object. For a compiled-in
command, `build.sh` builds a row from `NAME_builtin`, `NAME_doc` and the
short help in the selection list. It replaces hyphens and dots with
underscores in C identifiers. For example,
[`sensible-editor.c`](../loadables/sensible-editor.c) defines
`sensible_editor_builtin` and `sensible_editor_doc`. The command name in
the shell stays `sensible-editor`.

## Running it three ways

### As a shared object, for iteration

Build bash-os once (`./build.sh`) so `build/bash-5.3/` holds the configured
headers, then compile against them and load the result into a running shell:

```sh
BT=build/bash-5.3
cc -fPIC -shared -DHAVE_CONFIG_H -I$BT -I$BT/include -I$BT/builtins \
   docs/tutorial/greet.c -o greet.so
out/bash -c 'enable -f ./greet.so greet; greet -u you; type -t greet'
```

`type -t` says `builtin`. Edit, recompile, `enable -d greet; enable -f` again:
the loop is seconds.

### Compiled in

For a local experiment, point `EXTRA_LOADABLES` at the tutorial directory.
The following build selects just `greet` alongside Bash's native builtins.

```sh
EXTRA_LOADABLES=docs/tutorial ./build.sh --include greet --name tutorial
out/bash-tutorial -c 'PATH=; greet; type -t greet'
```

For custom short help, select the command from a list as
[`tests/tutorial.sh`](../tests/tutorial.sh) does.

```sh
mkdir -p out
printf 'greet|greet [-n TIMES] [-u] [NAME]\n' > out/mine.list
EXTRA_LOADABLES=docs/tutorial ./build.sh --list out/mine.list
out/bash-mine -c 'help greet'
```

For a permanent addition to `full`, put `NAME.c` in `loadables/` and add
`NAME|SHORT-DOC` to [the full list](../config/bash-loadables.list).
Check the [profile and dependency rules](build-profiles.md#exact-inclusion-lists),
add a [reference mapping](parity-debian.md) and [tests](../tests/loadable-parity/FORMAT.md),
then [refresh the catalog](loadables-status.md#refreshing-the-table).

A header that other commands can use goes into `loadables/common/`. A command
that is split into several headers of its own has them in a folder there,
`loadables/common/NAME/`, and includes them with it, also from one to another:
`#include "NAME/part.h"`. The build copies `common/` with these folders beside
the command sources, so the names are the same in the tree and in the build.

### As part of a userland

`./build.sh --static` puts the shell and every selected builtin in one
executable. [`tests/rootfs-smoke.sh`](../tests/rootfs-smoke.sh) runs a script
with that binary in a minimal root filesystem. To include the tutorial
command alongside the standard userland in `out/bash-tutorial-static`, run

```sh
EXTRA_LOADABLES=docs/tutorial ./build.sh --profile full --include greet --static --name tutorial
```

## Things a builtin must remember

A loadable is not a program. The process it runs in is the user's shell, and
on a bash-os device it may be PID 1 for months.

- **Free what you allocate and close what you open.** A leak per call is a
  leak per loop iteration. The `gcc -fanalyzer` pass in review looks for
  exactly this.
- **Never call `exit()`.** That is the shell exiting. Return a status.
- **Do not keep state in globals across calls** unless it is meant to be a
  daemon's state (`bashsyslogd`, `httpd` do this deliberately).
- **Reset your getopt.** `reset_internal_getopt ()` before the loop, every
  call.
- **Check for bash's own names.** A loadable named `false` collides with the
  builtin bash already has; the table is one namespace.

- **Standard output is block buffered** while a builtin that stands in for a
  program runs and stdout is not a terminal
  (`patches/utility-stdout-buffer.patch`). The shell writes the buffer when the
  builtin ends, before `builtin_error`, and before a `fork`; a forked child gets
  a line-buffered stdout. Call `fflush (stdout)` before waiting for something
  where the program does, before writing to the descriptor with `write`, and
  before printing to `stderr` directly if the program uses gnulib's `error`. A
  child that carries on as the command calls `bos_stdout_block`
  (`loadables/common/stdout-block.h`) and flushes before `_exit`.

## Reading further

Start with [`arch.c`](../loadables/arch.c) for a small standalone command.
[`dir.c`](../loadables/dir.c) shows how to reuse [`ls.c`](../loadables/ls.c)
with different defaults. Its `requires` entry in
[`config/helpers.json`](../config/helpers.json) makes the build check that
`ls` is selected too.

[`stat.c`](../loadables/stat.c) combines option parsing, formatted output,
per-file errors and an associative-array result. For a native Bash builtin,
compare `build/bash-5.3/builtins/echo.def` after a build.
