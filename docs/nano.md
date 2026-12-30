# nano

The `nano` builtin works as GNU nano 8.4 does in Debian 13: the same options,
keys, menus, questions, messages and screens, `nanorc` files, the file browser,
several files at once, macros, anchors, lock files, backups and history.
`nano --help` lists the options and `^G` in the editor lists the keys. The names
`pico`, `editor` and `sensible-editor` start it too.

```sh
./build.sh --include nano,ts --name nano          # ts is a required companion
out/bash-nano -c 'PATH=; nano +12 notes.txt'
```

## What is different

- The help texts, those of `--help` as those of `^G`, are in words of their own.
- Colours are drawn for Bash, JSON, Markdown and TOML by the parsers of `ts`.
  The `syntax`, `color`, `header` and similar commands of a nanorc file are
  read and passed over; `nano -z` and `-Y` know the four languages.
- The spell checker of `^T ^S` and `F12` is a command that reads text and
  writes the words it does not know, one to a line. It is `$NANO_SPELLER` or
  `spell`; a missing one is told. The command of `--speller` and of the nanorc
  file edits the text itself, as in GNU nano.
- `^T^Z` cannot suspend the editor when the shell it runs in is interactive,
  as the program to stop would be that shell.
- When a message is the last one of several, or a burst of keys changes the
  screen more than once, a state in between may not be drawn.
- Emergency copies are written on SIGHUP and SIGTERM. The shell's own traps
  then run, and the command returns 128 and the number of the signal.
- `F13` and later function keys can be given a function in a nanorc file.

## How it is made

`loadables/nano.c` has the text itself, a piece table with a cache of the
lines, undo and redo, justification, spelling, completion, the terminal and
the rescue of the text. The parts around it are headers in `loadables/common/nano`:

| File | What it has |
|---|---|
| `nano-conf.h` | options, functions, menus, keys and nanorc files |
| `nano-view.h` | layout and drawing of the screen |
| `nano-ask.h` | the keyboard, escape sequences, macros, messages and questions |
| `nano-edit.h` | what the keys do |
| `nano-file.h` | reading, writing, backups, locks, history and several files |
| `nano-list.h` | the help and the file browser |
| `nano-tests.h` | the tests of these parts that need no terminal; not in a normal build |

The justification, the first terminal tests and the measurements of their time
are described in [opus-nano.md](opus-nano.md) and [sol-nano.md](sol-nano.md).

## Tests

| Test | What it checks |
|---|---|
| `tests/selftests.sh` | the parts of the editor, without a terminal: `nano selftest` and `nano selftest-NAME`, which only a build with `CPPFLAGS=-DBASHOS_SELFTESTS=1` has |
| `tests/opus-nano-pty.py` | justify, spell, completion, saving and options on a terminal; random paragraphs against GNU nano |
| `tests/sol-nano-pty.py` | bursts of keys, escape sequences, movement, signals, colours; random keys against GNU nano |
| `tests/nano-save.py` | what saving does to the file and its folder |
| `tests/astra-nano-rescue.py`, `tests/astra-nano-wait.py` | the emergency copy, and signals while a key is awaited |
| `tests/opus-nano-sanitize.sh` | the first three with ASan and UBSan |
