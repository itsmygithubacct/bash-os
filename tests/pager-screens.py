#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""less, more and watch: the screens after each key are the ones Debian's
less 668, more (util-linux 2.41) and watch (procps-ng 4.0.4) show.

The cases are below; the screens, in pager-screens.json, were recorded from
the Debian 13 programs with --record, which runs the same cases with the
system's commands.

Usage: python3 tests/pager-screens.py [--record] [BASH] [NAME...]"""

import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, str(Path(__file__).resolve().parent))
from pager_screen import play

RECORDED = Path(__file__).with_suffix(".json")
LEFT, RIGHT = "\x1b(", "\x1b)"

# (name, command, keys), with the terminal's size and variables after them.
CASES = [
    # r134-a5-006: lines longer than the screen are read row by row.
    ("long line, j and k", "less one", ["j", "j", "k", "\r", "y"]),
    ("long line, space and b", "less one", [" ", " ", " ", "b", "b", "b"]),
    ("long line, d and u", "less one", ["d", "d", "u", "u", "u"]),
    ("long line, G k b g", "less one", ["G", "k", "k", "b", "g"]),
    ("long line, counts", "less one", ["3j", "5k", "2 ", "3g", "2d", "d"]),
    ("long line, percent", "less one", ["50%", "25p", "0%"]),
    ("long line, mark", "less one", ["jjma", "G", "'a", "''"]),
    ("folded lines", "less mix", ["j", "j", "j", "j", "k", " ", "b", "G", "k"]),
    ("folded lines, search", "less mix", ["/tail5\r", "n", "N", "?L2\r"]),
    ("folded lines, sideways", "less mix", [" ", "\r", RIGHT, RIGHT, LEFT, LEFT]),
    ("folded lines, left", "less mix", [" ", LEFT, LEFT, LEFT]),
    ("folded lines, ESC-{", "less mix", [" ", "\x1b{", "j"]),
    ("folded lines, -S", "less mix", [" ", "-S\r", "j", "-S\r"]),
    ("folded lines, J", "less mix", ["J", "J", "G", "J", "k"]),
    ("word wrap", "less --wordwrap words", ["j", " ", "b", "G"]),
    ("no number 0", "less num", ["0j", "0 ", "0d", "0k"]),
    # r134-a5-007: a line's number is on each of its rows.
    ("-N", "less -N mix", ["j", "j", " ", "b", "G"]),
    ("-N, one line", "less -N one", [" ", "j", "G"]),
    ("-N -J", "less -N -J mix", ["j", "ma", " "]),
    ("-J, a mark in a line", "less -J mix", ["jjma", "j", "jmb", "g"]),
    ("-J, matches off the screen", "less -S -J mix", ["/xx\r", RIGHT, "/tail4\r", "-S\r"]),
    ("numbers wider than their column", "less -N --line-num-width=1 mix", [" ", "j"]),
    ("numbers with no column", "less -N --line-num-width=0 mix", ["j"]),
    ("a search shifts to its match", "less -S mix", ["/tail3\r", "/tail6\r", "n"]),
    ("-N and -S", "less -N -S mix", ["j", RIGHT]),
    # r134-a5-008
    ("G in a short file", "less short", ["G", "g", "j", "k"]),
    ("G in a short file, -N", "less -N short", ["G"]),
    ("G in an empty file", "less empty", ["G", "j"]),
    # r134-a5-009
    ("no such file", "less missing short", ["\r", ":p", "=", "\r"]),
    ("only a missing file", "less missing", []),
    ("a directory", "less d short", ["\r", "="]),
    ("unknown options", "less --foo -Z short", ["\r", "j"]),
    ("no number after -b", "less -bad short", ["\r", "="]),
    ("$ in LESS", "less num", [" "], {"env": {"LESS": "N$-P%lb$$-M"}}),
    ("number, then options", "less -z5N num", [" ", " "]),
    ("-NUMBER", "less -4 num", [" ", "b"]),
    ("no number after --window", "less --window x num", ["\r"]),
    ("+ after options", "less -N+5g num", ["j"]),
    ("LESS, number and options", "less num", [" "], {"env": {"LESS": "-z3N$-M"}}),
    # r134-a5-010
    ("binary file, no", "less bin", ["n"]),
    ("binary file, yes", "less bin", ["y", "="]),
    ("binary file among others", "less short bin", [":n", "n", "="]),
    # r134-a5-011
    ("Tab completes a name", "less num", [":e", "sh\t", "\r"]),
    ("Tab, several names", "less num", [":e", "name\t", "\t", "\t", "\r"]),
    ("Tab and back", "less num", [":e", "name\t", "\t", "\x1b\t", "\r"]),
    ("^L lists the names", "less num", [":e", "name\x0c", "\r"]),
    # r134-a5-012
    ("TERM unknown", "less num", ["\r", " "], {"env": {"TERM": "nosuchterm"}}),
    ("TERM dumb", "less num", ["\r", " ", "j"], {"env": {"TERM": "dumb"}}),
    # r134-a5-013
    ("-w", "less -w num", [" ", "j", " ", "5g", "="]),
    ("-w, search", "less -w num", [" ", "/line 30\r", "b"]),
    ("-w, folded", "less -w mix", [" ", "-N\r", " "]),
    ("-W", "less -W num", ["3\r", "j", "4j"]),
    # r134-a5-014
    ("V", "less num", ["V", "\r", "V", "j"]),
    ("options and their messages", "less num", ["-N\r", "-N", "\r", "_N", "\r", "-+N", "\r"]),
    ("_ on a short page", "less short", ["_", "N"]),
    ("-+ and -! on a short page", "less -N short", ["-+N", "\r", "-!N", "\r"]),
    ("long option name", "less num", ["--LINE-N", "\r", "\r"]),
    # r134-a5-015
    ("number, colon and prompts", "less num", ["12", "\x7f", "j", ":", "\x7f", ":f", "\r"]),
    ("-M and -m", "less -M num", [" ", "G", "-m", "\r"]),
    # other commands near these
    ("filter", "less num", ["&9\r", "n", "j", "&\r", "n"]),
    ("filter, no match", "less num", ["&zz\r", "\r", "&\r"]),
    ("search, not found", "less num", ["/zz\r", "\r", "n"]),
    ("header", "less --header=2 num", [" ", "j", "G", "/line 3\r"]),
    ("header, search on the first page", "less --header=2 num", ["/line 1\r", "n"]),
    ("header columns", "less --header=0,3 mix", ["j", RIGHT, "/tail6\r"]),
    ("tab stops of 0", "less -x4 control", ["-x0\r", "_x", "\r", "-x3\r"]),
    ("-j5", "less -j5 num", ["20g", "/line 33\r", "''"]),
    ("the size changes", "less num", [" ", (8, 30), "j", (12, 50)]),
    ("wide characters", "less wide", ["j", " ", "G"]),
    ("-R colors", "less -R color", ["j", " ", "G"]),
    ("control characters", "less control", ["j", " "]),
    # r134-a5-016
    ("v starts ed at the line", "less num", ["5g", "v", ".=\r", "q\r", "\r"],
     {"env": {"VISUAL": "ed", "EDITOR": "ed"}}),
    ("more, v", "more num", [" ", "v", ".=\r", "q\r", "q"], {"env": {"VISUAL": "ed"}}),

    # r134-a5-017 to 026
    ("more, space", "more num", [" ", " ", "\r", "d", "q"]),
    ("more, ^C", "more num", [" ", "\x03"]),
    ("more, no file", "more", []),
    ("more, bad options", "more --foo num", []),
    ("more, missing files", "more missing short d", []),
    ("more, b", "more num", [" ", " ", "b", "b", "b"]),
    ("more, f", "more num", ["f", "2f", "q"]),
    ("more, s", "more num", ["s", "3s", "q"]),
    ("more, counts", "more num", ["3\r", "\r", "5 ", " ", "4z", " ", "q"]),
    ("more, d keeps its count", "more num", ["3d", "d", "q"]),
    ("more, files", "more num short mix", [":n", ":p", ":n", " ", "q"]),
    ("more, no file before", "more num short", [":p", "q"]),
    ("more, :f and =", "more num", [":f", "=", " ", "=", "q"]),
    ("more, search", "more num", ["/", "line 2\r", "n", "'", "q"]),
    ("more, search not found", "more num", ["/", "zzz\r", " ", "q"]),
    ("more, +/PATTERN", "more +/zzz num", []),
    ("more, +/PATTERN found", "more +/30 num", [" ", "q"]),
    ("more, +LINE", "more +20 num", [" ", "q"]),
    ("more, ^L", "more num", [" ", "\x0c", "q"]),
    ("more, folded lines", "more mix", [" ", "\r", "\r", "b", "q"]),
    ("more, -d and a bad key", "more -d num", ["x", " ", "q"]),
    ("more, -s", "more -s blank", [" ", "q"]),
    ("more, -c", "more -c num", [" ", "\r", "q"]),
    ("more, -p", "more -p num", [" ", "q"]),
    ("more, -n 4", "more -n 4 num", [" ", "q"]),
    ("more, -4", "more -4 num", [" ", "q"]),
    ("more, form feeds", "more feed", [" ", " ", " "]),
    ("more, form feeds, -l", "more -l feed", [" ", " "]),
    ("more, short file", "more short", []),
    ("more, pipe", "cat num | more", [" ", "\r", "q"]),
    ("more, !", "more num", ["!", "echo hi\r", "q"]),
    ("more, control characters", "more control", [" ", "q"]),

    # r134-a5-027 to 029
    ("watch, long output", "watch -t -n 60 cat num", ["q"]),
    ("watch, title", "watch -n 60 cat short", []),
    ("watch, the screen comes back", "echo before; watch -t -n 60 cat short", ["\x03"]),
    ("watch, long lines", "watch -t -n 60 cat mix", []),
    ("watch, -w", "watch -t -w -n 60 cat mix", []),
    ("watch, colors", "watch -t -n 60 cat color", []),
    ("watch, -C", "watch -t -C -n 60 cat color", []),
    ("watch, tabs and returns", "watch -t -n 60 cat control", []),
    ("watch, wide characters", "watch -t -n 60 cat wide", []),
    ("watch, comma interval", "watch -n 60,5 cat short", []),
    ("watch, no command", "watch -n 2 2>&1 | head -1", []),
    ("watch, bad interval", "watch -n x cat short", []),
    ("watch, -g", "watch -t -g -n 0,2 'echo x >> grow; cat grow'", []),
    ("watch, -e", "watch -t -e -n 60 'echo no; exit 3'", ["x"]),
    ("watch, -x", "watch -t -x -n 60 echo 'a;' 'b  c'", []),
    ("watch, -q", "watch -t -q 2 -n 0.2 cat short", []),
    ("watch, the size changes", "watch -t -n 60 cat num", [(6, 30), (12, 50)]),
    ("watch, -d", "watch -t -d -n 2 'echo x >> grow; cat grow; echo end'", [2.2]),
]


def make_files(root):
    """The files the cases show, the same on every run."""
    def write(name, text):
        (root / name).write_bytes(text if isinstance(text, bytes) else text.encode())
    write("one", "START " + " ".join(f"word{i}" for i in range(120)) + " END\nnext\nlast\n")
    write("mix", "".join(f"L{i} " + "x" * (i * 13 % 90) + f" tail{i}\n" for i in range(1, 41)))
    write("num", "".join(f"line {i}\n" for i in range(1, 61)))
    write("short", "a\nb\n")
    write("empty", "")
    write("bin", b"\0\1\2\3bin\377\376\n" * 40)
    write("words", "".join(f"{i} the quick brown fox jumps over the lazy dog and runs away\n"
                           for i in range(1, 20)))
    write("wide", "".join(f"{i} " + "日本語" * 9 + "\n" for i in range(1, 12)))
    write("color", "".join(f"\x1b[3{i % 8}mcolor {i}\x1b[0m plain \x1b[1mbold\x1b[m {'y' * 30}\n"
                           for i in range(1, 14)))
    write("control", "".join(f"{i}\ta\x01b\x08c\x7f\tend\n" for i in range(1, 14)))
    write("blank", "a\n\n\n\nb\n" * 8)
    write("feed", "one\n\x0ctwo\nthree\n\x0cfour\n" * 2)
    write("name1", "first\n")
    write("name2", "second\n")
    (root / "d").mkdir()


def run(case, shell):
    name, command, keys = case[:3]
    more = case[3] if len(case) > 3 else {}
    with tempfile.TemporaryDirectory(prefix="pager-screens-") as directory:
        root = Path(directory) / "w"
        root.mkdir()
        make_files(root)
        env = {"PATH": "/usr/bin:/bin", "TERM": "xterm-256color", "LC_ALL": "C.UTF-8",
               "HOME": str(root), "LESSHISTFILE": "-", "SHELL": "/bin/sh"}
        env.update(more.get("env", {}))
        screens, status = play([shell, "--noprofile", "--norc", "-c", command], keys, env, root)
    masked = [[re.sub(r" *\S+: \w{3} \w{3} [ \d]\d \S+ \d{4}$", "  HOST: DATE", row) for row in screen]
              for screen in screens]
    return {"command": command, "screens": ["\n".join(rows).rstrip("\n") for rows in masked],
            "status": status}


def main():
    arguments = sys.argv[1:]
    record = "--record" in arguments
    if record:
        arguments.remove("--record")
    shell = "/bin/bash" if record else os.path.abspath(arguments.pop(0) if arguments else "out/bash")
    cases = [case for case in CASES if not arguments or any(a in case[0] for a in arguments)]
    assert len({case[0] for case in CASES}) == len(CASES), "two cases have one name"
    if not shutil.which("ed", path="/usr/bin:/bin"):
        for case in cases:
            if any(e.get("env", {}).get("VISUAL") == "ed" for e in case[3:]):
                print(f"  SKIP  {case[0]}: there is no ed here")
        cases = [case for case in cases if not any(e.get("env", {}).get("VISUAL") == "ed" for e in case[3:])]
    expected = json.loads(RECORDED.read_text()) if RECORDED.exists() else {}
    with ThreadPoolExecutor(4) as pool:
        run_all = lambda: dict(zip((case[0] for case in cases),
                                   pool.map(lambda case: run(case, shell), cases)))
        results = run_all()
        again = run_all() if record else results
    if record:
        unsteady = [name for name in results if results[name] != again[name]]
        for name in unsteady:
            print(f"not the same twice: {name}\n{results[name]}\n{again[name]}")
        if unsteady:
            sys.exit(1)
        expected.update(results)
        expected = {case[0]: expected[case[0]] for case in CASES if case[0] in expected}
        RECORDED.write_text(json.dumps(expected, ensure_ascii=False, indent=1) + "\n")
        print(f"recorded {len(results)} cases")
        return
    failed = 0
    for case in cases:
        name, want, got = case[0], expected[case[0]], results[case[0]]
        if got != want:             # once more, in case the machine was busy
            time.sleep(0.5)
            got = run(case, shell)
        if got == want:
            print(f"  PASS  {name}")
            continue
        failed += 1
        print(f"  FAIL  {name}: {case[1]}")
        for step, key in enumerate(["start"] + list(case[2])):
            pair = [side["screens"][step] if step < len(side["screens"]) else None for side in (want, got)]
            if pair[0] != pair[1]:
                print(f"    after {key!r}\n--- expected\n{pair[0]}\n--- got\n{pair[1]}\n---")
                break
        if want["status"] != got["status"]:
            print(f"    status {got['status']}, expected {want['status']}")
    print(f"pager-screens: {len(cases) - failed} passed, {failed} failed")
    sys.exit(failed != 0)


if __name__ == "__main__":
    main()
