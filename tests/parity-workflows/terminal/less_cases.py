# SPDX-License-Identifier: MIT
"""less workflows, in the step vocabulary of tests/parity-vm/terminal.py.

Each input that changes the display is followed by a wait for the screen it must
produce. That screen differs from the one before it, so a stale screen cannot
satisfy the wait. A final q or RETURN is checked by the shell's exit instead.
"""

PROMPT = r"^(note|:)$"  # less names the file once, then prompts with a colon
END = r"^\(END\)$"
WIDE = "x" * 120


def numbered(count, changes=None):
    """COUNT lines "line-001"...; CHANGES maps a line number to its full text."""
    changes = changes or {}
    return "".join(changes.get(n, "line-%03d" % n) + "\n" for n in range(1, count + 1))


NOTE = numbered(80)
MATCHES = numbered(200, {n: "line-%03d alpha" % n for n in (30, 90, 150)})
LONG = numbered(80, {2: WIDE})


def rows(prompt=PROMPT, **expected):
    """Wait for rows, given as r0=REGEX and so on, and for the bottom (prompt) row."""
    wanted = {name[1:]: pattern for name, pattern in expected.items()}
    if prompt is not None:
        wanted["-1"] = prompt
    return {"screen": {"rows": wanted}}


def line(number, suffix=""):
    return "^line-%03d%s$" % (number, suffix)


def contains(*patterns):
    return {"screen": {"contains": list(patterns)}}


def send(text):
    return {"send": text}


def key(name):
    return {"key": name}


def resize(height, width):
    return {"resize": [height, width]}


NAVIGATION = {
    "id": "navigation-quit",
    "purpose": "Page, line, counted and end movement, then q returns to the shell with status 0",
    "script": "less note\nprintf '\\nstatus=%s\\n' \"$?\"",
    "files": {"note": NOTE},
    "steps": [
        rows(**{f"r{i}": line(i + 1) for i in range(23)}),
        send(" "), rows(r0=line(24), r22=line(46)),
        send("j"), rows(r0=line(25), r22=line(47)),
        send("k"), rows(r0=line(24), r22=line(46)),
        send("b"), rows(r0=line(1), r22=line(23)),
        send("40g"), rows(r0=line(40), r22=line(62)),
        send("G"), rows(END, r0=line(58), r22=line(80)),
        send("g"), rows(r0=line(1), r22=line(23)),
        send("q"), contains("^status=0$"),
    ],
}

FORWARD = {
    "id": "search-forward",
    "purpose": "An erase-edited / search, n and N, and the message when N finds no more",
    "script": "less note",
    "files": {"note": MATCHES},
    "steps": [
        rows(r0=line(1)),
        send("/alpz"), rows("^/alpz$", r0=line(1)),
        key("backspace"), rows("^/alp$", r0=line(1)),
        send("ha"), rows("^/alpha$", r0=line(1)),
        send("\r"), rows(r0=line(30, " alpha")),
        send("n"), rows(r0=line(90, " alpha")),
        send("N"), rows(r0=line(30, " alpha")),
        send("N"), rows(r"^Pattern not found  \(press RETURN\)$", r0=line(30, " alpha")),
        send("\r"), rows(r0=line(30, " alpha")),
        send("q"),
    ],
}

REVERSE = {
    "id": "search-reverse",
    "purpose": "An erase-edited ? search from the end; n goes further back, N forward again",
    "script": "less note",
    "files": {"note": MATCHES},
    "steps": [
        rows(r0=line(1)),
        send("G"), rows(END, r22=line(200)),
        send("?alpz"), rows(r"^\?alpz$", r22=line(200)),
        key("backspace"), rows(r"^\?alp$", r22=line(200)),
        send("ha"), rows(r"^\?alpha$", r22=line(200)),
        send("\r"), rows(r0=line(150, " alpha")),
        send("n"), rows(r0=line(90, " alpha")),
        send("n"), rows(r0=line(30, " alpha")),
        send("N"), rows(r0=line(90, " alpha")),
        send("q"),
    ],
}

CURSOR_EDIT = {
    "id": "search-cursor-edit",
    "purpose": "Left arrow moves inside the search text and typing inserts there",
    "script": "less note",
    "files": {"note": MATCHES},
    "steps": [
        rows(r0=line(1)),
        send("/alha"), rows("^/alha$", r0=line(1)),
        key("left"), key("left"), send("p"), rows("^/alpha$", r0=line(1)),
        send("\r"), rows(r0=line(30, " alpha")),
        send("q"),
    ],
}

ONE_SCREEN = {
    "id": "options-one-screen",
    "purpose": "-F -N shows a short file numbered and returns without a key",
    "script": "less -F -N note\nprintf '\\nstatus=%s\\n' \"$?\"",
    "files": {"note": "one\ntwo\nthree\n"},
    "steps": [contains("^ +1 one$", "^ +2 two$", "^ +3 three$", "^status=0$")],
}

COMBINED = {
    "id": "options-combined",
    "purpose": "-F -N -S stays open on a long file, numbers lines and chops a wide one to one row",
    "script": "less -F -N -S note",
    "files": {"note": numbered(24, {2: WIDE})},
    "steps": [
        rows(r0="^ +1 line-001$", r1="^(?=.{80}$) +2 x+>$", r2="^ +3 line-003$",
             r22="^ +23 line-023$"),
        send("j"),
        rows(END, r0="^(?=.{80}$) +2 x+>$", r1="^ +3 line-003$", r22="^ +24 line-024$"),
        send("q"),
    ],
}

# -n differs by design: the builtin documents -n LINES (page height), while in
# GNU less -n takes no argument and turns line numbers off.
DASH_N = {
    "builtin": {
        "id": "option-n",
        "purpose": "-n 10 shows ten-line pages (the builtin's documented meaning)",
        "script": "less -n 10 note",
        "files": {"note": NOTE},
        "steps": [
            rows(None, r0=line(1), r9=line(10), r10=".", r11="^$"),
            send(" "), rows(None, r0=line(11), r9=line(20), r10=".", r11="^$"),
            send("q"),
        ],
    },
    "external": {
        "id": "option-n",
        "purpose": "-n after -N turns line numbers off (GNU meaning); -z 10 scrolls by ten",
        "script": "less -N -n -z 10 note",
        "files": {"note": NOTE},
        "steps": [
            rows(r0=line(1), r22=line(23)),
            send(" "), rows(r0=line(11), r22=line(33)),
            send("q"),
        ],
    },
}

RESIZE = {
    "id": "resize-live",
    "purpose": "An idle -S pager follows height and width changes; space uses the new page size",
    "script": "less -S note",
    "files": {"note": LONG},
    "steps": [
        rows(r0=line(1), r1="^x{79}>$", r22=line(23)),
        resize(10, 40), rows(r0=line(1), r1="^x{39}>$", r8=line(9)),
        resize(15, 60), rows(r0=line(1), r1="^x{59}>$", r13=line(14)),
        send(" "), rows(r0=line(15), r13=line(28)),
        send("q"),
    ],
}

MODES = {
    "id": "modes-restored",
    "purpose": "less leaves the modes it found (IXON off), not a default set",
    "script": ("stty -ixon\nless note\nprintf '\\nready\\n'\nread -r _\n"
               "stty ixon"),
    "files": {"note": NOTE},
    "steps": [
        rows(r0=line(1)), {"termios": {"clear": ["ICANON", "ECHO"]}},
        send("q"), contains("^ready$"),
        {"termios": {"set": ["ICANON", "ECHO", "ISIG", "ICRNL", "OPOST"], "clear": ["IXON"]}},
        send("\r"),
    ],
}

# The kernel queues SIGWINCH before TIOCSWINSZ returns, so the RETURN sent after
# a resize cannot overtake it. ":" lets a trap left pending by the resize inside
# less run before the counter is cleared.
WINCH = {
    "id": "winch-trap-restored",
    "purpose": "The shell's WINCH trap runs once per resize before less and again after it",
    "script": ("n=0\ntrap 'n=$((n+1))' WINCH\n"
               "printf 'start\\n'\nread -r _\nprintf '\\nbefore=%s\\n' \"$n\"\n"
               "read -r _\nless note\n:\nn=0\n"
               "printf '\\nready\\n'\nread -r _\nprintf '\\nafter=%s\\n' \"$n\"\n"
               "trap -p WINCH\nread -r _"),
    "files": {"note": NOTE},
    "steps": [
        contains("^start$"),
        resize(20, 80), send("\r"), contains("^before=1$"),
        send("\r"), rows(r0=line(1), r18=line(19)),
        resize(12, 80), rows(r0=line(1), r10=line(11)),
        send("q"), contains("^ready$"),
        resize(18, 80), send("\r"),
        contains("^after=1$", r"^trap -- 'n=\$\(\(n\+1\)\)' SIGWINCH$"),
        send("\r"),
    ],
}

READ_E = {
    "id": "read-e-after-less",
    "purpose": "read -e edits visibly after less has quit, then leaves a cooked terminal",
    "script": ("less note\nprintf '\\n'\nread -e -r -p 'edit> ' v\n"
               "printf '\\nvalue=<%s>\\n' \"$v\"\nread -r _"),
    "files": {"note": NOTE},
    "steps": [
        rows(r0=line(1)),
        send("q"), contains("^edit>$"), {"termios": {"clear": ["ICANON", "ECHO"]}},
        send("abc"), contains("^edit> abc$"),
        key("left"), key("left"), send("X"), contains("^edit> aXbc$"),
        send("\x15"), contains("^edit> bc$"),  # Ctrl-U erases back from the cursor
        send("\r"), contains("^value=<bc>$"), {"termios": {"set": ["ICANON", "ECHO"]}},
        send("\r"),
    ],
}


SHORT_INLINE = {
    "id": "short-inline",
    "purpose": "-X keeps short output directly below the preceding command",
    "script": "echo before; less -X note",
    "files": {"note": "one\ntwo\nthree\n"},
    "steps": [
        rows(None, r0="^before$", r1="^one$", r2="^two$", r3="^three$",
             r4=r"^note \(END\)$", r5="^$"),
        send("q"),
    ],
}


def cases(less):
    """The cases for LESS, "builtin" or "external"."""
    return [NAVIGATION, FORWARD, REVERSE, CURSOR_EDIT, ONE_SCREEN, COMBINED, DASH_N[less],
            RESIZE, MODES, WINCH, READ_E, SHORT_INLINE]
