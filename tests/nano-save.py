#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""What nano does to the file and its folder when it saves.

Each case types NEW at the start of the text, writes it with ^O and leaves.
Usage: nano-save.py BASH"""
import os
import pty
import select
import stat
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor

from nano_screen import shows

BASH = os.path.abspath(sys.argv[1])
ENV = {"PATH": "/usr/bin:/bin", "TERM": "xterm", "LC_ALL": "C", "LINES": "24", "COLUMNS": "80"}
THREE = "printf '1\\n2\\n3\\n' > a; "
LONG = "seq 30000 > a; "
FULL = "ulimit -f 8; trap '' XFSZ; "
SAVED = "NEW1\n2\n3\n"


def session(folder, before, name):
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(folder)
        os.execve(BASH, [BASH, "--norc", "-c", f"umask 022; {before}nano {name}; echo END"],
                  dict(ENV, HOME=folder))
    seen = b""

    def until(word):
        """Read up to WORD, and then what still comes."""
        nonlocal seen
        limit = time.monotonic() + 15
        seen = b""
        while time.monotonic() < limit:
            if select.select([fd], [], [], 0.2)[0]:
                try:
                    seen += os.read(fd, 65536)
                except OSError:
                    break
            elif shows(seen, word):
                break
        return shows(seen, word)

    try:
        ok = until(b"GNU nano")
        for keys, answer in ((b"NEW", b" *"), (b"\x0f", b"Write to File"), (b"\r", b"\x1b[?25h")):
            os.write(fd, keys)
            ok = until(answer) and ok
        os.write(fd, b"\x18")
        if until(b"") and b"END" not in seen:
            os.write(fd, b"n")
            ok = until(b"END") and ok
    finally:
        try:
            os.kill(pid, 9)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
        os.close(fd)
    return ok


def text(path):
    with open(path) as f:
        return f.read()


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


# name: commands before nano, its argument, what has to hold in the folder
CASES = {
    "read-only file": (THREE + "chmod 444 a; ", "a", lambda: text("a") == "1\n2\n3\n" and mode("a") == 0o444),
    "read-only folder": (THREE + "chmod 555 .; ", "a", lambda: text("a") == SAVED),
    "link": (THREE + "ln -s a l; ", "l", lambda: os.path.islink("l") and text("a") == SAVED),
    "two names": (THREE + "ln a b; ", "a", lambda: text("b") == SAVED and os.lstat("a").st_nlink == 2),
    "umask": ("umask 027; ", "a", lambda: text("a") == "NEW\n" and mode("a") == 0o640),
    "device": ("ln -s /dev/null a; ", "a", lambda: os.path.islink("a") and stat.S_ISCHR(os.stat("a").st_mode)),
    "attributes": (THREE, "a", lambda: text("a") == SAVED and os.getxattr("a", "user.k") == b"v"),
    "target full": (LONG + FULL, "a", lambda: text("a") == "".join(f"{i}\n" for i in range(1, 30001))),
    "target full, two names": (LONG + "ln a b; " + FULL, "a", lambda: text("b") == "".join(f"{i}\n" for i in range(1, 30001))),
}


def case(name):
    before, arg, check = CASES[name]
    with tempfile.TemporaryDirectory(prefix="bash-os-nano-save.") as folder:
        if name == "attributes":
            path = os.path.join(folder, "a")
            open(path, "w").close()
            try:
                os.setxattr(path, "user.k", b"v")
            except OSError:
                return name, "skip"
        ok = session(folder, before, arg)
        os.chmod(folder, 0o755)
        home = os.getcwd()
        os.chdir(folder)
        try:
            good = check() and not [f for f in os.listdir(".") if ".tmp" in f]
        except OSError:
            good = False
        os.chdir(home)
    return name, "" if ok and good else f"dialogue {ok}, files {good}"


if os.geteuid() == 0:           # root may write everywhere
    del CASES["read-only file"], CASES["read-only folder"]
failed = 0
with ProcessPoolExecutor(3) as pool:
    for name, wrong in pool.map(case, CASES):
        print("  SKIP" if wrong == "skip" else "  FAIL" if wrong else "  PASS", name, "" if wrong == "skip" else wrong)
        failed += wrong not in ("", "skip")
print(f"nano-save: {failed} failed")
sys.exit(1 if failed else 0)
