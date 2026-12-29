#!/usr/bin/env python3
"""tail -f and -F when a file cannot be read or followed: the others go on.
What comes slowly through a pipe is written at once.

Usage: tail-follow.py [BINARY]    without BINARY the tail of the system is asked
"""
import os
import pty
import select
import subprocess
import sys
import tempfile
import time
import tty

binary = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else None
checks = failed = 0


def start(args, stdin, out):
    command = [binary, "--norc", "-c", 'PATH=; tail "$@"', "_", *args] if binary else ["tail", *args]
    return subprocess.Popen(command, stdin=stdin, stdout=out, stderr=out, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})


class Tail:
    def __init__(self, *args, stdin=subprocess.DEVNULL):
        self.out = open("out", "w+b")
        self.process = start(args, stdin, self.out)

    def text(self):
        with open("out") as f:
            # How the system's tail waits is its own affair.
            return "".join(line for line in f if "inotify cannot be used" not in line)

    def expect(self, name, want, status=None):
        """The whole output is WANT soon, and tail has ended with STATUS, or still runs."""
        global checks, failed
        end = time.monotonic() + 10
        while time.monotonic() < end:
            if self.text() == want and (status is None or self.process.poll() is not None):
                break
            time.sleep(.02)
        got = self.text(), self.process.poll()
        checks += 1
        if got != (want, status):
            failed += 1
            print(f"FAIL {name}: {got}, expected {(want, status)}")

    def end(self):
        self.process.kill()
        self.process.wait()
        self.out.close()


def write(name, text):
    with open(name, "a") as f:
        f.write(text)


def terminal():
    ours, theirs = pty.openpty()
    tty.setraw(theirs)
    if os.path.lexists("tty"):
        os.unlink("tty")
    os.symlink(os.ttyname(theirs), "tty")

    def hang_up():
        os.close(theirs)
        os.close(ours)
    return hang_up


def broken_input(args, part, goes_on):
    """An input that fails after three lines: PART of it is written, and the next file only if the start was still looked for."""
    ours, theirs = pty.openpty()
    tty.setraw(theirs)
    os.write(theirs, b"1\n2\n3\n")
    os.close(theirs)
    write("next", "" if os.path.exists("next") else "end\n")
    t = Tail(*args, "-", "next", stdin=ours)
    text = f"==> standard input <==\n{part}tail: error reading 'standard input': Input/output error\n"
    t.expect(f"{args} of an input that fails", text + ("\n==> next <==\n" + ("" if "+9" in args else "nd\n" if "3" in args else "end\n") if goes_on else ""), 1)
    t.end()
    os.close(ours)


def slow_pipe(*args):
    """The lines 2 and 3 are on the terminal while the writer still has the pipe open, then 4."""
    global checks, failed
    ours, theirs = pty.openpty()
    tty.setraw(theirs)
    source, writer = os.pipe()
    process = start(args, source, theirs)
    os.close(source)
    got = []
    for text, want in ((b"1\n2\n3\n", b"2\n3\n"), (b"4\n", b"4\n")):
        os.write(writer, text)
        have = b""
        while len(have) < len(want) and select.select([ours], [], [], 10)[0]:
            have += os.read(ours, 100)
        got.append((have == want, process.poll()))
    os.close(writer)
    got.append(process.wait())
    checks += 1
    if got != [(True, None), (True, None), 0]:
        failed += 1
        print(f"FAIL a slow pipe, {args}: {got}")
    os.close(ours)
    os.close(theirs)


with tempfile.TemporaryDirectory() as folder:
    os.chdir(folder)
    os.mkdir("dir")
    write("b", "1\n")
    refused = "tail: error reading 'dir': Is a directory\ntail: dir: cannot follow end of this type of file"

    t = Tail("-f", "dir")
    t.expect("-f of a folder alone", refused + "; giving up on this name\ntail: no files remaining\n", 1)
    t.end()

    t = Tail("-q", "-f", "dir", "b")
    text = refused + "; giving up on this name\n1\n"
    t.expect("-f of a folder and a file", text)
    write("b", "2\n")
    t.expect("the file goes on", text + "2\n")
    t.end()

    t = Tail("-F", "dir")
    text = refused + "\n"
    t.expect("-F of a folder waits", text)
    os.rmdir("dir")
    time.sleep(1.5)                     # the system's looks once a second
    write("dir", "a file\n")
    text += "tail: 'dir' has appeared;  following new file\na file\n"
    t.expect("a file in its place", text)
    write("dir", "more\n")
    t.expect("and what is added to it", text + "more\n")
    t.end()

    hang_up = terminal()
    t = Tail("-n0", "-f", "tty")
    time.sleep(.5)
    hang_up()
    t.expect("a terminal that goes", "tail: error reading 'tty': Input/output error\ntail: no files remaining\n", 1)
    t.end()

    if binary:
        # The one of the system says nothing about the terminal when it follows more files.
        hang_up = terminal()
        t = Tail("-q", "-n0", "-f", "tty", "b")
        time.sleep(.5)
        hang_up()
        text = "tail: error reading 'tty': Input/output error\n"
        t.expect("a terminal that goes, and a file", text)
        write("b", "3\n")
        t.expect("the file goes on without it", text + "3\n")
        t.end()

        os.rename("b", "old")
        os.mkdir("new")
        write("b", "4\n")
        t = Tail("-F", "b")
        t.expect("-F of a file", "4\n")
        os.rename("b", "gone")
        os.rename("new", "b")
        text = "4\ntail: 'b' has been replaced with an untailable file\n"
        t.expect("a folder in its place", text)
        os.rmdir("b")
        time.sleep(.5)
        write("b", "5\n")
        t.expect("a file again", text + "tail: 'b' has appeared;  following new file\n5\n")
        t.end()

    slow_pipe("-n", "+2")
    slow_pipe("-c", "+3")

    write("c", "1\n2\n3\n")
    with open("c", "rb", buffering=0) as shared:
        shared.read(2)
        t = Tail("-n", "+2", "-f", stdin=shared)
        t.expect("-f of standard input from its position", "3\n")
        write("c", "4\n")
        t.expect("and what is added to it", "3\n4\n")
        t.end()
        checks += 1
        if shared.tell() != 8:
            failed += 1
            print(f"FAIL the shared position is {shared.tell()}, not 8")

    write("short", "0123456789")
    for args in (["short"], ["-F", "short"], []):
        with open("short", "rb") as shared:
            t = Tail("-c", "+20", "-f", *args, stdin=shared)
            name = "short" if args else "'standard input'"
            text = f"tail: {name}: file truncated\n" + open("short").read()
            t.expect(f"-c +20 -f {args} of a shorter file", text)
            write("short", "abc")
            t.expect("and what is added to it", text + "abc")
            t.end()

    broken_input(["-n", "1"], "", True)
    broken_input(["-c", "3"], "", True)
    broken_input(["-n", "+9"], "", True)
    broken_input(["-n", "+2"], "2\n3\n", False)
    broken_input(["-c", "+3"], "2\n3\n", False)
    os.chdir("/")

print(f"tail-follow: {checks} checks, {failed} failed")
sys.exit(failed != 0)
