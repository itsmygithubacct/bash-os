#!/usr/bin/env python3
"""Exercise terminal and editing primitives without changing a live terminal."""
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve())
checks = 0

def run(*args, data=None, rc=0, env=None):
    global checks
    child_env = {**os.environ, **(env or {})}
    if os.environ.get("TERMINAL_LOAD_ENV"):
        child_env["BASH_ENV"] = os.environ["TERMINAL_LOAD_ENV"]
        child_env["LD_PRELOAD"] = os.environ["TERMINAL_ASAN_LIB"]
        child_env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1"
        child_env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
    p = subprocess.run([binary, "-e", "-o", "pipefail", "-c", 'PATH=; "$@"', "_", *map(str, args)],
                       input=data, capture_output=True, timeout=15, env=child_env)
    assert p.returncode == rc, (args, p.returncode, p.stdout, p.stderr)
    checks += 1
    return p.stdout

def on_terminal(args, steps, cwd):
    """Run a builtin on a terminal of 24 x 80. A step is bytes to type or a
    new size, sent after the text before it was shown. Returns the text and
    the status; the settings of the terminal must be as before."""
    global checks
    main, side = pty.openpty()
    fcntl.ioctl(side, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    before = termios.tcgetattr(side)
    env = {**os.environ, "SHELL": "/bin/sh", "TERM": "vt100"}
    p = subprocess.Popen([binary, "-c", '"$@"', "_", *map(str, args)], stdin=side, stdout=side,
                         stderr=side, cwd=cwd, env=env, start_new_session=True)
    shown, seen, end, steps = b"", 0, time.monotonic() + 15, list(steps)
    while time.monotonic() < end:
        ended = p.poll() is not None
        if select.select([main], [], [], 0 if ended else 0.05)[0]:
            shown += os.read(main, 65536)
        elif ended:
            break
        if steps and steps[0][0] in shown[seen:]:
            seen = len(shown)
            action = steps.pop(0)[1]
            if isinstance(action, bytes):
                os.write(main, action)
            else:
                fcntl.ioctl(side, termios.TIOCSWINSZ, struct.pack("HHHH", *action, 0, 0))
                p.send_signal(signal.SIGWINCH)
    assert p.poll() is not None and not steps, (args, shown, steps)
    assert termios.tcgetattr(side) == before, args
    os.close(main)
    os.close(side)
    checks += 1
    return shown, p.returncode

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    names = "pty expect termpixel termpixel_pong escdelay fifo kgetch wgetch wget_wch mouse script buf undo clip watch wall write"
    for name in names.split(): assert run("type", "-t", name) == b"builtin\n"
    # A partial application database must still find the system Linux entry.
    for variable in ("TERMINFO", "TERMINFO_DIRS"):
        settings = {"HOME": tmp, "TERMINFO": "", "TERMINFO_DIRS": "", variable: tmp}
        assert run("tput", "-T", "linux", "u7", env=settings) == b"\x1b[6n"
    run("termpixel", "selftest")
    run("termpixel_pong", "--selftest")
    run("termpixel_pong", "--dump-frame", "--seed", "1")
    assert run("kgetch", "decode", "1b5b41") == b"key_up 257\n"
    assert run("wget_wch", "decode", "c3a9") == b"wch U+00E9 bytes=2\n"
    assert b"x=1 y=1" in run("mouse", "decode", "1b5b3c303b313b314d")
    run("eval", 'escdelay set 75; [[ $(escdelay get) == 75 ]]')
    assert run("eval", 'fifo clear; fifo push 10 20; fifo unget 5; '
               'fifo pull; fifo pull; fifo depth') == b"5\n10\n1\n"
    assert run("eval", 'wgetch open 0 fixture; wgetch unget 1 257; '
               'wgetch peek 1; wgetch read 1; wgetch close 1') == b"1\nkey_up 257\nkey_up 257\n"
    run("eval", 'pty spawn fd pid printf "hello\\n"; read -r -u "$fd" value; '
        'pty waitpid "$pid" code; pty close "$fd"; [[ $value == $\'hello\\r\' && $code == 0 ]]')
    run("eval", '''expect log_user off
expect spawn eval 'printf ready; read -r answer; printf "reply:%s\\n" "$answer"' -h fd -h pid
expect expect "$fd" ready -t 2
expect sendline "$fd" hello
expect expect "$fd" reply:hello -t 2
expect eof "$fd" -t 2
expect close "$fd" "$pid"
''')
    run("watch", "-e", "-x", "false", rc=8)
    run("watch", "-e", "false", rc=8)
    run("script", "record", "-c", "printf recorded", "-O", d / "record", "-T", d / "timing", "-A", d / "cast", data=b"")
    assert b"recorded" in (d / "record").read_bytes()
    cast = [json.loads(line) for line in (d / "cast").read_text().splitlines()]
    assert cast[0]["version"] == 2
    assert any("recorded" in event[2] for event in cast[1:] if event[1] == "o")
    run("script", "replay", d / "timing", d / "record", "-d", "1000", data=b"")
    (d / "original").write_bytes(b"a\x00b\nlast")
    env = {"TEST_DIR": str(d)}
    run("eval", 'buf new -h b; buf load "$b" "$TEST_DIR/original"; '
        'buf save "$b" "$TEST_DIR/copy"; buf free "$b"', env=env)
    assert (d / "copy").read_bytes() == (d / "original").read_bytes()
    run("eval", '''buf new -h b
undo new -h u -B "$b"
buf insert-line "$b" 0 alpha
undo record "$u" I 0 alpha
undo undo "$u"
[[ $(buf lines "$b") == 0 ]]
undo redo "$u"
[[ $(buf line "$b" 0) == alpha ]]
undo begin-group "$u"
buf insert-line "$b" 1 ""
undo record "$u" I 1 ""
buf insert-line "$b" 2 beta
undo record "$u" I 2 beta
undo end-group "$u"
undo undo "$u"
[[ $(buf lines "$b") == 1 ]]
undo redo "$u"
[[ $(buf lines "$b") == 3 ]]
clip new -h c
clip copy-line "$c" "$b" 0
clip paste "$c" "$b" 3
[[ $(buf line "$b" 3) == alpha ]]
clip free "$c"
undo free "$u"
buf free "$b"
''')
    # script and scriptreplay with somebody at the terminal.
    # The end of a line comes by itself: what is typed before it is shown in between.
    command = "echo ready; read a; echo \"[$a]\"; read b; echo \"($b)\"; exit 6"
    shown, status = on_terminal(["script", "-e", "-I", "in", "-O", "out", "-T", "times", "-c", command],
                                [(b"ready\r\n", b"one\r"), (b"[one]\r\n", (30, 100)), (b"", b"two\r")], d)
    assert status == 6 and b"one\r\n[one]\r\n" in shown and shown.endswith(b"(two)\r\nScript done.\r\n"), shown
    assert b'LINES="24"]\none\rtwo\r\n' in (d / "in").read_bytes()
    times = (d / "times").read_text()
    assert " SIGWINCH ROWS=30 COLS=100\n" in times and " COLUMNS 80\n" in times and times.endswith(" EXIT_CODE 6\n"), times
    (d / "times").write_text("0.050000 1\n" * 12)
    (d / "typescript").write_text("first line\n" + "abcdefghijklmnop")
    shown, status = on_terminal(["scriptreplay", "times"], [(b"ab", b" "), (b"", b" "), (b"c", b"\x1b[A" * 20)], d)
    assert (shown, status) == (b"abcdefghijkl\r\n", 0)
    # Empty private utmp: exercises parsing without sending a terminal message.
    (d / "utmp").write_bytes(b"")
    run("wall", "fixture", env={"BASHWALL_UTMP": str(d / "utmp")})
    run("write", "missing-fixture-user", data=b"fixture\n", rc=1,
        env={"BASHWALL_UTMP": str(d / "utmp")})

print(f"terminal-smoke: {checks} checks passed")
