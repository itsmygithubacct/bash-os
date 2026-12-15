#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Replay small terminal workflows against a shell on a local pseudo-terminal.

Usage: python3 replay.py [--less auto|builtin|external] [--case ID] SHELL

The PTY session, screen decoder, waits and process cleanup come from
tests/parity-vm/terminal.py. Its execute() is for the VM guest: it changes the
PTY's owner and switches to uid 2000. run_case() is the unprivileged local
counterpart and accepts only steps that wait for an observable event.

Exit status: 0 all cases passed, 1 a case failed, 2 setup or usage error.
"""
import argparse
import fcntl
import os
from pathlib import Path
import pty
import resource
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

sys.path.append(str(Path(__file__).resolve().parents[2] / "parity-vm"))
import terminal  # noqa: E402

import less_cases  # noqa: E402

ACTIONS = {"send", "key", "resize", "screen", "termios"}
TIMEOUT = 15
# Makes the shell look less up in PATH; a no-op message in a shell without the builtin.
USE_EXTERNAL = "enable -n less 2>/dev/null\n"


class SetupError(Exception):
    """The requested check cannot be run here."""


def environment(home):
    """A fixed environment: no LESS options, history, inputrc or user startup files."""
    return {"PATH": "/usr/bin:/bin", "HOME": str(home), "TMPDIR": str(home),
            "TERM": "xterm-256color", "LC_ALL": "C.UTF-8", "TZ": "UTC",
            "LESSHISTFILE": "-", "INPUTRC": "/dev/null"}


def shell_argv(shell, script):
    return [shell, "--noprofile", "--norc", "-c", script]


def resolve(shell, less="auto"):
    """Return (shell path, "builtin" or "external", script prelude)."""
    if terminal.pyte is None:
        raise SetupError("python3-pyte is required to decode the screen")
    path = os.path.abspath(shell)
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        raise SetupError("not an executable file: " + shell)
    prelude = USE_EXTERNAL if less == "external" else ""
    with tempfile.TemporaryDirectory(prefix="parity-terminal-") as work:
        try:
            probe = subprocess.run(shell_argv(path, prelude + "type -t less"), cwd=work,
                                   env=environment(work), stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SetupError("cannot probe the shell: " + str(exc)) from exc
    found = {"builtin": "builtin", "file": "external"}.get(probe.stdout.strip())
    if found is None:
        raise SetupError("the shell finds no less command")
    if less not in ("auto", found):
        raise SetupError("wanted %s less, the shell finds %s less" % (less, found))
    return path, found, prelude


def check_case(case):
    terminal.validate_case(case)
    for step in case["steps"]:
        if not set(step) <= ACTIONS:
            raise ValueError("unsupported local step: " + repr(step))


def set_size(fd, rows, columns):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))


def child_setup():
    """In the child: own the PTY as a session leader, with bounded resources."""
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    for kind, limit in ((resource.RLIMIT_CPU, 15), (resource.RLIMIT_CORE, 0),
                        (resource.RLIMIT_FSIZE, 8 * 1024**2)):
        hard = resource.getrlimit(kind)[1]
        if hard != resource.RLIM_INFINITY:
            limit = min(limit, hard)
        resource.setrlimit(kind, (limit, limit))


def play(session, pid, index, step):
    (action, value), = step.items()
    where = "step %d %s" % (index, action)
    if action == "send":
        session.write(value.encode())
    elif action == "key":
        session.write(terminal.KEYS[value][session.cursor_application_mode()])
    elif action == "resize":
        session.drain()  # decode output already painted for the old size first
        set_size(session.slave, *value)
        session.screen.resize(lines=value[0], columns=value[1])
    elif action == "screen":
        terminal.wait_for(session, pid, lambda: terminal.screen_problem(session, value), where)
    elif action == "termios":
        terminal.wait_for(session, pid,
                          lambda: terminal.termios_problem(session.slave, value), where)


def run_case(shell, case, prelude="", timeout=TIMEOUT):
    """Run one case; "error" in the result is None when it passed.

    Cleanup kills whatever is left of the fixture's session and any other child
    of this process, so the caller must not have children of its own.
    """
    check_case(case)
    rows, columns = case.get("size", [24, 80])
    terminal.set_subreaper()
    proc = before = after = error = None
    strays = []
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="parity-terminal-") as work:
        for name, text in case.get("files", {}).items():
            Path(work, name).write_text(text, encoding="utf-8")
        master, slave = pty.openpty()
        session = terminal.Session(master, slave, rows, columns, started + timeout, False)
        try:
            os.set_blocking(master, False)
            set_size(slave, rows, columns)
            terminal.initial_modes(slave)
            before = terminal.modes(termios.tcgetattr(slave))
            proc = subprocess.Popen(shell_argv(shell, prelude + case["script"]), cwd=work,
                                    env=environment(work), stdin=slave, stdout=slave,
                                    stderr=slave, preexec_fn=child_setup)
            for index, step in enumerate(case["steps"]):
                play(session, proc.pid, index, step)
            terminal.wait_for(session, proc.pid,
                              lambda: None if terminal.leader_exited(proc.pid) else "still running",
                              "the shell's exit")
            session.drain()
            after = terminal.modes(termios.tcgetattr(slave))
        except (RuntimeError, TimeoutError, OSError, termios.error,
                subprocess.SubprocessError) as exc:
            error = str(exc) or type(exc).__name__
        finally:
            if proc is not None:
                exited = terminal.leader_exited(proc.pid)
                # Unreaped, the leader still reserves its session and group ids.
                strays = terminal.cleanup(proc.pid)
                if not exited:
                    os.kill(proc.pid, signal.SIGKILL)
                proc.wait()
                strays += terminal.cleanup(proc.pid)
            os.close(master)
            os.close(slave)
    if error is None:
        expected = case.get("expected_status", 0)
        if proc.returncode != expected:
            error = "shell status %d, expected %d" % (proc.returncode, expected)
        elif before != after:
            error = "terminal modes not restored: " + ", ".join(
                terminal.mode_changes(before, after) or ["unnamed flags"])
        elif strays:
            error = "processes outlived the shell: " + ", ".join(p["name"] for p in strays)
    return {"id": case["id"], "error": error, "screen": session.rows(),
            "ms": round((time.monotonic() - started) * 1000)}


def report(result):
    print("%s %s (%d ms)" % ("FAIL" if result["error"] else "ok", result["id"], result["ms"]))
    if result["error"]:
        print("  " + result["error"])
        for number, row in enumerate(result["screen"]):
            if row:
                print("  %3d | %s" % (number, row))
    sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(description="Replay terminal workflows on a local PTY.")
    parser.add_argument("shell", help="path of the shell to test")
    parser.add_argument("--less", choices=("auto", "builtin", "external"), default="auto",
                        help="which less to require (default: the one the shell finds)")
    parser.add_argument("--case", action="append", metavar="ID",
                        help="run only this case; may be repeated")
    parser.add_argument("--timeout", type=float, default=TIMEOUT, metavar="SECONDS",
                        help="wall-clock limit per case (default: %(default)s)")
    parser.add_argument("--list", action="store_true", help="list the cases and exit")
    args = parser.parse_args()
    if not 0 < args.timeout <= terminal.MAX_TIMEOUT:
        parser.error("--timeout must be above 0 and at most %d" % terminal.MAX_TIMEOUT)
    try:
        shell, less, prelude = resolve(args.shell, args.less)
    except SetupError as exc:
        print("replay: " + str(exc), file=sys.stderr)
        return 2
    cases = less_cases.cases(less)
    unknown = set(args.case or ()) - {case["id"] for case in cases}
    if unknown:
        parser.error("unknown case: " + ", ".join(sorted(unknown)))
    if args.case:
        cases = [case for case in cases if case["id"] in args.case]
    if args.list:
        for case in cases:
            print("%-20s %s" % (case["id"], case["purpose"]))
        return 0
    print("shell: %s; less: %s" % (shell, less))
    failed = 0
    for case in cases:
        result = run_case(shell, case, prelude, args.timeout)
        report(result)
        failed += result["error"] is not None
    print("%d passed, %d failed" % (len(cases) - failed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
