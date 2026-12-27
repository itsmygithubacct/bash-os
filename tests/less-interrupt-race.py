#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""tests/less-interrupt-race.py [BINARY]

An interrupt that comes after less (or more) looked for one and before it
waits for a key or for input ends that wait: it is not kept until the next
key. The pager runs on a terminal of its own, traced. When it enters a system
call that waits without a limit, the call is called off and the process put
back to the instruction before it; the SIGINT is delivered exactly there.
Nothing depends on how fast anything is.

x86-64 only; elsewhere, or where a process may not trace its own
child, the script says so and ends with 0.
"""
import ctypes
import os
import platform
import pty
import select
import signal
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BINARY = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else HERE + "/out/bash")
TRACEME, DETACH, SYSCALL, GETREGS, SETREGS, SETOPTIONS = 0, 17, 24, 12, 13, 0x4200
RAX, RDX, RSI, ORIG_RAX, RIP, WORDS = 10, 12, 13, 15, 16, 27
POLL, PPOLL = 7, 271
if platform.machine() != "x86_64" or sys.maxsize < 2**32:
    print("less-interrupt-race: not for this machine")
    sys.exit(0)

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long


def trace(request, pid, addr=0, data=0):
    if libc.ptrace(request, pid, addr, data) < 0:
        raise OSError(ctypes.get_errno(), "ptrace %d" % request)


def registers(pid):
    area = (ctypes.c_uint64 * WORDS)()
    trace(GETREGS, pid, 0, ctypes.addressof(area))
    return area


def next_stop(pid):
    """On to the next system call, or out of it. False when it has ended."""
    trace(SYSCALL, pid)
    while True:
        _, status = os.waitpid(pid, 0)
        if not os.WIFSTOPPED(status):
            return False
        if os.WSTOPSIG(status) == signal.SIGTRAP | 0x80:
            return True
        trace(SYSCALL, pid, 0, os.WSTOPSIG(status))


def endless_wait(regs, files):
    """Enters a poll or ppoll for that many files without a time limit."""
    number = regs[ORIG_RAX]
    if regs[RSI] != files:
        return False
    return (number == POLL and regs[RDX] & 0xffffffff == 0xffffffff) or (number == PPOLL and regs[RDX] == 0)


def drain(master, text, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if not select.select([master], [], [], 0.05)[0]:
            continue
        try:
            piece = os.read(master, 65536)
        except OSError:
            return
        if not piece:
            return
        text += piece


def run(command, keys, files):
    """Interrupt COMMAND at its first endless wait. Returns what it did
    then, or None when it went on waiting."""
    with tempfile.TemporaryDirectory(prefix="less-race-") as folder:
        os.mkfifo(folder + "/pipe")
        with open(folder + "/text", "w") as out:
            out.write("".join("line %d\n" % i for i in range(200)))
        with open(folder + "/binary", "wb") as out:
            out.write(bytes(range(1, 32)) * 40)
        hold = os.open(folder + "/pipe", os.O_RDWR)
        os.write(hold, b"one\ntwo\n")
        pid, master = pty.fork()
        if pid == 0:
            os.chdir(folder)
            os.closerange(3, 64)
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            if libc.ptrace(TRACEME, 0, 0, 0) < 0:
                os._exit(99)
            environ = {"PATH": "/nonexistent", "TERM": "xterm", "LESSHISTFILE": "-", "LINES": "24", "COLUMNS": "80"}
            # Trace the pager itself. Plain utility commands can run in
            # a child while the traced shell waits for that child.
            os.execve(BINARY, ["bash", "--norc", "--noprofile", "-c", "builtin " + command], environ)
        text = bytearray()
        os.write(master, keys)
        try:
            _, status = os.waitpid(pid, 0)
            if os.WIFEXITED(status):
                return "no-trace"
            trace(SETOPTIONS, pid, 0, 0x100000 | 1)     # it ends with this script; system calls are marked
            while True:
                if not next_stop(pid):
                    return "ended early"
                drain(master, text, 0)
                regs = registers(pid)
                if endless_wait(regs, files):
                    break
                if not next_stop(pid):
                    return "ended early"
            before = registers(pid)
            regs[ORIG_RAX] = 2**64 - 1
            trace(SETREGS, pid, 0, ctypes.addressof(regs))
            if not next_stop(pid):
                return "ended early"
            before[RAX] = before[ORIG_RAX]
            before[ORIG_RAX] = 2**64 - 1
            before[RIP] -= 2
            trace(SETREGS, pid, 0, ctypes.addressof(before))
            drain(master, text, 0.1)
            trace(DETACH, pid, 0, signal.SIGINT)
            del text[:]
            # The interrupt has to have an effect without any key.
            end = time.monotonic() + 10
            while time.monotonic() < end:
                drain(master, text, 0.1)
                done, status = os.waitpid(pid, os.WNOHANG)
                if done:
                    pid = 0
                    return text.decode(errors="replace") + "|ended"
                if text:
                    drain(master, text, 0.2)
                    return text.decode(errors="replace")
            return None
        finally:
            if pid:
                try:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                except (ProcessLookupError, ChildProcessError):
                    pass
            os.close(master)
            os.close(hold)


failed = 0
for name, command, keys, files in (
    ("less waiting for the end of a pipe", "less -K < pipe", b"G", 2),
    ("less asking about a binary file", "less -K binary", b"", 1),
    ("more at its prompt", "more text", b"", 1),
):
    got = run(command, keys, files)
    if got == "no-trace":
        print("less-interrupt-race: no tracing here")
        sys.exit(0)
    if got is None or got == "ended early":
        failed += 1
        print("FAIL %s: %s" % (name, "the interrupt was lost" if got is None else got))
    else:
        print("ok   %s" % name)
sys.exit(1 if failed else 0)
