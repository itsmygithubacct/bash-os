# SPDX-License-Identifier: MIT
"""Check a filter's exact terminal output before closing its input."""
import os
import pty
import select
import subprocess
import termios
import time


def check_terminal_line(command, env, source, expected):
    master, slave = pty.openpty()
    try:
        settings = termios.tcgetattr(slave)
        settings[1] &= ~termios.ONLCR
        termios.tcsetattr(slave, termios.TCSANOW, settings)
        with subprocess.Popen(command, env=env, stdin=subprocess.PIPE,
                              stdout=slave, stderr=subprocess.PIPE) as proc:
            try:
                proc.stdin.write(source)
                proc.stdin.flush()
                # A PTY can split even a short line across reads. Keep one
                # deadline for the whole line, with the input still open.
                deadline = time.monotonic() + 10
                actual = b''
                while len(actual) < len(expected):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                        raise AssertionError(('terminal output waited for EOF', actual))
                    part = os.read(master, 1024)
                    assert part, ('terminal closed early', actual)
                    actual += part
                    assert expected.startswith(actual), (actual, expected)
                assert actual == expected, (actual, expected)
                _, errors = proc.communicate(timeout=10)
                assert proc.returncode == 0 and not errors, (proc.returncode, errors)
                if select.select([master], [], [], 0)[0]:
                    raise AssertionError(('extra terminal output', os.read(master, 1024)))
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        os.close(master)
        os.close(slave)
