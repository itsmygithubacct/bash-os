#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check hexdump and hd colour selection on a private pseudo-terminal."""
import os
from pathlib import Path
import pty
import subprocess
import sys
import tty


def check(binary, name, term, option, no_color):
    env = dict(PATH="/empty", LC_ALL="C", TERM=term)
    if no_color:
        env["NO_COLOR"] = "1"
    args = [binary, "--noprofile", "--norc", "-c", '"$@"', "check", name]
    if option:
        args.append(option)
    args.extend(["-e", '1/1 "%02x_L[red]"'])
    master, slave = pty.openpty()
    try:
        tty.setraw(slave)
        result = subprocess.run(args, env=env, input=b"A", stdout=slave,
                                stderr=subprocess.PIPE, timeout=3)
        os.close(slave)
        slave = -1
        output = os.read(master, 256)
    finally:
        if slave >= 0:
            os.close(slave)
        os.close(master)
    # Debian 13 util-linux 2.41.5. An explicit auto selection overrides NO_COLOR.
    color = option == "--color=always" or (
        term == "xterm" and option != "--color=never" and (option or not no_color))
    expected = b"\033[31m41\033[0m" if color else b"41"
    if (result.returncode, output, result.stderr) != (0, expected, b""):
        raise AssertionError((name, term, option, no_color, result.returncode,
                              output, result.stderr))


if __name__ == "__main__":
    shell = Path(sys.argv[1]).resolve(strict=True)
    for command in ("hexdump", "hd"):
        for terminal in ("xterm", "dumb"):
            for mode in ("", "-L", "-Lauto", "--color=always", "--color=never"):
                for disabled in (False, True):
                    check(shell, command, terminal, mode, disabled)
    print("40 hexdump and hd terminal cases passed")
