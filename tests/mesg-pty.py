#!/usr/bin/env python3
"""Exercise mesg and write on a private pseudo-terminal."""
import os
import pty
import select
import stat
import subprocess
import sys
import tempfile
import tty

shell = os.path.abspath(sys.argv[1])
with tempfile.TemporaryDirectory() as work:
    env = dict(os.environ, LC_ALL="C", BASHWALL_NOBANNER="1", BASHWALL_FORCE_MESG="1",
               BASHWALL_UTMP=os.path.join(work, "empty"))
    master, slave = pty.openpty()
    try:
        tty.setraw(slave)
        os.fchmod(slave, 0o640)

        def invoke(*args, stderr=subprocess.PIPE, data=b""):
            return subprocess.run([shell, "--noprofile", "--norc", "-c", 'builtin "$@"', "_", *args],
                                  input=data, stdout=subprocess.PIPE, stderr=stderr,
                                  cwd=work, env=env, timeout=5)

        def check(args, rc, text, mode):
            result = invoke("mesg", *args, stderr=slave)
            assert (result.returncode, result.stdout) == (rc, text), result
            assert stat.S_IMODE(os.fstat(slave).st_mode) == mode

        check([], 1, b"is n\n", 0o640)
        target = os.ttyname(slave)
        denied = invoke("write", target, data=b"blocked\n")
        assert denied.returncode == 1 and b"messages disabled" in denied.stderr, denied
        check(["y"], 0, b"", 0o660)
        check([], 0, b"is y\n", 0o660)
        result = invoke("write", target, data=b"one\x1btwo\n")
        assert result.returncode == 0, result
        assert select.select([master], [], [], 3)[0]
        assert os.read(master, 4096) == b"one^[two\r\n"
        check(["-v", "n"], 1, b"write access to your terminal is denied\n", 0o640)
        assert invoke("mesg", "y").returncode == 2
    finally:
        os.close(slave)
        os.close(master)
print("mesg and write PTY checks passed")
