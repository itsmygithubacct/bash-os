#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""^C in every place where tar can wait.

The shell has to be as before the call: signal handlers and masks, open
descriptors, working folder, jobs, and the next tar and pax. Usage:
tar-interrupt.py BASH. Every case has a terminal, a shell and a folder of its
own, and they run side by side."""
import os
import pty
import re
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

BASH = os.path.abspath(sys.argv[1])
ENV = {"PATH": "/usr/bin:/bin", "PS1": "P> ", "TERM": "dumb", "LC_ALL": "C"}
STATE = ("state() { local l; pwd; for l in /proc/$$/fd/*; do echo ${l##*/}; done; "
         "read -rd '' s < /proc/$$/status; "      # in one read: a second one gets a text made anew
         "while read -r l; do case $l in Sig[BIC]*|Shd*) echo \"$l\";; esac; done <<< \"$s\"; }\n")
SETUP = STATE + """mkdir s d
for i in 1 2 3; do echo $i > s/$i; done
head -c 300000 /dev/zero > s/z
tar -cf a.tar s
mkfifo pipe
exec 7<>pipe
state > before
"""
# What was left behind: the lines after the status say it. A signal can be on its
# way in the moment in which the state is read; what is left behind is there a
# little later, too. The states are shown when they differ.
AFTER = b"""echo "ST=$?"
state > after; cmp before after || { cat after; sleep 0.3; state > after; cat before after; }; cmp before after && echo SA''ME
sleep 0.05 & wait $!; echo "job=$?"
pax -w s | pax | head -n 1
tar -cMf b.tar s; echo "tar=$?"; tar -tf b.tar | head -n 1
tar --totals -tf a.tar >/dev/null; echo "again=$?"
ls -A > files; echo FIN''ISHED
"""
SLEEP = "--checkpoint=1 --checkpoint-action="
CASES = {
    "sleep": f"tar -C d -xf a.tar {SLEEP}sleep=30",
    "totals": f"tar -xf a.tar --totals=USR1 --totals {SLEEP}sleep=30",
    "wait": f"tar -xf a.tar {SLEEP}wait=USR1",
    "exec": f"tar -xf a.tar {SLEEP}exec='sleep 30'",
    "confirm": "tar -C d -xwf a.tar",
    "confirm-create": "tar -cwf w.tar s",
    "volume-write": "tar -C s -cML 50 -f v.tar z",
    "volume-read": "head -c 51200 a.tar > cut; tar -tMf cut",
    "volume-script": "tar -cL 50 -F 'sleep 30' -f v.tar s",
    "slow-pipe": "tar -C d -xf - <&7",
    "slow-pipe-by-name": "tar -tf pipe",
    "slow-pipe-volumes": "tar -tMf - <&7",
    "full-pipe": "tar -cf - s >&7",
    "names": "tar -cf n.tar -T -",
    "names-pipe": "tar -cf n.tar -T pipe",
    "to-command": "tar -xf a.tar --to-command='sleep 30'",
    "compressor": "tar -cf c.tar -I 'sleep 30 #' s",
    "append": f"tar -rf a.tar {SLEEP}sleep=30 s",
    "in-a-function": f"f() {{ local x=1; tar -C d -xf a.tar {SLEEP}sleep=30; }}; f",
    "stop-key": f"tar -xf a.tar {SLEEP}sleep=30",
    "builtin": f"builtin tar -xf a.tar {SLEEP}sleep=30",
    "read-file": f"echo 'tar -xf a.tar {SLEEP}sleep=30' > f; . ./f",
    "no-job-control": f"set +m; tar -xf a.tar {SLEEP}sleep=30",
    "trap": f"trap 'echo TRAPPED' INT; state > before; tar -xf a.tar {SLEEP}sleep=30",
}


class Terminal:
    one = threading.Lock()

    def __init__(self, folder):
        self.out = b""
        with Terminal.one:      # no shell gets the terminals of the others
            self.pid, self.fd = pty.fork()
            if self.pid == 0:
                os.chdir(folder)
                os.execve(BASH, [BASH, "--norc", "--noprofile", "-i"], dict(ENV, HOME=folder))
            os.set_inheritable(self.fd, False)

    def read(self, until, limit):
        """Read until UNTIL is seen, or for LIMIT seconds. True when seen."""
        end = time.monotonic() + limit
        start = len(self.out)
        while time.monotonic() < end:
            if until and until in self.out[start:]:
                return True
            if select.select([self.fd], [], [], 0.05)[0]:
                try:
                    data = os.read(self.fd, 65536)
                except OSError:
                    return False
                if not data:
                    return False
                self.out += data
        return bool(until) and until in self.out[start:]

    def close(self):
        try:
            os.kill(self.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(self.pid, 0)
        os.close(self.fd)


def interactive(name):
    with tempfile.TemporaryDirectory(prefix="tar-interrupt.") as folder:
        with open(folder + "/setup", "w") as f:
            f.write(SETUP)
        t = Terminal(folder)
        try:
            t.read(b"P> ", 10)
            os.write(t.fd, b". ./setup; echo REA''DY\n")
            if not t.read(b"READY", 20):
                return "no setup: " + repr(t.out[-300:])
            t.read(b"P> ", 5)
            os.write(t.fd, CASES[name].encode() + b"; echo NEXT\n")
            t.read(None, 1.0)
            at = len(t.out)
            if b"\nNEXT" in t.out:
                return "it does not wait: " + repr(t.out[-300:])
            if name == "stop-key":
                # A stopped job, as with the program: the line goes on, and
                # fg takes the job up again.
                os.write(t.fd, b"\x1a")
                if not t.read(b"NEXT", 8) or b"Stopped" not in t.out[at:]:
                    return "^Z does not stop it: " + repr(t.out[-300:])
                t.read(b"P> ", 5)
                os.write(t.fd, b"fg\n")
                t.read(None, 1.0)
                at = len(t.out)
            os.write(t.fd, b"\x03")
            if not t.read(b"P> ", 8):
                return "^C does not end it: " + repr(t.out[-300:])
            said = t.out[at:]
            if b"NEXT" in said and name != "trap":
                return "the rest of the line ran: " + repr(said)
            if name == "trap" and b"NEXT" not in said:
                # at a prompt the trap is not for a job that ^C has ended
                return "the rest of the line did not run: " + repr(said)
            os.write(t.fd, AFTER)
            t.read(b"FINISHED", 20)
            text = t.out[at:].decode(errors="replace").replace("\r", "")
            status = "0" if name == "trap" else "130"      # there echo NEXT ran after it
            for want in ("ST=" + status, "SAME", "job=0", "\ns\n", "tar=0", "\ns/\n", "again=0", "FINISHED"):
                if want not in text:
                    return f"no {want.strip()!r}: " + repr(text[-1800:])
            with open(folder + "/files") as f:
                left = [n for n in f.read().split("\n") if re.search(r"^\.|tmp|XXXX", n)]
            return "left behind: " + repr(left) if left else ""
        finally:
            t.close()


def script(name):
    """A shell that ^C ends, and one with a trap, both without a terminal."""
    command, trap = {
        "script-confirm": ("tar -xwf a.tar <&7", False),
        "script-wait": (f"tar -xf a.tar {SLEEP}wait=USR1", False),
        "script-sleep": (f"tar -xf a.tar {SLEEP}sleep=30", False),
        "script-volume": ("tar -cML 50 -f v.tar s <&7", False),
        "script-slow-pipe": ("tar -xf - <&7", False),
        "script-trap": (f"tar -xf a.tar {SLEEP}wait=USR1", True),
        "script-trap-pipe": ("tar -xf - <&7", True),
    }[name]
    with tempfile.TemporaryDirectory(prefix="tar-interrupt.") as folder:
        text = SETUP + ("trap 'echo TRAPPED' INT\n" if trap else "") + "echo READY\n" + command + "\necho ST=$?\n"
        p = subprocess.Popen([BASH, "--norc", "--noprofile", "-c", text], cwd=folder, env=dict(ENV, HOME=folder),
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             start_new_session=True)
        out = b""
        while b"READY" not in out:
            data = os.read(p.stdout.fileno(), 65536)
            if not data:
                return "no start: " + repr(out)
            out += data
        time.sleep(0.8)
        os.killpg(p.pid, signal.SIGINT)
        try:
            out += p.communicate(timeout=8)[0]
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.communicate()
            return "INT does not end it"
        if trap:
            return "" if b"TRAPPED" in out and b"ST=130" in out and p.returncode == 0 else repr((p.returncode, out[-300:]))
        return "" if p.returncode == -signal.SIGINT and b"ST=" not in out else repr((p.returncode, out[-300:]))


def attempt(job):
    try:
        return job[1](job[0])
    except (OSError, subprocess.SubprocessError) as error:
        return repr(error)


def main():
    jobs = [(n, interactive) for n in CASES]
    jobs += [("script-" + n, script) for n in ("confirm", "wait", "sleep", "volume", "slow-pipe", "trap", "trap-pipe")]
    # Nearly all of the time is spent waiting.
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(attempt, jobs))
    failed = 0
    for (name, _), problem in zip(jobs, results):
        print(f"  {'FAIL' if problem else 'PASS'}  {name}{': ' + problem if problem else ''}")
        failed += bool(problem)
    print(f"tar-interrupt: {len(jobs) - failed} passed, {failed} failed")
    return failed != 0


if __name__ == "__main__":
    sys.exit(main())
