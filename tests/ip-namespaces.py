#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""ip must leave the shell that runs it where it is: `ip-namespaces.py BASH`.

Everything runs in user, network and mount namespaces of its own, with a
private /run. Without the right to make those the checks are skipped.
"""
import os
import pty
import re
import select
import subprocess
import sys
import time

SETUP = """mount --make-rprivate / && mount -t tmpfs none /run && mkdir /run/netns || exit 77
exec "$@" """
PRIVATE = ["unshare", "-Urnmpf", "--mount-proc", "--kill-child", "sh", "-c", SETUP, "sh"]
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "PS1": "$ ", "TERM": "dumb"}

# name, script, what it prints
CASES = [
    ("netns add leaves the shell where it is",
     """was=$(readlink /proc/$$/ns/net)
for word in a ad add; do ip netns $word new-$word; echo "$?"; done
[ "$(readlink /proc/$$/ns/net)" = "$was" ] && echo same || echo moved
for name in new-a new-ad new-add; do ip netns list | grep -x $name; done
ip netns add new-a""",
     "0\n0\n0\nsame\nnew-a\nnew-ad\nnew-add\n"
     'Cannot create namespace file "/run/netns/new-a": File exists\n'),
    ("the lines of a batch after netns add stay in the old namespace",
     """ip link set lo up
printf 'netns add q1\\nlink show up\\n' | ip -o -br -b -; echo "${PIPESTATUS[1]}"
echo 'netns a q2' | ip -b -; ip -br link show up""",
     "lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP> \n0\n"
     "lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP> \n"),
    ("input without an end that is no dump",
     """ulimit -v 4000000
for what in 'route restore' 'route showdump' 'rule restore'; do ip $what < /dev/zero; echo "$?"; done""",
     "Magic mismatch (1 elems, 0 magic)\n1\nMagic mismatch (1 elems, 0 magic)\n1\n"
     "Magic mismatch (1 elems, 0 magic)\n255\n"),
    ("a batch with -force goes on after a VRF that is not there",
     """printf 'vrf exec nope true\\nvrf show nope\\nnetns list\\n' > /run/b; ip netns add q1
ip -b /run/b; echo "$?"; ip -force -b /run/b; echo "$?"
printf 'netns set .. 1\\nnetns list\\n' | ip -force -b -; echo "$?" """,
     "Invalid VRF name\nCommand failed /run/b:1\n1\n"
     "Invalid VRF name\nCommand failed /run/b:1\nInvalid VRF\nCommand failed /run/b:2\nq1\n1\n"
     'Invalid netns name ".."\n255\n'),
    ("a SIGINT for the program alone does not end the script",
     """unshare --user sh -c 'kill -INT $$'; echo "after $?" """,
     "after 130\n"),
]

# The child that asks the other namespace fails at one of these limits.
LIMITS = """ip netns add q1
for n in 4 5 6 7 8 9 10 11 12; do
  (ulimit -n $n; ip link add v1 link lo link-netns q1 netns q1 type macvlan; echo "end $n")
done 2> /dev/null"""


def run(bash, script):
    return subprocess.run([*PRIVATE, bash, "--norc", "--noprofile", "-c", script], env=ENV, timeout=60,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="replace")


def read_until(fd, what, seconds=20):
    text, end = "", time.monotonic() + seconds
    while not re.search(what, text):
        left = end - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            raise AssertionError(f"no {what!r} in {text!r}")
        text += os.read(fd, 4096).decode(errors="replace")
    return text


def interrupt(bash):
    """^C ends a command that waits for its input, and the shell goes on."""
    pid, fd = pty.fork()
    if not pid:
        os.execvpe(PRIVATE[0], [*PRIVATE, bash, "--norc", "--noprofile", "-i"], ENV)
    try:
        # A read that ends at once would show as another number than 130.
        os.write(fd, b"mkfifo /run/f; exec 9<>/run/f; echo go$((1+1))\n")
        read_until(fd, "go2")
        for n, what in enumerate(("route restore", "route showdump", "rule restore", "rule r")):
            os.write(fd, f"echo in{n}$((1+1)); ip {what} <&9\n".encode())
            read_until(fd, f"in{n}2")
            time.sleep(0.3)
            os.write(fd, b"\x03")
            os.write(fd, f"echo out{n}-$?.\n".encode())
            text = read_until(fd, rf"out{n}-\d+\.")
            assert f"out{n}-130." in text, (what, text)
    finally:
        os.close(fd)
        os.waitpid(pid, 0)


def main():
    bash = os.path.abspath(sys.argv[1])
    probe = run(bash, "type -t ip")
    if probe.returncode:
        print("SKIP ip namespaces: no private namespaces here")
        return 0
    assert probe.stdout == "builtin\n", probe.stdout
    failed = 0

    def report(name, wrong):
        nonlocal failed
        failed += bool(wrong)
        print(f"{'FAIL' if wrong else 'ok'} {name}" + (f": {wrong}" if wrong else ""))

    for name, script, want in CASES:
        got = run(bash, script).stdout
        report(name, "" if got == want else f"{got!r} instead of {want!r}")
    got = run(bash, LIMITS).stdout
    want = "".join(f"end {n}\n" for n in range(4, 13))
    report("a child that fails does not go on with the script", "" if got == want else repr(got))
    try:
        interrupt(bash)
        report("^C ends the reading of a dump", "")
    except (AssertionError, OSError) as error:
        report("^C ends the reading of a dump", str(error))
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
