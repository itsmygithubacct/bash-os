#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""ssh-keyscan and the other small commands around ssh.

Every scenario runs twice, with Debian's programs and with bash-os, each time
in a private network, mount and PID namespace in which an sshd with keys made
for this run listens on the loopback device. Compared are the output, the
messages and the statuses. No other host is contacted and the home of the
user is hidden from all of them.

usage: ssh-tools-smoke.py [BASH_OS_BINARY]   (needs unprivileged user namespaces)
"""
import difflib
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()
COMMANDS = "ssh-keyscan ssh-agent ssh-add ssh-copy-id".split()
SCENARIOS = {
    "scan": """t ssh-keyscan -p 2222 127.0.0.1; t ssh-keyscan -q -p 2222 -t ed25519,rsa 127.0.0.1
        t ssh-keyscan -p 2222 -t ed25519 '127.0.0.1 a,b'; t ssh-keyscan -p 2222 -t ecdsa 127.0.0.2,x,y
        t ssh-keyscan -c -p 2222 127.0.0.1; t ssh-keyscan -D -p 2222 -t rsa,ecdsa 127.0.0.1
        t ssh-keyscan -D -O hashalg=sha256 -p 2222 -t ed25519 127.0.0.1; t ssh-keyscan -p 2222 -t ed25519 127.0.0.0/30
        t ssh-keyscan -p 2222 -t ed25519-sk 127.0.0.1; t ssh-keyscan -p 2223 127.0.0.1""",
    "scan-file": """printf '127.0.0.1\\n# no\\n\\n  127.0.0.2 x,y # z\\n127.0.0.3,q\\n' > list
        t ssh-keyscan -p 2222 -t ed25519 -f list; t ssh-keyscan -q -p 2222 -t ed25519 -f list 127.0.0.9
        ssh-keyscan -q -H -p 2222 -t ed25519 127.0.0.1 > known; ssh-keygen -F '[127.0.0.1]:2222' -f known | wc -l""",
    "agent": """t ssh-agent -a $PWD/s sh -c 'echo $SSH_AUTH_SOCK; stat -c %a s; ssh-add -l; exit 7'
        # The agent sees the end of the command now or ten seconds later, OpenSSH's as well.
        for i in $(seq 300); do [ -e s ] || break; sleep .05; done; t ls s; t true; t ssh-agent nosuch; t ssh-agent -t x
        t ssh-agent -Z; t ssh-agent -E foo; t ssh-agent -a no/such; t ssh-agent -k; SSH_AGENT_PID=x t ssh-agent -k
        eval "$(ssh-agent -c -a $PWD/s | sed 's/setenv \\(.*\\) \\(.*\\);/export \\1=\\2;/; s/Agent pid [0-9]*/Agent pid N/')"; t ssh-add -L; t ssh-agent -a $PWD/s
        ssh-agent -s -k | sed 's/[0-9][0-9]*/N/'; for i in $(seq 100); do [ -e s ] || break; sleep .05; done; t ls s""",
    "add": """t ssh-add; SSH_AUTH_SOCK=no t ssh-add -l; eval "$(ssh-agent)" > /dev/null; t ssh-add -l; t ssh-add
        t ssh-add rsa ecdsa ed25519; t ssh-add -l; t ssh-add -L; t ssh-add -l -E md5; t ssh-add -T rsa.pub ed25519.pub ca.pub
        t ssh-add -d rsa; t ssh-add -d rsa; t ssh-add -t 1h -c ed25519; t ssh-add -q -k rsa; t ssh-add -C ed25519; t ssh-add -l
        t ssh-add nosuch; cp rsa open; chmod 644 open; t ssh-add open; echo junk > junk; chmod 600 junk; t ssh-add junk
        printf '#!/bin/sh\\necho secret\\n' > ask; chmod +x ask; export SSH_ASKPASS=$PWD/ask SSH_ASKPASS_REQUIRE=force; t ssh-add locked
        t ssh-add -x; t ssh-add -l; t ssh-add rsa; t ssh-add -X; t ssh-add -X; t ssh-add -l; t ssh-add -D; t ssh-add -l; t ssh-add -lL
        ssh-add -q -t 1 rsa; ssh-add -l | wc -l; sleep 1.6; t ssh-add -l; ssh-agent -k > /dev/null""",
    "login": """cp ed25519.pub boot; eval "$(ssh-agent)" > /dev/null; ssh-add -q ed25519; t ssh h echo in; ssh-add -q -D; t ssh h echo in
        ssh-add -q ecdsa; t ssh h echo in; cp ecdsa.pub boot; t ssh h echo in; ssh-add -q -c ecdsa; t ssh h echo in; ssh-agent -k > /dev/null""",
    "copy-id": """K=~/.ssh/authorized_keys; cp ed25519.pub boot; B="-o IdentityFile=$PWD/ed25519"
        t ssh-copy-id; t ssh-copy-id -i nosuch h; t ssh-copy-id -i rsa h; t ssh-copy-id -n -i rsa h; ls $K; t ssh-copy-id -f -i rsa.pub $B h
        cat $K; stat -c %a $K ~/.ssh; t ssh-copy-id -i rsa h; printf %s "$(cat rsa.pub)" > $K; t ssh-copy-id -f -i ecdsa $B h; cat $K
        t ssh-copy-id -i ecdsa h; rm $K; eval "$(ssh-agent)" > /dev/null; ssh-add -q rsa ecdsa; cat rsa.pub >> boot; t ssh-copy-id $B h; cat $K
        t ssh-copy-id h; ssh-agent -k > /dev/null; t ssh-copy-id -t x/y -f -i rsa $B h; cat ~/x/y; t ssh-copy-id -f -i rsa -p 9 h; ls -A ~/.ssh""",
    "copy-id-sftp": """K=~/.ssh/authorized_keys; cp ed25519.pub boot; B="-o IdentityFile=$PWD/ed25519"
        t ssh-copy-id -s -f -i rsa $B h; cat $K; printf %s "$(cat rsa.pub)" > $K; t ssh-copy-id -s -f -i ecdsa $B h; cat $K; stat -c %a $K
        t ssh-copy-id -s -i ecdsa h; ls -A ~/.ssh""",
}
INNER = r"""
stop () { echo "ssh-tools-smoke: $1"; exit 98; }
# The sshd logs in as the user of this test, whose home is hidden for that.
H=$(getent passwd "$(id -u)" | cut -d: -f6); [ -d "$H" ] || stop "no home"
mount -t tmpfs t /mnt && touch /mnt/bash && mount --bind "$4" /mnt/bash || stop "no shell"
mount -t tmpfs -o mode=755 t "$H" && [ -z "$(ls -A "$H")" ] || stop "the home is not hidden"
export HOME=$H USER=$(id -un) LOGNAME=$(id -un)
D=$1; ip link set lo up || stop "no loopback device"
mount -t tmpfs t /etc/ssh || stop "no /etc/ssh"; mount -t tmpfs t /tmp || stop "no /tmp"; mkdir /tmp/w; cd /tmp/w
cp "$D"/{rsa,ecdsa,ed25519,locked}{,.pub} "$D/ed25519-cert.pub" "$D/ca.pub" .; mkdir -m 700 ~/.ssh
printf 'Host h\nHostName 127.0.0.1\nPort 2222\nStrictHostKeyChecking no\nUserKnownHostsFile /dev/null\nLogLevel ERROR\nBatchMode yes\n' > ~/.ssh/config
{ echo "Port 2222"; echo "ListenAddress 0.0.0.0"; echo "PidFile none"; echo "UsePAM no"; echo "PerSourcePenalties no"
  echo "MaxStartups 200"; echo "StrictModes no"; echo "PasswordAuthentication no"; echo "Subsystem sftp internal-sftp"
  echo "AuthorizedKeysFile .ssh/authorized_keys /tmp/w/boot"; for k in rsa ecdsa ed25519; do echo "HostKey $D/$k"; done; echo "HostCertificate $D/ed25519-cert.pub"; } > c
: > log; /usr/sbin/sshd -D -e -f /tmp/w/c 2> log & for i in $(seq 100); do grep -q listening log && break; sleep .05; done
grep -q listening log || stop "sshd did not start: $(cat log)"
if [ "$2" = new ]; then
  # Without the folder in PATH, as the shell takes a program there before its own.
  mkdir /tmp/bin; for n in $3; do printf '#!/bin/bash\nPATH=${PATH#/tmp/bin:} exec /mnt/bash --norc --noprofile -c '"'"'"$0" "$@"'"'"' %s "$@"\n' $n > /tmp/bin/$n; done
  chmod +x /tmp/bin/*; PATH=/tmp/bin:$PATH
fi
t () { echo "## $*"; timeout -s KILL 20 "$@" > o 2> e < /dev/null; echo "status $?"; sort o; tr -d '\r' < e | sort | sed 's/^/2: /'; } 2> /dev/null
. "$D/script-$5"
"""


def run(folder, side, name):
    result = subprocess.run(
        ["timeout", "-k", "2", "60", "unshare", "--map-current-user", "--keep-caps", "-mnpiu", "--fork", "--mount-proc",
         "--kill-child", "/bin/bash", "-c", INNER, "inner", str(folder), side, " ".join(COMMANDS), str(BINARY), name],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/tmp"})
    text = result.stdout.decode("utf-8", "replace").replace(str(folder), "FOLDER")
    return re.sub(r"(copy-id\.)[A-Za-z0-9]{10}", r"\1X", text)


def main():
    path = "/usr/sbin:/usr/bin"
    if any(not shutil.which(name, path=path) for name in COMMANDS + ["sshd", "ssh-keygen", "ip"]):
        print("SKIP ssh tools: the programs to compare with are not installed")
        return 0
    # Without this a command that the shell lacks would be Debian's on both sides.
    for name in COMMANDS:
        kind = subprocess.run([BINARY, "--norc", "--noprofile", "-c", 'type -t "$0"', name], capture_output=True, text=True).stdout
        if kind.strip() != "builtin":
            print(f"FAIL {name} is no builtin of {BINARY}")
            return 1
    if subprocess.run(["unshare", "--map-current-user", "--keep-caps", "-mnpiu", "--fork", "ip", "link", "set", "lo", "up"],
                      capture_output=True).returncode:
        print("SKIP ssh tools: user namespaces are not available")
        return 0
    failed = 0
    with tempfile.TemporaryDirectory(prefix="ssh-tools-", dir="/var/tmp") as scratch:
        folder = Path(scratch)

        def keygen(*args):
            subprocess.run(["/usr/bin/ssh-keygen", "-q", *args], cwd=folder, check=True, stdin=subprocess.DEVNULL)
        for kind in ("rsa", "ecdsa", "ed25519"):
            keygen("-t", kind, "-N", "", "-C", "made-up", "-f", kind)
        keygen("-t", "ed25519", "-N", "", "-C", "ca", "-f", "ca")
        keygen("-t", "ecdsa", "-N", "secret", "-C", "locked", "-f", "locked")
        keygen("-s", "ca", "-h", "-I", "id", "-n", "localhost", "ed25519.pub")
        for name, text in SCENARIOS.items():
            (folder / f"script-{name}").write_text(text + "\n")
        jobs = [(side, name) for name in SCENARIOS for side in ("ref", "new")]
        with ThreadPoolExecutor(4) as pool:
            results = dict(zip(jobs, pool.map(lambda job: run(folder, *job), jobs)))
        for name in SCENARIOS:
            want, have = results["ref", name], results["new", name]
            good = want == have and "status 0" in want
            failed += not good
            print("ok" if good else "FAIL", name)
            if not good:
                print("\n".join(difflib.unified_diff(want.split("\n"), have.split("\n"), "Debian", "bash-os", "", "", 1)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
