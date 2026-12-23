#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""useradd, usermod, userdel, groupadd and the other commands for accounts.

Every scenario runs twice, with Debian's programs and with bash-os, each time
in a private user, mount and PID namespace with a scratch /etc, /srv and /var
of its own; homes are below /srv. Compared are the output, the statuses and what the files hold, own
and allow afterwards. The files of the machine are never touched.

usage: accounts-smoke.py [BASH_OS_BINARY]   (needs unprivileged user namespaces)
"""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

BINARY = str(Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve())
COMMANDS = ("adduser addgroup deluser delgroup "
            "useradd usermod userdel groupadd groupmod groupdel chpasswd chgpasswd chage gpasswd newusers "
            "pwck grpck pwconv pwunconv grpconv grpunconv vipw vigr chsh chfn newgrp sg").split()
FILES = {
    "passwd": "root:x:0:0:root:/root:/bin/bash\nmail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n"
              "ann:x:1000:1000:Ann:/srv/ann:/bin/bash\nbob:x:1001:1001::/srv/bob:/bin/sh\n",
    "shadow": "root:*:20000:0:99999:7:::\nmail:*:20000:0:99999:7:::\nann:!:20001:1:90:7:14:21000:\n"
              "bob:$1$ab$cd:20002:0:99999:7:::\n",
    "group": "root:x:0:\nmail:x:8:\nshadow:x:42:\nusers:x:100:ann\nann:x:1000:\nbob:x:1001:ann\nproj:x:1500:ann,bob\n",
    "gshadow": "root:*::\nmail:*::\nshadow:*::\nusers:*::ann\nann:!::\nbob:!::ann\nproj:!:ann:ann,bob\n",
    "subuid": "ann:100000:65536\n",
    "subgid": "ann:100000:65536\n",
    "login.defs": "MAIL_DIR /var/mail\nUID_MIN 1000\nUID_MAX 60000\nGID_MIN 1000\nGID_MAX 60000\nUMASK 022\n"
                  "HOME_MODE 0700\nCHFN_RESTRICT rwh\nUSERGROUPS_ENAB yes\nENCRYPT_METHOD SHA512\nPASS_MAX_DAYS 99999\n"
                  "PASS_MIN_DAYS 0\nPASS_WARN_AGE 7\n",
    "default/useradd": "HOME=/srv\n",
    "adduser.conf": "DHOME=/srv\n",
    "deluser.conf": "",
    "pam.d/newusers": "password required pam_unix.so sha512\n",
    "pam.d/chsh": "auth sufficient pam_rootok.so\nauth required pam_unix.so\naccount required pam_unix.so\n",
    "pam.d/chfn": "auth sufficient pam_rootok.so\nauth required pam_unix.so\naccount required pam_unix.so\n",
    "shells": "# shells\n/bin/sh\n/bin/bash\n /usr/bin/dash # a remark\n/bin/none\n",
}
SCENARIOS = {
    "useradd": """t useradd carl; t useradd -m -c 'Dora D' -s /bin/bash -G users,proj dora; t useradd carl
        t useradd -r sys1; t useradd -u 1000 x; t useradd -o -u 1000 -N y; t useradd -g nosuch z; t useradd 'a:b'
        t useradd -e 2030-01-01 -f 5 -p '$1$x$y' eve; t useradd -d rel q; t useradd bob; t useradd -K UID_MIN=5000 far""",
    "usermod": """t usermod -aG mail bob; t usermod -G '' ann; t usermod -l anna -c New ann; t usermod -L bob
        t usermod -U bob; t usermod -u 1000 bob; t usermod -u 3000 bob; t usermod -s /bin/bash -e 2031-02-03 -f 9 bob
        t usermod -v 5-9 -w 7-8 bob; t usermod -V 100000-100010 anna; t usermod -g proj bob; t usermod nosuch
        t usermod -c New anna""",
    "home": """t useradd -m tim; echo mine > /srv/tim/f; chown tim:tim /srv/tim/f; t usermod -u 4000 tim
        t usermod -d /srv/tom -m tim; t usermod -d /srv/tom -m -l tom tim; : > /var/mail/tom; chown tom /var/mail/tom
        t userdel -r tom; t userdel -r bob""",
    "userdel": "t userdel ann; t userdel bob; t userdel bob; t userdel nosuch",
    "groups": """t groupadd new; t groupadd -g 1500 dup; t groupadd -f new; t groupadd new; t groupadd -r low
        t groupadd -U ann,bob two; t groupadd -U nosuch three; t groupmod -n old new; t groupmod -g 77 proj
        t groupmod -aU bob users; t groupmod -g 1000 bob; t groupdel ann; t groupdel old; t groupdel old""",
    "gpasswd": """t gpasswd -a bob users; t gpasswd -a nosuch users; t gpasswd -d ann proj; t gpasswd -d ann proj
        t gpasswd -A bob -M ann,bob users; t gpasswd -r proj; t gpasswd -R proj; t gpasswd -a ann nosuch""",
    "chage": """t chage -l ann; t chage -l bob; t chage -M 30 -m 2 -W 3 -I 4 -E 2030-01-01 -d 2025-01-01 bob
        t chage -l bob; t chage -il bob; t chage -d 0 bob; t chage -l bob; t chage -E -1 -I -1 -M -1 bob
        t chage -l bob; t chage -E bad bob; t chage -l nosuch""",
    "passwords": """i 'ann:$1$a$b\\nbob:h\\n' chpasswd -e; i 'ann:q\\nnosuch:r\\nbad\\n' chpasswd -e
        i 'proj:h\\n' chgpasswd -e; i 'proj:h\\nnosuch:x\\n' chgpasswd -e; t chpasswd -c nosuch; t chpasswd -e -m""",
    "newusers": """i 'n1:x:::One:/srv/n1:/bin/sh\\nn2:y:2000:users::/srv/n2:/bin/sh\\n' newusers
        i 'n3:x:::\\n' newusers""",
    "check": """echo 'bad:x' >> /etc/passwd; echo 'ghost:!:1:0:9:7:::' >> /etc/shadow; echo 'g2:x:9:ann,zed' >> /etc/group
        mkdir -p /srv/ann; t pwck -r; t pwck -rq; t grpck -r; i 'y\\ny\\nn\\ny\\n' pwck -q; i 'y\\ny\\ny\\n' grpck
        t pwck -s; t grpck -s; t pwck -r /etc/nosuch""",
    "convert": "t pwunconv; ls /etc/shadow; t pwunconv; t pwconv; t grpunconv; t grpconv",
    "locks": """echo -n $$ > /etc/passwd.lock; t useradd a; rm /etc/passwd.lock; echo -n $$ > /etc/group.lock
        t groupadd a; t gpasswd -a bob users; rm /etc/group.lock; echo -n 999999 > /etc/group.lock; t groupadd b""",
    "edit": """printf '#!/bin/sh\\nsleep 1.1; echo "$0 $1"; echo "u:x:5:5::/:" >> "$1"\\n' > /tmp/ed; chmod +x /tmp/ed
        export EDITOR=/tmp/ed; t vipw; t vigr -s; EDITOR=/bin/false; t vipw; EDITOR=/bin/true; t vipw; t vigr -q""",
    "prefix": """mkdir -p /tmp/p; cp -a /etc /tmp/p/; t useradd -P /tmp/p -M pat; t groupadd -P /tmp/p gg
        t usermod -P /tmp/p -aG gg pat; t userdel -P /tmp/p pat; t useradd -P rel z; t useradd -R rel z
        (cd /tmp/p/etc; cat passwd shadow group gshadow)""",
    "adduser": """mkdir -p /etc/skel; echo hi > /etc/skel/.rc; V="--verbose --disabled-password --comment"
        t adduser $V Dora dora; t adduser $V x dora; t adduser $V y --uid 1000 y; t adduser $V z --ingroup nosuch z
        t adduser $V e --shell /bin/sh --home /srv/e2 --ingroup proj eve; t adduser $V n 1abc; t adduser $V n 'a b'
        t adduser --verbose --system s1; t adduser --verbose --system --group s2; t adduser --system ann
        t adduser --verbose bob users; t adduser bob users; t adduser bob nosuch; t adduser nosuch users
        t addgroup --verbose g1; t addgroup g1; t addgroup --verbose --system g2; t addgroup --gid 1500 g3""",
    "deluser": """mkdir -p /srv/bob/d /srv/ann; echo x > /srv/bob/d/f; chown -R bob /srv/bob; echo m > /var/mail/bob
        t deluser --verbose ann proj; t deluser ann proj; t deluser ann ann; t deluser --system ann
        t deluser --verbose --remove-home --backup --backup-to /tmp bob; tar tzf /tmp/bob.tar.gz | sort
        t deluser --verbose ann; t deluser ann; t delgroup --only-if-empty users; t delgroup --verbose proj
        t delgroup --system users; t delgroup nosuch; t deluser --system nosuch""",
    "chsh": """t chsh; t chsh -s /bin/sh ann; t chsh -s '' ann; t chsh -s /no/such ann; t chsh -s /etc/passwd ann
        t chsh -s /usr/bin/dash ann; t chsh -s /bin/none ann; t chsh -s a:b ann; t chsh -s a,b ann; t chsh -s x=y ann
        t chsh -s $'a\\x01' ann; t chsh nosuch; t chsh 'a b'; t chsh a b; t chsh -s; t chsh -Z; t chsh -R rel ann
        i '\\n' chsh bob; i ' /bin/bash \\n' chsh bob; i '/bin/sh' chsh bob; i ' \\n' chsh bob; i 'a:b\\n' chsh bob
        echo 'bob:x:5:5::/:' >> /etc/passwd; t chsh -s /bin/sh bob""",
    "chfn": """t chfn; t chfn -f A -r B -w C -h D -o E bob; t chfn -f '' bob; t chfn -o x=1,y bob; t chfn -r a,b bob
        t chfn -f a:b bob; t chfn -w $'\\xc3\\xa9' bob; t chfn -r $'\\xc3\\xa9' bob; t chfn -o a:b bob; t chfn -h 1 ann
        t chfn -f 12345678901234567890123456789012345678901234567890123456789012345678901234567890 bob
        i '\\n\\n3 \\n' chfn ann; i 'N\\n \\n \\n \\nq=1\\n' chfn ann; t chfn -r 9 ann; t chfn nosuch; t chfn -Z
        sed -i 's/^ann:x:1000:1000:[^:]*/ann:x:1000:1000:a=1,b,c=2,d,e,f,g/' /etc/passwd; t chfn -w 4 ann
        t chfn -o k=v ann; t chfn -o '' ann""",
    "newgrp": """for p in newgrp sg; do t $p nosuch; t $p proj 'id -g; id -G; echo $0'; t $p -c 'exit 7' proj; t $p proj ''
        i 'id -g; exit 3\\n' $p proj; i 'id -g' $p; t $p -Z; t $p -c; t $p 1500 id; t $p proj -; done
        sed -i 's|^\\(root.*:\\).*|\\1/bin/nosuch|' /etc/passwd; t newgrp proj id; : > /etc/passwd; t newgrp proj id""",
    "ordinary": """service; u ann chsh -s /bin/sh bob; u ann chsh nosuch; u ann chsh a b
        u ann chfn -r 1 bob; u ann chfn -f X; u ann chfn -o X; u ann chfn -f X nosuch; u ann chfn -f X -Z; u ann chfn -Z -f X; u ann chsh -s /bin/sh; u ann chfn -r 7 -w 8
        u ann chsh -s /etc/passwd; u ann chfn -h a,b; u ann newgrp nosuch; u ann newgrp ann 'id -g'
        u ann newgrp proj 'id -g'; u ann sg proj -c 'id -g; exit 5'
        sed -i 's/^CHFN.*//' /etc/login.defs; u ann chfn -r 1; rm /etc/shells
        sed -i 's|^ann.*|ann:x:1000:1000::/:/bin/zz|' /etc/passwd; u ann chsh -s /bin/sh; stop_service""",
}
INNER = r"""
# Whatever a command does, nothing outside the scratch folders can be written.
stop () { echo "accounts-smoke: $1"; exit 98; }
mount --make-rprivate / && mount -o remount,bind,ro=recursive / || stop "no read-only tree"
for d in /usr/local /home /srv /dev/shm /tmp /run "$1"; do
  if ( : > "$d/.accounts-smoke-$$" ) 2>/dev/null; then rm -f "$d/.accounts-smoke-$$"; stop "$d can be written"; fi
done
mount -t tmpfs t /mnt; mkdir -m 755 /mnt/etc /mnt/srv /mnt/var /mnt/run; mkdir -m 2775 /mnt/var/mail
umask 022; cp -r "$1"/etc/. /mnt/etc/; cp "$1/shell" "$1/script" "$1/terminal.py" /mnt/run/; chmod 640 /mnt/etc/shadow /mnt/etc/gshadow
chgrp 42 /mnt/etc/shadow /mnt/etc/gshadow
for d in /dev/shm /tmp /run /home /dev/mqueue; do mount -t tmpfs -o mode=755 t $d || stop "$d"; done
[ -z "$(ls -A /dev/shm)" ] || stop "/dev/shm is not empty"
mount --bind /mnt/run /run; mount --bind /mnt/etc /etc; mount --bind /mnt/var /var; mount --bind /mnt/srv /srv
mount -t proc p /proc; cd /tmp
exec env -i PATH=/usr/sbin:/usr/bin LC_ALL=C TZ=UTC HOME=/tmp SIDE="$2" /bin/bash --norc /run/script
"""
PRELUDE = r"""
names=" %s "
t () { echo "## $*"; "$@" < /dev/null > /tmp/.o 2> /tmp/.e; echo "status $?"; sed 's/^/1: /' /tmp/.o
  sed '/^Usage:/,$d; s/^/2: /' /tmp/.e; }
i () { local text=$1; shift; echo "## $*"; printf "$text" | "$@" > /tmp/.o 2> /tmp/.e; echo "status $?"
  sed 's/^/1: /' /tmp/.o; sed '/^Usage:/,$d; s/^/2: /' /tmp/.e; }
for n in $names; do eval "$n () { if [[ \$SIDE = new ]]; then timeout -s KILL 20 /run/shell --norc --noprofile -c '$n \"\$@\"' $n \"\$@\"; else timeout -s KILL 20 $n \"\$@\" 2>/tmp/.x; s=\$?; cat /tmp/.x >&2; return \$s; fi; }"; done
# As the user $1 on a terminal, with the password of ann as soon as it is asked for.
service () { chmod 755 /run /run/shell; chmod 644 /etc/{passwd,group,shells,login.defs}; mkdir -m 755 /run/s /run/bash-os; if [[ $SIDE = new ]]; then
    # The services take only argon2id, and the session sets the caller's limits.
    ulimit -Hc 0; cp -p /etc/login.defs /run/s/; sed -i /^ENCRYPT/d /etc/login.defs
    echo ann:secret | chpasswd; cat /run/s/login.defs > /etc/login.defs
    /run/shell --norc --noprofile -c 'passwd serve' & served=$!
    /run/shell --norc --noprofile -c 'su --serve' & served+=" $!"
    for n in {1..100}; do [[ -S /run/bash-os/passwd/socket && -S /run/bash-os/su/socket ]] && return; sleep .1; done
    echo "no service"; else echo ann:secret | chpasswd -c SHA512; for n in chsh chfn newgrp; do cp /usr/bin/$n /run/s/; chmod 4755 /run/s/$n; done
    ln -s newgrp /run/s/sg; fi; }
stop_service () { [[ -z $served ]] || { kill $served; wait $served; } 2> /dev/null; rm -rf /run/s; }
u () { local user=$1 name=$2; shift 2; echo "## $user: $name $*"
  if [[ $SIDE = new ]]; then set -- /run/shell --norc --noprofile -c "$name"' "$@"; exit $?' $name "$@"
  else set -- /run/s/$name "$@"; fi
  python3 -I /run/terminal.py $user "$@" | sed 's|^/run/s/||'; }
""" % " ".join(COMMANDS)
TERMINAL = r"""
import os, pty, pwd, select, sys, time
user, command = pwd.getpwnam(sys.argv[1]), sys.argv[2:]
groups = os.getgrouplist(user.pw_name, user.pw_gid)
child, fd = pty.fork()
if not child:
    os.setgroups(groups); os.setresgid(*[user.pw_gid] * 3); os.setresuid(*[user.pw_uid] * 3)
    os.execv(command[0], command)
text, asked, end = b"", False, time.monotonic() + 20
while time.monotonic() < end:
    if select.select([fd], [], [], 1)[0]:
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        text += data
        if not asked and b"Password: " in text:
            asked = True
            time.sleep(0.2)     # echo is off by then
            os.write(fd, b"secret\n")
else:
    os.kill(child, 9)
    text += b"[no end]"
status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
print(text.decode("utf-8", "replace").replace("\r", "").split("Usage:")[0].rstrip("\n"))
print("status", status)
"""
ENDING = r"""
cd /etc; for f in passwd shadow group gshadow; do echo "== $f"; cat $f; done; for f in subuid subgid; do echo "== $f"; sort $f; done
stat -c '%n %a %u %g' passwd shadow group gshadow
find /srv /var/mail -printf '%p %m %U %G %y\n' | sort; ls -A /etc | grep -E 'lock|\+$|edit|\.[0-9]+$'
"""


def run(side, name, text):
    with tempfile.TemporaryDirectory(prefix="accounts-") as scratch:
        base = Path(scratch)
        (base / "etc").mkdir()
        for file, content in FILES.items():
            (base / "etc" / file).parent.mkdir(exist_ok=True)
            (base / "etc" / file).write_text(content)
        shutil.copy(BINARY, base / "shell")
        (base / "terminal.py").write_text(TERMINAL)
        (base / "script").write_text(PRELUDE + text + "\n" + ENDING)
        result = subprocess.run(
            ["timeout", "-k", "2", "60", "unshare", "--map-root-user", "--map-auto", "-mnpiu", "--fork",
             "--mount-proc", "--kill-child", "/bin/bash", "-c", INNER, "inner", scratch, side],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = result.stdout.decode("utf-8", "replace")
    if not Path("/usr/bin/crontab").exists():
        # deluser of Debian passes over the crontab then; this shell has the command.
        text = re.sub(r"(?m)^.*crontab.*\n", "", text)
    # A new hash has a salt of its own.
    return re.sub(r"\$6\$[./\w]{8,16}\$[./\w]{86}|\$argon2id\$[^:]*", "HASH", text)


def main():
    path = "/usr/sbin:/usr/bin"
    if any(not shutil.which(name, path=path) for name in COMMANDS):
        print("SKIP accounts smoke: the programs to compare with are not installed")
        return 0
    if subprocess.run(["unshare", "--map-root-user", "--map-auto", "-mp", "--fork", "sh", "-c",
                       "mount --make-rprivate / && mount -o remount,bind,ro=recursive /"],
                      capture_output=True).returncode:
        print("SKIP accounts smoke: user namespaces with a range of ids are not available")
        return 0
    # A missing one would fall back to Debian's program and compare it with itself.
    known = subprocess.run([BINARY, "--norc", "--noprofile", "-c", "compgen -b"], capture_output=True, text=True).stdout.split()
    missing = sorted(set(COMMANDS) - set(known))
    if missing:
        print("FAIL not in this shell:", *missing)
        return 1
    jobs = [(side, name) for name in SCENARIOS for side in ("ref", "new")]
    with ThreadPoolExecutor(4) as pool:
        results = dict(zip(jobs, pool.map(lambda job: run(job[0], job[1], SCENARIOS[job[1]]), jobs)))
    failed = 0
    for name in SCENARIOS:
        want, have = results["ref", name], results["new", name]
        good = want == have and "== gshadow" in want and "status 0" in want
        failed += not good
        print("ok" if good else "FAIL", name)
        if not good:
            import difflib
            print("\n".join(difflib.unified_diff(want.split("\n"), have.split("\n"), "Debian", "bash-os", "", "", 1)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
