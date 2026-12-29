#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""su, newgrp and sg for ordinary users through `su --serve` (r134-a5-052):
Debian's rules, what the new process gets, the terminal, and hostile clients.

Everything runs in a user namespace on fixture account files, with the uids
of fixture accounts; no system account file is read or written.

Usage: python3 tests/su-service.py [BASH]"""

import os
import re
import resource
import signal
import socket
import struct
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import service_harness as harness
from service_harness import BUSY, CLOSED, as_user, result_of, start_as

BINARY = harness.enter_namespace(__file__)
OK, DENIED, LOCKED, NEED_PASSWORD = 0, 1, 2, 9
SU, NEWGRP = 1, 2
SECRET = harness.PASSWORD
ANN, BOB, KAY, TWIN, MANY = 4200, 4201, 4202, 4203, 4210
CLUB, GATE, SHUT, OPEN = 4300, 4301, 4302, 4303
STARTED, STOPPED, EXITED, GO, SIGNAL, TERMINATE = range(1, 7)
TODAY = int(time.time()) // 86400
REFUSED = "su: Authentication failure\n"


def request(kind, target=b"", secret=None, **over):
    f = dict(magic=0x31555342, has=secret is not None, length=len(secret or b"")) | over
    return struct.pack("=4I", f["magic"], kind, f["has"], f["length"]) \
        + target.ljust(64, b"\0") + (secret or b"").ljust(4096, b"\0")


def start_block(strings=(), flags=0, argc=0, size=None):
    data = b"".join(s + b"\0" for s in strings)
    return struct.pack("=4I", flags, 0o22, argc, len(data) if size is None else size) + data


class SuService(harness.ServiceTest):
    command, source, serve = "su", BINARY, "--serve"

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(dir=self.tmp.name))
        self.root.chmod(0o755)
        etc = self.root / "etc"
        etc.mkdir()
        h = self.hash
        rows = [("root", 0, h, "/bin/bash"), ("ann", ANN, h, "/bin/sh"), ("bob", BOB, h, "/bin/bash"),
                ("kay", KAY, h, "/bin/sh"), ("twin1", TWIN, h, "/bin/sh"), ("twin2", TWIN, h, "/bin/sh"),
                ("bang", 4220, "!" + h, "/bin/sh"), ("empty", 4221, "", "/bin/sh"), ("star", 4222, "*", "/bin/sh"),
                ("gone", 4223, h, "/bin/sh"), ("must", 4224, h, "/bin/sh"), ("aged", 4225, h, "/bin/sh"),
                ("broken", 4226, h, "/nosuch")]
        rows += [(f"many{i}", MANY + i, h, "/bin/sh") for i in range(9)]
        aging = {"gone": "19000:0:99999:7::1:", "must": "0:0:99999:7:::", "aged": "19000:0:30:7:::",
                 "kay": f"{TODAY - 28}:0:30:7:::"}
        for name in ("bob", "root"):
            home = self.root / name
            home.mkdir(0o700)
            uid = BOB if name == "bob" else 0
            os.chown(home, uid, uid)
        home = lambda n: self.root / n if n in ("bob", "root") else "/nonexistent"
        (etc / "passwd").write_text("".join(f"{n}:x:{u}:{u}::{home(n)}:{s}\n" for n, u, _, s in rows))
        (etc / "shadow").touch(0o600)
        (etc / "shadow").write_text("".join(f"{n}:{p}:{aging.get(n, '19000:0:99999:7:::')}\n" for n, _, p, _ in rows))
        (etc / "group").write_text("".join(f"{n}:x:{u}:\n" for n, u, _, _ in rows if n != "kay")
                                   + f"staff:x:{KAY}:\nclub:x:{CLUB}:ann,bob\ngate:x:{GATE}:bob\n"
                                   f"shut:x:{SHUT}:\nopen:x:{OPEN}:\n")
        (etc / "gshadow").touch(0o600)
        (etc / "gshadow").write_text(f"club:!::ann,bob\ngate:{h}::bob\nshut:!::\nopen:::\n")
        (etc / "shells").write_text("/bin/bash\n")
        (etc / "login.defs").write_text("USERGROUPS_ENAB yes\nENV_PATH PATH=/usr/bin:/bin\nENV_SUPATH PATH=/usr/sbin:/usr/bin:/bin\n")
        self.socket = self.root / "run/socket"
        self.env = dict(PATH="/usr/bin:/bin", LC_ALL="C", TERM="dumb", PHCLIB_PASSWD=str(etc / "passwd"),
                        PHCLIB_SHADOW=str(etc / "shadow"), GROUP_FILE=str(etc / "group"),
                        GSHADOW_FILE=str(etc / "gshadow"), SHELLS_FILE=str(etc / "shells"),
                        LOGIN_DEFS=str(etc / "login.defs"), BPW_LOCK_DIR=str(self.root / "fail"),
                        BSU_SOCKET=str(self.socket), BASHOS_SHIM_COMMAND="su=su")
        self.log = open(self.root / "log", "w+")
        self.addCleanup(self.log.close)
        self.server = None
        self.addCleanup(self.check_log)
        self.addCleanup(self.stop)
        self.start()

    def check_log(self):
        text = (self.root / "log").read_text()
        self.assertNotRegex(text, "Sanitizer|runtime error")
        self.assertNotIn(SECRET.decode(), text)

    def su(self, *args, uid=ANN, groups=(CLUB,), data=SECRET + b"\n", env=(), cwd="/", before=None, **how):
        """su ARGS run by UID without a terminal: status, output, errors."""
        def enter():
            os.setsid()
            if before:
                before()
        r = subprocess.run([self.binary, "--norc", "-c", 'su "$@"; exit $?', "_", *args], input=data,
                           env=self.env | dict(env), cwd=cwd, user=uid, group=uid, extra_groups=list(groups),
                           preexec_fn=enter, capture_output=True, timeout=60, **how)
        return r.returncode, r.stdout.decode(), r.stderr.decode().replace("Password: ", "")

    # Who may

    def test_command(self):
        self.assertEqual(self.su("bob", "-c", "id -u; id -g; id -G; echo $0 $@", "a", "b"),
                         (0, f"{BOB}\n{BOB}\n{BOB} {CLUB} {GATE}\na b\n", ""))
        self.assertEqual(self.su("-c", "id -u"), (0, "0\n", ""))
        self.assertEqual(self.su("bob", "-c", "cat; echo err >&2; exit 7", data=SECRET + b"\nrest\nof it"),
                         (7, "rest\nof it", "err\n"))
        self.assertEqual(self.su("bob", "-c", "kill -TERM $$"), (143, "", "Terminated\n"))
        self.assertEqual(self.su("broken", "-c", "x"), (127, "", "su: failed to execute /nosuch: No such file or directory\n"))

    def test_refusals(self):
        for name in ("bang", "empty", "star"):
            for word in (SECRET, b"", b"!", b"*"):
                self.assertEqual(self.su(name, "-c", "id", data=word + b"\n"), (1, "", REFUSED), (name, word))
        self.assertEqual(self.su("bob", "-c", "id", data=b"wrong\n"), (1, "", REFUSED))
        self.assertEqual(self.su("bob", "-c", "id", data=b""), (1, "", REFUSED))
        self.assertEqual(self.su("gone", "-c", "id"), (1, "", "Your account has expired; please contact your system "
                                                             "administrator.\n" + REFUSED))
        self.assertEqual(self.su("must", "-c", "id")[:2], (1, ""))
        self.assertEqual(self.su("aged", "-c", "id")[:2], (1, ""))
        self.assertEqual(self.su("kay", "-c", "id -u"), (0, f"Warning: your password will expire in 2 days.\n{KAY}\n", ""))
        self.assertEqual(self.su("-g", "club", "bob"), (1, "", "su: only root can specify alternative groups\n"))
        self.assertEqual(self.su("nosuch"), (1, "", "su: user nosuch does not exist or the user entry does not "
                                                   "contain all the required fields\n"))
        self.assertEqual(self.su("bob", "-c", "id", uid=TWIN), (1, "", REFUSED))

    def test_root_and_expired_accounts(self):
        """Root needs neither password nor service, but su checks the account."""
        for args, first in [(["gone"], "Your account has expired;"), (["must"], "You are required to change your password"),
                            (["--no-account-check", "gone"], "su: kernel auth")]:
            status, out, err = self.su(*args, "-c", "id", uid=0)
            self.assertEqual((status, out, err[:len(first)]), (1, "", first))

    def test_lockout(self):
        """Wrong guesses stop only their caller, and only at that target."""
        fail = self.root / "fail"
        fail.mkdir(mode=0o700, exist_ok=True)
        root = "COUNT=3\nLAST=1\nLOCKED_UNTIL=0\n"   # a record of login's
        (fail / "fail.0").write_text(root)
        for name in ("bob", "root"):
            for _ in range(5):
                self.assertEqual(self.su(name, "-c", "id", data=b"wrong\n"), (1, "", REFUSED))
        def ann_is_locked():
            for name in ("bob", "root"):
                status, out, err = self.su(name, "-c", "id")
                self.assertEqual((status, out), (1, ""))
                self.assertRegex(err, r"^su: account locked; try again in \d+ seconds\n$")
        ann_is_locked()
        self.assertEqual(self.su("bob", "-c", "id", uid=KAY, data=b"wrong\n")[0], 1)
        for name, uid in (("bob", BOB), ("root", 0)):
            self.assertEqual(self.su(name, "-c", "id -u", uid=KAY), (0, f"{uid}\n", ""))
        ann_is_locked()
        self.assertIn(f"{KAY}\n", self.su("kay", "-c", "id -u")[1])
        self.assertEqual((fail / "fail.0").read_text(), root)
        self.assertEqual({x.name for x in fail.glob("fail.*")}, {"fail.0", f"fail.su.{ANN}.{BOB}", f"fail.su.{ANN}.0"})

    def test_lockout_group(self):
        for _ in range(5):
            self.su("--newgrp", "gate", data=b"wrong\n")
        self.assertIn("locked", self.su("--newgrp", "gate")[2])
        self.assertEqual(self.su("--sg", "gate", "id -g", uid=KAY), (0, f"Password: {GATE}\n", ""))
        self.assertIn("locked", self.su("--newgrp", "gate")[2])
        self.assertEqual([x.name for x in (self.root / "fail").glob("fail.*")], [f"fail.group.{ANN}.{GATE}"])

    def test_service_down(self):
        self.stop()
        self.assertEqual(self.su("bob", "-c", "id"),
                         (1, "", "su: cannot reach the su service: No such file or directory\n"))

    # What the new process gets

    def test_process(self):
        def before():
            resource.setrlimit(resource.RLIMIT_NOFILE, (100, 200))
            resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 21))
            resource.setrlimit(resource.RLIMIT_STACK, (1 << 20, 1 << 23))
            os.nice(5)
            os.umask(0o077)
            signal.signal(signal.SIGUSR1, signal.SIG_IGN)
            signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGUSR2])
        script = "cat /proc/self/status | grep -E '^(Uid|Gid|Sig(Blk|Ign|Cgt)|Cap(Inh|Prm|Eff|Amb)|NoNewPrivs)'; " \
                 "ls /proc/self/fd | wc -l; ulimit -Sn; ulimit -Hn; ulimit -Sf; ulimit -Hf; ulimit -Ss; umask; nice; pwd; tty"
        status, out, err = self.su("bob", "-s", "/bin/bash", "-c", script, before=before, pass_fds=())
        zero = "0" * 16
        self.assertEqual((status, err), (1, ""))
        self.assertEqual([re.sub(r"\s+", " ", x) for x in out.splitlines()],
                         [f"Uid: {' '.join([str(BOB)] * 4)}", f"Gid: {' '.join([str(BOB)] * 4)}",
                          f"SigBlk: {zero}", f"SigIgn: {zero}", f"SigCgt: {zero}", f"CapInh: {zero}", f"CapPrm: {zero}",
                          f"CapEff: {zero}", f"CapAmb: {zero}", "NoNewPrivs: 0",
                          "4",   # the three, and the directory that ls reads
                          "200", "200", "2048", "2048", "1024", "0007", str(min(os.nice(0) + 5, 19)), "/", "not a tty"])
        self.assertEqual(self.su("kay", "-c", "umask", before=lambda: os.umask(0o022))[1].splitlines()[1], "0022")

    def test_environment(self):
        given = dict(KEPT="1", LD_PRELOAD="/x", LD_LIBRARY_PATH="/x", TMPDIR="/x", BASH_ENV="/nosuch", ENV="/nosuch",
                     HOME="/h", USER="u", LOGNAME="l", SHELL="/bin/sh", PATH="/usr/bin:/bin:/q")
        dump = self.root / "dump"   # in place of a shell, whose /etc/profile would set PATH
        dump.write_text("#!/usr/bin/python3 -I\nimport os\nprint(*(k + '=' + v for k, v in os.environ.items()), sep='\\0')\n")
        dump.chmod(0o755)
        def env(*args, extra={}):
            status, out, err = self.su(*args, env=given | extra)
            self.assertEqual(status, 0, err)
            found = dict(x.split("=", 1) for x in out.strip().split("\0") if x)
            return {k: v for k, v in found.items() if k in given or k in ("TERM", "MAIL")}
        bob = dict(HOME=str(self.root / "bob"), SHELL=str(dump), USER="bob", LOGNAME="bob", MAIL="/var/mail/bob", TERM="dumb")
        rest = dict(KEPT="1", PATH=given["PATH"], BASH_ENV="/nosuch", ENV="/nosuch")
        self.assertEqual(env("-s", str(dump), "bob"), bob | rest)
        self.assertEqual(env("-l", "-s", str(dump), "bob"), bob | dict(PATH="/usr/bin:/bin"))
        self.assertEqual(env("-l", "-w", "KEPT,HOME,LD_PRELOAD", "-s", str(dump), "bob"), bob | dict(PATH="/usr/bin:/bin", KEPT="1"))
        self.assertEqual(env("-m", "bob", extra=dict(SHELL=str(dump))), rest | dict(HOME="/h", USER="u", LOGNAME="l", SHELL=str(dump),
                                                       MAIL="/var/mail/bob", TERM="dumb"))
        self.assertEqual(env("-s", str(dump), "root"), dict(KEPT="1", PATH=given["PATH"], HOME=str(self.root / "root"), SHELL=str(dump),
                                           USER="u", LOGNAME="l", MAIL="/var/mail/root", TERM="dumb"))
        self.assertEqual(env("-l", "-s", str(dump), "root")["PATH"], "/usr/sbin:/usr/bin:/bin")

    def test_shell(self):
        self.assertEqual(self.su("-", "bob", "-c", "echo $0; pwd"), (0, f"-bash\n{self.root}/bob\n", ""))
        self.assertEqual(self.su("-s", "/bin/sh", "bob", "-c", "echo $0 $SHELL"), (0, "sh /bin/sh\n", ""))
        self.assertEqual(self.su("-s", "/bin/bash", "kay", "-c", "echo $0")[1:],
                         ("Warning: your password will expire in 2 days.\nsh\n", "su: using restricted shell /bin/sh\n"))
        self.assertEqual(self.su("-", "many1", "-c", "pwd"),
                         (0, "/\n", "su: warning: cannot change directory to /nonexistent: No such file or directory\n"))

    def test_directory(self):
        """The directory is entered with the target's rights."""
        private = self.root / "private"
        private.mkdir(0o700)
        os.chown(private, ANN, ANN)
        status, out, err = self.su("bob", "-c", "echo ran", cwd=private)
        self.assertEqual((status, out), (0, "ran\n"), err)
        self.assertEqual(self.su("bob", "-c", "pwd", cwd=self.root)[1], f"{self.root}\n")

    # newgrp and sg

    def test_newgrp(self):
        self.assertEqual(self.su("--newgrp", "club", "-c", "id -g; id -G; id -u", data=b""),
                         (0, f"{CLUB}\n{CLUB}\n{ANN}\n", ""))
        self.assertEqual(self.su("--sg", "club", "id -G", data=b"", groups=(CLUB, OPEN)), (0, f"{CLUB} {OPEN}\n", ""))
        self.assertEqual(self.su("--sg", "gate", "id -G; echo $KEPT", env=dict(KEPT="1")),
                         (0, f"Password: {GATE} {CLUB}\n1\n", ""))
        self.assertEqual(self.su("--newgrp", "gate", data=b"wrong\n"), (1, "Password: ", "newgrp: permission denied\n"))
        self.assertEqual(self.su("--sg", "shut", "id"), (1, "Password: ", "sg: permission denied\n"))
        self.assertEqual(self.su("--newgrp", "open"), (1, "", "newgrp: permission denied\n"))
        self.assertEqual(self.su("--newgrp", "nosuch"), (1, "", "newgrp: no such group\n"))
        self.assertEqual(self.su("--newgrp", "club", "-c", "exit 9", data=b"")[0], 9)

    def test_newgrp_twice(self):
        """As Debian's newgrp: the new group is the gid, and does not stay in
        the list for the next one."""
        inner = f"{self.binary} --norc -c 'su --newgrp ann -c \"id -G; grep Groups /proc/self/status\"'"
        for groups, kept in (((ANN,), ""), ((ANN, OPEN), f" {OPEN}")):
            status, out, err = self.su("--newgrp", "club", "-c", inner, data=b"", groups=groups)
            self.assertEqual((status, out.split("\n")[0]), (0, f"{ANN}{kept}"), err)
            self.assertEqual(out.split("Groups:")[1].split(), f"{ANN}{kept}".split())

    # On a terminal

    ASK = "Password: "

    def test_terminal_shell(self):
        status, out = self.terminal(ANN, ["-s", "/bin/sh", "bob"], [
            (self.ASK, SECRET), ("$ ", b"id -u; stty size; echo $PPID"), ("$ ", b"sleep 60"), ("sleep 60", b"\x03"),
            ("$ ", b"sleep 61"), ("sleep 61", b"\x1a"), ("$ ", b"jobs; kill -9 %1; wait; stty -echo"),
            ("$ ", b"exit 5; exit 5")])   # the first one fails if dash has not noticed yet that the job is gone
        self.assertEqual(status, 5, out)
        self.assertIn(f"{BOB}\n", out)
        self.assertIn("Stopped", out)
        self.assertNotIn(SECRET.decode(), out)

    def test_terminal_command(self):
        """With -c the program keeps the terminal's descriptors, but cannot
        read another line into it as the controlling terminal."""
        status, out = self.terminal(ANN, ["bob", "-c", "echo ready; cat"], [(self.ASK, SECRET), ("ready", b"\x03")])
        out = out.replace("^C", "")     # the terminal may show it after the first bytes of su's answer
        self.assertEqual((status, out), (-signal.SIGINT if status < 0 else 130,
                                         "Password: \nready\n\nSession terminated, killing shell... ...killed.\n"))
        status, out = self.terminal(ANN, ["-P", "bob", "-c", "tty; sleep 60"], [(self.ASK, SECRET), ("/dev/pts/", b"\x03")])
        self.assertEqual(status, 130, out)

    def test_terminal_stop(self):
        """The whole session can be stopped and resumed from the caller's shell."""
        status, out = self.terminal(ANN, [], [
            ("$ ", b"PS1='ann% '; su -s /bin/sh bob"), (self.ASK, SECRET), ("$ ", b"kill -STOP $$"), ("ann% ", b"stty -a | grep -c ' echo '; jobs"),
            ("ann% ", b"fg"), ("su -s /bin/sh bob\r\n", b"id -u"), (f"{BOB}", b"exit 3"), ("ann% ", b"echo status=$?; exit")],
            shell=["-i"])
        self.assertIn("status=3", out)
        self.assertRegex(out, r"Stopped .*su -s")
        self.assertIn("\n1\n", out)

    def test_terminal_newgrp(self):
        status, out = self.terminal(ANN, ["--newgrp", "club"], [("$ ", b"id -g"), (f"{CLUB}", b"exit 4")], groups=[CLUB])
        self.assertEqual(status, 4, out)
        self.assertNotIn(self.ASK, out)

    def test_terminal_interrupted_prompt(self):
        status, out = self.terminal(ANN, ["bob"], [(self.ASK, b"\x03")])
        self.assertIn(status, (-2, 130), out)

    def test_output_is_complete(self):
        status, out = self.terminal(ANN, ["--newgrp", "club", "-c", "seq 1 20000"], [], groups=[CLUB])
        self.assertEqual((status, out), (0, "".join(f"{i}\n" for i in range(1, 20001))))

    # Clients that do not keep to the rules

    def raw(self, uid, action, groups=()):
        def run():
            with self.connect() as s:
                return action(s)
        return as_user(uid, run, groups)

    def ask_raw(self, data, fds=4):
        def action(s):
            opened = [os.open("/", os.O_PATH)] + [os.open("/dev/null", os.O_RDWR) for _ in range(fds - 1)] if fds else []
            try:
                socket.send_fds(s, [data], opened) if opened else s.sendall(data)
                s.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            return self.reply(s)
        while (code := self.raw(ANN, action)) == BUSY:
            time.sleep(0.02)
        return code

    def test_requests(self):
        good = request(NEWGRP, b"club")
        self.assertEqual(self.ask_raw(good), OK)
        self.assertEqual(self.ask_raw(request(NEWGRP, b"gate")), NEED_PASSWORD)
        self.assertEqual(self.ask_raw(request(SU, b"bob", SECRET)), OK)
        self.assertEqual(self.ask_raw(request(NEWGRP, b"gate", b"x")), DENIED)
        for bad in (request(NEWGRP, b"club", magic=1), request(0, b"club"), request(3, b"bob", SECRET),
                    request(SU, b"bob"), request(SU, b"bob", SECRET, length=5000), request(SU, b"bob", SECRET, has=2),
                    request(SU, b"bob", SECRET, length=3), request(SU, b"bob", SECRET, has=0),
                    request(NEWGRP, b"x" * 64), request(NEWGRP, b"club\0x"), request(SU, b"../bob", SECRET),
                    request(SU, b"", SECRET), request(SU, str(BOB).encode(), SECRET)):
            self.assertEqual(self.ask_raw(bad), DENIED, bad[:90])
        self.assertEqual(self.ask_raw(good, fds=0), DENIED)
        for n in (1, 3, 5, 8):
            self.assertEqual(self.ask_raw(good, fds=n), CLOSED)
        self.assertEqual(self.ask_raw(good[:-1]), CLOSED)
        self.assertEqual(self.ask_raw(b""), CLOSED)
        self.children(0)

    def test_start_block(self):
        """A bad description of the program ends the session, as the user."""
        mark = self.root / "bob/mark"
        def play(block):
            def action(s):
                null = os.open("/dev/null", os.O_RDWR)
                socket.send_fds(s, [request(SU, b"bob", SECRET)], [os.open("/", os.O_PATH), null, null, null])
                if self.reply(s) != OK:
                    return "refused"
                s.sendall(block)
                try:
                    if len(s.recv(8)) < 8:
                        return CLOSED
                except ConnectionResetError:
                    return CLOSED
                s.sendall(struct.pack("=2I", GO, 0))
                return struct.unpack("=2I", s.recv(8) or bytes(8))
            return self.raw(ANN, action)
        run = f"touch {mark}".encode()
        self.assertEqual(play(start_block([run], flags=16)), (EXITED, 0))
        self.assertEqual(mark.stat().st_uid, BOB)
        mark.unlink()
        for block in (start_block([run], flags=16, size=5 << 20), start_block([run], flags=16, argc=1 << 30),
                      struct.pack("=4I", 16, 0o22, 0, len(run)) + run):
            self.assertEqual(play(block), CLOSED)
        # What runuser -u does is not for su's callers: the shell runs, not the arguments.
        self.assertEqual(play(start_block([b"exit 5", b"touch", str(mark).encode()], flags=16 | 256, argc=2)),
                         (EXITED, 5 << 8))
        self.assertFalse(mark.exists())
        # Fewer strings than announced are empty ones.
        self.assertEqual(play(start_block([b"true"], flags=16 | 32, argc=5))[0], EXITED)
        self.assertFalse(mark.exists())
        self.children(0)

    def test_signals_of_a_client(self):
        """su's client may only resume the program or end it."""
        def action(s):
            r, w = os.pipe()
            null = os.open("/dev/null", os.O_RDWR)
            socket.send_fds(s, [request(SU, b"bob", SECRET)], [os.open("/", os.O_PATH), null, w, null])
            self.reply(s)
            s.sendall(start_block([b"trap '' TERM HUP; echo up; while :; do sleep .1; done"], flags=16))
            s.recv(8)
            s.sendall(struct.pack("=2I", GO, 0))
            os.read(r, 10)
            for sig in (signal.SIGKILL, signal.SIGSTOP, signal.SIGUSR1, signal.SIGHUP, 0, 999, 2 ** 32 - 1):
                s.sendall(struct.pack("=2I", SIGNAL, sig))
            s.sendall(struct.pack("=2I", 77, 1))
            s.settimeout(1)
            try:
                return "ended", s.recv(8)
            except TimeoutError:
                pass
            s.settimeout(10)
            s.sendall(struct.pack("=2I", TERMINATE, 0))
            return struct.unpack("=2I", s.recv(8))
        self.assertEqual(self.raw(ANN, action), (EXITED, signal.SIGKILL))

    def test_client_disappears(self):
        for extra in ([], ["-P"]):
            mark = self.root / "bob/pid"
            p = subprocess.Popen([self.binary, "--norc", "-c", 'su "$@"; exit $?', "_", *extra, "bob", "-c",
                                  f"trap '' TERM HUP; echo $$ > {mark}; while :; do sleep .1; done"], env=self.env, cwd="/",
                                 user=ANN, group=ANN, extra_groups=[], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
            p.stdin.write(SECRET + b"\n")
            p.stdin.flush()
            end = time.monotonic() + 20
            while not (mark.exists() and mark.read_text()) and time.monotonic() < end:
                time.sleep(0.05)
            pid = int(mark.read_text())
            os.kill(pid, 0)
            p.kill()
            p.wait()
            p.stdin.close()
            while Path(f"/proc/{pid}").exists() and time.monotonic() < end:
                time.sleep(0.05)
            self.assertFalse(Path(f"/proc/{pid}").exists())
            mark.unlink()
        self.children(0)

    def test_limits(self):
        """A user's sessions do not use up those of the others."""
        def many():
            held = []
            while True:
                s = self.connect()
                null = os.open("/dev/null", os.O_RDWR)
                try:
                    socket.send_fds(s, [request(NEWGRP, b"club")], [os.open("/", os.O_PATH), null, null, null])
                except OSError:
                    pass   # refused early
                code = self.reply(s)
                held.append(s)
                if code == OK:
                    s.sendall(start_block([b"sleep 60"], flags=16))
                    s.recv(8)
                    s.sendall(struct.pack("=2I", GO, 0))
                elif len(held) > 32:
                    break
                else:
                    held.pop().close()
                    time.sleep(0.02)
            time.sleep(0.5)
            Path(ready).write_text("x")
            while not Path(done).exists():
                time.sleep(0.05)
            for s in held:
                s.close()
            return code, len(held) - 1
        where = self.root / "shared"
        where.mkdir()
        where.chmod(0o777)
        ready, done = where / "ready", where / "done"
        child = start_as(ANN, many)
        end = time.monotonic() + 60
        while not ready.exists() and time.monotonic() < end:
            time.sleep(0.05)
        self.assertEqual(self.su("bob", "-c", "id -u", uid=KAY), (0, f"{BOB}\n", ""))
        done.touch()
        self.assertEqual(result_of(child), (BUSY, 32))
        self.children(0)

    def test_silent_clients(self):
        """Neither before nor after the password does a client hold a child for long."""
        with self.connect():
            pass
        def action(s):
            null = os.open("/dev/null", os.O_RDWR)
            socket.send_fds(s, [request(NEWGRP, b"club")], [os.open("/", os.O_PATH), null, null, null])
            begun = self.reply(s), time.monotonic()
            s.settimeout(20)
            return begun[0], s.recv(8), time.monotonic() - begun[1]
        code, data, waited = self.raw(ANN, action)
        self.assertEqual((code, data), (OK, b""))
        self.assertTrue(8 < waited < 14, waited)

    def test_session_is_not_open_to_its_user(self):
        """The process between the two belongs to the target but cannot be
        traced, and holds nothing of the service."""
        with subprocess.Popen([self.binary, "--norc", "-c", 'su "$@"; exit $?', "_", "-s", "/bin/sh", "bob",
                               "-c", 'echo "$PPID"; exec sleep 60'], env=self.env, cwd="/",
                              user=ANN, group=ANN, extra_groups=[], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, start_new_session=True) as p:
            try:
                p.stdin.write(SECRET + b"\n")
                p.stdin.flush()
                # The command's parent is the session, a child of this service.
                # Other processes can disappear at any point during a /proc scan.
                session = p.stdout.readline().decode().strip()
                self.assertTrue(session.isdecimal(), session)
                self.assertEqual(self.children(1), [session])
                status = Path(f"/proc/{session}/status")
                self.assertIn(f"\nUid:\t{BOB}\t", status.read_text())
                self.assertNotEqual(status.stat().st_uid, BOB)  # non-dumpable
            finally:
                p.kill()

    def test_only_root_serves(self):
        self.stop()
        self.assertEqual(self.su("--serve"), (1, "", "su: Permission denied.\n"))


if __name__ == "__main__":
    unittest.main()
