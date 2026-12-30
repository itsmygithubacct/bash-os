#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Who may log in to sshd, and what a session gets.

A server runs in a private network, mount and PID namespace with accounts made
for this run; OpenSSH's client goes to it. Where Debian's sshd is installed it
has to give the same answers. No other host is contacted, the real accounts
and the home of the user are hidden.

usage: sshd-login.py [BASH_OS_BINARY]   (needs unprivileged user namespaces)
"""
import base64
import ctypes
import hashlib
import os
import resource
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

W = Path("/tmp/w")
TODAY = int(time.time() // 86400)
ACCOUNTS = {        # name: password field, expiry day, shell
    "tester": ("*", "", "/bin/bash"), "locked": ("!$6$salt$hash", "", "/bin/bash"), "nopass": ("!", "", "/bin/bash"), "keyonly": ("!*", "", "/bin/bash"),
    "gone": ("*", TODAY - 1, "/bin/bash"), "today": ("*", TODAY, "/bin/bash"), "zero": ("*", 0, "/bin/bash"),
    "closed": ("*", "", "/usr/sbin/nologin"), "true": ("*", "", "/bin/true"), "noshell": ("*", "", "/no/such/shell"), "odd": ("*", "", f"{W}/odd-shell"),
    "narrow": ("*", "", "/bin/rbash"),
}


def isolate():
    """Runs as uid 1000 of the namespace, with rights over its mounts only."""
    os.umask(0o022)     # sudo sets 002 for some; no key counts in a folder that others may write to
    run = lambda *a: subprocess.run(a, check=True)
    run("mount", "--make-rprivate", "/")
    home = os.environ["OUTER_HOME"]
    if home != "/" and os.path.isdir(home):
        run("mount", "-t", "tmpfs", "none", home)
    run("mount", "-t", "tmpfs", "none", "/tmp")
    run("ip", "link", "set", "lo", "up")
    W.mkdir()
    # An /etc of its own, with links to all that is not made here.
    made = "passwd", "shadow", "group", "nologin"
    os.mkdir("/mnt/etc")
    run("mount", "--rbind", "/etc", "/mnt/etc")
    run("mount", "-t", "tmpfs", "none", "/etc")
    for name in os.listdir("/mnt/etc"):
        if name not in made:
            os.symlink(f"/mnt/etc/{name}", f"/etc/{name}")
    passwd, shadow = ["root:x:0:0::/root:/bin/sh", "sshd:x:100:65534::/run/sshd:/usr/sbin/nologin"], []
    for name, (password, expiry, shell) in ACCOUNTS.items():
        passwd.append(f"{name}:x:1000:1000::{W}/{name}:{shell}")
        shadow.append(f"{name}:{password}:19000:0:99999:7::{expiry}:")
    for name, lines in ("passwd", passwd), ("shadow", shadow), ("group", ["root:x:0:", "users:x:1000:"]):
        Path(f"/etc/{name}").write_text("\n".join(lines) + "\n")
    for key in "host", "id", "other":
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", key, "-f", W / key)
    (W / "odd-shell").write_text("#!/no/such/program\n")
    (W / "odd-shell").chmod(0o755)
    for name in ACCOUNTS:
        keys(name, (W / "id.pub").read_text())
    if os.path.exists(home + "/.ssh"):
        sys.exit("the home is not hidden")


def keys(name, text):
    folder = W / name / ".ssh"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    (folder / "authorized_keys").write_text(text)
    (folder / "authorized_keys").chmod(0o600)


class Server:
    port = 2200

    def __init__(self, binary, config="", options=(), group=False, **env):
        Server.port += 1
        self.port, self.log = str(Server.port), W / f"log{Server.port}"
        conf = W / f"conf{self.port}"
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": str(W), **env}
        if binary:
            env["BASHSSHD_RUN_DIR"] = f"{W}/run{self.port}"
            command = [binary, "--norc", "--noprofile", "-c", 'sshd run "$@"', "_", "-a", "127.0.0.1", "-p", self.port,
                       "-k", W / "host", "-F", conf, *options]
        else:
            config += f"\nListenAddress 127.0.0.1\nPort {self.port}\nHostKey {W}/host\nPidFile none\nUsePAM no\nPerSourcePenalties no\n"
            command = ["/usr/sbin/sshd", "-D", "-e", "-f", conf]
        conf.write_text(config + "\n")
        with open(self.log, "w") as log:
            self.process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=group)
        for _ in range(200):
            try:
                socket.create_connection(("127.0.0.1", int(self.port)), 1).close()
                break
            except OSError:
                time.sleep(.05)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.process.kill()
        self.process.wait()

    def ssh(self, command, *options, user="tester", key="id", program="ssh", text="", level="ERROR", term="dumb", timeout=20):
        """Returns the status, the output and the messages."""
        args = [program, "-F", "none", "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no",
                "-o", "BatchMode=yes", "-o", f"LogLevel={level}", "-o", f"Port={self.port}", *options]
        if key:
            args += ["-o", "IdentitiesOnly=yes", "-i", W / key]
        args += [f"{user}@127.0.0.1"] + ([command] if command else [])
        r = subprocess.run(args, input=text, capture_output=True, text=True, timeout=timeout, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TERM": term})
        return r.returncode, r.stdout.strip(), r.stderr.strip()


class SecurityKey:
    """An agent with one ed25519-sk key made here. Its signatures carry the flags it is told."""

    def __init__(self, name):
        self.path, self.flags = W / f"{name}.agent", 1
        self.pem = W / f"{name}.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", self.pem], check=True)
        der = subprocess.run(["openssl", "pkey", "-in", self.pem, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
        self.kind = b"sk-ssh-ed25519@openssh.com"
        self.blob = b"".join(map(self.string, (self.kind, der[-32:], b"ssh:")))
        self.line = f"{self.kind.decode()} {base64.b64encode(self.blob).decode()}\n"
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.bind(str(self.path))
        self.listener.listen(8)
        threading.Thread(target=self.serve, daemon=True).start()

    @staticmethod
    def string(data):
        return struct.pack(">I", len(data)) + data

    def serve(self):
        while True:
            peer = self.listener.accept()[0].makefile("rwb")
            while len(head := peer.read(4)) == 4:
                request = peer.read(struct.unpack(">I", head)[0])
                peer.write(self.string(self.answer(request)))
                peer.flush()

    def answer(self, request):
        if request[0] == 11:                    # which keys are there?
            return b"\x0c" + struct.pack(">I", 1) + self.string(self.blob) + self.string(b"")
        if request[0] != 13:                    # sign
            return b"\x05"
        at = 5 + struct.unpack(">I", request[1:5])[0]
        size = struct.unpack(">I", request[at:at + 4])[0]
        data = request[at + 4:at + 4 + size]
        tail = bytes([self.flags]) + struct.pack(">I", 1)
        message = W / "to-sign"
        message.write_bytes(hashlib.sha256(b"ssh:").digest() + tail + hashlib.sha256(data).digest())
        signed = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.pem, "-in", message], check=True, capture_output=True).stdout
        return b"\x0e" + self.string(self.string(self.kind) + self.string(signed) + tail)


def security_key(binary):
    """A key of this kind counts only when somebody has touched it."""
    key = SecurityKey("sk" + ("new" if binary else "ref"))
    keys("tester", key.line)
    try:
        with Server(binary) as server:
            for flags, want in (1, 0), (0, 255), (4, 255), (5, 0):
                key.flags = flags
                yield f"flags {flags}", server.ssh("echo in", "-o", f"IdentityAgent={key.path}", key=None)[0], want
    finally:
        keys("tester", (W / "id.pub").read_text())


def accounts(binary):
    """Neither a key nor a password helps with an account that is closed."""
    with Server(binary, "Subsystem sftp internal-sftp") as server:
        with ThreadPoolExecutor(4) as pool:
            names = list(ACCOUNTS)
            results = dict(zip(names, pool.map(lambda name: server.ssh("echo in", user=name), names)))
            files = dict(zip(names, pool.map(lambda name: server.ssh("", "-b", "-", user=name, program="sftp", text="pwd\n")[0], names)))
        for name, want in dict(tester=0, locked=255, keyonly=255, nopass=0 if binary else 255, gone=255, today=0, zero=255, closed=1, noshell=255, odd=None).items():
            if want is None:
                continue
            yield name, results[name][0], want
            yield f"sftp as {name}", files[name], 0 if name == "closed" else want


def nologin(binary):
    """While /etc/nologin is there, only root gets in; the others see why."""
    with Server(binary) as server:
        yield "before", server.ssh("echo in")[1], "in"
        Path("/etc/nologin").write_text("closed until noon\n")
        status, out, err = server.ssh("echo in", level="INFO")
        os.unlink("/etc/nologin")
        yield "with the file", (status > 0, out, "closed until noon" in err), (True, "", True)
        yield "after", server.ssh("echo in")[1], "in"


def system_language(environment, locale):
    """The two files that say which language the sessions of this computer have."""
    folder = Path("/etc/default")
    if folder.is_symlink():
        folder.unlink()
        folder.mkdir()
    for path, text in (Path("/etc/environment"), environment), (folder / "locale", locale):
        if path.is_symlink():
            path.unlink()
        path.write_text(text)


def own_group(binary):
    """A group that the user alone is in may write to the home, .ssh and the key file."""
    files = {name: Path(f"/etc/{name}").read_text() for name in ("passwd", "group")}
    home, switch = W / "tester", Path("/etc/nsswitch.conf")
    places = home, home / ".ssh", home / ".ssh" / "authorized_keys"
    mounts = []
    def account(name, gid):
        return f"{name}:x:1000:{gid}::{home}:/bin/bash\n"
    alone = files["passwd"].replace(":1000:1000:", ":1000:1001:").replace(account("tester", 1001), account("tester", 1000))
    other = "other:x:1002:1002::/:/bin/sh\n"
    try:
        with Server(binary, "", ["--auth-fail-max", "1000"] if binary else ()) as server:
            for what, passwd, members, modes, want in (
                    ("home", alone, "", (0o775, 0o700, 0o600), "in"), (".ssh", alone, "", (0o755, 0o770, 0o600), "in"), ("file", alone, "", (0o755, 0o700, 0o664), "in"),
                    ("listed", alone, "tester", (0o2775, 0o775, 0o664), "in"), ("same uid", files["passwd"], "", (0o775, 0o700, 0o600), "in"),
                    ("two listed", alone + other, "tester,other", (0o775, 0o700, 0o600), ""), ("another's", alone + other.replace("1002:1002", "1002:1000"), "", (0o775, 0o700, 0o600), ""),
                    ("a name without an account", alone, "tester,nobody-has-it", (0o755, 0o770, 0o600), ""), ("nobody's", files["passwd"].replace(":1000:1000:", ":1000:1001:"), "", (0o775, 0o700, 0o600), ""),
                    ("everybody", alone, "", (0o757, 0o700, 0o600), ""), ("everybody, sticky", alone, "", (0o1777, 0o700, 0o600), ""), ("file for everybody", alone, "", (0o755, 0o700, 0o606), "")):
                Path("/etc/passwd").write_text(passwd)
                Path("/etc/group").write_text(files["group"].replace("users:x:1000:", f"users:x:1000:{members}"))
                for place, mode in zip(places, modes):
                    place.chmod(mode)
                yield what, server.ssh("echo in")[1], want
            if not binary:
                return
            # What ours cannot know refuses. Debian's asks all sources.
            def mount(kind, *where):
                for place in where:
                    subprocess.run(["mount", "-t", kind, "none", place], check=True)
                    mounts.insert(0, place)
            mount("tmpfs", "/run")
            def shut(home_mode):
                for place, mode in zip(places, (home_mode, 0o700, 0o600)):
                    place.chmod(mode)
            Path("/etc/passwd").write_text(alone)
            Path("/etc/group").write_text(files["group"])
            for text, want in ((None, "in"), ("", "in"), ("passwd: files systemd\ngroup:compat [SUCCESS=merge] systemd\nhosts: files dns\n", "in"), ("# passwd: ldap\ngroup: files # sss\n", "in"),
                               ("passwd: files sss\n", ""), ("group: files [NOTFOUND=continue] ldap\n", ""), ("initgroups: winbind\n", ""), ("  group : nis files\n", ""), ("passwd:files\ngroup:sss", "")):
                switch.unlink(missing_ok=True)
                if text is not None:
                    switch.write_text(text)
                shut(0o775)
                yield f"nsswitch.conf {text!r}", server.ssh("echo in")[1], want
            shut(0o755)
            yield "accounts from elsewhere, a home of the user alone", server.ssh("echo in")[1], "in"
            shut(0o775)
            switch.write_text("group: compat\n")
            Path("/etc/group").write_text(files["group"] + "+:::\n")
            yield "compat with NIS", server.ssh("echo in")[1], ""
            switch.write_text("passwd: files\ngroup: files\n")
            # Numbers as the C library reads them, and lines without one.
            for name, line, want in (
                    ("passwd", "other:x:1002: 1000::/:/bin/sh", ""), ("passwd", "other:x:1002:+1000::/:/bin/sh", ""), ("passwd", "other:x:1002:1000x::/:/bin/sh", ""),
                    ("passwd", "other:x:1002:4294968296::/:/bin/sh", ""), ("passwd", "other:x:1002", ""), ("passwd", "same:x:+1000: 1000::/:/bin/sh", "in"), ("passwd", "\n# other:x:1002:1000::/:", "in"),
                    ("group", "more:x: +1000:root", ""), ("group", "more:x::root", ""), ("group", "more:x:1000", "in"), ("group", "more:x:+1000:tester", "in"), ("group", "more:x:1001:root", "in")):
                Path("/etc/passwd").write_text(alone + (line + "\n" if name == "passwd" else ""))
                Path("/etc/group").write_text(files["group"] + (line + "\n" if name == "group" else ""))
                yield f"{name} {line!r}", server.ssh("echo in")[1], want
            Path("/etc/passwd").write_text(alone)
            Path("/etc/group").write_text(files["group"])
            # An ACL that lets somebody else write; the mode shows its mask.
            def acl(*named, group=7, mask=7):
                entries = (1, 7, NOBODY), *named, (4, group, NOBODY), (16, mask, NOBODY), (32, 5, NOBODY)
                return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in sorted(entries))
            NOBODY = 0xffffffff
            for place in places:
                for what, value, want in (("no name", acl(), "in"), ("a user who reads", acl((2, 5, 1000)), "in"), ("a user who writes", acl((2, 7, 1000), group=0), ""),
                                          ("a group that writes", acl((8, 6, 1000)), ""), ("a user, but the mask", acl((2, 7, 1000), mask=5), "in")):
                    os.setxattr(place, "system.posix_acl_access", value)
                    yield f"an ACL of {place.name}, {what}", server.ssh("echo in")[1], want
                os.removexattr(place, "system.posix_acl_access")
                shut(0o775)
            text = places[2].read_text()
            mount("ramfs", home)
            places[1].mkdir()
            places[2].write_text(text)
            shut(0o775)
            yield "a filesystem without ACLs", server.ssh("echo in")[1], "in"
            subprocess.run(["umount", "-l", mounts.pop(0)], check=True)
            # Accounts that systemd has from elsewhere.
            switch.write_text("passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\n")
            yield "systemd, nothing there", server.ssh("echo in")[1], "in"
            services = Path("/run/systemd/userdb")
            services.mkdir(parents=True)
            for name, want in (("/run/userdb/README", "in"), ("/run/userdb/mallory.user", ""), ("/etc/userdb/mallory:tester.membership", ""), ("/run/host/userdb/more.group", ""),
                               (services / "io.systemd.DynamicUser", "in"), (services / "io.example.Accounts", "")):
                record = Path(name)
                record.parent.mkdir(parents=True, exist_ok=True)
                record.touch()
                yield f"systemd, {name}", server.ssh("echo in")[1], want
                record.unlink()
            Path("/run/userdb").rmdir()
            Path("/run/userdb").touch()
            yield "systemd, a folder that cannot be read", server.ssh("echo in")[1], ""
            Path("/run/userdb").unlink()
            Path("/run/userdb").mkdir()
            (services / "io.systemd.Home").touch()
            yield "systemd-homed without a home", server.ssh("echo in")[1], "in"
            if Path("/var/lib/systemd").is_dir():
                mount("tmpfs", "/var/lib/systemd")
                known = Path("/var/lib/systemd/home")
                known.mkdir()
                (known / "mallory.identity").touch()
                yield "systemd-homed with a home", server.ssh("echo in")[1], ""
            switch.write_text("passwd: files\ngroup: files\n")
            Path("/run/userdb/mallory.user").touch()
            yield "records that nobody asks for", server.ssh("echo in")[1], "in"
            switch.write_text("")
            # A line without an end: there is not enough memory to read on.
            Path("/etc/group").write_text(files["group"])
            with open("/etc/group", "a") as group:
                for _ in range(100):
                    group.write("x" * (1 << 20))
            size = int(Path(f"/proc/{server.process.pid}/statm").read_text().split()[0]) * resource.getpagesize() + (40 << 20)
            resource.prlimit(server.process.pid, resource.RLIMIT_AS, (size, size))
            yield "group not read to its end", server.ssh("echo in")[1], ""
            shut(0o755)
            yield "the same, a home of the user alone", server.ssh("echo in")[1], "in"
    finally:
        for place in mounts:
            subprocess.run(["umount", "-l", place], check=True)
        switch.unlink(missing_ok=True)
        os.symlink("/mnt/etc/nsswitch.conf", switch)
        for name, text in files.items():
            Path(f"/etc/{name}").write_text(text)
        for place, mode in zip(places, (0o755, 0o700, 0o600)):
            place.chmod(mode)


def language(binary):
    """Where the language of a session comes from. Debian's reads the files through PAM, which these servers go without."""
    show = 'echo "${LANG-unset}|${LC_TIME-unset}|${OTHER-unset}"'
    with Server(binary, "AcceptEnv LANG LC_*\nPermitUserEnvironment yes", LANG="daemon", LC_TIME="daemon") as server:
        system_language("", "")
        yield "of the daemon", server.ssh(show)[1], "unset|unset|unset"
        yield "from the client", server.ssh(show, "-o", "SetEnv=LANG=client")[1], "client|unset|unset"
        if binary:
            system_language("LANG=one\nOTHER=x\nexport LC_TIME='a b' # c\n", "# LANG=no\n LANG=\"two\"\nLANG2=x\n")
            keys("tester", 'environment="LANG=key" ' + (W / "id.pub").read_text())
            yield "from the files", server.ssh(show, "-o", "SetEnv=LANG=client")[1], "two|a b|unset"
            keys("tester", (W / "id.pub").read_text())
            system_language("", "")


def environment(binary):
    """A session does not see what stood in the environment of the server."""
    system_language("", "")
    secret = dict(MY_TOKEN="secret-of-the-daemon", LANG="daemon", LANGUAGE="daemon", LC_TIME="daemon", SSH_AUTH_SOCK="/tmp/of-the-daemon", TERM="daemon", BASH_ENV="/tmp/x", ENV="/tmp/x")
    known = "HOME LOGNAME MAIL PATH PWD SHELL SHLVL SSH_CLIENT SSH_CONNECTION USER _"
    with Server(binary, "AcceptEnv *", **secret) as server:
        out = server.ssh("env", "-o", "SetEnv=SENT=1")[1].split("\n")
        names = {line.partition("=")[0] for line in out}
        yield "names", " ".join(sorted(names)), " ".join(sorted(known.split() + ["SENT"]))
        have = dict(line.split("=", 1) for line in out)
        yield "values", [have.get(n) for n in ("HOME", "USER", "LOGNAME", "SHELL", "MAIL")], [f"{W}/tester", "tester", "tester", "/bin/bash", "/var/mail/tester"]
        for name in "HOME", "PATH", "USER", "SSH_CLIENT":
            yield f"{name} from the client", server.ssh(f'[ "${name}" = sent ] || echo kept', "-o", f"SetEnv={name}=sent")[1], "kept"
        # The PATH of a restricted account is set in its profile, which only a login shell reads.
        for user in "tester", "narrow":
            (W / user / ".bash_profile").write_text("PATH=/only/this; echo profile\n")
            out = server.ssh("", "-T", user=user, text="shopt -q login_shell; echo $? $0 $PATH; cd / && echo out\n")[1].split("\n")
            yield f"login shell of {user}", out[-3 if user == "tester" else -2:], ["profile", f"0 -{'bash' if user == 'tester' else 'rbash'} /only/this"] + ["out"] * (user == "tester")
            yield f"command of {user}", server.ssh("shopt -q login_shell; echo $? $0", user=user)[1], f"1 {'bash' if user == 'tester' else 'rbash'}"
            (W / user / ".bash_profile").unlink()
        yield "with a terminal", server.ssh('echo "$TERM ${SSH_TTY%/*}"', "-tt", term="vt220")[1], "vt220 /dev/pts"


def subsystems(binary):
    """A subsystem program is started by the shell of the account, which may refuse."""
    config = "Subsystem sftp /usr/lib/openssh/sftp-server\nSubsystem say printf '%s,' one 'two three' $USER\nSubsystem in internal-sftp"
    with Server(binary, config) as server:
        for user, want in ("tester", (0, 0, "one,two three,tester,", 0)), ("closed", (1, 1, None, 0)), ("odd", (1, 1, "", 1)), ("narrow", (1, 0, "one,two three,narrow,", 0)), ("true", (1, 1, "", 0)):
            have = [int(server.ssh("", "-b", "-", *more, user=user, program="sftp", text="pwd\n")[0] > 0) for more in ([], ["-s", "in"])]
            say = server.ssh("say", "-s", user=user)[1] if want[2] is not None else None
            run = int(server.ssh("echo in", user=user)[1] != "in")
            yield user, (have[0], run, say), want[:3]
            yield f"{user}, internal-sftp", have[1], 0
    if binary and not os.path.exists("/usr/lib/sftp-server"):
        # Our own server takes the place of the missing program, but only for whom it could have been run.
        with Server(binary, "Subsystem sftp /usr/lib/sftp-server") as server:
            for user, want in ("tester", 0), ("closed", 1), ("odd", 1), ("narrow", 1):
                yield f"{user}, program missing", int(server.ssh("", "-b", "-", user=user, program="sftp", text="pwd\n")[0] > 0), want


def attempts(binary):
    """How often one connection may try, and for how long."""
    more = [W / f"more{i}" for i in range(8)]
    if not more[0].exists():
        for path in more:
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True)
    def offers(server, n):
        options = [x for path in more[:n] for x in ("-i", path)]
        status, _, err = server.ssh("echo in", "-v", *options, "-i", W / "id", "-o", "IdentitiesOnly=yes", key=None, level="VERBOSE")
        return status, err.count("Offering public key"), "Too many authentication failures" in err
    with Server(binary) as server:
        yield "5 wrong keys", offers(server, 5), (0, 6, False)
        yield "6 wrong keys", offers(server, 6), (255, 6, True)
    with Server(binary, "MaxAuthTries 2") as server:
        yield "1 of 2", offers(server, 1), (0, 2, False)
        yield "2 of 2", offers(server, 2), (255, 2, True)
    # A busy machine needs more than a second for a login.
    with Server(binary, "LoginGraceTime 5") as server:
        began = time.time()
        with socket.create_connection(("127.0.0.1", int(server.port)), 15) as idle:
            while idle.recv(1024):
                pass
        yield "the time is up", time.time() - began < 12, True
        yield "a session goes on", server.ssh("sleep 5.5; echo in")[1], "in"


def addresses(binary):
    """--auth-fail-max shuts out the address, for a time."""
    if not binary:
        return
    with Server(binary, "", ["--auth-fail-max", "2", "--auth-fail-cooldown-sec", "2"]) as server:
        good, bad = (lambda *o: server.ssh("echo in", *o)[0]), (lambda: server.ssh("echo in", key="other")[0])
        for _ in range(4):                      # who only looks is not counted
            socket.create_connection(("127.0.0.1", int(server.port))).close()
        yield "a login in between", [bad(), good(), bad(), good()], [255, 0, 255, 0]
        yield "two refused", [bad(), bad(), good()], [255, 255, 255]
        yield "another address", good("-b", "127.0.0.2"), 0
        time.sleep(3)
        yield "after the time", good(), 0


def group(binary):
    """What stops a service sends TERM to its process group: the listener ends, a login that is open goes on."""
    for terminal in [], ["-tt"]:
        with Server(binary, group=True) as server:
            text = f"kill -TERM -- -{server.process.pid}; sleep 1; echo still here"
            yield f"a login {terminal}", server.ssh(text, *terminal)[1].endswith("still here"), True
            yield f"the server {terminal}", server.process.poll() is not None, True


def while_logging_in(binary):
    """The listener ends between the offer of a key and its signature: the login goes on."""
    if not (W / "slow").exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "a phrase", "-f", W / "slow"], check=True)
    ask, was = W / "ask", (W / "tester/.ssh/authorized_keys").read_text()
    keys("tester", was + (W / "slow.pub").read_text())
    try:
        for terminal in [], ["-tt"]:
            with Server(binary) as server:
                pid = server.process.pid
                # ssh asks for the phrase once the server has taken the key. A zombie has ended, too.
                ask.write_text(f"""#!/bin/bash
kill -TERM {pid}
for ((i = 0; i < 100; i++)); do
  state=; [[ -r /proc/{pid}/stat ]] && read -r _ _ state _ < /proc/{pid}/stat
  [[ $state == [ZX] || -z $state ]] && {{ echo "$i" > {W}/ended; break; }}
  sleep .05
done
echo 'a phrase'
""")
                ask.chmod(0o755)
                (W / "ended").unlink(missing_ok=True)
                args = ["ssh", "-F", "none", *terminal, "-p", server.port, "-i", W / "slow", "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=/dev/null",
                        "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR", "-o", "PreferredAuthentications=publickey", "tester@127.0.0.1", "echo in"]
                r = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20,
                                   env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TERM": "dumb", "SSH_ASKPASS": str(ask), "SSH_ASKPASS_REQUIRE": "force"})
                yield f"the listener has ended {terminal}", (W / "ended").exists(), True
                yield f"the login {terminal}", (r.returncode, r.stdout.strip()), (0, "in")
    finally:
        keys("tester", was)


def agent(binary):
    """ssh -A: the keys of the client's agent, with and without a terminal, for several programs at once."""
    path = W / ("agent-new" if binary else "agent-ref")
    daemon = subprocess.Popen(["ssh-agent", "-D", "-a", path], stdout=subprocess.DEVNULL)
    while not path.exists():
        time.sleep(.02)
    subprocess.run(["ssh-add", "-q", W / "id"], env={"PATH": "/usr/bin:/bin", "SSH_AUTH_SOCK": path}, check=True)
    ask = "[ -n \"$SSH_AUTH_SOCK\" ] || echo none; stat -c '%a %U' ${SSH_AUTH_SOCK%/*}; ssh-add -l | wc -l"
    many = "for i in 1 2 3 4 5 6; do ssh-add -l > a$i & done; wait; cat a? | wc -l; rm a?"
    # One connection that says nothing must not hold up the others.
    held = "python3 -c 'import os, socket, subprocess as p; s = socket.socket(socket.AF_UNIX); s.connect(os.environ[\"SSH_AUTH_SOCK\"]); print(len(p.run([\"ssh-add\", \"-l\"], capture_output=True, timeout=5).stdout.splitlines()))'"
    before = set(os.listdir("/tmp"))
    try:
        for config, want in ("AllowAgentForwarding yes", "700 tester\n1"), ("AllowAgentForwarding no", "none"):
            with Server(binary, config) as server:
                for terminal in [], ["-tt"]:
                    go = lambda text, *o: server.ssh(text, *o, *terminal, "-A", "-o", f"IdentityAgent={path}")[1].replace("\r", "")
                    yield f"{config} {terminal}", go(ask).startswith(want), True
                    if config.endswith("yes"):
                        yield f"six at once {terminal}", go(many), "6"
                        yield f"one held {terminal}", go(held), "1"
                yield "not asked for", server.ssh("echo [$SSH_AUTH_SOCK]")[1], "[]"
        yield "nothing left behind", sorted(n for n in set(os.listdir("/tmp")) - before if "ssh" in n), []
    finally:
        daemon.kill()


def host_keys(binary):
    """A key is made whole or not at all."""
    if not binary:
        return
    folder = W / "keys"
    folder.mkdir()
    (folder / "a.pub").mkdir()
    (folder / "old").write_text("old\n")
    (folder / "old.pub").mkdir()
    os.symlink("old", folder / "link")
    for name, want in ("a", 1), ("old", 1), ("link", 1), ("new", 0):
        have = subprocess.run([binary, "--norc", "-c", 'sshd keygen -f "$1"', "_", folder / name], capture_output=True).returncode
        yield name, have, want
    yield "files", sorted(os.listdir(folder)), ["a.pub", "link", "new", "new.pub", "old", "old.pub"]
    yield "old", (folder / "old").read_text(), "old\n"


def stopping(binary):
    """A TERM ends the server also when it comes while the server is busy, here with reading its settings again."""
    def once(server, wait):
        server.process.send_signal(signal.SIGHUP)
        # Debian's begins anew and can lose a TERM that comes on the way.
        listening = lambda: server.log.read_text().count("Server listening") > 1
        while not binary and not listening() and wait < 10:
            time.sleep(.05)
            wait += .05
        time.sleep(wait if binary else 0)
        server.process.terminate()
        try:
            server.process.wait(5)
        except subprocess.TimeoutExpired:
            return 1
        return 0
    servers = [Server(binary, "# a long file\n" * 100000) for _ in range(6)]
    with ThreadPoolExecutor(6) as pool:
        lost = sum(pool.map(once, servers, [.001, .002, .004, .006, .01, .02]))
    for server in servers:
        server.__exit__()
    yield "servers that a TERM did not end", lost, 0


def low_ports(binary):
    """The process that listens for -R has more rights than the account."""
    if not binary:
        return                      # OpenSSH's asks the kernel, which lets this whole namespace have them
    with Server(binary, "AllowTcpForwarding yes\nGatewayPorts clientspecified") as server:
        for port, want in (("80", False), ("127.0.0.1:1023", False), ("1024", True), ("0", True)):
            have = server.ssh("echo up", "-o", "ExitOnForwardFailure=yes", "-R", f"{port}:127.0.0.1:1")
            yield f"listen at {port}", have[1] == "up", want


def key_options(binary):
    """What stands before a key in authorized_keys."""
    key = (W / "id.pub").read_text()
    day = lambda seconds: time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + seconds))
    config = "AllowTcpForwarding yes\nGatewayPorts clientspecified\nPermitUserEnvironment yes\nSubsystem sftp internal-sftp"

    def say(server, options, command="echo in", *more):
        keys("tester", f"{options} {key}")
        return server.ssh(command, *more)[1]

    def forward(server, options, *more):
        return say(server, options, "echo up", "-o", "ExitOnForwardFailure=yes", *more) == "up"

    def through(server, options, target):
        keys("tester", f"{options} {key}")
        return "HELLO" in server.ssh("", "-W", target)[1]

    listener = socket.create_server(("127.0.0.1", 2100))
    def greet():
        while True:
            try:
                client = listener.accept()[0]
            except OSError:         # shut down below
                return
            with client:
                client.sendall(b"HELLO\n")
    greeter = threading.Thread(target=greet, daemon=True)
    greeter.start()
    try:
        with Server(binary, config) as server:
            for options, want in (("restrict", ""), ("restrict,pty", "tty"), ("RESTRICT,no-pty,pty", "tty"), ("pty,no-pty", ""), ("no-user-rc,X11-forwarding", "tty")):
                yield options, say(server, options, "test -t 0 && echo tty", "-tt"), want
            for options, want in ((f'expiry-time="{day(600)}"', "in"), (f'expiry-time="{day(-60)}"', ""), ('expiry-time="20300101",expiry-time="20200101"', ""),
                                  ('expiry-time="2030"', ""), ('expiry-time="20300101Z"', "in"), ("no-such-option", ""), ('command="a",command="b"', ""), ('command="a', ""),
                                  ('expiry-time=20300101', ""), ('command=echo', ""), ('from=127.0.0.1', ""), ('environment=A=1', ""), ('permitopen=127.0.0.1:1', ""),
                                  ('permitopen="[127.0.0.1:1"', ""), ('permitopen="[127.0.0.1]:1"', "in")):
                yield options, say(server, options), want
            yield "the command wanted", say(server, 'command="echo \\"$SSH_ORIGINAL_COMMAND|\\""', 'ls "a b"'), 'ls "a b"|'
            yield "the subsystem wanted", say(server, 'command="echo $SSH_ORIGINAL_COMMAND"', "sftp", "-s"), "internal-sftp"
            yield "no command wanted", say(server, 'command="echo ${SSH_ORIGINAL_COMMAND-unset}"', None, "-tt"), "unset"
            yield "an empty command", say(server, 'command=""'), ""
            yield "environment", say(server, 'environment="A=1",environment="B=2 3",environment="A=4",environment="SSH_CLIENT=x"', 'echo "$A $B ${SSH_CLIENT%% *}"'), "1 2 3 127.0.0.1"
            for options, target, want in (('permitopen="127.0.0.1:2100"', "127.0.0.1:2100", True), ('permitopen="127.0.0.1:2101"', "127.0.0.1:2100", False),
                                          ('permitopen="*:2100"', "localhost:2100", True), ('permitopen="127.0.0.1:*"', "localhost:2100", False),
                                          ('no-port-forwarding,permitopen="*:*"', "127.0.0.1:2100", False), ('permitopen="127.*:2100"', "127.0.0.1:2100", False)):
                yield f"{options} to {target}", through(server, options, target), want
            for options, port, want in (('permitlisten="2300"', "2300", True), ('permitlisten="2300"', "2301", False), ('permitlisten="localhost:2300"', "2300", True),
                                        ('permitlisten="localhost:2300"', "*:2300", False), ('permitlisten="127.*:2300"', "127.0.0.1:2300", True), ('permitopen="127.0.0.1:1"', "2300", True)):
                yield f"{options} at {port}", forward(server, options, "-R", f"{port}:127.0.0.1:1"), want
        for setting, want in ("", " "), ("PermitUserEnvironment A*", "1 "), ("PermitUserEnvironment !A,*", " 2"):
            with Server(binary, setting) as server:
                yield setting or "no PermitUserEnvironment", say(server, 'environment="A=1",environment="B=2"', 'echo "$A $B"'), want.strip()
    finally:
        keys("tester", key)
        listener.shutdown(socket.SHUT_RDWR)
        greeter.join(5)
        listener.close()


def large_ports(binary):
    """A port number above 65535 is refused and not cut to a smaller one. OpenSSH's client sends none, libssh does."""
    try:
        lib = ctypes.CDLL("libssh.so.4")
    except OSError:
        return
    for name in "ssh_new", "ssh_channel_new":
        getattr(lib, name).restype = ctypes.c_void_p
    config = "AllowTcpForwarding yes\nGatewayPorts clientspecified"
    listener = socket.create_server(("127.0.0.1", 2110))
    keys("tester", 'permitopen="127.0.0.1:2110",permitlisten="localhost:2310" ' + (W / "id.pub").read_text())
    try:
        with Server(binary, config) as server:
            session = ctypes.c_void_p(lib.ssh_new())
            for option, value in (0, b"127.0.0.1"), (2, server.port.encode()), (4, b"tester"), (5, str(W).encode()):
                lib.ssh_options_set(session, option, ctypes.c_char_p(value))
            key = ctypes.c_void_p()
            lib.ssh_pki_import_privkey_file(str(W / "id").encode(), None, None, None, ctypes.byref(key))
            yield "in", (lib.ssh_connect(session), lib.ssh_userauth_publickey(session, None, key)), (0, 0)
            for port, want in (2110, True), (2110 + 65536, False), (2110, True):
                channel = ctypes.c_void_p(lib.ssh_channel_new(session))
                yield f"to {port}", lib.ssh_channel_open_forward(channel, b"127.0.0.1", port, b"127.0.0.1", 1) == 0, want
            for port, want in (2310 + 65536, False), (2310, True):
                yield f"at {port}", lib.ssh_channel_listen_forward(session, b"localhost", port, None) == 0, want
            yield "no longer", lib.ssh_channel_cancel_forward(session, b"localhost", 2310), 0
            lib.ssh_disconnect(session)
    finally:
        keys("tester", (W / "id.pub").read_text())
        listener.close()


def startups(binary):
    """MaxStartups and MaxSessions."""
    with Server(binary, "MaxStartups 3") as server:
        time.sleep(.2)              # the connection that has looked for the server goes
        waiting = [socket.create_connection(("127.0.0.1", int(server.port)), 5) for _ in range(5)]
        for s in waiting:
            s.settimeout(5)
        yield "answers", [s.recv(100).startswith(b"SSH-") for s in waiting], [True] * 3 + [False] * 2
        yield "no room", server.ssh("echo in")[1], ""
        for s in waiting:
            s.close()
        time.sleep(.5)
        yield "room again", server.ssh("echo in")[1], "in"
    for limit, want in ("0", 0), ("2", 2):
        with Server(binary, f"MaxSessions {limit}") as server:
            path = W / f"mux{server.port}"
            master = subprocess.Popen(["ssh", "-F", "none", "-M", "-N", "-S", path, "-p", server.port, "-i", W / "id", "-o", "UserKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=no",
                                       "-o", "LogLevel=ERROR", "tester@127.0.0.1"], stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"})
            for _ in range(100):
                if path.exists():
                    break
                time.sleep(.05)
            # -F none and no -p: what the connection has no room for finds no server.
            runs = [subprocess.Popen(["ssh", "-F", "none", "-S", path, "-p", "1", "tester@127.0.0.1", "echo in; sleep 1"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"}) for _ in range(4)]
            yield f"sessions with MaxSessions {limit}", sum(b"in" in r.communicate()[0] for r in runs), want
            master.kill()
            master.wait()


def wrong_logins(binary):
    """--auth-fail-max: a login takes back what was counted for its own account only."""
    if not binary:
        return
    good, bad = {}, {"key": "other"}
    def turn(server, *tries):
        return [server.ssh("echo in", **how)[1] == "in" for how in tries]
    with Server(binary, "", ["--auth-fail-max", "3"]) as server:
        yield "own mistakes", turn(server, bad, bad, good, bad, bad, good), [False, False, True, False, False, True]
    with Server(binary, "", ["--auth-fail-max", "3"]) as server:
        other = {"user": "closed", "key": "other"}
        yield "another account", turn(server, other, other, good, other, good), [False, False, True, False, False]


CHECKS = [own_group, language, key_options, large_ports, startups, wrong_logins, low_ports, stopping, security_key, accounts, nologin, environment, subsystems, host_keys, attempts, addresses, group, while_logging_in, agent]


def inner(binary):
    isolate()
    failed = count = 0
    for side in ("", binary):
        if not side and not os.path.exists("/usr/sbin/sshd"):
            continue
        for check in CHECKS:
            for what, have, want in check(side):
                count += 1
                if have != want:
                    failed += 1
                    print(f"FAIL {'bash-os' if side else 'Debian'}: {check.__name__}: {what}: {have!r}, expected {want!r}")
    print(f"sshd-login: {count} checks, {failed} failed")
    return 1 if failed else 0


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()
    if os.environ.get("SSHD_LOGIN_INNER"):
        return inner("/mnt/bash")
    if any(not shutil.which(name) for name in ("ssh", "ssh-keygen", "ip", "openssl")):
        print("SKIP sshd login: OpenSSH's client, ip or openssl is not installed")
        return 0
    space = ["unshare", "--map-user=1000", "--map-group=1000", "--keep-caps", "-Umnpi", "--fork", "--mount-proc", "--kill-child"]
    if subprocess.run([*space, "ip", "link", "set", "lo", "up"], capture_output=True).returncode:
        print("SKIP sshd login: user namespaces are not available")
        return 0
    # The binary may lie below the home that is hidden.
    script = ('mount --make-rprivate / && mount -t tmpfs none /mnt && : > /mnt/bash && : > /mnt/test && mount --bind "$1" /mnt/bash '
              '&& mount --bind "$2" /mnt/test && cd / && exec python3 -B /mnt/test')
    return subprocess.run(["timeout", "-k", "2", "300", *space, "sh", "-c", script, "_", binary, Path(__file__).resolve()], stdin=subprocess.DEVNULL,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "SSHD_LOGIN_INNER": "1", "OUTER_HOME": os.path.expanduser("~")}).returncode


if __name__ == "__main__":
    sys.exit(main())
