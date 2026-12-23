#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""ss beside the ss of Debian.

Both programs look at the same sockets: this script starts itself again in
private user, network, mount and process namespaces and opens sockets of every
kind that the kernel has there. Compared are the output, the messages and the
statuses. Sockets are destroyed (-K) in these namespaces only.

usage: ss-smoke.py [BASH_OS_BINARY]   (needs unprivileged user namespaces)
SS_REFERENCE names Debian's ss when it is not installed.
"""
import difflib
import os
import re
import shutil
import socket as S
import subprocess
import sys
import tempfile
import time

LINES = r"""
-t
-ta
-tl
-tln
-tan
-tanH
-tano
-tane
-taneO
-tanm
-tani
-tanie
-tanimeoO
-tanp
-tanpe
-tanr
-taOp
-tan --tos --cgroup --inet-sockopt
-tanb
-taB
-B
-B4
-tanQ
-anQ
-tapT
-xapT
-tan --bound-inactive
-tan state bound-inactive
-u
-ua
-uan
-uanemi
-ulp
-w
-wan
-wape
-x
-xa
-xl
-xanp
-xae
-xaeO
-d -a
-San
-Mani
-0an
-0anpe
-0aeb
--vsock -an
--tipc -an
--xdp -a
-f netlink -an
-f netlink -ae
-f netlink -aK
-f inet -an
-f inet6 -an
-f unix -an
-f link -an
-f vsock -an
-4an
-6an
-46an
-4x
-t4x -a
-6u -an
-l
-ln
-a
-an
-n
-s
-s -tan
-sH
-tuna
-tunl
-A tcp -a
-A tcp,udp -an
-A inet,!tcp -an
-A all -an
-A unix_dgram,raw -an
-A u_seq -a
-A packet_raw -an
-tl -A udp
--query=tcp state listening
--tcp --all --numeric --extended
--listening --no-header
-V
-v
-tan state established
-tan state all
-tan state connected
-tan state synchronized
-tan state big
-tan state bucket
-tan state listening
-tan state syn-sent state close-wait
-tan exclude established
-tan excl time-wait
-an state unconnected
-tan sport = :80
-tan sport = 80
-ta sport = :http
-ta sport = inet:ssh
-tan sport != :80
-tan sport neq 80
-tan sport ge :40000
-tan dport le 1024
-tan sport gt :80 sport lt :50000
-tan sport = :80 or dport = :80
-tan sport = :80 | sport = :22 & dst 127.0.0.1
-tan ( sport = :80 or sport = :22 ) and dst 127.0.0.1
-tan not sport = :80
-tan ! ( sport = :80 or dport = :80 )
-tan src 127.0.0.1
-tan src 127.0.0.1:80
-tan src 10/8
-tan src 10.0.0.1/24:22
-tan src :80
-tan src *:80
-tan dst 0
-an src [::1]
-an src [::1]:8080
-an src [fe80::/10]
-an src ::1
-an dst inet6:[::1]:40002
-an src inet:127.0.0.1
-xa src sock1
-xa src s*
-xa src @abs
-xa src unix:bound
-an src unix:*
-an src link:d0
-an src link:*:d0
-an src netlink:0
-an src vsock:*
-0a sport > :1
-f netlink -a sport > :1000000000
-tan dev = d0
-tan dev d0
-tan dev = 1
-tan dev != d0
-tan fwmark = 0
-tan fwmark = 1/1
-tan cgroup = /
-tuna autobound
-una autobound
-F cond -tan
-tan -F cond
-N nosuch -t
-N own -tan
--net=own -s
-tan sport
-tan sport = x:y
-tan sport = :nosuch
-tan src 256.1.1.1
-tan src 1.2.3.4/33
-tan dev = nosuch
-tan fwmark x
-tan state nosuch
-tan nosuch
-tan (
-tan sport = :80 or
--bogus
-Y
-f nosuch
-A nosuch
-A tcp,,udp
--tcp=x
-t -Z
-F nosuch -t
"""


def sockets():
    """Sockets of all families; those that this kernel lacks are left out."""
    kept = []

    def new(*how):
        kept.append(S.socket(*how))
        return kept[-1]

    def listener(family, address, backlog, *options):
        s = new(family, S.SOCK_STREAM)
        s.setsockopt(S.SOL_SOCKET, S.SO_REUSEADDR, 1)
        for o in options:
            s.setsockopt(*o)
        s.bind(address)
        s.listen(backlog)
        return s

    def pair(server, address, port, family=S.AF_INET):
        c = new(family, S.SOCK_STREAM)
        c.setsockopt(S.SOL_SOCKET, S.SO_REUSEADDR, 1)
        c.bind((address[0], port))
        c.connect(address)
        kept.append(server.accept()[0])
        return c, kept[-1]

    web = listener(S.AF_INET, ("127.0.0.1", 80), 5)
    ssh = listener(S.AF_INET, ("0.0.0.0", 22), 128)
    both = listener(S.AF_INET6, ("::", 443), 5)
    six = listener(S.AF_INET6, ("::1", 8080), 7, (S.IPPROTO_IPV6, S.IPV6_V6ONLY, 1))
    listener(S.AF_INET, ("0.0.0.0", 5000), 5, (S.SOL_SOCKET, S.SO_BINDTODEVICE, b"d0\0"))
    link = new(S.AF_INET6, S.SOCK_STREAM)
    link.bind(("fe80::1", 7000, 0, S.if_nametoindex("d0")))
    link.listen(3)
    pair(web, ("127.0.0.1", 80), 40000)[0].sendall(b"x" * 100)
    pair(ssh, ("10.0.0.1", 22), 40001)[1].sendall(b"hello world")
    pair(six, ("::1", 8080), 40002, S.AF_INET6)[0].sendall(b"y" * 500)
    pair(both, ("127.0.0.1", 443), 40003)[0].shutdown(S.SHUT_WR)
    kept.append(S.create_connection(("127.0.0.1", 80)))         # not accepted
    new(S.AF_INET, S.SOCK_STREAM).bind(("127.0.0.1", 6000))
    new(S.AF_INET, S.SOCK_DGRAM).bind(("0.0.0.0", 53))
    u = new(S.AF_INET, S.SOCK_DGRAM)
    u.bind(("127.0.0.1", 40100))
    u.connect(("127.0.0.1", 53))
    u.send(b"q" * 10)
    new(S.AF_INET6, S.SOCK_DGRAM).bind(("::", 546))
    new(S.AF_INET, S.SOCK_RAW, 1)
    new(S.AF_INET6, S.SOCK_RAW, 58)
    new(S.AF_INET, S.SOCK_RAW, 255).connect(("127.0.0.1", 0))
    x = new(S.AF_UNIX, S.SOCK_STREAM)
    x.bind("sock1")
    x.listen(9)
    xc = new(S.AF_UNIX, S.SOCK_STREAM)
    xc.connect("sock1")
    kept.append(x.accept()[0])
    xc.send(b"abc")
    new(S.AF_UNIX, S.SOCK_STREAM).connect("sock1")
    new(S.AF_UNIX, S.SOCK_DGRAM).bind("\0abs")
    xd = new(S.AF_UNIX, S.SOCK_DGRAM)
    xd.connect("\0abs")
    xd.send(b"12345")
    seq = new(S.AF_UNIX, S.SOCK_SEQPACKET)
    seq.bind("seq pkt")
    seq.listen(1)
    kept.extend(S.socketpair())
    kept.extend(S.socketpair(S.AF_UNIX, S.SOCK_DGRAM))
    new(S.AF_UNIX, S.SOCK_STREAM).bind("bound")
    new(S.AF_PACKET, S.SOCK_RAW, 0)
    new(S.AF_PACKET, S.SOCK_DGRAM, 0).bind(("d0", 0x88b5))
    new(S.AF_NETLINK, S.SOCK_RAW, 0).bind((4242, 1))
    new(S.AF_NETLINK, S.SOCK_RAW, 15).bind((0, 2))
    for family, kind, protocol, address in (
            (40, S.SOCK_STREAM, 0, (0xffffffff, 90001)), (40, S.SOCK_DGRAM, 0, (0xffffffff, 90002)),
            (S.AF_INET, S.SOCK_STREAM, 132, ("127.0.0.1", 7101)), (30, S.SOCK_STREAM, 0, None),
            (S.AF_XDP if hasattr(S, "AF_XDP") else 44, S.SOCK_RAW, 0, None),
            (S.AF_INET, S.SOCK_STREAM, 262, ("127.0.0.1", 7200)), (S.AF_INET6, S.SOCK_STREAM, 262, ("::1", 7200))):
        try:
            s = new(family, kind, protocol)
            if address:
                s.bind(address)
                if kind == S.SOCK_STREAM:
                    s.listen(4)
        except OSError:
            pass
    return kept


def inner(ours, reference):
    subprocess.run("""set -e; mount -t tmpfs t /run; ip link set lo up
        ip link add d0 address 02:00:00:00:00:01 type dummy; ip link set d0 up
        ip addr add 10.0.0.1/24 dev d0; ip -6 addr add fe80::1/64 dev d0 nodad; ip netns add own""", shell=True, check=True)
    open("cond", "w").write("sport = :80\nor sport = :22\n")
    # The name server of this machine may lie in the network made here, where nobody answers.
    clean = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": os.getcwd(), "RES_OPTIONS": "timeout:1 attempts:1"}
    shell = [ours, "--norc", "--noprofile", "-c", 'ss "$@"', "ss"]
    kind = subprocess.run([ours, "--norc", "--noprofile", "-c", "type -t ss"], env=clean, capture_output=True, text=True).stdout
    if kind != "builtin\n":
        raise SystemExit("ss-smoke: ss is not a builtin of this bash-os")
    kept = sockets()
    time.sleep(0.4)     # the delayed acknowledgements

    def normal(out):
        # The program itself is in the netlink table, under its name or number.
        out = re.sub(r"^.*(tcpdiag:(ss|bash[\w.-]*)/|\b4:[1-9]).*\n", "", out, flags=re.M)
        out = re.sub(r"((?:timer:\([^,]*,|last\w+:|busy:|rwnd_limited:)[^, )]*)", "T", out)
        out = re.sub(r"^Total: .*", "Total", out, flags=re.M)
        out = re.sub(r"orphaned \d+", "orphaned N", out)
        return re.sub(r"\nUsage:.*", "\nUsage", out, flags=re.S)

    def run(command, columns=None, stdin=None):
        env = dict(clean, COLUMNS=columns) if columns else clean
        p = subprocess.run(["ss"] + command[1:] if command[0] == reference else command, executable=command[0], env=env, capture_output=True, stdin=subprocess.DEVNULL, timeout=20)
        return f"{normal(p.stdout.decode(errors='replace'))}\n{normal(p.stderr.decode(errors='replace'))}\nstatus {p.returncode}"

    def squeeze(text):
        return re.sub(r" +", " ", re.sub(r" +$", "", text, flags=re.M))

    try:
        S.socket(S.AF_INET, 6, 33).close()
        dccp = True
    except OSError:
        dccp = False
    failed = count = 0

    def compare(words, columns=None, exact=False):
        nonlocal failed, count
        count += 1
        for _ in range(4):      # a timer or a counter may move between the two
            a, b = (run(program + words, columns) for program in ([reference], shell))
            if not dccp:        # gone from Linux 6.16: Debian's ss names the error, and goes on
                a = a.replace("RTNETLINK answers: Invalid argument\n", "")
            if not exact:
                a, b = squeeze(a), squeeze(b)
            if a == b:
                return
        if "cgroup" in words and "Invalid cgroup2 path" in a and b.endswith("status 0"):
            count -= 1          # in some containers Debian's ss does not find the cgroups
            print("SKIP ss", *words, "(Debian's ss: Invalid cgroup2 path)")
            return
        failed += 1
        print("FAIL ss", *words, f"COLUMNS={columns}" if columns else "")
        print("\n".join(list(difflib.unified_diff(a.split("\n"), b.split("\n"), "debian", "bash-os", lineterm="", n=0))[:12]))

    for line in LINES.strip().split("\n"):
        words = line.split()
        compare(words)
        # The own netlink row, whose name has another length, sets no width here.
        if words[0].startswith(("-t", "-u", "-x")) and "K" not in line:
            compare(words, exact=True)
    for columns in ("20", "40", "80", "133", "300"):
        for words in (["-tan"], ["-xa"], ["-uanpe"], ["-tane", "sport", "=", ":80"], ["-tnaO"]):
            compare(words, columns, exact=True)

    # -D: the same messages of the kernel
    count += 1
    for program, name in (([reference], "a"), (shell, "b")):
        subprocess.run(program + ["-ta", "-D", name], env=clean, check=True)
    if os.stat("a").st_size != os.stat("b").st_size or not os.stat("a").st_size:
        failed += 1
        print("FAIL ss -D", os.stat("a").st_size, os.stat("b").st_size)

    # -E: one event for both
    count += 1
    watching = []
    for program in ([reference], shell):    # on a terminal each event is written at once
        master, terminal = os.openpty()
        watching.append((subprocess.Popen(program + ["-E", "-tnO"], env=dict(clean, COLUMNS="100"), stdout=terminal), master))
        os.close(terminal)
    time.sleep(0.8)
    S.create_server(("127.0.0.1", 999)).close()
    time.sleep(0.5)
    seen = []
    for p, master in watching:
        p.kill()
        p.wait()
        seen.append(squeeze(os.read(master, 65536).decode().replace("\r", "")))
        os.close(master)
    if seen[0] != seen[1] or ":999" not in seen[0]:
        failed += 1
        print("FAIL ss -E", seen)

    # -K last: each program destroys a connection of the same kind
    count += 1
    seen = []
    for program in ([reference], shell):
        s = S.create_server(("127.0.0.1", 0))
        c = S.create_connection(s.getsockname())
        port = str(s.getsockname()[1])
        p = subprocess.run(program + ["-KtnO", "dport", "=", ":" + port], env=clean, capture_output=True, text=True)
        c.settimeout(5)
        try:
            state = repr(c.recv(1))
        except OSError as e:
            state = e.strerror
        own = str(c.getsockname()[1]) if c.fileno() >= 0 else ""
        text = re.sub(r"127\.0\.0\.1:\d+", "ADDRESS", p.stdout + p.stderr)
        seen.append((p.returncode, squeeze(text), state))
    if seen[0] != seen[1] or seen[0][2] != "Software caused connection abort":
        failed += 1
        print("FAIL ss -K", *seen, sep="\n")

    del kept
    print(f"ss-smoke: {count - failed} of {count} comparisons agree")
    return failed != 0


def main():
    if sys.argv[1:2] == ["--inner"]:
        return inner(*sys.argv[2:4])
    ours = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "out/bash")
    reference = os.environ.get("SS_REFERENCE") or shutil.which("ss", path="/usr/bin:/bin:/usr/sbin:/sbin")
    if not reference or subprocess.run(["unshare", "-Urmnpf", "true"], capture_output=True).returncode:
        print("ss-smoke: skipped, no ss of Debian or no user namespaces")
        return 0
    with tempfile.TemporaryDirectory(prefix="ss-smoke-") as work:
        return subprocess.run(["timeout", "-k", "2", "150", "unshare", "-Urmnpf", "--mount-proc", "--kill-child",
                               sys.executable, os.path.abspath(__file__), "--inner", ours, reference], cwd=work).returncode


if __name__ == "__main__":
    raise SystemExit(main())
