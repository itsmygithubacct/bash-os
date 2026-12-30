#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""dig, host and nslookup.

Every scenario runs twice, with Debian's programs and with bash-os, each time
in a private network, mount and PID namespace in which the name server below
answers on the loopback device. Compared are the output, the messages and the
statuses. No other server is asked.

usage: dns-tools-smoke.py [BASH_OS_BINARY]   (needs unprivileged user namespaces)
"""
import base64
import difflib
import hashlib
import hmac
import ipaddress
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

COMMANDS = ["dig", "host", "nslookup"]
SCENARIOS = {
    "dig": """t dig example.test; t dig @127.0.0.2 www.example.test; t dig nosuch.example.test; t dig +short example.test mx; t dig any example.test
        t dig +noall +answer example.test soa +multiline; t dig +yaml example.test; t dig -x 192.0.2.1 +short; t dig -x 2001:db8::1; t dig many.test
        t dig +tcp example.test txt; t dig +norec +noedns example.test ns; t dig +qr +dnssec +subnet=192.0.2.0/24 example.test; t dig +ignore many.test
        t dig a.test +short b.test @127.0.0.2; t dig refused.test; t dig servfail.test; t dig cut.test; t dig +tries=1 +time=1 drop.test
        t dig -p 9 +tries=1 example.test; t dig +trace +nodnssec example.test @127.0.0.1; t dig +nosuch; t dig a..b; t dig -t nosuch example.test""",
    "types": """for i in $(seq 0 70) 99 104 105 106 107 108 109 256 257 258 259 260 261 32768 32769 65280; do t dig +noall +answer -t TYPE$i t$i.type.test
        t dig +short +unknownformat -t TYPE$i t$i.type.test; t host -t TYPE$i t$i.type.test; t nslookup -type=TYPE$i t$i.type.test; done""",
    "any-data": """for i in $(seq 0 40) $(seq 42 71) 104 105 106 107 108 109 249 256 257 258 259 260 262 32768; do for o in '' +multi '+nocrypto +rrcomments' '+short +nosplit' +yaml +nobesteffort; do
        t dig +tries=1 +nocookie +qid=7 +noall +answer $o -t TYPE$i r$((i + ${#o})).any.test; done; done""",
    "transfer": """t dig axfr example.test; t dig axfr example.test +onesoa +nocmd; t dig ixfr=1 example.test; t dig axfr refused.test; t host -l example.test
        t host -l -t mx example.test; t host -al example.test; t host -l refused.test; t nslookup -type=axfr example.test""",
    "keys": """printf 'key "good.key" {\\n algorithm hmac-sha256; # x\\n secret "MDEyMzQ1Njc4OWFiY2RlZg==";\\n};\\n' > k
        for a in hmac-md5 hmac-sha1 hmac-sha224 hmac-sha256 hmac-sha384 hmac-sha512; do t dig +noall +answer -y $a:good.key:MDEyMzQ1Njc4OWFiY2RlZg== example.test; done
        t dig +noall +answer -k k example.test; t dig +noall +answer -y hmac-sha256:good.key:AAAA example.test; t dig -y good example.test
        t dig +noall +answer -y other.key:MDEyMzQ1Njc4OWFiY2RlZg== example.test; t dig -k nosuch example.test
        for o in '' +yaml +nobesteffort '-y hmac-sha256:good.key:MDEyMzQ1Njc4OWFiY2RlZg=='; do t dig +nocookie +qid=7 +tries=1 $o shortsig.test; done""",
    "batch": """printf 'example.test\\n# no\\n+short www.example.test\\n-x 192.0.2.1 +noall +answer\\n' > b; t dig -f b; t dig +short -f b; t dig -f nosuch
        echo +short > /tmp/home/.digrc; t dig example.test; t dig -r example.test""",
    "host": """for o in example.test www.example.test nosuch.example.test 192.0.2.1 192.0.2.9 2001:db8::1 '-v example.test' '-a example.test' '-t ns example.test' \\
        '-t srv example.test' 'example.test 127.0.0.2' 'example.test nosuch' refused.test servfail.test cut.test '-W 1 drop.test' '-T many.test' '-t x y' \\
        'a..b' '-4 -6 x' '-p 9 example.test' -V; do t host $o; done
        printf 'search nosuch.test example.test\\nnameserver 127.0.0.1\\n' > /tmp/resolv; t host www; t host nosuch; t host -N 0 www; t dig +search +short www""",
    # Without the command "server": Debian's nslookup crashes on it now and then.
    "nslookup": """for o in example.test www.example.test nosuch.example.test 192.0.2.1 192.0.2.9 '-type=mx example.test' '-type=soa example.test' '-debug www.example.test' \\
        'example.test 127.0.0.2' 'example.test nosuch' refused.test servfail.test cut.test '-timeout=1 drop.test' many.test a..b '-nosuch example.test' 'a b c' -version; do t nslookup $o; done
        printf 'set all\\nset type=mx\\nexample.test\\nset port=x\\nset nosuch\\nset debug\\nexample.test\\nls x\\nhelp\\nexit\\nexample.test\\n' > in; IN=in t nslookup
        printf 'example.test\\nset type=any\\nset norecurse\\nset domain=example.test\\nwww\\nset all' > in; IN=in t nslookup - 127.0.0.2
        printf 'nameserver 127.0.0.1 x\\n' > /tmp/resolv; t nslookup example.test; t host example.test; t dig example.test""",
    # The same answers with some bytes changed.
    "damaged": """for i in $(seq 200); do t dig +tries=1 +time=1 +nocookie +qid=7 any $i.damaged.test; t dig +short +tries=1 +time=1 +nocookie +qid=7 +yaml any $i.damaged.test; done
        for i in $(seq 200 260); do t host -W 1 -a $i.damaged.test; t nslookup -retry=1 -timeout=1 -debug -type=any $i.damaged.test; done""",
}
INNER = r"""
stop () { echo "dns-tools-smoke: $1"; exit 98; }
mount -t tmpfs t /tmp || stop "no /tmp"; mkdir /tmp/w /tmp/home; cd /tmp/w; export HOME=/tmp/home
ip link set lo up || stop "no loopback device"
echo "nameserver 127.0.0.1" > /tmp/resolv; mount --bind /tmp/resolv "$(readlink -f /etc/resolv.conf)" || stop "no resolv.conf"
python3 "$1" --serve /tmp/ready 2> /tmp/log & for i in $(seq 200); do [ -e /tmp/ready ] && break; sleep .05; done
[ -e /tmp/ready ] || stop "the server did not start: $(cat /tmp/log)"
if [ "$2" = new ]; then
  # Without the folder in PATH, as the shell takes a program there before its own.
  mkdir /tmp/bin; for n in $3; do printf '#!/bin/bash\nPATH=${PATH#/tmp/bin:} exec %q --norc --noprofile -c '"'"'"$0" "$@"'"'"' %s "$@"\n' "$4" $n > /tmp/bin/$n; done
  chmod +x /tmp/bin/*; PATH=/tmp/bin:$PATH
fi
# Debian's nslookup reads its questions in a thread of its own. When they come all
# at once, or one follows "exit", it can stop with a failed assertion or lose a line.
# So the lines come one by one, and Debian's is asked again when it stopped that
# way. When ours stops, the check fails.
side=$2
lines () { while IFS= read -r line || [ -n "$line" ]; do printf '%s\n' "$line"; sleep .1; done; }
t () {
  local try status
  echo "## $*"
  for try in $(seq 50); do
    if [ "$IN" ]; then lines < $IN | timeout -s KILL 20 "$@"; else timeout -s KILL 20 "$@" < /dev/null; fi > o 2> e; status=$?
    [ "$side $1 $status" = "ref nslookup 134" ] && grep -q '^[a-z]*\.c:.* failed, back trace' e || break
  done
  echo "status $status"; cat o; sed 's/^/2: /' e
} 2> /dev/null
. "$5"
"""

# ---- the name server ----

KEY = base64.b64decode("MDEyMzQ1Njc4OWFiY2RlZg==")
HASHES = {"hmac-md5.sig-alg.reg.int": "md5", **{f"hmac-{n}": n for n in ("sha1", "sha224", "sha256", "sha384", "sha512")}}


def wire(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\0"


def address(text):
    return ipaddress.ip_address(text).packed


def soa(serial=7):
    return wire("ns1.example.test") + wire("root.example.test") + struct.pack(">5I", serial, 7200, 3600, 1209600, 300)


ZONE = {
    "example.test": [(6, soa()), (2, wire("ns1.example.test")), (2, wire("ns2.example.test")), (1, address("192.0.2.1")),
                     (28, address("2001:db8::1")), (15, b"\0\x0a" + wire("mail.example.test")), (16, b"\x0bv=spf1 -all\x04a\"\\\x07")],
    "ns1.example.test": [(1, address("127.0.0.1"))], "ns2.example.test": [(1, address("127.0.0.2"))],
    "www.example.test": [(5, wire("web.example.test"))],
    "web.example.test": [(1, address("192.0.2.80")), (1, address("192.0.2.81")), (28, address("2001:db8::80"))],
    "1.2.0.192.in-addr.arpa": [(12, wire("example.test"))],
    ipaddress.ip_address("2001:db8::1").reverse_pointer: [(12, wire("example.test"))],
    "many.test": [(1, address(f"198.51.100.{i}")) for i in range(1, 60)],
    "a.test": [(1, address("192.0.2.5"))], "b.test": [(1, address("192.0.2.6"))],
    "": [(2, wire("ns1.example.test"))],
}


def record(name, kind, data, ttl=3600):
    return wire(name) + struct.pack(">HHIH", kind, 1, ttl, len(data)) + data


def types(kind):
    """Two answers of a type: bytes that may mean something and often do."""
    dice = random.Random(kind)
    name = wire("x.example.test")
    fitting = {1: address("192.0.2.7"), 6: soa(), 28: address("2001:db8::7"), 33: struct.pack(">3H", 1, 2, 80) + name,
               35: struct.pack(">2H", 1, 2) + b"\1u\3E2U\0" + name, 29: bytes([0, 0x12, 0x16, 0x13]) + struct.pack(">3I", 2301964529, 1891505648, 9997600),
               43: struct.pack(">HBB", 1, 8, 2) + bytes(range(32)), 47: name + b"\0\6\x40\1\0\0\0\3", 48: struct.pack(">HBB", 257, 3, 8) + bytes(range(60)),
               46: struct.pack(">HBBIIIH", 1, 8, 2, 60, 1800000000, 1790000000, 9) + name + bytes(range(50)),
               64: b"\0\1\0\0\1\0\3\2h2\0\3\0\2\x20\xfb", 257: b"\0\5issueca.example.test"}
    names = {2, 3, 4, 5, 7, 8, 9, 12, 23, 39}
    if kind in fitting:
        first = fitting[kind]
    elif kind in names:
        first = name
    elif kind in (15, 18, 21, 36, 107):
        first = b"\0\5" + name
    elif kind in (13, 16, 19, 20, 56, 99, 258, 261):
        first = b"\3abc\4d\"e;"
    else:
        first = bytes(dice.randrange(256) for _ in range(dice.randrange(1, 40)))
    return [(kind, first), (kind, first if kind % 2 else b"")]


def anything(dice):
    """The data of a record, made of parts that often have a meaning."""
    parts = [lambda: b"\0", lambda: bytes([dice.randrange(1, 20)]), lambda: bytes(dice.randrange(256) for _ in range(dice.randrange(1, 24))),
             lambda: wire("x.example.test"), lambda: b"\3abc", lambda: b"\0\1", lambda: address("192.0.2.7"), lambda: address("2001:db8::7"),
             lambda: b"12345", lambda: b"\1\x40", lambda: struct.pack(">I", 1800000000)]
    return b"".join(dice.choice(parts)() for _ in range(dice.randrange(0, 7)))


def sign(message, name, algorithm, before, error=0):
    now = int(time.time())
    fixed = struct.pack(">HIH", 0, now, 300)
    rest = struct.pack(">HH", error, 0)
    text = struct.pack(">H", len(before)) + before + message + name + struct.pack(">HI", 255, 0) + wire(algorithm) + fixed + rest
    mac = b"" if error else hmac.new(KEY, text, HASHES[algorithm]).digest()
    data = wire(algorithm) + fixed + struct.pack(">H", len(mac)) + mac + message[:2] + rest
    count = struct.unpack(">H", message[10:12])[0] + 1
    return message[:10] + struct.pack(">H", count) + message[12:] + name + struct.pack(">HHIH", 250, 255, 0, len(data)) + data


def read_name(message, at):
    parts = []
    start = at
    while message[at]:
        parts.append(message[at + 1:at + 1 + message[at]].decode("latin1"))
        at += message[at] + 1
    return ".".join(parts).lower(), message[start:at + 1], at + 1


def answer(query, tcp):
    """The messages to send back."""
    ident, flags, questions, _, _, more = struct.unpack(">6H", query[:12])
    if not questions:
        return []
    name, _, at = read_name(query, 12)
    kind = struct.unpack(">H", query[at:at + 2])[0]
    question = query[12:at + 4]
    at += 4
    edns = signed = None
    for _ in range(more):
        owner, raw, at = read_name(query, at)
        extra, _, _, size = struct.unpack(">HHIH", query[at:at + 10])
        data = query[at + 10:at + 10 + size]
        at += 10 + size
        if extra == 41:
            edns = data
        elif extra == 250:
            algorithm, _, end = read_name(data, 0)
            size = struct.unpack(">H", data[end + 8:end + 10])[0]
            signed = owner, raw, algorithm, data[end + 10:end + 10 + size]
    first = name.split(".")[0]
    if first == "drop":
        return []
    flags = 0x8480 | (flags & 0x7930)
    codes = {"servfail": 2, "refused": 5}
    code, found, below = codes.get(first, 0), [], []
    if kind in (251, 252) and not code:
        every = [(owner, *r) for owner in ZONE if owner.endswith("example.test") for r in ZONE[owner] if r[0] != 6]
        every = [("example.test", 6, soa())] + every + [("example.test", 6, soa())]
        return [struct.pack(">6H", ident, flags, i == 0, len(every[i:i + 5]), 0, 0) + (question if i == 0 else b"")
                + b"".join(record(*r) for r in every[i:i + 5]) for i in range(0, len(every), 5)]
    if name.endswith(".type.test"):
        found = [(name, *r) for r in types(kind)]
    elif name.endswith(".any.test"):
        found = [(name, kind, anything(random.Random(f"{first} {kind}")))]
    elif name.endswith(".damaged.test"):
        found = [(name, *r) for r in ZONE["example.test"]]
    elif not code:
        owner = name
        while owner in ZONE:
            alias = [r for r in ZONE[owner] if r[0] == 5]
            fits = [r for r in ZONE[owner] if kind in (r[0], 255)]
            found += [(owner, *r) for r in fits or alias]
            if fits or not alias:
                break
            owner = read_name(alias[0][1], 0)[0]
        if owner not in ZONE and not found:
            code = 3
        if not found:
            below = [("example.test", 6, soa(), 300)]
    tail, extras = b"", 0
    if edns is not None:
        cookie = edns.find(b"\0\x0a\0")
        options = b"\0\x0a\0\x10" + edns[cookie + 4:cookie + 12] + b"\1\0\0\0abcd" if cookie >= 0 else b""
        tail, extras = b"\0" + struct.pack(">HHIH", 41, 1232, 0, len(options)) + options, 1
    message = (struct.pack(">6H", ident, flags | code, 1, len(found), len(below), extras) + question
               + b"".join(record(*r) for r in found + below) + tail)
    if not tcp and len(message) > (1232 if edns is not None else 512):
        message = struct.pack(">6H", ident, flags | 0x200, 1, 0, 0, extras) + question + tail
    if name.endswith(".damaged.test"):
        dice, changed = random.Random(first), bytearray(message)
        for _ in range(dice.randrange(1, 4)):
            place = dice.randrange(2, len(changed))
            what = dice.randrange(4)
            if what < 2:
                changed[place] = dice.choice((0, 1, 192, 255, dice.randrange(256)))
            elif what == 2:
                del changed[max(place, 13):]
            else:
                changed[place:place] = bytes([dice.randrange(256)])
        message = bytes(changed)
    if first == "cut":
        message = message[:-3]
    if first == "shortsig":
        # A signature whose data ends after the name of its method.
        data = wire("hmac-sha256") + b"\0\0"
        more = struct.unpack(">H", message[10:12])[0] + 1
        message = message[:10] + struct.pack(">H", more) + message[12:] + wire("good.key") + struct.pack(">HHIH", 250, 255, 0, len(data)) + data
    if signed:
        message = sign(message, signed[1], signed[2], signed[3], 0 if signed[0] == "good.key" else 17)
    return [message]


def serve(ready):
    def udp(sock):
        while True:
            query, peer = sock.recvfrom(65535)
            for message in answer(query, False)[:1]:
                sock.sendto(message, peer)

    def connection(link):
        with link, link.makefile("rb") as stream:
            while len(size := stream.read(2)) == 2:
                for message in answer(stream.read(struct.unpack(">H", size)[0]), True):
                    link.sendall(struct.pack(">H", len(message)) + message)

    def tcp(sock):
        while True:
            threading.Thread(target=connection, args=(sock.accept()[0],), daemon=True).start()

    for host in ("127.0.0.1", "127.0.0.2"):
        for kind, work in ((socket.SOCK_DGRAM, udp), (socket.SOCK_STREAM, tcp)):
            sock = socket.socket(socket.AF_INET, kind)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, 53))
            if kind == socket.SOCK_STREAM:
                sock.listen(20)
            threading.Thread(target=work, args=(sock,), daemon=True).start()
    Path(ready).touch()
    threading.Event().wait()


# ---- the comparison ----

def run(folder, binary, side, name):
    result = subprocess.run(
        ["timeout", "-k", "2", "120", "unshare", "--map-current-user", "--keep-caps", "-mnpiu", "--fork", "--mount-proc",
         "--kill-child", "/bin/bash", "-c", INNER, "inner", str(folder / "server.py"), side, " ".join(COMMANDS),
         str(folder / "bash"), str(folder / f"script-{name}")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    text = result.stdout.decode("utf-8", "replace")
    for what, by in ((r"id: \d+", "id: N"), (r"(?m)^(;; WHEN: ).*", r"\1T"), (r"in \d+ ms", "in N ms"), (r"Query time: \d+", "Query time: N"),
                     (r"COOKIE: [0-9a-f]{16}", "COOKIE: C"), (r"(TSIG\t\S+) \d+ 300 (\d+) \S+ \d+", r"\1 T 300 \2 M I"),
                     (r"timestamp \S+", "timestamp T"), (r"\d+-\w+-\d+ [0-9:.]+ the key", "T the key"),
                     (r"query_port: \d+", "query_port: N"), (r"CLIENT: [0-9a-f]{16}", "CLIENT: C")):
        text = re.sub(what, by, text)
    return re.sub(r"(?m)^\d+ bytes\n(?:(?:[0-9a-f]{2} ){1,16} .*\n)+", plain_dump, text)


def plain_dump(found):
    # The number of a message and its cookie are random.
    data = bytearray(bytes.fromhex("".join(line[:48] for line in found[0].split("\n")[1:])))
    data[:2] = b"ID"
    return re.sub(rb"(?s)(\0\x0a\0[\x08\x10\x18]).{8}", rb"\1 COOKIE ", bytes(data)).hex() + "\n"


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()
    if any(not shutil.which(name, path="/usr/sbin:/usr/bin") for name in COMMANDS + ["ip"]):
        print("SKIP DNS tools: the programs to compare with are not installed")
        return 0
    # Without this a command that the shell lacks would be Debian's on both sides.
    for name in COMMANDS:
        kind = subprocess.run([binary, "--norc", "--noprofile", "-c", 'type -t "$0"', name], capture_output=True, text=True).stdout
        if kind.strip() != "builtin":
            print(f"FAIL {name} is no builtin of {binary}")
            return 1
    if subprocess.run(["unshare", "--map-current-user", "--keep-caps", "-mnpiu", "--fork", "ip", "link", "set", "lo", "up"],
                      capture_output=True).returncode:
        print("SKIP DNS tools: user namespaces are not available")
        return 0
    failed = 0
    with tempfile.TemporaryDirectory(prefix="dns-tools-", dir="/var/tmp") as scratch:
        folder = Path(scratch)
        # Copies, because /tmp is hidden in there.
        shutil.copy(__file__, folder / "server.py")
        shutil.copy(binary, folder / "bash")
        for name, text in SCENARIOS.items():
            (folder / f"script-{name}").write_text(text + "\n")
        jobs = [(side, name) for name in SCENARIOS for side in ("ref", "new")]
        with ThreadPoolExecutor(4) as pool:
            results = dict(zip(jobs, pool.map(lambda job: run(folder, binary, *job), jobs)))
        for name in SCENARIOS:
            want, have = results["ref", name], results["new", name]
            for _ in range(5):
                # On a busy machine Debian's nslookup can lose a line even so.
                if name != "nslookup" or want == have:
                    break
                want = run(folder, binary, "ref", name)
            good = want == have and "status 0" in want
            failed += not good
            print("ok" if good else "FAIL", name)
            if not good:
                print("\n".join(difflib.unified_diff(want.split("\n"), have.split("\n"), "Debian", "bash-os", "", "", 1)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(serve(sys.argv[2]) if sys.argv[1:2] == ["--serve"] else main())
