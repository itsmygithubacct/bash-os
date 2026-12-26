#!/usr/bin/env python3
"""whois in a network of its own, where every name has a server that writes down what it is asked.

  whois.py out/bash          compare with tests/fixtures/whois.txt, and check what only bash-os does
  whois.py --record > FILE   the same commands with the program in PATH (whois 5.6.3)

No query leaves the machine.
"""
import concurrent.futures, difflib, fcntl, os, pathlib, shlex, socket, struct, subprocess, sys, tempfile, threading

COMMANDS = r"""
example.com
-H example.com
--no-recursion example.com
--verbose example.com
nomatch.com
www.example.com
EXAMPLE.COM.
example.org
--verbose example.org
example.de
münchen.de
example.dk
example.jp
example.ru
example.mil
a.eu.org
a.gov.uk
x.tv
com
example.int
8.8.8.8
--verbose 8.8.8.8
--no-recursion 8.8.8.8
8.8.8.0/24
9.9.9.7
9.9.9.8
9.9.9.9
193.0.6.139
1.1.1.1
200.1.1.1
196.1.1.1
0.0.0.0
224.0.0.1
2001:4860:4860::8888
2001:4860::/32
2a00::1
2001:db8::1
3000::1
::1
2002:808:808::1
2001:0:102:304:0:0:f7f7:f7f7
AS3333
as15169
AS262144
AS0
AS4200000000
RIPE-NCC-MNT
FOO-ARIN
foo-ap
net-8-8-8-0-1
!XYZ
8.8.8.in-addr.arpa
8.8.8.8.in-addr.arpa
4.4.e164.arpa
1.2.3
user@example.com
example.com/
.
''
-I example.com
-I --verbose 8.8.8.8
-I nothing
-h b.test Foo Bar
-h B.test:4343 x
-h b.test -p 4343 x
-h b.test -p 4344 x
-h nxdomain.test x
-h whois.arin.net as15169
-h whois.denic.de example.de
-h whois.iana.org com
-B 8.8.8.8
-L -m -T inetnum,route -i mnt-by --no-personal --show-version 2 193.0.0.0/21
-B -h b.test x
-t person
-q version
--types
-h b.test latin
-h b.test zero
-h b.test
-Z x
--ver x
-T
""".strip().splitlines()

VERISIGN = ("   Domain Name: EXAMPLE.COM\r\n   Registrar WHOIS Server: whois.registrar.test\r\n   Registrar: R\r\n"
            ">>> Last update of whois database: now <<<\r\n\r\nNOTICE: The expiration date\r\n\r\nTERMS OF USE: You are not authorized\r\n"
            "more\r\n\r\nThe Registry database contains ONLY .COM domains and\r\nRegistrars.\r\n")
NETWORK = "NetRange: 9\nReferralServer: {}\nend\n"
ANSWERS = {
    "whois.verisign-grs.com": VERISIGN,
    "whois.verisign-grs.com domain nomatch.com": 'No match for "NOMATCH.COM".\r\n',
    "whois.nic.tv": "Domain Name: x.tv\r\nRegistrar WHOIS Server: whois.registrar.test\r\n",
    "whois.pir.org": "Domain Name: example.org\r\nRegistrar WHOIS Server: whois.registrar.test\r\n",
    "whois.iana.org": "% IANA\n\nrefer:        whois.referred.test\n\ndomain:       COM\n",
    "whois.iana.org 8.8.8.8": "refer:        whois.arin.net\n",
    "whois.iana.org nothing": "% This query returned 0 objects.\n",
    "whois.arin.net n + 8.8.8.8": NETWORK.format("rwhois://rwhois.isp.test:4321"),
    "whois.arin.net n + 9.9.9.7": NETWORK.format("whois://whois.ripe.net"),
    "whois.arin.net n + 9.9.9.8": NETWORK.format("whois://whois.isp.test:4343/"),
    "whois.arin.net n + 9.9.9.9": NETWORK.format("whois://whois.arin.net"),
    "whois.norid.no": "é\n", "b.test latin": "\u00c3\u00a9 then a line\r\n\r\n  \r\nend", "b.test zero": "a\0b\nc\rd\r\n",
    # for the part that Debian has no equal to
    "whois.iana.org nosuchtld": "% This query returned 0 objects.\n",
    "whois.iana.org web": "domain:       WEB\nwhois:        \nremarks:      Registration information: https://web.test/\n",
    "whois.iana.org mute": "domain:       MUTE\n",
    "whois.iana.org named": "domain:       NAMED\nwhois:        whois.for-named.test\n",
    "whois.iana.org usual": "domain:       USUAL\nwhois:        \n",
    "whois.verisign-grs.com domain port.com": "   Domain Name: PORT.COM\r\n   Registrar WHOIS Server: http://a.test:4343/x\r\n",
    "whois.arin.net n + 9.9.9.6": NETWORK.format("https://rdap.test"),
    "b.test legal": "% The database is subject to Terms and Conditions.\n% See x\n\n% A note.\n\nname: x\n\nTerms of Use: y\n",
    "b.test old": "\u00e9\n",
}
NAMES_WITHOUT_SERVER = ("nxdomain", "whois.nic.web", "whois.nic.mute", "whois.nic.nosuchtld")

IANA = "whois.iana.org:43 < {}\n"
NONE = "No whois server is known for this kind of object.\nstatus 1\n"
OWN = {
    "example.nosuchtld": IANA.format("nosuchtld") + NONE,
    "nosuchtld": IANA.format("nosuchtld") + NONE,
    "example.web": IANA.format("web") + "This TLD has no whois server, but you can access the whois database at\nhttps://web.test/\nstatus 1\n",
    "example.mute": IANA.format("mute") + "This TLD has no whois server.\nstatus 1\n",
    "a.example.named": IANA.format("named") + "whois.for-named.test:43 < a.example.named\nanswer of whois.for-named.test\nstatus 0\n",
    "example.usual": IANA.format("usual") + "whois.nic.usual:43 < example.usual\nanswer of whois.nic.usual\nstatus 0\n",
    "port.com": "whois.verisign-grs.com:43 < domain port.com\na.test:4343 < port.com\n   Domain Name: PORT.COM\n"
                "   Registrar WHOIS Server: http://a.test:4343/x\nanswer of a.test\nstatus 0\n",
    "9.9.9.6": "whois.arin.net:43 < n + 9.9.9.6\n" + NETWORK.format("https://rdap.test") + "status 0\n",
    "-H -h b.test legal": "b.test:43 < legal\n% A note.\n\nname: x\n\nstatus 0\n",
    "-h b.test old": "b.test:43 < old\né\nstatus 0\n",
}


class Network:
    """Name server and whois servers on the loopback interface of a namespace."""

    def __init__(self):
        self.names, self.lock, self.asked = {}, threading.Lock(), []
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        address = lambda a: struct.pack("16sH2x4s8x", b"lo:1", socket.AF_INET, socket.inet_aton(a))
        fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"lo", 0x49))    # up and running
        fcntl.ioctl(s, 0x8916, address("10.0.0.1"))
        fcntl.ioctl(s, 0x891C, address("255.0.0.0"))
        self.dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.dns.bind(("10.0.0.53", 53))
        threading.Thread(target=self.name_server, daemon=True).start()
        for port in 43, 4321, 4343:
            server = socket.create_server(("0.0.0.0", port), backlog=50)
            threading.Thread(target=self.serve, args=(server, port), daemon=True).start()

    def name_server(self):
        while True:
            question, back = self.dns.recvfrom(1500)
            labels, i = [], 12
            while question[i]:
                labels.append(question[i + 1:i + 1 + question[i]].decode("latin1"))
                i += question[i] + 1
            kind, name = struct.unpack(">H", question[i + 1:i + 3])[0], ".".join(labels).lower()
            unknown = name.startswith(NAMES_WITHOUT_SERVER)
            found = kind == 1 and not unknown
            answer = question[:2] + (b"\x81\x83" if unknown else b"\x81\x80") + struct.pack(">HHHH", 1, found, 0, 0) + question[12:i + 5]
            if found:
                number = self.names.setdefault(name, len(self.names) + 1)
                answer += b"\xc0\x0c" + struct.pack(">HHIH4B", 1, 1, 60, 4, 10, 1, number >> 8, number & 255)
            self.dns.sendto(answer, back)

    def serve(self, server, port):
        while True:
            client, _ = server.accept()
            threading.Thread(target=self.answer, args=(client, port), daemon=True).start()

    def answer(self, client, port):
        with client:
            ip = client.getsockname()[0].split(".")
            name = next((n for n, k in list(self.names.items()) if k == int(ip[2]) * 256 + int(ip[3])), "?")
            text = b""
            while not text.endswith(b"\n"):
                more = client.recv(4096)
                if not more:
                    break
                text += more
            query = text.decode("utf-8", "replace").removesuffix("\r\n")
            self.asked.append(f"{name}:{port} < {query}\n")
            client.sendall(ANSWERS.get(f"{name} {query}", ANSWERS.get(name, f"answer of {name}\n")).encode("latin1"))


def run_all(prefix, commands):
    """In the namespace: run the commands one after the other."""
    network = Network()
    for command in commands:
        network.asked.clear()
        r = subprocess.run(prefix + shlex.split(command), stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        errors = r.stderr.decode("utf-8", "replace")
        if "Usage: whois" in errors:            # the help is in own words
            errors = errors[:errors.index("Usage: whois")] + "(help)\n"
        shown = "".join(network.asked) + r.stdout.decode("utf-8", "replace") + errors
        print(f"--- {command}\n" + shown.replace(" \n", " $\n") + f"status {r.returncode}")    # $ after a space at the end


def in_namespaces(prefix, commands, shares):
    """Several networks at the same time; the output is that of one."""
    size = -(-len(commands) // shares)

    def one(i):
        part = commands[i * size:(i + 1) * size]
        with tempfile.TemporaryDirectory() as folder:
            (pathlib.Path(folder) / "resolv.conf").write_text("nameserver 10.0.0.53\noptions timeout:5 attempts:1\n")
            (pathlib.Path(folder) / "whois.conf").write_text("")
            script = ('mount --bind "$1/resolv.conf" "$(readlink -f /etc/resolv.conf)" || exit 1\n'
                      '[ ! -e /etc/whois.conf ] || mount --bind "$1/whois.conf" /etc/whois.conf || exit 1\nshift; exec "$@"')
            r = subprocess.run(["unshare", "-Urmn", "sh", "-c", script, "sh", folder, sys.executable, "-B", os.path.abspath(__file__),
                                "--inside", str(len(prefix)), *prefix, *part], capture_output=True, timeout=120,
                               env={"PATH": os.environ["PATH"], "LC_ALL": "C.UTF-8"})
            if r.returncode:
                sys.exit("whois: the test network failed: " + r.stderr.decode("utf-8", "replace")[-2000:])
            return r.stdout.decode()

    with concurrent.futures.ThreadPoolExecutor(shares) as pool:
        return "".join(pool.map(one, range(shares)))


def main():
    if sys.argv[1] == "--inside":
        n = int(sys.argv[2])
        return run_all(sys.argv[3:3 + n], sys.argv[3 + n:])
    if sys.argv[1] == "--record":
        return print(in_namespaces(["whois"], COMMANDS, 4), end="")
    prefix = [os.path.abspath(sys.argv[1]), "-c", 'whois "$@"', "whois"]
    wanted = (pathlib.Path(__file__).parent / "fixtures/whois.txt").read_text()
    wanted += "".join(f"--- {command}\n{output}" for command, output in OWN.items())
    got = in_namespaces(prefix, COMMANDS + list(OWN), 4)
    if got != wanted:
        sys.stdout.writelines(difflib.unified_diff(wanted.splitlines(True), got.splitlines(True), "expected", "bash-os", n=6))
        sys.exit("whois: FAIL")
    print(f"whois: {len(COMMANDS) + len(OWN)} commands, 0 differ")


main()
