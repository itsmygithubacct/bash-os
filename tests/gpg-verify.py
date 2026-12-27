#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compare Debian GnuPG and bash-os on disposable OpenPGP fixtures.

Run with slot python3 tests/gpg-verify.py from the worktree. Both programs
see exactly the same inputs. Private material lives only on the sandbox's
private tmpfs. Only public packets and diagnostic comparisons cross phases.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

SHELL = "/runtime/bash-os"
NOW = 1700000000
GPG = "/usr/bin/gpg"


def run(argv, data=b"", check=True):
    result = subprocess.run(argv, input=data, capture_output=True, timeout=12)
    if check and result.returncode:
        raise RuntimeError(f"{argv[0]} failed ({result.returncode}): "
                           + result.stderr.decode(errors="replace")[-350:])
    return result


def gpg(*args, when=NOW, data=b""):
    cmd = [GPG, "--batch", "--yes", "--no-options", "--pinentry-mode", "loopback",
           "--passphrase-fd", "0", "--faked-system-time", f"{when}!"]
    return run(cmd + list(args), b"\n" + data).stdout


def generate(name, algo, expiry="0"):
    gpg("--quick-gen-key", name, algo, "sign", expiry)
    lines = gpg("--with-colons", "-k", name).splitlines()
    return next(line.split(b":")[9].decode() for line in lines if line.startswith(b"fpr:"))


def edit(fpr, operations, when):
    run([GPG, "--batch", "--yes", "--no-options", "--faked-system-time", f"{when}!",
         "--command-fd", "0", "--edit-key", fpr], operations)


def export(fpr, name):
    Path(name).write_bytes(gpg("--export", fpr, when=NOW+100))
    return name


def without_backsig(data):
    """Omit the unhashed fields of the test subkey binding (RFC 4880)."""
    # GnuPG emits old-format packet headers and a v4 binding. The embedded
    # back signature is an unhashed subpacket. Preserve all signed bytes.
    result = bytearray()
    while data:
        tag = data[0]
        assert tag & 192 == 128 and tag & 3 != 3
        size = 1 << (tag & 3)
        n = int.from_bytes(data[1:1+size], "big")
        packet, data = data[1+size:1+size+n], data[1+size+n:]
        if (tag >> 2) & 15 == 2 and packet[:2] == bytes([4, 24]):
            pos = 6 + int.from_bytes(packet[4:6], "big")
            end = pos + 2 + int.from_bytes(packet[pos:pos+2], "big")
            assert end > pos+12
            packet = packet[:pos] + bytes(2) + packet[end:]
        result += bytes([tag]) + len(packet).to_bytes(size, "big") + packet
    assert len(result) > 0
    return result


def legacy_signature(fpr):
    """Have the disposable RSA key's agent sign the RFC 4880 v3 trailer."""
    import hashlib
    from urllib.parse import unquote_to_bytes
    listing = gpg("--with-colons", "--with-keygrip", "-k", fpr).splitlines()
    grip = next(line.split(b":")[9].decode() for line in listing if line.startswith(b"grp:"))
    trailer = bytes([0]) + (NOW+20).to_bytes(4, "big")
    digest = hashlib.sha256(Path("data").read_bytes()+trailer).digest()
    answer = run(["/usr/bin/gpg-connect-agent", "SIGKEY "+grip,
                  "SETHASH 8 "+digest.hex(), "PKSIGN", "/bye"]).stdout
    sexp = unquote_to_bytes(b"".join(line[2:] for line in answer.split(b"\n") if line.startswith(b"D ")))
    prefix = b"(7:sig-val(3:rsa(1:s"
    assert sexp.startswith(prefix)
    length, encoded = sexp[len(prefix):].split(b":", 1)
    sig = encoded[:int(length)].lstrip(b"\0")
    bits = int.from_bytes(sig, "big").bit_length()
    packet = (bytes([3, 5]) + trailer + bytes.fromhex(fpr[-16:]) + bytes([1, 8]) +
              digest[:2] + bits.to_bytes(2, "big") + sig)
    Path("legacy").write_bytes(bytes([0x89])+len(packet).to_bytes(2, "big")+packet)


def fixtures():
    cases = []
    Path("data").write_bytes(b"OpenPGP fixture\n- sample\n")
    Path("other").write_bytes(b"changed\n")
    Path("crlf").write_bytes(Path("data").read_bytes().replace(b"\n", b"\r\n"))

    def sign(name, fpr, ring, *opts, mode="-b", when=NOW+20):
        gpg("-u", fpr, "-o", name, *opts, mode, "data", when=when)
        cases.append([name, ring, name, *(["data"] if mode == "-b" else [])])

    key = generate("FixtureMain", "rsa2048")
    ring = export(key, "main.gpg")
    legacy_signature(key)
    cases.append(["v3", ring, "legacy", "data"])
    sign("binary", key, ring, "--digest-algo", "SHA256")
    sign("before-key", key, ring, "--ignore-time-conflict", when=NOW-300)
    sign("text", key, ring, "--textmode")
    sign("clear", key, ring, mode="--clearsign")
    sign("embedded", key, ring, mode="-s")
    sign("armor", key, ring, "--armor")
    sign("critical", key, ring, "--sig-notation", "!fixture@example.com=1")
    sign("expired-signature", key, ring, "--default-sig-expire", "1d")
    for digest in ("MD5", "SHA1"):
        sign(digest, key, ring, "--digest-algo", digest)
    cases += [["changed", ring, "binary", "other"], ["binary-crlf", ring, "binary", "crlf"],
              ["text-crlf", ring, "text", "crlf"], ["missing-key", "/dev/null", "binary", "data"]]
    raw = Path("binary").read_bytes()
    Path("guess.sig").write_bytes(raw)
    Path("guess").write_bytes(Path("data").read_bytes())
    cases += [["detached-no-data", ring, "guess.sig"],
              ["weak-sha256", ring, "binary", "data"],
              ["invalid-status-fd", ring, "binary", "data"]]
    asc = Path("armor").read_bytes()
    for name, body in {
        "bad-crc": asc.split(b"\n=")[0] + b"\n=AAAA\n-----END PGP SIGNATURE-----\n",
        "bad-trailer": asc.replace(b"END PGP SIGNATURE", b"END PGP MESSAGE"),
        "trailing-armor": asc + b"unsigned\n",
        "trailing-binary": raw + b"unsigned\n",
        "two-signatures": raw + raw,
        "one-bad": raw + raw[:-1] + bytes([raw[-1] ^ 1]),
        "v3-truncated": bytes([0x88, 7, 3, 5, 0, 0, 0, 0, 0]),
        "truncated": raw[:-5],
    }.items():
        Path(name).write_bytes(body)
        cases.append([name, ring, name, "data"])

    expired = generate("FixtureExpired", "ed25519", "1d")
    sign("expired-key", expired, export(expired, "expired.gpg"))
    primary = generate("FixturePrimary", "ed25519")
    gpg("--quick-add-key", primary, "rsa2048", "sign", "0", when=NOW+5)
    sub = [line.split(b":")[9].decode() for line in
           gpg("--with-colons", "-k", primary, when=NOW+10).splitlines()
           if line.startswith(b"fpr:")][-1]
    subring = export(primary, "sub.gpg")
    sign("subkey", sub+"!", subring)
    Path("no-back.gpg").write_bytes(without_backsig(Path(subring).read_bytes()))
    cases.append(["missing-backsig", "no-back.gpg", "subkey", "data"])
    gpg("--quick-set-expire", primary, "1d", sub, when=NOW+30)
    cases.append(["expired-subkey", export(primary, "expired-sub.gpg"), "subkey", "data"])
    gpg("--quick-set-expire", primary, "0", sub, when=NOW+35)
    edit(primary, b"key 1\nchange-usage\ns\ne\nq\nsave\n", NOW+40)
    cases.append(["wrong-usage", export(primary, "usage.gpg"), "subkey", "data"])
    edit(primary, b"key 1\nchange-usage\ne\ns\nq\nsave\n", NOW+45)
    edit(primary, b"key 1\nrevkey\ny\n0\n\ny\nsave\n", NOW+50)
    cases.append(["revoked-subkey", export(primary, "revoked-sub.gpg"), "subkey", "data"])
    certificate = Path(os.environ["GNUPGHOME"], "openpgp-revocs.d", key+".rev").read_bytes()
    rev = certificate[certificate.index(b":-----BEGIN")+1:]
    run([GPG, "--batch", "--import"], rev)
    cases.append(["revoked-key", export(key, "revoked.gpg"), "binary", "data"])
    for algo in ("dsa2048", "nistp256", "nistp384", "nistp521",
                 "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"):
        fpr = generate("Fixture"+algo, algo)
        sign(algo, fpr, export(fpr, algo+".gpg"))
    return cases


def check(name, row, builtin):
    label, ring, *files = row
    args = ["--status-fd", "1", "--keyring", "./"+ring if ring[0] != "/" else ring]
    if name == "gpg":
        args = ["--batch", "--no-options", "--no-default-keyring",
                "--trust-model", "always", *args, "--verify"]
    if label == "invalid-status-fd":
        args[args.index("--status-fd")+1] = "500"
    if label == "weak-sha256":
        args = ["--weak-digest", "SHA256", *args]
    if label == "missing-extra-ring":
        args = ["--keyring", "./missing.gpg", *args]
    cmd = [SHELL, "--noprofile", "--norc", "-c", name+' "$@"', "fixture"] if builtin else ["/usr/bin/"+name]
    result = run(cmd+args+files, check=False)
    return [result.returncode, result.stderr.decode(errors="replace"), result.stdout.decode(errors="replace")]


def builtin(*args, data=b"", check=True):
    return run([SHELL, "--noprofile", "--norc", "-c", 'gpg "$@"', "fixture", *args],
               data=data, check=check)


def home_interop():
    """Use the same home in both directions, including protected keys."""
    home = Path("/tmp/interop")
    home.mkdir()
    os.environ["GNUPGHOME"] = str(home)
    phrase = os.urandom(24).hex().encode()+b"\n"
    options = ["--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase-fd", "0"]
    builtin(*options, "--quick-gen-key", "FixtureAgent", "default", "default", "0", data=phrase)
    run([GPG, *options, "--quick-gen-key", "FixtureExternal", "default", "default", "0"], phrase)
    assert (home/"pubring.kbx").is_file()
    assert not (home/"pubring.gpg").exists() and not (home/"secring.gpg").exists()
    private = list((home/"private-keys-v1.d").glob("*.key"))
    assert len(private) == 4 and all(not (p.stat().st_mode & 0o077) for p in private)
    # Bring the trust database up to date before comparing both views.
    run([GPG, "--batch", "--check-trustdb"])
    for which in ("--list-keys", "--list-secret-keys"):
        cmd = ["--with-colons", "--with-keygrip", which]
        expected = run([GPG, *cmd]).stdout
        assert b"FixtureAgent" in expected and b"FixtureExternal" in expected
        assert builtin(*cmd).stdout == expected
    builtin(*options, "-u", "FixtureExternal", "-b", "data", data=phrase)
    run([GPG, "--verify", "data.sig", "data"])
    run([GPG, *options, "-u", "FixtureAgent", "-o", "external.sig", "-b", "data"], phrase)
    builtin("--verify", "external.sig", "data")
    args = ["-r", "FixtureAgent", "-r", "FixtureExternal", "-o", "multi", "-e", "data"]
    builtin(*options, *args, data=phrase)
    assert run([GPG, *options, "-d", "multi"], phrase).stdout == Path("data").read_bytes()
    assert run([GPG, "--list-only", "--list-packets", "multi"]).stdout.count(b":pubkey enc packet:") == 2
    builtin(*options, "--output", "/tmp/export", "--export-secret-keys", "FixtureAgent", data=phrase)
    assert not (Path("/tmp/export").stat().st_mode & 0o077)
    print("shared home, agent, listings, secret export and multiple recipients passed")


def standalone_checks():
    """Exercise agent absence, fd input, batch failure and no-echo tty."""
    import pty
    import select
    import termios
    import time
    home = Path(os.environ["GNUPGHOME"])
    before = list(home.iterdir())
    for cmd in (["--import", "main.gpg"], ["--quick-gen-key", "FixtureAbsent"],
                ["--list-secret-keys"], ["--card-status"], ["--update-trustdb"]):
        result = builtin("--batch", *cmd, check=False)
        assert result.returncode == 2 and result.stderr
    assert list(home.iterdir()) == before
    phrase = os.urandom(24).hex().encode()+b"\n"
    assert builtin("--batch", "--symmetric", "-o", "batch", "data", check=False).returncode == 2
    assert not Path("batch").exists()
    child, master = pty.fork()
    if not child:
        os.execv(SHELL, [SHELL, "-c", "gpg --s2k-count 65536 -c -o tty data"])
    transcript = b""
    for prompt in (b"Passphrase: ", b"Repeat passphrase: "):
        deadline = time.monotonic()+5
        while prompt not in transcript:
            assert time.monotonic() < deadline and select.select([master], [], [], 5)[0]
            transcript += os.read(master, 4096)
        assert not termios.tcgetattr(master)[3] & termios.ECHO
        os.write(master, phrase)
    assert os.waitpid(child, 0)[1] == 0
    assert termios.tcgetattr(master)[3] & termios.ECHO
    os.close(master)
    assert phrase.strip() not in transcript
    result = builtin("--batch", "--passphrase-fd", "0", "-d", "tty", data=phrase)
    assert result.stdout == Path("data").read_bytes()
    assert phrase.strip() not in result.stderr
    print("standalone refusal, no-echo terminal, batch and passphrase descriptor passed")


def curve_checks():
    """Use the isolated oracle to decrypt the builtin's ECDH packets."""
    global GPG
    GPG = "/runtime/reference-gpg"
    os.environ["GNUPGHOME"] = "/tmp/curve-keys"
    Path(os.environ["GNUPGHOME"]).mkdir()
    recipients = []
    for algo in ("nistp256", "nistp384", "nistp521",
                 "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"):
        fpr = generate("Fixture"+algo, algo)
        gpg("--quick-add-key", fpr, algo, "encr", "0", when=NOW+5)
        export(fpr, "recipient.gpg")
        recipients += ["-r", fpr]
        builtin("--batch", "--yes", "--no-default-keyring", "--keyring", "./recipient.gpg",
                "-r", fpr, "-o", "encrypted", "-e", "data")
        assert run([GPG, "--batch", "--decrypt", "encrypted"]).stdout == Path("data").read_bytes()
    # The command must use the read-only KBX view and one common session key.
    builtin("--batch", "--yes", *recipients, "-o", "encrypted", "-e", "data")
    listing = run([GPG, "--list-only", "--list-packets", "encrypted"]).stdout
    assert listing.count(b":pubkey enc packet:") == 6
    assert run([GPG, "--batch", "--decrypt", "encrypted"]).stdout == Path("data").read_bytes()
    print("NIST and Brainpool ECDH, keybox reading and six-recipient encryption passed")


def compare(native):
    os.umask(0o077)
    os.environ["GNUPGHOME"] = "/tmp/fixture"
    Path("/tmp/fixture").mkdir()
    if native:
        rows = json.loads(Path("references.json").read_text())
    else:
        cases = fixtures()
        os.environ["GNUPGHOME"] = "/tmp/verification"
        Path("/tmp/verification").mkdir()
        run([GPG, "--batch", "--list-keys"])
        rows = [(name, case, check(name, case, False))
                for case in cases for name in ("gpg", "gpgv")]
        extra = ["missing-extra-ring", "main.gpg", "binary", "data"]
        rows.append(("gpgv", extra, check("gpgv", extra, False)))
        Path("references.json").write_text(json.dumps(rows))
    errors = 0
    for name, case, expected in rows:
        got = check(name, case, True)
        diff = [label for label, a, b in zip(("exit", "message", "status-fd"), expected, got) if a != b]
        print(f"{case[0]:20} {name:4} {expected[0]:2} {got[0]:2} {','.join(diff) or 'match'}")
        invalid_success = got[0] == 0 and (expected[0] != 0 or "Good signature" not in expected[1])
        required = case[0] in ("binary", "text", "clear", "embedded", "armor", "subkey", "v3",
                               "two-signatures", "text-crlf", "dsa2048") or case[0].startswith(("nist", "brainpool"))
        if (got[0] < 0 or got[0] >= 128 or (diff and not native) or invalid_success or
                (required and (got[0] != 0 or "VALIDSIG " not in got[2]))):
            errors += 1
    if native:
        standalone_checks()
        curve_checks()
    else:
        home_interop()
    return errors


def main():
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root/"tests/loadable-parity"))
    import runner
    with tempfile.TemporaryDirectory(dir=root/"tmp") as directory:
        base = Path(directory)
        tree = base/"tree"
        tree.mkdir()
        for f in ("passwd", "group", "nsswitch.conf"):
            (base/f).write_text("")
        (tree/"check.py").write_bytes(Path(__file__).read_bytes())
        errors = 0
        for mode in ("installed", "standalone", "wrapper"):
            script = "ulimit -v 4000000 -t 60; /usr/bin/timeout 100 /usr/bin/python3 check.py "+mode
            args = runner.sandbox_argv(tree, root/"out/bash", base, "reference", script)
            if mode == "wrapper":
                # A dispatch script with our own shell as interpreter must
                # never be entered by either builtin. Bound recursion even
                # if the handoff check regresses.
                wrapper = base/"exec-builtin"
                wrapper.write_text(f"#!{SHELL}\n"
                                   '[[ -z $ENTERED ]] || exit 99\n'
                                   'export ENTERED=1\n'
                                   'builtin "${0##*/}" "$@"\n')
                wrapper.chmod(0o755)
                for tool in ("gpg", "gpgv"):
                    pos = args.index("--")
                    args[pos:pos] = ["--ro-bind", str(wrapper), "/usr/bin/"+tool]
            elif mode == "standalone":
                # In this private test namespace only, mask the two executables
                # with a non-executable empty file to exercise the fallback.
                blank = base/"unavailable"
                blank.touch(mode=0o600)
                pos = args.index("--")
                # Preserve the read-only Debian oracle at a test-only path.
                args[pos:pos] = ["--ro-bind", GPG, "/runtime/reference-gpg"]
                pos += 3
                for tool in ("gpg", "gpgv"):
                    args[pos:pos] = ["--ro-bind", str(blank), "/usr/bin/"+tool]
            print(mode, "             tool ref got differing fields", flush=True)
            with runner.syscall_filter() as filt:
                args[1:1] = ["--seccomp", str(filt.fileno())]
                proc = subprocess.run(args, pass_fds=(filt.fileno(),), timeout=120)
                errors += proc.returncode != 0
        return errors


if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.exit(main())
    if Path.cwd() != Path("/work") or not Path(SHELL).exists():
        sys.exit("requires the isolated test runner")
    if sys.argv[1] == "wrapper":
        for name in ("gpg", "gpgv"):
            result = run(["/usr/bin/"+name, "--version"])
            assert b"bash-os OpenPGP" in result.stdout
        print("both shell dispatch scripts returned without recursion")
        sys.exit(0)
    sys.exit(compare(sys.argv[1] == "standalone"))
