#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Keys must not reach the arguments of another program, where every user can read them.

The shell is a copy that loses its permission to run once it has started, and PATH is
empty. A command that still works has therefore started no program at all."""
import base64
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()
seed = bytes(range(32))
rfc_key = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def run_sealed(root, script):
    """What SCRIPT prints in a shell that can no longer start a program."""
    shell = root / "shell"
    shell.unlink(missing_ok=True)      # the one before can no longer be written
    shutil.copy(binary, shell)
    shell.chmod(0o700)
    process = subprocess.Popen([shell, "--noprofile", "--norc"], cwd=root, text=True,
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env={"PATH": "", "LC_ALL": "C"})
    # The first line shows that the shell runs; only then can the file be sealed.
    process.stdin.write("echo ready\n")
    process.stdin.flush()
    if process.stdout.readline() != "ready\n":
        raise AssertionError(("the shell did not start", process.communicate(timeout=10)))
    shell.chmod(0)
    out, err = process.communicate("/proc/self/exe -c : 2>/dev/null; echo sealed $?\n" + script, timeout=30)
    first, _, rest = out.partition("\n")
    if first != "sealed 126":
        raise AssertionError(("a program could still be started", first))
    return process.returncode, rest, err


with tempfile.TemporaryDirectory(prefix="key-arguments-") as name:
    root = Path(name)
    actual = run_sealed(root, f"totp generate -k {rfc_key} -t 59 -d 8\n"
                              f"totp verify -k {rfc_key} -c 94287082 -t 59 -d 8 && echo good\n")
    if actual != (0, "94287082\ngood\n", ""):
        raise AssertionError(("totp", actual))

    # A zone and a throwaway Ed25519 key in the form of BIND.
    key = subprocess.run([binary, "--noprofile", "--norc", "-c", f"crypto ed25519-pub -k {seed.hex()} -x"],
                         capture_output=True, text=True, check=True, timeout=30).stdout.strip()
    stem = "Kexample.test.+015+00001"
    (root / f"{stem}.key").write_text(
        "example.test. 3600 IN DNSKEY 257 3 15 " + base64.b64encode(bytes.fromhex(key)).decode() + "\n")
    (root / f"{stem}.private").write_text("Private-key-format: v1.3\nAlgorithm: 15 (ED25519)\nPrivateKey: "
                                          + base64.b64encode(seed).decode() + "\n")
    (root / "zone").write_text("$ORIGIN example.test.\n$TTL 300\n"
                               "@ IN SOA ns.example.test. root.example.test. 1 3600 600 86400 300\n"
                               "@ IN NS ns.example.test.\nns IN A 192.0.2.1\n")
    status, signed, errors = run_sealed(root, "dns signzone -K . -o example.test --self-check zone\n")
    signatures = sum(" RRSIG " in line.replace("\t", " ") for line in signed.splitlines())
    if status or signatures < 5:
        raise AssertionError(("signzone", status, signatures, errors))

print("keys stay out of the arguments of other programs")
