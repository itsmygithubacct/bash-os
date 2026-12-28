#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check Wi-Fi sharing on the private bus and invented network of look.sh.

An expected line gives the case, byte count and SHA-256 of the complete output.
This keeps terminal controls out of the data file. With a reference nmcli,
also compare the two byte strings directly. With '-' for the shell, print the
reference lines to update qr.expected.
"""
import hashlib
import os
from pathlib import Path
import select
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def examples():
    # A tiny name, then progressively more data, including escaping, hidden,
    # hexadecimal and non-ASCII fields and both kinds of terminal.
    enterprise = "key-mgmt=wpa-eap\n[802-1x]\neap=peap;\nidentity=radius\nphase2-auth=mschapv2\npassword=blue"
    yield "enterprise", "Oak", enterprise, ""
    yield "wep", "Cove", "key-mgmt=none\nwep-key0=robin", ""
    yield "owe", "Hill", "key-mgmt=owe", "hidden=true"
    yield "missing", "Birch", "key-mgmt=wpa-psk\npsk-flags=1", ""
    yield "sae", "109A", "key-mgmt=sae\npsk=11223344", ""
    yield "escape", "65;59;66;92;34;67;", 'key-mgmt=wpa-psk\npsk=owl:sky,moon;"', "hidden=true"
    yield "unicode", "Kōwhai", "key-mgmt=wpa-psk\npsk=summer wind", ""
    for length in (24, 48, 63):
        yield f"long-{length}", "w" * 32, "key-mgmt=wpa-psk\npsk=" + "!" * length, ""
    for length in (28, 44, 60):
        yield f"quoted-{length}", "59;" * 32, "key-mgmt=wpa-psk\npsk=" + ":" * length, "hidden=true"


def show(command, options, term, locale):
    env = dict(os.environ, TERM=term, LC_ALL=locale)
    return subprocess.run([*command, *options, "device", "wifi", "show-password"],
                          check=True, timeout=10, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, env=env).stdout


def recordings(directory, shell, reference):
    address = "unix:path=" + str(directory / "bus")
    if os.environ.get("DBUS_SYSTEM_BUS_ADDRESS") != address:
        raise RuntimeError("need the private bus of look.sh")
    source = (HERE / "look.world").read_text(encoding="utf-8")
    left, sep, tail = source.partition("\tssid=café\n")
    _, end, right = tail.partition("\tpsk=correct horse\n")
    if not sep or not end:
        raise RuntimeError("missing Wi-Fi fixture")
    network = directory / "qr.world"
    for label, ssid, security, hidden in examples():
        lines = [f"ssid={ssid}", "mode=infrastructure"]
        if hidden:
            lines.append(hidden)
        lines.extend(["[wifi-security]", *security.splitlines()])
        network.write_text(left + "".join(f"\t{s}\n" for s in lines) + right, encoding="utf-8")
        with subprocess.Popen([directory / "world", address, network], stdout=subprocess.PIPE) as world:
            try:
                if not select.select([world.stdout], [], [], 10)[0] or world.stdout.readline() != b"ready\n":
                    raise RuntimeError(f"{label} failed to start the private service")
                modes = [("blocks", ["-c", "yes"], "xterm", "C.UTF-8")]
                if label == "unicode":
                    modes += [("console", ["-t", "-c", "yes"], "linux", "C.UTF-8"),
                              ("ascii", ["-c", "yes"], "xterm", "C"),
                              ("plain", ["-c", "no"], "xterm", "C.UTF-8")]
                for mode, *args in modes:
                    name = f"{label}-{mode}"
                    if reference:
                        expected = show([reference], *args)
                    if shell == "-":
                        output = expected
                    else:
                        output = show([shell, "--norc", "-c", 'nmcli "$@"', "qr"], *args)
                        if reference and output != expected:
                            raise AssertionError(f"{name} differs from the reference")
                    yield f"{name} {len(output)} {hashlib.sha256(output).hexdigest()}\n"
            finally:
                world.kill()


def main(directory, shell, reference=""):
    lines = list(recordings(Path(directory), shell, reference))
    if shell == "-":
        sys.stdout.writelines(lines)
        return
    expected = (HERE / "qr.expected").read_text(encoding="ascii").splitlines(True)
    if lines != expected:
        import difflib
        sys.stderr.writelines(difflib.unified_diff(expected, lines, "qr.expected", "actual"))
        sys.exit(1)
    print(f"Wi-Fi sharing passed {len(lines)} cases")


if __name__ == "__main__":
    main(*sys.argv[1:])
