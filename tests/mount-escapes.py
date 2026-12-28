#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""\\NNN in the tables of mounts and swap areas.

1. loadables/common/octal-escape.h against a model in Python: every short text
   of the characters that matter, all numbers, and longer ones at random. The
   blocks have the exact size, and ASan and UBSan watch where the compiler has them.
2. lsblk with tables of its own: what the kernel never writes, and its limit.
3. In a private user and mount namespace the kernel writes the escapes itself:
   mount, df, ramdisk and umount on names with a blank, tab, new line and backslash.

Usage: mount-escapes.py BASH"""
import itertools
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else "out/bash").resolve())
COMMON = Path(__file__).resolve().parent.parent / "loadables/common"
INNER = "MOUNT_ESCAPES_INNER"
DRIVER = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "octal-escape.h"
/* Lines of MOST ROOM HEX; ROOM 0 decodes in place. The whole block comes back. */
int main (void)
{
  static char hex[1 << 16]; char most; size_t room;
  while (scanf (" %c %zu x%65535s", &most, &room, hex) == 3) {
    size_t n = strlen (hex) / 2; char *from = malloc (n), *to = from; unsigned v;
    for (size_t i = 0; i < n; i++) { sscanf (hex + 2 * i, "%2x", &v); from[i] = (char) v; }
    if (room) { to = malloc (room); memset (to, 'Z', room); }
    octal_unescape (from, to, room ? room : SIZE_MAX, most);
    for (size_t i = 0; i < (room ? room : n); i++) printf ("%02x", (unsigned char) to[i]);
    putchar ('\n');
    if (room) free (to);
    free (from);
  }
  return ferror (stdin) || !feof (stdin);
}
'''


def model(text, most="3"):
    return re.sub(rb"\\([0-%s][0-7][0-7])" % most.encode(), lambda m: bytes([int(m[1], 8) & 255]), text)


def shell(script, *args, **env):
    return subprocess.run([BINARY, "--noprofile", "--norc", "-c", script, "test", *map(os.fsencode, args)],
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                          env={"PATH": "", "LC_ALL": "C", "HOME": "/", **env})


class Decoder(unittest.TestCase):
    def test_against_model(self):
        texts = [bytes(t) for n in range(6) for t in itertools.product(b"\\0378x ", repeat=n)]
        texts += [b"%s\\%03d%s" % (a, i, b) for i in range(1000) for a, b in ((b"", b""), (b"a", b"z"))]
        rng = random.Random(1)
        texts += [bytes(rng.choice(b"\\\\\\0123478 x\xff") for _ in range(rng.randrange(200))) for _ in range(3000)]
        cases = [(most, 0, t) for t in texts for most in "37"]
        cases += [("7", room, t) for t in texts if len(t) in (0, 1, 4, 5) for room in range(1, len(t) + 3, 2)]
        cases += [("7", rng.randrange(1, 220), t) for t in texts[-3000:]]
        with tempfile.TemporaryDirectory() as work:
            source, program = Path(work, "driver.c"), Path(work, "driver")
            source.write_text(DRIVER)
            base = [os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O1", "-g", "-I", COMMON]
            for extra in (["-fsanitize=address,undefined", "-fno-sanitize-recover=all"], []):
                built = subprocess.run([*base, *extra, source, "-o", program], capture_output=True, text=True)
                if not built.returncode and not subprocess.run([program], stdin=subprocess.DEVNULL,
                                                               capture_output=True).returncode:
                    break
            self.assertEqual(built.returncode, 0, built.stderr)
            lines = "".join(f"{most} {room} x{(t + bytes(1)).hex()}\n" for most, room, t in cases)
            done = subprocess.run([program], input=lines, capture_output=True, text=True, timeout=120)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        got = done.stdout.split("\n")[:-1]
        self.assertEqual(len(got), len(cases))
        for (most, room, text), line in zip(cases, got):
            want = bytearray(b"Z" * room if room else text + bytes(1))
            plain = model(text, most)[:room - 1 if room else None] + bytes(1)
            want[:len(plain)] = plain
            self.assertEqual(bytes.fromhex(line), bytes(want), (most, room, text))
        print(f"{len(cases)} texts, {'with' if extra else 'WITHOUT'} sanitizers", file=sys.stderr)


class Lsblk(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="mount-escapes-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        device = self.root / "sys/devices/virtual/block/vda"
        device.mkdir(parents=True)
        (device / "size").write_text("2048\n")
        (self.root / "class").mkdir()
        (self.root / "class/vda").symlink_to(device)
        (self.root / "dev").mkdir()

    def ask(self, mounts, swaps=b""):
        (self.root / "mounts").write_bytes(mounts)
        (self.root / "swaps").write_bytes(b"Filename Type Size Used Priority\n" + swaps)
        done = shell("lsblk -n -r -o MOUNTPOINT", BASHLSBLK_SYS_BLOCK_DIR=str(self.root / "class"),
                     BASHLSBLK_DEV_ROOT=str(self.root / "dev"), BASHLSBLK_PROC_MOUNTS=str(self.root / "mounts"),
                     BASHLSBLK_PROC_SWAPS=str(self.root / "swaps"))
        self.assertEqual((done.returncode, done.stderr), (0, b""))
        return re.sub(rb"\\x([0-9a-f]{2})", lambda m: bytes([int(m[1], 16)]), done.stdout.rstrip(b"\n"))

    def test_mount_points(self):
        for text in (rb"a\040b", rb"a\011b", rb"a\134040b", rb"\303\244", rb"a\04", rb"a\0", b"a\\", rb"a\048b",
                     rb"a\800b", rb"a\\040b", rb"a\377b", rb"a\777b", rb"a\501b", rb"a\400b", rb"a\000b"):
            with self.subTest(text=text):
                self.assertEqual(self.ask(b"/dev/vda /" + text + b" ext4 rw 0 0\n"), b"/" + model(text, "7").split(b"\0")[0])

    def test_source_and_swap(self):
        self.assertEqual(self.ask(rb"/dev/v\144a /m ext4 rw 0 0" + b"\n"), b"/m")
        self.assertEqual(self.ask(b"", rb"/dev/v\144a partition 1 0 -2" + b"\n"), b"[SWAP]")
        self.assertEqual(self.ask(rb"/dev/v\1448 /m ext4 rw 0 0" + b"\n"), b"")

    def test_longest_name(self):
        text = rb"b\040c" * 2000
        self.assertEqual(self.ask(b"/dev/vda /" + text + b" ext4 rw 0 0\n"), (b"/" + model(text))[:4095])


@unittest.skipUnless(os.environ.get(INNER), "no private user and mount namespace")
class Mounts(unittest.TestCase):
    NAMES = (b"a b", b"a\tb", b"a\nb", b"a\\b", b"a\\040b", b"a\\400b", b"a#b")

    def mounted(self, path):
        rows = [line.split(b" ") for line in Path("/proc/self/mountinfo").read_bytes().splitlines()]
        return [row for row in rows if model(row[4]) == path]

    def ok(self, script, *args):
        done = shell(script, *args)
        self.assertEqual((done.returncode, done.stderr), (0, b""), (script, args))
        return done.stdout

    def test_names(self):
        with tempfile.TemporaryDirectory(prefix="mount-escapes-", ignore_cleanup_errors=True) as directory:
            for name in self.NAMES:
                with self.subTest(name=name):
                    path = os.fsencode(os.path.realpath(directory)) + b"/" + name
                    os.mkdir(path)
                    self.ok('mount -t tmpfs -o size=64k "so urce" "$1"', path)
                    self.assertEqual(len(self.mounted(path)), 1)
                    shown = re.sub(rb"[\t\n]", b"?", path)
                    # How df shows a control character is not the matter here: as it is, or as "?".
                    either = re.escape(shown).replace(rb"\?", rb"[?\t\n]")
                    self.assertRegex(self.ok('df --output=source,target "$1"', path), rb"\nso urce +" + either + rb"\n$")
                    self.assertRegex(self.ok("df -a --output=target"), rb"\n" + either + rb"\n")
                    self.assertIn(b"so urce on " + shown + b" type tmpfs ", self.ok("mount"))
                    self.assertIn(path, self.ok('ramdisk list "$1"', path))
                    self.ok('umount "$1"', path)
                    self.assertEqual(self.mounted(path), [])
                    table = Path(directory, "table")
                    field = re.sub(rb"[ \t\n\\#]", lambda m: b"\\%03o" % m[0][0], path)
                    table.write_bytes(rb"so\040urce " + field + b" tmpfs size=64k 0 0\n")
                    self.ok('mount -T "$1" "$2"', table, path)
                    self.assertEqual(self.mounted(path)[0][-2], rb"so\040urce")
                    self.ok('umount "$1"', path)
                    self.assertEqual(self.mounted(path), [])


if __name__ == "__main__":
    if not os.access(BINARY, os.X_OK):
        sys.exit(f"no bash-os binary at {BINARY}")
    unshare = shutil.which("unshare", path="/usr/bin:/bin")
    if not os.environ.get(INNER) and unshare \
            and not subprocess.run([unshare, "-rm", "true"], capture_output=True).returncode:
        os.execve(unshare, [unshare, "-rm", "--propagation", "private", sys.executable, os.path.abspath(__file__),
                            BINARY, *sys.argv[1:]], {**os.environ, INNER: "1"})
    unittest.main()
