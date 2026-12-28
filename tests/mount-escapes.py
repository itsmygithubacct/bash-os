#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""\\NNN in the tables of mounts and swap areas.

1. loadables/common/octal-escape.h against a model in Python: every short text
   of the characters that matter, all numbers, and longer ones at random. The
   blocks have the exact size, and ASan and UBSan watch where the compiler has them.
2. lsblk with tables of its own: what the kernel never writes, and its limit.
3. In a private user and mount namespace the kernel writes the escapes itself.
   Test mount, df, ramdisk, mountpoint and umount on names with a blank, tab,
   new line and backslash. Use synthetic tables for swapon.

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
                    self.assertRegex(self.ok('df --output=source,target "$1"', path), rb"\nso urce +" + re.escape(shown) + rb"\n$")
                    self.assertIn(b"\n" + shown + b"\n", self.ok("df -a --output=target"))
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

    def test_df_cells(self):
        # A non-final text column must pad using screen cells. Raw bytes
        # outside the locale stay intact and suppress padding on that cell.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.fsencode(tmp)
            for source, shown, width in (
                    (b'a\tb\n\r', b'a?b??', 5), (b'\x1b[1m\x7f', b'?[1m?', 5),
                    (b'\xc3\xa4', b'\xc3\xa4', 1), (b'a\xcc\x88', b'a\xcc\x88', 1),
                    (b'\xe4\xb8\xad', b'\xe4\xb8\xad', 2), (b'bad\xff', b'bad\xff', None)):
                with self.subTest(source=source):
                    self.ok('mount -t tmpfs -o size=64k "$1" "$2"', source, path)
                    try:
                        for loc in ('C', 'C.UTF-8'):
                            pad = 1 if width is None or (loc == 'C' and not source.isascii()) else 15 - width
                            p = shell('df --output=source,fstype "$1"', path, LC_ALL=loc)
                            self.assertEqual((p.returncode, p.stderr), (0, b''))
                            self.assertEqual(p.stdout, b'Filesystem     Type\n' + shown + b' ' * pad + b'tmpfs\n')
                    finally:
                        self.ok('umount "$1"', path)

    def test_df_long_bind_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.fsencode(os.path.realpath(tmp))
            source = root + b'/original'
            path = root + (b'/' + b'a' * 200) * 3 + b'/tab\treturn\r'
            os.mkdir(source)
            os.makedirs(path)
            self.ok('mount --bind "$1" "$2"', source, path)
            try:
                target = path.replace(b'\t', b'?').replace(b'\r', b'?')
                self.assertEqual(self.ok('df --output=target "$1" "$1/."', path),
                                 b'Mounted on\n' + target + b'\n' + target + b'\n')
            finally:
                self.ok('umount "$1"', path)


@unittest.skipUnless(os.environ.get(INNER), "no private user and mount namespace")
class Tools(unittest.TestCase):
    @staticmethod
    def run_tool(script, *args):
        p = shell(script, *args)
        return p.returncode, p.stdout, p.stderr

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="mount-escapes-", ignore_cleanup_errors=True)
        self.addCleanup(directory.cleanup)
        self.root = os.fsencode(os.path.realpath(directory.name))

    def write(self, name, text):
        path = os.path.join(self.root, name)
        Path(os.fsdecode(path)).write_bytes(text)
        return path

    def test_mountpoint(self):
        source = self.root + b"/source"
        os.mkdir(source)
        for name in (b"a b", b"a\tb", b"a\nb", b"a\\b", b"a\\040b", b"a\\400b", b"a#b", b"\xc3\xa4 \xc3\xb6"):
            with self.subTest(name=name):
                path = self.root + b"/" + name
                os.makedirs(path, exist_ok=True)
                self.assertEqual(self.run_tool('mountpoint "$1"', path), (32, path + b" is not a mountpoint\n", b""))
                self.assertEqual(self.run_tool('mount --bind "$1" "$2"', source, path), (0, b"", b""))
                self.assertEqual(self.run_tool('mountpoint "$1"', path), (0, path + b" is a mountpoint\n", b""))
                if name == b"a\\040b":          # not the one that its name looks like
                    other = self.root + b"/a b"
                    self.assertEqual(self.run_tool('mountpoint "$1"', other), (32, other + b" is not a mountpoint\n", b""))
                self.assertEqual(self.run_tool('umount "$1"', path), (0, b"", b""))

    def test_active_areas(self):
        rows = ((rb"/none/a\040b", b"/none/a b"), (rb"/none/c\134d\011e", b"/none/c\\d\te"), (rb"/none/\303\244", b"/none/\xc3\xa4"),
                (rb"/none/x\04", rb"/none/x\04"), (rb"/none/y\800", rb"/none/y\800"), (rb"/none/z\040(deleted)", b"/none/z"))
        table = self.write(b"swaps", b"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
                           + b"".join(b"%-40sfile\t\t1024\t\t0\t\t-2\n" % field for field, _ in rows))
        self.assertEqual(self.run_tool('mount --bind "$1" /proc/swaps', table), (0, b"", b""))
        try:
            status, out, errors = self.run_tool("swapon --show=NAME --raw --noheadings")
        finally:
            self.assertEqual(self.run_tool("umount /proc/swaps"), (0, b"", b""))
        self.assertEqual((status, errors), (0, b""))
        names = [re.sub(rb"\\x([0-9a-f]{2})", lambda m: bytes([int(m[1], 16)]), line) for line in out.splitlines()]
        self.assertEqual(names, [name for _, name in rows])

    def test_fstab(self):
        # Only refer to nonexistent files under this private test directory.
        table = self.write(b"fstab", b"".join(self.root + b"%s none %s %s 0 0\n" % row for row in (
            (rb"/none/s\040p", b"swap", b"sw"), (rb"/none/t\011b\134", b"swap", b"pri=3"), (rb"/none/cut\04", rb"s\167ap", b"sw"),
            (b"/none/left-out", b"swap", rb"no\141uto"), (b"/none/other", rb"s\040ap", b"sw"))))
        status, out, errors = self.run_tool('swapon -a -T "$1"', table)
        self.assertEqual((status, out), (255, b""))
        self.assertEqual(re.findall(rb"cannot open (.*): No such file or directory\n", errors),
                         [self.root + s for s in (b"/none/s p", b"/none/t\tb\\", rb"/none/cut\04")])


if __name__ == "__main__":
    if not os.access(BINARY, os.X_OK):
        sys.exit(f"no bash-os binary at {BINARY}")
    unshare = shutil.which("unshare", path="/usr/bin:/bin")
    if not os.environ.get(INNER) and unshare \
            and not subprocess.run([unshare, "-rm", "true"], capture_output=True).returncode:
        os.execve(unshare, [unshare, "-rm", "--propagation", "private", sys.executable, os.path.abspath(__file__),
                            BINARY, *sys.argv[1:]], {**os.environ, INNER: "1"})
    unittest.main()
