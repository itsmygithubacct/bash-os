#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""/proc/PID/stat as ps, top, pidstat, prtstat, procstat, pstree, lsof and lsfd read it.

A private user and mount namespace has a small synthetic tree in the place of
/proc: processes whose names hold blanks, parentheses and new lines, lines that
are too short, and lines that are damaged. No real process is looked at.

Usage: proc-stat-viewers.py BASH"""
import itertools
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else "out/bash").resolve())
INNER = "PROC_STAT_INNER"
UNLIMITED = 18446744073709551615
# Fields 4 to 52; those that a test looks at differ from each other.
FIELDS = [1, 505, 606, 0, -1, 0x400100, 1010, 11, 1212, 13, 1400, 1500, 160, 170, 25, 5, 3, 0, 2200, 23232512, 2424, UNLIMITED,
          0x2600, 0x2700, 0x2800, 0x2900, 0x3000, 31, 32, 33, 34, 35, 36, 37, 17, 2, 0, 0, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52]
NAMES = {11: b"a b", 12: b"a) S 9 (b", 13: b"((", 14: b"))", 15: b"x\ny", 16: b") R 1 2 3 (", 17: b"a\\b"}
GOOD = dict.fromkeys((20, 22, 24, 26, 28), b"good")
# Names as Debian's lsof 4.99.4 prints them in the C locale; where a UTF-8 locale differs, its form follows.
ESCAPED = {b"plain": (b"plain",), b"a b": (b"a b",), b"x\ny": (rb"x\ny",), b"\n": (rb"\n",), b"a\\nb": (rb"a\\nb",), b"\\": (rb"\\",), b"^J": (b"^J",),
           bytes(range(1, 16)): (rb"^A^B^C^D^E^F^G\b\t\n^K\f\r^N^O",), bytes(range(16, 31)): (rb"^P^Q^R^S^T^U^V^W^X^Y^Z^[^\^]^^",), b"\x1fa\x7fb": (rb"^_a\x7fb",),
           b"\xc3\xa4": (rb"\xc3\xa4", b"\xc3\xa4"), b"\xe2\x82\xac": (rb"\xe2\x82\xac", b"\xe2\x82\xac"), b"\xff\xfe": (rb"\xff\xfe",), b"\xc3": (rb"\xc3",),
           b"\x80\x9f": (rb"\x80\x9f",)}


def fields(last=52, **changes):
    values = dict(zip(range(4, 53), FIELDS))
    values.update({int(name[1:]): value for name, value in changes.items()})
    return " ".join(str(values[i]) for i in range(4, last + 1)).encode()


class Tree:
    def __init__(self, folder):
        self.root = Path(folder)
        for name, text in {
                "stat": "cpu  100 20 80 700 50 10 20 20 25 5\ncpu0 100 20 80 700 50 10 20 20 25 5\nbtime 1700000000\n",
                "meminfo": "MemTotal: 8000000 kB\nMemFree: 999 kB\nMemAvailable: 40000 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n",
                "uptime": "5000.00 4000.00\n", "loadavg": "1.00 0.50 0.25 1/99 99\n", "sys/kernel/pid_max": "4194304\n"}.items():
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            (self.root / name).write_text(text)

    def process(self, pid, stat):
        for folder in (self.root / str(pid), self.root / str(pid) / "task" / str(pid)):
            (folder / "fd").mkdir(parents=True)
            (folder / "fdinfo").mkdir()
            (folder / "stat").write_bytes(stat)
            (folder / "statm").write_text("5672 2424 900 10 0 555 0\n")
            (folder / "status").write_text(f"Name:\tx\nUid:\t{os.getuid()}\t{os.getuid()}\t{os.getuid()}\t{os.getuid()}\nVmRSS:\t9696 kB\n")
            for name, text in (("cmdline", ""), ("maps", ""), ("mountinfo", ""), ("fdinfo/0", "pos:\t0\nflags:\t02\nmnt_id:\t1\n")):
                (folder / name).write_text(text)
            for name, target in (("cwd", "/"), ("root", "/"), ("exe", "/dev/null"), ("fd/0", "/dev/null")):
                (folder / name).symlink_to(target)


class Viewers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory(prefix="proc-stat-", ignore_cleanup_errors=True)
        cls.addClassCleanup(directory.cleanup)
        cls.tree = tree = Tree(directory.name)
        tree.process(1, b"1 (init) S " + fields(f4=0))
        for pid, name in NAMES.items():
            tree.process(pid, b"%d (%s) S %s\n" % (pid, name, fields()))
        # Whole lines around those that end too early, so that nothing of the line read before may show up.
        for pid in GOOD:
            tree.process(pid, b"%d (good) S %s\n" % (pid, fields()))
        tree.process(21, b"21 (ends)")
        tree.process(23, b"23 (ends)\n")
        tree.process(25, b"25 (ends) S")
        tree.process(27, b"")
        tree.process(30, b"30 (to24) S %s\n" % fields(24))
        tree.process(31, b"31 (to23) S %s\n" % fields(23))
        tree.process(32, b"32 (word) S %s\n" % fields(f20="x"))
        tree.process(33, b"33 (late) S %s\n" % fields(f50="x"))
        tree.process(34, b"34 open S %s\n" % fields())
        tree.process(35, b"35 )turned( S %s\n" % fields())
        tree.process(36, b"36 (kernel) I %s\n" % fields(f9=0x208040))

    def run_on_tree(self, script, tree=None, locale="C"):
        done = subprocess.run([shutil.which("unshare", path="/usr/bin:/bin"), "-m", "--propagation", "private", BINARY, "--noprofile", "--norc",
                               "-c", 'mount --bind "$1" /proc || exit 99; ' + script, "test", str((tree or self.tree).root)],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                              env={"PATH": "", "LC_ALL": locale, "HOME": "/", "TERM": "dumb"})
        self.assertNotEqual(done.returncode, 99, done.stderr)
        return done.stdout, done.stderr

    def test_ps(self):
        out, errors = self.run_on_tree("ps -e -o pid=,ppid=,pgid=,sid=,stat=,nlwp=,psr=,min_flt=,maj_flt=,vsz=,comm=")
        self.assertEqual(errors, b"")
        rows = {int(line.split()[0]): line.split(None, 10) for line in out.splitlines()}
        names = {**NAMES, 15: b"x.y", **GOOD, 30: b"to24", 36: b"kernel", 1: b"init"}
        self.assertEqual({pid: row[10] for pid, row in rows.items()}, names)
        for pid, row in rows.items():
            self.assertEqual(row[1:4] + row[5:10], [b"%d" % n for n in (pid != 1, 505, 606, 3, 0 if pid == 30 else 2, 1010, 1212, 23232512 // 1024)], pid)

    def test_top(self):
        out, errors = self.run_on_tree("top -b -n1 -w 200")
        self.assertEqual(errors, b"")
        rows = {int(pid): (re.sub(rb" +", b" ", numbers), name) for pid, numbers, name in
                re.findall(rb"(?m)^ *(\d+) \S+ +(\d+ +\d+ +\d+ +\d+ +\d+ [SI]) .* (?:0:29\.00) (.*?) *$", out)}
        names = {**NAMES, 1: b"init", 15: b"x?y", **GOOD, 30: b"to24", 33: b"late", 36: b"kernel"}
        self.assertEqual(rows, {pid: (b"25 5 22688 9696 3600 " + (b"I" if pid == 36 else b"S"), name) for pid, name in names.items()})

    def test_top_fields(self):
        # Every field has an order of the processes of its own; the last column adds the fields 14 to 17.
        columns = {"PGRP": 5, "SID": 6, "TTY": 7, "TPGID": 8, "nMin": 10, "nMaj": 12, "nTH": 20, "P": 39, "%CUU": 14, "%CUC": 16}
        orders = dict(zip(columns, list(itertools.permutations(range(1, 6)))[7::11]))
        with tempfile.TemporaryDirectory(prefix="proc-stat-", ignore_cleanup_errors=True) as directory:
            tree = Tree(directory)
            for i in range(5):
                tree.process(11 + i, b"%d (a) b) S %s\n" % (11 + i, fields(**{f"f{n}": (10000 if n == 16 else 100) * orders[c][i] for c, n in columns.items()})))
            out, errors = self.run_on_tree("".join(f"top -b -n1 -w 200 -o {column}; " for column in columns), tree)
        self.assertEqual(errors, b"")
        for (column, order), report in zip(orders.items(), out.split(b"top - ")[1:], strict=True):
            self.assertEqual([int(pid) for pid in re.findall(rb"(?m)^ *(\d+) .* a\) b *$", report)],
                             [pid for _, pid in sorted(zip(order, range(11, 16)), reverse=True)], column)

    def test_top_times(self):
        # Damaged times: a sum beyond the type stays at its limit, so that the task counts as the busiest or the idlest one.
        most, least = 2 ** 63 - 1, -2 ** 63
        with tempfile.TemporaryDirectory(prefix="proc-stat-", ignore_cleanup_errors=True) as directory:
            tree = Tree(directory)
            for pid, damage in ((11, {}), (12, dict(f14=most, f15=most)), (13, dict(f14=least, f15=least)), (14, dict(f16=most, f17=1)),
                                (15, dict(f22=2 ** 63)), (16, dict(f14=1600))):
                tree.process(pid, b"%d (task) S %s\n" % (pid, fields(**damage)))
            (tree.root / "stat").write_text(f"cpu {' '.join([str(most)] * 8)}\ncpu0 1 1 1 1\n")
            # Tasks in one group are equal, and stay in the order in which the directory lists them.
            for options, order in (("-o TIME+", [[12], [16], [11, 14, 15], [13]]), ("-S -o TIME+", [[12, 14], [16], [11, 15], [13]]),
                                   ("-o %CUC", [[12, 14], [16], [11], [15], [13]]), ("-o ELAPSED", [[11, 12, 13, 14, 16], [15]])):
                out, errors = self.run_on_tree(f"top -b -n1 -w 200 {options}", tree)
                found = iter([int(pid) for pid in re.findall(rb"(?m)^ *(\d+) .* task *$", out)])
                self.assertEqual((errors, [sorted(itertools.islice(found, len(group))) for group in order], list(found)), (b"", order, []), options)
                self.assertRegex(out, rb"(?m)^ *11 .* 0:%s task *$" % (b"32.30" if "-S" in options else b"29.00"))

                if sys.maxsize > 2**32:
                    hours = str(most // os.sysconf("SC_CLK_TCK") // 3600).encode()
                    self.assertRegex(out, rb"(?m)^ *12 .* " + hours[:8] + rb"\+ task *$")
                    self.assertRegex(out, rb"(?m)^ *13 .* 0:00\.00 task *$")

    @unittest.skipUnless(sys.maxsize > 2**32, "RSS in stat is a long")
    def test_top_large_page_counts(self):
        most = 2**63 - 1
        with tempfile.TemporaryDirectory(prefix="proc-stat-", ignore_cleanup_errors=True) as directory:
            tree = Tree(directory)
            for pid, pages in ((11, most), (12, 4000)):
                tree.process(pid, b"%d (task) S %s\n" % (pid, fields(f24=pages)))
                (tree.root / str(pid) / "statm").write_text(f"1 {pages} {pages} {pages} 0 {pages} 0\n")
            out, errors = self.run_on_tree("top --once", tree)
            self.assertEqual(errors, b"")
            self.assertRegex(out, rb"(?m)^ *11 .* %d S \[task\] *$" % most)
            for column in ("RES", "SHR", "CODE", "DATA"):
                out, errors = self.run_on_tree(f"top -b -n1 -w 200 -o {column}", tree)
                self.assertEqual(errors, b"")
                self.assertEqual(re.findall(rb"(?m)^ *(\d+) .* task *$", out), [b"11", b"12"], column)

    def test_procstat(self):
        for pid, name in NAMES.items():
            line = b"%d (%s) S %s\n" % (pid, name, fields())
            self.assertEqual(self.run_on_tree(f"procstat prtstat -r {pid}"), (line, b""))
            out, errors = self.run_on_tree(f"procstat prtstat {pid}")
            self.assertEqual((out[:out.index(b"\nUser ")], errors), (b"Process: %d (%s)\nState: S\nParent: 1\nThreads: 3" % (pid, name), b""))
        listed, errors = self.run_on_tree("procstat pidstat")
        self.assertEqual(errors, b"")
        for pid, name in {**NAMES, **GOOD, 30: b"to24", 33: b"late", 36: b"kernel"}.items():
            self.assertRegex(listed, rb"(?m)^%d [\d.]+ [\d.]+ [\d.]+ 9696 %s$" % (pid, re.escape(name)))
        for pid in (21, 23, 25, 31, 32, 34, 35):
            self.assertNotRegex(listed, rb"(?m)^%d " % pid)
            self.assertRegex(self.run_on_tree(f"procstat pidstat -p {pid}")[1], rb"%d: malformed process stat\n$" % pid)

    def test_pidstat(self):
        out, errors = self.run_on_tree("pidstat -v -p ALL; pidstat -r -p 12; pidstat -R -p 36")
        self.assertEqual(errors, b"")
        for pid, (threads, name) in {**{pid: (3, name) for pid, name in {**NAMES, **GOOD, 30: b"to24", 31: b"to23", 33: b"late"}.items()},
                                     21: (0, b"ends"), 23: (0, b"ends"), 25: (0, b"ends"), 32: (0, b"word")}.items():
            self.assertRegex(out, rb"(?m)^\S+ +\d+ +%d +%d +1  %s$" % (pid, threads, re.escape(name)))
        self.assertNotRegex(out, rb"(?m)^\S+ +\d+ +(?:27|34|35) ")
        self.assertRegex(out, rb"(?m) 12 +\S+ +\S+ +22688 +9696 +\S+  a\) S 9 \(b$")
        self.assertRegex(out, rb"(?m) 36 +0 +NORMAL  kernel$")

    def test_prtstat(self):
        for pid, name in NAMES.items():
            out, errors = self.run_on_tree(f"prtstat -r {pid}")
            self.assertEqual(errors, b"")
            self.assertIn(b"comm: " + name + b"\n", out)
            values = dict(re.findall(rb"(\w+): (\S+)", out[out.index(name) + len(name):]))
            for field, value in (("ppid", 1), ("tpgid", -1), ("flags", "400100"), ("nice", 5), ("starttime", 2200), ("rsslim", UNLIMITED), ("cguest_time", 44)):
                self.assertEqual(values.get(field.encode()), str(value).encode(), (pid, field))
        for pid in (21, 23, 25, 27, 30, 32, 34, 35):
            self.assertEqual(self.run_on_tree(f"prtstat {pid}"), (b"", b"Unable to scan stat file"), pid)
        self.assertEqual(self.run_on_tree("prtstat -r 33")[1], b"")

    def test_pstree(self):
        out, errors = self.run_on_tree("pstree -A -p -g 1")
        self.assertEqual(errors, b"")
        self.assertEqual(sorted(re.findall(rb"(?m)^(?:init\(1,505\)| +)(?:-\+-|\|-|`-)(.*)$", out)), sorted(
            b"%s(%d,505)" % row for row in ((b"a b", 11), (b"a) S 9 (b", 12), (b"((", 13), (b"))", 14), (b"x\\012y", 15), (b") R 1 2 3 (", 16), (b"a\\\\b", 17),
                                            *((b"good", pid) for pid in GOOD), (b"to24", 30), (b"to23", 31), (b"word", 32), (b"late", 33), (b"kernel", 36))))

    def test_lsof(self):
        self.assertRegex(self.run_on_tree("lsof -w -R -g -p 15")[0], rb"(?m)^x\^Jy +15 +1 +505 ")
        out, errors = self.run_on_tree("lsof -w -F pgRc")
        found = {int(m[0]): m[1:] for m in re.findall(rb"(?m)^p(\d+)\ng(\d+)\nR(\d+)\nc(.*)$", out)}
        names = {**NAMES, **GOOD, 30: b"to24", 31: b"to23", 32: b"word", 33: b"late", 36: b"kernel"}
        del found[1]
        self.assertEqual(found, {pid: (b"505", b"1", ESCAPED.get(name, (name.replace(b"\\", rb"\\"),))[0]) for pid, name in names.items()})

    def test_lsof_names(self):
        # One record a line, or a NUL after each field: the bytes of a name never end one.
        with tempfile.TemporaryDirectory(prefix="proc-stat-", ignore_cleanup_errors=True) as directory:
            tree = Tree(directory)
            for pid, name in enumerate(ESCAPED, 11):
                tree.process(pid, b"%d (%s) S %s\n" % (pid, name, fields()))
                target = os.fsencode(tree.root) + b"/f_" + name
                open(target, "wb").close()
                link = tree.root / str(pid) / "fd/0"
                link.unlink()
                os.symlink(target, link)
            for index, locale in enumerate(("C", "C.UTF-8")):
                for letters, end, last in (("pcfn", b"\n", b""), ("pcfn0", b"\0", b"\n")):
                    out, errors = self.run_on_tree(f"lsof -w -d 0 -F {letters}", tree, locale)
                    wanted = b"".join(b"p%d" % pid + end + b"c" + forms[min(index, len(forms) - 1)] + end + last + b"f0" + end +
                                      b"n" + os.fsencode(tree.root) + b"/f_" + forms[min(index, len(forms) - 1)] + end + last
                                      for pid, forms in enumerate(ESCAPED.values(), 11))
                    self.assertEqual((out, errors), (wanted, b""), (locale, letters))

    def test_lsfd(self):
        out, errors = self.run_on_tree("lsfd -n -r -o PID,KTHREAD,COMMAND -Q 'FD == 0'")
        self.assertEqual(errors, b"")
        rows = {int(pid): (int(kernel), re.sub(rb"\\x([0-9a-f]{2})", lambda m: bytes([int(m[1], 16)]), name.rstrip())) for pid, kernel, name in
                ((line + b" ").split(b" ", 2) for line in out.splitlines())}
        names = {**NAMES, 1: b"init", **GOOD, **dict.fromkeys((21, 23, 25), b"ends"),
                 27: b"", 30: b"to24", 31: b"to23", 32: b"word", 33: b"late", 34: b"", 35: b"", 36: b"kernel"}
        self.assertEqual(rows, {pid: (pid == 36, name) for pid, name in names.items()})


if __name__ == "__main__":
    if not os.access(BINARY, os.X_OK):
        sys.exit(f"no bash-os binary at {BINARY}")
    if not os.environ.get(INNER):
        unshare = shutil.which("unshare", path="/usr/bin:/bin")
        if not unshare or subprocess.run([unshare, "-rm", "true"], capture_output=True).returncode:
            print("SKIP proc-stat-viewers: no private user and mount namespace")
            sys.exit(0)
        os.execve(unshare, [unshare, "-rm", "--propagation", "private", sys.executable, os.path.abspath(__file__),
                            BINARY, *sys.argv[1:]], {**os.environ, INNER: "1"})
    unittest.main()
