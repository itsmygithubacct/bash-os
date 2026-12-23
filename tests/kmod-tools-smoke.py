#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""lsmod, kmod, modinfo and depmod.

Every scenario runs twice, with Debian's programs and with bash-os, on made-up
modules that this script writes itself: 32 and 64 bits, both byte orders,
packed, damaged. No module is loaded. Each run has a private mount namespace,
where lsmod gets lists of modules of its own.

usage: kmod-tools-smoke.py [BASH_OS_BINARY]   (needs unprivileged user namespaces)
"""
import difflib
import lzma
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SEARCH = "/usr/sbin:/usr/bin:/sbin:/bin"
RELEASE = "1.2.3-t"


def module(info=(), gives=(), needs=(), weak=(), versions=(), bits=64, order="<", crc=True):
    """The bytes of an ELF file with the sections that these commands read."""
    wide = bits == 64
    sections = [("", 0, b"", 0, 0)]
    sections.append((".modinfo", 1, b"".join(x.encode() + b"\0" for x in info), 0, 0))
    if gives:
        sections.append(("__ksymtab_strings", 1, b"".join(x.encode() + b"\0" for x in gives), 0, 0))
        if crc:
            sections.append(("__kcrctab", 1, b"".join(struct.pack(order + "I", 0x1000 + i) for i in range(len(gives))), 0, 0))
    if versions:
        room = 56 if wide else 60
        sections.append(("__versions", 1, b"".join(struct.pack(order + ("Q" if wide else "I"), c) + n.encode().ljust(room, b"\0") for c, n in versions), 0, 0))
    text, rows = b"\0", b"\0" * (24 if wide else 16)
    symbols = [("__crc_" + n, 0x10, 3, 4 * i) for i, n in enumerate(gives) if crc]
    symbols += [(n, 0x10, 1, 0) for n in gives] + [(n, 0x10, 0, 0) for n in needs] + [(n, 0x20, 0, 0) for n in weak]
    for name, kind, where, value in symbols:
        rows += struct.pack(order + "IBBHQQ", len(text), kind, 0, where, value, 0) if wide else struct.pack(order + "IIIBBH", len(text), value, 0, kind, 0, where)
        text += name.encode() + b"\0"
    sections.append((".symtab", 2, rows, len(sections) + 1, 24 if wide else 16))
    sections.append((".strtab", 3, text, 0, 0))
    names = b"\0" + b"".join(s[0].encode() + b"\0" for s in sections[1:]) + b".shstrtab\0"
    sections.append((".shstrtab", 3, names, 0, 0))
    start = 64 if wide else 52
    body, heads = b"", b""
    for name, kind, data, link, entry in sections:
        at = start + len(body) if kind else 0
        head = (names.index(b"\0" + name.encode() + b"\0") + 1 if name else 0, kind, 0, 0, at, len(data), link, 0, 1, entry)
        heads += struct.pack(order + ("IIQQQQIIQQ" if wide else "IIIIIIIIII"), *head)
        body += data + b"\0" * (-len(data) % 8)
    ident = b"\x7fELF" + bytes([2 if wide else 1, 1 if order == "<" else 2, 1]) + b"\0" * 9
    ident += struct.pack(order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"), 1, 62, 1, 0, 0, start + len(body), 0, start, 0, 0, 64 if wide else 40, len(sections), len(sections) - 1)
    return ident + body + heads


def make_tree(folder):
    """w/lib/modules/RELEASE with invented modules, bad/ with damaged ones."""
    top = folder / "w/lib/modules" / RELEASE
    files = {
        "kernel/a/one.ko": module(["license=GPL", "description=The first", "alias=pci:v00001d*", "alias=char-major-10-200", "alias=devname:net/one", "parm=debug:Say more", "parmtype=debug:int", "depends="], ["one_a", "one_b"], ["printk"]),
        "kernel/a/two-b.ko.xz": lzma.compress(module(["license=GPL", "alias=usb-x[0-9a-f]y", "softdep=pre: one", "weakdep=three"], ["two_a"], ["one_a", "gone"], ["maybe"], [(0x1000, "one_a"), (5, "gone")])),
        "kernel/b/three.ko": module(["license=MIT", "alias=pci:v00001d*", "firmware=x.bin"], [], ["two_a", "one_b"], [], [(0x1000, "two_a"), (9, "one_b")]),
        "kernel/b/big32.ko": module(["license=GPL", "alias=big"], ["b32"], ["one_a"], bits=32, order=">"),
        "kernel/b/big64.ko": module(["license=GPL"], ["b64"], ["b32"], order=">", crc=False),
        "kernel/b/little32.ko": module(["license=GPL", "alias=of:N*T*Cx,y"], [], ["b64"], [], [(1, "b64")], bits=32),
        "updates/one.ko": module(["license=GPL", "description=The newer one"], ["one_a", "one_b"]),
        "extra/bad.ko": b"no module",
    }
    for name, data in files.items():
        path = top / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    (top / "modules.order").write_text("kernel/b/three.ko\nkernel/a/two-b.ko\n")
    (top / "modules.builtin").write_text("kernel/in/built-one.ko\nkernel/in/two_in.ko\n")
    (top / "modules.builtin.modinfo").write_bytes(b"built_one.license=GPL\0built_one.alias=built-*\0two_in.author=Nobody\0two_in.file=in/two\0")
    circle = folder / "c/lib/modules" / RELEASE
    circle.mkdir(parents=True)
    for name, other in ("p", "q"), ("q", "r"), ("r", "p"):
        (circle / f"{name}.ko").write_bytes(module([], ["s" + name], ["s" + other]))
    chance = random.Random(7)
    good = [data for name, data in files.items() if name.endswith(".ko") and data[:4] == b"\x7fELF"]
    (folder / "bad").mkdir()
    for number in range(60):
        data = bytearray(chance.choice(good))
        if number % 3 == 0:
            del data[chance.randrange(len(data)):]
        else:
            data[chance.randrange(16 if number % 3 == 1 else len(data) // 2, len(data))] = chance.choice((0, 1, 0x7F, 0xFF))
        (folder / f"bad/f{number}.ko").write_bytes(data)
    (folder / "sm").write_text("1 T __ksymtab_printk\n2 T gone\n1 T\n")
    (folder / "sv").write_text("0x0\tprintk\tvmlinux\tEXPORT_SYMBOL\n0x5\tgone\tvmlinux\tEXPORT_SYMBOL\n")
    (folder / "conf").write_text("search kernel updates\nexclude extra\nbogus x\n")


INNER = r"""
stop () { echo "kmod-tools-smoke: $1"; exit 98; }
mount --make-rprivate / && mount -t tmpfs t /mnt || stop "no private mounts"
cp -r "$1" /mnt/w; cp "$2" /mnt/bash; cd /mnt/w; export LC_ALL=C TZ=UTC PATH=/usr/sbin:/usr/bin:/sbin:/bin
side=$3; run () { if [ $side = ref ]; then timeout -s KILL 60 "$@"; else timeout -s KILL 60 /mnt/bash --norc --noprofile -c '[ "$(type -t "$0")" = builtin ] || exit 99; BASHOS_SHIM_COMMAND=$0=$0; "$0" "$@"' "$@"; fi; }
t () { echo "## $*"; run "$@" > /mnt/o 2> /mnt/e < /dev/null; echo "status $?"; cat /mnt/o; sed 's/^/2: /' /mnt/e; } 2> /dev/null
V=1.2.3-t; L=lib/modules/$V
"""

SCENARIOS = {
    "lsmod": r"""
m () { printf "$1" > /mnt/m; mount --bind /mnt/m /proc/modules || stop "no mounts"; t lsmod; umount /proc/modules; }
m ''; m 'a 100 0 - Live 0x0\nb 2000000 2 c,d, Live 0x0 (OE)\n'; m 'a 100 1 [permanent], Live 0x0\n'; m 'a_long_name_of_a_module 1234567890 0 - Live 0x0\n'; m 'a\n'; m 'a 100\n'; m 'a x y -\n'; m 'a 100 0 - Live 0x0'; m '\n'
t lsmod x; t lsmod -x; t lsmod --bogus; t lsmod -V; t lsmod --version""",
    "kmod": r"""
for a in '' bogus -x --bogus -V lis 'list x' 'list -x' 'static-nodes -x' 'static-nodes -f' 'static-nodes -f x'; do t kmod $a; done
R=/usr/lib/modules/$(uname -r); mount -t tmpfs t /usr/lib/modules && mkdir -p $R || stop "no mounts"
n () { printf "$1" > $R/modules.devname; echo "%% $1"; for f in human tmpfiles devname; do t kmod static-nodes -f $f; done; }
n ''; n '# c\none one-node c9:1\n'; n 'three_x sub/three b7:3\nfour a/b/c c1:2\nfive a/b/d c1:3\n'; n 'x\n'; n 'x y q1:2\n'; n 'x y c1\n'; n 'x y c1:2'
t kmod static-nodes -f tmpfiles -o new/sub/f; cat new/sub/f; rm $R/modules.devname; t kmod static-nodes""",
    "modinfo": r"""
/usr/sbin/depmod -b w $V 2> /dev/null; O=w/$L/kernel/a/one.ko
for f in $(cd w/$L; find . -name '*.ko*' | sort) nosuch.ko; do t modinfo w/$L/$f; done
for o in -a -d -l -p -n -0 '-F alias' '-F parm' '-F nosuch' '-F name' '--field=license' --description --auth -x --bogus -F -V; do t modinfo $o $O; done; t modinfo
for n in one two_b two-b three built-one two_in built-zz pci:v00001d5 usb-x3y usb-xzy symbol:one_a big nosuch 'one nosuch two_in'; do t modinfo -b w -k $V $n; t modinfo -b w -k $V -n $n; done
for f in bad/*; do t modinfo $f; done""",
    "depmod": r"""
show () { (cd $1/$L; for f in modules.*; do echo "== $f $(stat -c %a $f)"; case $f in *.bin) od -An -tx1 $f;; *) tr '\0' '\n' < $f;; esac; done); }
t depmod -b w $V; show w; t depmod -b w -n $V; t depmod -b w -v -o out $V; show out; t depmod -b w -A $V; touch -d '+1 day' w/$L/kernel/a/one.ko; t depmod -b w -A -v $V
for a in -e '-e -F sm' '-e -E sv' '-F nosuch' '-C conf' '-C nosuch' '-P _' '-P xx' -w; do t depmod -n -b w $a $V; done
for a in x 9.9.9 '-b nosuch 1.2.3' --bogus -x '-V' '1.2.3-t a.ko' '1.2.3-t /nosuch.ko' "-n 1.2.3-t $PWD/w/$L/kernel/a/one.ko"; do t depmod -b w $a; done
t depmod -b c $V; ls c/$L
for f in bad/*; do t depmod -n -e -E sv -b w $V $PWD/$f; done""",
}


def run(folder, side, name):
    result = subprocess.run(
        ["timeout", "-k", "2", "240", "unshare", "--map-root-user", "-mnpiu", "--fork", "--mount-proc", "--kill-child",
         "/bin/bash", "-c", INNER + SCENARIOS[name], "inner", str(folder / "tree"), str(folder / "bash"), side],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={"PATH": SEARCH, "LC_ALL": "C", "TZ": "UTC"})
    text = result.stdout.decode("latin-1")
    # Debian's program says more about bad lines of its own old modules.softdep.
    text = re.sub(r"(?m)^2: libkmod: ERROR: kmod_config_parse: .*\n", "", text)
    # The help is in other words here.
    return re.sub(r"(?m)^(?:kmod - .*\n)?Usage:.*\n(?:(?!## |2: ).*\n)*", "HELP\n", text)


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()
    for name in SCENARIOS:
        # Without this a command that the shell lacks would be Debian's on both sides.
        kind = subprocess.run([binary, "--norc", "--noprofile", "-c", 'type -t "$0"', name], capture_output=True, text=True).stdout
        if kind.strip() != "builtin":
            print(f"FAIL {name} is no builtin of {binary}")
            return 1
    missing = [name for name in SCENARIOS if not shutil.which(name, path=SEARCH)]
    if missing:
        print("SKIP: not installed here:", *missing)
        return 0
    failed = 0
    with tempfile.TemporaryDirectory(prefix="kmod-tools-", dir="/var/tmp") as scratch:
        folder = Path(scratch)
        shutil.copy(binary, folder / "bash")
        make_tree(folder / "tree")
        jobs = [(side, name) for name in SCENARIOS for side in ("ref", "new")]
        with ThreadPoolExecutor(4) as pool:
            results = dict(zip(jobs, pool.map(lambda job: run(folder, *job), jobs)))
        for name in SCENARIOS:
            want, have = results["ref", name], results["new", name]
            if "kmod-tools-smoke:" in want or ("status" not in want and "unshare:" in want):
                print(f"SKIP {name}: {want.strip().splitlines()[-1]}")
                continue
            # A run in which Debian's program itself crashed says nothing about ours.
            split = [re.split(r"(?m)^(?=## )", text) for text in (want, have)]
            pairs = [(a, b) for a, b in zip(*split) if not re.search(r"^status 13[49]$", a, re.M)]
            good = len(split[0]) == len(split[1]) and all(a == b for a, b in pairs) and want.count("status 0") > 2
            failed += not good
            print("ok" if good else "FAIL", name, f"({len(pairs)} commands)")
            if not good:
                print("\n".join(difflib.unified_diff(want.split("\n"), have.split("\n"), "Debian", "bash-os", "", "", 2)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
