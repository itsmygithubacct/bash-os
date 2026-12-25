#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""lsmod, kmod, modinfo, depmod, modprobe, insmod and rmmod.

Every scenario runs twice, with Debian's programs and with bash-os, on made-up
modules that this script writes itself: 32 and 64 bits, both byte orders,
packed, damaged. No module is loaded: kmod-calls.c answers in place of the
kernel, where the binary is not static. Each run has a private mount namespace,
where lsmod gets lists of modules of its own.

usage: kmod-tools-smoke.py [BASH_OS_BINARY]   (needs unprivileged user namespaces)
"""
import difflib
import lzma
import os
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
    load = folder / "m/lib/modules" / RELEASE / "kernel/a"
    load.mkdir(parents=True)
    wants = lambda *names: [(0x1000, name) for name in names]
    for name, data in {
        "aa": module(["alias=pci:v1*", "parm=p:int"], ["fa"], versions=[(1, "m")]),
        "bb": module(["alias=fs-bb"], ["fb"], ["fa"], versions=wants("fa")),
        "cc": module(["softdep=pre: dd post: ee"], [], ["fa", "fb"], versions=wants("fa", "fb")),
        "dd": module([], ["fd"]), "ee": module(["alias=fs-bb"], ["fe"]), "f_f": module([], ["ff"], ["fd"]),
        "gg": module(["weakdep=dd"], [], ["ff", "fb"]), "hold": module([], [], ["fa"]),
    }.items():
        (load / f"{name}.ko").write_bytes(data)
    (load.parent.parent / "modules.order").write_text("")
    (load.parent.parent / "modules.builtin").write_text("kernel/a/hh.ko\n")
    (load.parent.parent / "modules.builtin.modinfo").write_bytes(b"hh.alias=fs-hh\0")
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
cp -r "$1" /mnt/w; cp "$2" /mnt/bash; ! [ -e "${2%/*}/calls.so" ] || cp "${2%/*}/calls.so" /mnt; cd /mnt/w; export LC_ALL=C TZ=UTC PATH=/usr/sbin:/usr/bin:/sbin:/bin
side=$3; run () { if [ $side = ref ]; then timeout -s KILL 60 "$@"; else timeout -s KILL 60 /mnt/bash --norc --noprofile -c '[ "$(type -t "$0")" = builtin ] || exit 99; BASHOS_SHIM_COMMAND=$0=$0; "$0" "$@"' "$@"; fi; }
t () { echo "## $*"; run "$@" > /mnt/o 2> /mnt/e < /dev/null; echo "status $?"; cat /mnt/o; sed 's/^/2: /' /mnt/e; } 2> /dev/null
V=1.2.3-t; L=lib/modules/$V
"""

# For modprobe, insmod and rmmod: p runs modprobe on the modules in m, c writes
# modprobe.d, all and load say what the kernel has. What a command of
# modprobe.d says goes to standard error, as Debian's program buffers its own.
LOAD = r"""
D=$PWD/m/$L/kernel/a; /usr/sbin/depmod -b m $V; mkdir c e; mount -t tmpfs t /sys/module || stop "no mounts"
live () { [ -e /mnt/calls.so ]; }
if live && [ $side = new ]; then run () { LD_PRELOAD=/mnt/calls.so timeout -s KILL 60 /mnt/bash --norc --noprofile -c '[ "$(type -t "$0")" = builtin ] || exit 99; "$0" "$@"' "$@"; }
elif live; then run () { LD_PRELOAD=/mnt/calls.so timeout -s KILL 60 "$@"; }; fi
p () { t modprobe -S $V -d $PWD/m -C $PWD/c "$@"; }
c () { rm -rf c/*; [ $# = 0 ] || printf '%s\n' "$@" > c/a.conf; }
un () { rm -rf /sys/module/*; }
load () { local m=$1 h; mkdir -p /sys/module/$m/holders; echo $3 > /sys/module/$m/initstate; echo $2 > /sys/module/$m/refcnt; shift 3; for h; do mkdir /sys/module/$m/holders/$h; done; }
all () { un; load aa 2 live bb cc; load bb 1 live cc; load cc 0 live; load dd 0 live; load ee 0 live; }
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
    "modprobe": LOAD + r"""
for m in aa bb cc gg hh fs-hh fs-bb pci:v1x symbol:fa f-f AA aa.ko 'fs-*' nosuch '' 'a]b' ./nosuch $D/cc.ko; do p -D "$m"; p -R "$m"; p -b -D "$m"; p -r -n -v "$m"; done
p -n -v dd x= 'y=a b' "z='a b'" 'a b' '=q r' ''; p -n -v -a aa nosuch dd; p -c; p -n; p --bogus; p -r --wait=x aa; p -V; p -q -r nosuch; p -q --first-time -n aa nosuch
c '# c' 'options aa p=1' 'options  cc   z=3  y=4 ' 'options cc	w=5' 'alias al* bb' 'alias two dd' 'alias chain two' 'alias foo aa' 'alias foo dd' 'options two t=2' 'alias x-y[a-b]* f-f' 'blacklist bb' 'install ee true  $CMDLINE_OPTS ; true' 'remove ee true' 'softdep dd pre: f_f' 'softdep aa post: hold' 'bogus line' 'options' ' # x' 'include /x' 'alias a[b c' 'softdep q x pre: a b post: c' 'weakdep q a b' 'install	zz	a	b' 'options aa a\b\\ \' ' q=2'
p -c; for m in aa bb cc gg alfa two chain foo x-ya ee q zz fs-bb; do p -D $m; p -R $m; p -b -D $m; p -i -D $m; p -n -v $m x=1; p -r -n -v $m; done
c 'softdep aa pre: bb' 'softdep dd pre: dd ee ee f_f post: nosuch'; p -D aa; p -D dd; c 'alias aa bb' 'softdep cc pre: aa bb post: dd' 'softdep cc pre: ee'; p -D cc
c; echo 'options aa 1' > c/z.conf; echo 'options aa 2' > c/b.conf; echo 'options aa 3' > c/B.conf; echo 'options aa 4' > c/10.conf; echo 'options aa 5' > c/x.con; ln -s z.conf c/y.conf; mkdir c/d.conf; echo 'options aa 6' > e/b.conf; echo 'options aa 7' > e/c.conf; p -D aa; p -C e -D aa; p -C e/c.conf -D aa; p -C /nosuch -D aa
c 'options aa c=1'; printf '%s\n' 'root=/x aa.p=1 aa.q="a b" quiet aa.flag b-b.x=2 modprobe.blacklist=aa,dd "bb.s=1 2" bb.t= modprobe.blacklist=f-f' > cmd; mount --bind cmd /proc/cmdline || stop "no mounts"; p -c; p -D bb; p -b -D aa; umount /proc/cmdline
export MODPROBE_OPTIONS="-n '-v'"; p dd; export MODPROBE_OPTIONS=--bogus; p dd; unset MODPROBE_OPTIONS
for i in aa cc hold; do for o in modversions exports; do p --show-$o $D/$i.ko; p --show-$o $i; done; done; p --show-exports c/z.conf
all; for m in aa bb cc dd ee hh; do p -n -v $m; p -n --first-time $m; p -r -n -v $m; p -r -n -v --remove-holders $m; done; p -a -r -n -v bb nosuch hh cc; p -r -n -v bb cc
if live; then
c 'options aa o=1' 'options cc a=b c="d e"'; un; p -v cc x=1 'y=a b'; p -v cc; p --first-time cc; for f in -f --force-vermagic --force-modversion; do un; p $f cc; done
for e in aa=1 aa=17 bb=1 cc=2 cc=3 cc=8 cc=17 cc=22 cc=126 dd=1 ee=1; do un; export FAILINS=$e; p cc; p --first-time cc; done; unset FAILINS
un; load aa 0 coming; p -v bb; c 'install foo echo "<$CMDLINE_OPTS>" "$MODPROBE_MODULE $MODPROBE_OPTIONS" >&2' 'install bb exit 3' 'install dd kill -9 $$' 'remove dd echo "[$CMDLINE_OPTS]" >&2' 'remove aa exit 1'; un; p -v foo 'a b' c=d 'e=f g'; p -q foo; p bb; p cc; p dd; p -r -v dd; p -i -r dd; p -r aa; p -a -r aa dd
c 'install aa echo $CMDLINE_OPTSx${CMDLINE_OPTS}$CMDLINE_OPTS >&2'; p aa 1
c; for a in '-v cc' '--first-time cc' '-f cc' '-v -w 30 aa' '-v --remove-holders bb' '-v --remove-holders aa' '-a -v cc ee dd' '-v ee dd cc bb' 'nosuch ee' '-a nosuch ee' '-a bb dd'; do all; p -r $a; done
for e in cc=11 bb=11 dd=1 ee=1; do all; export FAILDEL=$e; p -r -v cc; p -r -v ee dd; done; unset FAILDEL
all; echo 1 > /sys/module/ee/refcnt; p -r -v cc; p -a -r -v cc; c 'softdep dd pre: ee' 'softdep ee pre: cc post: dd'; all; p -r -v dd
xz -k $D/dd.ko; mv $D/dd.ko x; /usr/sbin/depmod -b m $V; c; un; p dd; un; echo xz > /sys/module/compression; p -v -f dd; rm $D/dd.ko.xz; un; p dd; fi""",
    "insmod": LOAD + r"""
t insmod; t insmod -; t insmod nosuch; t insmod --bogus; t insmod -p; t insmod -V; t insmod c; for i in junk junk1; do printf $i > j.ko; t insmod j.ko; done
if live; then t insmod $D/dd.ko; t insmod -v $D/dd.ko x=1 'y=a b' "z='a b'" 'a b'; t insmod -f $D/dd.ko; for e in 1 2 3 8 17 22 129; do export FAILINS=dd=$e; t insmod $D/dd.ko; t insmod -s $D/dd.ko; done; unset FAILINS
xz -k $D/dd.ko; t insmod $D/dd.ko.xz a=1; echo xz > /sys/module/compression; t insmod -f $D/dd.ko.xz; gzip -k $D/dd.ko; t insmod $D/dd.ko.gz; fi""",
    "rmmod": LOAD + r"""
t rmmod; t rmmod --bogus; t rmmod -V; all; mkdir /sys/module/hh; for m in nosuch aa 'bb aa' hh n-n.ko /x/n-n '' ./ee.ko; do t rmmod $m; done; t rmmod ''; echo x > /sys/module/dd/refcnt; t rmmod dd; rm /sys/module/ee/refcnt; t rmmod ee; t rmmod -s bb
if live; then all; t rmmod cc; t rmmod -v dd ee.ko; all; t rmmod -f bb; load z_z 0 live; t rmmod z-z.ko.xz; for e in 1 11 2; do export FAILDEL=cc=$e; t rmmod cc; done; fi""",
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
        # A static binary cannot take the stand-ins: then nothing is loaded at all.
        dynamic = b"/ld-linux" in binary.read_bytes()[:4096]
        if not dynamic or subprocess.run([os.environ.get("CC", "cc"), "-shared", "-fPIC", "-o", folder / "calls.so",
                                          Path(__file__).with_name("kmod-calls.c")]).returncode:
            print("note: without the stand-ins for the kernel's calls")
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
