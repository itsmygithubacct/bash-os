#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The commands for ext2, ext3 and ext4: dumpe2fs, e2label, badblocks, filefrag,
tune2fs, mke2fs and its names mkfs.ext2, mkfs.ext3 and mkfs.ext4.

Every step runs twice, with Debian's program and with bash-os, each on its own
copy of the same image files, which Debian's mke2fs makes in a temporary folder.
Compared are the output, the messages, the statuses and what became of the
image. Nothing is mounted and no device is opened.

usage: ext-tools-smoke.py [BASH_OS_BINARY]
"""
import difflib
import os
import random
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SEARCH = "/usr/sbin:/usr/bin:/sbin:/bin"
ENV = {"PATH": SEARCH, "LC_ALL": "C", "TZ": "UTC", "E2FSPROGS_FAKE_TIME": "1700000000", "E2FSCK_TIME": "1700000000"}
UUID = "11111111-2222-3333-4444-555555555555"
COMMANDS = ("dumpe2fs", "e2label", "badblocks", "filefrag", "mke2fs", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4", "tune2fs", "e2fsck", "fsck.ext2", "fsck.ext3", "fsck.ext4", "resize2fs")

IMAGES = {
    "e4": ("20M", "-t ext4 -L four"),
    "e3": ("12M", "-t ext3"),
    "e2": ("4M", "-t ext2 -b 2048"),
    "big": ("300M", "-t ext4 -b 4096 -m 1"),
    "narrow": ("20M", "-t ext4 -O ^64bit,^metadata_csum,uninit_bg"),
    "meta": ("100M", "-t ext4 -b 1024 -O meta_bg,^resize_inode"),
    "cluster": ("100M", "-t ext4 -O bigalloc -C 16384"),
    "quota": ("20M", "-t ext4 -O quota,project"),
    "two": ("40M", "-t ext4 -O sparse_super2 -E stride=16,stripe_width=64"),
    "names": ("20M", "-t ext4 -O encrypt,casefold,verity,inline_data"),
    "journal": ("4M", "-O journal_dev"),
    "shared": ("20M", "-t ext4 -b 1024 -O mmp,^metadata_csum"),
}
# The block that says who uses the filesystem: checked, damaged, or none.
SHARED = {"checked": (4, b"\x50\x4d\x4d\xe2"), "nommp": (0, b"\0"), "noblock": (None, bytes(8))}
# NAME: (image, [(offset, bytes)...])
DAMAGED = {
    "badsum": ("e4", [(1500, b"x")]),
    "nomagic": ("e4", [(1080, b"zz")]),
    "csumkind": ("e4", [(1024 + 373, b"\2")]),
    "names2": ("e2", [(1024 + 92, b"\x80\1"), (1024 + 100, b"\x83")]),
    "future": ("e3", [(1024 + 96, b"\0\0\0\x80")]),
    "group": ("e4", [(2060, b"\xff"), (2130, b"\7")]),
    "errors": ("e3", [(1024 + 58, b"\3"), (1024 + 60, b"\2"), (1024 + 68, b"\x80\x51\x01\0"), (1024 + 256, b"\xff\xff"), (1024 + 404, b"\5" + b"\1" * 80)]),
}

STEPS = {
    "dumpe2fs": [["dumpe2fs", *options, image] for image in [*IMAGES, *DAMAGED, *SHARED] for options in ([], ["-h"], ["-g"], ["-x"])]
    + [["dumpe2fs", *line.split()] for line in ("", "nosuch", "e4 e3", "-V", "-Z e4", "-b e4", "short", "-m e4", "-m noblock", "-f future", "-o x e4", "-o superblock=x e4",
                                                "-o blocksize=1024,superblock=8193 e4", "-o superblock=8193 -h e4", "-o superblock=5 e4", "/dev/null", ".")],
    "e2label": [["e2label", image] for image in [*IMAGES, *DAMAGED, *SHARED]] + [["e2label", image, "new name"] for image in [*IMAGES, *DAMAGED, *SHARED]]
    + [["e2label", *line.split()] for line in ("", "nosuch", "nosuch x", "a b c", "e4 much_too_long_a_label", "e4", "-x")] + [["e2label", "e3", ""], ["e2label", "e3"]],
    # Not on "shared": both sides would have to wait there at the same time.
    "tune2fs": [["tune2fs", *line.split(), image] for image in ("e4", "e3", "e2", "big", "narrow", "meta", "two", "names", "journal", "nosuch", "badsum", "nomagic", "future", "short") for line in (
        "-l", "-c 5 -C 3 -i 2w", "-L name -M /srv", "-e panic -m 2 -u 5 -g 6", "-o debug,^acl -E stride=8,stripe_width=16", "-T 20200102 -E force_fsck,test_fs", "-U clear -r 9")]
    + [["tune2fs", *line.split()] for line in (
        "", "-V", "-Z e4", "-c x e4", "-i 5y e4", "-m 60 e4", "-e x e4", "-O x e4", "-O ^extent e4", "-O ^extent,x -o x e3", "-E x e4", "-J x e2", "-j e2", "-Q x e4", "-Q usr,grp e3",
        "-O ^has_journal e3", "-j e4", "-T x e4", "-U x e4", "-g nosuch e4", "-r 99999999 e4", "-L x e4 e3", "-O dir_index,uninit_bg e2", "-O ^uninit_bg narrow", "-O ^dir_nlink big")],
    # What needs no rebuilt folders: Debian's program rewrites some of them. With a copy of
    # the superblock it keeps some groups marked as never used.
    "e2fsck": [["e2fsck", *options.split(), image] for image in ("e4", "e3", "e2", "big", "narrow", "meta", "cluster", "quota", "two", "errors", "nosuch", "badsum", "future", "nomagic")
               for options in ("-n", "-fn", "-p", "-fp", "-fvy") if options != "-fvy" or image not in ("badsum", "nomagic")]
    + [["e2fsck", *line.split()] for line in ("", "-V", "-Z e4", "-n -y e4", "-b 8193 -n e4", "-b x e4", "-C x e4", "-E x e4", "short", "e4 e3")],
    # The images are compared as well, so nothing is moved here: the places may differ. With checksums
    # Debian's program leaves one for a bitmap that is not in use when it makes a filesystem larger.
    "resize2fs": [["resize2fs", *line.split()] for line in (
        "", "-Z e4", "nosuch", "small", "badsum", "future", "-P e4", "-P e3", "-P e2", "-P big", "-P meta", "-P two", "-P names", "-d 32 -P big", "e4", "e4 18M", "e3 12x", "e3 5", "journal", "nomagic",
        "-p -f e2 9M", "-f e3 30M", "-f narrow 45M", "-b narrow", "-b -s e4", "-s e4", "-f cluster 150M")],
    "fsck.ext2": [["fsck.ext2", "-fn", "e2"], ["fsck.ext2", "-p", "nosuch"], ["fsck.ext2", "-V"]],
    "fsck.ext3": [["fsck.ext3", "-fn", "e3"], ["fsck.ext3", "-p", "nosuch"], ["fsck.ext3", "-V"]],
    "fsck.ext4": [["fsck.ext4", "-fn", "e4"], ["fsck.ext4", "-p", "nosuch"], ["fsck.ext4", "-V"]],
    # The contents that these leave are compared as well.
    "badblocks": [["badblocks", *line.split()] for line in (
        "", "-v e4", "-sv -c 100 e4", "-nsv e2", "-n -t 5 -t 0x1234 -v e3", "-wsv -t 0x123456 -c 7 two 700 290", "-wv narrow", "-v -t 5 e4 20", "-v e2 4100",
        "-v -p 1 -e 2 e2 4105", "-v -i skip e2 4100", "-o found e2 4099", "-w -n e4", "-b 3000 e4", "-c 0 e4", "-t 1 -t 2 e4", "-t random e4", "-t x e4", "e4 5 9", "nosuch",
        "nosuch 5", "-B e4 100", "-Z e4", "-h e3 -w e2 30 20", "-h nosuch e4 5", "-v -b 4096 e4", "-e 99999999999 e4", "-i e4 e4 5")],
    # Written with fsync, so that the places on the disk are known.
    "filefrag": [["filefrag", *line.split()] for line in (
        "", "pieces", "-v pieces", "-e pieces", "-Xv pieces", "-vk pieces", "-v -b65536 pieces", "-v -b1M pieces", "-b4G pieces", "-V", "-Vv", "-Z", "nosuch", "pieces nosuch small", "-v small",
        "-s small", "-x -v small", ".", "/dev/null", "-v /proc/version")],
}
# What mke2fs makes: a new file for every line.
MADE = [
    "20M", "20M -t ext4", "20M -t ext3 -v", "200k -t ext2", "300M -t ext4", "600M -t ext4 -v", "3G -t ext4", "100M -t ext4 -O bigalloc", "100M -t ext4 -O ^flex_bg -E stride=16,stripe_width=64",
    "100M -t ext4 -O meta_bg,^resize_inode", "100M -t ext4 -O sparse_super2 -G 4", "20M -t ext4 -O ^metadata_csum,uninit_bg", "20M -t ext4 -O casefold,encrypt,inline_data", "100M -t ext4 -b 2048 -I 128",
    "8200k -t ext4", "1M -t ext4", "600M -t ext4 -i 1024", "100M -g 256", "20M -t ext4 -o hurd", "20M -t ext4 -O quota,project", "20M -t ext4 -E desc_size=128,resize=30000", "20M -O journal_dev",
    "20M -t ext4 -d ../images/tree", "20M -t ext2 -d ../images/tree", "60M -t ext4 -b 4096 -O ^64bit -d ../images/tree", "1M -t ext4 -d ../images/tree", "20M -q -d nosuch", "20M -t ext4 -E lazy_itable_init=0", "3M -cc",
    "20M -t ext4 -l skip", "20M -t ext4 -J size=2,location=9000 -m 0.5 -L name -M /mnt -e panic", "20M -t ext4 -E root_owner=70000:6,root_perms=1770,test_fs", "20M -T news", "600M -T largefile4 -t ext4",
    "20M -n -t ext4", "20M -q", "0", "20", "20M -b 3", "20M -O nosuch", "20M -E nosuch,stride=x", "20M -J nosuch", "20M -t nosuch", "20M -T nosuch", "20M -O bigalloc", "20M -I 100", "20M -N 99999999", "20M -Z", "20M x",
    "20M -O meta_bg,resize_inode -t ext4", "20M -J size=30 -t ext4", "20M -L a_name_that_is_too_long", "20M -U nosuch", "20M -b 8192", "20M -b 8192 -F", "20M -O ^extents -t ext4",
]
for program, lines in (("mke2fs", MADE), ("mkfs.ext2", MADE[:1] + ["20M -t ext4", "20M -Z", "x"]), ("mkfs.ext3", MADE[:1] + ["20M -L x", "x"]), ("mkfs.ext4", MADE[:1] + ["20M -Lx", "x -q", "1M -d ../images/tree"])):
    STEPS[program] = []
    for number, line in enumerate(lines):
        size, *options = line.split()
        extra = next((options.pop(i + 1) for i, o in enumerate(options) if o == "-E"), None)
        if extra:
            options.remove("-E")
        uuid = [] if "-U" in options else ["-U", UUID]
        STEPS[program].append([program, *uuid, "-E", ",".join(filter(None, (extra, "hash_seed=" + UUID))), *options, f"made{number}", size])


# On a terminal mke2fs asks before it overwrites something: the answer, and the words.
NAMED = ["mke2fs", "-U", UUID, "-E", "hash_seed=" + UUID]
STEPS["terminal"] = [[answer, *NAMED, *line.split()] for answer, line in (
    ("n", "e4"), ("\x04", "e3"), ("n", "-q e2"), ("n", "-n big"), ("n", "-S narrow"), ("n", "table"), ("n", "quota 8M"), ("n", "-t ext4 -O journal_dev two"),
    ("n", "journal"), ("n", "-I 77 e4"), ("n", "-U nosuch names"), ("y", "-t ext4 e4"), ("yes", "-q e3"), ("y", "table"), ("n", "-F e2"), ("n", "empty"))]
# e2fsck takes one key without Enter.
STEPS["terminal"] += [[key, "e2fsck", "-f", image] for key, image in (("n", "links"), ("a", "links2"), (" ", "links3"), ("y", "narrow"))]


def on_terminal(answer, command, folder):
    """Run COMMAND on a terminal of its own, with ANSWER to every question."""
    terminal, theirs = os.openpty()
    child = subprocess.Popen(command, cwd=folder, env=ENV, stdin=theirs, stdout=theirs, stderr=theirs, start_new_session=True)
    os.close(theirs)
    out, asked, end = b"", 0, time.monotonic() + 60
    while time.monotonic() < end:
        if not select.select([terminal], [], [], 1)[0]:
            continue
        try:
            data = os.read(terminal, 65536)
        except OSError:
            break
        if not data:
            break
        out += data
        if out.count(b"(y,N)") + len(re.findall(rb"<[yn]>\? ", out)) > asked:
            asked += 1
            os.write(terminal, answer.encode() + (b"" if answer == "\x04" or "e2fsck" in command else b"\n"))
    else:
        child.kill()
    status = child.wait()
    os.close(terminal)
    return status, out.decode("latin-1").replace("\r\n", "\n")


def plant(tree):
    """A folder to be copied, whose times no reader changes."""
    chance = random.Random(4)
    (tree / "sub" / "deep").mkdir(parents=True)
    (tree / "many").mkdir()
    (tree / "lost+found").mkdir()
    (tree / "text").write_text("text\n" * 9000)
    (tree / "sub" / "empty").touch()
    (tree / "sub" / "deep" / "x").write_text("x")
    os.link(tree / "text", tree / "twin")
    os.symlink("text", tree / "short")
    os.symlink("long/" * 30, tree / "long")
    os.mkfifo(tree / "pipe")
    (tree / "sub").chmod(0o2750)
    with open(tree / "holes", "wb") as file:
        for place in (3, 50, 51, 700, 701, 1500, 9000):
            file.seek(place * 4096)
            file.write(b"data")
    for number in range(200):
        (tree / "many" / ("n" * chance.randrange(1, 90) + str(number))).write_text("z" * chance.randrange(3000))
    try:
        for name, size in (("user.a", 5), ("user.big", 700), ("user.c", 30)):
            os.setxattr(tree / "text", name, b"v" * size)
    except OSError:
        pass
    now = int(time.time())
    for root, folders, files in os.walk(tree, topdown=False):
        for name in files + folders + ["."]:
            os.utime(os.path.join(root, name), (now + 5000, now - 5000), follow_symlinks=False)


def prepare(folder):
    folder.mkdir()
    for name, (size, options) in IMAGES.items():
        with open(folder / name, "wb") as image:
            image.truncate(int(size[:-1]) << 20)
        subprocess.run(["mke2fs", "-q", "-F", "-U", UUID, "-E", "hash_seed=" + UUID, *options.split(), name], cwd=folder, env=ENV,
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for name, (image, places) in DAMAGED.items():
        subprocess.run(["cp", "--sparse=always", image, name], cwd=folder, check=True)
        with open(folder / name, "r+b") as file:
            for offset, data in places:
                file.seek(offset)
                file.write(data)
    image = (folder / "e2").read_bytes()
    root = int.from_bytes(image[4096 + 8:4096 + 12], "little") * 2048 + 256        # a wrong count of links
    for name in ("links", "links2", "links3"):
        subprocess.run(["cp", "--sparse=always", "e2", name], cwd=folder, check=True)
        with open(folder / name, "r+b") as file:
            file.seek(root + 26)
            file.write(b"\7")
    image = (folder / "shared").read_bytes()
    place = int.from_bytes(image[1024 + 360:1024 + 368], "little") * 1024
    for name, (offset, data) in SHARED.items():
        subprocess.run(["cp", "--sparse=always", "shared", name], cwd=folder, check=True)
        with open(folder / name, "r+b") as file:
            file.seek(1024 + 360 if offset is None else place + offset)
            file.write(data)
    # The end of the file is missing.
    (folder / "short").write_bytes((folder / "e2").read_bytes()[:20 * 1024])
    (folder / "skip").write_text("4096\n4098\n")
    (folder / "small").write_text("text")
    with open(folder / "table", "wb") as file:      # a partition from sector 63 on
        file.write(bytes(446) + b"\0\1\1\0\x83\xfe\x3f\0" + (63).to_bytes(4, "little") + (8000).to_bytes(4, "little") + bytes(48) + b"\x55\xaa")
        file.truncate(4 << 20)
    with open(folder / "empty", "wb") as file:
        file.truncate(4 << 20)
    plant(folder / "tree")
    chance = random.Random(3)
    for number in range(24):
        name, source = f"r{number}", chance.choice(("e4", "e3", "e2", "narrow", "quota"))
        subprocess.run(["cp", "--sparse=always", source, name], cwd=folder, check=True)
        with open(folder / name, "r+b") as file:
            file.seek(1024 + chance.choice((chance.randrange(0, 360), chance.randrange(360, 660))))
            file.write(bytes([chance.choice((1, 2, 4, 16, 64, 255))]))
        STEPS["dumpe2fs"].append(["dumpe2fs", "-h", name])


def normalized(block, offset, size, mmp):
    """Mask the same mutable fields in a 1 KiB aligned piece of an image."""
    out = bytearray(block)
    if mmp is not None and offset <= mmp < offset + len(block):
        start = mmp - offset
        out[start + 8:start + 16] = bytes(8)
    at = block.find(b"\x53\xef", max(0, 1024 - offset))
    while at >= 0:
        start = at - 56
        if start % 1024 == 0:
            out[start + 48:start + 52] = bytes(4)         # write time
            out[start + 376:start + 384] = bytes(8)      # total writes
            out[start + 1020:start + 1024] = bytes(4)    # checksum
        at = block.find(b"\x53\xef", at + 2)
    if offset + len(block) == size and out[-1:] == b"0":
        out[-1] = 0    # resize2fs probes the last byte when growing a file
    return out


def same_image(left, right):
    """Compare even the 3 GiB sparse image without materializing either copy."""
    if not left.exists() or not right.exists():
        return left.exists() == right.exists()
    size = left.stat().st_size
    if size != right.stat().st_size:
        return False
    # All masked fields fit within their aligned 1 KiB blocks.
    chunk = 1 << 20
    with left.open("rb") as a, right.open("rb") as b:
        mmp_a = mmp_b = None
        for offset in range(0, size, chunk):
            x, y = a.read(chunk), b.read(chunk)
            if offset == 0 and left.name == "shared":
                mmp_a = int.from_bytes(x[1024 + 360:1024 + 368], "little") * 1024
                mmp_b = int.from_bytes(y[1024 + 360:1024 + 368], "little") * 1024
            if x == y and mmp_a == mmp_b:
                continue
            if normalized(x, offset, size, mmp_a) != normalized(y, offset, size, mmp_b):
                return False
    return True


def run(folder, binary, side, name):
    report = []
    for step in STEPS[name]:
        answer, step = (step[0], step[1:]) if name == "terminal" else (None, step)
        command = step if side == "ref" else [str(binary), "--norc", "--noprofile", "-c", 'BASHOS_SHIM_COMMAND=$0=$0; "$0" "$@"', *step]
        if answer:
            status, text = on_terminal(answer, command, folder)
            report.append(f"## {answer!r} {' '.join(step)}\nstatus {status}\n" + text)
            continue
        result = subprocess.run(["timeout", "-k", "2", "60", *command], cwd=folder, env=ENV, stdin=subprocess.DEVNULL, capture_output=True)
        if step[0].startswith("mk") and result.returncode:
            for made in folder.glob("made*"):
                if made.name in step:
                    made.unlink()
        text = f"## {' '.join(step)}\nstatus {result.returncode}\n" + result.stdout.decode("latin-1") + re.sub("(?m)^", "2: ", result.stderr.decode("latin-1"))
        # How often the progress is shown depends on the time that the test takes.
        text = re.sub(r"(?: *\d+\.\d\d% done, \d+:\d\d elapsed\. \([\d/]+ errors\)\x08*)+", " PROGRESS ", text)
        # mke2fs shows a number between the first and "done" only when a second has passed.
        text = re.sub(r"( *\d+/\d+\x08+)(?: *\d+/\d+\x08+)+", r"\1", text)
        # The time of the last write is that of the test.
        report.append(re.sub(r"(?m)^(Last write time: |Checksum:  ).*", r"\1", text))
    return "\n".join(report)


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()
    os.environ["PATH"] = SEARCH
    for name in COMMANDS:
        # Without this a command that the shell lacks would be Debian's on both sides.
        kind = subprocess.run([binary, "--norc", "--noprofile", "-c", 'type -t "$0"', name], capture_output=True, text=True).stdout
        if kind.strip() != "builtin":
            print(f"FAIL {name} is no builtin of {binary}")
            return 1
    missing = [name for name in ("mke2fs", *COMMANDS) if not shutil.which(name, path=SEARCH)]
    if missing:
        print("SKIP: not installed here:", *missing)
        return 0
    failed = 0
    with tempfile.TemporaryDirectory(prefix="ext-tools-", dir="/var/tmp") as scratch:
        base = Path(scratch)
        prepare(base / "images")
        with open(base / "images" / "pieces", "wb") as file:
            for place in (0, 5, 6, 40, 41, 300, 77):
                file.seek(place * 4096)
                file.write(b"x" * 4096 * (1 + place % 3))
                file.flush()
                os.fsync(file.fileno())
        with open(base / "images" / "small", "rb") as file:
            os.fsync(file.fileno())
        jobs = [(side, name) for name in STEPS for side in ("ref", "new")]

        def job(what):
            side, name = what
            folder = base / f"{side}-{name}"
            subprocess.run(["cp", "-r", "--sparse=always", base / "images", folder], check=True)
            if name == "filefrag":
                # Both sides look at the same files.
                folder = base / "images"
            return run(folder, binary, side, name)

        with ThreadPoolExecutor(4) as pool:
            results = dict(zip(jobs, pool.map(job, jobs)))
        for name in STEPS:
            want, have = results["ref", name], results["new", name]
            names = sorted({f.name for side in ("ref", "new") for f in (base / f"{side}-{name}").iterdir() if f.is_file()} if name != "filefrag" else ())
            changed = [f for f in names if f != "pieces" and not same_image(base / f"ref-{name}" / f, base / f"new-{name}" / f)]
            good = want == have and not changed and want.count("status 0") > 1
            failed += not good
            print("ok" if good else "FAIL", name, f"({len(STEPS[name])} commands)", *changed)
            if want != have:
                print("\n".join(difflib.unified_diff(want.split("\n"), have.split("\n"), "Debian", "bash-os", "", "", 2)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
