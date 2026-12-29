#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""sort -R with a --random-source: the order is that of the MD5 digests of the first
16 bytes of the source and the key as the locale collates it, computed here.

Usage: sort-random-locale.py BINARY    scratch files only, in a folder of its own
"""
import ctypes
import hashlib
import locale
import os
import random
import resource
import subprocess
import sys
import tempfile

binary = os.path.abspath(sys.argv[1])
checks = failed = 0
libc = ctypes.CDLL(None)
libc.strxfrm.restype = ctypes.c_size_t
libc.strxfrm.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]


def check(name, ok, detail=""):
    global checks, failed
    checks += 1
    if not ok:
        failed += 1
        print(f"FAIL {name} {detail}")


def changed(text):
    size = libc.strxfrm(None, text, 0) + 1
    to = ctypes.create_string_buffer(size)
    libc.strxfrm(to, text, size)
    return to.raw[:size - 1]


def pieces(key, change):
    """Each piece up to a NUL, or to the end, changed and with a NUL."""
    if not key:
        return b""
    parts = key.split(b"\0")
    if parts[-1] == b"":
        parts.pop()
    return b"".join(change(p) + b"\0" for p in parts)


def run(options, name, env, before="", kib=0):
    def prepare():
        if kib:
            resource.setrlimit(resource.RLIMIT_AS, (kib << 10, resource.getrlimit(resource.RLIMIT_AS)[1]))
    p = subprocess.run([binary, "--norc", "--noprofile", "-c", before + 'sort --random-source=salt $1 "$2"', "_", options, name],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=60, preexec_fn=prepare, env={"PATH": "/usr/bin:/bin", **env})
    # The shell itself warns of a locale that is not there.
    said = b"".join(x for x in p.stderr.splitlines(True) if b"warning: setlocale:" not in x)
    return p.returncode, p.stdout, said


with tempfile.TemporaryDirectory(prefix="sort-random-") as folder:
    os.chdir(folder)
    r = random.Random(11)
    salt = bytes(r.randrange(256) for _ in range(16))
    with open("salt", "wb") as f:
        f.write(salt + b"what follows is not used")
    letters = "abcXYZ éÉßäöüñçşıİåøłžč漢字-_.,;!0123456789"
    kinds = {
        "text": ["".join(r.choice(letters) for _ in range(r.randint(1, 9))).encode() for _ in range(900)],
        "any byte": [bytes(r.choice([i for i in range(256) if i != 10]) for _ in range(r.randint(0, 6))) for _ in range(900)],
        "with NUL": [bytes(r.choice(b"ab\0\0C-") for _ in range(r.randint(0, 6))) for _ in range(500)],
        "long": [bytes(r.choice(b"abcABC -") for _ in range(r.choice([510, 511, 512, 513, 1500, 9000]))) for _ in range(90)],
    }
    files = {}
    for number, (kind, lines) in enumerate(kinds.items()):
        files[kind] = f"f{number}"
        kinds[kind] = lines = list(dict.fromkeys(lines))
        with open(files[kind], "wb") as f:
            f.writelines(line + b"\n" for line in lines)

    seen = 0
    for name in ("C", "C.UTF-8", "en_US.UTF-8", "de_DE.UTF-8", "sv_SE.UTF-8", "tr_TR.UTF-8", "not_THERE.UTF-8"):
        try:
            locale.setlocale(locale.LC_ALL, name)
        except locale.Error:
            if name != "not_THERE.UTF-8":
                print(f"{name} is not installed here")
                continue
            locale.setlocale(locale.LC_ALL, "C")
        plain = name in ("C", "not_THERE.UTF-8")
        seen += not plain and name != "C.UTF-8"
        change = (lambda key: key) if plain else (lambda key: pieces(key, changed))
        for kind, lines in kinds.items():
            for env in ({"LC_ALL": name}, {"LANG": name}, {"LANG": "C", "LC_COLLATE": name}):
                want = sorted(lines, key=lambda key: hashlib.md5(salt + change(key)).digest())
                code, out, err = run("-R -s", files[kind], env)
                check(f"{env} {kind}", code == 0 and not err and out == b"".join(line + b"\n" for line in want), str((code, err[:80])))
            both = run("-R -s --parallel=1 -S 40K", files[kind], {"LC_ALL": name})
            check(f"{name} {kind} by way of temporary files", both == run("-R -s", files[kind], {"LC_ALL": name}), str((both[0], both[2][:80])))
            twice = run("-R -u", files[kind], {"LC_ALL": name})[1].count(b"\n")
            check(f"{name} {kind} -u", twice == len({change(key) for key in lines}), str(twice))
            upper = sorted(lines, key=lambda key: hashlib.md5(salt + change(key.upper() if key.isascii() else key)).digest())
            if all(line.isascii() for line in lines):
                check(f"{name} {kind} -f", run("-R -f -s", files[kind], {"LC_ALL": name})[1] == b"".join(line + b"\n" for line in upper))
    if not seen:
        print("no locale with an order of its own is installed here")

    # With too little memory for what strxfrm makes of a long key: the right
    # order, or status 2 with a message and nothing written.
    with open("huge", "wb") as f:
        stem = bytes(r.choice(b"abcABC-") for _ in range(1 << 18))
        f.writelines(stem + bytes([c]) + b"\n" for c in b"badceBADCE")
    for name in ("C.UTF-8", "en_US.UTF-8")[:1 + bool(seen)]:
        env = {"LC_ALL": name}
        low, high = 1024, 1 << 21
        while high - low > 16:
            middle = (low + high) // 2
            low, high = (low, middle) if run("-c", "/dev/null", env, kib=middle)[0] == 0 else (middle, high)
        want = run("-R", "huge", env)
        ends = []
        for more in (*range(0, 20480, 512), 1 << 20):
            got = run("-R", "huge", env, before=f"ulimit -S -v {high + more}; ")
            ends.append(got[0])
            check(f"{name}, {more} KiB more", got == want or got[0] == 2 and not got[1] and any(x in got[2].lower() for x in (b"memory", b"cannot allocate")),
                  str((got[0], len(got[1]), got[2][:80])))
        check(f"{name}: too little at first, enough at the end", ends[0] == 2 and ends[-1] == 0, str(ends))
    os.chdir("/")

print(f"sort-random-locale: {checks} checks, {failed} failed")
sys.exit(failed != 0)
