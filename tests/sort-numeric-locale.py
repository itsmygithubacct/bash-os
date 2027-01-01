#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""sort -n and -h by the separators of the locale, and numbers of thousands of digits:
the order is computed here from the text of each number.

Usage: sort-numeric-locale.py BINARY    scratch files only, in a folder of its own
"""
import ctypes
import functools
import hashlib
import locale
import os
import random
import re
import subprocess
import sys
import tempfile

binary = os.path.abspath(sys.argv[1])
checks = failed = 0
libc = ctypes.CDLL(None)
libc.localeconv.restype = ctypes.POINTER(ctypes.c_char_p)
libc.strxfrm.restype = ctypes.c_size_t
libc.strxfrm.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]


def check(name, ok, detail=""):
    global checks, failed
    checks += 1
    if not ok:
        failed += 1
        print(f"FAIL {name} {detail}")


def run(options, name, env, before=""):
    p = subprocess.run([binary, "--norc", "--noprofile", "-c", before + 'sort --random-source=salt -t "$1" "${@:2}"', "_", "\t", *options.split(), name],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=60, env={"PATH": "/usr/bin:/bin", "LANGUAGE": "en", **env})
    return p.returncode, p.stdout, p.stderr


def number(text, point, thousands, human=False):
    """Sign, unit, digits before the point and digits after it, without the zeros that do not count."""
    text = text.lstrip(b" \t")
    sign = -1 if text[:1] == b"-" else 1
    at = start = int(sign < 0)
    while text[at:at + 1].isdigit() or thousands and text[at:at + 1] == thousands:
        at += 1
    whole = text[start:at].replace(thousands, b"")
    part = b""
    if text[at:at + 1] == point:
        end = at + 1
        while text[end:end + 1].isdigit():
            end += 1
        part = text[at + 1:end].rstrip(b"0")
        at = end
    whole = whole.lstrip(b"0")
    if not whole and not part:
        return 0, 0, b"", b""
    unit = 0
    if human:
        # A unit follows a number whose separators, if any, stand alone between two digits.
        mark = b"[%s]" % thousands if thousands else b"(?!)"
        found = re.match(rb"(?:\d+(?:" + mark + rb"\d+)*(?:" + re.escape(point) + rb"\d*)?|" + re.escape(point) + rb"\d+)([KMGTPEZYRQk])", text[start:])
        unit = b"KMGTPEZYRQ".index(found[1].upper()) + 1 if found else 0
    return sign, unit, whole, part


def compare(a, b):
    if a[0] != b[0]:
        return a[0] - b[0]
    x, y = (a[1], len(a[2]), a[2], a[3]), (b[1], len(b[2]), b[2], b[3])
    return a[0] * ((x > y) - (x < y))


def changed(key):
    size = libc.strxfrm(None, key, 0) + 1
    to = ctypes.create_string_buffer(size)
    libc.strxfrm(to, key, size)
    return to.raw if key else b""


with tempfile.TemporaryDirectory(prefix="sort-numeric-") as folder:
    os.chdir(folder)
    r = random.Random(12)
    salt = bytes(r.randrange(256) for _ in range(16))
    with open("salt", "wb") as f:
        f.write(salt)
    by_number = functools.cmp_to_key(compare)

    def digits(n):
        return bytes(r.choice(b"0123456789") for _ in range(n))

    def grouped(text, mark):
        first = len(text) % 3
        return mark.join([text[:first]] * (first > 0) + [text[i:i + 3] for i in range(first, len(text), 3)])

    seen = 0
    for name in ("C", "C.UTF-8", "en_US.UTF-8", "de_DE.UTF-8", "fr_FR.UTF-8", "sv_SE.ISO-8859-1"):
        try:
            locale.setlocale(locale.LC_ALL, name)
        except locale.Error:
            print(f"{name} is not installed here")
            continue
        point, mark = libc.localeconv()[0], libc.localeconv()[1]
        point, one = point if len(point) == 1 else b".", mark if len(mark) == 1 else b""
        seen += bool(one)
        transform = changed if name not in ("C", "C.UTF-8") else (lambda key: key + b"\0" if key and name == "C.UTF-8" else key)

        def text():
            t = digits(r.choice([0, 1, 1, 2, 3, 4, 5, 6, 9, 13, 14, 15, 16, 30]))
            t = r.choice([t, t, b"0" * r.randrange(4) + t, grouped(t, mark or b","), grouped(t, mark or b","), (mark or b",").join(bytes([c]) for c in t), b",".join([t, t]), b".".join([t, t])])
            if r.random() < .4:
                t += r.choice([point, point, b".", b",", mark]) + digits(r.choice([0, 1, 2, 14, 20]))
            if r.random() < .06:
                t = r.choice([mark, mark + mark, point]) + t
            return r.choice([b"", b"", b"", b"-", b"-", b"+"]) + t + r.choice([b""] * 11 + [b"K", b"M", b"k", b"x", mark + b"K", b",K", b".K"])
        lines = [b"\t".join([bytes([r.choice(b"abc")]), text(), text()]) for _ in range(1500)]
        # The count of digits, and those after the first ones, decide.
        same = digits(20000)
        long = []
        for n in (8189, 8190, 8191, 8192, 8193, 9000, 20000):
            for _ in range(9):
                t = b"7" + same[:n - 2] + digits(1)
                t = b"0" * r.choice([0, 0, 2]) + (grouped(t, one) if one and r.random() < .5 else t)
                long.append(r.choice([b"", b"", b"-"]) + t + r.choice([b"", b"", point + digits(3)]))
        long += [b"9" * 8191, b"1" + b"0" * 8191, b"1" + b"0" * 9000, b"9" * 8200, b"-" + b"9" * 8191, b"-1" + b"0" * 8191, b"5", b"-5", b"0"]
        r.shuffle(long)
        long = [b"\t".join([bytes([r.choice(b"abc")]), t, b"1"]) for t in long]
        for kind, all_lines in (("short", lines), ("long", long)):
            with open(kind, "wb") as f:
                f.writelines(line + b"\n" for line in all_lines)
            field = [line.split(b"\t") for line in all_lines]
            n2, h2, n3 = [[by_number(number(x[i], point, one, human)) for x in field] for i, human in ((1, False), (1, True), (2, False))]
            to_end = [by_number(number(b"\t".join(x[1:]), point, one)) for x in field]     # -k2n: an empty field is a blank before the next
            random_key = [hashlib.md5(salt + transform(x[0])).digest() for x in field]
            orders = {"-s -k2,2n": n2, "-s -k2,2h": h2, "-s -k2,2n -k3,3n": list(zip(n2, n3)), "-s -k1,1 -k2,2n": [(x[0], n) for x, n in zip(field, n2)],
                      "-s -k1,1R -k2,2n": list(zip(random_key, n2)), "-s -k1,1R -k2n -k3,3n": list(zip(random_key, to_end, n3)),
                      "-s -k2,2n -k1,1R": list(zip(n2, random_key)), "-s -k2,2n -S 30K": n2, "-s -k2,2n --parallel=3": n2}
            for order, keys in orders.items():
                want = b"".join(all_lines[i] + b"\n" for i in sorted(range(len(keys)), key=keys.__getitem__))
                got = run(order, kind, {"LC_ALL": name})
                check(f"{name} {kind} {order}", got == (0, want, b""), str((got[0], got[2][:80])))
            ordered = b"".join(all_lines[i] + b"\n" for i in sorted(range(len(n2)), key=n2.__getitem__))
            back = b"".join(all_lines[i] + b"\n" for i in sorted(range(len(n2)), key=n2.__getitem__, reverse=True))
            with open("ordered", "wb") as f:
                f.write(ordered)
            check(f"{name} {kind} -c", run("-c -s -k2,2n", "ordered", {"LC_ALL": name}) == (0, b"", b""))
            check(f"{name} {kind} -m", run("-m -s -k2,2n", "ordered", {"LC_ALL": name}) == (0, ordered, b""))
            check(f"{name} {kind} -r", run("-s -k2,2nr", kind, {"LC_ALL": name}) == (0, back, b""))
            indices = sorted(range(len(n2)), key=n2.__getitem__)
            unique = b"".join(all_lines[i] + b"\n" for j, i in enumerate(indices) if not j or n2[i] != n2[indices[j - 1]])
            check(f"{name} {kind} -u", run("-u -k2,2n", kind, {"LC_ALL": name}) == (0, unique, b""))
            check(f"{name} {kind} by LC_NUMERIC", run("-s -k2,2n", kind, {"LANG": "C", "LC_NUMERIC": name}) == (0, ordered, b""))
            check(f"{name} {kind} set in the shell", run("-s -k2,2n", kind, {"LC_ALL": "C"}, f"LC_ALL={name}; ") == (0, ordered, b""))
            check(f"{name} {kind} for one command", run("-s -k2,2n", kind, {"LANG": "C"}, f"LC_ALL={name} ") == (0, ordered, b""))
            check(f"{name} {kind} and C again", run("-s -k2,2n", kind, {"LC_ALL": name}, "LC_ALL=C; ") == run("-s -k2,2n", kind, {"LC_ALL": "C"}))
    if not seen:
        print("no locale that separates thousands with one byte is installed here")
    os.chdir("/")

print(f"sort-numeric-locale: {checks} checks, {failed} failed")
sys.exit(failed != 0)
