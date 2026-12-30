#!/usr/bin/env python3
"""Find functions that are copies of a function in another file.

A command's own copy of a function that exists already has to be found and
mended again for each fault. This check reads the project's own C files and
fails for a function of at least 8 lines whose code is the same as one in
another file, apart from comments, blanks and the names used in it. Put such a
function into a header of loadables/common (see runtime.h for one compiled
copy) or call the other command's function (requires in config/helpers.json).

config/known-copies.txt has the ones that were there when the check was made.
Take a line out when its copy is gone; `--update` does that and adds none.

usage: tests/copies.py [--update | --all]
"""
import collections
import json
import re
import string
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KNOWN = ROOT / "config/known-copies.txt"
LINES = 8
# The directories of loadables with the project's own code; the others are libraries.
OWN = {"", "common", "_bashauth", "_bashos_authcrypto", "_bl_key", "_bl_proc", "_bl_screen", "_catalog", "_git", "_nm", "_perl",
       "_ptybroker", "_python", "_runtime", "_soft_raster", "_wpa"}
COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
LETTERS = str.maketrans("", "", string.ascii_letters + string.digits + string.whitespace + "_")
ATTRIBUTE = re.compile(r"__attribute__ \(\(.*?\)\)")
NAME = re.compile(r"([A-Za-z_]\w*) ?\(")
TOKEN = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:[^"\\\n]|\\.|\\\n)*"|\'(?:[^\'\\\n]|\\.)*\'|[A-Za-z_]\w*|[\d.][\w.]*|[^\s]', re.S)


def functions():
    """(file:name, body) of each function whose braces stand in the first column."""
    vendored = {f["path"] for f in json.loads((ROOT / "config/vendored-files.json").read_text())["files"]}
    for part in sorted(OWN):
        # common/ has folders for the parts of one command.
        for path in sorted((ROOT / "loadables" / part).glob("**/*.[ch]" if part == "common" else "*.[ch]")):
            if str(path.relative_to(ROOT)) in vendored:
                continue
            text, end = path.read_text(errors="replace"), 0
            while (start := text.find("\n{\n", end)) >= 0:
                head = text[max(text.rfind(c, end, start) for c in ("\n\n", ";\n", "*/\n", "}\n")) + 1:start]
                end = text.find("\n}", start)
                if end < 0:
                    break
                if (name := NAME.search(ATTRIBUTE.sub("", head))) and text.count("\n", start, end) > LINES:
                    yield f"{path.relative_to(ROOT / 'loadables')}:{name[1]}", text[start + 3:end]


def shape(body):
    """The code with each name replaced by the order of its first use; names that are called stay."""
    tokens = [t for t in TOKEN.findall(body) if not t.startswith(("/*", "//"))]
    names, out = {}, []
    for i, t in enumerate(tokens):
        if re.match(r"[A-Za-z_]", t) and (i + 1 == len(tokens) or tokens[i + 1] != "("):
            t = "$" + str(names.setdefault(t, len(names)))
        out.append(t)
    return " ".join(out)


def groups():
    # The punctuation alone is quick to compare; only equal ones are read in full.
    rough, found = collections.defaultdict(list), collections.defaultdict(set)
    for name, body in functions():
        rough[COMMENT.sub("", body).translate(LETTERS)].append((name, body))
    for same in rough.values():
        if len(same) > 1:
            for name, body in same:
                found[shape(body)].add(name)
    return [sorted(g) for g in found.values() if len({x.split(":")[0] for x in g}) > 1]


def main():
    known = set(KNOWN.read_text().split("\n")[1:]) - {""} if KNOWN.exists() else set()
    now = sorted(" ".join(g) for g in groups())
    if sys.argv[1:] == ["--all"]:
        print(*now, sep="\n")
        return 0
    members = {x for line in known for x in line.split()}
    new = [line for line in now if any(x not in members for x in line.split())]
    if sys.argv[1:] == ["--update"]:
        KNOWN.write_text("# Copies that tests/copies.py knows, one group in a line.\n" + "".join(x + "\n" for x in now if x not in new))
        return 0
    for line in new:
        print("copies:", *line.split())
    print(f"{len(new)} new groups of copied functions, {len(now) - len(new)} known")
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
