# SPDX-License-Identifier: MIT
"""What a terminal shows of the output of nano, for the tests that read it."""
import re
import unicodedata

TOKEN = re.compile(rb"\x1b\[([0-9;?]*)([@-~])|\x1b.|\r|\n|[^\x1b\r\n]+", re.S)


def width(text):
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def plain(out):
    """OUT without colours; a jump to the right in a row is so many blanks,
    any other move of the cursor starts a new line."""
    text, row, col = [], 0, 0
    for m in TOKEN.finditer(out):
        if m[2] == b"H":
            to = [int(n or 1) for n in m[1].split(b";")] if m[1] else [1, 1]
            if to[0] == row and to[-1] >= col:
                text.append(b" " * (to[-1] - col))
            else:
                text.append(b"\n")
            row, col = to[0], to[-1]
        elif m[0] in (b"\r", b"\n"):
            text.append(m[0])
            col, row = 1, row + (m[0] == b"\n")
        elif m[0][:1] != b"\x1b":
            text.append(m[0])
            col += width(m[0].decode("utf-8", "replace"))
    return b"".join(text)


def shows(out, needle):
    """Whether NEEDLE, plain text or a part with escape sequences, is in OUT."""
    return needle in out or (b"\x1b" not in needle and needle in plain(out))
