# SPDX-License-Identifier: MIT
"""A small xterm model and a way to run a full-screen program in it, for the
tests of less, more and watch: what they are about is what the screen shows,
not the bytes that draw it."""

import codecs
import fcntl
import os
import pty
import re
import select
import struct
import termios
import time
import unicodedata

BLANK = (" ", "")
STYLES = {1: "B", 2: "D", 3: "I", 4: "U", 5: "K", 7: "R"}
PLAIN = {22: "BD", 23: "I", 24: "U", 25: "K", 27: "R"}
SEQUENCE = re.compile(
    r"\x1b(?:\[([?<>=]?)([0-9;:]*)([ -/]*)([@-~])"
    r"|\]([^\x07\x1b]*)(?:\x07|\x1b\\)|[()*+][0-9A-Za-z]|([78=>DEMHc]))")


def width(char):
    if unicodedata.combining(char) or unicodedata.category(char) in ("Mn", "Me", "Cf"):
        return 0
    return 2 if unicodedata.east_asian_width(char) in "WF" else 1


class Screen:
    def __init__(self, rows, cols):
        self.rows, self.cols = rows, cols
        self.reset()

    def blank(self):
        return [[BLANK] * self.cols for _ in range(self.rows)]

    def reset(self):
        self.grid, self.other, self.alternate = self.blank(), None, False
        self.x = self.y = 0
        self.wrap = False               # the last column was just written
        self.styles, self.colors = set(), {}
        self.top, self.bottom = 0, self.rows - 1
        self.saved = (0, 0)
        self.pending = ""

    def scroll(self, top, bottom, count):
        """Move rows TOP..BOTTOM up by COUNT, or down when it is negative."""
        for _ in range(min(abs(count), self.rows)):
            del self.grid[top if count > 0 else bottom]
            self.grid.insert(bottom if count > 0 else top, [BLANK] * self.cols)

    def line_feed(self):
        self.wrap = False
        if self.y == self.bottom:
            self.scroll(self.top, self.bottom, 1)
        elif self.y < self.rows - 1:
            self.y += 1

    def put(self, char):
        size = width(char)
        if not size:
            column = self.x if self.wrap else self.x - 1
            if column >= 0:
                text, style = self.grid[self.y][column]
                self.grid[self.y][column] = (text + char, style)
            return
        if self.wrap or self.x + size > self.cols:
            self.x = 0
            self.line_feed()
        style = "".join(sorted(self.styles)) + "".join(self.colors[k] for k in sorted(self.colors))
        self.grid[self.y][self.x] = (char, style)
        if size == 2 and self.x + 1 < self.cols:
            self.grid[self.y][self.x + 1] = ("", style)
        self.x += size
        if self.x >= self.cols:
            self.x, self.wrap = self.cols - 1, True

    def feed(self, text):
        text, self.pending, at = self.pending + text, "", 0
        while at < len(text):
            char = text[at]
            if char == "\x1b":
                match = SEQUENCE.match(text, at)
                if not match:
                    if len(text) - at < 40:
                        self.pending = text[at:]
                        return
                    at += 1
                    continue
                at = match.end()
                if match.group(4):
                    self.control(match.group(1), match.group(2), match.group(3), match.group(4))
                elif match.group(6):
                    self.escape(match.group(6))
                continue
            at += 1
            if char in "\n\v\f":
                self.line_feed()
            elif char == "\r":
                self.x, self.wrap = 0, False
            elif char == "\b":
                self.x, self.wrap = max(0, self.x - 1), False
            elif char == "\t":
                self.x, self.wrap = min(self.cols - 1, (self.x // 8 + 1) * 8), False
            elif ord(char) >= 32 and char != "\x7f":
                self.put(char)

    def escape(self, char):
        if char == "M":
            self.wrap = False
            if self.y == self.top:
                self.scroll(self.top, self.bottom, -1)
            elif self.y:
                self.y -= 1
        elif char in "DE":
            if char == "E":
                self.x = 0
            self.line_feed()
        elif char == "7":
            self.saved = (self.x, self.y)
        elif char == "8":
            (self.x, self.y), self.wrap = self.saved, False
        elif char == "c":
            self.reset()

    def style(self, numbers):
        at = 0
        while at < len(numbers):
            number = numbers[at]
            if number == 0:
                self.styles, self.colors = set(), {}
            elif number in STYLES:
                self.styles.add(STYLES[number])
            elif number in PLAIN:
                self.styles -= set(PLAIN[number])
            elif number in (38, 48):
                value = numbers[at + 1:at + (3 if numbers[at + 1:at + 2] == [5] else 5)]
                self.colors["f" if number == 38 else "g"] = "%s%s" % (
                    "f" if number == 38 else "b", ",".join(map(str, value)))
                at += len(value)
            elif number in (39, 49):
                self.colors.pop("f" if number == 39 else "g", None)
            elif 30 <= number < 38 or 90 <= number < 98:
                self.colors["f"] = "f%d" % number
            elif 40 <= number < 48 or 100 <= number < 108:
                self.colors["g"] = "b%d" % number
            at += 1

    def control(self, private, text, between, final):
        numbers = [int(part.split(":")[0] or 0) for part in text.split(";")]
        count = max(1, numbers[0])
        if private == "?" and final in "hl":
            for number in set(numbers) & {47, 1047, 1049}:
                if (final == "h") != self.alternate:
                    self.alternate = not self.alternate
                    if final == "h":
                        self.other, self.grid = (self.grid, self.x, self.y), self.blank()
                    else:
                        self.grid, self.x, self.y = self.other
                self.wrap = False
        if private or between:
            return
        if final == "m":
            self.style(numbers)
            return
        self.wrap = False
        row, after = self.grid[self.y], self.cols - self.x
        if final in "Hf":
            self.y = min(self.rows, count) - 1
            self.x = min(self.cols, max(1, numbers[1] if len(numbers) > 1 else 1)) - 1
        elif final == "A":
            self.y = max(0, self.y - count)
        elif final in "Be":
            self.y = min(self.rows - 1, self.y + count)
        elif final == "C":
            self.x = min(self.cols - 1, self.x + count)
        elif final == "D":
            self.x = max(0, self.x - count)
        elif final == "G":
            self.x = min(self.cols, count) - 1
        elif final == "d":
            self.y = min(self.rows, count) - 1
        elif final == "J":
            if numbers[0] == 0:
                row[self.x:] = [BLANK] * after
            for other in (range(self.y + 1, self.rows) if numbers[0] == 0
                          else range(self.y) if numbers[0] == 1 else range(self.rows)):
                self.grid[other] = [BLANK] * self.cols
        elif final == "K":
            if numbers[0] == 0:
                row[self.x:] = [BLANK] * after
            elif numbers[0] == 1:
                row[:self.x + 1] = [BLANK] * (self.x + 1)
            else:
                self.grid[self.y] = [BLANK] * self.cols
        elif final in "LM":
            self.scroll(self.y, self.bottom, count if final == "M" else -count)
        elif final in "ST":
            self.scroll(self.top, self.bottom, count if final == "S" else -count)
        elif final == "X":
            row[self.x:self.x + count] = [BLANK] * min(count, after)
        elif final == "P":
            del row[self.x:self.x + count]
            row += [BLANK] * (self.cols - len(row))
        elif final == "@":
            row[self.x:self.x] = [BLANK] * count
            del row[self.cols:]
        elif final == "r":
            self.top = count - 1
            self.bottom = (numbers[1] if len(numbers) > 1 and numbers[1] else self.rows) - 1
            self.x = self.y = 0

    def resize(self, rows, cols):
        for grid in [self.grid] + ([self.other[0]] if self.other else []):
            del grid[rows:]
            grid += [[] for _ in range(rows - len(grid))]
            for row in grid:
                del row[cols:]
                row += [BLANK] * (cols - len(row))
        self.rows, self.cols = rows, cols
        self.top, self.bottom = 0, rows - 1
        self.x, self.y = min(self.x, cols - 1), min(self.y, rows - 1)

    def text(self):
        """The rows without trailing blanks."""
        return ["".join(char for char, _ in row).rstrip() for row in self.grid]

    def styled(self):
        """The rows with {STYLE} where the look of the text changes: B for
        bold, R for reverse video and so on, {} for plain text."""
        rows = []
        for row in self.grid:
            text, last = "", ""
            for char, style in row:
                if style != last:
                    text, last = text + "{%s}" % style, style
                text += char
            rows.append((text + ("{}" if last else "")).rstrip())
        return rows


def play(argv, keys, env, cwd, rows=10, cols=40, quiet=0.3, limit=10.0):
    """Run ARGV on a terminal and type KEYS, one after the other; a pair of
    numbers sets the terminal's size, a float waits. Returns the styled screens, the first
    one before any key, and the exit status, None when it did not end."""
    pid, master = pty.fork()
    if pid == 0:
        try:
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
            os.chdir(cwd)
            os.execve(argv[0], argv, env)
        finally:
            os._exit(127)
    screen, screens, ended = Screen(rows, cols), [], False
    decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def read():
        """Read until nothing has come for QUIET seconds."""
        stop = time.monotonic() + limit
        while time.monotonic() < stop and select.select([master], [], [], quiet)[0]:
            try:
                data = os.read(master, 65536)
            except OSError:
                return True
            if not data:
                return True
            screen.feed(decoder.decode(data))
        return False

    status = None
    try:
        ended = read() or read()
        screens.append(screen.styled())
        for key in keys:
            if ended:
                break
            if isinstance(key, str):
                try:
                    os.write(master, key.encode())
                except OSError:
                    pass
            elif isinstance(key, float):
                time.sleep(key)
            else:
                screen.resize(*key)
                fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", *key, 0, 0))
            ended = read()
            screens.append(screen.styled())
        for _ in range(40 if ended else 1):
            done, code = os.waitpid(pid, os.WNOHANG)
            if done:
                status = os.waitstatus_to_exitcode(code)
                pid = 0
                break
            time.sleep(0.05)
    finally:
        os.close(master)
        if pid:
            try:
                os.killpg(pid, 9)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
    return screens, status
