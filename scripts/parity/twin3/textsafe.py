"""Text that is safe to show or log, and what a target may send to its pane."""
import re

SEQUENCE = b'7733;'                 # the explorer's own OSC number
OSC_LIMIT = 1 << 16                 # other strings are given up after this many bytes
STRINGS = b']PX^_k'                 # OSC, DCS, SOS, PM, APC and the title of screen


def visible(text):
    """TEXT with every control, format or undecodable character written out."""
    if text.isascii() and text.replace('\n', '').replace('\t', '').isprintable():
        return text
    out = []
    for c in text:
        n = ord(c)
        if c in '\n\t' or c.isprintable():
            out.append(c)
        elif 0xdc80 <= n <= 0xdcff:          # a byte that was not UTF-8
            out.append('\\x%02x' % (n - 0xdc00))
        elif n < 0x100:
            out.append('\\x%02x' % n)
        else:
            out.append('\\u%04x' % n if n < 0x10000 else '\\U%08x' % n)
    return ''.join(out)


def decode(raw):
    return raw.decode('utf-8', 'surrogateescape')


def _table():
    table = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            c = (c << 1) ^ (0x04c11db7 if c & 0x80000000 else 0)
        table.append(c & 0xffffffff)
    return table


CRC = _table()


def cksum(data):
    """The checksum that POSIX defines for cksum."""
    c, n = 0, len(data)
    for b in data:
        c = (c << 8 & 0xffffffff) ^ CRC[c >> 24 ^ b]
    while n:
        c = (c << 8 & 0xffffffff) ^ CRC[c >> 24 ^ n & 255]
        n >>= 8
    return c ^ 0xffffffff


class Stream:
    """Splits what a target prints into text for its pane and our own records.

    Colours, cursor movement and the like pass. Titles, clipboard access,
    device strings and window operations do not.
    """

    def __init__(self, token, limit):
        self.prefix = SEQUENCE + token.encode() + b';'
        self.limit = limit
        self.mode, self.held = 'text', bytearray()

    def feed(self, data):
        """Returns a list of ('text', bytes) and ('record', [fields])."""
        out, i = [], 0

        def text(raw):
            if not raw:
                return
            if out and out[-1][0] == 'text':
                out[-1] = ('text', out[-1][1] + bytes(raw))
            else:
                out.append(('text', bytes(raw)))

        while i < len(data):
            if self.mode == 'text':
                j = data.find(b'\x1b', i)
                if j < 0:
                    text(data[i:])
                    break
                text(data[i:j])
                self.mode, i = 'esc', j + 1
            elif self.mode == 'esc':
                c = data[i:i + 1]
                i += 1
                if c == b'[':
                    self.mode, self.held = 'csi', bytearray()
                elif c in (b'\x1b', b'\x18', b'\x1a'):
                    self.mode = 'esc' if c == b'\x1b' else 'text'
                elif c in STRINGS:
                    self.mode, self.held, self.kind = 'string', bytearray(), c
                else:
                    text(b'\x1b' + c)
                    self.mode = 'text'
            elif self.mode == 'csi':
                c = data[i]
                i += 1
                if 0x20 <= c <= 0x3f and len(self.held) < 256:
                    self.held.append(c)
                else:
                    self.mode = 'esc' if c == 0x1b else 'text'
                    if 0x40 <= c <= 0x7e and c != 0x74:      # t: window operations
                        text(b'\x1b[' + bytes(self.held) + bytes([c]))
            elif self.mode == 'string':
                m = re.compile(rb'[\x07\x18\x1a\x1b\r\n]').search(data, i)
                j = m.start() if m else len(data)
                self.held += data[i:j]
                i = j + 1
                ours = self.kind == b']' and self.held.startswith(self.prefix)
                if len(self.held) > (self.limit if ours else OSC_LIMIT):
                    self.mode, self.held = 'text', bytearray()
                    i = min(i, len(data))
                    if not m or data[j] != 0x1b:
                        continue
                if m:
                    c = data[j]
                    if c == 7:
                        self.finish(ours, out)
                    elif c == 0x1b:
                        self.mode = 'string-esc'
                    elif ours or c in (0x18, 0x1a):
                        self.mode, self.held = 'text', bytearray()      # cut short
            else:                       # string-esc: the end, or something new
                if data[i:i + 1] == b'\\':
                    i += 1
                    self.finish(self.kind == b']' and self.held.startswith(self.prefix), out)
                else:
                    self.mode, self.held = 'esc', bytearray()
        return out

    def finish(self, ours, out):
        if ours:
            body = bytes(self.held[len(self.prefix):])
            if re.fullmatch(rb'[0-9A-Za-z+/=;:., ()_-]*', body):
                out.append(('record', body.decode().split(';')))
        self.mode, self.held = 'text', bytearray()
