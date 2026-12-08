#!/usr/bin/env python3
"""Regenerate or check the iconv loadable's charset tables.

The tables in loadables/common/iconv-sbcs.h and iconv-cjk.h hold glibc's
character mappings for charsets the C library (musl) lacks or reads
differently. They are produced by running the host's glibc converters
through iconv(3) with ctypes; no glibc source is read or copied.

    gen-iconv-tables.py sbcs CHARSET          a [256] single-byte table
    gen-iconv-tables.py jisx0212              the EUC-JP 8F R C plane
    gen-iconv-tables.py gb-reject GBK|GB2312  codes musl reads, glibc does not
    gen-iconv-tables.py check                 compare all with the headers

Single-byte entries are 0xFFFF where glibc reports an illegal input
sequence; JIS X 0212 entries are 0 where glibc leaves the code undefined.
The reject lists need musl's decoder too: set MUSL_CC to a musl C compiler
(for example x86_64-linux-musl-gcc); a small helper that prints musl's
decoding of every byte pair is built in a temporary directory and run.

Run it on a glibc host (the committed tables came from Debian 13, glibc
2.41). Output goes to standard output; nothing is written in the tree.
"""
import ctypes
import ctypes.util
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEADERS = [os.path.join(ROOT, 'loadables', 'common', h) for h in ('iconv-sbcs.h', 'iconv-cjk.h')]
SBCS = {'bic_mac': 'MACINTOSH', 'bic_ibm037': 'IBM037', 'bic_ibm500': 'IBM500',
        'bic_ibm1047': 'IBM1047', 'bic_ebcdic_us': 'EBCDIC-US', 'bic_cp852': 'IBM852',
        'bic_mac_uk': 'MAC-UK', 'bic_ibm273': 'IBM273'}

libc = ctypes.CDLL(ctypes.util.find_library('c'), use_errno=True)
libc.iconv_open.restype = ctypes.c_void_p
libc.iconv_open.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
libc.iconv.restype = ctypes.c_size_t
libc.iconv.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_size_t),
                       ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_size_t)]
libc.iconv_close.argtypes = [ctypes.c_void_p]


def glibc_decoder(charset):
    """Return f(bytes) -> code point, or None unless the bytes are exactly one character."""
    cd = libc.iconv_open(b'UTF-32LE', charset.encode())
    if cd in (None, ctypes.c_void_p(-1).value):
        sys.exit('glibc cannot read %s' % charset)

    def decode(data):
        libc.iconv(cd, None, None, None, None)   # initial state
        src = ctypes.create_string_buffer(data, len(data))
        dst = ctypes.create_string_buffer(16)
        ip, il = ctypes.c_char_p(ctypes.addressof(src)), ctypes.c_size_t(len(data))
        op, ol = ctypes.c_char_p(ctypes.addressof(dst)), ctypes.c_size_t(16)
        r = libc.iconv(cd, ctypes.byref(ip), ctypes.byref(il), ctypes.byref(op), ctypes.byref(ol))
        if r == ctypes.c_size_t(-1).value or il.value or ol.value != 12:
            return None
        return int.from_bytes(dst.raw[:4], 'little')
    return decode


def sbcs(charset):
    dec = glibc_decoder(charset)
    return [0xFFFF if (v := dec(bytes([b]))) is None else v for b in range(256)]


def jisx0212():
    dec = glibc_decoder('EUC-JP')
    return [[dec(bytes([0x8F, r, c])) or 0 for c in range(0xA1, 0xFF)] for r in range(0xA1, 0xEE)]


MUSL_HELPER = r'''
#include <iconv.h>
#include <stdio.h>
int main (int argc, char **argv)
{
    iconv_t cd = iconv_open ("UTF-32LE", argv[1]);
    if (cd == (iconv_t) -1) return 1;
    for (unsigned a = 0x81; a <= 0xFE; a++)
        for (unsigned b = 0x40; b <= 0xFE; b++) {
            char in[2] = { (char) a, (char) b }, out[8];
            char *ip = in, *op = out;
            size_t il = 2, ol = 4;
            iconv (cd, NULL, NULL, NULL, NULL);
            if (iconv (cd, &ip, &il, &op, &ol) != (size_t) -1 && !il && !ol) {
                unsigned char *u = (unsigned char *) out;
                printf ("%04X %X\n", a << 8 | b, u[0] | u[1] << 8 | u[2] << 16 | (unsigned) u[3] << 24);
            }
        }
    return 0;
}
'''


def gb_reject(charset):
    cc = os.environ.get('MUSL_CC')
    if not cc:
        sys.exit('gb-reject: set MUSL_CC to a musl C compiler')
    dec = glibc_decoder(charset)
    with tempfile.TemporaryDirectory() as d:
        src, exe = os.path.join(d, 'h.c'), os.path.join(d, 'h')
        with open(src, 'w') as f:
            f.write(MUSL_HELPER)
        subprocess.run([cc, '-static', '-O1', '-o', exe, src], check=True)
        lines = subprocess.run([exe, charset], check=True, capture_output=True, text=True).stdout.split()
    out = []
    for code, cp in zip(lines[0::2], lines[1::2]):
        code, cp = int(code, 16), int(cp, 16)
        if 0xE000 <= cp < 0xF900:
            continue        # private use: undefined in glibc too, rejected wholesale
        if dec(bytes([code >> 8, code & 0xFF])) is None:
            out.append(code)
    return out


def c_values(vals, indent, per):
    lines = []
    for i in range(0, len(vals), per):
        lines.append(indent + ', '.join('0x%04X' % v for v in vals[i:i + per]) + ',')
    return '\n'.join(lines)


def header_array(name):
    for h in HEADERS:
        text = open(h).read()
        m = re.search(r'\b%s\[[^=]*=\s*\{(.*?)\n\};' % re.escape(name), text, re.S)
        if m:
            return [int(v, 16) for v in re.findall(r'0x[0-9A-Fa-f]+', m.group(1))]
    sys.exit('no %s in the headers' % name)


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd == 'sbcs' and len(sys.argv) == 3:
        print('{\n%s\n};' % c_values(sbcs(sys.argv[2]), '    ', 8))
    elif cmd == 'jisx0212':
        print('{\n%s\n};' % '\n'.join('    {\n%s\n    },' % c_values(r, '        ', 10) for r in jisx0212()))
    elif cmd == 'gb-reject' and len(sys.argv) == 3:
        v = gb_reject(sys.argv[2])
        print('[%d] = {\n%s\n};' % (len(v), c_values(v, '    ', 10)))
    elif cmd == 'check':
        bad = 0
        tables = [(n, lambda c=c: sbcs(c)) for n, c in SBCS.items()]
        tables.append(('bic_jisx0212', lambda: [v for r in jisx0212() for v in r]))
        if os.environ.get('MUSL_CC'):
            tables += [('bic_gbk_reject', lambda: gb_reject('GBK')), ('bic_gb2312_reject', lambda: gb_reject('GB2312'))]
        else:
            print('skip  bic_gbk_reject, bic_gb2312_reject (MUSL_CC not set)')
        for name, gen in tables:
            same = header_array(name) == gen()
            bad += not same
            print('%s  %s' % ('same' if same else 'DIFF', name))
        sys.exit(1 if bad else 0)
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
