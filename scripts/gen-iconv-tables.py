#!/usr/bin/env python3
"""Regenerate or check the iconv loadable's charset tables.

The tables in loadables/common/iconv/iconv-sbcs.h and iconv-cjk.h hold glibc's
character mappings for charsets the C library (musl) lacks or reads
differently. They are produced by running the host's glibc converters
through iconv(3) with ctypes; no glibc source is read or copied.
iconv-translit.h holds glibc's //TRANSLIT replacements, read from the
host's iconv(1) output in the C.UTF-8 and C locales.

    gen-iconv-tables.py sbcs CHARSET          a [256] single-byte table
    gen-iconv-tables.py jisx0212              the EUC-JP 8F R C plane
    gen-iconv-tables.py gb-reject GBK|GB2312  codes musl reads, glibc does not
    gen-iconv-tables.py translit              the whole iconv-translit.h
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
HEADERS = [os.path.join(ROOT, 'loadables', 'common', h) for h in ('iconv/iconv-sbcs.h', 'iconv/iconv-cjk.h')]
TRANSLIT_H = os.path.join(ROOT, 'loadables', 'common', 'iconv-translit.h')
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


# //TRANSLIT targets probed. glibc tries a character's replacements in
# order and takes the first that TO can hold; the order is recovered from
# which one each target took. Output is read back with glibc's decoders.
# EUC-JP writes both backslash and the yen sign as 5C, both ~ and the
# overline as 7E, and reads 5C 7E as ASCII: an ASCII reading the ASCII
# target did not take means the yen sign or overline (tl_probe). SHIFT_JIS,
# which reads 5C 7E the other way, is not probed.
TL_TARGETS = ['ISO-8859-1', 'ISO-8859-2', 'ISO-8859-15', 'CP1252', 'CP1251', 'KOI8-R', 'ISO-8859-7',
              'CP437', 'MACINTOSH', 'GB2312', 'EUC-KR', 'BIG5', 'EUC-JP', 'ASCII', 'GBK', 'UCS-2LE',
              'CP1253', 'CP1256', 'ISO-8859-8']
TL_CPS = [c for c in range(1, 0x110000) if c != 10 and not 0xD800 <= c <= 0xDFFF]


def tl_iconv(args, data, locale='C'):
    env = {'LC_ALL': locale, 'PATH': os.environ.get('PATH', '/usr/bin:/bin')}
    return subprocess.run(['iconv'] + args, input=data, capture_output=True, env=env).stdout


def tl_split(data, what):
    lines = data.split(b'\n')[:-1]
    if len(lines) != len(TL_CPS):
        sys.exit('translit: %s: %d lines for %d characters' % (what, len(lines), len(TL_CPS)))
    return lines


def tl_direct(cs, data):
    """Which input lines CS holds as they are (iconv -c keeps them)."""
    out = tl_iconv(['-c', '-f', 'UTF-8', '-t', cs], data)
    if cs == 'UCS-2LE':                       # its bytes hold 0A: read it back first
        out = tl_iconv(['-f', cs, '-t', 'UTF-8'], out)
    return [bool(x) for x in tl_split(out, cs)]


def tl_lines(cs, data, locale, direct):
    """Each input line through CS//TRANSLIT, read back; None where CS holds it."""
    out = tl_iconv(['-f', 'UTF-8', '-t', cs + '//TRANSLIT'], data, locale)
    back = tl_split(tl_iconv(['-f', cs, '-t', 'UTF-8'], out), locale + ' ' + cs)
    return [None if d else x.decode() for d, x in zip(direct, back)]


def tl_order(c, results, holds):
    """Replacements for code point C given {target: result}; None when none."""
    def fits(x, cs):
        return all(ch in holds[cs] for ch in x)
    cands = []
    for cs, r in results.items():
        if r is not None and r != '?' and r not in cands:
            cands.append(r)
    # Each target's choice precedes every other replacement it can hold.
    after = {x: set() for x in cands}
    for cs, r in results.items():
        if r in after:
            after[r] |= {x for x in cands if x != r and fits(x, cs)}
    order = []
    while cands:
        ready = [x for x in cands if not any(x in after[y] for y in cands if y != x)]
        if not ready:
            sys.exit('translit: no order for U+%04X' % c)
        order.append(ready[0])
        cands.remove(ready[0])
    for cs, r in results.items():             # the order reproduces every target
        if r is None:
            continue
        got = next((x for x in order if fits(x, cs)), None)
        if got != (None if r == '?' else r):
            sys.exit('translit: U+%04X %s gives %r, table %r' % (c, cs, r, got))
    return order or None


def tl_probe(locale, data, direct, holds):
    out = {cs: tl_lines(cs, data, locale, direct[cs]) for cs in TL_TARGETS}
    jis = str.maketrans('\\~', '\u00a5\u203e')
    out['EUC-JP'] = [r.translate(jis) if r is not None and r != a and ('\\' in r or '~' in r) else r
                     for r, a in zip(out['EUC-JP'], out['ASCII'])]
    return {c: o for i, c in enumerate(TL_CPS)
            if c >= 0x80 and (o := tl_order(c, {cs: out[cs][i] for cs in TL_TARGETS}, holds))}


def translit_header():
    data = ''.join(chr(c) + '\n' for c in TL_CPS).encode()
    direct = {cs: tl_direct(cs, data) for cs in TL_TARGETS}
    holds = {cs: {chr(c) for c, d in zip(TL_CPS, direct[cs]) if d} | {'\n'} for cs in TL_TARGETS}
    utf8, clocale = tl_probe('C.UTF-8', data, direct, holds), tl_probe('C', data, direct, holds)
    pool, at = [0], {}

    def intern(order):
        if order is None:
            return 0
        rec = [len(order)]
        for x in order:
            rec += [len(x)] + [ord(ch) for ch in x]
        key = tuple(rec)
        if key not in at:
            at[key] = len(pool)
            pool.extend(rec)
        return at[key]
    rows = [(c, intern(utf8.get(c)), intern(clocale.get(c))) for c in sorted(set(utf8) | set(clocale))]
    if max(pool) > 0xFFFF or len(pool) > 0xFFFF:
        sys.exit('translit: the pool does not fit 16 bits')
    head = """/* SPDX-License-Identifier: MIT */
/* iconv-translit.h - //TRANSLIT replacements for the iconv loadable, as
 * glibc's iconv(1) makes them. Generated from the host glibc (Debian 13,
 * glibc 2.41) by running every code point from U+0080 up through
 * iconv -t CHARSET//TRANSLIT in the C.UTF-8 and C locales, for ISO-8859-1,
 * -2, -7, -8 and -15, CP1251, CP1252, CP1253, CP1256, KOI8-R, CP437,
 * MACINTOSH, GB2312, GBK, EUC-KR, BIG5, EUC-JP, UCS-2LE and ASCII.
 *
 * bic_tl: sorted by code point; utf8 and c index bic_tl_pool for the
 * replacements in a UTF-8 locale and in any other, 0 for none. A pool
 * record is the number of replacements, then for each its length and code
 * points, in glibc's order of preference: the first TO can hold is used.
 * A replacement can be empty (combining marks in a UTF-8 locale).
 *
 * To regenerate or check: scripts/gen-iconv-tables.py translit, or check. */
#ifndef BIC_TRANSLIT_H
#define BIC_TRANSLIT_H

#include "runtime.h"
#include <stddef.h>
#include <stdint.h>

/* The pool record for CP; it begins with 0 when there is no replacement. */
BOS_SHARED const uint16_t *bic_translit (uint32_t cp, int utf8_locale);

#ifdef BOS_BODIES
"""
    body = 'static const uint16_t bic_tl_pool[%d] = {\n%s\n};\n\n' % (len(pool), c_values(pool, '    ', 10))
    body += ('static const struct bic_tl_ent { uint32_t cp; uint16_t utf8, c; } bic_tl[%d] = {\n' % len(rows)
             + '\n'.join('    { 0x%04X, %d, %d },' % r for r in rows) + """
};

BOS_SHARED const uint16_t *
bic_translit (uint32_t cp, int utf8_locale)
{
    size_t lo = 0, hi = sizeof bic_tl / sizeof *bic_tl;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (bic_tl[mid].cp < cp) lo = mid + 1;
        else hi = mid;
    }
    if (lo == sizeof bic_tl / sizeof *bic_tl || bic_tl[lo].cp != cp) return bic_tl_pool;
    return bic_tl_pool + (utf8_locale ? bic_tl[lo].utf8 : bic_tl[lo].c);
}
#endif

#endif
""")
    return head + body


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd == 'sbcs' and len(sys.argv) == 3:
        print('{\n%s\n};' % c_values(sbcs(sys.argv[2]), '    ', 8))
    elif cmd == 'jisx0212':
        print('{\n%s\n};' % '\n'.join('    {\n%s\n    },' % c_values(r, '        ', 10) for r in jisx0212()))
    elif cmd == 'gb-reject' and len(sys.argv) == 3:
        v = gb_reject(sys.argv[2])
        print('[%d] = {\n%s\n};' % (len(v), c_values(v, '    ', 10)))
    elif cmd == 'translit':
        sys.stdout.write(translit_header())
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
        same = open(TRANSLIT_H).read() == translit_header()
        bad += not same
        print('%s  iconv-translit.h' % ('same' if same else 'DIFF'))
        sys.exit(1 if bad else 0)
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
