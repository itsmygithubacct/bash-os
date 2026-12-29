/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* Direct block string printing adapted from OpenBSD hexdump/display.c
   1.25, with a terminating byte reserved after each input block. */
/*
 * Copyright (c) 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* hexdump.c — hexdump(1) compatible builtin.
 *
 *   hexdump [-bcCdovxX] [-e FORMAT] [-f FILE] [-L[WHEN]] [-n LENGTH]
 *           [-s OFFSET] [FILE...]
 *
 * Every display mode is a list of format strings, as in util-linux: the
 * one-letter presets (-b -c -C -d -o -x -X) add their own strings, -e adds
 * one, -f adds one per line of a file, and with none of them the default
 * two-byte hex layout is used (the canonical layout when the command runs
 * as hd).  The input is read in blocks the size of the largest format
 * string; each string in turn is applied to the same block.  A block equal
 * to the one before it prints a single "*" line unless -v is given.  A
 * "%_A" conversion prints only once, after the input ends.
 *
 * A format string is a sequence of units, each [ITER][/BYTES] "TEXT",
 * where TEXT holds printf-style conversions: d i o u x X (1, 2, 4 or 8
 * bytes), e f g E G (4 or 8 bytes), c, s (BYTES or a precision gives the
 * length), %_a/%_A[dox] for the offset, %_c, %_p and %_u for one byte.
 * Color directives (_L[...]) apply to individual conversions.
 *
 * Reads stdin when no FILE is given; `-` is a file name. Multiple FILEs
 * form one stream; -s and -n apply across it.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <sys/stat.h>

#include "loadables.h"
#include "utility-signal.h"
#include "shim-prog-name.h"
#include "gnu-longopt.h"
#include "closed-stdout.h"
#include "own-stdin.h"
#include "finish-output.h"

/* Print-unit kinds: one conversion (or plain text) inside a format unit. */
enum { PR_TEXT, PR_ADDR, PR_CHAR, PR_INT, PR_UINT, PR_DBL, PR_STR,
       PR_C, PR_P, PR_U, PR_PAD };

typedef struct {
    const char *sgr, *text;
    unsigned long long value;
    long long first, last;
    int numeric, negate, range;
} hd_color;

typedef struct {
    char *fmt;          /* printf format: leading text + one conversion */
    hd_color *colors;
    size_t ncolors;
    size_t conv;        /* index of the conversion letter in fmt */
    int kind, bcnt;
    long nospace;       /* index of a trailing blank dropped on the last
                           iteration, or -1 */
} hd_pr;

typedef struct {
    int reps, bcnt, setrep, endonly;
    char *text;         /* the unit's quoted text, escapes applied */
    hd_pr *pr;
    size_t npr;
} hd_fu;

typedef struct {
    hd_fu *fu;
    size_t nfu;
    int bcnt;
} hd_fs;

typedef struct {
    hd_fs *fs;
    size_t nfs;
    int blocksize, color, simple;
    hd_fu *endfu;       /* the last unit holding %_A, printed at the end */
} hd_prog;


static void
hd_prog_free (hd_prog *pg)
{
    for (size_t i = 0; i < pg->nfs; i++) {
        hd_fs *fs = &pg->fs[i];
        for (size_t j = 0; j < fs->nfu; j++) {
            for (size_t k = 0; k < fs->fu[j].npr; k++) {
                free (fs->fu[j].pr[k].fmt);
                free (fs->fu[j].pr[k].colors);
            }
            free (fs->fu[j].pr);
            free (fs->fu[j].text);
        }
        free (fs->fu);
    }
    free (pg->fs);
    memset (pg, 0, sizeof *pg);
}

static const char *
hd_skip_space (const char *p)
{
    while (*p && isspace ((unsigned char) *p)) p++;
    return p;
}

/* Backslash escapes inside a unit's quotes: \a \b \f \n \r \t \v; any
   other escaped character stands for itself. */
static void
hd_unescape (char *s)
{
    char *o = s;
    for (; *s; s++, o++) {
        if (*s != '\\' || !s[1]) { *o = *s; continue; }
        switch (*++s) {
        case 'a': *o = '\a'; break;
        case 'b': *o = '\b'; break;
        case 'f': *o = '\f'; break;
        case 'n': *o = '\n'; break;
        case 'r': *o = '\r'; break;
        case 't': *o = '\t'; break;
        case 'v': *o = '\v'; break;
        default:  *o = *s; break;
        }
    }
    *o = '\0';
}

static int
hd_bad_format (const char *fmt)
{
    builtin_error ("bad format {%s}", fmt);
    return -1;
}

/* Split one format string into units and append it to the program. */
static int
hd_add_format (hd_prog *pg, const char *fmt)
{
    hd_fs *nv = realloc (pg->fs, (pg->nfs + 1) * sizeof *nv);
    if (!nv) { builtin_error ("out of memory"); return -1; }
    pg->fs = nv;
    hd_fs *fs = &pg->fs[pg->nfs++];
    memset (fs, 0, sizeof *fs);

    const char *p = fmt;
    for (;;) {
        p = hd_skip_space (p);
        if (!*p) break;
        hd_fu u;
        memset (&u, 0, sizeof u);
        u.reps = 1;
        if (isdigit ((unsigned char) *p)) {
            char *end;
            errno = 0;
            long n = strtol (p, &end, 10);
            if (errno || n > INT_MAX || (!isspace ((unsigned char) *end) && *end != '/'))
                return hd_bad_format (fmt);
            u.reps = (int) n;
            u.setrep = 1;
            p = hd_skip_space (end + 1);
        }
        if (*p == '/')
            p = hd_skip_space (p + 1);
        if (isdigit ((unsigned char) *p)) {
            char *end;
            errno = 0;
            long n = strtol (p, &end, 10);
            if (errno || n > INT_MAX || !isspace ((unsigned char) *end))
                return hd_bad_format (fmt);
            u.bcnt = (int) n;
            p = hd_skip_space (end + 1);
        }
        if (*p != '"')
            return hd_bad_format (fmt);
        const char *q = strchr (p + 1, '"');
        if (!q)
            return hd_bad_format (fmt);
        u.text = strndup (p + 1, (size_t) (q - p - 1));
        if (!u.text) { builtin_error ("out of memory"); return -1; }
        hd_unescape (u.text);
        p = q + 1;
        hd_fu *fv = realloc (fs->fu, (fs->nfu + 1) * sizeof *fv);
        if (!fv) { free (u.text); builtin_error ("out of memory"); return -1; }
        fs->fu = fv;
        fs->fu[fs->nfu++] = u;
    }
    return 0;
}

/* Bound the two block buffers and leave headroom for signed counts. */
#define HD_MAX_BLOCK (64 * 1024 * 1024)

static int
hd_bad_count (const char *conv, size_t len)
{
    builtin_error ("bad byte count for conversion character %.*s", (int) len, conv);
    return -1;
}

static int
hd_bad_conv (const char *conv, size_t len)
{
    builtin_error ("bad conversion character %%%.*s", (int) len, conv);
    return -1;
}

static int
hd_push_pr (hd_fu *u, hd_pr *pr)
{
    hd_pr *nv = realloc (u->pr, (u->npr + 1) * sizeof *nv);
    if (!nv) { free (pr->fmt); builtin_error ("out of memory"); return -1; }
    u->pr = nv;
    u->pr[u->npr++] = *pr;
    return 0;
}

/* The strings are slices of the format unit, which owns their storage. */
static int
hd_colors (hd_pr *pr, char *spec)
{
    static const struct { const char *name, *sgr; } colors[] = {
        { "black", "30" }, { "red", "31" }, { "green", "32" }, { "brown", "33" },
        { "blue", "34" }, { "magenta", "35" }, { "cyan", "36" }, { "gray", "37" },
        { "darkgray", "1;30" }, { "lightred", "1;31" }, { "lightgreen", "1;32" },
        { "yellow", "1;33" }, { "lightblue", "1;34" }, { "lightmagenta", "1;35" },
        { "lightcyan", "1;36" }, { "white", "1;37" }, { "bold", "1" },
        { "blink", "5" }, { "reverse", "7" }, { "halfbright", "2" },
        { "lightgray", "37" }, { "reset", "0" },
    };
    size_t count = 1;
    for (char *p = spec; *p; p++) if (*p == ',') count++;
    pr->colors = calloc (count, sizeof *pr->colors);
    if (!pr->colors) { builtin_error ("out of memory"); return -1; }
    char *rule;
    while ((rule = strsep (&spec, ","))) {
        hd_color *c = &pr->colors[pr->ncolors];
        memset (c, 0, sizeof *c);
        c->negate = *rule == '!';
        rule += c->negate;
        char *offset = strchr (rule, '@'), *end;
        c->first = -1;
        if (offset) {
            *offset++ = 0;
            c->first = c->last = strtoll (offset, &end, 10);
            if (end == offset && *offset) continue;
            if (*end == '-') {
                char *limit = end + 1;
                c->range = 1;
                c->last = strtoll (limit, &end, 10);
                if (*end || c->first < 0 || c->last < 0) continue;
                if (c->last < c->first) {
                    if (c->first - c->last > 1) return hd_bad_count ("_L", 2);
                    /* An empty range matches either touching conversion. */
                    c->range = 0;
                    c->last = c->first;
                    c->first = c->first > pr->bcnt ? c->first - pr->bcnt : 0;
                }
            }
            if (*end) continue;
        }
        char *value = strchr (rule, ':');
        if (value) {
            *value++ = 0;
            if (*value == '0') {
                c->value = strtoull (value, &end, 0);
                if (*end) continue;
                c->numeric = 1;
            } else {
                size_t bytes = pr->bcnt;
                if (c->range) {
                    unsigned long long span = (unsigned long long) (c->last - c->first) + 1;
                    if (span < bytes) bytes = span;
                    else if (bytes && span % bytes) return hd_bad_count ("_L", 2);
                }
                if (strlen (value) != bytes) return hd_bad_count ("_L", 2);
                c->text = value;
            }
        }
        for (size_t i = 0; i < sizeof colors / sizeof colors[0]; i++)
            if (!strcmp (colors[i].name, rule)) { c->sgr = colors[i].sgr; break; }
        if (c->sgr) pr->ncolors++;
    }
    return 0;
}

static const char *
hd_match_color (const hd_pr *pr, const unsigned char *bp, long long address)
{
    for (size_t i = 0; i < pr->ncolors; i++) {
        const hd_color *c = &pr->colors[i];
        int bytes = pr->bcnt, offset = 0;
        if (c->first >= 0) {
            if (c->range && bytes > 0) {
                /* The range is split into conversion-sized pieces, with
                   a possible shorter last piece. Match a whole piece. */
                if (address > c->last) continue;
                long long delta = c->first >= address ? c->first - address
                                : (bytes - (address - c->first) % bytes) % bytes;
                if (delta >= bytes || delta > c->last - address) continue;
                offset = (int) delta;
                long long left = c->last - address - offset;
                if (left < bytes) bytes = (int) left + 1;
                if (bytes > pr->bcnt - offset) continue;
            } else if (address < c->first || address > c->last) continue;
        }
        int match = 1;
        if (c->numeric) {
            uint64_t value = 0;
            if (pr->kind == PR_ADDR) value = address;
            else {
                if ((size_t) bytes > sizeof value) continue;
                for (int j = 0; j < bytes; j++)
                    value |= (uint64_t) bp[offset + j] << (8 * j);
            }
            match = value == c->value;
        } else if (c->text) match = bp && !memcmp (bp + offset, c->text, bytes);
        if (!(c->numeric || c->text) || match != c->negate) return c->sgr;
    }
    return NULL;
}

/* Break each unit into print units with their byte counts. */
static int
hd_rewrite (hd_prog *pg, hd_fs *fs)
{
    for (size_t i = 0; i < fs->nfu; i++) {
        hd_fu *u = &fs->fu[i];
        int nconv = 0;
        const char *fp = u->text;
        while (*fp) {
            hd_pr pr;
            memset (&pr, 0, sizeof pr);
            pr.nospace = -1;
            const char *p1 = strchr (fp, '%');
            if (!p1) {
                pr.kind = PR_TEXT;
                pr.fmt = strdup (fp);
                if (!pr.fmt) { builtin_error ("out of memory"); return -1; }
                if (hd_push_pr (u, &pr) < 0) return -1;
                break;
            }
            int prec = 0, prec_seen = 0;
            p1++;
            while (*p1 && strchr ("#-+ 0", *p1)) p1++;
            if (isdigit ((unsigned char) *p1) &&
                strtol (p1, (char **) &p1, 10) > HD_MAX_BLOCK)
                return hd_bad_format (u->text);
            if (*p1 == '.') {
                p1++;
                if (isdigit ((unsigned char) *p1)) {
                    long precision = strtol (p1, (char **) &p1, 10);
                    if (precision > HD_MAX_BLOCK) return hd_bad_format (u->text);
                    prec = (int) precision;
                    prec_seen = 1;
                }
            }
            /* With a byte count Debian diagnoses an unfinished conversion
               as %A. Do not scan beyond the end of the format. */
            if (!*p1) return u->bcnt ? hd_bad_conv ("A", 1) : hd_bad_format (u->text);
            const char *p2 = p1 + 1;
            char cs[4] = { *p1, 0, 0, 0 };
            switch (*p1) {
            case 'c':
                pr.kind = PR_CHAR;
                if (u->bcnt > 1) return hd_bad_count (p1, 1);
                pr.bcnt = 1;
                break;
            case 'd': case 'i':
            case 'o': case 'u': case 'x': case 'X':
                pr.kind = strchr ("di", *p1) ? PR_INT : PR_UINT;
                cs[0] = 'l'; cs[1] = 'l'; cs[2] = *p1;
                switch (u->bcnt) {
                case 0: pr.bcnt = 4; break;
                case 1: case 2: case 4: case 8: pr.bcnt = u->bcnt; break;
                default: return hd_bad_count (p1, 1);
                }
                break;
            case 'e': case 'f': case 'g': case 'E': case 'G':
                pr.kind = PR_DBL;
                switch (u->bcnt) {
                case 0: pr.bcnt = 8; break;
                case 4: case 8: pr.bcnt = u->bcnt; break;
                default: return hd_bad_count (p1, 1);
                }
                break;
            case 's':
                pr.kind = PR_STR;
                if (u->bcnt) pr.bcnt = u->bcnt;
                else if (prec_seen) pr.bcnt = prec;
                else {
                    builtin_error ("%%s requires a precision or a byte count");
                    return -1;
                }
                break;
            case '_':
                p2 = p1[1] ? p1 + 2 : p1 + 1;
                switch (p1[1]) {
                case 'A':
                case 'a':
                    if (p1[1] == 'A') { pg->endfu = u; u->endonly = 1; }
                    pr.kind = PR_ADDR;
                    if (!p1[2]) {
                        /* Debian accepts a bare address and emits nothing. */
                        pr.kind = PR_TEXT;
                        pr.fmt = strndup (fp, (size_t) (p1 - fp - 1));
                        if (!pr.fmt) { builtin_error ("out of memory"); return -1; }
                        if (hd_push_pr (u, &pr) < 0) return -1;
                        fp = p2;
                        continue;
                    }
                    if (!strchr ("dox", p1[2]))
                        return hd_bad_conv (p1, p1[2] ? 3 : 2);
                    p2 = p1 + 3;
                    cs[0] = 'l'; cs[1] = 'l'; cs[2] = p1[2];
                    break;
                case 'c': case 'p': case 'u':
                    pr.kind = p1[1] == 'c' ? PR_C : p1[1] == 'p' ? PR_P : PR_U;
                    if (p1[1] == 'p') cs[0] = 'c';
                    if (u->bcnt > 1) return hd_bad_count (p1, 2);
                    pr.bcnt = 1;
                    break;
                default:
                    return hd_bad_conv (p1, p1[1] ? 2 : 1);
                }
                break;
            default:
                return hd_bad_conv (p1, 1);
            }
            char *colors = NULL;
            if (!strncmp (p2, "_L", 2)) {
                char *close = strchr (p2, ']');
                if (!close) return pg->color ? hd_bad_conv ("(null)", 6) : hd_bad_conv ("_L", 2);
                if (pg->color) {
                    char *open = strchr (p2, '[');
                    if (!open || open > close) return hd_bad_conv (close, 1);
                    colors = open + 1;
                    *close = 0;
                }
                p2 = close + 1;
            }
            size_t lead = (size_t) (p1 - fp), cl = strlen (cs);
            pr.fmt = malloc (lead + cl + 1);
            if (!pr.fmt) { builtin_error ("out of memory"); return -1; }
            memcpy (pr.fmt, fp, lead);
            memcpy (pr.fmt + lead, cs, cl + 1);
            pr.conv = lead;
            fp = p2;
            if (pr.kind != PR_ADDR && u->bcnt && nconv++) {
                free (pr.fmt);
                builtin_error ("byte count with multiple conversion characters");
                return -1;
            }
            if (hd_push_pr (u, &pr) < 0) return -1;
            if (colors && hd_colors (&u->pr[u->npr - 1], colors) < 0) return -1;
        }
        if (!u->bcnt)
            for (size_t k = 0; k < u->npr; k++) {
                if (u->pr[k].bcnt > HD_MAX_BLOCK - u->bcnt)
                    return hd_bad_format (u->text);
                u->bcnt += u->pr[k].bcnt;
            }
        if (u->reps > HD_MAX_BLOCK || u->bcnt > HD_MAX_BLOCK ||
            (u->reps && u->bcnt > (HD_MAX_BLOCK - fs->bcnt) / u->reps))
            return hd_bad_format (u->text);
        fs->bcnt += u->bcnt * u->reps;
    }
    if (fs->bcnt > pg->blocksize) pg->blocksize = fs->bcnt;
    return 0;
}

static void
hd_repeat (hd_prog *pg, hd_fs *fs)
{
    /* A string shorter than the block repeats its last unit to fill it
       when that unit has no explicit count; the last iteration of a
       repeated unit drops one trailing blank. */
    for (size_t i = 0; i < fs->nfu; i++) {
        hd_fu *u = &fs->fu[i];
        if (i == fs->nfu - 1 && fs->bcnt < pg->blocksize && !u->setrep && u->bcnt)
            u->reps += (pg->blocksize - fs->bcnt) / u->bcnt;
        if (u->reps > 1 && u->npr) {
            hd_pr *last = &u->pr[u->npr - 1];
            size_t len = strlen (last->fmt);
            if (len && isspace ((unsigned char) last->fmt[len - 1]))
                last->nospace = (long) len - 1;
        }
    }
}

static int
hd_compile (hd_prog *pg)
{
    pg->blocksize = 0;
    for (size_t i = 0; i < pg->nfs; i++)
        if (hd_rewrite (pg, &pg->fs[i]) < 0) return -1;
    for (size_t i = 0; i < pg->nfs; i++)
        hd_repeat (pg, &pg->fs[i]);
    return 0;
}

/* Past the end of the input a conversion prints blanks of its width. */
static void
hd_pad (hd_pr *pr)
{
    char *f = pr->fmt, *o;
    char *pct = strchr (f, '%');
    if (!pct) return;
    o = pct + 1;
    char *s = o;
    while (*s && strchr (" -0+#", *s)) s++;
    size_t conv = pr->conv - (size_t) (s - o);
    memmove (o, s, strlen (s) + 1);
    f[conv] = 's';
    f[conv + 1] = '\0';
    pr->conv = conv;
    pr->kind = PR_PAD;
}

static void
hd_print (hd_pr *pr, const unsigned char *bp, long long address)
{
    static const char *const names[] = {
        "nul", "soh", "stx", "etx", "eot", "enq", "ack", "bel",
        "bs", "ht", "lf", "vt", "ff", "cr", "so", "si",
        "dle", "dc1", "dc2", "dc3", "dc4", "nak", "syn", "etb",
        "can", "em", "sub", "esc", "fs", "gs", "rs", "us",
    };
    const char *sgr = hd_match_color (pr, bp, address);
    if (sgr) printf ("\033[%sm", sgr);
    switch (pr->kind) {
    case PR_TEXT: fputs (pr->fmt, stdout); break;
    case PR_ADDR: printf (pr->fmt, address); break;
    case PR_PAD:  printf (pr->fmt, ""); break;
    case PR_CHAR: printf (pr->fmt, *bp); break;
    case PR_P:    printf (pr->fmt, isprint (*bp) ? *bp : '.'); break;
    case PR_INT: {
        long long v;
        switch (pr->bcnt) {
        case 1: v = (signed char) bp[0]; break;
        case 2: { int16_t x; memcpy (&x, bp, 2); v = x; break; }
        case 4: { int32_t x; memcpy (&x, bp, 4); v = x; break; }
        default: { int64_t x; memcpy (&x, bp, 8); v = x; break; }
        }
        printf (pr->fmt, v);
        break;
    }
    case PR_UINT: {
        unsigned long long v;
        switch (pr->bcnt) {
        case 1: v = bp[0]; break;
        case 2: { uint16_t x; memcpy (&x, bp, 2); v = x; break; }
        case 4: { uint32_t x; memcpy (&x, bp, 4); v = x; break; }
        default: { uint64_t x; memcpy (&x, bp, 8); v = x; break; }
        }
        printf (pr->fmt, v);
        break;
    }
    case PR_DBL:
        if (pr->bcnt == 4) { float x; memcpy (&x, bp, 4); printf (pr->fmt, (double) x); }
        else { double x; memcpy (&x, bp, 8); printf (pr->fmt, x); }
        break;
    case PR_STR:
        /* The count advances the cursor. Only precision limits the text. */
        printf (pr->fmt, (const char *) bp);
        break;
    case PR_C: {
        const char *str = NULL;
        char oct[8];
        switch (*bp) {
        case '\0': str = "\\0"; break;
        case '\a': str = "\\a"; break;
        case '\b': str = "\\b"; break;
        case '\f': str = "\\f"; break;
        case '\n': str = "\\n"; break;
        case '\r': str = "\\r"; break;
        case '\t': str = "\\t"; break;
        case '\v': str = "\\v"; break;
        }
        if (!str && isprint (*bp)) {
            pr->fmt[pr->conv] = 'c';
            printf (pr->fmt, *bp);
        } else {
            if (!str) { snprintf (oct, sizeof oct, "%03o", *bp); str = oct; }
            pr->fmt[pr->conv] = 's';
            printf (pr->fmt, str);
        }
        break;
    }
    case PR_U:
        if (*bp <= 0x1f || *bp == 0x7f) {
            pr->fmt[pr->conv] = 's';
            printf (pr->fmt, *bp == 0x7f ? "del" : names[*bp]);
        } else {
            pr->fmt[pr->conv] = isprint (*bp) ? 'c' : 'x';
            printf (pr->fmt, *bp);
        }
        break;
    }
    if (sgr) fputs ("\033[0m", stdout);
}

/* The input: the operands (or stdin) as one stream, after the skip and
   up to the length limit. */
typedef struct {
    WORD_LIST *files;
    int use_stdin, done;
    FILE *cur, *stdin_f;
    const char *name, *stdin_name;
    long long skip, length;    /* length -1 = unlimited */
    long long skipped;
    int rc, opened;            /* opened: some input was there */
} hd_in;

/* Repeated '-' operands share this stream. */
static FILE *
hd_open_stdin (void)
{
    FILE *in = bos_own_stdin ();
    if (!in) builtin_error ("%s: %s", bos_shim_prog_name ("hexdump"), strerror (errno));
    return in;
}

/* Seek SKIP bytes ahead. A pipe cannot seek: util-linux reports that
   instead of reading the bytes off. Returns the number skipped, or -1. */
static long long
hd_skip_bytes (FILE *f, const char *name, long long skip)
{
    struct stat st;
    if (fstat (fileno (f), &st) == 0 && S_ISREG (st.st_mode)) {
        off_t pos = ftello (f);
        if (pos >= 0) {
            off_t remaining = st.st_size > pos ? st.st_size - pos : 0;
            if (skip > remaining)
                skip = remaining;
        }
    }
    if (fseeko (f, (off_t) skip, SEEK_CUR) == 0)
        return skip;
    builtin_error ("%s: %s", name, strerror (errno));
    return -1;
}

/* Open the next operand; 0 when there is none left. */
static int
hd_in_next (hd_in *in)
{
    for (;;) {
        if (in->cur && in->cur != in->stdin_f) fclose (in->cur);
        in->cur = NULL;
        const char *path;
        if (in->use_stdin) { in->use_stdin = 0; path = NULL; }
        else if (in->files) { path = in->files->word->word; in->files = in->files->next; }
        else return 0;
        if (!path) {
            if (!in->stdin_f) in->stdin_f = hd_open_stdin ();
            in->cur = in->stdin_f;
            if (!in->cur) { in->opened = 1; continue; }
        } else if (!(in->cur = fopen (path, "rb"))) {
            builtin_error ("%s: %s", path, strerror (errno));
            in->rc = EXECUTION_FAILURE;
            continue;
        }
        in->name = path ? path : in->stdin_name;
        in->opened = 1;
        if (in->skip > 0) {
            long long got = hd_skip_bytes (in->cur, path ? path : "stdin", in->skip);
            if (got < 0) {
                in->rc = EXECUTION_FAILURE;
                if (in->cur && in->cur != in->stdin_f)
                    fclose (in->cur);
                in->cur = NULL;
                return 0;
            }
            in->skip -= got;
            in->skipped += got;
        }
        return 1;
    }
}

/* Read up to @n bytes; fewer only at the end of all input. */
static size_t
hd_in_read (hd_in *in, unsigned char *buf, size_t n)
{
    size_t have = 0;
    while (have < n && !in->done) {
        if (in->length == 0) { in->done = 1; break; }
        if (!in->cur && !hd_in_next (in)) { in->done = 1; break; }
        size_t want = n - have;
        if (in->length > 0 && (long long) want > in->length) want = (size_t) in->length;
        size_t got = bos_fread (buf + have, 1, want, in->cur);
        if (got == 0) {
            if (ferror (in->cur)) builtin_error ("%s: %s", in->name, strerror (errno));
            if (in->cur != in->stdin_f) fclose (in->cur);
            in->cur = NULL;
            continue;
        }
        have += got;
        if (in->length > 0) in->length -= (long long) got;
    }
    return have;
}

static void
hd_in_close (hd_in *in)
{
    if (in->cur && in->cur != in->stdin_f) fclose (in->cur);
    in->cur = NULL;
    if (in->stdin_f) {
        /* A bounded read may leave buffered bytes. Synchronize seekable
           stdin with the shell's shared file offset before closing our dup. */
        fflush (in->stdin_f);
        fclose (in->stdin_f);
    }
    in->stdin_f = NULL;
}

/* The two common layouts can write a complete row in one call. Keep
   squeezing, skipping and final offsets in the general display loop. */
static void
hd_simple (int layout, long long address, const unsigned char *data, size_t n)
{
    static const char digit[] = "0123456789abcdef";
    char row[96];
    int canonical = layout == 'C';
    char *p = row + snprintf (row, sizeof row, "%0*llx", canonical ? 8 : 7,
                              (unsigned long long) address);
    if (canonical) *p++ = ' ';
    for (size_t i = 0; i < 16;) {
        *p++ = ' ';
        if (canonical) {
            if (i == 8) *p++ = ' ';
            *p++ = i < n ? digit[data[i] >> 4] : ' ';
            *p++ = i < n ? digit[data[i] & 15] : ' ';
            i++;
        } else {
            uint16_t word;
            memcpy (&word, data + i, sizeof word);
            for (int shift = 12; shift >= 0; shift -= 4)
                *p++ = i < n ? digit[(word >> shift) & 15] : ' ';
            i += 2;
        }
    }
    if (canonical) {
        memcpy (p, "  |", 3);
        p += 3;
        for (size_t i = 0; i < n; i++)
            *p++ = isprint (data[i]) ? data[i] : '.';
        *p++ = '|';
    }
    *p++ = '\n';
    fwrite (row, 1, (size_t) (p - row), stdout);
}

/* Run the program over the input. */
static void
hd_display (hd_prog *pg, hd_in *in, int verbose)
{
    enum { SQ_FIRST, SQ_WAIT, SQ_DUP, SQ_ALL } sq = verbose ? SQ_ALL : SQ_FIRST;
    size_t bs = (size_t) pg->blocksize;
    if (bs == 0) return;
    unsigned char *cur = calloc (1, bs + 1), *sav = calloc (1, bs + 1);
    if (!cur || !sav) { free (cur); free (sav); in->rc = EXECUTION_FAILURE; builtin_error ("out of memory"); return; }
    long long address = -1, eaddress = -1;

    for (;;) {
        if (bos_stopped () || ferror (stdout)) break;
        /* Fetch the next block to show. */
        if (address < 0) {
            /* The first block: the skip happens as the input opens. */
            address = 0;
        } else {
            unsigned char *t = cur; cur = sav; sav = t;
            address += (long long) bs;
        }
        size_t got;
        int show = 0;
        for (;;) {
            got = hd_in_read (in, cur, bs);
            if (address == 0 && in->skipped) address = in->skipped;
            if (got < bs) break;
            if (sq == SQ_ALL || sq == SQ_FIRST || memcmp (cur, sav, bs) != 0) {
                if (sq == SQ_DUP || sq == SQ_FIRST) sq = SQ_WAIT;
                show = 1;
                break;
            }
            if (sq == SQ_WAIT) fputs ("*\n", stdout);
            sq = SQ_DUP;
            address += (long long) bs;
        }
        if (!show) {
            if (got == 0) break;
            memset (cur + got, 0, bs - got);
            eaddress = address + (long long) got;
        }

        if (pg->simple && pg->nfs == (pg->simple == 'C' ? 3u : 2u)) {
            hd_simple (pg->simple, address, cur, got);
            if (!show) break;
            continue;
        }
        for (size_t i = 0; i < pg->nfs; i++) {
            hd_fs *fs = &pg->fs[i];
            const unsigned char *bp = cur;
            long long a = address, rem = (long long) bs;
            for (size_t j = 0; j < fs->nfu; j++) {
                hd_fu *u = &fs->fu[j];
                if (u->endonly) break;
                for (int cnt = u->reps; cnt && rem >= 0 && !ferror (stdout) && !bos_stopped (); cnt--) {
                    for (size_t k = 0; k < u->npr; k++) {
                        hd_pr *pr = &u->pr[k];
                        if (pr->bcnt > rem) break;
                        if (eaddress >= 0 && a >= eaddress
                            && pr->kind != PR_TEXT && pr->kind != PR_PAD)
                            hd_pad (pr);
                        if (cnt == 1 && pr->nospace >= 0) {
                            char save = pr->fmt[pr->nospace];
                            pr->fmt[pr->nospace] = '\0';
                            hd_print (pr, bp, a);
                            pr->fmt[pr->nospace] = save;
                        } else
                            hd_print (pr, bp, a);
                        a += pr->bcnt;
                        rem -= pr->bcnt;
                        if (rem < 0) break;
                        bp += pr->bcnt;
                    }
                }
            }
        }
        if (!show) {
            /* The partial block was the last one. */
            address = eaddress;
            break;
        }
    }

    if (pg->endfu) {
        long long end = eaddress >= 0 ? eaddress : (address < 0 ? in->skipped : address);
        if (end > 0)
            for (size_t k = 0; k < pg->endfu->npr; k++) {
                hd_pr *pr = &pg->endfu->pr[k];
                if (pr->kind == PR_ADDR) hd_print (pr, NULL, end);
                else if (pr->kind == PR_TEXT) fputs (pr->fmt, stdout);
            }
    }
    free (cur);
    free (sav);
}

/* A size the way util-linux reads one: a number (decimal, 0x hex or 0
   octal) with an optional K, M, G, T, P or E suffix, which means powers
   of 1024 alone or with "iB" and powers of 1000 with "B". */
static int
hd_parse_size (const char *s, long long *out, const char *what)
{
    const char *p = s;
    errno = 0;
    while (isspace ((unsigned char) *p)) p++;
    if (!isdigit ((unsigned char) *p)) goto bad;
    errno = 0;
    char *end;
    unsigned long long v = strtoull (p, &end, 0);
    if (errno || end == p) goto bad;
    if (*end) {
        static const char units[] = "KMGTPE";
        const char *u = strchr (units, toupper ((unsigned char) *end));
        if (!u || !*end) goto bad;
        int power = (int) (u - units) + 1;
        unsigned long long base = 1024;
        if (!end[1]) ;
        else if (!strcmp (end + 1, "iB")) ;
        else if (!strcmp (end + 1, "B")) base = 1000;
        else goto bad;
        for (int i = 0; i < power; i++) {
            if (v > ULLONG_MAX / base) { errno = ERANGE; goto bad; }
            v *= base;
        }
    }
    if (v > (unsigned long long) LLONG_MAX) { errno = ERANGE; goto bad; }
    *out = (long long) v;
    return 0;
bad:
    builtin_error ("failed to parse %s: '%s': %s", what, s,
                   strerror (errno == ERANGE ? ERANGE : EINVAL));
    return -1;
}

/* Add each non-blank, non-comment line of FILE as a format string. */
static int
hd_add_format_file (hd_prog *pg, const char *path)
{
    FILE *f = fopen (path, "r");
    if (!f) {
        builtin_error ("can't read %s: %s", path, strerror (errno));
        return -1;
    }
    char *line = NULL;
    size_t cap = 0;
    int rc = 0;
    while (getline (&line, &cap, f) != -1) {
        const char *p = hd_skip_space (line);
        if (!*p || *p == '#') continue;
        if (hd_add_format (pg, p) < 0) { rc = -1; break; }
    }
    free (line);
    fclose (f);
    return rc;
}

static const char hd_fmt_offset7[] = "\"%07.7_Ax\n\"";

static int
hd_add_canonical (hd_prog *pg)
{
    return hd_add_format (pg, "\"%08.8_Ax\n\"") < 0
        || hd_add_format (pg, "\"%08.8_ax  \" 8/1 \"%02x \" \"  \" 8/1 \"%02x \" ") < 0
        || hd_add_format (pg, "\"  |\" 16/1 \"%_p\" \"|\\n\"") < 0 ? -1 : 0;
}

extern int bt_compiled_lookup (const char *, const char *, int *, int32_t *, char **, int *)
    __attribute__ ((weak));

static int
hd_auto_color (void)
{
    const char *term = getenv ("TERM");
    int32_t colors = 0;
    if (!isatty (STDOUT_FILENO) || !term || !*term) return 0;
    if (bt_compiled_lookup && bt_compiled_lookup (term, "colors", NULL, &colors, NULL, NULL) >= 0)
        return colors > 1;
    return !strncmp (term, "xterm", 5) || !strncmp (term, "screen", 6)
        || !strncmp (term, "tmux", 4) || !strncmp (term, "rxvt", 4)
        || !strcmp (term, "linux") || !strcmp (term, "ansi");
}

/* One option, short or long: 0 to go on, 1 when --help or --version
   was printed, -1 on an error. */
static int
hd_option (hd_prog *pg, long long *limit, long long *skip, int *verbose,
           int c, const char *arg)
{
    const char *preset = NULL;
    switch (c) {
    case 'h':
        builtin_help ();
        return 1;
    case 'V': puts ("hexdump 1.0 (bash-loadable)"); return 1;
    case 'C':
        if (!pg->nfs) pg->simple = 'C';
        return hd_add_canonical (pg);
    case 'v': *verbose = 1; return 0;
    case 'n': return hd_parse_size (arg, limit, "length");
    case 's': return hd_parse_size (arg, skip, "offset");
    case 'e': return hd_add_format (pg, arg);
    case 'f': return hd_add_format_file (pg, arg);
    case 'L':
        if (arg && *arg == '=') arg++;
        if (arg && strcmp (arg, "auto") && strcmp (arg, "never") && strcmp (arg, "always")) {
            builtin_error ("unsupported color mode: '%s'", arg);
            return -1;
        }
        pg->color = !arg || !strcmp (arg, "auto") ? hd_auto_color ()
                                                 : !strcmp (arg, "always");
        return 0;
    case 'b': preset = "\"%07.7_ax \" 16/1 \"%03o \" \"\\n\""; break;
    case 'c': preset = "\"%07.7_ax \" 16/1 \"%3_c \" \"\\n\""; break;
    case 'd': preset = "\"%07.7_ax \" 8/2 \"  %05u \" \"\\n\""; break;
    case 'o': preset = "\"%07.7_ax \" 8/2 \" %06o \" \"\\n\""; break;
    case 'x': preset = "\"%07.7_ax \" 8/2 \"   %04x \" \"\\n\""; break;
    case 'X': preset = "\"%07.7_ax \" 16/1 \" %02x \" \"\\n\""; break;
    default: return -1;
    }
    return hd_add_format (pg, hd_fmt_offset7) < 0 || hd_add_format (pg, preset) < 0 ? -1 : 0;
}

/* hd is hexdump -C, and its hints name hd. */
static const char *
hd_name (void)
{
    return this_command_name && !strcmp (this_command_name, "hd") ? "hd" : "hexdump";
}

int
hexdump_builtin (WORD_LIST *list)
{
    hd_prog pg;
    memset (&pg, 0, sizeof pg);
    pg.color = !getenv ("NO_COLOR") && hd_auto_color ();
    long long limit = -1, skip = 0;
    int verbose = 0;

    /* Options as getopt takes them: clusters of one-letter flags
       ("-Cv", "-vC"), an option's argument attached ("-n4", "-ve FMT"'s
       "-eFMT") or in the next word, and the long names of the util-linux
       manual, by any unambiguous prefix, with "=VALUE" or the next word.
       -L and --color take a value only when attached.  Options may follow
       the operands, as getopt_long permutes them ("hexdump -C FILE -n 4"),
       unless POSIXLY_CORRECT is set; "--" ends the options. Errors exit 1. */
    static const struct bos_longopt hd_long[] = {
        { "one-byte-octal", BOS_NO_ARG, 'b' }, { "one-byte-hex", BOS_NO_ARG, 'X' },
        { "one-byte-char", BOS_NO_ARG, 'c' }, { "canonical", BOS_NO_ARG, 'C' },
        { "two-bytes-decimal", BOS_NO_ARG, 'd' }, { "two-bytes-octal", BOS_NO_ARG, 'o' },
        { "two-bytes-hex", BOS_NO_ARG, 'x' }, { "format", BOS_REQ_ARG, 'e' },
        { "format-file", BOS_REQ_ARG, 'f' }, { "color", BOS_OPT_ARG, 'L' },
        { "length", BOS_REQ_ARG, 'n' }, { "skip", BOS_REQ_ARG, 's' },
        { "no-squeezing", BOS_NO_ARG, 'v' }, { "help", BOS_NO_ARG, 'h' },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    int r = 0;
    int posix = getenv ("POSIXLY_CORRECT") != NULL;
    WORD_LIST *ops = NULL, **ops_tail = &ops;
    /* util-linux names standard input after the word before the operands. */
    const char *last_word = bos_shim_prog_name ("hexdump");
    while (list) {
        const char *w = list->word->word;
        if (w[0] != '-' || !w[1]) {
            if (posix) break;
            *ops_tail = make_word_list (make_bare_word (w), NULL);
            ops_tail = &(*ops_tail)->next;
            list = list->next;
            continue;
        }
        last_word = w;
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (w[1] == '-') {
            /* Read just this option. The outer loop tracks the original
               words for stdin diagnostics and gathers file operands. */
            bos_getopt g;
            bos_getopt_init (&g, bos_shim_prog_name (hd_name ()), "", hd_long, list->next);
            int c = bos_getopt_long (&g, w);
            if (c == BOS_OPT_ERROR) {
                hd_prog_free (&pg);
                dispose_words (ops);
                return EXECUTION_FAILURE;
            }
            r = hd_option (&pg, &limit, &skip, &verbose, c, g.optarg);
            if (r != 0) break;
            list = g.next;
            continue;
        }
        for (const char *cp = w + 1; *cp; cp++) {
            const char *arg = NULL;
            if (!strchr ("bcCdoxXvhefnsLV", *cp)) {
                bos_shim_bad_option (w, (unsigned char) *cp, hd_name ());
                hd_prog_free (&pg);
                dispose_words (ops);
                return EXECUTION_FAILURE;
            }
            if (*cp == 'L') {
                if (cp[1]) arg = cp + 1;
            } else if (strchr ("efns", *cp)) {
                if (cp[1]) arg = cp + 1;
                else if (list->next) { list = list->next; arg = list->word->word; }
                else {
                    bos_shim_missing_arg ("-", *cp, hd_name ());
                    hd_prog_free (&pg);
                    dispose_words (ops);
                    return EXECUTION_FAILURE;
                }
            }
            r = hd_option (&pg, &limit, &skip, &verbose, *cp, arg);
            if (r != 0 || arg) break;
        }
        if (r != 0) break;
        last_word = list->word->word;
        list = list->next;
    }
    if (r != 0) {
        hd_prog_free (&pg);
        dispose_words (ops);
        return r < 0 ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
    }

    if (pg.nfs == 0) {
        /* Run as hd, the default is the canonical layout. The shim
           variable is unset for a builtin named hd, so the command name
           selects that layout as well as a display name of hd. */
        const char *self = bos_shim_prog_name ("hexdump");
        if ((self && !strcmp (self, "hd"))
            || (this_command_name && !strcmp (this_command_name, "hd")))
            pg.simple = 'C', r = hd_add_canonical (&pg);
        else {
            pg.simple = 'x';
            r = hd_add_format (&pg, hd_fmt_offset7) < 0
                || hd_add_format (&pg, "\"%07.7_ax \" 8/2 \"%04x \" \"\\n\"") < 0 ? -1 : 0;
        }
    }
    if (r < 0 || hd_compile (&pg) < 0) {
        hd_prog_free (&pg);
        dispose_words (ops);
        return EXECUTION_FAILURE;
    }

    /* The operands after "--" (or the first one, with POSIXLY_CORRECT)
       follow those gathered among the options. */
    if (list)
        *ops_tail = copy_word_list (list);

    hd_in in;
    memset (&in, 0, sizeof in);
    in.files = ops;
    in.use_stdin = ops == NULL;
    in.stdin_name = last_word;
    in.skip = skip;
    in.length = limit;
    in.rc = EXECUTION_SUCCESS;
    int held = bos_hold_stdout ();
    hd_display (&pg, &in, verbose);
    if (!in.opened && in.rc != EXECUTION_SUCCESS)
        builtin_error ("all input file arguments failed");
    hd_in_close (&in);
    if (!held) in.rc = bos_finish_output (in.rc);
    bos_release_stdout (held);
    hd_prog_free (&pg);
    dispose_words (ops);
    return in.rc;
}

char *hexdump_doc[] = {
    "Show the bytes of files in hexadecimal, decimal, octal or as characters.",
    "",
    "    -b, --one-byte-octal     octal bytes, sixteen to a line",
    "    -X, --one-byte-hex       hexadecimal bytes, sixteen to a line",
    "    -c, --one-byte-char      bytes as characters or C escapes",
    "    -C, --canonical          hexadecimal bytes beside their text",
    "    -d, --two-bytes-decimal  unsigned decimal two-byte words",
    "    -o, --two-bytes-octal    octal two-byte words",
    "    -x, --two-bytes-hex      hexadecimal two-byte words",
    "    -e, --format FORMAT      show the data with FORMAT",
    "    -f, --format-file FILE   take formats from FILE, one per line",
    "    -L, --color[=WHEN]       apply color rules in format strings",
    "    -n, --length LENGTH      read at most LENGTH bytes",
    "    -s, --skip OFFSET        start OFFSET bytes into the input",
    "    -v, --no-squeezing       print repeated lines instead of '*'",
    "    -h, --help               show this help",
    "    -V, --version            show the version",
    "",
    "Several layouts may be given; each is applied to every block of input.",
    "With none, two-byte hexadecimal words are shown (the canonical layout",
    "when run as hd).  LENGTH and OFFSET take K, M, G... suffixes (1024)",
    "or KB, MB, GB... (1000).  Reads stdin when no FILE is given.",
    (char *)NULL
};

struct builtin hexdump_struct = {
    "hexdump",
    hexdump_builtin,
    BUILTIN_ENABLED,
    hexdump_doc,
    "hexdump [options] [FILE...]",
    0
};
