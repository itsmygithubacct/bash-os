/* SPDX-License-Identifier: MIT */
/* vi-regex.h: the regular expressions of vi's search and :substitute.
 *
 * A pattern is compiled into a small program which a backtracking matcher
 * runs over the text of a line, with the following lines added when the
 * pattern asks for them (\n and the \_x forms). The alternatives are tried
 * in order, as vim documents it. States that failed are remembered, so an
 * ordinary pattern takes time in proportion to the text; only patterns with
 * back references or lookaround can be slower, and those stop with an error
 * after a fixed number of steps instead of running on.
 *
 * What is not supported is refused by vr_compile() with a message: \%V, \Z
 * and equivalence classes.
 */
#ifndef BOS_VI_REGEX_H
#define BOS_VI_REGEX_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

#define VR_GROUPS 10
#define VR_ZS 20                /* slot set by \zs */
#define VR_ZE 21                /* slot set by \ze */
#define VR_SLOTS 22             /* slots before the loop slots */
#define VR_PROG_MAX 200000
#define VR_NEST_MAX 200
#define VR_STEPS_MAX 200000000ull
#define VR_STACK_MAX 40000000u  /* entries */

enum {
    VR_CHAR, VR_ANY, VR_SET, VR_NL, VR_BOL, VR_EOL, VR_BOW, VR_EOW, VR_BOF,
    VR_EOF, VR_CURSOR, VR_LNUM, VR_COL, VR_VCOL, VR_MARK, VR_SAVE, VR_SPLIT,
    VR_JMP, VR_REP, VR_LOOP, VR_CHECK, VR_BACKREF, VR_LOOK, VR_END, VR_MATCH
};

/* Kinds of lookaround, in x of VR_LOOK. */
enum { VR_AHEAD, VR_NOT_AHEAD, VR_BEHIND, VR_NOT_BEHIND, VR_ATOMIC };

typedef struct { uint32_t lo, hi; } vr_range;

typedef struct {
    vr_range *r;
    int n, cap;
    char cls[24];               /* class letters that also belong to the set */
    int ncls;
    int negate;
    int nl;                     /* also matches the end of a line */
} vr_set;

typedef struct {
    int op;
    int x, y;                   /* jump offsets are relative */
    int min, max;               /* VR_REP; max -1: no limit */
    int greedy;
} vr_ins;

typedef struct {
    vr_ins *p;
    int n, cap;
    vr_set *sets;
    int nsets, capsets;
    int slots;
    int icase;
    int multiline;              /* can match the end of a line */
    int look;                   /* lookaround or back reference inside */
    char err[160];
} vr_prog;

typedef struct {
    int utf8;                   /* text is UTF-8, else single bytes */
    int icase, scase, magic;
    int cpo_l;                  /* 'cpoptions' has l: \t in [] is literal */
    const char *iskeyword;      /* extra: 1 when 192-255 are letters */
    const char *tilde;          /* the previous substitute string, for ~ */
    size_t tilde_len;
} vr_opts;

/* The text: the first line, a newline, and more lines on request. */
typedef struct {
    char *buf;
    size_t len, cap;
    size_t *start;              /* offset of each line in buf */
    size_t nlines, caplines;
    size_t first;               /* line number of the first line */
    size_t cur_l, cur_c;        /* the cursor, for \%# */
    int utf8;
    int isk_latin1;
    /* Give line LNUM, or NULL when there is none. */
    const char *(*line) (void *, size_t lnum, size_t *n);
    size_t (*mark) (void *, int name, size_t *col);
    void *arg;
} vr_text;

typedef struct { size_t start[VR_GROUPS], end[VR_GROUPS]; } vr_match;
#define VR_NONE ((size_t) -1)

/* ---- characters --------------------------------------------------- */

static inline int
vr_decode (int utf8, const char *s, size_t n, uint32_t *c)
{
    unsigned char a = (unsigned char) s[0];
    if (!utf8 || a < 0x80 || n < 2) { *c = a; return 1; }
    int len = a >= 0xf0 ? 4 : a >= 0xe0 ? 3 : a >= 0xc0 ? 2 : 1;
    if (len == 1 || (size_t) len > n) { *c = a; return 1; }
    uint32_t v = a & (0x7f >> len);
    for (int i = 1; i < len; i++) {
        if (((unsigned char) s[i] & 0xc0) != 0x80) { *c = a; return 1; }
        v = v << 6 | ((unsigned char) s[i] & 0x3f);
    }
    *c = v;
    return len;
}

static inline int
vr_encode (int utf8, uint32_t c, char *s)
{
    if (!utf8 || c < 0x80) { s[0] = (char) c; return 1; }
    if (c < 0x800) {
        s[0] = (char) (0xc0 | c >> 6); s[1] = (char) (0x80 | (c & 0x3f));
        return 2;
    }
    if (c < 0x10000) {
        s[0] = (char) (0xe0 | c >> 12);
        s[1] = (char) (0x80 | (c >> 6 & 0x3f));
        s[2] = (char) (0x80 | (c & 0x3f));
        return 3;
    }
    s[0] = (char) (0xf0 | (c >> 18 & 7)); s[1] = (char) (0x80 | (c >> 12 & 0x3f));
    s[2] = (char) (0x80 | (c >> 6 & 0x3f)); s[3] = (char) (0x80 | (c & 0x3f));
    return 4;
}

static inline uint32_t
vr_lower (int utf8, uint32_t c)
{
    if (c < 0x80) return c >= 'A' && c <= 'Z' ? c + 32 : c;
    if (utf8) return (uint32_t) towlower ((wint_t) c);
    return (c >= 0xc0 && c <= 0xde && c != 0xd7) ? c + 32 : c;
}

static inline uint32_t
vr_upper (int utf8, uint32_t c)
{
    if (c < 0x80) return c >= 'a' && c <= 'z' ? c - 32 : c;
    if (utf8) return (uint32_t) towupper ((wint_t) c);
    return (c >= 0xe0 && c <= 0xfe && c != 0xf7) ? c - 32 : c;
}

/* 'iskeyword': letters, digits, _ and, without 'compatible', 192-255. */
static inline int
vr_iskeyword (int utf8, int latin1, uint32_t c)
{
    if (c < 0x80)
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '_';
    if (c < 0x100)
        return (c >= 0xc0 && (latin1 || (c != 0xd7 && c != 0xf7)))
            || c == 0xb5 || c == 0xaa || c == 0xba;
    if (!utf8) return 0;
    return iswalnum ((wint_t) c) || (c >= 0x3040 && !iswpunct ((wint_t) c)
                                     && !iswspace ((wint_t) c));
}

static int
vr_class (const vr_text *t, char cls, uint32_t c)
{
    int lower = c >= 'a' && c <= 'z', upper = c >= 'A' && c <= 'Z';
    int digit = c >= '0' && c <= '9';
    switch (cls) {
    case 's': return c == ' ' || c == '\t';
    case 'd': return digit;
    case 'x': return digit || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    case 'o': return c >= '0' && c <= '7';
    case 'w': return lower || upper || digit || c == '_';
    case 'h': return lower || upper || c == '_';
    case 'a': return lower || upper;
    /* 'ignorecase' does not count for classes. */
    case 'l': return lower;
    case 'u': return upper;
    case 'i': case 'I':
        if (cls == 'I' && digit) return 0;
        return lower || upper || digit || c == '_' || (c >= 0xc0 && c <= 0xff);
    case 'k': case 'K':
        if (cls == 'K' && digit) return 0;
        return vr_iskeyword (t->utf8, t->isk_latin1, c);
    case 'f': case 'F':
        if (cls == 'F' && digit) return 0;
        return lower || upper || digit || c >= 0xa0
            || (c && c < 0x80 && strchr ("/.-_+,#$%~=", (int) c));
    case 'p': case 'P':
        if (cls == 'P' && digit) return 0;
        return (c >= 0x20 && c < 0x7f) || c >= 0xa0;
    /* bracket classes */
    case 1: return lower || upper || digit;             /* alnum */
    case 2: return (c >= 9 && c <= 13) || c == ' ';     /* space */
    case 3: return c < 0x20 || c == 0x7f;               /* cntrl */
    case 4: return c > 0x20 && c < 0x7f;                /* graph */
    case 5: return c > 0x20 && c < 0x7f && !lower && !upper && !digit; /* punct */
    case 6: return lower || (c >= 0x80 && t->utf8 && iswlower ((wint_t) c)); /* lower */
    case 7: return upper || (c >= 0x80 && t->utf8 && iswupper ((wint_t) c)); /* upper */
    }
    return 0;
}

static int
vr_in_set (const vr_text *t, const vr_set *s, uint32_t c, int icase)
{
    int in = 0;
    uint32_t v[3] = { c, 0, 0 };
    int nv = 1;
    if (icase) {
        v[1] = vr_lower (t->utf8, c);
        v[2] = vr_upper (t->utf8, c);
        nv = 3;
    }
    for (int k = 0; k < nv && !in; k++)
        for (int i = 0; i < s->n && !in; i++)
            in = v[k] >= s->r[i].lo && v[k] <= s->r[i].hi;
    for (int i = 0; i < s->ncls && !in; i++) {
        char k = s->cls[i];
        /* Upper case letters above 'Z' + 1 mean the complement (\D, \W). */
        in = (k & 0x80) ? !vr_class (t, (char) (k & 0x7f), c)
                        : vr_class (t, k, c);
    }
    return s->negate ? !in : in;
}

/* ---- compiler ----------------------------------------------------- */

typedef struct {
    const char *s, *e;
    vr_prog *g;
    vr_opts o;
    int magic;                  /* 0 \V, 1 \M, 2 \m, 3 \v */
    int groups;
    int depth;
    int start;                  /* ^ and * are special or literal here */
    int in_tilde;
} vr_parser;

/* Result of vr_token(): a literal character, or a special one. */
typedef struct { int special; uint32_t c; const char *next; } vr_tok;

static int
vr_fail (vr_parser *p, const char *msg)
{
    if (!p->g->err[0]) snprintf (p->g->err, sizeof p->g->err, "%s", msg);
    return -1;
}

static vr_tok
vr_token (vr_parser *p)
{
    vr_tok t = { 0, 0, NULL };
    for (;;) {
        if (p->s >= p->e) { t.special = -1; t.next = p->s; return t; }
        if (*p->s == '\\' && p->s + 1 < p->e && strchr ("vmMV", p->s[1]) && p->s[1]) {
            p->magic = p->s[1] == 'v' ? 3 : p->s[1] == 'm' ? 2 : p->s[1] == 'M' ? 1 : 0;
            p->s += 2;
            continue;
        }
        if (*p->s == '\\' && p->s + 1 < p->e && (p->s[1] == 'c' || p->s[1] == 'C')) {
            p->s += 2;
            continue;
        }
        break;
    }
    int esc = 0;
    const char *s = p->s;
    if (*s == '\\' && s + 1 < p->e) { esc = 1; s++; }
    uint32_t c;
    int n = vr_decode (p->o.utf8, s, (size_t) (p->e - s), &c);
    t.c = c;
    t.next = s + n;
    if (c >= 0x80 || c == 0) return t;
    int word = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '_';
    if (word)
        t.special = esc;
    else if (p->magic == 3)
        t.special = !esc && strchr ("^$.*[~+=?{@%()|&<>", (int) c) != NULL;
    else {
        const char *plain = p->magic == 2 ? "^$.*[~" : p->magic == 1 ? "^$" : "^$";
        t.special = strchr (plain, (int) c) ? !esc
                  : esc && strchr (".*[~+=?{@%()|&<>", (int) c) != NULL;
        if (p->magic < 2 && strchr (".*[~", (int) c)) t.special = esc;
    }
    return t;
}

static int
vr_emit (vr_parser *p, int op, int x, int y)
{
    vr_prog *g = p->g;
    if (g->n >= VR_PROG_MAX) return vr_fail (p, "E339: Pattern too long");
    if (g->n == g->cap) {
        g->cap = g->cap ? g->cap * 2 : 32;
        g->p = xrealloc (g->p, (size_t) g->cap * sizeof *g->p);
    }
    vr_ins i = { op, x, y, 0, 0, 1 };
    g->p[g->n] = i;
    return g->n++;
}

/* Make room for one instruction at AT, before the code of a piece. */
static int
vr_insert (vr_parser *p, int at, int op, int x, int y)
{
    if (vr_emit (p, op, x, y) < 0) return -1;
    vr_prog *g = p->g;
    vr_ins i = g->p[g->n - 1];
    memmove (g->p + at + 1, g->p + at, (size_t) (g->n - 1 - at) * sizeof *g->p);
    g->p[at] = i;
    return 0;
}

static int
vr_new_set (vr_parser *p)
{
    vr_prog *g = p->g;
    if (g->nsets == g->capsets) {
        g->capsets = g->capsets ? g->capsets * 2 : 8;
        g->sets = xrealloc (g->sets, (size_t) g->capsets * sizeof *g->sets);
    }
    memset (&g->sets[g->nsets], 0, sizeof *g->sets);
    return g->nsets++;
}

static void
vr_add_range (vr_set *s, uint32_t lo, uint32_t hi)
{
    if (s->n == s->cap) {
        s->cap = s->cap ? s->cap * 2 : 8;
        s->r = xrealloc (s->r, (size_t) s->cap * sizeof *s->r);
    }
    s->r[s->n].lo = lo;
    s->r[s->n++].hi = hi;
}

static void
vr_add_class (vr_set *s, int c)
{
    for (int i = 0; i < s->ncls; i++) if (s->cls[i] == (char) c) return;
    if (s->ncls < (int) sizeof s->cls) s->cls[s->ncls++] = (char) c;
}

/* A number after \%d, \%x and the like, or in [] after \d, \x. */
static const char *
vr_codepoint (const char *s, const char *e, int kind, uint32_t *out)
{
    int base = kind == 'd' ? 10 : kind == 'o' ? 8 : 16;
    int max = kind == 'd' ? 10 : kind == 'o' ? 4 : kind == 'x' ? 2 : kind == 'u' ? 4 : 8;
    uint64_t v = 0;
    int n = 0;
    while (s < e && n < max) {
        int d = *s >= '0' && *s <= '9' ? *s - '0'
              : *s >= 'a' && *s <= 'f' ? *s - 'a' + 10
              : *s >= 'A' && *s <= 'F' ? *s - 'A' + 10 : 99;
        if (d >= base) break;
        v = v * (uint64_t) base + (uint64_t) d;
        if (v > 0x10ffff) return NULL;
        s++; n++;
    }
    if (!n) return NULL;
    *out = (uint32_t) v;
    return s;
}

/* The length of [:name:], [=x=] or [.x.] at S, 0 when it is none. *KIND: the
   class, or a character negated. */
static int
vr_named (const char *s, const char *e, int *kind)
{
    static const struct { const char *n; int k; } names[] = {
        { "alpha", 'a' }, { "digit", 'd' }, { "alnum", 1 }, { "space", 2 },
        { "cntrl", 3 }, { "graph", 4 }, { "punct", 5 }, { "lower", 6 },
        { "upper", 7 }, { "print", 'p' }, { "xdigit", 'x' }, { "blank", 's' },
        { "ident", 'i' }, { "keyword", 'k' }, { "fname", 'f' }, { "return", -'\r' },
        { "tab", -'\t' }, { "escape", -27 }, { "backspace", -8 }
    };
    *kind = 0;
    if (e - s < 5 || s[0] != '[') return 0;
    if (s[1] == '=' || s[1] == '.') {
        const char *q = s + 3;
        while (q < e && ((unsigned char) *q & 0xc0) == 0x80) q++;
        return q + 1 < e && *q == s[1] && q[1] == ']' ? (int) (q + 2 - s) : 0;
    }
    if (s[1] != ':') return 0;
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        size_t n = strlen (names[i].n);
        if ((size_t) (e - s) >= n + 4 && memcmp (s + 2, names[i].n, n) == 0
            && s[n + 2] == ':' && s[n + 3] == ']') {
            *kind = names[i].k;
            return (int) n + 4;
        }
    }
    return 0;
}

/* The end of a [] collection starting after '[', or NULL when it has none. */
static const char *
vr_bracket_end (vr_parser *p, const char *s)
{
    if (s < p->e && *s == '^') s++;
    if (s < p->e && (*s == ']' || *s == '-')) s++;
    while (s < p->e && *s != ']') {
        if (*s == '\\' && s + 1 < p->e
            && (strchr ("]^\\-", s[1])
                || (!p->o.cpo_l && strchr ("nretbdoxuU", s[1]))) && s[1]) {
            s += 2;
            continue;
        }
        int k, n = vr_named (s, p->e, &k);
        if (n) { s += n; continue; }
        s++;
    }
    return s < p->e ? s : NULL;
}

/* One character of a collection. Returns 1, or 0 for a class that was added
   to the set. */
static int
vr_bracket_char (vr_parser *p, const char **ps, vr_set *set, uint32_t *c)
{
    const char *s = *ps;
    if (*s == '[' && s + 1 < p->e && s[1] == ':') {
        int k, n = vr_named (s, p->e, &k);
        if (n) {
            if (k < 0) vr_add_range (set, (uint32_t) -k, (uint32_t) -k);
            else vr_add_class (set, k);
            *ps = s + n;
            return 0;
        }
    }
    if (*s == '[' && s + 4 < p->e && (s[1] == '=' || s[1] == '.')) {
        uint32_t v;
        int n = vr_decode (p->o.utf8, s + 2, (size_t) (p->e - s - 2), &v);
        if (s + 2 + n + 1 < p->e && s[2 + n] == s[1] && s[3 + n] == ']') {
            if (s[1] == '=') return vr_fail (p, "[= =] is not supported in a pattern");
            *c = v;
            *ps = s + n + 4;
            return 1;
        }
    }
    if (*s == '\\' && s + 1 < p->e) {
        char k = s[1];
        if (strchr ("]^\\-", k) && k) { *c = (uint32_t) k; *ps = s + 2; return 1; }
        if (!p->o.cpo_l && k) {
            const char *q = strchr ("e\033t\tr\rb\b", k);
            if (q && strchr ("etrb", k)) { *c = (unsigned char) q[1]; *ps = s + 2; return 1; }
            if (k == 'n') { set->nl = 1; *ps = s + 2; return 0; }
            if (strchr ("doxuU", k)) {
                const char *r = vr_codepoint (s + 2, p->e, k, c);
                if (r) { *ps = r; return 1; }
            }
        }
    }
    *ps = s + vr_decode (p->o.utf8, s, (size_t) (p->e - s), c);
    return 1;
}

static int
vr_bracket (vr_parser *p, const char *end, int nl)
{
    int idx = vr_new_set (p);
    vr_set *set = &p->g->sets[idx];
    const char *s = p->s;
    set->nl = nl;
    if (*s == '^') { set->negate = 1; s++; }
    int first = 1;
    while (s < end || (first && s == end)) {
        uint32_t lo, hi;
        if (first && *s == ']') { lo = ']'; s++; }
        else {
            int r = vr_bracket_char (p, &s, set, &lo);
            if (r < 0) return -1;
            if (r == 0) { first = 0; continue; }
        }
        first = 0;
        hi = lo;
        if (s + 1 < end && *s == '-') {
            const char *q = s + 1;
            int had_nl = set->nl, r = vr_bracket_char (p, &q, set, &hi);
            if (r < 0) return -1;
            if (r == 0) { set->nl = had_nl | set->nl; hi = lo; }
            else if (hi < lo) return vr_fail (p, "E944: Reverse range in character class");
            else s = q;
            if (r == 0) { vr_add_range (set, '-', '-'); s = q; }
        }
        vr_add_range (set, lo, hi);
    }
    if (set->nl) p->g->multiline = 1;
    p->s = end + 1;
    return vr_emit (p, VR_SET, idx, 0) < 0 ? -1 : 0;
}

static int vr_pattern (vr_parser *p, int paren);
static int vr_piece (vr_parser *p);

/* The class letters after a backslash. Returns the byte for vr_set.cls, or 0. */
static int
vr_class_byte (int c)
{
    if (strchr ("iIkKfFpPsdxowhalu", c)) return c;
    if (strchr ("SDXOWHALU", c)) return 0x80 | (c + 32);
    return 0;
}

static int
vr_literal (vr_parser *p, uint32_t c)
{
    if (p->g->icase) c = vr_lower (p->o.utf8, c);
    return vr_emit (p, VR_CHAR, (int) c, 0) < 0 ? -1 : 0;
}

static int
vr_percent (vr_parser *p)
{
    if (p->s >= p->e) return vr_fail (p, "E71: Invalid character after \\%");
    char c = *p->s++;
    switch (c) {
    case '(':
        if (vr_pattern (p, 2) < 0) return -1;
        return 0;
    case '^': return vr_emit (p, VR_BOF, 0, 0) < 0 ? -1 : 0;
    case '$': return vr_emit (p, VR_EOF, 0, 0) < 0 ? -1 : 0;
    case '#': return vr_emit (p, VR_CURSOR, 0, 0) < 0 ? -1 : 0;
    case 'V': return vr_fail (p, "\\%V is not supported in a pattern");
    case 'C': return 0;
    case 'd': case 'x': case 'u': case 'U': case 'o': {
        uint32_t v;
        const char *r = vr_codepoint (p->s, p->e, c, &v);
        if (!r) return vr_fail (p, "E678: Invalid character after \\%[dxouU]");
        p->s = r;
        return vr_literal (p, v);
    }
    case '[': {
        /* \%[abc]: each further item only after the one before it. */
        int splits[64], n = 0;
        while (p->s < p->e && *p->s != ']') {
            if (n == 64) return vr_fail (p, "E339: Pattern too long");
            splits[n] = vr_emit (p, VR_SPLIT, 1, 0);
            if (splits[n++] < 0 || vr_piece (p) < 0) return -1;
        }
        if (p->s >= p->e) return vr_fail (p, "E69: Missing ] after \\%[");
        if (!n) return vr_fail (p, "E70: Empty \\%[]");
        p->s++;
        for (int i = 0; i < n; i++)
            p->g->p[splits[i]].y = p->g->n - splits[i];
        return 0;
    }
    default: {
        int cmp = 0;
        if (c == '<' || c == '>') {
            cmp = c == '<' ? -1 : 1;
            c = p->s < p->e ? *p->s++ : 0;
        }
        if (c == '\'') {
            if (p->s >= p->e) break;
            int m = (unsigned char) *p->s++;
            return vr_emit (p, VR_MARK, m, cmp) < 0 ? -1 : 0;
        }
        if (c >= '0' && c <= '9') {
            long v = c - '0';
            while (p->s < p->e && *p->s >= '0' && *p->s <= '9') {
                v = v * 10 + (*p->s++ - '0');
                if (v > 0x7ffffff) return vr_fail (p, "E951: \\% value too large");
            }
            char k = p->s < p->e ? *p->s++ : 0;
            int op = k == 'l' ? VR_LNUM : k == 'c' ? VR_COL : k == 'v' ? VR_VCOL : -1;
            if (op >= 0) return vr_emit (p, op, (int) v, cmp) < 0 ? -1 : 0;
        }
    }
    }
    return vr_fail (p, "E71: Invalid character after \\%");
}

static int
vr_atom (vr_parser *p, vr_tok t)
{
    int first = p->start;
    p->start = 0;
    if (!t.special) {
        p->s = t.next;
        return vr_literal (p, t.c);
    }
    const char *at = p->s;
    p->s = t.next;
    switch (t.c) {
    case '^':
        if (first == 1 || p->magic == 3) {
            p->start = 2;       /* a * or ^ after ^ is literal */
            return vr_emit (p, VR_BOL, 0, 0) < 0 ? -1 : 0;
        }
        return vr_literal (p, '^');
    case '$': {
        int end = p->s >= p->e || p->magic == 3;
        if (!end && *p->s == '\\' && p->s + 1 < p->e)
            end = strchr ("|&)n", p->s[1]) != NULL && p->s[1];
        /* \c and the like may follow. */
        if (!end && p->s + 1 < p->e && *p->s == '\\' && strchr ("cCvmMV", p->s[1])) {
            const char *q = p->s;
            while (q + 1 < p->e && *q == '\\' && strchr ("cCvmMV", q[1]) && q[1]) q += 2;
            end = q >= p->e;
        }
        return end ? (vr_emit (p, VR_EOL, 0, 0) < 0 ? -1 : 0) : vr_literal (p, '$');
    }
    case '.': return vr_emit (p, VR_ANY, 0, 0) < 0 ? -1 : 0;
    case '<': return vr_emit (p, VR_BOW, 0, 0) < 0 ? -1 : 0;
    case '>': return vr_emit (p, VR_EOW, 0, 0) < 0 ? -1 : 0;
    case '~':
        for (size_t i = 0; i < p->o.tilde_len; ) {
            uint32_t c;
            i += (size_t) vr_decode (p->o.utf8, p->o.tilde + i, p->o.tilde_len - i, &c);
            if (vr_literal (p, c) < 0) return -1;
        }
        return 0;
    case '[': {
        const char *end = vr_bracket_end (p, p->s);
        if (!end) return vr_literal (p, '[');
        return vr_bracket (p, end, 0);
    }
    case '(': return vr_pattern (p, 1);
    case '%': return vr_percent (p);
    case '*':
        /* Not special where nothing can be repeated. */
        if (p->magic != 3) return vr_literal (p, '*');
        return vr_fail (p, "E64: * follows nothing");
    case '+': case '=': case '?': case '{': case '@': {
        char m[40];
        snprintf (m, sizeof m, "E64: %s%c follows nothing", p->magic == 3 ? "" : "\\",
                  (char) t.c);
        return vr_fail (p, m);
    }
    case 'e': return vr_literal (p, 27);
    case 't': return vr_literal (p, '\t');
    case 'r': return vr_literal (p, '\r');
    case 'b': return vr_literal (p, 8);
    case 'n':
        p->start = 1;
        p->g->multiline = 1;
        return vr_emit (p, VR_NL, 0, 0) < 0 ? -1 : 0;
    case 'Z': return vr_fail (p, "\\Z is not supported in a pattern");
    case 'z':
        if (p->s < p->e && (*p->s == 's' || *p->s == 'e')) {
            char k = *p->s++;
            p->start = first;
            return vr_emit (p, VR_SAVE, k == 's' ? VR_ZS : VR_ZE, 0) < 0 ? -1 : 0;
        }
        return vr_fail (p, "E68: Invalid character after \\z");
    case '_': {
        if (p->s >= p->e) return vr_fail (p, "E63: Invalid use of \\_");
        char k = *p->s++;
        if (k == '^') return vr_emit (p, VR_BOL, 0, 0) < 0 ? -1 : 0;
        if (k == '$') return vr_emit (p, VR_EOL, 0, 0) < 0 ? -1 : 0;
        p->g->multiline = 1;
        if (k == '.') return vr_emit (p, VR_ANY, 1, 0) < 0 ? -1 : 0;
        if (k == '[') {
            const char *end = vr_bracket_end (p, p->s);
            if (end) return vr_bracket (p, end, 1);
        }
        int cls = k ? vr_class_byte (k) : 0;
        if (!cls) return vr_fail (p, "E63: Invalid use of \\_");
        int i = vr_new_set (p);
        vr_add_class (&p->g->sets[i], cls);
        p->g->sets[i].nl = 1;
        return vr_emit (p, VR_SET, i, 0) < 0 ? -1 : 0;
    }
    case '1': case '2': case '3': case '4': case '5':
    case '6': case '7': case '8': case '9':
        if ((int) t.c - '0' >= p->groups)
            return vr_fail (p, "E65: Illegal back reference");
        p->g->look = 1;
        return vr_emit (p, VR_BACKREF, (int) t.c - '0', 0) < 0 ? -1 : 0;
    }
    if (t.c < 0x80 && t.c) {
        int cls = vr_class_byte ((int) t.c);
        if (cls) {
            int i = vr_new_set (p);
            vr_add_class (&p->g->sets[i], cls);
            return vr_emit (p, VR_SET, i, 0) < 0 ? -1 : 0;
        }
    }
    (void) at;
    /* Any other escaped character is that character. */
    return vr_literal (p, t.c);
}

/* Repeat the code from AT on MIN to MAX times. */
static int
vr_repeat (vr_parser *p, int at, int min, int max, int greedy)
{
    vr_prog *g = p->g;
    int len = g->n - at;
    if (len == 0) return 0;
    if (len == 1 && (g->p[at].op == VR_CHAR || g->p[at].op == VR_ANY
                     || g->p[at].op == VR_SET || g->p[at].op == VR_NL)) {
        if (vr_insert (p, at, VR_REP, 0, 0) < 0) return -1;
        g->p[at].min = min;
        g->p[at].max = max;
        g->p[at].greedy = greedy;
        return 0;
    }
    if (max == 0) { g->n = at; return 0; }
    long copies = (long) (max < 0 ? min + 1 : max) * (len + 4);
    if (copies > VR_PROG_MAX) return vr_fail (p, "E339: Pattern too long");
    vr_ins *body = xmalloc ((size_t) len * sizeof *body);
    memcpy (body, g->p + at, (size_t) len * sizeof *body);
    g->n = at;
    int rc = 0;
    for (int i = 0; i < min && rc == 0; i++)
        for (int k = 0; k < len && rc == 0; k++) {
            if (vr_emit (p, body[k].op, 0, 0) < 0) rc = -1;
            else g->p[g->n - 1] = body[k];
        }
    if (max < 0 && rc == 0) {
        /* L: split body, out; body: loop; X; check; jmp L; out: */
        int slot = g->slots++;
        int L = vr_emit (p, VR_SPLIT, greedy ? 1 : len + 4, greedy ? len + 4 : 1);
        if (L < 0 || vr_emit (p, VR_LOOP, slot, 0) < 0) rc = -1;
        for (int k = 0; k < len && rc == 0; k++) {
            if (vr_emit (p, body[k].op, 0, 0) < 0) rc = -1;
            else g->p[g->n - 1] = body[k];
        }
        if (rc == 0 && (vr_emit (p, VR_CHECK, slot, 0) < 0
                        || vr_emit (p, VR_JMP, 0, 0) < 0)) rc = -1;
        if (rc == 0) g->p[g->n - 1].x = L - (g->n - 1);
    } else if (rc == 0) {
        int more = max - min;
        for (int i = 0; i < more && rc == 0; i++) {
            int out = (more - i) * (len + 1);
            if (vr_emit (p, VR_SPLIT, greedy ? 1 : out, greedy ? out : 1) < 0) rc = -1;
            for (int k = 0; k < len && rc == 0; k++) {
                if (vr_emit (p, body[k].op, 0, 0) < 0) rc = -1;
                else g->p[g->n - 1] = body[k];
            }
        }
    }
    free (body);
    return rc;
}

/* An atom and what repeats it. */
static int
vr_piece (vr_parser *p)
{
    vr_tok t = vr_token (p);
    if (t.special < 0) return 0;
    int at = p->g->n, was_start = p->start;
    if (vr_atom (p, t) < 0) return -1;
    int anchor = p->start && was_start && p->g->n > at && p->g->p[p->g->n - 1].op == VR_BOL;
    int multis = 0;
    for (;;) {
        const char *save = p->s;
        int magic = p->magic;
        t = vr_token (p);
        if (t.special <= 0 || !strchr ("*+=?{@", (int) t.c) || !t.c
            || (anchor && t.c == '*' && p->magic != 3)) {
            p->s = save;
            p->magic = magic;
            return 0;
        }
        if (multis && t.c != '@') {
            char m[40];
            snprintf (m, sizeof m, "E61: Nested %s%c",
                      t.c == '*' || p->magic == 3 ? "" : "\\", (char) t.c);
            return vr_fail (p, m);
        }
        p->start = 0;
        p->s = t.next;
        if (t.c != '@') multis++;
        int rc = 0;
        switch (t.c) {
        case '*': rc = vr_repeat (p, at, 0, -1, 1); break;
        case '+': rc = vr_repeat (p, at, 1, -1, 1); break;
        case '=': case '?': rc = vr_repeat (p, at, 0, 1, 1); break;
        case '{': {
            int lazy = 0, v[2] = { 0, -1 }, comma = 0, got = 0;
            if (p->s < p->e && *p->s == '-') { lazy = 1; p->s++; }
            for (int i = 0; i < 2; i++) {
                long n = 0;
                int any = 0;
                while (p->s < p->e && *p->s >= '0' && *p->s <= '9') {
                    n = n * 10 + (*p->s++ - '0');
                    if (n > 1000000) n = 1000000;
                    any = 1;
                }
                if (any) { v[i] = (int) n; if (i == 0) got = 1; }
                if (i == 0 && p->s < p->e && *p->s == ',') { comma = 1; p->s++; }
                else break;
            }
            if (got && !comma) v[1] = v[0];
            if (p->s < p->e && *p->s == '\\') p->s++;
            if (p->s >= p->e || *p->s != '}')
                return vr_fail (p, "E554: Syntax error in \\{...}");
            p->s++;
            if (v[1] >= 0 && v[1] < v[0]) { int x = v[0]; v[0] = v[1]; v[1] = x; }
            rc = vr_repeat (p, at, v[0], v[1], !lazy);
            break;
        }
        case '@': {
            int kind = -1;
            while (p->s < p->e && *p->s >= '0' && *p->s <= '9') p->s++;
            if (p->s < p->e) {
                char c = *p->s++;
                if (c == '>') kind = VR_ATOMIC;
                else if (c == '=') kind = VR_AHEAD;
                else if (c == '!') kind = VR_NOT_AHEAD;
                else if (c == '<' && p->s < p->e) {
                    c = *p->s++;
                    if (c == '=') kind = VR_BEHIND;
                    else if (c == '!') kind = VR_NOT_BEHIND;
                }
            }
            if (kind < 0) return vr_fail (p, "E59: Invalid character after \\@");
            if (p->g->n == at) break;
            if (kind == VR_BEHIND || kind == VR_NOT_BEHIND)
                for (int i = at; i < p->g->n; i++) {
                    vr_ins *in = &p->g->p[i];
                    if (in->op == VR_NL || (in->op == VR_ANY && in->x)
                        || (in->op == VR_SET && p->g->sets[in->x].nl))
                        return vr_fail (p, "a line break in \\@<= or \\@<! is not supported");
                }
            p->g->look = 1;
            if (vr_emit (p, VR_END, 0, 0) < 0
                || vr_insert (p, at, VR_LOOK, kind, p->g->n - at + 1) < 0) return -1;
            break;
        }
        }
        if (rc < 0) return -1;
    }
}

/* Alternatives up to the end or, inside parentheses, the closing one.
   PAREN: 0 none, 1 \( with a group number, 2 \%(. */
static int
vr_pattern (vr_parser *p, int paren)
{
    int group = 0;
    if (++p->depth > VR_NEST_MAX) return vr_fail (p, "E339: Pattern too long");
    if (paren == 1) {
        if (p->groups >= VR_GROUPS) return vr_fail (p, "E51: Too many \\(");
        group = p->groups++;
        if (vr_emit (p, VR_SAVE, group * 2, 0) < 0) return -1;
    }
    int alt = p->g->n;          /* start of the current alternative */
    int concat = alt;
    int *jumps = NULL, njumps = 0;
    int rc = 0;
    p->start = 1;
    for (;;) {
        vr_tok t = vr_token (p);
        if (t.special < 0) {
            if (paren) rc = vr_fail (p, paren == 1 ? "E54: Unmatched \\("
                                                   : "E53: Unmatched \\%(");
            break;
        }
        if (t.special && t.c == ')') {
            if (!paren) { rc = vr_fail (p, "E55: Unmatched \\)"); break; }
            p->s = t.next;
            break;
        }
        if (t.special && t.c == '|') {
            p->s = t.next;
            /* split alternative, next; ...; jmp end */
            if (vr_insert (p, alt, VR_SPLIT, 1, 0) < 0
                || vr_emit (p, VR_JMP, 0, 0) < 0) { rc = -1; break; }
            p->g->p[alt].y = p->g->n - alt;
            jumps = xrealloc (jumps, (size_t) (njumps + 1) * sizeof *jumps);
            jumps[njumps++] = p->g->n - 1;
            alt = concat = p->g->n;
            p->start = 1;
            continue;
        }
        if (t.special && t.c == '&') {
            p->s = t.next;
            p->g->look = 1;
            if (vr_emit (p, VR_END, 0, 0) < 0
                || vr_insert (p, concat, VR_LOOK, VR_AHEAD,
                              p->g->n - concat + 1) < 0) { rc = -1; break; }
            concat = p->g->n;
            p->start = 1;
            continue;
        }
        if (vr_piece (p) < 0) { rc = -1; break; }
    }
    if (rc == 0)
        for (int i = 0; i < njumps; i++)
            p->g->p[jumps[i]].x = p->g->n - jumps[i];
    free (jumps);
    if (rc < 0) return -1;
    if (paren == 1 && vr_emit (p, VR_SAVE, group * 2 + 1, 0) < 0) return -1;
    p->depth--;
    p->start = 0;
    return 0;
}

static void
vr_free (vr_prog *g)
{
    for (int i = 0; i < g->nsets; i++) free (g->sets[i].r);
    free (g->sets);
    free (g->p);
    memset (g, 0, sizeof *g);
}

/* Compile the N bytes at PAT. Returns 0, or -1 with g->err set. */
static int
vr_compile (vr_prog *g, const char *pat, size_t n, const vr_opts *o)
{
    memset (g, 0, sizeof *g);
    g->slots = VR_SLOTS;
    vr_parser p;
    memset (&p, 0, sizeof p);
    p.s = pat;
    p.e = pat + n;
    p.g = g;
    p.o = *o;
    p.magic = o->magic ? 2 : 1;
    p.groups = 1;
    g->icase = o->icase;
    if (o->icase && o->scase)
        for (size_t i = 0; i < n; i++) {
            if (pat[i] == '\\' && i + 1 < n) {
                i++;
                if (pat[i] == '_' && i + 1 < n) i++;
                else if (pat[i] == '%' && i + 1 < n) i++;
            } else if (pat[i] >= 'A' && pat[i] <= 'Z') { g->icase = 0; break; }
        }
    for (size_t i = 0; i + 1 < n; i++)
        if (pat[i] == '\\') {
            if (pat[i + 1] == 'c') g->icase = 1;
            else if (pat[i + 1] == 'C') g->icase = 0;
            i++;
        }
    if (vr_pattern (&p, 0) < 0 || vr_emit (&p, VR_MATCH, 0, 0) < 0) {
        char err[sizeof g->err];
        memcpy (err, g->err, sizeof err);
        vr_free (g);
        memcpy (g->err, err, sizeof err);
        return -1;
    }
    return 0;
}

/* ---- text --------------------------------------------------------- */

static int
vr_text_more (vr_text *t)
{
    size_t n;
    const char *s = t->line (t->arg, t->first + t->nlines, &n);
    if (!s) return 0;
    if (t->len + n + 1 > t->cap) {
        t->cap = (t->len + n + 1) * 2;
        t->buf = xrealloc (t->buf, t->cap);
    }
    if (t->nlines == t->caplines) {
        t->caplines = t->caplines ? t->caplines * 2 : 8;
        t->start = xrealloc (t->start, t->caplines * sizeof *t->start);
    }
    t->start[t->nlines++] = t->len;
    memcpy (t->buf + t->len, s, n);
    t->len += n;
    t->buf[t->len++] = '\n';
    return 1;
}

/* Start at line LNUM. The caller has set line, mark, arg and utf8. */
static int
vr_text_begin (vr_text *t, size_t lnum)
{
    t->len = t->nlines = 0;
    t->first = lnum;
    return vr_text_more (t);
}

static void
vr_text_free (vr_text *t)
{
    free (t->buf);
    free (t->start);
    t->buf = NULL;
    t->start = NULL;
    t->cap = t->caplines = 0;
}

/* The line (from 0) and column of an offset. */
static void
vr_where (const vr_text *t, size_t pos, size_t *line, size_t *col)
{
    size_t lo = 0, hi = t->nlines;
    while (hi - lo > 1) {
        size_t mid = (lo + hi) / 2;
        if (t->start[mid] <= pos) lo = mid; else hi = mid;
    }
    if (pos >= t->len && t->nlines) { *line = t->nlines; *col = pos - t->len; return; }
    *line = lo;
    *col = pos - t->start[lo];
}

/* ---- matcher ------------------------------------------------------ */

typedef struct {
    enum { VS_GO, VS_SLOT, VS_REP, VS_LAZY } kind;
    int pc;
    size_t pos;                 /* VS_SLOT: the old value */
    size_t low;                 /* VS_REP: where the repeat may end at least */
    int count;
} vr_state;

typedef struct {
    const vr_prog *g;
    vr_text *t;
    size_t *slot;
    vr_state *stk;
    size_t n, cap;
    unsigned char *seen;        /* failed (instruction, position) pairs */
    size_t seen_len;
    size_t row;
    unsigned long long steps;
    int err;
} vr_run;

static inline int
vr_have (vr_text *t, size_t pos)
{
    while (pos >= t->len) if (!vr_text_more (t)) return 0;
    return 1;
}

static int
vr_push (vr_run *r, int kind, int pc, size_t pos, size_t low, int count)
{
    if (r->n == r->cap) {
        if (r->cap >= VR_STACK_MAX) { r->err = 1; return -1; }
        r->cap = r->cap ? r->cap * 2 : 256;
        r->stk = xrealloc (r->stk, r->cap * sizeof *r->stk);
    }
    vr_state *s = &r->stk[r->n++];
    s->kind = kind; s->pc = pc; s->pos = pos; s->low = low; s->count = count;
    return 0;
}

/* Match the single-character instruction I at POS. Returns the length, 0 for
   no match. */
static inline int
vr_one (vr_run *r, const vr_ins *i, size_t pos)
{
    vr_text *t = r->t;
    if (!vr_have (t, pos)) return 0;
    if (t->buf[pos] == '\n') {
        if (i->op == VR_NL || (i->op == VR_ANY && i->x)
            || (i->op == VR_SET && r->g->sets[i->x].nl)) return 1;
        return 0;
    }
    if (i->op == VR_NL) return 0;
    uint32_t c;
    int n = vr_decode (t->utf8, t->buf + pos, t->len - pos, &c);
    if (i->op == VR_ANY) return n;
    if (i->op == VR_CHAR) {
        if (c == (uint32_t) i->x) return n;
        return r->g->icase && vr_lower (t->utf8, c) == (uint32_t) i->x ? n : 0;
    }
    return vr_in_set (t, &r->g->sets[i->x], c, r->g->icase) ? n : 0;
}

static int
vr_keyword_at (vr_text *t, size_t pos)
{
    if (pos >= t->len || t->buf[pos] == '\n') return 0;
    uint32_t c;
    vr_decode (t->utf8, t->buf + pos, t->len - pos, &c);
    return vr_iskeyword (t->utf8, t->isk_latin1, c);
}

static size_t
vr_back (const vr_text *t, size_t pos)
{
    pos--;
    if (t->utf8)
        while (pos > 0 && ((unsigned char) t->buf[pos] & 0xc0) == 0x80) pos--;
    return pos;
}

static int
vr_cmp (size_t a, size_t b, int cmp)
{
    return cmp < 0 ? a < b : cmp > 0 ? a > b : a == b;
}

static int vr_exec (vr_run *r, int pc, size_t pos, size_t target, size_t *endp);

static int
vr_set_slot (vr_run *r, int slot, size_t v)
{
    if (vr_push (r, VS_SLOT, slot, r->slot[slot], 0, 0) < 0) return -1;
    r->slot[slot] = v;
    return 0;
}

/* Run a lookaround. Returns whether it holds; its groups stay set. */
static int
vr_look (vr_run *r, int pc, size_t pos, size_t *next)
{
    int kind = r->g->p[pc].x;
    size_t end, base = r->n;
    int hit = 0;
    size_t old[VR_SLOTS];
    memcpy (old, r->slot, sizeof old);
    if (kind == VR_BEHIND || kind == VR_NOT_BEHIND) {
        size_t line, col, s = pos;
        vr_where (r->t, pos, &line, &col);
        size_t low = pos - col;
        for (;;) {
            if (vr_exec (r, pc + 1, s, pos, &end)) { hit = 1; break; }
            if (r->err || s <= low) break;
            s = vr_back (r->t, s);
        }
    } else
        hit = vr_exec (r, pc + 1, pos, VR_NONE, &end);
    r->n = base;
    if (r->err) return 0;
    *next = pos;
    if (kind == VR_NOT_AHEAD || kind == VR_NOT_BEHIND) {
        memcpy (r->slot, old, sizeof old);
        return !hit;
    }
    if (hit) {
        /* Let backtracking undo what the inner match set. */
        size_t now[VR_SLOTS];
        memcpy (now, r->slot, sizeof now);
        memcpy (r->slot, old, sizeof old);
        for (int i = 0; i < VR_SLOTS; i++)
            if (now[i] != old[i] && vr_set_slot (r, i, now[i]) < 0) return 0;
        if (kind == VR_ATOMIC) *next = end;
    }
    return hit;
}

static int
vr_exec (vr_run *r, int pc, size_t pos, size_t target, size_t *endp)
{
    const vr_prog *g = r->g;
    vr_text *t = r->t;
    size_t base = r->n;
    for (;;) {
        int ok = 1;
        if (++r->steps > VR_STEPS_MAX) { r->err = 1; return 0; }
        if (r->seen) {
            size_t bit = pos * r->row + (size_t) pc;
            if (bit / 8 >= r->seen_len) {
                size_t want = bit / 8 + r->row * 64 + 64;
                if (want > (size_t) 1 << 30) {
                    free (r->seen);
                    r->seen = NULL;
                } else {
                    r->seen = xrealloc (r->seen, want * 2);
                    memset (r->seen + r->seen_len, 0, want * 2 - r->seen_len);
                    r->seen_len = want * 2;
                }
            }
            if (r->seen) {
                if (r->seen[bit / 8] & (1 << (bit & 7))) goto fail;
                r->seen[bit / 8] |= (unsigned char) (1 << (bit & 7));
            }
        }
        const vr_ins *i = &g->p[pc];
        switch (i->op) {
        case VR_CHAR: case VR_ANY: case VR_SET: case VR_NL: {
            int n = vr_one (r, i, pos);
            if (!n) { ok = 0; break; }
            pos += (size_t) n;
            pc++;
            break;
        }
        case VR_REP: {
            const vr_ins *b = i + 1;
            int count = 0;
            size_t low = pos;
            while (count < i->min) {
                int n = vr_one (r, b, pos);
                if (!n) { ok = 0; break; }
                pos += (size_t) n;
                count++;
            }
            if (!ok) break;
            low = pos;
            if (i->greedy) {
                while (i->max < 0 || count < i->max) {
                    int n = vr_one (r, b, pos);
                    if (!n) break;
                    pos += (size_t) n;
                    count++;
                }
                if (pos > low && vr_push (r, VS_REP, pc, pos, low, 0) < 0) return 0;
            } else if (i->max < 0 || count < i->max) {
                if (vr_push (r, VS_LAZY, pc, pos, 0, count) < 0) return 0;
            }
            pc += 2;
            break;
        }
        case VR_BOL: ok = pos == 0 || t->buf[pos - 1] == '\n'; pc++; break;
        case VR_EOL: ok = pos >= t->len || t->buf[pos] == '\n'; pc++; break;
        case VR_BOW: case VR_EOW: {
            int before = pos > 0 && t->buf[pos - 1] != '\n'
                       && vr_keyword_at (t, vr_back (t, pos));
            int after = vr_keyword_at (t, pos);
            ok = i->op == VR_BOW ? !before && after : before && !after;
            pc++;
            break;
        }
        case VR_BOF: ok = pos == 0 && t->first == 1; pc++; break;
        case VR_EOF: {
            size_t line, col;
            ok = (pos >= t->len || t->buf[pos] == '\n');
            vr_where (t, pos, &line, &col);
            size_t n;
            ok = ok && !t->line (t->arg, t->first + line + 1, &n);
            pc++;
            break;
        }
        case VR_CURSOR: case VR_LNUM: case VR_COL: case VR_VCOL: case VR_MARK: {
            size_t line, col;
            vr_where (t, pos, &line, &col);
            line += t->first;
            if (i->op == VR_CURSOR) ok = line == t->cur_l && col == t->cur_c;
            else if (i->op == VR_LNUM) ok = vr_cmp (line, (size_t) i->x, i->y);
            else if (i->op == VR_COL) ok = vr_cmp (col + 1, (size_t) i->x, i->y);
            else if (i->op == VR_VCOL) {
                size_t v = 0, s = pos - col;
                while (s < pos) {
                    uint32_t c;
                    int n = vr_decode (t->utf8, t->buf + s, t->len - s, &c);
                    if (c == '\t') v += 8 - v % 8;
                    else if (c < 0x20 || c == 0x7f) v += 2;
                    else {
                        int w = c < 0x80 ? 1 : wcwidth ((wchar_t) c);
                        v += w < 0 ? 1 : (size_t) w;
                    }
                    s += (size_t) n;
                }
                ok = vr_cmp (v + 1, (size_t) i->x, i->y);
            } else {
                size_t mc = 0, ml = t->mark ? t->mark (t->arg, i->x, &mc) : 0;
                if (!ml) ok = 0;
                else if (line == ml) ok = vr_cmp (col, mc, i->y);
                else ok = i->y < 0 ? line < ml : i->y > 0 ? line > ml : 0;
            }
            pc++;
            break;
        }
        case VR_SAVE:
            if (vr_set_slot (r, i->x, pos) < 0) return 0;
            pc++;
            break;
        case VR_SPLIT:
            if (vr_push (r, VS_GO, pc + i->y, pos, 0, 0) < 0) return 0;
            pc += i->x;
            break;
        case VR_JMP: pc += i->x; break;
        case VR_LOOP:
            if (vr_set_slot (r, i->x, pos) < 0) return 0;
            pc++;
            break;
        case VR_CHECK:
            /* A pass that matched nothing leaves the loop. */
            pc += r->slot[i->x] == pos ? 2 : 1;
            break;
        case VR_BACKREF: {
            size_t s = r->slot[i->x * 2], e = r->slot[i->x * 2 + 1];
            pc++;
            if (s == VR_NONE || e == VR_NONE || e < s) break;
            while (s < e && ok) {
                if (!vr_have (t, pos)) { ok = 0; break; }
                uint32_t a, b;
                int na = vr_decode (t->utf8, t->buf + s, e - s, &a);
                int nb = vr_decode (t->utf8, t->buf + pos, t->len - pos, &b);
                if (a != b && !(g->icase && vr_lower (t->utf8, a) == vr_lower (t->utf8, b)))
                    ok = 0;
                s += (size_t) na;
                pos += (size_t) nb;
            }
            break;
        }
        case VR_LOOK: {
            size_t next;
            ok = vr_look (r, pc, pos, &next);
            if (r->err) return 0;
            i = &g->p[pc];
            pos = next;
            pc += i->y;
            break;
        }
        case VR_END:
            if (target != VR_NONE && pos != target) { ok = 0; break; }
            *endp = pos;
            return 1;
        case VR_MATCH:
            *endp = pos;
            return 1;
        }
        if (ok) continue;
    fail:
        for (;;) {
            if (r->n == base) return 0;
            vr_state *s = &r->stk[r->n - 1];
            if (s->kind == VS_SLOT) { r->slot[s->pc] = s->pos; r->n--; continue; }
            if (s->kind == VS_GO) { pc = s->pc; pos = s->pos; r->n--; break; }
            if (s->kind == VS_REP) {
                s->pos = vr_back (t, s->pos);
                pos = s->pos;
                pc = s->pc + 2;
                if (s->pos <= s->low) r->n--;
                break;
            }
            /* VS_LAZY: one more */
            const vr_ins *q = &g->p[s->pc];
            int n = vr_one (r, q + 1, s->pos);
            if (!n) { r->n--; continue; }
            s->pos += (size_t) n;
            s->count++;
            pos = s->pos;
            pc = s->pc + 2;
            if (q->max >= 0 && s->count >= q->max) r->n--;
            break;
        }
    }
}

/* Find the first match that starts in the first line of T at or after FROM.
   Returns 1, 0, or -1 when the pattern takes too long. */
static int
vr_find (const vr_prog *g, vr_text *t, size_t from, vr_match *m)
{
    vr_run r;
    memset (&r, 0, sizeof r);
    r.g = g;
    r.t = t;
    r.slot = xmalloc ((size_t) g->slots * sizeof *r.slot);
    r.row = (size_t) g->n;
    if (!g->look) {
        r.seen_len = 256;
        r.seen = xmalloc (r.seen_len);
        memset (r.seen, 0, r.seen_len);
    }
    size_t line_end = t->nlines > 1 ? t->start[1] - 1 : t->len - 1;
    int rc = 0;
    /* A pattern that begins with a plain character or ^ skips quickly. */
    const vr_ins *f = g->p;
    for (size_t s = from; s <= line_end; ) {
        int try = 1;
        if (f->op == VR_CHAR && !g->icase && f->x < 0x80 && f->x > 0) {
            const char *q = s < line_end ? memchr (t->buf + s, f->x, line_end - s) : NULL;
            if (!q) break;
            s = (size_t) (q - t->buf);
        } else if (f->op == VR_BOL && s > 0)
            break;
        if (try) {
            size_t end;
            for (int i = 0; i < g->slots; i++) r.slot[i] = VR_NONE;
            r.n = 0;
            if (vr_exec (&r, 0, s, VR_NONE, &end)) {
                for (int i = 0; i < VR_GROUPS; i++) {
                    m->start[i] = r.slot[i * 2];
                    m->end[i] = r.slot[i * 2 + 1];
                }
                m->start[0] = r.slot[VR_ZS] != VR_NONE ? r.slot[VR_ZS] : s;
                m->end[0] = r.slot[VR_ZE] != VR_NONE ? r.slot[VR_ZE] : end;
                if (m->end[0] < m->start[0]) m->end[0] = m->start[0];
                rc = 1;
                break;
            }
            if (r.err) { rc = -1; break; }
        }
        if (s >= line_end) break;
        uint32_t c;
        s += (size_t) vr_decode (t->utf8, t->buf + s, t->len - s, &c);
        line_end = t->nlines > 1 ? t->start[1] - 1 : t->len - 1;
    }
    free (r.slot);
    free (r.stk);
    free (r.seen);
    return rc;
}

#endif
