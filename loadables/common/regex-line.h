/* SPDX-License-Identifier: MIT */
/* regex-line.h: does a line match a basic regular expression?

   GNU's engine is fast for plain patterns, but with a back-reference it keeps
   a log of all its states and checks it backwards, and in UTF-8 it takes a
   detour for every set. For yes or no it is enough to try the pattern out.
   That is done here for characters, sets, repeated ones of these, groups,
   word borders and \1 to \9. The engine is compiled when it is needed: for
   other patterns, for lines that take too many steps or have odd bytes, and to
   say, once for each character outside ASCII, whether a set has it. */
#ifndef BASHOS_REGEX_LINE_H
#define BASHOS_REGEX_LINE_H
#include <stddef.h>
#include "regex-any.h"
#include "runtime.h"

struct regex_line {
    regex_t re;
    const char *pattern;
    size_t size;
    int own, ready;                 /* the pattern can be tried out; RE is compiled */
    int utf8, bol, back, slow, n;
    size_t steps, from[10], to[10];
    struct rl_node *node, *first;
};

/* Take the SIZE bytes at PATTERN, which have to stay. NULL, or what is wrong
   with them; regex_line_free is for both cases. */
BOS_SHARED const char *regex_line_new (struct regex_line *b, const char *pattern, size_t size);
/* 1: the N bytes at S, without a newline, hold a match, 0: they do not, -1: error. */
BOS_SHARED int regex_line_match (struct regex_line *b, const char *s, size_t n);
BOS_SHARED void regex_line_free (struct regex_line *b);

#if !defined (BASHOS_RUNTIME) || defined (BOS_REGEX_LINE_HERE)
#include <langinfo.h>
#include <limits.h>
#include <locale.h>
#include <stdlib.h>
#include <string.h>
#include <wctype.h>

enum { RL_SET, RL_OPEN, RL_CLOSE, RL_BACK, RL_WORD, RL_END, RL_DONE };

struct rl_node {
    unsigned char kind, group;      /* RL_WORD: '<', '>', 'b' or 'B' */
    unsigned char plain;            /* no back-reference from here on */
    signed char ready;              /* RE: 0 not compiled, 1 compiled, -1 no memory */
    unsigned lo, hi;                /* RL_SET: how many times */
    size_t from, to;                /* this line: a run of the set, */
    size_t dead, dead_to;           /* and one after which nothing matched */
    struct rl_node *then;           /* the set that has to match next, or NULL */
    const char *text;               /* the set in the pattern, and RE for it alone */
    size_t size;
    regex_t re;
    unsigned char in[256];          /* a byte is in the set: 1 no, 2 yes, 0 not asked yet or part of a character */
    unsigned far[64];               /* character * 2 + matches */
};

/* The length of the character at S; 0 for a byte that is none, -1 for a sequence that is one only for some. */
static inline int
rl_char (const char *s, size_t n, unsigned *wide)
{
    const unsigned char *u = (const unsigned char *) s;
    int k = *u < 0x80 ? 1 : *u < 0xc0 ? 0 : *u < 0xe0 ? 2 : *u < 0xf0 ? 3 : *u < 0xf8 ? 4 : *u < 0xfc ? 5 : *u < 0xfe ? 6 : 0;
    unsigned c = k < 2 ? *u : *u & (0x7f >> k);
    if ((size_t) k > n) return 0;
    for (int i = 1; i < k; i++) {
        if ((u[i] & 0xc0) != 0x80) return 0;
        c = c << 6 | (u[i] & 0x3f);
    }
    if (k > 1 && (k > 4 || c < (k == 2 ? 0x80u : k == 3 ? 0x800u : 0x10000u) || (c >= 0xd800 && c < 0xe000) || c > 0x10ffff))
        return -1;
    *wide = c;
    return k;
}

/* Compile with the leniency of Debian's csplit and nl: [z-a] is an empty set and a\{2\}* is allowed. */
static const char *
rl_compile (regex_t *re, const char *text, size_t size)
{
    reg_syntax_t saved = re_set_syntax (RE_SYNTAX_POSIX_BASIC & ~RE_CONTEXT_INVALID_DUP
                                        & ~RE_NO_EMPTY_RANGES);
    memset (re, 0, sizeof *re);
    re->fastmap = malloc (UCHAR_MAX + 1);
    const char *error = re_compile_pattern (text, size, re);
    re_set_syntax (saved);
    if (!error && re->fastmap) re_compile_fastmap (re);       /* regexec does not do it */
    re->no_sub = 1;             /* for regexec only: RE_NO_SUB would change what \($\|a\)\{2\}a$ matches */
    return error;
}

static int
rl_search (const regex_t *re, const char *s, size_t n)
{
    regmatch_t m = { .rm_so = 0, .rm_eo = (regoff_t) n };
    int found = regexec (re, s, 1, &m, REG_STARTEND);
    return found == 0 ? 1 : found == REG_NOMATCH ? 0 : -1;
}

/* What the engine says about the set of Q and the character at S, -1: nothing. */
static int
rl_ask (struct rl_node *q, const char *s, size_t k)
{
    if (!q->ready) {
        char text[256];
        text[0] = '^';
        memcpy (text + 1, q->text, q->size);
        text[q->size + 1] = '$';
        q->ready = rl_compile (&q->re, text, q->size + 2) ? -1 : 1;
    }
    return q->ready < 0 ? -1 : rl_search (&q->re, s, k);
}

/* The length of the character at S when Q's set has it, 0 when not, -1 when the engine has to say. */
static inline int
rl_takes (const struct regex_line *b, struct rl_node *q, const char *s, size_t n)
{
    unsigned char c = (unsigned char) *s;
    unsigned wide;
    int has;
    if (q->in[c]) return q->in[c] - 1;
    if (c < 0x80 || !b->utf8) {
        if ((has = rl_ask (q, s, 1)) >= 0) q->in[c] = (unsigned char) (1 + has);
        return has;
    }
    int k = rl_char (s, n, &wide);
    if (k <= 0) return k;
    unsigned *slot = &q->far[wide % 64];
    if (*slot >> 1 != wide) {
        if ((has = rl_ask (q, s, (size_t) k)) < 0) return -1;
        *slot = wide << 1 | (unsigned) has;
    }
    return *slot & 1 ? k : 0;
}

/* The start of the character before AT. */
static inline size_t
rl_back (const struct regex_line *b, const char *s, size_t at)
{
    do at--; while (b->utf8 && ((unsigned char) s[at] & 0xc0) == 0x80 && at);
    return at;
}

static inline int
rl_tired (struct regex_line *b)
{
    if (b->steps) return b->steps--, 0;
    b->slow++;
    return 1;
}

/* Does the pattern from Q on match at S[AT]? -1: the engine has to say. */
static int
rl_at (struct regex_line *b, struct rl_node *q, const char *s, size_t n, size_t at)
{
    for (;; q++) {
        int k = 1, more;
        if (rl_tired (b)) return -1;
        switch (q->kind) {
        case RL_DONE: return 1;
        case RL_END: if (at < n) return 0; break;
        case RL_OPEN: b->from[q->group] = at; break;
        case RL_CLOSE: b->to[q->group] = at; break;
        case RL_BACK: {
            size_t from = b->from[q->group], len = b->to[q->group] - from;
            if (len > n - at || memcmp (s + from, s + at, len)) return 0;
            at += len;
            break;
        }
        case RL_WORD: {
            size_t prev = at ? rl_back (b, s, at) : 0;
            unsigned wide;
            /* For the engine some bytes that are no characters are letters here. */
            if (b->utf8 && ((at && rl_char (s + prev, at - prev, &wide) != (int) (at - prev))
                            || (at < n && rl_char (s + at, n - at, &wide) <= 0))) return -1;
            int before = at ? rl_takes (b, q, s + prev, at - prev) : 0;
            int after = at < n ? rl_takes (b, q, s + at, n - at) : 0;
            if (before < 0 || after < 0) return -1;
            int same = !before == !after;
            if (q->group == 'B' ? !same : same || (q->group == '<' && before) || (q->group == '>' && after)) return 0;
            break;
        }
        case RL_SET: {
            for (unsigned i = 0; i < q->lo; i++, at += (size_t) k)
                if (at == n || (k = rl_takes (b, q, s + at, n - at)) <= 0) return at == n ? 0 : k;
            if (q->lo == q->hi) break;
            size_t end = at;
            if (q->hi == UINT_MAX) {
                /* What did not match after a longer run does not after a part of it. */
                if (q->plain && at >= q->dead && at <= q->dead_to) return 0;
                if (at < q->from || at > q->to) {
                    do {
                        while (end < n && q->in[(unsigned char) s[end]] == 2) end++;
                        k = end < n ? rl_takes (b, q, s + end, n - end) : 0;
                        if (k > 0) end += (size_t) k;
                    } while (k > 0);
                    if (k < 0) return -1;
                    q->from = at; q->to = end;
                }
                end = q->to;
            } else
                for (unsigned i = q->lo; i < q->hi && end < n && (k = rl_takes (b, q, s + end, n - end)); i++) {
                    if (k < 0) return -1;
                    end += (size_t) k;
                }
            for (size_t e = end;; e = rl_back (b, s, e)) {
                if (rl_tired (b)) return -1;
                if (!q->then || (e < n && q->then->in[(unsigned char) s[e]] != 1)) {
                    more = rl_at (b, q + 1, s, n, e);
                    if (more) return more;
                }
                if (e == at) break;
            }
            if (q->hi == UINT_MAX) { q->dead = at; q->dead_to = end; }
            return 0;
        }
        }
    }
}

/* 1: the line matches, 0: it does not, -1: ask the engine. */
static int
rl_try (struct regex_line *b, const char *s, size_t n)
{
    size_t at = 0;
    unsigned wide;
    int k;
    b->steps = 256 + 64 * n + (b->back ? (n < 4096 ? n : 4096) * n : 0);
    for (int i = 0; i < b->n; i++) {
        b->node[i].from = b->node[i].dead = 1;
        b->node[i].to = b->node[i].dead_to = 0;
    }
    for (;; at += k ? (size_t) k : 1) {
        if (b->first && !b->bol)
            while (at < n && b->first->in[(unsigned char) s[at]] == 1) at++;
        int found = rl_at (b, b->node, s, n, at);
        if (found || b->bol || at == n) return found;
        k = b->utf8 ? rl_char (s + at, n - at, &wide) : 1;
        if (k < 0) return -1;
    }
}

/* The set that has to match next from Q on, or NULL when that is open. */
static struct rl_node *
rl_next (struct rl_node *q)
{
    while (q->kind == RL_OPEN || q->kind == RL_CLOSE || q->kind == RL_WORD) q++;
    return q->kind == RL_SET && q->lo ? q : NULL;
}

/* The repetition at P, if there is one, goes to Q. The rest of P, or NULL. */
static const char *
rl_repeat (struct rl_node *q, const char *p)
{
    char *end;
    q->lo = q->hi = 1;
    if (*p == '*') { q->lo = 0; q->hi = UINT_MAX; return p + 1; }
    if (*p != '\\' || !p[1] || !strchr ("+?{", p[1])) return p;
    p += 2;
    if (p[-1] == '+') { q->hi = UINT_MAX; return p; }
    if (p[-1] == '?') { q->lo = 0; return p; }
    if (*p < '0' || *p > '9') return NULL;
    unsigned long n = strtoul (p, &end, 10);
    if (n > 999) return NULL;
    q->lo = q->hi = (unsigned) n;
    if (*end == ',' && end[1] == '\\') { q->hi = UINT_MAX; end++; }
    else if (*end == ',') {
        if (end[1] < '0' || end[1] > '9' || (n = strtoul (end + 1, &end, 10)) > 999) return NULL;
        q->hi = (unsigned) n;
    }
    return end[0] == '\\' && end[1] == '}' && q->lo <= q->hi ? end + 2 : NULL;
}

/* What the set at P has of ASCII goes to Q. The end of the set, or NULL to leave the pattern to the engine. */
static const char *
rl_bracket (const struct regex_line *b, struct rl_node *q, const char *p)
{
    static const char names[] = " alnum alpha blank cntrl digit graph lower print punct space upper xdigit ";
    unsigned char has[128] = { 0 };
    int not = p[1] == '^';
    const char *start = p += 1 + not;
#ifdef __GLIBC__
    /* In some languages two letters are one element of a set. */
    const char *order = setlocale (LC_COLLATE, NULL);
    if (!order || (strcmp (order, "C") && strcmp (order, "POSIX") && strncmp (order, "C.", 2))) return NULL;
#endif
    for (; *p != ']' || p == start; p++) {
        unsigned char c = (unsigned char) *p, to = (unsigned char) p[1];
        unsigned wide;
        if (!c || (c == '-' && (p == start ? to == '-' : to != ']'))) return NULL;
        if (c == '[' && (to == '.' || to == '=')) return NULL;
        if (c == '[' && to == ':') {
            char name[10] = " ";
            size_t n = strcspn (p + 2, ":]");
            if (n < 5 || n > 6 || p[n + 2] != ':' || p[n + 3] != ']') return NULL;
            memcpy (name + 1, p + 2, n);
            name[n + 1] = ' ';
            if (!strstr (names, name)) return NULL;
            name[n + 1] = '\0';
            wctype_t class = wctype (name + 1);
            for (wint_t i = 0; i < 128; i++) has[i] |= iswctype (i, class) != 0;
            p += n + 3;
            if (p[1] == '-' && p[2] != ']') return NULL;
        } else if (c >= 0x80) {
            int k = b->utf8 ? rl_char (p, strlen (p), &wide) : 1;
            if (k < 1 || p[k] == '-') return NULL;
            p += k - 1;
        } else if (to == '-' && p[2] != ']') {
            to = (unsigned char) p[2];
            if (!to || to >= 0x80 || to == '[' || to == '-') return NULL;
            for (; c <= to; c++) has[c] = 1;
            p += 2;
            if (p[1] == '-' && p[2] != ']') return NULL;
        } else
            has[c] = 1;
    }
    for (int i = 0; i < 128; i++) q->in[i] = (unsigned char) (1 + (has[i] != not));
    return p + 1;
}

/* The same for '.' and for \w, \W, \s and \S. */
static void
rl_class (struct rl_node *q, int kind)
{
    wctype_t class = wctype (kind == 's' || kind == 'S' ? "space" : "alnum");
    for (wint_t i = 0; i < 128; i++) {
        int has = kind == '.' ? i != 0 : iswctype (i, class) || (i == '_' && (kind == 'w' || kind == 'W'));
        q->in[i] = (unsigned char) (1 + (kind == 'W' || kind == 'S' ? !has : has));
    }
}

/* Take the pattern apart. 0: it is one for the engine, or wrong. */
static int
rl_parse (struct regex_line *b)
{
    int open[10], depth = 0, groups = 0, closed = 0;
    char copy[256];
    const char *p = copy;
    unsigned wide;
    b->utf8 = MB_CUR_MAX > 1;
    if (b->size > 250 || (b->utf8 && strcmp (nl_langinfo (CODESET), "UTF-8"))) return 0;
    if (!(b->node = calloc (b->size + 2, sizeof *b->node))) return 0;
    memcpy (copy, b->pattern, b->size);
    copy[b->size] = '\0';
    if ((b->bol = *p == '^')) p++;
    while (*p) {
        struct rl_node *q = &b->node[b->n++];
        const char *atom = p;
        unsigned char c = (unsigned char) *p;
        if (c == '*') return 0;
        if (c == '$') {
            if (!p[1]) { q->kind = RL_END; break; }
            if (p[1] == '\\' && (p[2] == ')' || p[2] == '|')) return 0;
        }
        if (c == '\\') {
            c = (unsigned char) p[1];
            p += 2;
            if (c == '(') {
                if (*p == '^' || groups == 9) return 0;
                q->kind = RL_OPEN;
                q->group = (unsigned char) (open[depth++] = ++groups);
                continue;
            }
            if (c == ')' && depth) {
                q->kind = RL_CLOSE;
                q->group = (unsigned char) open[--depth];
                closed |= 1 << q->group;
                continue;
            }
            if (c >= '1' && c <= '9') {
                if (!(closed >> (c - '0') & 1)) return 0;
                q->kind = RL_BACK;
                q->group = c - '0';
                b->back = 1;
                continue;
            }
            if (!c) return 0;
            if (strchr ("<>bB", c)) { q->kind = RL_WORD; q->group = c; rl_class (q, 'w'); }
            else if (strchr ("wWsS", c)) rl_class (q, c);
            else if (!strchr (".*[]^$/\\-\"#%&,:;=@_~! ", c)) return 0;
            else c = 0;
        } else if (c == '[') {
            if (!(p = rl_bracket (b, q, p))) return 0;
        } else if (c == '.') {
            p++;
            rl_class (q, c);
        } else {
            int k = b->utf8 ? rl_char (p, strlen (p), &wide) : 1;
            if (k < 1) return 0;
            p += k;
            c = 0;
        }
        if (!c) {                           /* it stands for itself, as its last byte does in ASCII */
            memset (q->in, 1, 0x80);
            if (!(p[-1] & 0x80)) q->in[(unsigned char) p[-1]] = 2;
        }
        q->text = q->kind == RL_WORD ? "\\w" : b->pattern + (atom - copy);
        q->size = q->kind == RL_WORD ? 2 : (size_t) (p - atom);
        if (q->kind == RL_SET && !(p = rl_repeat (q, p))) return 0;
    }
    if (depth) return 0;
    b->node[b->n].kind = RL_DONE;
    for (int i = b->n, plain = 1; i-- > 0;) {
        b->node[i].plain = (unsigned char) (plain &= b->node[i].kind != RL_BACK);
        b->node[i].then = rl_next (b->node + i + 1);
    }
    b->first = rl_next (b->node);
    return 1;
}

BOS_SHARED const char *
regex_line_new (struct regex_line *b, const char *pattern, size_t size)
{
    memset (b, 0, sizeof *b);
    b->pattern = pattern;
    b->size = size;
    if ((b->own = rl_parse (b))) return NULL;
    b->ready = 1;
    return rl_compile (&b->re, pattern, size);
}

BOS_SHARED int
regex_line_match (struct regex_line *b, const char *s, size_t n)
{
    if (b->own) {
        int found = rl_try (b, s, n);
        if (found >= 0) return found;
        if (b->slow > 16) b->own = 0;
        if (!b->ready) b->ready = rl_compile (&b->re, b->pattern, b->size) ? -1 : 1;
    }
    return b->ready < 0 ? -1 : rl_search (&b->re, s, n);
}

BOS_SHARED void
regex_line_free (struct regex_line *b)
{
    for (int i = 0; b->node && i < b->n; i++)
        if (b->node[i].ready) regfree (&b->node[i].re);
    free (b->node);
    if (b->ready) regfree (&b->re);
}
#endif
#endif
