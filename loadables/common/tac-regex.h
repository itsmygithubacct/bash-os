/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_TAC_REGEX_H
#define BASHOS_TAC_REGEX_H

#include <ctype.h>
#include <limits.h>
#include "regex-any.h"

/* Compile from left to right, linking each new atom back to the preceding
   one. Thus the machine reads in file scan order. Zero is the accepting
   state. A split or assertion takes no input. */
enum { TAC_BYTES = 256, TAC_SPLIT, TAC_JUMP };

typedef struct {
    int op, next, alt;
    unsigned char bits[32];
    unsigned seen;
} tac_node;

typedef struct {
    int pc;
    off_t end;
} tac_thread;

typedef struct {
    tac_node *code;
    int entry, used;
    tac_thread *current, *next;
    int *stack;
    unsigned step;
    regex_t pattern;
    struct re_registers regs;
    int native;
} tac_regex;

enum { TAC_LOOP = 1, TAC_SPAN = 2 };

typedef struct {
    int pc, empty, anchors;
} tac_expr;

typedef struct {
    const unsigned char *p, *end;
    tac_regex *re;
    int wide, fallback, backref, mixed, unsafe, original;
    char *spelling;
    size_t size, capacity;
} tac_parser;

static int
tac_emit (tac_parser *p, int op, int next, int alt)
{
    int pc = p->re->used++;
    p->re->code[pc] = (tac_node) { .op = op, .next = next, .alt = alt };
    return pc;
}

static int
tac_escaped (const tac_parser *p, int c)
{
    return p->end - p->p >= 2 && p->p[0] == '\\' && p->p[1] == c;
}

static void
tac_include (tac_node *node, unsigned c)
{
    node->bits[c >> 3] |= 1u << (c & 7);
}

static void
tac_complement (tac_node *node)
{
    for (size_t i = 0; i < sizeof node->bits; i++) node->bits[i] ^= 255;
}

static int
tac_word (int c)
{
    return c >= 0 && (isalnum (c) || c == '_');
}

static void
tac_class (tac_parser *p, tac_node *node)
{
    int invert = p->p < p->end && *p->p == '^';
    p->p += invert;
    if (invert && p->wide) p->fallback = 1;
    const unsigned char *first = p->p;
    while (p->p < p->end) {
        unsigned c = *p->p++;
        if (c == ']' && p->p > first + 1) break;
        if (c >= 128 && p->wide) p->fallback = 1;
        if (c == '[' && p->p < p->end && (*p->p == '.' || *p->p == '=')) {
            p->fallback = 1;
            unsigned marker = *p->p++;
            while (p->end - p->p >= 2 && !(p->p[0] == marker && p->p[1] == ']'))
                p->p++;
            if (p->end - p->p >= 2) p->p += 2;
            continue;
        }
        unsigned last = c;
        if (p->end - p->p >= 2 && *p->p == '-' && p->p[1] != ']') {
            last = p->p[1];
            if ((last >= 128 && p->wide) || last == '-') p->fallback = 1;
            p->p += 2;
        }
        for (unsigned i = c; i <= last; i++) tac_include (node, i);
    }
    if (invert) tac_complement (node);
}

/* Some GNU searches cannot finish a nullable anchored repetition. Track
   the spelling in parallel for locales that need the library matcher.
   Bound expansion independently of the nesting depth. */
static void
tac_spell (tac_parser *p, const void *text, size_t n)
{
    if (p->unsafe || !n) return;
    if (n > 65536 - p->size) { p->unsafe = 1; return; }
    if (p->size + n > p->capacity) {
        size_t cap = 2 * (p->size + n);
        char *buf = realloc (p->spelling, cap);
        if (!buf) { p->unsafe = 1; return; }
        p->spelling = buf;
        p->capacity = cap;
    }
    memcpy (p->spelling + p->size, text, n);
    p->size += n;
}

static void
tac_repeat (tac_parser *p, size_t start, int op, int expand, int wrap)
{
    if (wrap && !p->unsafe) {
        tac_spell (p, "\\(\\)", 4);
        if (p->unsafe) return;
        memmove (p->spelling + start + 2, p->spelling + start, p->size - start - 4);
        memcpy (p->spelling + start, "\\(", 2);
    }
    if (expand && !p->unsafe) {
        size_t length = p->size - start;
        char *copy = malloc (length);
        if (!copy) { p->unsafe = 1; return; }
        memcpy (copy, p->spelling + start, length);
        tac_spell (p, copy, length);
        free (copy);
        op = '*';
    }
    unsigned char c = op;
    tac_spell (p, &c, 1);
}

static tac_expr tac_parse (tac_parser *, int, int);

static tac_expr
tac_atom (tac_parser *p, int prev, int first, int depth)
{
    const unsigned char *begin = p->p;
    size_t start = p->size;
    int link = tac_emit (p, TAC_JUMP, prev, 0);
    tac_expr a = { .pc = link };
    unsigned c = *p->p++;
    int escaped = c == '\\' && p->p < p->end;
    if (escaped) c = *p->p++;
    if (escaped && c == '(') {
        tac_spell (p, begin, 2);
        a = tac_parse (p, link, depth + 1);
        if (tac_escaped (p, ')')) {
            tac_spell (p, p->p, 2);
            p->p += 2;
        }
    } else {
        int anchor = escaped ? c && strchr ("`'<>bB", c) != NULL
            : (c == '^' && first) || (c == '$' && (p->p == p->end
                || tac_escaped (p, '|') || tac_escaped (p, ')')));
        if (anchor) {
            tac_spell (p, begin, p->p - begin);
            if (p->wide && strchr ("<>bB", c)) p->fallback = 1;
            a.pc = tac_emit (p, c, prev, 0);
            a.anchors = strchr ("^`<>", c) ? TAC_LOOP : TAC_SPAN;
            /* An operator immediately after an assertion starts a literal
               atom. Keep a surrounding plus on the original GNU spelling
               even if a second operator makes that literal optional. */
            a.empty = !(p->p < p->end && *p->p && strchr ("*+?", *p->p));
            return a;
        }
        a.pc = tac_emit (p, TAC_BYTES, link, 0);
        tac_node *node = p->re->code + a.pc;
        if (!escaped && c == '[')
            tac_class (p, node);
        else if (!escaped && c == '.') {
            if (p->wide) p->fallback = 1;
            tac_include (node, '\n');
            tac_complement (node);
        } else if (escaped && c && strchr ("wWsS", c)) {
            if (p->wide) p->fallback = 1;
            for (int i = 0; i < 256; i++)
                if (tolower (c) == 'w' ? tac_word (i) : isspace (i))
                    tac_include (node, i);
            if (isupper (c)) tac_complement (node);
        } else {
            if (escaped && c >= '1' && c <= '9') p->backref = 1;
            tac_include (node, c);
            if (p->wide && c >= 128) {
                mbstate_t state = {0};
                size_t n = mbrlen ((const char *) p->p - 1, p->end - p->p + 1, &state);
                if (n > (size_t) (p->end - p->p + 1)) p->fallback = 1;
                else while (n > 1) {
                    a.pc = tac_emit (p, TAC_BYTES, a.pc, 0);
                    tac_include (p->re->code + a.pc, *p->p++);
                    n--;
                }
            }
        }
        tac_spell (p, begin, p->p - begin);
    }
    int wrap = 0, loop = 0, optional = 0;
    while (p->p < p->end && *p->p && strchr ("*+?", *p->p)) {
        int op = *p->p++;
        int expand = op == '+' && a.empty && (a.anchors & TAC_LOOP);
        if (expand && (a.anchors & TAC_SPAN)) p->mixed = 1;
        if (op == '+' && a.anchors && !expand) p->original = 1;
        tac_repeat (p, start, op, expand, wrap);
        wrap = expand;
        loop |= op != '?';
        optional |= op != '+';
        a.empty |= optional;
    }
    if (loop) {
        p->re->code[link].op = TAC_SPLIT;
        p->re->code[link].alt = a.pc;
    }
    if (optional) a.pc = tac_emit (p, TAC_SPLIT, prev, a.pc);
    return a;
}

static tac_expr
tac_parse (tac_parser *p, int prev, int depth)
{
    tac_expr branches = { .pc = -1 };
    if (depth > 128) {
        p->unsafe = 1;
        p->p = p->end;
        return (tac_expr) { .pc = prev };
    }
    for (;;) {
        tac_expr seq = { .pc = prev, .empty = 1 };
        int first = 1;
        while (p->p < p->end && !tac_escaped (p, '|') && !tac_escaped (p, ')')) {
            tac_expr atom = tac_atom (p, seq.pc, first, depth);
            seq.pc = atom.pc;
            seq.empty &= atom.empty;
            seq.anchors |= atom.anchors;
            first = 0;
        }
        branches.pc = branches.pc < 0 ? seq.pc : tac_emit (p, TAC_SPLIT, seq.pc, branches.pc);
        branches.empty |= seq.empty;
        branches.anchors |= seq.anchors;
        if (!tac_escaped (p, '|')) return branches;
        tac_spell (p, p->p, 2);
        p->p += 2;
    }
}

static void
tac_regex_free (tac_regex *re)
{
    if (re->native) regfree (&re->pattern);
    free (re->regs.start);
    free (re->regs.end);
    free (re->stack);
    free (re->current);
    free (re->next);
    free (re->code);
}

static const char *
tac_compile (tac_regex *re, const char *text, size_t length)
{
    reg_syntax_t old = re_set_syntax (RE_SYNTAX_EMACS);
    const char *error = re_compile_pattern (text, length, &re->pattern);
    re_set_syntax (old);
    re->native = 1;
    return error;
}

static const char *
tac_regex_init (tac_regex *re, const char *text, size_t len)
{
    const char *unsafe = "regular expression cannot be matched safely";
    if (len > 65536) return unsafe;
    /* Each source byte can introduce a link, a test and an optional skip. */
    re->code = calloc (3 * len + 1, sizeof *re->code);
    if (!re->code) return strerror (ENOMEM);
    re->used = 1;
    tac_parser p = { .p = (const unsigned char *) text, .wide = MB_CUR_MAX > 1, .re = re };
    p.end = p.p + len;
    tac_expr expr = tac_parse (&p, 0, 0);
    re->entry = expr.pc;
    int fallback = p.backref || p.original || p.fallback || (p.wide && expr.empty);
    const char *error = NULL;
    if (p.unsafe || (p.mixed && !p.backref))
        error = unsafe;
#ifndef __GLIBC__
    else if (fallback && !p.backref)
        error = "separator requires the GNU regex API";
#endif
    else {
        /* The library validates even patterns handled by the byte machine.
           Captures referenced by number must keep their original numbering. */
        error = tac_compile (re, text, len);
        if (!error && (!fallback || (!p.backref && p.size != len))) {
            regfree (&re->pattern);
            memset (&re->pattern, 0, sizeof re->pattern);
            re->native = 0;
            if (fallback) error = tac_compile (re, p.spelling, p.size);
        }
    }
    free (p.spelling);
    if (!error && !fallback) {
        re->stack = malloc (2 * re->used * sizeof *re->stack);
        re->current = malloc ((re->used + 1) * sizeof *re->current);
        re->next = malloc ((re->used + 1) * sizeof *re->next);
        if (!re->stack || !re->current || !re->next) error = strerror (ENOMEM);
    }
    return error;
}

static int
tac_assertion (int op, int left, int right)
{
    switch (op) {
    case '^': return left < 0 || left == '\n';
    case '$': return right < 0 || right == '\n';
    case '`': return left < 0;
    case '\'': return right < 0;
    case '<': return !tac_word (left) && tac_word (right);
    case '>': return tac_word (left) && !tac_word (right);
    case 'b': return tac_word (left) != tac_word (right);
    case 'B': return tac_word (left) == tac_word (right);
    }
    return 0;
}

/* Older threads started farther to the right. Visit them first so the
   first arrival at each instruction dominates all later arrivals, even
   around an empty loop. One byte takes at most one visit per instruction. */
static off_t
tac_step (tac_regex *re, int *active, off_t pos, int left, int right)
{
    if (!++re->step) {
        for (int i = 0; i < re->used; i++) re->code[i].seen = 0;
        re->step++;
    }
    int count = 0;
    re->current[*active] = (tac_thread) {re->entry, pos};
    for (int i = 0; i <= *active; i++) {
        tac_thread t = re->current[i];
        int n = 0;
        re->stack[n++] = t.pc;
        while (n) {
            int pc = re->stack[--n];
            tac_node *node = &re->code[pc];
            if (node->seen == re->step) continue;
            node->seen = re->step;
            if (!pc) {
                if (right >= 0) return t.end;
            } else if (node->op == TAC_BYTES) {
                if (left >= 0 && (node->bits[left >> 3] & (1u << (left & 7))))
                    re->next[count++] = (tac_thread) {node->next, t.end};
            } else if (node->op == TAC_SPLIT) {
                re->stack[n++] = node->next;
                re->stack[n++] = node->alt;
            } else if (node->op == TAC_JUMP || tac_assertion (node->op, left, right))
                re->stack[n++] = node->next;
        }
    }
    tac_thread *tmp = re->current;
    re->current = re->next;
    re->next = tmp;
    *active = count;
    return -1;
}

/* For a single byte set, even with +, the rightmost start consumes exactly
   one byte. Walk the cached bytes without setting up a thread per start. */
static int
tac_set_window (tac_input *in, const tac_node *set, int before, off_t low,
                off_t pos, off_t *past, bl_output *out)
{
    while (pos > low) {
        if (tac_cache (in, pos - 1) < 0) return -1;
        off_t stop = low > in->base ? low : in->base;
        while (pos > stop) {
            unsigned c = (unsigned char) in->data[--pos - in->base];
            if (!(set->bits[c >> 3] & (1u << (c & 7)))) continue;
            off_t cut = pos + !before;
            if (tac_output_range (in, cut, *past, out) < 0) return -1;
            *past = cut;
        }
    }
    return 0;
}

/* The subject ends at the preceding match's start. Exclude that endpoint
   as a candidate start, even when the expression accepts the empty string. */
static int
tac_byte_window (tac_input *in, tac_regex *re, int before, off_t low,
                 off_t high, off_t *past, bl_output *out)
{
    tac_node *entry = re->code + re->entry;
    tac_node *link = re->code + entry->next;
    if (entry->op == TAC_BYTES && !link->next &&
        (link->op == TAC_JUMP || (link->op == TAC_SPLIT && link->alt == re->entry)))
        return tac_set_window (in, entry, before, low, high, past, out);
    int right = -1, active = 0;
    for (off_t pos = high;; pos--) {
        int left = -1;
        if (pos > low) {
            if (tac_cache (in, pos - 1) < 0) return -1;
            left = (unsigned char) in->data[pos - 1 - in->base];
        }
        if (!active && entry->op == TAC_BYTES) {
            if (left < 0) return 0;
            if (!(entry->bits[left >> 3] & (1u << (left & 7)))) {
                right = left;
                continue;
            }
        }
        off_t end = tac_step (re, &active, pos, left, right);
        if (end >= 0) {
            off_t cut = before ? pos : end;
            if (tac_output_range (in, cut, *past, out) < 0) return -1;
            *past = cut;
            active = 0;
            tac_step (re, &active, pos, left, -1);
        }
        if (pos == low) return 0;
        right = left;
    }
}

static int
tac_native_window (tac_input *in, tac_regex *re, int before, off_t low,
                   off_t high, off_t *past, bl_output *out)
{
    off_t count = high - low;
    if (count > INT_MAX) { errno = EOVERFLOW; return -1; }
    char *data = malloc (count + 1);
    if (!data) return -1;
    int rc = tac_read_at (in->fd, data, count, low);
    data[count] = 0;
    int cursor = count;
    while (!rc && cursor) {
        if (bos_program_is_dead ()) { errno = EINTR; rc = -1; break; }
        int at = re_search (&re->pattern, data, cursor, cursor - 1, 1 - cursor, &re->regs);
        if (at == -1) break;
        if (at < 0) { errno = ENOMEM; rc = -1; break; }
        off_t cut = low + (before ? at : re->regs.end[0]);
        bl_output_write (out, data + (cut - low), *past - cut);
        if (out->error) rc = -1;
        *past = cut;
        cursor = at;
    }
    free (data);
    return rc;
}
#endif
