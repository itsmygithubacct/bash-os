/* SPDX-License-Identifier: MIT */
/* roff.h — a formatter for the roff language on a character terminal, for man.
 *
 * What a page is written in is a programming language: requests, macros with
 * arguments, strings, number registers, conditions, diversions. This reads it
 * as groff(7) describes it and sets lines of glyphs in columns: filled,
 * adjusted on both sides. The macros of man(7) and mdoc(7) are
 * functions here (man-macros.h, mdoc-macros.h), so that a page can still
 * rename, replace or remove them as it may in groff.
 *
 * Widths are kept in units as groff has them for a terminal, 24 to a column
 * and 40 to a line, since pages calculate with them.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_ROFF_H
#define BASH_OS_ROFF_H

#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "roff-chars.h"

#define RF_OVERSTRIKE 2         /* cat pages use backspaces for font changes */
#define RF_EM 24                /* units of a column */
#define RF_VEE 40               /* units of a line */
#define RF_ESC 0x110001         /* an escape character met while reading */
#define RF_END (-1)
#define RF_DEEP 400             /* sources open at once */

enum { RF_R = 0, RF_B = 1, RF_I = 2, RF_BI = 3 };

/* A growing piece of text. */
struct rf_text { char *s; size_t n, cap; };

static void
rf_put (struct rf_text *t, const char *s, size_t n)
{
    if (t->n + n + 1 > t->cap) {
        t->cap = (t->n + n + 1) * 2;
        t->s = xrealloc (t->s, t->cap);
    }
    if (n) memcpy (t->s + t->n, s, n);
    t->s[t->n += n] = '\0';
}

static void rf_puts (struct rf_text *t, const char *s) { rf_put (t, s, strlen (s)); }

static void
rf_putc (struct rf_text *t, uint32_t c)
{
    char out[4];
    int n = 1;
    if (c < 0x80) out[0] = (char) c;
    else if (c < 0x800) { out[0] = (char) (0xC0 | c >> 6); out[1] = (char) (0x80 | (c & 63)); n = 2; }
    else if (c < 0x10000) {
        out[0] = (char) (0xE0 | c >> 12); out[1] = (char) (0x80 | (c >> 6 & 63));
        out[2] = (char) (0x80 | (c & 63)); n = 3;
    } else {
        out[0] = (char) (0xF0 | c >> 18); out[1] = (char) (0x80 | (c >> 12 & 63));
        out[2] = (char) (0x80 | (c >> 6 & 63)); out[3] = (char) (0x80 | (c & 63)); n = 4;
    }
    rf_put (t, out, (size_t) n);
}

static char *
rf_dup (const char *s)
{
    return savestring (s ? s : "");
}

/* What a line is made of before it is set. */
enum rf_kind {
    RF_GLYPH, RF_SPACE,         /* SPACE can grow, and break when .brk is set */
    RF_MOVE, RF_RISE,           /* a motion over, up or down */
    RF_CUT,                     /* the line may end here, nothing is added */
    RF_SOFT,                    /* or here, with a hyphen */
    RF_WHOLE,                   /* the word it is in is not to be hyphenated */
};
/* .brk: 1 a line may end in this SPACE, 2 it may, but its width stays. On a CUT:
   1 when it is there because of a dash. */
struct rf_cell { uint32_t c; int w; unsigned char kind, font, brk; };
struct rf_line { struct rf_cell *at; size_t n, cap; };

/* A finished row: what stands in each column. */
struct rf_spot { uint32_t c, over; unsigned char font; };
struct rf_row { struct rf_spot *at; int n; };

struct roff;
struct rf_def;
typedef void (*rf_action) (struct roff *, const struct rf_def *);

/* What a name stands for: a request or macro done here, or text of the page's
   own; or the rows of a diversion. */
struct rf_def {
    rf_action act;
    int arg;                    /* for one action that serves several */
    int refs;
    char *text;
    size_t n;
    struct rf_row *rows;
    int n_rows;
};
struct rf_name { char *name; struct rf_def *def; };
struct rf_table { struct rf_name *at; size_t n, cap; };
struct rf_reg { char *name; int value, step; char form[8]; };

/* Where the input comes from. */
struct rf_source {
    char *text;                 /* taken over, freed at the end */
    const char *at, *end;
    char **args;                /* of a macro */
    int n_args, macro, file, loop;
    char *name;
    struct rf_def *def;         /* held while it runs */
};

struct rf_env {
    struct rf_line line;
    int font, last_font, size;
    int indent, once, has_once; /* .in, .ti */
    int length, title_length;
    int fill, adjust;           /* 'l', 'b', 'c', 'r' */
    int last_adjust;
    int center;                 /* lines still to center (.ce), or to right-align */
    int right;
    int hy;                     /* .hy */
    int space, sentence;        /* .ss in twelfths of a column */
    int spacing;                /* .ls */
    int from_right;             /* where the odd blanks go in the next line */
    int joined;                 /* \c: the next line goes on with this word */
    int tabs[64], n_tabs, tab_every;
    char tab_kind[64];
    int tab_char, leader_char;
    int trap, trap_c;           /* .it */
    char trap_name[64];
    int start;                  /* less the width before this line of input: tabs count from there */
    struct rf_line *capture;    /* lines go in here, set as they are */
};

struct rf_div { struct rf_div *up; char *name; struct rf_row *rows; int n, cap; struct rf_env *env; int wide; };

struct roff {
    FILE *out;
    int ascii, plain;           /* the terminal's characters; no bold and so on */
    struct rf_source in[RF_DEEP];
    int depth;
    int back[4], n_back;        /* read again */
    struct rf_table names;      /* sorted, requests, macros and strings alike */
    struct rf_reg *regs;
    size_t n_regs, cap_regs;
    struct rf_env *env, main_env, *envs[16];
    char *env_names[16];
    int n_envs;
    struct rf_env *env_stack[32];
    int n_env_stack;
    struct rf_div *div;
    int escape, control, quiet; /* the characters \ . ' */
    int bol;                    /* at the start of an input line */
    int no_space;               /* .ns */
    int rows;                   /* written at the top level */
    int blank;                  /* an empty row is to come */
    int owed;                   /* rows that .sp has gone back */
    int else_stack[64], n_else;
    int last_if;
    int ended;                  /* .ex, .nx */
    int broke;                  /* .break */
    int mark;                   /* \k */
    int nested;                 /* parentheses and signs */
    long steps;                 /* a page that never ends is given up */
    struct { uint32_t from, to; } tr[256];
    int n_tr;
    char end_macro[64];
    const char *page_name;
    void (*trap) (struct roff *); int trap_lines;       /* a macro waiting for its line */
    void (*trap2) (struct roff *); int trap2_lines;
    int text_lines;             /* lines that gave text */
    void (*first) (struct roff *);      /* before the first row is written */
    void (*web) (struct roff *);        /* the macros for addresses are asked for */
    void *man, *mdoc;           /* what the macro packages remember */
    FILE *(*open) (const char *name, int too_deep);   /* for .so and .mso */
    struct rf_text words;       /* .hw */
    int in_table;
    int no_tables;
    int no_hyphens, no_adjust;  /* what the caller wants, whatever the page says */
    int tab_blanks;             /* tab stops count from in front of the blanks a line begins with */
    int unhyphened;             /* the text of a macro: no \% inside of a word */
};

static void rf_run (struct roff *r, int depth);
static void rf_break (struct roff *r);
static void rf_break_adjusted (struct roff *r);
static void rf_text_string (struct roff *r, const char *s);
static void rf_table_block (struct roff *r);

/* ---- names and registers ------------------------------------------------- */

static size_t
rf_find (const struct rf_table *t, const char *name, int *found)
{
    size_t low = 0, high = t->n;
    while (low < high) {
        size_t mid = (low + high) / 2;
        int c = strcmp (t->at[mid].name, name);
        if (!c) { *found = 1; return mid; }
        if (c < 0) low = mid + 1; else high = mid;
    }
    *found = 0;
    return low;
}

static struct rf_def *
rf_lookup (struct roff *r, const char *name)
{
    int found;
    size_t i = rf_find (&r->names, name, &found);
    return found ? r->names.at[i].def : NULL;
}

static void
rf_def_drop (struct rf_def *def)
{
    if (!def || --def->refs > 0) return;
    free (def->text);
    for (int i = 0; i < def->n_rows; i++) free (def->rows[i].at);
    free (def->rows);
    free (def);
}

static void
rf_bind (struct roff *r, const char *name, struct rf_def *def)
{
    int found;
    size_t i = rf_find (&r->names, name, &found);
    if (def) def->refs++;
    if (found) {
        rf_def_drop (r->names.at[i].def);
        if (def) { r->names.at[i].def = def; return; }
        free (r->names.at[i].name);
        memmove (r->names.at + i, r->names.at + i + 1, (--r->names.n - i) * sizeof *r->names.at);
        return;
    }
    if (!def) return;
    if (r->names.n == r->names.cap)
        r->names.at = xrealloc (r->names.at, (r->names.cap = r->names.cap * 2 + 256) * sizeof *r->names.at);
    memmove (r->names.at + i + 1, r->names.at + i, (r->names.n++ - i) * sizeof *r->names.at);
    r->names.at[i].name = rf_dup (name);
    r->names.at[i].def = def;
}

static struct rf_def *
rf_def_new (void)
{
    struct rf_def *def = xmalloc (sizeof *def);
    memset (def, 0, sizeof *def);
    return def;
}

static void
rf_define (struct roff *r, const char *name, const char *text, size_t n)
{
    struct rf_def *def = rf_def_new ();
    def->text = xmalloc (n + 1);
    if (n) memcpy (def->text, text, n);
    def->text[n] = '\0';
    def->n = n;
    rf_bind (r, name, def);
}

static void
rf_command (struct roff *r, const char *name, rf_action act, int arg)
{
    struct rf_def *def = rf_def_new ();
    def->act = act;
    def->arg = arg;
    rf_bind (r, name, def);
}

static struct rf_reg *
rf_reg (struct roff *r, const char *name, int make)
{
    size_t low = 0, high = r->n_regs;
    while (low < high) {
        size_t mid = (low + high) / 2;
        int c = strcmp (r->regs[mid].name, name);
        if (!c) return &r->regs[mid];
        if (c < 0) low = mid + 1; else high = mid;
    }
    if (!make) return NULL;
    if (r->n_regs == r->cap_regs)
        r->regs = xrealloc (r->regs, (r->cap_regs = r->cap_regs * 2 + 64) * sizeof *r->regs);
    memmove (r->regs + low + 1, r->regs + low, (r->n_regs++ - low) * sizeof *r->regs);
    memset (&r->regs[low], 0, sizeof *r->regs);
    r->regs[low].name = rf_dup (name);
    return &r->regs[low];
}

static void rf_set (struct roff *r, const char *name, int value) { rf_reg (r, name, 1)->value = value; }

static int
rf_get (struct roff *r, const char *name)
{
    struct rf_reg *reg = rf_reg (r, name, 0);
    return reg ? reg->value : 0;
}

/* ---- reading ------------------------------------------------------------- */

static void
rf_push (struct roff *r, char *text, size_t n)
{
    if (r->depth >= RF_DEEP) {
        /* A string that contains itself. */
        free (text);
        r->ended = 1;
        return;
    }
    struct rf_source *s = &r->in[r->depth++];
    memset (s, 0, sizeof *s);
    s->text = text;
    s->at = text;
    s->end = text + n;
}

static void rf_push_copy (struct roff *r, const char *text) { rf_push (r, rf_dup (text), strlen (text)); }

static void
rf_pop (struct roff *r)
{
    struct rf_source *s = &r->in[--r->depth];
    free (s->text);
    for (int i = 0; i < s->n_args; i++) free (s->args[i]);
    free (s->args);
    free (s->name);
    if (s->def) rf_def_drop (s->def);
}

/* The next character as it stands, or RF_END. */
static int
rf_raw (struct roff *r)
{
    if (r->n_back) return r->back[--r->n_back];
    for (;;) {
        if (!r->depth) return RF_END;
        struct rf_source *s = &r->in[r->depth - 1];
        if (s->at < s->end) {
            unsigned char c = (unsigned char) *s->at++;
            if (c < 0x80) return c;
            int more = c >= 0xF0 ? 3 : c >= 0xE0 ? 2 : c >= 0xC0 ? 1 : 0;
            uint32_t v = more == 3 ? c & 7 : more == 2 ? c & 15 : more ? c & 31 : c;
            while (more-- && s->at < s->end && ((unsigned char) *s->at & 0xC0) == 0x80)
                v = v << 6 | ((unsigned char) *s->at++ & 63);
            return (int) v;
        }
        if (s->loop) return RF_END;     /* one who runs a piece by itself waits for this */
        rf_pop (r);
    }
}

static void rf_unread (struct roff *r, int c) { if (c != RF_END && r->n_back < 4) r->back[r->n_back++] = c; }

static int rf_next (struct roff *r, int numeric);

/* A name behind \*, \n, \f and the like: one character, "(" and two, or "[" to
   "]". ARGS, if given, gets what follows the name in brackets. */
static void
rf_name (struct roff *r, char *out, size_t size, struct rf_text *args)
{
    size_t n = 0;
    int c = rf_next (r, 0);
    int many = c == '(' ? 2 : c == '[' ? 1 << 20 : 1;
    if (many > 1) c = rf_next (r, 0);
    for (int i = 0; i < many && c != RF_END && c != '\n'; i++) {
        if (many > 2 && c == ']') { c = 0; break; }
        if (many > 2 && c == ' ' && args) {
            int deep = 0;
            while ((c = rf_next (r, 0)) != RF_END && c != '\n' && (c != ']' || deep)) {
                if (c == RF_ESC) { rf_puts (args, "\\"); continue; }
                rf_putc (args, (uint32_t) c);
            }
            c = 0;
            break;
        }
        struct rf_text one = { NULL, 0, 0 };
        rf_putc (&one, c == RF_ESC ? '\\' : (uint32_t) c);
        if (n + one.n < size) { memcpy (out + n, one.s, one.n); n += one.n; }
        free (one.s);
        if (i + 1 < many) c = rf_next (r, 0);
        else c = 0;
    }
    out[n] = '\0';
    if (c == '\n') rf_unread (r, c);
}

static const char *
rf_month (int n)
{
    static const char *const names[] = { "January", "February", "March", "April", "May", "June",
        "July", "August", "September", "October", "November", "December" };
    return n >= 1 && n <= 12 ? names[n - 1] : "";
}

static struct rf_source *
rf_macro (struct roff *r)
{
    for (int i = r->depth; i-- > 0; ) if (r->in[i].macro) return &r->in[i];
    return NULL;
}

static int rf_width (const struct rf_line *line, size_t from, size_t to);

/* Registers that say how things stand. */
static int
rf_state (struct roff *r, const char *name, int *value)
{
    struct rf_env *e = r->env;
    struct rf_source *m;
    static const struct { const char *name; int value; } fixed[] = {
        { ".g", 1 }, { ".x", 1 }, { ".y", 23 }, { ".Y", 0 }, { ".H", RF_EM }, { ".V", RF_VEE }, { ".A", 0 },
        { ".v", RF_VEE }, { ".C", 0 }, { ".color", 1 }, { ".p", 1 << 28 }, { ".t", 1 << 28 }, { ".R", 10000 },
        { ".o", 0 }, { ".P", 1 }, { ".U", 0 }, { ".pn", 1 }, { "%", 1 }, { ".L", 1 }, { ".ps", 10 }, { ".psr", 10 },
        { ".hlm", -1 }, { ".hlc", 0 }, { ".hym", 0 }, { ".hys", 0 }, { ".warn", 0 }, { ".a", 0 }, { ".b", 0 },
    };
    if (*name == '.' || *name == '%')
        for (size_t i = 0; i < sizeof fixed / sizeof *fixed; i++)
            if (!strcmp (name, fixed[i].name)) { *value = fixed[i].value; return 1; }
    if (*name != '.') {
        if (!strcmp (name, "nl")) { *value = r->rows * RF_VEE; return 1; }
        return 0;
    }
    if (!strcmp (name, ".$")) *value = (m = rf_macro (r)) ? m->n_args : 0;
    else if (!strcmp (name, ".l")) *value = e->length;
    else if (!strcmp (name, ".ll")) *value = e->length;
    else if (!strcmp (name, ".lt")) *value = e->title_length;
    else if (!strcmp (name, ".i")) *value = e->indent;
    else if (!strcmp (name, ".in")) *value = e->has_once ? e->once : e->indent;
    else if (!strcmp (name, ".u")) *value = e->fill;
    else if (!strcmp (name, ".j")) *value = e->adjust == 'b' ? 1 : e->adjust == 'c' ? 3 : e->adjust == 'r' ? 5 : 0;
    else if (!strcmp (name, ".f")) *value = e->font == RF_B ? 3 : e->font == RF_I ? 2 : e->font == RF_BI ? 4 : 1;
    else if (!strcmp (name, ".s")) *value = e->size;
    else if (!strcmp (name, ".hy")) *value = e->hy;
    else if (!strcmp (name, ".ss")) *value = e->space;
    else if (!strcmp (name, ".sss")) *value = e->sentence;
    else if (!strcmp (name, ".ce")) *value = e->center;
    else if (!strcmp (name, ".rj")) *value = e->right;
    else if (!strcmp (name, ".ns")) *value = r->no_space;
    else if (!strcmp (name, ".k")) *value = rf_width (&e->line, 0, e->line.n);
    else if (!strcmp (name, ".n")) *value = rf_width (&e->line, 0, e->line.n);
    else if (!strcmp (name, ".d") || !strcmp (name, ".h")) *value = (r->div ? r->div->n : r->rows) * RF_VEE;
    else if (!strcmp (name, ".c")) *value = 1;
    else if (!strcmp (name, ".ev")) *value = 0;
    else return 0;
    return 1;
}

/* Numbers stay in 32 bits, and lengths far below: so sums of them do too. */
enum { RF_FAR = 1 << 22 };

static int
rf_int (long long v)
{
    return v > INT32_MAX ? INT32_MAX : v < -INT32_MAX ? -INT32_MAX : (int) v;
}

static int
rf_length (int v, int unit)
{
    return unit == 'u' ? v : v > RF_FAR ? RF_FAR : v < -RF_FAR ? -RF_FAR : v;
}

static void
rf_number_text (int v, const char *form, char *out, size_t size)
{
    if (*form == 'i' || *form == 'I') {
        static const struct { int v; const char *s; } parts[] = { { 1000, "m" }, { 900, "cm" }, { 500, "d" },
            { 400, "cd" }, { 100, "c" }, { 90, "xc" }, { 50, "l" }, { 40, "xl" }, { 10, "x" }, { 9, "ix" },
            { 5, "v" }, { 4, "iv" }, { 1, "i" } };
        size_t n = 0;
        if (v <= 0 || v > 39999) { snprintf (out, size, "%d", v); return; }
        for (size_t i = 0; i < 13; i++)
            for (; v >= parts[i].v; v -= parts[i].v)
                for (const char *p = parts[i].s; *p && n + 1 < size; p++)
                    out[n++] = *form == 'I' ? (char) toupper ((unsigned char) *p) : *p;
        out[n] = '\0';
    } else if ((*form == 'a' || *form == 'A') && v > 0) {
        char back[16];
        int n = 0;
        for (; v > 0 && n < 15; v = (v - 1) / 26) back[n++] = (char) (*form + (v - 1) % 26);
        size_t to = 0;
        while (n && to + 1 < size) out[to++] = back[--n];
        out[to] = '\0';
    } else if (isdigit ((unsigned char) *form) && strlen (form) > 1)
        snprintf (out, size, "%0*d", (int) strlen (form) + (v < 0), v);
    else snprintf (out, size, "%d", v);
}

/* What \n names, as text. */
static void
rf_register_text (struct roff *r, char *out, size_t size)
{
    char name[128];
    int step = 0, c = rf_next (r, 0), value;
    if (c == '+' || c == '-') step = c == '+' ? 1 : -1;
    else rf_unread (r, c);
    rf_name (r, name, sizeof name, NULL);
    struct rf_reg *reg = rf_reg (r, name, 0);
    if (reg) {
        reg->value = rf_int (reg->value + (long long) step * reg->step);
        rf_number_text (reg->value, reg->form, out, size);
        return;
    }
    if (!strcmp (name, ".T")) { snprintf (out, size, "%s", r->ascii ? "ascii" : "utf8"); return; }
    if (!strcmp (name, ".fam")) { snprintf (out, size, "T"); return; }
    if (!strcmp (name, ".F")) { snprintf (out, size, "%s", r->page_name ? r->page_name : ""); return; }
    if (rf_state (r, name, &value)) { snprintf (out, size, "%d", value); return; }
    time_t now = time (NULL);
    struct tm *tm = localtime (&now);
    snprintf (out, size, "%d", !tm ? 0 : !strcmp (name, "yr") ? tm->tm_year : !strcmp (name, "year") ? tm->tm_year + 1900
              : !strcmp (name, "mo") ? tm->tm_mon + 1 : !strcmp (name, "dy") ? tm->tm_mday
              : !strcmp (name, "dw") ? tm->tm_wday + 1 : 0);
}

/* The text between two of the character that comes next. Escapes stay as they
   are, but strings and numbers are put in. */
static char *
rf_delimited (struct roff *r)
{
    struct rf_text t = { NULL, 0, 0 };
    rf_put (&t, "", 0);
    int level = r->depth, end = rf_raw (r);
    if (end == r->escape && r->escape) { rf_unread (r, end); end = rf_next (r, 0); }
    if (end == '\n' || end == RF_END) { rf_unread (r, end); return t.s; }
    level = r->depth;
    for (;;) {
        int c = rf_next (r, 0);
        if (c == RF_END) break;
        if (c == '\n') { rf_unread (r, c); break; }
        if (c == end && r->depth <= level) break;
        if (c != RF_ESC) { rf_putc (&t, (uint32_t) c); continue; }
        rf_puts (&t, "\\");
        c = rf_raw (r);
        if (c == RF_END) break;
        if (c == '\n') { rf_unread (r, c); break; }
        rf_putc (&t, (uint32_t) c);
        /* One inside with the same marks belongs to it. */
        if ((c == 'w' || c == 'h' || c == 'v' || c == 'Z' || c == 'o' || c == 'l' || c == 'L' || c == 'D' ||
             c == 'X' || c == 'C' || c == 'N' || c == 'A' || c == 'B') && end != '"') {
            int inner = rf_raw (r);
            if (inner == end) {
                rf_unread (r, inner);
                char *in = rf_delimited (r);
                rf_putc (&t, (uint32_t) end); rf_puts (&t, in); rf_putc (&t, (uint32_t) end);
                free (in);
            } else rf_unread (r, inner);
        }
    }
    return t.s;
}

static int rf_string_width (struct roff *r, const char *s);

/* The next character with strings, numbers and arguments put in and comments
   left out: how the arguments of requests and the bodies of macros are read.
   Any other escape comes as RF_ESC and then what follows. NUMERIC also puts in
   what \w measures. */
static int
rf_next (struct roff *r, int numeric)
{
    for (;;) {
        int c = rf_raw (r);
        if (c != r->escape || !r->escape) return c;
        c = rf_raw (r);
        switch (c) {
        case RF_END: return RF_ESC;
        case '\n': continue;
        case '\\': return '\\';
        case '.': return '.';
        case 't': return '\t';
        case 'a': return 1;
        case '"':
            while ((c = rf_raw (r)) != '\n' && c != RF_END) ;
            return c;
        case '#':
            while ((c = rf_raw (r)) != '\n' && c != RF_END) ;
            continue;
        case 'E': rf_unread (r, r->escape); continue;
        case '*': {
            char name[256];
            struct rf_text args = { NULL, 0, 0 };
            rf_name (r, name, sizeof name, &args);
            struct rf_def *def = rf_lookup (r, name);
            if (!strcmp (name, ".T")) rf_push_copy (r, r->ascii ? "ascii" : "utf8");
            else if (def && def->text) {
                char *text = xmalloc (def->n + 1);
                memcpy (text, def->text, def->n + 1);
                rf_push (r, text, def->n);
                if (args.s && !r->ended) {
                    struct rf_source *s = &r->in[r->depth - 1];
                    s->macro = 1;
                    s->name = rf_dup (name);
                    for (char *p = strtok (args.s, " "); p; p = strtok (NULL, " ")) {
                        size_t len = strlen (p);
                        if (*p == '"' && len > 1 && p[len - 1] == '"') { p[len - 1] = '\0'; p++; }
                        s->args = xrealloc (s->args, (size_t) (s->n_args + 1) * sizeof *s->args);
                        s->args[s->n_args++] = rf_dup (p);
                    }
                }
            }
            free (args.s);
            if (r->ended) return RF_END;
            continue;
        }
        case 'n': {
            char text[64];
            rf_register_text (r, text, sizeof text);
            rf_push_copy (r, text);
            continue;
        }
        case '$': {
            char name[32];
            rf_name (r, name, sizeof name, NULL);
            struct rf_source *m = rf_macro (r);
            struct rf_text t = { NULL, 0, 0 };
            rf_put (&t, "", 0);
            if (!m) ;
            else if (*name == '*' || *name == '@' || *name == '^')
                for (int i = 0; i < m->n_args; i++) {
                    if (i) rf_puts (&t, " ");
                    if (*name == '@') rf_puts (&t, "\"");
                    rf_puts (&t, m->args[i]);
                    if (*name == '@') rf_puts (&t, "\"");
                }
            else if (!strcmp (name, "0")) rf_puts (&t, m->name ? m->name : "");
            else if (atoi (name) >= 1 && atoi (name) <= m->n_args) rf_puts (&t, m->args[atoi (name) - 1]);
            rf_push (r, t.s, t.n);
            if (r->ended) return RF_END;
            continue;
        }
        case 'V': {
            char name[64];
            rf_name (r, name, sizeof name, NULL);
            continue;
        }
        case 'w':
            if (numeric) {
                char text[32], *s = rf_delimited (r);
                snprintf (text, sizeof text, "%d", rf_string_width (r, s));
                free (s);
                rf_push_copy (r, text);
                continue;
            }
            /* fall through */
        default:
            rf_unread (r, c);
            return RF_ESC;
        }
    }
}

static void
rf_blanks (struct roff *r)
{
    int c;
    while ((c = rf_next (r, 1)) == ' ') ;
    if (c == RF_ESC) {
        /* \{ after a blank and the like */
        rf_unread (r, r->escape);
        return;
    }
    rf_unread (r, c);
}

static void
rf_rest (struct roff *r)
{
    int c;
    while ((c = rf_next (r, 0)) != '\n' && c != RF_END)
        if (c == RF_ESC && (c = rf_raw (r)) == '\n') break;
}

/* One word of a request's line. Returns 0 when there is none left. */
static int
rf_word (struct roff *r, char *out, size_t size)
{
    size_t n = 0;
    rf_blanks (r);
    for (;;) {
        int c = rf_next (r, 0);
        if (c == RF_ESC) {
            int d = rf_raw (r);
            if (d == '{' || d == '}') { rf_unread (r, d); rf_unread (r, r->escape); break; }
            if (n + 1 < size) out[n++] = '\\';
            rf_unread (r, d);
            if (d == '\n' || d == RF_END) break;
            c = rf_raw (r);
        } else if (c == ' ' || c == '\t' || c == '\n' || c == RF_END) { rf_unread (r, c); break; }
        struct rf_text one = { NULL, 0, 0 };
        rf_putc (&one, (uint32_t) c);
        if (n + one.n < size) { memcpy (out + n, one.s, one.n); n += one.n; }
        free (one.s);
    }
    out[n] = '\0';
    return n > 0;
}

/* The rest of the line as one text; a quote in front keeps blanks. */
static char *
rf_line_text (struct roff *r)
{
    struct rf_text t = { NULL, 0, 0 };
    rf_put (&t, "", 0);
    rf_blanks (r);
    int c = rf_next (r, 0);
    if (c != '"') rf_unread (r, c == RF_ESC ? r->escape : c);
    while ((c = rf_next (r, 0)) != '\n' && c != RF_END)
        if (c == RF_ESC) {
            rf_puts (&t, "\\");
            if ((c = rf_raw (r)) == '\n' || c == RF_END) break;
            rf_putc (&t, (uint32_t) c);
        } else rf_putc (&t, (uint32_t) c);
    return t.s;
}

/* The arguments of a macro, up to the end of the line. */
static char **
rf_args (struct roff *r, int *count)
{
    char **args = NULL;
    int n = 0;
    for (;;) {
        int c;
        while ((c = rf_next (r, 0)) == ' ' || (c == '\t' && !n)) ;
        if (c == '\n' || c == RF_END) break;
        struct rf_text t = { NULL, 0, 0 };
        rf_put (&t, "", 0);
        int quoted = c == '"', level = r->depth;
        for (int again = !quoted; ; ) {
            if (!again) c = rf_next (r, 0);
            again = 0;
            if (c == '\n' || c == RF_END) break;
            if (!quoted && c == ' ') break;
            if (quoted && c == '"' && r->depth <= level) {
                int d = rf_next (r, 0);
                if (d == '"') { rf_puts (&t, "\""); continue; }
                rf_unread (r, d == RF_ESC ? r->escape : d);
                break;
            }
            if (c == RF_ESC) {
                rf_puts (&t, "\\");
                if ((c = rf_raw (r)) == '\n' || c == RF_END) break;
            }
            rf_putc (&t, (uint32_t) c);
        }
        args = xrealloc (args, (size_t) (n + 2) * sizeof *args);
        args[n++] = t.s;
        args[n] = NULL;
        if (c == '\n' || c == RF_END) break;
    }
    *count = n;
    return args;
}

static void
rf_args_free (char **args, int n)
{
    for (int i = 0; i < n; i++) free (args[i]);
    free (args);
}

/* ---- numbers -------------------------------------------------------------- */

static int
rf_scale (int c, double v, int *known)
{
    double by;
    *known = 1;
    switch (c) {
    case 'i': by = 240; break;
    case 'c': by = 240 / 2.54; break;
    case 'P': by = 40; break;
    case 'p': by = 240 / 72.0; break;
    case 'm': case 'n': by = RF_EM; break;
    case 'M': by = RF_EM / 100.0; break;
    case 'v': by = RF_VEE; break;
    case 'u': by = 1; break;
    case 's': case 'z': by = 1; break;
    case 'f': by = 65536; break;
    default: *known = 0; by = 1;
    }
    v *= by;
    if (v > INT32_MAX || v < -INT32_MAX) return v > 0 ? INT32_MAX : -INT32_MAX;
    return (int) (v < 0 ? v - 1e-6 : v + 1e-6);
}

static int rf_expression (struct roff *r, int unit, int *ok);
static int rf_term (struct roff *r, int unit, int *ok);

static int
rf_term_1 (struct roff *r, int unit, int *ok)
{
    int c = rf_next (r, 1), known;
    while (c == ' ') c = rf_next (r, 1);
    if (c == '(') {
        int v;
        c = rf_next (r, 1);
        int next = rf_next (r, 1);
        if (next == ';') { rf_scale (c, 0, &known); if (known) unit = c; }
        else { rf_unread (r, next == RF_ESC ? r->escape : next); rf_unread (r, c == RF_ESC ? r->escape : c); }
        v = rf_expression (r, unit, ok);
        c = rf_next (r, 1);
        while (c == ' ') c = rf_next (r, 1);
        if (c != ')') rf_unread (r, c == RF_ESC ? r->escape : c);
        return v;
    }
    if (c == '+') return rf_term (r, unit, ok);
    if (c == '-') return -rf_term (r, unit, ok);
    if (c == '|') {
        int v = rf_term (r, unit, ok);
        return unit == 'v' ? v : rf_int ((long long) v - rf_width (&r->env->line, 0, r->env->line.n) - r->env->start);
    }
    double v = 0, part = 1;
    int digits = 0, dot = 0;
    for (;; c = rf_next (r, 1)) {
        if (c >= '0' && c <= '9') {
            digits++;
            if (dot) v += (c - '0') * (part /= 10);
            else if (v < 1e9) v = v * 10 + (c - '0');
        } else if (c == '.' && !dot) dot = 1;
        else break;
    }
    if (!digits) {
        rf_unread (r, c == RF_ESC ? r->escape : c);
        *ok = 0;
        return 0;
    }
    int out = rf_scale (c, v, &known);
    if (!known) {
        rf_unread (r, c == RF_ESC ? r->escape : c);
        out = rf_scale (unit, v, &known);
    }
    return out;
}

static int
rf_term (struct roff *r, int unit, int *ok)
{
    if (++r->nested > 500) { *ok = 0; r->nested--; return 0; }
    int v = rf_term_1 (r, unit, ok);
    r->nested--;
    return v;
}
/* From left to right, all operators alike. */
static int
rf_expression (struct roff *r, int unit, int *ok)
{
    int v = rf_term (r, unit, ok);
    while (*ok) {
        int c = rf_next (r, 1), d = 0;
        if (c == '<' || c == '>' || c == '=') {
            d = rf_next (r, 1);
            if (d != '=' && (d != '?' || c == '=')) { rf_unread (r, d == RF_ESC ? r->escape : d); d = 0; }
        } else if (!c || !strchr ("+-*/%&:", c > 127 ? 0 : c)) {
            rf_unread (r, c == RF_ESC ? r->escape : c);
            break;
        }
        int w = rf_term (r, unit, ok);
        if (!*ok) break;
        switch (c) {
        case '+': v = rf_int ((long long) v + w); break;
        case '-': v = rf_int ((long long) v - w); break;
        case '*': v = rf_int ((long long) v * w); break;
        case '/': v = w ? v / w : 0; break;
        case '%': v = w ? v % w : 0; break;
        case '&': v = v > 0 && w > 0; break;
        case ':': v = v > 0 || w > 0; break;
        case '=': v = v == w; break;
        case '<': v = d == '?' ? (v < w ? v : w) : d ? v <= w : v < w; break;
        case '>': v = d == '?' ? (v > w ? v : w) : d ? v >= w : v > w; break;
        }
    }
    return v;
}

/* The number that comes next on a request's line, with + or - in front in
   relation to WAS. Returns 0 when there is none. */
static int
rf_number (struct roff *r, int unit, int was, int *out)
{
    int ok = 1, sign = 0;
    rf_blanks (r);
    int c = rf_next (r, 1);
    if (c == '+' || c == '-') sign = c;
    else rf_unread (r, c == RF_ESC ? r->escape : c);
    int v = rf_expression (r, unit, &ok);
    if (!ok) return 0;
    *out = rf_length (rf_int (sign == '+' ? (long long) was + v : sign == '-' ? (long long) was - v : v), unit);
    return 1;
}

/* The same for a piece of text. */
static int
rf_number_of (struct roff *r, const char *text, int unit, int *out)
{
    int keep[4], n = r->n_back, ok = 1;
    memcpy (keep, r->back, sizeof keep);
    r->n_back = 0;
    rf_push_copy (r, text);
    int depth = r->depth;
    r->in[depth - 1].loop = 1;
    int v = rf_expression (r, unit, &ok);
    while (r->depth >= depth) rf_pop (r);
    memcpy (r->back, keep, sizeof keep);
    r->n_back = n;
    if (ok) *out = rf_length (v, unit);
    return ok;
}

/* ---- setting lines ---------------------------------------------------------- */

static struct rf_cell *
rf_add (struct roff *r, int kind, uint32_t c, int w)
{
    struct rf_line *line = &r->env->line;
    if (line->n == line->cap)
        line->at = xrealloc (line->at, (line->cap = line->cap * 2 + 64) * sizeof *line->at);
    struct rf_cell *cell = &line->at[line->n++];
    memset (cell, 0, sizeof *cell);
    cell->kind = (unsigned char) kind;
    cell->c = c;
    cell->w = w;
    cell->font = (unsigned char) r->env->font;
    return cell;
}

static int
rf_width (const struct rf_line *line, size_t from, size_t to)
{
    int w = 0;
    for (size_t i = from; i < to; i++)
        if (line->at[i].kind <= RF_MOVE) w += line->at[i].w;
    return w;
}

static void
rf_row_put (struct rf_row *row, int column, uint32_t c, int font)
{
    if (column < 0 || column > 100000) return;
    if (column >= row->n) {
        row->at = xrealloc (row->at, (size_t) (column + 1) * sizeof *row->at);
        for (int i = row->n; i <= column; i++) { row->at[i].c = ' '; row->at[i].over = 0; row->at[i].font = 0; }
        row->n = column + 1;
    }
    row->at[column].c = c;
    row->at[column].font = (unsigned char) font;
}

static int
rf_row_blank (const struct rf_row *row)
{
    for (int i = 0; i < row->n; i++) if (row->at[i].c != ' ' && row->at[i].c) return 0;
    return 1;
}

static void
rf_row_write (struct roff *r, const struct rf_row *row)
{
    struct rf_text t = { NULL, 0, 0 };
    int n = row->n, font = 0;
    rf_put (&t, "", 0);
    while (n && (row->at[n - 1].c == ' ' || !row->at[n - 1].c)) n--;
    for (int i = 0; i < n; i++) {
        uint32_t c = row->at[i].c;
        if (!c) continue;                       /* the second half of a wide one */
        /* Blanks are not underlined, and leave bold as it is. */
        int want = c == ' ' ? font & 1 : row->at[i].font;
        if (!r->plain && want != font) {
            if ((want ^ font) & 2) rf_puts (&t, want & 2 ? "\033[4m" : "\033[24m");
            if ((want ^ font) & 1) rf_puts (&t, want & 1 ? "\033[1m" : "\033[22m");
            font = want;
        }
        if (r->plain == RF_OVERSTRIKE && c != ' ') {
            if (want & RF_I) rf_puts (&t, "_\b");
            if (want & RF_B) { rf_putc (&t, c); rf_puts (&t, "\b"); }
        }
        if (r->ascii && c > 126) {
            const char *s = rf_ascii_of (c);
            rf_puts (&t, s ? s : "?");
        } else rf_putc (&t, c);
        if (row->at[i].over) rf_putc (&t, row->at[i].over);
    }
    if (font) rf_puts (&t, "\033[0m");
    rf_puts (&t, "\n");
    fwrite (t.s, 1, t.n, r->out);
    free (t.s);
}

/* A row is done: write it, or keep it in the diversion. ROW is taken over. */
static void
rf_row_out (struct roff *r, struct rf_row *row)
{
    r->steps += 10;             /* long output ends as well */
    if (r->div) {
        struct rf_div *d = r->div;
        if (d->n == d->cap) d->rows = xrealloc (d->rows, (size_t) (d->cap = d->cap * 2 + 16) * sizeof *d->rows);
        d->rows[d->n++] = *row;
        if (row->n * RF_EM > d->wide) d->wide = row->n * RF_EM;
        r->no_space = 0;
        return;
    }
    if (r->first) {
        void (*first) (struct roff *) = r->first;
        r->first = NULL;
        first (r);
    }
    /* One empty row at a time, as man shows a page, and it waits for the next. */
    if (rf_row_blank (row)) r->blank = 1;
    else {
        if (r->blank) fputc ('\n', r->out);
        rf_row_write (r, row);
        r->blank = r->owed = 0;
    }
    r->rows++;
    r->no_space = 0;
    free (row->at);
    if (ferror (r->out) || r->rows > 2000000) r->ended = 1;
}

static void
rf_blank_rows (struct roff *r, int n)
{
    if (r->no_space) return;
    for (; n > 0 && !r->ended; n--) {
        if (r->owed && !r->div) { r->owed--; continue; }
        struct rf_row row = { NULL, 0 };
        int keep = r->no_space;
        rf_row_out (r, &row);
        r->no_space = keep;
    }
}

/* The hyphenation of the N letters AT, setting MAY[i] where the word may be
   divided in front of letter i. Only words that the page itself lists with .hw
   are divided: the usual lists of patterns are not part of this project. */
static void
rf_divide (const struct roff *r, const struct rf_cell *at, size_t n, char *may)
{
    char word[128];
    if (n < 5 || n >= sizeof word - 2) return;
    for (size_t i = 0; i < n; i++) word[i] = (char) (at[i].c < 128 ? tolower ((int) at[i].c) : '?');
    word[n] = '\0';
    /* The last one counts. */
    for (const char *p = r->words.s; p && *p; p++) {
        size_t i = 0;
        const char *q = p;
        for (; *q != ' '; q++) if (*q != '-' && (i >= n || word[i++] != *q)) break;
        if (*q == ' ' && i == n) {
            memset (may, 0, n);
            for (i = 0; *p != ' '; p++) if (*p == '-') may[i] = 1; else i++;
            return;
        }
        p = strchr (p, ' ');
    }
}

static int
rf_letter (uint32_t c)
{
    return (c < 128 && isalpha ((int) c));
}

/* Put LINE[0..n) into a row, with GROW units shared among its SPACEs. */
static void
rf_set_row (struct roff *r, struct rf_cell *at, size_t n, int indent, int grow, int hyphen)
{
    struct rf_env *e = r->env;
    struct rf_row row = { NULL, 0 };
    int gaps = 0;
    for (size_t i = 0; i < n; i++) gaps += at[i].kind == RF_SPACE && at[i].brk != 2;
    int each = 0, odd = 0;
    if (grow > 0 && gaps) {
        int cells = grow / RF_EM;
        each = cells / gaps;
        odd = cells % gaps;
    }
    if (e->capture) {
        struct rf_line keep = e->line;
        int seen = 0;
        e->line = *e->capture;
        if (e->line.n) rf_add (r, RF_SPACE, 0, RF_EM)->brk = 1;
        if (indent > 0) rf_add (r, RF_MOVE, 0, indent);
        for (size_t i = 0; i < n; i++) {
            struct rf_cell *to = rf_add (r, 0, 0, 0);
            *to = at[i];
            if (to->kind != RF_SPACE || to->brk == 2) continue;
            to->w += (each + (odd && (e->from_right ? seen >= gaps - odd : seen < odd))) * RF_EM;
            seen++;
            if (to->brk) to->brk = 2; else to->kind = RF_MOVE;
        }
        *e->capture = e->line;
        e->line = keep;
        if (grow > 0 && gaps) e->from_right = !e->from_right;
        return;
    }
    int x = indent, seen = 0, rise = 0, font = 0;
    for (size_t i = 0; i < n; i++) {
        struct rf_cell *cell = &at[i];
        if (cell->kind == RF_RISE) { rise += cell->w; continue; }
        if (cell->kind == RF_SPACE && cell->brk == 2) { x += cell->w; continue; }
        if (cell->kind == RF_SPACE) {
            int more = each + (odd && (e->from_right ? seen >= gaps - odd : seen < odd));
            seen++;
            /* The blanks between underlined words of one piece are kept plain. */
            x += cell->w + more * RF_EM;
            continue;
        }
        if (cell->kind == RF_GLYPH) {
            int column = (x + RF_EM / 2) / RF_EM, wide = cell->w / RF_EM;
            if (x < 0) column = 0;
            if (!cell->w && column > 0 && column <= row.n && rf_combining (cell->c)) row.at[column - 1].over = cell->c;
            else rf_row_put (&row, column, cell->c, cell->font);
            for (int k = 1; k < wide; k++) rf_row_put (&row, column + k, 0, cell->font);
            font = cell->font;
        }
        if (cell->kind <= RF_MOVE) x += cell->w;
    }
    if (hyphen) rf_row_put (&row, (x + RF_EM / 2) / RF_EM, r->ascii ? '-' : 0x2010, font);
    if (grow > 0 && gaps) e->from_right = !e->from_right;
    rf_row_out (r, &row);
    for (int i = 1; i < e->spacing; i++) rf_blank_rows (r, 1);
}

/* How much of the line may be used. */
static int
rf_room (const struct rf_env *e)
{
    return e->length - (e->has_once ? e->once : e->indent);
}

static void
rf_forget (struct rf_env *e, size_t n)
{
    memmove (e->line.at, e->line.at + n, (e->line.n - n) * sizeof *e->line.at);
    e->line.n -= n;
}

/* Write the first N cells as a line; ADJUST says whether it is a full one. */
static void
rf_write_line (struct roff *r, size_t n, int full, int hyphen)
{
    struct rf_env *e = r->env;
    size_t end = n;
    while (end && (e->line.at[end - 1].kind == RF_SPACE || e->line.at[end - 1].kind == RF_CUT || e->line.at[end - 1].kind == RF_SOFT)) end--;
    int indent = e->has_once ? e->once : e->indent;
    int left = e->length - indent - rf_width (&e->line, 0, end) - (hyphen ? RF_EM : 0), grow = 0;
    if (e->center > 0) { if (left > 0) indent += left / 2; e->center--; }
    else if (e->right > 0) { if (left > 0) indent += left; e->right--; }
    else if (e->fill && e->adjust == 'c') { if (left > 0) indent += left / 2 / RF_EM * RF_EM; }
    else if (e->fill && e->adjust == 'r') { if (left > 0) indent += left; }
    else if (full && e->adjust == 'b' && !r->no_adjust) grow = left;
    e->has_once = 0;
    e->start += rf_width (&e->line, 0, n);
    /* Set it aside: writing may run other text. */
    struct rf_cell *cells = xmalloc ((end + 1) * sizeof *cells);
    if (end) memcpy (cells, e->line.at, end * sizeof *cells);
    rf_forget (e, n);
    rf_set_row (r, cells, end, indent, grow, hyphen);
    free (cells);
}

/* Write lines while there is more than one holds. The last word is complete. */
static void
rf_fill (struct roff *r)
{
    struct rf_env *e = r->env;
    while (e->fill && !e->center && !e->right && !r->ended) {
        struct rf_line *line = &e->line;
        size_t end = line->n, best = 0, first = 0;
        int best_hyphen = 0, first_hyphen = 0, room = rf_room (e), x = 0;
        while (end && line->at[end - 1].kind == RF_SPACE) end--;
        if (!end || rf_width (line, 0, end) <= room) return;
        /* Word by word. */
        for (size_t i = 0; i < end; ) {
            size_t stop = i;
            int whole = 0, done = 0, dashes = 1;
            while (stop < end && !(line->at[stop].kind == RF_SPACE && line->at[stop].brk)) {
                whole |= line->at[stop].kind == RF_WHOLE || (line->at[stop].kind == RF_SOFT && !line->at[stop].brk);
                if (line->at[stop].kind == RF_WHOLE && !line->at[stop].c) dashes = 0;
                done |= line->at[stop].kind == RF_SOFT && line->at[stop].brk;
                stop++;
            }
            int wide = rf_width (line, i, stop);
            if (x + wide > room) {
                /* Places inside this one. */
                size_t n = stop - i;
                char *may = xmalloc (n + 2);
                memset (may, 0, n + 2);
                if (e->hy && !r->no_hyphens && !whole && !done)
                    for (size_t k = i; k < stop; ) {
                        /* A run of letters, whatever stands between them that has no width. */
                        struct rf_cell letters[128];
                        size_t where[128], many = 0;
                        while (k < stop && (line->at[k].kind != RF_GLYPH || !rf_letter (line->at[k].c))) k++;
                        for (; k < stop; k++) {
                            if (line->at[k].kind == RF_GLYPH && rf_letter (line->at[k].c)) {
                                if (many < 126) { letters[many] = line->at[k]; where[many] = k; }
                                many++;
                            } else if (line->at[k].kind <= RF_MOVE && line->at[k].w) break;
                        }
                        if (many < 126) {
                            char here[130] = { 0 };
                            rf_divide (r, letters, many, here);
                            for (size_t m = 1; m < many; m++) if (here[m]) may[where[m] - i] = 1;
                        }
                    }
                /* What is found holds for the rest of the word, too. */
                size_t more = 0;
                for (size_t k = 1; k < n; k++) more += may[k] != 0;
                if (more) {
                    if (line->n + more > line->cap) line->at = xrealloc (line->at, (line->cap = line->n + more + 64) * sizeof *line->at);
                    memmove (line->at + stop + more, line->at + stop, (line->n - stop) * sizeof *line->at);
                    size_t to = stop + more;
                    for (size_t k = stop; k-- > i; ) {
                        line->at[--to] = line->at[k];
                        if (!may[k - i]) continue;
                        memset (&line->at[--to], 0, sizeof *line->at);
                        line->at[to].kind = RF_SOFT;
                        line->at[to].brk = 1;
                        line->at[to].font = line->at[k].font;
                    }
                    line->n += more;
                    end += more;
                    stop += more;
                }
                int w = x;
                for (size_t k = i; k < stop; k++) {
                    struct rf_cell *cell = &line->at[k];
                    if (cell->kind == RF_SOFT) {
                        /* Not right behind a change of font by a macro. */
                        if (k > i && line->at[k - 1].kind == RF_MOVE && line->at[k - 1].c == ',') continue;
                    }
                    if (cell->kind == RF_SOFT) {
                        if (w + RF_EM <= room) { best = k; best_hyphen = 1; }
                        else if (!first) { first = k; first_hyphen = 1; }
                    }
                    if (cell->kind <= RF_MOVE) w += cell->w;
                    if (cell->kind == RF_CUT && cell->brk && !dashes) continue;
                    if (cell->kind == RF_CUT && cell->brk == 1) {
                        /* A dash between letters only. */
                        size_t b = k, a = k;
                        while (b > i && !(line->at[b].kind == RF_GLYPH && line->at[b].c != '-' && line->at[b].c != 0x2014 && line->at[b].c != 0x2010)) b--;
                        while (a + 1 < stop && line->at[a].kind != RF_GLYPH) a++;
                        if (line->at[b].kind != RF_GLYPH || !rf_letter (line->at[b].c) ||
                            line->at[a].kind != RF_GLYPH || !rf_letter (line->at[a].c)) continue;
                    }
                    if (cell->kind == RF_CUT) {
                        if (w <= room) { best = k + 1; best_hyphen = 0; }
                        else if (!first) { first = k + 1; first_hyphen = 0; }
                    }
                }
                free (may);
            }
            x += wide;
            if (stop >= end) {
                if (!first) { first = line->n; first_hyphen = 0; }
                break;
            }
            if (x <= room) { best = stop; best_hyphen = 0; }
            else { if (!first) { first = stop; first_hyphen = 0; } break; }
            while (stop < end && line->at[stop].kind == RF_SPACE && line->at[stop].brk) x += line->at[stop++].w;
            i = stop;
        }
        if (!best) { best = first; best_hyphen = first_hyphen; }
        if (!best) best = line->n;
        size_t skip = best;
        while (skip < line->n && line->at[skip].kind == RF_SPACE) skip++;
        int font = e->font;
        rf_write_line (r, best, 1, best_hyphen);
        e = r->env;
        e->font = font;
        if (skip > best) rf_forget (e, skip - best);
    }
}

/* End the line that is being made. */
static void
rf_break (struct roff *r)
{
    struct rf_env *e = r->env;
    e->joined = 0;
    int something = 0;
    for (size_t i = 0; i < e->line.n && !something; i++)
        something = e->line.at[i].kind != RF_SPACE && (e->line.at[i].kind != RF_MOVE || e->line.at[i].w || e->line.at[i].c);
    if (something) {
        rf_fill (r);
        while (e->line.n && e->line.at[e->line.n - 1].kind == RF_SPACE) e->line.n--;
        if (e->line.n) rf_write_line (r, e->line.n, 0, 0);
    }
    e->line.n = 0;
    e->has_once = 0;
    e->start = 0;
}

/* .brp */
static void
rf_break_adjusted (struct roff *r)
{
    struct rf_env *e = r->env;
    rf_fill (r);
    if (e->line.n) rf_write_line (r, e->line.n, 1, 0);
    rf_break (r);
}

/* Tabs keep what is in front of them where it is. */
static void
rf_freeze (struct rf_env *e)
{
    for (size_t i = 0; i < e->line.n; i++) if (e->line.at[i].kind == RF_SPACE) e->line.at[i].kind = RF_MOVE;
}

/* ---- text ---------------------------------------------------------------------- */

static uint32_t
rf_translate (struct roff *r, uint32_t c)
{
    for (int i = r->n_tr; i-- > 0; ) if (r->tr[i].from == c) return r->tr[i].to;
    return c;
}

static void
rf_glyph (struct roff *r, uint32_t c)
{
    if (r->n_tr) c = rf_translate (r, c);
    if (c == ' ') { rf_add (r, RF_MOVE, 0, RF_EM); return; }
    if (!c) return;
    int w = rf_columns (c);
    if (c == 0xAD) { rf_add (r, RF_SOFT, 0, 0); return; }
    if (r->ascii && c > 126) {
        /* Several characters may stand for one. */
        const char *s = rf_ascii_of (c);
        if (s && strlen (s) != 1) {
            for (; *s; s++) rf_add (r, RF_GLYPH, (uint32_t) *s, RF_EM);
            return;
        }
    }
    rf_add (r, RF_GLYPH, c, w * RF_EM);
}

/* After a hyphen or dash inside a word the line may end. */
static void
rf_dash (struct roff *r, uint32_t c)
{
    if (c != '-' && c != 0x2010 && c != 0x2014 && c != 0x2013) return;
    rf_add (r, RF_CUT, 0, 0)->brk = 1;
}

/* A character by its name. */
static void
rf_special (struct roff *r, const char *name)
{
    char own[80];
    snprintf (own, sizeof own, "\\%s", name);
    struct rf_def *def = rf_lookup (r, own);
    if (def && def->text) {                             /* .char */
        char *text = rf_dup (def->text);
        def->text[0] = '\0';                            /* not in itself */
        rf_text_string (r, text);
        if ((def = rf_lookup (r, own)) && def->text) strcpy (def->text, text);
        free (text);
        return;
    }
    if (*name == 'u' && strlen (name) >= 5 && strspn (name + 1, "0123456789ABCDEFabcdef_u") == strlen (name + 1)) {
        for (const char *p = name + 1; *p; ) {
            char *end;
            uint32_t c = (uint32_t) strtoul (p, &end, 16);
            if (end == p) break;
            if (c && c <= 0x10FFFF) rf_glyph (r, c);
            p = *end ? end + 1 : end;
            if (*p == 'u') p++;
        }
        return;
    }
    if (!strncmp (name, "char", 4) && isdigit ((unsigned char) name[4])) {
        rf_glyph (r, (uint32_t) atoi (name + 4) & 0xFF);
        return;
    }
    if (name[0] && !name[1]) { rf_glyph (r, (unsigned char) *name); return; }
    uint32_t c = rf_named (name);
    if (!c) return;
    size_t n = r->env->line.n;
    rf_glyph (r, c);
    /* By their names these two do not go with the end of a sentence. */
    if ((c == '\'' || c == '"') && r->env->line.n > n) r->env->line.at[n].brk = 1;
    if (c == 0x2010 || c == 0x2014) rf_dash (r, c);
}

static int
rf_font_named (struct roff *r, const char *name)
{
    struct rf_env *e = r->env;
    if (!*name || !strcmp (name, "P")) return e->last_font;
    if (!strcmp (name, "R") || !strcmp (name, "1") || !strcmp (name, "TR") || !strcmp (name, "HR")) return RF_R;
    if (!strcmp (name, "I") || !strcmp (name, "2") || !strcmp (name, "TI") || !strcmp (name, "HI")) return RF_I;
    if (!strcmp (name, "B") || !strcmp (name, "3") || !strcmp (name, "TB") || !strcmp (name, "HB")) return RF_B;
    if (!strcmp (name, "BI") || !strcmp (name, "4") || !strcmp (name, "TBI") || !strcmp (name, "HBI")) return RF_BI;
    if (!strcmp (name, "CW") || !strcmp (name, "CR") || !strcmp (name, "C")) return RF_R;
    if (!strcmp (name, "CB")) return RF_B;
    if (!strcmp (name, "CI")) return RF_I;
    if (!strcmp (name, "CBI")) return RF_BI;
    return -1;
}

static void
rf_font (struct roff *r, const char *name)
{
    int font = rf_font_named (r, name);
    if (font < 0) return;
    int was = r->env->font;
    r->env->font = font;
    r->env->last_font = was;
}

/* The next stop behind X, and its kind. */
static int
rf_tab_after (const struct rf_env *e, int x, int *kind)
{
    *kind = 'L';
    for (int i = 0; i < e->n_tabs; i++) if (e->tabs[i] > x) { *kind = e->tab_kind[i]; return e->tabs[i]; }
    int from = e->n_tabs ? e->tabs[e->n_tabs - 1] : 0;
    if (e->tab_every <= 0) return -1;
    return from + ((x - from) / e->tab_every + 1) * e->tab_every;
}

static void
rf_filler (struct roff *r, int c, int width)
{
    if (c <= 0 || c == ' ') { rf_add (r, RF_MOVE, 0, width); return; }
    int each = rf_columns ((uint32_t) c) * RF_EM, odd = each ? width % each : 0;
    if (!each) return;
    if (odd) rf_add (r, RF_MOVE, 0, odd);
    for (int x = odd; x + each <= width; x += each) rf_add (r, RF_GLYPH, (uint32_t) c, each);
}

/* A tab: what follows it, up to the next, is set at the stop. */
static void
rf_tab (struct roff *r, int with)
{
    struct rf_env *e = r->env;
    int kind, x = rf_width (&e->line, 0, e->line.n) + e->start;
    int stop = rf_tab_after (e, x, &kind);
    if (stop < 0) return;
    if (kind != 'L') {
        /* Its width is needed first. */
        struct rf_text t = { NULL, 0, 0 };
        rf_put (&t, "", 0);
        int c;
        while ((c = rf_next (r, 0)) != '\t' && c != 1 && c != '\n' && c != RF_END) {
            if (c == RF_ESC) { rf_puts (&t, "\\"); if ((c = rf_raw (r)) == RF_END) break; }
            rf_putc (&t, (uint32_t) c);
        }
        rf_unread (r, c);
        int w = rf_string_width (r, t.s);
        int over = stop - x - (kind == 'R' ? w : w / 2);
        if (over > 0) rf_filler (r, with, over);
        rf_text_string (r, t.s);
        free (t.s);
        return;
    }
    rf_filler (r, with, stop - x);
}

static void
rf_size_escape (struct roff *r)
{
    int c = rf_next (r, 0), sign = 0;
    if (c == '+' || c == '-') { sign = 1; c = rf_next (r, 0); }
    if (c == '(') { rf_next (r, 0); rf_next (r, 0); return; }
    if (c == '[') { while ((c = rf_next (r, 0)) != ']' && c != '\n' && c != RF_END) ; return; }
    if (c == '\'') { rf_unread (r, c); free (rf_delimited (r)); return; }
    if (!sign && c >= '1' && c <= '3') {
        int d = rf_next (r, 0);
        if (d < '0' || d > '9') rf_unread (r, d == RF_ESC ? r->escape : d);
    }
}

/* What \w and the like measure. The text is set in a line of its own. */
static int
rf_string_width (struct roff *r, const char *s)
{
    struct rf_line keep = r->env->line;
    int font = r->env->font, last = r->env->last_font, start = r->env->start, w;
    memset (&r->env->line, 0, sizeof r->env->line);
    r->env->start = 0;
    rf_text_string (r, s);
    w = rf_width (&r->env->line, 0, r->env->line.n);
    free (r->env->line.at);
    r->env->line = keep;
    r->env->font = font;
    r->env->last_font = last;
    r->env->start = start;
    return w;
}

static void
rf_line_drawn (struct roff *r, int down)
{
    char *s = rf_delimited (r);
    int v = 0;
    size_t n = strspn (s, "0123456789.+-*/()|incmpPvu");
    char *number = savestring (s);
    number[n] = '\0';
    uint32_t c = down ? 0x2502 : r->ascii ? '_' : 0x2500;
    const char *rest = s + n;
    if (*rest == '\\' && rest[1] == '(' && rest[2] && rest[3]) {
        char name[3] = { rest[2], rest[3], 0 };
        if (rf_named (name)) c = rf_named (name);
    } else if (*rest == '\\' && rest[1] == '[') {
        char name[64];
        snprintf (name, sizeof name, "%.*s", (int) strcspn (rest + 2, "]"), rest + 2);
        if (rf_named (name)) c = rf_named (name);
    } else if (*rest == '\\' && rest[1] == '&') c = (unsigned char) rest[2] ? (unsigned char) rest[2] : c;
    else if (*rest) c = (unsigned char) *rest;
    if (rf_number_of (r, number, down ? 'v' : 'm', &v) && !down && v > 0) rf_filler (r, (int) c, v);
    else if (!down && v < 0) rf_add (r, RF_MOVE, 0, v);
    free (number);
    free (s);
}

/* What follows an escape character in text. */
static void
rf_escape (struct roff *r)
{
    char name[256];
    int c = rf_raw (r), v;
    char *s;
    switch (c) {
    case RF_END: return;
    case '\n': return;
    case '(': case '[':
        rf_unread (r, c);
        rf_name (r, name, sizeof name, NULL);
        /* A letter and what goes over it. */
        if (strchr (name, ' ')) {
            char *second = strchr (name, ' ');
            *second++ = '\0';
            uint32_t made = rf_composed (name, second);
            if (made) rf_glyph (r, made);
            else rf_special (r, name);
            return;
        }
        rf_special (r, name);
        return;
    case 'C': s = rf_delimited (r); rf_special (r, s); free (s); return;
    case 'N': s = rf_delimited (r); if (atoi (s) > 0) rf_glyph (r, (uint32_t) atoi (s)); free (s); return;
    case 'f': case 'F':
        rf_name (r, name, sizeof name, NULL);
        if (c == 'f') rf_font (r, name);
        return;
    case 's': rf_size_escape (r); return;
    case 'm': case 'M': case 'g': case 'O': rf_name (r, name, sizeof name, NULL); return;
    case 'H': case 'S': case 'R': case 'x': case 'X': case 'b': case 'D':
        s = rf_delimited (r);
        if (c == 'R') {
            char *blank = strchr (s, ' ');
            if (blank) { *blank++ = '\0'; struct rf_reg *reg = rf_reg (r, s, 1); rf_number_of (r, blank, 'u', &reg->value); }
        } else if (c == 'D' && *s == 'l') {
            if (rf_number_of (r, s + 1, 'm', &v)) rf_add (r, RF_MOVE, 0, v);
        } else if (c == 'b') {
            for (const char *p = s; *p && *p != '\\'; p++) { if (p[1]) continue; rf_glyph (r, (unsigned char) *p); }
        }
        free (s);
        return;
    case 'Y': rf_name (r, name, sizeof name, NULL); return;
    case 'h': s = rf_delimited (r); if (rf_number_of (r, s, 'm', &v)) rf_add (r, RF_MOVE, 0, v / RF_EM * RF_EM + (v % RF_EM * 2 >= RF_EM ? RF_EM : 0)); free (s); return;
    case 'v': s = rf_delimited (r); if (rf_number_of (r, s, 'v', &v)) rf_add (r, RF_RISE, 0, v); free (s); return;
    case 'w': s = rf_delimited (r); v = rf_string_width (r, s); free (s);
        snprintf (name, sizeof name, "%d", v);
        for (char *p = name; *p; p++) rf_glyph (r, (unsigned char) *p);
        return;
    case 'l': rf_line_drawn (r, 0); return;
    case 'L': rf_line_drawn (r, 1); return;
    case 'k': rf_name (r, name, sizeof name, NULL);
        rf_set (r, name, rf_width (&r->env->line, 0, r->env->line.n) + r->env->start);
        return;
    case 'o': {
        s = rf_delimited (r);
        size_t from = r->env->line.n;
        int most = 0;
        rf_text_string (r, s);
        for (size_t i = from; i < r->env->line.n; i++) {
            struct rf_cell *cell = &r->env->line.at[i];
            if (cell->kind == RF_GLYPH && cell->w > most) most = cell->w;
        }
        /* One place, the last on top. */
        if (r->env->line.n > from) {
            struct rf_cell last = r->env->line.at[r->env->line.n - 1];
            r->env->line.at[from] = last;
            r->env->line.n = from + 1;
        }
        free (s);
        return;
    }
    case 'z': {
        size_t from = r->env->line.n;
        c = rf_raw (r);
        if (c == r->escape) rf_escape (r);
        else if (c != '\n' && c != RF_END) rf_glyph (r, (uint32_t) c);
        else { rf_unread (r, c); return; }
        rf_add (r, RF_MOVE, 0, -rf_width (&r->env->line, from, r->env->line.n));
        return;
    }
    case 'Z': {
        size_t from = r->env->line.n;
        s = rf_delimited (r);
        rf_text_string (r, s);
        free (s);
        rf_add (r, RF_MOVE, 0, -rf_width (&r->env->line, from, r->env->line.n));
        return;
    }
    case 'A': case 'B':
        s = rf_delimited (r);
        rf_glyph (r, c == 'A' ? (*s && !strpbrk (s, " \t\\") ? '1' : '0') : (rf_number_of (r, s, 'u', &v) ? '1' : '0'));
        free (s);
        return;
    case 'p': r->env->joined = 0; rf_add (r, RF_CUT, 0, 0); return;
    case 'c': r->env->joined = 1; return;
    case ' ': rf_add (r, RF_MOVE, 0, RF_EM); return;
    case '~': rf_add (r, RF_SPACE, 0, RF_EM); return;
    case '0': rf_add (r, RF_MOVE, 0, RF_EM); return;
    case '|': case '^': case '/': case ',': case '&': case ')': case '{': case '}': case '!': case 'r': case 'u': case 'd':
        if (c == '&' || c == ',') rf_add (r, RF_MOVE, (uint32_t) c, 0);
        return;
    case '%': {
        size_t n = r->env->line.n;
        while (n && r->env->line.at[n - 1].kind == RF_MOVE && !r->env->line.at[n - 1].w && r->env->line.at[n - 1].c == '&') n--;
        /* Twice, by a macro: the word may still end at its dashes. */
        if (r->unhyphened && n && r->env->line.at[n - 1].kind == RF_WHOLE) { r->env->line.at[n - 1].c = 1; return; }
        int starts = !n || r->env->line.at[n - 1].kind == RF_SPACE;
        if (starts || !r->unhyphened) rf_add (r, starts ? RF_WHOLE : RF_SOFT, 0, 0);
        return;
    }
    case ':': rf_add (r, RF_CUT, 0, 0); return;
    case '\t': rf_tab (r, r->env->tab_char); return;
    case 'e': rf_glyph (r, (uint32_t) r->escape); return;
    case '\\': rf_glyph (r, '\\'); return;
    case '-': rf_glyph (r, r->ascii ? '-' : rf_minus); return;
    case '_': rf_glyph (r, '_'); return;
    case '\'': rf_glyph (r, 0xB4); return;
    case '`': rf_glyph (r, '`'); return;
    case 't': rf_tab (r, r->env->tab_char); return;
    case 'a': rf_tab (r, r->env->leader_char); return;
    case '?': while ((c = rf_raw (r)) != RF_END && c != '\n') if (c == r->escape && (c = rf_raw (r)) == '?') return; return;
    default: rf_glyph (r, (uint32_t) c); return;
    }
}

/* One character of text. */
static void
rf_char (struct roff *r, int c)
{
    if (c == '\t') { rf_tab (r, r->env->tab_char); return; }
    if (c == 1) { rf_tab (r, r->env->leader_char); return; }
    if (c < 32) return;
    char own[8] = "\\";
    struct rf_text one = { NULL, 0, 0 };
    if (rf_get (r, " chars")) {
        rf_putc (&one, (uint32_t) c);
        snprintf (own + 1, sizeof own - 1, "%s", one.s);
        free (one.s);
        if (rf_lookup (r, own)) { rf_special (r, own + 1); return; }
    }
    if (c == 0xA0) { rf_add (r, RF_MOVE, 0, RF_EM); return; }
    rf_glyph (r, (uint32_t) c);
    if (c == '-') {
        /* Not behind the first of a word: options stay whole. */
        struct rf_line *line = &r->env->line;
        size_t k = line->n - 1;
        while (k && line->at[k - 1].kind != RF_GLYPH && line->at[k - 1].kind != RF_SPACE && line->at[k - 1].kind != RF_MOVE) k--;
        if (k && line->at[k - 1].kind == RF_GLYPH && line->at[k - 1].c != '-') rf_dash (r, '-');
    } else if (c == 0x2010 || c == 0x2014) rf_dash (r, (uint32_t) c);
}

/* Set S where we are, as part of the line. */
static void
rf_text_string (struct roff *r, const char *s)
{
    int keep[4], n = r->n_back;
    memcpy (keep, r->back, sizeof keep);
    r->n_back = 0;
    rf_push_copy (r, s);
    if (r->ended) return;
    int depth = r->depth, c;
    r->in[depth - 1].loop = 1;
    while ((c = rf_next (r, 0)) != RF_END)
        if (c == RF_ESC) rf_escape (r);
        else if (c == ' ') rf_add (r, RF_SPACE, 0, r->env->space * RF_EM / 12)->brk = 1;
        else if (c != '\n') rf_char (r, c);
    while (r->depth >= depth) rf_pop (r);
    memcpy (r->back, keep, sizeof keep);
    r->n_back = n;
}

/* Does the line end a sentence? */
static int
rf_sentence_end (const struct rf_line *line)
{
    for (size_t i = line->n; i-- > 0; ) {
        const struct rf_cell *cell = &line->at[i];
        if (cell->kind == RF_CUT || (cell->kind == RF_MOVE && !cell->w && cell->c != '&')) continue;
        if (cell->kind != RF_GLYPH) return 0;
        uint32_t c = cell->brk ? 0 : cell->c;
        if (c == '.' || c == '?' || c == '!') return 1;
        if (c != '"' && c != '\'' && c != ')' && c != ']' && c != '*' && c != 0x2020 && c != 0x2021 && c != 0x201D && c != 0x2019) return 0;
    }
    return 0;
}

/* Blanks between words; those that follow each other are one. */
static void
rf_blank (struct roff *r, int w)
{
    struct rf_line *line = &r->env->line;
    if (line->n && line->at[line->n - 1].kind == RF_SPACE && line->at[line->n - 1].brk == 1) line->at[line->n - 1].w += w;
    else rf_add (r, RF_SPACE, 0, w)->brk = 1;
}

/* A line of text is read: set what is full, and see who waited for it. */
static void
rf_text_done (struct roff *r)
{
    struct rf_env *e = r->env;
    r->text_lines++;
    if (e->fill && !e->joined) while (e->line.n && e->line.at[e->line.n - 1].kind == RF_SPACE && e->line.at[e->line.n - 1].brk == 1) e->line.n--;
    if (!e->joined) {
        if (!e->fill || e->center > 0 || e->right > 0) {
            int more = e->has_once;
            if (e->line.n) rf_break (r);
            else if (!more) { struct rf_row row = { NULL, 0 }; rf_row_out (r, &row); }
        } else rf_fill (r);
    }
    /* What waits for a line of text. */
    int joined = e->joined;
    if (r->trap2 && (!joined) && --r->trap2_lines <= 0) { void (*act) (struct roff *) = r->trap2; r->trap2 = NULL; act (r); }
    if (r->trap && (!joined) && --r->trap_lines <= 0) { void (*act) (struct roff *) = r->trap; r->trap = NULL; act (r); }
    if (e->trap > 0 && (!e->trap_c || !joined) && !--e->trap) {
        struct rf_text t = { NULL, 0, 0 };
        rf_puts (&t, "."); rf_puts (&t, e->trap_name); rf_puts (&t, "\n");
        rf_push (r, t.s, t.n);
        r->bol = 1;
    }
}

/* A line of text, up to its end. */
static void
rf_text_line (struct roff *r)
{
    struct rf_env *e = r->env;
    int c = rf_raw (r), blanks = 0;
    if (c == '\n' || (c == RF_END && !e->joined)) {
        if (c == RF_END) return;
        /* An empty line. */
        struct rf_def *own = rf_lookup (r, " blank");
        if (own) { rf_push_copy (r, "\n"); (void) rf_raw (r); return; }
        rf_break (r);
        rf_blank_rows (r, 1);
        return;
    }
    /* What only changes the font may stand before the blanks. */
    int font = e->font, last = e->last_font, any = 0;
    for (int d; c == r->escape && c && (d = rf_raw (r)) != RF_END; c = rf_raw (r)) {
        rf_unread (r, d);
        if (d != 'f') break;
        rf_escape (r);
        any = 1;
    }
    int new_font = e->font, new_last = e->last_font, only_font = 0;
    e->font = font;
    e->last_font = last;
    while (c == ' ') { blanks++; c = rf_raw (r); }
    only_font = any && c == '\n';
    if (only_font) {
        /* Nothing to set, but a word of no width where lines are filled. */
        if (e->fill && !e->joined && (!e->line.n || e->line.at[e->line.n - 1].kind != RF_SPACE)) {
            if (e->line.n) rf_blank (r, RF_EM * (e->space + (rf_sentence_end (&e->line) ? e->sentence : 0)) / 12);
            else rf_add (r, RF_MOVE, 0, 0);
        }
        e->font = new_font;
        e->last_font = new_last;
        return;
    }
    if (c == '\n' && e->fill) { rf_break (r); rf_blank_rows (r, 1); return; }
    if (blanks && (!e->joined || e->joined == 2)) {
        if (e->fill) {
            rf_break (r);
            e->once = (e->has_once ? e->once : e->indent) + blanks * RF_EM * e->space / 12;
            e->has_once = 1;
        } else for (int i = 0; i < blanks; i++) rf_add (r, RF_MOVE, 0, RF_EM);
    } else if (blanks) rf_add (r, RF_SPACE, 0, blanks * RF_EM)->brk = 1;
    else if (!e->joined && e->line.n && e->fill) {
        struct rf_cell *last = &e->line.at[e->line.n - 1];
        if (last->kind != RF_SPACE)
            rf_add (r, RF_SPACE, 0, RF_EM * (e->space + (rf_sentence_end (&e->line) ? e->sentence : 0)) / 12)->brk = 1;
    }
    e->font = new_font;
    e->last_font = new_last;
    if (!e->joined) e->start = -rf_width (&e->line, 0, e->line.n) + (e->fill || !r->tab_blanks ? 0 : blanks * RF_EM);
    e->joined = 0;
    rf_unread (r, c);
    for (int again = 0; ; ) {
        if (!again) c = rf_next (r, 0);
        again = 0;
        if (c == RF_END || c == '\n') break;
        if (c == RF_ESC) {
            /* Behind a \c only what takes no room leaves it standing. */
            size_t n = e->line.n;
            rf_escape (r);
            e = r->env;
            if (e->line.n > n && (e->line.at[e->line.n - 1].w || e->line.at[e->line.n - 1].c == '&')) e->joined = 0;
            continue;
        }
        e->joined = 0;
        if (c != ' ') { rf_char (r, c); continue; }
        int n = 1;
        while ((c = rf_next (r, 0)) == ' ') n++;
        again = 1;
        if (!e->fill) {
            for (int i = 0; i < n; i++) rf_add (r, RF_MOVE, 0, RF_EM * e->space / 12);
            continue;
        }
        if (c == '\n' || c == RF_END) continue;
        rf_fill (r);
        if (!e->line.n) continue;
        int wide = n * e->space;
        if (n > 1 && rf_sentence_end (&e->line)) wide = (n - 1) * e->space + e->sentence;
        rf_blank (r, wide * RF_EM / 12);
    }
    rf_text_done (r);
}

/* To whole columns, or rows; a half goes down. */
static int
rf_even (int v, int unit)
{
    return (v < 0 ? -((-v + unit / 2 - 1) / unit) : (v + unit / 2 - 1) / unit) * unit;
}

/* ---- requests --------------------------------------------------------------------- */

/* Run the macro of DEF with these arguments, which are taken over. */
static void
rf_call (struct roff *r, const char *name, struct rf_def *def, char **args, int n)
{
    if (def->rows) {
        rf_args_free (args, n);
        rf_break (r);
        for (int i = 0; i < def->n_rows; i++) {
            struct rf_row row = { NULL, 0 };
            row.n = def->rows[i].n;
            row.at = xmalloc ((size_t) (row.n + 1) * sizeof *row.at);
            if (row.n) memcpy (row.at, def->rows[i].at, (size_t) row.n * sizeof *row.at);
            rf_row_out (r, &row);
        }
        return;
    }
    char *text = xmalloc (def->n + 1);
    memcpy (text, def->text, def->n + 1);
    rf_push (r, text, def->n);
    if (r->ended) { rf_args_free (args, n); return; }
    struct rf_source *s = &r->in[r->depth - 1];
    s->macro = 1;
    s->name = rf_dup (name);
    s->args = args;
    s->n_args = n;
    s->def = def;
    def->refs++;
}

/* Everything up to the end of what a condition governs, unread. */
static char *
rf_governed (struct roff *r)
{
    struct rf_text t = { NULL, 0, 0 };
    rf_put (&t, "", 0);
    int level = 0, c;
    while ((c = rf_raw (r)) != RF_END) {
        if (c == '\n') { rf_puts (&t, "\n"); if (level <= 0) break; continue; }
        rf_putc (&t, (uint32_t) c);
        if (c != r->escape || !r->escape) continue;
        c = rf_raw (r);
        if (c == RF_END) break;
        rf_putc (&t, (uint32_t) c);
        if (c == '{') level++;
        else if (c == '}') level--;
        else if (c == '"' || c == '#') {
            while ((c = rf_raw (r)) != '\n' && c != RF_END) rf_putc (&t, (uint32_t) c);
            if (c == '\n') { rf_puts (&t, "\n"); if (level <= 0) break; }
        }
    }
    return t.s;
}

static int
rf_condition (struct roff *r)
{
    int not = 0, c, v = 0, ok = 1;
    rf_blanks (r);
    c = rf_next (r, 1);
    while (c == '!') { not = !not; c = rf_next (r, 1); }
    while (c == ' ') c = rf_next (r, 1);
    char name[256];
    int next;
    switch (c) {
    case 't': case 'e': case 'v': v = 0; break;
    case 'n': case 'o': v = 1; break;
    case 'd': case 'r': case 'c': case 'F': case 'S': case 'm':
        if (!rf_word (r, name, sizeof name)) break;
        if (c == 'd') v = rf_lookup (r, name) != NULL || !strcmp (name, ".T");
        else if (c == 'r') v = rf_reg (r, name, 0) != NULL || rf_state (r, name, &next);
        else if (c == 'c') {
            const char *s = name;
            char inner[256];
            if (*s == '\\' && s[1] == '[') { snprintf (inner, sizeof inner, "%.*s", (int) strcspn (s + 2, "]"), s + 2); s = inner; }
            else if (*s == '\\' && s[1] == '(') s += 2;
            v = !s[1] || rf_named (s) != 0 || *s == '\\' || *s == 'u';
        } else if (c == 'F') v = rf_font_named (r, name) >= 0;
        else v = c == 'm' ? 0 : 1;
        break;
    default:
        if (c == RF_END || c == '\n') { rf_unread (r, c); break; }
        if (c != RF_ESC && c != '(' && c != '+' && c != '-' && c != '|' && c != '.' && !(c >= '0' && c <= '9')) {
            /* Two texts. They are compared as they would be set. */
            struct rf_text a = { NULL, 0, 0 }, b = { NULL, 0, 0 }, *into = &a;
            rf_put (&a, "", 0); rf_put (&b, "", 0);
            int level = r->depth, d;
            while ((d = rf_next (r, 0)) != RF_END && d != '\n') {
                if (d == c && r->depth <= level) { if (into == &b) break; into = &b; continue; }
                if (d == RF_ESC) { rf_puts (into, "\\"); if ((d = rf_raw (r)) == RF_END) break; }
                rf_putc (into, (uint32_t) d);
            }
            if (d == '\n') rf_unread (r, d);
            v = !strcmp (a.s, b.s);
            free (a.s);
            free (b.s);
            break;
        }
        rf_unread (r, c == RF_ESC ? r->escape : c);
        v = rf_expression (r, 'u', &ok) > 0 && ok;
    }
    return not ? !v : v;
}

/* Go on with what a true condition governs, as if a line began here. */
static void
rf_go_on (struct roff *r)
{
    int c;
    for (;;) {
        while ((c = rf_raw (r)) == ' ') ;
        if (c != r->escape) break;
        int d = rf_raw (r);
        if (d == '{') continue;
        if (d == '\n') continue;
        rf_unread (r, d);
        break;
    }
    rf_unread (r, c);
    r->bol = 1;
}

enum {
    RQ_IF, RQ_IE, RQ_EL, RQ_WHILE, RQ_BREAK, RQ_CONTINUE, RQ_RETURN, RQ_DE, RQ_AM, RQ_IG, RQ_DS, RQ_AS, RQ_NR, RQ_RR,
    RQ_RM, RQ_RN, RQ_ALS, RQ_ALN, RQ_AF, RQ_BR, RQ_SP, RQ_FI, RQ_NF, RQ_AD, RQ_NA, RQ_CE, RQ_RJ, RQ_IN, RQ_TI, RQ_LL,
    RQ_LT, RQ_FT, RQ_HY, RQ_NH, RQ_TA, RQ_TC, RQ_LC, RQ_IT, RQ_NS, RQ_RS, RQ_SO, RQ_MSO, RQ_TR, RQ_EC, RQ_EO, RQ_CC,
    RQ_C2, RQ_DI, RQ_DA, RQ_EV, RQ_EX, RQ_AB, RQ_NOP, RQ_SS, RQ_LS, RQ_BRP, RQ_TL, RQ_CHAR, RQ_SHIFT, RQ_SKIP, RQ_HW, RQ_MK,
    RQ_EM, RQ_TS, RQ_DO, RQ_CHOP, RQ_LENGTH, RQ_SUBSTRING, RQ_BP,
};

static void
rf_store (struct roff *r, const char *name, int add)
{
    /* The body, up to a line that begins with "." and END. */
    char end[64];
    if (!rf_word (r, end, sizeof end)) strcpy (end, ".");
    rf_rest (r);
    struct rf_text t = { NULL, 0, 0 };
    rf_put (&t, "", 0);
    struct rf_def *was = add ? rf_lookup (r, name) : NULL;
    if (was && was->text) rf_put (&t, was->text, was->n);
    size_t line = t.n;
    int c;
    while ((c = rf_next (r, 0)) != RF_END) {
        if (c == RF_ESC) {
            rf_puts (&t, "\\");
            if ((c = rf_raw (r)) == RF_END) break;
            rf_putc (&t, (uint32_t) c);
            continue;
        }
        if (c == '\n') {
            char *s = t.s + line;
            if (*s == '.' || *s == '\'') {
                s++;
                while (*s == ' ' || *s == '\t') s++;
                size_t n = strlen (end);
                if (!strncmp (s, end, n) && (!s[n] || s[n] == ' ' || s[n] == '\t' || s[n] == '\\')) {
                    t.n = line;
                    t.s[line] = '\0';
                    break;
                }
            }
            rf_puts (&t, "\n");
            line = t.n;
            continue;
        }
        rf_putc (&t, (uint32_t) c);
    }
    if (name && !(was && was->act)) rf_define (r, name, t.s, t.n);
    free (t.s);
}

static struct rf_env *
rf_env_copy (const struct rf_env *from)
{
    struct rf_env *e = xmalloc (sizeof *e);
    *e = *from;
    memset (&e->line, 0, sizeof e->line);
    e->has_once = e->joined = e->trap = e->center = e->right = e->start = 0;
    return e;
}

static void
rf_div_begin (struct roff *r, const char *name)
{
    struct rf_div *d = xmalloc (sizeof *d);
    memset (d, 0, sizeof *d);
    d->up = r->div;
    d->name = rf_dup (name);
    r->div = d;
}

static struct rf_def *
rf_div_end (struct roff *r)
{
    struct rf_div *d = r->div;
    struct rf_def *def = rf_def_new ();
    def->rows = d->rows ? d->rows : xmalloc (sizeof *def->rows);
    def->n_rows = d->n;
    rf_set (r, "dn", d->n * RF_VEE);
    rf_set (r, "dl", d->wide);
    r->div = d->up;
    free (d->name);
    free (d);
    return def;
}

/* A line with three parts: the first character parts them. */
static void
rf_title (struct roff *r, const char *left, const char *middle, const char *right, int length)
{
    struct rf_env *e = rf_env_copy (r->env), *was = r->env;
    e->indent = 0;
    e->fill = 0;
    e->center = e->right = 0;
    r->env = e;
    int l, m, w;
    l = rf_string_width (r, left);
    m = rf_string_width (r, middle);
    w = rf_string_width (r, right);
    rf_text_string (r, left);
    int at = ((length - m) / 2 + RF_EM / 2) / RF_EM * RF_EM;
    if (*middle) { rf_add (r, RF_MOVE, 0, at - l); rf_text_string (r, middle); l = at + m; }
    if (*right) { rf_add (r, RF_MOVE, 0, length - w - l); rf_text_string (r, right); }
    size_t n = e->line.n;
    for (size_t i = 0; i < n; i++) if (e->line.at[i].kind == RF_SPACE) e->line.at[i].kind = RF_MOVE;
    rf_set_row (r, e->line.at, n, 0, 0, 0);
    free (e->line.at);
    free (e);
    r->env = was;
}

static void
rf_include (struct roff *r, const char *name)
{
    int files = 0;
    for (int i = 0; i < r->depth; i++) files += r->in[i].file;
    FILE *in = r->open ? r->open (name, files > 10) : NULL;
    if (!in) return;
    struct rf_text t = { NULL, 0, 0 };
    char part[8192];
    size_t got;
    rf_put (&t, "", 0);
    while (t.n < (64u << 20) && (got = fread (part, 1, sizeof part, in)) > 0) rf_put (&t, part, got);
    fclose (in);
    rf_push (r, t.s, t.n);
    if (!r->ended) r->in[r->depth - 1].file = 1;
}

/* The character W stands for: itself, or one with a name. */
static uint32_t
rf_one (const char **at)
{
    const unsigned char *p = (const unsigned char *) *at;
    if (*p == '\\' && p[1]) {
        char name[64];
        if (p[1] == '(' && p[2] && p[3]) { snprintf (name, sizeof name, "%.2s", p + 2); *at += 4; return rf_named (name); }
        if (p[1] == '[') {
            size_t n = strcspn ((const char *) p + 2, "]");
            snprintf (name, sizeof name, "%.*s", (int) n, p + 2);
            *at += n + 2 + (p[2 + n] != 0);
            return rf_named (name);
        }
        uint32_t c = p[1];
        *at += 2;
        return c == '-' ? (uint32_t) rf_minus : c == ' ' || c == '~' ? ' ' : c == '&' || c == '%' ? 0 : c == 'e' ? '\\' : c == '\'' ? 0xB4 : c;
    }
    uint32_t c = *p;
    int more = c >= 0xF0 ? 3 : c >= 0xE0 ? 2 : c >= 0xC0 ? 1 : 0;
    if (more) c &= more == 3 ? 7 : more == 2 ? 15 : 31;
    (*at)++;
    while (more-- && (**at & 0xC0) == 0x80) c = c << 6 | ((unsigned char) *(*at)++ & 63);
    return c;
}

static void
rf_request (struct roff *r, const struct rf_def *def)
{
    struct rf_env *e = r->env;
    char name[256], other[256];
    int v = 0, c;
    char *s;
    int quiet = r->quiet == -2;         /* set by the caller for '  */
    (void) quiet;
    switch (def->arg) {
    case RQ_IF: case RQ_IE:
        v = rf_condition (r);
        r->last_if = v;
        if (def->arg == RQ_IE && r->n_else < 64) r->else_stack[r->n_else++] = !v;
        if (v) { rf_go_on (r); return; }
        free (rf_governed (r));
        return;
    case RQ_EL:
        v = r->n_else ? r->else_stack[--r->n_else] : 0;
        if (v) { rf_go_on (r); return; }
        free (rf_governed (r));
        return;
    case RQ_WHILE: {
        s = rf_governed (r);
        struct rf_text t = { NULL, 0, 0 };
        rf_puts (&t, ".if "); rf_puts (&t, s);
        free (s);
        for (int turns = 0; turns < 100000 && !r->ended; turns++) {
            rf_push_copy (r, t.s);
            if (r->ended) break;
            int depth = r->depth;
            r->in[depth - 1].loop = 1;
            r->bol = 1;
            r->last_if = 0;
            r->broke = 0;
            int first = 1, held = 0;
            while (r->depth >= depth && !r->ended && !r->broke) {
                struct rf_source *top = &r->in[r->depth - 1];
                if (r->depth == depth && top->at >= top->end && !r->n_back) break;
                rf_run (r, depth);
                if (first) held = r->last_if;
                first = 0;
            }
            while (r->depth >= depth) rf_pop (r);
            r->n_back = 0;
            if (r->broke == 1 || !held) break;
        }
        r->broke = 0;
        free (t.s);
        r->bol = 1;
        return;
    }
    case RQ_BREAK: r->broke = 1; break;
    case RQ_CONTINUE: r->broke = 2; break;
    case RQ_RETURN:
        while (r->depth) {
            struct rf_source *top = &r->in[r->depth - 1];
            if (top->loop) { top->at = top->end; break; }
            int macro = top->macro;
            rf_pop (r);
            if (macro) break;
        }
        r->n_back = 0;
        return;
    case RQ_DE: case RQ_AM:
        if (rf_word (r, name, sizeof name)) rf_store (r, name, def->arg == RQ_AM);
        else rf_rest (r);
        return;
    case RQ_IG: rf_store (r, NULL, 0); return;
    case RQ_DS: case RQ_AS: {
        if (!rf_word (r, name, sizeof name)) break;
        s = rf_line_text (r);
        struct rf_def *was = def->arg == RQ_AS ? rf_lookup (r, name) : NULL;
        struct rf_text t = { NULL, 0, 0 };
        rf_put (&t, "", 0);
        if (was && was->text) rf_put (&t, was->text, was->n);
        rf_puts (&t, s);
        rf_define (r, name, t.s, t.n);
        free (t.s);
        free (s);
        return;
    }
    case RQ_NR: {
        if (!rf_word (r, name, sizeof name)) break;
        int was = rf_get (r, name);
        if (rf_number (r, 'u', was, &v)) {
            rf_set (r, name, v);
            if (rf_number (r, 'u', 0, &v)) rf_reg (r, name, 1)->step = v;
        }
        break;
    }
    case RQ_RR:
        while (rf_word (r, name, sizeof name)) {
            struct rf_reg *reg = rf_reg (r, name, 0);
            if (!reg) continue;
            size_t i = (size_t) (reg - r->regs);
            free (reg->name);
            memmove (reg, reg + 1, (--r->n_regs - i) * sizeof *reg);
        }
        break;
    case RQ_RM: while (rf_word (r, name, sizeof name)) rf_bind (r, name, NULL); break;
    case RQ_RN: case RQ_ALS: {
        if (!rf_word (r, name, sizeof name) || !rf_word (r, other, sizeof other)) break;
        struct rf_def *from = rf_lookup (r, def->arg == RQ_RN ? name : other);
        if (!from) break;
        rf_bind (r, def->arg == RQ_RN ? other : name, from);
        if (def->arg == RQ_RN) rf_bind (r, name, NULL);
        break;
    }
    case RQ_ALN:
        if (rf_word (r, name, sizeof name) && rf_word (r, other, sizeof other)) rf_set (r, name, rf_get (r, other));
        break;
    case RQ_AF:
        if (rf_word (r, name, sizeof name) && rf_word (r, other, sizeof other))
            snprintf (rf_reg (r, name, 1)->form, sizeof r->regs->form, "%s", other);
        break;
    case RQ_BR: rf_rest (r); if (r->quiet >= 0) rf_break (r); return;
    case RQ_BRP: rf_rest (r); rf_break_adjusted (r); return;
    case RQ_SP:
        if (r->quiet >= 0) rf_break (r);
        if (!rf_number (r, 'v', 0, &v)) v = RF_VEE;
        rf_rest (r);
        v = rf_even (v, RF_VEE) / RF_VEE;
        if (v < 0) r->owed -= v; else rf_blank_rows (r, v);
        return;
    case RQ_BP: rf_rest (r); rf_break (r); return;
    case RQ_FI: case RQ_NF: rf_rest (r); if (r->quiet >= 0) rf_break (r); e->fill = def->arg == RQ_FI; return;
    case RQ_AD:
        rf_blanks (r);
        c = rf_next (r, 0);
        if (c == 'l' || c == 'b' || c == 'c' || c == 'r') e->adjust = c;
        else if (c == 'n') e->adjust = 'b';
        else if (c >= '0' && c <= '9') e->adjust = c == '0' || c == '2' ? 'l' : c == '1' ? 'b' : c == '3' ? 'c' : 'r';
        else { e->adjust = e->last_adjust; rf_unread (r, c == RF_ESC ? r->escape : c); }
        e->last_adjust = e->adjust == 'l' ? 'b' : e->adjust;
        break;
    case RQ_NA: e->adjust = 'l'; break;
    case RQ_CE: case RQ_RJ:
        if (r->quiet >= 0) rf_break (r);
        if (!rf_number (r, 'u', 0, &v)) v = 1;
        e->center = def->arg == RQ_CE ? v : 0;
        e->right = def->arg == RQ_RJ ? v : 0;
        break;
    case RQ_IN:
        c = rf_number (r, 'm', e->indent, &v);
        rf_rest (r);
        if (r->quiet >= 0) rf_break (r);
        if (!c) v = rf_reg (r, " in", 0) ? rf_get (r, " in") : e->indent;
        rf_set (r, " in", e->indent);
        /* The line begun stays where it is. */
        if (e->line.n && !e->has_once) { e->once = e->indent; e->has_once = 1; }
        e->indent = v > 0 ? rf_even (v, RF_EM) : 0;
        return;
    case RQ_TI:
        c = rf_number (r, 'm', e->indent, &v);
        rf_rest (r);
        if (r->quiet >= 0) rf_break (r);
        if (c) { e->once = v > 0 ? rf_even (v, RF_EM) : 0; e->has_once = 1; }
        return;
    case RQ_LL:
        if (rf_number (r, 'm', e->length, &v)) { rf_set (r, " ll", e->length); e->length = v > 0 ? v : RF_EM; }
        else { v = rf_get (r, " ll"); if (v) { rf_set (r, " ll", e->length); e->length = v; } }
        break;
    case RQ_LT: if (rf_number (r, 'm', e->title_length, &v)) e->title_length = v; break;
    case RQ_FT: rf_word (r, name, sizeof name); rf_font (r, name); break;
    case RQ_HY: e->hy = rf_number (r, 'u', 0, &v) ? v : 4; break;
    case RQ_NH: e->hy = 0; break;
    case RQ_HW:
        while (rf_word (r, name, sizeof name)) {
            if (strspn (name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-") != strlen (name)) continue;
            for (char *p = name; *p; p++) *p = (char) tolower ((unsigned char) *p);
            rf_puts (&r->words, name);
            rf_puts (&r->words, " ");
        }
        break;
    case RQ_TA: {
        int every = 0, last = 0;
        e->n_tabs = 0;
        e->tab_every = 0;
        while (rf_word (r, name, sizeof name)) {
            if (!strcmp (name, "T")) { every = 1; continue; }
            size_t n = strlen (name);
            int kind = 'L', plus = *name == '+';
            if (n > 1 && (name[n - 1] == 'R' || name[n - 1] == 'C' || name[n - 1] == 'L')) { kind = name[n - 1]; name[n - 1] = '\0'; }
            if (!rf_number_of (r, name + plus, 'm', &v)) continue;
            if (every) { e->tab_every = v; break; }
            if (plus) v += last;
            last = v;
            if (e->n_tabs < 64) { e->tab_kind[e->n_tabs] = (char) kind; e->tabs[e->n_tabs++] = v; }
        }
        break;
    }
    case RQ_TC: case RQ_LC: {
        const char *p = name;
        v = rf_word (r, name, sizeof name) ? (int) rf_one (&p) : 0;
        if (def->arg == RQ_TC) e->tab_char = v; else e->leader_char = v;
        break;
    }
    case RQ_IT:
        e->trap = 0;
        if (rf_number (r, 'u', 0, &v) && rf_word (r, name, sizeof name)) {
            e->trap = v;
            snprintf (e->trap_name, sizeof e->trap_name, "%s", name);
        }
        break;
    case RQ_NS: r->no_space = 1; break;
    case RQ_RS: r->no_space = 0; break;
    case RQ_SO: rf_word (r, name, sizeof name); rf_rest (r); rf_include (r, name); r->bol = 1; return;
    case RQ_MSO: if (rf_word (r, name, sizeof name) && !strncmp (name, "www", 3) && r->web) r->web (r); break;
    case RQ_TR: {
        s = rf_line_text (r);
        const char *p = s;
        while (*p && r->n_tr < 256) {
            uint32_t from = rf_one (&p), to = *p ? rf_one (&p) : ' ';
            for (c = 0; c < r->n_tr && r->tr[c].from != from; c++) ;
            r->tr[c].from = from;
            r->tr[c].to = to;
            if (c == r->n_tr) r->n_tr++;
        }
        free (s);
        return;
    }
    case RQ_EC: r->escape = rf_word (r, name, sizeof name) ? (unsigned char) *name : '\\'; break;
    case RQ_EO: rf_rest (r); r->escape = 0; return;
    case RQ_CC: r->control = rf_word (r, name, sizeof name) ? (unsigned char) *name : '.'; break;
    case RQ_C2: rf_set (r, " c2", rf_word (r, name, sizeof name) ? (unsigned char) *name : '\''); break;
    case RQ_DI: case RQ_DA:
        if (rf_word (r, name, sizeof name)) rf_div_begin (r, name);
        else if (r->div && *r->div->name) {
            char *to = rf_dup (r->div->name);
            struct rf_def *made = rf_div_end (r);
            rf_bind (r, to, made);
            free (to);
        }
        break;
    case RQ_EV:
        if (rf_word (r, name, sizeof name)) {
            for (c = 0; c < r->n_envs && strcmp (r->env_names[c], name); c++) ;
            if (c == r->n_envs) {
                if (c == 16) break;
                r->env_names[c] = rf_dup (name);
                r->envs[c] = rf_env_copy (&r->main_env);
                r->envs[c]->indent = 0;
                r->n_envs++;
            }
            if (r->n_env_stack < 32) { r->env_stack[r->n_env_stack++] = r->env; r->env = r->envs[c]; }
        } else if (r->n_env_stack) r->env = r->env_stack[--r->n_env_stack];
        break;
    case RQ_EX: rf_break (r); r->ended = 1; return;
    case RQ_AB: rf_break (r); r->ended = 1; return;
    case RQ_NOP: case RQ_DO:
        while ((c = rf_raw (r)) == ' ') ;
        if (def->arg == RQ_DO) { rf_unread (r, c); rf_unread (r, r->control); r->bol = 1; return; }
        rf_unread (r, c);
        r->bol = 0;
        rf_text_line (r);
        return;
    case RQ_SS:
        if (rf_number (r, 'u', 0, &v)) { e->space = v > 1200 ? 1200 : v > 0 ? (v + 11) / 12 * 12 : 12; if (rf_number (r, 'u', 0, &v)) e->sentence = v < 0 ? 0 : v > 1200 ? 1200 : v; }
        break;
    case RQ_LS: e->spacing = rf_number (r, 'u', e->spacing, &v) ? v : 1; if (e->spacing > 20) e->spacing = 20; break;
    case RQ_TL: {
        s = rf_line_text (r);
        char *parts[3] = { "", "", "" }, *p = s;
        if (*p) {
            char mark = *p++;
            for (int i = 0; i < 3 && p; i++) { parts[i] = p; if ((p = strchr (p, mark))) *p++ = '\0'; }
        }
        rf_break (r);
        rf_title (r, parts[0], parts[1], parts[2], e->title_length);
        free (s);
        return;
    }
    case RQ_CHAR: {
        if (!rf_word (r, name, sizeof name)) break;
        const char *p = name;
        char plain[250];
        if (*p == '\\' && p[1] == '[') { snprintf (plain, sizeof plain, "%.*s", (int) strcspn (p + 2, "]"), p + 2); p = plain; }
        else if (*p == '\\' && p[1] == '(') p += 2;
        else if (*p == '\\') p++;
        snprintf (other, sizeof other, "\\%s", p);
        s = rf_line_text (r);
        /* One that is there already keeps its form where only a fallback is meant. */
        rf_define (r, other, s, strlen (s));
        rf_set (r, " chars", 1);
        free (s);
        return;
    }
    case RQ_SHIFT: {
        struct rf_source *m = rf_macro (r);
        if (!rf_number (r, 'u', 0, &v)) v = 1;
        for (; m && v > 0 && m->n_args; v--) {
            free (m->args[0]);
            memmove (m->args, m->args + 1, (size_t) --m->n_args * sizeof *m->args);
        }
        break;
    }
    case RQ_MK:
        if (rf_word (r, name, sizeof name)) rf_set (r, name, r->rows * RF_VEE);
        break;
    case RQ_EM: if (rf_word (r, name, sizeof name)) snprintf (r->end_macro, sizeof r->end_macro, "%s", name); break;
    case RQ_CHOP: {
        struct rf_def *was;
        if (rf_word (r, name, sizeof name) && (was = rf_lookup (r, name)) && was->text && was->n) {
            s = rf_dup (was->text);
            rf_define (r, name, s, was->n - 1);
            free (s);
        }
        break;
    }
    case RQ_LENGTH:
        if (!rf_word (r, name, sizeof name)) break;
        s = rf_line_text (r);
        rf_set (r, name, (int) strlen (s));
        free (s);
        return;
    case RQ_SUBSTRING: {
        struct rf_def *was;
        int from = 0, to = -1;
        if (!rf_word (r, name, sizeof name) || !(was = rf_lookup (r, name)) || !was->text) break;
        int n = (int) was->n;
        if (!rf_number (r, 'u', 0, &from)) break;
        if (!rf_number (r, 'u', 0, &to)) to = -1;
        /* A minus here counts from the end. */
        if (from < 0) from += n;
        if (to < 0) to += n;
        if (from < 0) from = 0;
        if (to >= n) to = n - 1;
        s = rf_dup (was->text);
        rf_define (r, name, s + (from < n ? from : n), to >= from ? (size_t) (to - from + 1) : 0);
        free (s);
        break;
    }
    case RQ_TS: return;
    default: break;
    }
    rf_rest (r);
}

static const struct { const char *name; int what; } rf_requests[] = {
    { "if", RQ_IF }, { "ie", RQ_IE }, { "el", RQ_EL }, { "while", RQ_WHILE }, { "break", RQ_BREAK },
    { "continue", RQ_CONTINUE }, { "return", RQ_RETURN }, { "de", RQ_DE }, { "de1", RQ_DE }, { "am", RQ_AM },
    { "am1", RQ_AM }, { "ig", RQ_IG }, { "ds", RQ_DS }, { "ds1", RQ_DS }, { "as", RQ_AS }, { "as1", RQ_AS },
    { "nr", RQ_NR }, { "rr", RQ_RR }, { "rm", RQ_RM }, { "rn", RQ_RN }, { "als", RQ_ALS }, { "aln", RQ_ALN },
    { "af", RQ_AF }, { "br", RQ_BR }, { "brp", RQ_BRP }, { "sp", RQ_SP }, { "bp", RQ_BP }, { "fi", RQ_FI },
    { "nf", RQ_NF }, { "ad", RQ_AD }, { "na", RQ_NA }, { "ce", RQ_CE }, { "rj", RQ_RJ }, { "in", RQ_IN },
    { "ti", RQ_TI }, { "ll", RQ_LL }, { "lt", RQ_LT }, { "ft", RQ_FT }, { "hy", RQ_HY }, { "nh", RQ_NH },
    { "hw", RQ_HW }, { "ta", RQ_TA }, { "tc", RQ_TC }, { "lc", RQ_LC }, { "it", RQ_IT }, { "itc", RQ_IT },
    { "ns", RQ_NS }, { "rs", RQ_RS }, { "so", RQ_SO }, { "mso", RQ_MSO }, { "tr", RQ_TR }, { "ec", RQ_EC },
    { "eo", RQ_EO }, { "cc", RQ_CC }, { "c2", RQ_C2 }, { "di", RQ_DI }, { "da", RQ_DA }, { "ev", RQ_EV },
    { "ex", RQ_EX }, { "ab", RQ_AB }, { "nop", RQ_NOP }, { "do", RQ_DO }, { "ss", RQ_SS }, { "ls", RQ_LS },
    { "tl", RQ_TL }, { "char", RQ_CHAR }, { "schar", RQ_SKIP }, { "fchar", RQ_SKIP }, { "shift", RQ_SHIFT },
    { "mk", RQ_MK }, { "em", RQ_EM }, { "chop", RQ_CHOP }, { "length", RQ_LENGTH }, { "substring", RQ_SUBSTRING },
    /* Known, and without an effect on what is read on a terminal. */
    { "ne", RQ_SKIP }, { "ps", RQ_SKIP }, { "vs", RQ_SKIP }, { "fam", RQ_SKIP }, { "tm", RQ_SKIP }, { "tm1", RQ_SKIP },
    { "tmc", RQ_SKIP }, { "lf", RQ_SKIP }, { "pc", RQ_SKIP }, { "cp", RQ_SKIP }, { "hc", RQ_SKIP }, { "ftr", RQ_SKIP },
    { "gcolor", RQ_SKIP }, { "fcolor", RQ_SKIP }, { "defcolor", RQ_SKIP }, { "pl", RQ_SKIP }, { "po", RQ_SKIP },
    { "pn", RQ_SKIP }, { "rt", RQ_SKIP }, { "wh", RQ_SKIP }, { "ch", RQ_SKIP }, { "bd", RQ_SKIP }, { "cs", RQ_SKIP },
    { "fp", RQ_SKIP }, { "lg", RQ_SKIP }, { "kern", RQ_SKIP }, { "ul", RQ_SKIP }, { "cu", RQ_SKIP }, { "uf", RQ_SKIP },
    { "hcode", RQ_SKIP }, { "hla", RQ_SKIP }, { "hlm", RQ_SKIP }, { "hym", RQ_SKIP }, { "hys", RQ_SKIP },
    { "warn", RQ_SKIP }, { "nm", RQ_SKIP }, { "nn", RQ_SKIP }, { "mc", RQ_SKIP }, { "rchar", RQ_SKIP },
    { "special", RQ_SKIP }, { "sizes", RQ_SKIP }, { "psbb", RQ_SKIP }, { "sy", RQ_SKIP }, { "pso", RQ_SKIP },
    { "pi", RQ_SKIP }, { "cf", RQ_SKIP }, { "trf", RQ_SKIP }, { "open", RQ_SKIP }, { "opena", RQ_SKIP },
    { "write", RQ_SKIP }, { "close", RQ_SKIP }, { "nx", RQ_SKIP }, { "rd", RQ_SKIP }, { "fl", RQ_SKIP }, { "eqn", RQ_SKIP },
    { "color", RQ_SKIP }, { "device", RQ_SKIP }, { "output", RQ_SKIP }, { "blm", RQ_SKIP }, { "lsm", RQ_SKIP },
};

static void
rf_control_line (struct roff *r)
{
    char name[256];
    size_t n = 0;
    int c;
    while ((c = rf_raw (r)) == ' ' || c == '\t') ;
    rf_unread (r, c);
    for (;;) {
        c = rf_next (r, 0);
        if (c == RF_ESC) { rf_unread (r, r->escape); break; }
        if (c == ' ' || c == '\n' || c == '\t' || c == RF_END) { rf_unread (r, c); break; }
        struct rf_text one = { NULL, 0, 0 };
        rf_putc (&one, (uint32_t) c);
        if (n + one.n < sizeof name) { memcpy (name + n, one.s, one.n); n += one.n; }
        free (one.s);
    }
    name[n] = '\0';
    struct rf_def *def = *name ? rf_lookup (r, name) : NULL;
    if (!def) { rf_rest (r); return; }
    if (def->act) {
        def->refs++;
        def->act (r, def);
        rf_def_drop (def);
        return;
    }
    int count;
    char **args = rf_args (r, &count);
    rf_call (r, name, def, args, count);
}

/* Read one line at DEPTH or above and do what it says. */
static void
rf_run (struct roff *r, int depth)
{
    (void) depth;
    if (++r->steps > 20000000) { r->ended = 1; return; }
    int c = rf_raw (r);
    r->bol = 1;
    if (c == RF_END) return;
    int second = rf_get (r, " c2");
    if ((c == r->control || c == second) && !r->env->joined) {
        /* A table is not for the language, but for the one who reads it first. */
        struct rf_source *s = r->depth ? &r->in[r->depth - 1] : NULL;
        if (c == '.' && s && s->file && !r->no_tables && s->end - s->at >= 3 && s->at[0] == 'T' && s->at[1] == 'S' &&
            (s->at[2] == '\n' || s->at[2] == ' ')) {
            rf_table_block (r);
            return;
        }
        r->quiet = c == second ? -1 : 0;
        rf_control_line (r);
        r->quiet = 0;
        return;
    }
    if (c == r->control && r->env->joined) {
        r->quiet = 0;
        int was = r->env->joined;
        rf_control_line (r);
        (void) was;
        return;
    }
    if (c == r->escape && c) {
        /* A line that starts with an escaped end begins again. */
        c = rf_raw (r);
        if (c == '\n') return;
        if (c == '#') { while ((c = rf_raw (r)) != '\n' && c != RF_END) ; return; }
        if (c == '"') { while ((c = rf_raw (r)) != '\n' && c != RF_END) ; rf_unread (r, '\n'); rf_text_line (r); return; }
        if (c == '.') { rf_control_line (r); return; }
        rf_unread (r, c);
        c = r->escape;
    }
    rf_unread (r, c);
    rf_text_line (r);
}

/* Run TEXT to its end, by itself. */
static void
rf_run_text (struct roff *r, const char *text)
{
    int keep[4], n = r->n_back;
    memcpy (keep, r->back, sizeof keep);
    r->n_back = 0;
    rf_push_copy (r, text);
    if (r->ended) return;
    int depth = r->depth;
    r->in[depth - 1].loop = 1;
    while (r->depth >= depth && !r->ended) {
        struct rf_source *top = &r->in[r->depth - 1];
        if (r->depth == depth && top->at >= top->end && !r->n_back) break;
        rf_run (r, depth);
    }
    while (r->depth >= depth) rf_pop (r);
    memcpy (r->back, keep, sizeof keep);
    r->n_back = n;
}

static void
rf_start (struct roff *r, FILE *out, int ascii, int plain, int columns)
{
    memset (r, 0, sizeof *r);
    r->out = out;
    r->ascii = ascii;
    r->plain = plain;
    r->escape = '\\';
    r->control = '.';
    r->env = &r->main_env;
    r->env->size = 10;
    r->env->length = r->env->title_length = columns * RF_EM;
    r->env->fill = 1;
    r->env->adjust = r->env->last_adjust = 'b';
    r->env->hy = 4;
    r->env->space = r->env->sentence = 12;
    r->env->spacing = 1;
    r->env->tab_every = 120;
    r->env->leader_char = '.';
    rf_set (r, " c2", '\'');
    for (size_t i = 0; i < sizeof rf_requests / sizeof *rf_requests; i++)
        rf_command (r, rf_requests[i].name, rf_request, rf_requests[i].what);
}

static void
rf_finish (struct roff *r)
{
    free (r->words.s);
    while (r->depth) rf_pop (r);
    while (r->names.n) rf_bind (r, r->names.at[r->names.n - 1].name, NULL);
    free (r->names.at);
    for (size_t i = 0; i < r->n_regs; i++) free (r->regs[i].name);
    free (r->regs);
    while (r->div) rf_def_drop (({ struct rf_def *d = rf_div_end (r); d->refs = 1; d; }));
    for (int i = 0; i < r->n_envs; i++) { free (r->envs[i]->line.at); free (r->envs[i]); free (r->env_names[i]); }
    free (r->main_env.line.at);
}

#endif
