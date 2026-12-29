/* SPDX-License-Identifier: MIT */
/* join.c — POSIX join(1) as a bash builtin.
 *
 *   join [-i] [-1 N] [-2 N] [-t SEP] [-a {1,2}] [-v {1,2}] [-e EMPTY] [-o FORMAT] FILE1 FILE2
 *
 * Joins lines from two pre-sorted files on a common field. Both files
 * must already be sorted on the join key (as sort orders it in the locale); we don't sort
 * internally — matching POSIX. `-` for FILE1 or FILE2 reads stdin.
 *
 * Flags:
 *   -i           ignore case when comparing join fields
 *   -1 N         join field for FILE1 (1-based; default 1)
 *   -2 N         join field for FILE2 (1-based; default 1)
 *   -t SEP       one-character field separator (may be multibyte) (default: any whitespace run)
 *   -a 1 / -a 2  also print unmatched lines from FILE1 / FILE2
 *   -v 1 / -v 2  only print unmatched lines from FILE1 / FILE2
 *   -e STR       replace missing or empty output fields with STR
 *   -o FORMAT    output format: comma-separated list of FILENUM.FIELDNUM
 *                or `0` (the join key). Default: key + remaining FILE1
 *                fields + remaining FILE2 fields.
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
#include <limits.h>
#include <wchar.h>
#include <stdint.h>
#include <inttypes.h>
#include <fcntl.h>
#include <sys/stat.h>

#include "loadables.h"
#include "utility-signal.h"
#include "name-error.h"
#include "gnu-quote.h"
#include "shim-prog-name.h"
#include "text-collate.h"
#include "bos-gnu-help.h"
#include "gnu-longopt.h"

typedef struct {
    int   field1;       /* 1-based; 0 = an index beyond INT_MAX (missing) */
    int   field2;
    int   sep;          /* 0 = whitespace; BJ_SEP_LINE; BJ_SEP_NUL; BJ_SEP_MB; else byte */
    char  sepmb[MB_LEN_MAX]; /* BJ_SEP_MB: one multibyte character */
    size_t sepmb_len;
    int   show_unmatched_1;
    int   show_unmatched_2;
    int   only_unmatched;
    int   ignore_case;
    int   header;       /* --header: pass first line through as headers */
    int   order;        /* input-order check: BJ_ORDER_OFF, _DEFAULT or _ON */
    int   auto_fmt;     /* -o auto: infer field count from first records */
    const char *empty;
    /* Output format: array of (filenum, fieldnum). filenum 0 = key. */
    int   (*ofmt)[2];
    size_t ofmt_cap;
    int auto_n1, auto_n2;
    int   n_ofmt;
    FILE *out;
} bj_opts;

/* The line delimiter: newline, or NUL with -z/--zero-terminated. */
static int bj_eol = '\n';

extern char *join_doc[];

static void
bj_print_help (void)
{
    if (!bos_gnu_help ("join"))
      for (char **p = join_doc; *p; p++)
        puts (*p);
}

/* Fields are byte slices: NUL and CR are ordinary input bytes. */
typedef struct {
    const char *data;
    size_t len;
} bj_value;

typedef struct {
    char *line;
    size_t cap;
    bj_value *fields;
    size_t fields_cap;
    int nf;
} bj_record;

static void
bj_free_rec (bj_record *r)
{
    free (r->line);
    free (r->fields);
    memset (r, 0, sizeof (*r));
}

typedef struct {
    bj_record *v;
    size_t n, cap;
} bj_group;

static void
bj_free_group (bj_group *g)
{
    for (size_t i = 0; i < g->cap; i++) bj_free_rec (&g->v[i]);
    free (g->v);
}

static int
bj_add_field (bj_record *r, size_t start, size_t end)
{
    if (r->nf == INT_MAX) return -1;
    if ((size_t) r->nf == r->fields_cap) {
        size_t cap = r->fields_cap ? r->fields_cap * 2 : 8;
        if (cap > SIZE_MAX / sizeof (*r->fields)) return -1;
        bj_value *v = realloc (r->fields, cap * sizeof (*v));
        if (!v) return -1;
        r->fields = v;
        r->fields_cap = cap;
    }
    r->fields[r->nf++] = (bj_value) { r->line + start, end - start };
    return 0;
}

/* -t '': the whole line is one field; -t '\0': a NUL byte (x1-114/115). */
#define BJ_SEP_LINE (-1)
#define BJ_SEP_NUL 256
/* -t with one multibyte character of the current locale (r84-a1-006). */
#define BJ_SEP_MB 257

/* Tokenize the getline buffer once, without copying or changing its bytes. */
static int
bj_split (bj_record *r, size_t len, int sep, const char *mb, size_t mblen)
{
    if (len && r->line[len - 1] == bj_eol) len--;
    r->nf = 0;
    if (len == 0) return 0;
    size_t pos = 0;
    if (sep == 0) {
        while (pos < len) {
            /* With -z a newline separates fields like a blank. */
            while (pos < len && memchr (" \t\n", r->line[pos], 3)) pos++;
            if (pos == len) break;
            size_t start = pos;
            while (pos < len && !memchr (" \t\n", r->line[pos], 3)) pos++;
            if (bj_add_field (r, start, pos) < 0) return -1;
        }
    } else if (sep == BJ_SEP_LINE) {
        if (bj_add_field (r, 0, len) < 0) return -1;
    } else if (sep == BJ_SEP_MB) {
        size_t start = 0;
        while (pos + mblen <= len) {
            if (memcmp (r->line + pos, mb, mblen) != 0) { pos++; continue; }
            if (bj_add_field (r, start, pos) < 0) return -1;
            pos += mblen;
            start = pos;
        }
        if (bj_add_field (r, start, len) < 0) return -1;
    } else {
        size_t start = 0;
        int byte = sep == BJ_SEP_NUL ? 0 : sep;
        for (; pos < len; pos++) {
            if ((unsigned char) r->line[pos] != byte) continue;
            if (bj_add_field (r, start, pos) < 0) return -1;
            start = pos + 1;
        }
        if (bj_add_field (r, start, len) < 0) return -1;
    }
    return r->nf;
}

/* Move ownership into the group. The old slot becomes the next read buffer;
   neither the row bytes nor their tokens need to be copied or parsed again. */
static int
bj_group_add (bj_group *g, bj_record *src)
{
    if (g->n == g->cap) {
        size_t cap = g->cap ? g->cap * 2 : 4;
        if (cap > SIZE_MAX / sizeof (*g->v)) return -1;
        bj_record *v = realloc (g->v, cap * sizeof (*v));
        if (!v) return -1;
        memset (v + g->cap, 0, (cap - g->cap) * sizeof (*v));
        g->v = v;
        g->cap = cap;
    }
    bj_record spare = g->v[g->n];
    g->v[g->n++] = *src;
    *src = spare;
    return 0;
}

static bj_value
bj_field (const bj_record *r, int n)
{
    if (!r || n < 1 || n > r->nf) return (bj_value) { "", 0 };
    return r->fields[n - 1];
}

static void
bj_emit_value (const bj_opts *o, bj_value v)
{
    if (v.len) fwrite (v.data, 1, v.len, o->out);
    else if (o->empty) fputs (o->empty, o->out);
}

static void
bj_emit_outsep (const bj_opts *o)
{
    int sep = o->sep;
    FILE *out = o->out;
    if (sep == BJ_SEP_MB) { fwrite (o->sepmb, 1, o->sepmb_len, out); return; }
    fputc (sep == 0 || sep == BJ_SEP_LINE ? ' ' : sep == BJ_SEP_NUL ? '\0' : (char) sep, out);
}

/* Default join layout: KEY <sep> rest-of-FILE1 <sep> rest-of-FILE2. */
static void
bj_emit_default (const bj_opts *o, const bj_record *r1, const bj_record *r2)
{
    const bj_record *key_rec = r1 ? r1 : r2;
    int key_field = r1 ? o->field1 : o->field2;
    bj_emit_value (o, bj_field (key_rec, key_field));
    if (r1 || o->auto_fmt) {
        for (int i = 1; i <= (o->auto_fmt ? o->auto_n1 : r1->nf); i++) {
            if (i == o->field1) continue;
            bj_emit_outsep (o);
            bj_emit_value (o, bj_field (r1, i));
        }
    }
    if (r2 || o->auto_fmt) {
        for (int i = 1; i <= (o->auto_fmt ? o->auto_n2 : r2->nf); i++) {
            if (i == o->field2) continue;
            bj_emit_outsep (o);
            bj_emit_value (o, bj_field (r2, i));
        }
    }
    fputc (bj_eol, o->out);
}

static void
bj_emit_format (const bj_opts *o, const bj_record *r1, const bj_record *r2)
{
    for (int i = 0; i < o->n_ofmt; i++) {
        if (i) bj_emit_outsep (o);
        int filenum = o->ofmt[i][0];
        int fnum    = o->ofmt[i][1];
        bj_value v;
        if (filenum == 0) v = bj_field (r1 ? r1 : r2, r1 ? o->field1 : o->field2);
        else if (filenum == 1) v = r1 ? bj_field (r1, fnum) : (bj_value) { "", 0 };
        else                    v = r2 ? bj_field (r2, fnum) : (bj_value) { "", 0 };
        bj_emit_value (o, v);
    }
    fputc (bj_eol, o->out);
}

static void
bj_emit (const bj_opts *o, const bj_record *r1, const bj_record *r2)
{
    if (o->n_ofmt > 0) bj_emit_format (o, r1, r2);
    else               bj_emit_default (o, r1, r2);
}

/* Capture a stdout write failure before a later read overwrites errno. */
static int
bj_out_err (const bj_opts *o, int *err)
{
    if (*err)
        return 1;
    if (ferror (o->out)) {
        *err = errno ? errno : EIO;
        return 1;
    }
    return 0;
}

/* As GNU join does (its error() flushes stdout first), write out every
   line produced so far before a diagnostic, so that in a combined
   `>log 2>&1` the message follows the output that preceded it
   (round 98, a5-010). A failed flush stays visible through ferror(). */
static void
bj_sync_out (const bj_opts *o)
{
    fflush (o->out);
}

/* GNU join's diagnostic for a bad option argument: WHAT (with any colon)
   then the quoted value; usage errors exit 1. */
static void
bj_bad_value (const char *what, const char *value)
{
    char *q = bos_quote (value);
    builtin_error ("%s %s", what, q ? q : value);
    free (q);
}

/* A field number from 1; one too large to count is a field no line has (0). */
static int
bj_field_number (const char *arg, int *field)
{
    const char *digits = arg;
    while (isspace ((unsigned char) *digits)) digits++;
    char *end;
    errno = 0;
    uintmax_t n = strtoumax (arg, &end, 10);
    if (*digits == '-' || end == arg || *end || n == 0) {
        bj_bad_value ("invalid field number:", arg);
        return -1;
    }
    *field = n > INT_MAX ? 0 : (int) n;
    return 0;
}

/* Add the fields that the -o argument ARG lists, separated by commas or
   blanks, to the output format. */
static int
bj_parse_ofmt (bj_opts *o, const char *arg)
{
    char *copy = strdup (arg), *next = copy;
    int rc = copy ? 0 : -1;
    if (!copy) builtin_error ("out of memory");
    while (rc == 0 && next) {
        char *spec = next;
        int file = *spec - '0', field = 0;
        next = strpbrk (spec, ", \t");
        if (next) *next++ = '\0';
        if (*spec < '0' || *spec > '2') {
            bj_bad_value ("invalid file number in field spec:", spec);
            rc = -1;
        } else if (spec[1] != (file ? '.' : '\0')) {
            bj_bad_value ("invalid field specifier:", spec);
            rc = -1;
        } else if (file)
            rc = bj_field_number (spec + 2, &field);
        if (rc == 0 && (size_t) o->n_ofmt == o->ofmt_cap) {
            size_t cap = o->ofmt_cap ? o->ofmt_cap * 2 : 8;
            void *v = cap > INT_MAX ? NULL : reallocarray (o->ofmt, cap, sizeof (*o->ofmt));
            if (v) {
                o->ofmt = v;
                o->ofmt_cap = cap;
            } else {
                builtin_error ("out of memory");
                rc = -1;
            }
        }
        if (rc == 0) {
            o->ofmt[o->n_ofmt][0] = file;
            o->ofmt[o->n_ofmt++][1] = field;
        }
        /* A separator at the end adds nothing. */
        if (next && !*next && next[-1] == '\0') next = NULL;
    }
    free (copy);
    return rc;
}

/* Set a join field. Options that name different ones conflict. */
static int
bj_set_field (int *var, int field)
{
    if (*var >= 0 && *var != field) {
        builtin_error ("incompatible join fields %d, %d", *var - 1, field - 1);
        return -1;
    }
    *var = field;
    return 0;
}

static int
bj_keycmp (bj_value a, bj_value b, const bj_opts *o)
{
    size_t len = a.len < b.len ? a.len : b.len;
    int cmp = 0;
    if (tc_locale) {
        /* GNU: strcoll on the keys, upper-cased first for -i. */
        char sa[256], sb[256], *ca = sa, *cb = sb;
        if (!o->ignore_case)
            return tc_memcoll (a.data, a.len, b.data, b.len);
        if ((a.len > sizeof sa && !(ca = malloc (a.len))) || (b.len > sizeof sb && !(cb = malloc (b.len)))) {
            if (ca != sa) free (ca);
            tc_no_memory = 1;
            return 0;
        }
        for (size_t i = 0; i < a.len; i++) ca[i] = (char) toupper ((unsigned char) a.data[i]);
        for (size_t i = 0; i < b.len; i++) cb[i] = (char) toupper ((unsigned char) b.data[i]);
        cmp = tc_memcoll (ca, a.len, cb, b.len);
        if (ca != sa) free (ca);
        if (cb != sb) free (cb);
        return cmp;
    }
    if (o->ignore_case) {
        for (size_t i = 0; i < len; i++) {
            /* Upper case, as sort -f folds its keys. */
            cmp = toupper ((unsigned char) a.data[i]) - toupper ((unsigned char) b.data[i]);
            if (cmp) break;
        }
    } else if (len) cmp = memcmp (a.data, b.data, len);
    return cmp ? cmp : (a.len > b.len) - (a.len < b.len);
}

/* Input-order checking, as GNU join does it. By default a disorder is
   reported, once per file, only after an unpairable line has been seen
   while both inputs remained, and the command fails at the end;
   --check-order makes the first disorder fatal. */
enum { BJ_ORDER_OFF, BJ_ORDER_DEFAULT, BJ_ORDER_ON };

typedef struct {
    const char *name[2];
    long long   lineno[2];
    bj_value    prev[2];        /* key of the record being replaced */
    size_t      prevcap[2];
    int         warned[2];
    int         seen_unpairable;
} bj_order;

/* Read input WHICH into R. Previous keys belong to ORD so moving a record
   into a group cannot invalidate order checking. TRACK excludes headers and
   initial reads. Return -1 for read/allocation errors or fatal disorder. */
static int
bj_advance (const bj_opts *o, bj_order *ord, int which, FILE *f,
            ssize_t *n, bj_record *r, int track)
{
    int field = which ? o->field2 : o->field1;
    *n = bos_program_is_dead () ? -1 : getdelim (&r->line, &r->cap, bj_eol, f);
    if (*n == -1) {
        if (ferror (f)) {
            int error = errno ? errno : EIO;
            bj_sync_out (o);
            builtin_error ("read error: %s", strerror (error));
            return -1;
        }
        return 0;
    }
    ord->lineno[which]++;
    if (bj_split (r, (size_t) *n, o->sep, o->sepmb, o->sepmb_len) < 0) {
        builtin_error ("out of memory");
        return -1;
    }
    bj_value key = bj_field (r, field);
    int disorder = track && o->order != BJ_ORDER_OFF && !ord->warned[which]
        && (o->order == BJ_ORDER_ON || ord->seen_unpairable)
        && bj_keycmp (ord->prev[which], key, o) > 0;
    /* Without memory a comparison, this one or that before, did not follow
       the locale. */
    if (tc_no_memory) {
        bj_sync_out (o);
        builtin_error ("out of memory");
        return -1;
    }
    if (disorder) {
        size_t len = (size_t) *n;
        if (len && r->line[len - 1] == bj_eol) len--;
        bj_sync_out (o);
        builtin_error ("%s:%lld: is not sorted: %.*s", ord->name[which],
                       ord->lineno[which], (int) (len > INT_MAX ? INT_MAX : len), r->line);
        if (o->order == BJ_ORDER_ON) return -1;
        ord->warned[which] = 1;
    }
    if (o->order != BJ_ORDER_OFF && !ord->warned[which]) {
        if (ord->prevcap[which] < key.len) {
            char *v = realloc ((void *) ord->prev[which].data, key.len);
            if (!v) { builtin_error ("out of memory"); return -1; }
            ord->prev[which].data = v;
            ord->prevcap[which] = key.len;
        }
        if (key.len) memcpy ((void *) ord->prev[which].data, key.data, key.len);
        ord->prev[which].len = key.len;
    }
    return 0;
}

static FILE *
bj_open_input (const char *name)
{
    if (strcmp (name, "-")) return fopen (name, "r");
    /* A failed output can leave unread bytes in stdio. Own that buffer so
       a later stdin redirection cannot expose an earlier invocation's data. */
    /* Reserve the standard descriptors even when stdout/stderr is closed. */
    int fd = fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
    if (fd < 0) return NULL;
    FILE *input = fdopen (fd, "r");
    if (!input) {
        int saved_errno = errno;
        close (fd);
        errno = saved_errno;
    }
    return input;
}

/* -t CHAR: one character, or '' for whole lines, or \\0 for NUL. */
static int
bj_set_sep (bj_opts *o, const char *arg)
{
    int sep = (unsigned char) arg[0];
    size_t len = strlen (arg);
    if (len == 0)
        sep = BJ_SEP_LINE;
    else if (!strcmp (arg, "\\0"))
        sep = BJ_SEP_NUL;
    else if (len > 1) {
        /* One character of the locale's multibyte encoding
           (C.UTF-8: '\xc2\xb7', '\xe2\x86\x92') is accepted. */
        mbstate_t st;
        memset (&st, 0, sizeof st);
        if (len > sizeof o->sepmb || MB_CUR_MAX == 1 || mbrlen (arg, len, &st) != len) {
            bj_bad_value ("multi-character tab", arg);
            return -1;
        }
        sep = BJ_SEP_MB;
    }
    if (o->sep && (sep != o->sep || (sep == BJ_SEP_MB
                                     && (len != o->sepmb_len || memcmp (arg, o->sepmb, len))))) {
        builtin_error ("incompatible tabs");
        return -1;
    }
    if (sep == BJ_SEP_MB) {
        memcpy (o->sepmb, arg, len);
        o->sepmb_len = len;
    }
    o->sep = sep;
    return 0;
}

static const struct bos_longopt bj_longopts[] = {
    { "ignore-case", BOS_NO_ARG, 'i' },
    { "check-order", BOS_NO_ARG, BOS_OPT_FIRST },
    { "nocheck-order", BOS_NO_ARG, BOS_OPT_FIRST + 1 },
    { "zero-terminated", BOS_NO_ARG, 'z' },
    { "header", BOS_NO_ARG, BOS_OPT_FIRST + 2 },
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

/* Parse the options; the operands are left in G. Returns the status to end
   with, or -1 to go on. Two old forms are kept: "-o LIST" may go on in the
   words after it, and "-j1 N" and "-j2 N" mean -1 N and -2 N. Such words
   are operands until there turn out to be more than two. */
static int
bj_options (bos_getopt *g, bj_opts *o)
{
    int oldj = 0, last = 0, seen = 0, c;
    int first_old = -1, old_kind = 0;
    o->field1 = o->field2 = -1;
    do {
        c = bos_getopt_next (g);
        /* The words gathered by that call followed option LAST. */
        if (g->noperands > seen && first_old < 0 && last) {
            first_old = seen;
            old_kind = last;
        }
        while (g->noperands > 2 && first_old >= 0) {
            char *word = g->operands[first_old];
            int field;
            if (old_kind == 'o') {
                if (bj_parse_ofmt (o, word) < 0) return EXECUTION_FAILURE;
            } else {
                if (bj_field_number (word, &field) < 0
                    || bj_set_field (old_kind == '1' ? &o->field1 : &o->field2, field) < 0)
                    return EXECUTION_FAILURE;
                oldj = 0;
            }
            memmove (g->operands + first_old, g->operands + first_old + 1,
                     (size_t) (g->noperands - first_old) * sizeof *g->operands);
            g->noperands--;
            if (old_kind != 'o' || first_old >= g->noperands) first_old = -1;
        }
        seen = g->noperands;
        last = 0;
        int field;
        switch (c) {
        case -1:
            break;
        case 'i': o->ignore_case = 1; break;
        case 'z': bj_eol = '\0'; break;
        case BOS_OPT_FIRST: o->order = BJ_ORDER_ON; break;
        case BOS_OPT_FIRST + 1: o->order = BJ_ORDER_OFF; break;
        case BOS_OPT_FIRST + 2: o->header = 1; break;
        case '1':
        case '2':
            if (bj_field_number (g->optarg, &field) < 0
                || bj_set_field (c == '1' ? &o->field1 : &o->field2, field) < 0)
                return EXECUTION_FAILURE;
            break;
        case 'j':
            if (g->optarg == g->word + 2 && (*g->optarg == '1' || *g->optarg == '2')
                && !g->optarg[1]) {
                oldj = last = *g->optarg;
                break;
            }
            if (bj_field_number (g->optarg, &field) < 0
                || bj_set_field (&o->field1, field) < 0
                || bj_set_field (&o->field2, field) < 0)
                return EXECUTION_FAILURE;
            break;
        case 't':
            if (bj_set_sep (o, g->optarg) < 0) return EXECUTION_FAILURE;
            break;
        case 'a':
        case 'v':
            if (strcmp (g->optarg, "1") && strcmp (g->optarg, "2")) {
                bj_bad_value ("invalid file number:", g->optarg);
                return EXECUTION_FAILURE;
            }
            if (*g->optarg == '1') o->show_unmatched_1 = 1;
            else                   o->show_unmatched_2 = 1;
            if (c == 'v') o->only_unmatched = 1;
            break;
        case 'e':
            if (o->empty && strcmp (o->empty, g->optarg)) {
                builtin_error ("conflicting empty-field replacement strings");
                return EXECUTION_FAILURE;
            }
            o->empty = g->optarg;
            break;
        case 'o':
            if (!strcmp (g->optarg, "auto"))
                o->auto_fmt = 1;
            else if (bj_parse_ofmt (o, g->optarg) < 0)
                return EXECUTION_FAILURE;
            else
                last = 'o';
            break;
        case BOS_OPT_HELP:
            bj_print_help ();
            return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION:
            puts ("join 1.0 (bash-loadable)");
            return EXECUTION_SUCCESS;
        default:
            return EXECUTION_FAILURE;
        }
    } while (c != -1);

    /* GNU join's operand diagnostics, status 1. */
    if (g->noperands != 2) {
        int n = g->noperands;
        if (n == 0)
            builtin_error ("missing operand");
        else
            builtin_error (n == 1 ? "missing operand after %s" : "extra operand %s",
                           n == 1 ? bos_q (bos_last_word (g->words, NULL)) : bos_qaf (g->operands[2]));
        bos_shim_try_help ("join");
        return EXECUTION_FAILURE;
    }
    if (oldj && (bj_set_field (&o->field1, oldj - '0') < 0
                 || bj_set_field (&o->field2, oldj - '0') < 0))
        return EXECUTION_FAILURE;
    if (o->field1 < 0) o->field1 = 1;
    if (o->field2 < 0) o->field2 = 1;
    tc_no_memory = 0;
    tc_init ();     /* GNU compares with strcoll outside C and C.UTF-8 */
    if (!strcmp (g->operands[0], "-") && !strcmp (g->operands[1], "-")) {
        builtin_error ("both files cannot be standard input");
        return EXECUTION_FAILURE;
    }
    return -1;
}

static void
bj_open_error (const char *name)
{
    if (strcmp (name, "-")) bos_name_error (name, errno);
    else builtin_error ("read error: %s", strerror (errno));
}

/* Join files P1 and P2. */
static int
bj_join (const char *p1, const char *p2, bj_opts *o)
{
    clearerr (stdin);
    clearerr (stdout);

    FILE *fa = bj_open_input (p1);
    if (!fa) { bj_open_error (p1); return EXECUTION_FAILURE; }
    FILE *fb = bj_open_input (p2);
    if (!fb) {
        fclose (fa);
        bj_open_error (p2);
        return EXECUTION_FAILURE;
    }

    /* A private output stream avoids Bash's line buffering for regular
       input files. Keep immediate writes for pipe/FIFO input: a producer
       may remain open after an output failure and must not make us wait. */
    struct stat sa, sb;
    if (!isatty (STDOUT_FILENO)
        && fstat (fileno (fa), &sa) == 0 && S_ISREG (sa.st_mode)
        && fstat (fileno (fb), &sb) == 0 && S_ISREG (sb.st_mode)
        && fflush (stdout) == 0) {
        int fd = dup (STDOUT_FILENO);
        FILE *buffered = fd < 0 ? NULL : fdopen (fd, "w");
        if (buffered) o->out = buffered;
        else if (fd >= 0) close (fd);
    }

    bj_record ra = { 0 }, rb = { 0 };
    /* Reuse record storage across groups; moves retain each getline buffer. */
    bj_group ga = { 0 }, gb = { 0 };
    bj_value key = { NULL, 0 };
    size_t keycap = 0;
    int out_err = 0;
    int rc = EXECUTION_SUCCESS;
    bj_order ord = { .name = { p1, p2 } };
    ssize_t na = 0, nb = 0;
    if (bj_advance (o, &ord, 0, fa, &na, &ra, 0) < 0 ||
        bj_advance (o, &ord, 1, fb, &nb, &rb, 0) < 0) {
        rc = EXECUTION_FAILURE; goto done;
    }

    /* -o auto: infer a fixed output layout from the field counts of the
       first records — key, then every non-key field of FILE1, then every
       non-key field of FILE2. The count is fixed for the whole run; later
       lines with more fields are truncated, fewer are padded (with -e). */
    if (o->auto_fmt) {
        o->auto_n1 = na != -1 ? ra.nf : 0;
        o->auto_n2 = nb != -1 ? rb.nf : 0;
    }

    /* --header: pass the first line of each file through as a header line,
       joined as a (forced) matched pair regardless of key comparison, then
       continue normal processing from the second line. The header is not
       order-checked. */
    if (o->header && (na != -1 || nb != -1)) {
        bj_emit (o, na != -1 ? &ra : NULL, nb != -1 ? &rb : NULL);
        if (!bj_out_err (o, &out_err)) {
            if ((na != -1 && bj_advance (o, &ord, 0, fa, &na, &ra, 0) < 0) ||
                (nb != -1 && bj_advance (o, &ord, 1, fb, &nb, &rb, 0) < 0)) {
                rc = EXECUTION_FAILURE; goto done;
            }
        }
    }

    /* Do not read another record after stdout has failed: with the producer
       still open that read blocks, while GNU join has already exited. */
    while (!out_err && (na != -1 || nb != -1)) {
        bj_value ka = bj_field (na != -1 ? &ra : NULL, o->field1);
        bj_value kb = bj_field (nb != -1 ? &rb : NULL, o->field2);
        int cmp;
        if (na == -1)      cmp =  1;
        else if (nb == -1) cmp = -1;
        else               cmp = bj_keycmp (ka, kb, o);
        if (tc_no_memory) {
            bj_sync_out (o);
            builtin_error ("out of memory");
            rc = EXECUTION_FAILURE;
            goto done;
        }
        if (cmp == 0) {
            size_t keylen = ka.len;
            int oom = 0;
            if (keycap < keylen) {
                char *next = realloc ((void *) key.data, keylen);
                if (!next) oom = 1;
                else { key.data = next; keycap = keylen; }
            }
            if (!oom) {
                if (keylen) memcpy ((void *) key.data, ka.data, keylen);
                key.len = keylen;
            }
            ga.n = gb.n = 0;

            while (!oom && na != -1 && bj_keycmp (bj_field (&ra, o->field1), key, o) == 0) {
                if (bj_group_add (&ga, &ra) < 0) { oom = 1; break; }
                if (bj_advance (o, &ord, 0, fa, &na, &ra, 1) < 0) {
                    rc = EXECUTION_FAILURE; goto done;
                }
            }
            while (!oom && nb != -1 && bj_keycmp (bj_field (&rb, o->field2), key, o) == 0) {
                if (bj_group_add (&gb, &rb) < 0) { oom = 1; break; }
                if (bj_advance (o, &ord, 1, fb, &nb, &rb, 1) < 0) {
                    rc = EXECUTION_FAILURE; goto done;
                }
            }

            if (oom || tc_no_memory) {
                builtin_error ("out of memory");
                rc = EXECUTION_FAILURE;
                goto done;
            }

            if (!o->only_unmatched)
                for (size_t i = 0; i < ga.n && !bj_out_err (o, &out_err); i++)
                    for (size_t j = 0; j < gb.n && !bj_out_err (o, &out_err); j++) {
                        bj_emit (o, &ga.v[i], &gb.v[j]);
                        bj_out_err (o, &out_err);
                    }
        } else if (cmp < 0) {
            if (o->show_unmatched_1 && na != -1) {
                bj_emit (o, &ra, NULL);
                if (bj_out_err (o, &out_err))
                    break;
            }
            /* As in GNU join, only an unpairable line met while both inputs
               remain enables the default order check, and only after the
               read that follows it. */
            int both = nb != -1;
            if (bj_advance (o, &ord, 0, fa, &na, &ra, 1) < 0) {
                rc = EXECUTION_FAILURE; goto done;
            }
            if (both) ord.seen_unpairable = 1;
        } else {
            if (o->show_unmatched_2 && nb != -1) {
                bj_emit (o, NULL, &rb);
                if (bj_out_err (o, &out_err))
                    break;
            }
            int both = na != -1;
            if (bj_advance (o, &ord, 1, fb, &nb, &rb, 1) < 0) {
                rc = EXECUTION_FAILURE; goto done;
            }
            if (both) ord.seen_unpairable = 1;
        }
    }

    /* A reported disorder fails the command once all output is written. */
    if (rc == EXECUTION_SUCCESS && (ord.warned[0] || ord.warned[1])) {
        if (!out_err && (fflush (o->out) == EOF || ferror (o->out)))
            out_err = errno ? errno : EIO;
        builtin_error ("input is not in sorted order");
        rc = EXECUTION_FAILURE;
    }

done:
    free ((void *) ord.prev[0].data); free ((void *) ord.prev[1].data);
    free ((void *) key.data);
    bj_free_group (&ga); bj_free_group (&gb);
    bj_free_rec (&ra); bj_free_rec (&rb);
    fclose (fa);
    fclose (fb);
    if (!out_err && (fflush (o->out) == EOF || ferror (o->out)))
        out_err = errno ? errno : EIO;
    if (o->out != stdout && fclose (o->out) != 0 && !out_err)
        out_err = errno ? errno : EIO;
    if (out_err) {
        builtin_error ("write error: %s", strerror (out_err));
        return EXECUTION_FAILURE;
    }
    return rc;
}

static int join_main (WORD_LIST *);

/* Options may follow the operands and short options may share a word, as
   getopt allows (round 69, a7-003). */
int
join_builtin (WORD_LIST *list)
{
    return join_main (list);
}

static int
join_main (WORD_LIST *list)
{
    bj_opts o = { .order = BJ_ORDER_DEFAULT, .out = stdout };
    bos_getopt g;
    bj_eol = '\n';
    bos_getopt_init (&g, bos_shim_prog_name ("join"), "a:e:ij:o:t:v:z1:2:", bj_longopts, list);
    int rc = bj_options (&g, &o);
    if (rc < 0)
        rc = bj_join (g.operands[0], g.operands[1], &o);
    bos_getopt_free (&g);
    free (o.ofmt);
    return rc;
}

char *join_doc[] = {
    "Relational join on two sorted files (POSIX join).",
    "",
    "    join [-i] [-1 N] [-2 N] [-t SEP] [-a 1|2] [-v 1|2] [-e EMPTY]",
    "             [-o FORMAT] [--help|--version] FILE1 FILE2",
    "",
    "    -i, --ignore-case  ignore case when comparing join fields",
    "    -z, --zero-terminated  lines end in NUL bytes, not newlines",
    "    -1 N        join field for FILE1 (1-based, default 1)",
    "    -2 N        join field for FILE2 (1-based, default 1)",
    "    -j N        equivalent to -1 N -2 N",
    "    -t SEP      one-character field separator (default: whitespace)",
    "    -a 1|2      also print unmatched lines from FILE1 / FILE2",
    "    -v 1|2      only print unmatched lines from FILE1 / FILE2",
    "    -e EMPTY    fill missing or empty output fields with EMPTY",
    "    -o FORMAT   comma-separated FILENUM.FIELDNUM list (or 0 = key);",
    "                -o auto infers a fixed layout from the first records",
    "    --header    treat the first line of each file as field headers",
    "    --check-order    fail at the first line that is out of order",
    "    --nocheck-order  do not check that input is correctly sorted",
    "    --help      display this help and exit",
    "    --version   display version information and exit",
    "",
    "Both files must be sorted on the join key, as sort orders them. By default",
    "a file found out of order once an unpairable line has been seen is",
    "reported, and join then exits with status 1.",
    "Use `-` for FILE1 or FILE2 to read stdin.",
    (char *)NULL
};

struct builtin join_struct = {
    "join",
    join_builtin,
    BUILTIN_ENABLED,
    join_doc,
    "join [-i] [-1 N] [-2 N] [-j N] [-t SEP] [-a 1|2] [-v 1|2] [-e EMPTY] [-o FORMAT] [--help|--version] FILE1 FILE2",
    0
};
