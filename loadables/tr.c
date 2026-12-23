/* bashtr.c — POSIX tr(1) as a bash builtin.
 *
 * Phase A.3 of bash-os shell-ergonomics. Replaces rootfs/bash/tr.sh
 * (which was a pure-bash shim limited to ASCII without escape handling).
 *
 * Modes:
 *   bashtr SET1 SET2          translate chars in SET1 → corresponding in SET2
 *   bashtr -d SET             delete chars in SET
 *   bashtr -s SET             squeeze runs of SET-chars to one
 *   bashtr -ds SET1 SET2      delete in SET1, then squeeze in SET2
 *   bashtr -c/-C …            complement: act on chars NOT in SET
 *
 * Char-set syntax:
 *   - Literal bytes
 *   - Ranges  `a-z` (printable-ASCII order)
 *   - POSIX backslash escapes `\n` `\t` `\r` `\\` `\NNN` (octal)
 *   - Classes [:alpha:], equivalence classes [=c=], repeats [c*] [c*N]
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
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
#include <stdint.h>
#include <inttypes.h>

#include "loadables.h"
#include "gnu-quote.h"
#include "longopt-normalize.h"
#include "utility-signal.h"

/* A SET is read in two steps. Escapes are resolved first, each byte keeping
   a mark when one produced it: such a byte is never part of a range's '-',
   a bracket or a repeat count. Then the bytes become runs of one repeated
   byte, in order, with what the checks on a pair of sets need to know. */
typedef struct {
    unsigned char c;
    size_t n;               /* 0: the indefinite [c*], until it is filled */
} btr_run;

typedef struct {
    unsigned char *c;       /* the bytes, escapes resolved */
    char *esc;
    size_t len;
    btr_run *run;
    size_t nrun, cap;
    size_t total;           /* bytes in all runs */
    size_t indefinite;      /* number of [c*] repeats */
    size_t *case_run;       /* the first run of each [:upper:] or [:lower:] */
    size_t ncase;
    int has_class, has_other_class, has_equiv, ends_with_class;
} btr_set;

static void
btr_free (btr_set *t)
{
    free (t->c);
    free (t->esc);
    free (t->run);
    free (t->case_run);
}

static void
btr_unquote (const char *s, btr_set *t)
{
    static const char letters[] = "abfnrtv", values[] = "\a\b\f\n\r\t\v";
    size_t len = strlen (s);
    t->c = xmalloc (len + 1);
    t->esc = xmalloc (len + 1);
    while (*s) {
        unsigned char c = (unsigned char) *s++;
        int escaped = 0;
        if (c == '\\' && !*s)
            builtin_error ("warning: an unescaped backslash at end of string is not portable");
        else if (c == '\\') {
            const char *l = strchr (letters, *s);
            escaped = 1;
            if (*s >= '0' && *s <= '7') {
                int value = 0, k = 0;
                while (k < 3 && s[k] >= '0' && s[k] <= '7' && value * 8 + (s[k] - '0') <= 0377)
                    value = value * 8 + (s[k++] - '0');
                /* GNU reads \400 and above as two digits and a byte. */
                if (k == 2 && s[2] >= '0' && s[2] <= '7')
                    builtin_error ("warning: the ambiguous octal escape \\%.3s is being\n"
                                   "\tinterpreted as the 2-byte sequence \\0%.2s, %c", s, s, s[2]);
                c = (unsigned char) value;
                s += k;
            } else {
                c = (unsigned char) (l ? values[l - letters] : *s);
                s++;
            }
        }
        t->c[t->len] = c;
        t->esc[t->len++] = (char) escaped;
    }
}

/* Whether byte I of T is an unescaped C. */
static int
btr_is (const btr_set *t, size_t i, unsigned char c)
{
    return i < t->len && t->c[i] == c && !t->esc[i];
}

static int
btr_add (btr_set *t, unsigned char c, size_t n)
{
    if (n > SIZE_MAX - 1 - t->total) {
        builtin_error ("too many characters in set");
        return -1;
    }
    if (t->nrun == t->cap) {
        t->cap = t->cap ? t->cap * 2 : 64;
        t->run = xrealloc (t->run, t->cap * sizeof *t->run);
    }
    t->run[t->nrun++] = (btr_run) { c, n };
    t->total += n;
    return 0;
}

/* C as GNU tr shows it in a diagnostic: a backslash doubled, an
   unprintable byte as an octal escape. */
static size_t
btr_show (char *out, unsigned char c)
{
    if (c == '\\')
        return (size_t) sprintf (out, "\\\\");
    if (c >= '\a' && c <= '\r')
        return (size_t) sprintf (out, "\\%c", "abtnvfr"[c - '\a']);
    return (size_t) sprintf (out, c >= 0x20 && c < 0x7f ? "%c" : "\\%03o", c);
}

/* An allocated copy of N bytes of T from START, shown as above. */
static char *
btr_show_text (const btr_set *t, size_t start, size_t n)
{
    char *out = xmalloc (n * 4 + 1);
    size_t at = 0;
    out[0] = '\0';
    for (size_t i = 0; i < n; i++)
        at += btr_show (out + at, t->c[start + i]);
    return out;
}

static int
btr_in_class (const char *name, int c)
{
    static const char *const names[] = { "alnum", "alpha", "blank", "cntrl", "digit", "graph",
                                         "lower", "print", "punct", "space", "upper", "xdigit" };
    size_t k;
    for (k = 0; strcmp (names[k], name); k++)
        if (k + 1 == sizeof names / sizeof *names)
            return -1;
    if (c > 0x7f)
        return 0;
    switch (k) {
        case 0: return isalnum (c);
        case 1: return isalpha (c);
        case 2: return c == ' ' || c == '\t';
        case 3: return iscntrl (c);
        case 4: return isdigit (c);
        case 5: return isgraph (c);
        case 6: return islower (c);
        case 7: return isprint (c);
        case 8: return ispunct (c);
        case 9: return isspace (c);
        case 10: return isupper (c);
        default: return isxdigit (c);
    }
}

/* [:CLASS:] or [=C=], its text being the N bytes from START. */
static int
btr_add_class (btr_set *t, int kind, size_t start, size_t n)
{
    if (n == 0) {
        builtin_error (kind == ':' ? "missing character class name '[::]'"
                                   : "missing equivalence class character '[==]'");
        return -1;
    }
    char *shown = btr_show_text (t, start, n);
    int rc = -1;
    if (kind == '=') {
        if (n == 1) {
            t->has_equiv = 1;
            rc = btr_add (t, t->c[start], 1);
        } else
            builtin_error ("%s: equivalence class operand must be a single character", shown);
    } else if (btr_in_class (shown, 0) < 0) {
        char *q = bos_quote (shown);
        builtin_error ("invalid character class %s", q ? q : shown);
        free (q);
    } else {
        t->has_class = t->ends_with_class = 1;
        if (!strcmp (shown, "upper") || !strcmp (shown, "lower")) {
            t->case_run = xrealloc (t->case_run, (t->ncase + 1) * sizeof *t->case_run);
            t->case_run[t->ncase++] = t->nrun;
        } else
            t->has_other_class = 1;
        rc = 0;
        for (int c = 0; c < 128 && !rc; c++)
            if (btr_in_class (shown, c))
                rc = btr_add (t, (unsigned char) c, 1);
    }
    free (shown);
    return rc;
}

/* [C*] or [C*N] with its '[' at I: the index after it, I when there is no
   such construct, or SIZE_MAX after an error. Any text between the '*' and the
   next ']' is a count, so a bad one is an error. */
static size_t
btr_add_repeat (btr_set *t, size_t i)
{
    size_t start = i + 3, end = start;
    if (!btr_is (t, i + 2, '*'))
        return i;
    while (end < t->len && !t->esc[end] && t->c[end] != ']')
        end++;
    if (!btr_is (t, end, ']'))
        return i;
    size_t n = end - start, count = 0;
    if (n) {
        char *digits = btr_show_text (t, start, n), *stop;
        const char *d = digits;
        while (isspace ((unsigned char) *d)) d++;
        errno = 0;
        uintmax_t v = strtoumax (digits, &stop, *digits == '0' ? 8 : 10);
        if (*stop || stop == digits || *d == '-' || errno == ERANGE || v >= SIZE_MAX) {
            char *q = bos_quote (digits);
            builtin_error ("invalid repeat count %s in [c*n] construct", q ? q : digits);
            free (q);
            free (digits);
            return SIZE_MAX;
        }
        free (digits);
        count = (size_t) v;
    }
    if (!count)
        t->indefinite++;
    return btr_add (t, t->c[i + 1], count) < 0 ? SIZE_MAX : end + 1;
}

/* Whether a '*', digits and a ']' follow at I: [:*3] and [=*3] are repeats
   even where a later ":]" or "=]" could close a class. */
static int
btr_star_digits (const btr_set *t, size_t i)
{
    if (!btr_is (t, i++, '*'))
        return 0;
    while (i < t->len && !t->esc[i] && isdigit (t->c[i]))
        i++;
    return btr_is (t, i, ']');
}

static int
btr_parse (const char *text, btr_set *t)
{
    btr_unquote (text, t);
    for (size_t i = 0; i < t->len;) {
        t->ends_with_class = 0;
        if (btr_is (t, i, '[') && i + 2 < t->len) {
            unsigned char kind = t->c[i + 1];
            if (!t->esc[i + 1] && (kind == ':' || kind == '=')) {
                size_t end = i + 2;
                while (end < t->len && !(btr_is (t, end, kind) && btr_is (t, end + 1, ']')))
                    end++;
                if (end < t->len && !(btr_star_digits (t, i + 2)
                                      && (kind == ':' || end != i + 3))) {
                    if (btr_add_class (t, kind, i + 2, end - i - 2) < 0)
                        return -1;
                    i = end + 2;
                    continue;
                }
            }
            size_t next = btr_add_repeat (t, i);
            if (next == SIZE_MAX)
                return -1;
            if (next > i) {
                i = next;
                continue;
            }
        }
        unsigned char lo = t->c[i], hi = lo;
        if (i + 2 < t->len && btr_is (t, i + 1, '-')) {
            hi = t->c[i + 2];
            i += 2;
        }
        i++;
        if (hi < lo) {
            char a[8], b[8];
            /* Unlike the other diagnostics, this one shows "\\" as it is. */
            btr_show (a, lo);
            btr_show (b, hi);
            if (lo == '\\') a[1] = '\0';
            if (hi == '\\') b[1] = '\0';
            builtin_error ("range-endpoints of '%s-%s' are in reverse collating sequence order", a, b);
            return -1;
        }
        for (int c = lo; c <= hi; c++)
            if (btr_add (t, (unsigned char) c, 1) < 0)
                return -1;
    }
    return 0;
}

static void
btr_members (const btr_set *t, unsigned char in_set[256])
{
    memset (in_set, 0, 256);
    for (size_t k = 0; k < t->nrun; k++)
        if (t->run[k].n)
            in_set[t->run[k].c] = 1;
}

/* How many bytes of T come before its case class K. */
static size_t
btr_case_at (const btr_set *t, size_t k)
{
    size_t at = 0;
    for (size_t r = 0; r < t->case_run[k]; r++)
        at += t->run[r].n;
    return at;
}

/* GNU's checks on S2 against S1 when translating, in its order; S2 then
   covers S1. NULL, or why the pair is refused. */
static const char *
btr_pair (const btr_set *s1, btr_set *s2, int complement, int truncate)
{
    if (s2->has_equiv)
        return "[=c=] expressions may not appear in string2 when translating";
    if (s2->has_other_class)
        return "when translating, the only character classes that may appear in\n"
               "string2 are 'upper' and 'lower'";
    if (!complement)
        for (size_t k = 0; k < s2->ncase; k++) {
            /* A case class that begins after set1 is exhausted is unused. */
            if (btr_case_at (s2, k) > s1->total)
                continue;
            size_t m = 0;
            while (m < s1->ncase && btr_case_at (s1, m) != btr_case_at (s2, k))
                m++;
            if (m == s1->ncase)
                return "misaligned [:upper:] and/or [:lower:] construct";
        }
    if (s1->total > s2->total && !truncate) {
        if (!s2->total)
            return "when not truncating set1, string2 must be non-empty";
        if (s2->ends_with_class)
            return "when translating with string1 longer than string2,\n"
                   "the latter string must not end with a character class";
        btr_run *last = &s2->run[s2->nrun - 1];
        while (!last->n)
            last--;
        btr_add (s2, last->c, s1->total - s2->total);
    }
    if (complement && s1->has_class) {
        int same = s1->total == s2->total;
        for (size_t k = 1; k < s2->nrun && same; k++)
            same = s2->run[k].c == s2->run[0].c;
        if (!same)
            return "when translating with complemented character classes,\n"
                   "string2 must map all characters in the domain to one";
    }
    return NULL;
}

static int tr_run (WORD_LIST *list);

/* GNU tr's long options; abbreviations and permuted operands are
   normalized by lon_normalize before tr_run sees the list. */
static const struct lon_option tr_longopts[] = {
    { "complement",      LON_NONE, "-c" },
    { "delete",          LON_NONE, "-d" },
    { "squeeze-repeats", LON_NONE, "-s" },
    { "truncate-set1",   LON_NONE, "-t" },
    { "help",            LON_NONE, NULL },
    { "version",         LON_NONE, NULL },
    { NULL, 0, NULL }
};

int
tr_builtin (WORD_LIST *list)
{
    WORD_LIST *args;
    if (lon_normalize (list, tr_longopts, "", 0, &args) < 0)
        return EXECUTION_FAILURE;
    int rc = tr_run (args);
    if (args) dispose_words (args);
    return rc;
}

/* Read SET1 and SET2 and check them as GNU tr does; with -c, S1 becomes its
   complement. Whether the command can go on. */
static int
tr_sets (const char *set1, const char *set2, int complement, int truncate,
         int translating, btr_set *s1, btr_set *s2)
{
    const char *why = NULL;
    if (btr_parse (set1, s1) < 0 || btr_parse (set2, s2) < 0)
        return 0;
    if (s1->indefinite)
        why = "the [c*] repeat construct may not appear in string1";
    if (!why && complement) {
        unsigned char in_set[256];
        btr_members (s1, in_set);
        s1->nrun = s1->total = 0;
        for (int c = 0; c < 256; c++)
            if (!in_set[c])
                btr_add (s1, (unsigned char) c, 1);
    }
    if (!why && s2->indefinite > 1)
        why = "only one [c*] repeat construct may appear in string2";
    else if (!why && s2->indefinite && !translating)
        why = "the [c*] construct may appear in string2 only when translating";
    if (!why && s2->indefinite && s1->total > s2->total) {
        /* [c*] fills string2 up to the length of string1. */
        size_t k = 0, fill = s1->total - s2->total;
        while (s2->run[k].n)
            k++;
        s2->run[k].n = fill;
        s2->total += fill;
    }
    if (!why && translating)
        why = btr_pair (s1, s2, complement, truncate);
    if (why)
        builtin_error ("%s", why);
    return !why;
}

static int
tr_run (WORD_LIST *list)
{
    int dflag = 0, sflag = 0, cflag = 0, tflag = 0;
    /* Parse flags. */
    while (list && list->word->word[0] == '-' && list->word->word[1]) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (!strcmp (w, "--help")) { builtin_help (); return EXECUTION_SUCCESS; }
        if (!strcmp (w, "--version")) { puts ("tr (bash-os) 1.0"); return sh_chkwrite (EXECUTION_SUCCESS); }
        for (const char *p = w + 1; *p; p++) {
            switch (*p) {
                case 'd': dflag = 1; break;
                case 's': sflag = 1; break;
                case 't': tflag = 1; break;
                case 'c': case 'C': cflag = 1; break;
                default:
                    builtin_error ("invalid option -- '%c'", *p);
                    lon_try_help ();
                    return EXECUTION_FAILURE;
            }
        }
        list = list->next;
    }
    /* GNU tr's operand-count diagnostics, each followed by the Try line. */
    if (!list) {
        builtin_error ("missing operand");
        lon_try_help ();
        return EXECUTION_FAILURE;
    }
    const char *set1 = list->word->word;
    const char *set2 = (list->next) ? list->next->word->word : "";
    int max_ops = (dflag && !sflag) ? 1 : 2;
    if (dflag == sflag && !list->next) {
        char *q = bos_quote (set1);
        builtin_error ("missing operand after %s", q ? q : set1);
        free (q);
        fprintf (stderr, dflag ? "Two strings must be given when both deleting and squeezing repeats.\n"
                               : "Two strings must be given when translating.\n");
        lon_try_help ();
        return EXECUTION_FAILURE;
    }
    if ((max_ops == 1 && list->next) || (list->next && list->next->next)) {
        const char *extra = max_ops == 1 ? set2 : list->next->next->word->word;
        char *q = bos_quote (extra);
        builtin_error ("extra operand %s", q ? q : extra);
        free (q);
        if (max_ops == 1 && !list->next->next)
            fprintf (stderr, "Only one string may be given when deleting without squeezing repeats.\n");
        lon_try_help ();
        return EXECUTION_FAILURE;
    }
    /* Two strings without -d translate (with -s too). */
    int translate_mode = (!dflag && list->next);
    unsigned char in1[256], squeeze[256], xlat[256];
    btr_set s1 = {0}, s2 = {0};
    int ok = tr_sets (set1, set2, cflag, tflag, translate_mode, &s1, &s2);
    if (ok) {
        btr_members (&s1, in1);
        /* Two sets squeeze string2; one squeezes itself. */
        if (list->next)
            btr_members (&s2, squeeze);
        else
            memcpy (squeeze, in1, sizeof squeeze);
        for (int i = 0; i < 256; i++) xlat[i] = (unsigned char) i;
        if (translate_mode)
            for (size_t i = 0, j = 0, a = 0, b = 0; i < s1.nrun && j < s2.nrun;) {
                size_t left1 = s1.run[i].n - a, left2 = s2.run[j].n - b;
                size_t step = left1 < left2 ? left1 : left2;
                if (step) xlat[s1.run[i].c] = s2.run[j].c;
                a += step; b += step;
                if (a == s1.run[i].n) { i++; a = 0; }
                if (b == s2.run[j].n) { j++; b = 0; }
            }
    }
    btr_free (&s1);
    btr_free (&s2);
    if (!ok)
        return EXECUTION_FAILURE;

    /* Stream stdin → stdout. */
    unsigned char inbuf[4096], outbuf[4096];
    ssize_t n = 0;
    int last_emit = -1;   /* for squeeze */
    while (!bos_program_is_dead () && (n = read (STDIN_FILENO, inbuf, sizeof inbuf)) > 0) {
        size_t op = 0;
        for (ssize_t i = 0; i < n; i++) {
            unsigned char c = inbuf[i];
            /* Delete. */
            if (dflag && in1[c]) continue;
            /* Translate. */
            if (translate_mode) c = xlat[c];
            /* Squeeze. */
            if (sflag && squeeze[c] && (int) c == last_emit) continue;
            outbuf[op++] = c;
            last_emit = c;
            if (op == sizeof outbuf) {
                if (fwrite (outbuf, 1, op, stdout) != op) {
                    builtin_error ("write error: %s", strerror (errno));
                    return EXECUTION_FAILURE;
                }
                op = 0;
            }
        }
        if (op > 0) {
            if (fwrite (outbuf, 1, op, stdout) != op) {
                builtin_error ("write error: %s", strerror (errno));
                return EXECUTION_FAILURE;
            }
        }
    }
    if (n < 0) { builtin_error ("read error: %s", strerror (errno)); return EXECUTION_FAILURE; }
    return EXECUTION_SUCCESS;
}

char *tr_doc[] = {
    "Translate, squeeze, or delete characters from stdin → stdout.",
    "",
    "    bashtr SET1 SET2          translate chars in SET1 → SET2",
    "    bashtr -d SET             delete chars in SET",
    "    bashtr -s SET             squeeze runs of SET-chars to one",
    "    bashtr -ds SET1 SET2      delete in SET1 then squeeze in SET2",
    "    bashtr -c/-C ...          complement: act on chars NOT in SET",
    "    bashtr -t SET1 SET2       truncate SET1 to length of SET2 first",
    "",
    "Long options: --complement (-c), --delete (-d), --squeeze-repeats (-s),",
    "--truncate-set1 (-t); any unambiguous prefix is accepted. As in GNU tr,",
    "options end at the first SET.",
    "",
    "Char-set syntax: literal bytes, ranges `a-z`, escape sequences",
    "`\\n \\t \\r \\\\ \\NNN` (octal), POSIX classes `[:alpha:]` etc.,",
    "equivalence classes `[=c=]`, and `[c*]`/`[c*N]` repeats in SET2",
    "(N is octal if it begins with 0; `[c*N]` may appear in SET1 too).",
    "A reversed range such as `c-a` is an error, as is an empty SET2 when",
    "translating without -t.",
    "",
    "Examples:",
    "    echo Hello | bashtr A-Z a-z      # 'hello'",
    "    echo a,,,b | bashtr -s ,         # 'a,b'",
    "    echo a:b:c | bashtr ':' '\\n'      # one per line",
    (char *)NULL
};

struct builtin bashtr_struct = {
    "bashtr",
    tr_builtin,
    BUILTIN_ENABLED,
    tr_doc,
    "bashtr [-Ccdst] SET1 [SET2]",
    0
};
