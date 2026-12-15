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

#include "loadables.h"
#include "gnu-quote.h"
#include "longopt-normalize.h"

static int
btr_parse_escaped_char (const char **sp, unsigned char *out)
{
    const char *s = *sp;

    if (*s == '\\' && s[1]) {
        switch (s[1]) {
            case 'n': *out = '\n'; *sp = s + 2; return 1;
            case 't': *out = '\t'; *sp = s + 2; return 1;
            case 'r': *out = '\r'; *sp = s + 2; return 1;
            case '\\': *out = '\\'; *sp = s + 2; return 1;
            case 'a': *out = '\a'; *sp = s + 2; return 1;
            case 'b': *out = '\b'; *sp = s + 2; return 1;
            case 'f': *out = '\f'; *sp = s + 2; return 1;
            case 'v': *out = '\v'; *sp = s + 2; return 1;
            default:
                if (s[1] >= '0' && s[1] <= '7') {
                    int n = 0, k = 0;
                    s++;
                    while (k < 3 && *s >= '0' && *s <= '7') {
                        n = n * 8 + (*s - '0');
                        s++; k++;
                    }
                    *out = (unsigned char) n;
                    *sp = s;
                    return 1;
                }
                *out = (unsigned char) s[1];
                *sp = s + 2;
                return 1;
        }
    }

    if (*s == '\0')
        return 0;
    *out = (unsigned char) *s;
    *sp = s + 1;
    return 1;
}

/* Parse GNU/POSIX repeat syntax [C*] or [C*N]. A count of zero means
   repeat enough times to make SET2 as long as SET1. */
static int
btr_parse_repeat (const char *s, unsigned char *c_out, size_t *count_out,
                  const char **next_out)
{
    const char *p;
    size_t count;

    if (s[0] != '[' || s[1] == ':' || s[1] == '\0')
        return 0;

    p = s + 1;
    if (btr_parse_escaped_char (&p, c_out) == 0 || *p != '*')
        return 0;
    p++;

    /* Read the repeat-count digits. GNU tr (tr.c) interprets the count as
       OCTAL when it begins with '0', decimal otherwise; an absent count
       ([c*]) or an explicit zero ([c*0]) both mean "repeat indefinitely",
       i.e. pad to the length of SET1 (signalled here as zero). */
    {
        const char *digits = p;
        while (*p >= '0' && *p <= '9')
            p++;
        if (*p != ']')
            return 0;
        if (p == digits)
            count = 0;                        /* [c*] — indefinite */
        else {
            unsigned long long v = strtoull (digits, NULL, (*digits == '0') ? 8 : 10);
            count = v > SIZE_MAX ? SIZE_MAX : (size_t) v;
        }
    }

    *count_out = count;
    *next_out = p + 1;
    return 1;
}

static int
btr_check_repeats (const char *s, int set_number, int translating)
{
    unsigned char c;
    size_t count;
    const char *next;
    int indefinite = 0;

    while (*s) {
        if (btr_parse_repeat (s, &c, &count, &next)) {
            /* GNU tr: a counted repeat [c*N] is allowed in either string;
               the indefinite [c*] (or [c*0]) only once, in string2, and
               only when translating. */
            if (count == 0 && set_number == 1) {
                builtin_error ("the [c*] repeat construct may not appear in string1");
                return -1;
            }
            if (count == 0 && !translating) {
                builtin_error ("the [c*] construct may appear in string2 only when translating");
                return -1;
            }
            if (count == 0 && ++indefinite > 1) {
                builtin_error ("only one [c*] repeat construct may appear in string2");
                return -1;
            }
            s = next;
        } else {
            btr_parse_escaped_char (&s, &c);
        }
    }
    return 0;
}

/* GNU tr's error for a range X-Y with Y before X; each endpoint is shown
   as itself when printable, else as a three-digit octal escape. */
static void
btr_range_error (unsigned char lo, unsigned char hi)
{
    char a[8], b[8];
    if (lo >= 0x20 && lo < 0x7f) snprintf (a, sizeof a, "%c", lo);
    else snprintf (a, sizeof a, "\\%03o", lo);
    if (hi >= 0x20 && hi < 0x7f) snprintf (b, sizeof b, "%c", hi);
    else snprintf (b, sizeof b, "\\%03o", hi);
    builtin_error ("range-endpoints of '%s-%s' are in reverse collating sequence order", a, b);
}

/* Expand SET into a 256-byte slot array. Each slot[i] = 1 iff byte i is
   in the set. Resolves backslash escapes and `a-z` ranges. */
static int
btr_expand_set (const char *s, unsigned char in_set[256], size_t repeat_fill)
{
    memset (in_set, 0, 256);
    while (*s) {
        unsigned char c;
        size_t repeat_count;
        const char *repeat_next;
        if (btr_parse_repeat (s, &c, &repeat_count, &repeat_next)) {
            if (repeat_count || repeat_fill) in_set[c] = 1;
            s = repeat_next;
            continue;
        }
        /* Character class [:class:]. */
        if (*s == '[' && s[1] == ':') {
            const char *end = strstr (s + 2, ":]");
            if (end) {
                size_t nlen = (size_t) (end - (s + 2));
                if (nlen > 0 && nlen <= 10) {
                    char cls[12]; memcpy (cls, s + 2, nlen); cls[nlen] = '\0';
                    if      (strcmp (cls, "alpha")  == 0) {
                        memset (in_set + 'A', 1, 26); memset (in_set + 'a', 1, 26);
                    } else if (strcmp (cls, "upper")  == 0) {
                        memset (in_set + 'A', 1, 26);
                    } else if (strcmp (cls, "lower")  == 0) {
                        memset (in_set + 'a', 1, 26);
                    } else if (strcmp (cls, "digit")  == 0) {
                        memset (in_set + '0', 1, 10);
                    } else if (strcmp (cls, "xdigit") == 0) {
                        memset (in_set + '0', 1, 10);
                        memset (in_set + 'A', 1, 6); memset (in_set + 'a', 1, 6);
                    } else if (strcmp (cls, "alnum")  == 0) {
                        memset (in_set + '0', 1, 10);
                        memset (in_set + 'A', 1, 26); memset (in_set + 'a', 1, 26);
                    } else if (strcmp (cls, "space")  == 0) {
                        unsigned char sp[] = {' ','\t','\n','\v','\f','\r'};
                        for (size_t i = 0; i < sizeof sp; i++) in_set[sp[i]] = 1;
                    } else if (strcmp (cls, "blank")  == 0) {
                        in_set[' '] = 1; in_set['\t'] = 1;
                    } else if (strcmp (cls, "punct")  == 0) {
                        for (int i = '!'; i <= '/';  i++) in_set[i] = 1;
                        for (int i = ':'; i <= '@';  i++) in_set[i] = 1;
                        for (int i = '['; i <= '`';  i++) in_set[i] = 1;
                        for (int i = '{'; i <= '~';  i++) in_set[i] = 1;
                    } else if (strcmp (cls, "graph")  == 0) {
                        for (int i = '!'; i <= '~';  i++) in_set[i] = 1;
                    } else if (strcmp (cls, "print")  == 0) {
                        for (int i = ' '; i <= '~';  i++) in_set[i] = 1;
                    } else if (strcmp (cls, "cntrl")  == 0) {
                        memset (in_set, 1, 0x20); in_set[0x7F] = 1;
                    } else {
                        builtin_error ("invalid character class '%s'", cls);
                        return -1;
                    }
                    s = end + 2;
                    continue;
                }
                builtin_error ("invalid character class");
                return -1;
            }
            /* Not a valid [:class:] — fall through to general parse below. */
        }
        /* Equivalence class [=c=]. In the C/POSIX locale a character is
           equivalent only to itself, so [=c=] contributes just c (GNU tr
           parity). */
        if (*s == '[' && s[1] == '=') {
            const char *end = strstr (s + 2, "=]");
            if (end && end > s + 2) {
                const char *q = s + 2;
                unsigned char ec;
                while (q < end && btr_parse_escaped_char (&q, &ec))
                    in_set[ec] = 1;
                s = end + 2;
                continue;
            }
            /* Not a valid [=...=] — fall through to general parse below. */
        }
        /* General element: one (possibly escaped) byte, optionally the low
           end of a range X-Y. Both endpoints go through
           btr_parse_escaped_char so backslash/octal escapes resolve and
           advance correctly on either side of the '-' (GNU tr parity). */
        if (btr_parse_escaped_char (&s, &c) == 0)
            break;
        if (*s == '-' && s[1] && s[1] != ']') {
            const char *p = s + 1;
            unsigned char hi;
            if (btr_parse_escaped_char (&p, &hi)) {
                s = p;
                if (c > hi) { btr_range_error (c, hi); return -1; }
                for (int i = c; i <= hi; i++) in_set[i] = 1;
                continue;
            }
        }
        in_set[c] = 1;
    }
    return 0;
}

/* Build an ordered list of bytes in SET (in expansion order — needed for
   translation pairing where SET2's i-th char is the replacement for
   SET1's i-th char). */
/* A NULL output counts the expansion before allocating its exact size. */
static void
btr_list_byte (unsigned char *out, size_t *n, unsigned char c)
{
    if (out) out[*n] = c;
    (*n)++;
}

static int
btr_expand_list (const char *s, unsigned char *out, size_t *n_out, size_t max,
                 size_t repeat_fill)
{
    size_t n = 0;
    while (*s && n < max) {
        unsigned char c;
        size_t repeat_count;
        const char *repeat_next;
        if (btr_parse_repeat (s, &c, &repeat_count, &repeat_next)) {
            size_t limit = repeat_count ? repeat_count : repeat_fill;
            if (limit > max - n) limit = max - n;
            if (out) memset (out + n, c, limit);
            n += limit;
            s = repeat_next;
            continue;
        }
        /* Character class [:class:]. */
        if (*s == '[' && s[1] == ':') {
            const char *end = strstr (s + 2, ":]");
            if (end) {
                size_t nlen = (size_t) (end - (s + 2));
                if (nlen > 0 && nlen <= 10) {
                    char cls[12]; memcpy (cls, s + 2, nlen); cls[nlen] = '\0';
                    if      (strcmp (cls, "alpha")  == 0) {
                        for (int i = 'A'; i <= 'Z' && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                        for (int i = 'a'; i <= 'z' && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                    } else if (strcmp (cls, "upper")  == 0) {
                        for (int i = 'A'; i <= 'Z' && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                    } else if (strcmp (cls, "lower")  == 0) {
                        for (int i = 'a'; i <= 'z' && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                    } else if (strcmp (cls, "digit")  == 0) {
                        for (int i = '0'; i <= '9' && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                    } else if (strcmp (cls, "xdigit") == 0) {
                        for (int i = '0'; i <= '9' && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                        for (int i = 'A'; i <= 'F' && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                        for (int i = 'a'; i <= 'f' && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                    } else if (strcmp (cls, "alnum")  == 0) {
                        for (int i = '0'; i <= '9' && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                        for (int i = 'A'; i <= 'Z' && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                        for (int i = 'a'; i <= 'z' && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                    } else if (strcmp (cls, "space")  == 0) {
                        static const unsigned char sp[] = {'\t','\n','\v','\f','\r',' '};
                        for (size_t i = 0; i < sizeof sp && n < max; i++) btr_list_byte (out, &n, sp[i]);
                    } else if (strcmp (cls, "blank")  == 0) {
                        btr_list_byte (out, &n, '\t'); if (n < max) btr_list_byte (out, &n, ' ');
                    } else if (strcmp (cls, "punct")  == 0) {
                        for (int i = '!'; i <= '/'  && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                        for (int i = ':'; i <= '@'  && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                        for (int i = '['; i <= '`'  && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                        for (int i = '{'; i <= '~'  && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                    } else if (strcmp (cls, "graph")  == 0) {
                        for (int i = '!'; i <= '~'  && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                    } else if (strcmp (cls, "print")  == 0) {
                        for (int i = ' '; i <= '~'  && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                    } else if (strcmp (cls, "cntrl")  == 0) {
                        for (int i = 0; i <= 0x1F && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                        if (n < max) btr_list_byte (out, &n, 0x7F);
                    } else {
                        builtin_error ("invalid character class '%s'", cls);
                        return -1;
                    }
                    s = end + 2;
                    continue;
                }
                builtin_error ("invalid character class");
                return -1;
            }
            /* Not a valid [:class:] — fall through to general parse below. */
        }
        /* Equivalence class [=c=] — C/POSIX locale: contributes just c. */
        if (*s == '[' && s[1] == '=') {
            const char *end = strstr (s + 2, "=]");
            if (end && end > s + 2) {
                const char *q = s + 2;
                unsigned char ec;
                while (q < end && n < max && btr_parse_escaped_char (&q, &ec))
                    btr_list_byte (out, &n, ec);
                s = end + 2;
                continue;
            }
            /* Not a valid [=...=] — fall through to general parse below. */
        }
        /* General element: one (possibly escaped) byte, optionally the low
           end of a range X-Y. Both endpoints go through
           btr_parse_escaped_char (GNU tr parity for octal/backslash on
           either side of the '-'). */
        if (btr_parse_escaped_char (&s, &c) == 0)
            break;
        if (*s == '-' && s[1] && s[1] != ']') {
            const char *p = s + 1;
            unsigned char hi;
            if (btr_parse_escaped_char (&p, &hi)) {
                s = p;
                if (c > hi) { btr_range_error (c, hi); return -1; }
                for (int i = c; i <= hi && n < max; i++) btr_list_byte (out, &n, (unsigned char) i);
                continue;
            }
        }
        btr_list_byte (out, &n, c);
    }
    *n_out = n;
    return 0;
}


/* One pass over SET recording what GNU tr's set checks need: where each
   [:upper:]/[:lower:] class starts in the expanded list, whether any other
   class or an [=c=] appears, and whether the last element is a class.
   A multi-character [=ab=] is GNU's error in either set. */
typedef struct {
    size_t case_pos[64];
    int    case_n;
    int    has_class, has_other_class, has_equiv, ends_with_class;
} btr_scan_t;

static int
btr_scan (const char *s, size_t repeat_fill, btr_scan_t *sc)
{
    size_t pos = 0;
    memset (sc, 0, sizeof *sc);
    while (*s) {
        const char *start = s, *next = NULL;
        unsigned char c;
        size_t count;
        int is_class = 0, is_case = 0;
        if (btr_parse_repeat (s, &c, &count, &next)) {
            /* next is set */
        } else if (*s == '[' && s[1] == ':' && strstr (s + 2, ":]")) {
            const char *end = strstr (s + 2, ":]");
            size_t nlen = (size_t) (end - (s + 2));
            if (nlen > 0 && nlen <= 10) {
                is_class = 1;
                is_case = (nlen == 5 && (!strncmp (s + 2, "upper", 5) || !strncmp (s + 2, "lower", 5)));
                next = end + 2;
            }
        } else if (*s == '[' && s[1] == '=' && strstr (s + 2, "=]") && strstr (s + 2, "=]") > s + 2) {
            const char *end = strstr (s + 2, "=]");
            const char *q = s + 2;
            unsigned char ec;
            int k = 0;
            while (q < end && btr_parse_escaped_char (&q, &ec))
                k++;
            if (k != 1) {
                builtin_error ("%.*s: equivalence class operand must be a single character",
                               (int) (end - (s + 2)), s + 2);
                return -1;
            }
            sc->has_equiv = 1;
            next = end + 2;
        }
        if (!next) {
            /* An ordinary byte, possibly the low end of a range. */
            const char *q = s;
            if (btr_parse_escaped_char (&q, &c) == 0)
                break;
            if (*q == '-' && q[1] && q[1] != ']') {
                const char *r = q + 1;
                unsigned char hi;
                if (btr_parse_escaped_char (&r, &hi))
                    q = r;
            }
            next = q;
        }
        char *tok = strndup (start, (size_t) (next - start));
        size_t len = 0;
        if (!tok || btr_expand_list (tok, NULL, &len, SIZE_MAX, repeat_fill) < 0) {
            free (tok);
            return -1;
        }
        free (tok);
        if (is_class) {
            sc->has_class = 1;
            if (is_case) {
                if (sc->case_n < 64)
                    sc->case_pos[sc->case_n++] = pos;
            } else
                sc->has_other_class = 1;
        }
        sc->ends_with_class = is_class;
        pos += len;
        s = next;
    }
    return 0;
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
    if (!dflag && !sflag && !list->next) {
        char *q = bos_quote (set1);
        builtin_error ("missing operand after %s", q ? q : set1);
        free (q);
        fprintf (stderr, "Two strings must be given when translating.\n");
        lon_try_help ();
        return EXECUTION_FAILURE;
    }
    if ((max_ops == 1 && list->next) || (list->next && list->next->next)) {
        const char *extra = max_ops == 1 ? set2 : list->next->next->word->word;
        char *q = bos_quote (extra);
        builtin_error ("extra operand %s", q ? q : extra);
        free (q);
        if (max_ops == 1)
            fprintf (stderr, "Only one string may be given when deleting without squeezing repeats.\n");
        lon_try_help ();
        return EXECUTION_FAILURE;
    }
    /* Two strings without -d translate (with -s too); an empty string2
       there is GNU's error unless -t truncates set1 to nothing or set1 is
       empty itself. */
    int translate_mode = (!dflag && list->next);
    if (btr_check_repeats (set1, 1, translate_mode) < 0 ||
        btr_check_repeats (set2, 2, translate_mode) < 0)
        return EXECUTION_FAILURE;
    btr_scan_t sc1, sc2;
    if (btr_scan (set1, 0, &sc1) < 0 || btr_scan (set2, 0, &sc2) < 0)
        return EXECUTION_FAILURE;
    if (translate_mode && sc2.has_equiv) {
        builtin_error ("[=c=] expressions may not appear in string2 when translating");
        return EXECUTION_FAILURE;
    }
    if (translate_mode && sc2.has_other_class) {
        builtin_error ("when translating, the only character classes that may appear in\n"
                       "string2 are 'upper' and 'lower'");
        return EXECUTION_FAILURE;
    }
    if (translate_mode && !set2[0]) {
        if (!tflag && (set1[0] || cflag)) {
            builtin_error ("when not truncating set1, string2 must be non-empty");
            return EXECUTION_FAILURE;
        }
        translate_mode = 0;
    }

    /* Build set membership for SET1 (with -c complement applied). */
    unsigned char in1[256], in2_set[256];
    if (btr_expand_set (set1, in1, 0) < 0 ||
        btr_expand_set (set2, in2_set, 0) < 0)
        return EXECUTION_FAILURE;
    if (cflag) for (int i = 0; i < 256; i++) in1[i] = !in1[i];

    /* Translation pair lists (ordered). */
    unsigned char xlat[256];
    size_t repeat_fill = 0;
    if (translate_mode) {
        size_t n1 = 0, n2 = 0;
        if (cflag) {
            for (int i = 0; i < 256; i++) if (in1[i]) n1++;
        } else if (btr_expand_list (set1, NULL, &n1, SIZE_MAX, 0) < 0)
            return EXECUTION_FAILURE;
        size_t capacity = n1 ? n1 : 1;
        unsigned char *l1 = malloc (capacity), *l2 = malloc (capacity);
        if (!l1 || !l2) {
            free (l1); free (l2);
            builtin_error ("out of memory");
            return EXECUTION_FAILURE;
        }
        if (cflag) {
            size_t j = 0;
            for (int i = 0; i < 256; i++) if (in1[i]) l1[j++] = (unsigned char) i;
        } else if (btr_expand_list (set1, l1, &n1, capacity, 0) < 0) {
            free (l1); free (l2);
            return EXECUTION_FAILURE;
        }
        /* Only SET1's length can affect translation. Bound SET2 expansion
           by that length even for very large repeat counts. */
        size_t fixed = 0;
        if (btr_expand_list (set2, NULL, &fixed, capacity, 0) < 0) {
            free (l1); free (l2);
            return EXECUTION_FAILURE;
        }
        repeat_fill = n1 > fixed ? n1 - fixed : 0;
        if (btr_expand_list (set2, l2, &n2, capacity, repeat_fill) < 0) {
            free (l1); free (l2);
            return EXECUTION_FAILURE;
        }
        /* GNU tr's checks on how string2 lines up with string1 (G221). */
        {
            btr_scan_t s2f;
            const char *why = NULL;
            if (btr_scan (set2, repeat_fill, &s2f) < 0) {
                free (l1); free (l2);
                return EXECUTION_FAILURE;
            }
            if (!cflag)
                for (int k = 0; k < s2f.case_n && !why; k++) {
                    int ok = 0;
                    for (int m = 0; m < sc1.case_n; m++)
                        if (sc1.case_pos[m] == s2f.case_pos[k]) ok = 1;
                    if (!ok)
                        why = "misaligned [:upper:] and/or [:lower:] construct";
                }
            if (!why && n1 > n2 && n2 && !tflag && s2f.ends_with_class)
                why = "when translating with string1 longer than string2,\n"
                      "the latter string must not end with a character class";
            if (!why && cflag && sc1.has_class && n2) {
                for (size_t k = 1; k < n1 && !why; k++)
                    if (l2[k < n2 ? k : n2 - 1] != l2[0])
                        why = "when translating with complemented character classes,\n"
                              "string2 must map all characters in the domain to one";
            }
            if (why) {
                free (l1); free (l2);
                builtin_error ("%s", why);
                return EXECUTION_FAILURE;
            }
        }
        if (n1 && n2 == 0 && !tflag) {
            free (l1); free (l2);
            builtin_error ("when not truncating set1, string2 must be non-empty");
            return EXECUTION_FAILURE;
        }
        size_t nmap = tflag && n2 < n1 ? n2 : n1;
        for (int i = 0; i < 256; i++) xlat[i] = (unsigned char) i;
        for (size_t i = 0; i < nmap; i++)
            xlat[l1[i]] = l2[i < n2 ? i : n2 - 1];
        free (l1); free (l2);
    }

    /* Complement applies only to SET1. With two sets, squeeze SET2 as given. */
    if (btr_expand_set (sflag && set2[0] ? set2 : set1, in2_set, repeat_fill) < 0)
        return EXECUTION_FAILURE;
    if (cflag && !set2[0]) for (int i = 0; i < 256; i++) in2_set[i] = !in2_set[i];

    /* Stream stdin → stdout. */
    unsigned char inbuf[4096], outbuf[4096];
    ssize_t n;
    int last_emit = -1;   /* for squeeze */
    while ((n = read (STDIN_FILENO, inbuf, sizeof inbuf)) > 0) {
        size_t op = 0;
        for (ssize_t i = 0; i < n; i++) {
            unsigned char c = inbuf[i];
            /* Delete. */
            if (dflag && in1[c]) continue;
            /* Translate. */
            if (translate_mode) c = xlat[c];
            /* Squeeze. */
            if (sflag && in2_set[c] && (int) c == last_emit) continue;
            outbuf[op++] = c;
            last_emit = c;
            if (op == sizeof outbuf) {
                if (write (STDOUT_FILENO, outbuf, op) < 0) {
                    builtin_error ("write error: %s", strerror (errno));
                    return EXECUTION_FAILURE;
                }
                op = 0;
            }
        }
        if (op > 0) {
            if (write (STDOUT_FILENO, outbuf, op) < 0) {
                builtin_error ("write error: %s", strerror (errno));
                return EXECUTION_FAILURE;
            }
        }
    }
    if (n < 0) { builtin_error ("read: %s", strerror (errno)); return EXECUTION_FAILURE; }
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
