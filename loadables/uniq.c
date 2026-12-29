/* bashuniq.c — POSIX uniq(1) as a bash builtin.
 *
 * Phase A.3 of bash-os shell-ergonomics. Compares ADJACENT lines (input
 * must be sorted for global uniqueness). v1 flags:
 *   -c, --count        prefix each line with its count
 *   -d, --repeated     only print duplicate lines
 *   -u, --unique       only print non-duplicate (singleton) lines
 *   -i, --ignore-case  case-insensitive compare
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
#include <limits.h>
#include <inttypes.h>
#include <wchar.h>

#include "loadables.h"
#include "name-error.h"
#include "gnu-longopt.h"
#include "bl-output.h"

/* Keep embedded NULs and batch records without changing the shell's stdio. */
static void
bu_emit_line (bl_output *out, long count, const char *line, size_t len, int cflag)
{
    if (cflag) {
        char prefix[48];
        int n = snprintf (prefix, sizeof prefix, "%7ld ", count);
        bl_output_write (out, prefix, (size_t) n);
    }
    bl_output_write (out, line, len);
}

static int
bu_append_record (char **buf, size_t *len, size_t *cap, const char *line, size_t line_len)
{
    char *grown;
    size_t need;

    if (line_len > (size_t) -1 - *len)
        return -1;
    need = *len + line_len;
    if (need > *cap) {
        size_t ncap = *cap ? *cap : 128;
        while (ncap < need) {
            if (ncap > (size_t) -1 / 2) {
                ncap = need;
                break;
            }
            ncap *= 2;
        }
        grown = realloc (*buf, ncap);
        if (!grown)
            return -1;
        *buf = grown;
        *cap = ncap;
    }
    memcpy (*buf + *len, line, line_len);
    *len = need;
    return 0;
}

typedef struct {
    size_t skip_fields;
    size_t skip_chars;
    size_t check_chars;
    char delimiter;
} bu_opts;

typedef enum {
    BU_GROUP_NONE = 0,
    BU_GROUP_PREPEND,
    BU_GROUP_APPEND,
    BU_GROUP_SEPARATE,
    BU_GROUP_BOTH
} bu_group_mode;

typedef enum {
    BU_ALL_NONE = 0,
    BU_ALL_SEPARATE,
    BU_ALL_PREPEND
} bu_all_mode;

/* GNU's keyword lists for --all-repeated=METHOD and --group=METHOD,
   matched as argmatch does (exact, or an unambiguous prefix). */
static const char *const bu_all_names[] = { "none", "prepend", "separate", NULL };
static const int bu_all_vals[] = { BU_ALL_NONE, BU_ALL_PREPEND, BU_ALL_SEPARATE };
static const char *const bu_group_names[] = { "prepend", "append", "separate", "both", NULL };
static const int bu_group_vals[] = { BU_GROUP_PREPEND, BU_GROUP_APPEND, BU_GROUP_SEPARATE, BU_GROUP_BOTH };

static ssize_t
bu_get_record (char **line, size_t *cap, FILE *f, char delimiter)
{
    ssize_t rd = bos_program_is_dead () ? -1 : getdelim (line, cap, delimiter, f);
    char *grown;

    if (rd < 0)
        return rd;
    if (rd > 0 && (*line)[rd - 1] == delimiter)
        return rd;

    if (*cap <= (size_t) rd + 1) {
        grown = realloc (*line, (size_t) rd + 2);
        if (!grown)
            return -1;
        *line = grown;
        *cap = (size_t) rd + 2;
    }
    (*line)[rd++] = delimiter;
    (*line)[rd] = '\0';
    return rd;
}

/* GNU treats counts beyond SIZE_MAX as effectively unbounded. Keep parsing
   after saturation so a trailing invalid character is still rejected. */
static size_t
bu_size_digit (size_t value, unsigned int digit)
{
    size_t maximum = (size_t) -1;
    return value > (maximum - digit) / 10 ? maximum : value * 10 + digit;
}

static int
bu_parse_size (const char *s, size_t *out)
{
    if (!s) return -1;
    while (isspace ((unsigned char) *s)) s++;
    int negative = *s == '-';
#ifdef BASHOS_UNIQ_REJECT_NEGATIVE_ZERO
    if (negative) return -1;
#endif
    if (*s == '+' || negative) s++;
    if (*s < '0' || *s > '9') return -1;
    size_t value = 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return -1;
        value = bu_size_digit (value, (unsigned int) (*s - '0'));
    }
    /* Newer GNU versions accept signed zero. */
    if (negative && value) return -1;
    *out = value;
    return 0;
}

/* Parse a numeric option argument, emitting GNU uniq's exact diagnostic body
   on failure ("<arg>: invalid number of fields to skip", etc.). GNU_MSG is the
   trailing phrase. Returns 0 on success, EX_USAGE on failure. */
static int
bu_size_arg (const char *arg, const char *gnu_msg, size_t *out)
{
    if (bu_parse_size (arg, out) < 0) {
        builtin_error ("%s: %s", arg, gnu_msg);
        return EXECUTION_FAILURE;
    }
    return 0;
}

#define BU_MSG_FIELDS  "invalid number of fields to skip"
#define BU_MSG_SKIP    "invalid number of bytes to skip"
#define BU_MSG_CHECK   "invalid number of bytes to compare"

/* Obsolete POSIX skip syntax: a "+N" operand means "skip N chars" (like
   -s N), accepted by GNU uniq for backward compatibility. True iff S is
   '+' followed by one or more decimal digits. */
static int
bu_is_plus_number (const char *s)
{
    if (s[0] != '+' || !s[1])
        return 0;
    for (const char *p = s + 1; *p; p++)
        if (*p < '0' || *p > '9')
            return 0;
#ifdef BASHOS_UNIQ_LARGE_PLUS_IS_FILE
    errno = 0;
    (void) strtoumax (s + 1, NULL, 10);
    if (errno == ERANGE) return 0;
#endif
    return 1;
}

/* -s counts characters, an invalid byte as one, and never consumes the
   record delimiter. */
static size_t
bu_skip_bytes (const char *line, size_t len, size_t count)
{
    if (count >= len) return len;
    if (MB_CUR_MAX == 1) return count;
    mbstate_t state = {0};
    size_t pos = 0;
    while (pos < len && count) {
        size_t n = mbrlen (line + pos, len - pos, &state);
        if (n == (size_t) -1 || n == (size_t) -2) {
            memset (&state, 0, sizeof state);
            n = 1;
        }
        pos += n ? n : 1;
        --count;
    }
    return pos;
}

static size_t
bu_compare_start (const char *line, size_t len, const bu_opts *o)
{
    size_t lim = len;
    size_t pos = 0;

    if (lim > 0 && line[lim - 1] == o->delimiter)
        lim--;
    for (size_t f = 0; f < o->skip_fields && pos < lim; f++) {
        while (pos < lim && (line[pos] == ' ' || line[pos] == '\t' || line[pos] == '\n'))
            pos++;
        while (pos < lim && line[pos] != ' ' && line[pos] != '\t' && line[pos] != '\n')
            pos++;
    }
    return pos + bu_skip_bytes (line + pos, lim - pos, o->skip_chars);
}

/* -w as GNU uniq 9.7 applies it: the count times the bytes of the first
   character compared, so plain bytes after an ASCII character. */
static size_t
bu_checked_bytes (const char *text, size_t len, const bu_opts *o)
{
    size_t first = bu_skip_bytes (text, len, 1);
    if (o->check_chars >= len)
        return len;
    return first * o->check_chars < len ? first * o->check_chars : len;
}

/* NUL-safe comparison: memcmp over the exact byte length (NUL bytes
   compare as themselves). strcmp/strcasecmp would stop at the first NUL
   and so could collapse two distinct lines that share a NUL-prefixed
   common head. */
static int
bu_eq (const char *a, size_t alen, const char *b, size_t blen, const bu_opts *o, int icase)
{
    size_t aoff = bu_compare_start (a, alen, o);
    size_t boff = bu_compare_start (b, blen, o);
    alen -= aoff;
    blen -= boff;
    if (alen > 0 && a[aoff + alen - 1] == o->delimiter)
        alen--;
    if (blen > 0 && b[boff + blen - 1] == o->delimiter)
        blen--;
    alen = bu_checked_bytes (a + aoff, alen, o);
    blen = bu_checked_bytes (b + boff, blen, o);
    if (alen != blen) return 0;
    if (!icase) return memcmp (a + aoff, b + boff, alen) == 0;
    for (size_t i = 0; i < alen; i++) {
        if (tolower ((unsigned char) a[aoff + i]) != tolower ((unsigned char) b[boff + i])) return 0;
    }
    return 1;
}

/* An option's number into *OUT; whether that failed. */
#define BU_SIZE(message, out) (bu_size_arg (g->optarg, message, out) != 0)

static int
uniq_main (bos_getopt *g)
{
    int c, cflag = 0, dflag = 0, uflag = 0, iflag = 0, all_repeated = 0;
    int sfo_new = 0;   /* skip_fields last set by -f/--skip-fields (new form) */
    int mode;
    bu_group_mode grouping = BU_GROUP_NONE;
    bu_all_mode all_mode = BU_ALL_NONE;
    bu_opts o = {0, 0, (size_t) -1, '\n'};
    const char *file[2] = { "-", "-" };
    int files = 0;

    /* A legacy +N and -s compete in command-line order. After "--"
       even a numeric +N is a filename. */
    g->in_order = 1;
    while ((c = bos_getopt_next (g)) != -1)
        switch (c) {
        case BOS_OPERAND:
            if (!g->ended && bu_is_plus_number (g->optarg)) {
                if (bu_size_arg (g->optarg + 1, BU_MSG_SKIP, &o.skip_chars) != 0)
                    return EXECUTION_FAILURE;
            } else if (files < 2) {
                file[files++] = g->optarg;
                if (g->posix) g->ended = 1;
            } else {
                builtin_error ("extra operand %s", bos_q (g->optarg));
                bos_try_help ("uniq");
                return EXECUTION_FAILURE;
            }
            break;
        /* Obsolete POSIX "-N" → skip N fields (like -f N). Digits
           accumulate (so -12 == skip 12); a digit after a new-form -f
           resets the count first, matching GNU uniq. */
        case '0': case '1': case '2': case '3': case '4':
        case '5': case '6': case '7': case '8': case '9':
            if (sfo_new) { o.skip_fields = 0; sfo_new = 0; }
            o.skip_fields = bu_size_digit (o.skip_fields, (unsigned int) (c - '0'));
            break;
        case 'c': cflag = 1; break;
        case 'd': dflag = 1; break;
        case 'u': uflag = 1; break;
        case 'i': iflag = 1; break;
        case 'z': o.delimiter = '\0'; break;
        case 'D':
            mode = g->optarg ? bos_argmatch ("uniq", "--all-repeated", g->optarg, bu_all_names, bu_all_vals) : BU_ALL_NONE;
            if (mode < 0) return EXECUTION_FAILURE;
            all_repeated = 1;
            all_mode = (bu_all_mode) mode;
            break;
        case BOS_OPT_FIRST:
            mode = g->optarg ? bos_argmatch ("uniq", "--group", g->optarg, bu_group_names, bu_group_vals) : BU_GROUP_SEPARATE;
            if (mode < 0) return EXECUTION_FAILURE;
            grouping = (bu_group_mode) mode;
            break;
        case 'f':
            if (BU_SIZE (BU_MSG_FIELDS, &o.skip_fields)) return EXECUTION_FAILURE;
            sfo_new = 1;
            break;
        case 's': if (BU_SIZE (BU_MSG_SKIP, &o.skip_chars)) return EXECUTION_FAILURE; break;
        case 'w': if (BU_SIZE (BU_MSG_CHECK, &o.check_chars)) return EXECUTION_FAILURE; break;
        case BOS_OPT_HELP: builtin_help (); return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION: puts ("uniq (bash-os) 1.0"); return EXECUTION_SUCCESS;
        default: return EXECUTION_FAILURE;
        }

    if (grouping != BU_GROUP_NONE && (cflag || dflag || all_repeated || uflag)) {
        builtin_error ("--group is mutually exclusive with -c/-d/-D/-u");
        bos_try_help ("uniq");
        return EXECUTION_FAILURE;
    }
    if (cflag && all_repeated) {
        builtin_error ("printing all duplicated lines and repeat counts is meaningless");
        bos_try_help ("uniq");
        return EXECUTION_FAILURE;
    }
    const char *input = file[0], *output_name = file[1];
    FILE *f = stdin;
    FILE *fopened = NULL;
    FILE *out = stdout;
    FILE *outopened = NULL;
    if (strcmp (input, "-") != 0) {
        f = fopened = fopen (input, "r");
        if (!f) {
            bos_name_error (input, errno);
            return EXECUTION_FAILURE;
        }
    }
    if (strcmp (output_name, "-") != 0) {
        out = outopened = fopen (output_name, "w");
        if (!out) {
            bos_name_error (output_name, errno);
            if (fopened) fclose (fopened);
            return EXECUTION_FAILURE;
        }
    }
    char *prev = NULL, *cur = NULL;
    char *group = NULL;
    size_t prev_cap = 0, cur_cap = 0;
    size_t group_len = 0, group_cap = 0, group_last = 0;
    size_t prev_len = 0, cur_len = 0;
    long count = 0;
    int first_group = 1;
    int first_repeated_group = 1;
    ssize_t rd;

    if (f == stdin)
        clearerr (f);
    if (out == stdout)
        clearerr (out);

    /* Without -c, -d, -D or -u nothing about a record depends on the ones
       after it, so GNU uniq writes the first record of a run, and every
       record under --group, as soon as it is read. */
    int stream = !cflag && !dflag && !uflag && !all_repeated;

    bl_output output;
    bl_output_init (&output, out);
    while (!output.error && (rd = bu_get_record (&cur, &cur_cap, f, o.delimiter)) != -1) {
        cur_len = (size_t) rd;
        if (stream) {
            int new_group = !prev || !bu_eq (prev, prev_len, cur, cur_len, &o, iflag);
            if (new_group && (grouping == BU_GROUP_PREPEND || grouping == BU_GROUP_BOTH
                              || (!first_group && (grouping == BU_GROUP_APPEND
                                                   || grouping == BU_GROUP_SEPARATE))))
                bl_output_byte (&output, (unsigned char) o.delimiter);
            if (new_group || grouping != BU_GROUP_NONE) {
                bl_output_write (&output, cur, cur_len);
                char *tmp = prev; prev = cur; cur = tmp;
                size_t tcap = prev_cap; prev_cap = cur_cap; cur_cap = tcap;
                prev_len = cur_len;
                first_group = 0;
            }
            continue;
        }
        if (prev && bu_eq (prev, prev_len, cur, cur_len, &o, iflag)) {
            if (all_repeated) {
                if (count == 1 && bu_append_record (&group, &group_len, &group_cap, prev, prev_len) < 0)
                    goto memory_error;
                if (bu_append_record (&group, &group_len, &group_cap, cur, cur_len) < 0)
                    goto memory_error;
                group_last = cur_len;
            }
            count++;
            continue;
        }
        /* emit prev if any */
        if (prev) {
            if (all_repeated) {
                /* -D -u prints every copy of a repeated group except the last. */
                size_t nwrite = group_len;
                if (uflag && group_last <= nwrite)
                    nwrite -= group_last;
                if (count > 1 && nwrite) {
                    if (all_mode == BU_ALL_PREPEND
                        || (all_mode == BU_ALL_SEPARATE && !first_repeated_group))
                        bl_output_byte (&output, (unsigned char) o.delimiter);
                    bl_output_write (&output, group, nwrite);
                    first_repeated_group = 0;
                }
                group_len = 0;
            } else {
                int emit = 1;
                if (dflag && count == 1) emit = 0;     /* -d only dups */
                if (uflag && count > 1) emit = 0;      /* -u only singletons */
                if (emit) {
                    bu_emit_line (&output, count, prev, prev_len, cflag);
                }
            }
        }
        /* swap: prev := cur, cur := scratch (capacities + lengths too) */
        char *tmp = prev; prev = cur; cur = tmp;
        size_t tcap = prev_cap; prev_cap = cur_cap; cur_cap = tcap;
        prev_len = cur_len;
        count = 1;
    }
    /* Final emit. */
    if (stream) {
        if (!first_group && (grouping == BU_GROUP_APPEND || grouping == BU_GROUP_BOTH))
            bl_output_byte (&output, (unsigned char) o.delimiter);
    } else if (prev) {
        if (all_repeated) {
            size_t nwrite = group_len;
            if (uflag && group_last <= nwrite)
                nwrite -= group_last;
            if (count > 1 && nwrite) {
                if (all_mode == BU_ALL_PREPEND
                    || (all_mode == BU_ALL_SEPARATE && !first_repeated_group))
                    bl_output_byte (&output, (unsigned char) o.delimiter);
                bl_output_write (&output, group, nwrite);
            }
        } else {
            int emit = 1;
            if (dflag && count == 1) emit = 0;
            if (uflag && count > 1) emit = 0;
            if (emit) {
                bu_emit_line (&output, count, prev, prev_len, cflag);
            }
        }
    }
    int rc = EXECUTION_SUCCESS;
    if (bos_program_is_dead ())
        output.used = 0;
    else if (ferror (f)) {
        int error = errno;
        char *q = bos_quoteaf (input);
        builtin_error ("error reading %s: %s", q ? q : input, strerror (error));
        free (q);
        rc = EXECUTION_FAILURE;
    }
    bl_output_flush (&output);
    if (output.error) { builtin_error ("write error: %s", strerror (output.error)); rc = EXECUTION_FAILURE; }
    free (prev); free (cur); free (group);
    if (outopened && fclose (outopened) != 0) {
        builtin_error ("%s", strerror (errno));
        if (fopened) fclose (fopened);
        return EXECUTION_FAILURE;
    }
    if (fopened) fclose (fopened);
    return rc;

memory_error:
    bl_output_flush (&output);
    builtin_error ("%s", strerror (ENOMEM));
    free (prev); free (cur); free (group);
    if (outopened) fclose (outopened);
    if (fopened) fclose (fopened);
    return EXECUTION_FAILURE;
}

int
uniq_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "count", BOS_NO_ARG, 'c' },
        { "repeated", BOS_NO_ARG, 'd' },
        { "all-repeated", BOS_OPT_ARG, 'D' },
        { "group", BOS_OPT_ARG, BOS_OPT_FIRST },
        { "ignore-case", BOS_NO_ARG, 'i' },
        { "unique", BOS_NO_ARG, 'u' },
        { "skip-fields", BOS_REQ_ARG, 'f' },
        { "skip-chars", BOS_REQ_ARG, 's' },
        { "check-chars", BOS_REQ_ARG, 'w' },
        { "zero-terminated", BOS_NO_ARG, 'z' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt g;

    bos_getopt_init (&g, "uniq", "0123456789cdDf:is:uw:z", longopts, list);
    int rc = uniq_main (&g);
    bos_getopt_free (&g);
    return rc;
}

char *uniq_doc[] = {
    "Filter adjacent matching lines (input must be sorted for global uniqueness).",
    "",
    "    bashuniq [-cdDuiz] [-f N] [-s N] [-w N] [INPUT [OUTPUT]]",
    "",
    "    -c, --count        prefix lines with run count",
    "    -d, --repeated     only emit lines that have duplicates",
    "    -D, --all-repeated[=METHOD]  emit all lines from duplicate groups",
    "        METHOD is none, separate, or prepend",
    "        --group[=METHOD]  show all groups; METHOD is separate, prepend, append, or both",
    "    -u, --unique       only emit lines that are unique",
    "    -i, --ignore-case  case-insensitive compare",
    "    -z, --zero-terminated  use NUL as the line delimiter",
    "    -f, --skip-fields=N  avoid comparing the first N fields",
    "    -s, --skip-chars=N   avoid comparing the first N chars after fields",
    "    -w, --check-chars=N  compare no more than N chars after skips",
    "    -N (obsolete)      skip N fields, like -f N",
    "    +N (obsolete)      skip N chars, like -s N",
    (char *)NULL
};

struct builtin bashuniq_struct = {
    "bashuniq",
    uniq_builtin,
    BUILTIN_ENABLED,
    uniq_doc,
    "bashuniq [-cdDuiz] [-f N] [-s N] [-w N] [INPUT [OUTPUT]]",
    0
};

/* The unprefixed registration matches the compiled-in command name. */
struct builtin uniq_struct = {
    "uniq",
    uniq_builtin,
    BUILTIN_ENABLED,
    uniq_doc,
    "bashuniq [-cdDuiz] [-f N] [-s N] [-w N] [INPUT [OUTPUT]]",
    0
};
