/* SPDX-License-Identifier: MIT */
/* csplit.c — POSIX csplit(1) context split.
 *
 *   csplit [-k] [-s] [--help|--version] [-n DIGITS] [-f PREFIX]
 *              [-b SUFFIX-FORMAT] FILE PATTERN [PATTERN...]
 *
 *   -k            keep output files even if a pattern fails (default:
 *                 unlink them on error)
 *   --suppress-matched  omit the line matching PATTERN from the output
 *   -s            silent — don't print byte counts of each output file
 *   -n DIGITS     suffix length (default 2 → xx00, xx01, ..., xx99)
 *   -f PREFIX     output filename prefix (default: xx)
 *   -b FORMAT     printf-style suffix format (e.g. %03d.txt); overrides -n
 *
 * PATTERNs (read in order):
 *   /REGEX/[[+|-]OFF] split before the line containing REGEX, offset by
 *                    OFF lines (negative offsets split before an earlier
 *                    line — the whole input is buffered to allow this)
 *   %REGEX%[[+|-]OFF] skip pattern: discard input until REGEX matches,
 *                    don't create an output file
 *   N                split before line number N (1-based, absolute)
 *   {N}              repeat the previous pattern N more times
 *   {*}              repeat the previous pattern as long as it matches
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
#include <limits.h>
#include <ctype.h>
#include "regex-any.h"

#include "loadables.h"
#include "free-list.h"
#include "gnu-quote.h"
#include "closed-stdout.h"
#include "gnu-longopt.h"
#include "own-stdin.h"

typedef enum { CS_NONE, CS_REGEX, CS_SKIP, CS_LINENO } cs_kind;

typedef struct {
    cs_kind kind;
    regex_t re;
    int     re_compiled;
    long    lineno;        /* absolute/interval target line (CS_LINENO) */
    long    offset;        /* +OFF / -OFF after a regex (may be negative) */
    long    repeat;        /* {N}; -1 for {*}; 0 = no repeat */
    const char *word;      /* original pattern token, for GNU-style errors */
} cs_pat;

typedef struct {
    char  *buf;          /* line content (with newline if any) */
    size_t len;          /* byte length */
} cs_line;

/* Build the output filename for chunk `idx`. With a printf-style
   suffix-format (-b), the format owns the numeric field and `digits` is
   ignored; otherwise the classic zero-padded field is used. Returns a
   malloc'd string (caller frees), or NULL on allocation failure. */
static char *
cs_chunk_name (const char *prefix, int idx, int digits, const char *sfmt)
{
    char tail[256];
    if (sfmt)
        snprintf (tail, sizeof tail, sfmt, idx);
    else
        snprintf (tail, sizeof tail, "%0*d", digits, idx);
    size_t plen = strlen (prefix);
    size_t tlen = strlen (tail);
    char *out = malloc (plen + tlen + 1);
    if (!out) return NULL;
    memcpy (out, prefix, plen);
    memcpy (out + plen, tail, tlen + 1);
    return out;
}

static int
cs_print_size (FILE *out, FILE *f)
{
    if (!out) return 0;
    long pos = ftell (f);
    return fprintf (out, "%ld\n", pos < 0 ? 0 : pos) < 0 ? -1 : 0;
}

/* Whether the -b format has exactly one conversion, of an integer and with
   flags that fit it. GNU's diagnostic otherwise. */
static int
cs_check_suffix_format (const char *fmt)
{
    int conversions = 0;

    for (const char *p = fmt; (p = strchr (p, '%')) != NULL; p++) {
        if (p[1] == '%') { p++; continue; }
        if (conversions++) {
            builtin_error ("too many %% conversion specifications in suffix");
            return 0;
        }
        int grouped = 0, alternate = 0;
        const char *q = p + 1;
        for (; *q && strchr ("-'#0", *q); q++) {
            grouped |= *q == '\'';
            alternate |= *q == '#';
        }
        while (isdigit ((unsigned char) *q)) q++;
        if (*q == '.') { q++; while (isdigit ((unsigned char) *q)) q++; }
        if (!*q) {
            builtin_error ("missing conversion specifier in suffix");
            return 0;
        }
        if (!strchr ("diuoxX", *q)) {
            builtin_error (isprint ((unsigned char) *q)
                           ? "invalid conversion specifier in suffix: %c"
                           : "invalid conversion specifier in suffix: \\%.3o", (unsigned char) *q);
            return 0;
        }
        if ((alternate && strchr ("diu", *q)) || (grouped && strchr ("oxX", *q))) {
            builtin_error ("invalid flags in conversion specification: %%%.*s",
                           (int) (q - p), p + 1);
            return 0;
        }
        p = q;
    }
    if (!conversions)
        builtin_error ("missing %% conversion specification in suffix");
    return conversions;
}

static int
cs_parse_digits (const char *v, int *out)
{
    char *end = NULL;
    long n;
    if (!v || !*v)
        return -1;
    errno = 0;
    n = strtol (v, &end, 10);
    if (errno || !end || *end || n < 0 || n > 8)
        return -1;
    *out = (int)n;
    return 0;
}

/* Whether the line of N bytes, its newline not counted, holds a match. */
static int
cs_regex_matches_line (regex_t *re, const char *line, ssize_t n)
{
    if (n > 0 && line[n - 1] == '\n') n--;
    return n >= 0 && n <= INT_MAX && re_search (re, line, n, 0, n, NULL) >= 0;
}

/* Compile the SIZE bytes at TEXT as a basic regular expression, with the
   leniency of Debian's: [z-a] is an empty range and a\{2\}* is allowed. */
static const char *
cs_compile (regex_t *re, const char *text, size_t size)
{
    reg_syntax_t saved = re_set_syntax (RE_SYNTAX_POSIX_BASIC & ~RE_CONTEXT_INVALID_DUP
                                        & ~RE_NO_EMPTY_RANGES);
    memset (re, 0, sizeof *re);
    re->fastmap = malloc (UCHAR_MAX + 1);
    const char *error = re_compile_pattern (text, size, re);
    re_set_syntax (saved);
    return error;
}

/* GNU csplit error helpers. GNU quotes the original pattern token in the
   locale's quotation marks (bos_quote: '/SEP/' in the C locale, U+2018
   and U+2019 under UTF-8) and appends "on repetition N" only when the
   failure is on a repeat (applied > 0). The base application (applied ==
   0) omits the suffix. `applied` is the number of repeats attempted so far
   (the failing attempt included); the base pattern is not counted. */
static void
cs_err_pattern (const char *pat, const char *what, long applied)
{
    char *q = bos_quote (pat);
    if (applied > 0)
        builtin_error ("%s: %s on repetition %ld", q ? q : pat, what, applied);
    else
        builtin_error ("%s: %s", q ? q : pat, what);
    free (q);
}

static void
cs_err_out_of_range (const char *pat, long applied)
{
    cs_err_pattern (pat, "line number out of range", applied);
}

static void
cs_err_no_match (const char *pat, long applied)
{
    cs_err_pattern (pat, "match not found", applied);
}

static FILE *
cs_open_stdin (void)
{
    FILE *in = bos_own_stdin ();
    if (!in) builtin_error ("read error: %s", strerror (errno));
    return in;
}

/* GNU csplit: "'PATTERN': invalid pattern". */
static void
cs_bad_pattern (const char *w)
{
    char *q = bos_quote (w);
    builtin_error ("%s: invalid pattern", q ? q : w);
    free (q);
}

/* The decimal number that TEXT is: blanks, a plus sign and digits, nothing
   more. 0 when it is something else or too large. */
static int
cs_number (const char *text, long *value)
{
    char *end;
    const char *d = text;
    while (isspace ((unsigned char) *d)) d++;
    if (*d == '+') d++;
    if (!isdigit ((unsigned char) *d)) return 0;
    errno = 0;
    *value = strtol (d, &end, 10);
    return !*end && errno != ERANGE;
}

/* "{N}" or "{*}" after a pattern: how often to repeat it, -1 for "{*}". */
static int
cs_repeat (const char *w, cs_pat *cp)
{
    size_t n = strlen (w);
    /* GNU names the word without its last character here. */
    char *inner = savestring (w);
    int ok = 1;
    if (w[n - 1] != '}') {
        char *q = bos_quote (w);
        builtin_error ("%s: '}' is required in repeat count", q ? q : w);
        free (q);
        ok = 0;
    } else {
        inner[n - 1] = '\0';
        if (!strcmp (inner, "{*"))
            cp->repeat = -1;
        else if (!cs_number (inner + 1, &cp->repeat)) {
            char *q = bos_quote (inner);
            builtin_error ("%s}: integer required between '{' and '}'", q ? q : inner);
            free (q);
            ok = 0;
        }
    }
    free (inner);
    return ok;
}

/* Read the words of LIST into PATS and set *N_PAT to how many there are,
   counting only complete ones after an error. 1 when all are good. */
static int
cs_parse_patterns (char **words, cs_pat *pats, int *n_pat)
{
    int i = 0;
    long previous = 0;
    *n_pat = 0;
    for (char **p = words; *p; p++, *n_pat = ++i) {
        const char *w = *p;
        cs_pat *cp = &pats[i];
        cp->word = w;        /* original token, used verbatim in GNU errors */
        if (w[0] == '/' || w[0] == '%') {
            const char *end = strrchr (w + 1, w[0]);
            if (!end) {
                builtin_error ("%s: closing delimiter '%c' missing", w, w[0]);
                return 0;
            }
            const char *why = cs_compile (&cp->re, w + 1, end - w - 1);
            if (why) {
                char *q = bos_quote (w);
                builtin_error ("%s: invalid regular expression: %s", q ? q : w, why);
                free (q);
                regfree (&cp->re);
                return 0;
            }
            cp->re_compiled = 1;
            cp->kind = (w[0] == '/') ? CS_REGEX : CS_SKIP;
            /* Trailing [+OFF], [-OFF] or unsigned [OFF] after the closing
               delimiter; anything else there is an error, as in GNU. */
            if (end[1]) {
                int minus = end[1] == '-';
                const char *d = end + 1 + minus;
                if ((minus && !isdigit ((unsigned char) *d)) || !cs_number (d, &cp->offset)) {
                    char *q = bos_quote (w);
                    builtin_error ("%s: integer expected after delimiter", q ? q : w);
                    free (q);
                    regfree (&cp->re);
                    return 0;
                }
                if (minus) cp->offset = -cp->offset;
            }
        } else {
            cp->kind = CS_LINENO;
            if (!cs_number (w, &cp->lineno)) {
                cs_bad_pattern (w);
                return 0;
            }
            if (cp->lineno == 0) {
                builtin_error ("%s: line number must be greater than zero", w);
                return 0;
            }
            if (cp->lineno <= previous) {
                char *q = bos_quote (w);
                if (cp->lineno < previous)
                    builtin_error ("line number %s is smaller than preceding line number, %ld",
                                   q ? q : w, previous);
                else
                    builtin_error ("warning: line number %s is the same as preceding line number",
                                   q ? q : w);
                free (q);
                if (cp->lineno < previous)
                    return 0;
            }
            previous = cp->lineno;
        }
        if (p[1] && p[1][0] == '{') {
            if (!cs_repeat (*++p, cp)) {
                if (cp->re_compiled) regfree (&cp->re);
                return 0;
            }
        }
    }
    return 1;
}

static int
csplit_main (bos_getopt *g)
{
    int c, silent = 0;
    int keep   = 0;
    int digits = 2;
    int suppress = 0;          /* --suppress-matched: drop the split-point line */
    int elide = 0;             /* -z/--elide-empty-files: drop 0-byte chunks */
    const char *prefix = "xx";
    const char *sfmt = NULL;   /* -b / --suffix-format printf template */

    while ((c = bos_getopt_next (g)) != -1)
        switch (c) {
        case 'b': sfmt = g->optarg; break;
        case 'f': prefix = g->optarg; break;
        case 'k': keep = 1; break;
        case 'q':
        case 's': silent = 1; break;
        case 'z': elide = 1; break;
        case BOS_OPT_FIRST: suppress = 1; break;
        case 'n':
            if (cs_parse_digits (g->optarg, &digits) < 0) {
                builtin_error ("invalid number: %s", bos_q (g->optarg));
                return EXECUTION_FAILURE;
            }
            break;
        case BOS_OPT_HELP: builtin_help (); return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION: puts ("csplit 1.0 (bash-loadable)"); return EXECUTION_SUCCESS;
        default: return EXECUTION_FAILURE;
        }
    if (g->noperands < 2) {
        if (g->noperands)
            builtin_error ("missing operand after %s", bos_q (g->operands[0]));
        else
            builtin_error ("missing operand");
        bos_try_help ("csplit");
        return EXECUTION_FAILURE;
    }
    if (sfmt && !cs_check_suffix_format (sfmt)) return EXECUTION_FAILURE;
    const char *fname = g->operands[0];

    int from_stdin = !strcmp (fname, "-");
    FILE *fin = from_stdin ? cs_open_stdin () : fopen (fname, "r");
    if (!fin) {
        if (!from_stdin) {
            int error = errno;
            char *q = bos_quoteaf (fname);
            builtin_error ("cannot open %s for reading: %s", q ? q : fname, strerror (error));
            free (q);
        }
        return EXECUTION_FAILURE;
    }

    int n_pat = g->noperands - 1, parsed = 0;
    cs_pat *pats = calloc ((size_t) (n_pat + 1), sizeof *pats);
    if (!pats)
        builtin_error ("out of memory");
    else
        parsed = cs_parse_patterns (g->operands + 1, pats, &n_pat);
    if (parsed <= 0) {
        for (int j = 0; pats && j < n_pat; j++)
            if (pats[j].re_compiled) regfree (&pats[j].re);
        free (pats);
        fclose (fin);
        return EXECUTION_FAILURE;
    }

    /* Slurp the whole input into a line array. csplit needs random access
       both for negative regex offsets (split *before* an earlier line) and
       for the per-pattern repeat intervals — neither is expressible in a
       pure forward stream. GNU csplit buffers identically. */
    cs_line *lines = NULL;
    long nlines = 0, lcap = 0;
    {
        char *raw = NULL;
        size_t rawcap = 0;
        ssize_t nread;
        while ((nread = getline (&raw, &rawcap, fin)) != -1) {
            if (nlines == lcap) {
                long newcap = lcap ? lcap * 2 : 64;
                cs_line *nl = realloc (lines, (size_t) newcap * sizeof *lines);
                if (!nl) { free (raw); free (lines); fclose (fin);
                           builtin_error ("out of memory"); return EXECUTION_FAILURE; }
                lines = nl; lcap = newcap;
            }
            lines[nlines].buf = malloc ((size_t) nread);
            if (!lines[nlines].buf) { free (raw); fclose (fin);
                                      builtin_error ("out of memory"); return EXECUTION_FAILURE; }
            memcpy (lines[nlines].buf, raw, (size_t) nread);
            lines[nlines].len = (size_t) nread;
            nlines++;
        }
        free (raw);
        /* A read error (a directory operand gives EISDIR) is fatal before
           any piece is created, in GNU's words (round 79, a3-002). */
        if (ferror (fin)) {
            int error = errno ? errno : EIO;
            for (long i = 0; i < nlines; i++) free (lines[i].buf);
            free (lines);
            fclose (fin);
            for (int j = 0; j <= n_pat; j++)
                if (pats[j].re_compiled) regfree (&pats[j].re);
            free (pats);
            builtin_error ("read error: %s", strerror (error));
            /* GNU has the first piece open already: it reports its size
               (0) and removes it unless -k; -z drops it either way. */
            if (!elide) {
                char *nm = cs_chunk_name (prefix, 0, digits, sfmt);
                FILE *cf = nm ? fopen (nm, "w") : NULL;
                if (cf) {
                    cs_print_size (silent ? NULL : stdout, cf);
                    fclose (cf);
                    if (!keep) unlink (nm);
                }
                free (nm);
            }
            return EXECUTION_FAILURE;
        }
    }
    fclose (fin);

    /* A fresh stream uses the current redirection's buffering. On a pipe
       the size lines stay buffered until after a pattern diagnostic. */
    FILE *sizes = NULL;
    int sizes_error = 0, write_error = 0;
    if (!silent) {
        int fd = dup (STDOUT_FILENO);
        sizes = fd < 0 ? NULL : fdopen (fd, "w");
        if (!sizes) {
            /* A shell read descriptor can occupy a closed fd 1. fdopen
               rejects that mode mismatch as EINVAL, before any write. */
            sizes_error = fd >= 0 && errno == EINVAL ? EBADF : errno;
            if (fd >= 0) close (fd);
        }
    }

    int err = 0;
    int chunk_idx = 0;
    char **created_names = NULL;        /* the pieces, to remove them after an error */
    int created_cap = 0;

    /* `cur` is the 1-based number of the first line not yet written.
       Each split emits lines [cur, split) to a new chunk; `split` is the
       1-based number of the first line of the NEXT chunk. */
    long cur = 1;

    /* Emit lines [from, to) (1-based, half-open) to a freshly numbered
       chunk file. Returns -1 on create/IO failure. */
#define EMIT_CHUNK(from, to) do { \
        if (elide && (to) <= (from)) break; /* -z: suppress empty chunk, no idx bump */ \
        char *nm = cs_chunk_name (prefix, chunk_idx, digits, sfmt); \
        if (!nm) { err = 1; goto finish; } \
        FILE *cf = fopen (nm, "w"); \
        if (!cf) { int saved = errno; char *q = bos_quotef (nm); \
                   if (sizes) fflush (sizes); /* they come before the message */ \
                   builtin_error ("%s: %s", q ? q : nm, strerror (saved)); free (q); \
                   free (nm); err = 1; goto finish; } \
        if (chunk_idx == created_cap) { \
            int more = created_cap ? 2 * created_cap : 64; \
            char **grown = realloc (created_names, (size_t) more * sizeof *grown); \
            if (!grown) { builtin_error ("out of memory"); fclose (cf); if (!keep) unlink (nm); \
                          free (nm); err = 1; goto finish; } \
            created_names = grown; created_cap = more; \
        } \
        created_names[chunk_idx] = nm; \
        long _li; \
        errno = 0; \
        for (_li = (from); _li < (to) && !ferror (cf); _li++) \
            fwrite (lines[_li - 1].buf, 1, lines[_li - 1].len, cf); \
        if (ferror (cf) || fflush (cf) == EOF) { \
            int saved = errno ? errno : EIO; \
            if (sizes) fflush (sizes); \
            builtin_error ("write error for %s: %s", bos_qaf (nm), strerror (saved)); \
            fclose (cf); chunk_idx++; err = 1; goto finish; \
        } \
        if (sizes_error) write_error = sizes_error; \
        else if (!write_error && cs_print_size (sizes, cf) < 0) \
            write_error = errno ? errno : EIO; \
        if (fclose (cf) == EOF) { \
            int saved = errno ? errno : EIO; \
            if (sizes) fflush (sizes); \
            builtin_error ("write error for %s: %s", bos_qaf (nm), strerror (saved)); \
            chunk_idx++; err = 1; goto finish; \
        } \
        chunk_idx++; \
    } while (0)

    /* When a skip pattern's repeat runs out of matches, GNU consumes the rest
       of the input as part of that skip and writes NO trailing chunk. This flag
       suppresses the leftover EMIT_CHUNK below for that case. */
    int skip_ate_remainder = 0;
    /* {*} has consumed the input: later patterns are not applied. */
    int stop_patterns = 0;
    /* Regexps resume after both the match and the split point. */
    long next_re = 1;
    /* A regexp whose split is the last line, or past it, has already passed
       every later line number. */
    int regex_at_tail = 0;

    for (int pi = 0; pi < n_pat && !err; pi++) {
        cs_pat *cp = &pats[pi];
        /* Check the first pattern even on empty input. After a split or
           skip reaches EOF, GNU stops
           processing: any remaining patterns produce nothing and raise no
           error. */
        if (pi > 0 && cur > nlines)
            break;
        /* reps = number of times to apply this pattern: 1 + repeat count,
           or "until it stops" for {*} (rep == -1). */
        unsigned long reps = cp->repeat < 0 ? 0 : (unsigned long) cp->repeat + 1;
        long applied = 0;
        long search_from = next_re;   /* 1-based line to begin a regex scan */
        long interval_base = 0;       /* previous CS_LINENO target */

        for (;;) {
            if (reps && (unsigned long) applied >= reps) break;

            long split = 0;       /* 1-based first line of next chunk */
            int matched = 0;

            if (cp->kind == CS_LINENO) {
                /* First application: absolute line. Repeats: add the
                   interval (the literal value) to the previous target. */
                split = cp->lineno;
                if (applied && cp->lineno <= LONG_MAX - interval_base)
                    split += interval_base;
                else if (applied) {
                    cs_err_out_of_range (cp->word, applied);
                    err = 1;
                    break;
                }
                interval_base = split;
                /* A line number at or before the line already reached writes
                   an empty piece and the split stays where it is. */
                if (!regex_at_tail && split < cur && split >= 1 && split <= nlines) {
                    EMIT_CHUNK (cur, cur);
                    applied++;
                    continue;
                }
                /* Out of range: the target must be a real line boundary in the
                   buffered input. GNU treats N > nlines as out of range (a
                   split before a non-existent line); the leftover chunk picks
                   up the final line otherwise. A repeat ({k} or {*}) that
                   overshoots is a hard error in GNU — it is NOT a graceful
                   stop. The error names the repetition number (= number of
                   repeats attempted, base not counted) when applied > 0. */
                if (regex_at_tail || split < cur || split > nlines) {
                    cs_err_out_of_range (cp->word, applied);
                    err = 1;
                    break;
                }
                matched = 1;
                regex_at_tail = 0;
            } else {
                /* CS_REGEX / CS_SKIP: scan forward from search_from. */
                long m = 0;
                for (long ln = search_from; ln <= nlines; ln++) {
                    if (cs_regex_matches_line (&cp->re,
                            lines[ln - 1].buf, (ssize_t) lines[ln - 1].len)) {
                        m = ln;
                        break;
                    }
                }
                if (m == 0) {
                    /* No (further) match. For a skip pattern, GNU treats the
                       unmatched tail as consumed by the skip — the remainder is
                       discarded and no trailing chunk is produced. This holds
                       for both {*} (graceful stop) and {k} (which still errors
                       but has the same file effect). */
                    if (cp->kind == CS_SKIP) {
                        cur = nlines + 1;
                        skip_ate_remainder = 1;
                    }
                    if (!reps) {
                        stop_patterns = 1; /* {*}: the rest of the file is one piece */
                        break;
                    }
                    cs_err_no_match (cp->word, applied);
                    err = 1;
                    break;
                }
                if (cp->offset < cur - m || cp->offset > nlines + 1 - m) {
                    cs_err_out_of_range (cp->word, applied);
                    err = 1;
                    break;
                }
                split = m + cp->offset;
                search_from = (m > split ? m : split) + 1;
                regex_at_tail = split >= nlines;
                matched = 1;
            }

            if (!matched) break;

            if (cp->kind == CS_SKIP) {
                /* Discard [cur, split) without creating a file. With
                   --suppress-matched the matched line itself is also dropped. */
                cur = suppress ? split + 1 : split;
            } else {
                EMIT_CHUNK (cur, split);
                /* --suppress-matched drops the split-point line (the first
                   line of what would be the next chunk) from the output. */
                cur = suppress ? split + 1 : split;
            }
            /* A line number's following regexp may still match the split line.
               After a regexp, the next pattern starts on the line after the
               split (so an offset is not searched again). */
            if (cp->kind == CS_LINENO)
                next_re = cur;
            else
                next_re = search_from > cur ? search_from : cur;
            applied++;
        }
        if (stop_patterns)
            break;
    }

    /* Trailing chunk: everything left over. GNU writes this in-progress
       chunk even when a pattern ultimately fails (no-match / out-of-range)
       — the partial file is then unlinked unless -k is given (handled
       below). It is skipped only if a create/IO error already jumped to
       `finish`, or if a skip {*} already consumed the remainder. */
    if (!skip_ate_remainder && cur <= nlines + 1)
        EMIT_CHUNK (cur, nlines + 1);

finish:
    for (int j = 0; j <= n_pat; j++)
        if (pats[j].re_compiled) regfree (&pats[j].re);
    free (pats);

    /* Sizes that could not be written leave the pieces in place. */
    if (sizes && fclose (sizes) == EOF && !write_error)
        write_error = errno ? errno : EIO;
    if (write_error)
        builtin_error ("write error: %s", strerror (write_error));

    if (err && !keep) {
        for (int j = 0; j < chunk_idx; j++)
            unlink (created_names[j]);
    }
    bos_free_list (created_names, chunk_idx);
    for (long j = 0; j < nlines; j++) free (lines[j].buf);
    free (lines);
#undef EMIT_CHUNK
    return err || write_error ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

int
csplit_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "digits", BOS_REQ_ARG, 'n' },
        { "quiet", BOS_NO_ARG, 'q' },
        { "silent", BOS_NO_ARG, 's' },
        { "keep-files", BOS_NO_ARG, 'k' },
        { "elide-empty-files", BOS_NO_ARG, 'z' },
        { "prefix", BOS_REQ_ARG, 'f' },
        { "suffix-format", BOS_REQ_ARG, 'b' },
        { "suppress-matched", BOS_NO_ARG, BOS_OPT_FIRST },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt g;

    bos_getopt_init (&g, "csplit", "f:b:kn:sqz", longopts, list);
    int held = bos_hold_stdout ();
    int rc = csplit_main (&g);
    bos_release_stdout (held);
    bos_getopt_free (&g);
    return rc;
}

char *csplit_doc[] = {
    "Context-split a file (POSIX csplit).",
    "",
    "    csplit [-k] [-s] [--help|--version] [-n DIGITS] [-f PREFIX] [-b FMT] FILE PATTERN [PATTERN...]",
    "",
    "    -k, --keep-files       keep partial output on error (default: unlink)",
    "    -s, -q, --silent       silent — don't print per-chunk byte counts",
    "    -z, --elide-empty-files  do not create empty (0-byte) output files",
    "    --suppress-matched     omit the line matching PATTERN from the output",
    "    -n, --digits DIGITS    suffix length (default 2)",
    "    -f, --prefix PREFIX    filename prefix (default xx; → xx00 xx01 ...)",
    "    -b, --suffix-format FMT  printf-style suffix (e.g. %03d.txt); overrides -n",
    "    --help                 show this help",
    "    --version              show version",
    "",
    "Patterns (in order):",
    "    /REGEX/[OFF]    split before line matching REGEX, offset by OFF lines",
    "    %REGEX%[OFF]    skip pattern: discard until REGEX, no output file",
    "                    (OFF is +N, -N or N)",
    "    N               split before line number N (absolute)",
    "    {N}             repeat previous pattern N times",
    "    {*}             repeat previous pattern as long as it matches",
    "",
    "Use `-` for FILE to read stdin.",
    (char *)NULL
};

struct builtin csplit_struct = {
    "csplit",
    csplit_builtin,
    BUILTIN_ENABLED,
    csplit_doc,
    "csplit [-k] [-s] [--help|--version] [-n DIGITS] [-f PREFIX] [-b FMT] FILE PATTERN [PATTERN...]",
    0
};
