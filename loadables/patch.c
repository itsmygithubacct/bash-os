/* SPDX-License-Identifier: MIT */
/* patch.c — apply unified, context and normal diffs, as GNU patch 2.8 does.
 *
 *   patch [-bEefNRst] [-p N] [-F N] [-i PATCHFILE] [-o OUT] [-r REJ] [-d DIR]
 *         [-z SUFFIX] [--dry-run] [ORIGFILE [PATCHFILE]]
 *
 * The patch is read whole from -i, the second operand or standard input (a
 * pipe works). Each file's hunks are located the way GNU's locate_hunk does:
 * at the expected line plus the offset earlier hunks needed, then nearer
 * lines first, after or before; with fuzz 1 and 2 the outer context lines
 * may differ. A hunk at the start or end of a file, shown by its shorter
 * context there, must stay there.
 *
 * Messages match GNU's on standard output: "patching file F", "Hunk #N
 * succeeded at L with fuzz F (offset K lines).", "Hunk #N FAILED at L." and
 * "N out of M hunks FAILED -- saving rejects to file F.rej". Failed hunks go
 * to F.rej in unified form, and a file that did not match exactly is first
 * kept as F.orig. The questions GNU asks on a terminal (a reversed patch, a
 * file that cannot be found, a creation over an existing file) are answered
 * with their defaults, as GNU answers them without a terminal; -N skips
 * reversed patches and -t applies them reversed. -p absent means the base
 * name. The kind of diff is found from its text, as GNU does: unified
 * ("@@ -1,2 +1,2 @@"), context (diff -c, "***************" hunks whose
 * omitted side is rebuilt from the other side's context lines) or normal
 * ("2c2"); rejects of a context or normal diff are written in GNU's
 * context form. Fuzz never exceeds a
 * hunk's context, so deleted lines always match exactly. A header time at
 * the Epoch (diff -N) marks a file absent: created, or removed once empty.
 * A diff indented as a whole (quoted in a mail or a note) is announced and
 * read without its indentation.
 *
 * -e (--ed) takes the patch as an ed script (diff -e) for ORIGFILE, as GNU
 * patch 2.8 does: only [N[,M]]c, [N[,M]]d, [N]a and [N]i with their text
 * and diff's [N[,M]]s/.// fix-ups are kept; each run of them is a hunk
 * that the ed builtin applies (ed - COPY, then w and q) to a copy of the
 * file, which then replaces it or becomes -o OUT. When ed fails patch
 * says "ed FAILED" and stops, keeping the hunks before. -b applies and
 * --dry-run runs nothing.
 *
 * -m (--merge[=merge|diff3]) puts a hunk that does not apply exactly into
 * the file anyway, as GNU's merge mode does: its old side is lined up with
 * the nearby file text, agreed changes are made and each disagreement is
 * left between conflict markers ("Hunk #N NOT MERGED at A-B."), with exit
 * status 1. No fuzz and no reversed-patch guess are used then.
 *
 * A fault in the patch (a hunk that is cut short or does not match its
 * header) is reported when its turn comes and ends the run: files patched
 * before it stay patched and its own file is left alone. A last line that
 * lacks its newline is dropped, with a notice, so a patch cut off inside a
 * line never changes a file by half a line.
 *
 * Exit status: 0 when everything applied, 1 when a hunk failed or was
 * skipped, 2 on a malformed patch or another error.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#define BOS_OWN_COPY    /* it sets what the shared code keeps: runtime.h */
#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <ctype.h>
#include <limits.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <time.h>

#include "loadables.h"
#include "finish-output.h"
#include "free-list.h"
#include "make-dirs.h"
#include "utility-signal.h"
#include "temp-files.h"
#include "gnu-longopt.h"
#include "date-parse.h"

typedef struct {
    char *text; size_t len; char kind; int nonl;
    char *other; size_t other_len;   /* a context diff's differing copy on the new side, or NULL */
} bp_line;

typedef struct {
    long old_start, old_count, new_start, new_count;
    long first, newfirst;      /* where the hunk applies, GNU's p_first */
    bp_line *lines;
    size_t n;
    char *function;            /* text after the closing @@ */
    long input_line;           /* line of the @@ (or command) in the patch */
} bp_hunk;

typedef struct {
    char *old_name, *new_name;     /* as written, NULL for /dev/null */
    char *old_time, *new_time;     /* from the tab on, or NULL */
    int old_null, new_null, git_new, git_delete, normal, context;
    int git_binary, git_move, git_copy, git_ambiguous, strip_cr;
    long indent;                   /* columns the whole diff is indented by */
    mode_t old_mode, new_mode;
    bp_hunk *hunks;
    size_t nh;
    size_t lead_start, lead_end;   /* the text leading up to the first hunk */
    size_t patch_end;              /* first byte after the last hunk */
    long end_line;                 /* and its line, for a record without hunks */
    char *index_name;              /* from an "Index:" line */
    char *prereq;                  /* a word the file must hold */
    int git, old_absent, new_absent;   /* a Git record; its index line says a side is missing */
    int symlink;                   /* Git mode 120000: the text is a link's target */
    char *error;                   /* what is wrong with the last hunk; patch stops there */
    int early_error;               /* reported ahead of "patching file" */
    /* A last line without its newline was met in the last hunk, where a hunk
       could follow, or while looking for this diff. */
    int cut, cut_after, cut_before;
} bp_file;

enum { BP_SHELL, BP_LITERAL, BP_SHELL_ALWAYS, BP_SHELL_ESCAPE, BP_SHELL_ESCAPE_ALWAYS,
       BP_C, BP_C_MAYBE, BP_ESCAPE, BP_LOCALE, BP_CLOCALE };

/* File names already written in this run. */
typedef struct { char **v; size_t n; } bp_names;

typedef struct {
    enum { BP_NORMAL, BP_QUIET, BP_VERBOSE } verbosity;
    int binary, strip, reverse, forward, force, batch, remove_empty, backup;
    int backup_mismatch, dry_run, maxfuzz, loose, backup_kind, posix;
    const char *prefix, *basename_prefix;
    char *ifdef_line, *ifndef_line;
    int quote_style;
    char **quoted;
    int time_mode, follow_symlinks, read_only, reject_context;
    int merge;                     /* --merge: 1 merge style, 2 diff3 style */
    int format;                    /* 0 any, or 'u', 'c', 'n', 'e' */
    const char *output, *reject, *suffix, *origfile;
    int *output_started;           /* -o OUT already holds an earlier file: 1, or
                                      2 more than the descriptor of a pipe or device */
    bp_names *patched, *rejected;  /* later diffs for one of these keep its backup, or add to it */
    int *ttyfd;                    /* where answers come from: -2 not yet opened */
    const char *text;              /* the whole patch */
    size_t text_len;               /* without PARTIAL */
    int partial;                   /* a last line without a newline was dropped */
} bp_opts;

typedef struct { char *text; size_t len; int nl; } bp_fline;

static void bp_say (const bp_opts *o, const char *fmt, ...) __attribute__ ((format (printf, 2, 3)));

static FILE *
bp_messages (const bp_opts *o)
{
    return o->output && !strcmp (o->output, "-") ? stderr : stdout;
}

/* Whether the messages so far are lost, which ends patch. */
static int
bp_unsaid (void)
{
    int error = bos_output_error ();
    if (!error) return 0;
    clearerr (stdout);
    builtin_error ("**** write error : %s", strerror (error));
    builtin_error ("write error");
    return 1;
}

static void
bp_say (const bp_opts *o, const char *fmt, ...)
{
    if (o->verbosity == BP_QUIET) return;
    va_list ap;
    va_start (ap, fmt);
    vfprintf (bp_messages (o), fmt, ap);
    va_end (ap);
}

/* GNU's ask (): the question goes out with the messages, even under -s,
   and the reply comes from the terminal, because standard input is usually
   the patch itself. Outside --posix /dev/tty is only consulted when the
   messages (standard output, or standard error with -o -) go to a terminal,
   so someone is there to see the question. Without a terminal the default
   answer is taken and the question ends with a newline; end of file at the
   terminal prints EOF. BUF receives the reply's first line. */
static void bp_ask (const bp_opts *o, char *buf, size_t size, const char *fmt, ...) __attribute__ ((format (printf, 4, 5)));

static void
bp_ask (const bp_opts *o, char *buf, size_t size, const char *fmt, ...)
{
    FILE *m = bp_messages (o);
    va_list ap;
    va_start (ap, fmt);
    vfprintf (m, fmt, ap);
    va_end (ap);
    buf[0] = 0;
    if (*o->ttyfd == -2)
        *o->ttyfd = o->posix || isatty (fileno (m)) ? open ("/dev/tty", O_RDONLY | O_CLOEXEC) : -1;
    if (*o->ttyfd < 0) {
        fputc ('\n', m);
        fflush (m);
        return;
    }
    fflush (stdout);
    fflush (m);
    ssize_t r;
    while ((r = read (*o->ttyfd, buf, size - 1)) < 0 && errno == EINTR && !bos_program_is_dead ()
           && !bos_stopped ())
        ;
    if (r > 0) {
        buf[r] = 0;
        /* Drop the rest of an overlong line so it does not answer the next question. */
        if ((size_t) r == size - 1 && buf[r - 1] != '\n') {
            char rest[256];
            ssize_t k;
            while ((k = read (*o->ttyfd, rest, sizeof rest)) == (ssize_t) sizeof rest && rest[k - 1] != '\n')
                ;
        }
    } else if (r == 0)
        fputs ("EOF\n", m);
    else {
        /* An interrupt or a read error: no more questions, take the defaults;
           the shell acts on a pending interrupt once the builtin returns. */
        if (!bos_stopped ()) {
            fflush (m);
            fprintf (stderr, "tty read: %s\n", strerror (errno));
        } else
            fputc ('\n', m);
        close (*o->ttyfd);
        *o->ttyfd = -1;
    }
    fflush (m);
}

/* GNU's loop for a file it cannot find: ask for a name until one names an
   existing file, or the user does not answer n to skipping. Returns the name
   (malloced), or NULL to skip the patch. */
static char *
bp_ask_file (const bp_opts *o)
{
    char buf[PATH_MAX + 2];
    for (;;) {
        bp_ask (o, buf, sizeof buf, "File to patch: ");
        size_t len = strcspn (buf, "\n");   /* the line as typed, as GNU takes it */
        if (len) {
            char *name = strndup (buf, len);
            struct stat st;
            if (!name) return NULL;
            if (stat (name, &st) == 0) return name;
            int e = errno;
            fflush (bp_messages (o));
            fprintf (stderr, "%s: %s\n", name, strerror (e));
            free (name);
        }
        bp_ask (o, buf, sizeof buf, "Skip this patch? [y] ");
        if (buf[0] != 'n') {
            bp_say (o, "Skipping patch.\n");
            return NULL;
        }
    }
}

/* LEAD, then "Assume -R? [n]" (Ignore -R with -R) and "Apply anyway? [n]".
   Returns 1 to reverse the patch, 0 to apply it as it is, -1 to skip it. */
static int
bp_ask_reverse (const bp_opts *o, const char *lead)
{
    char buf[64];
    bp_ask (o, buf, sizeof buf, "%s%s -R? [n] ", lead, o->reverse ? "Ignore" : "Assume");
    if (buf[0] == 'y') return 1;
    bp_ask (o, buf, sizeof buf, "Apply anyway? [n] ");
    if (buf[0] == 'y') return 0;
    bp_say (o, "Skipping patch.\n");
    return -1;
}

/* GNU's ok_to_reverse: LEAD, then the answer -N, -f or -t implies, else the
   questions above. Only -f with -s is silent. Returns as bp_ask_reverse. */
static int
bp_ok_to_reverse (const bp_opts *o, const char *lead)
{
    FILE *m = bp_messages (o);
    if (o->forward) {
        fprintf (m, "%sSkipping patch.\n", lead);
        return -1;
    }
    if (o->force) {
        bp_say (o, "%sApplying it anyway.\n", lead);
        return 0;
    }
    if (o->batch) {
        fprintf (m, "%s%s -R.\n", lead, o->reverse ? "Ignoring" : "Assuming");
        return 1;
    }
    return bp_ask_reverse (o, lead);
}

static const char *const bp_styles[] = {
    "shell", "literal", "shell-always", "shell-escape", "shell-escape-always",
    "c", "c-maybe", "escape", "locale", "clocale", NULL
};

static int
bp_quote_style (const char *word)
{
    if (word)
        for (int i = 0; bp_styles[i]; i++)
            if (!strcmp (word, bp_styles[i])) return i;
    return -1;
}

static int
bp_try_help (void)
{
    builtin_error ("Try 'patch --help' for more information.");
    return 2;
}

/* Keep the display spelling separate from the filesystem operand. Each
   message has at most two filenames, each with its own scratch buffer. */
static const char *
bp_qname (const bp_opts *o, int slot, const char *name)
{
    int style = o->quote_style;
    if (style == BP_LITERAL) return name;
    int saved = errno;
    size_t len = strlen (name);
    char *q = NULL;
    if (style == BP_SHELL || style == BP_SHELL_ALWAYS ||
        style == BP_SHELL_ESCAPE || style == BP_SHELL_ESCAPE_ALWAYS) {
        const char *metas = "!\"$&'()*;<=>?[\\^`|";
        int needs = !len || strpbrk (name, metas) || strpbrk (name, " \t\n") ||
                    name[0] == '#' || name[0] == '~' ||
                    (len == 1 && (name[0] == '{' || name[0] == '}'));
        int escaped = style == BP_SHELL_ESCAPE || style == BP_SHELL_ESCAPE_ALWAYS;
        if (escaped && !needs) {
            mbstate_t state = {0};
            for (size_t i = 0; i < len && !needs; ) {
                int printable;
                i += bos_quote_next (name + i, len - i, &state, &printable);
                needs = !printable;
            }
        }
        if (!needs && (style == BP_SHELL || style == BP_SHELL_ESCAPE)) {
            errno = saved;
            return name;
        }
        if (escaped) q = bos_quoteaf (name);
        else if (strchr (name, '\'') && !strpbrk (name, "!\"$&()*;<=>?[\\^`|"))
            q = sh_double_quote (name);
        else q = sh_single_quote (name);
    } else {
        q = malloc (4 * len + 3);
        if (q) {
            char delim = style == BP_LOCALE ? '\'' : '"';
            char *w = q + 1;
            int quoted = style != BP_ESCAPE && style != BP_C_MAYBE;
            mbstate_t state = {0};
            for (size_t i = 0; i < len;) {
                int printable;
                size_t n = bos_quote_next (name + i, len - i, &state, &printable);
                unsigned char c = name[i];
                char letter = bos_quote_letter (c);
                if (letter) { *w++ = '\\'; *w++ = letter; }
                else if (!printable) {
                    for (size_t j = 0; j < n; j++)
                        w += sprintf (w, "\\%03o", (unsigned char) name[i + j]);
                } else if (c == '\\' || (c == delim && style != BP_ESCAPE)) {
                    *w++ = '\\'; *w++ = c;
                } else { memcpy (w, name + i, n); w += n; i += n; continue; }
                if (style == BP_C_MAYBE && c != '\\') quoted = 1;
                i += n;
            }
            if (quoted) { *q = delim; *w++ = delim; *w = 0; }
            else if (style == BP_C_MAYBE) memcpy (q, name, len + 1);
            else { *w = 0; memmove (q, q + 1, (size_t) (w - q)); }
        }
    }
    free (o->quoted[slot]);
    o->quoted[slot] = q;
    errno = saved;
    return q ? q : name;
}

/* Is NAME in LIST? It is afterwards. */
static int
bp_noted (bp_names *list, const char *name)
{
    for (size_t i = 0; i < list->n; i++)
        if (!strcmp (list->v[i], name)) return 1;
    char **v = realloc (list->v, (list->n + 1) * sizeof *v);
    if (v) {
        list->v = v;
        if ((v[list->n] = strdup (name))) list->n++;
    }
    return 0;
}

static void
bp_free_names (bp_names *list)
{
    bos_free_list (list->v, list->n);
}

static void
bp_free_files (bp_file *files, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < files[i].nh; j++) {
            for (size_t k = 0; k < files[i].hunks[j].n; k++) {
                free (files[i].hunks[j].lines[k].text);
                free (files[i].hunks[j].lines[k].other);
            }
            free (files[i].hunks[j].lines);
            free (files[i].hunks[j].function);
        }
        free (files[i].hunks);
        free (files[i].old_name); free (files[i].new_name);
        free (files[i].old_time); free (files[i].new_time);
        free (files[i].index_name); free (files[i].prereq); free (files[i].error);
    }
    free (files);
}

/* Line iterator over the patch text. Each line loses up to INDENT columns
   of leading blanks; BP_ANY_INDENT, used while looking for headers, removes
   them all. COLUMNS is the width removed from the last line read. */
#define BP_ANY_INDENT (-1L)
typedef struct { const char *s; size_t len, at; long number; int strip_cr; long indent, columns; int partial; } bp_reader;

/* The number of leading bytes of LINE to skip for INDENT. As in GNU patch a
   tab reaches the next multiple of eight and is never split, and a line with
   fewer blanks (trimmed blank context) just loses those it has. */
static size_t
bp_unindent (const char *line, size_t len, long indent, long *columns)
{
    size_t i = 0;
    *columns = 0;
    while (i < len && (indent == BP_ANY_INDENT || *columns < indent)) {
        if (line[i] == ' ') ++*columns;
        else if (line[i] == '\t') *columns = (*columns + 8) & ~7L;
        else break;
        i++;
    }
    return i;
}

static int
bp_next (bp_reader *r, const char **line, size_t *len, size_t *start)
{
    if (r->at >= r->len) return 0;
    const char *p = r->s + r->at;
    const char *nl = memchr (p, '\n', r->len - r->at);
    *line = p;
    *len = nl ? (size_t) (nl - p) : r->len - r->at;
    if (start) *start = r->at;
    r->at += *len + (nl ? 1 : 0);
    if (r->strip_cr && nl && *len && p[*len - 1] == '\r') (*len)--;
    size_t cut = bp_unindent (p, *len, r->indent, &r->columns);
    *line += cut;
    *len -= cut;
    r->number++;
    return 1;
}

static int
bp_peek (const bp_reader *r, int skip, const char **line, size_t *len)
{
    bp_reader copy = *r;
    for (int i = 0; i <= skip; i++)
        if (!bp_next (&copy, line, len, NULL)) return 0;
    return 1;
}

/* Skip a "\ No newline at end of file" line if it is next. GNU patch leaves
   these lines out of the input line numbers it reports. */
static int
bp_skip_nonl (bp_reader *r)
{
    const char *line;
    size_t len;
    if (!bp_peek (r, 0, &line, &len) || !len || line[0] != '\\') return 0;
    bp_next (r, &line, &len, NULL);
    r->number--;
    return 1;
}

/* The indentation removed from the line SKIP lines ahead. */
static long
bp_peek_columns (const bp_reader *r, int skip)
{
    bp_reader copy = *r;
    const char *line;
    size_t len;
    for (int i = 0; i <= skip; i++)
        if (!bp_next (&copy, &line, &len, NULL)) return 0;
    return copy.columns;
}

/* In header-scanning mode bp_next leaves a transport CR just beyond
   the counted line. An unterminated final line has no delimiter. */
static int
bp_crlf (const bp_reader *r, const char *line, size_t len)
{
    return line + len < r->s + r->len && line[len] == '\r';
}

static char *
bp_dup (const char *s, size_t n)
{
    char *d = malloc (n + 1);
    if (!d) return NULL;
    memcpy (d, s, n);
    d[n] = '\0';
    return d;
}

/* Decode the C quoting used by diff headers, leaving malformed or unsafe
   names unavailable for target selection. The output fits in the input. */
static void
bp_unquote_header (char *name)
{
    char *r = name + 1, *w = name;
    while (*r && *r != '"') {
        unsigned char c = *r++;
        if (c == '\\') {
            c = *r++;
            if (c >= '0' && c <= '3' && r[0] >= '0' && r[0] <= '7'
                && r[1] >= '0' && r[1] <= '7') {
                c = (c - '0') * 64 + (r[0] - '0') * 8 + r[1] - '0';
                r += 2;
            } else {
                const char *letters = "abfnrtv";
                const char *at = c ? strchr (letters, c) : NULL;
                if (at) c = "\a\b\f\n\r\t\v"[at - letters];
                else if (c != '"' && c != '\\') goto invalid;
            }
        }
        if (!c) goto invalid;
        *w++ = c;
    }
    if (*r != '"' || r[1]) goto invalid;
    *w = 0;
    for (const char *part = name; *part; ) {
        size_t n = strcspn (part, "/");
        if (n == 2 && !strncmp (part, "..", 2)) goto invalid;
        part += n;
        if (*part) part++;
    }
    return;
invalid:
    *name = 0;
}

/* Find the closing quote of a bounded C-quoted path. */
static const char *
bp_closing_quote (const char *p, const char *end)
{
    for (++p; p < end && *p != '"'; p++)
        if (*p == '\\' && end - p > 1) p++;
    return p;
}

/* -pN on a name; N < 0 (no -p) keeps the base name. */
static const char *
bp_stripped (const char *name, int strip)
{
    if (!name) return NULL;
    const char *at = name;
    if (strip < 0) {
        const char *slash = strrchr (name, '/');
        at = slash ? slash + 1 : name;
    } else
        for (int i = 0; i < strip; i++) {
            const char *slash = strchr (at, '/');
            if (!slash) return NULL;
            at = slash + 1;
            while (*at == '/') at++;
        }
    return at;
}

/* A tab can delimit an unquoted name containing spaces. Without a tab,
   whitespace ends the name. A quoted name ends at its closing quote. */
static int
bp_header_name (const char *line, size_t len, char **name, char **time, int *is_null)
{
    const char *p = line + 4, *end = line + len;
    while (end > p && end[-1] == '\r') end--;
    while (p < end && isblank ((unsigned char) *p)) p++;
    const char *tail = end;
    if (p < end && *p == '"') {
        const char *quote = bp_closing_quote (p, end);
        if (quote < end) tail = quote + 1;
    } else {
        const char *tab = memchr (p, '\t', (size_t) (end - p));
        if (tab) tail = tab;
        else {
            tail = p;
            while (tail < end && !isspace ((unsigned char) *tail)) tail++;
        }
    }
    const char *name_end = tail;
    while (name_end > p && isblank ((unsigned char) name_end[-1])) name_end--;
    *name = bp_dup (p, (size_t) (name_end - p));
    *time = tail < end ? bp_dup (tail, (size_t) (end - tail)) : NULL;
    if (!*name || (tail < end && !*time)) return -1;
    if (**name == '"') bp_unquote_header (*name);
    *is_null = !strcmp (*name, "/dev/null");
    return 0;
}

static int
bp_parse_range (const char **p, long *start, long *count)
{
    char *end;
    errno = 0;
    *start = strtol (*p, &end, 10);
    if (end == *p || errno) return -1;
    *count = 1;
    if (*end == ',') {
        const char *q = end + 1;
        *count = strtol (q, &end, 10);
        if (end == q || errno) return -1;
    }
    *p = end;
    return 0;
}

static int
bp_add_line (bp_hunk *h, size_t *cap, char kind, const char *text, size_t len)
{
    if (h->n == *cap) {
        size_t nc = *cap ? *cap * 2 : 16;
        bp_line *g = realloc (h->lines, nc * sizeof *g);
        if (!g) return -1;
        h->lines = g;
        *cap = nc;
    }
    bp_line *l = &h->lines[h->n];
    l->text = bp_dup (text, len);
    if (!l->text) return -1;
    l->len = len;
    l->kind = kind;
    l->nonl = 0;
    l->other = NULL;
    h->n++;
    return 0;
}

/* Note what is wrong with the hunk being read. It is reported when the
   file's turn comes, so that the patch is applied up to there. */
static int bp_bad (bp_file *f, int early, const char *fmt, ...) __attribute__ ((format (printf, 3, 4)));
static int
bp_bad (bp_file *f, int early, const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    if (vasprintf (&f->error, fmt, ap) < 0) f->error = NULL;
    va_end (ap);
    f->early_error = early && f->nh == 1;
    return f->error ? 2 : -1;
}

/* LINE of the patch, as read, is not what hunk reading expects. */
static int
bp_malformed (bp_file *f, const bp_reader *r, const char *line, size_t len)
{
    if (f->context && len >= 8 && !memcmp (line, "********", 8))
        return bp_bad (f, 1, "unexpected end of hunk at line %ld", r->number);
    return bp_bad (f, f->context, "malformed patch at line %ld: %.*s\n", r->number, (int) len, line);
}

/* The patch ended inside unified hunk H. As GNU patch does, take up to three
   missing lines for blank context that was trimmed off. The hunk is malformed
   when context cannot complete it or it changes nothing. Returns 0, 2 after
   noting the error, or -1 when out of memory. */
static int
bp_restore_blank (bp_file *f, const bp_reader *r, bp_hunk *h, size_t *cap, long old_left, long new_left)
{
    f->cut = r->partial;
    if (new_left > 3) return bp_bad (f, 0, "unexpected end of file in patch");
    size_t i = 0;
    while (i < h->n && h->lines[i].kind == ' ') i++;
    if (old_left != new_left || i == h->n) return bp_malformed (f, r, " ", 1);
    while (new_left-- > 0)
        if (bp_add_line (h, cap, ' ', "", 0) < 0) return -1;
    return 0;
}

/* Does LINE start a normal-diff command such as 5c5 or 3,4d2? */
static int
bp_normal_cmd (const char *line, size_t len, long *l1, long *l2, char *cmd, long *r1, long *r2)
{
    char buf[128];
    if (len && line[len - 1] == '\r') len--;
    if (!len || len >= sizeof buf || !isdigit ((unsigned char) line[0])) return 0;
    memcpy (buf, line, len);
    buf[len] = '\0';
    const char *p = buf;
    long c1, c2;
    if (bp_parse_range (&p, l1, &c1) < 0) return 0;
    /* bp_parse_range reads "a,b" as start a, count b; in a normal diff the
       second number is the last line. */
    *l2 = memchr (buf, ',', (size_t) (p - buf)) ? c1 : *l1;
    if (*p != 'a' && *p != 'c' && *p != 'd') return 0;
    *cmd = *p++;
    const char *q = p;
    if (bp_parse_range (&p, r1, &c2) < 0 || *p) return 0;
    *r2 = memchr (q, ',', (size_t) (p - q)) ? c2 : *r1;
    return *l2 >= *l1 && *r2 >= *r1;
}

/* "*** A,B ****" (MARK '*') or "--- A,B ----" (MARK '-'): one side of a
   context hunk. A single number is that line, or the line before an empty
   side. The trailing marks may be missing, as in GNU's own rejects of a
   normal diff. */
static int
bp_context_range (const char *line, size_t len, char mark, long *first, long *last, int *pair)
{
    char buf[128];
    while (len && line[len - 1] == '\r') len--;
    if (len < 5 || len >= sizeof buf || line[0] != mark || line[1] != mark || line[2] != mark || line[3] != ' ')
        return -1;
    memcpy (buf, line, len);
    buf[len] = '\0';
    const char *p = buf + 4;
    char *end;
    errno = 0;
    *first = strtol (p, &end, 10);
    if (end == p || errno || *first < 0) return -1;
    *last = *first;
    *pair = 0;
    if (*end == ',') {
        p = end + 1;
        *last = strtol (p, &end, 10);
        if (end == p || errno || *last < *first) return -1;
        *pair = 1;
    }
    if (!*end) return 0;
    if (*end++ != ' ') return -1;
    int marks = 0;
    while (*end == mark) end++, marks++;
    return marks >= 4 && !*end ? 0 : -1;
}

/* A listed line of a context hunk: "  ", "- ", "+ " or "! " and the text.
   An empty line is an empty context line (diff --suppress-blank-empty). */
static int
bp_context_kind (const char *line, size_t len, const char *kinds)
{
    if (!len) return ' ';
    if (len >= 2 && line[1] == ' ' && strchr (kinds, line[0])) return line[0];
    if (len == 1 && line[0] == ' ') return ' ';
    return 0;
}

typedef struct { bp_line *l; size_t n, cap; } bp_side;

static int
bp_side_add (bp_side *s, char kind, const char *text, size_t len)
{
    if (s->n == s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 16;
        bp_line *g = realloc (s->l, nc * sizeof *g);
        if (!g) return -1;
        s->l = g;
        s->cap = nc;
    }
    s->l[s->n].text = (char *) text;   /* borrowed from the patch text */
    s->l[s->n].len = len;
    s->l[s->n].kind = kind;
    s->l[s->n].nonl = 0;
    s->n++;
    return 0;
}

/* Read one side of a context hunk: WANT listed lines, each followed by an
   optional "\ No newline at end of file". Up to three lines missing at the
   very end of the patch were blank context. */
static int
bp_context_side (bp_file *f, bp_reader *r, bp_side *s, long want, const char *kinds, int may_end)
{
    const char *line;
    size_t len;
    for (long i = 0; i < want; i++) {
        if (!bp_next (r, &line, &len, NULL)) {
            f->cut = r->partial;
            if (!may_end) return bp_bad (f, 1, "unexpected end of file in patch");
            if (want - i > 3) return bp_bad (f, 1, "unexpected end of file in patch");
            for (; i < want; i++)
                if (bp_side_add (s, ' ', "", 0) < 0) return -1;
            break;
        }
        int k = bp_context_kind (line, len, kinds);
        if (!k) {
            long first, last;
            int pair;
            if (!bp_context_range (line, len, '*', &first, &last, &pair))
                return bp_bad (f, 1, "unexpected '***' at line %ld: %.*s\n", r->number, (int) len, line);
            if (!bp_context_range (line, len, '-', &first, &last, &pair))
                return may_end ? bp_bad (f, 1, "duplicate '---' at line %ld; check line numbers at line %ld", r->number, r->number - i - 1)
                               : bp_bad (f, 1, "Premature '---' at line %ld; check line numbers at line %ld", r->number, f->hunks[f->nh - 1].input_line);
            return bp_malformed (f, r, line, len);
        }
        if (bp_side_add (s, (char) k, len > 2 ? line + 2 : line + len, len > 2 ? len - 2 : 0) < 0) return -1;
        if (i + 1 == want && bp_skip_nonl (r)) s->l[s->n - 1].nonl = 1;
    }
    return 0;
}

/* Parse the hunk after a "***************" line (already read, its text
   after the stars in FUNCTION) into H's unified-style lines. The side diff
   leaves out because it only has context is rebuilt from the other side.
   Returns 0, 2 after noting an error, or -1 when out of memory. */
static int
bp_context_hunk (bp_file *f, bp_reader *r, bp_hunk *h, size_t *lcap)
{
    const char *line;
    size_t len;
    long o1, o2, n1, n2;
    int opair, npair, rc = 0;
    bp_side old = { NULL, 0, 0 }, new = { NULL, 0, 0 };
    if (!bp_next (r, &line, &len, NULL)) { f->cut = r->partial; return bp_bad (f, 1, "unexpected end of file in patch"); }
    if (bp_context_range (line, len, '*', &o1, &o2, &opair) < 0) return bp_malformed (f, r, line, len);
    h->input_line = r->number;
    long owant = opair ? o2 - o1 + 1 : o1 > 0;
    int old_listed = 0;
    if (bp_peek (r, 0, &line, &len) && bp_context_range (line, len, '-', &n1, &n2, &npair) < 0) {
        old_listed = 1;
        if ((rc = bp_context_side (f, r, &old, owant, " -!", 0))) goto out;
    }
    if (!bp_next (r, &line, &len, NULL)) { f->cut = r->partial; rc = bp_bad (f, 1, "unexpected end of file in patch"); goto out; }
    if (bp_context_range (line, len, '-', &n1, &n2, &npair) < 0) {
        if (!bp_context_kind (line, len, " -!")) rc = bp_malformed (f, r, line, len);
        else rc = bp_bad (f, 1, "Overdue '---' at line %ld; check line numbers at line %ld", r->number + 1, h->input_line);
        goto out;
    }
    long middle = r->number;
    long nwant = npair ? n2 - n1 + 1 : n1 > 0;
    int new_listed = 0, need_new = !old_listed;
    for (size_t k = 0; k < old.n; k++) need_new |= old.l[k].kind == '!';
    if (nwant && (need_new || (bp_peek (r, 0, &line, &len) && len && bp_context_kind (line, len, " +!")))) {
        new_listed = 1;
        if ((rc = bp_context_side (f, r, &new, nwant, " +!", 1))) goto out;
    }
    /* Merge the sides: context lines pair up, a "!" run on the old side is
       followed by the "!" run at the same place on the new side. */
    size_t i = 0, j = 0;
    long octx = 0, nctx = 0, ochanged = 0, nchanged = 0;
    for (size_t k = 0; k < old.n; k++) { octx += old.l[k].kind == ' '; ochanged += old.l[k].kind == '!'; }
    for (size_t k = 0; k < new.n; k++) { nctx += new.l[k].kind == ' '; nchanged += new.l[k].kind == '!'; }
    /* Only a side that is all context may be left out. */
    if (new_listed ? !old_listed && owant != nctx : nwant != octx) {
        rc = bp_bad (f, 1, "%s mangled in hunk at line %ld",
                     new_listed ? "replacement text or line numbers" : "context", h->input_line);
        goto out;
    }
    if (old_listed && new_listed && (octx != nctx || !ochanged != !nchanged)) {
        rc = bp_bad (f, 1, "context mangled in hunk at line %ld", h->input_line);
        goto out;
    }
    for (;;) {
        const bp_line *a = i < old.n ? &old.l[i] : NULL, *b = j < new.n ? &new.l[j] : NULL;
        if (!a && !b) break;
        const bp_line *add = NULL;
        char kind;
        int nonl;
        if (a && a->kind == '-') { add = a; kind = '-'; i++; nonl = a->nonl; }
        else if (b && b->kind == '+') { add = b; kind = '+'; j++; nonl = b->nonl; }
        else if (a && a->kind == '!' && b && b->kind == '!') {
            for (; i < old.n && old.l[i].kind == '!'; i++) {
                if (bp_add_line (h, lcap, '-', old.l[i].text, old.l[i].len) < 0) { rc = -1; goto out; }
                h->lines[h->n - 1].nonl = old.l[i].nonl;
            }
            for (; j < new.n && new.l[j].kind == '!'; j++) {
                if (bp_add_line (h, lcap, '+', new.l[j].text, new.l[j].len) < 0) { rc = -1; goto out; }
                h->lines[h->n - 1].nonl = new.l[j].nonl;
            }
            continue;
        } else if (a && a->kind == ' ' && (b ? b->kind == ' ' : !new_listed)) {
            /* A context line: the last line of both files when it has no
               newline, so either side may carry the mark. */
            add = a; kind = ' '; i++; nonl = a->nonl;
            if (b) {
                j++;
                nonl |= b->nonl;
                if (bp_add_line (h, lcap, kind, a->text, a->len) < 0) { rc = -1; goto out; }
                h->lines[h->n - 1].nonl = nonl;
                if (a->len != b->len || memcmp (a->text, b->text, a->len)) {
                    bp_line *l = &h->lines[h->n - 1];
                    l->other = bp_dup (b->text, b->len);
                    l->other_len = b->len;
                    if (!l->other) { rc = -1; goto out; }
                }
                continue;
            }
        } else if (b && b->kind == ' ' && !old_listed) { add = b; kind = ' '; j++; nonl = b->nonl; }
        else {
            rc = bp_bad (f, 0, "Out-of-sync patch, lines %ld,%ld -- mangled text or line numbers, maybe?",
                         h->input_line + 1 + (long) i, middle + 1 + (long) j);
            goto out;
        }
        if (bp_add_line (h, lcap, kind, add->text, add->len) < 0) { rc = -1; goto out; }
        h->lines[h->n - 1].nonl = nonl;
    }
    h->old_count = h->new_count = 0;
    for (size_t k = 0; k < h->n; k++) {
        if (h->lines[k].kind != '+') h->old_count++;
        if (h->lines[k].kind != '-') h->new_count++;
    }
    if ((opair && h->old_count != owant) || (npair && h->new_count != nwant)
        || (!opair && h->old_count > 1) || (!npair && h->new_count > 1)) {
        rc = bp_bad (f, 1, "%s mangled in hunk at line %ld",
                     h->old_count != owant ? "context" : "replacement text or line numbers", h->input_line);
        goto out;
    }
    h->old_start = o1;
    h->new_start = n1;
out:
    free (old.l);
    free (new.l);
    return rc;
}

/* What the extended headers after "diff --git" say. Such a record can stand
   alone or precede a unified diff. */
typedef struct {
    int binary, move_from, move_to, copy_from, copy_to;
    int old_absent, new_absent, symlink;
    mode_t old_mode, new_mode;
    const char *from, *to;
    size_t from_len, to_len;
} bp_git;

/* Extended rename/copy names omit the side prefix. Cross-check them
   against the selected pair before allowing a file operation. */
static int
bp_git_name_matches (const char *path, const char *field, size_t len)
{
    char *name = bp_dup (field, len);
    if (!name) return 0;
    if (*name == '"') bp_unquote_header (name);
    size_t n = strlen (name), p = strlen (path);
    int match = n && p >= n && (p == n || path[p-n-1] == '/') && !strcmp (path+p-n, name);
    free (name);
    return match;
}

/* A Git filename can be C-quoted. An unquoted filename can include a
   space. In that case Git's standard second-side prefix delimits it. */
static int
bp_git_names (const char *s, size_t n, bp_file *f)
{
    const char *end = s + n, *sep = NULL;
    if (n && *s == '"') {
        const char *p = bp_closing_quote (s, end);
        if (end - p > 1 && p[1] == ' ') sep = p + 1;
    } else {
        for (size_t i = 1; i + 1 < n; i++) {
            if (s[i] != ' ') continue;
            if (!sep) sep = s + i;
            if (s[i+1] == '"' || (i + 2 < n && s[i+1] == 'b' && s[i+2] == '/')) { sep = s+i; break; }
        }
    }
    if (!sep) return -1;
    /* GNU patch needs two unambiguous names for a metadata-only
       transfer. Spaces in a quoted path are part of that path. */
    f->git_ambiguous = (*s != '"' && memchr (s, ' ', sep - s)) ||
        (sep[1] != '"' && memchr (sep + 1, ' ', end - sep - 1));
    f->old_name = bp_dup (s, sep - s);
    f->new_name = bp_dup (sep + 1, end - sep - 1);
    if (!f->old_name || !f->new_name) return -1;
    if (*f->old_name == '"') bp_unquote_header (f->old_name);
    if (*f->new_name == '"') bp_unquote_header (f->new_name);
    return 0;
}

/* The header lines seen since the last diff. Each names a file; which is
   the old side depends on the kind of diff that follows. */
typedef struct {
    struct { const char *s; size_t len; int cr; } dash, plus, star, index, prereq;
    const char *names;             /* after "diff --git " */
    size_t names_len, git_start;
    long git_line;
    bp_git g;
    int git_new, git_delete, seen;   /* SEEN: some extended Git header */
} bp_heads;

/* Take the extended Git header LINE into H. Returns 1 when it is one, -1
   when it is not supported. */
static int
bp_git_header (bp_heads *h, const char *s, size_t n)
{
    bp_git *g = &h->g;
    unsigned int mode;
    char word[8];
#define BP_PREFIX(str) (n >= sizeof (str)-1 && !memcmp (s, str, sizeof (str)-1))
    if (BP_PREFIX ("rename from ")) { g->move_from = 1; g->from = s+12; g->from_len = n-12; }
    else if (BP_PREFIX ("rename to ")) { g->move_to = 1; g->to = s+10; g->to_len = n-10; }
    else if (BP_PREFIX ("copy from ")) { g->copy_from = 1; g->from = s+10; g->from_len = n-10; }
    else if (BP_PREFIX ("copy to ")) { g->copy_to = 1; g->to = s+8; g->to_len = n-8; }
    else if (BP_PREFIX ("index ")) {
        /* OLD..NEW [MODE]: an all-zero name is a side that is missing. */
        const char *p = s + 6, *end = s + n, *q = p;
        while (q < end && isxdigit ((unsigned char) *q)) q++;
        if (end - q < 2 || q == p || q[0] != '.' || q[1] != '.') return 0;
        size_t zeros = 0;
        while (p + zeros < q && p[zeros] == '0') zeros++;
        g->old_absent = p + zeros == q;
        p = q += 2;
        while (q < end && isxdigit ((unsigned char) *q)) q++;
        zeros = 0;
        while (p + zeros < q && p[zeros] == '0') zeros++;
        g->new_absent = q > p && p + zeros == q;
        if (end - q == 7 && !memcmp (q, " 120000", 7)) g->symlink = 1;
    } else if (BP_PREFIX ("old mode ") || BP_PREFIX ("new mode ") ||
               BP_PREFIX ("new file mode ") || BP_PREFIX ("deleted file mode ")) {
        const char *m = memrchr (s, ' ', n) + 1;
        size_t ml = (size_t) (s + n - m);
        if (ml != 6) return -1;
        memcpy (word, m, ml);
        word[ml] = 0;
        if (sscanf (word, "%o", &mode) != 1) return -1;
        if (mode == 0120000) g->symlink = 1;
        else if (mode != 0100644 && mode != 0100755) return -1;
        mode &= 0777;
        if (*s == 'o') g->old_mode = mode;
        else if (*s == 'd') h->git_delete = 1;
        else {
            g->new_mode = mode;
            h->git_new = s[4] == 'f';
        }
    } else return 0;
#undef BP_PREFIX
    return 1;
}

/* Is a hunk of the normal kind next, after its command? */
static int
bp_normal_follows (const bp_reader *r)
{
    const char *next;
    size_t len;
    return bp_peek (r, 0, &next, &len) && len >= 2 && (*next == '<' || *next == '>') && next[1] == ' ';
}

static int
bp_is_context_range (const char *line, size_t len)
{
    return len >= 5 && !memcmp (line, "*** ", 4) && isdigit ((unsigned char) line[4]);
}

static int
bp_context_follows (const bp_reader *r)
{
    const char *next;
    size_t len;
    return bp_peek (r, 0, &next, &len) && bp_is_context_range (next, len);
}

/* The first word between P and END, after an "Index:" or "Prereq:". */
static char *
bp_header_word (const char *p, const char *end)
{
    while (p < end && isblank ((unsigned char) *p)) p++;
    const char *q = p;
    while (q < end && !isspace ((unsigned char) *q)) q++;
    return bp_dup (p, (size_t) (q - p));
}

/* Parse the patch into files and hunks. A fault inside a hunk ends the list
   there, noted in that file. Returns 0, or 2 after a message. */
static int
bp_parse (const bp_opts *o, bp_file **out, size_t *n_out)
{
    bp_reader r = { o->text, o->text_len, 0, 0, 1, BP_ANY_INDENT, 0, o->partial };
    bp_file *files = NULL;
    size_t n = 0, cap = 0, lead = 0;
    const char *line;
    size_t len, start;
    bp_heads h0 = {0};

    for (;;) {
        bp_reader before = r;
        int more = bp_next (&r, &line, &len, &start);
        long l1, l2, r1, r2;
        char cmd;
        int unified = 0, context = 0, normal = 0, record = 0;
#define BP_PREFIX(str) (len >= sizeof (str)-1 && !memcmp (line, str, sizeof (str)-1))
        if (!more || BP_PREFIX ("diff --git ")) {
            /* The end of a Git record that has no hunks. */
            record = h0.seen;
            if (!record) {
                if (!more) break;
                /* A preceding Index: still applies to this Git diff. */
                const char *index_line = h0.index.s;
                size_t index_len = h0.index.len;
                memset (&h0, 0, sizeof h0);
                h0.index.s = index_line;
                h0.index.len = index_len;
                h0.names = line + 11;
                h0.names_len = len - 11;
                h0.git_line = r.number;
                h0.git_start = r.at;
                continue;
            }
            r = before;
            start = r.at;
        } else if (h0.names && BP_PREFIX ("GIT binary patch")) {
            h0.g.binary = record = 1;
        } else if (BP_PREFIX ("--- ")) {
            h0.dash.s = line; h0.dash.len = len; h0.dash.cr = bp_crlf (&r, line, len);
            continue;
        } else if (BP_PREFIX ("+++ ")) {
            h0.plus.s = line; h0.plus.len = len; h0.plus.cr = bp_crlf (&r, line, len);
            continue;
        } else if (BP_PREFIX ("*** ")) {
            h0.star.s = line; h0.star.len = len;
            continue;
        } else if (BP_PREFIX ("Index:")) {
            h0.index.s = line; h0.index.len = len;
            continue;
        } else if (BP_PREFIX ("Prereq:")) {
            h0.prereq.s = line; h0.prereq.len = len;
            continue;
        } else if (BP_PREFIX ("@@ -")) unified = 1;
        else if (BP_PREFIX ("********"))
            /* both lines of its head are indented alike */
            context = bp_context_follows (&r) && r.columns == bp_peek_columns (&r, 0);
        else if (isdigit ((unsigned char) (len ? *line : 0)))
            normal = bp_normal_cmd (line, len, &l1, &l2, &cmd, &r1, &r2) && bp_normal_follows (&r);
        else if (h0.names) {
            int known = bp_git_header (&h0, line, len);
            if (known < 0) {
                builtin_error ("unsupported Git file metadata at line %ld", r.number);
                bp_free_files (files, n);
                return 2;
            }
            if (known) h0.seen = 1;
            continue;
        }
#undef BP_PREFIX
        if (o->format == 'u') { context = 0; normal = 0; }
        else if (o->format == 'c') { unified = 0; normal = 0; }
        else if (o->format == 'n') { unified = 0; context = 0; }
        if (!unified && !context && !normal && !record) continue;
        /* A hunk needs a file name from somewhere. */
        if (!o->origfile && !record && !h0.names && !h0.index.s
            && (normal || (!h0.dash.s && !(unified ? h0.plus.s : h0.star.s)))) continue;
        if (h0.seen || h0.g.binary) {
            if (h0.g.move_from != h0.g.move_to) h0.g.move_from = h0.g.move_to = 0;
            if (h0.g.copy_from != h0.g.copy_to) h0.g.copy_from = h0.g.copy_to = 0;
            if (!h0.g.old_mode && !h0.git_new) h0.g.new_mode = 0;
            if (!h0.g.new_mode) h0.g.old_mode = 0;
            if (h0.g.move_from && h0.g.copy_from) {
                builtin_error ("unsupported Git file metadata at line %ld", h0.git_line);
                bp_free_files (files, n);
                return 2;
            }
        }

        if (n == cap) {
            size_t nc = cap ? cap * 2 : 4;
            bp_file *g = realloc (files, nc * sizeof *g);
            if (!g) goto oom;
            files = g;
            cap = nc;
        }
        bp_file *f = &files[n++];
        memset (f, 0, sizeof *f);
        /* GNU detects transport CRs from the +++ header, the first
           context range, or the normal diff command. A CR in hunk data
           alone belongs to the file. Decide afresh for each file. */
        const char *next;
        size_t next_len;
        if (!o->binary) {
            if (unified) f->strip_cr = h0.plus.cr;
            else if (context && bp_peek (&r, 0, &next, &next_len)) f->strip_cr = bp_crlf (&r, next, next_len);
            else if (normal) f->strip_cr = bp_crlf (&r, line, len);
        }
        /* GNU takes the indentation from the first @@ line, the first
           context range or the first line of a normal diff's change. */
        if (unified) f->indent = r.columns;
        else if (context || normal) f->indent = bp_peek_columns (&r, 0);
        f->normal = normal;
        f->context = context;
        f->lead_start = lead;
        f->lead_end = start;
        if (h0.index.s && !(f->index_name = bp_header_word (h0.index.s + 6, h0.index.s + h0.index.len))) goto oom;
        if (h0.prereq.s && !(f->prereq = bp_header_word (h0.prereq.s + 7, h0.prereq.s + h0.prereq.len))) goto oom;
        if (h0.names) {
            f->git = 1;
            f->git_binary = h0.g.binary;
            f->git_move = h0.g.move_to;
            f->git_copy = h0.g.copy_to;
            f->old_mode = h0.g.old_mode;
            f->new_mode = h0.g.new_mode;
            f->git_new = h0.git_new;
            f->git_delete = h0.git_delete;
            f->old_absent = h0.g.old_absent;
            f->new_absent = h0.g.new_absent;
            f->symlink = h0.g.symlink;
            if (bp_git_names (h0.names, h0.names_len, f) < 0 && (record || f->git_move || f->git_copy)) {
                builtin_error ("cannot read Git paths at line %ld", h0.git_line);
                bp_free_files (files, n);
                return 2;
            }
        }
        /* The names in the diff itself come before those of "diff --git". */
        if (!normal) {
            const char *os = context ? h0.star.s : h0.dash.s, *ns = context ? h0.dash.s : h0.plus.s;
            size_t ol = context ? h0.star.len : h0.dash.len, nl = context ? h0.dash.len : h0.plus.len;
            /* For a unified hunk without complete headers, the second
               Git path supplies the --- slot and the first supplies +++.
               A header stripped away by -p does not replace that path. */
            int fallback = unified && f->git && !f->git_move && !f->git_copy && !f->old_mode
                && !f->git_new && !f->git_delete;
            if (fallback) {
                char *tmp = f->old_name;
                f->old_name = f->new_name;
                f->new_name = tmp;
            }
            for (int side = 0; side < 2; side++) {
                const char *header = side ? ns : os;
                if (!header) continue;
                char **slot = side ? &f->new_name : &f->old_name;
                char **stamp = side ? &f->new_time : &f->old_time;
                int *is_null = side ? &f->new_null : &f->old_null;
                char *path = NULL;
                if (bp_header_name (header, side ? nl : ol, &path, stamp, is_null) < 0) {
                    free (path);
                    goto oom;
                }
                if (fallback && !*is_null && !bp_stripped (path, o->strip)) free (path);
                else {
                    free (*slot);
                    *slot = path;
                }
            }
            if (os && ns) f->git_ambiguous = 0;
        }
        if ((f->git_move || f->git_copy) &&
            (!bp_git_name_matches (f->old_name, h0.g.from, h0.g.from_len) ||
             !bp_git_name_matches (f->new_name, h0.g.to, h0.g.to_len))) {
            builtin_error ("inconsistent Git rename or copy paths");
            bp_free_files (files, n);
            return 2;
        }
        memset (&h0, 0, sizeof h0);
        if (record) {
            f->patch_end = lead = r.at;
            f->end_line = r.number + (more && !f->git_binary);
            if (!more) f->cut_before = f->cut_after = o->partial;
            continue;
        }
        r = before;   /* reread the first hunk's line below */
        r.strip_cr = f->strip_cr;
        r.indent = f->indent;
        size_t hcap = 0;
        for (;;) {
            if (!bp_peek (&r, 0, &line, &len)) { f->cut_after = o->partial && !f->cut; break; }
            int is_unified = f->normal || f->context ? 0 : len >= 4 && !strncmp (line, "@@ -", 4);
            int is_context = f->context && len >= 8 && !memcmp (line, "********", 8) ;
            /* A command of a normal diff may be indented more than its lines. */
            size_t blanks = 0;
            while (f->normal && blanks < len && isblank ((unsigned char) line[blanks])) blanks++;
            int is_normal = f->normal && bp_normal_cmd (line + blanks, len - blanks, &l1, &l2, &cmd, &r1, &r2);
            if (!is_unified && !is_normal && !is_context) break;
            bp_next (&r, &line, &len, NULL);
            if (f->nh == hcap) {
                size_t nc = hcap ? hcap * 2 : 4;
                bp_hunk *g = realloc (f->hunks, nc * sizeof *g);
                if (!g) goto oom;
                f->hunks = g;
                hcap = nc;
            }
            bp_hunk *h = &f->hunks[f->nh++];
            memset (h, 0, sizeof *h);
            h->input_line = r.number;
            size_t lcap = 0;
            if (is_context) {
                size_t stars = 0;
                while (stars < len && line[stars] == '*') stars++;
                h->function = bp_dup (line + stars, len - stars);
                if (!h->function) goto oom;
                int crc = bp_context_hunk (f, &r, h, &lcap);
                if (crc < 0) goto oom;
                if (crc) goto stop;
            } else if (is_unified) {
                char *hdr = bp_dup (line, len);
                if (!hdr) goto oom;
                const char *p = hdr + 4;
                int bad = bp_parse_range (&p, &h->old_start, &h->old_count) < 0;
                if (!bad && !strncmp (p, " +", 2)) { p += 2; bad = bp_parse_range (&p, &h->new_start, &h->new_count) < 0; }
                else bad = 1;
                if (!bad && strncmp (p, " @@", 3)) bad = 1;
                if (!bad) h->function = strdup (p + 3);
                free (hdr);
                if (bad) {
                    if (bp_malformed (f, &r, line, len) < 0) goto oom;
                    goto stop;
                }
                if (!h->function) goto oom;
                long old_left = h->old_count, new_left = h->new_count;
                while (old_left > 0 || new_left > 0) {
                    if (!bp_next (&r, &line, &len, NULL)) {
                        int rc = bp_restore_blank (f, &r, h, &lcap, old_left, new_left);
                        if (rc < 0) goto oom;
                        if (rc) goto stop;
                        break;
                    }
                    char k = len ? line[0] : ' ';
                    /* The mark belongs to the last line of a side. */
                    if (k == '\\' && h->n) {
                        char last = h->lines[h->n - 1].kind;
                        if ((last != '+' && !old_left) || (last != '-' && !new_left)) {
                            r.number--;   /* not counted, as in bp_skip_nonl */
                            h->lines[h->n - 1].nonl = 1;
                            continue;
                        }
                    }
                    if ((k != ' ' && k != '-' && k != '+') || (k != '+' && !old_left) || (k != '-' && !new_left)) {
                        if (bp_malformed (f, &r, line, len) < 0) goto oom;
                        goto stop;
                    }
                    if (bp_add_line (h, &lcap, k, len ? line + 1 : line, len ? len - 1 : 0) < 0) goto oom;
                    if (k != '+') old_left--;
                    if (k != '-') new_left--;
                }
            } else {
                h->old_start = l1;
                h->old_count = cmd == 'a' ? 0 : l2 - l1 + 1;
                h->new_start = r1;
                h->new_count = cmd == 'd' ? 0 : r2 - r1 + 1;
                h->function = strdup ("");
                if (!h->function) goto oom;
                for (int side = 0; side < 2; side++) {
                    long want = side ? h->new_count : h->old_count;
                    if (side && cmd == 'c') {
                        int rc = 0;
                        if (!bp_next (&r, &line, &len, NULL))
                            f->cut = o->partial, rc = bp_bad (f, 0, "unexpected end of file in patch at line %ld", r.number);
                        else if (!(len == 3 || (len == 4 && line[3] == '\r')) || strncmp (line, "---", 3))
                            rc = bp_bad (f, 0, "'---' expected at line %ld of patch", r.number);
                        if (rc < 0) goto oom;
                        if (rc) goto stop;
                    }
                    for (long i = 0; i < want; i++) {
                        int rc = 0;
                        if (!bp_next (&r, &line, &len, NULL))
                            f->cut = o->partial, rc = bp_bad (f, 0, "unexpected end of file in patch at line %ld", r.number);
                        else if (len < 2 || line[0] != (side ? '>' : '<') || line[1] != ' ')
                            rc = bp_bad (f, 0, "'%c' followed by space or tab expected at line %ld of patch", side ? '>' : '<', r.number);
                        if (rc < 0) goto oom;
                        if (rc) goto stop;
                        if (bp_add_line (h, &lcap, side ? '+' : '-', line + 2, len - 2) < 0) goto oom;
                        if (bp_skip_nonl (&r)) h->lines[h->n - 1].nonl = 1;
                    }
                }
            }
            /* A trailing "\ No newline" after the counts ran out. */
            if (bp_skip_nonl (&r) && h->n) h->lines[h->n - 1].nonl = 1;
        }
        if (r.at == before.at) {
            /* What looked like a hunk was none: go on behind that line. */
            r.indent = BP_ANY_INDENT;
            bp_next (&r, &line, &len, NULL);
        }
        f->patch_end = lead = r.at;
        r.strip_cr = 1;
        r.indent = BP_ANY_INDENT;
        continue;
    stop:
        f->patch_end = r.at;
        break;
    }
    *out = files;
    *n_out = n;
    return 0;
oom:
    builtin_error ("out of memory");
    bp_free_files (files, n);
    return 2;
}

/* -R: swap the sides of every hunk. */
static void
bp_reverse_hunk (bp_hunk *h)
{
    long t = h->old_start; h->old_start = h->new_start; h->new_start = t;
    t = h->old_count; h->old_count = h->new_count; h->new_count = t;
    for (size_t i = 0; i < h->n; i++)
        if (h->lines[i].other) {
            bp_line l = h->lines[i];
            h->lines[i].text = l.other; h->lines[i].len = l.other_len;
            h->lines[i].other = l.text; h->lines[i].other_len = l.len;
        }
    /* Keep removed lines ahead of added ones within each change, as diff
       writes them, so a reversed hunk reads like a forward one. */
    size_t i = 0;
    while (i < h->n) {
        if (h->lines[i].kind == ' ') { i++; continue; }
        size_t j = i;
        while (j < h->n && h->lines[j].kind != ' ') j++;
        bp_line *tmp = malloc ((j - i) * sizeof *tmp);
        if (tmp) {
            size_t k = 0;
            for (size_t m = i; m < j; m++) if (h->lines[m].kind == '+') { tmp[k] = h->lines[m]; tmp[k++].kind = '-'; }
            for (size_t m = i; m < j; m++) if (h->lines[m].kind == '-') { tmp[k] = h->lines[m]; tmp[k++].kind = '+'; }
            memcpy (h->lines + i, tmp, (j - i) * sizeof *tmp);
            free (tmp);
        } else
            for (size_t m = i; m < j; m++) h->lines[m].kind = h->lines[m].kind == '+' ? '-' : '+';
        i = j;
    }
}

static void
bp_reverse_file (bp_file *f)
{
    /* Reversing a copy applies inverse edits to its original file. */
    char *t;
    if (f->git_copy) f->git_copy = 0;
    else { t = f->old_name; f->old_name = f->new_name; f->new_name = t; }
    t = f->old_time; f->old_time = f->new_time; f->new_time = t;
    mode_t mode = f->old_mode; f->old_mode = f->new_mode; f->new_mode = mode;
    int x = f->old_null; f->old_null = f->new_null; f->new_null = x;
    x = f->git_new; f->git_new = f->git_delete; f->git_delete = x;
    x = f->old_absent; f->old_absent = f->new_absent; f->new_absent = x;
    for (size_t i = 0; i < f->nh; i++) bp_reverse_hunk (&f->hunks[i]);
}

static void
bp_set_first (bp_hunk *h)
{
    h->first = h->old_start + (h->old_count == 0);
    h->newfirst = h->new_start + (h->new_count == 0);
}

static char *
bp_strip (const char *name, int strip)
{
    const char *at = bp_stripped (name, strip);
    return at ? strdup (at) : NULL;
}

/* Something is there, be it a directory or a dangling link: those are
   refused once chosen. */
static int
bp_exists (const char *name)
{
    struct stat st;
    return name && *name && lstat (name, &st) == 0;
}

/* Does the directory of NAME, a name from the patch, lead out of the working
   directory through a symbolic link? (The patch itself may have made it.) */
static int
bp_escapes (const char *name)
{
    char *dir = name ? strdup (name) : NULL, *root = realpath (".", NULL), *real = NULL, *slash;
    int out = 0;
    while (dir && root && (slash = strrchr (dir, '/'))) {
        *slash = 0;
        if (!*dir) break;
        real = realpath (dir, NULL);
        if (real || (errno != ENOENT && errno != ENOTDIR)) break;
    }
    if (real) {
        size_t n = strlen (root);
        out = strcmp (root, "/") && (strncmp (real, root, n) || (real[n] && real[n] != '/'));
    }
    free (dir); free (root); free (real);
    return out;
}

/* GNU's best name: fewest components, then the shorter base, then shorter. */
static int
bp_better (const char *a, const char *b)
{
    size_t ca = 0, cb = 0;
    for (const char *p = a; *p; p++) ca += *p == '/';
    for (const char *p = b; *p; p++) cb += *p == '/';
    if (ca != cb) return ca < cb;
    const char *ba = strrchr (a, '/'), *bb = strrchr (b, '/');
    size_t la = strlen (ba ? ba + 1 : a), lb = strlen (bb ? bb + 1 : b);
    if (la != lb) return la < lb;
    return strlen (a) <= strlen (b);
}

/* Directories that creating NAME would need: its leading components
   minus those that already exist as directories (GNU's prefix_components
   with and without checkdirs). */
static int
bp_newdirs (const char *name)
{
    int all = 0, have = 0, missing = 0;
    struct stat st;
    for (const char *p = name; *p; p++) {
        if (p == name || *p != '/' || p[-1] == '/') continue;
        all++;
        if (missing) continue;
        char *dir = strndup (name, (size_t) (p - name));
        if (dir && stat (dir, &st) == 0 && S_ISDIR (st.st_mode)) have++;
        else missing = 1;
        free (dir);
    }
    return all - have;
}

/* The name for a file the patch creates: an existing candidate first (the
   creation then meets the file it would create), else, as GNU patch does,
   the best of the names that need the fewest new directories.  So "diff -ruN OLD NEW" applied with -p0 next to OLD adds
   the new files to OLD rather than starting a NEW tree.  FIRST is the
   patch's own old name (the new one under -R, once the names are swapped),
   which wins a full tie.  --posix keeps the new name. */
static const char *
bp_create_name (const bp_opts *o, const char *old, const char *new)
{
    if (!old || !new || o->posix) return new ? new : old;
    const char *first = o->reverse ? new : old, *second = o->reverse ? old : new;
    int e1 = bp_exists (first), e2 = bp_exists (second);
    if (e1 != e2) return e1 ? first : second;
    if (e1) return bp_better (first, second) ? first : second;
    int d1 = bp_newdirs (first), d2 = bp_newdirs (second);
    if (d1 != d2) return d1 < d2 ? first : second;
    return bp_better (first, second) ? first : second;
}

/* Read a file, or with SYMLINK the target of a link, into lines. */
static int
bp_load (const char *name, int symlink, bp_fline **out, size_t *n_out, mode_t *mode)
{
    *out = NULL;
    *n_out = 0;
    if (symlink) {
        char target[PATH_MAX];
        ssize_t n = readlink (name, target, sizeof target);
        if (n < 0) return -1;
        bp_fline *line = calloc (2, sizeof *line);
        if (!line || !(line->text = bp_dup (target, (size_t) n))) { free (line); return -1; }
        line->len = (size_t) n;
        *out = line;
        *n_out = 1;
        return 0;
    }
    int fd = open (name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat (fd, &st) < 0) { close (fd); return -1; }
    *mode = st.st_mode & 07777;
    size_t cap = (size_t) st.st_size + 1, len = 0;
    char *buf = malloc (cap);
    if (!buf) { close (fd); return -1; }
    for (;;) {
        if (len == cap) {
            char *g = realloc (buf, cap * 2);
            if (!g) { free (buf); close (fd); return -1; }
            buf = g;
            cap *= 2;
        }
        ssize_t r = read (fd, buf + len, cap - len);
        if (r < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (r < 0) { free (buf); close (fd); return -1; }
        if (!r) break;
        len += (size_t) r;
    }
    close (fd);
    size_t count = 0;
    for (size_t i = 0; i < len; i++) count += buf[i] == '\n';
    if (len && buf[len - 1] != '\n') count++;
    bp_fline *lines = calloc (count + 1, sizeof *lines);
    if (!lines) { free (buf); return -1; }
    size_t k = 0, at = 0;
    while (at < len) {
        char *nl = memchr (buf + at, '\n', len - at);
        size_t l = nl ? (size_t) (nl - buf - at) : len - at;
        lines[k].text = bp_dup (buf + at, l);
        if (!lines[k].text) { for (size_t i = 0; i < k; i++) free (lines[i].text); free (lines); free (buf); return -1; }
        lines[k].len = l;
        lines[k].nl = nl != NULL;
        k++;
        at += l + (nl ? 1 : 0);
    }
    free (buf);
    *out = lines;
    *n_out = k;
    return 0;
}

typedef struct {
    bp_fline *in;
    size_t nin;
    long frozen;       /* input lines already copied to the output */
    long in_offset;
    int loose;
} bp_target;

static long
bp_context (const bp_hunk *h, long *prefix, long *suffix)
{
    *prefix = 0;
    for (size_t i = 0; i < h->n && h->lines[i].kind == ' '; i++) (*prefix)++;
    *suffix = 0;
    for (size_t i = h->n; i > 0 && h->lines[i - 1].kind == ' '; i--) (*suffix)++;
    if (*prefix == (long) h->n) *suffix = 0;   /* all context */
    return *prefix > *suffix ? *prefix : *suffix;
}

static int
bp_loose_equal (const bp_fline *file, const bp_line *patch)
{
    size_t a = 0, b = 0;
    size_t flen = file->len, plen = patch->len;
    while (flen && isblank ((unsigned char) file->text[flen - 1])) flen--;
    while (plen && isblank ((unsigned char) patch->text[plen - 1])) plen--;
    while (a < flen && b < plen) {
        if (isblank ((unsigned char) patch->text[b])) {
            if (!isblank ((unsigned char) file->text[a])) return 0;
            do a++; while (a < flen && isblank ((unsigned char) file->text[a]));
            do b++; while (b < plen && isblank ((unsigned char) patch->text[b]));
        } else if (file->text[a++] != patch->text[b++]) return 0;
    }
    return a == flen && b == plen;
}

/* Does line Y (1-based) of the file equal patch line L? Past the end of the
   file nothing matches. */
static int
bp_same (const bp_target *t, long y, const bp_line *l)
{
    if (y < 1 || y > (long) t->nin) return 0;
    const bp_fline *fl = &t->in[y - 1];
    if (t->loose) return bp_loose_equal (fl, l);
    return fl->nl == !l->nonl && fl->len == l->len && !memcmp (fl->text, l->text, fl->len);
}

static int
bp_match (const bp_target *t, const bp_hunk *h, long base, long front, long back)
{
    /* The ignored lines are all context, so they also index h->lines. */
    size_t begin = front > 0 ? (size_t) front : 0, end = h->n - back;
    long line = base + (long) begin;
    for (size_t i = begin; i < end; i++)
        if (h->lines[i].kind != '+' && !bp_same (t, line++, &h->lines[i])) return 0;
    return 1;
}

/* Does a failed hunk's first old line end in CRLF where line Y of the file
   does not, or the other way round? Past the end, the last line counts. */
static int
bp_endings_differ (const bp_target *t, const bp_hunk *h, long y)
{
    size_t i = 0;
    while (i < h->n && h->lines[i].kind == '+') i++;
    if (i == h->n || !t->nin || y < 1) return 0;
    const bp_line *l = &h->lines[i];
    const bp_fline *fl = &t->in[(y > (long) t->nin ? (long) t->nin : y) - 1];
    int patch_crlf = !l->nonl && l->len && l->text[l->len - 1] == '\r';
    int file_crlf = fl->nl && fl->len && fl->text[fl->len - 1] == '\r';
    return patch_crlf != file_crlf;
}

/* Use the previous displacement as our guess. Fuzz first discounts the
   longer edge of an asymmetric hunk. Until the shorter edge can also be
   discounted, a hunk at that end of the file stays anchored there. */
static long
bp_locate (bp_target *t, const bp_hunk *h, long prefix, long front, long back)
{
    long guess = h->first + t->in_offset, count = h->old_count;
    if (!count) return guess;

    long first = t->frozen + 1, last = (long) t->nin - count + back + 1;
    long where;
    if (front < 0 && h->first <= 1) {
        where = 1;
        if (t->frozen > prefix || where > last) return 0;
        if (!bp_match (t, h, where, 0, back)) return 0;
    } else if (back < 0) {
        where = (long) t->nin - count + 1;
        if (where < first || !bp_match (t, h, where, front, 0)) return 0;
    } else {
        long after = last - guess, before = guess - first;
        /* When the guess precedes already written input, the starting
           displacement is signed. Check the first edit for overlap when
           applying any match that reuses those lines as context. */
        long distance = after < 0 ? -after : before < 0 ? before : 0;
        for (;; distance++) {
            if (distance > after && distance > before) return 0;
            if (distance <= after && bp_match (t, h, guess + distance, front, back)) {
                where = guess + distance;
                break;
            }
            if (distance <= before && bp_match (t, h, guess - distance, front, back)) {
                where = guess - distance;
                break;
            }
        }
    }
    t->in_offset = where - h->first;
    return where;
}

typedef struct { bp_fline *lines; size_t n, cap; } bp_outbuf;

static int
bp_emit (bp_outbuf *o, const char *text, size_t len, int nl)
{
    if (o->n == o->cap) {
        size_t nc = o->cap ? o->cap * 2 : 64;
        bp_fline *g = realloc (o->lines, nc * sizeof *g);
        if (!g) return -1;
        o->lines = g;
        o->cap = nc;
    }
    o->lines[o->n].text = (char *) text;   /* borrowed */
    o->lines[o->n].len = len;
    o->lines[o->n].nl = nl;
    o->n++;
    return 0;
}

static int
bp_copy_to (bp_outbuf *o, bp_target *t, long upto)
{
    while (t->frozen < upto && t->frozen < (long) t->nin) {
        const bp_fline *fl = &t->in[t->frozen++];
        if (bp_emit (o, fl->text, fl->len, fl->nl) < 0) return -1;
    }
    return 0;
}

/* Copy the file up to line UPTO. Returns 1 when the file is already past
   it, which GNU reports as misordered hunks (the hunk then fails), -1 when
   out of memory. */
static int
bp_copy_for_edit (const bp_opts *o, bp_outbuf *out, bp_target *t, long upto)
{
    if (t->frozen > upto) {
        fputs ("misordered hunks! output would be garbled\n", bp_messages (o));
        return 1;
    }
    return bp_copy_to (out, t, upto);
}

/* Only consume input through an edit. The next hunk can share this
   hunk's trailing context, and fuzz can extend context beyond EOF. */
static int
bp_apply (const bp_opts *opts, bp_outbuf *out, bp_target *t, const bp_hunk *h, long where, int context)
{
    long pos = where - 1;
    for (size_t i = 0; i < h->n; i++) {
        const bp_line *l = &h->lines[i];
        if (l->kind == ' ') { pos++; continue; }
        int rc = bp_copy_for_edit (opts, out, t, pos);
        if (rc) return rc;
        if (opts->ifdef_line) {
            size_t end = i;
            long deleted = 0;
            while (end < h->n && h->lines[end].kind != ' ') {
                if (h->lines[end].kind == '-') deleted++;
                end++;
            }
            const char *directive = deleted ? opts->ifndef_line : opts->ifdef_line;
            if (bp_emit (out, directive, strlen (directive), 1) < 0) return -1;
            if (bp_copy_to (out, t, pos + deleted) < 0) return -1;
            pos += deleted;
            if (deleted && (size_t) deleted < end - i) {
                int unterminated = !out->lines[out->n - 1].nl;
                if (bp_emit (out, "#else", 5, 1) < 0) return -1;
                /* GNU's unified and normal diff handlers also terminate
                   the last old line before the first replacement line. */
                if (unterminated && !context && bp_emit (out, "", 0, 1) < 0) return -1;
            }
            for (; i < end; i++) {
                const bp_line *add = &h->lines[i];
                if (add->kind == '+' && bp_emit (out, add->text, add->len, !add->nonl) < 0)
                    return -1;
            }
            if (bp_emit (out, "#endif", 6, 1) < 0) return -1;
            i--;
            continue;
        }
        if (l->kind == '+') {
            if (bp_emit (out, l->text, l->len, !l->nonl) < 0) return -1;
        } else {
            t->frozen++;
            pos++;
        }
    }
    return 0;
}

/* --merge: a hunk that does not apply exactly is merged into the file with
   conflict markers, as GNU patch's merge mode does. The hunk's old side
   (its context and removed lines) is lined up against the file near where
   the hunk belongs; the changes on which the two agree are applied, and
   each place where they disagree becomes a conflict:
       <<<<<<<  the file's lines
       |||||||  the hunk's old lines (diff3 style only)
       =======  the hunk's new lines
       >>>>>>>
   A change the file already has is reported as already applied. */

/* Greedy shortest edit script (Myers 1986) of the old side OLD[0..P) against
   the file from line Y0 on, where the file may run past the end of the
   match. Edits are counted as insertions plus deletions, at most MAX. A
   match must use up the whole old side, reach file line YMIN and keep
   KEEP lines of agreement in the sense GNU measures it. Returns the edit
   count (MAX + 1 when none fits) and in *YEND the furthest file line a
   cheapest match reaches. */
static long
bp_edit_match (const bp_target *t, const bp_line **old, long P, long y0, long keep, long max, long *yend)
{
    long xlo = 1, xhi = P + 1, ylo = y0, yhi = (long) t->nin + 1;
    long lo_diag = xlo - yhi, hi_diag = xhi - ylo, mid = xlo - ylo;
    long need = 0, ymin = 0, best = -1, cost;
    if (keep) {
        need = mid + 2 * keep;
        ymin = ylo + keep;
        if (ymin > yhi) return max + 1;
    }
    /* reach[d] is the furthest x on diagonal d = x - y; one spare slot on
       each side holds a "nowhere" mark. */
    long width = 2 * max + 5;
    long *store = malloc (width * sizeof *store);
    if (!store) return max + 1;
    long *reach = store + max + 2 - mid;
#define BP_OLD(x) old[(x) - 1]
    long x = xlo, y = ylo;
    while (x < xhi && y < yhi && bp_same (t, y, BP_OLD (x))) x++, y++;
    if (x == xhi && y >= ymin && x + y >= need) { best = y; cost = 0; goto out; }
    reach[mid] = x;
    long dlo = mid, dhi = mid;
    for (cost = 1; cost <= max; cost++) {
        if (dlo > lo_diag) reach[--dlo - 1] = -1; else dlo++;
        if (dhi < hi_diag) reach[++dhi + 1] = -1; else dhi--;
        for (long d = dhi; d >= dlo; d -= 2) {
            long from_above = reach[d + 1], from_left = reach[d - 1] + 1;
            x = from_left > from_above ? from_left : from_above;
            for (y = x - d; x < xhi && y < yhi && bp_same (t, y, BP_OLD (x)); x++, y++) ;
            reach[d] = x;
            if (x == xhi && y >= ymin && x + y - cost >= need) {
                if (y > best) best = y;
                if (y == yhi) goto out;
            }
        }
        if (best != -1) goto out;
    }
out:
#undef BP_OLD
    free (store);
    *yend = best;
    return cost;
}

/* Where to merge a hunk that did not apply: the place nearest its expected
   line at which the old side lines up with the most file lines, allowing
   as many edits as the hunk has context lines (a changed line counts
   twice). *MATCHED gets the number of file lines it covers. */
static long
bp_locate_merge (const bp_target *t, const bp_hunk *h, const bp_line **old, long P, long *matched)
{
    long ctx = 0, prefix = 0, suffix = 0;
    for (long i = 0; i < P; i++) if (old[i]->kind == ' ') ctx++;
    bp_context (h, &prefix, &suffix);
    long guess = h->first + t->in_offset, input = (long) t->nin;
    long up = input - P + ctx + 1 - guess, down = guess - (t->frozen + 1);
    long span = up > down ? up : down;
    long where = guess, best = 0;
    *matched = 0;
    if (ctx) {
        long max = 2 * ctx, keep = P - ctx;
        /* A hunk at the start or end of the file, shown by its shorter
           context there, stays anchored to that end. */
        if (suffix > prefix && h->first <= 1) up = 0;
        int to_eof = suffix < prefix;
        if (guess <= down) down = guess - 1;
        for (long off = 0; off <= span; off++) {
            for (int side = 0; side < 2; side++) {
                long at;
                if (side == 0) { if (off > up) continue; at = guess + off; }
                else { if (!off || off > down) continue; at = guess - off; }
                long end, edits = bp_edit_match (t, old, P, at, to_eof ? input - at + 1 : keep, max, &end);
                if (edits <= max && best < end - at) {
                    best = end - at;
                    where = at;
                    if (!edits) goto found;
                    keep = end - at;
                    max = edits - 1;
                }
            }
        }
    found:
        *matched = best;
    }
    if (where < t->frozen + 1) where = t->frozen + 1;
    return where;
}

/* Line up OLD[0..P) with file lines WHERE..WHERE+M-1 the way GNU diff
   does (Myers' linear-space algorithm: trim the common ends, split at the
   middle of a shortest edit script, recurse), so that ties between equally
   short alignments fall the same way: OM[i] becomes '-' for an old line
   the file lacks, IM[j] '+' for a file line the old side lacks, ' ' for
   the rest. */
typedef struct {
    const bp_target *t;
    const bp_line **old;
    long where;
    long *fd, *bd;          /* furthest reach per diagonal, forward and back */
    char *om, *im;
} bp_lcs;

#define BP_EQ(c, x, y) bp_same ((c)->t, (c)->where + (y), (c)->old[x])

/* The middle of a shortest edit script of [XL,XH) against [YL,YH), whose
   first and last elements differ. */
static void
bp_lcs_middle (bp_lcs *c, long xl, long xh, long yl, long yh, long *xm, long *ym)
{
    long *fd = c->fd, *bd = c->bd;
    long dlo = xl - yh, dhi = xh - yl, fmid = xl - yl, bmid = xh - yh;
    long flo = fmid, fhi = fmid, blo = bmid, bhi = bmid;
    int odd = (fmid - bmid) & 1;
    fd[fmid] = xl;
    bd[bmid] = xh;
    for (;;) {
        if (flo > dlo) fd[--flo - 1] = -1; else flo++;
        if (fhi < dhi) fd[++fhi + 1] = -1; else fhi--;
        for (long d = fhi; d >= flo; d -= 2) {
            long lo = fd[d - 1], hi = fd[d + 1];
            long x = lo < hi ? hi : lo + 1, y = x - d;
            while (x < xh && y < yh && BP_EQ (c, x, y)) x++, y++;
            fd[d] = x;
            if (odd && blo <= d && d <= bhi && bd[d] <= x) { *xm = x; *ym = y; return; }
        }
        if (blo > dlo) bd[--blo - 1] = LONG_MAX; else blo++;
        if (bhi < dhi) bd[++bhi + 1] = LONG_MAX; else bhi--;
        for (long d = bhi; d >= blo; d -= 2) {
            long lo = bd[d - 1], hi = bd[d + 1];
            long x = lo < hi ? lo : hi - 1, y = x - d;
            while (xl < x && yl < y && BP_EQ (c, x - 1, y - 1)) x--, y--;
            bd[d] = x;
            if (!odd && flo <= d && d <= fhi && x <= fd[d]) { *xm = x; *ym = y; return; }
        }
    }
}

static void
bp_lcs_run (bp_lcs *c, long xl, long xh, long yl, long yh)
{
    for (;;) {
        while (xl < xh && yl < yh && BP_EQ (c, xl, yl)) xl++, yl++;
        while (xl < xh && yl < yh && BP_EQ (c, xh - 1, yh - 1)) xh--, yh--;
        if (xl == xh) { while (yl < yh) c->im[yl++] = '+'; return; }
        if (yl == yh) { while (xl < xh) c->om[xl++] = '-'; return; }
        long xm, ym;
        bp_lcs_middle (c, xl, xh, yl, yh, &xm, &ym);
        /* Do the smaller half by recursion and loop on the other. */
        if ((xh + yh) - (xm + ym) < (xm + ym) - (xl + yl)) {
            bp_lcs_run (c, xm, xh, ym, yh);
            xh = xm; yh = ym;
        } else {
            bp_lcs_run (c, xl, xm, yl, ym);
            xl = xm; yl = ym;
        }
    }
}
#undef BP_EQ

static int
bp_mark_changes (const bp_target *t, const bp_line **old, long P, long where, long M, char *om, char *im)
{
    long *store = malloc (2 * (P + M + 3) * sizeof *store);
    if (!store) return -1;
    memset (om, ' ', P);
    memset (im, ' ', M);
    bp_lcs c = { t, old, where, store + M + 1, store + (P + M + 3) + M + 1, om, im };
    bp_lcs_run (&c, 0, P, 0, M);
    free (store);
    return 0;
}

/* A conflict marker line, after ending an unfinished last line. */
static int
bp_marker (bp_outbuf *o, const char *mark)
{
    if (o->n && !o->lines[o->n - 1].nl) o->lines[o->n - 1].nl = 1;
    return bp_emit (o, mark, 7, 1);
}

/* GNU's report of a merged hunk: "Hunk #N merged at L, NOT MERGED at
   A-B." */
typedef struct { size_t hunk; const char *last; int started; FILE *stream; } bp_mergemsg;

static void
bp_merge_note (bp_mergemsg *m, const char *what, long from, long to)
{
    if (!m->started) fprintf (m->stream, "Hunk #%zu %s at ", m->hunk, what);
    else if (m->last == what) fputc (',', m->stream);
    else fprintf (m->stream, ", %s at ", what);
    if (to <= from) fprintf (m->stream, "%ld", from); else fprintf (m->stream, "%ld-%ld", from, to);
    /* GNU joins with a comma only a repeat of the first kind reported. */
    if (!m->started) m->last = what;
    m->started = 1;
}

/* Merge hunk H into OUT. WHERE is where it applies exactly, or 0. *MOFF is
   GNU's running output offset for the messages; *CONFLICT is set when the
   hunk left conflict markers. Returns 0, 1 when the hunk failed (misordered
   hunks) or -1 when out of memory. */
static int
bp_merge_hunk (const bp_opts *o, bp_outbuf *out, bp_target *t, const bp_hunk *h, size_t hunkno,
               long where, long *moff, int *conflict)
{
    long P = 0, N = 0, matched;
    int clean = where != 0, rc = -1;
    const bp_line **ol = malloc ((h->n + 1) * sizeof *ol), **nl = malloc ((h->n + 1) * sizeof *nl);
    char *ok = malloc (h->n + 2), *nk = malloc (h->n + 2), *om = malloc (h->n + 2), *im = NULL;
    if (!ol || !nl || !ok || !nk || !om) goto done;
    for (size_t i = 0; i < h->n; i++) {
        const bp_line *l = &h->lines[i];
        if (l->kind != '+') { ol[P] = l; ok[P++] = l->kind; }
        if (l->kind != '-') { nl[N] = l; nk[N++] = l->kind; }
    }
    ok[P] = '=';
    nk[N] = '^';
    if (clean) matched = P;
    else where = bp_locate_merge (t, h, ol, P, &matched);
    im = malloc (matched + 1);
    if (!im || bp_mark_changes (t, ol, P, where, matched, om, im) < 0) { rc = -1; goto done; }
    om[P] = '=';
    im[matched] = '^';

    bp_mergemsg msg = { hunkno, NULL, 0, bp_messages (o) };
    int talk = o->verbosity == BP_VERBOSE || (o->verbosity != BP_QUIET && !clean);
    long a = 0, b = 0, c = 0;   /* positions in the old side, the new side and the file run */
    if (bp_copy_to (out, t, where - 1) < 0) { rc = -1; goto done; }
    for (;;) {
        long a0 = a, b0 = b, c0 = c;
        if (ok[a] == '-' || nk[b] == '+') {
            int clash = 0;
            for (; ok[a] == '-'; a++) {
                if (om[a] == '-' || im[c] == '+') { clash = 1; break; }
                c++;
            }
            if (!clash && (om[a] == '-' || im[c] == '+')) clash = 1;
            if (!clash) {
                while (nk[b] == '+') b++;
                if (talk) bp_merge_note (&msg, "merged", where + *moff, where + (b - b0) - 1 + *moff);
                t->frozen += a - a0;
                where += a - a0;
                *moff += b - b0;
                for (long k = b0; k < b; k++)
                    if (bp_emit (out, nl[k]->text, nl[k]->len, !nl[k]->nonl) < 0) { rc = -1; goto done; }
                continue;
            }
        } else if (ok[a] == ' ') {
            int clash = 0;
            if (om[a] == '-') {
                /* Context the file no longer has: skip it. */
                for (; ok[a] == ' ' && om[a] == '-'; a++, b++)
                    if (nk[b] == '+') { clash = 1; break; }
                if (!clash && (ok[a] == '-' || nk[b] == '+')) clash = 1;
            } else if (im[c] == '+') {
                /* Lines the file has that the hunk lacks: keep them. */
                while (im[c] == '+') c++;
                where += c - c0;
                if ((rc = bp_copy_for_edit (o, out, t, where - 1)) != 0) goto done;
            } else {
                while (ok[a] == ' ' && om[a] == ' ' && nk[b] == ' ' && im[c] == ' ') a++, b++, c++;
                where += c - c0;
                if ((rc = bp_copy_for_edit (o, out, t, where - 1)) != 0) goto done;
            }
            if (!clash) continue;
        } else
            break;   /* both sides used up */

        /* A conflict: widen it until both sides and the file agree again. */
        for (;;) {
            if (ok[a] == '-') {
                while (im[c] == '+') c++;
                if (om[a] == ' ') c++;
                a++;
            } else if (om[a] == '-') {
                while (nk[b] == '+') b++;
                if (ok[a] == ' ') b++;
                a++;
            } else if (nk[b] == '+') {
                while (nk[b] == '+') b++;
            } else if (im[c] == '+') {
                while (im[c] == '+') c++;
            } else
                break;
        }
        /* New lines that the file already has at the start of the run. */
        long at = where;
        while (c0 < c && b0 < b && bp_same (t, at, nl[b0])) c0++, b0++, at++;
        int applied = c0 == c && b0 == b;
        if (applied) bp_merge_note (&msg, "already applied", where + *moff, at - 1 + *moff);
        if (o->merge == 2) {
            long common = at - where;
            c0 -= common;
            b0 -= common;
            at -= common;
        }
        if (where != at) {
            where = at;
            if ((rc = bp_copy_for_edit (o, out, t, where - 1)) != 0) goto done;
        }
        if (applied) continue;
        long tail = 0;
        if (o->merge != 2)
            for (long end = where + (c - c0); c0 < c && b0 < b && bp_same (t, end - 1, nl[b - 1]); c--, b--, end--, tail++) ;
        long lines = 3 + (c - c0) + (b - b0);
        if (o->merge == 2) lines += 1 + (a - a0);
        bp_merge_note (&msg, "NOT MERGED", where + *moff, where + lines - 1 + *moff);
        *moff += lines - (c - c0);
        if (bp_marker (out, "<<<<<<<") < 0) { rc = -1; goto done; }
        where += c - c0;
        if ((rc = bp_copy_for_edit (o, out, t, where - 1)) != 0) goto done;
        if (o->merge == 2) {
            if (bp_marker (out, "|||||||") < 0) { rc = -1; goto done; }
            for (long k = a0; k < a; k++)
                if (bp_emit (out, ol[k]->text, ol[k]->len, !ol[k]->nonl) < 0) { rc = -1; goto done; }
        }
        if (bp_marker (out, "=======") < 0) { rc = -1; goto done; }
        for (long k = b0; k < b; k++)
            if (bp_emit (out, nl[k]->text, nl[k]->len, !nl[k]->nonl) < 0) { rc = -1; goto done; }
        if (bp_marker (out, ">>>>>>>") < 0) { rc = -1; goto done; }
        if (tail) {
            where += tail;
            if ((rc = bp_copy_for_edit (o, out, t, where - 1)) != 0) goto done;
            c += tail;
            b += tail;
        }
        *conflict = 1;
    }
    if (msg.started) fputs (".\n", msg.stream);
    rc = 0;
done:
    free (ol); free (nl); free (ok); free (nk); free (om); free (im);
    return rc;
}

static void
bp_range (FILE *fp, long start, long count)
{
    if (count == 0) fprintf (fp, "%ld,0", start - 1);
    else if (count == 1) fprintf (fp, "%ld", start);
    else fprintf (fp, "%ld,%ld", start, count);
}

static void
bp_reject_line (FILE *fp, char kind, const bp_line *l)
{
    fputc (kind, fp);
    fwrite (l->text, 1, l->len, fp);
    fputc ('\n', fp);
    if (l->nonl) fputs ("\\ No newline at end of file\n", fp);
}

static void
bp_reject_hunk (FILE *fp, const bp_hunk *h, long out_offset)
{
    fputs ("@@ -", fp);
    bp_range (fp, h->first + out_offset, h->old_count);
    fputs (" +", fp);
    bp_range (fp, h->newfirst + out_offset, h->new_count);
    fprintf (fp, " @@%s\n", h->function ? h->function : "");
    /* Removed lines of a change ahead of the added ones, as GNU writes. */
    size_t i = 0;
    while (i < h->n) {
        if (h->lines[i].kind == ' ') { bp_reject_line (fp, ' ', &h->lines[i]); i++; continue; }
        size_t j = i;
        while (j < h->n && h->lines[j].kind != ' ') j++;
        for (size_t k = i; k < j; k++) if (h->lines[k].kind == '-') bp_reject_line (fp, '-', &h->lines[k]);
        for (size_t k = i; k < j; k++) if (h->lines[k].kind == '+') bp_reject_line (fp, '+', &h->lines[k]);
        i = j;
    }
}

/* A rejected hunk of a context or normal diff, as GNU's abort_hunk_context
   writes it: each side in full, a change shown with "!" on both sides (a
   normal diff keeps "-" and "+"), an empty side as line 0, and for a normal
   diff no stars after the old range and five dashes after the new one. */
static void
bp_reject_context_side (FILE *fp, const bp_hunk *h, int new_side, int normal)
{
    size_t i = 0;
    while (i < h->n) {
        if (h->lines[i].kind == ' ') {
            fputc (' ', fp);
            bp_reject_line (fp, ' ', &h->lines[i]);
            i++;
            continue;
        }
        size_t j = i;
        int dels = 0, adds = 0;
        for (; j < h->n && h->lines[j].kind != ' '; j++) {
            if (h->lines[j].kind == '-') dels = 1; else adds = 1;
        }
        char want = new_side ? '+' : '-';
        char mark = dels && adds && !normal ? '!' : want;
        for (size_t k = i; k < j; k++)
            if (h->lines[k].kind == want) {
                fputc (mark, fp);
                bp_reject_line (fp, ' ', &h->lines[k]);
            }
        i = j;
    }
}

static void
bp_reject_hunk_context (FILE *fp, const bp_hunk *h, long out_offset, int normal)
{
    long oldfirst = h->first + out_offset, newfirst = h->newfirst + out_offset;
    long oldlast = oldfirst + h->old_count - 1, newlast = newfirst + h->new_count - 1;
    const char *stars = normal ? "" : " ****", *minuses = normal ? " -----" : " ----";
    fprintf (fp, "***************%s\n", h->function ? h->function : "");
    if (oldlast < oldfirst) fprintf (fp, "*** 0%s\n", stars);
    else if (oldlast == oldfirst) fprintf (fp, "*** %ld%s\n", oldfirst, stars);
    else fprintf (fp, "*** %ld,%ld%s\n", oldfirst, oldlast, stars);
    bp_reject_context_side (fp, h, 0, normal);
    if (newlast < newfirst) fprintf (fp, "--- 0%s\n", minuses);
    else if (newlast == newfirst) fprintf (fp, "--- %ld%s\n", newfirst, minuses);
    else fprintf (fp, "--- %ld,%ld%s\n", newfirst, newlast, minuses);
    bp_reject_context_side (fp, h, 1, normal);
}

static int
bp_write_lines (FILE *fp, const bp_outbuf *o)
{
    for (size_t i = 0; i < o->n; i++) {
        fwrite (o->lines[i].text, 1, o->lines[i].len, fp);
        if (o->lines[i].nl || i + 1 < o->n) fputc ('\n', fp);
    }
    return ferror (fp) ? -1 : 0;
}

static int
bp_write_file (const char *name, const bp_outbuf *o, mode_t mode, int exclusive)
{
    if (bos_make_parents (name, 0777) < 0) return -1;
    size_t nlen = strlen (name);
    char *tmp = malloc (nlen + 16);
    if (!tmp) return -1;
    const char *slash = strrchr (name, '/');
    size_t dir = slash ? (size_t) (slash - name + 1) : 0;
    snprintf (tmp, nlen + 16, "%.*s.patchXXXXXX", (int) dir, name);
    int fd = bos_temp_open (tmp);
    if (fd < 0) { free (tmp); return -1; }
    FILE *fp = fdopen (fd, "w");
    if (!fp) { close (fd); unlink (tmp); bos_temp_done (tmp); free (tmp); return -1; }
    int bad = bp_write_lines (fp, o) < 0;
    if (fchmod (fileno (fp), mode) < 0) bad = 1;
    if (fclose (fp) == EOF) bad = 1;
    if (!bad && exclusive) {
        if (link (tmp, name) < 0) bad = 1;
        else unlink (tmp);
    } else if (!bad && rename (tmp, name) < 0) bad = 1;
    int e = errno;
    if (bad) unlink (tmp);
    bos_temp_done (tmp);
    free (tmp);
    errno = e;
    return bad ? -1 : 0;
}

/* Open NAME for the hunks that fail. They are written beside it, to *TMP, and
   bp_reject_done puts them in its place: NAME may be a link, or a second name
   of another file, which must not get them. */
static FILE *
bp_reject_open (const bp_opts *o, const char *name, char **tmp)
{
    struct stat st;
    *tmp = NULL;
    if (bp_noted (o->rejected, name)) return fopen (name, "ae");
    int there = lstat (name, &st) == 0;
    if (there && S_ISLNK (st.st_mode) && o->reject) { errno = ELOOP; return NULL; }
    if (there && !S_ISREG (st.st_mode) && !S_ISLNK (st.st_mode)) return fopen (name, "we");
    if (there && o->reject && access (name, W_OK) < 0) return NULL;
    const char *slash = strrchr (name, '/');
    if (asprintf (tmp, "%.*s.patchXXXXXX", slash ? (int) (slash - name + 1) : 0, name) < 0) { *tmp = NULL; return NULL; }
    int fd = bos_temp_open (*tmp);
    if (fd < 0) {
        int e = errno;
        free (*tmp);
        *tmp = NULL;
        /* The folder may not take a new file, but an old one may be written. */
        if ((e == EACCES || e == EROFS || e == EPERM) && there && S_ISREG (st.st_mode) && st.st_nlink == 1)
            return fopen (name, "we");
        errno = e;
        return NULL;
    }
    mode_t mask = umask (077);
    umask (mask);
    FILE *fp = fchmod (fd, there && o->reject ? st.st_mode & 0777 : 0666 & ~mask) < 0 ? NULL : fdopen (fd, "w");
    if (!fp) {
        int e = errno;
        close (fd);
        unlink (*tmp);
        bos_temp_done (*tmp);
        free (*tmp);
        *tmp = NULL;
        errno = e;
    }
    return fp;
}

static int
bp_reject_done (FILE *fp, char *tmp, const char *name, int good)
{
    int bad = ferror (fp) != 0, e = errno;
    if (fclose (fp) == EOF) { bad = 1; e = errno; }
    if (!tmp) { errno = e; return bad ? -1 : 0; }
    if (!bad && good && rename (tmp, name) < 0) { bad = 1; e = errno; }
    if (bad || !good) unlink (tmp);
    bos_temp_done (tmp);
    free (tmp);
    errno = e;
    return bad ? -1 : 0;
}

/* Make or replace the symbolic link NAME; its target is the patched text. */
static int
bp_write_link (const char *name, const bp_outbuf *o)
{
    if (o->n != 1 || !o->lines[0].len || memchr (o->lines[0].text, 0, o->lines[0].len)) { errno = EINVAL; return -1; }
    if (bos_make_parents (name, 0777) < 0) return -1;
    char *target = bp_dup (o->lines[0].text, o->lines[0].len), *tmp = NULL;
    const char *slash = strrchr (name, '/');
    int rc = -1;
    for (unsigned int i = 0; target && i < 100; i++) {
        if (asprintf (&tmp, "%.*s.patch%ld.%u", slash ? (int) (slash - name + 1) : 0, name, (long) getpid (), i) < 0) { tmp = NULL; break; }
        rc = symlink (target, tmp);
        if (!rc || errno != EEXIST) break;
        free (tmp);
        tmp = NULL;
    }
    if (!rc && rename (tmp, name) < 0) { int e = errno; unlink (tmp); errno = e; rc = -1; }
    free (target); free (tmp);
    return rc;
}

/* -o OUT: as GNU patch 2.8 does, every patched file of the patch goes to
   OUT in turn. The first one replaces OUT, later ones are appended. */
static int
bp_write_output (const bp_opts *o, const char *name, const bp_outbuf *out)
{
    if (!strcmp (o->output, "-")) return bp_write_lines (stdout, out);
    int fd;
    if (!*o->output_started) {
        struct stat st, to, from;
        int there = lstat (o->output, &st) == 0, leads = stat (o->output, &to) == 0;
        if (leads && access (o->output, W_OK) < 0) return -1;
        /* A device, a pipe and what a link leads to are written, not replaced;
           but the file that is read has to stay whole. */
        if (!there || S_ISREG (st.st_mode)
            || (leads && S_ISREG (to.st_mode) && stat (name, &from) == 0 && to.st_dev == from.st_dev && to.st_ino == from.st_ino)) {
            /* The mode of the file that is read does not count: OUT keeps its
               own, and a new one is for its owner only. */
            if (bp_write_file (o->output, out, leads && S_ISREG (to.st_mode) ? to.st_mode & 0777 : 0600, 0) < 0) return -1;
            *o->output_started = 1;
            return 0;
        }
        fd = open (o->output, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        *o->output_started = fd >= 0;
    } else if (*o->output_started >= 2)
        fd = fcntl (*o->output_started - 2, F_DUPFD_CLOEXEC, 3);
    else
        fd = open (o->output, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (fd < 0) return -1;
    FILE *fp = fdopen (fd, "a");
    if (!fp) { int e = errno; close (fd); errno = e; return -1; }
    int bad = bp_write_lines (fp, out) < 0;
    if (fclose (fp) == EOF) bad = 1;
    return bad ? -1 : 0;
}

/* COPY: the file itself stays, with all its names. */
static int
bp_backup (const bp_opts *o, const char *name, int copy)
{
    /* GNU patch: -z/-S, else a non-empty SIMPLE_BACKUP_SUFFIX, else .orig.
       An empty SIMPLE_BACKUP_SUFFIX does not become coreutils' "~". */
    const char *suffix = (o->suffix && *o->suffix) ? o->suffix : NULL;
    if (!suffix)
    {
        const char *env = getenv ("SIMPLE_BACKUP_SUFFIX");
        suffix = (env && *env) ? env : ".orig";
    }
    if (o->backup_kind == BOS_BACKUP_NONE) return 0;
    char *bak = NULL;
    int numbered = 0;
    if (o->prefix || o->basename_prefix) {
        const char *base = strrchr (name, '/');
        base = base ? base + 1 : name;
        if (asprintf (&bak, "%s%.*s%s%s%s", o->prefix ? o->prefix : "",
                      (int)(base - name), name, o->basename_prefix ? o->basename_prefix : "",
                      base, o->suffix ? o->suffix : "") < 0) return -1;
        struct stat src, target;
        if (!strcmp (bak, name) || (stat (name, &src) == 0 && stat (bak, &target) == 0 &&
                                    src.st_dev == target.st_dev && src.st_ino == target.st_ino)) {
            free (bak); errno = EINVAL; return -1;
        }
        if (bos_make_parents (bak, 0777) < 0) { free (bak); return -1; }
    } else {
        bak = bos_backup_name (name, o->backup_kind, suffix);
        if (!bak) return -1;
        numbered = o->backup_kind == BOS_BACKUP_NUMBERED ||
            (o->backup_kind == BOS_BACKUP_EXISTING && strcmp (bak + strlen (name), bos_backup_suffix (suffix)));
    }
    if (!numbered && !copy) unlink (bak);
    if (!bp_exists (name)) {
        /* GNU backs up a file that was not there as an empty one. */
        if (bos_make_parents (bak, 0777) < 0) { free (bak); return -1; }
        int fd = open (bak, O_WRONLY | O_CREAT | (numbered ? O_EXCL : O_TRUNC) | O_CLOEXEC, 0666);
        free (bak);
        return fd < 0 ? -1 : close (fd);
    }
    struct stat old;
    if (copy && !numbered && lstat (bak, &old) == 0 && S_ISREG (old.st_mode) && access (bak, W_OK) < 0) {
        int e = errno;
        free (bak);
        errno = e;
        return -1;
    }
    int rc = copy ? -1 : link (name, bak);
    if (rc < 0) {
        /* Never replace a numbered backup another writer just created. */
        if (numbered) {
            if (!copy && errno == EEXIST) { free (bak); return -1; }
            int reserved = open (bak, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
            if (reserved < 0) { free (bak); return -1; }
            close (reserved);
        }
        /* No hard links here: copy instead. */
        bp_fline *lines;
        size_t count;
        mode_t mode;
        if (bp_load (name, 0, &lines, &count, &mode) == 0) {
            bp_outbuf out = { lines, count, count };
            rc = bp_write_file (bak, &out, mode, 0);
            for (size_t i = 0; i < count; i++) free (lines[i].text);
            free (lines);
            struct stat st;
            if (!rc && copy && stat (name, &st) == 0) {
                struct timespec times[2] = {st.st_atim, st.st_mtim};
                utimensat (AT_FDCWD, bak, times, 0);
            }
        }
        if (rc < 0 && numbered) { int e = errno; unlink (bak); errno = e; }
    }
    free (bak);
    return rc;
}

static void
bp_show_lead (const bp_opts *o, const bp_file *f)
{
    fprintf (bp_messages (o), "--------------------------\n");
    const char *p = o->text + f->lead_start, *end = o->text + f->lead_end;
    while (p < end) {
        const char *nl = memchr (p, '\n', (size_t) (end - p));
        size_t l = nl ? (size_t) (nl - p) : (size_t) (end - p);
        fprintf (bp_messages (o), "|%.*s\n", (int) l, p);
        p += l + (nl ? 1 : 0);
    }
    fprintf (bp_messages (o), "--------------------------\n");
}

static const char *
bp_hunks_word (size_t n)
{
    return n == 1 ? "hunk" : "hunks";
}

/* GNU patch says this each time it runs into such a last line. */
static void
bp_cut_notice (const bp_opts *o)
{
    fprintf (bp_messages (o), "patch unexpectedly ends in middle of line\n");
}

/* Report what is wrong with the last hunk of F. Returns patch's status 2. */
static int
bp_hunk_error (const bp_file *f)
{
    fflush (stdout);
    builtin_error ("**** %s", f->error);
    return 2;
}

/* Skip every hunk of F. Returns the exit status. */
static int
bp_ignored (const bp_opts *o, const bp_file *f)
{
    if (o->verbosity == BP_VERBOSE)
        for (size_t i = 0; i < f->nh - (f->error != NULL); i++)
            bp_say (o, "Hunk #%zu ignored at %ld.\n", i + 1, f->hunks[i].first);
    if (f->error) return bp_hunk_error (f);
    if (f->nh) fprintf (bp_messages (o), "%zu out of %zu %s ignored\n", f->nh, f->nh, bp_hunks_word (f->nh));
    return 1;
}

static void
bp_cr_notice (const bp_opts *o)
{
    bp_say (o, "(Stripping trailing CRs from patch; use --binary to disable.)\n");
}

static void
bp_indent_notice (const bp_opts *o, const bp_file *f)
{
    if (f->indent)
        bp_say (o, "(Patch is indented %ld space%s.)\n", f->indent, f->indent == 1 ? "" : "s");
}

static void
bp_verbose_format (const bp_opts *o, const bp_file *f, int show_lead)
{
    if (o->verbosity != BP_VERBOSE) {
        if (f->strip_cr) bp_cr_notice (o);
        return;
    }
    const char *format = f->normal ? "normal" : f->context ? "new-style context" : "unified";
    bp_say (o, f->lead_start ? "  The next patch looks like a %s diff to me...\n"
                             : "  Looks like a %s diff to me...\n", format);
    bp_indent_notice (o, f);
    if (f->strip_cr) bp_cr_notice (o);
    if (show_lead && f->lead_start < f->lead_end) {
        bp_say (o, "The text leading up to this was:\n");
        bp_show_lead (o, f);
    }
}

/* Does a header time (from the tab on) name the Epoch? diff -N writes a
   missing side as "1970-01-01 00:00:00.000000000 +0000" (in its time zone),
   and GNU patch then treats that file as absent: created, or removed when
   the patch leaves it empty. */
static int
bp_is_epoch (const char *t)
{
    if (!t) return 0;
    while (*t == '\t' || *t == ' ') t++;
    int y, mo, d, h, mi, sec, n = 0;
    char wday[4], mon[4];
    /* diff -c in the C locale writes ctime's "Thu Jan  1 00:00:00 1970",
       in local time. */
    if (sscanf (t, "%3s %3s %d %d:%d:%d %d%n", wday, mon, &d, &h, &mi, &sec, &y, &n) == 7) {
        static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
        const char *m = strstr (months, mon);
        if (!m || (m - months) % 3 || strlen (mon) != 3) return 0;
        while (t[n] == ' ' || t[n] == '\r') n++;
        if (t[n]) return 0;
        struct tm tm;
        memset (&tm, 0, sizeof tm);
        tm.tm_year = y - 1900;
        tm.tm_mon = (int) ((m - months) / 3);
        tm.tm_mday = d;
        tm.tm_hour = h;
        tm.tm_min = mi;
        tm.tm_sec = sec;
        tm.tm_isdst = -1;
        tzset ();
        return mktime (&tm) == 0;
    }
    if (sscanf (t, "%4d-%2d-%2d %2d:%2d:%2d%n", &y, &mo, &d, &h, &mi, &sec, &n) != 6) return 0;
    t += n;
    if (*t == '.') { t++; while (*t == '0') t++; if (isdigit ((unsigned char) *t)) return 0; }
    long zone = 0;
    while (*t == ' ') t++;
    if (*t == '+' || *t == '-') {
        int sign = *t == '-' ? -1 : 1, hh, mm;
        if (sscanf (t + 1, "%2d%2d", &hh, &mm) != 2) return 0;
        zone = sign * (hh * 3600L + mm * 60L);
    }
    /* Days from the civil date (proleptic Gregorian). */
    long yy = y - (mo <= 2), era = (yy >= 0 ? yy : yy - 399) / 400;
    long yoe = yy - era * 400, doy = (153L * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    long days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    return days * 86400 + h * 3600L + mi * 60L + sec - zone == 0;
}

static int
bp_git_path_ok (char *path)
{
    if (!path || !*path || *path == '/') return 0;
    for (char *p = path; ; ) {
        char *slash = strchr (p, '/');
        if (slash) *slash = 0;
        struct stat st;
        int ok = *p && strcmp (p, "..") && (lstat (path, &st) == 0
            ? (slash ? S_ISDIR (st.st_mode) : S_ISREG (st.st_mode) || S_ISLNK (st.st_mode)) : errno == ENOENT);
        if (slash) *slash = '/';
        if (!ok || !slash) return ok;
        p = slash + 1;
    }
}

/* Remove empty parents, bottom up. Keep each parent anchored while
   descending and never follow a symlink or ascend through "..". */
static int
bp_prune_parents (int dir, char *path)
{
    char *slash = strchr (path, '/');
    if (!slash) return 0;
    *slash = 0;
    char *next = slash + 1;
    while (*next == '/') next++;
    if (!strcmp (path, ".")) return bp_prune_parents (dir, next);
    if (!*path || !strcmp (path, "..")) return -1;
    int sub = openat (dir, path, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sub < 0) return -1;
    int rc = bp_prune_parents (sub, next);
    close (sub);
    return rc == 0 ? unlinkat (dir, path, AT_REMOVEDIR) : -1;
}

static void
bp_prune_after_unlink (const char *name)
{
    int root = AT_FDCWD;
    if (*name == '/') {
        root = open ("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (root < 0) return;
        while (*name == '/') name++;
    }
    char *copy = strdup (name);
    if (copy) { bp_prune_parents (root, copy); free (copy); }
    if (root != AT_FDCWD) close (root);
}

/* A name from the patch that is absolute or has a ".." component could
   reach outside the tree: GNU patch ignores it, with a warning. */
static int
bp_dangerous (const char *name)
{
    if (!name) return 0;
    if (name[0] == '/') return 1;
    for (const char *p = name; *p; ) {
        size_t n = strcspn (p, "/");
        if (n == 2 && p[0] == '.' && p[1] == '.') return 1;
        p += n;
        while (*p == '/') p++;
    }
    return 0;
}

/* "Prereq: WORD" says which version of the file the patch is for: one that
   has WORD between blanks. Returns 0 to go on, or 2 after a message. */
static int
bp_check_prereq (const bp_opts *o, const bp_file *f, const bp_target *t)
{
    size_t n = f->prereq ? strlen (f->prereq) : 0;
    if (!n) return 0;
    for (size_t i = 0; i < t->nin; i++) {
        const char *s = t->in[i].text, *end = s + t->in[i].len, *p = s;
        while ((p = memmem (p, (size_t) (end - p), f->prereq, n))) {
            if ((p == s || isspace ((unsigned char) p[-1])) && (p + n == end || isspace ((unsigned char) p[n]))) return 0;
            p++;
        }
    }
    if (o->force) {
        bp_say (o, "Warning: this file doesn't appear to be the %s version -- patching anyway.\n", f->prereq);
        return 0;
    }
    if (o->batch) {
        fflush (stdout);
        builtin_error ("**** This file doesn't appear to be the %s version -- aborting.", f->prereq);
        return 2;
    }
    char answer[16];
    bp_ask (o, answer, sizeof answer, "This file doesn't appear to be the %s version -- patch anyway? [n] ", f->prereq);
    if (*answer == 'y' || *answer == 'Y') return 0;
    fflush (stdout);
    builtin_error ("**** aborted");
    return 2;
}

/* Patch one file. Returns 0, 1 (hunks failed or skipped) or 2. */
static int
bp_patch_file (const bp_opts *o, bp_file *f)
{
    if (f->cut_before || (f->cut && f->context && f->nh == 1)) bp_cut_notice (o);
    if (f->early_error) return bp_hunk_error (f);
    char *old = f->old_null ? NULL : bp_strip (f->old_name, o->strip);
    char *new = f->new_null ? NULL : bp_strip (f->new_name, o->strip);
    /* Count usable names after stripping. In POSIX mode Index: is also
       the last candidate when neither header names an existing file. */
    if (!old && !new) new = bp_strip (f->index_name, o->strip);
    else if (o->posix && f->index_name && !o->origfile && !f->git_move && !f->git_copy && !f->old_mode
             && (!bp_exists (old) || bp_escapes (old)) && (!bp_exists (new) || bp_escapes (new))) {
        char *index_path = bp_strip (f->index_name, o->strip);
        if (index_path && !bp_dangerous (index_path) && bp_exists (index_path) && !bp_escapes (index_path)) {
            free (new);
            new = index_path;
        } else free (index_path);
    }
    if (!o->origfile) {
        int bo = bp_dangerous (old), bn = bp_dangerous (new);
        if (bo) fprintf (bp_messages (o), "Ignoring potentially dangerous file name %s\n", bp_qname (o, 0, old));
        if (bn && !(bo && !strcmp (old, new)))
            fprintf (bp_messages (o), "Ignoring potentially dangerous file name %s\n", bp_qname (o, 0, new));
        if (bo) { free (old); old = NULL; }
        if (bn) { free (new); new = NULL; }
    }
    /* Ahead of any question about the file. With --verbose it follows the
       description of the diff instead. */
    if (o->verbosity != BP_VERBOSE) bp_indent_notice (o, f);
    const char *name = NULL;
    char *asked = NULL;            /* a name given at "File to patch:" */
    int creating = 0, rc = 0;
    int swapped = 0;               /* the patch was found to be reversed */
    int transfer = (f->git_move || f->git_copy) && !o->origfile;
    int moving = transfer && f->git_move;
    int mode_only_ambiguous = f->old_mode && !f->nh && f->git_ambiguous;
    if ((transfer || (f->old_mode && !mode_only_ambiguous)) && !o->origfile &&
        (!bp_git_path_ok (old) || !bp_git_path_ok (new))) {
        builtin_error ("refusing unsafe Git file path");
        free (old); free (new);
        return 1;
    }
    if (transfer && f->git_ambiguous) {
        fprintf (bp_messages (o), "Cannot %s file without two valid file names\n",
                 f->git_move ? "rename" : "copy");
        free (old); free (new);
        return 1;
    }
    if (transfer && (!strcmp (old, new) || (!o->output && bp_exists (new)))) {
        builtin_error ("Git destination %s already exists", bp_qname (o, 0, new));
        free (old); free (new);
        return 1;
    }
    for (size_t i = 0; i < f->nh; i++) bp_set_first (&f->hunks[i]);

    int all_empty_old = f->nh > 0;
    for (size_t i = 0; i < f->nh; i++) if (f->hunks[i].old_count) all_empty_old = 0;
    if (o->origfile) {
        name = o->origfile;
        creating = all_empty_old && (!bp_exists (name) || f->old_null || f->git_new || f->old_absent
                                     || bp_is_epoch (f->old_time));
    }
    else if (mode_only_ambiguous) name = NULL;
    else if (transfer || f->old_mode) name = old;
    else if (f->old_null || f->git_new || f->old_absent) { name = new ? new : old; creating = 1; }
    else if (f->new_null || f->git_delete || f->new_absent) name = old ? old : new;
    else if (bp_is_epoch (f->old_time) && all_empty_old) {
        name = bp_create_name (o, old, new);
        creating = 1;
    } else {
        int oe = bp_exists (old) && !bp_escapes (old), ne = bp_exists (new) && !bp_escapes (new);
        /* Names are already swapped under -R, so NEW is the --- file.
           A tie prefers that file, as bp_create_name does. Forward still
           prefers OLD. */
        if (oe && ne) {
            const char *first = o->reverse ? new : old;
            const char *second = o->reverse ? old : new;
            name = (o->posix || bp_better (first, second)) ? first : second;
        }
        else if (oe) name = old;
        else if (ne) name = new;
        else if (all_empty_old) {
            name = bp_create_name (o, old, new);
            creating = 1;
        }
    }
    if (o->posix && creating && !o->origfile && !bp_exists (name)) {
        creating = 0;
        name = NULL;
    }
    /* A deletion (/dev/null or an Epoch-dated new side, as diff -N writes)
       of a file that is not there: GNU's question and its default answer. */
    int all_empty_new = 1;
    for (size_t i = 0; i < f->nh; i++) if (f->hunks[i].new_count) all_empty_new = 0;
    int deleting = !creating && (!o->origfile || !bp_exists (name))
        && (f->new_null || f->git_delete || f->new_absent || (bp_is_epoch (f->new_time) && all_empty_new));
    if (deleting && !name) name = old ? old : new;
    /* When -p leaves no name, only the missing-file report below applies. */
    if (creating && !o->origfile && bp_escapes (name)) {
        fprintf (bp_messages (o), "Invalid file name %s -- skipping patch\n", bp_qname (o, 0, name));
        free (old); free (new);
        return f->error ? bp_hunk_error (f) : 1;
    }
    if (deleting && name && *name && (!bp_exists (name) || (!o->origfile && bp_escapes (name)))) {
        /* The question is part of GNU's ask, so -s does not hide it. */
        int ask = !o->force && !o->batch && !o->forward;
        if (ask || o->verbosity != BP_QUIET)
            fprintf (bp_messages (o), "The next patch%s would delete the file %s,\nwhich does not exist!  ",
                     o->reverse ? ", when reversed," : "", bp_qname (o, 0, name));
        int answer = o->force ? 0 : o->batch && !o->forward ? 1 : o->forward ? -1 : bp_ask_reverse (o, "");
        if (o->force) bp_say (o, "Applying it anyway.\n");
        else if (!ask && answer > 0) bp_say (o, "%s -R.\n", o->reverse ? "Ignoring" : "Assuming");
        else if (!ask) bp_say (o, "Skipping patch.\n");
        if (answer < 0) {
            rc = bp_ignored (o, f);
            free (old); free (new);
            return rc;
        }
        if (answer > 0) {
            for (size_t i = 0; i < f->nh; i++) { bp_reverse_hunk (&f->hunks[i]); bp_set_first (&f->hunks[i]); }
            swapped = 1;
        }
        creating = 1;
    }
    if (!name || !*name || (!o->origfile && !creating && (!bp_exists (name) || bp_escapes (name)))) {
        bp_verbose_format (o, f, 0);
        long at = f->nh ? f->hunks[0].input_line : f->end_line;
        fprintf (bp_messages (o), "can't find file to patch at input line %ld\n", at);
        fprintf (bp_messages (o), "Perhaps you %s -p or --strip option?\n", o->strip < 0 ? "should have used the" : "used the wrong");
        fprintf (bp_messages (o), "The text leading up to this was:\n");
        bp_show_lead (o, f);
        if (o->batch || o->force) fprintf (bp_messages (o), "No file to patch.  Skipping patch.\n");
        else asked = bp_ask_file (o);
        if (!asked) {
            rc = bp_ignored (o, f);
            free (old); free (new);
            return rc;
        }
        name = asked;
        creating = 0;
    }

    if (f->git_binary) {
        fprintf (bp_messages (o), "File %s: git binary diffs are not supported.\n",
                 bp_qname (o, 0, name));
        free (old); free (new); free (asked);
        return 1;
    }

    bp_target t = { .loose = o->loose };
    mode_t mask = umask (0);
    umask (mask);
    mode_t mode = 0666 & ~mask;
    int existed = bp_exists (name), skip = 0;
    struct stat original;
    int have_stat = lstat (name, &original) == 0;
    if (have_stat && S_ISLNK (original.st_mode) && o->follow_symlinks)
        have_stat = stat (name, &original) == 0;
    const char *what = f->symlink && !o->origfile ? "symbolic link" : "file";
    int is_link = *what == 's';
    if (have_stat && (is_link ? !S_ISLNK (original.st_mode) : !S_ISREG (original.st_mode))) {
        fprintf (bp_messages (o), "File %s is not a %s -- refusing to patch\n", bp_qname (o, 0, name),
                 is_link ? what : "regular file");
        skip = 1;
    } else if (existed && !is_link && o->read_only != 1 && access (name, W_OK) < 0) {
        fprintf (bp_messages (o), "File %s is read-only; %s\n", bp_qname (o, 0, name),
                 o->read_only == 2 ? "refusing to patch" : "trying to patch anyway");
        skip = o->read_only == 2;
    }
    if (!skip && existed && bp_load (name, is_link, &t.in, &t.nin, &mode) < 0) {
        builtin_error ("**** Can't open file %s : %s", bp_qname (o, 0, name), strerror (errno));
        free (old); free (new); free (asked);
        return 2;
    }
    if (!skip && bp_check_prereq (o, f, &t)) { rc = 2; goto out_noreject; }
    const char *dest = o->output ? o->output : transfer ? new : name;
    if (f->new_mode && !f->symlink) mode = f->new_mode;
    if (creating && existed && t.nin) {
        int ask = !o->force && !o->batch && !o->forward;
        if (ask || o->verbosity != BP_QUIET)
            fprintf (bp_messages (o), "The next patch%s would create the file %s,\nwhich already exists!  ",
                     o->reverse ? ", when reversed," : "", bp_qname (o, 0, name));
        int answer = o->force ? 0 : o->batch && !o->forward ? 1 : o->forward ? -1 : bp_ask_reverse (o, "");
        if (o->force) bp_say (o, "Applying it anyway.\n");
        else if (!ask && answer > 0) bp_say (o, "%s -R.\n", o->reverse ? "Ignoring" : "Assuming");
        else if (!ask) bp_say (o, "Skipping patch.\n");
        if (answer < 0) {
            rc = bp_ignored (o, f);
            goto out_noreject;
        }
        if (answer > 0) {
            for (size_t i = 0; i < f->nh; i++) { bp_reverse_hunk (&f->hunks[i]); bp_set_first (&f->hunks[i]); }
            swapped = 1;       /* the reversed creation removes the file */
            creating = 0;
        }
    }
    int reversed_now = swapped ? 1 : 0;   /* asked once only */
    /* A new side at line 0 leaves the file empty. When it already is, the
       patch was probably applied before. A normal diff does not say. */
    if (!skip && !creating && existed && !is_link && !t.nin && !f->normal && f->nh && !f->hunks[0].new_start) {
        char *lead;
        if (asprintf (&lead, "The next patch%s would empty out the file %s,\nwhich is already empty!  ",
                      o->reverse ? ", when reversed," : "", bp_qname (o, 0, name)) < 0) {
            builtin_error ("out of memory");
            rc = 2;
            goto out_noreject;
        }
        int answer = bp_ok_to_reverse (o, lead);
        free (lead);
        if (answer < 0) {
            rc = bp_ignored (o, f);
            goto out_noreject;
        }
        if (answer > 0) {
            for (size_t i = 0; i < f->nh; i++) { bp_reverse_hunk (&f->hunks[i]); bp_set_first (&f->hunks[i]); }
            swapped = 1;
        }
        reversed_now = answer > 0 ? 1 : -1;   /* do not ask again below */
    }
    if (!skip) {
        bp_verbose_format (o, f, 1);
        if (o->output && strcmp (o->output, name))
            bp_say (o, "%s %s %s (read from %s)\n", o->dry_run ? "checking" : "patching", what, bp_qname (o, 0, dest), bp_qname (o, 1, name));
        else if (moving)   /* GNU quotes only the new name here */
            bp_say (o, "%s file %s (renamed from %s)\n", o->dry_run ? "checking" : "patching",
                    bp_qname (o, 0, dest), name);
        else if (transfer)
            bp_say (o, "%s file %s (copied from %s)\n", o->dry_run ? "checking" : "patching",
                    bp_qname (o, 0, dest), bp_qname (o, 1, name));
        else
            bp_say (o, "%s %s %s\n", o->dry_run ? "checking" : "patching", what, bp_qname (o, 0, dest));
    }
    int reject_context = o->reject_context ? o->reject_context == 1 : (f->context || f->normal);

    bp_outbuf out = { NULL, 0, 0 };
    size_t failed = 0;
    int mismatch = 0;
    long out_offset = 0;     /* normal mode: net lines added by applied hunks */
    int conflicts = 0;
    char *rejname = NULL, *rejtmp = NULL;
    int kept = 1;               /* what was in FILE is still there, or in its backup */
    FILE *rej = NULL;
    int rej_errno = 0;
    for (size_t hi = 0; hi < f->nh; hi++) {
        bp_hunk *h = &f->hunks[hi];
        if (f->cut && hi + 1 == f->nh) bp_cut_notice (o);
        if (f->error && hi + 1 == f->nh) { rc = bp_hunk_error (f); goto out; }
        long where = 0, fuzz = 0;
        /* GNU caps the fuzz at the hunk's context (pch_context): fuzz only
           drops context lines, never the lines a hunk deletes or changes. */
        long prefix, suffix, context = bp_context (h, &prefix, &suffix);
        long mymaxfuzz = context;
        if (mymaxfuzz > o->maxfuzz) mymaxfuzz = o->maxfuzz;
        if (o->merge) mymaxfuzz = 0;
        if (!skip) {
            do {
                long keep = context - fuzz;
                long front = prefix - keep, back = suffix - keep;
                where = bp_locate (&t, h, prefix, front, back);
                /* GNU patch: -f assumes the patch is not reversed, so it
                   does no reversed-patch detection at all (no message). */
                if (hi == 0 && !where && !o->merge && !o->force && !reversed_now) {
                    bp_reverse_hunk (h);
                    bp_set_first (h);
                    long saved = t.in_offset;
                    long rwhere = bp_locate (&t, h, prefix, front, back);
                    if (rwhere) {
                        const char *seen = o->reverse ? "Unreversed patch detected!" : "Reversed (or previously applied) patch detected!";
                        char lead[64];
                        snprintf (lead, sizeof lead, "%s  ", seen);
                        int answer = bp_ok_to_reverse (o, lead);
                        if (answer > 0) {
                            reversed_now = swapped = 1;
                            mismatch = 1;   /* the forward try failed */
                            where = rwhere;
                            for (size_t k = 1; k < f->nh; k++) { bp_reverse_hunk (&f->hunks[k]); bp_set_first (&f->hunks[k]); }
                            break;
                        }
                        t.in_offset = saved;
                        bp_reverse_hunk (h);
                        bp_set_first (h);
                        if (!answer) {
                            /* "Apply anyway": the hunk is tried as given. */
                            reversed_now = -1;
                            continue;
                        }
                        skip = 1;
                        break;
                    }
                    t.in_offset = saved;
                    bp_reverse_hunk (h);
                    bp_set_first (h);
                }
            } while (!where && ++fuzz <= mymaxfuzz);
            if (where == 1 && creating && existed && t.nin && !h->old_count) where = 0;
        }
        if (o->merge && !skip) {
            if (!where || t.in_offset) mismatch = 1;
            int m = bp_merge_hunk (o, &out, &t, h, hi + 1, where, &out_offset, &conflicts);
            if (m < 0) { builtin_error ("out of memory"); rc = 2; goto out; }
            if (!m) continue;
            where = 0;   /* misordered: the hunk fails */
        } else if (where && !skip) {
            int applied = bp_apply (o, &out, &t, h, where, f->context);
            if (applied < 0) { builtin_error ("out of memory"); rc = 2; goto out; }
            if (applied) where = 0;
        }
        if (!where || skip) {
            failed++;
            mismatch = 1;
            if (!skip || o->verbosity == BP_VERBOSE)
                bp_say (o, "Hunk #%zu %s at %ld%s.\n", hi + 1, skip ? "ignored" : "FAILED", h->first + out_offset,
                        !skip && bp_endings_differ (&t, h, h->first + out_offset) ? " (different line endings)" : "");
            if (!o->dry_run && !rej && !rej_errno && !f->error && !(o->reject && !strcmp (o->reject, "-"))) {
                if (o->reject) rejname = strdup (o->reject);
                else {
                    size_t n = strlen (dest) + 5;
                    rejname = malloc (n);
                    if (rejname) snprintf (rejname, n, "%s.rej", dest);
                    /* A rename may be what creates this directory. */
                    if (rejname && moving && !o->output && bos_make_parents (rejname, 0777) < 0) {
                        builtin_error ("**** Can't create file %s : %s", bp_qname (o, 0, rejname), strerror (errno));
                        rc = 2;
                        goto out;
                    }
                }
                rej = rejname ? bp_reject_open (o, rejname, &rejtmp) : NULL;
                if (!rej) rej_errno = errno;
                if (rej) {
                    char *ro = f->old_null ? NULL : bp_strip (f->old_name, o->strip), *rn = f->new_null ? NULL : bp_strip (f->new_name, o->strip);
                    const char *to = f->old_time ? f->old_time : "", *tn = f->new_time ? f->new_time : "";
                    if (swapped) {
                        char *name = ro; ro = rn; rn = name;
                        const char *time = to; to = tn; tn = time;
                    }
                    int ctx = reject_context;
                    fprintf (rej, "%s %s%s\n", ctx ? "***" : "---", ro ? ro : "/dev/null", to);
                    fprintf (rej, "%s %s%s\n", ctx ? "---" : "+++", rn ? rn : "/dev/null", tn);
                    free (ro); free (rn);
                }
            }
            if (rej && reject_context) bp_reject_hunk_context (rej, h, out_offset, f->normal);
            else if (rej) bp_reject_hunk (rej, h, out_offset);
            continue;
        }
        if (fuzz || t.in_offset) mismatch = 1;
        if (o->verbosity == BP_VERBOSE || fuzz || t.in_offset) {
            bp_say (o, "Hunk #%zu succeeded at %ld", hi + 1, where + out_offset);
            if (fuzz) bp_say (o, " with fuzz %ld", fuzz);
            if (t.in_offset) bp_say (o, " (offset %ld line%s)", t.in_offset, t.in_offset == 1 ? "" : "s");
            bp_say (o, ".\n");
        }
        out_offset += h->new_count - h->old_count;
    }
    if (f->cut_after) bp_cut_notice (o);
    /* An explicit missing target is an empty input. Keep its rejects
       without writing a spurious empty target or a backup. */
    int missing_failed = o->origfile && !existed && failed == f->nh && failed && !o->output;
    if (missing_failed && mismatch && o->backup_mismatch && !o->dry_run)
        bp_say (o, "Cannot stat file %s, skipping backup\n", bp_qname (o, 0, name));
    int gone = !o->posix && !transfer
        && (swapped ? f->old_null || f->git_new || f->old_absent || bp_is_epoch (f->old_time)
                    : f->new_null || f->git_delete || f->new_absent || bp_is_epoch (f->new_time));
    if (o->output) {
        /* OUT does not take the mode of a file that goes away, or a link. */
        if (gone || is_link) mode = 0600;
        gone = 0;
    }
    if (!skip && bp_copy_to (&out, &t, (long) t.nin) < 0) { builtin_error ("out of memory"); rc = 2; goto out; }
    if (gone && !skip && !missing_failed && out.n) {
        bp_say (o, "Not deleting file %s as content differs from patch\n", bp_qname (o, 0, name));
        rc = 1;
    }
    /* Nothing is changed when what did not fit cannot be kept. */
    if (rej && (fflush (rej) == EOF || ferror (rej))) {
        fflush (stdout);
        builtin_error ("**** write error : %s", strerror (errno));
        bp_reject_done (rej, rejtmp, rejname, 0);
        rej = NULL;
        rc = 2;
        goto out;
    }
    if (failed) {
        rc = 1;
        fprintf (bp_messages (o), "%zu out of %zu %s %s", failed, f->nh, bp_hunks_word (f->nh), skip ? "ignored" : "FAILED");
        if (rej || rej_errno) fprintf (bp_messages (o), " -- saving rejects to file %s", bp_qname (o, 0, rejname));
        fprintf (bp_messages (o), "\n");
    }
    if (conflicts || skip) rc = 1;
    /* As in GNU patch a rename happens even when hunks fail: the new name
       gets the hunks that did apply. */
    /* A bare Git record changes nothing unless it makes, removes or
       changes the mode of a file. */
    int idle = !f->nh && !gone && !transfer && !f->git_new && (!f->new_mode || !existed) && !o->output;
    if (!skip && !idle && !missing_failed && !o->dry_run && !(transfer && !moving && rc)) {
        int remove = !out.n && (gone || (o->remove_empty && !transfer && !o->output));
        /* The backup is of the file as it was before this run. */
        int again = !o->output && bp_noted (o->patched, name);
        /* No hunk fits: the file is left alone, also when it is a link or has other names. */
        int untouched = f->nh && failed == f->nh && existed && !transfer && !gone && !is_link && !f->new_mode && !remove && !o->output;
        if (bp_unsaid ()) { kept = 0; rc = 2; goto out; }
        if (moving && !o->output) bp_noted (o->patched, dest);
        if ((o->backup || (mismatch && o->backup_mismatch)) && !o->output && !again) {
            if (bp_backup (o, name, untouched) < 0) { kept = 0; builtin_error ("**** Can't back up %s : %s", bp_qname (o, 0, name), strerror (errno)); rc = 2; goto out; }
            /* The new name was not there, so its backup is empty. It comes
               second: it may take the place of the old name (f.orig to f). */
            if (moving && bp_backup (o, dest, 0) < 0) { kept = 0; builtin_error ("**** Can't back up %s : %s", bp_qname (o, 0, dest), strerror (errno)); rc = 2; goto out; }
        }
        if (untouched) {
            /* Only its backup was asked for. */
        } else if (remove) {
            if (existed) {
                if (unlink (name) < 0) { builtin_error ("**** Can't remove %s : %s", bp_qname (o, 0, name), strerror (errno)); rc = 2; }
                else bp_prune_after_unlink (name);
            }
        } else if ((o->output ? bp_write_output (o, name, &out)
                  : is_link ? bp_write_link (dest, &out) : bp_write_file (dest, &out, mode, transfer)) < 0) {
            builtin_error ("**** Can't create file %s : %s", bp_qname (o, 0, dest), strerror (errno));
            rc = 2;
        } else if (moving && !o->output && unlink (name) < 0) {
            builtin_error ("cannot remove %s: %s", bp_qname (o, 0, name), strerror (errno));
            rc = 2;
        } else if (!remove && o->time_mode && f->new_time && !is_link && !rc && !o->output) {
            struct timespec now, before, times[2] = {{.tv_nsec = UTIME_OMIT}, {0}};
            clock_gettime (CLOCK_REALTIME, &now);
            int utc = o->time_mode == 2;
            const char *new_time = bd_skip_space (f->new_time);
            int old_given = f->old_time && bd_parse_d (bd_skip_space (f->old_time), &now,
                &before.tv_sec, &before.tv_nsec, utc) == 0;
            if (bd_parse_d (new_time, &now, &times[1].tv_sec, &times[1].tv_nsec, utc) == 0) {
                if (!o->force && have_stat && old_given && (before.tv_sec != original.st_mtim.tv_sec ||
                                                            before.tv_nsec != original.st_mtim.tv_nsec))
                    bp_say (o, "Not setting time of file %s (time mismatch)\n", bp_qname (o, 0, dest));
                else if (!o->force && mismatch)
                    bp_say (o, "Not setting time of file %s (contents mismatch)\n", bp_qname (o, 0, dest));
                else if (utimensat (AT_FDCWD, dest, times, 0) < 0) {
                    builtin_error ("cannot set time of %s: %s", bp_qname (o, 0, dest), strerror (errno));
                    rc = 2;
                }
            }
        }
    }
    if (rej_errno) {
        fflush (stdout);
        builtin_error ("**** Can't create file %s : %s", bp_qname (o, 0, rejname ? rejname : "-"), strerror (rej_errno));
        rc = 2;
    }
out:
    if (rej && bp_reject_done (rej, rejtmp, rejname, kept) < 0) {
        builtin_error ("**** Can't create file %s : %s", bp_qname (o, 0, rejname), strerror (errno));
        rc = 2;
    }
    free (rejname);
    free (out.lines);
out_noreject:
    for (size_t i = 0; i < t.nin; i++) free (t.in[i].text);
    free (t.in);
    free (old); free (new); free (asked);
    return rc;
}

static int
bp_slurp_fd (int fd, char **out, size_t *len)
{
    size_t cap = 65536, n = 0;
    char *buf = malloc (cap);
    if (!buf) return -1;
    for (;;) {
        if (n == cap) {
            char *g = realloc (buf, cap * 2);
            if (!g) { free (buf); return -1; }
            buf = g;
            cap *= 2;
        }
        ssize_t r = read (fd, buf + n, cap - n);
        if (r < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (r < 0) { free (buf); return -1; }
        if (!r) break;
        n += (size_t) r;
    }
    *out = buf;
    *len = n;
    return 0;
}

static int
bp_number (const char *s, int *out)
{
    /* As GNU patch: an optional sign and decimal digits only; a negative
       count is its own error (-2) and a huge one saturates. */
    const char *t = s + (*s == '+' || *s == '-');
    if (!*t) return -1;
    for (const char *u = t; *u; u++) if (*u < '0' || *u > '9') return -1;
    errno = 0;
    long long v = strtoll (s, NULL, 10);
    if (v < 0) return -2;
    *out = errno == ERANGE || v > INT_MAX ? INT_MAX : (int) v;
    return 0;
}

/* GNU patch's fatal "**** strip count X is not a number" (or "is
   negative"), X quoted as a file name is. Returns patch's status 2. */
static int
bp_number_error (const bp_opts *o, const char *what, const char *val, int r)
{
    builtin_error ("**** %s %s is %s", what, bp_qname (o, 0, val), r == -2 ? "negative" : "not a number");
    return 2;
}

static int
bp_get_option (const bp_opts *o, const char *val)
{
    /* Both signs are valid. Without a revision-control master there
       is nothing to check out, regardless of the requested policy. */
    int unused;
    if (bp_number (val, &unused) == -1)
        return bp_number_error (o, "get option value", val, -1);
    return 0;
}

/* glibc getopt's missing-argument line, then GNU patch's Try line (which
   patch, unlike coreutils, prefixes with its name). */
static int
bp_no_suffix (void)
{
    builtin_error ("**** backup suffix is empty");
    return 2;
}

static int
bp_missing_arg (const char *word, int c)
{
    if (word)
        builtin_error ("option '%s' requires an argument", word);
    else
        builtin_error ("option requires an argument -- '%c'", c);
    builtin_error ("Try 'patch --help' for more information.");
    return 2;
}

/* --- -e: the patch is an ed script --- */

/* What a line of an ed-script patch is, as GNU patch sorts them: one of
   the commands it passes to ed ([N[,M]]c, [N[,M]]d, [N]a, [N]i, each with
   only blanks after it, and diff's [N[,M]]s/.//), the malformed command
   N,M...a/c/d/i that ends the scan, or anything else, which ends a run
   of commands and is skipped. */
enum { BP_ED_OTHER, BP_ED_CMD, BP_ED_TEXT_CMD, BP_ED_END };

static int
bp_ed_kind (const char *s, size_t len)
{
    size_t i = 0;
    int a1 = 0, comma = 0;
    while (i < len && isdigit ((unsigned char) s[i])) { i++; a1 = 1; }
    if (a1 && i < len && s[i] == ',') {
        size_t j = ++i;
        while (i < len && isdigit ((unsigned char) s[i])) i++;
        comma = i > j ? 1 : -1;
    }
    if (i < len && comma >= 0) {
        char k = s[i];
        size_t rest = i + 1;
        while (rest < len && (s[rest] == ' ' || s[rest] == '\t')) rest++;
        if ((k == 'c' || k == 'd') && rest == len) return k == 'c' ? BP_ED_TEXT_CMD : BP_ED_CMD;
        if ((k == 'a' || k == 'i') && rest == len && !comma) return BP_ED_TEXT_CMD;
        if (k == 's' && len - i == 5 && !memcmp (s + i, "s/.//", 5)) return BP_ED_CMD;
    }
    if (a1 && (comma || (i < len && s[i] == ','))) {
        /* N,[digits and commas] then a command letter and blanks. */
        i = 0;
        while (i < len && (isdigit ((unsigned char) s[i]) || s[i] == ',')) i++;
        if (i < len && strchr ("acdi", s[i])) {
            size_t rest = i + 1;
            while (rest < len && (s[rest] == ' ' || s[rest] == '\t')) rest++;
            if (rest == len) return BP_ED_END;
        }
    }
    return BP_ED_OTHER;
}

/* Copy SRC (NULL: nothing) into a new file beside DEST; its name in *TMP. */
static int
bp_ed_copy (const char *src, const char *dest, char **tmp)
{
    size_t nlen = strlen (dest);
    *tmp = malloc (nlen + 16);
    if (!*tmp) return -1;
    snprintf (*tmp, nlen + 16, "%s.oXXXXXX", dest);
    int out = bos_temp_open (*tmp);
    if (out < 0) { free (*tmp); *tmp = NULL; return -1; }
    int in = src ? open (src, O_RDONLY | O_CLOEXEC) : -1, bad = src && in < 0;
    char buf[65536];
    ssize_t r;
    while (!bad && in >= 0 && (r = read (in, buf, sizeof buf)) != 0) {
        if (r < 0) { if (errno == EINTR && !bos_program_is_dead ()) continue; bad = 1; break; }
        for (ssize_t w = 0; w < r && !bad; ) {
            ssize_t k = write (out, buf + w, (size_t) (r - w));
            if (k < 0 && (errno != EINTR || bos_program_is_dead ())) bad = 1;
            else if (k > 0) w += k;
        }
    }
    if (in >= 0) close (in);
    if (close (out) < 0) bad = 1;
    if (bad) { int e = errno; unlink (*tmp); bos_temp_done (*tmp); free (*tmp); *tmp = NULL; errno = e; return -1; }
    return 0;
}

/* Run ed - FILE with SCRIPT as its input, as GNU patch pipes it to ed:
   the ed builtin, in this process, with the script as its standard input. */
static int
bp_ed_run (const char *file, const char *script, size_t len)
{
    sh_builtin_func_t *ed = find_shell_builtin ("ed");
    if (!ed) {
        fflush (stdout);
        builtin_error ("ed: not found");
        return -1;
    }
    /* The script goes beside the copy, unlinked once open. */
    size_t n = strlen (file) + 16;
    char *name = malloc (n);
    if (!name) return -1;
    snprintf (name, n, "%s.sXXXXXX", file);
    int fd = mkstemp (name);
    if (fd < 0) { free (name); return -1; }
    unlink (name);
    free (name);
    int bad = 0;
    for (size_t w = 0; w < len && !bad; ) {
        ssize_t k = write (fd, script + w, len - w);
        if (k < 0 && (errno != EINTR || bos_program_is_dead ())) bad = 1;
        else if (k > 0) w += (size_t) k;
    }
    if (bad || lseek (fd, 0, SEEK_SET) < 0) { close (fd); return -1; }
    fflush (stdout);
    int saved = dup (STDIN_FILENO);
    if (saved < 0 || dup2 (fd, STDIN_FILENO) < 0) {
        if (saved >= 0) close (saved);
        close (fd);
        return -1;
    }
    close (fd);
    WORD_LIST *args = make_word_list (make_word ("-"), make_word_list (make_word (file), NULL));
    int rc = (*ed) (args);
    dispose_words (args);
    fflush (stdout);
    dup2 (saved, STDIN_FILENO);
    close (saved);
    return rc;
}

/* GNU patch -e: each run of commands in the patch (with the text of a, c
   and i) is a hunk that ed applies to a copy of the file, followed by w
   and q; the copy then replaces the file, or becomes -o OUT. */
static int
bp_ed_script (const bp_opts *o)
{
    if (!o->text_len && !o->partial) return 0;
    const char *t = o->text;
    size_t tl = o->text_len, nlines = 0, at = 0;
    for (size_t i = 0; i < tl; i++) nlines += t[i] == '\n';
    typedef struct { const char *s; size_t len; } span;
    span *lines = malloc ((nlines + 1) * sizeof *lines);
    size_t *starts = malloc ((nlines + 2) * sizeof *starts);
    char *buf = malloc (tl + 8);
    if (!lines || !starts || !buf) {
        free (lines); free (starts); free (buf);
        builtin_error ("out of memory");
        return 2;
    }
    nlines = 0;
    while (at < tl) {
        const char *nl = memchr (t + at, '\n', tl - at);
        if (!nl) break;             /* the unfinished last line is dropped */
        lines[nlines].s = t + at;
        lines[nlines++].len = (size_t) (nl - t - at);
        at += (size_t) (nl - t - at) + 1;
    }

    /* Hunk K is buf[starts[K]..starts[K+1]). Commands lose their leading
       blanks, text lines the indent of the first command (a mailed patch). */
    size_t nh = 0, blen = 0, indent = 0;
    int found = 0, in_text = 0, last_cmd = 0, open_hunk = 0;
    for (size_t i = 0; i < nlines; i++) {
        span l = lines[i];
        size_t lead = 0;
        while (lead < l.len && (l.s[lead] == ' ' || l.s[lead] == '\t')) lead++;
        int cr = !found && !o->binary && l.len && l.s[l.len - 1] == '\r';
        if (cr) l.len--;
        int kind = bp_ed_kind (l.s + lead, l.len - lead);
        if (kind == BP_ED_END) { last_cmd = 0; break; }
        if (kind == BP_ED_OTHER) { open_hunk = last_cmd = 0; continue; }
        if (!found) {
            found = 1;
            indent = lead;
            if (cr) {
                bp_cr_notice (o);
                for (size_t j = i + 1; j < nlines; j++)
                    if (lines[j].len && lines[j].s[lines[j].len - 1] == '\r') lines[j].len--;
            }
            if (indent) bp_say (o, "(Patch is indented %zu space%s.)\n", indent, indent == 1 ? "" : "s");
        }
        if (!open_hunk) { starts[nh++] = blen; open_hunk = 1; }
        memcpy (buf + blen, l.s + lead, l.len - lead);
        blen += l.len - lead;
        buf[blen++] = '\n';
        last_cmd = 1;
        if (kind == BP_ED_TEXT_CMD) {
            in_text = 1;
            for (i++; i < nlines; i++) {
                span x = lines[i];
                size_t cut = 0;
                while (cut < indent && cut < x.len && (x.s[cut] == ' ' || x.s[cut] == '\t')) cut++;
                memcpy (buf + blen, x.s + cut, x.len - cut);
                blen += x.len - cut;
                buf[blen++] = '\n';
                if (x.len - cut == 1 && x.s[cut] == '.') { in_text = 0; break; }
            }
            last_cmd = 0;
        }
    }
    starts[nh] = blen;
    if (o->partial) {
        /* GNU reads an unfinished last line more than once on the way. */
        int times = !found ? 1 : (!in_text && last_cmd) ? 3 : 2;
        while (times--) fprintf (bp_messages (o), "patch unexpectedly ends in middle of line\n");
    }
    free (lines);
    int rc = 0, ofd = -1, backed_up = 0;
    char *script = NULL, *tmp = NULL, *asked = NULL;
    const char *dest = NULL;
    if (!nh) {
        fflush (stdout);
        builtin_error ("**** Only garbage was found in the patch input.");
        rc = 2;
        goto out;
    }
    const char *name = o->origfile;
    if (!name) {
        fprintf (bp_messages (o), "can't find file to patch at input line 1\n");
        if (o->batch || o->force) fprintf (bp_messages (o), "No file to patch.  Skipping patch.\n");
        else name = asked = bp_ask_file (o);
        if (!name) {
            rc = 1;
            goto out;
        }
    }
    struct stat st;
    int exists = lstat (name, &st) == 0;
    if (exists && !S_ISREG (st.st_mode)) {
        fprintf (bp_messages (o), "File %s is not a regular file -- refusing to patch\n", bp_qname (o, 0, name));
        rc = 1;
        goto out;
    }
    if (o->dry_run) goto out;
    if (!exists && !o->output) {
        fprintf (bp_messages (o), "?\n");
        fflush (stdout);
        builtin_error ("**** ed FAILED");
        rc = 2;
        goto out;
    }
    dest = o->output ? o->output : name;
    if (o->output) {
        /* As GNU patch does, OUT gets each hunk applied to the original,
           one after another. */
        struct stat to;
        if (exists && strcmp (dest, "-") && stat (dest, &to) == 0 && to.st_dev == st.st_dev && to.st_ino == st.st_ino) {
            fflush (stdout);
            builtin_error ("**** Can't create file %s : it is the file to patch", bp_qname (o, 0, dest));
            rc = 2;
            goto out;
        }
        ofd = !strcmp (dest, "-") ? dup (STDOUT_FILENO) : open (dest, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (ofd < 0) {
            builtin_error ("**** Can't create file %s : %s", bp_qname (o, 0, dest), strerror (errno));
            rc = 2;
            goto out;
        }
    }
    for (size_t k = 0; k < nh; k++) {
        size_t len = starts[k + 1] - starts[k];
        char *s = realloc (script, len + 5);
        if (!s) { builtin_error ("out of memory"); rc = 2; break; }
        script = s;
        memcpy (script, buf + starts[k], len);
        memcpy (script + len, "w\nq\n", 4);
        const char *src = !exists ? NULL : (k && !o->output) ? dest : name;
        if (bp_ed_copy (src, o->output && !strcmp (dest, "-") ? "./-" : dest, &tmp) < 0) {
            builtin_error ("**** Can't create temporary file %s.oXXXXXX : %s", bp_qname (o, 0, dest), strerror (errno));
            rc = 2;
            break;
        }
        if (bp_ed_run (tmp, script, len + 4) != 0) {
            unlink (tmp);
            fflush (stdout);
            builtin_error ("**** ed FAILED");
            rc = 2;
            break;
        }
        if (o->output) {
            int in = open (tmp, O_RDONLY | O_CLOEXEC), bad = in < 0;
            char cb[65536];
            ssize_t r;
            while (!bad && (r = read (in, cb, sizeof cb)) != 0) {
                if (r < 0) { if (errno != EINTR || bos_program_is_dead ()) bad = 1; continue; }
                for (ssize_t w = 0; w < r && !bad; ) {
                    ssize_t n = write (ofd, cb + w, (size_t) (r - w));
                    if (n < 0 && (errno != EINTR || bos_program_is_dead ())) bad = 1;
                    else if (n > 0) w += n;
                }
            }
            if (in >= 0) close (in);
            unlink (tmp);
            bos_temp_done (tmp);
            free (tmp);
            tmp = NULL;
            if (bad) {
                builtin_error ("**** Can't write %s : %s", bp_qname (o, 0, dest), strerror (errno));
                rc = 2;
                break;
            }
            continue;
        }
        if (chmod (tmp, st.st_mode & 07777) < 0) { unlink (tmp); rc = 2; break; }
        if (o->backup && !backed_up) {
            if (bp_backup (o, name, 0) < 0) {
                builtin_error ("**** Can't back up %s : %s", bp_qname (o, 0, name), strerror (errno));
                unlink (tmp);
                rc = 2;
                break;
            }
            backed_up = 1;
        }
        if (rename (tmp, dest) < 0) {
            builtin_error ("**** Can't rename %s to %s : %s", bp_qname (o, 0, tmp), bp_qname (o, 1, dest), strerror (errno));
            unlink (tmp);
            rc = 2;
            break;
        }
        bos_temp_done (tmp);
        free (tmp);
        tmp = NULL;
    }
out:
    if (tmp) bos_temp_done (tmp);
    if (ofd >= 0 && close (ofd) < 0 && !rc) {
        builtin_error ("**** Can't write %s : %s", bp_qname (o, 0, dest), strerror (errno));
        rc = 2;
    }
    free (tmp);
    free (script);
    free (asked);
    free (starts);
    free (buf);
    return rc;
}

int
patch_builtin (WORD_LIST *list)
{
    bp_opts o;
    memset (&o, 0, sizeof o);
    int output_started = 0;
    o.output_started = &output_started;
    bp_names patched = { NULL, 0 }, rejected = { NULL, 0 };
    o.patched = &patched;
    o.rejected = &rejected;
    int ttyfd = -2;
    o.ttyfd = &ttyfd;
    o.backup_kind = BOS_BACKUP_EXISTING;
    char *quoted[2] = { NULL, NULL };
    o.quoted = quoted;
    bos_quote_posix = 1;
    o.quote_style = bp_quote_style (getenv ("QUOTING_STYLE"));
    if (o.quote_style < 0) o.quote_style = BP_SHELL;
    o.strip = -1;
    o.backup_mismatch = 1;
    o.maxfuzz = 2;
    const char *define = NULL, *input = NULL, *dir = NULL, *operands[2] = { NULL, NULL };
    int nops = 0, end_options = 0, backup_from_cli = 0;
    /* POSIXLY_CORRECT selects --posix (options may still turn parts off). */
    if (getenv ("POSIXLY_CORRECT")) { o.posix = 1; o.backup_mismatch = 0; }

    for (WORD_LIST *p = list; p; p = p->next) {
        const char *w = p->word->word;
        if (!end_options && !strcmp (w, "--")) { end_options = 1; continue; }
        if (!end_options && w[0] == '-' && w[1] == '-') {
            const char *eq = strchr (w, '=');
            size_t nl = eq ? (size_t) (eq - w) : strlen (w);
            const char *val = eq ? eq + 1 : NULL;
            static const char *const with_arg[] = { "--strip", "--input", "--output", "--reject-file",
                                                    "--directory", "--version-control", "--fuzz", "--suffix", "--prefix", "--basename-prefix",
                                                    "--reject-format", "--read-only", "--quoting-style", "--get", "--ifdef", NULL };
            int takes = 0;
            for (int i = 0; with_arg[i]; i++) if (strlen (with_arg[i]) == nl && !strncmp (w, with_arg[i], nl)) takes = 1;
            if (takes && !val) {
                if (!p->next) return bp_missing_arg (w, 0);
                p = p->next;
                val = p->word->word;
            }
#define BP_IS(s) (strlen (s) == nl && !strncmp (w, s, nl))
            if (BP_IS ("--strip")) { int r = bp_number (val, &o.strip); if (r < 0) return bp_number_error (&o, "strip count", val, r); }
            else if (BP_IS ("--input")) input = val;
            else if (BP_IS ("--ifdef")) define = val;
            else if (BP_IS ("--output")) o.output = val;
            else if (BP_IS ("--reject-file")) o.reject = val;
            else if (BP_IS ("--directory")) dir = val;
            else if (BP_IS ("--version-control")) {
                /* GNU's context string, not the coreutils "backup type" one.
                   -V wins over PATCH_VERSION_CONTROL and VERSION_CONTROL. */
                o.backup_kind = !*val ? BOS_BACKUP_EXISTING : bos_argmatch (NULL, "--version-control or -V option", val,
                                              bos_backup_names, bos_backup_vals);
                backup_from_cli = 1;
                if (o.backup_kind < 0) return 2;
            }
            else if (BP_IS ("--prefix")) o.prefix = val;
            else if (BP_IS ("--basename-prefix")) o.basename_prefix = val;
            else if (BP_IS ("--set-time") && !val) o.time_mode = 1;
            else if (BP_IS ("--set-utc") && !val) o.time_mode = 2;
            else if (BP_IS ("--follow-symlinks") && !val) o.follow_symlinks = 1;
            else if (BP_IS ("--get")) {
                if (bp_get_option (&o, val)) return 2;
            }
            else if (BP_IS ("--reject-format")) {
                if (!strcmp (val, "context")) o.reject_context = 1;
                else if (!strcmp (val, "unified")) o.reject_context = 2;
                else return bp_try_help ();
            }
            else if (BP_IS ("--read-only")) {
                if (!strcmp (val, "warn")) o.read_only = 0;
                else if (!strcmp (val, "ignore")) o.read_only = 1;
                else if (!strcmp (val, "fail")) o.read_only = 2;
                else return bp_try_help ();
            }
            else if (BP_IS ("--quoting-style")) {
                o.quote_style = bp_quote_style (val);
                if (o.quote_style < 0) {
                    /* An unambiguous beginning is enough. */
                    int matches = 0, style = -1;
                    for (int i = 0; bp_styles[i]; i++)
                        if (!strncmp (bp_styles[i], val, strlen (val))) { matches++; style = i; }
                    if (matches != 1) {
                        builtin_error ("%s argument %s for %s", matches ? "ambiguous" : "invalid",
                                       bos_q (val), bos_q ("quoting style"));
                        return bp_try_help ();
                    }
                    o.quote_style = style;
                }
            }
            else if (BP_IS ("--suffix")) { if (!*val) return bp_no_suffix (); o.suffix = val; }
            else if (BP_IS ("--fuzz")) { int r = bp_number (val, &o.maxfuzz); if (r < 0) return bp_number_error (&o, "fuzz factor", val, r); }
            else if (BP_IS ("--merge")) {
                if (!val || !strcmp (val, "merge")) o.merge = 1;
                else if (!strcmp (val, "diff3")) o.merge = 2;
                else return bp_try_help ();
            }
            else if (BP_IS ("--posix")) { o.posix = 1; o.backup_mismatch = 0; }
            else if (BP_IS ("--reverse")) o.reverse = 1;
            else if (BP_IS ("--forward")) o.forward = 1;
            else if (BP_IS ("--force")) o.force = 1;
            else if (BP_IS ("--batch")) o.batch = 1;
            else if (BP_IS ("--silent") || BP_IS ("--quiet")) o.verbosity = BP_QUIET;
            else if (BP_IS ("--verbose")) o.verbosity = BP_VERBOSE;
            else if (BP_IS ("--remove-empty-files")) o.remove_empty = 1;
            else if (BP_IS ("--backup")) o.backup = 1;
            else if (BP_IS ("--backup-if-mismatch")) o.backup_mismatch = 1;
            else if (BP_IS ("--no-backup-if-mismatch")) o.backup_mismatch = 0;
            else if (BP_IS ("--dry-run")) o.dry_run = 1;
            else if (BP_IS ("--ignore-whitespace")) o.loose = 1;
            else if (BP_IS ("--ed")) o.format = 'e';
            else if (BP_IS ("--unified")) o.format = 'u';
            else if (BP_IS ("--context")) o.format = 'c';
            else if (BP_IS ("--normal")) o.format = 'n';
            else if (BP_IS ("--binary")) o.binary = 1;
            else if (BP_IS ("--help")) { builtin_usage (); return EXECUTION_SUCCESS; }
            else if (BP_IS ("--version")) { puts ("GNU patch 2.8"); return EXECUTION_SUCCESS; }
            else { builtin_error ("unrecognized option '%s'", w); return bp_try_help (); }
#undef BP_IS
            continue;
        }
        if (!end_options && w[0] == '-' && w[1]) {
            for (int i = 1; w[i]; i++) {
                char c = w[i];
                if (strchr ("pioFrdzVBYgD", c)) {
                    const char *val = w[i + 1] ? &w[i + 1] : NULL;
                    if (!val) {
                        if (!p->next) return bp_missing_arg (NULL, c);
                        p = p->next;
                        val = p->word->word;
                    }
                    if (c == 'p') { int r = bp_number (val, &o.strip); if (r < 0) return bp_number_error (&o, "strip count", val, r); }
                    else if (c == 'F') { int r = bp_number (val, &o.maxfuzz); if (r < 0) return bp_number_error (&o, "fuzz factor", val, r); }
                    else if (c == 'i') input = val;
                    else if (c == 'D') define = val;
                    else if (c == 'V') {
                        o.backup_kind = !*val ? BOS_BACKUP_EXISTING : bos_argmatch (NULL, "--version-control or -V option", val,
                                                      bos_backup_names, bos_backup_vals);
                        backup_from_cli = 1;
                        if (o.backup_kind < 0) return 2;
                    }
                    else if (c == 'B') o.prefix = val;
                    else if (c == 'Y') o.basename_prefix = val;
                    else if (c == 'g') {
                        if (bp_get_option (&o, val)) return 2;
                    }
                    else if (c == 'o') o.output = val;
                    else if (c == 'r') o.reject = val;
                    else if (c == 'd') dir = val;
                    else { if (!*val) return bp_no_suffix (); o.suffix = val; }
                    break;
                }
                switch (c) {
                case 'v': puts ("GNU patch 2.8"); return EXECUTION_SUCCESS;
                case 'T': o.time_mode = 1; break;
                case 'Z': o.time_mode = 2; break;
                case 'R': o.reverse = 1; break;
                case 'N': o.forward = 1; break;
                case 'f': o.force = 1; break;
                case 't': o.batch = 1; break;
                case 's': o.verbosity = BP_QUIET; break;
                case 'E': o.remove_empty = 1; break;
                case 'b': o.backup = 1; break;
                case 'e': o.format = 'e'; break;
                case 'u': o.format = 'u'; break;
                case 'c': o.format = 'c'; break;
                case 'n': o.format = 'n'; break;
                case 'l': o.loose = 1; break;
                case 'm': o.merge = 1; break;
                default:
                    builtin_error ("invalid option -- '%c'", c);
                    builtin_error ("Try 'patch --help' for more information.");
                    return 2;
                }
            }
            continue;
        }
        if (nops >= 2) {
            builtin_error ("%s: extra operand", bp_qname (&o, 0, w));
            return bp_try_help ();
        }
        operands[nops++] = w;
        if (o.posix) end_options = 1;
    }
    o.origfile = operands[0];
    if (operands[1]) input = operands[1];

    /* -V/--version-control already set the kind. Otherwise PATCH_VERSION_CONTROL
       wins even when it is empty (it does not fall through), then VERSION_CONTROL.
       Unset or empty leaves the default "existing". */
    if (!backup_from_cli) {
        const char *pvc = getenv ("PATCH_VERSION_CONTROL");
        const char *vc = getenv ("VERSION_CONTROL");
        const char *control = NULL, *ctx = NULL;
        if (pvc != NULL) { control = pvc; ctx = "$PATCH_VERSION_CONTROL"; }
        else if (vc != NULL) { control = vc; ctx = "$VERSION_CONTROL"; }
        if (control && *control) {
            o.backup_kind = bos_argmatch (NULL, ctx, control, bos_backup_names, bos_backup_vals);
            if (o.backup_kind < 0) return 2;
        }
    }

    int held[3], n_held = bos_hold_closed (held), saved_cwd = -1;
    if (dir) {
        saved_cwd = open (".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (saved_cwd < 0 || chdir (dir) < 0) {
            builtin_error ("**** Can't change to directory %s : %s", bp_qname (&o, 0, dir), strerror (errno));
            if (saved_cwd >= 0) close (saved_cwd);
            bos_release_closed (held, n_held);
            return 2;
        }
    }
    int rc = 0;
    char *text = NULL;
    size_t text_len = 0;
    if (define && !o.merge) {
        if (asprintf (&o.ifdef_line, "#ifdef %s", define) < 0 ||
            asprintf (&o.ifndef_line, "#ifndef %s", define) < 0) {
            builtin_error ("out of memory"); rc = 2; goto done;
        }
    }
    int fd = input && strcmp (input, "-") ? open (input, O_RDONLY | O_CLOEXEC) : STDIN_FILENO;
    if (fd < 0 || bp_slurp_fd (fd, &text, &text_len) < 0) {
        if (fd < 0) builtin_error ("**** Can't open patch file %s : %s", bp_qname (&o, 0, input ? input : "-"), strerror (errno));
        else builtin_error ("**** read error : %s", strerror (errno));
        if (fd > STDIN_FILENO) close (fd);
        rc = 2;
        goto done;
    }
    if (fd != STDIN_FILENO) close (fd);
    o.text = text;
    /* A patch cut off inside a line: that line is never taken for a whole
       one, so what it would have changed stays as it is. */
    size_t whole = text_len;
    while (whole && text[whole - 1] != '\n') whole--;
    /* Only the "\ No newline" mark may end like that. */
    o.partial = whole < text_len && text[whole] != '\\';
    if (o.partial) text_len = whole;
    o.text_len = text_len;
    struct stat there;
    if (o.output && strcmp (o.output, "-") && stat (o.output, &there) == 0 && !S_ISREG (there.st_mode)) {
        /* Whoever reads a pipe sees its end when it is closed, and waits as long
           as nobody opens it: so once, for all files of the patch, or for none. */
        int fd = open (o.output, O_WRONLY | O_CLOEXEC), kept = fd < 0 ? -1 : fcntl (fd, F_DUPFD_CLOEXEC, 3);
        if (fd >= 0) close (fd);
        if (kept >= 0) output_started = kept + 2;
    } else if (o.output && strcmp (o.output, "-") && !o.dry_run) {
        /* OUT exists from the start, as with GNU patch. One that is there
           already keeps its content until there is something to write. */
        int out = open (o.output, O_WRONLY | O_CREAT | O_CLOEXEC | O_NONBLOCK, 0600);
        if (out >= 0) close (out);
    }
    if (o.format == 'e') {
        rc = bp_ed_script (&o);
        goto done;
    }

    bp_file *files = NULL;
    size_t nfiles = 0;
    rc = bp_parse (&o, &files, &nfiles);
    if (rc) goto done;
    if (!nfiles) {
        bp_reader scan = { text, text_len, 0, 0, !o.binary, 0, 0, 0 };
        const char *line;
        size_t len;
        while (bp_next (&scan, &line, &len, NULL)) {
            while (len && (*line == ' ' || *line == '\t')) { line++; len--; }
            int kind = bp_ed_kind (line, len);
            if (kind == BP_ED_CMD || kind == BP_ED_TEXT_CMD) {
                if (o.verbosity == BP_VERBOSE) bp_say (&o, "Hmm...  Looks like an ed script to me...\n");
                rc = bp_ed_script (&o);
                if (!rc && o.verbosity == BP_VERBOSE) bp_say (&o, "done\n");
                goto done;
            }
        }
        if (o.verbosity == BP_VERBOSE) bp_say (&o, "Hmm...");
        if (o.partial) bp_cut_notice (&o);
        if (o.verbosity == BP_VERBOSE) bp_say (&o, "  I can't seem to find a patch in there anywhere.\n");
        if (!text_len && !o.partial) goto done;
        fflush (stdout);
        builtin_error ("**** Only garbage was found in the patch input.");
        rc = 2;
        goto done;
    }
    for (size_t i = 0; i < nfiles; i++) {
        if (o.verbosity == BP_VERBOSE) bp_say (&o, "Hmm...");
        if (o.reverse) bp_reverse_file (&files[i]);
        int r = bp_patch_file (&o, &files[i]);
        if (r > rc) rc = r;
        if (r == 2) break;
        /* ^C at a question: no more files; the shell handles the interrupt. */
        if (bos_stopped ()) { if (!rc) rc = 1; break; }
    }
    if (o.partial && rc < 2 && !files[nfiles - 1].cut) bp_cut_notice (&o);
    if (o.verbosity == BP_VERBOSE && rc < 2) {
        if (files[nfiles - 1].patch_end < text_len) bp_say (&o, "Hmm...  Ignoring the trailing garbage.\n");
        bp_say (&o, "done\n");
    }
    bp_free_files (files, nfiles);
done:
    if (output_started >= 2) close (output_started - 2);
    if (ttyfd >= 0) close (ttyfd);
    bp_free_names (&patched); bp_free_names (&rejected);
    free (quoted[0]); free (quoted[1]);
    free (o.ifdef_line); free (o.ifndef_line);
    free (text);
    if (bp_unsaid ()) rc = 2;
    if (saved_cwd >= 0) {
        if (fchdir (saved_cwd) < 0) { builtin_error ("cannot return to the previous directory: %s", strerror (errno)); rc = 2; }
        close (saved_cwd);
    }
    bos_release_closed (held, n_held);
    return rc;
}

char *patch_doc[] = {
    "Apply a unified, context or normal diff to files.",
    "",
    "    patch [-bEefmNRst] [-p N] [-F N] [-i PATCHFILE] [-o OUT] [-r REJ]",
    "          [-d DIR] [-z SUFFIX] [--dry-run] [ORIGFILE [PATCHFILE]]",
    "",
    "The patch comes from -i, PATCHFILE or standard input. Hunks are found",
    "with offsets and up to -F (default 2) lines of fuzz; failed hunks go to",
    "FILE.rej, and a file that did not match exactly is kept as FILE.orig",
    "(--no-backup-if-mismatch turns that off, -b always backs up). -p N",
    "strips N leading path parts; without -p the base name is used. -R",
    "reverses, -N skips reversed patches, -t applies them reversed, -f",
    "does not check, -E removes files left empty, -s is quiet. Questions",
    "GNU patch asks on a terminal get their default answers. The kind of",
    "diff (unified, context or normal) is found from the patch text; -u,",
    "-c and -n are accepted. -e (--ed) applies an ed script (diff -e) to",
    "ORIGFILE as GNU patch does through ed. -m (--merge[=merge|diff3])",
    "merges each hunk that does not apply exactly instead of rejecting it:",
    "where file and patch disagree, both versions go into the file between",
    "<<<<<<< and >>>>>>> lines (diff3 style also shows the hunk's old lines",
    "after |||||||), and patch exits 1. Merging uses no fuzz.",
    "-B PREFIX and -Y PREFIX choose backup directory and basename prefixes.",
    "-T and -Z take file times from the patch in local time or UTC.",
    "--reject-format selects unified or context output in reject files.",
    "--read-only selects warn, ignore or fail for unwritable inputs.",
    "--follow-symlinks reads linked inputs. --quoting-style selects how file names are displayed.",
    "-D NAME, --ifdef=NAME surround edits with conditional preprocessor directives.",
    "--verbose reports where each hunk applied, including clean merges.",
    (char *)NULL
};

struct builtin patch_struct = {
    "patch",
    patch_builtin,
    BUILTIN_ENABLED,
    patch_doc,
    "patch [-bEefNRst] [-p N] [-F N] [-i PATCH] [-o OUT] [-d DIR] [FILE [PATCH]]",
    0
};
