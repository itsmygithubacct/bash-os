/* SPDX-License-Identifier: MIT */
/* _git/patch.c — turning a list of changed paths into what git prints.
 * See patch.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include "regex-any.h"
#include <sys/stat.h>
#include <zlib.h>

#include "loadables.h"

#include "pack.h"
#include "patch.h"
#include "rename.h"
#include "worktree.h"
#include "xdiff.h"

void
bgit_patch_options_init (bgit_patch_options *options)
{
    memset (options, 0, sizeof *options);
    options->context = 3;
    options->abbrev = -1;
    options->prefix_old = "a/";
    options->prefix_new = "b/";
    options->line_prefix = "";
}

void (*bgit_diff_rule_for) (const char *path, struct bgit_diff_rule *rule);
int (*bgit_diff_convert) (const char *command, const bgit_diff_side *side, char **data,
                          size_t *len);
int (*bgit_diff_external) (const struct bgit_diff_rule *rule, const char *name,
                           const bgit_diff_side *sides, char *const data[2],
                           const size_t len[2], const char *other, const char *said,
                           size_t number, size_t all, int nowhere);

void
bgit_diff_rule_of (const char *path, uint32_t mode, struct bgit_diff_rule *rule)
{
    memset (rule, 0, sizeof *rule);
    rule->binary = rule->algorithm = -1;
    rule->marker = 7;
    if (bgit_diff_rule_for && (mode & 0170000) == 0100000) bgit_diff_rule_for (path, rule);
    if (rule->marker <= 0) rule->marker = 7;
}

/* The rules of both names of a change; most have only one. */
static void
bgit_diff_rules_of (const bgit_diff_entry *entry, struct bgit_diff_rule rules[2])
{
    uint32_t old = entry->status == 'A' ? entry->new_mode : entry->old_mode;
    uint32_t new = entry->status == 'D' ? entry->old_mode : entry->new_mode;
    bgit_diff_rule_of (entry->path, new, &rules[1]);
    if (old != new || (entry->from && strcmp (entry->from, entry->path)))
        bgit_diff_rule_of (entry->from ? entry->from : entry->path, old, &rules[0]);
    else rules[0] = rules[1];
}

int
bgit_patch_as_text (const bgit_patch_options *options, const struct bgit_diff_rule *rule,
                    const bgit_diff_side *side, char **data, size_t *len)
{
    if (!options->textconv || !rule->textconv || !bgit_diff_convert ||
        (side->mode & 0170000) != 0100000)
        return 0;
    return bgit_diff_convert (rule->textconv, side, data, len) < 0 ? -1 : 1;
}

/* The two versions of a change, for a command to read. */
static void
bgit_patch_sides (const bgit_diff_entry *entry, const bgit_patch_options *options,
                  bgit_diff_side sides[2])
{
    sides[0] = (bgit_diff_side) { entry->from ? entry->from : entry->path, entry->old_sha,
                                  entry->status == 'A' ? 0 : entry->old_mode,
                                  options->old_from_worktree };
    sides[1] = (bgit_diff_side) { entry->path, entry->new_sha,
                                  entry->status == 'D' ? 0 : entry->new_mode,
                                  options->new_from_worktree };
}

int
bgit_patch_load (bgit_xdiff_file *file, const char *text, size_t len,
                 const bgit_patch_options *options, const struct bgit_diff_rule *rule,
                 int text_now)
{
    if (options->text || text_now || rule->binary == 0)
        return bgit_xdiff_load_lines (file, text, len);
    if (rule->binary < 0) return bgit_xdiff_load (file, text, len);
    memset (file, 0, sizeof *file);
    file->text = text;
    file->len = len;
    file->binary = 1;
    return 0;
}

/* The pattern for a word of this file. Returns 1, 0 for the usual words, or -1
   after it said what is wrong. */
static int
bgit_word_pattern (const bgit_patch_options *options, const struct bgit_diff_rule rules[2],
                   const regex_t **word)
{
    static regex_t held;
    static char *source;
    const char *wanted = options->word_regex ? options->word_regex
                         : rules[0].words ? rules[0].words
                         : rules[1].words ? rules[1].words : options->word_usual;
    *word = NULL;
    if (!options->word_diff || !wanted) return 0;
    if (!source || strcmp (source, wanted)) {
        if (source) regfree (&held);
        free (source);
        source = NULL;
        if (regcomp (&held, wanted, REG_EXTENDED | REG_NEWLINE)) {
            fflush (stdout);
            fprintf (stderr, "fatal: invalid regular expression: %s\n", wanted);
            return -1;
        }
        if (!(source = strdup (wanted))) {
            regfree (&held);
            return -1;
        }
    }
    *word = &held;
    return 1;
}

/* The flags a comparison of lines goes by. */
static int
bgit_patch_flags (const bgit_patch_options *options, const struct bgit_diff_rule *rule)
{
    int algorithm = options->algorithm_set || !rule || rule->algorithm < 0
                    ? options->algorithm : rule->algorithm;
    /* The tail is only set aside where none of it could be shown, and asking
       for the whole definition can show any of it. */
    return (options->no_indent ? 0 : BGIT_XDIFF_INDENT_HEURISTIC) |
           options->ignore_ws |
           (algorithm == BGIT_DIFF_ALGORITHM_MINIMAL
            ? BGIT_XDIFF_MINIMAL :
            algorithm == BGIT_DIFF_ALGORITHM_PATIENCE
            ? BGIT_XDIFF_PATIENCE :
            algorithm == BGIT_DIFF_ALGORITHM_HISTOGRAM
            ? BGIT_XDIFF_HISTOGRAM : 0) |
           (options->ignore_blank_lines ? BGIT_XDIFF_IGNORE_BLANK_LINES : 0) |
           (options->function_context
            ? BGIT_XDIFF_FUNCTION_CONTEXT
            : options->context ? 0 : BGIT_XDIFF_TRIM_TAIL);
}

static size_t bgit_trailing_blanks (const bgit_xdiff_file *file);

/* ---- colours ------------------------------------------------------------ */

/* Text in a colour. The reset is there even where the colour is an empty
   one, and stands before a carriage return that ends the text. */
static void
bgit_paint_text (FILE *out, const char *colour, const char *text, size_t len)
{
    int cr = len && text[len - 1] == '\r';
    fputs (colour, out);
    fwrite (text, 1, len - (size_t) cr, out);
    fputs (BGIT_PAINT_END, out);
    if (cr) fputc ('\r', out);
}

void
bgit_paint_line (FILE *out, const bgit_patch_paint *paint, int which,
                 char sign, const char *line, size_t len, int blank_end)
{
    if (!paint) {
        fputc (sign, out);
        fwrite (line, 1, len, out);
        return;
    }
    const char *colour = which == 1 ? paint->fresh : which == 2 ? paint->old
                                                                : paint->context;
    if (!(paint->show_space & which)) {
        int cr = len && line[len - 1] == '\r';
        fprintf (out, "%s%c", colour, sign);
        fwrite (line, 1, len - (size_t) cr, out);
        fputs (BGIT_PAINT_END, out);
        if (cr) fputc ('\r', out);
        return;
    }
    if (blank_end) {
        fprintf (out, "%s%c", paint->space, sign);
        fwrite (line, 1, len, out);
        fputs (BGIT_PAINT_END, out);
        return;
    }
    fprintf (out, "%s%c%s", colour, sign, BGIT_PAINT_END);
    size_t end = len, done = 0;
    while (end && bgit_is_space (line[end - 1])) end--;
    /* In the indent, spaces a tab comes after are the stray ones. */
    for (size_t i = 0; i < end && (line[i] == ' ' || line[i] == '\t'); i++) {
        if (line[i] == ' ') continue;
        if (done < i) {
            fputs (paint->space, out);
            fwrite (line + done, 1, i - done, out);
            fputs (BGIT_PAINT_END, out);
        }
        fputc ('\t', out);
        done = i + 1;
    }
    if (end > done) {
        fputs (colour, out);
        fwrite (line + done, 1, end - done, out);
        fputs (BGIT_PAINT_END, out);
        done = end;
    }
    if (len > done) {
        fputs (paint->space, out);
        fwrite (line + done, 1, len - done, out);
        fputs (BGIT_PAINT_END, out);
    }
}

#include "moved.h"

/* ---- word diff ---------------------------------------------------------- */

/* One side of a hunk, as words: the text it holds and where each word sits
   in it. What lies between words is whitespace, which is written out with
   the side it came from rather than compared. */
typedef struct {
    char *text;
    size_t len, cap;
    struct { size_t begin, end; } *words;
    size_t n_words, cap_words;
    const regex_t *word;           /* what a word is, or NULL */
} bgit_word_side;

static void
bgit_word_side_release (bgit_word_side *side)
{
    free (side->text);
    free (side->words);
    memset (side, 0, sizeof *side);
}

static int
bgit_word_side_add (bgit_word_side *side, const char *line, size_t len)
{
    if (side->len + len + 1 > side->cap) {
        size_t next = side->cap ? side->cap : 256;
        while (next < side->len + len + 1) next *= 2;
        char *grown = realloc (side->text, next);
        if (!grown) return -1;
        side->text = grown;
        side->cap = next;
    }
    memcpy (side->text + side->len, line, len);
    side->len += len;
    side->text[side->len] = '\0';
    return 0;
}

/* Where the words are: every run of anything that is not whitespace, or what
   the pattern matches, no further than the end of a line. */
static int
bgit_word_side_split (bgit_word_side *side)
{
    for (size_t at = 0; at < side->len;) {
        size_t from = at;
        while (at < side->len && bgit_is_space (side->text[at])) at++;
        if (at >= side->len && !side->word) break;
        size_t begin = at;
        if (side->word) {
            regmatch_t match;
            at = from;
            if (regexec (side->word, side->text + at, 1, &match, 0)) break;
            begin = at + (size_t) match.rm_so;
            at += (size_t) match.rm_eo;
            const char *nl = memchr (side->text + begin, '\n', at - begin);
            if (nl) at = (size_t) (nl - side->text);
            if (at == begin) break;
        } else
            while (at < side->len && !bgit_is_space (side->text[at])) at++;
        if (side->n_words == side->cap_words) {
            size_t next = side->cap_words ? side->cap_words * 2 : 64;
            void *grown = realloc (side->words, next * sizeof *side->words);
            if (!grown) return -1;
            side->words = grown;
            side->cap_words = next;
        }
        side->words[side->n_words].begin = begin;
        side->words[side->n_words].end = at;
        side->n_words++;
    }
    return 0;
}

/* The words, one to a line, which is what the line differ can compare. */
static char *
bgit_word_side_lines (const bgit_word_side *side, size_t *out_len)
{
    size_t len = 0;
    for (size_t i = 0; i < side->n_words; i++)
        len += side->words[i].end - side->words[i].begin + 1;
    char *text = malloc (len + 1);
    if (!text) return NULL;
    size_t at = 0;
    for (size_t i = 0; i < side->n_words; i++) {
        size_t n = side->words[i].end - side->words[i].begin;
        memcpy (text + at, side->text + side->words[i].begin, n);
        at += n;
        text[at++] = '\n';
    }
    text[at] = '\0';
    *out_len = at;
    return text;
}

/* A run of text, marked as git marks it: as it stands, taken away, or put
   in. Each line of it is written on its own, since a run can cross one. */
static void
bgit_word_write (FILE *out, const bgit_patch_options *options, char kind,
                 const char *text, size_t len, int *at_line_start)
{
    static const char *const open[] = { "", "[-", "{+" };
    static const char *const close[] = { "", "-]", "+}" };
    const char *lp = options->line_prefix;
    int porcelain = options->word_diff == 2;
    int which = kind == '-' ? 1 : kind == '+' ? 2 : 0;
    const char *colour = !options->paint ? "" : which == 1 ? options->paint->old
                       : which == 2 ? options->paint->fresh
                       : options->paint->context;
    const char *plain = *colour ? BGIT_PAINT_END : "";
    /* The colours can stand in place of the marks. */
    int marks = options->word_diff == 3 ? 0 : which;
    size_t at = 0;
    while (at < len) {
        const char *nl = memchr (text + at, '\n', len - at);
        size_t piece = nl ? (size_t) (nl - (text + at)) : len - at;
        if (porcelain) {
            if (piece) {
                fprintf (out, "%s%s%c", lp, colour, kind);
                fwrite (text + at, 1, piece, out);
                fprintf (out, "\n%s", plain);
            }
            if (nl) fprintf (out, "%s~\n", lp);
            *at_line_start = 1;
        } else {
            if (piece) {
                /* Each line carries whatever a log indents with, written
                   once when the line starts. */
                if (*at_line_start) { fputs (lp, out); *at_line_start = 0; }
                fprintf (out, "%s%s", colour, open[marks]);
                fwrite (text + at, 1, piece, out);
                fprintf (out, "%s%s", close[marks], plain);
            }
            if (nl) {
                if (*at_line_start) fputs (lp, out);
                fputc ('\n', out);
                *at_line_start = 1;
            }
        }
        if (!nl) break;
        at += piece + 1;
    }
}

/* core.quotePath: with it set, which is git's default, a byte outside ASCII
   is written as its octal escape rather than passed through. */
int bgit_quote_path_fully = 1;

/* git quotes a name when a byte of it would not read back as itself: a
   control character, a quote, a backslash — and, unless core.quotePath says
   otherwise, anything outside ASCII. A space only forces it where the caller
   asks, which is what the short status does so that its columns can be told
   apart. */
static int
bgit_quote_needed (const char *path, int spaces)
{
    for (const char *p = path; *p; p++) {
        unsigned char c = (unsigned char) *p;
        if (c < 0x20 || c == 0x7f || c == '"' || c == '\\') return 1;
        if (c >= 0x80 && bgit_quote_path_fully) return 1;
        if (c == ' ' && spaces) return 1;
    }
    return 0;
}

/* The bytes of a name inside the quotes. Returns how much was written. */
static size_t
bgit_quote_body (const char *path, char *buf, size_t at, size_t size)
{
    for (const char *p = path; *p && at + 5 < size; p++) {
        unsigned char c = (unsigned char) *p;
        const char *escape = NULL;
        switch (c) {
        case '"': escape = "\\\""; break;
        case '\\': escape = "\\\\"; break;
        case '\a': escape = "\\a"; break;
        case '\b': escape = "\\b"; break;
        case '\f': escape = "\\f"; break;
        case '\n': escape = "\\n"; break;
        case '\r': escape = "\\r"; break;
        case '\t': escape = "\\t"; break;
        case '\v': escape = "\\v"; break;
        default: break;
        }
        if (escape) {
            at += (size_t) snprintf (buf + at, size - at, "%s", escape);
        } else if (c < 0x20 || c == 0x7f ||
                   (c >= 0x80 && bgit_quote_path_fully)) {
            at += (size_t) snprintf (buf + at, size - at, "\\%03o", c);
        } else {
            buf[at++] = (char) c;
        }
    }
    return at;
}

const char *
bgit_quote_path (const char *path, char *buf, size_t size)
{
    if (!bgit_quote_needed (path, 0)) return path;
    size_t at = 0;
    if (at + 1 < size) buf[at++] = '"';
    at = bgit_quote_body (path, buf, at, size);
    if (at + 2 < size) buf[at++] = '"';
    buf[at] = '\0';
    return buf;
}

const char *
bgit_quote_path_sp (const char *path, char *buf, size_t size)
{
    if (!bgit_quote_needed (path, 1)) return path;
    size_t at = 0;
    if (at + 1 < size) buf[at++] = '"';
    at = bgit_quote_body (path, buf, at, size);
    if (at + 2 < size) buf[at++] = '"';
    buf[at] = '\0';
    return buf;
}

const char *
bgit_quote_two (const char *first, const char *second, char *buf, size_t size)
{
    if (!bgit_quote_needed (first, 0) && !bgit_quote_needed (second, 0)) {
        snprintf (buf, size, "%s%s", first, second);
        return buf;
    }
    size_t at = 0;
    if (at + 1 < size) buf[at++] = '"';
    at = bgit_quote_body (first, buf, at, size);
    at = bgit_quote_body (second, buf, at, size);
    if (at + 2 < size) buf[at++] = '"';
    buf[at] = '\0';
    return buf;
}

/* Read a file in the working tree, following git's view of a symlink: its
   content is the path it points at. */
int
bgit_read_worktree_file (const bgit_repo *repo, const char *path,
                         char **data, size_t *len)
{
    char full[4096];
    if (!repo || !repo->work_tree ||
        snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >=
        (int) sizeof full)
        return -1;
    struct stat st;
    if (lstat (full, &st) < 0) return -1;
    if (S_ISLNK (st.st_mode)) {
        size_t size = (size_t) st.st_size + 1;
        char *target = malloc (size + 1);
        if (!target) return -1;
        ssize_t got = readlink (full, target, size);
        if (got < 0) { free (target); return -1; }
        target[got] = '\0';
        *data = target;
        *len = (size_t) got;
        return 0;
    }
    /* To open a pipe would wait for somebody to write into it. */
    if (!S_ISREG (st.st_mode)) { errno = S_ISDIR (st.st_mode) ? EISDIR : EINVAL; return -1; }
    int fd = open (full, O_RDONLY);
    if (fd < 0) return -1;
    size_t size = (size_t) st.st_size, at = 0;
    char *buf = malloc (size + 1);
    if (!buf) { close (fd); return -1; }
    while (at < size) {
        ssize_t got = read (fd, buf + at, size - at);
        if (got < 0) {
            if (errno == EINTR) continue;
            free (buf);
            close (fd);
            return -1;
        }
        if (!got) break;
        at += (size_t) got;
    }
    close (fd);
    if (bgit_convert_in && S_ISREG (st.st_mode)) {
        unsigned char *content = (unsigned char *) buf;
        bgit_convert_in (full, bgit_convert_flags, &content, &at);
        buf = realloc (content, at + 1);
        if (!buf) { free (content); return -1; }
    }
    buf[at] = '\0';
    *data = buf;
    *len = at;
    return 0;
}

int
bgit_patch_content (bgit_odb *odb, const bgit_repo *repo,
                    const bgit_diff_entry *entry, int side,
                    const bgit_patch_options *options,
                    char **data, size_t *len)
{
    *data = NULL;
    *len = 0;
    const char *sha = side ? entry->new_sha : entry->old_sha;
    /* A path that is not merged may have no file of one side. */
    if (side ? entry->status == 'D' || (!*entry->new_sha && !options->new_from_worktree)
             : (entry->status == 'A' || !*entry->old_sha)) {
        *data = malloc (1);
        if (!*data) return -1;
        (*data)[0] = '\0';
        return 0;
    }
    /* A submodule has no blob. What git shows for one is the line that
       names the commit it points at. */
    if ((side ? entry->new_mode : entry->old_mode) == 0160000) {
        char line[80];
        int here = side ? options->new_from_worktree : options->old_from_worktree;
        int wrote = snprintf (line, sizeof line, "Subproject commit %s%s\n", sha,
                              here && options->dirty ? "-dirty" : "");
        if (wrote < 0 || wrote >= (int) sizeof line) return -1;
        *data = malloc ((size_t) wrote + 1);
        if (!*data) return -1;
        memcpy (*data, line, (size_t) wrote + 1);
        *len = (size_t) wrote;
        return 0;
    }
    const char *name = !side && entry->from ? entry->from : entry->path;
    char full[4096];
    struct stat st;
    /* A file that a sparse checkout leaves out is what the index says. */
    if ((side ? options->new_from_worktree : options->old_from_worktree) &&
        !(snprintf (full, sizeof full, "%s/%s", repo->work_tree, name) <
              (int) sizeof full && lstat (full, &st) < 0 && errno == ENOENT)) {
        if (bgit_read_worktree_file (repo, name, data, len) == 0) return 0;
        fflush (stdout);
        if (errno == EINVAL) fprintf (stderr, "error: %s: unsupported file type\n", name);
        else fprintf (stderr, "error: open(\"%s\"): %s\n", name, strerror (errno));
        fprintf (stderr, "fatal: cannot hash %s\n", name);
        return -1;
    }

    enum bgit_type type;
    unsigned char *content = NULL;
    size_t size = 0;
    if (bgit_odb_read (odb, sha, &type, &content, &size) < 0) return -1;
    *data = (char *) content;
    *len = size;
    return 0;
}

const char *bgit_relative_to;

/* A path as a patch names it: with --relative, what is under the place it is
   relative to is named from there. */
static const char *
bgit_shown_path (const char *path)
{
    size_t off = bgit_relative_to ? strlen (bgit_relative_to) : 0;
    if (off && !strncmp (path, bgit_relative_to, off)) return path + off;
    return path;
}

/* The header lines every changed path starts with. */
static void
bgit_patch_header (FILE *out, bgit_odb *odb, const bgit_diff_entry *entry,
                   const bgit_patch_options *options, int identical)
{
    char quoted[BGIT_QUOTED_PATH];
    const char *name = bgit_quote_path (bgit_shown_path (entry->path),
                                        quoted, sizeof quoted);
    const char *lp = options->line_prefix;
    char from_quoted[BGIT_QUOTED_PATH];
    const char *from = entry->from
        ? bgit_quote_path (bgit_shown_path (entry->from), from_quoted,
                           sizeof from_quoted) : name;
    /* The prefix and the name are one name on this line: where either wants
       quoting, git quotes the pair of them together. */
    char old_side[BGIT_QUOTED_PATH], new_side[BGIT_QUOTED_PATH];
    fprintf (out, "%sdiff --git %s %s\n", lp,
             bgit_quote_two (options->prefix_old,
                             bgit_shown_path (entry->from ? entry->from
                                                          : entry->path),
                             old_side, sizeof old_side),
             bgit_quote_two (options->prefix_new,
                             bgit_shown_path (entry->path), new_side,
                             sizeof new_side));

    int moved = entry->status == 'R' || entry->status == 'C';
    if (moved && entry->old_mode != entry->new_mode) {
        fprintf (out, "%sold mode %06o\n", lp, entry->old_mode);
        fprintf (out, "%snew mode %06o\n", lp, entry->new_mode);
    }
    if (moved) {
        const char *how = entry->status == 'C' ? "copy" : "rename";
        /* The percentage is the score out of git's sixty thousand. */
        fprintf (out, "%ssimilarity index %d%%\n", lp,
                 entry->score * 100 / 60000);
        fprintf (out, "%s%s from %s\n", lp, how, from);
        fprintf (out, "%s%s to %s\n", lp, how, name);
    }
    if (entry->status == 'A')
        fprintf (out, "%snew file mode %06o\n", lp, entry->new_mode);
    else if (entry->status == 'D')
        fprintf (out, "%sdeleted file mode %06o\n", lp, entry->old_mode);
    else if (!moved && entry->old_mode != entry->new_mode) {
        fprintf (out, "%sold mode %06o\n", lp, entry->old_mode);
        fprintf (out, "%snew mode %06o\n", lp, entry->new_mode);
    }
    if (entry->status == 'M' && entry->score)
        fprintf (out, "%sdissimilarity index %d%%\n", lp,
                 entry->score * 100 / BGIT_RENAME_MAX_SCORE);
    if (identical) return;   /* nothing moved but the name or the mode */
    /* What came through two pipes has no id to tell. */
    if (*entry->old_sha && !strncmp (entry->old_sha, entry->new_sha, 39)) return;

    int abbrev = options->abbrev < 0 ? bgit_odb_abbrev_auto (odb) : options->abbrev;
    char old_id[41], new_id[41];
    memset (old_id, '0', sizeof old_id);
    memset (new_id, '0', sizeof new_id);
    old_id[abbrev] = new_id[abbrev] = '\0';
    if (entry->status != 'A') bgit_odb_abbrev (odb, entry->old_sha, abbrev, old_id);
    if (entry->status != 'D') bgit_odb_abbrev (odb, entry->new_sha, abbrev, new_id);
    fprintf (out, "%sindex %s..%s", lp, old_id, new_id);
    if ((entry->status == 'M' || moved) &&
        entry->old_mode == entry->new_mode)
        fprintf (out, " %06o", entry->new_mode);
    fputc ('\n', out);
}

/* Put out a header that was waiting for something to go under it, or for
   its colours. */
static void
bgit_patch_held (FILE *out, char **held, size_t len,
                 const bgit_patch_options *options)
{
    if (!*held) return;
    size_t prefix = strlen (options->line_prefix);
    if (!options->paint) fwrite (*held, 1, len, out);
    else for (const char *line = *held, *end = line + len; line < end;) {
        const char *nl = memchr (line, '\n', (size_t) (end - line));
        if (!nl) nl = end;
        fwrite (line, 1, prefix, out);
        bgit_paint_text (out, options->paint->meta, line + prefix,
                         (size_t) (nl - line) - prefix);
        fputc ('\n', out);
        line = nl + (nl < end);
    }
    free (*held);
    *held = NULL;
}

static void
bgit_patch_range (FILE *out, size_t start, size_t count)
{
    if (count == 1) fprintf (out, "%zu", start + 1);
    else fprintf (out, "%zu,%zu", count ? start + 1 : start, count);
}

static void
bgit_patch_line (FILE *out, const bgit_patch_options *options, char sign,
                 const bgit_xdiff_file *file, size_t index, int blank_end, int whole)
{
    if (options->lines && sign != ' ')
        bgit_moved_keep (options->lines, sign, file->lines[index], file->lengths[index],
                         blank_end, whole && file->missing_newline && index + 1 == file->n);
    else {
        fputs (options->line_prefix, out);
        bgit_paint_line (out, options->paint, sign == '+' ? 1 : sign == '-' ? 2 : 4,
                         sign, file->lines[index], file->lengths[index], blank_end);
        fputc ('\n', out);
    }
    if (file->missing_newline && index + 1 == file->n)
        fprintf (out, "%s%s\\ No newline at end of file%s\n",
                 options->line_prefix,
                 options->paint ? options->paint->context : "",
                 options->paint ? BGIT_PAINT_END : "");
}

/* What git calls base85: four bytes as five characters, the first one the
   most significant digit. */
static void
bgit_base85_line (FILE *out, const unsigned char *data, size_t len)
{
    static const char digits[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";
    fputc (len <= 26 ? (int) ('A' + len - 1) : (int) ('a' + len - 27), out);
    for (size_t at = 0; at < len; at += 4) {
        unsigned long value = 0;
        char shown[5];
        for (size_t i = 0; i < 4; i++)
            value = value << 8 | (at + i < len ? data[at + i] : 0);
        for (int i = 4; i >= 0; i--) { shown[i] = digits[value % 85]; value /= 85; }
        fwrite (shown, 1, sizeof shown, out);
    }
    fputc ('\n', out);
}

static int
bgit_patch_deflate (const unsigned char *data, size_t len, unsigned char **out,
                    size_t *out_len)
{
    uLongf size = compressBound ((uLong) len);
    *out = malloc (size);
    if (!*out) return -1;
    if (compress2 (*out, &size, data, (uLong) len, Z_BEST_SPEED) != Z_OK) {
        free (*out);
        *out = NULL;
        return -1;
    }
    *out_len = (size_t) size;
    return 0;
}

/* One direction of a binary change: what TO holds, whole or as what has to
   be done to FROM, whichever is the shorter once deflated. */
static int
bgit_patch_binary (FILE *out, const char *lp, const char *from, size_t from_len,
                   const char *to, size_t to_len)
{
    unsigned char *whole = NULL, *delta = NULL, *packed = NULL;
    size_t whole_len = 0, delta_len = 0, packed_len = 0;
    if (bgit_patch_deflate ((const unsigned char *) to, to_len, &whole, &whole_len) < 0)
        return -1;
    if (from_len && to_len) {
        bgit_delta_index *index =
            bgit_delta_index_create ((const unsigned char *) from, from_len);
        if (index && bgit_delta_create (index, (const unsigned char *) to, to_len,
                                        whole_len, &delta, &delta_len) == 0 &&
            bgit_patch_deflate (delta, delta_len, &packed, &packed_len) == 0 &&
            packed_len >= whole_len) {
            free (packed);
            packed = NULL;
        }
        bgit_delta_index_free (index);
        free (delta);
    }
    const unsigned char *data = packed ? packed : whole;
    size_t len = packed ? packed_len : whole_len;
    if (packed) fprintf (out, "%sdelta %zu\n", lp, delta_len);
    else fprintf (out, "%sliteral %zu\n", lp, to_len);
    for (size_t at = 0; at < len; at += 52) {
        fputs (lp, out);
        bgit_base85_line (out, data + at, len - at < 52 ? len - at : 52);
    }
    fprintf (out, "%s\n", lp);
    free (whole);
    free (packed);
    return 0;
}

/* A symlink, a file and a submodule are different kinds of thing, so a path
   that changed from one to another is shown as a deletion and an addition. */
static int
bgit_mode_kind (uint32_t mode)
{
    return mode == 0120000 ? 1 : mode == 0160000 ? 2 : 0;
}

/* One run of removed and added lines, compared word by word. Each word only
   one side has is bracketed, and what lies between a side's words comes out
   with that side; where nothing was added, the removal is all there is to
   say. */
static void
bgit_word_run (FILE *out, const bgit_patch_options *options,
               const regex_t *word, const bgit_xdiff_file *old_file, size_t old_from, size_t old_to,
               const bgit_xdiff_file *new_file, size_t new_from, size_t new_to,
               int *at_line_start)
{
    bgit_word_side minus, plus;
    memset (&minus, 0, sizeof minus);
    memset (&plus, 0, sizeof plus);
    minus.word = plus.word = word;
    int ok = 1;
    for (size_t k = old_from; ok && k < old_to; k++)
        if (bgit_word_side_add (&minus, old_file->lines[k],
                                old_file->lengths[k]) < 0 ||
            bgit_word_side_add (&minus, "\n", 1) < 0)
            ok = 0;
    for (size_t k = new_from; ok && k < new_to; k++)
        if (bgit_word_side_add (&plus, new_file->lines[k],
                                new_file->lengths[k]) < 0 ||
            bgit_word_side_add (&plus, "\n", 1) < 0)
            ok = 0;
    if (ok && (bgit_word_side_split (&minus) < 0 ||
               bgit_word_side_split (&plus) < 0))
        ok = 0;

    if (ok && !plus.len) {
        if (minus.len)
            bgit_word_write (out, options, '-', minus.text, minus.len,
                             at_line_start);
        bgit_word_side_release (&minus);
        bgit_word_side_release (&plus);
        return;
    }

    size_t minus_len = 0, plus_len = 0;
    char *minus_lines = ok ? bgit_word_side_lines (&minus, &minus_len) : NULL;
    char *plus_lines = ok ? bgit_word_side_lines (&plus, &plus_len) : NULL;
    bgit_xdiff_file old_words, new_words;
    bgit_xdiff_result words;
    memset (&old_words, 0, sizeof old_words);
    memset (&new_words, 0, sizeof new_words);
    memset (&words, 0, sizeof words);
    bgit_xdiff_change *runs = NULL;
    size_t n_runs = 0;
    if (ok && minus_lines && plus_lines &&
        bgit_xdiff_load (&old_words, minus_lines, minus_len) == 0 &&
        bgit_xdiff_load (&new_words, plus_lines, plus_len) == 0 &&
        bgit_xdiff_opts (&old_words, &new_words, 0,
                         BGIT_XDIFF_TRIM_TAIL, &words) == 0)
        bgit_xdiff_changes (&words, old_words.n, new_words.n, &runs, &n_runs);

    size_t current = 0;
    for (size_t r = 0; r < n_runs; r++) {
        size_t start;
        if (runs[r].new_count)
            start = plus.words[runs[r].new_start].begin;
        else if (runs[r].new_start)
            start = plus.words[runs[r].new_start - 1].end;
        else start = 0;
        if (start > current)
            bgit_word_write (out, options, ' ', plus.text + current,
                             start - current, at_line_start);
        if (runs[r].old_count) {
            size_t from = minus.words[runs[r].old_start].begin;
            size_t to = minus.words[runs[r].old_start +
                                    runs[r].old_count - 1].end;
            bgit_word_write (out, options, '-', minus.text + from,
                             to - from, at_line_start);
        }
        if (runs[r].new_count) {
            size_t from = plus.words[runs[r].new_start].begin;
            size_t to = plus.words[runs[r].new_start +
                                   runs[r].new_count - 1].end;
            bgit_word_write (out, options, '+', plus.text + from,
                             to - from, at_line_start);
            current = to;
        } else current = start;
    }
    if (plus.len > current)
        bgit_word_write (out, options, ' ', plus.text + current,
                         plus.len - current, at_line_start);

    free (runs);
    bgit_xdiff_result_release (&words);
    bgit_xdiff_release (&old_words);
    bgit_xdiff_release (&new_words);
    free (minus_lines);
    free (plus_lines);
    bgit_word_side_release (&minus);
    bgit_word_side_release (&plus);
}

/* ---- files that are not text -------------------------------------------- */

/* Four bytes are five of these, the most significant first; a line holds up to
   52 bytes and begins with a letter for how many. */
static const char bgit_base85[] =
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    "!#$%&()*+-;<=>?@^_`{|}~";

#define BGIT_BINARY_LINE 52

int
bgit_binary_read (const char **text, const char *end, long *number,
                  unsigned char **data, size_t *len, int *is_delta)
{
    const char *at = *text, *nl = memchr (at, '\n', (size_t) (end - at));
    unsigned char *packed = NULL;
    size_t n = 0, cap = 0, used = 0;
    unsigned long long size = 0;
    *data = NULL;
    if (!nl) return -1;
    *is_delta = !strncmp (at, "delta ", 6);
    if (!*is_delta && strncmp (at, "literal ", 8)) return -1;
    at += *is_delta ? 6 : 8;
    if (at == nl) return -1;
    for (; at < nl && *at != '\r'; at++) {
        if (*at < '0' || *at > '9' || size > SIZE_MAX / 20) return -1;
        size = size * 10 + (unsigned) (*at - '0');
    }
    for (;;) {
        at = nl + 1;
        ++*number;
        nl = at < end ? memchr (at, '\n', (size_t) (end - at)) : NULL;
        size_t width = nl ? (size_t) (nl - at) : (size_t) (end - at);
        if (width && at[width - 1] == '\r') width--;
        if (!width) break;
        size_t bytes = *at >= 'A' && *at <= 'Z' ? (size_t) (*at - 'A' + 1)
                       : *at >= 'a' && *at <= 'z' ? (size_t) (*at - 'a' + 27) : 0;
        if (!nl || !bytes || width != 1 + (bytes + 3) / 4 * 5) goto wrong;
        if (n + BGIT_BINARY_LINE > cap) {
            cap = cap ? cap * 2 : 4096;
            unsigned char *grown = realloc (packed, cap);
            if (!grown) goto wrong;
            packed = grown;
        }
        for (size_t i = 0; i < bytes; i += 4) {
            uint64_t word = 0;
            for (size_t k = 0; k < 5; k++) {
                char digit = at[1 + i / 4 * 5 + k];
                const char *found = digit ? strchr (bgit_base85, digit) : NULL;
                if (!found) goto wrong;
                word = word * 85 + (uint64_t) (found - bgit_base85);
            }
            if (word > UINT32_MAX) goto wrong;
            for (size_t k = 0; k < 4 && i + k < bytes; k++) packed[n++] = word >> (24 - 8 * k);
        }
    }
    if (!n || bgit_pack_inflate (packed, n, size < 1 << 24 ? size : 1 << 24, data, len, &used) < 0 ||
        *len != size || used != n)
        goto wrong;
    free (packed);
    *text = nl ? nl + 1 : end;
    ++*number;
    return 0;
wrong:
    free (packed);
    free (*data);
    *data = NULL;
    return -1;
}

/* The two names above what changed. */
static void
bgit_patch_names (FILE *out, const bgit_diff_entry *entry, const bgit_patch_options *options)
{
    const char *lp = options->line_prefix;
    const char *meta = options->paint ? options->paint->meta : "";
    const char *plain = options->paint ? BGIT_PAINT_END : "";
    /* The prefix and the name are quoted together, and a name with a
       space in it ends in a tab so that the two can be told apart —
       both of which git does here. */
    char old_side[BGIT_QUOTED_PATH], new_side[BGIT_QUOTED_PATH];
    /* A rename's old side is named where it used to live. */
    const char *from = bgit_quote_two (options->prefix_old,
                                       bgit_shown_path (entry->from
                                                        ? entry->from
                                                        : entry->path),
                                       old_side, sizeof old_side);
    const char *name = bgit_quote_two (options->prefix_new,
                                       bgit_shown_path (entry->path),
                                       new_side, sizeof new_side);
    if (entry->status == 'A')
        fprintf (out, "%s%s--- /dev/null%s\n", lp, meta, plain);
    else
        fprintf (out, "%s%s--- %s%s%s\n", lp, meta, from, plain,
                 strchr (from, ' ') ? "\t" : "");
    if (entry->status == 'D')
        fprintf (out, "%s%s+++ /dev/null%s\n", lp, meta, plain);
    else
        fprintf (out, "%s%s+++ %s%s%s\n", lp, meta, name, plain,
                 strchr (name, ' ') ? "\t" : "");
}

/* How many lines a side of a rewritten file has. */
static void
bgit_patch_all (FILE *out, char sign, size_t n)
{
    fprintf (out, n == 1 ? " %c1" : n ? " %c1,%zu" : " %c0,0", sign, n);
}

/* A change that leaves little of a file: all lines of one side, then the other. */
static void
bgit_patch_rewrite (FILE *out, const bgit_diff_entry *entry, const bgit_patch_options *options,
                    const bgit_xdiff_file *old_file, const bgit_xdiff_file *new_file)
{
    const char *lp = options->line_prefix;
    bgit_patch_options named = *options;
    /* git does not turn these two round for -R, though it does above them. */
    if (options->turned) {
        named.prefix_old = options->prefix_new;
        named.prefix_new = options->prefix_old;
    }
    bgit_patch_names (out, entry, &named);
    fprintf (out, "%s%s@@", lp, options->paint ? options->paint->frag : "");
    if (options->headers_only) fputs (" -?,?", out);
    else bgit_patch_all (out, '-', old_file->n);
    bgit_patch_all (out, '+', new_file->n);
    fprintf (out, " @@%s\n", options->paint ? BGIT_PAINT_END : "");
    size_t blanks = bgit_trailing_blanks (new_file), were = bgit_trailing_blanks (old_file);
    size_t blank_from = blanks > were && (!options->headers_only || old_file->n < were + 1)
                        ? new_file->n - blanks : new_file->n;
    for (size_t i = 0; !options->headers_only && i < old_file->n; i++)
        bgit_patch_line (out, options, '-', old_file, i, 0, 1);
    for (size_t i = 0; i < new_file->n; i++)
        bgit_patch_line (out, options, '+', new_file, i, i >= blank_from, 1);
}

static int
bgit_patch_single (FILE *out, bgit_odb *odb, const bgit_repo *repo,
                   const bgit_diff_entry *entry, const bgit_patch_options *options)
{
    struct bgit_diff_rule rules[2];
    bgit_diff_side sides[2];
    const regex_t *word;
    bgit_diff_rules_of (entry, rules);
    bgit_patch_sides (entry, options, sides);
    if (bgit_word_pattern (options, rules, &word) < 0) return -1;
    char *old_data = NULL, *new_data = NULL;
    size_t old_len = 0, new_len = 0;
    if (bgit_patch_content (odb, repo, entry, 0, options, &old_data, &old_len) < 0)
        return -1;
    if (bgit_patch_content (odb, repo, entry, 1, options, &new_data, &new_len) < 0) {
        free (old_data);
        return -1;
    }

    int identical = entry->status != 'A' && entry->status != 'D' &&
                    !strcmp (entry->old_sha, entry->new_sha);
    int old_text = bgit_patch_as_text (options, &rules[0], &sides[0], &old_data, &old_len);
    int new_text = old_text < 0 ? -1 : bgit_patch_as_text (options, &rules[1], &sides[1],
                                                           &new_data, &new_len);
    if (new_text < 0) {
        free (old_data);
        free (new_data);
        return -1;
    }
    bgit_xdiff_headings = rules[0].headings ? rules[0].headings : rules[1].headings;
    bgit_xdiff_file old_file, new_file;
    memset (&new_file, 0, sizeof new_file);
    if (bgit_patch_load (&old_file, old_data, old_len, options, &rules[0], old_text) < 0 ||
        bgit_patch_load (&new_file, new_data, new_len, options, &rules[1], new_text) < 0) {
        bgit_xdiff_release (&old_file);
        free (old_data);
        free (new_data);
        return -1;
    }
    /* A patch that holds the change itself names both sides in full. */
    int binary = old_file.binary || new_file.binary;
    bgit_patch_options whole = *options;
    if (binary && options->binary) whole.abbrev = 40;
    /* A path that was added, deleted, renamed or given a new mode has
       something to say whatever its diff comes to, so its header goes out
       now. Any other header waits until there is a line to put under it:
       overlook enough whitespace and there may be none, and then git says
       nothing about the path at all. */
    int must_show = entry->status != 'M' || entry->old_mode != entry->new_mode || entry->score;
    char *held = NULL;
    size_t held_len = 0;
    FILE *holder = must_show && !options->paint
                   ? NULL : open_memstream (&held, &held_len);
    bgit_patch_header (holder ? holder : out, odb, entry, &whole, identical);
    if (holder) fclose (holder);
    if (must_show) bgit_patch_held (out, &held, held_len, options);
    if ((identical && !options->dirty) || (options->headers_only && entry->status == 'D')) {
        free (held);
        bgit_xdiff_release (&old_file);
        bgit_xdiff_release (&new_file);
        free (old_data);
        free (new_data);
        return 0;
    }

    const char *lp = options->line_prefix;
    /* Two versions with nothing in them, of which one is not there. */
    if (binary && !old_len && !new_len) {
        free (held);
        bgit_xdiff_release (&old_file);
        bgit_xdiff_release (&new_file);
        free (old_data);
        free (new_data);
        return 0;
    }
    if (binary && options->binary) {
        bgit_patch_held (out, &held, held_len, options);
        fprintf (out, "%sGIT binary patch\n", lp);
        int bad = bgit_patch_binary (out, lp, old_data, old_len, new_data, new_len) < 0 ||
                  bgit_patch_binary (out, lp, new_data, new_len, old_data, old_len) < 0;
        bgit_xdiff_release (&old_file);
        bgit_xdiff_release (&new_file);
        free (old_data);
        free (new_data);
        return bad ? -1 : 0;
    }
    if (binary) {
        char quoted[BGIT_QUOTED_PATH];
        char from_quoted[BGIT_QUOTED_PATH];
        const char *name = bgit_quote_two (options->prefix_new,
                                           bgit_shown_path (entry->path),
                                           quoted, sizeof quoted);
        const char *from = bgit_quote_two (options->prefix_old,
                                           bgit_shown_path (entry->from
                                                            ? entry->from
                                                            : entry->path),
                                           from_quoted, sizeof from_quoted);
        bgit_patch_held (out, &held, held_len, options);
        fprintf (out, "%sBinary files %s and %s differ\n", lp,
                 entry->status == 'A' ? "/dev/null" : from,
                 entry->status == 'D' ? "/dev/null" : name);
        bgit_xdiff_release (&old_file);
        bgit_xdiff_release (&new_file);
        free (old_data);
        free (new_data);
        return 0;
    }

    /* A file that was rewritten is shown so: all that was, and all that is. */
    if (entry->status == 'M' && entry->score) {
        bgit_patch_rewrite (out, entry, options, &old_file, &new_file);
        bgit_xdiff_release (&old_file);
        bgit_xdiff_release (&new_file);
        free (held);
        free (old_data);
        free (new_data);
        return 0;
    }

    bgit_xdiff_result result;
    int diff_flags = bgit_patch_flags (options, &rules[0]);
    bgit_xdiff_anchors = options->anchors;
    int failed = bgit_xdiff_full (&old_file, &new_file, options->context,
                                  options->inter_context, diff_flags, &result) < 0;
    bgit_xdiff_anchors = NULL;
    if (failed) {
        bgit_xdiff_release (&old_file);
        bgit_xdiff_release (&new_file);
        free (held);
        free (old_data);
        free (new_data);
        return -1;
    }

    const bgit_patch_paint *paint = options->paint;
    const char *plain = paint ? BGIT_PAINT_END : "";
    if (result.n_hunks) {
        bgit_patch_held (out, &held, held_len, options);
        bgit_patch_names (out, entry, options);
    }

    /* From where the added lines are blank ones at the end of the file. */
    size_t blanks = paint ? bgit_trailing_blanks (&new_file) : 0;
    size_t old_blanks = paint ? bgit_trailing_blanks (&old_file) : 0;
    size_t blank_from = blanks > old_blanks ? new_file.n - blanks : new_file.n;
    for (size_t h = 0; h < result.n_hunks; h++) {
        const bgit_xdiff_hunk *hunk = &result.hunks[h];
        fprintf (out, "%s%s@@ -", lp, paint ? paint->frag : "");
        bgit_patch_range (out, hunk->old_start, hunk->old_count);
        fprintf (out, " +");
        bgit_patch_range (out, hunk->new_start, hunk->new_count);
        fprintf (out, " @@%s", plain);
        const char *text = NULL;
        size_t length = 0;
        /* Each hunk looks as far up as it needs to, and two hunks inside the
           same definition both name it, as git's headers do. */
        long line = bgit_xdiff_function (&old_file, (long) hunk->old_start - 1,
                                         -1, &text, &length);
        if (line >= 0 && length) {
            fputs (paint ? paint->context : "", out);
            fprintf (out, " %s%s", plain, paint ? paint->func : "");
            fwrite (text, 1, length, out);
            fputs (plain, out);
        }
        fputc ('\n', out);

        size_t i = hunk->old_start, j = hunk->new_start;
        size_t end_old = i + hunk->old_count, end_new = j + hunk->new_count;
        if (options->word_diff) {
            /* git takes the words a run of changed lines at a time: a line
               of context is put out as it stands, and the removed and added
               lines between two of them make one comparison of their own,
               so nothing can drift across a line that did not change. */
            int porcelain = options->word_diff == 2;
            int at_line_start = 1;
            while (i < end_old || j < end_new) {
                int changed = (i < end_old && result.old_changed[i]) ||
                              (j < end_new && result.new_changed[j]);
                if (!changed) {
                    /* A line nothing happened to stands as it is, as the new
                       side has it — which is the side git shows, and only
                       tells the two apart where whitespace is overlooked. In
                       the porcelain it keeps the leading space even when
                       there is nothing after it, unlike a word that comes
                       out empty. */
                    if (porcelain) {
                        const char *text = new_file.lines[j];
                        size_t len = new_file.lengths[j];
                        int cr = paint && len && text[len - 1] == '\r';
                        fprintf (out, "%s%s ", lp, paint ? paint->context : "");
                        fwrite (text, 1, len - (size_t) cr, out);
                        fprintf (out, "%s%s\n%s~\n", plain, cr ? "\r" : "", lp);
                        at_line_start = 1;
                    } else if (paint) {
                        fputs (lp, out);
                        if (new_file.lengths[j])
                            bgit_paint_text (out, paint->context,
                                             new_file.lines[j],
                                             new_file.lengths[j]);
                        fputc ('\n', out);
                        at_line_start = 1;
                    } else {
                        bgit_word_write (out, options, ' ',
                                         new_file.lines[j], new_file.lengths[j],
                                         &at_line_start);
                        bgit_word_write (out, options, ' ', "\n", 1,
                                         &at_line_start);
                    }
                    i++;
                    j++;
                    continue;
                }
                size_t from_old = i, from_new = j;
                while (i < end_old && result.old_changed[i]) i++;
                while (j < end_new && result.new_changed[j]) j++;
                bgit_word_run (out, options, word, &old_file, from_old, i,
                               &new_file, from_new, j, &at_line_start);
            }
            /* A hunk ends on a line of its own, even where the last thing
               written did not end one. */
            if (!at_line_start) fputc ('\n', out);
            continue;
        }
        while (i < end_old || j < end_new) {
            int changed = (i < end_old && result.old_changed[i]) ||
                          (j < end_new && result.new_changed[j]);
            if (!changed) {
                /* The new side's copy of a line nothing happened to: with
                   whitespace overlooked the two can differ, and git shows
                   this one. */
                bgit_patch_line (out, options, ' ', &new_file, j, 0, 0);
                i++;
                j++;
                continue;
            }
            while (i < end_old && result.old_changed[i])
                bgit_patch_line (out, options, '-', &old_file, i++, 0, 0);
            for (; j < end_new && result.new_changed[j]; j++)
                bgit_patch_line (out, options, '+', &new_file, j,
                                 j >= blank_from &&
                                 i + (hunk->old_count != 0) >
                                 old_file.n - old_blanks, 0);
        }
    }

    bgit_xdiff_result_release (&result);
    bgit_xdiff_release (&old_file);
    bgit_xdiff_release (&new_file);
    free (held);
    free (old_data);
    free (new_data);
    return 0;
}

/* How many of how many changes have been shown to a command. */
struct bgit_patch_count { size_t number, all; };

/* A change as a command writes it, if there is one for it: 1, else 0, or -1. */
static int
bgit_patch_by_command (bgit_odb *odb, const bgit_repo *repo, const bgit_diff_entry *entry,
                       const bgit_patch_options *options, struct bgit_patch_count *count,
                       int nowhere)
{
    if (!options->external || !bgit_diff_external) return 0;
    struct bgit_diff_rule rule;
    bgit_diff_side sides[2];
    char *data[2] = { NULL, NULL }, *said = NULL, *from_first = NULL;
    size_t len[2] = { 0, 0 }, said_len = 0;
    const char *old_name = entry->from ? entry->from : entry->path;
    const char *name = bgit_shown_path (old_name);
    int moved = entry->from && strcmp (entry->from, entry->path);
    bgit_diff_rule_of (old_name, 0100644, &rule);
    if (entry->status == 'U')
        return bgit_diff_external (&rule, name, NULL, data, len, NULL, NULL,
                                   ++count->number, count->all, nowhere);
    /* Asked first without its versions, which may be long. */
    if (!bgit_diff_external (&rule, NULL, NULL, NULL, NULL, NULL, NULL, 0, 0, nowhere))
        return 0;
    bgit_patch_sides (entry, options, sides);
    int done = bgit_patch_content (odb, repo, entry, 0, options, &data[0], &len[0]) < 0 ||
               bgit_patch_content (odb, repo, entry, 1, options, &data[1], &len[1]) < 0
               ? -1 : 0;
    if (!done && moved) {
        /* What stands under the first line of its head. */
        bgit_patch_options plain = *options;
        plain.paint = NULL;
        plain.line_prefix = "";
        if (options->binary) {
            struct bgit_diff_rule rules[2];
            bgit_xdiff_file file;
            bgit_diff_rules_of (entry, rules);
            for (int i = 0; i < 2; i++)
                if (bgit_patch_load (&file, data[i], len[i], options, &rules[i], 0) == 0) {
                    if (file.binary) plain.abbrev = 40;
                    bgit_xdiff_release (&file);
                }
        }
        FILE *head = open_memstream (&said, &said_len);
        if (head) {
            bgit_patch_header (head, odb, entry, &plain,
                               !strcmp (entry->old_sha, entry->new_sha));
            if (fclose (head) == 0 && (from_first = strchr (said, '\n'))) from_first++;
        }
    }
    if (!done)
        done = bgit_diff_external (&rule, name, sides, data, len,
                                   moved ? bgit_shown_path (entry->path) : NULL, from_first,
                                   count->number + 1, count->all, nowhere);
    if (done > 0) count->number++;
    free (data[0]);
    free (data[1]);
    free (said);
    return done;
}

static int
bgit_patch_one (FILE *out, bgit_odb *odb, const bgit_repo *repo,
                const bgit_diff_entry *entry, const bgit_patch_options *options,
                struct bgit_patch_count *count)
{
    if (entry->status != 'T') {
        int done = bgit_patch_by_command (odb, repo, entry, options, count, 0);
        if (done) return done < 0 ? -1 : 0;
    }
    if (entry->status == 'U') {
        fprintf (out, "%s* Unmerged path %s\n", options->line_prefix, entry->path);
        return 0;
    }
    bgit_patch_options module;
    if (entry->status != 'T' &&
        ((entry->status != 'A' && entry->old_mode == 0160000) ||
         (entry->status != 'D' && entry->new_mode == 0160000))) {
        int dirt = entry->status != 'A' && entry->status != 'D' &&
                   (options->new_from_worktree || options->old_from_worktree)
                   ? bgit_submodule_state (repo, entry->path) : 0;
        if (options->submodule)
            return options->submodule (options->submodule_ctx, out, entry, options, dirt);
        module = *options;
        module.dirty = dirt != 0;
        options = &module;
    }
    if (entry->status == 'T') {
        bgit_diff_entry removed = *entry, added = *entry;
        removed.status = 'D';
        added.status = 'A';
        /* A link can hold the same bytes as the file, and both ids are shown. */
        *removed.new_sha = *added.old_sha = '\0';
        return bgit_patch_one (out, odb, repo, &removed, options, count) < 0 ||
               bgit_patch_one (out, odb, repo, &added, options, count) < 0 ? -1 : 0;
    }
    int bad = bgit_patch_single (out, odb, repo, entry, options);
    bgit_xdiff_headings = NULL;
    return bad;
}

int
bgit_patch_write (FILE *out, bgit_odb *odb, const bgit_repo *repo,
                  const bgit_diff_entry *entries, size_t n,
                  const bgit_patch_options *options)
{
    struct bgit_patch_count count = { 0, n };
    int bad = 0;
    fflush (out);
    if (options->moved && options->paint) {
        struct bgit_moved moved;
        bgit_patch_options kept = *options;
        char *body = NULL;
        size_t len = 0;
        memset (&moved, 0, sizeof moved);
        if (!(moved.body = open_memstream (&body, &len))) return -1;
        kept.lines = &moved;
        for (size_t i = 0; i < n && !bad; i++)
            bad = bgit_patch_one (moved.body, odb, repo, &entries[i], &kept, &count) < 0;
        if (fclose (moved.body) == EOF || moved.failed ||
            bgit_moved_find (&moved, options->moved, options->moved_spaces) < 0)
            bad = 1;
        if (options->moved == BGIT_MOVED_DIMMED) bgit_moved_dim (&moved);
        if (body) bgit_moved_write (out, &moved, body, len, options);
        free (body);
        free (moved.lines);
        free (moved.texts);
        return bad ? -1 : 0;
    }
    for (size_t i = 0; i < n && !bad; i++)
        bad = bgit_patch_one (out, odb, repo, &entries[i], options, &count) < 0;
    return bad ? -1 : 0;
}

int
bgit_patch_ask (bgit_odb *odb, const bgit_repo *repo, const bgit_diff_entry *entries,
                size_t n, const bgit_patch_options *options)
{
    struct bgit_patch_count count = { 0, n };
    for (size_t i = 0; i < n; i++)
        if (bgit_patch_by_command (odb, repo, &entries[i], options, &count, 1) < 0) return -1;
    return 0;
}

int
bgit_diffstat (bgit_odb *odb, const bgit_repo *repo,
               const bgit_diff_entry *entries, size_t n,
               const bgit_patch_options *options, bgit_diffstat_entry **out,
               size_t *n_out)
{
    bgit_diffstat_entry *stats = calloc (n ? n : 1, sizeof *stats);
    if (!stats) return -1;
    size_t kept = 0;
    for (size_t i = 0; i < n; i++) {
        bgit_diffstat_entry *stat = &stats[kept++];
        memset (stat, 0, sizeof *stat);
        stat->entry = &entries[i];
        if (entries[i].status == 'U') continue;
        struct bgit_diff_rule rules[2];
        bgit_diff_rules_of (&entries[i], rules);
        if (entries[i].status != 'A' && entries[i].status != 'D' &&
            !strcmp (entries[i].old_sha, entries[i].new_sha)) {
            /* Another name or mode counts as nothing, but a binary file is
               still called one. */
            char *data = NULL;
            size_t len = 0;
            if (bgit_patch_content (odb, repo, &entries[i], 0, options, &data, &len) == 0) {
                bgit_xdiff_file file;
                bgit_xdiff_load (&file, data, len);
                stat->binary = rules[0].binary < 0 ? file.binary : rules[0].binary;
                /* A file on disk was not known to be the same before it was read. */
                if (stat->binary && (options->new_from_worktree || options->old_from_worktree))
                    stat->added = stat->removed = len;
                bgit_xdiff_release (&file);
            }
            free (data);
            continue;
        }
        char *old_data = NULL, *new_data = NULL;
        size_t old_len = 0, new_len = 0;
        if (bgit_patch_content (odb, repo, &entries[i], 0, options,
                                &old_data, &old_len) < 0 ||
            bgit_patch_content (odb, repo, &entries[i], 1, options,
                                &new_data, &new_len) < 0) {
            free (old_data);
            free (stats);
            return -1;
        }
        bgit_xdiff_file old_file, new_file;
        /* What is binary is counted in bytes, --text or not. */
        bgit_patch_options counting = *options;
        counting.text = 0;
        bgit_patch_load (&old_file, old_data, old_len, &counting, &rules[0], 0);
        bgit_patch_load (&new_file, new_data, new_len, &counting, &rules[1], 0);
        if (old_file.binary || new_file.binary) {
            stat->binary = 1;
            stat->removed = old_len;
            stat->added = new_len;
        } else if (entries[i].status == 'M' && entries[i].score) {
            stat->removed = old_file.n;
            stat->added = new_file.n;
        } else {
            bgit_xdiff_result result;
            int diff_flags = bgit_patch_flags (options, &rules[0]);
            bgit_xdiff_anchors = options->anchors;
            if (bgit_xdiff_full (&old_file, &new_file, options->context,
                                 options->inter_context, diff_flags,
                                 &result) == 0) {
                stat->added = result.added;
                stat->removed = result.removed;
                bgit_xdiff_result_release (&result);
            }
            bgit_xdiff_anchors = NULL;
            /* A path git calls modified whose diff says nothing after all —
               which is what overlooking whitespace can leave — is not in
               the stat at all. An added, deleted or renamed path is, and so
               is a mode change, empty though its diff may be. */
            if (entries[i].status == 'M' && !stat->added && !stat->removed &&
                entries[i].old_mode == entries[i].new_mode)
                kept--;
        }
        bgit_xdiff_release (&old_file);
        bgit_xdiff_release (&new_file);
        free (old_data);
        free (new_data);
    }
    *out = stats;
    *n_out = kept;
    return 0;
}

/* ---- what whitespace may look like ------------------------------------- */

unsigned (*bgit_space_rule_for) (const char *path);

static const struct { const char *name; unsigned bits; } bgit_space_names[] = {
    { "trailing-space", BGIT_SPACE_END | BGIT_SPACE_EOF },
    { "space-before-tab", BGIT_SPACE_BEFORE_TAB },
    { "indent-with-non-tab", BGIT_SPACE_NO_TAB },
    { "cr-at-eol", BGIT_SPACE_CR },
    { "blank-at-eol", BGIT_SPACE_END },
    { "blank-at-eof", BGIT_SPACE_EOF },
    { "tab-in-indent", BGIT_SPACE_TAB },
};

int
bgit_space_rule (const char *text, unsigned *out)
{
    unsigned rule = BGIT_SPACE_USUAL;
    while (*(text += strspn (text, ", \t\n\r"))) {
        size_t len = strcspn (text, ",");
        const char *word = text;
        text += len;
        int off = *word == '-';
        word += off;
        len -= (size_t) off;
        if (!len) continue;
        if (len >= 9 && !strncmp (word, "tabwidth=", 9)) {
            int width = atoi (word + 9);
            if (width > 0 && width <= (int) BGIT_SPACE_WIDTH)
                rule = (rule & ~BGIT_SPACE_WIDTH) | (unsigned) width;
            else {
                fflush (stdout);
                fprintf (stderr, "warning: tabwidth %.*s out of range\n", (int) len - 9, word + 9);
            }
        }
        /* The beginning of a name is enough; the first that fits is meant. */
        for (size_t i = 0; i < sizeof bgit_space_names / sizeof *bgit_space_names; i++)
            if (!strncmp (bgit_space_names[i].name, word, len)) {
                if (off) rule &= ~bgit_space_names[i].bits;
                else rule |= bgit_space_names[i].bits;
                break;
            }
    }
    *out = rule;
    return (rule & BGIT_SPACE_TAB) && (rule & BGIT_SPACE_NO_TAB) ? -1 : 0;
}

unsigned
bgit_space_check (const char *line, size_t len, unsigned rule)
{
    unsigned found = 0;
    size_t end = len, from = 0, i;
    if ((rule & BGIT_SPACE_CR) && end && line[end - 1] == '\r') end--;
    if (rule & BGIT_SPACE_END)
        while (end && bgit_is_space (line[end - 1])) {
            end--;
            found |= BGIT_SPACE_END;
        }
    /* FROM is where the spaces at hand began. */
    for (i = 0; i < end && (line[i] == ' ' || line[i] == '\t'); i++) {
        if (line[i] == ' ') continue;
        if ((rule & BGIT_SPACE_BEFORE_TAB) && from < i) found |= BGIT_SPACE_BEFORE_TAB;
        else if (rule & BGIT_SPACE_TAB) found |= BGIT_SPACE_TAB;
        from = i + 1;
    }
    if ((rule & BGIT_SPACE_NO_TAB) && i - from >= (rule & BGIT_SPACE_WIDTH)) found |= BGIT_SPACE_NO_TAB;
    return found;
}

void
bgit_space_say (unsigned found, char *out, size_t size)
{
    static const struct { unsigned bit; const char *text; } texts[] = {
        { BGIT_SPACE_END, "trailing whitespace" }, { BGIT_SPACE_EOF, "new blank line at EOF" },
        { BGIT_SPACE_BEFORE_TAB, "space before tab in indent" },
        { BGIT_SPACE_NO_TAB, "indent with spaces" }, { BGIT_SPACE_TAB, "tab in indent" } };
    size_t at = 0;
    *out = '\0';
    for (size_t i = 0; i < sizeof texts / sizeof *texts; i++)
        if (found & texts[i].bit && at < size)
            at += (size_t) snprintf (out + at, size - at, "%s%s", at ? ", " : "", texts[i].text);
}

int
bgit_space_repair (const char *line, size_t len, unsigned rule, char *out, size_t *out_len)
{
    size_t width = rule & BGIT_SPACE_WIDTH, end = len, to = 0, indent = 0;
    size_t after_tab = 0, after_space = 0;
    int newline = 0, cr = 0, repaired = 0, renew = 0;
    if (rule & BGIT_SPACE_END) {
        if (end && line[end - 1] == '\n') { newline = 1; end--; }
        if (newline && end && line[end - 1] == '\r') { cr = (rule & BGIT_SPACE_CR) != 0; end--; }
        while (end && bgit_is_space (line[end - 1])) { end--; repaired = 1; }
    }
    for (size_t i = 0; i < end && (line[i] == ' ' || line[i] == '\t'); i++)
        if (line[i] == '\t') {
            if ((rule & BGIT_SPACE_BEFORE_TAB) && after_space) renew = 1;
            after_tab = i + 1;
        } else {
            after_space = i + 1;
            if ((rule & BGIT_SPACE_NO_TAB) && i + 1 - after_tab >= width) renew = 1;
        }
    if (renew) {
        /* As many tabs as the spaces fill, and none in front of a tab. */
        size_t spaces = 0;
        indent = (rule & BGIT_SPACE_NO_TAB) && after_space > after_tab ? after_space : after_tab;
        for (size_t i = 0; i < indent; i++)
            if (line[i] == '\t') { out[to++] = '\t'; spaces = 0; }
            else if (++spaces == width) { out[to++] = '\t'; spaces = 0; }
        while (spaces--) out[to++] = ' ';
        repaired = 1;
    } else if ((rule & BGIT_SPACE_TAB) && after_tab) {
        indent = after_tab;
        for (size_t i = 0; i < indent; i++)
            do out[to++] = ' '; while (line[i] == '\t' && to % width);
        repaired = 1;
    }
    memcpy (out + to, line + indent, end - indent);
    to += end - indent;
    if (cr) out[to++] = '\r';
    if (newline) out[to++] = '\n';
    *out_len = to;
    return repaired;
}

/* --check: what whitespace a change brings in, and anything that looks like
   a conflict marker left behind. Only the lines a patch adds are looked at.
   Returns 1 when something was found, 0 when nothing was, or -1. */

/* Nothing on this line but whitespace. */
static int
bgit_ws_blank (const char *line, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (!bgit_is_space (line[i])) return 0;
    return 1;
}

/* Does this line look like one side of a conflict git left behind? MARKER of
   the same character from <>=| with whitespace, or nothing, after them. */
static int
bgit_conflict_marker (const char *line, size_t len, size_t marker)
{
    if (len < marker) return 0;
    char first = line[0];
    if (first != '<' && first != '>' && first != '=' && first != '|') return 0;
    for (size_t i = 1; i < marker; i++)
        if (line[i] != first) return 0;
    return len == marker || bgit_is_space (line[marker]);
}

/* How many blank lines a file ends with. */
static size_t
bgit_trailing_blanks (const bgit_xdiff_file *file)
{
    size_t blanks = 0;
    while (blanks < file->n &&
           bgit_ws_blank (file->lines[file->n - 1 - blanks],
                          file->lengths[file->n - 1 - blanks]))
        blanks++;
    return blanks;
}

int
bgit_patch_check (FILE *out, bgit_odb *odb, const bgit_repo *repo,
                 const bgit_diff_entry *entries, size_t n,
                 const bgit_patch_options *options)
{
    int found = 0;
    /* What is said to be stray is marked, whatever is marked in a patch. */
    bgit_patch_paint paint = { 0 };
    if (options->paint) paint = *options->paint;
    paint.show_space = 7;
    for (size_t i = 0; i < n; i++) {
        if (entries[i].status == 'U') continue;
        char *old_data = NULL, *new_data = NULL;
        size_t old_len = 0, new_len = 0;
        if (bgit_patch_content (odb, repo, &entries[i], 0, options,
                                &old_data, &old_len) < 0 ||
            bgit_patch_content (odb, repo, &entries[i], 1, options,
                                &new_data, &new_len) < 0) {
            free (old_data);
            return -1;
        }
        bgit_xdiff_file old_file, new_file;
        struct bgit_diff_rule rules[2];
        bgit_patch_options checking = *options;
        checking.text = 0;
        bgit_diff_rules_of (&entries[i], rules);
        rules[0].binary = 0;
        bgit_patch_load (&old_file, old_data, old_len, &checking, &rules[0], 0);
        bgit_patch_load (&new_file, new_data, new_len, &checking, &rules[1], 0);
        char quoted[BGIT_QUOTED_PATH];
        const char *name = bgit_quote_path (bgit_shown_path (entries[i].path), quoted,
                                            sizeof quoted);
        /* What it was before does not matter, and is lines in any case. */
        if (new_file.binary) goto next;
        unsigned rule = bgit_space_rule_for ? bgit_space_rule_for (entries[i].path)
                                            : BGIT_SPACE_USUAL;

        bgit_xdiff_result result;
        /* git asks for one line of context here, and the line numbers it
           reports are the new file's own. */
        if (bgit_xdiff_opts (&old_file, &new_file, 1,
                             BGIT_XDIFF_INDENT_HEURISTIC, &result) < 0) {
            bgit_xdiff_release (&old_file);
            bgit_xdiff_release (&new_file);
            free (old_data);
            free (new_data);
            return -1;
        }
        for (size_t h = 0; h < result.n_hunks; h++) {
            const bgit_xdiff_hunk *hunk = &result.hunks[h];
            for (size_t j = hunk->new_start;
                 j < hunk->new_start + hunk->new_count; j++) {
                if (!result.new_changed[j]) continue;
                const char *line = new_file.lines[j];
                size_t len = new_file.lengths[j];
                if (bgit_conflict_marker (line, len, (size_t) rules[1].marker)) {
                    fprintf (out, "%s%s:%zu: leftover conflict marker\n",
                             options->line_prefix, name, j + 1);
                    found = 1;
                }
                unsigned bad = bgit_space_check (line, len, rule);
                char why[128];
                if (!bad) continue;
                bgit_space_say (bad, why, sizeof why);
                fprintf (out, "%s%s:%zu: %s.\n", options->line_prefix, name, j + 1, why);
                fputs (options->line_prefix, out);
                bgit_paint_line (out, options->paint ? &paint : NULL, 1, '+', line, len, 0);
                fputc ('\n', out);
                found = 1;
            }
        }
        bgit_xdiff_result_release (&result);

        /* A blank line at the end of the file is reported once, where the
           run of them begins, and only when the change made more of them. */
        size_t before = bgit_trailing_blanks (&old_file);
        size_t after = bgit_trailing_blanks (&new_file);
        if (after > before && (rule & BGIT_SPACE_EOF)) {
            fprintf (out, "%s%s:%zu: new blank line at EOF.\n",
                     options->line_prefix, name, new_file.n - after + 1);
            found = 1;
        }

    next:
        bgit_xdiff_release (&old_file);
        bgit_xdiff_release (&new_file);
        free (old_data);
        free (new_data);
    }
    return found;
}

/* ------------------------------------------------------------ the forms */

static int
bgit_decimal_width (size_t value)
{
    int width = 1;
    while (value >= 10) { value /= 10; width++; }
    return width;
}

/* git scales the graph as if it were one column narrower, then adds one, so
   that any change at all shows at least one mark. */
static int
bgit_scale_linear (size_t count, int width, size_t max_change)
{
    if (!count) return 0;
    return 1 + (int) (count * (size_t) (width - 1) / max_change);
}

static void
bgit_show_graph (FILE *out, const char *colour, char mark, int count)
{
    if (count < 1) return;
    if (colour) fputs (colour, out);
    while (count-- > 0) fputc (mark, out);
    if (colour) fputs (BGIT_PAINT_END, out);
}

void
bgit_stat_summary (FILE *out, size_t files, size_t added, size_t removed)
{
    if (!files) {
        fprintf (out, " 0 files changed\n");
        return;
    }
    fprintf (out, " %zu file%s changed", files, files == 1 ? "" : "s");
    if (added || !removed)
        fprintf (out, ", %zu insertion%s(+)", added, added == 1 ? "" : "s");
    if (removed || !added)
        fprintf (out, ", %zu deletion%s(-)", removed, removed == 1 ? "" : "s");
    fputc ('\n', out);
}

const char *
bgit_rename_name (const char *from, const char *to, char *buf, size_t size)
{
    char one[BGIT_QUOTED_PATH], two[BGIT_QUOTED_PATH];
    const char *was = bgit_quote_path (from, one, sizeof one);
    const char *now = bgit_quote_path (to, two, sizeof two);
    if (was != from || now != to) {
        snprintf (buf, size, "%s => %s", was, now);
        return buf;
    }
    /* Whole directories at the front, and at the end whole parts from a
       slash on. The two may share that slash and nothing more. */
    size_t len_from = strlen (from), len_to = strlen (to), front = 0, back = 0;
    for (size_t i = 0; from[i] && from[i] == to[i]; i++)
        if (from[i] == '/') front = i + 1;
    size_t kept = front ? front - 1 : 0;
    for (size_t i = 1; i + kept <= len_from && i + kept <= len_to &&
                       from[len_from - i] == to[len_to - i]; i++)
        if (from[len_from - i] == '/') back = i;
    if (!front && !back) snprintf (buf, size, "%s => %s", from, to);
    else {
        int middle_from = (int) len_from - (int) (front + back);
        int middle_to = (int) len_to - (int) (front + back);
        snprintf (buf, size, "%.*s{%.*s => %.*s}%s", (int) front, from,
                  middle_from < 0 ? 0 : middle_from, from + front,
                  middle_to < 0 ? 0 : middle_to, to + front,
                  to + len_to - back);
    }
    return buf;
}

/* What the stat calls a path: a rename shows where it came from too, and a
   compact summary what else became of it. */
static const char *
bgit_stat_name (const bgit_diff_entry *entry, char *quoted, size_t quoted_size,
                char *both, size_t both_size, int compact)
{
    const char *name = entry->from
        ? bgit_rename_name (bgit_shown_path (entry->from),
                            bgit_shown_path (entry->path), quoted, quoted_size)
        : bgit_quote_path (bgit_shown_path (entry->path), quoted, quoted_size);
    if (!compact || entry->status == 'U') return name;
    const char *note = NULL;
    int link = entry->new_mode == 0120000;
    if (entry->status == 'D') note = "gone";
    else if (entry->status == 'A')
        note = link ? "new +l" : entry->new_mode & 0111 ? "new +x" : "new";
    else if (entry->old_mode != entry->new_mode) {
        if (link != (entry->old_mode == 0120000)) note = link ? "mode +l" : "mode -l";
        else note = entry->new_mode & 0111 ? "mode +x" : "mode -x";
    }
    if (!note) return name;
    snprintf (both, both_size, "%s (%s)", name, note);
    return both;
}

void
bgit_diffstat_write (FILE *out, const bgit_diffstat_entry *stats, size_t n,
                     const char *line_prefix,
                     const bgit_diffstat_layout *layout)
{
    if (!n) return;
    char quoted[2 * BGIT_QUOTED_PATH + 8];
    /* Only the lines that will be shown decide how wide the columns are,
       while the summary underneath counts every file. */
    size_t shown = n;
    if (layout && layout->count > 0 && (size_t) layout->count < n)
        shown = (size_t) layout->count;
    size_t max_change = 0, max_len = 0, added = 0, removed = 0;
    int binary = 0;
    for (size_t i = 0; i < n; i++) {
        if (i < shown) {
            if (stats[i].binary) binary = 1;
            char both[2 * BGIT_QUOTED_PATH + 40];
            const char *name = bgit_stat_name (stats[i].entry, quoted,
                                               sizeof quoted, both,
                                               sizeof both,
                                               layout && layout->compact);
            size_t len = strlen (name);
            if (len > max_len) max_len = len;
            if (!stats[i].binary) {
                size_t change = stats[i].added + stats[i].removed;
                if (change > max_change) max_change = change;
            }
        }
        if (stats[i].binary) continue;
        added += stats[i].added;
        removed += stats[i].removed;
    }

    int width = layout && layout->width > 0 ? layout->width : 80;
    int number_width = bgit_decimal_width (max_change);
    if (binary && number_width < 3) number_width = 3;       /* "Bin" */
    int name_width = layout && layout->name_width > 0 &&
                     (size_t) layout->name_width < max_len
                     ? layout->name_width : (int) max_len;
    int graph_width = (int) max_change;
    if (width < 16 + 6 + number_width) width = 16 + 6 + number_width;
    if (name_width + number_width + 6 + graph_width > width) {
        if (graph_width > width * 3 / 8 - number_width - 6) {
            graph_width = width * 3 / 8 - number_width - 6;
            if (graph_width < 6) graph_width = 6;
        }
        /* A graph width of its own is a ceiling: it leaves room for the
           names before they are fitted, and holds after they have been. */
        if (layout && layout->graph_width > 0 &&
            layout->graph_width < graph_width)
            graph_width = layout->graph_width;
        if (name_width > width - number_width - 6 - graph_width)
            name_width = width - number_width - 6 - graph_width;
        else
            graph_width = width - number_width - 6 - name_width;
    }
    if (layout && layout->graph_width > 0 && layout->graph_width < graph_width)
        graph_width = layout->graph_width;

    const bgit_patch_paint *paint = layout ? layout->paint : NULL;
    const char *old = paint ? paint->old : "", *fresh = paint ? paint->fresh : "";
    const char *plain = paint ? BGIT_PAINT_END : "";
    for (size_t i = 0; i < shown; i++) {
        char both[2 * BGIT_QUOTED_PATH + 40];
        const char *name = bgit_stat_name (stats[i].entry, quoted, sizeof quoted,
                                           both, sizeof both,
                                           layout && layout->compact);
        size_t len = strlen (name);
        char shortened[8192];
        if ((int) len > name_width && name_width > 3) {
            /* Too long to show whole: git keeps the end of the path, and
               then as much of it as starts at a directory of its own. */
            const char *tail = name + len - (size_t) name_width + 3;
            const char *slash = strchr (tail, '/');
            snprintf (shortened, sizeof shortened, "...%s",
                      slash ? slash : tail);
            name = shortened;
        }
        fprintf (out, "%s %-*s |", line_prefix, name_width, name);
        if (stats[i].entry->status == 'U') {
            fprintf (out, " %*s\n", number_width, "Unmerged");
            continue;
        }
        if (stats[i].binary && !stats[i].added && !stats[i].removed) {
            fprintf (out, " %*s\n", number_width, "Bin");
            continue;
        }
        if (stats[i].binary) {
            fprintf (out, " %*s %s%zu%s -> %s%zu%s bytes\n", number_width, "Bin",
                     old, stats[i].removed, plain, fresh, stats[i].added, plain);
            continue;
        }
        size_t change = stats[i].added + stats[i].removed;
        fprintf (out, " %*zu%s", number_width, change, change ? " " : "");
        int add = (int) stats[i].added, del = (int) stats[i].removed;
        if ((size_t) graph_width <= max_change && max_change) {
            int total = bgit_scale_linear (change, graph_width, max_change);
            if (total < 2 && add && del) total = 2;
            if (stats[i].added < stats[i].removed) {
                add = bgit_scale_linear (stats[i].added, graph_width, max_change);
                del = total - add;
            } else {
                del = bgit_scale_linear (stats[i].removed, graph_width, max_change);
                add = total - del;
            }
        }
        bgit_show_graph (out, paint ? fresh : NULL, '+', add);
        bgit_show_graph (out, paint ? old : NULL, '-', del);
        fputc ('\n', out);
    }
    /* What was left out is one line of its own, as git marks it. */
    if (shown < n) fprintf (out, "%s ...\n", line_prefix);
    fprintf (out, "%s", line_prefix);
    size_t unmerged = 0;
    for (size_t i = 0; i < n; i++) unmerged += stats[i].entry->status == 'U';
    bgit_stat_summary (out, n - unmerged, added, removed);
}

void
bgit_numstat_write (FILE *out, const bgit_diffstat_entry *stats, size_t n,
                    const char *line_prefix, int zero)
{
    char quoted[2 * BGIT_QUOTED_PATH + 8];
    for (size_t i = 0; i < n; i++) {
        const bgit_diff_entry *entry = stats[i].entry;
        const char *path = bgit_shown_path (entry->path);
        const char *from = entry->from ? bgit_shown_path (entry->from) : NULL;
        fputs (line_prefix, out);
        if (stats[i].binary) fputs ("-\t-\t", out);
        else fprintf (out, "%zu\t%zu\t", stats[i].added, stats[i].removed);
        /* With -z both names stand by themselves, and so do all bytes. */
        if (zero && from) fprintf (out, "%c%s%c%s%c", 0, from, 0, path, 0);
        else if (zero) fprintf (out, "%s%c", path, 0);
        else fprintf (out, "%s\n",
                      from ? bgit_rename_name (from, path, quoted, sizeof quoted)
                           : bgit_quote_path (path, quoted, sizeof quoted));
    }
}

void
bgit_shortstat_write (FILE *out, const bgit_diffstat_entry *stats, size_t n,
                      const char *line_prefix)
{
    if (!n) return;
    size_t added = 0, removed = 0;
    for (size_t i = 0; i < n; i++) {
        if (stats[i].binary) continue;
        added += stats[i].added;
        removed += stats[i].removed;
    }
    fprintf (out, "%s", line_prefix);
    size_t unmerged = 0;
    for (size_t i = 0; i < n; i++) unmerged += stats[i].entry->status == 'U';
    bgit_stat_summary (out, n - unmerged, added, removed);
}

void
bgit_diff_summary (FILE *out, const bgit_diff_entry *entries, size_t n,
                   const char *line_prefix)
{
    char quoted[BGIT_QUOTED_PATH], both[2 * BGIT_QUOTED_PATH];
    for (size_t i = 0; i < n; i++) {
        const char *name = bgit_quote_path (entries[i].path, quoted,
                                            sizeof quoted);
        if (entries[i].status == 'U') continue;
        if (entries[i].status == 'R' || entries[i].status == 'C') {
            fprintf (out, "%s %s %s (%d%%)\n", line_prefix,
                     entries[i].status == 'C' ? "copy" : "rename",
                     bgit_rename_name (entries[i].from, entries[i].path, both,
                                       sizeof both),
                     entries[i].score * 100 / 60000);
            if (entries[i].old_mode != entries[i].new_mode)
                fprintf (out, "%s mode change %06o => %06o\n", line_prefix,
                         entries[i].old_mode, entries[i].new_mode);
        }
        else if (entries[i].status == 'A')
            fprintf (out, "%s create mode %06o %s\n", line_prefix,
                     entries[i].new_mode, name);
        else if (entries[i].status == 'D')
            fprintf (out, "%s delete mode %06o %s\n", line_prefix,
                     entries[i].old_mode, name);
        else if (entries[i].score) {
            fprintf (out, "%s rewrite %s (%d%%)\n", line_prefix, name,
                     entries[i].score * 100 / BGIT_RENAME_MAX_SCORE);
            if (entries[i].old_mode != entries[i].new_mode)
                fprintf (out, "%s mode change %06o => %06o\n", line_prefix,
                         entries[i].old_mode, entries[i].new_mode);
        }
        else if (entries[i].old_mode != entries[i].new_mode)
            fprintf (out, "%s mode change %06o => %06o %s\n", line_prefix,
                     entries[i].old_mode, entries[i].new_mode, name);
    }
}
