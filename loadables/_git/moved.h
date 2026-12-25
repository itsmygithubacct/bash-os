/* SPDX-License-Identifier: MIT */
/* _git/moved.h — the lines a patch only moves, in colours of their own.
 *
 * Whether a removed line stands somewhere else as an added one is known only
 * when the whole patch is, all its files together. So the patch goes into
 * memory first; its changed lines are kept beside it with the place they
 * belong at, and are written in when it is known what each of them is. Only
 * patch.c includes this.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_MOVED_H
#define BASH_OS_GIT_MOVED_H

#include <stdint.h>

#define BGIT_MOVED_NONE ((size_t) -1)
/* The indent of a line that has nothing behind it. */
#define BGIT_MOVED_BLANK INT_MIN

/* What a line was found to be. */
enum { BGIT_MOVED_IS = 1, BGIT_MOVED_OTHER = 2, BGIT_MOVED_DIM = 4 };

struct bgit_moved_line {
    size_t text, len;           /* where it stands in the texts */
    size_t at;                  /* what of the patch comes before it */
    size_t kind;                /* the same for lines that count as equal */
    size_t twin;                /* the one before it of this kind and sign */
    size_t next;                /* the changed line behind it, of its sign */
    int indent;
    char sign, blank_end, open_end;
    unsigned char is;
};

struct bgit_moved {
    struct bgit_moved_line *lines;
    size_t n, cap;
    char *texts;
    size_t used, room;
    FILE *body;                 /* all that is no changed line */
    int failed;
};

/* Keep a changed line for later. */
static void
bgit_moved_keep (struct bgit_moved *moved, char sign, const char *text, size_t len,
                 int blank_end, int open_end)
{
    if (moved->n == moved->cap) {
        size_t cap = moved->cap ? moved->cap * 2 : 256;
        struct bgit_moved_line *grown = realloc (moved->lines, cap * sizeof *grown);
        if (!grown) { moved->failed = 1; return; }
        moved->lines = grown;
        moved->cap = cap;
    }
    if (moved->room - moved->used < len) {
        size_t room = (moved->used + len) * 2 + 4096;
        char *grown = realloc (moved->texts, room);
        if (!grown) { moved->failed = 1; return; }
        moved->texts = grown;
        moved->room = room;
    }
    if (len) memcpy (moved->texts + moved->used, text, len);
    struct bgit_moved_line *line = &moved->lines[moved->n++];
    memset (line, 0, sizeof *line);
    line->text = moved->used;
    line->len = len;
    line->at = (size_t) ftello (moved->body);
    line->sign = sign;
    line->blank_end = (char) blank_end;
    line->open_end = (char) open_end;
    moved->used += len;
}

/* Does nothing stand between line I and the one before it? */
static int
bgit_moved_joined (const struct bgit_moved *moved, size_t i)
{
    return i && i < moved->n && moved->lines[i].at == moved->lines[i - 1].at;
}

/* How far a line is indented, and in SKIP how many bytes that is. */
static int
bgit_moved_indent (const char *text, size_t len, size_t *skip)
{
    size_t i = 0;
    int width = 0;
    while (i < len && (text[i] == '\f' || text[i] == '\v' || text[i] == '\r')) i++;
    for (; i < len && (text[i] == ' ' || text[i] == '\t'); i++) {
        if (text[i] == ' ') { width++; continue; }
        width += 8 - width % 8;
        while (i + 1 < len && (text[i + 1] == '\f' || text[i + 1] == '\v' ||
                               text[i + 1] == '\r'))
            i++;
    }
    size_t rest = i;
    while (rest < len && isspace ((unsigned char) text[rest])) rest++;
    *skip = rest < len ? i : len;
    return rest < len ? width : BGIT_MOVED_BLANK;
}

/* Number the kinds, and join each line to those of its kind and to the next.
   LAST[kind] and LAST[n + kind] are the last removed and the last added one. */
static int
bgit_moved_kinds (struct bgit_moved *moved, int spaces, size_t *last)
{
    size_t size = 64, n = moved->n, kinds = 0;
    while (size < 2 * n) size *= 2;
    struct { size_t kind, text, len; unsigned long hash; int open_end; } *table =
        malloc (size * sizeof *table);
    char *forms = malloc (moved->used + 1);
    if (!table || !forms) {
        free (table);
        free (forms);
        return -1;
    }
    for (size_t i = 0; i < size; i++) table[i].kind = BGIT_MOVED_NONE;
    for (size_t i = 0; i < 2 * n; i++) last[i] = BGIT_MOVED_NONE;
    for (size_t i = 0; i < n; i++) {
        struct bgit_moved_line *line = &moved->lines[i];
        const char *text = moved->texts + line->text;
        size_t len = line->len, skip = 0;
        /* A form is never longer than its line, so it has room at its place. */
        char *form = forms + line->text;
        if (spaces & BGIT_MOVED_INDENT) {
            line->indent = bgit_moved_indent (text, len, &skip);
            len -= skip;
            memcpy (form, text + skip, len);
        } else if (spaces & BGIT_XDIFF_WS_MASK)
            len = bgit_line_canonical (text, len, 1, spaces, form);
        else memcpy (form, text, len);
        int open_end = line->open_end && !(spaces & BGIT_XDIFF_WS_MASK);
        unsigned long hash = (unsigned long) 1469598103934665603ULL + (unsigned long) open_end;
        for (size_t k = 0; k < len; k++)
            hash = (hash ^ (unsigned char) form[k]) * 1099511628211UL;
        size_t slot = (hash ^ hash >> 29) & (size - 1);
        while (table[slot].kind != BGIT_MOVED_NONE &&
               (table[slot].hash != hash || table[slot].len != len ||
                table[slot].open_end != open_end ||
                memcmp (forms + table[slot].text, form, len)))
            slot = (slot + 1) & (size - 1);
        if (table[slot].kind == BGIT_MOVED_NONE) {
            table[slot].kind = kinds++;
            table[slot].hash = hash;
            table[slot].text = line->text;
            table[slot].len = len;
            table[slot].open_end = open_end;
        }
        line->kind = table[slot].kind;
        size_t *before = &last[line->kind + (line->sign == '+' ? n : 0)];
        line->twin = *before;
        *before = i;
        line->next = BGIT_MOVED_NONE;
        if (bgit_moved_joined (moved, i) && moved->lines[i - 1].sign == line->sign)
            moved->lines[i - 1].next = i;
    }
    free (table);
    free (forms);
    return 0;
}

/* A block that ends before line END counts only with twenty letters and digits
   in it; otherwise its lines are no moved ones. */
static int
bgit_moved_settle (struct bgit_moved *moved, int mode, size_t end, size_t length)
{
    size_t signs = 0;
    if (mode == BGIT_MOVED_PLAIN) return length != 0;
    for (size_t i = 1; i <= length; i++) {
        const struct bgit_moved_line *line = &moved->lines[end - i];
        const char *text = moved->texts + line->text;
        for (size_t k = 0; k < line->len; k++)
            if ((unsigned char) text[k] < 128 && isalnum ((unsigned char) text[k]) &&
                ++signs == 20)
                return 1;
    }
    for (size_t i = 1; i <= length; i++) moved->lines[end - i].is = 0;
    return 0;
}

/* Where a block may have come from: the line that fits the last one of it, and
   by how much the indent differs. */
struct bgit_moved_from { size_t line; int by; };

/* Does the line WAS go on a block at the line NOW? */
static int
bgit_moved_goes_on (const struct bgit_moved_line *was, const struct bgit_moved_line *now,
                    int spaces, int *by)
{
    if (was->kind != now->kind) return 0;
    if (!(spaces & BGIT_MOVED_INDENT) || was->indent == BGIT_MOVED_BLANK) return 1;
    int differs = now->indent - was->indent;
    if (*by == BGIT_MOVED_BLANK) *by = differs;
    return *by == differs;
}

static int
bgit_moved_find (struct bgit_moved *moved, int mode, int spaces)
{
    size_t n = moved->n, length = 0, n_from = 0, cap = 0;
    size_t *last = malloc ((2 * n + 1) * sizeof *last);
    struct bgit_moved_from *from = NULL;
    char sign = 0;
    int other = 0;
    if (!last || bgit_moved_kinds (moved, spaces, last) < 0) {
        free (last);
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        struct bgit_moved_line *line = &moved->lines[i];
        size_t twin = last[line->kind + (line->sign == '+' ? 0 : n)];
        int apart = !bgit_moved_joined (moved, i);
        if (n_from && (apart || twin == BGIT_MOVED_NONE || line->sign != sign)) {
            int counts = bgit_moved_settle (moved, mode, i, length);
            n_from = 0;
            other = 0;
            /* What does not count may still hold one that does, from its second
               line on. */
            if (!counts && length > 1) {
                i -= length;
                length = 0;
                sign = 0;
                continue;
            }
            length = 0;
        }
        if (apart) other = 0;
        if (twin == BGIT_MOVED_NONE) { sign = 0; continue; }
        if (mode == BGIT_MOVED_PLAIN) { line->is = BGIT_MOVED_IS; continue; }

        size_t kept = 0;
        for (size_t k = 0; k < n_from; k++) {
            size_t next = moved->lines[from[k].line].next;
            if (next == BGIT_MOVED_NONE ||
                !bgit_moved_goes_on (&moved->lines[next], line, spaces, &from[k].by))
                continue;
            from[kept].line = next;
            from[kept++].by = from[k].by;
        }
        n_from = kept;
        if (!n_from) {
            int touches = bgit_moved_settle (moved, mode, i, length);
            if (!touches && length > 1) i -= length;
            else {
                for (; twin != BGIT_MOVED_NONE; twin = moved->lines[twin].twin) {
                    if (n_from == cap) {
                        size_t next = cap ? cap * 2 : 32;
                        struct bgit_moved_from *grown = realloc (from, next * sizeof *grown);
                        if (!grown) {
                            free (from);
                            free (last);
                            return -1;
                        }
                        from = grown;
                        cap = next;
                    }
                    from[n_from].line = twin;
                    from[n_from++].by = line->indent == BGIT_MOVED_BLANK
                        ? BGIT_MOVED_BLANK : line->indent - moved->lines[twin].indent;
                }
            }
            /* Two blocks side by side are told apart by their colours. */
            other = touches && n_from && sign == line->sign ? !other : 0;
            sign = n_from ? line->sign : 0;
            length = 0;
        }
        if (n_from) {
            length++;
            line->is = (unsigned char) (BGIT_MOVED_IS |
                                        (other && mode != BGIT_MOVED_BLOCKS
                                         ? BGIT_MOVED_OTHER : 0));
        }
        if (i + 1 == n && n_from && !bgit_moved_settle (moved, mode, n, length) && length > 1) {
            /* The end of the patch ends a block without another look. */
            break;
        }
    }
    free (from);
    free (last);
    return 0;
}

/* The lines inside of a block say little; the ones where two blocks meet do. */
static void
bgit_moved_dim (struct bgit_moved *moved)
{
    const int look = BGIT_MOVED_IS | BGIT_MOVED_OTHER;
    for (size_t i = 0; i < moved->n; i++) {
        struct bgit_moved_line *line = &moved->lines[i];
        if (!(line->is & BGIT_MOVED_IS)) continue;
        const struct bgit_moved_line *before = bgit_moved_joined (moved, i) ? line - 1 : NULL;
        const struct bgit_moved_line *after = bgit_moved_joined (moved, i + 1) ? line + 1 : NULL;
        int same_before = before && (before->is & look) == (line->is & look);
        int same_after = after && (after->is & look) == (line->is & look);
        if (!(same_before && same_after) &&
            ((before && (before->is & BGIT_MOVED_IS) && !same_before) ||
             (after && (after->is & BGIT_MOVED_IS) && !same_after)))
            continue;
        line->is |= BGIT_MOVED_DIM;
    }
}

/* Write the patch, whose rest is BODY, with the lines in it. */
static void
bgit_moved_write (FILE *out, const struct bgit_moved *moved, const char *body, size_t len,
                  const bgit_patch_options *options)
{
    size_t done = 0;
    for (size_t i = 0; i < moved->n; i++) {
        const struct bgit_moved_line *line = &moved->lines[i];
        if (line->at > done) {
            fwrite (body + done, 1, line->at - done, out);
            done = line->at;
        }
        bgit_patch_paint paint = *options->paint;
        if (line->is) {
            const char *colour = paint.moved[line->sign == '+'][line->is >> 1];
            if (line->sign == '+') paint.fresh = colour;
            else paint.old = colour;
        }
        fputs (options->line_prefix, out);
        bgit_paint_line (out, &paint, line->sign == '+' ? 1 : 2, line->sign,
                         moved->texts + line->text, line->len, line->blank_end);
        fputc ('\n', out);
    }
    fwrite (body + done, 1, len - done, out);
}

#endif /* BASH_OS_GIT_MOVED_H */
