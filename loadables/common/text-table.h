/* SPDX-License-Identifier: MIT */
/* text-table.h: listings with columns, as the util-linux commands print them:
   a table (with a tree in one column), raw words, NAME="value" pairs or JSON.
   On a terminal that is too narrow the columns shrink, are cut, or continue
   on the next line. Written for bash-os from the manual pages and measured
   output of util-linux 2.41; the model of the widths is described at
   tt_fit. */
#ifndef BASHOS_TEXT_TABLE_H
#define BASHOS_TEXT_TABLE_H

#include "runtime.h"
#include <ctype.h>
#include <langinfo.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>

#include "ucs-width.h"

enum {
    TT_RIGHT = 1,               /* to the right side of the column */
    TT_TRUNC = 2,               /* may be cut */
    TT_NOEXT = 4,               /* a few very wide cells need not fit */
    TT_TREE = 8,                /* shows the tree */
    TT_NUMBER = 16,             /* a plain number in JSON */
    TT_LINES = 32,              /* one value a line; an array in JSON */
    TT_FULL = 64,               /* always as wide as the hint */
    TT_LIST = 128               /* with TT_LINES: an empty array and not null */
};
enum { TT_TABLE, TT_RAW, TT_PAIRS, TT_JSON };
#define TT_COLUMNS 128

struct tt_col {
    const char *name;
    int hint;                   /* a width that is kept free, or 0 */
    unsigned flags;
    /* set by the layout */
    size_t width, least, widest;
    double mean, spread;
};

struct tt_row { char **cell; int parent; char last, kids; };

struct tt {
    const char *title;          /* of the JSON array */
    struct tt_col col[TT_COLUMNS];
    int ncols;
    struct tt_row *row;         /* a row comes before its children */
    int nrows, room, shown;
    int mode, tree, ascii, no_heads, shell_names, bold; /* bold: the heads are */
    int flat;                   /* JSON without "children" */
    size_t screen;              /* width of the terminal, 0 without one */
    int laid_out, failed;
};

BOS_SHARED void tt_free (struct tt *t);

BOS_SHARED int tt_add (struct tt *t, int parent);

BOS_SHARED int tt_locale_ascii (void);

/* ---- text of a cell ---- */

struct tt_text { char *s; size_t n, room; int bad; };

BOS_SHARED void tt_put (struct tt_text *t, const char *s, size_t n);

BOS_SHARED void tt_hex (struct tt_text *t, unsigned char c);

BOS_SHARED size_t tt_character (const char *s, int *wide);

BOS_SHARED size_t tt_width (const char *s, size_t n);

BOS_SHARED void tt_visible (struct tt_text *t, const char *s, int lines);

/* ---- the tree ---- */

BOS_SHARED void tt_branch (const struct tt *t, int r, int below, struct tt_text *out);

BOS_SHARED void tt_relate (struct tt *t);

BOS_SHARED char * tt_cell (struct tt *t, int r, int c);

/* ---- widths ---- */

BOS_SHARED size_t tt_lines_width (const char *s);

BOS_SHARED double tt_root (double v);

BOS_SHARED void tt_narrow (struct tt *t, int c, size_t by, size_t *total, int exact);

BOS_SHARED void tt_fit (struct tt *t);

BOS_SHARED void tt_lay_out (struct tt *t);

/* ---- printing ---- */

BOS_SHARED void tt_blank (size_t n);

BOS_SHARED void tt_skip (struct tt *t, int r, int c);

BOS_SHARED void tt_line (struct tt *t, int r, char **cell);

BOS_SHARED void tt_name (const struct tt *t, int c, int lower, char *out, size_t room);

BOS_SHARED void tt_raw (const char *s);

BOS_SHARED void tt_quoted (const char *s);

BOS_SHARED void tt_json_text (const char *s, size_t n);

BOS_SHARED int tt_json_row (struct tt *t, int r, int in, int joined);

BOS_SHARED void tt_print (struct tt *t);

BOS_SHARED size_t tt_screen (void);

#ifdef BOS_BODIES
BOS_SHARED void
tt_free (struct tt *t)
{
    for (int r = 0; r < t->nrows; r++) {
        for (int c = 0; c < t->ncols; c++)
            free (t->row[r].cell[c]);
        free (t->row[r].cell);
    }
    free (t->row);
    t->row = NULL;
    t->nrows = t->room = t->shown = 0;
}

/* A new row below PARENT (or -1); its number, or -1. */
BOS_SHARED int
tt_add (struct tt *t, int parent)
{
    if (t->nrows == t->room) {
        int room = t->room ? t->room * 2 : 32;
        struct tt_row *more = realloc (t->row, (size_t) room * sizeof *more);
        if (!more)
            return t->failed = 1, -1;
        t->row = more;
        t->room = room;
    }
    struct tt_row *r = &t->row[t->nrows];
    memset (r, 0, sizeof *r);
    r->parent = parent;
    r->cell = calloc ((size_t) (t->ncols ? t->ncols : 1), sizeof *r->cell);
    if (!r->cell)
        return t->failed = 1, -1;
    return t->nrows++;
}

BOS_SHARED int
tt_locale_ascii (void)
{
    return strcmp (nl_langinfo (CODESET), "UTF-8") != 0;
}

BOS_SHARED void
tt_put (struct tt_text *t, const char *s, size_t n)
{
    if (t->n + n + 1 > t->room) {
        size_t room = (t->n + n + 1) * 2;
        char *more = realloc (t->s, room);
        if (!more) {
            t->bad = 1;
            return;
        }
        t->s = more;
        t->room = room;
    }
    memcpy (t->s + t->n, s, n);
    t->n += n;
    t->s[t->n] = 0;
}

BOS_SHARED void
tt_hex (struct tt_text *t, unsigned char c)
{
    char b[8];
    tt_put (t, b, (size_t) snprintf (b, sizeof b, "\\x%02x", c));
}

/* The next character of S: its bytes; *WIDE is its width, -1 when it cannot
   be shown. */
BOS_SHARED size_t
tt_character (const char *s, int *wide)
{
    wchar_t wc;
    mbstate_t st;
    memset (&st, 0, sizeof st);
    if (!(*s & 0x80)) {
        *wide = isprint ((unsigned char) *s) ? 1 : -1;
        return 1;
    }
    size_t n = MB_CUR_MAX > 1 ? mbrtowc (&wc, s, strlen (s), &st) : 0;
    if (n == 0 || n == (size_t) -1 || n == (size_t) -2) {
        *wide = -1;
        return 1;
    }
    int w = iswprint ((wint_t) wc) ? bos_wcwidth (wc) : -1;
    *wide = w;
    return n;
}

BOS_SHARED size_t
tt_width (const char *s, size_t n)
{
    size_t width = 0;
    for (size_t i = 0; i < n;) {
        int w;
        i += tt_character (s + i, &w);
        width += w > 0 ? (size_t) w : 0;
    }
    return width;
}

/* S for a table: what cannot be shown, and a backslash before an x, as \xHH. */
BOS_SHARED void
tt_visible (struct tt_text *t, const char *s, int lines)
{
    while (*s) {
        int w;
        size_t n = tt_character (s, &w);
        if ((*s == '\n' && lines) || (w >= 0 && !(*s == '\\' && s[1] == 'x')))
            tt_put (t, s, n);
        else
            for (size_t i = 0; i < n; i++)
                tt_hex (t, (unsigned char) s[i]);
        s += n;
    }
}

/* The lines in front of row R's name, or, with BELOW, on further lines of
   the row. */
BOS_SHARED void
tt_branch (const struct tt *t, int r, int below, struct tt_text *out)
{
    static const char *const art[2][4] = {
        { "\xe2\x94\x82 ", "\xe2\x94\x9c\xe2\x94\x80", "\xe2\x94\x94\xe2\x94\x80", "  " },
        { "| ", "|-", "`-", "  " }
    };
    const char *const *a = art[t->ascii != 0];
    int depth = 0;
    for (int p = r; t->row[p].parent >= 0; p = t->row[p].parent)
        depth++;
    for (int level = depth; level > 0; level--) {
        int p = r;
        for (int up = level - 1; up > 0; up--)
            p = t->row[p].parent;
        const char *s = level > 1 || below ? a[t->row[p].last ? 3 : 0] : a[t->row[p].last ? 2 : 1];
        tt_put (out, s, strlen (s));
    }
    if (below && t->row[r].kids)
        tt_put (out, a[0], strlen (a[0]));
}

BOS_SHARED void
tt_relate (struct tt *t)
{
    char *seen = calloc ((size_t) t->nrows + 1, 1);
    if (!seen) {
        t->failed = 1;
        return;
    }
    for (int r = t->nrows - 1; r >= 0; r--) {
        int p = t->row[r].parent;
        t->row[r].kids = seen[r + 1];
        t->row[r].last = !seen[p + 1];
        seen[p + 1] = 1;
    }
    free (seen);
}

/* The cell as it is shown; the caller frees it. */
BOS_SHARED char *
tt_cell (struct tt *t, int r, int c)
{
    struct tt_text out = { 0 };
    const char *v = t->row[r].cell[c] ? t->row[r].cell[c] : "";
    tt_put (&out, "", 0);
    if (t->tree && t->col[c].flags & TT_TREE)
        tt_branch (t, r, 0, &out);
    if (t->mode == TT_TABLE)
        tt_visible (&out, v, t->col[c].flags & TT_LINES);
    else
        tt_put (&out, v, strlen (v));
    if (out.bad)
        t->failed = 1;
    return out.s;
}

BOS_SHARED size_t
tt_lines_width (const char *s)
{
    size_t widest = 0;
    for (;;) {
        size_t n = strcspn (s, "\n"), w = tt_width (s, n);
        if (w > widest)
            widest = w;
        if (!s[n])
            return widest;
        s += n + 1;
    }
}

BOS_SHARED double
tt_root (double v)
{
    double x = v > 1 ? v : 1;
    for (int i = 0; i < 64 && v > 0; i++)
        x = (x + v / x) / 2;
    return v > 0 ? x : 0;
}

/* Narrow column C by up to BY; with EXACT not more than the table needs. */
BOS_SHARED void
tt_narrow (struct tt *t, int c, size_t by, size_t *total, int exact)
{
    size_t can = t->col[c].width > t->col[c].least ? t->col[c].width - t->col[c].least : 0;
    if (by > can)
        by = can;
    if (exact && by > *total - t->screen)
        by = *total - t->screen;
    t->col[c].width -= by;
    *total -= by;
}

/* Make the table fit on the screen. Columns that may shrink are taken from
   the one with the largest mean width plus three times its spread to the
   smallest; a column is uneven when its mean is small against its spread.
   1. The first one drops to mean plus spread; then the NOEXT columns do so,
      uneven ones first, then the TRUNC columns, again uneven ones first.
   2. The uneven columns in turn give three cells (the first) or one.
   3. All columns do the same.
   What was taken too much goes back to the NOEXT columns, and then to the
   last column. */
BOS_SHARED void
tt_fit (struct tt *t)
{
    int n = t->ncols, order[TT_COLUMNS];
    size_t total = (size_t) (n - 1);
#define TT_CAN(c) (t->col[c].flags & (TT_TRUNC | TT_NOEXT | TT_LINES))
#define TT_KEY(c) (t->col[c].mean + 3 * t->col[c].spread)
#define TT_UNEVEN(c, by) (t->col[c].mean < (by) * t->col[c].spread)
    for (int c = 0; c < n; c++) {
        int j = c;
        total += t->col[c].width;
        for (; j > 0 && TT_KEY (order[j - 1]) <= TT_KEY (c); j--)
            order[j] = order[j - 1];
        order[j] = c;
    }
    if (total <= t->screen)
        return;
    for (int pass = 0; pass < 5; pass++)
        for (int k = 0; k < n && total > t->screen; k++) {
            int c = order[k], noext = (t->col[c].flags & (TT_NOEXT | TT_LINES)) != 0;
            size_t target = (size_t) (t->col[c].mean + t->col[c].spread);
            if (!TT_CAN (c) || (pass == 0 && k > 0)
                || (pass > 0 && noext != (pass < 3))
                || (pass == 1 && !TT_UNEVEN (c, 2.2)) || (pass == 3 && !TT_UNEVEN (c, 2.0)))
                continue;
            if (t->col[c].width > target)
                tt_narrow (t, c, t->col[c].width - target, &total, 1);
        }
    for (int all = 0; all < 2; all++)
        for (size_t before = total + 1; total > t->screen && total < before;) {
            before = total;
            for (int k = 0; k < n && total > t->screen; k++)
                if (TT_CAN (order[k]) && (all || TT_UNEVEN (order[k], 2.2)))
                    tt_narrow (t, order[k], k ? 1 : 3, &total, 0);
        }
    for (int k = 0; k < n && total < t->screen; k++) {
        struct tt_col *c = &t->col[order[k]];
        if (c->flags & (TT_NOEXT | TT_LINES) && c->width < c->widest) {
            size_t add = c->widest - c->width;
            if (add > t->screen - total)
                add = t->screen - total;
            c->width += add;
            total += add;
        }
    }
    if (total < t->screen && !(t->col[n - 1].flags & TT_RIGHT))
        t->col[n - 1].width += t->screen - total;
#undef TT_CAN
#undef TT_KEY
#undef TT_UNEVEN
}

BOS_SHARED void
tt_lay_out (struct tt *t)
{
    t->laid_out = 1;
    for (int c = 0; c < t->ncols; c++) {
        struct tt_col *col = &t->col[c];
        size_t name = strlen (col->name), hint = col->hint > 0 ? (size_t) col->hint : 0;
        double sum = 0, square = 0;
        col->least = t->no_heads || !name ? 1 : name;
        col->widest = 0;
        for (int r = 0; r < t->nrows; r++) {
            char *s = tt_cell (t, r, c);
            size_t w = s ? tt_lines_width (s) : 0;
            free (s);
            if (w > col->widest)
                col->widest = w;
            sum += (double) w;
            square += (double) w * (double) w;
        }
        col->mean = t->nrows ? sum / t->nrows : 0;
        col->spread = t->nrows > 1
                      ? tt_root ((square - sum * col->mean) / (t->nrows - 1)) : 0;
        col->width = col->widest;
        if (col->flags & TT_FULL && col->widest < hint)
            col->width = hint;
        else if (col->width < col->least)
            col->width = col->least;
        else if (col->width < hint && col->least < hint)
            col->width = hint;
        if (!col->widest && t->no_heads)
            col->width = 0;
    }
    if (t->screen && t->ncols)
        tt_fit (t);
}

BOS_SHARED void
tt_blank (size_t n)
{
    while (n-- > 0)
        putchar (' ');
}

/* Columns 0 to C of a further line of row R (-1: the heading): blank but for
   the tree. */
BOS_SHARED void
tt_skip (struct tt *t, int r, int c)
{
    for (int i = 0; i <= c; i++) {
        struct tt_text art = { 0 };
        size_t w = 0;
        if (r >= 0 && t->tree && t->col[i].flags & TT_TREE) {
            tt_branch (t, r, 1, &art);
            if (art.s) {
                w = tt_width (art.s, art.n);
                fputs (art.s, stdout);
            }
            free (art.s);
        }
        tt_blank (w < t->col[i].width ? t->col[i].width - w : 0);
        putchar (' ');
    }
}

/* Row R from CELL; for a cell of several lines the rest follows below. */
BOS_SHARED void
tt_line (struct tt *t, int r, char **cell)
{
    const char *rest[TT_COLUMNS];
    int more = 1;
    for (int c = 0; c < t->ncols; c++)
        rest[c] = cell[c] ? cell[c] : "";
    for (int line = 0; more; line++) {
        more = 0;
        for (int c = 0; c < t->ncols; c++) {
            const struct tt_col *col = &t->col[c];
            int last = c + 1 == t->ncols, right = (col->flags & TT_RIGHT) != 0;
            const char *s = rest[c] ? rest[c] : "";
            struct tt_text art = { 0 };
            if (line && r >= 0 && t->tree && col->flags & TT_TREE) {
                tt_branch (t, r, 1, &art);
                s = art.s ? art.s : "";
            }
            size_t n = strcspn (s, "\n"), w;
            rest[c] = s[n] ? s + n + 1 : NULL;
            more |= rest[c] != NULL;
            if (col->flags & TT_TRUNC && t->screen) {
                size_t i = 0;
                for (w = 0; i < n;) {
                    int cw;
                    size_t k = tt_character (s + i, &cw);
                    if (cw > 0 && w + (size_t) cw > col->width)
                        break;
                    w += cw > 0 ? (size_t) cw : 0;
                    i += k;
                }
                n = i;
            } else
                w = tt_width (s, n);
            if (r < 0 && t->bold)
                fputs ("\033[1m", stdout);
            if (right && !(last && !n))
                tt_blank (w < col->width ? col->width - w : 0);
            fwrite (s, 1, n, stdout);
            free (art.s);
            if (r < 0 && t->bold) {
                if (!last && !right)
                    tt_blank (w < col->width ? col->width - w : 0);
                fputs ("\033[0m", stdout);
                w = col->width;
            }
            if (last)
                break;
            if (w > col->width && !right && t->screen && !art.n && !line) {
                putchar ('\n');
                tt_skip (t, r, c);
                continue;
            }
            if (!right)
                tt_blank (w < col->width ? col->width - w : 0);
            putchar (' ');
        }
        putchar ('\n');
    }
}

/* A column's name; with LOWER in small letters. */
BOS_SHARED void
tt_name (const struct tt *t, int c, int lower, char *out, size_t room)
{
    size_t n = 0;
    for (const char *s = t->col[c].name; *s && n + 5 < room; s++) {
        if (t->shell_names && *s == '%')
            n += (size_t) sprintf (out + n, "%s", lower ? "_pct" : "_PCT");
        else if (t->shell_names && !isalnum ((unsigned char) *s))
            out[n++] = '_';
        else
            out[n++] = (char) (lower ? tolower ((unsigned char) *s) : *s);
    }
    out[n] = 0;
}

BOS_SHARED void
tt_raw (const char *s)
{
    for (; *s; s++) {
        unsigned char c = (unsigned char) *s;
        if (c > ' ' && c < 0x7f && c != '\\')
            putchar (c);
        else
            printf ("\\x%02x", c);
    }
}

BOS_SHARED void
tt_quoted (const char *s)
{
    putchar ('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char) *s;
        if (c >= ' ' && c < 0x7f && !strchr ("\"\\`$", c))
            putchar (c);
        else
            printf ("\\x%02x", c);
    }
    putchar ('"');
}

BOS_SHARED void
tt_json_text (const char *s, size_t n)
{
    putchar ('"');
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char) s[i];
        static const char from[] = "\"\\\b\f\n\r\t", to[] = "\"\\bfnrt";
        const char *p = c ? strchr (from, c) : NULL;
        if (p)
            printf ("\\%c", to[p - from]);
        else if (c < ' ')
            printf ("\\u%04x", c);
        else
            putchar (c);
    }
    putchar ('"');
}

/* The object of row R, IN columns from the left; JOINED: it follows another
   one, on the line where that ends. The row after it and its children. */
BOS_SHARED int
tt_json_row (struct tt *t, int r, int in, int joined)
{
    int next = r + 1;
    printf ("%*s{\n", joined ? 0 : in, joined ? "," : "");
    for (int c = 0; c < t->ncols; c++) {
        const char *v = t->row[r].cell[c];
        char name[40];
        tt_name (t, c, 1, name, sizeof name);
        printf ("%*s\"%s\": ", in + 3, "", name);
        if (!v || !*v)
            fputs (t->col[c].flags & TT_LIST ? "[]" : "null", stdout);
        else if (t->col[c].flags & TT_LINES) {
            printf ("[\n%*s", in + 7, "");
            for (;;) {
                size_t n = strcspn (v, "\n");
                if (t->col[c].flags & TT_NUMBER)
                    printf ("%.*s", (int) n, v);
                else
                    tt_json_text (v, n);
                if (!v[n])
                    break;
                fputs (", ", stdout);
                v += n + 1;
            }
            printf ("\n%*s]", in + 3, "");
        } else if (t->col[c].flags & TT_NUMBER)
            fputs (v, stdout);
        else
            tt_json_text (v, strlen (v));
        if (c + 1 < t->ncols)
            fputs (",\n", stdout);
    }
    if (t->tree && !t->flat && next < t->nrows && t->row[next].parent == r) {
        printf (",\n%*s\"children\": [\n", in + 3, "");
        for (int first = 1; next < t->nrows && t->row[next].parent == r; first = 0)
            next = tt_json_row (t, next, in + 6, !first);
        printf ("\n%*s]", in + 3, "");
    }
    printf ("\n%*s}", in, "");
    return next;
}

/* Print the rows added since the last call. */
BOS_SHARED void
tt_print (struct tt *t)
{
    char name[40];
    if (t->failed || !t->ncols)
        return;
    if (t->mode == TT_JSON) {
        printf ("{\n   \"%s\": [\n", t->title);
        for (int r = 0; r < t->nrows;)
            r = tt_json_row (t, r, 6, r > 0);
        puts ("\n   ]\n}");
        return;
    }
    if (t->tree)
        tt_relate (t);
    if (!t->nrows)
        return;
    int heads = !t->no_heads && !t->shown && t->mode != TT_PAIRS;
    if (t->mode == TT_TABLE && !t->laid_out)
        tt_lay_out (t);
    if (heads) {
        char *head[TT_COLUMNS];
        for (int c = 0; c < t->ncols; c++) {
            tt_name (t, c, 0, name, sizeof name);
            head[c] = strdup (name);
            if (t->mode == TT_RAW) {
                tt_raw (name);
                putchar (c + 1 < t->ncols ? ' ' : '\n');
            }
        }
        if (t->mode == TT_TABLE)
            tt_line (t, -1, head);
        for (int c = 0; c < t->ncols; c++)
            free (head[c]);
    }
    for (int r = t->shown; r < t->nrows && !t->failed; r++) {
        char *cell[TT_COLUMNS];
        for (int c = 0; c < t->ncols; c++)
            cell[c] = tt_cell (t, r, c);
        if (t->mode == TT_TABLE)
            tt_line (t, r, cell);
        else
            for (int c = 0; c < t->ncols; c++) {
                const char *v = cell[c] ? cell[c] : "";
                if (t->mode == TT_RAW)
                    tt_raw (v);
                else {
                    tt_name (t, c, 0, name, sizeof name);
                    printf ("%s=", name);
                    tt_quoted (v);
                }
                putchar (c + 1 < t->ncols ? ' ' : '\n');
            }
        for (int c = 0; c < t->ncols; c++)
            free (cell[c]);
    }
    t->shown = t->nrows;
}

/* The width of the terminal on stdout, 0 without one. */
BOS_SHARED size_t
tt_screen (void)
{
    struct winsize ws;
    if (!isatty (STDOUT_FILENO))
        return 0;
    if (ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0)
        return ws.ws_col;
    const char *s = getenv ("COLUMNS");
    int n = s ? atoi (s) : 0;
    return n > 0 ? (size_t) n : 80;
}
#endif
#endif
