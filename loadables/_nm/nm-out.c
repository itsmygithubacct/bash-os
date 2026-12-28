/* SPDX-License-Identifier: MIT */
/* Printing tables. See nm-out.h. */
#define _GNU_SOURCE
#include <langinfo.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include "nm-out.h"

#define NT_LABEL 40
#define NT_LINE 79

static void *
nt_need (void *p)
{
    if (!p) { fputs ("out of memory\n", stderr); abort (); }
    return p;
}

struct nt *
nt_new (const char *head, int grouped, const char *columns)
{
    struct nt *t = nt_need (calloc (1, sizeof *t));
    t->head = head;
    t->grouped = grouped;
    t->column = nt_need (calloc (strlen (columns) / 2 + 2, sizeof *t->column));
    for (const char *p = columns; *p; ) {
        size_t n = strcspn (p, ",");
        t->column[t->columns++] = nt_need (strndup (p, n));
        p += n + (p[n] == ',');
    }
    return t;
}

void
nt_free (struct nt *t)
{
    if (!t) return;
    for (size_t i = 0; i < t->rows; i++) {
        for (int k = 0; k < t->columns; k++) free (t->row[i].cell[k].text.s);
        free (t->row[i].cell); free (t->row[i].group);
    }
    for (int k = 0; k < t->columns; k++) free (t->column[k]);
    free (t->row); free (t->column); free (t);
}

void
nt_row (struct nt *t, const char *group, const char *colour)
{
    t->row = nt_need (realloc (t->row, (t->rows + 1) * sizeof *t->row));
    t->row[t->rows++] = (struct nt_row) { group ? nt_need (strdup (group)) : NULL, colour, nt_need (calloc (t->columns + 1, sizeof (struct nt_cell))) };
}

void
nt_item (struct nt *t, int column, const char *text)
{
    struct nt_cell *c = &t->row[t->rows - 1].cell[column];
    c->list = 1;
    if (!text) return;
    nm_buf_add (&c->text, text, strlen (text) + 1);
    c->n++;
}

void nt_none (struct nt *t, int column) { nt_item (t, column, NULL); }
void nt_paint (struct nt *t, int column, const char *colour) { t->row[t->rows - 1].cell[column].colour = colour; }

void
nt_put (struct nt *t, int column, const char *text)
{
    nt_item (t, column, text);
    t->row[t->rows - 1].cell[column].list = 0;
}

void
nt_again (struct nt *t, int column, const char *text)
{
    struct nt_cell *c = &t->row[t->rows - 1].cell[column];
    c->text.n = c->n = 0;
    nt_put (t, column, text);
}

void
nt_putf (struct nt *t, int column, const char *format, ...)
{
    char *text = NULL;
    va_list ap;

    va_start (ap, format);
    if (vasprintf (&text, format, ap) < 0) nt_need (NULL);
    va_end (ap);
    nt_put (t, column, text);
    free (text);
}

/* The character at S and its length; a byte that begins none stands for itself. */
static unsigned
nt_char (const char *s, int *length)
{
    const unsigned char *p = (const unsigned char *) s;
    int more = p[0] < 0xc2 ? 0 : p[0] < 0xe0 ? 1 : p[0] < 0xf0 ? 2 : p[0] < 0xf5 ? 3 : 0;
    unsigned c = more == 1 ? p[0] & 0x1f : more == 2 ? p[0] & 0x0f : more == 3 ? p[0] & 7 : p[0];

    *length = 1;
    for (int i = 1; i <= more; i++) { if ((p[i] & 0xc0) != 0x80) return p[0]; c = c << 6 | (p[i] & 0x3f); }
    *length = more + 1;
    return c;
}

/* Columns of a character on the screen, from the public tables of Unicode in short. */
static int
nt_columns_of (unsigned c)
{
    static const unsigned none[][2] = { { 0x300, 0x36f }, { 0x483, 0x489 }, { 0x591, 0x5bd }, { 0x610, 0x61a }, { 0x64b, 0x65f }, { 0x200b, 0x200f }, { 0x202a, 0x202e }, { 0x2060, 0x2064 }, { 0x20d0, 0x20f0 }, { 0xfe00, 0xfe0f }, { 0xfe20, 0xfe2f }, { 0xfeff, 0xfeff } };
    static const unsigned two[][2] = { { 0x1100, 0x115f }, { 0x2e80, 0x303e }, { 0x3041, 0x33ff }, { 0x3400, 0x4dbf }, { 0x4e00, 0xa4cf }, { 0xa960, 0xa97f }, { 0xac00, 0xd7a3 }, { 0xf900, 0xfaff }, { 0xfe30, 0xfe6f }, { 0xff01, 0xff60 }, { 0xffe0, 0xffe6 }, { 0x1f300, 0x1f64f }, { 0x1f680, 0x1f6ff }, { 0x1f900, 0x1f9ff }, { 0x20000, 0x3fffd } };

    if (c < 0x300) return 1;
    for (size_t i = 0; i < sizeof none / sizeof *none; i++) if (c >= none[i][0] && c <= none[i][1]) return 0;
    for (size_t i = 0; i < sizeof two / sizeof *two; i++) if (c >= two[i][0] && c <= two[i][1]) return 2;
    return 1;
}

static int
nt_utf8 (void)
{
    const char *set = nl_langinfo (CODESET);
    return set && (!strcasecmp (set, "UTF-8") || !strcasecmp (set, "UTF8"));
}

static int
nt_width (const char *s)
{
    int w = 0, n;
    for (; *s; s += n) {
        unsigned c;
        if (*s == 27 && s[1] == '[' && s[2 + strspn (s + 2, "0123456789;")] == 'm') { n = 3 + strspn (s + 2, "0123456789;"); continue; }     /* a colour */
        c = nt_char (s, &n); w += nt_columns_of (c);
    }
    return w;
}

void
nt_say (const char *s)
{
    int n, whole = nt_utf8 (), screen = isatty (1);

    for (; *s; s += n) {
        unsigned c = nt_char (s, &n);
        /* the name of a network comes from anybody: it does not get to steer the terminal */
        if (screen && (c < 32 || (c >= 127 && c < 160)) && c != '\n' && c != '\t') putchar ('?');
        else if (whole || (n == 1 && (unsigned char) *s < 128)) fwrite (s, 1, n, stdout);
        else putchar ('?');
    }
}

int nt_multi (const struct nt_view *v, int mode) { return (v->mode ? v->mode : mode) == NT_MULTI; }
int nt_plain_signs (void) { return !nt_utf8 (); }

/* The texts of a cell as one, with BETWEEN; "--" for none unless terse. */
static char *
nt_join (const struct nt_cell *c, const struct nt_view *v)
{
    struct nm_buf b = { 0 };
    const char *s = c->text.s;

    nm_buf_add (&b, "", 0);
    for (size_t i = 0; i < c->n; i++, s += strlen (s) + 1) { if (i) nm_buf_puts (&b, " | "); nm_buf_puts (&b, s); }
    if (!b.n && !v->terse) nm_buf_puts (&b, "--");
    return b.s ? b.s : nt_need (strdup (""));
}

static void
nt_value (const struct nt_view *v, const char *colour, const char *text, int escape)
{
    if (v->colour && colour) printf ("\033[%sm", colour);
    if (escape) for (; *text; text++) {
        char one[2] = { *text, 0 };
        if (*text == ':' || *text == '\\') putchar ('\\');
        if ((unsigned char) *text < 0x80) nt_say (one);
        else { int n; char many[8] = ""; nt_char (text, &n); memcpy (many, text, n); nt_say (many); text += n - 1; }
    } else nt_say (text);
    if (v->colour && colour) fputs ("\033[0m", stdout);
}

static void nt_line (int c, int n) { while (n-- > 0) putchar (c); putchar ('\n'); }

void
nt_title (const struct nt_view *v, int mode, const char *title)
{
    int w = nt_width (title), wide = nt_multi (v, mode) ? NT_LINE : w + 4;

    if (!v->pretty) return;
    nt_line ('=', wide);
    printf ("%*s", nt_multi (v, mode) ? w < NT_LINE ? (NT_LINE - w) / 2 : 0 : 2, "");
    nt_say (title);
    putchar ('\n');
    nt_line ('=', wide);
}

/* One line for each value; those of a cell with several are numbered. */
static void
nt_print_list (const struct nt *t, const int *field, const struct nt_view *v)
{
    for (size_t r = 0; r < t->rows; r++) {
        const struct nt_row *w = &t->row[r];
        for (int x = 0; field[x] >= 0; x++) {
            const struct nt_cell *c = &w->cell[field[x]];
            const char *s = c->text.s;
            for (size_t i = 0; i < (c->list ? c->n : 1); i++) {
                struct nm_buf label = { 0 };
                const char *text = i < c->n ? s : "";
                nm_buf_printf (&label, "%s%s%s", t->grouped ? w->group : "", t->grouped ? "." : "", t->column[field[x]]);
                if (c->list) nm_buf_printf (&label, "[%zu]", i + 1);
                nm_buf_puts (&label, ":");
                printf ("%-*s", v->terse ? 0 : NT_LABEL, label.s);
                nt_value (v, c->colour ? c->colour : w->colour, *text || v->terse ? text : "--", 0);
                putchar ('\n');
                free (label.s);
                if (i < c->n) s += strlen (s) + 1;
            }
        }
        if (v->pretty) nt_line ('-', NT_LINE);
    }
}

void
nt_print (const struct nt *t, const int *field, const struct nt_view *v, int mode, const char *title)
{
    int first = t->head ? 1 : 0, columns = first, *wide, *all = NULL, line = title ? nt_width (title) + 4 : 0;
    char **text;

    if (!field) {
        field = all = nt_need (malloc ((t->columns + 1) * sizeof *all));
        for (int i = 0; i < t->columns; i++) all[i] = i;
        all[t->columns] = -1;
    }
    if (title) nt_title (v, mode, title);
    if (nt_multi (v, mode)) { nt_print_list (t, field, v); free (all); return; }
    while (field[columns - first] >= 0) columns++;
    wide = nt_need (calloc (columns + 1, sizeof *wide));
    text = nt_need (calloc ((t->rows + 1) * (columns + 1), sizeof *text));
    for (int k = 0; k < columns; k++) wide[k] = nt_width (first && !k ? t->head : t->column[field[k - first]]);
    for (size_t r = 0; r < t->rows; r++) for (int k = 0; k < columns; k++) {
        char *s = first && !k ? nt_need (strdup (t->row[r].group)) : nt_join (&t->row[r].cell[field[k - first]], v);
        text[r * columns + k] = s;
        if (nt_width (s) > wide[k]) wide[k] = nt_width (s);
    }
    if (!v->terse) {
        for (int k = 0; k < columns; k++) {
            const char *name = first && !k ? t->head : t->column[field[k - first]];
            printf ("%s%s%*s", k ? "  " : "", name, wide[k] - nt_width (name), "");
            line += wide[k] + 2;
        }
        puts (" ");
        if (v->pretty) nt_line ('-', line);
    }
    for (size_t r = 0; r < t->rows; r++) {
        for (int k = 0; k < columns; k++) {
            const struct nt_cell *c = first && !k ? NULL : &t->row[r].cell[field[k - first]];
            const char *s = text[r * columns + k];
            if (k) fputs (v->terse ? ":" : "  ", stdout);
            nt_value (v, c && c->colour ? c->colour : t->row[r].colour, s, v->terse && !v->plain);
            if (!v->terse) printf ("%*s", wide[k] - nt_width (s), "");
        }
        puts (v->terse ? "" : " ");
    }
    for (size_t i = 0; i < t->rows * columns; i++) free (text[i]);
    free (text); free (wide); free (all);
}

int *
nt_fields (const char *list, const char *all, char *bad, size_t size)
{
    int *field = nt_need (malloc ((strlen (list) + strlen (all) + 2) * sizeof *field)), n = 0;

    for (const char *p = list; *p; p += strcspn (p, ",")) {
        size_t k;
        int at = 0, found = 0;
        p += strspn (p, ", ");
        k = strcspn (p, ",");
        while (k && p[k - 1] == ' ') k--;
        if (!k) continue;
        for (const char *q = all; *q; at++) {
            size_t m = strcspn (q, ",");
            if (m == k && !strncasecmp (p, q, k)) { field[n++] = at; found = 1; break; }
            q += m + (q[m] == ',');
        }
        if (!found) { snprintf (bad, size, "%.*s", (int) k, p); free (field); return NULL; }
    }
    field[n] = -1;
    return field;
}
