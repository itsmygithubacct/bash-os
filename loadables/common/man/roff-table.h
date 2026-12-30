/* SPDX-License-Identifier: MIT */
/* roff-table.h — tables between .TS and .TE for roff.h, as tbl(1) describes
 * them: drawn in characters.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_ROFF_TABLE_H
#define BASH_OS_ROFF_TABLE_H

#include "man/roff.h"

#define TB_COLUMNS 128

struct tb_form {
    char kind;                  /* l r c n a s ^ _ = */
    char bars;                  /* lines at its right: 0, 1 or 2 */
    signed char font;           /* -1: none asked for */
    char equal, grow, top;
    int gap;                    /* columns to the next, -1: the usual */
    int width;                  /* at least, in units */
};
struct tb_format { struct tb_form at[TB_COLUMNS]; int n, before; /* lines at the left */ };

struct tb_cell {
    char *text;
    struct rf_row *rows;        /* of a text block */
    int n_rows;
    struct rf_cell *cells;
    int n, width;               /* of a single line */
    int left, right;            /* of the point, for n */
    int plain;                  /* no number in a column n */
    int block, rule, down;      /* T{; \_ \=; \^ */
};
struct tb_row { int format; int rule; char *request; struct tb_cell *at; int n; int height; };

struct table {
    struct tb_format *formats;
    int n_formats;
    struct tb_row *rows;
    int n_rows, columns;
    int box, all, twice, center, expand, tab, point, no_spaces;
    int width[TB_COLUMNS], left[TB_COLUMNS], right[TB_COLUMNS], gap[TB_COLUMNS], x[TB_COLUMNS];
    int bars[TB_COLUMNS + 1];   /* the most lines between columns */
    int total;
};

static char *
tb_source_line (struct roff *r)
{
    struct rf_source *s = &r->in[r->depth - 1];
    if (s->at >= s->end) return NULL;
    const char *end = memchr (s->at, '\n', (size_t) (s->end - s->at));
    size_t n = end ? (size_t) (end - s->at) : (size_t) (s->end - s->at);
    char *line = xmalloc (n + 1);
    memcpy (line, s->at, n);
    line[n] = '\0';
    s->at += n + (end != NULL);
    return line;
}

static void
tb_options (struct table *t, char *line)
{
    for (char *p = line; *p && *p != ';'; ) {
        if (!isalpha ((unsigned char) *p)) { p++; continue; }
        size_t n = 0;
        while (isalpha ((unsigned char) p[n])) n++;
        char word[32] = "";
        for (size_t i = 0; i < n && i < 31; i++) { word[i] = (char) tolower ((unsigned char) p[i]); word[i + 1] = 0; }
        p += n;
        char *arg = NULL;
        while (*p == ' ') p++;
        if (*p == '(') { arg = p + 1; p = *arg ? strchr (arg + 1, ')') : NULL; if (!p) p = arg + strlen (arg); else p++; }
        if (!strcmp (word, "box") || !strcmp (word, "frame")) t->box = 1;
        else if (!strcmp (word, "allbox")) t->box = t->all = 1;
        else if (!strcmp (word, "doublebox") || !strcmp (word, "doubleframe")) t->box = t->twice = 1;
        else if (!strcmp (word, "center") || !strcmp (word, "centre")) t->center = 1;
        else if (!strcmp (word, "expand")) t->expand = 1;
        else if (!strcmp (word, "nospaces")) t->no_spaces = 1;
        else if (!strcmp (word, "tab") && arg) t->tab = (unsigned char) *arg;
        else if (!strcmp (word, "decimalpoint") && arg) t->point = (unsigned char) *arg;
    }
}

static struct tb_format *
tb_format_new (struct table *t)
{
    t->formats = xrealloc (t->formats, (size_t) (t->n_formats + 1) * sizeof *t->formats);
    struct tb_format *f = &t->formats[t->n_formats++];
    memset (f, 0, sizeof *f);
    return f;
}

/* The lines that say what the columns are, up to the one that ends with ".". */
static void
tb_read_format (struct roff *r, struct table *t, char *line)
{
    struct tb_format *f = tb_format_new (t);
    for (; line; free (line), line = tb_source_line (r)) {
        for (char *p = line; ; ) {
            while (*p == ' ' || *p == '\t') p++;
            if (!*p) break;
            if (*p == '.') { free (line); if (!f->n && !f->before && t->n_formats > 1) t->n_formats--; return; }
            if (*p == ',') { p++; if (f->n) f = tb_format_new (t); continue; }
            if (*p == '|') {
                if (f->n) f->at[f->n - 1].bars++; else f->before++;
                p++;
                continue;
            }
            char kind = (char) tolower ((unsigned char) *p++);
            if (kind == '-') kind = '_';
            if (!strchr ("lrcnas^_=", kind) || f->n == TB_COLUMNS) continue;
            struct tb_form *c = &f->at[f->n++];
            c->kind = kind;
            c->font = -1;
            c->gap = -1;
            for (;;) {
                while (*p == ' ' || *p == '\t') {
                    /* A blank ends the column but for what belongs to it. */
                    p++;
                }
                int m = tolower ((unsigned char) *p);
                if (isdigit (m)) { c->gap = (int) strtol (p, &p, 10); continue; }
                if (m == 'b') { c->font = RF_B; p++; continue; }
                if (m == 'i') { c->font = RF_I; p++; continue; }
                if (m == 'e') { c->equal = 1; p++; continue; }
                if (m == 'x') { c->grow = 1; p++; continue; }
                if (m == 't') { c->top = 1; p++; continue; }
                if (m == 'd' || m == 'u' || m == 'z') { p++; continue; }
                if (m == 'f') {
                    char name[32] = "";
                    p++;
                    while (*p == ' ') p++;
                    if (*p == '(') { p++; size_t k = strcspn (p, ")"); snprintf (name, sizeof name, "%.*s", (int) k, p); p += k + (p[k] != 0); }
                    else if (*p) {
                        name[0] = *p++;
                        if (isalpha ((unsigned char) *p) && (name[0] == 'C' || name[0] == 'H' || name[0] == 'T' ||
                            (name[0] == 'B' && *p == 'I'))) name[1] = *p++;
                    }
                    int font = rf_font_named (r, name);
                    if (font >= 0) c->font = (signed char) font;
                    continue;
                }
                if (m == 'p' || m == 'v') {
                    p++;
                    while (*p == '+' || *p == '-' || isdigit ((unsigned char) *p)) p++;
                    continue;
                }
                if (m == 'm' && p[1] == '(') { p += strcspn (p, ")"); if (*p) p++; continue; }
                if (m == 'w') {
                    p++;
                    while (*p == ' ') p++;
                    char number[64];
                    size_t k;
                    if (*p == '(') { p++; k = strcspn (p, ")"); snprintf (number, sizeof number, "%.*s", (int) k, p); p += k + (p[k] != 0); }
                    else { k = strspn (p, "0123456789."); snprintf (number, sizeof number, "%.*s", (int) k, p); p += k; }
                    rf_number_of (r, number, 'n', &c->width);
                    continue;
                }
                break;
            }
        }
        if (f->n) f = tb_format_new (t);
    }
}

/* Set TEXT as one line, in FONT if that is not -1. */
static void
tb_set (struct roff *r, struct tb_cell *cell, const char *text, int font)
{
    struct rf_env *e = r->env;
    struct rf_line keep = e->line;
    int was = e->font, last = e->last_font, start = e->start, joined = e->joined;
    memset (&e->line, 0, sizeof e->line);
    e->start = 0;
    if (font >= 0) e->font = e->last_font = font;
    rf_text_string (r, text);
    for (size_t i = 0; i < e->line.n; i++) if (e->line.at[i].kind == RF_SPACE) e->line.at[i].kind = RF_MOVE;
    cell->cells = e->line.at;
    cell->n = (int) e->line.n;
    cell->width = rf_width (&e->line, 0, e->line.n);
    e->line = keep;
    e->font = was;
    e->last_font = last;
    e->start = start;
    e->joined = joined;
}

/* A text block, in lines of WIDTH. */
static void
tb_block (struct roff *r, struct tb_cell *cell, const struct tb_form *form, int width)
{
    struct rf_env *was = r->env, *e = rf_env_copy (was);
    e->indent = 0;
    e->fill = 1;
    e->length = width > 0 ? width : RF_EM;
    if (form->font >= 0) e->font = e->last_font = form->font;
    if (form->kind == 'c') e->adjust = 'c';
    else if (form->kind == 'r') e->adjust = 'r';
    struct rf_def *def;
    int space = r->no_space;
    void (*trap) (struct roff *) = r->trap, (*trap2) (struct roff *) = r->trap2;
    r->trap = r->trap2 = NULL;
    r->env = e;
    r->no_space = 0;
    rf_div_begin (r, "");
    rf_run_text (r, cell->text);
    rf_break (r);
    def = rf_div_end (r);
    r->env = was;
    was->from_right = e->from_right;
    r->no_space = space;
    r->trap = trap;
    r->trap2 = trap2;
    cell->rows = def->rows;
    cell->n_rows = def->n_rows;
    while (cell->n_rows && rf_row_blank (&cell->rows[cell->n_rows - 1])) free (cell->rows[--cell->n_rows].at);
    free (def);
    free (e->line.at);
    free (e);
    cell->width = 0;
    for (int i = 0; i < cell->n_rows; i++) if (cell->rows[i].n * RF_EM > cell->width) cell->width = cell->rows[i].n * RF_EM;
}

static const struct tb_form *
tb_form (const struct table *t, const struct tb_row *row, int column)
{
    static const struct tb_form plain = { 'l', 0, -1, 0, 0, 0, -1, 0 };
    const struct tb_format *f = &t->formats[row->format];
    return column < f->n ? &f->at[column] : &plain;
}

/* How many columns the cell takes. */
static int
tb_span (const struct table *t, const struct tb_row *row, int column)
{
    int n = 1;
    while (column + n < t->columns && tb_form (t, row, column + n)->kind == 's') n++;
    return n;
}

static void
tb_read_rows (struct roff *r, struct table *t)
{
    char *line;
    int format = 0, used = 0;
    while ((line = tb_source_line (r))) {
        if (!strncmp (line, ".TE", 3)) { free (line); return; }
        if (!strcmp (line, ".T&") || !strncmp (line, ".T& ", 4)) {
            free (line);
            format = t->n_formats;
            line = tb_source_line (r);
            if (line) tb_read_format (r, t, line);
            used = 0;
            if (format >= t->n_formats) format = t->n_formats - 1;
            continue;
        }
        t->rows = xrealloc (t->rows, (size_t) (t->n_rows + 1) * sizeof *t->rows);
        struct tb_row *row = &t->rows[t->n_rows++];
        memset (row, 0, sizeof *row);
        if (line[0] == '.' && !isdigit ((unsigned char) line[1]) && line[1]) { row->request = line; row->format = format; continue; }
        if (line[0] == '\'' && line[1] == '\\') { row->request = line; row->format = format; continue; }
        if (!strcmp (line, "_") || !strcmp (line, "=")) { row->rule = *line == '=' ? 2 : 1; row->format = format; free (line); continue; }
        if (used && format + 1 < t->n_formats) format++;
        used = 1;
        row->format = format;
        /* A line of the format that is all rules does not take data. */
        const struct tb_format *f = &t->formats[format];
        for (;;) {
            int rules = f->n > 0;
            for (int i = 0; i < f->n; i++) if (f->at[i].kind != '_' && f->at[i].kind != '=') rules = 0;
            if (!rules || format + 1 >= t->n_formats) break;
            row->rule = 3;
            t->rows = xrealloc (t->rows, (size_t) (t->n_rows + 1) * sizeof *t->rows);
            row = &t->rows[t->n_rows++];
            memset (row, 0, sizeof *row);
            row->format = ++format;
            f = &t->formats[format];
        }
        char *p = line;
        for (int column = 0; p && column < TB_COLUMNS; column++) {
            row->at = xrealloc (row->at, (size_t) (column + 1) * sizeof *row->at);
            struct tb_cell *cell = &row->at[column];
            memset (cell, 0, sizeof *cell);
            row->n = column + 1;
            /* Columns that are part of the one before get no data of their own,
               but their place in the line counts. */
            char *next = NULL;
            /* A line that goes on behind a backslash. */
            size_t len;
            while ((len = strlen (p)) && p[len - 1] == '\\' && (len < 2 || p[len - 2] != '\\')) {
                char *more = tb_source_line (r);
                if (!more) break;
                struct rf_text whole = { NULL, 0, 0 };
                rf_put (&whole, p, len - 1);
                rf_puts (&whole, more);
                free (more);
                free (line);
                p = line = whole.s;
            }
            if (!strncmp (p, "T{", 2) && (!p[2] || p[2] == ' ')) {
                struct rf_text body = { NULL, 0, 0 };
                rf_put (&body, "", 0);
                char *more;
                while ((more = tb_source_line (r))) {
                    if (!strncmp (more, "T}", 2) && (!more[2] || (unsigned char) more[2] == t->tab)) break;
                    rf_puts (&body, more);
                    rf_puts (&body, "\n");
                    free (more);
                }
                cell->text = body.s;
                cell->block = 1;
                free (line);
                line = more;
                p = more ? more + 2 : NULL;
                if (p && *p) p++; else p = NULL;
                continue;
            }
            if ((next = strchr (p, t->tab))) *next++ = '\0';
            if (!strcmp (p, "\\_") || !strcmp (p, "_")) cell->rule = 1;
            else if (!strcmp (p, "\\=") || !strcmp (p, "=")) cell->rule = 2;
            else if (!strcmp (p, "\\^")) cell->down = 1;
            else {
                if (t->no_spaces) { while (*p == ' ') p++; len = strlen (p); while (len && p[len - 1] == ' ') p[--len] = '\0'; }
                cell->text = rf_dup (p);
            }
            p = next;
        }
        free (line);
        int rules = row->n;
        for (int c = 0; c < row->n; c++) rules -= row->at[c].rule != 0;
        if (row->n > 1 && !rules && row->n >= f->n) {
            free (row->at);
            row->at = NULL;
            row->n = 0;
            row->rule = 3;
        }
    }
}

/* Where a number is lined up: behind its last digit or at the point. */
static size_t
tb_point (const char *s, int point)
{
    const char *at = strstr (s, "\\&");
    if (at) return (size_t) (at - s);
    size_t found = 0;
    int any = 0;
    for (const char *p = s; *p; p++)
        if (*p == point && (isdigit ((unsigned char) p[1]) || (p > s && isdigit ((unsigned char) p[-1])))) { found = (size_t) (p - s); any = 1; }
    if (any) return found;
    for (size_t i = strlen (s); i > 0; i--) if (isdigit ((unsigned char) s[i - 1])) return i;
    return strlen (s);
}

static struct tb_cell *
tb_cell_at (const struct tb_row *row, int column)
{
    return column < row->n ? &row->at[column] : NULL;
}

static void
tb_measure (struct roff *r, struct table *t)
{
    int room = r->env->length - r->env->indent;
    for (int i = 0; i < t->n_formats; i++) {
        struct tb_format *f = &t->formats[i];
        if (f->n > t->columns) t->columns = f->n;
        if (f->before > t->bars[0]) t->bars[0] = f->before;
        for (int c = 0; c < f->n; c++) if (f->at[c].bars > t->bars[c + 1]) t->bars[c + 1] = f->at[c].bars;
    }
    for (int i = 0; i < t->n_rows; i++) if (t->rows[i].n > t->columns) t->columns = t->rows[i].n;
    if (!t->columns) t->columns = 1;
    if (t->columns > TB_COLUMNS) t->columns = TB_COLUMNS;
    for (int c = 0; c < t->columns; c++) {
        t->gap[c] = -1;
        for (int i = 0; i < t->n_formats; i++) {
            const struct tb_format *f = &t->formats[i];
            if (c < f->n && f->at[c].gap > t->gap[c]) t->gap[c] = f->at[c].gap;
            if (c < f->n && f->at[c].width > t->width[c]) t->width[c] = f->at[c].width;
        }
        if (t->gap[c] < 0) t->gap[c] = 3;
        if (t->all && c + 1 < t->columns && !t->bars[c + 1]) t->bars[c + 1] = 1;
    }
    /* Single lines first, then what spans, then text blocks. */
    for (int pass = 0; pass < 3; pass++)
        for (int i = 0; i < t->n_rows; i++) {
            struct tb_row *row = &t->rows[i];
            if (row->rule || row->request) continue;
            for (int c = 0; c < row->n; c++) {
                struct tb_cell *cell = &row->at[c];
                const struct tb_form *form = tb_form (t, row, c);
                if (form->kind == 's' || form->kind == '^' || !cell->text) continue;
                int span = tb_span (t, row, c);
                if (pass == 2 ? !cell->block : cell->block || (span > 1) != pass) continue;
                int have = 0;
                for (int k = 0; k < span; k++) have += t->width[c + k] + (k ? t->gap[c + k - 1] * RF_EM : 0);
                if (pass == 2) {
                    int asked = 0;
                    for (int k = 0; k < span; k++) asked += tb_form (t, row, c + k)->width;
                    int width = asked ? have : (r->env->length * span / (t->columns + 1) + RF_EM / 2);
                    if (width < have) width = have;
                    tb_block (r, cell, form, width / RF_EM * RF_EM);
                } else {
                    tb_set (r, cell, cell->text, form->font);
                    if (form->kind == 'n' && span == 1 && !strpbrk (cell->text, "0123456789")) cell->plain = 1;
                    if (form->kind == 'n' && span == 1 && !cell->plain) {
                        struct tb_cell part;
                        char *front = rf_dup (cell->text);
                        front[tb_point (front, t->point)] = '\0';
                        tb_set (r, &part, front, form->font);
                        free (part.cells);
                        free (front);
                        cell->left = part.width;
                        cell->right = cell->width - part.width;
                        if (cell->left > t->left[c]) t->left[c] = cell->left;
                        if (cell->right > t->right[c]) t->right[c] = cell->right;
                        continue;
                    }
                }
                if (cell->width > have) {
                    int more = cell->width - have;
                    for (int k = span; k > 0; k--) { int part = (more / RF_EM + (span > 2 ? k - 1 : 0)) / k * RF_EM; t->width[c + span - k] += part; more -= part; }
                }
            }
            if (!pass) for (int c = 0; c < t->columns; c++) if (t->left[c] + t->right[c] > t->width[c]) t->width[c] = t->left[c] + t->right[c];
        }
    for (int c = 0; c < t->columns; c++) if (t->width[c] < RF_EM) t->width[c] = RF_EM;
    int widest = 0;
    for (int c = 0; c < t->columns; c++) {
        int equal = 0;
        for (int i = 0; i < t->n_formats; i++) if (c < t->formats[i].n && t->formats[i].at[c].equal) equal = 1;
        if (equal && t->width[c] > widest) widest = t->width[c];
    }
    for (int c = 0; c < t->columns; c++)
        for (int i = 0; i < t->n_formats; i++) if (c < t->formats[i].n && t->formats[i].at[c].equal) t->width[c] = widest;
    int edge = t->box ? 1 : 0, total = 0, growing = 0;
    t->x[0] = (t->box || t->bars[0]) ? 2 * RF_EM : 0;
    (void) edge;
    for (int c = 0; c < t->columns; c++) {
        total += t->width[c] + (c + 1 < t->columns ? t->gap[c] * RF_EM : 0);
        for (int i = 0; i < t->n_formats; i++) if (c < t->formats[i].n && t->formats[i].at[c].grow) { growing++; break; }
    }
    total += t->x[0] + (t->box || t->bars[t->columns] ? 2 * RF_EM : 0);
    if (growing && total < room) {
        int more = (room - total) / RF_EM, k = growing;
        char grown[TB_COLUMNS] = { 0 };
        for (int c = 0; c < t->columns; c++) {
            int grows = 0;
            for (int i = 0; i < t->n_formats; i++) if (c < t->formats[i].n && t->formats[i].at[c].grow) grows = 1;
            if (!grows) continue;
            int part = more / k;
            grown[c] = 1;
            t->width[c] += part * RF_EM;
            more -= part;
            k--;
            total += part * RF_EM;
        }
        /* Text in such a column has the whole of it. */
        for (int i = 0; i < t->n_rows; i++)
            for (int c = 0; c < t->rows[i].n; c++) {
                struct tb_cell *cell = &t->rows[i].at[c];
                if (!cell->block || !grown[c]) continue;
                for (int k2 = 0; k2 < cell->n_rows; k2++) free (cell->rows[k2].at);
                free (cell->rows);
                tb_block (r, cell, tb_form (t, &t->rows[i], c), t->width[c]);
            }
    } else if (t->expand && total < room && t->columns > 1) {
        int more = (room - total) / RF_EM, k = t->columns - 1;
        for (int c = 0; c + 1 < t->columns; c++, k--) { int part = more / k; t->gap[c] += part; more -= part; total += part * RF_EM; }
    }
    for (int c = 1; c < t->columns; c++) t->x[c] = t->x[c - 1] + t->width[c - 1] + t->gap[c - 1] * RF_EM;
    t->total = total;
}

static void
tb_paint (struct rf_row *out, const struct rf_cell *at, int n, int x)
{
    for (int i = 0; i < n; i++) {
        if (at[i].kind == RF_GLYPH) {
            int column = (x + RF_EM / 2) / RF_EM;
            if (!at[i].w && column > 0 && column <= out->n && rf_combining (at[i].c)) out->at[column - 1].over = at[i].c;
            else rf_row_put (out, column, at[i].c, at[i].font);
            for (int k = 1; k < at[i].w / RF_EM; k++) rf_row_put (out, column + k, 0, at[i].font);
        }
        if (at[i].kind <= RF_MOVE) x += at[i].w;
    }
}

/* The column a line between C-1 and C stands in. */
static int
tb_bar_x (const struct table *t, int c)
{
    if (!c) return 0;
    if (c == t->columns) return t->total - RF_EM;
    return t->x[c] - (t->gap[c - 1] * RF_EM) + (t->gap[c - 1] - 1) / 2 * RF_EM;
}

/* Is there a line between the columns C-1 and C beside row I? */
static int
tb_bar (const struct table *t, int i, int c)
{
    if (i < 0 || i >= t->n_rows) return 0;
    if (t->box && (!c || c == t->columns)) return 1;
    const struct tb_row *row = &t->rows[i];
    const struct tb_format *f = &t->formats[row->format];
    if (c && c < t->columns && !row->rule && tb_form (t, row, c)->kind == 's') return 0;
    if (!c) return f->before > 0;
    if (t->all && c < t->columns) return 1;
    return c <= f->n && f->at[c - 1].bars > 0;
}

static uint32_t
tb_joint (int up, int down, int left, int right)
{
    static const uint32_t shapes[16] = { ' ', 0x2500, 0x2500, 0x2500, 0x2502, 0x250C, 0x2510, 0x252C,
                                         0x2502, 0x2514, 0x2518, 0x2534, 0x2502, 0x251C, 0x2524, 0x253C };
    return shapes[(up ? 8 : 0) | (down ? 4 : 0) | (left ? 2 : 0) | (right ? 1 : 0)];
}

/* The next row with text above (STEP -1) or below I, or -1. */
static int
tb_beside (const struct table *t, int i, int step)
{
    for (i += step; i >= 0 && i < t->n_rows; i += step) if (!t->rows[i].request && !t->rows[i].rule) return i;
    return -1;
}

static void
tb_put_row (struct roff *r, const struct table *t, struct rf_row *row, int indent)
{
    struct rf_row out = { NULL, 0 };
    int by = indent / RF_EM;
    (void) t;
    for (int i = 0; i < row->n; i++) if (row->at[i].c != ' ') {
        rf_row_put (&out, i + by, row->at[i].c, row->at[i].font);
        if (i + by >= 0 && i + by < out.n) out.at[i + by].over = row->at[i].over;
    }
    free (row->at);
    rf_row_out (r, &out);
}

/* A line across, between the rows UP and DOWN of which either may be -1. One
   made of PARTS, a line in each column, does not reach the bars from the left. */
static void
tb_rule_row (struct roff *r, const struct table *t, int up, int down, int parts, int indent)
{
    struct rf_row out = { NULL, 0 };
    int right = t->box || tb_bar (t, up, t->columns) || tb_bar (t, down, t->columns), to = t->total - (right ? RF_EM : 0);
    for (int x = 0; x <= to; x += RF_EM) rf_row_put (&out, x / RF_EM, 0x2500, RF_R);
    for (int c = 0; c <= t->columns; c++) {
        int above = tb_bar (t, up, c), below = tb_bar (t, down, c);
        if (!above && !below) continue;
        int x = tb_bar_x (t, c);
        rf_row_put (&out, x / RF_EM, tb_joint (above, below, x > 0 && (!parts || c == t->columns), x < to), RF_R);
    }
    tb_put_row (r, t, &out, indent);
}

static void
tb_draw (struct roff *r, struct table *t)
{
    int indent = r->env->indent, room = r->env->length - indent;
    if (t->center && t->total < room) indent += (room - t->total - (t->box ? 2 * RF_EM : 0)) / 2 / RF_EM * RF_EM;
    int last = -1;                      /* the row with text before */
    if (t->box) tb_rule_row (r, t, -1, tb_beside (t, -1, 1), 0, indent);
    else {
        /* The bars start above the text. */
        int first = tb_beside (t, -1, 1);
        struct rf_row out = { NULL, 0 };
        for (int c = 0; c <= t->columns; c++) if (tb_bar (t, first, c)) rf_row_put (&out, tb_bar_x (t, c) / RF_EM, 0x2502, RF_R);
        if (out.n) { if (!r->div) r->blank = 0; tb_put_row (r, t, &out, indent); }
    }
    for (int i = 0; i < t->n_rows && !r->ended; i++) {
        struct tb_row *row = &t->rows[i];
        if (row->request) {
            struct rf_text line = { NULL, 0, 0 };
            rf_puts (&line, row->request);
            rf_puts (&line, "\n");
            rf_run_text (r, line.s);
            free (line.s);
            continue;
        }
        if (row->rule) { tb_rule_row (r, t, last, tb_beside (t, i, 1), row->rule == 3, indent); continue; }
        if (t->all && last >= 0 && last == i - 1) tb_rule_row (r, t, last, i, 0, indent);
        last = i;
        int height = 1;
        for (int c = 0; c < row->n; c++) if (row->at[c].n_rows > height) height = row->at[c].n_rows;
        /* A row in which every cell is a rule. */
        struct rf_row *lines = xmalloc ((size_t) height * sizeof *lines);
        memset (lines, 0, (size_t) height * sizeof *lines);
        for (int c = 0; c < t->columns; c++) {
            const struct tb_form *form = tb_form (t, row, c);
            struct tb_cell *cell = tb_cell_at (row, c);
            if (form->kind == 's') continue;
            int span = tb_span (t, row, c), width = 0;
            for (int k = 0; k < span; k++) width += t->width[c + k] + (k ? t->gap[c + k - 1] * RF_EM : 0);
            int rule = form->kind == '_' ? 1 : form->kind == '=' ? 2 : cell ? cell->rule : 0;
            if (rule) {
                int from = t->x[c], to = t->x[c] + width + (tb_bar (t, i, c + span) ? RF_EM : 0);
                for (int x = from; x < to; x += RF_EM) rf_row_put (&lines[0], x / RF_EM, 0x2500, RF_R);
                continue;
            }
            if (!cell || !cell->text || form->kind == '^') continue;
            for (int k = 0; k < cell->n_rows; k++)
                for (int x = 0; x < cell->rows[k].n; x++)
                    if (cell->rows[k].at[x].c != ' ') {
                        rf_row_put (&lines[k], t->x[c] / RF_EM + x, cell->rows[k].at[x].c, cell->rows[k].at[x].font);
                        lines[k].at[t->x[c] / RF_EM + x].over = cell->rows[k].at[x].over;
                    }
            if (cell->block) continue;
            int x = t->x[c];
            if (form->kind == 'r') x += width - cell->width;
            else if (form->kind == 'c') x += (width - cell->width) / 2 / RF_EM * RF_EM;
            else if (form->kind == 'a') x += RF_EM;
            else if (form->kind == 'n' && cell->plain) x += (width - cell->width) / 2 / RF_EM * RF_EM;
            else if (form->kind == 'n' && span == 1) x += (width - t->left[c] - t->right[c]) / 2 / RF_EM * RF_EM + t->left[c] - cell->left;
            tb_paint (&lines[0], cell->cells, cell->n, x);
        }
        for (int k = 0; k < height; k++) {
            for (int c = 0; c <= t->columns; c++) if (tb_bar (t, i, c)) rf_row_put (&lines[k], tb_bar_x (t, c) / RF_EM, 0x2502, RF_R);
            tb_put_row (r, t, &lines[k], indent);
        }
        free (lines);
    }
    if (t->box) tb_rule_row (r, t, last, -1, 0, indent);
}

static void
rf_table_block (struct roff *r)
{
    struct table t;
    memset (&t, 0, sizeof t);
    t.tab = '\t';
    t.point = '.';
    rf_break (r);
    free (tb_source_line (r));                  /* the rest of .TS */
    char *line = tb_source_line (r);
    if (line && *line && strchr (line, ';')) {
        char *end = strrchr (line, ';');
        /* tab(;) holds one, too. */
        while (end > line && end[-1] == '(' ) { *end = '\001'; end = strrchr (line, ';'); if (!end) break; }
        for (char *p = line; *p; p++) if (*p == '\001') *p = ';';
        if (end) {
            char *mark = end;
            *mark = '\0';
            for (char *p = line; *p; p++) if (*p == ';' && p > line && p[-1] == '(') { t.tab = ';'; *p = ' '; }
            int semicolon = t.tab == ';';
            tb_options (&t, line);
            if (semicolon) t.tab = ';';
            free (line);
            line = tb_source_line (r);
        }
    }
    if (line) tb_read_format (r, &t, line);
    if (t.n_formats && !t.formats[t.n_formats - 1].n && t.n_formats > 1) t.n_formats--;
    if (!t.n_formats) tb_format_new (&t);
    tb_read_rows (r, &t);
    r->in_table++;
    tb_measure (r, &t);
    tb_draw (r, &t);
    r->in_table--;
    for (int i = 0; i < t.n_rows; i++) {
        for (int c = 0; c < t.rows[i].n; c++) {
            struct tb_cell *cell = &t.rows[i].at[c];
            free (cell->text);
            free (cell->cells);
            for (int k = 0; k < cell->n_rows; k++) free (cell->rows[k].at);
            free (cell->rows);
        }
        free (t.rows[i].at);
        free (t.rows[i].request);
    }
    free (t.rows);
    free (t.formats);
}

#endif
