/* SPDX-License-Identifier: MIT */
/* sqlite3 — command line and batch shell over the vendored SQLite API.
   Run in a child so directory changes, streams and connections are local. */
#include <config.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <time.h>
#include <stdint.h>
#include <stdarg.h>
#include <limits.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include "loadables.h"
#include "child-wait.h"
#include "bos-sha3.h"
#include "_sqlite_sqlite3.h"

enum format { LIST, CSV, ASCII, LINE, HTML, JSON, QUOTE, INSERT, COLUMN, TABLE, BOX, MARKDOWN, EXPLAIN };
static const char *const formats[] = {
    "list", "csv", "ascii", "line", "html", "json", "quote", "insert",
    "column", "table", "box", "markdown", "explain", NULL
};

struct shell {
    sqlite3 *db;
    char *file, *sep, *end, *nullval, *output, *dest;
    FILE *out;
    int mode, headers, wrap, *width, widths;
    int echo, changes, bail, timer, eqp, explain, interactive, safe, readonly;
    int once, quit, status, line, nesting, params;
};

static void
fatal_memory (void)
{
    fputs ("sqlite3: out of memory\n", stderr);
    _exit (1);
}

static void *
resize (void *p, size_t n, size_t size)
{
    if (n > SIZE_MAX / size || !(p = realloc (p, n * size)))
        fatal_memory ();
    return p;
}

static char *
copy_text (const char *s)
{
    char *v = strdup (s);
    if (!v)
        fatal_memory ();
    return v;
}

static void
replace_text (char **p, const char *s)
{
    char *next = copy_text (s);
    free (*p);
    *p = next;
}

static int
same (const char *a, const char *b)
{
    return !sqlite3_stricmp (a, b);
}

static char *
sql_format (const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    char *v = sqlite3_vmprintf (fmt, ap);
    va_end (ap);
    if (!v)
        fatal_memory ();
    return v;
}

static const char *
text_at (sqlite3_stmt *q, int i)
{
    const char *p = (const char *) sqlite3_column_text (q, i);
    return p ? p : "";
}

static void
identifier (FILE *out, const char *name)
{
    int quote = !*name || isdigit ((unsigned char) *name) || sqlite3_keyword_check (name, strlen (name));
    for (const unsigned char *p = (const unsigned char *) name; *p; p++)
        if (!isalnum (*p) && *p != '_')
            quote = 1;
    if (quote) {
        char *v = sql_format ("\"%w\"", name);
        fputs (v, out);
        sqlite3_free (v);
    } else
        fputs (name, out);
}

static void
escaped_bytes (FILE *out, const char *s, size_t n, int json)
{
    fputc ('"', out);
    const unsigned char *p = (const unsigned char *) s, *end = p + n;
    for (; p < end; p++) {
        switch (*p) {
        case '\\': case '"': fputc ('\\', out); fputc (*p, out); break;
        case '\n': fputs ("\\n", out); break;
        case '\r': fputs ("\\r", out); break;
        case '\t': fputs ("\\t", out); break;
        case '\b': fputs ("\\b", out); break;
        case '\f': fputs ("\\f", out); break;
        default:
            if (json && *p >= 128) {
                /* Preserve UTF-8 sequences. The CLI renders stray blob bytes
                   and nonprinting controls using a literal u and hex digits. */
                int k = *p >= 0xc2 && *p < 0xe0 ? 2 : *p >= 0xe0 && *p < 0xf0 ? 3 :
                        *p >= 0xf0 && *p < 0xf5 ? 4 : 0;
                int ok = k && end - p >= k;
                for (int j = 1; ok && j < k; j++)
                    ok = (p[j] & 0xc0) == 0x80;
                if (ok) {
                    fwrite (p, 1, k, out);
                    p += k - 1;
                } else
                    fprintf (out, "u%04x", (unsigned) (signed char) *p);
            } else if (*p < 32 || (!json && *p >= 127))
                fprintf (out, json ? "u%04x" : "\\%03o", *p);
            else
                fputc (*p, out);
        }
    }
    fputc ('"', out);
}

static void
escaped (FILE *out, const char *s, int json)
{
    escaped_bytes (out, s, strlen (s), json);
}

static void
value (struct shell *s, sqlite3_stmt *q, int i, int mode, int header)
{
    FILE *out = s->out;
    int type = header ? SQLITE_TEXT : sqlite3_column_type (q, i);
    if (type == SQLITE_NULL) {
        fputs (mode == JSON ? "null" : mode == QUOTE || mode == INSERT ? "NULL" : s->nullval, out);
        return;
    }
    if (type == SQLITE_BLOB && (mode == QUOTE || mode == INSERT)) {
        const unsigned char *p = sqlite3_column_blob (q, i);
        int n = sqlite3_column_bytes (q, i);
        fputs ("X'", out);
        for (int j = 0; j < n; j++)
            fprintf (out, "%02x", p[j]);
        fputc ('\'', out);
        return;
    }
    const char *v = header ? sqlite3_column_name (q, i) : text_at (q, i);
    if (mode == QUOTE || mode == INSERT || mode == JSON) {
        if (type == SQLITE_FLOAT) {
            double d = sqlite3_column_double (q, i);
            char buf[80];
            sqlite3_snprintf (sizeof buf, buf, "%!.20g", d);
            fputs (mode != JSON ? buf : same (buf, "Inf") ? "9.0e+999" : same (buf, "-Inf") ? "-9.0e+999" : buf, out);
        } else if (type == SQLITE_INTEGER)
            fputs (v, out);
        else if (mode == JSON)
            escaped_bytes (out, v, type == SQLITE_BLOB ? (size_t) sqlite3_column_bytes (q, i) : strlen (v), 1);
        else {
            fputc ('\'', out);
            for (; *v; v++) {
                if (*v == '\'')
                    fputc ('\'', out);
                fputc (*v, out);
            }
            fputc ('\'', out);
        }
    } else if (mode == CSV) {
        int quote = !*v || (*s->sep && strstr (v, s->sep));
        for (const unsigned char *p = (const unsigned char *) v; *p && !quote; p++)
            quote = *p <= ' ' || *p >= 127 || *p == '"';
        if (quote)
            fputc ('"', out);
        for (; *v; v++) {
            if (*v == '"')
                fputc ('"', out);
            fputc (*v, out);
        }
        if (quote)
            fputc ('"', out);
    } else if (mode == HTML) {
        for (; *v; v++)
            switch (*v) {
            case '<': fputs ("&lt;", out); break;
            case '>': fputs ("&gt;", out); break;
            case '&': fputs ("&amp;", out); break;
            case '\'': fputs ("&#39;", out); break;
            case '"': fputs ("&quot;", out); break;
            default: fputc (*v, out);
            }
    } else
        fputs (v, out);
}

static void
print_row (struct shell *s, sqlite3_stmt *q, int mode, int header, int first)
{
    FILE *out = s->out;
    int n = sqlite3_column_count (q), width = 5;
    const char *tag = header ? "TH" : "TD";
    if (mode == LINE) {
        if (!first)
            fputs (s->end, out);
        for (int i = 0; i < n; i++) {
            int len = strlen (sqlite3_column_name (q, i));
            if (width < len)
                width = len;
        }
    } else if (mode == JSON)
        fputs (first ? "[{" : ",\n{", out);
    else if (mode == HTML)
        fputs ("<TR>", out);
    else if (mode == INSERT) {
        fputs ("INSERT INTO ", out);
        identifier (out, s->dest);
        if (s->headers) {
            fputc ('(', out);
            for (int i = 0; i < n; i++) {
                if (i)
                    fputc (',', out);
                identifier (out, sqlite3_column_name (q, i));
            }
            fputc (')', out);
        }
        fputs (" VALUES(", out);
    }
    for (int i = 0; i < n; i++) {
        const char *name = sqlite3_column_name (q, i);
        if (mode == LINE)
            fprintf (out, "%*s = ", width, name);
        else if (mode == HTML)
            fprintf (out, "<%s>", tag);
        else if (i)
            fputs (mode == JSON || mode == INSERT ? "," : s->sep, out);
        if (mode == JSON) {
            escaped (out, name, 1);
            fputc (':', out);
        }
        value (s, q, i, mode, header);
        if (mode == LINE)
            fputs (s->end, out);
        if (mode == HTML)
            fprintf (out, "</%s>\n", tag);
    }
    if (mode == JSON)
        fputc ('}', out);
    else if (mode == INSERT)
        fputs (");\n", out);
    else if (mode == HTML)
        fputs ("</TR>\n", out);
    else if (mode != LINE)
        fputs (s->end, out);
}

/* Only aligned output needs to remember rows until widths are known. */
struct grid {
    char **items;
    size_t used, capacity;
    int *width, columns, multiline;
};

static int
span (const char *p, int max, const char **after)
{
    int len = 0;
    while (*p && *p != '\n' && len < max) {
        p++;
        while (((unsigned char) *p & 0xc0) == 0x80)
            p++;
        len++;
    }
    *after = p;
    return len;
}

static void
grid_add (struct grid *g, struct shell *s, sqlite3_stmt *q, int header)
{
    int n = g->columns;
    if (g->used + n > g->capacity) {
        g->capacity = (g->used + n) * 2;
        g->items = resize (g->items, g->capacity, sizeof *g->items);
    }
    for (int i = 0; i < n; i++) {
        const char *p = header ? sqlite3_column_name (q, i) :
            sqlite3_column_type (q, i) == SQLITE_NULL ? s->nullval : text_at (q, i);
        g->items[g->used++] = copy_text (p);
        const char *after;
        if (i < s->widths && s->width[i]) {
            g->width[i] = abs (s->width[i]);
            span (p, g->width[i], &after);
            g->multiline |= *after != 0;
            continue;
        }
        do {
            int len = span (p, INT_MAX, &after);
            g->multiline |= *after || (s->wrap && len > s->wrap);
            if (s->wrap && len > s->wrap)
                len = s->wrap;
            if (len > g->width[i])
                g->width[i] = len;
            if (!*after)
                break;
            p = after + 1;
        } while (*p);
    }
}

static void
rule (FILE *out, struct grid *g, int mode, int row)
{
    static const char *const edge[][3] = {
        { "┌", "┬", "┐" }, { "├", "┼", "┤" }, { "└", "┴", "┘" }
    };
    int plain = mode == COLUMN;
    const char *mark = mode == MARKDOWN ? "|" : "+";
    if (!plain)
        fputs (mode == BOX ? edge[row][0] : mark, out);
    for (int i = 0; i < g->columns; i++) {
        for (int k = 0; k < g->width[i] + (plain ? 0 : 2); k++)
            fputs (mode == BOX ? "─" : "-", out);
        int last = i == g->columns - 1;
        fputs (plain ? (last ? "" : "  ") : mode == BOX ? edge[row][last ? 2 : 1] : mark, out);
    }
    fputc ('\n', out);
}

static void
grid_print (struct grid *g, struct shell *s, int mode)
{
    int n = g->columns, plain = mode == COLUMN;
    const char *bar = mode == BOX ? "│" : "|";
    FILE *out = s->out;
    const char **next = resize (NULL, n, sizeof *next);
    if (mode == TABLE || mode == BOX)
        rule (out, g, mode, 0);
    for (size_t j = 0; j < g->used; j += n) {
        if (!j && plain && !s->headers)
            continue;
        if (j > (size_t) n && g->multiline && mode != MARKDOWN) {
            if (plain)
                fputc ('\n', out);
            else
                rule (out, g, mode, 1);
        }
        for (int i = 0; i < n; i++)
            next[i] = g->items[j + i];
        int more;
        do {
            more = 0;
            if (!plain)
                fputs (bar, out);
            for (int i = 0; i < n; i++) {
                const char *p = next[i], *end;
                int len = span (p, g->width[i], &end);
                int pad = g->width[i] - len;
                int left = !j && !plain ? pad / 2 : i < s->widths && s->width[i] < 0 ? pad : 0;
                if (!plain)
                    fputc (' ', out);
                fprintf (out, "%*s", left, "");
                fwrite (p, 1, end - p, out);
                fprintf (out, "%*s", pad - left, "");
                if (!plain)
                    fprintf (out, " %s", bar);
                else if (i + 1 < n)
                    fputs ("  ", out);
                next[i] = end + (*end == '\n');
                more |= *next[i] != 0;
            }
            fputc ('\n', out);
        } while (more);
        if (!j)
            rule (out, g, mode, 1);
    }
    if (mode == TABLE || mode == BOX)
        rule (out, g, mode, 2);
    for (size_t i = 0; i < g->used; i++)
        free (g->items[i]);
    free (next);
    free (g->width);
    free (g->items);
}

static int
prepare (struct shell *s, const char *sql, sqlite3_stmt **q)
{
    int rc = sqlite3_prepare_v2 (s->db, sql, -1, q, NULL);
    if (rc)
        fprintf (stderr, "Error: %s\n", sqlite3_errmsg (s->db));
    return rc;
}

static void
bind_params (struct shell *s, sqlite3_stmt *q)
{
    sqlite3_stmt *get = NULL;
    int n = sqlite3_bind_parameter_count (q);
    if (!n || !s->params || sqlite3_prepare_v2 (s->db,
        "SELECT value FROM temp.sqlite_parameters WHERE key=?1", -1, &get, NULL))
        return;
    for (int i = 1; i <= n; i++) {
        const char *name = sqlite3_bind_parameter_name (q, i);
        char tmp[32];
        if (!name) {
            snprintf (tmp, sizeof tmp, "?%d", i);
            name = tmp;
        }
        sqlite3_bind_text (get, 1, name, -1, SQLITE_TRANSIENT);
        if (sqlite3_step (get) == SQLITE_ROW)
            sqlite3_bind_value (q, i, sqlite3_column_value (get, 0));
        sqlite3_reset (get);
    }
    sqlite3_finalize (get);
}

struct node { int id, parent; char *text; };

static void
plan_tree (FILE *out, struct node *nodes, int count, int parent, char *prefix, int level)
{
    if (level >= 128)
        return;
    for (int i = 0; i < count; i++) {
        if (nodes[i].parent != parent)
            continue;
        int j = i + 1;
        while (j < count && nodes[j].parent != parent)
            j++;
        prefix[3 * level] = 0;
        fprintf (out, "%s%s%s\n", prefix, j == count ? "`--" : "|--", nodes[i].text);
        memcpy (prefix + 3 * level, j == count ? "   " : "|  ", 3);
        plan_tree (out, nodes, count, nodes[i].id, prefix, level + 1);
    }
}

static int
plan (struct shell *s, sqlite3_stmt *q)
{
    struct node *nodes = NULL;
    int n = 0, rc;
    while ((rc = sqlite3_step (q)) == SQLITE_ROW) {
        nodes = resize (nodes, n + 1, sizeof *nodes);
        nodes[n++] = (struct node) { sqlite3_column_int (q, 0), sqlite3_column_int (q, 1), copy_text (text_at (q, 3)) };
    }
    if (n) {
        char prefix[385];
        fputs ("QUERY PLAN\n", s->out);
        plan_tree (s->out, nodes, n, 0, prefix, 0);
    }
    for (int i = 0; i < n; i++)
        free (nodes[i].text);
    free (nodes);
    return rc;
}

static void
explain_row (FILE *out, sqlite3_stmt *q, int first, int indent)
{
    static const int sizes[] = { 4, 13, 4, 4, 4, 13, 2, 13 };
    int n = sqlite3_column_count (q);
    for (int row = first ? 0 : 2; row <= 2; row++) {
        int gap = 2;
        for (int i = 0; i < n; i++) {
            int w = i < 8 ? sizes[i] : 13;
            const char *p = row == 0 ? sqlite3_column_name (q, i) : row == 1 ? "-------------" : text_at (q, i);
            if (i)
                fprintf (out, "%*s", gap + (i == 1 && row == 2 ? indent : 0), "");
            gap = (int) strlen (p) > w && row != 1 ? 1 : 2;
            if (row == 1)
                fprintf (out, "%.*s", w, p);
            else
                fprintf (out, "%-*s", row == 2 && i == n - 1 ? 0 : w, p);
        }
        fputc ('\n', out);
    }
}

/* EXPLAIN instructions point back to the loop body in P2. Inspect only
   bytecode here. Re-running an ordinary statement could repeat writes. */
static int *
loop_indents (sqlite3_stmt *q, int *count)
{
    int *depth = NULL, cap = 0;
    while (sqlite3_step (q) == SQLITE_ROW) {
        int i = (*count)++;
        if (i == cap) {
            cap = cap ? cap * 2 : 64;
            depth = resize (depth, cap, sizeof *depth);
        }
        depth[i] = 0;
        const char *op = text_at (q, 1);
        int start = sqlite3_column_int (q, 3);
        if (start >= 0 && start < i && (same (op, "Next") || same (op, "Prev") ||
            same (op, "VNext") || same (op, "SorterNext")))
            for (int j = start; j < i; j++)
                depth[j] += 2;
    }
    sqlite3_reset (q);
    return depth;
}

static int
rows (struct shell *s, sqlite3_stmt *q, int mode)
{
    struct grid g = { .columns = sqlite3_column_count (q) };
    int first = 1, rc, aligned = mode >= COLUMN && mode <= MARKDOWN;
    int count = 0, index = 0;
    int *depth = mode == EXPLAIN && sqlite3_stmt_isexplain (q) == 1 ? loop_indents (q, &count) : NULL;
    while ((rc = sqlite3_step (q)) == SQLITE_ROW) {
        if (aligned) {
            if (first) {
                g.width = resize (NULL, g.columns, sizeof *g.width);
                memset (g.width, 0, g.columns * sizeof *g.width);
                grid_add (&g, s, q, 1);
            }
            grid_add (&g, s, q, 0);
        } else if (mode == EXPLAIN)
            explain_row (s->out, q, first, index < count ? depth[index++] : 0);
        else {
            if (first && s->headers && mode != LINE && mode != JSON && mode != INSERT)
                print_row (s, q, mode, 1, 1);
            print_row (s, q, mode, 0, first);
        }
        first = 0;
    }
    free (depth);
    if (g.used)
        grid_print (&g, s, mode);
    if (!first && mode == JSON)
        fputs ("]\n", s->out);
    return rc;
}

static void
caret (const char *sql, int offset)
{
    if (offset < 0 || (size_t) offset > strlen (sql))
        return;
    int left = offset > 50 ? offset - 50 : 0;
    int col = 0;
    fputs ("  ", stderr);
    for (int i = left; sql[i] && i - left < 78; i++) {
        unsigned char c = sql[i];
        fputc (isspace (c) ? ' ' : c, stderr);
        if (i < offset && (c & 0xc0) != 0x80)
            col++;
    }
    if (col > 30)
        fprintf (stderr, "\n%*serror here ---^\n", col - 12, "");
    else
        fprintf (stderr, "\n%*s^--- error here\n", col + 2, "");
}

static int
execute_sql (struct shell *s, const char *sql)
{
    while (*sql && !s->quit) {
        sqlite3_stmt *q = NULL;
        const char *tail;
        while (isspace ((unsigned char) *sql))
            sql++;
        int rc = sqlite3_prepare_v2 (s->db, sql, -1, &q, &tail);
        if (s->quit) {
            sqlite3_finalize (q);
            return 1;
        }
        if (rc) {
            if (s->line)
                fprintf (stderr, "Parse error near line %d: ", s->line);
            else
                fputs ("Error: in prepare, ", stderr);
            fprintf (stderr, "%s\n", sqlite3_errmsg (s->db));
            caret (sql, sqlite3_error_offset (s->db));
            return rc;
        }
        sql = tail;
        if (!q)
            continue;
        bind_params (s, q);
        int kind = sqlite3_stmt_isexplain (q);
        if (!kind && s->eqp) {
            sqlite3_stmt *info;
            char *str = sql_format ("EXPLAIN QUERY PLAN %s", sqlite3_sql (q));
            if (!sqlite3_prepare_v2 (s->db, str, -1, &info, NULL)) {
                bind_params (s, info);
                plan (s, info);
                if (s->eqp == 2 && !sqlite3_reset (info) && !sqlite3_stmt_explain (info, 1))
                    rows (s, info, EXPLAIN);
                sqlite3_finalize (info);
            }
            sqlite3_free (str);
        }
        if (kind == 2 && s->explain == 2)
            rc = plan (s, q);
        else
            rc = rows (s, q, s->explain == 1 || (kind && s->explain == 2) ? EXPLAIN : s->mode);
        int done = sqlite3_finalize (q);
        if (s->quit)
            return 1;
        if (done || rc != SQLITE_DONE) {
            rc = (done ? done : rc) & 255;
            if (s->line)
                fprintf (stderr, "Runtime error near line %d: ", s->line);
            else
                fputs ("Error: stepping, ", stderr);
            fprintf (stderr, "%s (%d)\n", sqlite3_errmsg (s->db), rc);
            return rc;
        }
        if (ferror (s->out))
            return 1;
    }
    return 0;
}

static void
hash_bytes (struct bos_sponge *h, char tag, const void *p, size_t n)
{
    char prefix[32];
    int len = snprintf (prefix, sizeof prefix, "%c%zu:", tag, n);
    bos_sponge_in (h, (const uint8_t *) prefix, len);
    bos_sponge_in (h, p, n);
}

/* Hash the SQL text and a typed record for each result row. Numbers have
   eight bytes in network order, text and blobs have decimal byte lengths. */
static int
hash_result (struct shell *s, struct bos_sponge *h, const char *sql)
{
    sqlite3_stmt *q;
    if (prepare (s, sql, &q))
        return 1;
    hash_bytes (h, 'S', sql, strlen (sql));
    while (sqlite3_step (q) == SQLITE_ROW) {
        bos_sponge_in (h, (const uint8_t *) "R", 1);
        for (int i = 0; i < sqlite3_column_count (q); i++) {
            int type = sqlite3_column_type (q, i);
            if (type == SQLITE_NULL)
                bos_sponge_in (h, (const uint8_t *) "N", 1);
            else if (type == SQLITE_INTEGER || type == SQLITE_FLOAT) {
                uint8_t bytes[9];
                uint64_t bits;
                if (type == SQLITE_INTEGER) {
                    bits = sqlite3_column_int64 (q, i);
                    bytes[0] = 'I';
                } else {
                    double d = sqlite3_column_double (q, i);
                    memcpy (&bits, &d, sizeof bits);
                    bytes[0] = 'F';
                }
                for (int j = 8; j; j--, bits >>= 8)
                    bytes[j] = (uint8_t) bits;
                bos_sponge_in (h, bytes, sizeof bytes);
            } else {
                const void *p = type == SQLITE_BLOB ? sqlite3_column_blob (q, i) : sqlite3_column_text (q, i);
                hash_bytes (h, type == SQLITE_BLOB ? 'B' : 'T', p, sqlite3_column_bytes (q, i));
            }
        }
    }
    return sqlite3_finalize (q) != SQLITE_OK;
}

static int
valid_sha3_size (int n)
{
    return n == 224 || n == 256 || n == 384 || n == 512;
}

static void
sha3_func (sqlite3_context *ctx, int argc, sqlite3_value **argv)
{
    int bits = argc == 2 ? sqlite3_value_int (argv[1]) : 256;
    if (!valid_sha3_size (bits)) {
        sqlite3_result_error (ctx, "SHA3 size should be one of: 224 256 384 512", -1);
        return;
    }
    int type = sqlite3_value_type (argv[0]);
    if (type == SQLITE_NULL)
        return;
    const void *p = type == SQLITE_BLOB ? sqlite3_value_blob (argv[0]) : sqlite3_value_text (argv[0]);
    struct bos_sponge h = { .rate = 200 - bits / 4 };
    uint8_t result[64];
    bos_sponge_in (&h, p, sqlite3_value_bytes (argv[0]));
    bos_sponge_out (&h, result, bits / 8);
    sqlite3_result_blob (ctx, result, bits / 8, SQLITE_TRANSIENT);
}

static int
sha3sum (struct shell *s, int argc, char **a)
{
    const char *pattern = NULL;
    int schema = 0, bits = 224;
    for (int i = 1; i < argc; i++) {
        if (same (a[i], "--schema"))
            schema = 1;
        else if (!strncmp (a[i], "--sha3-", 7) && strlen (a[i]) == 10 && valid_sha3_size (atoi (a[i] + 7)))
            bits = atoi (a[i] + 7);
        else if (*a[i] != '-' && !pattern)
            pattern = a[i];
        else {
            fprintf (stderr, "Error: invalid .sha3sum argument: %s\n", a[i]);
            return 1;
        }
    }
    sqlite3_stmt *list;
    if (prepare (s, "SELECT lower(name) AS n FROM main.sqlite_schema WHERE type='table' AND rootpage>1 "
                    "AND (name NOT LIKE 'sqlite_%' OR (?1 AND name IN ('sqlite_sequence','sqlite_stat1'))) "
                    "UNION ALL SELECT 'sqlite_schema' WHERE ?1 ORDER BY 1", &list))
        return 1;
    sqlite3_bind_int (list, 1, schema);
    struct bos_sponge h = { .rate = 200 - bits / 4 };
    sqlite3_str *result = sqlite3_str_new (s->db);
    sqlite3_str_appendall (result, pattern ? "WITH sums(hash,label) AS (VALUES " : "WITH sums(hash) AS (VALUES ");
    int count = 0, bad = 0;
    while (sqlite3_step (list) == SQLITE_ROW) {
        const char *name = text_at (list, 0);
        if (pattern && sqlite3_strlike (pattern, name, 0))
            continue;
        char *sql;
        if (same (name, "sqlite_schema"))
            sql = sql_format ("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY name;");
        else if (same (name, "sqlite_sequence"))
            sql = sql_format ("SELECT name,seq FROM sqlite_sequence ORDER BY name;");
        else if (same (name, "sqlite_stat1"))
            sql = sql_format ("SELECT tbl,idx,stat FROM sqlite_stat1 ORDER BY tbl,idx;");
        else
            sql = sql_format ("SELECT * FROM \"%w\" NOT INDEXED;", name);
        bad = hash_result (s, &h, sql);
        sqlite3_free (sql);
        if (bad)
            break;
        count++;
        if (pattern) {
            uint8_t digest[64];
            bos_sponge_out (&h, digest, bits / 8);
            sqlite3_str_appendf (result, "%s('", count > 1 ? "," : "");
            for (int j = 0; j < bits / 8; j++)
                sqlite3_str_appendf (result, "%02x", digest[j]);
            sqlite3_str_appendf (result, "',%Q)", name);
            h = (struct bos_sponge) { .rate = 200 - bits / 4 };
        }
    }
    if (sqlite3_finalize (list) || !count)
        bad = 1;
    if (!pattern) {
        uint8_t digest[64];
        bos_sponge_out (&h, digest, bits / 8);
        sqlite3_str_appendall (result, "('");
        for (int j = 0; j < bits / 8; j++)
            sqlite3_str_appendf (result, "%02x", digest[j]);
        sqlite3_str_appendall (result, "')");
    }
    sqlite3_str_appendall (result, ") SELECT * FROM sums");
    char *sql = sqlite3_str_finish (result);
    if (bad || !sql)
        fputs (".sha3sum failed.\n", stderr);
    else
        bad = execute_sql (s, sql);
    sqlite3_free (sql);
    return bad;
}

/* File functions are only enabled for direct SQL, never via a schema. */
static void
file_func (sqlite3_context *ctx, int argc, sqlite3_value **argv)
{
    const char *path = (const char *) sqlite3_value_text (argv[0]);
    if (!path || (argc == 2 && sqlite3_value_type (argv[1]) == SQLITE_NULL))
        return;
    FILE *fp = fopen (path, argc == 1 ? "rb" : "wb");
    if (!fp)
        return;
    if (argc == 1) {
        long n;
        if (!fseek (fp, 0, SEEK_END) && (n = ftell (fp)) >= 0 && !fseek (fp, 0, SEEK_SET)) {
            if (n > sqlite3_limit (sqlite3_context_db_handle (ctx), SQLITE_LIMIT_LENGTH, -1))
                sqlite3_result_error_toobig (ctx);
            else {
                void *data = sqlite3_malloc64 (n ? n : 1);
                if (!data)
                    sqlite3_result_error_nomem (ctx);
                else if (fread (data, 1, n, fp) == (size_t) n)
                    sqlite3_result_blob (ctx, data, n, sqlite3_free);
                else
                    sqlite3_free (data);
            }
        }
        fclose (fp);
    } else {
        const void *data = sqlite3_value_blob (argv[1]);
        int len = sqlite3_value_bytes (argv[1]);
        int ok = !len || (data && fwrite (data, 1, len, fp) == (size_t) len);
        if (!fclose (fp) && ok)
            sqlite3_result_int (ctx, len);
    }
}

static int
deny (struct shell *s, const char *op)
{
    fprintf (stderr, "line %d: cannot %s in safe mode\n", s->line, op);
    s->status = s->quit = 1;
    return 1;
}

static int
authorize (void *arg, int action, const char *a, const char *b, const char *db, const char *source)
{
    struct shell *s = arg;
    (void) db;
    (void) source;
    if (action == SQLITE_ATTACH)
        deny (s, "run ATTACH");
    else if (action == SQLITE_FUNCTION && b &&
             (same (b, "load_extension") || same (b, "readfile") || same (b, "writefile"))) {
        char *op = sql_format ("use the %s() function", b);
        deny (s, op);
        sqlite3_free (op);
    } else if (action == SQLITE_PRAGMA && a && (same (a, "temp_store_directory") ||
             same (a, "data_store_directory") || same (a, "hard_heap_limit") || same (a, "soft_heap_limit")))
        deny (s, "run this PRAGMA");
    else
        return SQLITE_OK;
    return SQLITE_DENY;
}

static int
open_db (struct shell *s, const char *file, int readonly)
{
    sqlite3 *db = NULL;
    int flags = readonly ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE;
    if (sqlite3_open_v2 (file, &db, flags | SQLITE_OPEN_URI, NULL)) {
        fprintf (stderr, "Error: unable to open database \"%s\": %s\n", file, sqlite3_errmsg (db));
        sqlite3_close (db);
        return 1;
    }
    sqlite3_close (s->db);
    s->db = db;
    s->params = 0;
    replace_text (&s->file, file);
    for (int i = 1; i <= 2; i++)
        sqlite3_create_function (db, "sha3", i, SQLITE_UTF8 | SQLITE_DETERMINISTIC | SQLITE_INNOCUOUS, NULL, sha3_func, NULL, NULL);
    sqlite3_create_function (db, "readfile", 1, SQLITE_UTF8 | SQLITE_DIRECTONLY, NULL, file_func, NULL, NULL);
    sqlite3_create_function (db, "writefile", 2, SQLITE_UTF8 | SQLITE_DIRECTONLY, NULL, file_func, NULL, NULL);
    if (s->safe && (sqlite3_db_config (db, SQLITE_DBCONFIG_DEFENSIVE, 1, NULL) ||
                    sqlite3_db_config (db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, NULL) ||
                    sqlite3_set_authorizer (db, authorize, s))) {
        fputs ("Error: cannot configure safe mode\n", stderr);
        s->quit = s->status = 1;
        return 1;
    }
    return 0;
}

/* Catalog commands use the connection's current transaction. */
static int
name_order (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static int
names (struct shell *s, int indexes, const char *pattern)
{
    sqlite3_stmt *dbs, *q;
    if (prepare (s, "PRAGMA database_list", &dbs))
        return 1;
    char **v = NULL;
    int n = 0, w = 1, rc;
    while ((rc = sqlite3_step (dbs)) == SQLITE_ROW) {
        const char *db = text_at (dbs, 1);
        char *sql = sql_format ("SELECT name FROM \"%w\".sqlite_schema WHERE %s AND tbl_name LIKE ?",
            db, indexes ? "type='index'" : "type IN ('table','view') AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'");
        int bad = prepare (s, sql, &q);
        sqlite3_free (sql);
        if (bad) {
            rc = SQLITE_ERROR;
            break;
        }
        sqlite3_bind_text (q, 1, pattern ? pattern : "%", -1, SQLITE_STATIC);
        while ((rc = sqlite3_step (q)) == SQLITE_ROW) {
            const char *item = text_at (q, 0);
            char *name = same (db, "main") ? sql_format ("%s", item) : sql_format ("%s.%s", db, item);
            v = resize (v, n + 1, sizeof *v);
            v[n++] = name;
            if ((int) strlen (name) > w)
                w = strlen (name);
        }
        sqlite3_finalize (q);
        if (rc != SQLITE_DONE)
            break;
    }
    sqlite3_finalize (dbs);
    if (n)
        qsort (v, n, sizeof *v, name_order);
    int cols = 80 / (w + 2);
    if (cols < 1)
        cols = 1;
    int lines = (n + cols - 1) / cols;
    for (int i = 0; i < lines; i++) {
        for (int j = i; j < n; j += lines)
            fprintf (s->out, "%s%-*s", j == i ? "" : "  ", w, v[j]);
        fputc ('\n', s->out);
    }
    for (int i = 0; i < n; i++)
        sqlite3_free (v[i]);
    free (v);
    return rc != SQLITE_DONE;
}

static int
databases (struct shell *s)
{
    sqlite3_stmt *q;
    if (prepare (s, "PRAGMA database_list", &q))
        return 1;
    while (sqlite3_step (q) == SQLITE_ROW) {
        const char *name = text_at (q, 1);
        fprintf (s->out, "%s: %s %s\n", name, *text_at (q, 2) ? text_at (q, 2) : "\"\"",
                 sqlite3_db_readonly (s->db, name) ? "r/o" : "r/w");
    }
    return sqlite3_finalize (q) != SQLITE_OK;
}

static void
dump_text (FILE *out, const char *p)
{
    /* Encode literal line breaks so the dump can be read line by line. */
    int lf = strchr (p, '\n') != NULL, cr = strchr (p, '\r') != NULL;
    if ((lf && strstr (p, "\\n")) || (cr && strstr (p, "\\r")))
        lf = cr = 0;
    if (lf)
        fputs ("replace(", out);
    if (cr)
        fputs ("replace(", out);
    fputc ('\'', out);
    for (; *p; p++) {
        if (*p == '\n' && lf)
            fputs ("\\n", out);
        else if (*p == '\r' && cr)
            fputs ("\\r", out);
        else {
            if (*p == '\'')
                fputc ('\'', out);
            fputc (*p, out);
        }
    }
    fputc ('\'', out);
    if (cr)
        fputs (",'\\r',char(13))", out);
    if (lf)
        fputs (",'\\n',char(10))", out);
}

static int
dump_table (struct shell *s, const char *db, const char *table, int data)
{
    sqlite3_stmt *q;
    char *sql = sql_format ("SELECT * FROM \"%w\".\"%w\"", db, table);
    int err = prepare (s, sql, &q);
    sqlite3_free (sql);
    if (err)
        return 1;
    int n = sqlite3_column_count (q);
    if (!data) {
        fprintf (s->out, "\n/* %s%s%s(", same (db, "main") ? "" : db, same (db, "main") ? "" : ".", table);
        for (int i = 0; i < n; i++) {
            if (i)
                fputc (',', s->out);
            identifier (s->out, sqlite3_column_name (q, i));
        }
        fputs (") */", s->out);
    } else {
        /* Generated columns cannot appear among INSERT values. */
        sqlite3_stmt *cols;
        unsigned char *skip = resize (NULL, n + 1, 1);
        memset (skip, 0, n + 1);
        if (prepare (s, "SELECT hidden FROM pragma_table_xinfo(?, 'main') ORDER BY cid", &cols)) {
            free (skip);
            sqlite3_finalize (q);
            return 1;
        }
        sqlite3_bind_text (cols, 1, table, -1, SQLITE_STATIC);
        int j = 0;
        while (sqlite3_step (cols) == SQLITE_ROW && j < n)
            skip[j++] = sqlite3_column_int (cols, 0) != 0;
        err = sqlite3_finalize (cols) || j != n;
        while (!err && sqlite3_step (q) == SQLITE_ROW) {
            fputs ("INSERT INTO ", s->out);
            identifier (s->out, table);
            fputs (" VALUES(", s->out);
            int comma = 0;
            for (int i = 0; i < n; i++) {
                if (skip[i])
                    continue;
                if (comma++)
                    fputc (',', s->out);
                if (sqlite3_column_type (q, i) == SQLITE_TEXT) {
                    const char *p = text_at (q, i);
                    if (strlen (p) != (size_t) sqlite3_column_bytes (q, i)) {
                        fputs ("CAST(", s->out);
                        const unsigned char *bytes = sqlite3_column_blob (q, i);
                        fputs ("X'", s->out);
                        for (int k = 0; k < sqlite3_column_bytes (q, i); k++)
                            fprintf (s->out, "%02x", bytes[k]);
                        fputs ("' AS TEXT)", s->out);
                    } else
                        dump_text (s->out, p);
                } else
                    value (s, q, i, INSERT, 0);
            }
            fputs (");\n", s->out);
        }
        free (skip);
    }
    return sqlite3_finalize (q) != SQLITE_OK || err;
}

enum catalog_kind { SCHEMA, FULL, DUMP };

static int
catalog (struct shell *s, int kind, const char *pattern)
{
    sqlite3_stmt *q;
    int dump = kind == DUMP, rc = 0, stats = 0;
    if (dump)
        fputs ("PRAGMA foreign_keys=OFF;\nBEGIN TRANSACTION;\n", s->out);
    sqlite3_stmt *dbs;
    if (kind == FULL)
        sqlite3_exec (s->db, "SELECT 1 FROM temp.sqlite_schema LIMIT 0", NULL, NULL, NULL);
    if (prepare (s, "PRAGMA database_list", &dbs))
        return 1;
    if (kind == SCHEMA && pattern && (same (pattern, "sqlite_schema") || same (pattern, "sqlite_master")))
        fprintf (s->out, "CREATE TABLE %s (\n  type text,\n  name text,\n  tbl_name text,\n  rootpage integer,\n  sql text\n);\n", pattern);
    while (!rc && sqlite3_step (dbs) == SQLITE_ROW) {
        const char *db = text_at (dbs, 1), *like = pattern;
        int main_db = same (db, "main");
        if (!main_db && (dump || (kind == FULL && !same (db, "temp"))))
            continue;
        if (kind == SCHEMA && pattern && strchr (pattern, '.')) {
            const char *dot = strchr (pattern, '.');
            if ((size_t) (dot - pattern) != strlen (db) || sqlite3_strnicmp (db, pattern, dot - pattern))
                continue;
            like = dot + 1;
        }
        char *query = dump ? sql_format (
            "SELECT type,name,sql FROM main.sqlite_schema WHERE sql IS NOT NULL AND name LIKE ? "
            "ORDER BY CASE WHEN name='sqlite_sequence' THEN 1 WHEN type='table' THEN 0 "
            "WHEN type='index' THEN 3 ELSE 2 END, rowid") :
            sql_format ("SELECT type,name,sql FROM \"%w\".sqlite_schema WHERE sql IS NOT NULL "
                        "AND (tbl_name LIKE ?1 OR lower(tbl_name) GLOB lower(?1)) ORDER BY rowid", db);
        rc = prepare (s, query, &q);
        sqlite3_free (query);
        if (rc)
            break;
        sqlite3_bind_text (q, 1, like ? like : "%", -1, SQLITE_STATIC);
        while (!rc && sqlite3_step (q) == SQLITE_ROW) {
            const char *type = text_at (q, 0), *name = text_at (q, 1), *sql = text_at (q, 2);
            if (!strncmp (name, "sqlite_stat", 11))
                stats = 1;
            if (dump && same (name, "sqlite_sequence"))
                fputs ("DELETE FROM sqlite_sequence;\n", s->out);
            else if (dump && same (name, "sqlite_stat1"))
                fputs ("ANALYZE sqlite_schema;\n", s->out);
            else if (kind != SCHEMA && !strncmp (name, "sqlite_", 7))
                continue;
            else {
                if (dump && !sqlite3_strnicmp (sql, "CREATE VIRTUAL TABLE", 20)) {
                    fputs ("Error: virtual table dumps are not supported\n", stderr);
                    rc = 1;
                    break;
                }
                if (!main_db && kind == SCHEMA && !strncmp (sql, "CREATE ", 7)) {
                    const char *at = sql + 7;
                    if (!strncmp (at, "UNIQUE ", 7))
                        at += 7;
                    const char *space = strchr (at, ' ');
                    if (space) {
                        fprintf (s->out, "%.*s", (int) (space + 1 - sql), sql);
                        if (same (db, "temp"))
                            fputs ("temp", s->out);
                        else
                            identifier (s->out, db);
                        fprintf (s->out, ".%s", space + 1);
                    } else
                        fputs (sql, s->out);
                } else if (!strncmp (sql, "CREATE TABLE ", 13) && sql[13] == '"')
                    fprintf (s->out, "CREATE TABLE IF NOT EXISTS %s", sql + 13);
                else
                    fputs (sql, s->out);
                if (kind == SCHEMA && same (type, "view"))
                    rc = dump_table (s, db, name, 0);
                fputs (";\n", s->out);
            }
            if (dump && same (type, "table"))
                rc = dump_table (s, db, name, 1);
        }
        if (sqlite3_finalize (q))
            rc = 1;
    }
    if (sqlite3_finalize (dbs))
        rc = 1;
    if (dump)
        fputs (rc ? "ROLLBACK; -- due to errors\n" : "COMMIT;\n", s->out);
    if (kind == FULL && !rc) {
        if (!stats)
            fputs ("/* No STAT tables available */\n", s->out);
        else {
            fputs ("ANALYZE sqlite_schema;\n", s->out);
            rc = dump_table (s, "main", "sqlite_stat1", 1);
            fputs ("ANALYZE sqlite_schema;\n", s->out);
        }
    }
    if (rc)
        fprintf (stderr, "Error: cannot read schema or data: %s\n", sqlite3_errmsg (s->db));
    return rc;
}

static int
backup_db (struct shell *s, const char *name, const char *path, int restore)
{
    sqlite3 *other = NULL;
    int rc = sqlite3_open_v2 (path, &other, restore ? SQLITE_OPEN_READONLY :
                              SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    sqlite3 *target = restore ? s->db : other;
    if (rc)
        fprintf (stderr, "Error: cannot open \"%s\"\n", path);
    else {
        sqlite3_backup *b = sqlite3_backup_init (target, restore ? name : "main",
                                                restore ? other : s->db, restore ? "main" : name);
        if (b) {
            int step = sqlite3_backup_step (b, -1);
            rc = sqlite3_backup_finish (b);
            if (!rc && step != SQLITE_DONE)
                rc = step;
        } else
            rc = 1;
        if (rc)
            fprintf (stderr, "Error: %s\n", rc == SQLITE_BUSY || rc == SQLITE_LOCKED ? sqlite3_errstr (rc) : sqlite3_errmsg (target));
    }
    sqlite3_close (other);
    return rc != 0;
}

static int
parameter (struct shell *s, int argc, char **argv)
{
    if (argc < 2)
        return 1;
    sqlite3_stmt *q;
    int list = same (argv[1], "list") && argc == 2;
    int clear = same (argv[1], "clear") && argc == 2;
    int unset = same (argv[1], "unset") && argc == 3;
    int set = same (argv[1], "set") && argc == 4;
    if (!set && !unset && !list && !clear && !(same (argv[1], "init") && argc == 2))
        return 1;
    if (clear) {
        s->params = 0;
        return sqlite3_exec (s->db, "DROP TABLE IF EXISTS temp.sqlite_parameters", NULL, NULL, NULL) != SQLITE_OK;
    }
    if (!s->params && (list || unset))
        return 0;
    if (!s->params) {
        /* SQLite reserves sqlite_* names. Only this fixed TEMP definition
           needs the exception. Restore both settings before evaluating any
           parameter expression, with the safe authorizer active throughout. */
        int old = 0, defensive = 0;
        sqlite3_db_config (s->db, SQLITE_DBCONFIG_DEFENSIVE, -1, &defensive);
        sqlite3_db_config (s->db, SQLITE_DBCONFIG_DEFENSIVE, 0, NULL);
        sqlite3_db_config (s->db, SQLITE_DBCONFIG_WRITABLE_SCHEMA, -1, &old);
        sqlite3_db_config (s->db, SQLITE_DBCONFIG_WRITABLE_SCHEMA, 1, NULL);
        int rc = sqlite3_exec (s->db, "CREATE TEMP TABLE IF NOT EXISTS sqlite_parameters("
                               "\n  key TEXT PRIMARY KEY,\n  value\n) WITHOUT ROWID", NULL, NULL, NULL);
        sqlite3_db_config (s->db, SQLITE_DBCONFIG_WRITABLE_SCHEMA, old, NULL);
        sqlite3_db_config (s->db, SQLITE_DBCONFIG_DEFENSIVE, defensive, NULL);
        if (rc) {
            fprintf (stderr, "Error: %s\n", sqlite3_errmsg (s->db));
            return 1;
        }
        s->params = 1;
    }
    if (list) {
        if (prepare (s, "SELECT key,quote(value),max(length(key)) OVER() FROM temp.sqlite_parameters ORDER BY key", &q))
            return 1;
        while (sqlite3_step (q) == SQLITE_ROW)
            fprintf (s->out, "%-*s %s\n", sqlite3_column_int (q, 2), text_at (q, 0), text_at (q, 1));
    } else if (unset || set) {
        if (set) {
            char *sql = sql_format ("REPLACE INTO temp.sqlite_parameters VALUES(?1,(%s))", argv[3]);
            const char *tail = NULL;
            int rc = sqlite3_prepare_v2 (s->db, sql, -1, &q, &tail);
            int fallback = rc || *tail;
            sqlite3_free (sql);
            if (s->quit)
                return 1;
            if (fallback) {
                sqlite3_finalize (q);
                if (prepare (s, "REPLACE INTO temp.sqlite_parameters VALUES(?1,?2)", &q))
                    return 1;
                sqlite3_bind_text (q, 2, argv[3], -1, SQLITE_STATIC);
            }
        } else if (prepare (s, "DELETE FROM temp.sqlite_parameters WHERE key=?1", &q))
            return 1;
        sqlite3_bind_text (q, 1, argv[2], -1, SQLITE_STATIC);
        sqlite3_step (q);
    } else
        return 0;
    return sqlite3_finalize (q) != SQLITE_OK;
}

struct fields {
    char **v;
    int n;
};

static void
release_fields (struct fields *f)
{
    for (int i = 0; i < f->n; i++)
        free (f->v[i]);
    free (f->v);
    *f = (struct fields) { 0 };
}

/* A quoted CSV field can contain delimiters, doubled quotes and newlines.
   Keep only the current record, including for files larger than memory. */
static int
record (FILE *fp, struct fields *f, const char *path, int *line, int sep, int end, int ascii)
{
    int c = getc (fp);
    if (c == EOF)
        return 0;
    for (;;) {
        size_t cap = 64, len = 0;
        char *buf = resize (NULL, cap, 1);
        int quoted = !ascii && c == '"', start = *line;
        if (quoted)
            c = getc (fp);
        while (c != EOF) {
            if (quoted && c == '"') {
                c = getc (fp);
                if (c != '"') {
                    quoted = 0;
                    continue;
                }
            } else if (!quoted && (c == sep || c == end))
                break;
            if (c == end)
                (*line)++;
            if (len + 1 == cap) {
                cap *= 2;
                buf = resize (buf, cap, 1);
            }
            buf[len++] = c;
            c = getc (fp);
        }
        if (quoted)
            fprintf (stderr, "%s:%d: unterminated \"-quoted field\n", path, start);
        if (c == '\n' && len && buf[len - 1] == '\r')
            len--;
        buf[len] = 0;
        f->v = resize (f->v, f->n + 1, sizeof *f->v);
        f->v[f->n++] = buf;
        if (c != sep) {
            if (c == end)
                (*line)++;
            return 1;
        }
        c = getc (fp);
    }
}

static int
create_import (struct shell *s, struct fields *f, const char *path, const char *table)
{
    if (f->n > sqlite3_limit (s->db, SQLITE_LIMIT_COLUMN, -1)) {
        fputs ("Error: too many columns\n", stderr);
        return 1;
    }
    sqlite3_str *str = sqlite3_str_new (s->db);
    sqlite3_str_appendf (str, "CREATE TABLE \"%w\"(\n", table);
    int warned = 0;
    for (int i = 0; i < f->n; i++) {
        char *name = *f->v[i] ? f->v[i] : "?";
        int duplicate = 0;
        for (int j = 0; j < f->n; j++)
            if (i != j && same (name, *f->v[j] ? f->v[j] : "?"))
                duplicate = 1;
        if (duplicate) {
            if (!warned++)
                fprintf (stderr, "Columns renamed during .import %s due to duplicates:\n", path);
            else
                fputs (",\n", stderr);
            fprintf (stderr, "\"%s\" to \"%s_%d\"", name, name, i + 1);
            sqlite3_str_appendf (str, "%s\"%w_%d\" TEXT", i ? ", " : "", name, i + 1);
        } else
            sqlite3_str_appendf (str, "%s\"%w\" TEXT", i ? ", " : "", name);
    }
    if (warned)
        fputc ('\n', stderr);
    sqlite3_str_appendall (str, ")");
    char *sql = sqlite3_str_finish (str);
    if (!sql)
        fatal_memory ();
    int rc = sqlite3_exec (s->db, sql, NULL, NULL, NULL);
    if (rc)
        fprintf (stderr, "Error: %s\n", sqlite3_errmsg (s->db));
    sqlite3_free (sql);
    return rc != SQLITE_OK;
}

static int
number (const char *str, int *result)
{
    char *end;
    long n = strtol (str, &end, 10);
    if (end == str || *end || n < -100000000 || n > 100000000)
        return 1;
    *result = n;
    return 0;
}

static int
import_file (struct shell *s, int argc, char **argv)
{
    int i = 1, skip = 0, ascii = s->mode == ASCII, line = 1, rc = 0;
    const char *col = s->sep, *row = s->end;
    while (i < argc && *argv[i] == '-') {
        const char *arg = argv[i++] + 1;
        if (*arg == '-')
            arg++;
        if (same (arg, "csv")) {
            col = ",";
            row = "\n";
            ascii = 0;
        } else if (same (arg, "ascii")) {
            col = "\037";
            row = "\036";
            ascii = 1;
        } else if (same (arg, "skip") && i < argc) {
            if (number (argv[i++], &skip) || skip < 0) {
                fputs ("Error: .import --skip expects a nonnegative count\n", stderr);
                return 1;
            }
        } else {
            fprintf (stderr, "Error: unsupported .import option: %s\n", arg);
            return 1;
        }
    }
    if (argc - i != 2) {
        fputs ("Usage: .import [--csv|--ascii] [--skip N] FILE TABLE\n", stderr);
        return 1;
    }
    if (!strcmp (row, "\r\n"))
        row++;
    if (strlen (row) != 1 || strlen (col) != 1 || *row == *col) {
        fputs ("Error: .import requires distinct single-byte separators\n", stderr);
        return 1;
    }
    const char *path = argv[i], *table = argv[i + 1];
    FILE *fp = *path == '|' ? NULL : fopen (path, "rb");
    if (!fp) {
        fprintf (stderr, "Error: cannot open \"%s\"\n", path);
        return 1;
    }
    struct fields f = { 0 };
    sqlite3_stmt *q = NULL;
    int n = 0, own = 0;
    int sep = (unsigned char) *col, end = (unsigned char) *row;
    char *sql = sql_format ("SELECT * FROM \"%w\" LIMIT 0", table);
    if (!sqlite3_prepare_v2 (s->db, sql, -1, &q, NULL))
        n = sqlite3_column_count (q);
    sqlite3_free (sql);
    sqlite3_finalize (q);
    q = NULL;
    while (skip-- > 0 && record (fp, &f, path, &line, sep, end, ascii))
        release_fields (&f);
    if (!n) {
        if (!record (fp, &f, path, &line, sep, end, ascii)) {
            fprintf (stderr, "%s: empty file\n", path);
            rc = 1;
            goto done;
        }
        if (!strncmp (f.v[0], "\357\273\277", 3))
            memmove (f.v[0], f.v[0] + 3, strlen (f.v[0] + 3) + 1);
        n = f.n;
        rc = create_import (s, &f, path, table);
        release_fields (&f);
        if (rc)
            goto done;
    }
    sqlite3_str *str = sqlite3_str_new (s->db);
    sqlite3_str_appendf (str, "INSERT INTO \"%w\" VALUES(", table);
    for (i = 0; i < n; i++)
        sqlite3_str_appendall (str, i ? ",?" : "?");
    sqlite3_str_appendall (str, ")");
    sql = sqlite3_str_finish (str);
    if (!sql)
        fatal_memory ();
    rc = prepare (s, sql, &q);
    sqlite3_free (sql);
    if (rc)
        goto done;
    own = sqlite3_get_autocommit (s->db);
    if (own && (rc = sqlite3_exec (s->db, "BEGIN", NULL, NULL, NULL)))
        goto done;
    for (;;) {
        int start = line;
        if (!record (fp, &f, path, &line, sep, end, ascii))
            break;
        if (f.n != n)
            fprintf (stderr, "%s:%d: expected %d columns but found %d - %s\n", path, start, n, f.n,
                     f.n < n ? "filling the rest with NULL" : "extras ignored");
        for (i = 0; i < n && i < f.n; i++)
            sqlite3_bind_text (q, i + 1, f.v[i], -1, SQLITE_STATIC);
        if (sqlite3_step (q) != SQLITE_DONE) {
            rc = sqlite3_errcode (s->db);
            fprintf (stderr, "%s:%d: INSERT failed: %s\n", path, start, sqlite3_errmsg (s->db));
        }
        sqlite3_reset (q);
        sqlite3_clear_bindings (q);
        release_fields (&f);
    }
    if (ferror (fp) || (own && sqlite3_exec (s->db, "COMMIT", NULL, NULL, NULL))) {
        if (own)
            sqlite3_exec (s->db, "ROLLBACK", NULL, NULL, NULL);
        fprintf (stderr, "Error importing %s: %s\n", path, sqlite3_errmsg (s->db));
        rc = 1;
    }
done:
    sqlite3_finalize (q);
    release_fields (&f);
    fclose (fp);
    return rc;
}

static const char *
onoff (int value)
{
    return value ? "on" : "off";
}

static int
boolean (const char *v)
{
    if (same (v, "on") || same (v, "yes") || same (v, "true") || !strcmp (v, "1"))
        return 1;
    if (!same (v, "off") && !same (v, "no") && !same (v, "false") && strcmp (v, "0"))
        fprintf (stderr, "ERROR: Not a boolean value: \"%s\". Assuming \"no\".\n", v);
    return 0;
}

static int
format_id (const char *name)
{
    if (same (name, "tabs"))
        return LIST;
    for (int mode = 0; mode < EXPLAIN; mode++)
        if (same (name, formats[mode]))
            return mode;
    return -1;
}

static int
set_mode (struct shell *s, const char *name, int dot)
{
    int tabs = same (name, "tabs");
    int mode = format_id (name);
    if (mode < 0)
        return 1;
    s->mode = mode;
    s->wrap = dot ? 60 : 0;
    if (s->explain == 1)
        s->explain = 0;
    if (dot && mode == COLUMN)
        s->headers = 1;
    if (dot && !tabs)
        replace_text (&s->end, mode == CSV ? "\r\n" : "\n");
    if (tabs)
        replace_text (&s->sep, "\t");
    else if (mode == CSV || mode == QUOTE)
        replace_text (&s->sep, ",");
    else if (mode == ASCII) {
        replace_text (&s->sep, "\037");
        replace_text (&s->end, "\036");
    } else if (mode == LIST && dot)
        replace_text (&s->sep, "|");
    return 0;
}

static void
mode_name (struct shell *s)
{
    int m = s->explain == 1 ? EXPLAIN : s->mode;
    fputs (formats[m], s->out);
    if (m >= COLUMN && m <= MARKDOWN)
        fprintf (s->out, " --wrap %d --wordwrap off --noquote", s->wrap);
    fputc ('\n', s->out);
}

static void
show_settings (struct shell *s)
{
    FILE *out = s->out;
    fprintf (out, "        echo: %s\n         eqp: %s\n     explain: %s\n     headers: %s\n        mode: ",
             onoff (s->echo), s->eqp == 2 ? "full" : onoff (s->eqp),
             s->explain == 2 ? "auto" : onoff (s->explain), onoff (s->headers));
    mode_name (s);
    fputs ("   nullvalue: ", out);
    escaped (out, s->nullval, 0);
    fprintf (out, "\n      output: %s\ncolseparator: ", s->output ? s->output : "stdout");
    escaped (out, s->sep, 0);
    fputs ("\nrowseparator: ", out);
    escaped (out, s->end, 0);
    fputs ("\n       stats: off\n       width: ", out);
    for (int i = 0; i < s->widths; i++)
        fprintf (out, "%d ", s->width[i]);
    fprintf (out, "\n    filename: %s\n", s->file);
}

static int input (struct shell *, FILE *, int);

static int
read_script (struct shell *s, const char *path, int init)
{
    if (s->nesting >= 32) {
        fputs ("Error: .read nested too deeply\n", stderr);
        return 1;
    }
    FILE *fp = *path == '|' ? NULL : fopen (path, "r");
    if (!fp) {
        fprintf (stderr, init ? "cannot open: \"%s\"\n" : "Error: cannot open \"%s\"\n", path);
        return 1;
    }
    s->nesting++;
    int rc = input (s, fp, 0);
    s->nesting--;
    if (s->quit == 2)
        s->quit = 0;
    fclose (fp);
    return rc;
}

static int
redirect (struct shell *s, const char *path, int once)
{
    int err = 0;
    if (s->out != stdout && s->out != stderr)
        err = fclose (s->out);
    s->out = stdout;
    s->once = 0;
    free (s->output);
    s->output = NULL;
    if (err) {
        perror ("sqlite3: output");
        return 1;
    }
    if (!path || !strcmp (path, "stdout"))
        return 0;
    if (!strcmp (path, "stderr"))
        s->out = stderr;
    else if (path[0] == '|' || path[0] == '-') {
        fputs ("Error: output pipes and output options are not supported\n", stderr);
        return 1;
    } else if (!(s->out = fopen (path, "w"))) {
        s->out = stdout;
        fprintf (stderr, "Error: cannot open \"%s\"\nError: cannot write to \"%s\"\n", path, path);
        return 1;
    }
    s->output = copy_text (path);
    s->once = once;
    return 0;
}

static int
unescape (const char **pos)
{
    const char *p = *pos;
    int c = (unsigned char) *p++;
    if (c >= '0' && c <= '7') {
        c -= '0';
        for (int i = 0; i < 2 && *p >= '0' && *p <= '7'; i++)
            c = c * 8 + *p++ - '0';
    } else {
        const char *keys = "abfnrtv";
        const char *found = strchr (keys, c);
        if (found)
            c = "\a\b\f\n\r\t\v"[found - keys];
    }
    *pos = p;
    return c;
}

static const char *
spaces (const char *p)
{
    while (isspace ((unsigned char) *p))
        p++;
    return p;
}

/* Dot command arguments have their own quoting, separate from SQL and Bash. */
static struct fields
words (const char *line)
{
    struct fields f = { 0 };
    const char *p = line;
    while (*(p = spaces (p))) {
        int quote = (*p == '"' || *p == '\'') ? *p++ : 0;
        const char *start = p;
        while (*p && (quote ? *p != quote : !isspace ((unsigned char) *p))) {
            if (quote == '"' && *p == '\\' && p[1])
                p++;
            p++;
        }
        char *v = resize (NULL, p - start + 1, 1), *dst = v;
        while (start < p) {
            if (quote == '"' && *start == '\\' && start + 1 < p) {
                start++;
                *dst++ = unescape (&start);
            } else
                *dst++ = *start++;
        }
        *dst = 0;
        if (*p && quote)
            p++;
        f.v = resize (f.v, f.n + 1, sizeof *f.v);
        f.v[f.n++] = v;
    }
    return f;
}

static const struct dot_command {
    const char *name, *help;
    int unsafe;
} commands[] = {
    { "backup", "[DB] FILE      Copy a database to FILE", 1 },
    { "bail", "on|off           Stop a script at the first error", 0 },
    { "cd", "DIR                Change the working directory", 1 },
    { "changes", "on|off        Report changed rows", 0 },
    { "databases", "            Show open databases", 0 },
    { "dump", "[PATTERN]        Write SQL to recreate tables and data", 0 },
    { "echo", "on|off           Show input lines", 0 },
    { "eqp", "on|off|full       Show plans before executing SQL", 0 },
    { "exit", "[CODE]           Leave with an optional status", 0 },
    { "explain", "auto|on|off   Format EXPLAIN results", 0 },
    { "fullschema", "           Show definitions and planner statistics", 0 },
    { "headers", "on|off        Include column names", 0 },
    { "help", "[COMMAND]        Describe dot commands", 0 },
    { "import", "[OPTIONS] FILE TABLE   Import records (--csv, --ascii, --skip N)", 1 },
    { "indexes", "[PATTERN]     List indexes for matching tables", 0 },
    { "mode", "NAME             Set list, tabs, ascii, csv, column, box, table, markdown, line, html, json, quote or insert", 0 },
    { "nullvalue", "STRING      Set the text for NULL", 0 },
    { "once", "FILE             Redirect one command", 1 },
    { "open", "[-readonly] FILE   Switch databases", 0 },
    { "output", "[FILE]         Change the output destination", 1 },
    { "parameter", "ACTION      init, list, set KEY VALUE, unset KEY or clear", 0 },
    { "print", "TEXT...         Write a line", 0 },
    { "quit", "                 Leave the shell", 0 },
    { "read", "FILE             Run a script", 1 },
    { "restore", "[DB] FILE     Replace a database from FILE", 1 },
    { "save", "FILE             Save the main database", 1 },
    { "schema", "[PATTERN]      Show database definitions", 0 },
    { "separator", "COL [ROW]   Set field and record delimiters", 0 },
    { "sha3sum", "[--schema] [PATTERN]   Hash table contents", 0 },
    { "shell", "COMMAND         Execute a shell command", 1 },
    { "show", "                 Display current settings", 0 },
    { "system", "COMMAND        Execute a shell command", 1 },
    { "tables", "[PATTERN]      List tables and views", 0 },
    { "timeout", "MS            Set the busy timeout", 0 },
    { "timer", "on|off          Report timing for SQL input", 0 },
    { "width", "N...            Set column widths, negative for right alignment", 0 },
    { NULL, NULL, 0 }
};

static int
dot (struct shell *s, const char *line, int argc, char **a)
{
    if (!argc)
        return 0;
    const struct dot_command *cmd = NULL;
    size_t len = strlen (a[0]);
    for (int i = 0; commands[i].name; i++) {
        if (len && !strncmp (commands[i].name, a[0], len)) {
            if (cmd)
                goto bad;
            cmd = &commands[i];
        }
    }
    if (!cmd)
        goto bad;
    const char *name = cmd->name, *arg = argc > 1 ? a[1] : NULL;
    if (s->safe && cmd->unsafe) {
        char *op = sql_format ("run .%s", name);
        deny (s, op);
        sqlite3_free (op);
        return 1;
    }
    if (same (name, "quit") || same (name, "exit")) {
        s->quit = same (name, "quit") ? 2 : 1;
        if (arg && same (name, "exit") && number (arg, &s->status))
            s->status = 1;
    } else if (same (name, "help") && argc <= 2) {
        if (arg && *arg == '.')
            arg++;
        for (int i = 0; commands[i].name; i++)
            if (!arg || !strncmp (commands[i].name, arg, strlen (arg)))
                fprintf (s->out, ".%s %s\n", commands[i].name, commands[i].help);
    } else if (same (name, "print")) {
        for (int i = 1; i < argc; i++)
            fprintf (s->out, "%s%s", i == 1 ? "" : " ", a[i]);
        fputc ('\n', s->out);
    } else if (same (name, "mode")) {
        if (!arg) {
            fputs ("current output mode: ", s->out);
            mode_name (s);
            return 0;
        }
        if (set_mode (s, arg, 1)) {
            fputs ("Error: unsupported mode. Use .help mode for available formats\n", stderr);
            return 1;
        }
        if (s->mode == INSERT && argc <= 3)
            replace_text (&s->dest, argc == 3 ? a[2] : "table");
        else if (s->mode >= COLUMN && argc == 4 && same (a[2], "--wrap")) {
            int w;
            if (number (a[3], &w) || w < 0)
                goto bad;
            s->wrap = w;
        } else if (argc != 2)
            goto bad;
    } else if (same (name, "show") && argc == 1)
        show_settings (s);
    else if (same (name, "width")) {
        s->width = resize (s->width, argc, sizeof *s->width);
        s->widths = 0;
        for (int i = 1; i < argc; i++) {
            if (number (a[i], &s->width[i - 1]))
                goto bad;
            s->widths++;
        }
    } else if (same (name, "separator") && (argc == 2 || argc == 3)) {
        replace_text (&s->sep, arg);
        if (argc == 3)
            replace_text (&s->end, a[2]);
    } else if (same (name, "nullvalue") && argc == 2)
        replace_text (&s->nullval, arg);
    else if (same (name, "timeout") && argc == 2) {
        int ms;
        if (number (arg, &ms))
            goto bad;
        sqlite3_busy_timeout (s->db, ms);
    } else if (same (name, "explain") && argc <= 2)
        s->explain = !arg ? 1 : same (arg, "auto") ? 2 : boolean (arg);
    else if (same (name, "eqp") && argc == 2)
        s->eqp = same (arg, "full") ? 2 : boolean (arg);
    else if (same (name, "databases") && argc == 1)
        return databases (s);
    else if ((same (name, "tables") || same (name, "indexes")) && argc <= 2)
        return names (s, same (name, "indexes"), arg);
    else if ((same (name, "schema") || same (name, "dump") || same (name, "fullschema")) &&
             argc <= 2 && (!arg || arg[0] != '-'))
        return catalog (s, same (name, "dump") ? DUMP : same (name, "schema") ? SCHEMA : FULL, arg);
    else if (same (name, "sha3sum"))
        return sha3sum (s, argc, a);
    else if (same (name, "parameter")) {
        if (parameter (s, argc, a))
            goto bad;
    } else if (same (name, "import"))
        return import_file (s, argc, a);
    else if ((same (name, "output") || same (name, "once")) && argc <= 2)
        return redirect (s, arg, same (name, "once"));
    else if (same (name, "read") && argc == 2)
        return read_script (s, arg, 0);
    else if (same (name, "cd") && argc == 2) {
        if (chdir (arg)) {
            fprintf (stderr, "Cannot change to directory \"%s\"\n", arg);
            return 1;
        }
    } else if ((same (name, "shell") || same (name, "system")) && arg) {
        int rc = system (spaces (line + len));
        if (rc)
            fprintf (stderr, "System command returns %d\n", rc);
    } else if (same (name, "open")) {
        int ro = arg && (same (arg, "-readonly") || same (arg, "--readonly"));
        if (argc > 2 + ro || (arg && *arg == '-' && !ro))
            goto bad;
        const char *path = argc > 1 + ro ? a[1 + ro] : "";
        if (s->safe && *path && strcmp (path, ":memory:"))
            return deny (s, "open disk-based database files");
        if (open_db (s, path, ro)) {
            fprintf (stderr, "Notice: using substitute in-memory database instead of \"%s\"\n", path);
            return open_db (s, ":memory:", 0);
        }
    } else if ((same (name, "backup") || same (name, "restore") || same (name, "save")) &&
               (argc == 2 || (argc == 3 && !same (name, "save"))) && *arg != '-')
        return backup_db (s, argc == 2 ? "main" : arg, a[argc - 1], same (name, "restore"));
    else {
        int *flag = same (name, "headers") ? &s->headers : same (name, "echo") ? &s->echo :
            same (name, "bail") ? &s->bail : same (name, "changes") ? &s->changes :
            same (name, "timer") ? &s->timer : NULL;
        if (!flag)
            goto bad;
        if (argc != 2) {
            fprintf (stderr, "Usage: .%s on|off\n", name);
            return 1;
        }
        *flag = boolean (arg);
    }
    return 0;

bad:
    fprintf (stderr, "Error: unknown command or invalid arguments:  \"%s\". Enter \".help\" for help\n", a[0]);
    return 1;
}

static double
seconds (struct timeval v)
{
    return v.tv_sec + v.tv_usec / 1000000.0;
}

static int
command (struct shell *s, const char *str)
{
    int once = s->once, rc;
    if (*str == '.') {
        struct fields args = words (str + 1);
        rc = dot (s, str + 1, args.n, args.v);
        release_fields (&args);
    } else {
        struct timespec then, now;
        struct rusage before, after;
        if (!s->line && s->echo)
            fprintf (s->out, "%s\n", str);
        if (s->timer && s->line) {
            clock_gettime (CLOCK_MONOTONIC, &then);
            getrusage (RUSAGE_SELF, &before);
        }
        rc = execute_sql (s, str);
        if (s->timer && s->line) {
            clock_gettime (CLOCK_MONOTONIC, &now);
            getrusage (RUSAGE_SELF, &after);
            printf ("Run Time: real %.3f user %.6f sys %.6f\n",
                    now.tv_sec - then.tv_sec + (now.tv_nsec - then.tv_nsec) / 1e9,
                    seconds (after.ru_utime) - seconds (before.ru_utime),
                    seconds (after.ru_stime) - seconds (before.ru_stime));
        }
        if (!rc && s->line && s->changes)
            fprintf (s->out, "changes: %lld   total_changes: %lld\n",
                     (long long) sqlite3_changes64 (s->db), (long long) sqlite3_total_changes64 (s->db));
    }
    /* Operand SQL shares the current stream until a dot command runs. */
    if (once && (s->line || *str == '.') && redirect (s, NULL, 0))
        rc = 1;
    if (ferror (s->out) || (s->line && fflush (s->out)))
        rc = 1;
    return rc;
}

static int
input (struct shell *s, FILE *fp, int interactive)
{
    int saved = s->line, lineno = 0, errors = 0;
    size_t cap = 0, used = 0, room = 0;
    char *buf = NULL, *sql = NULL;
    while (!s->quit && !(errors && s->bail && !interactive)) {
        if (interactive) {
            fputs (used ? "   ...> " : "sqlite> ", stdout);
            fflush (stdout);
        }
        ssize_t len = getline (&buf, &cap, fp);
        if (len < 0) {
            if (interactive)
                putchar ('\n');
            if (ferror (fp)) {
                perror ("sqlite3: input");
                errors = 1;
            } else if (used && command (s, sql))
                errors = 1;
            break;
        }
        lineno++;
        if (len && buf[len - 1] == '\n')
            buf[--len] = 0;
        if (len && buf[len - 1] == '\r')
            buf[--len] = 0;
        if (interactive && !isatty (fileno (fp)))
            puts (buf);
        if (s->echo)
            fprintf (s->out, "%s\n", buf);
        if (memchr (buf, 0, len)) {
            fprintf (stderr, "Error: NUL byte near line %d\n", lineno);
            errors = 1;
            used = 0;
            continue;
        }
        if (!used) {
            s->line = lineno;
            const char *first = spaces (buf);
            if (!*first || !strncmp (first, "--", 2))
                continue;
            if (buf[0] == '.') {
                if (command (s, buf))
                    errors = 1;
                continue;
            }
        }
        if (used && (same (buf, "go") || !strcmp (buf, "/"))) {
            buf[0] = ';';
            buf[1] = 0;
            len = 1;
        }
        if (used + len + 2 > room) {
            room = (used + len + 2) * 2;
            sql = resize (sql, room, 1);
        }
        if (used)
            sql[used++] = '\n';
        memcpy (sql + used, buf, len + 1);
        used += len;
        if (strchr (buf, ';') && sqlite3_complete (sql)) {
            if (command (s, sql))
                errors = 1;
            used = 0;
        }
    }
    s->line = saved;
    free (buf);
    free (sql);
    return errors;
}

static const char usage[] =
    "Usage: sqlite3 [OPTIONS] [DATABASE [SQL|.COMMAND ...]]\n"
    "Run SQL arguments or read a script from stdin. The default database is :memory:.\n"
    "  -batch -interactive     Select script input or interactive prompts\n"
    "  -bail -echo             Stop at errors or display input\n"
    "  -cmd COMMAND -init FILE Run commands or a startup script first\n"
    "  -readonly -safe         Open read-only or restrict filesystem and shell operations\n"
    "  -header -noheader       Show or hide column names\n"
    "  -separator S -newline S -nullvalue S   Set output delimiters and NULL text\n"
    "  -list -csv -tabs -ascii -json -line -html -quote\n"
    "  -column -box -markdown -table          Choose an output format\n"
    "  -version -help          Show the library version or this summary\n"
    "Use .help for dot commands.\n";

static int
takes_value (const char *name)
{
    return same (name, "cmd") || same (name, "init") || same (name, "separator") ||
           same (name, "newline") || same (name, "nullvalue");
}

static const char *
option_name (const char *v)
{
    return *v == '-' && v[1] ? v + 1 + (v[1] == '-') : NULL;
}

static int
run_shell (struct shell *s, int argc, char **argv)
{
    const char *db = NULL, *init = NULL;
    int operands = 0;
    s->interactive = isatty (STDIN_FILENO);
    s->out = stdout;
    s->explain = 2;
    s->sep = copy_text ("|");
    s->end = copy_text ("\n");
    s->dest = copy_text ("table");
    s->nullval = copy_text ("");
    /* Resolve access restrictions before any startup command is executed. */
    for (int i = 0; i < argc; i++) {
        const char *opt = option_name (argv[i]);
        if (!opt) {
            if (!db)
                db = argv[i];
            else
                operands++;
            continue;
        }
        if (takes_value (opt)) {
            if (++i >= argc) {
                fprintf (stderr, "sqlite3: Error: missing argument to -%s\n", opt);
                return 1;
            }
            if (same (opt, "init"))
                init = argv[i];
        } else if (same (opt, "batch"))
            s->interactive = 0;
        else if (same (opt, "interactive"))
            s->interactive = 1;
        else if (same (opt, "readonly"))
            s->readonly = 1;
        else if (same (opt, "safe"))
            s->safe = 1;
        else if (same (opt, "help") || same (opt, "?")) {
            fputs (usage, stderr);
            return 0;
        } else if (same (opt, "version")) {
            printf ("%s %s (%d-bit)\n", sqlite3_libversion (), sqlite3_sourceid (), (int) sizeof (void *) * 8);
            return 0;
        } else if (!same (opt, "header") && !same (opt, "headers") && !same (opt, "noheader") &&
                   !same (opt, "noheaders") && !same (opt, "bail") && !same (opt, "echo") && format_id (opt) < 0) {
            fprintf (stderr, "sqlite3: Error: unknown option: %s\nUse -help for a list of options.\n", argv[i]);
            return 1;
        }
    }
    if (open_db (s, db ? db : ":memory:", s->readonly))
        return 1;
    if (init)
        read_script (s, init, 1);
    int rc = 0;
    for (int i = 0; i < argc && !s->quit; i++) {
        const char *opt = option_name (argv[i]);
        if (!opt)
            continue;
        const char *v = takes_value (opt) ? argv[++i] : NULL;
        if (same (opt, "cmd")) {
            rc = command (s, v);
            if (rc && s->bail)
                return 1;
        } else if (same (opt, "separator"))
            replace_text (&s->sep, v);
        else if (same (opt, "newline"))
            replace_text (&s->end, v);
        else if (same (opt, "nullvalue"))
            replace_text (&s->nullval, v);
        else if (same (opt, "header") || same (opt, "headers"))
            s->headers = 1;
        else if (same (opt, "noheader") || same (opt, "noheaders"))
            s->headers = 0;
        else if (same (opt, "echo"))
            s->echo = 1;
        else if (same (opt, "bail"))
            s->bail = 1;
        else if (same (opt, "init") || same (opt, "readonly") || same (opt, "safe") ||
                 same (opt, "interactive") || same (opt, "batch"))
            continue;
        else
            set_mode (s, opt, 0);
    }
    if (operands) {
        int seen = 0;
        for (int i = 0; i < argc && !s->quit; i++) {
            const char *opt = option_name (argv[i]);
            if (opt) {
                if (takes_value (opt))
                    i++;
                continue;
            }
            if (seen++ && (rc = command (s, argv[i])))
                break;
        }
    } else if (!s->quit) {
        if (s->interactive)
            printf ("SQLite version %s %.19s\nEnter \".help\" for usage hints.\n", sqlite3_libversion (), sqlite3_sourceid ());
        rc = input (s, stdin, s->interactive);
    }
    return s->status ? s->status : rc;
}

int
sqlite3_builtin (WORD_LIST *list)
{
    bos_child_wait guard;
    fflush (stdout);
    fflush (stderr);
    if (bos_child_wait_begin (&guard))
        return EXECUTION_FAILURE;
    pid_t pid = fork ();
    if (pid == 0) {
        bos_child_wait_child (&guard);
        if (!isatty (STDOUT_FILENO)) {
            FILE *fresh = fdopen (STDOUT_FILENO, "w");
            if (fresh)
                stdout = fresh;
        }
        struct shell s = { 0 };
        int argc = 0;
        for (WORD_LIST *p = list; p; p = p->next)
            argc++;
        char **args = resize (NULL, argc + 1, sizeof *args);
        argc = 0;
        for (WORD_LIST *p = list; p; p = p->next)
            args[argc++] = p->word->word;
        int rc = run_shell (&s, argc, args);
        if (redirect (&s, NULL, 0) || fflush (stdout))
            rc = 1;
        fflush (stderr);
        sqlite3_close (s.db);
        free (args);
        free (s.file);
        free (s.width);
        free (s.sep);
        free (s.end);
        free (s.nullval);
        free (s.dest);
        _exit (rc);
    }
    int status = 1 << 8;
    if (pid < 0)
        builtin_error ("fork: %s", strerror (errno));
    else
        while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
            ;
    bos_child_wait_end (&guard);
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

char *sqlite3_doc[] = {
    "Open a database and execute SQL or dot commands.",
    "Use sqlite3 -help for options and sqlite3 :memory: .help for shell commands.",
    "With no command, read a script from standard input.",
    (char *) NULL
};

struct builtin sqlite3_struct = {
    "sqlite3", sqlite3_builtin, BUILTIN_ENABLED, sqlite3_doc,
    "sqlite3 [OPTIONS] [DATABASE [COMMAND ...]]", 0
};
