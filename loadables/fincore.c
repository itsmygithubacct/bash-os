/* SPDX-License-Identifier: MIT */
/* fincore.c — count pages of a file resident in the page cache, as a bash
 * builtin (util-linux fincore).
 *
 *   fincore [-bJnr] [-o LIST] FILE...
 *
 * For each FILE, asks cachestat(2), or mincore(2) on an older kernel, how many
 * of its pages are in RAM. Default columns: RES PAGES SIZE FILE (resident
 * bytes, resident pages, total size, name).
 *
 * --- LICENSE --- MIT, same boilerplate as the other bash-os loadables.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <stdint.h>

#include "loadables.h"
#include "output-columns.h"
#include "gnu-longopt.h"

enum { FC_RES, FC_PAGES, FC_SIZE, FC_FILE, FC_DIRTY_PAGES, FC_DIRTY, FC_WRITEBACK_PAGES, FC_WRITEBACK,
       FC_EVICTED_PAGES, FC_EVICTED, FC_RECENTLY_PAGES, FC_RECENTLY, FC_COLUMNS };

static const char *const fincore_names[] = {
    "RES", "PAGES", "SIZE", "FILE", "DIRTY_PAGES", "DIRTY", "WRITEBACK_PAGES", "WRITEBACK",
    "EVICTED_PAGES", "EVICTED", "RECENTLY_EVICTED_PAGES", "RECENTLY_EVICTED" };

struct fincore_row {
    const char *path;
    char text[FC_COLUMNS][64];
};

static const char *
fincore_value (const struct fincore_row *row, int column)
{
    return column == FC_FILE ? row->path : row->text[column];
}

static int
fincore_is_count (int column)
{
    return column == FC_PAGES || (column > FC_FILE && column % 2 == 0);
}

/* cachestat(2), Linux 6.5: pages cached, dirty, in writeback, evicted and
   recently evicted. Older kernels only have mincore. */
static int
fincore_cachestat (int fd, unsigned long long size, uint64_t pages[5])
{
#ifndef __NR_cachestat
#  define __NR_cachestat 451
#endif
    uint64_t range[2] = { 0, size };
    return (int) syscall (__NR_cachestat, fd, range, pages, 0);
}

/* util-linux's default units use powers of 1024 and one fractional digit,
   omitting a zero fraction. This is independent of the residency measurement. */
static void
fincore_size (char *out, size_t len, unsigned long long size, int bytes)
{
    if (bytes) { snprintf (out, len, "%llu", size); return; }
    static const char units[] = "BKMGTPE";
    long double value = size;
    int unit = 0;
    while (value >= 1024 && unit < 6) { value /= 1024; unit++; }
    if (!unit) snprintf (out, len, "%lluB", size);
    else {
        char number[48];
        snprintf (number, sizeof number, "%.1Lf", value);
        size_t n = strlen (number);
        if (n >= 2 && number[n - 2] == '.' && number[n - 1] == '0') number[n - 2] = 0;
        snprintf (out, len, "%s%c", number, units[unit]);
    }
}

static int
fincore_one (const char *path, long pagesize, int bytes, struct fincore_row *row)
{
    int fd = open (path, O_RDONLY);
    if (fd < 0) { builtin_error ("failed to open: %s: %s", path, strerror (errno)); return -1; }

    struct stat st;
    if (fstat (fd, &st) < 0) { builtin_error ("%s: %s", path, strerror (errno)); close (fd); return -1; }

    unsigned long long size = (unsigned long long) st.st_size;
    uint64_t counts[5] = { 0 };

    if (S_ISDIR (st.st_mode)) { close (fd); return 1; }
    if (size > 0 && S_ISREG (st.st_mode) && fincore_cachestat (fd, size, counts) < 0) {
        size_t pages = (size_t) ((size + (unsigned long long) pagesize - 1) / (unsigned long long) pagesize);
        memset (counts, 0, sizeof counts);
        void *addr = mmap (NULL, (size_t) size, PROT_READ, MAP_SHARED, fd, 0);
        if (addr == MAP_FAILED) {
            builtin_error ("%s: mmap: %s", path, strerror (errno)); close (fd); return -1;
        }
        unsigned char *vec = malloc (pages);
        if (!vec) { builtin_error ("malloc: %s", strerror (errno)); munmap (addr, size); close (fd); return -1; }
        if (mincore (addr, (size_t) size, vec) < 0) {
            builtin_error ("%s: mincore: %s", path, strerror (errno));
            free (vec); munmap (addr, size); close (fd); return -1;
        }
        for (size_t i = 0; i < pages; i++)
            if (vec[i] & 1) counts[0]++;
        free (vec);
        munmap (addr, size);
    }
    close (fd);

    static const int columns[5] = { FC_PAGES, FC_DIRTY_PAGES, FC_WRITEBACK_PAGES, FC_EVICTED_PAGES, FC_RECENTLY_PAGES };
    row->path = path;
    fincore_size (row->text[FC_SIZE], sizeof row->text[0], size, bytes);
    for (int i = 0; i < 5; i++) {
        int bytes_column = i ? columns[i] + 1 : FC_RES;
        snprintf (row->text[columns[i]], sizeof row->text[0], "%llu", (unsigned long long) counts[i]);
        fincore_size (row->text[bytes_column], sizeof row->text[0], counts[i] * (unsigned long long) pagesize, bytes);
    }
    return 0;
}

struct fincore_view {
    struct bos_columns cols;
    int headings, bytes, raw, json;
};

extern char *fincore_doc[];

static int
fincore_show (const struct fincore_view *v, char *const *files, size_t nfiles)
{
    long pagesize = sysconf (_SC_PAGESIZE);
    if (pagesize <= 0) { builtin_error ("cannot determine page size"); return EXECUTION_FAILURE; }
    size_t count = 0;
    struct fincore_row *rows = calloc (nfiles, sizeof *rows);
    if (!rows) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
    int rc = EXECUTION_SUCCESS;
    int widths[FC_COLUMNS] = { 0 };
    for (size_t f = 0; f < nfiles; f++) {
        int got = fincore_one (files[f], pagesize, v->bytes, &rows[count]);
        if (got) {
            if (got < 0) rc = EXECUTION_FAILURE;
            continue;
        }
        for (int c = 0; c < FC_COLUMNS; c++) {
            int n = (int) strlen (fincore_value (&rows[count], c));
            if (n > widths[c]) widths[c] = n;
        }
        count++;
    }
    if (v->json) {
        fputs ("{\n   \"fincore\": [", stdout);
        if (!count) putchar ('\n');
        for (size_t i = 0; i < count; i++) {
            fputs (i ? ",{\n" : "\n      {\n", stdout);
            for (int j = 0; j < v->cols.count; j++) {
                int c = v->cols.index[j];
                fputs ("         \"", stdout);
                for (const char *n = fincore_names[c]; *n; n++) putchar (tolower ((unsigned char) *n));
                fputs ("\": ", stdout);
                const char *value = fincore_value (&rows[i], c);
                if (fincore_is_count (c) || (c != FC_FILE && v->bytes)) fputs (value, stdout);
                else {
                    putchar ('"');
                    for (const unsigned char *s = (const unsigned char *) value; *s; s++)
                        if (*s == '"' || *s == '\\') printf ("\\%c", *s);
                        else if (*s < 0x20) printf ("\\u%04x", *s);
                        else putchar (*s);
                    putchar ('"');
                }
                puts (j + 1 < v->cols.count ? "," : "");
            }
            fputs ("      }", stdout);
        }
        puts ("\n   ]\n}");
        free (rows);
        return ferror (stdout) ? EXECUTION_FAILURE : rc;
    }
    /* Numeric size columns have a five-character width hint. A heading
       wider than every value takes precedence over that hint. */
    for (int c = 0; c < FC_COLUMNS; c++) {
        int heading = v->headings ? (int) strlen (fincore_names[c]) : 0;
        if (widths[c] < heading) widths[c] = heading;
        else if (!fincore_is_count (c) && widths[c] < (c == FC_FILE ? 4 : 5)) widths[c] = c == FC_FILE ? 4 : 5;
    }
    for (size_t i = 0; count && i < count + v->headings; i++) {
        const struct fincore_row *row = i < (size_t) v->headings ? NULL : &rows[i - v->headings];
        for (int j = 0; j < v->cols.count; j++) {
            int c = v->cols.index[j], width = widths[c];
            const char *value = row ? fincore_value (row, c) : fincore_names[c];
            if (v->raw) {
                /* -r: one space between values; a blank, a backslash or
                   an unprintable byte is written as \xNN. */
                for (const unsigned char *v = (const unsigned char *) value; *v; v++)
                    if (*v == ' ' || *v == '\\' || !isprint (*v)) printf ("\\x%02x", *v);
                    else putchar (*v);
                putchar (j + 1 == v->cols.count ? '\n' : ' ');
                continue;
            }
            if (c == FC_FILE) width = j + 1 == v->cols.count ? 0 : -width;
            printf ("%*s%c", width, value, j + 1 == v->cols.count ? '\n' : ' ');
        }
    }
    free (rows);
    return ferror (stdout) ? EXECUTION_FAILURE : rc;
}

int
fincore_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "bytes", BOS_NO_ARG, 'b' }, { "help", BOS_NO_ARG, 'h' }, { "json", BOS_NO_ARG, 'J' },
        { "noheadings", BOS_NO_ARG, 'n' }, { "output", BOS_REQ_ARG, 'o' },
        { "output-all", BOS_NO_ARG, BOS_OPT_FIRST },
        { "raw", BOS_NO_ARG, 'r' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 } };
    struct fincore_view v = { .cols = { 4, { 0, 1, 2, 3 } }, .headings = 1 };
    int c, rc = EXECUTION_FAILURE;
    bos_getopt g;

    bos_getopt_init (&g, "fincore", "bhJno:rV", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1) {
        switch (c) {
        case 'b': v.bytes = 1; break;
        case 'J': v.json = 1; break;
        case 'n': v.headings = 0; break;
        case 'r': v.raw = 1; break;
        case 'o':
            if (bos_select_columns (&v.cols, g.optarg, fincore_names, FC_COLUMNS) < 0) goto done;
            break;
        case BOS_OPT_FIRST:
            v.cols = (struct bos_columns) { FC_COLUMNS, { FC_PAGES, FC_SIZE, FC_FILE, FC_RES, FC_DIRTY_PAGES,
                FC_DIRTY, FC_WRITEBACK_PAGES, FC_WRITEBACK, FC_EVICTED_PAGES, FC_EVICTED,
                FC_RECENTLY_PAGES, FC_RECENTLY } };
            break;
        case 'h':
            for (char **line = fincore_doc; *line; line++) puts (*line);
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'V':
            puts ("fincore (bash-os) 0.1.5");
            rc = EXECUTION_SUCCESS;
            goto done;
        default: goto done;
        }
    }
    if (v.json) v.headings = v.raw = 0;
    if (g.noperands)
        rc = fincore_show (&v, g.operands, (size_t) g.noperands);
    else {
        builtin_error ("no file specified");
        bos_try_help ("fincore");
    }
done:
    bos_getopt_free (&g);
    return rc;
}

char *fincore_doc[] = {
    "Count pages of a file resident in core (the page cache).",
    "",
    "    fincore [-bJnr] [-o LIST] FILE...",
    "",
    "Columns: RES PAGES SIZE FILE by default, and DIRTY_PAGES DIRTY",
    "WRITEBACK_PAGES WRITEBACK EVICTED_PAGES EVICTED RECENTLY_EVICTED_PAGES",
    "RECENTLY_EVICTED, which need Linux 6.5.",
    "Sizes use human-readable units by default; -b/--bytes prints bytes.",
    "Use -n/--noheadings to omit column headings, -r/--raw to separate",
    "values by one space without padding, -J/--json for JSON.",
    (char *) NULL
};

struct builtin fincore_struct = {
    "fincore",
    fincore_builtin,
    BUILTIN_ENABLED,
    fincore_doc,
    "fincore [-bJnr] [-o LIST] FILE...",
    0
};
