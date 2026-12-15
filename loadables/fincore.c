/* SPDX-License-Identifier: MIT */
/* fincore.c — count pages of a file resident in the page cache, as a bash
 * builtin (util-linux fincore).
 *
 *   fincore [-bnr] [-o LIST] FILE...
 *
 * For each FILE, maps it and calls mincore(2) to report how many pages are
 * currently cached in RAM. Columns: RES PAGES SIZE FILE  (resident bytes,
 * resident pages, total size, name).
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

#include "loadables.h"
#include "output-columns.h"
#include "shim-prog-name.h"

struct fincore_row {
    const char *path;
    char res[64], pages[32], size[64];
};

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
    if (fd < 0) { builtin_error ("%s: %s", path, strerror (errno)); return -1; }

    struct stat st;
    if (fstat (fd, &st) < 0) { builtin_error ("%s: %s", path, strerror (errno)); close (fd); return -1; }

    unsigned long long size = (unsigned long long) st.st_size;
    unsigned long long pages = 0, res_pages = 0;

    if (size > 0 && S_ISREG (st.st_mode)) {
        pages = (size + (unsigned long long) pagesize - 1) / (unsigned long long) pagesize;
        void *addr = mmap (NULL, (size_t) size, PROT_READ, MAP_SHARED, fd, 0);
        if (addr == MAP_FAILED) {
            builtin_error ("%s: mmap: %s", path, strerror (errno)); close (fd); return -1;
        }
        unsigned char *vec = malloc ((size_t) pages);
        if (!vec) { builtin_error ("malloc: %s", strerror (errno)); munmap (addr, size); close (fd); return -1; }
        if (mincore (addr, (size_t) size, vec) < 0) {
            builtin_error ("%s: mincore: %s", path, strerror (errno));
            free (vec); munmap (addr, size); close (fd); return -1;
        }
        for (unsigned long long i = 0; i < pages; i++)
            if (vec[i] & 1) res_pages++;
        free (vec);
        munmap (addr, size);
    }
    close (fd);

    row->path = path;
    fincore_size (row->res, sizeof row->res, res_pages * (unsigned long long) pagesize, bytes);
    snprintf (row->pages, sizeof row->pages, "%llu", res_pages);
    fincore_size (row->size, sizeof row->size, size, bytes);
    return 0;
}

int
fincore_builtin (WORD_LIST *list)
{
    /* --version as Debian's fincore has it (guest pass 38, G230). */
    if (list && !list->next && (!strcmp (list->word->word, "--version") || !strcmp (list->word->word, "-V")))
      {
        puts ("fincore (bash-os) 0.1.5");
        return EXECUTION_SUCCESS;
      }
    int headings = 1, bytes = 0, raw = 0;

    static const char *const names[] = { "RES", "PAGES", "SIZE", "FILE" };
    struct bos_columns cols = { 4, { 0, 1, 2, 3 } };
    while (list && list->word->word[0] == '-' && list->word->word[1]) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (!strcmp (w, "--help")) { extern char *fincore_doc[]; for (char **lp = fincore_doc; *lp; lp++) puts (*lp); return EXECUTION_SUCCESS; }
        if (!strcmp (w, "--noheadings")) headings = 0;
        else if (!strcmp (w, "--bytes")) bytes = 1;
        else if (!strcmp (w, "--raw")) raw = 1;
        else if (!strcmp (w, "--output") || !strncmp (w, "--output=", 9)) {
            const char *arg = w + 8;
            if (*arg) arg++;
            else if ((list = list->next)) arg = list->word->word;
            else { bos_shim_missing_arg (w, 0, "fincore"); return EXECUTION_FAILURE; }
            if (bos_select_columns (&cols, arg, names, 4) < 0) return EXECUTION_FAILURE;
        }
        else if (w[1] != '-') {
            for (const char *c = w + 1; *c; c++) {
                if (*c == 'n') headings = 0;
                else if (*c == 'b') bytes = 1;
                else if (*c == 'r') raw = 1;
                else if (*c == 'o') {
                    const char *arg = c + 1;
                    if (!*arg) {
                        if (!(list = list->next)) { bos_shim_missing_arg ("-o", 'o', "fincore"); return EXECUTION_FAILURE; }
                        arg = list->word->word;
                    }
                    if (bos_select_columns (&cols, arg, names, 4) < 0) return EXECUTION_FAILURE;
                    break;
                }
                else { builtin_error ("unknown option: -%c", *c); return EXECUTION_FAILURE; }
            }
        } else { builtin_error ("unknown option: %s", w); return EXECUTION_FAILURE; }
        list = list->next;
    }
    if (!list) { builtin_error ("no file specified"); builtin_usage (); return EXECUTION_FAILURE; }

    long pagesize = sysconf (_SC_PAGESIZE);
    if (pagesize <= 0) { builtin_error ("cannot determine page size"); return EXECUTION_FAILURE; }
    size_t capacity = 0, count = 0;
    for (WORD_LIST *p = list; p; p = p->next) capacity++;
    struct fincore_row *rows = calloc (capacity, sizeof *rows);
    if (!rows) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
    int rc = EXECUTION_SUCCESS;
    size_t res_width = 0, pages_width = headings ? 5 : 0, size_width = 0;
    for (WORD_LIST *p = list; p; p = p->next) {
        if (fincore_one (p->word->word, pagesize, bytes, &rows[count]) < 0) {
            rc = EXECUTION_FAILURE;
            continue;
        }
        size_t n = strlen (rows[count].res);
        if (n > res_width) res_width = n;
        n = strlen (rows[count].pages);
        if (n > pages_width) pages_width = n;
        n = strlen (rows[count].size);
        if (n > size_width) size_width = n;
        count++;
    }
    /* Numeric size columns have a five-character width hint. A heading
       wider than every value takes precedence over that hint. */
    if (headings && res_width < 3) res_width = 3;
    else if (res_width < 5) res_width = 5;
    if (headings && size_width < 4) size_width = 4;
    else if (size_width < 5) size_width = 5;
    int widths[] = { (int)res_width, (int)pages_width, (int)size_width, headings ? 4 : 0 };
    for (size_t i = 0; i < count; i++)
        if (strlen (rows[i].path) > (size_t)widths[3]) widths[3] = (int)strlen (rows[i].path);
    for (size_t i = 0; count && i < count + headings; i++) {
        const char *const *values = names;
        const char *fields[4];
        if (i >= (size_t)headings) {
            struct fincore_row *row = &rows[i - headings];
            fields[0] = row->res; fields[1] = row->pages;
            fields[2] = row->size; fields[3] = row->path;
            values = fields;
        }
        for (int j = 0; j < cols.count; j++) {
            int c = cols.index[j], width = widths[c];
            if (raw) {
                /* -r: one space between values; a blank, a backslash or
                   an unprintable byte is written as \xNN. */
                for (const unsigned char *v = (const unsigned char *) values[c]; *v; v++)
                    if (*v == ' ' || *v == '\\' || !isprint (*v)) printf ("\\x%02x", *v);
                    else putchar (*v);
                putchar (j + 1 == cols.count ? '\n' : ' ');
                continue;
            }
            if (c == 3) width = j + 1 == cols.count ? 0 : -width;
            printf ("%*s%c", width, values[c], j + 1 == cols.count ? '\n' : ' ');
        }
    }
    free (rows);
    return ferror (stdout) ? EXECUTION_FAILURE : rc;
}

char *fincore_doc[] = {
    "Count pages of a file resident in core (the page cache).",
    "",
    "    fincore [-bnr] [-o LIST] FILE...",
    "",
    "Maps each FILE and uses mincore(2). Columns: RES PAGES SIZE FILE.",
    "Sizes use human-readable units by default; -b/--bytes prints bytes.",
    "Use -n/--noheadings to omit column headings, -r/--raw to separate",
    "values by one space without padding.",
    (char *) NULL
};

struct builtin fincore_struct = {
    "fincore",
    fincore_builtin,
    BUILTIN_ENABLED,
    fincore_doc,
    "fincore [-bnr] [-o LIST] FILE...",
    0
};
