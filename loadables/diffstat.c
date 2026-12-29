/* SPDX-License-Identifier: MIT */
/* diffstat: how much the output of diff changes in each file. Written for
   bash-os from diffstat(1) and the observed behaviour of diffstat 1.67. How
   headers with a date, patches without a header, "Files A and B differ",
   Perforce and the rounding of -r1 are read and done is adapted from the source
   of diffstat 1.67 by Thomas E. Dickey, which has this notice:

   Copyright 1994-2023,2024 by Thomas E. Dickey

   Permission is hereby granted, free of charge, to any person obtaining a
   copy of this software and associated documentation files (the "Software"),
   to deal in the Software without restriction, including without limitation
   the rights to use, copy, modify, merge, publish, distribute, sublicense,
   and/or sell copies of the Software, and to permit persons to whom the
   Software is furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be included in
   all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL
   THE ABOVE COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
   FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
   DEALINGS IN THE SOFTWARE.

   Except as contained in this notice, the name(s) of the above copyright
   holders shall not be used in advertising or otherwise to promote the sale,
   use or other dealings in this Software without prior written
   authorization.
*/
#include <config.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <wchar.h>
#include "loadables.h"
#include "run-apart.h"

enum { DF_INSERTED, DF_DELETED, DF_MODIFIED, DF_EQUAL, DF_MARKS };
enum { DF_TEXT, DF_BINARY, DF_ONLY, DF_DIFFER };

struct df_file {
    char *name;                         /* as in the input */
    const char *shown;                  /* without the folders that are cut off */
    char *text;                         /* the same as it is printed */
    long marks[DF_MARKS];
    long inserted, deleted;             /* of this part, not yet merged by -m */
    int kind, added, gone;
    int same;                           /* in no diff, only in the folders of -S and -D */
};

static struct df_file **df_files;
static size_t df_count, df_room, df_slots;
static struct df_file **df_by_hash;     /* the same by their names */
static struct { char *old, *new; } *df_roots;       /* of the diff commands */
static size_t df_n_roots;
static long df_left_out;                /* binary files, by -b */

static int df_no_binary, df_comment, df_colour, df_plain, df_no_merge, df_resolve, df_list, df_modified, df_quiet, df_swap, df_summary, df_table,
    df_amounts, df_unsorted;
static int df_digits = 3;                /* of the numbers that -T shows */
static int df_format = 1, df_min = 0, df_max = 0, df_strip = -1, df_rounding = 0, df_width = 80;
static const char *df_original, *df_patched;

static void __attribute__ ((noreturn))
df_exit (int status)
{
    fflush (stdout);
    fflush (stderr);
    _exit (status);
}

static void __attribute__ ((noreturn))
df_usage (FILE *to, int status)
{
    fputs ("Usage: diffstat [options] [files]\n"
           "Count the lines that the output of diff inserts, deletes and changes in each\n"
           "file, and draw them. Without files, it comes from stdin.\n"
           "Options:\n"
           "  -b      leave out binary files\n"
           "  -c      start each line with a #\n"
           "  -C      draw in colours\n"
           "  -D DIR  the folder of the new files, to count the lines that stay the same\n"
           "  -e FILE write errors to FILE\n"
           "  -E      ignore the colours of the input\n"
           "  -f NUM  0: numbers, 1: marks, 2: marks and dots, 4: numbers and marks\n"
           "  -h      show this help\n"
           "  -k      do not join the parts about one file\n"
           "  -K      tell added from deleted files, and count binary files\n"
           "  -l      only list the names\n"
           "  -m      count pairs of inserted and deleted lines as modified\n"
           "  -n NUM  the least width of the names\n"
           "  -N NUM  the greatest width of the names\n"
           "  -o FILE write to FILE\n"
           "  -p NUM  cut so many folders off the names (default: those all have)\n"
           "  -q      write nothing if no file has changed\n"
           "  -r NUM  the rounding: 0 down, 1 to the nearest, 2 to the nearest sum\n"
           "  -R      the old and the new files are the other way round\n"
           "  -s      only show the last line\n"
           "  -S DIR  the folder of the old files, to count the lines that stay the same\n"
           "  -t      write a table with commas\n"
           "  -T      show the numbers before the marks\n"
           "  -u      keep the order of the input\n"
           "  -v      accepted\n"
           "  -V      show the version\n"
           "  -w NUM  the width of the output (default: 80)\n", to);
    df_exit (status);
}

/* ---- the files ---- */

/* Where the file with NAME is in TABLE, or the free place for it. SHOWN: the
   names without the folders that were cut off count. */
static struct df_file **
df_slot (struct df_file **table, size_t slots, const char *name, int shown)
{
    size_t sum = 5381;

    for (const char *p = name; *p; p++)
        sum = sum * 33 + (unsigned char) *p;
    for (sum &= slots - 1; table[sum] && strcmp (shown ? table[sum]->shown : table[sum]->name, name); sum = (sum + 1) & (slots - 1))
        ;
    return &table[sum];
}

static struct df_file *
df_new_file (const char *name)
{
    struct df_file *f = xmalloc (sizeof *f);

    memset (f, 0, sizeof *f);
    f->name = savestring (name);
    if (df_count == df_room) {
        df_files = xrealloc (df_files, (df_room = df_room * 2 + 64) * sizeof *df_files);
        for (df_slots = 256; df_slots < 2 * df_room; df_slots *= 2)
            ;
        df_by_hash = xrealloc (df_by_hash, df_slots * sizeof *df_by_hash);
        memset (df_by_hash, 0, df_slots * sizeof *df_by_hash);
        for (size_t i = 0; i < df_count; i++)
            *df_slot (df_by_hash, df_slots, df_files[i]->name, 0) = df_files[i];
    }
    *df_slot (df_by_hash, df_slots, name, 0) = f;                /* with -K the last one of a name counts */
    return df_files[df_count++] = f;
}

static struct df_file *
df_find (const char *name)
{
    return df_count ? *df_slot (df_by_hash, df_slots, name, 0) : NULL;
}

static void
df_flush (struct df_file *f)
{
    if (!f)
        return;
    long both = !df_modified ? 0 : f->inserted < f->deleted ? f->inserted : f->deleted;
    f->marks[DF_MODIFIED] += both;
    f->marks[df_swap ? DF_DELETED : DF_INSERTED] += f->inserted - both;
    f->marks[df_swap ? DF_INSERTED : DF_DELETED] += f->deleted - both;
    f->inserted = f->deleted = 0;
}

/* ---- names ---- */

static char *df_name;                   /* of the part that is being read */
static char *df_oldest;                 /* the first one, if it says "---" */
static char *df_newest;                 /* the last name in a header, as it was */
static struct df_file *df_file;         /* its file, once a change was seen */
static int df_git;                      /* the names are from git */

/* The name at P, up to a tab, without quotes. */
static char *
df_read_name (const char *p, const char **end)
{
    char *name = xmalloc (strlen (p) + 1), *q = name;

    if (*p == '"' || *p == '\'') {
        char quote = *p++;
        while (*p && *p != quote) {
            if (*p != '\\' || quote == '\'' || !p[1]) {
                *q++ = *p++;
                continue;
            }
            p++;
            if (*p >= '0' && *p <= '7') {
                int c = 0;
                for (int i = 0; i < 3 && *p >= '0' && *p <= '7'; i++)
                    c = c * 8 + *p++ - '0';
                *q++ = (char) c;
            } else {
                const char *from = "abtnvfr", *at = strchr (from, *p);
                *q++ = at ? "\a\b\t\n\v\f\r"[at - from] : *p;
                p++;
            }
        }
        p += *p == quote;
    } else
        while (*p && *p != '\t' && !(end && *p == ' '))
            *q++ = *p++;
    *q = '\0';
    if (end)
        *end = p;
    return name;
}

/* Does P begin with the time of a file, as the versions of diff and cvs write it? */
static int
df_is_date (const char *p)
{
    char month[4], a, b;
    int n[6];

    if (sscanf (p, "%d%c%d%c%d %d:%d:%d", &n[0], &a, &n[1], &b, &n[2], &n[3], &n[4], &n[5]) == 8)
        return a == b && (a == '-' || a == '/');
    if (isdigit ((unsigned char) *p))               /* 8 Jan 1998 16:53:06 */
        p += strspn (p, "0123456789");
    else if (isalpha ((unsigned char) *p) && strcspn (p, " ") == 3 && isalpha ((unsigned char) p[3 + strspn (p + 3, " ")]))
        p += 3;                                     /* Thu Jan  8 16:53:06 1998 */
    if (sscanf (p, " %3[A-Za-z] %d %d:%d:%d", month, &n[0], &n[1], &n[2], &n[3]) != 5 || strlen (month) != 3)
        return 0;
    const char *months = "JanFebMarAprMayJunJulAugSepOctNovDec", *at = strstr (months, month);
    return at && (at - months) % 3 == 0;
}

/* The name in a header line: up to a tab, or to blanks and a date. */
static char *
df_read_header (const char *p)
{
    char *name = df_read_name (p, NULL);

    if (*p != '"' && *p != '\'')
        for (char *q = name; (q = strchr (q, ' ')); q += strspn (q, " "))
            if (q > name && df_is_date (q + strspn (q, " "))) {
                *q = '\0';
                break;
            }
    return name;
}

/* Is SHORT the end of LONGER, from a slash on? */
static int
df_is_end (const char *shorter, const char *longer)
{
    size_t s = strlen (shorter), l = strlen (longer);

    return s == l ? !strcmp (shorter, longer) : s < l && longer[l - s - 1] == '/' && !strcmp (longer + l - s, shorter);
}

/* A header has NAME. The name of the file comes from all its headers. */
static void
df_header (const char *name)
{
    if (df_git && df_patched && df_strip <= 0 && !strncmp (name, "b/", 2))
        name += 2;                      /* no folder of that name is there; -p1 cuts it itself */
    if (!*name || !strcmp (name, "/dev/null"))
        return;
    char *old = df_name;
    size_t size = old ? strlen (old) : 0;
    free (df_newest);
    df_newest = savestring (name);
    if (old && df_swap)
        return;                         /* the first one counts */
    if (!old || df_is_end (old, name) || df_is_end (name, old))
        df_name = savestring (name);
    else if (!strncmp (name, old, size) && (name[size] == '.' || name[size] == '~'))
        return;                         /* f and f.new */
    else if (df_strip >= 0)
        df_name = savestring (name);
    else {                              /* what both end with */
        const char *a = old + size, *b = name + strlen (name), *common = NULL;
        while (a > old && b > name && a[-1] == b[-1]) {
            a--;
            b--;
            if (*b == '/')
                common = b + 1;
        }
        /* a//f and b//f have /f */
        while (common && common > name + 1 && common[-2] == '/')
            common--;
        df_name = savestring (common ? common : name);
    }
    free (old);
}

static void
df_next_part (void)
{
    df_flush (df_file);
    df_file = NULL;
    free (df_name);
    free (df_newest);
    free (df_oldest);
    df_name = df_newest = df_oldest = NULL;
}

static void df_root (const char *old, const char *new);

/* The file whose changes follow; NAME if no header had one. */
static struct df_file *
df_this (const char *name)
{
    if (df_file)
        return df_file;
    if (!df_name)
        df_name = savestring (name);
    if (!df_no_merge) {
        df_file = !df_swap && df_newest ? df_find (df_newest) : NULL;
        if (!df_file || df_file->kind != DF_ONLY)
            df_file = df_find (df_name);
    }
    if (!df_file)
        df_file = df_new_file (df_name);
    if (df_file->kind != DF_ONLY && df_oldest && df_newest)
        df_root (df_oldest, df_newest);
    return df_file;
}

static void
df_special (const char *name, int kind)
{
    struct df_file *f = df_no_merge ? NULL : df_find (name);

    if (!f)
        f = df_new_file (name);
    f->kind = kind;
}

/* The folders in which the diff command has found OLD and NEW. */
static void
df_root (const char *old, const char *new)
{
    const char *a = old + strlen (old), *b = new + strlen (new);
    const char *a_end = a, *b_end = b;

    while (a > old && b > new && a[-1] == b[-1]) {
        a--;
        b--;
        if (*b == '/') {
            a_end = a;
            b_end = b;
        }
    }
    if (b == new && a > old && a[-1] == '/') {          /* a/f and f */
        a_end = a - 1;
        b_end = b;
    } else if (a == old && b > new && b[-1] == '/') {
        a_end = a;
        b_end = b - 1;
    }
    if (a_end == old + strlen (old))
        return;
    for (size_t i = 0; i < df_n_roots; i++)
        if (strlen (df_roots[i].new) == (size_t) (b_end - new) && !strncmp (df_roots[i].new, new, (size_t) (b_end - new)))
            return;
    df_roots = xrealloc (df_roots, (df_n_roots + 1) * sizeof *df_roots);
    df_roots[df_n_roots].old = savestring (old);
    df_roots[df_n_roots].old[a_end - old] = '\0';
    df_roots[df_n_roots].new = savestring (new);
    df_roots[df_n_roots++].new[b_end - new] = '\0';
}

/* The names in a line "diff ...". */
static void
df_command (const char *p)
{
    char *old = NULL, *new = NULL;
    size_t size = strlen (p);

    df_git = !strncmp (p, "--git ", 6);
    if (df_git && p[6] != '"') {
        /* both names are the same after a/ and b/, so blanks do no harm */
        const char *a = p + 6;
        size_t half = (size - 6) / 2;
        if ((size - 6) % 2 && a[half] == ' ' && half > 2 && !strncmp (a + 1, a + half + 2, half - 1)) {
            old = savestring (a);
            old[half] = '\0';
            new = savestring (a + half + 1);
        }
    }
    while (!new || (*p && !old)) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        if (*p == '-') {
            while (*p && *p != ' ')
                p++;
            continue;
        }
        char *name = df_read_name (p, &p);
        if (new) {
            old = new;
            new = name;
            while (*p) {                /* the last two of them */
                while (*p == ' ' || *p == '\t')
                    p++;
                if (!*p)
                    break;
                name = df_read_name (p, &p);
                free (old);
                old = new;
                new = name;
            }
            break;
        }
        new = name;
    }
    if (!new)
        return;
    if (old) {
        df_root (old, new);
        /* Mercurial has a revision there */
        if (df_swap && !(strlen (old) >= 12 && strspn (old, "0123456789abcdef") == strlen (old)))
            df_header (old);
    }
    if (old || !df_name)                /* "diff -r1.1 FILE" says less than Index: */
        df_header (new);
    free (old);
    free (new);
}

/* ---- reading ---- */

/* "N" or "N,M" at *P: how many lines that is. */
static int
df_range (const char **p, long *lines, int first_last)
{
    char *end;

    if (!isdigit ((unsigned char) **p))
        return 0;
    long a = strtol (*p, &end, 10), b = first_last ? a : 1;
    if (*end == ',' && isdigit ((unsigned char) end[1]))
        b = strtol (end + 1, &end, 10);
    *lines = first_last ? b - a + 1 : b;
    *p = end;
    return 1;
}

/* A command of diff without options, such as 3,4c5. */
static int
df_is_command (const char *p)
{
    long lines;

    return df_range (&p, &lines, 1) && *p && strchr ("acd", *p++) && df_range (&p, &lines, 1) && !*p;
}

static void
df_uncolour (char *line)
{
    char *q = line;

    for (char *p = line; *p;) {
        if (*p == 27 && p[1] == '[') {
            for (p += 2; *p && !isalpha ((unsigned char) *p); p++)
                ;
            p += *p != 0;
        } else
            *q++ = *p++;
    }
    *q = '\0';
}

static void
df_read (FILE *in, const char *file)
{
    enum { NOTHING, UNIFIED, LOOSE, NORMAL, STARS, OLD_LINES, NEW_LINES } state = NOTHING;
    enum { NO_NAME, INDEX, COMMAND, OLD_NAME, NEW_NAME } seen = NO_NAME;
    char *line = NULL;
    size_t room = 0;
    long old = 0, new = 0, left = 0;    /* lines of this change to come */
    int context = 0;

    for (ssize_t size; (size = getline (&line, &room, in)) >= 0;) {
        while (size && (line[size - 1] == '\n' || line[size - 1] == '\r'))
            line[--size] = '\0';
        if (df_plain)
            df_uncolour (line);

        /* lines of a change */
        if (state == UNIFIED || state == LOOSE) {
            if (*line == '\\')
                continue;
            if (*line == '+' && (new > 0 || state == LOOSE)) {
                df_file->inserted++;
                new--;
            } else if (*line == '-' && (old > 0 || state == LOOSE)) {
                df_file->deleted++;
                old--;
            } else if (!*line || *line == ' ' || *line == '\t') {
                old--;
                new--;
            } else {
                state = NOTHING;
                if (*line == '@')
                    continue;
            }
            if (state != NOTHING) {
                if (state == UNIFIED && old <= 0 && new <= 0) {
                    state = NOTHING;
                    df_flush (df_file);
                }
                continue;
            }
            df_flush (df_file);
        }
        if (state == NORMAL) {
            if ((*line == '<' || *line == '>') && (line[1] == ' ' || line[1] == '\t' || !line[1])) {
                ++*(*line == '<' ? &df_file->deleted : &df_file->inserted);
                continue;
            }
            if (!strcmp (line, "---") || *line == '\\')
                continue;
        }
        if (state == OLD_LINES || state == NEW_LINES) {
            if (!*line && left > 0) {   /* blanks were cut off */
                left--;
                continue;
            }
            if (*line && strchr ("+-! ", *line) && (line[1] == ' ' || line[1] == '\t' || !line[1])) {
                left--;
                if (*line == '!')
                    df_this (file)->marks[DF_MODIFIED]++;
                else if (*line == '+')
                    df_this (file)->inserted++;
                else if (*line == '-')
                    df_this (file)->deleted++;
                continue;
            }
            if (*line == '\\')
                continue;
        }

        /* headers */
        const char *p;
        if (!strncmp (line, "***************", 15)) {      /* also without a name, as in the .rej of patch */
            df_flush (df_file);
            state = STARS;
            continue;
        }
        if (!strncmp (line, "*** ", 4) && (p = line + 4, df_range (&p, &left, 1)) && !strcmp (p, " ****")) {
            state = state == STARS ? OLD_LINES : NOTHING;
            continue;
        }
        if (state == OLD_LINES && !strncmp (line, "--- ", 4) && (p = line + 4, df_range (&p, &left, 1)) && !strcmp (p, " ----")) {
            state = NEW_LINES;
            continue;
        }
        if (!strncmp (line, "@@ -", 4)) {
            p = line + 4;
            if (df_range (&p, &old, 0) && !strncmp (p, " +", 2) && (p += 2, df_range (&p, &new, 0)) && !strncmp (p, " @@", 3)) {
                df_this (file);
                state = old || new ? UNIFIED : NOTHING;
                seen = NEW_NAME;
                continue;
            }
        } else if (!strncmp (line, "@@@", 3) && df_name) {
            df_this (file);
            state = LOOSE;
            continue;
        }
        if (df_is_command (line)) {
            df_this ("unknown");
            state = NORMAL;
            continue;
        }
        state = NOTHING;
        if (!strncmp (line, "Index: ", 7)) {
            df_next_part ();
            df_git = 0;
            char *name = df_read_name (line + 7, NULL);
            df_header (name);
            free (name);
            seen = INDEX;
        } else if (!strncmp (line, "diff ", 5)) {
            if (seen != INDEX)
                df_next_part ();
            df_command (line + 5);
            seen = COMMAND;
            context = 0;
        } else if (!strncmp (line, "==== ", 5) && size > 5) {      /* Perforce */
            char *hash = strchr (line, '#');
            if (!hash)
                continue;
            df_next_part ();
            *hash = '\0';
            df_header (line + 5);
            seen = COMMAND;
        } else if (!strncmp (line, "*** ", 4) || !strncmp (line, "--- ", 4) || !strncmp (line, "+++ ", 4)) {
            int second = *line == '+' || (*line == '-' && context == 1);
            if (second ? seen == NEW_NAME : seen >= OLD_NAME)
                df_next_part ();
            context = *line == '*' ? 1 : *line == '-' && second ? 2 : 0;
            char *name = df_read_header (line + 4);
            df_header (name);
            if (!second && !df_oldest && strcmp (name, "/dev/null"))
                df_oldest = name;
            else
                free (name);
            seen = second ? NEW_NAME : OLD_NAME;
        } else if (!strncmp (line, "Only in ", 8)) {
            char *colon = strstr (line, ": ");
            if (!colon)
                continue;
            size_t folder = (size_t) (colon - line) - 8;
            char *name = xmalloc (strlen (line));
            memcpy (name, line + 8, folder);
            folder -= folder && name[folder - 1] == '/';
            name[folder] = '/';
            strcpy (name + folder + 1, colon + 2);
            df_special (name, DF_ONLY);
            free (name);
        } else if ((!strncmp (line, "Binary files ", 13) || !strncmp (line, "Files ", 6)) && size > 13 && !strcmp (line + size - 7, " differ")) {
            char *a = line + (*line == 'B' ? 13 : 6), *b = strstr (a, " and ");
            if (!b)
                continue;
            if (df_no_binary && *line == 'B') {
                df_left_out++;
                continue;
            }
            line[size - 7] = '\0';
            *b = '\0';
            b += 5;
            df_special (!strcmp (df_swap ? a : b, "/dev/null") ? (df_swap ? b : a) : df_swap ? a : b,
                        *line == 'B' ? DF_BINARY : DF_DIFFER);
            df_next_part ();
            seen = NO_NAME;
        } else if (!strcmp (line, "GIT binary patch") && df_name && !df_no_binary)
            df_special (df_name, DF_BINARY);
    }
    df_next_part ();
    free (line);
}

/* Read the output of the program that expands NAME. */
static void
df_expand (const char *program, const char *name)
{
    char *argv[] = { (char *) program, "-dc", (char *) name, NULL };
    int fd[2];

    if (pipe (fd)) {
        perror ("diffstat");
        df_exit (1);
    }
    pid_t pid = fork ();
    if (!pid) {
        extern char **environ;
        dup2 (fd[1], 1);
        close (fd[0]);
        close (fd[1]);
        bos_run_program (program, argv, NULL);
        bos_exec_program (program, argv, environ, 1);
        fprintf (stderr, "%s: %s\n", program, strerror (errno));
        fflush (stderr);
        _exit (127);
    }
    close (fd[1]);
    FILE *in = fdopen (fd[0], "r");
    df_read (in, name);
    fclose (in);
    if (pid > 0)
        waitpid (pid, NULL, 0);
}

static void
df_open (const char *name)
{
    static const struct { const char *end, *program; } packed[] = {
        { ".gz", "gzip" }, { ".z", "gzip" }, { ".Z", "gzip" }, { ".bz2", "bzip2" }, { ".xz", "xz" }, { ".lzma", "xz" }, { ".zst", "zstd" }
    };
    size_t size = strlen (name);

    for (size_t i = 0; i < sizeof packed / sizeof *packed; i++) {
        size_t n = strlen (packed[i].end);
        if (size > n && !strcmp (name + size - n, packed[i].end)) {
            df_expand (packed[i].program, name);
            return;
        }
    }
    FILE *in = fopen (name, "r");
    if (!in) {
        fprintf (stderr, "%s: %s\n", name, strerror (errno));
        df_exit (1);
    }
    df_read (in, name);
    fclose (in);
}

/* ---- the lines that stay the same ---- */

/* How much of NAME is one of the two folders that were compared, with its slash. */
static size_t
df_below (const char *name)
{
    for (size_t k = 0; k < df_n_roots + 2; k++) {
        const char *root = !k ? df_patched : k == 1 ? df_original : df_roots[k - 2].new;
        size_t n = root ? strlen (root) : 0;
        while (n && root[n - 1] == '/')
            n--;
        if (n && !strncmp (name, root, n) && name[n] == '/')
            return n + 1;
    }
    return 0;
}

/* The part of NAME that is a file below the folder of -D, else of -S; or NULL. */
static const char *
df_in_folder (const char *name)
{
    const char *folder = df_patched ? df_patched : df_original;
    char *path = xmalloc (strlen (folder) + strlen (name) + 2);

    name += df_below (name);
    sprintf (path, "%s/%s", folder, name);
    int there = !access (path, R_OK);
    free (path);
    return there ? name : NULL;
}

static long
df_lines (const char *folder, const char *name, int try_name)
{
    char *path = xmalloc (strlen (folder) + strlen (name) + 2), block[65536];
    long lines = 0;

    sprintf (path, "%s/%s", folder, name);
    FILE *in = fopen (path, "r");
    if (!in && try_name)
        in = fopen (name, "r");
    if (!in) {
        fprintf (stderr, "Cannot open \"%s\"\n", path);
        free (path);
        return -1;
    }
    char last = '\n';
    for (size_t n; (n = fread (block, 1, sizeof block, in)); last = block[n - 1])
        for (size_t i = 0; i < n; i++)
            lines += block[i] == '\n';
    lines += last != '\n';
    fclose (in);
    free (path);
    return lines;
}

/* Do the files A and B have the same content? */
static int
df_equal (const char *a, const char *b)
{
    FILE *x = fopen (a, "r"), *y = fopen (b, "r");
    char p[65536], q[65536];
    int same = x && y;

    while (same) {
        size_t n = fread (p, 1, sizeof p, x), m = fread (q, 1, sizeof q, y);
        same = n == m && !memcmp (p, q, n);
        if (!n)
            break;
    }
    if (x)
        fclose (x);
    if (y)
        fclose (y);
    return same;
}

static const char **df_known;           /* names of the files in the input, sorted */
static size_t df_n_known, df_known_room;

static int
df_by_text (const void *a, const void *b)
{
    return strcmp (*(const char *const *) a, *(const char *const *) b);
}

static void
df_know (const char *name)
{
    if (df_n_known == df_known_room)
        df_known = xrealloc (df_known, (df_known_room = df_known_room * 2 + 64) * sizeof *df_known);
    df_known[df_n_known++] = name;
}

/* The names that a file of the input can have below the folder of -D. */
static void
df_know_all (void)
{
    for (size_t i = 0; i < df_count; i++) {
        const char *name = df_files[i]->name;
        df_know (name + df_below (name));
        df_know (df_files[i]->shown);
    }
    if (df_n_known)
        qsort (df_known, df_n_known, sizeof *df_known, df_by_text);
}

static char *df_before;                 /* what -p leaves of the folders in the names of the input */
static int df_drop;                     /* or how many more it cuts off */

static void
df_learn_shown (void)
{
    for (size_t i = 0; i < df_count; i++) {
        const char *shown = df_files[i]->shown, *below = df_in_folder (df_files[i]->name);
        if (!below)
            continue;
        if (strlen (shown) > strlen (below)) {
            df_before = savestring (shown);
            df_before[strlen (shown) - strlen (below)] = '\0';
        } else
            for (const char *p = below; strlen (p) > strlen (shown); p++)
                df_drop += *p == '/';
        return;
    }
}

/* NAME, a file below the folders, as the names of the input are shown. */
static const char *
df_like_others (const char *name)
{
    if (df_before) {
        char *whole = xmalloc (strlen (df_before) + strlen (name) + 1);
        return strcat (strcpy (whole, df_before), name);
    }
    for (int n = 0; n < df_drop && strchr (name, '/'); n++)
        name = strchr (name, '/') + 1;
    return name;
}

/* Add the files that are the same in both folders and that no diff has named. */
static void
df_same (const char *below)
{
    char *path = xmalloc (strlen (df_patched) + strlen (below) + 2);
    struct dirent **all;

    sprintf (path, "%s/%s", df_patched, below);
    int n = scandir (path, &all, NULL, alphasort);
    free (path);
    for (int i = 0; i < n; i++) {
        const char *name = all[i]->d_name;
        if (!strcmp (name, ".") || !strcmp (name, ".."))
            continue;
        struct stat old, new;
        char *part = xmalloc (strlen (below) + strlen (name) + 2), *a, *b;
        sprintf (part, "%s%s%s", below, *below ? "/" : "", name);
        a = xmalloc (strlen (df_original) + strlen (part) + 2);
        b = xmalloc (strlen (df_patched) + strlen (part) + 2);
        sprintf (a, "%s/%s", df_original, part);
        sprintf (b, "%s/%s", df_patched, part);
        if (!lstat (b, &new) && !stat (a, &old)) {
            const char *key = part;
            if (S_ISDIR (new.st_mode)) {
                if (strcmp (name, ".git") && strcmp (name, ".svn") && strcmp (name, "CVS") && strcmp (name, "RCS"))
                    df_same (part);
            } else if (S_ISREG (new.st_mode) && S_ISREG (old.st_mode) && !(df_n_known && bsearch (&key, df_known, df_n_known, sizeof key, df_by_text)) && df_equal (a, b)) {
                struct df_file *f = df_new_file (part);
                f->shown = df_like_others (f->name);
                f->same = 1;
                f->marks[DF_EQUAL] = df_lines (df_patched, part, 0);
            }
        }
        free (a);
        free (b);
        free (part);
        free (all[i]);
    }
    if (n >= 0)
        free (all);
}

static void
df_count_equal (void)
{
    for (size_t i = df_count; i--;) {
        struct df_file *f = df_files[i];
        const char *name = df_in_folder (f->name);
        long lines = df_lines (df_patched ? df_patched : df_original, name ? name : f->shown, df_patched != NULL);
        lines -= f->marks[DF_MODIFIED] + f->marks[df_patched ? DF_INSERTED : DF_DELETED];
        if (lines > 0)
            f->marks[DF_EQUAL] = lines;
    }
    if (df_original && df_patched) {
        df_know_all ();
        df_learn_shown ();
        df_same ("");
    }
}

/* ---- writing ---- */

static int
df_columns (const char *s)
{
    int columns = 0;
    mbstate_t state = { 0 };

    while (*s) {
        wchar_t c;
        size_t n = mbrtowc (&c, s, strlen (s), &state);
        if (n == (size_t) -1 || n == (size_t) -2) {
            memset (&state, 0, sizeof state);
            n = 1;
            c = '?';
        }
        int width = wcwidth (c);
        columns += width > 0 ? width : 0;
        s += n;
    }
    return columns;
}

/* NAME with \t, ^[ or \237 for what would not show or would steer the terminal. */
static char *
df_visible (const char *name)
{
    char *text = xmalloc (4 * strlen (name) + 1), *q = text;
    mbstate_t state = { 0 };

    for (size_t n; *name; name += n) {
        const char *at;
        wchar_t c;
        n = mbrtowc (&c, name, strlen (name), &state);
        int good = n != (size_t) -1 && n != (size_t) -2;
        if (!good) {
            memset (&state, 0, sizeof state);
            n = 1;
        }
        if (*name > 0 && *name < ' ' && (at = strchr ("\bb\nn\rr\tt", *name))) {
            *q++ = '\\';
            *q++ = at[1];
        } else if ((*name > 0 && *name < ' ') || *name == 127) {
            *q++ = '^';
            *q++ = (char) (*name ^ 64);
        } else if (good && wcwidth (c) >= 0) {
            memcpy (q, name, n);
            q += n;
        } else
            for (size_t i = 0; i < n; i++)
                q += sprintf (q, "\\%03o", (unsigned char) name[i]);
    }
    *q = '\0';
    return text;
}

static int
df_by_name (const void *a, const void *b)
{
    const struct df_file *x = *(struct df_file *const *) a, *y = *(struct df_file *const *) b;
    int c = strcmp (x->shown, y->shown);

    return c ? c : (x->marks[0] > y->marks[0]) - (x->marks[0] < y->marks[0]);
}

/* Cut the folders off that -p says, or that all names start with. */
static void
df_cut (void)
{
    size_t common = 0;

    if (df_strip < 0 && df_count) {
        common = strlen (df_files[0]->name);
        for (size_t i = 0; i < df_count; i++) {
            size_t n = 0;
            while (n < common && df_files[i]->name[n] == df_files[0]->name[n])
                n++;
            common = n;
        }
        while (common && df_files[0]->name[common - 1] != '/')
            common--;
        /* files that stay the same will be listed as well, from the folders on */
        const char *name = df_original && df_patched ? df_in_folder (df_files[0]->name) : NULL;
        if (name && common > (size_t) (name - df_files[0]->name))
            common = (size_t) (name - df_files[0]->name);
    }
    for (size_t i = 0; i < df_count; i++) {
        const char *name = df_files[i]->name + common;
        for (int n = 0; n < df_strip; n++) {
            const char *slash = strchr (name, '/');
            if (!slash)
                break;
            name = slash + 1;
        }
        df_files[i]->shown = name;
    }
    if (df_strip <= 0 || df_no_merge)
        return;
    size_t n = 0, slots = 64;           /* files that now have the same name are one */
    while (slots < 2 * df_count)
        slots *= 2;
    struct df_file **table = xmalloc (slots * sizeof *table);
    memset (table, 0, slots * sizeof *table);
    for (size_t i = 0; i < df_count; i++) {
        struct df_file *f = df_files[i], **slot = df_slot (table, slots, f->shown, 1), *same = *slot;
        if (!same) {
            df_files[n++] = *slot = f;
            continue;
        }
        for (int k = 0; k < DF_MARKS; k++)
            same->marks[k] += f->marks[k];
        if (same->kind == DF_ONLY)
            same->kind = f->kind;
    }
    free (table);
    df_count = n;
}

/* How long the marks of F are drawn, if the most lines, MOST, get WIDTH. */
static void
df_scale (const struct df_file *f, long most, int width, long *drawn)
{
    if (most <= width) {
        memcpy (drawn, f->marks, sizeof f->marks);
        return;
    }
    /* in units of 1/most, so that nothing is lost */
    long long sum = 0, over[DF_MARKS], left, carry = 0;
    for (int i = 0; i < DF_MARKS; i++) {
        long long product = (long long) f->marks[i] * width;
        sum += product;
        drawn[i] = (long) (product / most);
        over[i] = product % most;
        if (!product)
            continue;
        if (df_rounding == 1)
            drawn[i] += over[i] > most / 2;
        else if (df_rounding != 2) {
            long long with = product + carry;
            drawn[i] = with > 0 ? (long) (with / most) : 0;
            carry = product - (long long) drawn[i] * most - carry;
        }
    }
    if (df_rounding != 2)
        return;
    left = (2 * sum + most) / (2LL * most);
    left = left ? left : sum > 0;
    for (int i = 0; i < DF_MARKS; i++)
        left -= drawn[i];
    while (left > 0) {                  /* to those with the largest rest */
        long long largest = -1;
        int equal = 0;
        for (int i = 0; i < DF_MARKS; i++) {
            if (!i || over[i] > largest) {
                largest = over[i];
                equal = 0;
            }
            equal += over[i] == largest;
        }
        if (equal > left)
            break;
        for (int i = 0; i < DF_MARKS; i++)
            if (over[i] == largest) {
                drawn[i]++;
                over[i] -= width;
                left--;
            }
    }
}

static void
df_draw (int mark, long n, const char *colour)
{
    if (n <= 0)
        return;
    if (df_colour)
        printf ("\033[%sm", colour);
    while (n--)
        putchar (mark);
    if (df_colour)
        fputs ("\033[0;39m", stdout);
}

static void
df_show (const struct df_file *f, int longest, long most, int equal)
{
    static const char marks[] = "+-!=", *const colours[] = { "32", "31", "36", "34" };
    int field = longest + 1, bars;
    const char *name = f->text;

    bars = df_width - field - 8;
    if (bars < 10)
        bars = 10;
    if (df_max > 0 && field > df_max) {
        field = df_max;
        while (df_columns (name) > field)
            for (name++; (*name & 0xc0) == 0x80; name++)
                ;
    }
    printf ("%s %s%*s|", df_comment ? "#" : "", name, field - df_columns (name), "");
    if (df_amounts) {
        if (equal)
            printf ("%*ld ", df_digits, f->marks[DF_EQUAL]);
        printf ("%*ld %*ld %*ld|", df_digits, f->marks[0], df_digits, f->marks[1], df_digits, f->marks[2]);
    }
    if (f->kind != DF_TEXT) {
        puts (f->kind == DF_BINARY ? "binary" : f->kind == DF_DIFFER ? "differ" : f->added ? "added" : f->gone ? "deleted" : "only");
        return;
    }
    long total = 0, drawn[DF_MARKS];
    for (int i = 0; i < DF_MARKS; i++)
        total += f->marks[i];
    printf ("%5ld", total);
    if (!df_format) {
        putchar (' ');
        for (int i = 0; i < 3 + equal; i++)
            printf ("\t%ld %c", f->marks[i], marks[i]);
        putchar ('\n');
        return;
    }
    if (df_format & 4)
        for (int i = 0; i < 3 + equal; i++)
            printf (" %5ld", f->marks[i]);
    putchar (' ');
    df_scale (f, most, bars, drawn);
    long used = 0;
    for (int i = 0; i < DF_MARKS; i++) {
        df_draw (marks[i], drawn[i], colours[i]);
        used += drawn[i];
    }
    if (df_format & 2)
        df_draw ('.', bars - used, "30");
    putchar ('\n');
}

static void
df_sum (long n, const char *one, const char *more)
{
    if (n)
        printf (", %ld %s", n, n == 1 ? one : more);
}

static void
df_write (void)
{
    long sums[DF_MARKS] = { 0 }, most = 0, added = 0, gone = 0, binary = 0, files = 0;
    int longest = df_min, equal = df_original || df_patched;

    /* "Files A and B differ" is what diff -q says of all, and else of binary files */
    int text = 0;
    for (size_t i = 0; i < df_count; i++)
        text |= df_files[i]->kind == DF_TEXT;
    if (text) {
        size_t n = 0;
        for (size_t i = 0; i < df_count; i++) {
            struct df_file *f = df_files[i];
            if (f->kind == DF_DIFFER) {
                f->kind = DF_BINARY;
                if (df_no_binary) {
                    df_left_out++;
                    continue;
                }
            }
            df_files[n++] = f;
        }
        df_count = n;
    }
    df_cut ();
    if (df_resolve && !df_swap)
        for (size_t i = 0; i < df_count; i++) {
            struct df_file *f = df_files[i];
            if (f->kind != DF_ONLY)
                continue;
            for (size_t k = 0; k < df_n_roots; k++) {
                size_t n = strlen (df_roots[k].new);
                f->added |= !strncmp (f->name, df_roots[k].new, n) && f->name[n] == '/';
            }
            f->gone = !f->added;
        }
    if (equal)
        df_count_equal ();
    if (!df_unsorted && df_count)
        qsort (df_files, df_count, sizeof *df_files, df_by_name);
    for (size_t i = 0; i < df_count; i++) {
        long total = 0;
        for (int k = 0; k < DF_MARKS; k++) {
            sums[k] += df_files[i]->marks[k];
            total += df_files[i]->marks[k];
            if (snprintf (NULL, 0, "%ld", df_files[i]->marks[k]) > df_digits)
                df_digits = snprintf (NULL, 0, "%ld", df_files[i]->marks[k]);
        }
        if (total > most)
            most = total;
        if (!df_table && !df_list) {
            df_files[i]->text = df_visible (df_files[i]->shown);
            int columns = df_columns (df_files[i]->text);
            if (columns > longest)
                longest = columns;
        }
        added += df_files[i]->added;
        gone += df_files[i]->gone;
        binary += df_files[i]->kind == DF_BINARY;
        files += !df_files[i]->same;
    }
    if (df_table) {
        if (!df_list)
            printf ("INSERTED,DELETED,MODIFIED,%s%s", equal ? "UNCHANGED," : "", df_resolve ? "FILE-ADDED,FILE-DELETED,FILE-BINARY," : "");
        puts ("FILENAME");
    }
    for (size_t i = 0; i < df_count && !df_summary; i++) {
        const struct df_file *f = df_files[i];
        if (df_table) {
            if (!df_list) {
                printf ("%ld,%ld,%ld,", f->marks[0], f->marks[1], f->marks[2]);
                if (equal)
                    printf ("%ld,", f->marks[DF_EQUAL]);
                if (df_resolve)
                    printf ("%d,%d,%d,", f->added, f->gone, f->kind == DF_BINARY);
            }
            putchar ('"');
            for (const char *p = f->shown; *p; p++) {
                if (*p == '"')
                    putchar ('"');
                putchar (*p);
            }
            puts ("\"");
        } else if (df_list)
            puts (f->shown);
        else
            df_show (f, longest, most, equal);
    }
    if (df_table || df_list || (df_quiet && !files))
        return;
    printf ("%s %ld file%s changed", df_comment ? "#" : "", files, files == 1 ? "" : "s");
    df_sum (sums[DF_INSERTED], "insertion(+)", "insertions(+)");
    df_sum (sums[DF_DELETED], "deletion(-)", "deletions(-)");
    df_sum (sums[DF_MODIFIED], "modification(!)", "modifications(!)");
    df_sum (sums[DF_EQUAL], "unchanged line(=)", "unchanged lines(=)");
    df_sum (added, "file added", "files added");
    df_sum (gone, "file removed", "files removed");
    if (df_resolve)
        df_sum (binary + df_left_out, "binary file", "binary files");
    putchar ('\n');
}

static int
df_number (const char *text)
{
    char *end;
    long n = strtol (text, &end, 0);

    if (end == text || *end) {
        fprintf (stderr, "expected a number, have '%s'\n", text);
        df_exit (1);
    }
    return n > 100000 ? 100000 : n < -1 ? -1 : (int) n;
}

static const char *
df_folder (const char *name)
{
    struct stat st;

    if (stat (name, &st) || !S_ISDIR (st.st_mode)) {
        fprintf (stderr, "Not a directory:%s\n", name);
        df_exit (1);
    }
    df_modified = 1;
    return name;
}

static void
df_to_file (const char *name, FILE *what)
{
    fflush (what);
    if (!freopen (name, "w", what)) {
        fprintf (stderr, "%s: %s\n", name, strerror (errno));
        df_exit (1);
    }
}

static void
df_main (int argc, char **argv)
{
    int n = 0, only_names = 0;

    bos_pipe_as_given ();
    for (int i = 1; i < argc; i++) {
        char *w = argv[i];
        if (only_names || *w != '-' || !w[1]) {
            argv[n++] = w;
            continue;
        }
        if (!strcmp (w, "--")) {
            only_names = 1;
            continue;
        }
        if (!strcmp (w, "--help"))
            df_usage (stdout, 0);
        if (!strcmp (w, "--version"))
            w = "-V";
        for (w++; *w; w++) {
            char c = *w, *value = NULL;
            if (strchr ("DefnNoprSw", c)) {
                value = w[1] ? w + 1 : i + 1 < argc ? argv[++i] : NULL;
                if (!value) {
                    fprintf (stderr, "diffstat: option requires an argument -- '%c'\n", c);
                    df_usage (stderr, 1);
                }
            }
            switch (c) {
            case 'b': df_no_binary = 1; break;
            case 'c': df_comment = 1; break;
            case 'C': df_colour = 1; break;
            case 'd': case 'v': break;
            case 'D': df_patched = df_folder (value); break;
            case 'e': df_to_file (value, stderr); break;
            case 'E': df_plain = 1; break;
            case 'f': df_format = df_number (value); break;
            case 'h': df_usage (stdout, 0);
            case 'k': df_no_merge = 1; break;
            case 'K': df_resolve = 1; break;
            case 'l': df_list = 1; break;
            case 'm': df_modified = 1; break;
            case 'n': df_min = df_number (value); break;
            case 'N': df_max = df_number (value); break;
            case 'o': df_to_file (value, stdout); break;
            case 'p': df_strip = df_number (value); break;
            case 'q': df_quiet = 1; break;
            case 'r': df_rounding = df_number (value); break;
            case 'R': df_swap = 1; break;
            case 's': df_summary = 1; break;
            case 'S': df_original = df_folder (value); break;
            case 't': df_table = 1; df_amounts = 0; break;
            case 'T': df_amounts = 1; df_table = 0; break;
            case 'u': df_unsorted = 1; break;
            case 'V':
                puts ("diffstat version 1.67");
                df_exit (0);
            case 'w': df_width = df_number (value); break;
            default:
                fprintf (stderr, "diffstat: invalid option -- '%c'\n", c);
                df_usage (stderr, 1);
            }
            if (value)
                break;
        }
    }
    for (int i = 0; i < n; i++)
        df_open (argv[i]);
    if (!n)
        df_read (stdin, "unknown");
    df_write ();
    df_exit (0);
}

int
diffstat_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, df_main);
}

char *diffstat_doc[] = {
    "Read the output of diff from each FILE or stdin, and show how many lines it",
    "inserts, deletes and changes in each file.",
    "",
    "Options:",
    "  -p NUM  cut NUM folders off the names (default: those all have)",
    "  -m      count pairs of inserted and deleted lines as modified",
    "  -s      only show the last line",
    "  -l      only list the names",
    "  -t      write a table with commas",
    "  -w NUM  the width of the output (default: 80)",
    "  -C      draw in colours",
    "  -h      show all options",
    "",
    "Files that gzip, bzip2, xz or zstd has made are expanded.",
    "",
    "Exit Status:",
    "0; 1 for a wrong option or a file that cannot be read.",
    (char *) NULL
};

struct builtin diffstat_struct = {
    "diffstat", diffstat_builtin, BUILTIN_ENABLED, diffstat_doc, "diffstat [-bcCEhkKlmqRstTuvV] [-DefnNoprSw VALUE] [FILE]...", 0
};
