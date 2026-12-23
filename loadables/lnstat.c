/* SPDX-License-Identifier: MIT */
/* lnstat: the counters in /proc/net/stat every few seconds, as the lnstat of
   iproute2 shows them. ctstat and rtstat are the same command with a file of
   their own. Written from the manual page and observed behaviour.

   Unlike Debian's: an interval of 0 is an error and not a crash, JSON has
   numbers above 32 bits in full, and an empty file does not hide the others.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "run-apart.h"

#define LN_FOLDER "/proc/net/stat"

struct ln_field {
    char *name;
    unsigned long long now, before;
};

struct ln_file {
    char *name;
    struct ln_field *fields;
    size_t n;
    struct ln_file *next;
};

struct ln_column {
    struct ln_file *file;
    size_t field;
    int width;
};

static const char *ln_called;           /* under which name */

static void ln_end (int) __attribute__ ((noreturn));
static void
ln_end (int status)
{
    if (fflush (stdout) && !status)
        status = 1;
    _exit (status);
}

static void ln_usage (int) __attribute__ ((noreturn));
static void
ln_usage (int status)
{
    fflush (stdout);
    if (dup2 (2, 1) < 0 || !bos_gnu_help (ln_called))
        fprintf (stderr, "Usage: %s [options]\n", ln_called);
    ln_end (status);
}

/* ---- the files ---- */

static FILE *
ln_open (const char *name)
{
    char *path = xmalloc (sizeof LN_FOLDER + strlen (name) + 1);
    sprintf (path, LN_FOLDER "/%s", name);
    FILE *f = fopen (path, "re");
    free (path);
    return f;
}

/* The file NAME with the names of its first line; NULL when it has none. */
static struct ln_file *
ln_heading (const char *name)
{
    FILE *f = ln_open (name);
    if (!f)
        return NULL;
    char *line = NULL, *rest = NULL;
    size_t room = 0;
    struct ln_file *file = NULL;
    if (getline (&line, &room, f) > 0)
        for (char *w = strtok_r (line, " \t\n", &rest); w; w = strtok_r (NULL, " \t\n", &rest)) {
            if (!file) {
                file = xmalloc (sizeof *file);
                *file = (struct ln_file) { .name = savestring (name) };
            }
            file->fields = xrealloc (file->fields, (file->n + 1) * sizeof *file->fields);
            file->fields[file->n++] = (struct ln_field) { .name = savestring (w) };
        }
    free (line);
    fclose (f);
    return file;
}

/* The files in the folder that are in WANTED, or all; the last one that the
   folder names comes first. */
static struct ln_file *
ln_files (char **wanted, size_t n)
{
    struct ln_file *all = NULL;
    DIR *d = opendir (LN_FOLDER);
    if (!d)
        return NULL;
    for (struct dirent *e; (e = readdir (d)); ) {
        struct stat st;
        if (e->d_type != DT_REG
            && (e->d_type != DT_UNKNOWN || fstatat (dirfd (d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0
                || !S_ISREG (st.st_mode)))
            continue;
        size_t i = 0;
        while (i < n && strcmp (wanted[i], e->d_name))
            i++;
        if (n && i == n)
            continue;
        struct ln_file *file = ln_heading (e->d_name);
        if (file) {
            file->next = all;
            all = file;
        }
    }
    closedir (d);
    return all;
}

/* One line for each processor, in hexadecimal numbers. The first column is
   the same in each line, the others are added up. */
static void
ln_read (struct ln_file *file)
{
    FILE *f = ln_open (file->name);
    if (!f)
        return;
    char *line = NULL;
    size_t room = 0;
    for (size_t i = 0; i < file->n; i++) {
        file->fields[i].before = file->fields[i].now;
        file->fields[i].now = 0;
    }
    for (int first = 1; getline (&line, &room, f) > 0; first = 0) {
        char *p = line;
        for (size_t i = 0; !first && i < file->n; i++) {
            unsigned long long v = strtoull (p, &p, 16);
            file->fields[i].now = i ? file->fields[i].now + v : v;
        }
    }
    free (line);
    fclose (f);
}

/* ---- the columns ---- */

/* KEY is "NAME" in the first file that has it, or "FILE:NAME". */
static struct ln_column
ln_find (struct ln_file *files, const char *key)
{
    const char *colon = strchr (key, ':'), *name = colon ? colon + 1 : key;
    for (struct ln_file *f = files; f; f = f->next) {
        if (colon && (strlen (f->name) != (size_t) (colon - key) || strncmp (f->name, key, (size_t) (colon - key))))
            continue;
        for (size_t i = 0; i < f->n; i++)
            if (!strcmp (f->fields[i].name, name))
                return (struct ln_column) { f, i, 0 };
    }
    fprintf (stderr, "Field `%s' unknown\n", key);
    ln_end (1);
}

/* "N,N,...": the widths of the first columns, or a single one for all. */
static void
ln_widths (struct ln_column *c, size_t n, const char *text)
{
    enum { USUAL = 8, MOST = 20 };
    int width = USUAL, only = 1;
    if (text) {
        text += strspn (text, ",");
        const char *more = text + strcspn (text, ",");
        only = !more[strspn (more, ",")];
    }
    for (size_t i = 0; i < n; i++) {
        if (text)
            text += strspn (text, ",");
        if (text && *text) {
            long v = strtol (text, NULL, 10);
            width = v <= 0 ? USUAL : v > MOST ? MOST : (int) v;
            text += strcspn (text, ",");
        } else if (!only)
            width = USUAL;
        c[i].width = width;
    }
}

/* The names of the files, and below them those of the columns in pieces. As
   in Debian's lnstat the last column says how many lines there are. */
static void
ln_header (const struct ln_column *c, size_t n)
{
    size_t lines = 0;
    if (n) {
        size_t last = strlen (c[n - 1].file->fields[c[n - 1].field].name), width = (size_t) c[n - 1].width;
        lines = 1 + (last + width - 1) / width;
    }
    for (size_t line = 0; line < lines; line++) {
        for (size_t i = 0; i < n; i++) {
            const char *text = c[i].file->name;
            if (line) {
                size_t skip = (line - 1) * (size_t) c[i].width;
                text = c[i].file->fields[c[i].field].name;
                text = skip < strlen (text) ? text + skip : "";
            }
            printf ("%*.*s|", c[i].width, c[i].width, text);
        }
        putchar ('\n');
    }
}

/* ---- the command ---- */

static void
ln_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "count", BOS_REQ_ARG, 'c' }, { "dump", BOS_NO_ARG, 'd' }, { "json", BOS_NO_ARG, 'j' },
        { "file", BOS_REQ_ARG, 'f' }, { "help", BOS_NO_ARG, 'h' }, { "interval", BOS_REQ_ARG, 'i' },
        { "keys", BOS_REQ_ARG, 'k' }, { "subject", BOS_REQ_ARG, 's' }, { "version", BOS_NO_ARG, 'V' },
        { "width", BOS_REQ_ARG, 'w' }, { NULL, 0, 0 }
    };
    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    char **wanted = xmalloc (((size_t) argc + 1) * sizeof *wanted), **keys = NULL, *end;
    size_t files = 0, nkeys = 0;
    if (!strcmp (ln_called, "rtstat"))
        wanted[files++] = "rt_cache";
    else if (!strcmp (ln_called, "ctstat"))
        wanted[files++] = "ip_conntrack";
    unsigned count = 0, interval = 2;
    int dump = 0, json = 0, c;
    long header = 2;
    const char *widths = NULL;

    signal (SIGPIPE, SIG_DFL);
    bos_getopt g;
    bos_getopt_init (&g, ln_called, "Vc:djf:h?i:k:s:w:", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'c': count = (unsigned) strtoul (g.optarg, NULL, 0); break;
        case 'd': dump = 1; break;
        case 'j': json = 1; dump = 0; break;   /* the last of the two counts */
        case 'f': wanted[files++] = (char *) g.optarg; break;
        case 'i': {
            unsigned v = (unsigned) strtoul (g.optarg, &end, 10);
            if (end != g.optarg)
                interval = v;
            break;
        }
        case 'k':
            for (char *rest = NULL, *w = strtok_r ((char *) g.optarg, ",", &rest); w; w = strtok_r (NULL, ",", &rest)) {
                keys = xrealloc (keys, (nkeys + 1) * sizeof *keys);
                keys[nkeys++] = w;
            }
            break;
        case 's': {
            long v = strtol (g.optarg, &end, 10);
            if (end != g.optarg)
                header = v;
            break;
        }
        case 'w': widths = g.optarg; break;
        case 'V':
            fprintf (stderr, "%s Version 6.15.0\n", ln_called);
            ln_end (1);
        default:
            ln_usage (0);
        }
    if (!interval) {
        fprintf (stderr, "%s: the interval must be at least one second\n", ln_called);
        ln_end (1);
    }

    struct ln_file *all = ln_files (wanted, files);
    if (dump) {
        for (struct ln_file *f = all; f; f = f->next) {
            printf (LN_FOLDER "/%s:\n", f->name);
            for (size_t i = 0; i < f->n; i++)
                printf ("\t%2zu: %s\n", i + 1, f->fields[i].name);
        }
        ln_end (1);
    }
    size_t n = 0;
    struct ln_column *columns = NULL;
    if (nkeys) {
        columns = xmalloc (nkeys * sizeof *columns);
        for (; n < nkeys; n++)
            columns[n] = ln_find (all, keys[n]);
    } else
        for (struct ln_file *f = all; f; f = f->next) {
            columns = xrealloc (columns, (n + f->n) * sizeof *columns);
            for (size_t i = 0; i < f->n; i++)
                columns[n++] = (struct ln_column) { f, i, 0 };
        }
    ln_widths (columns, n, widths);

    for (unsigned long line = 0;; line++) {
        for (struct ln_file *f = all; f; f = f->next)
            ln_read (f);
        if (!json && (header > 1 ? line % 20 == 0 : header == 1 && !line))
            ln_header (columns, n);
        if (json)
            putchar ('{');
        for (size_t i = 0; i < n; i++) {
            const struct ln_field *f = &columns[i].file->fields[columns[i].field];
            /* What was gained in a second, but the first column as it is. */
            unsigned long long v = columns[i].field ? (f->now - f->before) / interval : f->now;
            if (json)
                printf ("%s\"%s\":%llu", i ? "," : "", f->name, v);
            else
                printf ("%*llu|", columns[i].width, v);
        }
        puts (json ? "}" : "");
        if (fflush (stdout) || line + 1 == count)
            break;
        sleep (interval);
    }
    ln_end (1);                         /* as Debian's lnstat */
}

int
bos_lnstat (const char *called, WORD_LIST *list)
{
    ln_called = called;
    return bos_run_apart (list, ln_main);
}

int
lnstat_builtin (WORD_LIST *list)
{
    return bos_lnstat ("lnstat", list);
}

char *lnstat_doc[] = {
    "Show the counters of the network caches every few seconds.",
    "",
    "Reads the tables in /proc/net/stat, adds up what the processors counted",
    "and shows how much each number grew in a second. The first column of a",
    "table is shown as it is. rtstat is the same for the file rt_cache, ctstat",
    "for ip_conntrack.",
    "",
    "  -c, --count N          stop after N lines; without it there is no end",
    "  -d, --dump             list the files and their columns",
    "  -f, --file FILE        use this file only; may be given again",
    "  -i, --interval N       wait N seconds between two lines (2)",
    "  -j, --json             write JSON",
    "  -k, --keys KEY,...     these columns only: NAME or FILE:NAME",
    "  -s, --subject N        the heading: 0 never, 1 once, 2 every 20 lines (2)",
    "  -w, --width N,...      the width of the columns, up to 20; a single number",
    "                         is for all of them (8)",
    "  -h, --help             show this help",
    "  -V, --version          show the version",
    "",
    "Exit Status:",
    "1 after the last line, as that of iproute2; 0 after a wrong option.",
    (char *) NULL
};

struct builtin lnstat_struct = {
    "lnstat", lnstat_builtin, BUILTIN_ENABLED, lnstat_doc,
    "lnstat [-dj] [-c N] [-f FILE] [-i N] [-k KEY,...] [-s N] [-w N,...]", 0
};
