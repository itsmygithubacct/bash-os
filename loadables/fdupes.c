/* SPDX-License-Identifier: MIT */
/* fdupes: find files with the same contents, and delete the copies on request.
   Written for bash-os from fdupes(1) and the observed behaviour of version
   2.3.2. */
#include <config.h>
#include "loadables.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include "run-apart.h"

extern char *this_command_name;

enum fd_order { FD_MTIME, FD_CTIME, FD_NAME };

struct fd_file {
    char *path;
    const char *name;                   /* within path */
    dev_t dev, folder_dev;
    ino_t ino, folder_ino;
    off_t size;
    uid_t uid;
    gid_t gid;
    mode_t mode;
    struct timespec mtime, ctime;
    struct fd_set_of *copies;           /* the set that it is the first of */
    struct fd_file *next_ino;
};

/* Files with the same contents. The first one that was seen speaks for them. */
struct fd_set_of {
    struct fd_file *known, **files;
    size_t count, space;
    uint64_t start_sum, sum;
    int has_start, has_sum;
    struct fd_set_of *next;             /* another one in the hash table */
};

static struct {
    int recurse, links, hardlinks, no_empty, no_hidden, omit_first, one_line, size, time;
    int summary, quiet, delete, plain, no_prompt, immediate, permissions, reverse, defer;
    int cache, cache_option, cache_action;
    enum fd_order order;
    unsigned long long least, most;
    int has_most;
    FILE *log;
} fd_opt;

static struct fd_file **fd_files;
static size_t fd_count, fd_space;

enum { FD_START = 4096 };               /* how much is compared at first */

/* ---- messages ---- */

static void
fd_clear_line (void)
{
    fprintf (stderr, "\r%40s\r", "");
    fflush (stderr);
}

static void __attribute__ ((format (printf, 1, 2)))
fd_error (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    fd_clear_line ();
    fprintf (stderr, "%s: ", this_command_name);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
}

static void
fd_hint (void)
{
    fprintf (stderr, "Try `%s --help' for more information.\n", this_command_name);
    exit (EXECUTION_FAILURE);
}

/* ---- the files ---- */

static void
fd_add (char *path, const struct stat *st, const struct stat *folder)
{
    if (fd_count == fd_space) {
        fd_space = fd_space ? 2 * fd_space : 256;
        fd_files = xrealloc (fd_files, fd_space * sizeof *fd_files);
    }
    struct fd_file *f = xmalloc (sizeof *f);
    memset (f, 0, sizeof *f);
    f->path = path;
    f->name = strrchr (path, '/') + 1;
    f->dev = st->st_dev;
    f->ino = st->st_ino;
    f->folder_dev = folder->st_dev;
    f->folder_ino = folder->st_ino;
    f->size = st->st_size;
    f->uid = st->st_uid;
    f->gid = st->st_gid;
    f->mode = st->st_mode;
    f->mtime = st->st_mtim;
    f->ctime = st->st_ctim;
    fd_files[fd_count++] = f;
}

static int
fd_wanted (const struct stat *st)
{
    unsigned long long size = st->st_size;
    return S_ISREG (st->st_mode) && !(fd_opt.no_empty && !size) && size >= fd_opt.least
        && !(fd_opt.has_most && size > fd_opt.most);
}

/* Collect the files of the folder PATH, and with DEEP those below it. */
static void
fd_read_folder (const char *path, int deep)
{
    static unsigned turn;
    struct stat folder;
    struct dirent *entry;
    DIR *dir = opendir (path);
    if (!dir || fstat (dirfd (dir), &folder) < 0) {
        fd_error ("could not chdir to %s", path);
        if (dir)
            closedir (dir);
        return;
    }
    size_t size = strlen (path);
    while ((entry = readdir (dir))) {
        const char *name = entry->d_name;
        struct stat st;
        if (!strcmp (name, ".") || !strcmp (name, ".."))
            continue;
        if (!fd_opt.quiet) {
            fprintf (stderr, "\rBuilding file list %c ", "-\\|/"[turn++ % 4]);
            fflush (stderr);
        }
        if (fd_opt.no_hidden && *name == '.')
            continue;
        char *whole = xmalloc (size + strlen (name) + 2);
        sprintf (whole, "%s%s%s", path, size && path[size - 1] == '/' ? "" : "/", name);
        if ((fd_opt.links ? stat (whole, &st) : lstat (whole, &st)) < 0)
            free (whole);
        else if (S_ISDIR (st.st_mode)) {
            if (deep)
                fd_read_folder (whole, deep);
            free (whole);
        } else if (fd_wanted (&st))
            fd_add (whole, &st, &folder);
        else
            free (whole);
    }
    closedir (dir);
}

/* ---- the contents ---- */

/* Read as much of FD into BUFFER as fits; -1 for an error. */
static ssize_t
fd_fill (int fd, char *buffer, size_t size)
{
    size_t have = 0;
    while (have < size) {
        ssize_t n = read (fd, buffer + have, size - have);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return -1;
        if (!n)
            break;
        have += n;
    }
    return have;
}

static char fd_one[1 << 16], fd_two[1 << 16];

/* A sum over the contents of F, or over its start; 0 when it cannot be read.
   It only says which files are worth comparing. */
static int
fd_sum (const struct fd_file *f, int start, uint64_t *sum)
{
    uint64_t h = 0x9e3779b97f4a7c15u;
    ssize_t n;
    int fd = open (f->path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        fd_error ("error opening file %s", f->path);
        fd_error ("cannot read file %s", f->path);
        return 0;
    }
    while ((n = fd_fill (fd, fd_one, start ? FD_START : sizeof fd_one)) > 0) {
        for (ssize_t i = 0; i < n; i += 8) {
            uint64_t word = 0;
            memcpy (&word, fd_one + i, n - i < 8 ? n - i : 8);
            h = (h ^ word) * 0xff51afd7ed558ccdu;
            h ^= h >> 32;
        }
        if (start)
            break;
    }
    close (fd);
    if (n < 0) {
        fd_error ("error reading from file %s", f->path);
        fd_error ("cannot read file %s", f->path);
        return 0;
    }
    *sum = h;
    return 1;
}

static int
fd_same_bytes (const struct fd_file *a, const struct fd_file *b)
{
    int one = open (a->path, O_RDONLY | O_CLOEXEC | O_NONBLOCK), same = 0;
    int two = open (b->path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (one >= 0 && two >= 0)
        for (;;) {
            ssize_t n = fd_fill (one, fd_one, sizeof fd_one), m = fd_fill (two, fd_two, sizeof fd_two);
            if (n < 0 || n != m || memcmp (fd_one, fd_two, n))
                break;
            if (!n) {
                same = 1;
                break;
            }
        }
    if (one >= 0)
        close (one);
    if (two >= 0)
        close (two);
    return same;
}

/* ---- the order in a set ---- */

static int
fd_time_order (const struct timespec *a, const struct timespec *b)
{
    if (a->tv_sec != b->tv_sec)
        return a->tv_sec < b->tv_sec ? -1 : 1;
    return (a->tv_nsec > b->tv_nsec) - (a->tv_nsec < b->tv_nsec);
}

static int
fd_compare (const struct fd_file *a, const struct fd_file *b)
{
    int order = fd_opt.order == FD_NAME ? strcmp (a->path, b->path)
        : fd_opt.order == FD_CTIME ? fd_time_order (&a->ctime, &b->ctime)
        : fd_time_order (&a->mtime, &b->mtime);
    return fd_opt.reverse ? -order : order;
}

/* Put F into S, before the files that are not less. */
static void
fd_join (struct fd_set_of *s, struct fd_file *f)
{
    size_t low = 0, high = s->count;
    while (low < high) {
        size_t middle = (low + high) / 2;
        if (fd_compare (f, s->files[middle]) <= 0)
            high = middle;
        else
            low = middle + 1;
    }
    if (s->count == s->space) {
        s->space = s->space ? 2 * s->space : 4;
        s->files = xrealloc (s->files, s->space * sizeof *s->files);
    }
    memmove (s->files + low + 1, s->files + low, (s->count - low) * sizeof *s->files);
    if (s->count)
        s->files[low ? 0 : 1]->copies = NULL;
    s->files[low] = f;
    s->count++;
    s->files[0]->copies = s;
}

/* ---- deleting ---- */

/* Write to the log what became of FILES, those with a 1 in KEPT being left. */
static void
fd_write_log (struct fd_file **files, const char *kept, size_t count)
{
    static int begun;
    size_t gone = 0;
    for (size_t i = 0; i < count; i++)
        gone += !kept[i];
    if (!fd_opt.log || !gone)
        return;
    if (!begun) {
        char when[64], *folder = getcwd (NULL, 0);
        time_t now = time (NULL);
        struct tm *tm = localtime (&now);
        if (!tm || !strftime (when, sizeof when, "%Y-%m-%d %H:%M:%S", tm))
            strcpy (when, "?");
        fseek (fd_opt.log, 0, SEEK_END);
        fprintf (fd_opt.log, "%s\n\nLog entry for %s\n\nworking directory:\n  %s\n\n",
                 ftell (fd_opt.log) > 0 ? "---" : "[fdupes log]", when, folder ? folder : "?");
        free (folder);
        begun = 1;
    }
    for (size_t i = count; i--;)
        if (!kept[i])
            fprintf (fd_opt.log, "deleted %s\n", files[i]->path);
    for (size_t i = count; i--;)
        if (kept[i])
            fprintf (fd_opt.log, "   left %s\n", files[i]->path);
    putc ('\n', fd_opt.log);
    fflush (fd_opt.log);
}

/* Delete those of FILES that have a 0 in KEPT. */
static void
fd_delete (struct fd_file **files, char *kept, size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (kept[i])
            printf ("   [+] %s\n", files[i]->path);
        else if (!unlink (files[i]->path))
            printf ("   [-] %s\n", files[i]->path);
        else {
            printf ("   [!] %s -- unable to delete file: %s!\n", files[i]->path, strerror (errno));
            kept[i] = 1;
        }
    putchar ('\n');
    if (isatty (STDOUT_FILENO))
        fflush (stdout);
    fd_write_log (files, kept, count);
}

/* With -dI: of two equal files only the one that comes first is kept. */
static void
fd_delete_now (struct fd_set_of *s, struct fd_file *f)
{
    struct fd_file *pair[2] = { s->known, f };
    char kept[2] = { 1, 0 };
    if (fd_compare (f, s->known) < 0) {
        pair[0] = f;
        pair[1] = s->known;
        s->known = f;
    }
    fd_delete (pair, kept, 2);
}

/* ---- the search ---- */

static struct fd_set_of **fd_table;
static struct fd_file **fd_inodes;
static size_t fd_slots;

static size_t
fd_slot (uint64_t a, uint64_t b)
{
    uint64_t h = (a ^ b * 0xc2b2ae3d27d4eb4fu) * 0x9e3779b97f4a7c15u;
    return (h ^ h >> 29) & (fd_slots - 1);
}

/* Is F another name of a file that was seen? With -H only the same name counts. */
static int
fd_seen (struct fd_file *f)
{
    struct fd_file **slot = &fd_inodes[fd_slot (f->ino, f->dev)];
    for (struct fd_file *g = *slot; g; g = g->next_ino)
        if (g->ino == f->ino && g->dev == f->dev
            && (!fd_opt.hardlinks || (g->folder_ino == f->folder_ino && g->folder_dev == f->folder_dev
                                      && !strcmp (g->name, f->name))))
            return 1;
    f->next_ino = *slot;
    *slot = f;
    return 0;
}

/* Find the set of F, or begin one. */
static void
fd_place (struct fd_file *f)
{
    struct fd_set_of **slot = &fd_table[fd_slot (f->size, 0)], *s;
    uint64_t start = 0, sum = 0;
    int has_start = 0, has_sum = 0;
    if (fd_seen (f))
        return;
    for (s = *slot; s; s = s->next) {
        const struct fd_file *known = s->known;
        if (known->size != f->size
            || (fd_opt.permissions && (known->uid != f->uid || known->gid != f->gid || known->mode != f->mode)))
            continue;
        if (!s->has_start && !(s->has_start = fd_sum (known, 1, &s->start_sum)))
            return;
        if (!has_start && !(has_start = fd_sum (f, 1, &start)))
            return;
        if (s->start_sum != start)
            continue;
        if (f->size > FD_START) {
            if (!s->has_sum && !(s->has_sum = fd_sum (known, 0, &s->sum)))
                return;
            if (!has_sum && !(has_sum = fd_sum (f, 0, &sum)))
                return;
            if (s->sum != sum)
                continue;
        }
        if (!fd_same_bytes (known, f))
            continue;
        if (fd_opt.delete && fd_opt.immediate)
            fd_delete_now (s, f);
        else
            fd_join (s, f);
        return;
    }
    s = xmalloc (sizeof *s);
    memset (s, 0, sizeof *s);
    s->known = f;
    s->has_start = has_start;
    s->start_sum = start;
    s->has_sum = has_sum;
    s->sum = sum;
    fd_join (s, f);
    s->next = *slot;
    *slot = s;
}

static void
fd_search (void)
{
    for (fd_slots = 64; fd_slots < fd_count; fd_slots *= 2)
        ;
    fd_table = xmalloc (fd_slots * sizeof *fd_table);
    memset (fd_table, 0, fd_slots * sizeof *fd_table);
    fd_inodes = xmalloc (fd_slots * sizeof *fd_inodes);
    memset (fd_inodes, 0, fd_slots * sizeof *fd_inodes);
    for (size_t i = 0; i < fd_count; i++) {
        if (!fd_opt.quiet) {
            fprintf (stderr, "\rProgress [%zu/%zu] %d%% ", i, fd_count, (int) (i * 100.0 / fd_count));
            fflush (stderr);
        }
        fd_place (fd_files[fd_count - 1 - i]);  /* the last one is the first */
    }
}

/* ---- the answer ---- */

/* The next set with more than one file, from the file *AT on. */
static struct fd_set_of *
fd_next_set (size_t *at)
{
    while (*at) {
        struct fd_set_of *s = fd_files[--*at]->copies;
        if (s && s->count > 1)
            return s;
    }
    return NULL;
}

static void
fd_show_time (const struct fd_file *f, const char *before, const char *after)
{
    char text[64];
    struct tm *tm = localtime (&f->mtime.tv_sec);
    if (!tm || !strftime (text, sizeof text, "%Y-%m-%d %H:%M", tm))
        strcpy (text, "(time unknown)");
    printf ("%s%s%s ", before, text, after);
}

static void
fd_list (void)
{
    struct fd_set_of *s;
    for (size_t at = fd_count; (s = fd_next_set (&at));) {
        if (fd_opt.size && !fd_opt.omit_first)
            printf ("%lld byte%s each:\n", (long long) s->known->size, s->known->size == 1 ? "" : "s");
        for (size_t i = fd_opt.omit_first; i < s->count; i++) {
            if (fd_opt.time)
                fd_show_time (s->files[i], "", "");
            if (!fd_opt.one_line) {
                puts (s->files[i]->path);
                continue;
            }
            for (const char *p = s->files[i]->path; *p; p++) {
                if (*p == ' ' || *p == '\\')
                    putchar ('\\');
                putchar (*p);
            }
            putchar (' ');
        }
        putchar ('\n');
    }
}

static void
fd_summarize (void)
{
    struct fd_set_of *s;
    size_t sets = 0, copies = 0;
    double bytes = 0;
    for (size_t at = fd_count; (s = fd_next_set (&at));) {
        sets++;
        copies += s->count - 1;
        bytes += (double) s->known->size * (s->count - 1);
    }
    if (!sets) {
        puts ("No duplicates found.\n");
        return;
    }
    printf ("%zu duplicate files (in %zu sets), occupying ", copies, sets);
    if (bytes < 1024)
        printf ("%.0f bytes.\n\n", bytes);
    else if (bytes <= 1000000)
        printf ("%.1f kilobytes\n\n", bytes / 1000);
    else
        printf ("%.1f megabytes\n\n", bytes / 1000000);
}

/* Mark in KEPT the files that the answer LINE names; how many there are. */
static size_t
fd_choose (char *line, char *kept, size_t count)
{
    size_t chosen = 0;
    char *rest;
    memset (kept, 0, count);
    for (char *word = strtok_r (line, " ,\n", &rest); word; word = strtok_r (NULL, " ,\n", &rest)) {
        char *end;
        errno = 0;
        unsigned long n = strtoul (word, &end, 10);
        if (!strcasecmp (word, "all") || !strcasecmp (word, "a"))
            memset (kept, 1, count);
        else if (end != word && *word != '-' && !errno && n >= 1 && n <= count)
            kept[n - 1] = 1;
    }
    for (size_t i = 0; i < count; i++)
        chosen += kept[i];
    return chosen;
}

static void
fd_delete_copies (void)
{
    FILE *terminal = NULL;
    struct fd_set_of *s;
    size_t sets = 0, now = 0, at;
    char *line = NULL;
    size_t space = 0;
    for (at = fd_count; fd_next_set (&at);)
        sets++;
    if (!fd_opt.no_prompt) {
        if (!fd_opt.plain)
            fd_error ("could not enter screen mode; falling back to plain mode\n");
        if (!(terminal = fopen ("/dev/tty", "re"))) {
            fd_error ("could not open terminal for input");
            exit (EXECUTION_FAILURE);
        }
    }
    for (at = fd_count; (s = fd_next_set (&at));) {
        char *kept = xmalloc (s->count);
        now++;
        memset (kept, 0, s->count);
        kept[0] = 1;
        if (terminal) {
            for (size_t i = 0; i < s->count; i++) {
                printf ("[%zu] ", i + 1);
                if (fd_opt.time)
                    fd_show_time (s->files[i], "[", "]");
                puts (s->files[i]->path);
            }
            putchar ('\n');
            do {
                printf ("Set %zu of %zu, preserve files [1 - %zu, all, quit]", now, sets, s->count);
                if (fd_opt.size)
                    printf (" (%lld byte%s each)", (long long) s->known->size, s->known->size == 1 ? "" : "s");
                printf (": ");
                fflush (stdout);
                if (getline (&line, &space, terminal) < 0 || !strcmp (line, "quit\n")
                    || !strcmp (line, "q\n")) {
                    putchar ('\n');
                    exit (EXECUTION_SUCCESS);
                }
            } while (!fd_choose (line, kept, s->count));
        }
        putchar ('\n');
        fd_delete (s->files, kept, s->count);
        free (kept);
    }
}

/* ---- the options ---- */

static unsigned long long
fd_size_option (const char *option, const char *text)
{
    char *end;
    unsigned long long n = strtoull (text, &end, 10);
    if (end == text || *end || strchr (text, '-')) {
        fd_error ("invalid value for --%s: '%s'", option, text);
        exit (EXECUTION_FAILURE);
    }
    return n;
}

static int
fd_main (WORD_LIST *list)
{
    static const struct bos_longopt names[] = {
        { "omitfirst", BOS_NO_ARG, 'f' }, { "recurse", BOS_NO_ARG, 'r' }, { "recurse:", BOS_NO_ARG, 'R' },
        { "quiet", BOS_NO_ARG, 'q' }, { "sameline", BOS_NO_ARG, '1' }, { "size", BOS_NO_ARG, 'S' },
        { "symlinks", BOS_NO_ARG, 's' }, { "hardlinks", BOS_NO_ARG, 'H' }, { "minsize", BOS_REQ_ARG, 'G' },
        { "maxsize", BOS_REQ_ARG, 'L' }, { "cache", BOS_NO_ARG, 'c' }, { "noempty", BOS_NO_ARG, 'n' },
        { "nohidden", BOS_NO_ARG, 'A' }, { "delete", BOS_NO_ARG, 'd' }, { "deferconfirmation", BOS_NO_ARG, 'D' },
        { "plain", BOS_NO_ARG, 'P' }, { "version", BOS_NO_ARG, 'v' }, { "help", BOS_NO_ARG, 'h' },
        { "noprompt", BOS_NO_ARG, 'N' }, { "immediate", BOS_NO_ARG, 'I' }, { "time", BOS_NO_ARG, 't' },
        { "summarize", BOS_NO_ARG, 'm' }, { "summary", BOS_NO_ARG, 'm' }, { "permissions", BOS_NO_ARG, 'p' },
        { "order", BOS_REQ_ARG, 'o' }, { "reverse", BOS_NO_ARG, 'i' }, { "log", BOS_REQ_ARG, 'l' },
        { NULL, 0, 0 }
    };
    const char *log = NULL;
    int deep_from = -1;                 /* the first operand after -R */
    bos_getopt g;
    bos_getopt_init (&g, this_command_name, "frRq1SsHG:L:cx:nAdDPvhNItmpo:il:", names, list);
    g.no_hint = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;)
        switch (c) {
        case 'f': fd_opt.omit_first = 1; break;
        case 'r': fd_opt.recurse = 1; break;
        case 'q': fd_opt.quiet = 1; break;
        case '1': fd_opt.one_line = 1; break;
        case 'S': fd_opt.size = 1; break;
        case 's': fd_opt.links = 1; break;
        case 'H': fd_opt.hardlinks = 1; break;
        case 'c': fd_opt.cache = 1; break;
        case 'n': fd_opt.no_empty = 1; break;
        case 'A': fd_opt.no_hidden = 1; break;
        case 'd': fd_opt.delete = 1; break;
        case 'D': fd_opt.defer = 1; break;
        case 'P': fd_opt.plain = 1; break;
        case 'N': fd_opt.no_prompt = 1; break;
        case 'I': fd_opt.immediate = 1; break;
        case 't': fd_opt.time = 1; break;
        case 'm': fd_opt.summary = 1; break;
        case 'p': fd_opt.permissions = 1; break;
        case 'i': fd_opt.reverse = 1; break;
        case 'l': log = g.optarg; break;
        case 'G': fd_opt.least = fd_size_option ("minsize", g.optarg); break;
        case 'L': fd_opt.most = fd_size_option ("maxsize", g.optarg); fd_opt.has_most = 1; break;
        case 'R':
            if (g.word[0] == '-' && g.word[1] != '-' && g.word[2] && !fd_opt.recurse) {
                fd_error ("-R option must be isolated from other options");
                return EXECUTION_FAILURE;
            }
            if (deep_from < 0)
                deep_from = g.noperands;
            break;
        case 'x':
            if (!strcmp (g.optarg, "cache.clear") || !strcmp (g.optarg, "cache.prune")
                || !strcmp (g.optarg, "cache.vacuum"))
                fd_opt.cache_action = 1;
            else if (strcmp (g.optarg, "cache.readonly")) {
                fd_error ("unrecognized option '-x %s'", g.optarg);
                fd_hint ();
            }
            fd_opt.cache_option = 1;
            break;
        case 'o':
            if (!strcasecmp (g.optarg, "name"))
                fd_opt.order = FD_NAME;
            else if (!strcasecmp (g.optarg, "time"))
                fd_opt.order = FD_MTIME;
            else if (!strcasecmp (g.optarg, "ctime"))
                fd_opt.order = FD_CTIME;
            else {
                fd_error ("invalid value for --order: '%s'", g.optarg);
                return EXECUTION_FAILURE;
            }
            break;
        case 'v':
            puts ("fdupes (bash-os)");
            return EXECUTION_SUCCESS;
        case 'h':
            if (!bos_gnu_help ("fdupes"))
                builtin_help ();
            return EXECUTION_SUCCESS;
        default: fd_hint ();
        }
    const char *wrong = NULL;
    if (fd_opt.recurse && deep_from >= 0)
        wrong = "options --recurse and --recurse: are not compatible";
    else if (!g.noperands && !fd_opt.cache_action)
        wrong = "no directories specified";
    else if (deep_from >= 0 && deep_from == g.noperands)
        wrong = "-R option must be followed by at least one directory";
    else if (fd_opt.cache_option && !fd_opt.cache)
        wrong = "-xcache parameters must be accompanied by --cache option";
    else if (fd_opt.summary && fd_opt.delete)
        wrong = "options --summarize and --delete are not compatible";
    else if (fd_opt.defer && (!fd_opt.delete || fd_opt.no_prompt))
        wrong = "--deferconfirmation only works with interactive deletion modes";
    if (wrong) {
        fd_error ("%s", wrong);
        return EXECUTION_FAILURE;
    }
    for (int i = 0; i < g.noperands; i++)
        fd_read_folder (g.operands[i], fd_opt.recurse || (deep_from >= 0 && i >= deep_from));
    if (!fd_count) {
        if (!fd_opt.quiet)
            fd_clear_line ();
        return EXECUTION_SUCCESS;
    }
    if (log && fd_opt.delete && !(fd_opt.log = fopen (log, "ae"))) {
        fd_error ("%s: could not open log file", log);
        return EXECUTION_FAILURE;
    }
    fd_search ();
    if (!fd_opt.quiet)
        fd_clear_line ();
    if (fd_opt.delete && fd_opt.immediate)
        ;                               /* all is done */
    else if (fd_opt.delete)
        fd_delete_copies ();
    else if (fd_opt.summary)
        fd_summarize ();
    else
        fd_list ();
    return EXECUTION_SUCCESS;
}

static WORD_LIST *fd_words;

static void
fd_program (int argc, char **argv)
{
    (void) argc;
    (void) argv;
    bos_pipe_as_given ();
    exit (fd_main (fd_words));
}

int
fdupes_builtin (WORD_LIST *list)
{
    fd_words = list;
    return bos_run_apart (list, fd_program);
}

char *fdupes_doc[] = {
    "Find files with the same contents in the FOLDERs. Each set of copies is",
    "written with a blank line after it.",
    "",
    "Where to look:",
    "  -r, --recurse          also in the folders below",
    "  -R, --recurse:         the same, for the FOLDERs after this option only",
    "  -s, --symlinks         follow symbolic links",
    "  -H, --hardlinks        count names of one and the same file as copies, too",
    "  -n, --noempty          leave out empty files",
    "  -A, --nohidden         leave out names that begin with a dot",
    "  -G, --minsize=SIZE     leave out files with less than SIZE bytes",
    "  -L, --maxsize=SIZE     leave out files with more than SIZE bytes",
    "  -p, --permissions      copies must have the same owner, group and mode",
    "  -c, --cache            accepted; no cache is kept",
    "  -x cache.OPTION        accepted with -c",
    "",
    "What to write:",
    "  -f, --omitfirst        leave out the first file of each set",
    "  -1, --sameline         each set on one line",
    "  -S, --size             the size of the files",
    "  -t, --time             the time when each was changed",
    "  -m, --summarize        only how many copies there are, and their size",
    "  -o, --order=BY         sort a set by `time' (the default), `ctime' or `name'",
    "  -i, --reverse          sort the other way round",
    "  -q, --quiet            do not show the progress",
    "",
    "Deleting:",
    "  -d, --delete           ask which files of each set to keep, delete the others",
    "  -N, --noprompt         with -d, keep the first one of each set without asking",
    "  -I, --immediate        with -d, delete each copy as soon as it is found",
    "  -P, --plain            ask line by line, which is always done here",
    "  -D, --deferconfirmation  accepted; the bytes are always compared at first",
    "  -l, --log=FILE         add to FILE what was deleted",
    "",
    "  -h, --help             show this help",
    "  -v, --version          show the version",
    "",
    "Exit Status:",
    "0, or 1 for wrong options or without a terminal to ask on.",
    (char *) NULL
};

struct builtin fdupes_struct = {
    "fdupes", fdupes_builtin, BUILTIN_ENABLED, fdupes_doc,
    "fdupes [-rRsHnApcf1Stmiqd] [-G SIZE] [-L SIZE] [-o BY] [-l FILE] FOLDER...", 0
};
