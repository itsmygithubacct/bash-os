/* SPDX-License-Identifier: MIT */
/* fdupes: find files with the same contents, and delete the copies on request.
   Written for bash-os from fdupes(1) and the observed behaviour of version
   2.3.2. Deleting only what did not change since it was compared, -D, the
   order of files with the same time and choosing on the screen are adapted
   from the source of fdupes 2.3.2, which has this notice:

   FDUPES Copyright (c) 1999-2022 Adrian Lopez

   Permission is hereby granted, free of charge, to any person
   obtaining a copy of this software and associated documentation files
   (the "Software"), to deal in the Software without restriction,
   including without limitation the rights to use, copy, modify, merge,
   publish, distribute, sublicense, and/or sell copies of the Software,
   and to permit persons to whom the Software is furnished to do so,
   subject to the following conditions:

   The above copyright notice and this permission notice shall be
   included in all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
   OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
   IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
   CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
   TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
   SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
*/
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
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include "_bl_screen_screen.h"
#include "_bl_key_bl_key.h"
#include "visible-text.h"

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
    int dangling;                       /* a symbolic link, and its file was deleted here */
};

/* Files with the same contents. The first one that was seen speaks for them. */
struct fd_set_of {
    struct fd_file *known, **files;
    size_t count, space;
    uint64_t start_sum, sum;
    int has_sum;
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
    int has_log;
    dev_t log_dev;
    ino_t log_ino;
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
    if (fd_opt.has_log && st->st_ino == fd_opt.log_ino && st->st_dev == fd_opt.log_dev)
        return 0;                       /* it gets longer while files are deleted */
    return S_ISREG (st->st_mode) && !(fd_opt.no_empty && !size) && size >= fd_opt.least
        && !(fd_opt.has_most && size > fd_opt.most);
}

struct fd_above { dev_t dev; ino_t ino; const struct fd_above *above; };

/* Collect the files of the folder PATH, and with DEEP those below it. ABOVE are
   the folders that lead there: with -s, a link can lead back to one of them. */
static void
fd_read_folder (const char *path, int deep, const struct fd_above *above)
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
    const struct fd_above here = { folder.st_dev, folder.st_ino, above };
    for (; above; above = above->above)
        if (above->ino == here.ino && above->dev == here.dev) {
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
                fd_read_folder (whole, deep, &here);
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
        : fd_opt.order == FD_CTIME ? 0 : fd_time_order (&a->mtime, &b->mtime);
    if (!order && fd_opt.order != FD_NAME)
        order = fd_time_order (&a->ctime, &b->ctime);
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

/* Is F still the file that was compared? */
static int
fd_unchanged (const struct fd_file *f)
{
    struct stat st;
    return !stat (f->path, &st) && S_ISREG (st.st_mode) && st.st_dev == f->dev && st.st_ino == f->ino
        && st.st_size == f->size && !fd_time_order (&st.st_mtim, &f->mtime) && !fd_time_order (&st.st_ctim, &f->ctime);
}

/* Delete file number AT of FILES, a set in which those with a 1 in KEPT stay.
   NULL, or why not: a copy must be left that is still what was compared and
   that is not just a symbolic link to this file. */
static const char *
fd_remove (struct fd_file **files, const char *kept, size_t count, size_t at)
{
    struct fd_file *f = files[at], *copy = NULL;
    struct stat st;
    int empty_link = f->dangling && stat (f->path, &st) && !lstat (f->path, &st) && S_ISLNK (st.st_mode);

    if (!empty_link && !fd_unchanged (f))
        return "File contents changed during processing";
    for (size_t i = 0; i < count && !copy; i++)
        if (kept[i] && fd_unchanged (files[i])
            && (files[i]->ino != f->ino || files[i]->dev != f->dev
                || (!lstat (files[i]->path, &st) && !S_ISLNK (st.st_mode))))
            copy = files[i];
    if (!copy)
        return "No copy would be left";
    if (fd_opt.defer && !empty_link && !fd_same_bytes (f, copy))
        return "unable to confirm match";
    if (unlink (f->path))
        return strerror (errno);
    /* that has changed the ctime of its other names, and links may lead nowhere now */
    for (size_t i = 0; i < count; i++) {
        struct fd_file *g = files[i];
        if (i == at || g->ino != f->ino || g->dev != f->dev)
            continue;
        if (stat (g->path, &st))
            g->dangling = errno == ENOENT;
        else if (st.st_ino == g->ino && st.st_dev == g->dev && st.st_size == g->size
                 && !fd_time_order (&st.st_mtim, &g->mtime))
            g->ctime = st.st_ctim;
    }
    return NULL;
}

/* Delete those of FILES that have a 0 in KEPT. */
static void
fd_delete (struct fd_file **files, char *kept, size_t count)
{
    char *failed = xmalloc (count);
    memset (failed, 0, count);
    for (size_t i = 0; i < count; i++) {
        const char *error = kept[i] ? NULL : fd_remove (files, kept, count, i);
        if (kept[i])
            printf ("   [+] %s\n", files[i]->path);
        else if (!error)
            printf ("   [-] %s\n", files[i]->path);
        else {
            if (!strcmp (error, "unable to confirm match"))
                printf ("   [!] %s\n -- %s; file not deleted!\n", files[i]->path, error);
            else
                printf ("   [!] %s -- unable to delete file: %s!\n", files[i]->path, error);
            failed[i] = 1;
        }
    }
    for (size_t i = 0; i < count; i++)
        kept[i] |= failed[i];
    free (failed);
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

/* The files that can be alike by what their inodes say. While there is only one
   set, nothing of it has to be read. */
struct fd_kind {
    const struct fd_file *like;
    struct fd_set_of *only;
    struct fd_kind *next;
};

static struct fd_kind **fd_kinds;

static int
fd_same_kind (const struct fd_file *a, const struct fd_file *b)
{
    return a->size == b->size
        && (!fd_opt.permissions || (a->uid == b->uid && a->gid == b->gid && a->mode == b->mode));
}

static struct fd_set_of *
fd_new_set (struct fd_file *f)
{
    struct fd_set_of *s = xmalloc (sizeof *s);
    memset (s, 0, sizeof *s);
    s->known = f;
    fd_join (s, f);
    return s;
}

static void
fd_file_set (struct fd_set_of *s)
{
    struct fd_set_of **slot = &fd_table[fd_slot (s->known->size, s->start_sum)];
    s->next = *slot;
    *slot = s;
}

/* Find the set of F, or begin one. */
static void
fd_place (struct fd_file *f)
{
    struct fd_kind **place = &fd_kinds[fd_slot (f->size, 0)], *kind;
    struct fd_set_of *s;
    uint64_t start, sum = 0;
    int has_sum = 0;
    size_t alike = 0;                   /* sets that begin like F */

    if (fd_seen (f))
        return;
    for (kind = *place; kind && !fd_same_kind (kind->like, f); kind = kind->next)
        ;
    if (!kind) {
        kind = xmalloc (sizeof *kind);
        *kind = (struct fd_kind) { f, fd_new_set (f), *place };
        *place = kind;
        return;
    }
    if (kind->only) {
        s = kind->only;
        if (!fd_sum (s->known, 1, &s->start_sum)) {
            kind->only = fd_new_set (f);        /* that one cannot be read */
            return;
        }
        fd_file_set (s);
        kind->only = NULL;
    }
    if (!fd_sum (f, 1, &start))
        return;
    struct fd_set_of *first = fd_table[fd_slot (f->size, start)];
    for (s = first; s && alike < 2; s = s->next)
        alike += s->start_sum == start && fd_same_kind (s->known, f);
    for (s = first; s; s = s->next) {
        if (s->start_sum != start || !fd_same_kind (s->known, f))
            continue;
        /* the sum reads both whole files, and so does comparing them */
        if (f->size > FD_START && (alike > 1 || fd_opt.defer)) {
            if (!s->has_sum && !(s->has_sum = fd_sum (s->known, 0, &s->sum)))
                continue;
            if (!has_sum && !(has_sum = fd_sum (f, 0, &sum)))
                return;
            if (s->sum != sum)
                continue;
        }
        if (!fd_opt.defer && !fd_same_bytes (s->known, f))
            continue;
        if (fd_opt.delete && fd_opt.immediate)
            fd_delete_now (s, f);
        else
            fd_join (s, f);
        return;
    }
    s = fd_new_set (f);
    s->start_sum = start;
    s->has_sum = has_sum;
    s->sum = sum;
    fd_file_set (s);
}

static void
fd_search (void)
{
    for (fd_slots = 64; fd_slots < fd_count; fd_slots *= 2)
        ;
    fd_table = xmalloc (fd_slots * sizeof *fd_table);
    memset (fd_table, 0, fd_slots * sizeof *fd_table);
    fd_kinds = xmalloc (fd_slots * sizeof *fd_kinds);
    memset (fd_kinds, 0, fd_slots * sizeof *fd_kinds);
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
fd_format_time (const struct fd_file *f, char *text, size_t size)
{
    struct tm *tm = localtime (&f->mtime.tv_sec);
    if (!tm || !strftime (text, size, "%Y-%m-%d %H:%M", tm))
        snprintf (text, size, "(time unknown)");
}

static void
fd_show_time (const struct fd_file *f, const char *before, const char *after)
{
    char text[64];
    fd_format_time (f, text, sizeof text);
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

/* ---- choosing on the whole screen ---- */

/* What fdupes 2.3.2 does with ncurses, on the screen of _bl_screen: its keys,
   commands, texts and rules. Adapted from its source. */
struct fd_item { struct fd_file *file; char action, chosen; };

struct fd_group { struct fd_item *items; size_t count; int chosen; long start, lines; };

enum { FD_BODY = 2, FD_COMMAND = 256 };         /* lines below the list; the longest command */

static struct {
    bls_win *w;
    int rows, cols, done, dropped;
    struct fd_group *groups;
    size_t count, group, item, marked;          /* sets, the cursor, files to delete */
    long top;                                   /* the first line that is shown */
    char status[300], line[FD_COMMAND];
    size_t length, at;                          /* of the command, and where its cursor is */
    int typing;
    const char *question;
} fd_s;

static void __attribute__ ((format (printf, 1, 2)))
fd_say (const char *format, ...)
{
    va_list args;
    va_start (args, format);
    vsnprintf (fd_s.status, sizeof fd_s.status, format, args);
    va_end (args);
}

static int
fd_index_width (const struct fd_group *g)
{
    int width = snprintf (NULL, 0, "%zu", g->count);
    return width < 3 ? 3 : width;
}

/* The columns before a name. */
static int
fd_indent (const struct fd_group *g)
{
    return fd_index_width (g) + 5 + (fd_opt.time ? 19 : 0);
}

/* As much of TEXT as fits in WIDTH columns, at least one character. */
static size_t
fd_fit (const char *text, int width)
{
    size_t size = 0;
    int used = 0;
    while (text[size]) {
        uint32_t cp;
        int n = bos_utf8_char (text + size, &cp), w = n ? bos_char_columns (cp) : 1;
        if (size && used + w > width)
            break;
        used += w;
        size += n ? n : 1;
    }
    return size;
}

static long
fd_item_lines (const struct fd_group *g, const struct fd_item *item)
{
    char *text = bos_visible_text (item->file->path);
    long lines = 0;
    int first = fd_s.cols - fd_indent (g);
    for (const char *p = text; !lines || *p; lines++)
        p += lines ? fd_fit (p, fd_s.cols) : first > 0 ? fd_fit (p, first) : 0;
    free (text);
    return lines;
}

/* Where each set begins. It has a title, a blank line, its files, a blank line. */
static void
fd_layout (void)
{
    long line = 0;
    fd_s.rows = bls_lines ();
    fd_s.cols = bls_cols ();
    for (size_t i = 0; i < fd_s.count; i++) {
        struct fd_group *g = &fd_s.groups[i];
        g->start = line;
        g->lines = 3;
        for (size_t k = 0; k < g->count; k++)
            g->lines += fd_item_lines (g, &g->items[k]);
        line += g->lines;
    }
}

static long
fd_body (void)
{
    return fd_s.rows > FD_BODY ? fd_s.rows - FD_BODY : 1;
}

static void
fd_scroll (long by)
{
    long last = fd_s.count ? fd_s.groups[fd_s.count - 1].start + fd_s.groups[fd_s.count - 1].lines - 1 : 0;
    fd_s.top += by;
    if (fd_s.top > last - fd_body ())
        fd_s.top = last - fd_body ();
    if (fd_s.top < 0)
        fd_s.top = 0;
}

/* Put the cursor on file ITEM of set GROUP and show it: the whole set if it fits. */
static void
fd_go (size_t group, size_t item)
{
    struct fd_group *g = &fd_s.groups[group];
    long first = g->start, last = g->start + g->lines - 2, from = g->start + 2, to;
    fd_s.group = group;
    fd_s.item = item;
    for (size_t k = 0; k < item; k++)
        from += fd_item_lines (g, &g->items[k]);
    to = from + fd_item_lines (g, &g->items[item]) - 1;
    if (last - first >= fd_body ()) {           /* it does not fit: only the file, with the title at the top */
        first = item ? from : g->start;
        last = to;
    }
    if (last >= fd_s.top + fd_body ())
        fd_s.top = last - fd_body () + 1;
    if (first < fd_s.top)
        fd_s.top = first;
}

static void
fd_next_file (void)
{
    if (fd_s.item + 1 < fd_s.groups[fd_s.group].count)
        fd_go (fd_s.group, fd_s.item + 1);
    else if (fd_s.group + 1 < fd_s.count)
        fd_go (fd_s.group + 1, 0);
}

static void
fd_next_group (void)
{
    if (fd_s.group + 1 < fd_s.count)
        fd_go (fd_s.group + 1, 0);
}

static void
fd_mark (struct fd_item *item, int action)
{
    fd_s.marked -= item->action == '-';
    fd_s.marked += action == '-';
    item->action = (char) action;
}

static size_t
fd_marked_as (const struct fd_group *g, int action)
{
    size_t n = 0;
    for (size_t k = 0; k < g->count; k++)
        n += g->items[k].action == action;
    return n;
}

/* ---- drawing ---- */

static void
fd_put (const char *text, size_t size)
{
    char piece[4096];
    while (size) {
        size_t n = size < sizeof piece - 1 ? size : sizeof piece - 1;
        memcpy (piece, text, n);
        piece[n] = '\0';
        bls_addstr (fd_s.w, piece);
        text += n;
        size -= n;
    }
}

/* Line ROW of the file ITEM at Y. */
static void
fd_draw_file (const struct fd_group *g, size_t item, long row, int y)
{
    const struct fd_item *f = &g->items[item];
    int here = g == &fd_s.groups[fd_s.group], indent = fd_indent (g), first = fd_s.cols - indent;
    char *text = bos_visible_text (f->file->path);
    const char *p = text;
    size_t size;

    bls_move (fd_s.w, y, 0);
    if (!row) {
        char number[32] = "", mark[8];
        if (here)
            snprintf (number, sizeof number, "%zu", item + 1);
        bls_printw (fd_s.w, "%*s ", fd_index_width (g), number);
        snprintf (mark, sizeof mark, "[%c]", f->action);
        if (here && item == fd_s.item)
            bls_attron (fd_s.w, BLS_A_REVERSE);
        bls_addstr (fd_s.w, mark);
        bls_attrset (fd_s.w, BLS_A_NORMAL);
        bls_addstr (fd_s.w, " ");
        if (fd_opt.time) {
            char when[64];
            fd_format_time (f->file, when, sizeof when);
            bls_printw (fd_s.w, "[%s] ", when);
        }
    }
    size = first > 0 ? fd_fit (p, first) : 0;
    for (long i = 0; i < row; i++) {
        p += size;
        size = fd_fit (p, fd_s.cols);
    }
    if (f->chosen)
        bls_attron (fd_s.w, BLS_A_REVERSE);
    fd_put (p, size);
    bls_attrset (fd_s.w, BLS_A_NORMAL);
    free (text);
}

static void
fd_draw_list (void)
{
    size_t i = 0;
    int body = (int) fd_body ();
    long line = 0;

    for (; i < fd_s.count && fd_s.groups[i].start + fd_s.groups[i].lines <= fd_s.top; i++)
        ;
    for (; i < fd_s.count && fd_s.groups[i].start < fd_s.top + body; i++) {
        const struct fd_group *g = &fd_s.groups[i];
        long y = g->start - fd_s.top;
        if (y >= 0) {
            bls_move (fd_s.w, (int) y, 0);
            bls_attron (fd_s.w, BLS_A_BOLD | (g->chosen ? BLS_A_REVERSE : 0));
            bls_printw (fd_s.w, "Set %zu of %zu:", i + 1, fd_s.count);
            bls_attrset (fd_s.w, BLS_A_NORMAL);
        }
        line = y + 2;
        for (size_t k = 0; k < g->count && line < body; k++) {
            long lines = fd_item_lines (g, &g->items[k]);
            for (long row = line < 0 ? -line : 0; row < lines && line + row < body; row++)
                fd_draw_file (g, k, row, (int) (line + row));
            line += lines;
        }
    }
}

static void
fd_draw_command (void)
{
    char prompt[160];
    int y = fd_s.rows - 2, room, used;

    if (y < 0)
        return;
    if (fd_s.question)
        snprintf (prompt, sizeof prompt, "( %s )", fd_s.question);
    else if (fd_s.count)
        snprintf (prompt, sizeof prompt, "( Preserve files [1 - %zu, all, help] )", fd_s.groups[fd_s.group].count);
    else
        snprintf (prompt, sizeof prompt, "( No duplicates remaining; type 'exit' to exit program )");
    strcat (prompt, fd_s.typing ? "= " : ": ");
    bls_move (fd_s.w, y, 0);
    bls_attron (fd_s.w, BLS_A_BOLD);
    room = fd_s.cols - (int) strlen (prompt);
    if (room >= 10 || !fd_s.typing)
        bls_addstr (fd_s.w, prompt);
    else
        room = fd_s.cols;                       /* the command matters more */
    bls_attrset (fd_s.w, BLS_A_NORMAL);
    if (!fd_s.typing)
        return;
    /* the part of the command around its cursor */
    char *text = bos_visible_text (fd_s.line), keep = fd_s.line[fd_s.at], *before;
    fd_s.line[fd_s.at] = '\0';
    before = bos_visible_text (fd_s.line);
    fd_s.line[fd_s.at] = keep;
    const char *from = text, *cursor = text + strlen (before);
    for (;;) {
        size_t n = (size_t) (cursor - from);
        char save = text[(size_t) (cursor - text)];
        text[(size_t) (cursor - text)] = '\0';
        used = bos_text_columns (from);
        text[(size_t) (cursor - text)] = save;
        if (used < room - 1 || !n)
            break;
        from += fd_fit (from, 1);
    }
    fd_put (from, (size_t) (cursor - from));
    bls_attron (fd_s.w, BLS_A_REVERSE);
    size_t one = *cursor ? fd_fit (cursor, 1) : 0;
    if (one)
        fd_put (cursor, one);
    else
        bls_addstr (fd_s.w, " ");
    bls_attrset (fd_s.w, BLS_A_NORMAL);
    if (room > used + 2)
        fd_put (cursor + one, fd_fit (cursor + one, room - used - 2));
    free (before);
    free (text);
}

static void
fd_draw_status (void)
{
    char right[80];
    int y = fd_s.rows - 1, at;
    if (fd_s.count)
        snprintf (right, sizeof right, "Set %zu of %zu", fd_s.group + 1, fd_s.count);
    else
        strcpy (right, "Finished");
    bls_attron (fd_s.w, BLS_A_REVERSE);
    bls_move (fd_s.w, y, 0);
    bls_printw (fd_s.w, "%-*s", fd_s.cols, "");
    bls_move (fd_s.w, y, 0);
    fd_put (fd_s.status, fd_fit (fd_s.status, fd_s.cols));
    at = fd_s.cols - (int) strlen (right);
    bls_move (fd_s.w, y, at > 0 ? at : 0);
    fd_put (right, fd_fit (right, fd_s.cols));
    bls_attrset (fd_s.w, BLS_A_NORMAL);
}

static void
fd_draw (void)
{
    bls_attrset (fd_s.w, BLS_A_NORMAL);
    bls_erase (fd_s.w);
    if (fd_s.count)
        fd_draw_list ();
    fd_draw_command ();
    fd_draw_status ();
    bls_refresh (fd_s.w);
}

enum { FD_K_AGAIN = -3 };                       /* nothing was pressed, the screen has changed */

static int
fd_key (void)
{
    for (;;) {
        fd_draw ();
        int k = bls_getch ();
        if (bls_lines () != fd_s.rows || bls_cols () != fd_s.cols) {
            fd_layout ();
            fd_scroll (0);
            if (fd_s.count)
                fd_go (fd_s.group, fd_s.item);
            if (k == BLS_ERR)
                continue;
        }
        if (k == BLS_KEY_NONE)
            fd_s.done = 1;                      /* the terminal is gone */
        if (k != BLS_ERR)
            return k;
    }
}

/* ---- the commands ---- */

/* A line that begins with FIRST, or with nothing; 0 when it is given up. */
static int
fd_type (int first)
{
    int ok = 0, k;
    fd_s.typing = 1;
    fd_s.length = fd_s.at = 0;
    fd_s.line[0] = '\0';
    for (k = first ? first : fd_key (); !fd_s.done; k = fd_key ()) {
        char *here = fd_s.line + fd_s.at;
        size_t n;
        if (k == BL_KEY_RET || k == '\r' || k == '\n') {
            ok = 1;
            break;
        }
        if (k == BL_KEY_ESC || k == 3 || (k == BL_KEY_BS && !fd_s.length))
            break;
        switch (k) {
        case BL_KEY_BS:
            if (fd_s.at) {
                for (n = 1; n < fd_s.at && (here[-(long) n] & 0xc0) == 0x80; n++)
                    ;
                memmove (here - n, here, strlen (here) + 1);
                fd_s.at -= n;
                fd_s.length -= n;
            }
            break;
        case BL_KEY_DEL:
            if (*here) {
                for (n = 1; (here[n] & 0xc0) == 0x80; n++)
                    ;
                memmove (here, here + n, strlen (here + n) + 1);
                fd_s.length -= n;
            }
            break;
        case BL_KEY_LEFT:
            while (fd_s.at && (fd_s.line[--fd_s.at] & 0xc0) == 0x80)
                ;
            break;
        case BL_KEY_RIGHT:
            if (*here)
                while ((fd_s.line[++fd_s.at] & 0xc0) == 0x80)
                    ;
            break;
        case BL_KEY_HOME: fd_s.at = 0; break;
        case BL_KEY_END: fd_s.at = fd_s.length; break;
        case BL_KEY_PGDN: fd_scroll (fd_body ()); break;
        case BL_KEY_PGUP: fd_scroll (-fd_body ()); break;
        case BL_KEY_DOWN: fd_scroll (bl_key_shift ()); break;
        case BL_KEY_UP: fd_scroll (-bl_key_shift ()); break;
        default:
            if (k >= ' ' && k < 256 && k != 127 && fd_s.length + 1 < sizeof fd_s.line) {
                memmove (here + 1, here, strlen (here) + 1);
                *here = (char) k;
                fd_s.at++;
                fd_s.length++;
            }
        }
    }
    fd_s.typing = 0;
    return ok;
}

/* Yes to QUESTION? */
static int
fd_ask (const char *question)
{
    fd_s.question = question;
    int yes = fd_type (0) && (!strcasecmp (fd_s.line, "yes") || !strcasecmp (fd_s.line, "y"));
    fd_s.question = NULL;
    return yes;
}

enum fd_match { FD_CONTAINING, FD_BEGINNING, FD_ENDING, FD_MATCHING, FD_REGEX };

/* Choose the files whose names match TEXT, or with ON 0 choose them no more. */
static void
fd_choose_files (enum fd_match how, const char *text, int on)
{
    size_t files = 0, groups = 0, size = strlen (text);
    pcre2_code *code = NULL;
    pcre2_match_data *data = NULL;

    if (how == FD_REGEX) {
        int error;
        PCRE2_SIZE at;
        code = pcre2_compile ((PCRE2_SPTR) text, size, PCRE2_UTF | PCRE2_UCP | PCRE2_MATCH_INVALID_UTF, &error, &at, NULL);
        data = code ? pcre2_match_data_create (1, NULL) : NULL;
        if (!data) {
            char why[200] = "out of memory";
            if (!code)
                pcre2_get_error_message (error, (PCRE2_UCHAR *) why, sizeof why);
            fd_say ("Invalid expression: %s", why);
            pcre2_code_free (code);
            return;
        }
    }
    for (size_t i = 0; i < fd_s.count && (size || how == FD_REGEX); i++) {
        struct fd_group *g = &fd_s.groups[i];
        size_t found = 0, chosen = 0;
        for (size_t k = 0; k < g->count; k++) {
            const char *path = g->items[k].file->path;
            size_t length = strlen (path);
            if (how == FD_REGEX ? pcre2_match (code, (PCRE2_SPTR) path, length, 0, 0, data, NULL) >= 0
                : how == FD_CONTAINING ? strstr (path, text) != NULL
                : how == FD_BEGINNING ? !strncmp (path, text, size)
                : how == FD_ENDING ? length >= size && !strcmp (path + length - size, text)
                : !strcmp (path, text)) {
                g->items[k].chosen = (char) on;
                found++;
            }
            chosen += g->items[k].chosen;
        }
        if (found)
            g->chosen = chosen != 0;
        files += found;
        groups += found != 0;
    }
    pcre2_match_data_free (data);
    pcre2_code_free (code);
    fd_say ("Matched %zu files in %zu groups.", files, groups);
}

/* Do what the letter WHAT says with the files that are chosen. */
static void
fd_with_chosen (int what)
{
    size_t yes = 0, no = 0;
    for (size_t i = 0; i < fd_s.count; i++) {
        struct fd_group *g = &fd_s.groups[i];
        for (size_t k = 0; k < g->count; k++) {
            struct fd_item *item = &g->items[k];
            if (what == 'c')
                item->chosen = 0;
            else if (what == 'i') {
                if (!g->chosen)
                    break;
                item->chosen = !item->chosen;
                item->chosen ? yes++ : no++;
            } else if (item->chosen) {
                fd_mark (item, what);
                yes++;
            }
        }
        if (what == 'c')
            g->chosen = 0;
    }
    switch (what) {
    case 'c': fd_say ("Cleared all selections."); break;
    case 'i': fd_say ("Selected %zu files. Deselected %zu files.", yes, no); break;
    case '+': fd_say ("Marked %zu files for preservation.", yes); break;
    case '-': fd_say ("Marked %zu files for deletion.", yes); break;
    default: fd_say ("Unmarked %zu files.", yes);
    }
}

/* Delete the files that are marked, and take the sets that are settled from the
   list. A set with a mark for deletion on every file is left as it is. */
static void
fd_prune (void)
{
    size_t gone = 0, failed = 0, to = 0, back = 0;
    double bytes = 0;
    char why[200] = "";

    if (fd_opt.defer) {
        fd_say ("Confirming duplicates...");
        fd_draw ();
    }
    for (size_t i = 0; i < fd_s.count; i++) {
        struct fd_group *g = &fd_s.groups[i];
        size_t marked = fd_marked_as (g, '-'), open, left = 0;
        if (marked && marked < g->count) {
            struct fd_file **files = xmalloc (g->count * sizeof *files);
            char *kept = xmalloc (g->count);
            for (size_t k = 0; k < g->count; k++) {
                files[k] = g->items[k].file;
                kept[k] = g->items[k].action != '-';
            }
            for (size_t k = 0; k < g->count; k++) {
                if (kept[k])
                    continue;
                const char *error = fd_remove (files, kept, g->count, k);
                if (error) {
                    fd_mark (&g->items[k], '!');
                    failed++;
                    snprintf (why, sizeof why, "%s", error);
                } else {
                    fd_mark (&g->items[k], 0);
                    bytes += (double) files[k]->size;
                    gone++;
                }
            }
            for (size_t k = 0; k < g->count; k++)
                kept[k] = g->items[k].action != 0;
            fd_write_log (files, kept, g->count);
            free (kept);
            free (files);
        }
        /* settled: all are to be kept, or only one is left */
        open = fd_marked_as (g, ' ') + fd_marked_as (g, '!');
        for (size_t k = 0; k < g->count; k++)
            if (g->items[k].action)
                left++;
        if ((!open && !fd_marked_as (g, '-')) || (left == 1 && !fd_marked_as (g, '-')))
            left = 0;
        if (!left) {
            free (g->items);
            if (i == fd_s.group)
                fd_s.item = 0;
            back += i < fd_s.group;
            continue;
        }
        size_t n = 0;
        for (size_t k = 0; k < g->count; k++)
            if (g->items[k].action)
                g->items[n++] = g->items[k];
        g->count = n;
        fd_s.groups[to++] = *g;
    }
    fd_s.count = to;
    fd_s.group -= back;
    if (fd_s.group >= to)
        fd_s.group = to ? to - 1 : 0;
    if (to && fd_s.item >= fd_s.groups[fd_s.group].count)
        fd_s.item = fd_s.groups[fd_s.group].count - 1;
    fd_with_chosen ('c');
    fd_layout ();
    fd_scroll (0);
    if (to)
        fd_go (fd_s.group, fd_s.item);
    char size[40], bad[260] = "";
    if (bytes < 1000)
        snprintf (size, sizeof size, "%.0f bytes", bytes);
    else if (bytes <= 1e6)
        snprintf (size, sizeof size, "%.1f KB", bytes / 1e3);
    else if (bytes <= 1e9)
        snprintf (size, sizeof size, "%.1f MB", bytes / 1e6);
    else
        snprintf (size, sizeof size, "%.1f GB", bytes / 1e9);
    if (failed)
        snprintf (bad, sizeof bad, "; %zu failed: %s", failed, why);
    fd_say ("Deleted %zu files (occupying %s)%s", gone, size, failed ? bad : ".");
}

/* "1, 3": keep these files of the set at the cursor, delete the others. */
static void
fd_keep_numbers (const char *text)
{
    struct fd_group *g = &fd_s.groups[fd_s.group];
    char *copy = savestring (text), *rest;
    int wrong = 0, outside = 0, parts = 0;

    for (int pass = 0; pass < 2; pass++) {
        strcpy (copy, text);
        for (char *word = strtok_r (copy, ",", &rest); word; word = strtok_r (NULL, ",", &rest)) {
            char *end;
            errno = 0;
            long n = strtol (word, &end, 10);
            if (pass) {
                fd_mark (&g->items[n - 1], '+');
                continue;
            }
            parts++;
            wrong |= end == word || end[strspn (end, " ")];
            outside |= errno || n < 1 || (size_t) n > g->count;
        }
        if (!parts || (wrong && parts == 1))
            fd_say ("Unrecognized command");
        else if (wrong)
            fd_say ("Invalid index");
        else if (outside)
            fd_say ("Index out of range (1 - %zu).", g->count);
        if (!parts || wrong || outside) {
            free (copy);
            return;
        }
    }
    free (copy);
    for (size_t k = 0; k < g->count; k++)
        if (g->items[k].action == ' ' || g->items[k].action == '!')
            fd_mark (&g->items[k], '-');
    fd_say ("%zu files marked for preservation, %zu for deletion", fd_marked_as (g, '+'), fd_marked_as (g, '-'));
    fd_next_group ();
}

static void
fd_help_screen (void)
{
    static const char *const text[] = {
        "The cursor", "",
        "  Down, Up          next, previous file",
        "  Tab, Backspace    next, previous set",
        "  F3, F2            next, previous set with selected files",
        "  goto NUMBER       to that set",
        "  Page Down, Page Up, Shift-Down, Shift-Up    scroll", "",
        "Marks for the file at the cursor", "",
        "  Shift-Right       [+] keep it",
        "  Shift-Left        [-] delete it",
        "  ?                 [ ] no mark",
        "  Enter             delete the others of a set in which one is kept", "",
        "Marks for the set at the cursor", "",
        "  1, 3              keep files 1 and 3, delete the others",
        "  all               keep all files",
        "  rg                no marks", "",
        "Selecting files in all sets, by their whole names", "",
        "  sel TEXT          names with TEXT in them; dsel takes them out again",
        "  selb TEXT         names that begin with TEXT; dselb",
        "  sele TEXT         names that end with TEXT; dsele",
        "  selm TEXT         the name TEXT; dselm",
        "  selr EXPRESSION   names that match a Perl expression; dselr",
        "  isel              in sets with selected files, select the others",
        "  csel              select none",
        "  ks, ds, rs        mark the selected files: keep, delete, no mark", "",
        "Deleting", "",
        "  Delete, prune     delete the files with [-] and close the sets that are",
        "                    settled; a set with [-] on every file stays as it is",
        "  exit, quit        leave; what is marked but not deleted stays", NULL
    };
    int count = 0, top = 0;
    while (text[count])
        count++;
    for (int k = 0; !fd_s.done;) {
        int rows = bls_lines (), body = rows > 1 ? rows - 1 : 1;
        fd_s.rows = rows;
        fd_s.cols = bls_cols ();
        if (k == BL_KEY_DOWN || k == BL_KEY_RET)
            top++;
        else if (k == BL_KEY_UP)
            top--;
        else if (k == BL_KEY_PGDN || k == ' ')
            top += body;
        else if (k == BL_KEY_PGUP)
            top -= body;
        else if (k && k != BLS_ERR)
            break;
        if (top > count - body)
            top = count - body;
        if (top < 0)
            top = 0;
        bls_erase (fd_s.w);
        for (int i = 0; i < body && top + i < count; i++) {
            bls_move (fd_s.w, i, 0);
            if (*text[top + i] != ' ')
                bls_attron (fd_s.w, BLS_A_BOLD);
            fd_put (text[top + i], fd_fit (text[top + i], fd_s.cols));
            bls_attrset (fd_s.w, BLS_A_NORMAL);
        }
        const char *foot = "Down, Up, Page Down, Page Up: move; any other key: back";
        bls_attron (fd_s.w, BLS_A_REVERSE);
        bls_move (fd_s.w, rows - 1, 0);
        fd_put (foot, fd_fit (foot, fd_s.cols));
        bls_attrset (fd_s.w, BLS_A_NORMAL);
        bls_refresh (fd_s.w);
        if ((k = bls_getch ()) == BLS_KEY_NONE)
            fd_s.done = 1;
    }
    fd_layout ();
    fd_scroll (0);
    if (fd_s.count)
        fd_go (fd_s.group, fd_s.item);
}

/* Run the command in fd_s.line. */
static void
fd_command (void)
{
    static const struct { const char *name; int what, more; } all[] = {
        { "sel", 's', FD_CONTAINING }, { "selb", 's', FD_BEGINNING }, { "sele", 's', FD_ENDING },
        { "selm", 's', FD_MATCHING }, { "selr", 's', FD_REGEX }, { "dsel", 'd', FD_CONTAINING },
        { "dselb", 'd', FD_BEGINNING }, { "dsele", 'd', FD_ENDING }, { "dselm", 'd', FD_MATCHING },
        { "dselr", 'd', FD_REGEX }, { "csel", 'x', 'c' }, { "isel", 'x', 'i' }, { "ks", 'x', '+' },
        { "ds", 'x', '-' }, { "rs", 'x', ' ' }, { "rg", 'g', 0 }, { "all", 'a', 0 }, { "goto", 't', 0 },
        { "prune", 'p', 0 }, { "exit", 'q', 0 }, { "quit", 'q', 0 }, { "help", 'h', 0 },
    };
    char *line = fd_s.line, *rest = line + strcspn (line, " "), *end;
    struct fd_group *g = fd_s.count ? &fd_s.groups[fd_s.group] : NULL;
    size_t size = (size_t) (rest - line), i;
    long n;

    fd_say ("Ready");
    rest += *rest == ' ';
    for (i = 0; i < sizeof all / sizeof *all && (strlen (all[i].name) != size || strncmp (all[i].name, line, size)); i++)
        ;
    switch (i < sizeof all / sizeof *all ? all[i].what : 0) {
    case 's': fd_choose_files (all[i].more, rest, 1); break;
    case 'd': fd_choose_files (all[i].more, rest, 0); break;
    case 'x': fd_with_chosen (all[i].more); break;
    case 'p': fd_prune (); break;
    case 'h': fd_help_screen (); break;
    case 'g':
        for (size_t k = 0; g && k < g->count; k++)
            fd_mark (&g->items[k], ' ');
        fd_say ("Reset all files in current group.");
        break;
    case 'a':
        for (size_t k = 0; g && k < g->count; k++)
            fd_mark (&g->items[k], '+');
        fd_say ("%zu files marked for preservation", g ? g->count : 0);
        fd_next_group ();
        break;
    case 't':
        n = strtol (rest, &end, 10);
        if (end == rest || *end)
            fd_say ("Invalid group index.");
        else if (n < 1 || (size_t) n > fd_s.count)
            fd_say ("Group index out of range.");
        else
            fd_go ((size_t) n - 1, 0);
        break;
    case 'q':
        fd_s.done = !fd_s.count || fd_ask (fd_s.marked ? "There are files marked for deletion. Exit without deleting?"
                                           : "There are duplicates remaining. Exit anyway?");
        break;
    default:
        if (g)
            fd_keep_numbers (line);
        else
            fd_say ("Unrecognized command");
    }
}

static void
fd_key_pressed (int k)
{
    struct fd_group *g = &fd_s.groups[fd_s.group];
    int shift = bl_key_shift ();

    if (k == 3)
        fd_say ("Type 'exit' to exit fdupes.");
    else if (k == BL_KEY_PGDN || k == BL_KEY_PGUP)
        fd_scroll (k == BL_KEY_PGDN ? fd_body () : -fd_body ());
    else if (shift && (k == BL_KEY_DOWN || k == BL_KEY_UP))
        fd_scroll (k == BL_KEY_DOWN ? 1 : -1);
    else if (k > ' ' && k < 256 && k != '?' && k != 127) {
        if (fd_type (k))
            fd_command ();
    } else if (fd_s.count)
        switch (k) {
        case BL_KEY_DOWN: fd_next_file (); break;
        case BL_KEY_UP:
            if (fd_s.item)
                fd_go (fd_s.group, fd_s.item - 1);
            else if (fd_s.group)
                fd_go (fd_s.group - 1, fd_s.groups[fd_s.group - 1].count - 1);
            break;
        case BL_KEY_TAB: case '\t': fd_next_group (); break;
        case BL_KEY_BS: fd_go (fd_s.group ? fd_s.group - 1 : 0, 0); break;
        case BL_KEY_F3:
            for (size_t i = fd_s.group + 1; i < fd_s.count; i++)
                if (fd_s.groups[i].chosen) {
                    fd_go (i, 0);
                    break;
                }
            break;
        case BL_KEY_F2:
            for (size_t i = fd_s.group; i--;)
                if (fd_s.groups[i].chosen) {
                    fd_go (i, 0);
                    break;
                }
            break;
        case BL_KEY_DEL: fd_prune (); break;
        case BL_KEY_RIGHT:
        case BL_KEY_LEFT:
            if (!shift)
                break;
            fd_mark (&g->items[fd_s.item], k == BL_KEY_RIGHT ? '+' : '-');
            fd_say ("1 file marked for %s.", k == BL_KEY_RIGHT ? "preservation" : "deletion");
            if (fd_marked_as (g, '-') < g->count)
                fd_next_file ();
            break;
        case '?':
            if (g->items[fd_s.item].action != ' ') {
                fd_mark (&g->items[fd_s.item], ' ');
                fd_next_file ();
            }
            break;
        case BL_KEY_RET: case '\r': case '\n':
            if (!fd_marked_as (g, '+'))
                break;
            for (size_t i = 0; i < g->count; i++)
                if (g->items[i].action == ' ')
                    fd_mark (&g->items[i], '-');
            fd_next_group ();
        }
}

/* Let the user choose; 0 when there is no such terminal. */
static int
fd_on_screen (size_t sets)
{
    const char *term = getenv ("TERM");
    struct fd_set_of *s;

    if (!isatty (STDOUT_FILENO) || !term || !*term || !strcmp (term, "dumb"))
        return 0;
    fflush (stdout);
    bls_stop_key (1);
    if (bls_init () != 0)
        return 0;
    fd_s.w = bls_stdscr ();
    fd_s.groups = xmalloc (sets * sizeof *fd_s.groups);
    for (size_t at = fd_count; (s = fd_next_set (&at));) {
        struct fd_group *g = &fd_s.groups[fd_s.count++];
        memset (g, 0, sizeof *g);
        g->items = xmalloc (s->count * sizeof *g->items);
        g->count = s->count;
        for (size_t i = 0; i < s->count; i++)
            g->items[i] = (struct fd_item) { s->files[i], ' ', 0 };
    }
    fd_say ("Ready");
    fd_layout ();
    while (!fd_s.done)
        fd_key_pressed (fd_key ());
    bls_end ();
    return 1;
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
        if (!fd_opt.plain && fd_on_screen (sets))
            return;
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
    struct stat st;
    if (log && fd_opt.delete && !stat (log, &st)) {
        fd_opt.has_log = 1;
        fd_opt.log_dev = st.st_dev;
        fd_opt.log_ino = st.st_ino;
    }
    for (int i = 0; i < g.noperands; i++)
        fd_read_folder (g.operands[i], fd_opt.recurse || (deep_from >= 0 && i >= deep_from), NULL);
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
    "  -d, --delete           choose which files of each set to keep (`help' shows the",
    "                         keys and commands), delete the others",
    "  -N, --noprompt         with -d, keep the first one of each set without asking",
    "  -I, --immediate        with -d, delete each copy as soon as it is found",
    "  -P, --plain            ask line by line, not on the whole screen",
    "  -D, --deferconfirmation  compare the bytes only before a file is deleted",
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
