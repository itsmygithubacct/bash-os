/* SPDX-License-Identifier: MIT */
/* ncdu.c — disk usage browser (ncdu) for bash-os, without ncurses.
 *
 *   ncdu [OPTION]... [PATH]
 *   ncdu [OPTION]... -f FILE
 *
 * Scans PATH (default '.') and shows on the full screen what takes the space;
 * for scripts it prints a listing as du does, or saves the scan.
 *
 *   (on a terminal)       the browser
 *   --print  / -p         "<bytes>\t<path>" per directory, as du prints it
 *   --total  / -t         only the number of bytes of PATH
 *   -o FILE               save the scan in ncdu's JSON format ('-' = stdout)
 *   -f FILE               read a saved scan ('-' = stdin) in place of a PATH
 *   (stdout no terminal)  as with --print
 *
 * How it works. A source, the scanner or the reader of saved scans, hands one
 * item after the other to a sink: the tree of the browser, the writer of saved
 * scans or the du listing. Only the tree keeps what it is given, so -o, -p and
 * -t need the same little memory for any number of files. The scanner has no
 * recursion and goes from directory to directory by descriptor, so no depth is
 * too deep and the shell's own directory stays as it is.
 *
 * What is counted. The listing follows GNU du: st_blocks * 512, or st_size with
 * --apparent-size and then nothing for the directories themselves; a file with
 * several links counts once. The browser follows ncdu: the directories have an
 * apparent size as well, and a file with several links counts once in every
 * directory that has one of them somewhere below it.
 *
 * Provenance: the design of source and sink, the browser with its keys, columns,
 * flags, windows and colours, the options, the configuration files and the
 * format of saved scans come from ncdu 1.22 (https://dev.yorhel.nl/ncdu), and
 * parts of this file are adapted from its source, which has this notice:
 *
 *   Copyright (c) Yorhel
 *
 *   Permission is hereby granted, free of charge, to any person obtaining
 *   a copy of this software and associated documentation files (the
 *   "Software"), to deal in the Software without restriction, including
 *   without limitation the rights to use, copy, modify, merge, publish,
 *   distribute, sublicense, and/or sell copies of the Software, and to
 *   permit persons to whom the Software is furnished to do so, subject to
 *   the following conditions:
 *
 *   The above copyright notice and this permission notice shall be included
 *   in all copies or substantial portions of the Software.
 *
 *   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 *   EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 *   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 *   IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 *   CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 *   TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 *   SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * All the rest is from the bash-os contributors, under the MIT licence too.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <locale.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <time.h>
#include <wchar.h>

#include "_bl_screen_screen.h"   /* the cells of the screen */
#include "_bl_key_bl_key.h"      /* BL_KEY_* codes returned by bls_getch */
#include "loadables.h"
#include "command-run.h"
#include "file-mode-string.h"
#include "ucs-width.h"
#include "utility-signal.h"

#define NDU_VERSION     "1.0"
#define NDU_MAX_NESTING 8192     /* of values in a saved scan that are skipped */
#define NDU_OPEN_MAX    32       /* directories open at a time */

/* ====================================================================== */
/* Items                                                                  */
/* ====================================================================== */

enum {
    NDU_DIR = 1,
    NDU_REG = 2,
    NDU_ERR = 4,            /* it could not be read, or not all of it */
    NDU_SUBERR = 8,         /* something below it could not be read */
    NDU_LINK = 16,          /* a file with several links */
    NDU_PATTERN = 32,       /* left out: a pattern, or a cache directory */
    NDU_OTHERFS = 64,       /* left out: on another filesystem */
    NDU_KERNFS = 128,       /* left out: a filesystem of the kernel */
    NDU_FRMLNK = 256,       /* left out: a firmlink, only in saved scans */
    NDU_UID = 512, NDU_GID = 1024, NDU_MODE = 2048, NDU_MTIME = 4096,
    NDU_SEL = 8192,         /* the cursor was here when the list was left */
    NDU_OPEN = 16384        /* ndu_recount is inside this directory */
};
#define NDU_LEFT_OUT (NDU_PATTERN | NDU_OTHERFS | NDU_KERNFS | NDU_FRMLNK)
#define NDU_EXT      (NDU_UID | NDU_GID | NDU_MODE | NDU_MTIME)

/* An item on its way from a source to a sink. */
typedef struct {
    const char *name;
    int64_t disk, asize;    /* its own, without what is in it */
    uint64_t dev, ino, nlink, uid, gid, mode;
    int64_t mtime;
    unsigned flags;
    int err;                /* errno; 0 with NDU_ERR: it is in a saved scan */
    int again;              /* another link of a file that was there before */
} ndu_item;

/* An item in the tree. A directory's ndu_dirpart, or a file's ndu_linkpart when
   it has several links, comes behind it, then an ndu_extpart when there is one,
   then the name. A plain file is 36 bytes and its name. */
typedef struct ndu_node {
    struct ndu_node *parent, *next;
    int64_t disk, asize;    /* of a directory with all that is in it */
    uint16_t flags, mode;
} ndu_node;

typedef struct {
    int64_t disk, asize, mtime;  /* its own */
    int64_t items;               /* in it, at any depth */
    ndu_node *first;
} ndu_dirpart;

typedef struct {
    uint64_t dev, ino;
    uint32_t nlink;
} ndu_linkpart;

typedef struct {
    int64_t mtime;               /* of a directory: the latest in it */
    uint32_t uid, gid;
} ndu_extpart;

/* The memory of the items of one scan. */
typedef struct ndu_block { struct ndu_block *next; } ndu_block;
typedef struct ndu_arena {
    struct ndu_arena *next;
    ndu_node *root;              /* where the scan began */
    ndu_block *blocks;
    char *at;
    size_t left;
} ndu_arena;

/* The files with several links that were seen: (dev, ino) and a value. */
typedef struct { uint64_t dev, ino; void *value; } ndu_slot;
typedef struct { ndu_slot *slot; size_t cap, n; } ndu_links;

/* ====================================================================== */
/* One run                                                                */
/* ====================================================================== */

/* the columns to sort by */
enum { NDU_BY_NAME, NDU_BY_DISK, NDU_BY_ASIZE, NDU_BY_ITEMS, NDU_BY_MTIME };

typedef struct {
    int one_fs, follow, kernfs, caches;      /* -x, -L, --exclude-kernfs, --exclude-caches */
    int extended;                            /* -e */
    int apparent, si, graph, percent, items, mtime, hidden, natural, dirs_first;
    int sort, descending;
    int style, theme;
    int confirm_quit, confirm_delete;
    int can_delete, can_shell, can_refresh;  /* -1: only with a scan */
    int progress;                            /* 0, 1 line, 2 screen; -1: as it fits */
    int slow;                                /* -q */
} ndu_options;

typedef struct { char *text; size_t len; int literal; } ndu_pattern;

/* The way into a directory that is open. */
typedef struct {
    int fd;                      /* -1: closed for now */
    dev_t here_dev; ino_t here_ino;  /* then: how to know it again */
    uint64_t dev;                /* of the item */
    size_t names, at, end;       /* its names in run->names, and the next one */
    size_t path;                 /* the length of the path without it */
} ndu_level;

typedef struct ndu_run ndu_run;
typedef struct {
    int (*item) (ndu_run *, const ndu_item *);   /* after a directory comes what is in it, */
    int (*leave) (ndu_run *);                    /* and then this; -1: run->err says why not */
} ndu_sink;

typedef struct { char *s; size_t n, cap; } ndu_buf;

struct ndu_run {
    ndu_options o;
    ndu_pattern *pattern;
    int npattern;

    /* where the source is */
    ndu_buf path;                /* the path of the item */
    size_t base;                 /* its first bytes that stand for the operand */
    const char *shown;           /* the operand as it was given, or NULL */
    ndu_level *level;
    int depth, cap, low;         /* the levels below LOW have their descriptor closed */
    uint64_t dev;                /* of the operand, for -x */
    ndu_buf names, dents;
    int64_t seen_items, seen_disk;
    int dedupe;                  /* set ndu_item.again, with the help of LINKS */
    ndu_links links;
    int err;                     /* errno of what ended it */
    const char *what;            /* and what it was, or NULL */
    int stop;                    /* the user or a signal ended it */
    int status;

    const ndu_sink *sink;

    /* the du listing */
    int apparent, total_only;
    int64_t *sum, total;         /* one sum for each directory on the way */
    int nsum, sumcap, no_row;

    /* the writer of saved scans */
    FILE *out;
    ndu_buf json;
    uint64_t *devs;              /* the same for the devices */
    int ndev, devcap;

    /* the tree */
    ndu_node *root, *into;       /* into: the directory that is being filled */
    ndu_arena *arenas;

    /* the screen */
    bls_win *w;
    int rows, cols, y, x, by, bx, color;
    int64_t next;                /* when to look for a key again, in ms */
    int64_t redraw;              /* and to draw the progress */
    int line;                    /* a progress line is on stderr */
    char last_error[256];        /* the last path that could not be read */
    unsigned tick;
    ndu_buf crop, tmp, where;

    /* the browser */
    int imported;
    ndu_node *dir, **list;
    int n, sel, top;
    int64_t max_disk, max_asize;
    int info, info_page, info_top;
    ndu_node **twin, *twins_of;  /* the other links of a file */
    int ntwin;
    char message[256];
    int leaving;                 /* asked whether to quit */
    int ignore_errors;
};

/* --- small things ------------------------------------------------------- */

static int64_t
ndu_plus (int64_t a, int64_t b)
{
    int64_t sum;
    if (__builtin_add_overflow (a, b, &sum))
        return b > 0 ? INT64_MAX : INT64_MIN;
    return sum;
}

/* Room for N more bytes and a NUL. */
static int
ndu_room (ndu_buf *b, size_t n)
{
    if (b->cap - b->n > n)
        return 0;
    size_t cap = b->cap ? b->cap : 256;
    while (cap - b->n <= n) {
        if (cap > SIZE_MAX / 2) { errno = ENOMEM; return -1; }
        cap *= 2;
    }
    char *s = realloc (b->s, cap);
    if (!s)
        return -1;
    b->s = s;
    b->cap = cap;
    return 0;
}

static int
ndu_add (ndu_buf *b, const void *s, size_t n)
{
    if (ndu_room (b, n) < 0)
        return -1;
    memcpy (b->s + b->n, s, n);
    b->n += n;
    b->s[b->n] = '\0';
    return 0;
}

static int
ndu_set (ndu_buf *b, const char *s)
{
    b->n = 0;
    return ndu_add (b, s, strlen (s));
}

static void
ndu_drop (ndu_buf *b)
{
    free (b->s);
    memset (b, 0, sizeof *b);
}

/* It cannot go on: errno, and what it was doing. */
static int
ndu_fail (ndu_run *r, const char *what)
{
    r->err = errno ? errno : EIO;
    r->what = what;
    return -1;
}

static int64_t
ndu_now (void)
{
    struct timespec t;
#ifdef CLOCK_MONOTONIC_COARSE
    if (clock_gettime (CLOCK_MONOTONIC_COARSE, &t) != 0)
#endif
        clock_gettime (CLOCK_MONOTONIC, &t);
    return (int64_t) t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* The value of (DEV, INO), NULL when it is new: set it then. No memory: NULL. */
static void **
ndu_link (ndu_links *t, uint64_t dev, uint64_t ino)
{
    if (t->n * 10 >= t->cap * 7) {
        size_t cap = t->cap ? t->cap * 2 : 256;
        ndu_slot *to = calloc (cap, sizeof *to);
        if (!to)
            return NULL;
        ndu_links old = *t;
        t->slot = to;
        t->cap = cap;
        t->n = 0;
        for (size_t i = 0; i < old.cap; i++)
            if (old.slot[i].value)
                *ndu_link (t, old.slot[i].dev, old.slot[i].ino) = old.slot[i].value;
        free (old.slot);
    }
    uint64_t h = (ino ^ dev * UINT64_C (0x9e3779b97f4a7c15)) * UINT64_C (0xff51afd7ed558ccd);
    size_t i = (h ^ h >> 32) & (t->cap - 1);
    while (t->slot[i].value) {
        if (t->slot[i].ino == ino && t->slot[i].dev == dev)
            return &t->slot[i].value;
        i = (i + 1) & (t->cap - 1);
    }
    t->slot[i].dev = dev;
    t->slot[i].ino = ino;
    t->n++;
    return &t->slot[i].value;
}

/* --- the path of the source --------------------------------------------- */

/* Go to NAME in the directory of the path; its length before, or -1. */
static ssize_t
ndu_enter (ndu_run *r, const char *name)
{
    size_t was = r->path.n;
    if ((was && r->path.s[was - 1] != '/' && ndu_add (&r->path, "/", 1) < 0)
        || ndu_add (&r->path, name, strlen (name)) < 0)
        return ndu_fail (r, NULL);
    return (ssize_t) was;
}

static void
ndu_cut (ndu_run *r, size_t len)
{
    r->path.n = len;
    r->path.s[len] = '\0';
}

/* The path as the user knows it: it begins with the operand as given. */
static const char *
ndu_shown (ndu_run *r)
{
    if (!r->shown)
        return r->path.s;
    const char *rest = r->path.s + r->base;
    size_t n = strlen (r->shown);
    while (*rest == '/')
        rest++;
    if (ndu_set (&r->tmp, r->shown) < 0
        || (*rest && n && r->shown[n - 1] != '/' && ndu_add (&r->tmp, "/", 1) < 0)
        || ndu_add (&r->tmp, rest, strlen (rest)) < 0)
        return r->path.s;
    return r->tmp.s;
}

/* A new level; its descriptor is FD, or -1 when the source has none. */
static ndu_level *
ndu_push (ndu_run *r, int fd)
{
    if (r->depth == r->cap) {
        int cap = r->cap ? r->cap * 2 : 32;
        ndu_level *to = realloc (r->level, (size_t) cap * sizeof *to);
        if (!to)
            return NULL;
        r->level = to;
        r->cap = cap;
    }
    ndu_level *l = &r->level[r->depth++];
    memset (l, 0, sizeof *l);
    l->fd = fd;
    return l;
}

/* Close the descriptor furthest from the current directory. */
static int
ndu_shed (ndu_run *r)
{
    struct stat st;
    if (r->low >= r->depth - 1)
        return 0;
    ndu_level *l = &r->level[r->low];
    if (fstat (l->fd, &st) != 0)
        return 0;
    l->here_dev = st.st_dev;
    l->here_ino = st.st_ino;
    close (l->fd);
    l->fd = -1;
    r->low++;
    return 1;
}

#define NDU_OPENDIR (O_RDONLY | O_DIRECTORY | O_NONBLOCK | O_CLOEXEC)

/* Open the directory NAME of the current one. It must not be a symbolic link:
   it was none when it was looked at. */
static int
ndu_down (ndu_run *r, const char *name)
{
    int fd;
    if (r->depth - r->low >= NDU_OPEN_MAX)
        ndu_shed (r);
    while ((fd = openat (r->level[r->depth - 1].fd, name, NDU_OPENDIR | O_NOFOLLOW)) < 0
           && (errno == EINTR || ((errno == EMFILE || errno == ENFILE) && ndu_shed (r))))
        if (bos_stopped ())
            break;
    if (fd < 0)
        return -1;
    if (!ndu_push (r, fd)) {
        close (fd);
        errno = ENOMEM;
        return -1;
    }
    return 0;
}

/* Back to the directory above, which must still be the same one. */
static int
ndu_up (ndu_run *r)
{
    ndu_level *l = &r->level[r->depth - 1], *above = l - 1;
    int rc = 0;
    if (r->depth > 1 && l->fd >= 0 && above->fd < 0) {
        struct stat st;
        above->fd = openat (l->fd, "..", NDU_OPENDIR);
        if (above->fd < 0)
            rc = -1;
        else if (fstat (above->fd, &st) != 0 || st.st_dev != above->here_dev
                 || st.st_ino != above->here_ino) {
            close (above->fd);
            above->fd = -1;
            errno = ESTALE;
            rc = -1;
        }
        r->low = r->depth - 2;
    }
    if (l->fd >= 0) {
        int saved = errno;
        close (l->fd);
        errno = saved;
    }
    r->depth--;
    return rc;
}

static void
ndu_close_levels (ndu_run *r)
{
    while (r->depth > 0)
        if (r->level[--r->depth].fd >= 0)
            close (r->level[r->depth].fd);
    r->low = 0;
}

static int ndu_progress (ndu_run *r);

/* One more item: 1 when the run is to end. */
static int
ndu_count (ndu_run *r, ndu_item *it)
{
    if (r->dedupe && it->flags & NDU_LINK) {
        void **was = ndu_link (&r->links, it->dev, it->ino);
        if (!was)
            return ndu_fail (r, NULL), 1;
        it->again = *was != NULL;
        *was = r;
    }
    r->seen_items++;
    if (!it->again)
        r->seen_disk = ndu_plus (r->seen_disk, it->disk);
    if (it->flags & NDU_ERR && r->o.progress > 0)
        snprintf (r->last_error, sizeof r->last_error, "%s", r->path.s);
    if (bos_stopped ())
        r->stop = 1;
    return r->stop || (r->o.progress > 0 && ndu_now () >= r->next && ndu_progress (r));
}

/* ====================================================================== */
/* Source: the scanner                                                    */
/* ====================================================================== */

static int
ndu_pattern_add (ndu_run *r, const char *text)
{
    if (r->npattern % 8 == 0) {
        ndu_pattern *to = realloc (r->pattern, (size_t) (r->npattern + 8) * sizeof *to);
        if (!to)
            return -1;
        r->pattern = to;
    }
    ndu_pattern *p = &r->pattern[r->npattern];
    if (!(p->text = strdup (text)))
        return -1;
    p->len = strlen (text);
    p->literal = !strpbrk (text, "*?[\\");
    r->npattern++;
    return 0;
}

/* One pattern per line; CR and LF at the end are dropped, empty lines skipped.
   Returns 0 or an errno value. */
static int
ndu_pattern_file (ndu_run *r, const char *file)
{
    FILE *f = strcmp (file, "-") ? fopen (file, "re") : stdin;
    if (!f)
        return errno;
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    int e = 0;
    errno = 0;
    while (!e && (len = getline (&line, &cap, f)) >= 0) {
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        if (len && ndu_pattern_add (r, line) < 0)
            e = ENOMEM;
    }
    if (!e && ferror (f))
        e = errno ? errno : EIO;
    free (line);
    if (f != stdin)
        fclose (f);
    return e;
}

/* A pattern leaves an item out when it matches its absolute path or the part of
   that after any '/': ".git" skips every .git, "*.o" every object file. */
static int
ndu_left_out (const ndu_run *r)
{
    const char *path = r->path.s;
    for (int i = 0; i < r->npattern; i++) {
        const ndu_pattern *p = &r->pattern[i];
        if (p->literal) {
            /* It can only be the end of the path. */
            if (p->len <= r->path.n && !memcmp (path + r->path.n - p->len, p->text, p->len)
                && (p->len == r->path.n || (p->len && path[r->path.n - p->len - 1] == '/')))
                return 1;
            continue;
        }
        if (!fnmatch (p->text, path, 0))
            return 1;
        for (const char *c = path; (c = strchr (c, '/')); c++)
            if (c[1] && c[1] != '/' && !fnmatch (p->text, c + 1, 0))
                return 1;
    }
    return 0;
}

/* A directory whose CACHEDIR.TAG says that all in it can be made again
   (https://bford.info/cachedir/). */
static int
ndu_is_cache (int dir)
{
    static const char tag[] = "Signature: 8a477f597d28d172789f06886806bc55";
    char text[sizeof tag - 1];
    size_t n = 0;
    ssize_t got;
    int fd = openat (dir, "CACHEDIR.TAG", O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    if (fd < 0)
        return 0;
    while (n < sizeof text && (got = read (fd, text + n, sizeof text - n)) > 0)
        n += (size_t) got;
    close (fd);
    return n == sizeof text && !memcmp (text, tag, n);
}

/* The filesystems that hold no files but views of the kernel, by the f_type
   that statfs(2) lists for them. */
static int
ndu_is_kernfs (int dir)
{
    static const uint32_t types[] = {
        0x42494e4d,     /* binfmt_misc */
        0xcafe4a11,     /* bpf */
        0x0027e0eb,     /* cgroup */
        0x63677270,     /* cgroup2 */
        0x64626720,     /* debugfs */
        0x1cd1,         /* devpts */
        0x9fa0,         /* proc */
        0x6165676c,     /* pstore */
        0x73636673,     /* securityfs */
        0xf97cff8c,     /* selinux */
        0x62656572,     /* sysfs */
        0x74726163,     /* tracefs */
    };
    struct statfs fs;
    if (fstatfs (dir, &fs) != 0)
        return 0;
    for (size_t i = 0; i < sizeof types / sizeof *types; i++)
        if ((uint32_t) fs.f_type == types[i])
            return 1;
    return 0;
}

struct ndu_dirent {                 /* linux_dirent64, getdents64(2) */
    uint64_t ino;
    int64_t off;
    uint16_t len;
    uint8_t type;
    char name[];
};

/* All names in the current directory, before anything is done with them: it need
   not stay open while its subdirectories are read. 0, or errno when some may be
   missing. */
static int
ndu_read_names (ndu_run *r)
{
    ndu_level *l = &r->level[r->depth - 1];
    int e = 0;
    l->names = l->at = l->end = r->names.n;
    if (!r->dents.s && ndu_room (&r->dents, 65535) < 0)
        return ENOMEM;
    while (!e) {
        long got = syscall (SYS_getdents64, l->fd, r->dents.s, r->dents.cap);
        if (got < 0 && errno == EINTR && !bos_stopped ())
            continue;
        if (got <= 0) {
            e = got < 0 ? errno : 0;
            break;
        }
        for (long at = 0; at < got; ) {
            const struct ndu_dirent *d = (const void *) (r->dents.s + at);
            const char *s = d->name;
            at += d->len;
            if (s[0] == '.' && (!s[1] || (s[1] == '.' && !s[2])))
                continue;
            if (ndu_add (&r->names, s, strlen (s) + 1) < 0) {
                e = ENOMEM;
                break;
            }
        }
    }
    l->end = r->names.n;
    return e;
}

static void
ndu_from_stat (ndu_item *it, const struct stat *st)
{
    it->flags |= NDU_EXT;
    if (S_ISDIR (st->st_mode))
        it->flags |= NDU_DIR;
    else {
        if (S_ISREG (st->st_mode))
            it->flags |= NDU_REG;
        if (st->st_nlink > 1)
            it->flags |= NDU_LINK;
    }
    it->disk = (int64_t) st->st_blocks * 512;
    it->asize = st->st_size;
    it->dev = st->st_dev;
    it->ino = st->st_ino;
    it->nlink = st->st_nlink;
    it->uid = st->st_uid;
    it->gid = st->st_gid;
    it->mode = st->st_mode;
    it->mtime = st->st_mtime;
}

/* Look at NAME in the current directory. A directory that is to be read is the
   current one afterwards, with its names: then 1. */
static int
ndu_look (ndu_run *r, const char *name, ndu_item *it)
{
    ndu_level *l = &r->level[r->depth - 1];
    struct stat st, to;
    int here = l->fd, on_top = r->depth == 1;
    uint64_t dev = l->dev;

    if (r->npattern && ndu_left_out (r)) {
        it->flags = NDU_PATTERN;            /* not examined at all */
        return 0;
    }
    if (fstatat (here, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        it->flags = NDU_ERR;
        it->err = errno;
        it->dev = dev;
        return 0;
    }
    if (r->o.follow && S_ISLNK (st.st_mode) && fstatat (here, name, &to, 0) == 0
        && !S_ISDIR (to.st_mode))
        st = to;
    ndu_from_stat (it, &st);
    if (r->o.one_fs && it->dev != r->dev) {
        it->flags |= NDU_OTHERFS;
        it->disk = it->asize = 0;
    }
    if ((it->flags & (NDU_DIR | NDU_OTHERFS)) != NDU_DIR)
        return 0;
    if (ndu_down (r, name) < 0) {
        it->flags |= NDU_ERR;
        it->err = errno;
        return 0;
    }
    l = &r->level[r->depth - 1];
    l->dev = it->dev;
    /* All directories of a filesystem have its type. */
    if (r->o.kernfs && (on_top || it->dev != dev) && ndu_is_kernfs (l->fd))
        it->flags |= NDU_KERNFS;
    else if (r->o.caches && ndu_is_cache (l->fd))
        it->flags |= NDU_PATTERN;
    if (it->flags & NDU_LEFT_OUT) {
        it->disk = it->asize = 0;
        if (ndu_up (r) < 0)
            return ndu_fail (r, "cannot go back to the directory above");
        return 0;
    }
    if ((it->err = ndu_read_names (r)))
        it->flags |= NDU_ERR;
    return 1;
}

/* Scan the directory that is open as FD; run->path is its path and NAME the name
   the sink gets. FD is closed. */
static int
ndu_scan (ndu_run *r, int fd, const struct stat *st, const char *name)
{
    ndu_item it = { .name = name };
    ndu_from_stat (&it, st);
    r->dev = it.dev;
    r->low = 0;
    r->names.n = 0;
    if (!ndu_push (r, fd)) {
        close (fd);
        return ndu_fail (r, NULL);
    }
    r->level[0].dev = it.dev;
    if ((it.err = ndu_read_names (r)))
        it.flags |= NDU_ERR;
    if (ndu_count (r, &it) || r->sink->item (r, &it) < 0)
        return -1;
    for (;;) {
        ndu_level *l = &r->level[r->depth - 1];
        if (l->at == l->end) {
            size_t was = l->path;
            r->names.n = l->names;
            if (r->sink->leave (r) < 0)
                return -1;
            if (r->depth == 1)
                break;
            if (ndu_up (r) < 0)
                return ndu_fail (r, "cannot go back to the directory above");
            ndu_cut (r, was);
            continue;
        }
        const char *next = r->names.s + l->at;
        l->at += strlen (next) + 1;
        ssize_t was = ndu_enter (r, next);
        if (was < 0)
            return -1;
        /* The names move when more are read: the path has this one as well. */
        size_t at = r->path.n - strlen (next);
        memset (&it, 0, sizeof it);
        int into = ndu_look (r, r->path.s + at, &it);
        if (into < 0)
            return -1;
        it.name = r->path.s + at;
        if (ndu_count (r, &it) || r->sink->item (r, &it) < 0)
            return -1;
        if (into)
            r->level[r->depth - 1].path = (size_t) was;
        else {
            if (it.flags & NDU_DIR && r->sink->leave (r) < 0)
                return -1;
            ndu_cut (r, (size_t) was);
        }
    }
    ndu_close_levels (r);
    return 0;
}

/* ====================================================================== */
/* Source: a saved scan                                                   */
/* ====================================================================== */
/* The format (major version 1, minor version 2):
     [1,2,{"progname":...,"progver":...,"timestamp":N},
     [{ROOT INFO},ITEM,...]]
   A directory is an array whose first element is its information, followed by its
   items; any other item is only the information. The sizes are the item's own:
   name, asize, dsize, dev (when it is not that of the directory), ino, hlnkc and
   nlink of a file with several links, read_error, notreg, excluded, and with -e
   uid, gid, mode and mtime. A reader ignores the keys it does not know. */

static const struct { const char *name; unsigned flag; } ndu_reasons[] = {
    { "pattern", NDU_PATTERN }, { "otherfs", NDU_OTHERFS }, { "othfs", NDU_OTHERFS },
    { "kernfs", NDU_KERNFS }, { "frmlnk", NDU_FRMLNK }, { NULL, NDU_PATTERN }
};

/* A strict reader of JSON that holds only a part of the file, or all of it when
   the file has to be read twice and cannot be: KEEP. */
typedef struct {
    int fd, keep, eof, rerr;
    unsigned char *b;
    size_t n, i, cap;
    size_t line, col;            /* of b[0], from 1 and from 0 */
    const char *err;             /* the first error, and where it was */
    size_t err_line, err_col;
    ndu_buf key, text, name;
} ndu_in;

static void
ndu_in_where (const ndu_in *j, size_t *line, size_t *col)
{
    *line = j->line;
    *col = j->col;
    for (size_t k = 0; k < j->i; k++)
        if (j->b[k] == '\n') {
            ++*line;
            *col = 0;
        } else
            ++*col;
}

static int
ndu_bad (ndu_in *j, const char *msg)
{
    if (!j->err) {
        j->err = msg;
        ndu_in_where (j, &j->err_line, &j->err_col);
    }
    return -1;
}

/* More input behind b[n]: 0 at the end. */
static int
ndu_in_more (ndu_in *j)
{
    if (j->eof)
        return 0;
    if (!j->keep) {
        ndu_in_where (j, &j->line, &j->col);
        j->i = j->n = 0;
    }
    if (j->n == j->cap) {
        size_t cap = j->cap ? j->cap * 2 : 65536;
        unsigned char *to = realloc (j->b, cap);
        if (!to) {
            j->rerr = ENOMEM;
            j->eof = 1;
            return 0;
        }
        j->b = to;
        j->cap = cap;
    }
    ssize_t got;
    while ((got = bos_read (j->fd, j->b + j->n, j->cap - j->n)) < 0 && errno == EINTR
           && !bos_stopped ())
        ;
    if (got <= 0) {
        if (got < 0)
            j->rerr = errno;
        j->eof = 1;
        return 0;
    }
    j->n += (size_t) got;
    return 1;
}

/* The next byte, which stays there, or -1. */
static inline int
ndu_byte (ndu_in *j)
{
    return j->i < j->n || ndu_in_more (j) ? j->b[j->i] : -1;
}

/* The same after white space. */
static int
ndu_peek (ndu_in *j)
{
    int c;
    while ((c = ndu_byte (j)) == ' ' || c == '\t' || c == '\n' || c == '\r')
        j->i++;
    return c;
}

static int
ndu_expect (ndu_in *j, int c, const char *msg)
{
    if (ndu_peek (j) != c)
        return ndu_bad (j, msg);
    j->i++;
    return 0;
}

static int
ndu_word (ndu_in *j, const char *word)
{
    for (; *word; word++, j->i++)
        if (ndu_byte (j) != *word)
            return ndu_bad (j, "invalid JSON value");
    return 0;
}

static int
ndu_hex4 (ndu_in *j, unsigned *v)
{
    *v = 0;
    for (int k = 0; k < 4; k++, j->i++) {
        int c = ndu_byte (j), d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return ndu_bad (j, "invalid \\u escape");
        *v = *v * 16 + (unsigned) d;
    }
    return 0;
}

static size_t
ndu_encode (uint32_t u, char *o)
{
    if (u < 0x80) { o[0] = (char) u; return 1; }
    if (u < 0x800) { o[0] = (char) (0xc0 | u >> 6); o[1] = (char) (0x80 | (u & 0x3f)); return 2; }
    if (u < 0x10000) {
        o[0] = (char) (0xe0 | u >> 12); o[1] = (char) (0x80 | (u >> 6 & 0x3f));
        o[2] = (char) (0x80 | (u & 0x3f)); return 3;
    }
    o[0] = (char) (0xf0 | u >> 18); o[1] = (char) (0x80 | (u >> 12 & 0x3f));
    o[2] = (char) (0x80 | (u >> 6 & 0x3f)); o[3] = (char) (0x80 | (u & 0x3f)); return 4;
}

/* A string, into TEXT when that is not NULL: then without NUL bytes, as names
   are C strings. Bytes from 0x80 are taken as they are, as they are written. */
static int
ndu_string (ndu_in *j, ndu_buf *text)
{
    if (ndu_expect (j, '"', "expected string") < 0)
        return -1;
    if (text && ndu_set (text, "") < 0)
        return ndu_bad (j, "out of memory");
    for (;;) {
        int c = ndu_byte (j);
        if (c < 0)
            return ndu_bad (j, "unterminated string");
        if (c == '"') {
            j->i++;
            return 0;
        }
        if (c < 0x20)
            return ndu_bad (j, "control character in string");
        if (c != '\\') {
            size_t from = j->i;
            while (j->i < j->n && (c = j->b[j->i]) != '"' && c != '\\' && c >= 0x20)
                j->i++;
            if (text && ndu_add (text, j->b + from, j->i - from) < 0)
                return ndu_bad (j, "out of memory");
            continue;
        }
        j->i++;
        c = ndu_byte (j);
        static const char plain[] = "\"\\/bfnrt", means[] = "\"\\/\b\f\n\r\t";
        const char *known = c > 0 ? strchr (plain, c) : NULL;
        char out[4];
        size_t n = 1;
        if (known)
            out[0] = means[known - plain];
        else if (c != 'u')
            return ndu_bad (j, c < 0 ? "unterminated string" : "invalid escape in string");
        j->i++;
        if (!known) {
            unsigned u, low;
            if (ndu_hex4 (j, &u) < 0)
                return -1;
            uint32_t cp = u;
            if (u >= 0xd800 && u <= 0xdfff) {
                if (u >= 0xdc00 || ndu_byte (j) != '\\' || (j->i++, ndu_byte (j)) != 'u')
                    return ndu_bad (j, "unpaired surrogate");
                j->i++;
                if (ndu_hex4 (j, &low) < 0)
                    return -1;
                if (low < 0xdc00 || low > 0xdfff)
                    return ndu_bad (j, "unpaired surrogate");
                cp = 0x10000 + ((u - 0xd800) << 10) + (low - 0xdc00);
            }
            if (!cp && text)
                return ndu_bad (j, "NUL byte in name");
            n = ndu_encode (cp, out);
        }
        if (text && ndu_add (text, out, n) < 0)
            return ndu_bad (j, "out of memory");
    }
}

/* An integer from 0 with at most 63 bits. */
static int
ndu_int (ndu_in *j, uint64_t *v)
{
    int c = ndu_peek (j);
    if (c < '0' || c > '9')
        return ndu_bad (j, "expected a non-negative integer");
    for (*v = 0; (c = ndu_byte (j)) >= '0' && c <= '9'; j->i++) {
        unsigned d = (unsigned) c - '0';
        if (*v > (INT64_MAX - (uint64_t) d) / 10)
            return ndu_bad (j, "integer out of range");
        *v = *v * 10 + d;
    }
    return c == '.' || c == 'e' || c == 'E' ? ndu_bad (j, "expected a non-negative integer") : 0;
}

static int
ndu_flag (ndu_in *j, unsigned *flags, unsigned flag)
{
    int c = ndu_peek (j);
    if (c != 't' && c != 'f')
        return ndu_bad (j, "expected true or false");
    *flags = c == 't' ? *flags | flag : *flags & ~flag;
    return ndu_word (j, c == 't' ? "true" : "false");
}

/* Any value: that of a key that is not known here. */
static int
ndu_skip (ndu_in *j, int depth)
{
    if (depth > NDU_MAX_NESTING)
        return ndu_bad (j, "nesting too deep");
    int c = ndu_peek (j);
    switch (c) {
    case '"': return ndu_string (j, NULL);
    case 't': return ndu_word (j, "true");
    case 'f': return ndu_word (j, "false");
    case 'n': return ndu_word (j, "null");
    case '{': case '[': {
        int close = c + 2;                  /* '}' and ']' in ASCII */
        j->i++;
        if (ndu_peek (j) == close) {
            j->i++;
            return 0;
        }
        for (;; j->i++) {
            if (c == '{' && (ndu_string (j, NULL) < 0 || ndu_expect (j, ':', "expected ':'") < 0))
                return -1;
            if (ndu_skip (j, depth + 1) < 0)
                return -1;
            int d = ndu_peek (j);
            if (d == close) {
                j->i++;
                return 0;
            }
            if (d != ',')
                return ndu_bad (j, c == '{' ? "expected ',' or '}'" : "expected ',' or ']'");
        }
    }
    default: {
        int digits = 0;
        if (c == '-')
            j->i++;
        for (; (c = ndu_byte (j)) > 0 && strchr ("0123456789.eE+-", c); j->i++)
            digits = 1;
        return digits ? 0 : ndu_bad (j, "invalid JSON value");
    }
    }
}

/* The information on an item; its name is in in->name. */
static int
ndu_info (ndu_in *j, ndu_item *it)
{
    int named = 0;
    if (ndu_expect (j, '{', "expected item information object") < 0)
        return -1;
    if (ndu_peek (j) == '}')
        return ndu_bad (j, "no name field in item information object");
    for (;; j->i++) {
        if (ndu_string (j, &j->key) < 0 || ndu_expect (j, ':', "expected ':'") < 0)
            return -1;
        const char *key = j->key.s;
        uint64_t v = 0, *to = NULL;
        unsigned flag = 0;
        int rc;
        if (!strcmp (key, "name")) {
            rc = ndu_string (j, &j->name);
            named = 1;
        } else if (!strcmp (key, "asize")) {
            rc = ndu_int (j, &v);
            it->asize = (int64_t) v;
        } else if (!strcmp (key, "dsize")) {
            rc = ndu_int (j, &v);
            it->disk = (int64_t) v;
        } else if (!strcmp (key, "mtime")) {
            rc = ndu_int (j, &v);
            it->mtime = (int64_t) v;
            it->flags |= NDU_MTIME;
        } else if (!strcmp (key, "read_error"))
            rc = ndu_flag (j, &it->flags, NDU_ERR);
        else if (!strcmp (key, "hlnkc"))
            rc = ndu_flag (j, &it->flags, NDU_LINK);
        else if (!strcmp (key, "notreg")) {
            unsigned not = 0;
            rc = ndu_flag (j, &not, NDU_REG);
            it->flags &= ~not;
        } else if (!strcmp (key, "excluded")) {
            if ((rc = ndu_string (j, &j->text)) == 0) {
                int k = 0;
                while (ndu_reasons[k].name && strcmp (ndu_reasons[k].name, j->text.s))
                    k++;
                it->flags = (it->flags & ~NDU_LEFT_OUT) | ndu_reasons[k].flag;
            }
        } else if (!strcmp (key, "dev")) to = &it->dev;
        else if (!strcmp (key, "ino")) to = &it->ino;
        else if (!strcmp (key, "nlink")) to = &it->nlink;
        else if (!strcmp (key, "uid")) to = &it->uid, flag = NDU_UID;
        else if (!strcmp (key, "gid")) to = &it->gid, flag = NDU_GID;
        else if (!strcmp (key, "mode")) to = &it->mode, flag = NDU_MODE;
        else
            rc = ndu_skip (j, 0);
        if (to) {
            rc = ndu_int (j, to);
            it->flags |= flag;
        }
        if (rc < 0)
            return -1;
        int d = ndu_peek (j);
        if (d == '}')
            break;
        if (d != ',')
            return ndu_bad (j, "expected ',' or '}'");
    }
    if (!named)
        return ndu_bad (j, "no name field in item information object");
    j->i++;
    if (it->nlink > 1)
        it->flags |= NDU_LINK;
    if (it->flags & NDU_DIR)
        it->flags &= ~(NDU_LINK | NDU_REG);
    it->name = j->name.s;
    return 0;
}

/* Hand all items of the file to the sink. in->err, or run->err, says why not. */
static int
ndu_load (ndu_run *r, ndu_in *j)
{
    uint64_t major, minor;
    if (ndu_expect (j, '[', "expected JSON array") < 0 || ndu_int (j, &major) < 0)
        return -1;
    if (major != 1)
        return ndu_bad (j, "incompatible major format version");
    if (ndu_expect (j, ',', "expected ','") < 0 || ndu_int (j, &minor) < 0
        || ndu_expect (j, ',', "expected ','") < 0)
        return -1;
    if (ndu_peek (j) != '{')
        return ndu_bad (j, "expected metadata object");
    if (ndu_skip (j, 0) < 0 || ndu_expect (j, ',', "expected ','") < 0)
        return -1;
    if (ndu_peek (j) != '[')
        return ndu_bad (j, "top-level item must be a directory");

    do {
        ndu_item it = { .flags = NDU_REG };
        int c = ndu_peek (j);
        ssize_t was = 0;
        if (c != '[' && c != '{')
            return ndu_bad (j, "expected item");
        if (c == '[') {
            it.flags = NDU_DIR;
            j->i++;
        }
        if (r->depth)
            it.dev = r->level[r->depth - 1].dev;
        if (ndu_info (j, &it) < 0)
            return -1;
        if (r->depth)
            was = ndu_enter (r, it.name);
        else if (ndu_set (&r->path, it.name) < 0)
            was = ndu_fail (r, NULL);
        if (was < 0 || ndu_count (r, &it) || r->sink->item (r, &it) < 0)
            return -1;
        if (c == '[') {
            ndu_level *l = ndu_push (r, -1);
            if (!l)
                return ndu_fail (r, NULL);
            l->dev = it.dev;
            l->path = (size_t) was;
        } else
            ndu_cut (r, (size_t) was);
        /* What is complete now? */
        while (r->depth && (c = ndu_peek (j)) == ']') {
            j->i++;
            if (r->sink->leave (r) < 0)
                return -1;
            r->depth--;
            ndu_cut (r, r->level[r->depth].path);
        }
        if (r->depth && ndu_expect (j, ',', "expected ',' or ']'") < 0)
            return -1;
    } while (r->depth);

    if (ndu_expect (j, ']', "expected ']'") < 0)
        return -1;
    return ndu_peek (j) == -1 ? 0 : ndu_bad (j, "trailing data after export");
}

/* ====================================================================== */
/* Sink: nothing, to check a saved scan before the first line of output   */
/* ====================================================================== */

static int ndu_none_item (ndu_run *r, const ndu_item *it) { (void) r; (void) it; return 0; }
static int ndu_none_leave (ndu_run *r) { (void) r; return 0; }
static const ndu_sink ndu_none = { ndu_none_item, ndu_none_leave };

/* ====================================================================== */
/* Sink: the listing of du                                                */
/* ====================================================================== */

static int
ndu_du_item (ndu_run *r, const ndu_item *it)
{
    int64_t own = it->again ? 0 : !r->apparent ? it->disk : it->flags & NDU_DIR ? 0 : it->asize;
    if (it->err) {
        builtin_error ("%s: %s", ndu_shown (r), strerror (it->err));
        r->status = EXECUTION_FAILURE;
    }
    if (!(it->flags & NDU_DIR)) {
        r->sum[r->nsum - 1] = ndu_plus (r->sum[r->nsum - 1], own);
        return 0;
    }
    /* A skipped directory is followed immediately by its leave event.
       A name skipped before stat has no such event. It must not hide
       the row for its parent, even when it is the last name there. */
    r->no_row = (it->flags & NDU_LEFT_OUT) && !r->imported;
    if (r->nsum == r->sumcap) {
        int cap = r->sumcap ? r->sumcap * 2 : 64;
        int64_t *to = realloc (r->sum, (size_t) cap * sizeof *to);
        if (!to)
            return ndu_fail (r, NULL);
        r->sum = to;
        r->sumcap = cap;
    }
    r->sum[r->nsum++] = own;
    return 0;
}

static int
ndu_du_leave (ndu_run *r)
{
    int64_t sum = r->sum[--r->nsum];
    if (r->nsum)
        r->sum[r->nsum - 1] = ndu_plus (r->sum[r->nsum - 1], sum);
    else
        r->total = sum;
    int row = !r->total_only && !r->no_row;
    r->no_row = 0;
    if (row && printf ("%lld\t%s\n", (long long) sum, ndu_shown (r)) < 0)
        return ndu_fail (r, "write error");
    return 0;
}

static const ndu_sink ndu_du = { ndu_du_item, ndu_du_leave };

/* ====================================================================== */
/* Sink: a saved scan                                                     */
/* ====================================================================== */

static int
ndu_out_flush (ndu_run *r)
{
    errno = 0;
    size_t n = r->json.n;
    r->json.n = 0;
    return n && fwrite (r->json.s, 1, n, r->out) != n ? ndu_fail (r, "write error") : 0;
}

/* The buffer always has room for what one item needs besides its name. */
static void
ndu_out (ndu_run *r, const char *s)
{
    size_t n = strlen (s);
    memcpy (r->json.s + r->json.n, s, n);
    r->json.n += n;
}

static void
ndu_out_int (ndu_run *r, const char *key, uint64_t v)
{
    char digits[24], *p = digits + sizeof digits - 1;
    *p = '\0';
    do
        *--p = (char) ('0' + v % 10);
    while (v /= 10);
    ndu_out (r, key);
    ndu_out (r, p);
}

static int
ndu_out_name (ndu_run *r, const char *s)
{
    static const char hex[] = "0123456789abcdef";
    size_t n = strlen (s);
    if (n > (SIZE_MAX - 1024) / 6 || ndu_room (&r->json, n * 6 + 1024) < 0)
        return ndu_fail (r, NULL);
    char *o = r->json.s + r->json.n;
    for (; *s; s++) {
        unsigned char c = (unsigned char) *s;
        const char *short_form = c == '"' ? "\\\"" : c == '\\' ? "\\\\" : c == '\n' ? "\\n"
            : c == '\r' ? "\\r" : c == '\b' ? "\\b" : c == '\t' ? "\\t" : c == '\f' ? "\\f" : NULL;
        if (short_form) {
            *o++ = short_form[0];
            *o++ = short_form[1];
        } else if (c < 0x20 || c == 0x7f) {
            memcpy (o, "\\u00", 4);
            o[4] = hex[c >> 4];
            o[5] = hex[c & 15];
            o += 6;
        } else
            *o++ = (char) c;
    }
    r->json.n = (size_t) (o - r->json.s);
    return 0;
}

static int
ndu_json_item (ndu_run *r, const ndu_item *it)
{
    if (r->json.n >= 65536 && ndu_out_flush (r) < 0)
        return -1;
    if (ndu_room (&r->json, 1024) < 0)
        return ndu_fail (r, NULL);
    if (!r->ndev) {
        ndu_out_int (r, "[1,2,{\"progname\":\"ncdu\",\"progver\":\"" NDU_VERSION "\",\"timestamp\":",
                     (uint64_t) time (NULL));
        ndu_out (r, "}");
    }
    ndu_out (r, it->flags & NDU_DIR ? ",\n[{\"name\":\"" : ",\n{\"name\":\"");
    if (ndu_out_name (r, it->name) < 0)
        return -1;
    ndu_out (r, "\"");
    if (it->asize > 0)
        ndu_out_int (r, ",\"asize\":", (uint64_t) it->asize);
    if (it->disk > 0)
        ndu_out_int (r, ",\"dsize\":", (uint64_t) it->disk);
    if (it->dev != (r->ndev ? r->devs[r->ndev - 1] : 0))
        ndu_out_int (r, ",\"dev\":", it->dev);
    if (r->o.extended) {
        if (it->flags & NDU_UID)
            ndu_out_int (r, ",\"uid\":", it->uid);
        if (it->flags & NDU_GID)
            ndu_out_int (r, ",\"gid\":", it->gid);
        if (it->flags & NDU_MODE)
            ndu_out_int (r, ",\"mode\":", it->mode);
        /* The format has no negative numbers: a time before 1970 becomes 0. */
        if (it->flags & NDU_MTIME)
            ndu_out_int (r, ",\"mtime\":", it->mtime > 0 ? (uint64_t) it->mtime : 0);
    }
    if (it->flags & NDU_LINK) {
        ndu_out_int (r, ",\"ino\":", it->ino);
        ndu_out (r, ",\"hlnkc\":true");
        if (it->nlink > 1)
            ndu_out_int (r, ",\"nlink\":", it->nlink);
    }
    if (it->flags & NDU_ERR)
        ndu_out (r, ",\"read_error\":true");
    if (!(it->flags & (NDU_DIR | NDU_REG | NDU_ERR | NDU_LEFT_OUT)))
        ndu_out (r, ",\"notreg\":true");
    for (int k = 0; ndu_reasons[k].name; k++)
        if (it->flags & ndu_reasons[k].flag) {
            ndu_out (r, ",\"excluded\":\"");
            ndu_out (r, ndu_reasons[k].name);
            ndu_out (r, "\"");
            break;
        }
    ndu_out (r, "}");
    if (it->flags & NDU_DIR) {
        if (r->ndev == r->devcap) {
            int cap = r->devcap ? r->devcap * 2 : 64;
            uint64_t *to = realloc (r->devs, (size_t) cap * sizeof *to);
            if (!to)
                return ndu_fail (r, NULL);
            r->devs = to;
            r->devcap = cap;
        }
        r->devs[r->ndev++] = it->dev;
    }
    return 0;
}

static int
ndu_json_leave (ndu_run *r)
{
    if (ndu_room (&r->json, 2) < 0)
        return ndu_fail (r, NULL);
    ndu_out (r, --r->ndev ? "]" : "]]");
    return r->ndev || (ndu_out_flush (r) == 0 && fflush (r->out) == 0) ? 0
         : ndu_fail (r, "write error");
}

static const ndu_sink ndu_json = { ndu_json_item, ndu_json_leave };

/* ====================================================================== */
/* Sink: the tree                                                         */
/* ====================================================================== */

static ndu_dirpart *
ndu_dir (const ndu_node *n)
{
    return n->flags & NDU_DIR ? (ndu_dirpart *) (n + 1) : NULL;
}

static ndu_linkpart *
ndu_links_of (const ndu_node *n)
{
    return n->flags & NDU_LINK ? (ndu_linkpart *) (n + 1) : NULL;
}

static size_t
ndu_ext_at (unsigned flags)
{
    return sizeof (ndu_node) + (flags & NDU_DIR ? sizeof (ndu_dirpart)
                                : flags & NDU_LINK ? sizeof (ndu_linkpart) : 0);
}

static ndu_extpart *
ndu_ext (const ndu_node *n)
{
    return n->flags & NDU_EXT ? (ndu_extpart *) ((char *) n + ndu_ext_at (n->flags)) : NULL;
}

static size_t
ndu_name_at (unsigned flags)
{
    return flags & (NDU_DIR | NDU_LINK | NDU_EXT)
        ? ndu_ext_at (flags) + (flags & NDU_EXT ? sizeof (ndu_extpart) : 0)
        : offsetof (ndu_node, mode) + sizeof (uint16_t);
}

static char *
ndu_name (const ndu_node *n)
{
    return (char *) n + ndu_name_at (n->flags);
}

static ndu_node *
ndu_first (const ndu_node *n)
{
    return n->flags & NDU_DIR ? ndu_dir (n)->first : NULL;
}

/* A new arena in front, which the next items go to. */
static int
ndu_arena_new (ndu_run *r)
{
    ndu_arena *a = calloc (1, sizeof *a);
    if (!a)
        return -1;
    a->next = r->arenas;
    r->arenas = a;
    return 0;
}

static void
ndu_arena_free (ndu_arena *a)
{
    for (ndu_block *b = a->blocks, *next; b; b = next) {
        next = b->next;
        free (b);
    }
    free (a);
}

static void *
ndu_alloc (ndu_arena *a, size_t size)
{
    size = (size + 7) & ~(size_t) 7;
    if (a->left < size) {
        size_t all = size > 65536 ? size : 262144 - 64;
        ndu_block *b = malloc (sizeof *b + all);
        if (!b)
            return NULL;
        b->next = a->blocks;
        a->blocks = b;
        a->at = (char *) (b + 1);
        a->left = all;
    }
    void *p = a->at;
    a->at += size;
    a->left -= size;
    return p;
}

static int
ndu_tree_item (ndu_run *r, const ndu_item *it)
{
    unsigned flags = r->o.extended ? it->flags : it->flags & ~NDU_EXT;
    size_t at = ndu_name_at (flags), len = strlen (it->name) + 1;
    ndu_node *n = ndu_alloc (r->arenas, at + len);
    if (!n)
        return ndu_fail (r, NULL);
    n->parent = r->into;
    n->next = NULL;
    n->disk = it->disk;
    n->asize = it->asize;
    n->flags = (uint16_t) flags;
    n->mode = (uint16_t) it->mode;
    memcpy ((char *) n + at, it->name, len);
    if (ndu_ext (n)) {
        ndu_ext (n)->mtime = it->mtime;
        ndu_ext (n)->uid = (uint32_t) it->uid;
        ndu_ext (n)->gid = (uint32_t) it->gid;
    }
    if (ndu_links_of (n)) {
        ndu_links_of (n)->dev = it->dev;
        ndu_links_of (n)->ino = it->ino;
        ndu_links_of (n)->nlink = (uint32_t) it->nlink;
    }
    if (r->into) {
        n->next = ndu_dir (r->into)->first;
        ndu_dir (r->into)->first = n;
    } else
        r->root = r->arenas->root = n;
    if (flags & NDU_DIR) {
        *ndu_dir (n) = (ndu_dirpart) { .disk = it->disk, .asize = it->asize, .mtime = it->mtime };
        r->into = n;
    }
    return 0;
}

static int
ndu_tree_leave (ndu_run *r)
{
    r->into = r->into->parent;
    return 0;
}

static const ndu_sink ndu_tree = { ndu_tree_item, ndu_tree_leave };

/* The totals of all directories, from the root in one walk.

   A file with several links counts once in each directory that has one of them
   below it. The walk meets the links one after the other, and of all links before
   this one the last has the closest common directory with it: everything from
   there up has counted the file, and nothing below it has. So it is counted like
   any other file and taken off again in that directory. */
static int
ndu_recount (ndu_node *root)
{
    ndu_links seen = { 0 };
    ndu_node *n = root;
    for (;;) {
        ndu_dirpart *d = ndu_dir (n);
        if (d) {
            n->disk = d->disk;
            n->asize = d->asize;
            n->flags = (uint16_t) ((n->flags & ~NDU_SUBERR) | NDU_OPEN);
            d->items = 0;
            if (ndu_ext (n))
                ndu_ext (n)->mtime = d->mtime;
            if (d->first) {
                n = d->first;
                continue;
            }
        } else if (n->flags & NDU_LINK) {
            void **was = ndu_link (&seen, ndu_links_of (n)->dev, ndu_links_of (n)->ino);
            if (!was) {
                free (seen.slot);
                return -1;
            }
            if (*was) {
                ndu_node *common = ((ndu_node *) *was)->parent;
                while (!(common->flags & NDU_OPEN))
                    common = common->parent;
                common->disk = ndu_plus (common->disk, -n->disk);
                common->asize = ndu_plus (common->asize, -n->asize);
            }
            *was = n;
        }
        /* N is complete. */
        for (;;) {
            ndu_node *p = n->parent;
            n->flags &= (uint16_t) ~NDU_OPEN;
            if (n == root) {
                free (seen.slot);
                return 0;
            }
            p->disk = ndu_plus (p->disk, n->disk);
            p->asize = ndu_plus (p->asize, n->asize);
            ndu_dir (p)->items += 1 + (ndu_dir (n) ? ndu_dir (n)->items : 0);
            if (n->flags & (NDU_ERR | NDU_SUBERR))
                p->flags |= NDU_SUBERR;
            if (ndu_ext (n) && ndu_ext (p) && ndu_ext (p)->mtime < ndu_ext (n)->mtime)
                ndu_ext (p)->mtime = ndu_ext (n)->mtime;
            if (n->next) {
                n = n->next;
                break;
            }
            n = p;
        }
    }
}

/* Where the tree refers to N. */
static ndu_node **
ndu_place (ndu_run *r, ndu_node *n)
{
    ndu_node **p = n->parent ? &ndu_dir (n->parent)->first : &r->root;
    while (*p != n)
        p = &(*p)->next;
    return p;
}

/* Free the arenas of scans that began in OLD, which is no longer in the tree. */
static void
ndu_forget (ndu_run *r, const ndu_node *old)
{
    ndu_arena *gone = NULL;
    for (ndu_arena **p = &r->arenas; *p; ) {
        ndu_arena *a = *p;
        const ndu_node *n = a->root;
        while (n && n != old)
            n = n->parent;
        if (n) {
            *p = a->next;
            a->next = gone;
            gone = a;
        } else
            p = &a->next;
    }
    while (gone) {
        ndu_arena *next = gone->next;
        ndu_arena_free (gone);
        gone = next;
    }
}

/* The nodes from the root to N, *DEPTH of them, or NULL. */
static ndu_node **
ndu_way (ndu_node *n, int *depth)
{
    int k = 0;
    for (ndu_node *p = n; p; p = p->parent)
        k++;
    ndu_node **way = malloc ((size_t) k * sizeof *way);
    *depth = k;
    if (way)
        for (ndu_node *p = n; p; p = p->parent)
            way[--k] = p;
    return way;
}

/* The path of N, until the next call. */
static const char *
ndu_where (ndu_run *r, ndu_node *n)
{
    int depth, rc = 0;
    ndu_node **way = ndu_way (n, &depth);
    if (!way)
        return ndu_name (n);
    r->where.n = 0;
    for (int i = 0; i < depth && rc == 0; i++) {
        if (r->where.n && r->where.s[r->where.n - 1] != '/')
            rc = ndu_add (&r->where, "/", 1);
        if (rc == 0)
            rc = ndu_add (&r->where, ndu_name (way[i]), strlen (ndu_name (way[i])));
    }
    free (way);
    return rc == 0 && r->where.s ? r->where.s : ndu_name (n);
}

/* A name in a saved scan can be anything. */
static int
ndu_name_is_safe (const ndu_node *n)
{
    const char *s = ndu_name (n);
    return *s && !strchr (s, '/') && strcmp (s, ".") && strcmp (s, "..");
}

/* Open the directory N as it is in the tree, name by name from the root, and
   through no symbolic link that came later. */
static int
ndu_open_node (ndu_node *n)
{
    int depth, fd;
    ndu_node **way = ndu_way (n, &depth);
    if (!way)
        return -1;
    fd = open (ndu_name (way[0]), NDU_OPENDIR);
    for (int i = 1; i < depth && fd >= 0; i++) {
        int below = -1;
        errno = EINVAL;
        if (ndu_name_is_safe (way[i]))
            below = openat (fd, ndu_name (way[i]), NDU_OPENDIR | O_NOFOLLOW);
        int saved = errno;
        close (fd);
        errno = saved;
        fd = below;
    }
    int saved = errno;
    free (way);
    errno = saved;
    return fd;
}

/* ====================================================================== */
/* The screen                                                             */
/* ====================================================================== */

/* The colours: the attributes and the numbers of the 8 basic colours, -1 for that
   of the terminal, with --color off, dark and dark-bg. */
enum { NDU_BLACK, NDU_RED, NDU_GREEN, NDU_YELLOW, NDU_BLUE, NDU_MAGENTA, NDU_CYAN, NDU_WHITE };
#define B BLS_A_BOLD
#define R BLS_A_REVERSE
#define NDU_COLORS \
    C (TEXT,      0,   -1,          -1,        0, NDU_WHITE,   NDU_BLACK, 0) \
    C (TITLE,     B,   NDU_BLUE,    -1,        B, NDU_BLUE,    NDU_BLACK, B) \
    C (HEAD,      R,   NDU_BLACK,   NDU_CYAN,  0, NDU_BLACK,   NDU_CYAN,  0) \
    C (SEL,       R,   NDU_WHITE,   NDU_GREEN, B, NDU_WHITE,   NDU_GREEN, B) \
    C (NUM,       0,   NDU_YELLOW,  -1,        B, NDU_YELLOW,  NDU_BLACK, B) \
    C (NUM_HEAD,  R,   NDU_YELLOW,  NDU_CYAN,  B, NDU_YELLOW,  NDU_CYAN,  B) \
    C (NUM_SEL,   R,   NDU_YELLOW,  NDU_GREEN, B, NDU_YELLOW,  NDU_GREEN, B) \
    C (KEY,       B,   NDU_YELLOW,  -1,        B, NDU_YELLOW,  NDU_BLACK, B) \
    C (KEY_HEAD,  B|R, NDU_YELLOW,  NDU_CYAN,  B, NDU_YELLOW,  NDU_CYAN,  B) \
    C (DIR,       0,   NDU_BLUE,    -1,        B, NDU_BLUE,    NDU_BLACK, B) \
    C (DIR_SEL,   R,   NDU_BLUE,    NDU_GREEN, B, NDU_BLUE,    NDU_GREEN, B) \
    C (FLAG,      0,   NDU_RED,     -1,        0, NDU_RED,     NDU_BLACK, 0) \
    C (FLAG_SEL,  R,   NDU_RED,     NDU_GREEN, 0, NDU_RED,     NDU_GREEN, 0) \
    C (GRAPH,     0,   NDU_MAGENTA, -1,        0, NDU_MAGENTA, NDU_BLACK, 0) \
    C (GRAPH_SEL, R,   NDU_MAGENTA, NDU_GREEN, 0, NDU_MAGENTA, NDU_GREEN, 0)
#define C(name, ...) NDU_C_##name,
enum { NDU_COLORS NDU_C_COUNT };
#undef C
static const struct { int8_t fg, bg; uint8_t attr; } ndu_colors[NDU_C_COUNT][3] = {
#define C(name, off, dark_fg, dark_bg, dark, darkbg_fg, darkbg_bg, darkbg) \
    { { -1, -1, off }, { dark_fg, dark_bg, dark }, { darkbg_fg, darkbg_bg, darkbg } },
    NDU_COLORS
#undef C
};
#undef B
#undef R

static void
ndu_color (ndu_run *r, int c)
{
    int fg = ndu_colors[c][r->o.theme].fg, bg = ndu_colors[c][r->o.theme].bg;
    bls_attrset (r->w, ndu_colors[c][r->o.theme].attr);
    bls_setfg (r->w, fg < 0 ? BLS_DEFAULT : BLS_PALETTE (fg));
    bls_setbg (r->w, bg < 0 ? BLS_DEFAULT : BLS_PALETTE (bg));
}

static void
ndu_go (ndu_run *r, int y, int x)
{
    r->y = y;
    r->x = x;
}

/* The same in the window. */
static void
ndu_at (ndu_run *r, int y, int x)
{
    ndu_go (r, r->by + y, r->bx + x);
}

static void
ndu_cell (ndu_run *r, uint32_t cp)
{
    if (r->y >= 0 && r->y < r->rows && r->x >= 0 && r->x < r->cols) {
        bls_move (r->w, r->y, r->x);
        bls_addch (r->w, cp);
    }
    r->x++;
}

/* One character of S: how many bytes it has. U+FFFD for bytes that are none. */
static int
ndu_char (const char *s, uint32_t *cp)
{
    const unsigned char *u = (const unsigned char *) s;
    int n = *u < 0x80 ? 1 : *u >= 0xc2 && *u < 0xe0 ? 2 : (*u & 0xf0) == 0xe0 ? 3
          : *u >= 0xf0 && *u < 0xf5 ? 4 : 0;
    uint32_t v = n == 1 ? *u : *u & (0xffu >> (n + 1));
    for (int i = 1; i < n; i++) {
        if ((u[i] & 0xc0) != 0x80)
            n = 0;
        else
            v = v << 6 | (u[i] & 0x3f);
    }
    if (!n || (n == 3 && v < 0x800) || (n == 4 && (v < 0x10000 || v > 0x10ffff))
        || (v >= 0xd800 && v < 0xe000)) {
        *cp = 0xfffd;
        return 1;
    }
    *cp = v;
    return n;
}

/* Its columns; -1: not to be sent to a terminal. */
static int
ndu_columns (uint32_t cp)
{
    if (cp < 0x7f)
        return cp < 0x20 ? -1 : 1;
    if (cp < 0xa0)
        return -1;
    int w = bos_wcwidth ((wchar_t) cp);
    /* In the C locale wcwidth knows none of them. */
    return w >= 0 ? w : MB_CUR_MAX == 1 || cp == 0xfffd ? 1 : -1;
}

static void
ndu_text (ndu_run *r, const char *s)
{
    while (*s) {
        uint32_t cp;
        s += ndu_char (s, &cp);
        int w = ndu_columns (cp);
        if (w == 2 && r->x == r->cols - 1)
            cp = ' ';                    /* only half of it would fit */
        if (w > 0)
            ndu_cell (r, cp);
        if (w == 2)
            ndu_cell (r, 0);             /* its second cell */
    }
}

static void __attribute__ ((format (printf, 2, 3)))
ndu_say (ndu_run *r, const char *fmt, ...)
{
    char text[1024];
    va_list ap;
    va_start (ap, fmt);
    vsnprintf (text, sizeof text, fmt, ap);
    va_end (ap);
    ndu_text (r, text);
}

static void
ndu_colored (ndu_run *r, int c, const char *s)
{
    ndu_color (r, c);
    ndu_text (r, s);
}

static void
ndu_fill (ndu_run *r, int y, int x, int width)
{
    ndu_go (r, y, x);
    while (width-- > 0)
        ndu_cell (r, ' ');
    ndu_go (r, y, x);
}

/* S for the terminal in at most WIDTH columns, without its middle when it is
   longer: control characters as ^X, what is no text as U+FFFD. Valid until the
   next call. */
static const char *
ndu_crop (ndu_run *r, const char *s, int width)
{
    ndu_buf *b = &r->crop;
    int total = 0, head, used = 0, skip;
    char out[4];
    if (width < 0)
        width = 0;
    b->n = 0;
    if (ndu_room (b, 0) < 0)
        return "";
    for (int pass = 0; pass < 2; pass++) {
        /* When it does not fit: HEAD columns, "...", and the last ones. */
        head = total <= width ? total : width < 8 ? width : width / 2 - 2;
        skip = total <= width || width < 8 ? INT_MAX : total - (width - head - 3);
        int dots = 0;
        used = 0;
        for (const char *p = s; *p; ) {
            uint32_t cp;
            p += ndu_char (p, &cp);
            int control = cp < 0x20 || cp == 0x7f;
            int w = control ? 2 : ndu_columns (cp);
            if (w < 0) {
                cp = 0xfffd;
                w = 1;
            }
            if (pass && (used + w <= head || used >= skip)) {
                size_t n = 0;
                if (control) {
                    out[n++] = '^';
                    cp ^= 0x40;
                }
                n += ndu_encode (cp, out + n);
                if (w && ndu_add (b, out, n) < 0)
                    return "";
            } else if (pass && !dots && skip != INT_MAX) {
                dots = 1;
                if (ndu_add (b, "...", 3) < 0)
                    return "";
            }
            used += w;
        }
        total = used;
    }
    b->s[b->n] = '\0';
    return b->s;
}

static void
ndu_unit (const ndu_run *r, int64_t bytes, double *v, const char **unit)
{
    static const char *const si[] = { " B", "kB", "MB", "GB", "TB", "PB", "EB" };
    static const char *const iec[] = { "  B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB" };
    double step = r->o.si ? 1000 : 1024, limit = 999.95;
    int k = 0;
    *v = (double) bytes;
    while (*v >= limit && k < 6) {
        *v /= step;
        k++;
        /* "1000.0 KiB" would be too wide, so 1000 to 1023 are the next unit too. */
    }
    *unit = r->o.si ? si[k] : iec[k];
}

/* The colours of a number and of the text around it. */
static void
ndu_size (ndu_run *r, int c, int64_t bytes)
{
    double v;
    const char *unit;
    ndu_unit (r, bytes, &v, &unit);
    ndu_color (r, c == NDU_C_HEAD ? NDU_C_NUM_HEAD : c == NDU_C_SEL ? NDU_C_NUM_SEL : NDU_C_NUM);
    ndu_say (r, "%5.1f", v);
    ndu_color (r, c);
    ndu_say (r, " %s", unit);
}

/* V with separators between the thousands. */
static const char *
ndu_grouped (int64_t v, char *out, size_t size)
{
    char digits[24];
    const struct lconv *l = localeconv ();
    const char *sep = l && l->thousands_sep && *l->thousands_sep ? l->thousands_sep : ",";
    int n = snprintf (digits, sizeof digits, "%lld", (long long) v);
    size_t at = 0, len = strlen (sep);
    for (int i = 0; i < n && at + len + 2 < size; i++) {
        if (i && (n - i) % 3 == 0 && digits[i - 1] != '-') {
            memcpy (out + at, sep, len);
            at += len;
        }
        out[at++] = digits[i];
    }
    out[at] = '\0';
    return out;
}

static const char *
ndu_time (int64_t when, char *out, size_t size)
{
    time_t t = (time_t) when;
    struct tm tm;
    if (!localtime_r (&t, &tm) || !strftime (out, size, "%Y-%m-%d %H:%M:%S %z", &tm))
        snprintf (out, size, "%lld", (long long) when);
    return out;
}

static void
ndu_window (ndu_run *r, int height, int width, const char *title)
{
    r->by = r->rows / 2 - height / 2;
    r->bx = r->cols / 2 - width / 2;
    ndu_color (r, NDU_C_TEXT);
    for (int y = 0; y < height; y++) {
        int edge = y == 0 || y == height - 1;
        ndu_at (r, y, 0);
        ndu_cell (r, y == 0 ? 0x250c : edge ? 0x2514 : 0x2502);
        for (int x = 2; x < width; x++)
            ndu_cell (r, edge ? 0x2500 : ' ');
        ndu_cell (r, y == 0 ? 0x2510 : edge ? 0x2518 : 0x2502);
    }
    ndu_at (r, 0, 4);
    ndu_colored (r, NDU_C_TITLE, title);
    ndu_color (r, NDU_C_TEXT);
}

static void
ndu_tab (ndu_run *r, int x, int on, int key, const char *name)
{
    ndu_at (r, 0, x);
    ndu_color (r, on ? NDU_C_KEY_HEAD : NDU_C_KEY);
    ndu_say (r, "%d", key);
    ndu_color (r, on ? NDU_C_HEAD : NDU_C_TEXT);
    ndu_say (r, ":%s", name);
    ndu_color (r, NDU_C_TEXT);
}

static void
ndu_bold (ndu_run *r, int y, int x, const char *s)
{
    ndu_at (r, y, x);
    bls_attron (r->w, BLS_A_BOLD);
    ndu_text (r, s);
    ndu_color (r, NDU_C_TEXT);
}

/* "Press KEY what" */
static void
ndu_press (ndu_run *r, int y, int x, const char *key, const char *what)
{
    ndu_at (r, y, x);
    ndu_colored (r, NDU_C_TEXT, "Press ");
    ndu_colored (r, NDU_C_KEY, key);
    ndu_colored (r, NDU_C_TEXT, what);
}

/* Buttons at the columns AT, the one ON marked. */
static void
ndu_buttons (ndu_run *r, int y, const char *const *name, const int *at, int on)
{
    for (int i = 0; i < 3; i++) {
        ndu_at (r, y, at[i]);
        if (i == on)
            bls_attron (r->w, BLS_A_REVERSE);
        ndu_text (r, name[i]);
        ndu_color (r, NDU_C_TEXT);
    }
}

static int
ndu_screen (ndu_run *r)
{
    bls_stop_key (1);
    if (bls_init () != 0)
        return -1;
    r->w = bls_stdscr ();
    return 0;
}

static void
ndu_screen_end (ndu_run *r)
{
    if (r->w)
        bls_end ();
    r->w = NULL;
}

enum { NDU_K_QUIT = -2 };       /* the terminal is gone, or ^C */

/* A key, BLS_ERR when only the screen has to be drawn again (its size, ^Z). */
static int
ndu_key (ndu_run *r)
{
    int k = bls_getch ();
    if (k == BLS_KEY_NONE || k == 0x03 || bos_stopped ()) {
        r->stop = 1;
        return NDU_K_QUIT;
    }
    switch (k) {
    case 'k': return BL_KEY_UP;
    case 'j': return BL_KEY_DOWN;
    case 'h': return BL_KEY_LEFT;
    case 'l': return BL_KEY_RIGHT;
    case '\r': case '\n': return BL_KEY_RET;
    case 'Q': return 'q';
    }
    return k;
}

/* --- the list ----------------------------------------------------------- */

/* Names with numbers in them by the value of these: "a9" before "a10". */
static int
ndu_natural (const char *a, const char *b)
{
    const char *all_a = a, *all_b = b;
    while (*a && *b) {
        if (*a >= '0' && *a <= '9' && *b >= '0' && *b <= '9') {
            a += strspn (a, "0");
            b += strspn (b, "0");
            size_t na = strspn (a, "0123456789"), nb = strspn (b, "0123456789");
            int c = na != nb ? (na < nb ? -1 : 1) : memcmp (a, b, na);
            if (c)
                return c;
            a += na;
            b += nb;
            continue;
        }
        if (*a != *b)
            break;
        a++;
        b++;
    }
    int c = (unsigned char) *a - (unsigned char) *b;
    return c ? c : strcmp (all_a, all_b);
}

static const ndu_options *ndu_sorting;      /* set for each qsort */

static int
ndu_compare (const void *pa, const void *pb)
{
    const ndu_node *a = *(ndu_node *const *) pa, *b = *(ndu_node *const *) pb;
    const ndu_options *o = ndu_sorting;
    if (o->dirs_first && (a->flags ^ b->flags) & NDU_DIR)
        return a->flags & NDU_DIR ? -1 : 1;
    int64_t items_a = ndu_dir (a) ? ndu_dir (a)->items : 0, items_b = ndu_dir (b) ? ndu_dir (b)->items : 0;
    int64_t time_a = ndu_ext (a) ? ndu_ext (a)->mtime : 0, time_b = ndu_ext (b) ? ndu_ext (b)->mtime : 0;
#define NDU_CMP(x, y) ((x) > (y) ? 1 : (x) < (y) ? -1 : 0)
    int name = o->natural ? ndu_natural (ndu_name (a), ndu_name (b)) : strcmp (ndu_name (a), ndu_name (b));
    int disk = NDU_CMP (a->disk, b->disk), asize = NDU_CMP (a->asize, b->asize), c = 0;
    switch (o->sort) {
    case NDU_BY_DISK:  c = disk ? disk : asize; break;
    case NDU_BY_ASIZE: c = asize ? asize : disk; break;
    case NDU_BY_ITEMS: c = NDU_CMP (items_a, items_b); if (!c) c = disk ? disk : asize; break;
    case NDU_BY_MTIME: c = NDU_CMP (time_a, time_b); if (!c) c = disk ? disk : asize; break;
    }
    if (o->descending)
        c = -c;
    /* Equal ones are in the order of their names, whatever the direction. */
    return c ? c : o->sort == NDU_BY_NAME && o->descending ? -name : name;
}

static int
ndu_is_hidden (const ndu_node *n)
{
    const char *s = ndu_name (n);
    size_t len = strlen (s);
    return n->flags & NDU_PATTERN || s[0] == '.' || (len && s[len - 1] == '~');
}

/* The list of run->dir, with the cursor on ON, or where it was the last time. */
static int
ndu_list (ndu_run *r, const ndu_node *on)
{
    size_t n = 0;
    ndu_node *c;
    for (c = ndu_first (r->dir); c; c = c->next)
        n++;
    ndu_node **list = realloc (r->list, (n ? n : 1) * sizeof *list);
    if (!list)
        return ndu_fail (r, NULL);
    r->list = list;
    r->n = r->sel = 0;
    r->max_disk = r->max_asize = 0;
    for (c = ndu_first (r->dir); c; c = c->next) {
        if (r->max_disk < c->disk)
            r->max_disk = c->disk;
        if (r->max_asize < c->asize)
            r->max_asize = c->asize;
        if (!r->o.hidden || !ndu_is_hidden (c))
            r->list[r->n++] = c;
    }
    ndu_sorting = &r->o;
    qsort (r->list, (size_t) r->n, sizeof *r->list, ndu_compare);
    for (int i = 0; i < r->n; i++) {
        if (on ? r->list[i] == on : r->list[i]->flags & NDU_SEL)
            r->sel = i;
        r->list[i]->flags &= (uint16_t) ~NDU_SEL;
    }
    r->top = r->sel - (r->rows - 2) / 2;
    return 0;
}

static ndu_node *
ndu_selected (const ndu_run *r)
{
    return r->n ? r->list[r->sel] : NULL;
}

static int
ndu_open_list (ndu_run *r, ndu_node *dir, const ndu_node *on)
{
    if (ndu_selected (r))
        ndu_selected (r)->flags |= NDU_SEL;
    r->dir = dir;
    return ndu_list (r, on);
}

/* --- drawing ------------------------------------------------------------ */

static void
ndu_draw_graph (ndu_run *r, const ndu_node *n, int c)
{
    static const uint16_t styles[3][9] = {
        { ' ', ' ', ' ', ' ', ' ', ' ', ' ', ' ', '#' },
        { ' ', ' ', ' ', ' ', 0x258c, 0x258c, 0x258c, 0x258c, 0x2588 },
        { ' ', 0x258f, 0x258e, 0x258d, 0x258c, 0x258b, 0x258a, 0x2589, 0x2588 },
    };
    int64_t size = r->o.apparent ? n->asize : n->disk;
    int64_t all = r->o.apparent ? n->parent->asize : n->parent->disk;
    int64_t max = r->o.apparent ? r->max_asize : r->max_disk;
    if (!r->o.graph && !r->o.percent)
        return;
    ndu_cell (r, '[');
    if (r->o.percent) {
        ndu_color (r, c == NDU_C_SEL ? NDU_C_NUM_SEL : NDU_C_NUM);
        ndu_say (r, "%5.1f", all > 0 ? (double) size / (double) all * 100 : 0.0);
        ndu_color (r, c);
        ndu_say (r, r->o.graph ? "%% " : "%%");
    }
    if (r->o.graph) {
        int width = r->cols / 7 > 10 ? r->cols / 7 : 10;
        int eighths = max > 0 && size > 0 ? (int) ((double) size / (double) max * width * 8 + 1e-6) : 0;
        ndu_color (r, c == NDU_C_SEL ? NDU_C_GRAPH_SEL : NDU_C_GRAPH);
        for (int i = 0; i < width; i++, eighths -= 8)
            ndu_cell (r, styles[r->o.style][eighths > 8 ? 8 : eighths < 0 ? 0 : eighths]);
        ndu_color (r, c);
    }
    ndu_text (r, "] ");
}

static void
ndu_draw_items (ndu_run *r, const ndu_node *n, int c)
{
    char text[40];
    int64_t items = ndu_dir (n) ? ndu_dir (n)->items : 0;
    ndu_color (r, c == NDU_C_SEL ? NDU_C_NUM_SEL : NDU_C_NUM);
    if (!items)
        ndu_say (r, "%7s", "");
    else if (items < 100000)
        ndu_say (r, "%6s ", ndu_grouped (items, text, sizeof text));
    else if (items < 1000000000) {
        ndu_say (r, "%5.1f", (double) items / (items < 1000000 ? 1e3 : 1e6));
        ndu_colored (r, c, items < 1000000 ? "k " : "M ");
    } else
        ndu_colored (r, c, "  > 1B ");
    ndu_color (r, c);
}

static void
ndu_draw_row (ndu_run *r, int y, const ndu_node *n, int on)
{
    int c = on ? NDU_C_SEL : NDU_C_TEXT;
    unsigned f = n->flags;
    char flag = f & NDU_PATTERN ? '<' : f & NDU_ERR ? '!' : f & NDU_SUBERR ? '.' : f & NDU_OTHERFS ? '>'
        : f & NDU_KERNFS ? '^' : f & NDU_FRMLNK ? 'F' : f & NDU_LINK ? 'H'
        : !(f & (NDU_DIR | NDU_REG)) ? '@' : f & NDU_DIR && !ndu_dir (n)->first ? 'e' : ' ';
    ndu_color (r, c);
    ndu_fill (r, y, 0, r->cols);
    ndu_color (r, on ? NDU_C_FLAG_SEL : NDU_C_FLAG);
    ndu_cell (r, (uint32_t) flag);
    ndu_color (r, c);
    ndu_cell (r, on ? '>' : ' ');
    ndu_size (r, c, r->o.apparent ? n->asize : n->disk);
    ndu_cell (r, ' ');
    ndu_draw_graph (r, n, c);
    if (r->o.items)
        ndu_draw_items (r, n, c);
    if (r->o.extended && r->o.mtime) {
        char when[48];
        if (f & NDU_MTIME) {
            ndu_color (r, on ? NDU_C_NUM_SEL : NDU_C_NUM);
            ndu_say (r, "%26s ", ndu_time (ndu_ext (n)->mtime, when, sizeof when));
        } else
            ndu_say (r, "%26s ", "no mtime");
    }
    ndu_color (r, f & NDU_DIR ? (on ? NDU_C_DIR_SEL : NDU_C_DIR) : c);
    ndu_text (r, ndu_crop (r, ndu_name (n), r->cols - r->x - (f & NDU_DIR ? 1 : 0)));
    if (f & NDU_DIR)
        ndu_cell (r, '/');
}

/* The other links of the file N that are in the tree. */
static void
ndu_find_twins (ndu_run *r, ndu_node *n)
{
    const ndu_linkpart *l = ndu_links_of (n);
    if (r->twins_of == n)
        return;
    r->twins_of = n;
    r->ntwin = r->info_top = 0;
    if (!l) {
        r->info_page = 0;
        return;
    }
    for (ndu_node *p = r->root; p; ) {
        const ndu_linkpart *m = ndu_links_of (p);
        if (m && p != n && m->ino == l->ino && m->dev == l->dev) {
            if (r->ntwin % 64 == 0) {
                ndu_node **to = realloc (r->twin, (size_t) (r->ntwin + 64) * sizeof *to);
                if (!to)
                    break;
                r->twin = to;
            }
            r->twin[r->ntwin++] = p;
        }
        if (ndu_first (p)) {
            p = ndu_first (p);
            continue;
        }
        while (p && !p->next)
            p = p->parent;
        if (p)
            p = p->next;
    }
    if (!r->ntwin)
        r->info_page = 0;
}

#define NDU_LINK_ROWS 6

static void
ndu_draw_info (ndu_run *r, ndu_node *n)
{
    char text[64];
    const ndu_extpart *e = ndu_ext (n);
    ndu_find_twins (r, n);
    ndu_window (r, 11, 60, "Item info");
    if (r->ntwin) {
        ndu_tab (r, 41, r->info_page == 0, 1, "Info");
        ndu_tab (r, 50, r->info_page == 1, 2, "Links");
    }
    if (r->info_page == 1) {
        for (int i = 0; i < NDU_LINK_ROWS && r->info_top + i < r->ntwin; i++) {
            ndu_at (r, 2 + i, 3);
            ndu_text (r, ndu_crop (r, ndu_where (r, r->twin[r->info_top + i]), 54));
        }
        if (r->info_top + NDU_LINK_ROWS < r->ntwin) {
            ndu_at (r, 8, 25);
            ndu_text (r, "-- more --");
        }
    } else {
        ndu_bold (r, 2, 3, "Name:");
        ndu_at (r, 2, 9);
        ndu_text (r, ndu_crop (r, ndu_name (n), 49));
        ndu_bold (r, 3, 3, "Path:");
        ndu_at (r, 3, 9);
        ndu_text (r, ndu_crop (r, ndu_where (r, n->parent), 49));
        if (!e) {
            ndu_bold (r, 4, 3, "Type:");
            ndu_at (r, 4, 9);
            ndu_text (r, n->flags & NDU_DIR ? "Directory" : n->flags & NDU_REG ? "File" : "Other");
        } else {
            char mode[11];
            ndu_bold (r, 4, 3, "Mode:");
            ndu_at (r, 4, 9);
            bos_file_mode_string (n->mode, mode);
            ndu_text (r, n->flags & NDU_MODE ? mode : "N/A");
            ndu_bold (r, 4, 21, "UID:");
            ndu_at (r, 4, 26);
            if (n->flags & NDU_UID) ndu_say (r, "%u", e->uid); else ndu_text (r, "N/A");
            ndu_bold (r, 4, 33, "GID:");
            ndu_at (r, 4, 38);
            if (n->flags & NDU_GID) ndu_say (r, "%u", e->gid); else ndu_text (r, "N/A");
            ndu_bold (r, 5, 3, "Last modified:");
            ndu_at (r, 5, 18);
            ndu_text (r, n->flags & NDU_MTIME ? ndu_time (e->mtime, text, sizeof text) : "N/A");
        }
        for (int i = 0; i < 2; i++) {
            int64_t v = i ? n->asize : n->disk;
            ndu_bold (r, 6 + i, 3, i ? "Apparent size:" : "   Disk usage:");
            ndu_at (r, 6 + i, 18);
            ndu_size (r, NDU_C_TEXT, v);
            ndu_text (r, " (");
            ndu_colored (r, NDU_C_NUM, ndu_grouped (v, text, sizeof text));
            ndu_colored (r, NDU_C_TEXT, " B)");
        }
        if (ndu_dir (n)) {
            ndu_bold (r, 8, 3, "        Items:");
            ndu_at (r, 8, 18);
            ndu_colored (r, NDU_C_NUM, ndu_grouped (ndu_dir (n)->items, text, sizeof text));
        } else if (ndu_links_of (n)) {
            ndu_bold (r, 8, 3, "        Links:");
            ndu_at (r, 8, 18);
            ndu_color (r, NDU_C_NUM);
            ndu_say (r, "%u", ndu_links_of (n)->nlink);
            ndu_color (r, NDU_C_TEXT);
            ndu_say (r, ", %d of them here", r->ntwin + 1);
        }
    }
    ndu_press (r, 9, 31, "i", " to hide this window");
}

static void
ndu_draw_browser (ndu_run *r)
{
    ndu_node *n = ndu_selected (r);
    int body, y;
    char text[40];
    r->rows = bls_lines ();
    r->cols = bls_cols ();
    body = r->rows > 3 ? r->rows - 2 : 1;
    if (r->sel < r->top)
        r->top = r->sel;
    if (r->sel >= r->top + body)
        r->top = r->sel - body + 1;
    if (r->top > r->n - body)
        r->top = r->n - body;
    if (r->top < 0)
        r->top = 0;

    ndu_color (r, NDU_C_TEXT);
    for (y = 0; y < r->rows; y++)
        ndu_fill (r, y, 0, r->cols);

    /* what is shown, and where help is */
    const char *kind = r->imported ? "[imported] " : !r->o.can_delete ? "[read-only] " : "";
    const char *size = r->o.apparent ? " [apparent]" : "";
    ndu_color (r, NDU_C_HEAD);
    ndu_fill (r, 0, 0, r->cols);
    ndu_text (r, " ncdu  ");
    if (r->dir) {
        int room = r->cols - 7 - (int) strlen (kind) - (int) strlen (size) - 8;
        bls_attron (r->w, BLS_A_BOLD);
        ndu_text (r, ndu_crop (r, ndu_where (r, r->dir), room));
        ndu_color (r, NDU_C_HEAD);
    }
    ndu_text (r, size);
    ndu_go (r, 0, r->cols - 7 - (int) strlen (kind));
    ndu_text (r, kind);
    ndu_colored (r, NDU_C_KEY_HEAD, "?");
    ndu_colored (r, NDU_C_HEAD, " help ");

    if (r->dir)
        for (y = 0; y < body && r->top + y < r->n; y++)
            ndu_draw_row (r, 1 + y, r->list[r->top + y], r->top + y == r->sel);

    ndu_color (r, NDU_C_HEAD);
    ndu_fill (r, r->rows - 1, 0, r->cols);
    if (r->dir) {
        for (int i = 0; i < 2; i++) {
            int on = i == !!r->o.apparent;
            if (on)
                bls_attron (r->w, BLS_A_BOLD);
            ndu_text (r, on ? "*" : " ");
            ndu_text (r, i ? "Apparent size: " : "Total disk usage: ");
            ndu_size (r, NDU_C_HEAD, i ? r->dir->asize : r->dir->disk);
            ndu_text (r, "  ");
        }
        ndu_text (r, " Items: ");
        ndu_colored (r, NDU_C_NUM_HEAD, ndu_grouped (ndu_dir (r->dir)->items, text, sizeof text));
        if (!r->n)
            ndu_colored (r, NDU_C_HEAD, ndu_first (r->dir) ? "  (all hidden, e shows them)" : "  (empty)");
    }

    if (r->message[0]) {
        ndu_window (r, 6, 60, "Message");
        ndu_at (r, 2, 2);
        ndu_text (r, ndu_crop (r, r->message, 56));
        ndu_at (r, 4, 33);
        ndu_text (r, "Press any key to continue");
    } else if (r->leaving) {
        ndu_window (r, 4, 30, "ncdu confirm quit");
        ndu_at (r, 2, 2);
        ndu_text (r, "Really quit? (y/N)");
    } else if (r->info && n)
        ndu_draw_info (r, n);
    ndu_color (r, NDU_C_TEXT);
    bls_move (r->w, r->n ? 1 + r->sel - r->top : 0, 0);
}

/* --- help --------------------------------------------------------------- */

static const char *const ndu_help_keys[][2] = {
    { "up, k", "Move cursor up" },
    { "down, j", "Move cursor down" },
    { "right, enter, l", "Open selected directory" },
    { "left, <, h", "Open parent directory" },
    { "n", "Sort by name (ascending/descending)" },
    { "s", "Sort by size (ascending/descending)" },
    { "C", "Sort by items (ascending/descending)" },
    { "M", "Sort by mtime (-e flag)" },
    { "d", "Delete selected file or directory" },
    { "t", "Toggle dirs before files when sorting" },
    { "g", "Show percentage and/or graph" },
    { "a", "Toggle apparent size and disk usage" },
    { "c", "Toggle display of child item counts" },
    { "m", "Toggle display of latest mtime (-e flag)" },
    { "e", "Show/hide hidden or excluded files" },
    { "i", "Show information about selected item" },
    { "r", "Recalculate the current directory" },
    { "b", "Spawn shell in current directory" },
    { "^Z", "Stop ncdu, the shell goes on" },
    { "q, esc", "Quit ncdu" },
};
static const char *const ndu_help_flags[][2] = {
    { "!", "An error occurred while reading this item" },
    { ".", "An error occurred while reading a subdirectory" },
    { "<", "Excluded from the statistics" },
    { "e", "Empty directory" },
    { ">", "Directory was on another filesystem" },
    { "@", "Not a file nor a dir (symlink, socket, ...)" },
    { "^", "Excluded Linux pseudo-filesystem" },
    { "H", "The file has other hard links" },
    { "F", "Excluded firmlink" },
};
#define NDU_ROWS(table) ((int) (sizeof (table) / sizeof *(table)))

static void
ndu_help (ndu_run *r)
{
    int page = 1, top = 0;
    for (;;) {
        ndu_draw_browser (r);
        ndu_window (r, 15, 60, "ncdu help");
        ndu_tab (r, 30, page == 1, 1, "Keys");
        ndu_tab (r, 39, page == 2, 2, "Format");
        ndu_tab (r, 50, page == 3, 3, "About");
        int rows = page == 1 ? 10 : 7, all = page == 1 ? NDU_ROWS (ndu_help_keys) : NDU_ROWS (ndu_help_flags);
        if (page == 2) {
            ndu_bold (r, 2, 3, "X  [size] [graph] [file or directory]");
            ndu_at (r, 3, 4);
            ndu_text (r, "The X is only present in the following cases:");
        }
        for (int i = 0; page < 3 && i < rows; i++) {
            const char *const *row = page == 1 ? ndu_help_keys[top + i] : ndu_help_flags[top + i];
            ndu_at (r, page == 1 ? 2 + i : 5 + i, page == 1 ? 17 - (int) strlen (row[0]) : 4);
            ndu_colored (r, page == 1 ? NDU_C_KEY : NDU_C_FLAG, row[0]);
            ndu_at (r, page == 1 ? 2 + i : 5 + i, page == 1 ? 19 : 7);
            ndu_colored (r, NDU_C_TEXT, row[1]);
        }
        if (page < 3 && top < all - rows) {
            ndu_at (r, 12, 25);
            ndu_text (r, "-- more --");
        }
        if (page == 3) {
            static const char *const about[] = {
                "ncdu for bash-os, version " NDU_VERSION, "",
                "Based on ncdu 1.22, the NCurses Disk Usage,",
                "Copyright (c) Yorhel, MIT licence.",
                "https://dev.yorhel.nl/ncdu", "",
                "This one is part of the shell and needs no ncurses."
            };
            for (int i = 0; i < NDU_ROWS (about); i++) {
                ndu_at (r, 3 + i, 4);
                ndu_text (r, about[i]);
            }
        }
        ndu_press (r, 13, 42, "q", " to close");
        bls_refresh (r->w);
        int k = ndu_key (r);
        if (k >= '1' && k <= '3')
            page = k - '0', top = 0;
        else if (k == BL_KEY_RIGHT || k == BL_KEY_PGDN || k == BL_KEY_TAB || k == '\t')
            page = page < 3 ? page + 1 : 3, top = 0;
        else if (k == BL_KEY_LEFT || k == BL_KEY_PGUP)
            page = page > 1 ? page - 1 : 1, top = 0;
        else if (k == BL_KEY_DOWN || k == ' ')
            top += page < 3 && top < all - rows;
        else if (k == BL_KEY_UP)
            top -= top > 0;
        else if (k != BLS_ERR)
            return;
    }
}

/* --- while something goes on -------------------------------------------- */

/* Is there a key? 1 when the user, or a signal, ends what goes on. */
static int
ndu_interrupted (ndu_run *r)
{
    int k;
    bls_timeout (0);
    while (!r->stop && (k = ndu_key (r)) != BLS_ERR) {
        if (r->leaving) {
            r->stop = k == 'y' || k == 'Y';
            r->leaving = 0;
        } else if (k == 'q' || k == BL_KEY_ESC) {
            if (r->o.confirm_quit)
                r->leaving = 1;
            else
                r->stop = 1;
        }
    }
    bls_timeout (-1);
    return r->stop;
}

static void
ndu_draw_scan (ndu_run *r)
{
    static const char *const names[] = { "Scanning...", "Loading..." };
    const char *title = names[!!r->imported];
    int leaving = r->leaving, len = (int) strlen (title), at;
    char text[40];
    r->leaving = 0;                      /* its question is in this window */
    ndu_draw_browser (r);
    r->leaving = leaving;
    int width = r->cols > 20 ? r->cols - 5 : 15;
    ndu_window (r, 10, width, title);
    ndu_at (r, 2, 2);
    ndu_text (r, "Total items: ");
    ndu_colored (r, NDU_C_NUM, ndu_grouped (r->seen_items, text, sizeof text));
    ndu_at (r, 2, 28);
    ndu_colored (r, NDU_C_TEXT, "size: ");
    ndu_size (r, NDU_C_TEXT, r->seen_disk);
    ndu_at (r, 3, 2);
    ndu_text (r, "Current item: ");
    ndu_text (r, ndu_crop (r, r->path.s ? r->path.s : "", width - 18));
    if (r->last_error[0]) {
        ndu_bold (r, 5, 2, "Warning:");
        ndu_at (r, 5, 11);
        ndu_text (r, "error scanning ");
        ndu_text (r, ndu_crop (r, r->last_error, width - 28));
        ndu_at (r, 6, 3);
        ndu_text (r, "some directory sizes may not be correct");
    }
    if (r->leaving)
        ndu_press (r, 8, width - 26, "y", " to confirm abort");
    else
        ndu_press (r, 8, width - 18, "q", " to abort");
    /* The title grows and then goes from its beginning. */
    at = (int) (r->tick++ % (unsigned) (2 * len));
    ndu_at (r, 8, 3);
    for (int i = 0; i < len; i++)
        ndu_cell (r, (uint32_t) (r->o.slow || (at < len ? i <= at : i > at - len) ? title[i] : ' '));
    bls_move (r->w, 0, 0);
    bls_refresh (r->w);
}

/* The source calls this every tenth of a second at most. */
static int
ndu_progress (ndu_run *r)
{
    int64_t now = ndu_now ();
    r->next = now + 100;
    if (now >= r->redraw) {
        r->redraw = now + (r->o.slow ? 2000 : 100);
        if (r->o.progress == 2)
            ndu_draw_scan (r);
        else {
            double v;
            const char *unit;
            ndu_unit (r, r->seen_disk, &v, &unit);
            fprintf (stderr, "\r\033[K%s %lld files / %.1f %s", ndu_crop (r, r->path.s, 48),
                     (long long) r->seen_items, v, unit);
            r->line = 1;
        }
    }
    return r->o.progress == 2 && ndu_interrupted (r);
}

/* Begin to count what a source gives. */
static void
ndu_begin (ndu_run *r)
{
    r->seen_items = r->seen_disk = 0;
    r->err = r->stop = 0;
    r->what = NULL;
    r->last_error[0] = '\0';
    free (r->links.slot);
    memset (&r->links, 0, sizeof r->links);
    if (r->o.progress > 0)
        r->next = r->redraw = ndu_now () + 100;
}

/* --- deleting ----------------------------------------------------------- */

/* N cannot be deleted: 0 to go on without it, -1 to end. */
static int
ndu_ask_failed (ndu_run *r, ndu_node *n, int error)
{
    static const char *const name[] = { "abort", "ignore", "ignore all" };
    static const int at[] = { 14, 23, 33 };
    int on = 0;
    while (!r->ignore_errors) {
        ndu_draw_browser (r);
        ndu_window (r, 6, 60, "Error!");
        ndu_at (r, 1, 2);
        ndu_say (r, "Can't delete %s:", ndu_crop (r, ndu_where (r, n), 42));
        ndu_at (r, 2, 4);
        ndu_text (r, strerror (error));
        ndu_buttons (r, 4, name, at, on);
        bls_refresh (r->w);
        int k = ndu_key (r);
        if (k == BL_KEY_LEFT)
            on -= on > 0;
        else if (k == BL_KEY_RIGHT || k == BL_KEY_TAB || k == '\t')
            on += on < 2;
        else if (k == 'q' || k == BL_KEY_ESC || k == NDU_K_QUIT || (k == BL_KEY_RET && on == 0))
            return -1;
        else if (k == BL_KEY_RET) {
            r->ignore_errors = on == 2;
            break;
        }
    }
    return 0;
}

static int
ndu_delete_progress (ndu_run *r, ndu_node *n)
{
    int64_t now = ndu_now ();
    if (now < r->next)
        return 0;
    r->next = now + 100;
    if (now >= r->redraw) {
        r->redraw = now + (r->o.slow ? 2000 : 100);
        ndu_draw_browser (r);
        ndu_window (r, 6, 60, "Deleting...");
        ndu_at (r, 1, 2);
        ndu_text (r, ndu_crop (r, ndu_where (r, n), 56));
        ndu_press (r, 4, 41, "q", " to abort");
        bls_refresh (r->w);
    }
    return ndu_interrupted (r);
}

/* Delete ALL and what the scan found in it, from the bottom, always by name in
   the directory that is open. What else is there now stays, and so do the
   directories that it is in. */
static void
ndu_delete (ndu_run *r, ndu_node *all)
{
    ndu_node *n = all;
    int fd = ndu_open_node (all->parent);
    r->low = 0;
    r->ignore_errors = 0;
    r->next = r->redraw = ndu_now () + 100;
    if (fd < 0 || !ndu_push (r, fd)) {
        int e = errno;
        if (fd >= 0)
            close (fd);
        snprintf (r->message, sizeof r->message, "Cannot open the directory: %s", strerror (e));
        return;
    }
    for (;;) {
        if (ndu_delete_progress (r, n))
            break;
        errno = EINVAL;
        if (!ndu_name_is_safe (n)) {
            if (ndu_ask_failed (r, n, errno) < 0)
                break;
        } else if (ndu_first (n)) {
            if (ndu_down (r, ndu_name (n)) == 0) {
                n = ndu_first (n);
                continue;
            }
            if (ndu_ask_failed (r, n, errno) < 0)
                break;
        } else if (unlinkat (r->level[r->depth - 1].fd, ndu_name (n), n->flags & NDU_DIR ? AT_REMOVEDIR : 0) == 0
                   || errno == ENOENT)
            *ndu_place (r, n) = n->next;
        else if (ndu_ask_failed (r, n, errno) < 0)
            break;
        /* The next one, or up to the directories that are done. */
        int up = 0;
        while (n != all && !n->next) {
            n = n->parent;
            if (ndu_up (r) < 0) {
                snprintf (r->message, sizeof r->message, "Cannot go back to the directory above: %s",
                          strerror (errno));
                goto end;
            }
            up = 1;
            if (!ndu_first (n))
                break;                   /* empty now: delete it */
            up = 0;
        }
        if (up)
            continue;
        if (n == all)
            break;
        n = n->next;
    }
end:
    ndu_close_levels (r);
}

/* Ask, delete, count again. 1 when the run is to end. */
static int
ndu_ask_delete (ndu_run *r)
{
    static const char *const name[] = { "yes", "no", "don't ask me again" };
    static const int at[] = { 15, 24, 31 };
    ndu_node *n = ndu_selected (r);
    int on = 1;
    while (r->o.confirm_delete) {
        ndu_draw_browser (r);
        ndu_window (r, 6, 60, "Confirm delete");
        ndu_at (r, 1, 2);
        ndu_say (r, "Are you sure you want to delete \"%s\"%s", ndu_crop (r, ndu_name (n), 21),
                 ndu_first (n) ? "" : "?");
        if (ndu_first (n)) {
            ndu_at (r, 2, 18);
            ndu_text (r, "and all of its contents?");
        }
        ndu_buttons (r, 4, name, at, on);
        bls_refresh (r->w);
        int k = ndu_key (r);
        if (k == BL_KEY_LEFT)
            on -= on > 0;
        else if (k == BL_KEY_RIGHT || k == BL_KEY_TAB || k == '\t')
            on += on < 2;
        else if (k == NDU_K_QUIT)
            return 1;
        else if (k == 'q' || k == BL_KEY_ESC || (k == BL_KEY_RET && on == 1))
            return 0;
        else if (k == BL_KEY_RET) {
            r->o.confirm_delete = on != 2;
            break;
        }
    }
    int next = r->sel;
    r->twins_of = NULL;
    ndu_delete (r, n);
    if (bos_stopped ())
        return 1;
    r->stop = 0;
    /* Is it gone? Then what followed it is selected, or what is last now. */
    const ndu_node *c = ndu_first (r->dir);
    while (c && c != n)
        c = c->next;
    const ndu_node *then = c || r->n < 2 ? c : r->list[next + 1 < r->n ? next + 1 : next - 1];
    int top = r->top;
    if (ndu_recount (r->root) < 0)
        return ndu_fail (r, NULL), 1;
    if (ndu_list (r, then) < 0)
        return 1;
    r->top = top;
    return 0;
}

/* --- reading a directory again ------------------------------------------ */

static int
ndu_refresh (ndu_run *r)
{
    ndu_node *old = r->dir, *root = r->root, *fresh;
    struct stat st;
    int rc = -1, fd = ndu_open_node (old);
    if (fd < 0 || fstat (fd, &st) != 0) {
        snprintf (r->message, sizeof r->message, "Cannot read the directory: %s", strerror (errno));
        if (fd >= 0)
            close (fd);
        return 0;
    }
    ndu_begin (r);
    if (ndu_arena_new (r) < 0 || ndu_set (&r->path, ndu_where (r, old)) < 0) {
        close (fd);
        return ndu_fail (r, NULL), 1;
    }
    r->sink = &ndu_tree;
    r->shown = NULL;
    r->root = r->into = NULL;
    rc = ndu_scan (r, fd, &st, ndu_name (old));
    ndu_close_levels (r);
    fresh = r->root;
    r->root = root;
    if (rc < 0) {
        ndu_arena *a = r->arenas;
        r->arenas = a->next;
        ndu_arena_free (a);
        if (bos_stopped () || r->err == ENOMEM)
            return 1;
        if (!r->stop)
            snprintf (r->message, sizeof r->message, "%s: %s", r->what ? r->what : "Cannot read",
                      strerror (r->err));
        r->stop = r->err = 0;
        return 0;
    }
    char *was = ndu_selected (r) ? strdup (ndu_name (ndu_selected (r))) : NULL;
    ndu_node **place = ndu_place (r, old);
    fresh->parent = old->parent;
    fresh->next = old->next;
    *place = fresh;
    ndu_forget (r, old);
    r->dir = fresh;
    r->twins_of = NULL;
    r->n = 0;
    const ndu_node *on = ndu_first (fresh);
    while (on && (!was || strcmp (ndu_name (on), was)))
        on = on->next;
    free (was);
    if (ndu_recount (r->root) < 0)
        return ndu_fail (r, NULL), 1;
    return ndu_list (r, on) < 0;
}

/* --- a shell in the directory ------------------------------------------- */

/* A copy: bash has one buffer for all variables set for a single command. */
static char *
ndu_env (const char *name)
{
    const char *v = getenv (name);
    return v && *v ? strdup (v) : NULL;
}

static int
ndu_shell (ndu_run *r)
{
    char *shell = ndu_env ("NCDU_SHELL"), *level = ndu_env ("NCDU_LEVEL");
    int fd = ndu_open_node (r->dir), e = errno, status = 0;
    if (!shell)
        shell = ndu_env ("SHELL");
    if (!shell)
        shell = strdup ("/bin/sh");
    if (fd < 0 || !shell)
        snprintf (r->message, sizeof r->message, "Can't change directory: %s", strerror (e));
    else {
        bos_child_wait guard;
        ndu_screen_end (r);
        pid_t pid = bos_program_start (&guard, 0);
        if (pid == 0) {
            /* Bash can rebuild environ from its export list. Give the
               command its own entry without changing either environment. */
            extern char **environ;
            char deeper[] = "NCDU_LEVEL=1";
            char *argv[] = { (char *) "sh", (char *) "-c", shell, NULL };
            if (level && level[0] >= '1' && level[0] <= '9' && !level[1])
                deeper[sizeof deeper - 2] = level[0] < '9' ? (char) (level[0] + 1) : '9';
            if (fchdir (fd) == 0) {
                size_t n = 0, used = 0;
                while (environ && environ[n])
                    n++;
                char **env = calloc (n + 2, sizeof *env);
                if (env) {
                    for (size_t i = 0; i < n; i++)
                        if (strncmp (environ[i], "NCDU_LEVEL=", sizeof "NCDU_LEVEL=" - 1))
                            env[used++] = environ[i];
                    env[used] = deeper;
                    bos_exec_program ("sh", argv, env, 1);
                }
            }
            bos_program_missed ("ncdu: ", "sh", 127);
        }
        if (pid > 0)
            status = bos_program_end (&guard, pid, 127);
        if (ndu_screen (r) < 0) {
            r->stop = 1;
            errno = ENOTTY;
            ndu_fail (r, "the terminal is gone");
        } else if (pid < 0 || status == 127 || status == 126)
            snprintf (r->message, sizeof r->message, "Can't run the shell: %s", shell);
    }
    if (fd >= 0)
        close (fd);
    free (shell);
    free (level);
    return r->stop || bos_stopped ();
}

/* --- the browser -------------------------------------------------------- */

static int
ndu_sort_by (ndu_run *r, int by, int descending)
{
    r->o.descending = r->o.sort == by ? !r->o.descending : descending;
    r->o.sort = by;
    r->info = 0;
    int rc = ndu_list (r, NULL);
    r->sel = r->top = 0;
    return rc < 0;
}

/* 1 when the run is to end; run->err when that is for an error. */
static int
ndu_browser_key (ndu_run *r, int k)
{
    ndu_node *n = ndu_selected (r);
    int page = r->rows > 3 ? r->rows - 2 : 1;

    if (k == NDU_K_QUIT)
        return 1;
    if (k == BLS_ERR)
        return 0;
    if (r->message[0]) {
        r->message[0] = '\0';
        return 0;
    }
    if (r->leaving) {
        r->leaving = 0;
        return k == 'y' || k == 'Y';
    }
    if (r->info && n) {
        ndu_find_twins (r, n);
        int links = r->info_page == 1;
        if (k == '1' || (k == BL_KEY_LEFT && links)) {
            r->info_page = 0;
            return 0;
        }
        if (r->ntwin && (k == '2' || (k == BL_KEY_RIGHT && !links))) {
            r->info_page = 1;
            return 0;
        }
        if (links && k == BL_KEY_UP) {
            r->info_top -= r->info_top > 0;
            return 0;
        }
        if (links && (k == BL_KEY_DOWN || k == ' ')) {
            r->info_top += r->info_top + NDU_LINK_ROWS < r->ntwin;
            return 0;
        }
        if (k == BL_KEY_ESC || k == 'q')
            k = 'i';                     /* they close the window */
    }

    switch (k) {
    case BL_KEY_UP:   r->sel--; break;
    case BL_KEY_DOWN: r->sel++; break;
    case BL_KEY_PGUP: r->sel -= page; break;
    case BL_KEY_PGDN: r->sel += page; break;
    case BL_KEY_HOME: r->sel = 0; break;
    case BL_KEY_END:  r->sel = r->n - 1; break;

    case 'n':
        return ndu_sort_by (r, NDU_BY_NAME, 0);
    case 's': case 'S':
        return ndu_sort_by (r, r->o.apparent ? NDU_BY_ASIZE : NDU_BY_DISK, 1);
    case 'C':
        return ndu_sort_by (r, NDU_BY_ITEMS, 1);
    case 'M':
        if (r->o.extended)
            return ndu_sort_by (r, NDU_BY_MTIME, 1);
        snprintf (r->message, sizeof r->message, "Times are only known with the option -e.");
        break;
    case 'm':
        if (r->o.extended)
            r->o.mtime = !r->o.mtime;
        else
            snprintf (r->message, sizeof r->message, "Times are only known with the option -e.");
        break;
    case 'a': case 'A':
        r->o.apparent = !r->o.apparent;
        r->info = 0;
        if (r->o.sort == NDU_BY_DISK || r->o.sort == NDU_BY_ASIZE)
            r->o.sort = r->o.apparent ? NDU_BY_ASIZE : NDU_BY_DISK;
        return ndu_list (r, n) < 0;
    case 't':
        r->o.dirs_first = !r->o.dirs_first;
        r->info = 0;
        return ndu_list (r, n) < 0;
    case 'e':
        r->o.hidden = !r->o.hidden;
        r->info = 0;
        return ndu_list (r, n) < 0;
    case 'g': {
        int next = ((r->o.graph | r->o.percent << 1) + 1) & 3;
        r->o.graph = next & 1;
        r->o.percent = next >> 1;
        r->info = 0;
        break;
    }
    case 'c':
        r->o.items = !r->o.items;
        break;
    case 'i':
        r->info = !r->info;
        r->info_page = r->info_top = 0;
        break;

    case BL_KEY_RIGHT: case BL_KEY_RET:
        r->info = 0;
        if (n && ndu_first (n))
            return ndu_open_list (r, n, NULL) < 0;
        break;
    case BL_KEY_LEFT: case BL_KEY_BS: case '<':
        r->info = 0;
        if (r->dir->parent)
            return ndu_open_list (r, r->dir->parent, r->dir) < 0;
        break;

    case '?':
        r->info = 0;
        ndu_help (r);
        return r->stop;
    case 'r':
        r->info = 0;
        if (r->o.can_refresh)
            return ndu_refresh (r);
        snprintf (r->message, sizeof r->message, "Directory refresh feature disabled.");
        break;
    case 'd':
        r->info = 0;
        if (!r->o.can_delete)
            snprintf (r->message, sizeof r->message, "Deletion feature disabled.");
        else if (n)
            return ndu_ask_delete (r);
        break;
    case 'b':
        r->info = 0;
        if (r->o.can_shell)
            return ndu_shell (r);
        snprintf (r->message, sizeof r->message, "Shell feature disabled.");
        break;

    case 'q': case BL_KEY_ESC:
        if (!r->o.confirm_quit)
            return 1;
        r->leaving = 1;
        break;
    }
    if (r->sel >= r->n)
        r->sel = r->n - 1;
    if (r->sel < 0)
        r->sel = 0;
    return 0;
}

/* The tree is there: count it, and show it until the user has seen enough. */
static int
ndu_browse (ndu_run *r)
{
    r->o.progress = 2;
    if (!r->w && ndu_screen (r) < 0) {
        builtin_error ("not a terminal");
        return -1;
    }
    r->rows = bls_lines ();
    r->cols = bls_cols ();
    r->dir = r->root;
    if (ndu_recount (r->root) < 0)
        return ndu_fail (r, NULL);
    if (ndu_list (r, NULL) < 0)
        return -1;
    do {
        ndu_draw_browser (r);
        bls_refresh (r->w);
    } while (!ndu_browser_key (r, ndu_key (r)));
    return r->err ? -1 : 0;
}

/* ====================================================================== */
/* Options                                                                */
/* ====================================================================== */

/* The options that set a number. Some have an opposite, for one that is in a
   configuration file. */
static const struct { const char *name; char letter; uint8_t at; int8_t value; } ndu_switches[] = {
#define O(field) (uint8_t) offsetof (ndu_options, field)
    { "one-file-system", 'x', O (one_fs), 1 }, { "cross-file-system", 0, O (one_fs), 0 },
    { "follow-symlinks", 'L', O (follow), 1 }, { "no-follow-symlinks", 0, O (follow), 0 },
    { "exclude-caches", 0, O (caches), 1 }, { "include-caches", 0, O (caches), 0 },
    { "exclude-kernfs", 0, O (kernfs), 1 }, { "include-kernfs", 0, O (kernfs), 0 },
    { "extended", 'e', O (extended), 1 }, { "no-extended", 0, O (extended), 0 },
    { "apparent-size", 'a', O (apparent), 1 }, { "disk-usage", 0, O (apparent), 0 },
    { "si", 0, O (si), 1 }, { "no-si", 0, O (si), 0 },
    { "slow-ui-updates", 'q', O (slow), 1 }, { "fast-ui-updates", 0, O (slow), 0 },
    { NULL, '0', O (progress), 0 }, { NULL, '1', O (progress), 1 }, { NULL, '2', O (progress), 2 },
    { "enable-shell", 0, O (can_shell), 1 }, { "disable-shell", 0, O (can_shell), 0 },
    { "enable-delete", 0, O (can_delete), 1 }, { "disable-delete", 0, O (can_delete), 0 },
    { "enable-refresh", 0, O (can_refresh), 1 }, { "disable-refresh", 0, O (can_refresh), 0 },
    { "show-hidden", 0, O (hidden), 0 }, { "hide-hidden", 0, O (hidden), 1 },
    { "show-itemcount", 0, O (items), 1 }, { "hide-itemcount", 0, O (items), 0 },
    { "show-mtime", 0, O (mtime), 1 }, { "hide-mtime", 0, O (mtime), 0 },
    { "show-graph", 0, O (graph), 1 }, { "hide-graph", 0, O (graph), 0 },
    { "show-percent", 0, O (percent), 1 }, { "hide-percent", 0, O (percent), 0 },
    { "group-directories-first", 0, O (dirs_first), 1 }, { "no-group-directories-first", 0, O (dirs_first), 0 },
    { "enable-natsort", 0, O (natural), 1 }, { "disable-natsort", 0, O (natural), 0 },
    { "confirm-quit", 0, O (confirm_quit), 1 }, { "no-confirm-quit", 0, O (confirm_quit), 0 },
    { "confirm-delete", 0, O (confirm_delete), 1 }, { "no-confirm-delete", 0, O (confirm_delete), 0 },
#undef O
};

/* The options with a value. */
enum { NDU_V_NONE, NDU_V_EXCLUDE, NDU_V_FROM, NDU_V_STYLE, NDU_V_SORT, NDU_V_COLOR };
static const struct { const char *name; char letter; } ndu_valued[] = {
    [NDU_V_EXCLUDE] = { "exclude", 0 }, [NDU_V_FROM] = { "exclude-from", 'X' },
    [NDU_V_STYLE] = { "graph-style", 0 }, [NDU_V_SORT] = { "sort", 0 }, [NDU_V_COLOR] = { "color", 0 },
};

static int
ndu_is_valued (const char *name, char letter)
{
    for (int i = 1; i < NDU_ROWS (ndu_valued); i++)
        if (name ? !strcmp (name, ndu_valued[i].name) : letter == ndu_valued[i].letter)
            return i;
    return NDU_V_NONE;
}

/* 0 when there is no such option. */
static int
ndu_switch (ndu_run *r, const char *name, char letter)
{
    if (!name && letter == 'r') {        /* -r and -rr */
        if (r->o.can_delete == 0)
            r->o.can_shell = 0;
        r->o.can_delete = 0;
        return 1;
    }
    for (int i = 0; i < NDU_ROWS (ndu_switches); i++)
        if (name ? ndu_switches[i].name && !strcmp (name, ndu_switches[i].name)
                 : letter && letter == ndu_switches[i].letter) {
            *(int *) ((char *) &r->o + ndu_switches[i].at) = ndu_switches[i].value;
            return 1;
        }
    return 0;
}

/* The place of TEXT, of which the first LEN bytes count, in the list NAMES. */
static int
ndu_choice (const char *text, size_t len, const char *const *names)
{
    for (int i = 0; names[i]; i++)
        if (strlen (names[i]) == len && !strncmp (names[i], text, len))
            return i;
    return -1;
}

/* 0, an exit status after a message, or -1 without one when QUIET. */
static int
ndu_value (ndu_run *r, int option, const char *value, int quiet)
{
    static const char *const styles[] = { "hash", "half-block", "eighth-block", "eigth-block", NULL };
    static const char *const themes[] = { "off", "dark", "dark-bg", NULL };
    static const char *const columns[] = { "name", "disk-usage", "apparent-size", "itemcount", "mtime", NULL };
    int k = -1, e;
    size_t len = strlen (value);
    switch (option) {
    case NDU_V_EXCLUDE:
        if (ndu_pattern_add (r, value) == 0)
            return 0;
        builtin_error ("out of memory");
        return EXECUTION_FAILURE;
    case NDU_V_FROM:
        if (!(e = ndu_pattern_file (r, value)))
            return 0;
        if (quiet)
            return -1;
        builtin_error ("cannot open %s: %s", value, strerror (e));
        return EXECUTION_FAILURE;
    case NDU_V_STYLE:
        if ((k = ndu_choice (value, len, styles)) >= 0)
            r->o.style = k < 3 ? k : 2;
        break;
    case NDU_V_COLOR:
        if ((k = ndu_choice (value, len, themes)) >= 0)
            r->o.theme = k;
        break;
    case NDU_V_SORT: {
        int asc = len > 4 && !strcmp (value + len - 4, "-asc");
        int desc = len > 5 && !strcmp (value + len - 5, "-desc");
        if ((k = ndu_choice (value, len - (asc ? 4 : desc ? 5 : 0), columns)) >= 0) {
            r->o.sort = k;               /* the same order as NDU_BY_* */
            r->o.descending = asc ? 0 : desc ? 1 : k != NDU_BY_NAME && k != NDU_BY_MTIME;
        }
        break;
    }
    }
    if (k >= 0)
        return 0;
    if (quiet)
        return -1;
    builtin_error ("invalid argument for --%s: %s", ndu_valued[option].name, value);
    return EX_USAGE;
}

/* The options of a configuration file: one per line, with "--name value" or
   "--name=value"; '#' begins a comment, and an '@' before the option means that it
   does not matter when it is unknown or its value is wrong. */
static int
ndu_config_file (ndu_run *r, const char *file)
{
    FILE *f = fopen (file, "re");
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    int rc = 0;
    if (!f) {
        if (errno == ENOENT || errno == ENOTDIR)
            return 0;
        builtin_error ("%s: %s (--ignore-config skips the configuration files)", file, strerror (errno));
        return EXECUTION_FAILURE;
    }
    errno = 0;
    while (!rc && (len = getline (&line, &cap, f)) >= 0) {
        while (len > 0 && strchr (" \t\r\n", line[len - 1]))
            line[--len] = '\0';
        char *s = line + strspn (line, " \t"), *value;
        int quiet = *s == '@', option, known = 0;
        s += quiet;
        if (!*s || *s == '#')
            continue;
        value = s + strcspn (s, strncmp (s, "--", 2) ? " \t" : " \t=");
        if (*value) {
            *value++ = '\0';
            value += strspn (value, " \t");
        }
        const char *name = !strncmp (s, "--", 2) ? s + 2 : NULL;
        if (name || (s[0] == '-' && s[1])) {
            if ((option = ndu_is_valued (name, name ? 0 : s[1]))) {
                if (!name && s[2])
                    value = s + 2;           /* -XFILE */
                known = *value != '\0';
                if (known) {
                    char *full = option == NDU_V_EXCLUDE || option == NDU_V_FROM
                        ? bash_tilde_expand (value, 0) : NULL;
                    rc = ndu_value (r, option, full ? full : value, quiet);
                    free (full);
                    if (rc < 0)
                        rc = 0;
                }
            } else if (!*value) {
                known = 1;
                if (name)
                    known = ndu_switch (r, name, 0);
                else
                    for (const char *c = s + 1; *c; c++)
                        known &= ndu_switch (r, NULL, *c);
            }
        }
        if (!known && !quiet) {
            builtin_error ("%s: unknown option or missing value: %s (--ignore-config skips the configuration files)",
                           file, s);
            rc = EXECUTION_FAILURE;
        }
    }
    if (!rc && ferror (f)) {
        builtin_error ("%s: %s", file, strerror (errno ? errno : EIO));
        rc = EXECUTION_FAILURE;
    }
    free (line);
    fclose (f);
    return rc;
}

static int
ndu_config (ndu_run *r)
{
    int rc = ndu_config_file (r, "/etc/ncdu.conf");
    char *dir = ndu_env ("XDG_CONFIG_HOME"), *file = NULL;
    const char *below = "ncdu/config";
    if (!dir) {
        dir = ndu_env ("HOME");
        below = ".config/ncdu/config";
    }
    if (!rc && dir) {
        if (asprintf (&file, "%s/%s", dir, below) < 0) {
            file = NULL;
            builtin_error ("out of memory");
            rc = EXECUTION_FAILURE;
        } else
            rc = ndu_config_file (r, file);
    }
    free (file);
    free (dir);
    return rc;
}

static const char *const ndu_usage_lines[] = {
    "Disk usage browser (ncdu, without ncurses).",
    "",
    "    ncdu [OPTION]... [PATH]",
    "    ncdu [OPTION]... -f FILE",
    "",
    "Scans PATH (default '.') and shows on the full screen what takes the space.",
    "When standard output is no terminal, a listing as du's is printed instead.",
    "",
    "Mode:",
    "    -p, --print           print the bytes of each directory, as du does",
    "    -t, --total           print only the number of bytes of PATH",
    "    -o FILE               save the scan to FILE ('-' = stdout) as ncdu JSON",
    "    -f FILE               load a saved scan from FILE ('-' = stdin)",
    "    -e, --extended        keep owner, mode and mtime too (columns, saved scans)",
    "    --ignore-config       do not read the configuration files",
    "    -h, --help            show this help",
    "    -V, --version         show version",
    "",
    "Scan:",
    "    -x, --one-file-system stay on the starting filesystem",
    "    --exclude PATTERN     leave out items whose path matches PATTERN",
    "    -X, --exclude-from FILE  leave out items matching a pattern in FILE",
    "    --exclude-caches      leave out directories with a CACHEDIR.TAG",
    "    --exclude-kernfs      leave out procfs, sysfs, cgroup and the like",
    "    -L, --follow-symlinks count the files that symbolic links lead to",
    "",
    "Browser:",
    "    -a, --apparent-size   show apparent sizes, not disk usage (also -p, -t)",
    "    -0, -1, -2            progress of the scan: none, one line, full screen",
    "    -q, --slow-ui-updates show the progress every 2 seconds only",
    "    -r, -rr               read only: no deleting; no shell either",
    "    --enable-delete, --enable-shell, --enable-refresh  and --disable-...",
    "    --si                  units of 1000, not of 1024",
    "    --hide-hidden         begin without hidden and excluded items",
    "    --show-itemcount, --show-mtime, --show-graph, --show-percent",
    "                          begin with these columns (--hide-...: without)",
    "    --graph-style STYLE   hash, half-block or eighth-block",
    "    --sort COLUMN[-asc|-desc]  disk-usage, name, apparent-size, itemcount, mtime",
    "    --disable-natsort     sort a10 before a9",
    "    --group-directories-first  directories before files",
    "    --confirm-quit, --no-confirm-delete  what is asked before",
    "    --color SCHEME        off, dark or dark-bg",
    "",
    "Options can also be in /etc/ncdu.conf and $XDG_CONFIG_HOME/ncdu/config",
    "(~/.config/ncdu/config), one per line; -p and -t do not take -a from there.",
    NULL
};

static int
ndu_usage (void)
{
    builtin_usage ();
    return EX_USAGE;
}

/* ====================================================================== */
/* Running it                                                             */
/* ====================================================================== */

typedef struct { int print, total; const char *path, *out, *in; } ndu_mode;

/* The command line. -1 to go on, or the exit status. */
static int
ndu_arguments (ndu_run *r, WORD_LIST *list, ndu_mode *m)
{
    int end = 0;
    for (WORD_LIST *p = list; p; p = p->next) {
        const char *w = p->word->word, *value;
        int option, rc;
        if (end || w[0] != '-' || !w[1]) {
            if (m->path) {
                builtin_error ("only one PATH allowed");
                return EX_USAGE;
            }
            m->path = w;
            continue;
        }
        if (!strcmp (w, "--")) {
            end = 1;
            continue;
        }
        if (w[1] == '-') {
            char name[40];
            size_t len = strcspn (w + 2, "=");
            value = w[2 + len] ? w + 2 + len + 1 : NULL;
            snprintf (name, sizeof name, "%.*s", (int) (len < sizeof name ? len : sizeof name), w + 2);
            option = ndu_is_valued (name, 0);
            if (option) {
                if (!value) {
                    if (!p->next) {
                        builtin_error ("%s: option requires an argument", w);
                        return ndu_usage ();
                    }
                    p = p->next;
                    value = p->word->word;
                }
                if ((rc = ndu_value (r, option, value, 0)))
                    return rc;
                continue;
            }
            if (value) ;
            else if (!strcmp (name, "help")) {
                for (int i = 0; ndu_usage_lines[i]; i++)
                    puts (ndu_usage_lines[i]);
                return EXECUTION_SUCCESS;
            } else if (!strcmp (name, "version")) {
                puts ("ncdu " NDU_VERSION " (bash-loadable, ncurses-free)");
                return EXECUTION_SUCCESS;
            } else if (!strcmp (name, "print")) { m->print = 1; continue; }
            else if (!strcmp (name, "total")) { m->total = 1; continue; }
            else if (!strcmp (name, "ignore-config") || ndu_switch (r, name, 0))
                continue;
            builtin_error ("invalid option: %s", w);
            return ndu_usage ();
        }
        /* letters, which can be together (-ax); a value is the rest of the word
           (-oFILE) or the next word */
        for (const char *c = w + 1; *c; c++) {
            option = ndu_is_valued (NULL, *c);
            if (option || *c == 'o' || *c == 'f') {
                value = c[1] ? c + 1 : NULL;
                if (!value) {
                    if (!p->next) {
                        builtin_error ("-%c: option requires an argument", *c);
                        return ndu_usage ();
                    }
                    p = p->next;
                    value = p->word->word;
                }
                if (*c == 'o') m->out = value;
                else if (*c == 'f') m->in = value;
                else if ((rc = ndu_value (r, option, value, 0)))
                    return rc;
                break;
            }
            if (*c == 'h' || *c == '?') {
                for (int i = 0; ndu_usage_lines[i]; i++)
                    puts (ndu_usage_lines[i]);
                return EXECUTION_SUCCESS;
            }
            if (*c == 'V' || *c == 'v') {
                puts ("ncdu " NDU_VERSION " (bash-loadable, ncurses-free)");
                return EXECUTION_SUCCESS;
            }
            if (*c == 'p') m->print = 1;
            else if (*c == 't') m->total = 1;
            else if (!ndu_switch (r, NULL, *c)) {
                builtin_error ("invalid option: %s", w);
                return ndu_usage ();
            }
        }
    }
    if (m->out && (m->print || m->total)) {
        builtin_error ("-o cannot be combined with -p or -t");
        return EX_USAGE;
    }
    if (m->in && m->path) {
        builtin_error ("-f reads a saved scan; no PATH may be given");
        return EX_USAGE;
    }
    return -1;
}

static int
ndu_open_out (ndu_run *r, const char *file)
{
    r->out = strcmp (file, "-") ? fopen (file, "we") : stdout;
    if (r->out)
        return 0;
    builtin_error ("%s: %s", file, strerror (errno));
    return -1;
}

/* The source had to stop: say why. */
static void
ndu_report (ndu_run *r, const char *name)
{
    ndu_screen_end (r);
    if (r->line)
        fputc ('\n', stderr);
    r->line = 0;
    if (r->err == ENOMEM && !r->what)
        builtin_error ("out of memory");
    else if (r->err)
        builtin_error ("%s%s%s: %s", name ? name : "", name && r->what ? ": " : "",
                       r->what ? r->what : "", strerror (r->err));
}

/* From a saved scan to the sink. */
static int
ndu_run_load (ndu_run *r, const ndu_mode *m, const ndu_sink *sink, int twice)
{
    ndu_in in = { .fd = STDIN_FILENO, .line = 1 };
    const char *file = m->in;
    if (strcmp (file, "-") && (in.fd = open (file, O_RDONLY | O_CLOEXEC)) < 0) {
        builtin_error ("%s: %s", file, strerror (errno));
        return -1;
    }
    /* A file with an error in it must give no output, so it is read twice; from
       memory when it cannot be, or when it is the file to write. */
    struct stat from, to;
    off_t start = twice ? lseek (in.fd, 0, SEEK_CUR) : 0;
    if (m->out && fstat (in.fd, &from) == 0 && stat (m->out, &to) == 0
        && from.st_dev == to.st_dev && from.st_ino == to.st_ino)
        start = -1;
    in.keep = twice && start < 0;
    r->sink = twice ? &ndu_none : sink;
    ndu_begin (r);
    int rc = ndu_load (r, &in);
    if (twice && rc == 0 && !in.rerr) {
        if (in.keep)
            in.i = 0;
        else {
            in.i = in.n = 0;
            if (lseek (in.fd, start, SEEK_SET) < 0)
                in.rerr = errno;
        }
        in.eof = in.keep;
        in.line = 1;
        in.col = 0;
        r->depth = 0;
        r->sink = sink;
        if (m->out && ndu_open_out (r, m->out) < 0)
            rc = -2;
        else {
            ndu_begin (r);
            rc = ndu_load (r, &in);
        }
    }
    r->depth = 0;
    if (in.rerr && !r->stop) {
        ndu_screen_end (r);
        builtin_error ("%s: %s", file, strerror (in.rerr));
        rc = -1;
    } else if (in.err && !r->stop) {
        ndu_screen_end (r);
        if (r->line)
            fputc ('\n', stderr);
        r->line = 0;
        builtin_error ("%s: line %zu byte %zu: %s", file, in.err_line, in.err_col, in.err);
    } else if (rc == -1 && !r->stop)
        ndu_report (r, m->out && r->what ? m->out : file);
    if (in.fd != STDIN_FILENO)
        close (in.fd);
    free (in.b);
    ndu_drop (&in.key);
    ndu_drop (&in.text);
    ndu_drop (&in.name);
    return rc;
}

/* From a scan to the sink. FULL: the root has its absolute path. */
static int
ndu_run_scan (ndu_run *r, const ndu_mode *m, const ndu_sink *sink, int full)
{
    struct stat st;
    char *real = NULL;
    int fd;
    if (full || r->npattern) {
        /* Patterns match absolute paths. */
        if (!(real = realpath (m->path, NULL))) {
            builtin_error ("%s: %s", m->path, strerror (errno));
            return -1;
        }
    }
    int e = ndu_set (&r->path, real ? real : m->path);
    free (real);
    if (e < 0) {
        builtin_error ("out of memory");
        return -1;
    }
    r->base = r->path.n;
    r->shown = full ? NULL : m->path;
    fd = open (m->path, NDU_OPENDIR);
    if (fd < 0 || fstat (fd, &st) != 0) {
        builtin_error ("%s: %s", m->path, strerror (errno));
        if (fd >= 0)
            close (fd);
        else if (!full && !r->total_only && lstat (m->path, &st) == 0)
            printf ("%lld\t%s\n", r->apparent ? 0LL : (long long) st.st_blocks * 512, m->path);
        return -1;
    }
    if (m->out && ndu_open_out (r, m->out) < 0) {
        close (fd);
        return -1;
    }
    r->sink = sink;
    ndu_begin (r);
    int rc = ndu_scan (r, fd, &st, full ? r->path.s : m->path);
    ndu_close_levels (r);
    if (rc < 0 && !r->stop)
        ndu_report (r, m->out && r->what ? m->out : m->path);
    return rc;
}

static int
ndu_main (ndu_run *r, WORD_LIST *list)
{
    ndu_mode m = { 0 };
    int config = 1, rc, apparent;
    for (WORD_LIST *p = list; p && strcmp (p->word->word, "--"); p = p->next)
        if (!strcmp (p->word->word, "--ignore-config") || !strcmp (p->word->word, "--help")
            || !strcmp (p->word->word, "--version"))
            config = 0;
    if (config && (rc = ndu_config (r)))
        return rc;
    apparent = r->o.apparent;
    r->o.apparent = -1;
    if ((rc = ndu_arguments (r, list, &m)) >= 0)
        return rc;

    int batch = m.print || m.total || (!m.out && !isatty (STDOUT_FILENO));
    struct stat st;
    if (!m.in) {
        /* du does not follow a link, the others do. */
        if (!m.path)
            m.path = ".";
        if ((batch ? lstat (m.path, &st) : stat (m.path, &st)) != 0) {
            builtin_error ("%s: %s", m.path, strerror (errno));
            return EXECUTION_FAILURE;
        }
        if (!S_ISDIR (st.st_mode)) {
            if (m.out) {
                builtin_error ("%s: %s", m.path, strerror (ENOTDIR));
                return EXECUTION_FAILURE;
            }
            long long size = r->o.apparent == 1 ? (long long) st.st_size : (long long) st.st_blocks * 512;
            if (m.total)
                printf ("%lld\n", size);
            else
                printf ("%lld\t%s\n", size, m.path);
            return EXECUTION_SUCCESS;
        }
    }
    r->imported = m.in != NULL;
    if (r->o.can_delete < 0)  r->o.can_delete = !m.in;
    if (r->o.can_shell < 0)   r->o.can_shell = !m.in;
    if (r->o.can_refresh < 0) r->o.can_refresh = !m.in;

    if (batch) {
        r->apparent = r->o.apparent == 1;
        r->total_only = m.total;
        r->dedupe = 1;
        r->o.progress = r->o.progress > 0;
        rc = m.in ? ndu_run_load (r, &m, &ndu_du, !m.total) : ndu_run_scan (r, &m, &ndu_du, 0);
        if (rc == 0 && m.total)
            printf ("%lld\n", (long long) r->total);
    } else {
        if (r->o.apparent < 0)
            r->o.apparent = apparent;
        if (r->o.sort < 0) {
            r->o.sort = r->o.apparent ? NDU_BY_ASIZE : NDU_BY_DISK;
            r->o.descending = 1;
        }
        if (r->o.theme < 0) {
            char *plain = ndu_env ("NO_COLOR");
            r->o.theme = plain ? 0 : 1;
            free (plain);
        }
        if (r->o.progress < 0)
            r->o.progress = !m.out ? 2 : strcmp (m.out, "-") && isatty (STDERR_FILENO);
        if (r->o.progress == 2 && ndu_screen (r) < 0) {
            builtin_error ("not a terminal");
            return EXECUTION_FAILURE;
        }
        r->dedupe = r->o.progress > 0;
        if (m.out) {
            rc = m.in ? ndu_run_load (r, &m, &ndu_json, 1) : ndu_run_scan (r, &m, &ndu_json, 1);
            if (r->out && r->out != stdout && fclose (r->out) != 0 && rc == 0) {
                builtin_error ("%s: %s", m.out, strerror (errno));
                rc = -1;
            }
            r->out = NULL;
        } else {
            if (ndu_arena_new (r) < 0) {
                builtin_error ("out of memory");
                return EXECUTION_FAILURE;
            }
            rc = m.in ? ndu_run_load (r, &m, &ndu_tree, 0) : ndu_run_scan (r, &m, &ndu_tree, 1);
            if (r->line)
                fputc ('\n', stderr);
            r->line = 0;
            if (rc == 0 && ndu_browse (r) < 0) {
                if (r->err)
                    ndu_report (r, NULL);
                rc = -1;
            }
        }
    }
    ndu_screen_end (r);
    if (r->line)
        fputc ('\n', stderr);
    /* The user ended a scan for the browser: that is no failure of the scan. */
    return rc < 0 ? EXECUTION_FAILURE : r->status;
}

int
ncdu_builtin (WORD_LIST *list)
{
    ndu_run *r = calloc (1, sizeof *r);
    if (!r) {
        builtin_error ("out of memory");
        return EXECUTION_FAILURE;
    }
    r->status = EXECUTION_SUCCESS;
    r->o = (ndu_options) { .graph = 1, .natural = 1, .confirm_delete = 1, .sort = -1, .theme = -1,
                           .can_delete = -1, .can_shell = -1, .can_refresh = -1, .progress = -1 };
    int rc = ndu_main (r, list);
    ndu_screen_end (r);
    ndu_close_levels (r);
    if (r->out && r->out != stdout)
        fclose (r->out);
    while (r->arenas) {
        ndu_arena *next = r->arenas->next;
        ndu_arena_free (r->arenas);
        r->arenas = next;
    }
    for (int i = 0; i < r->npattern; i++)
        free (r->pattern[i].text);
    free (r->pattern);
    free (r->level);
    free (r->links.slot);
    free (r->sum);
    free (r->devs);
    free (r->list);
    free (r->twin);
    ndu_drop (&r->path);
    ndu_drop (&r->names);
    ndu_drop (&r->dents);
    ndu_drop (&r->json);
    ndu_drop (&r->crop);
    ndu_drop (&r->tmp);
    ndu_drop (&r->where);
    free (r);
    return rc;
}

char *ncdu_doc[] = {
    "Disk usage browser (ncdu, without ncurses).",
    "",
    "    ncdu [OPTION]... [PATH]",
    "    ncdu [OPTION]... -f FILE",
    "",
    "Scans PATH (default '.') and presents an interactive full-screen browser.",
    "Disk usage follows GNU du: blocks*512, hardlinks counted once. Non-tty",
    "stdout falls back to a du-compatible listing. Scan errors are diagnosed and",
    "return failure; unavailable operands emit no row. -o saves the scan in ncdu's",
    "JSON export format instead (unreadable entries are marked read_error there);",
    "-f loads such a file in place of a scan.",
    "",
    "Options:",
    "    -a, --apparent-size   report apparent size (st_size)",
    "    -x, --one-file-system stay on the starting filesystem",
    "    -p, --print           du-compatible per-directory listing (batch)",
    "    -t, --total           print grand total bytes only (batch)",
    "    -o FILE               save the scan to FILE ('-' = stdout) as ncdu JSON",
    "    -f FILE               load a saved scan from FILE ('-' = stdin)",
    "    -e, --extended        include owner, mode and mtime",
    "    --exclude PATTERN     leave out items whose path matches PATTERN",
    "    -X, --exclude-from FILE  leave out items matching a pattern in FILE",
    "    -r                    read only: nothing can be deleted",
    "    -h, --help            show all options",
    "    -V, --version         show version",
    "",
    "Keys: up/down move, right/enter open, left up, n/s/C/M sort, d delete, i info,",
    "r read again, b shell, ? help, q quit.",
    (char *) NULL
};

struct builtin ncdu_struct = {
    "ncdu",
    ncdu_builtin,
    BUILTIN_ENABLED,
    ncdu_doc,
    "ncdu [-aeptx] [--exclude PAT] [-X FILE] [-o FILE] [-f FILE | PATH]",
    0
};
