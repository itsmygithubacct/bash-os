/* SPDX-License-Identifier: MIT */
/* A power cut for tests/git-power-cut.py, as an LD_PRELOAD. Every file that is
   opened for writing is remembered with the length that a sync has seen. Right
   after change number CUT_AT of a name (rename, link, unlink) each of them is cut to
   that length, which is what a disk may have kept, and all processes end. An entry
   added to a reflog counts as a change too, and stays when the cut is right behind
   it: the disk is free to write that one first. With
   CUT_DEAF no sync counts: the test has to see the damage then. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define FILES 20000
static struct shared {
    int n, changes;
    struct { dev_t dev; ino_t ino; off_t safe; char path[300]; } file[FILES];
} *s;
static int cut_at, deaf;

#define REAL(NAME) static __typeof__ (NAME) *real; if (!real) real = (__typeof__ (NAME) *) dlsym (RTLD_NEXT, #NAME)

static __attribute__ ((constructor)) void
start (void)
{
    const char *at = getenv ("CUT_AT"), *state = getenv ("CUT_STATE");
    if (!at || !state) return;
    int fd = open (state, O_RDWR | O_CLOEXEC);
    if (fd < 0) return;
    void *map = mmap (NULL, sizeof *s, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close (fd);
    if (map != MAP_FAILED) { s = map; cut_at = atoi (at); deaf = getenv ("CUT_DEAF") != NULL; }
}

/* The file behind FD: with ADD it is new to the disk from here on. */
static void
note (int fd, int add, int safe)
{
    struct stat st;
    int saved = errno;
    if (!s || fd < 0 || fstat (fd, &st) < 0 || !S_ISREG (st.st_mode)) { errno = saved; return; }
    int i = 0, n = __atomic_load_n (&s->n, __ATOMIC_SEQ_CST);
    while (i < n && (s->file[i].ino != st.st_ino || s->file[i].dev != st.st_dev)) i++;
    if (i == n && add && (i = __atomic_fetch_add (&s->n, 1, __ATOMIC_SEQ_CST)) < FILES) {
        char link[64];
        snprintf (link, sizeof link, "/proc/self/fd/%d", fd);
        ssize_t got = readlink (link, s->file[i].path, sizeof s->file[i].path - 1);
        if (got > 0) s->file[i].path[got] = '\0';
        s->file[i].dev = st.st_dev;
        s->file[i].ino = st.st_ino;
        s->file[i].safe = add == 2 ? 0 : st.st_size;
        n = i + 1;
    }
    if (i < n && safe && !deaf) s->file[i].safe = st.st_size;
    /* What O_TRUNC took away is gone. */
    if (i < n && add && st.st_size < s->file[i].safe) s->file[i].safe = st.st_size;
    errno = saved;
}

/* The files in the folder FROM are in the folder TO now. */
static void
moved (const char *from, const char *to)
{
    char now[PATH_MAX], path[PATH_MAX];
    struct stat st;
    size_t n = strlen (from);
    int saved = errno;
    if (s && stat (to, &st) == 0 && S_ISDIR (st.st_mode) && realpath (to, now))
        for (int i = 0; i < s->n; i++)
            if (!strncmp (s->file[i].path, from, n) && s->file[i].path[n] == '/'
                && snprintf (path, sizeof path, "%s%s", now, s->file[i].path + n) < (int) sizeof s->file[i].path)
                strcpy (s->file[i].path, path);
    errno = saved;
}

static void
change (int log)
{
    struct stat st;
    if (__atomic_add_fetch (&s->changes, 1, __ATOMIC_SEQ_CST) != cut_at) return;
    for (int i = 0; i < s->n; i++)
        if (!(log && strstr (s->file[i].path, "/logs/")) &&
            stat (s->file[i].path, &st) == 0 && S_ISREG (st.st_mode) && st.st_ino == s->file[i].ino && st.st_size > s->file[i].safe) {
            chmod (s->file[i].path, 0600);
            if (truncate (s->file[i].path, s->file[i].safe) < 0) perror (s->file[i].path);
        }
    kill (0, SIGKILL);
}

/* Only regular files count: a folder can have the number of a file that is gone. */
static void
renamed (int newdir, const char *to)
{
    struct stat st;
    int saved = errno;
    if (!s) return;
    if (to && newdir == AT_FDCWD && fstatat (newdir, to, &st, AT_SYMLINK_NOFOLLOW) == 0
        && S_ISREG (st.st_mode))
        for (int i = 0; i < s->n; i++)
            if (s->file[i].ino == st.st_ino && s->file[i].dev == st.st_dev && !realpath (to, s->file[i].path))
                snprintf (s->file[i].path, sizeof s->file[i].path, "%s", to);
    change (0);
    errno = saved;
}

int
open (const char *path, int flags, ...)
{
    REAL (open);
    va_list a;
    va_start (a, flags);
    int mode = flags & (O_CREAT | __O_TMPFILE) ? va_arg (a, int) : 0;
    va_end (a);
    int fd = real (path, flags, mode);
    if (flags & (O_WRONLY | O_RDWR)) note (fd, 1, 0);
    return fd;
}
int open64 (const char *path, int flags, ...) __attribute__ ((alias ("open")));

int
openat (int dir, const char *path, int flags, ...)
{
    REAL (openat);
    va_list a;
    va_start (a, flags);
    int mode = flags & (O_CREAT | __O_TMPFILE) ? va_arg (a, int) : 0;
    va_end (a);
    int fd = real (dir, path, flags, mode);
    if (flags & (O_WRONLY | O_RDWR)) note (fd, 1, 0);
    return fd;
}
int openat64 (int dir, const char *path, int flags, ...) __attribute__ ((alias ("openat")));

int mkstemp (char *t) { REAL (mkstemp); int fd = real (t); note (fd, 2, 0); return fd; }
int mkstemp64 (char *t) __attribute__ ((alias ("mkstemp")));
int mkostemp (char *t, int f) { REAL (mkostemp); int fd = real (t, f); note (fd, 2, 0); return fd; }
int mkostemp64 (char *t, int f) __attribute__ ((alias ("mkostemp")));

FILE *
fopen (const char *path, const char *mode)
{
    REAL (fopen);
    FILE *f = real (path, mode);
    if (f && (strchr (mode, 'w') || strchr (mode, 'a') || strchr (mode, '+'))) note (fileno (f), 1, 0);
    return f;
}
FILE *fopen64 (const char *path, const char *mode) __attribute__ ((alias ("fopen")));

int
fclose (FILE *f)
{
    REAL (fclose);
    char link[64], path[PATH_MAX];
    int saved = errno, log = 0;
    if (s && f && fileno (f) >= 0) {
        snprintf (link, sizeof link, "/proc/self/fd/%d", fileno (f));
        ssize_t got = readlink (link, path, sizeof path - 1);
        int how = fcntl (fileno (f), F_GETFL);
        if (got > 0) path[got] = '\0';
        log = got > 0 && strstr (path, "/.git/logs/") && how >= 0 && (how & O_ACCMODE) != O_RDONLY;
    }
    errno = saved;
    int r = real (f);
    saved = errno;
    if (log) change (1);
    errno = saved;
    return r;
}

int fsync (int fd) { REAL (fsync); int r = real (fd); if (!r) note (fd, 0, 1); return r; }
int fdatasync (int fd) { REAL (fdatasync); int r = real (fd); if (!r) note (fd, 0, 1); return r; }

int
rename (const char *a, const char *b)
{
    REAL (rename);
    char was[PATH_MAX];
    int saved = errno, known = s && realpath (a, was);
    errno = saved;
    int r = real (a, b);
    if (!r && known) moved (was, b);
    if (!r) renamed (AT_FDCWD, b);
    return r;
}
int renameat (int x, const char *a, int y, const char *b) { REAL (renameat); int r = real (x, a, y, b); if (!r) renamed (y, b); return r; }
int link (const char *a, const char *b) { REAL (link); int r = real (a, b); if (!r) renamed (AT_FDCWD, b); return r; }
int linkat (int x, const char *a, int y, const char *b, int f) { REAL (linkat); int r = real (x, a, y, b, f); if (!r) renamed (y, b); return r; }
int unlink (const char *a) { REAL (unlink); int r = real (a); if (!r) renamed (AT_FDCWD, NULL); return r; }
int unlinkat (int x, const char *a, int f) { REAL (unlinkat); int r = real (x, a, f); if (!r) renamed (x, NULL); return r; }
