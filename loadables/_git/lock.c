/* SPDX-License-Identifier: MIT */
/* _git/lock.c — git's lock files. See lock.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <sys/stat.h>

#include "loadables.h"

#include "lock.h"
#include "odb.h"

int bgit_shared;

int
bgit_shared_value (const char *value, int *out)
{
    static const struct { const char *name; int mode; } names[] = {
        { "umask", 0 }, { "group", 0660 }, { "all", 0664 }, { "world", 0664 },
        { "everybody", 0664 }, { "false", 0 }, { "no", 0 }, { "off", 0 }, { "", 0 },
        { "true", 0660 }, { "yes", 0660 }, { "on", 0660 } };
    *out = 0660;
    if (!value) return 0;
    char *end;
    long mode = strtol (value, &end, 8);
    if (*value && !*end) {
        if (mode < 0 || mode > 07777) return -1;
        *out = mode == 0 ? 0 : mode == 1 ? 0660 : mode == 2 ? 0664 : -(int) (mode & 0666);
        if (mode > 2 && (mode & 0600) != 0600) {
            *out = (int) mode;
            return 1;
        }
        return 0;
    }
    /* The first three are words of their own, a yes or no is in any case. */
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (!(i < 5 ? strcmp : strcasecmp) (value, names[i].name)) {
            *out = names[i].mode;
            return 0;
        }
    return -1;
}

void
bgit_share (const char *path)
{
    struct stat st;
    if (!bgit_shared || lstat (path, &st) < 0 || S_ISLNK (st.st_mode)) return;
    int more = bgit_shared < 0 ? -bgit_shared : bgit_shared, mode = (int) (st.st_mode & 07777);
    /* What the owner may not write or run nobody else may. */
    if (!(mode & 0200)) more &= ~0222;
    if (mode & 0100) more |= (more & 0444) >> 2;
    mode = (bgit_shared < 0 ? mode & ~0777 : mode) | more;
    if (S_ISDIR (st.st_mode)) {
        mode |= (mode & 0444) >> 2;
        /* What is made in it is for the same group. */
        if (mode & 0070) mode |= 02000;
    }
    /* One of somebody else cannot be changed, and was made right by them. */
    if (mode != (int) (st.st_mode & 07777) && chmod (path, (mode_t) mode) < 0) return;
}

int
bgit_mkdir (const char *path)
{
    if (mkdir (path, 0777) < 0) return -1;
    bgit_share (path);
    return 0;
}

int
bgit_umask (void)
{
    mode_t mask = umask (0);
    umask (mask);
    return (int) mask;
}

/* Locks this process holds, newest first. */
static bgit_lock *bgit_locks_held;

/* Create every directory above PATH, as git does for a new ref. */
static int
bgit_lock_mkdir_parents (const char *path)
{
    char buf[4096];
    if (snprintf (buf, sizeof buf, "%s", path) >= (int) sizeof buf)
        return -1;
    char *slash = strrchr (buf, '/');
    if (!slash || slash == buf) return 0;
    *slash = '\0';
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        if (bgit_mkdir (buf) < 0 && errno != EEXIST) return -1;
        *p = '/';
    }
    if (bgit_mkdir (buf) < 0 && errno != EEXIST) return -1;
    return 0;
}

/* Give up a lock we never took: free the fields, and leave whatever is on
   disk alone. Rolling back here would delete the lock another writer holds. */
static void
bgit_lock_abandon (bgit_lock *lock)
{
    free (lock->path);
    free (lock->lock_path);
    memset (lock, 0, sizeof *lock);
    lock->fd = -1;
}

mode_t
bgit_file_mode (mode_t mode)
{
    mode_t mask = umask (0);
    umask (mask);
    return mode & ~mask;
}

int bgit_wait_ref = 100, bgit_wait_packed = 1000;

int
bgit_lock_try (bgit_lock *lock, const char *path, int wait)
{
    memset (lock, 0, sizeof *lock);
    lock->fd = -1;
    size_t need = strlen (path) + sizeof ".lock";
    lock->path = strdup (path);
    lock->lock_path = malloc (need);
    if (!lock->path || !lock->lock_path) {
        bgit_lock_abandon (lock);
        errno = ENOMEM;
        return -1;
    }
    snprintf (lock->lock_path, need, "%s.lock", path);
    int why = 0;
    if (bgit_lock_mkdir_parents (lock->lock_path) < 0) why = errno;
    /* No signal comes between the file and the note that it is ours. */
    sigset_t all, before;
    sigfillset (&all);
    for (int waited = 0; !why; ) {
        sigprocmask (SIG_BLOCK, &all, &before);
        lock->fd = open (lock->lock_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
        why = lock->fd < 0 ? errno : 0;
        if (!why) {
            lock->next = bgit_locks_held;
            bgit_locks_held = lock;
        }
        sigprocmask (SIG_SETMASK, &before, NULL);
        if (!why) {
            bgit_share (lock->lock_path);
            return 0;
        }
        if (why != EEXIST || (wait >= 0 && waited >= wait)) break;
        /* Not the same wait for all that wait. */
        int pause = 5 + (int) ((getpid () + waited) % 11);
        struct timespec nap = { 0, pause * 1000000L };
        nanosleep (&nap, NULL);
        waited += pause;
        why = 0;
    }
    bgit_lock_abandon (lock);
    errno = why;
    return -1;
}

void
bgit_lock_complain (const char *before, const char *lock_path, int why)
{
    fflush (stdout);
    fprintf (stderr, "%sUnable to create '%s': %s%s\n", before, lock_path, strerror (why), why == EEXIST ? "." : "");
    if (why != EEXIST) return;
    fputs ("\nAnother git process seems to be running in this repository, or one "
           "was stopped\nand left this file. End the other one, or remove the file "
           "by hand if there is none,\nand try again.\n", stderr);
}

int
bgit_lock_acquire (bgit_lock *lock, const char *path)
{
    if (bgit_lock_try (lock, path, 0) == 0) return 0;
    char lock_path[4200];
    int why = errno;
    snprintf (lock_path, sizeof lock_path, "%s.lock", path);
    bgit_lock_complain ("fatal: ", lock_path, why);
    return -1;
}

void
bgit_lock_adopt (bgit_lock *lock, const char *path, const char *held)
{
    memset (lock, 0, sizeof *lock);
    lock->fd = -1;
    lock->path = savestring (path);
    lock->lock_path = savestring (held);
    lock->next = bgit_locks_held;
    bgit_locks_held = lock;
}

void
bgit_lock_done (bgit_lock *lock)
{
    char *held = lock->lock_path;
    lock->lock_path = NULL;             /* the file has gone to its place */
    bgit_lock_rollback (lock);
    free (held);
}

static pid_t bgit_lock_owner;
void (*bgit_lock_undo) (void);

static void
bgit_lock_signalled (int sig)
{
    int saved = errno;
    if (getpid () == bgit_lock_owner) {
        for (bgit_lock *lock = bgit_locks_held; lock; lock = lock->next)
            if (lock->lock_path) unlink (lock->lock_path);
        if (bgit_lock_undo) bgit_lock_undo ();
    }
    signal (sig, SIG_DFL);
    errno = saved;
    raise (sig);
}

void
bgit_lock_guard (void)
{
    static const int ends[] = { SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGPIPE, SIGXCPU };
    bgit_lock_owner = getpid ();
    for (size_t i = 0; i < sizeof ends / sizeof *ends; i++) {
        struct sigaction now;
        if (sigaction (ends[i], NULL, &now) < 0 || now.sa_handler != SIG_DFL) continue;
        memset (&now, 0, sizeof now);
        now.sa_handler = bgit_lock_signalled;
        sigaction (ends[i], &now, NULL);
    }
}

int
bgit_lock_write (bgit_lock *lock, const void *data, size_t n)
{
    if (!lock || lock->fd < 0) return -1;
    const unsigned char *p = data;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write (lock->fd, p + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            builtin_error ("write '%s': %s", lock->lock_path, strerror (errno));
            return -1;
        }
        off += (size_t) w;
    }
    return 0;
}

static void
bgit_lock_forget (bgit_lock *lock)
{
    bgit_lock **link = &bgit_locks_held;
    while (*link) {
        if (*link == lock) { *link = lock->next; break; }
        link = &(*link)->next;
    }
    lock->next = NULL;
}

/* ---- what is flushed ---------------------------------------------------- */

enum { BGIT_SYNC_USUAL = BGIT_SYNC_PACK | BGIT_SYNC_PACK_INDEX | BGIT_SYNC_GRAPH };
static int bgit_sync_parts = BGIT_SYNC_USUAL;
static int bgit_sync_start;             /* begin to write, but do not wait for the disk */
static int bgit_sync_batched;

int
bgit_sync_wanted (int part)
{
    return bgit_sync_parts & part;
}

/* The parts a word of LEN bytes stands for. As in git the beginning of a name
   will do, so that "pack" is for the indexes of packs, too. */
static int
bgit_sync_named (const char *word, size_t len)
{
    static const struct { const char *name; int parts; } names[] = {
        { "loose-object", BGIT_SYNC_LOOSE }, { "pack", BGIT_SYNC_PACK },
        { "pack-metadata", BGIT_SYNC_PACK_INDEX }, { "commit-graph", BGIT_SYNC_GRAPH },
        { "index", BGIT_SYNC_INDEX }, { "objects", BGIT_SYNC_LOOSE | BGIT_SYNC_PACK },
        { "reference", BGIT_SYNC_REF },
        { "derived-metadata", BGIT_SYNC_PACK_INDEX | BGIT_SYNC_GRAPH },
        { "committed", BGIT_SYNC_LOOSE | BGIT_SYNC_PACK | BGIT_SYNC_REF },
        { "added", BGIT_SYNC_LOOSE | BGIT_SYNC_PACK | BGIT_SYNC_REF | BGIT_SYNC_INDEX },
        { "all", BGIT_SYNC_USUAL | BGIT_SYNC_LOOSE | BGIT_SYNC_REF | BGIT_SYNC_INDEX } };
    int parts = 0;
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (!strncmp (names[i].name, word, len)) parts |= names[i].parts;
    return parts;
}

static void
bgit_sync_warn (const char *text, size_t len, const char *before, const char *after)
{
    fflush (stdout);
    fprintf (stderr, "warning: %s%.*s%s\n", before, (int) len, text, after);
}

void
bgit_sync_use (const char *parts, const char *method, int objects)
{
    int start = BGIT_SYNC_USUAL, more = 0, less = 0;
    bgit_sync_start = bgit_sync_batched = 0;
    while (parts && *parts) {
        size_t len = strcspn (parts, ",");
        const char *word = parts;
        parts += len + (parts[len] == ',');
        int minus = len && *word == '-';
        size_t size = len - (size_t) minus;
        /* "none" is only known at the end. */
        if (!strcmp (word, "none")) start = 0;
        else if (size) {
            int some = bgit_sync_named (word + minus, size);
            if (minus) less |= some;
            else more |= some;
            if (!some)
                bgit_sync_warn (word + minus, size, "ignoring unknown core.fsync component '", "'");
        }
    }
    bgit_sync_parts = (start & ~less) | more;
    if (objects >= 0) {
        bgit_sync_warn ("", 0, "core.fsyncObjectFiles is deprecated; use core.fsync instead", "");
        /* As in git, "false" takes nothing away. */
        if (objects) bgit_sync_parts |= BGIT_SYNC_LOOSE;
    }
    if (!method || !strcmp (method, "fsync")) ;
    else if (!strcmp (method, "batch")) bgit_sync_batched = 1;
    else if (!strcmp (method, "writeout-only")) bgit_sync_start = 1;
    else bgit_sync_warn (method, strlen (method), "ignoring unknown core.fsyncMethod value '", "'");
}

void
bgit_sync_more (int part)
{
    bgit_sync_parts |= part;
}

int
bgit_sync_less (int part)
{
    int had = bgit_sync_parts & part;
    bgit_sync_parts &= ~part;
    return had;
}

int
bgit_sync_batch (void)
{
    return bgit_sync_batched && bgit_sync_wanted (BGIT_SYNC_LOOSE);
}

int
bgit_sync_begin (int fd)
{
    return sync_file_range (fd, 0, 0, SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE |
                                      SYNC_FILE_RANGE_WAIT_AFTER);
}

int
bgit_sync_all (const char *dir)
{
    char path[4096];
    if (snprintf (path, sizeof path, "%s/bulk_fsync_XXXXXX", dir) >= (int) sizeof path) return -1;
    int fd = mkostemp (path, O_CLOEXEC);
    if (fd < 0) return -1;
    int rc = fsync (fd) < 0 && errno != EINVAL ? -1 : 0, why = errno;
    close (fd);
    unlink (path);
    errno = why;
    return rc;
}

int
bgit_sync (int fd, int part)
{
    if (!bgit_sync_wanted (part)) return 0;
    if (bgit_sync_start && bgit_sync_begin (fd) == 0) return 0;
    return fdatasync (fd) < 0 && errno != EINVAL ? -1 : 0;
}

int
bgit_lock_commit (bgit_lock *lock)
{
    return bgit_lock_commit_part (lock, 0);
}

int
bgit_lock_commit_part (bgit_lock *lock, int part)
{
    if (!lock || lock->fd < 0) return -1;
    /* What it names comes first, if some of that is still held. */
    if (bgit_loose_settle_with (lock->fd, lock->lock_path, part) < 0) {
        bgit_lock_rollback (lock);
        return -1;
    }
    if (close (lock->fd) < 0) {
        lock->fd = -1;
        builtin_error ("close '%s': %s", lock->lock_path, strerror (errno));
        bgit_lock_rollback (lock);
        return -1;
    }
    lock->fd = -1;
    if (rename (lock->lock_path, lock->path) < 0) {
        builtin_error ("rename '%s' to '%s': %s", lock->lock_path, lock->path,
                       strerror (errno));
        bgit_lock_rollback (lock);
        return -1;
    }
    bgit_lock_forget (lock);
    free (lock->path); free (lock->lock_path);
    memset (lock, 0, sizeof *lock);
    lock->fd = -1;
    return 0;
}

void
bgit_lock_rollback (bgit_lock *lock)
{
    if (!lock) return;
    if (lock->fd >= 0) { close (lock->fd); lock->fd = -1; }
    if (lock->lock_path) unlink (lock->lock_path);
    bgit_lock_forget (lock);
    free (lock->path); free (lock->lock_path);
    memset (lock, 0, sizeof *lock);
    lock->fd = -1;
}

void
bgit_lock_release_all (void)
{
    while (bgit_locks_held)
        bgit_lock_rollback (bgit_locks_held);
}

void
bgit_lock_disown (void)
{
    bgit_locks_held = NULL;
    bgit_lock_guard ();
}
