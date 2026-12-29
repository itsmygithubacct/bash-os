/* SPDX-License-Identifier: MIT */
/* tail.c — POSIX tail(1) as a bash builtin.
 *
 *   tail [-n N | -N] [-c BYTES] [-f|-F] [-q|-v] [FILE...]
 *
 * Flags: -n N (or POSIX shorthand -N), -c BYTES, -f follow,
 * -F follow by name and retry after rotation/disappearance.
 *
 * Follow mode (-f): after printing the initial tail, watches the file
 * for IN_MODIFY events via inotify(7). On each event, reads any newly-
 * appended bytes and writes them to stdout. Loops until SIGINT/SIGTERM.
 * Multi-file follow watches all files concurrently in one inotify
 * instance and prefixes each output chunk with `==> FILE <==` on
 * source switch. -q suppresses those headers. If inotify cannot be
 * created, follow polls the descriptors instead.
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
#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <sys/inotify.h>
#include <sys/stat.h>

#include "loadables.h"
#include "name-error.h"
#include "gnu-longopt.h"
#include "sized-number.h"
#include "utility-signal.h"
#include "own-stdin.h"

/* All reading is by descriptor, so that a file has one position and stdio never
   reads ahead of it. */
static FILE *
bt_open_stdin (void)
{
    FILE *f = bos_own_stdin ();
    if (!f)
        builtin_error ("cannot fstat 'standard input': %s", strerror (errno));
    return f;
}

/* Why an input could not be read to its end, or 0. When it was the seek to its
   start that failed, bt_bad_offset is where that would have been. */
static int bt_read_error;
static off_t bt_bad_offset;

/* An error on the way from the start to the end of an input ends tail, whatever
   files are left. One before that, when the start is still looked for, only
   ends this input. */
static int bt_given_up;

/* What one read takes. */
#define BT_BLOCK 65536

/* Read what is there, up to N bytes: the lines of a slow pipe go on as they
   come. 0 at the end, after an error, and when a signal would have ended the
   program. */
static size_t
bt_read (int fd, void *to, size_t n)
{
    ssize_t got;

    while ((got = bos_read (fd, to, n)) < 0 && errno == EINTR && !bos_stopped ())
        ;
    if (got < 0 && !bos_stopped () && !bt_read_error)
        bt_read_error = errno;
    return got > 0 ? (size_t) got : 0;
}

/* The first failed write ends tail, whatever files are left. */
static int bt_output_lost;

static int
bt_write_error (void)
{
    if (!bt_output_lost)
        builtin_error ("write error: %s", strerror (errno ? errno : EIO));
    bt_output_lost = 1;
    return -1;
}

static int
bt_write (const void *p, size_t n)
{
    if (n == 0) return 0;
    if (bos_stopped ())
        return -1;
    if (fwrite (p, 1, n, stdout) != n || ferror (stdout))
        return bt_write_error ();
    return 0;
}

/* Write what follows in FD, without the first SKIP lines. */
static int
bt_copy (int fd, uintmax_t skip, char delim)
{
    char buf[BT_BLOCK];
    size_t n;

    while ((n = bt_read (fd, buf, sizeof buf)) > 0) {
        const char *p = buf, *end = buf + n;
        while (skip > 0 && (p = memchr (p, delim, (size_t) (end - p)))) {
            p++;
            skip--;
        }
        if (p && bt_write (p, (size_t) (end - p)) < 0)
            return -1;
    }
    if (bt_read_error && !skip)
        bt_given_up = 1;
    return 0;
}

/* Print last N lines of a seekable file by reading it from the END: blocks
   backwards until N+1 delimiters (or the start) are found, then copy from
   there. Measured on the appliance (2026-09-06): reading the whole of an
   89 KB log for `tail -n 1` took 3.2 ms; `tail -c 100` on the same file,
   which seeks, took 0.55 ms. Returns 1 if it did the job, 0 if the input is
   not seekable (a pipe, a tty) and has to be read to its end. */
static int
bt_tail_lines_seek (int fd, long long n, char delim)
{
    /* the stream may not be at its start (`{ read x; tail -n 5; } < file`):
       GNU tail reads from the current offset, so never look before it */
    off_t begin = lseek (fd, 0, SEEK_CUR);
    off_t size = begin < 0 ? -1 : lseek (fd, 0, SEEK_END);
    if (size < 0) return 0;
    /* The end may be unknown, as in /proc. */
    if (size <= begin) { lseek (fd, begin, SEEK_SET); return 0; }
    char buf[8192];
    off_t pos = size;
    long long seen = 0;               /* delimiters found, from the end */
    off_t start = begin;              /* where the output begins */
    int found = 0;
    while (pos > begin && !found) {
        size_t want = (size_t) (pos - begin > (off_t) sizeof buf ? (off_t) sizeof buf : pos - begin);
        pos -= (off_t) want;
        for (size_t have = 0; have < want;) {
            ssize_t r = bos_program_is_dead () ? 0
                : pread (fd, buf + have, want - have, pos + (off_t) have);
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) {
                bt_read_error = errno;
                return 1;
            }
            if (r == 0) {               /* shorter now: read it as it comes */
                lseek (fd, begin, SEEK_SET);
                return 0;
            }
            have += (size_t) r;
        }
        /* A delimiter at the very end ends the last line; it is no boundary
           before it. */
        size_t i = want - (pos + (off_t) want == size);
        const char *p;
        while ((p = memrchr (buf, delim, i)) && ++seen < n)
            i = (size_t) (p - buf);
        found = p != NULL;
        i = found ? (size_t) (p - buf) + 1 : 0;
        if (found || pos == begin) {
            /* Print from the block that is here; what follows is read on. */
            start = pos + (off_t) want;
            if (bt_write (buf + i, want - i) < 0) return -1;
        }
    }
    lseek (fd, start, SEEK_SET);
    return bt_copy (fd, 0, delim) < 0 ? -1 : 1;
}

/* Where the last N bytes or lines of BUF begin. A delimiter at the very end
   ends the last line; it is no boundary before it. */
static size_t
bt_last_part (const char *buf, size_t len, long long n, int bytes, char delim)
{
    const char *p;

    if (bytes)
        return (unsigned long long) n < len ? len - (size_t) n : 0;
    for (size_t at = len ? len - 1 : 0; (p = memrchr (buf, delim, at)); at = (size_t) (p - buf))
        if (--n == 0)
            return (size_t) (p - buf) + 1;
    return 0;
}

/* Print the last N bytes or lines of an input that has to be read to its end
   first, and nothing if that cannot be done. The buffer grows with what must
   be kept, so a count of 2^31 or more ("keep everything") does not allocate
   that much up front: when it is full, the part before the last N goes if that
   is half of it or more. */
static int
bt_tail_stream (int fd, long long n, int bytes, char delim)
{
    size_t cap = BT_BLOCK, len = 0, got;
    char *buf = malloc (cap);

    while (buf && (got = bt_read (fd, buf + len, cap - len)) > 0) {
        if ((len += got) < cap)
            continue;
        size_t start = bt_last_part (buf, len, n, bytes, delim);
        if (start >= cap / 2) {
            len -= start;
            memmove (buf, buf + start, len);
            continue;
        }
        char *more = cap > SIZE_MAX / 2 ? NULL : realloc (buf, cap * 2);
        if (!more)
            free (buf);
        buf = more;
        cap *= 2;
    }
    if (!buf) {
        builtin_error ("memory exhausted");
        return -1;
    }
    size_t start = bt_read_error ? len : bt_last_part (buf, len, n, bytes, delim);
    int status = bt_write (buf + start, len - start);
    free (buf);
    return status;
}

static int
bt_tail_lines (int fd, long long n, char delim)
{
    if (n <= 0) return 0;
    int sk = bt_tail_lines_seek (fd, n, delim);
    if (sk < 0) return -1;
    return sk > 0 ? 0 : bt_tail_stream (fd, n, 0, delim);
}

static int
bt_tail_bytes (int fd, uintmax_t n)
{
    if (n == 0) return 0;
    long long c = n > LLONG_MAX ? LLONG_MAX : (long long) n;
    /* Never look behind the current offset. What fits into a block is read
       from there: the end may also be unknown, as in /proc. */
    struct stat st;
    off_t begin = lseek (fd, 0, SEEK_CUR);
    off_t size = begin < 0 ? -1 : lseek (fd, 0, SEEK_END);
    int large = size > 0 && fstat (fd, &st) == 0 && size > st.st_blksize;
    /* The end of a folder says nothing about its size. */
    if (size >= 0)
        lseek (fd, large && !S_ISDIR (st.st_mode) && size - begin > c ? size - c : begin, SEEK_SET);
    if (large && n > LLONG_MAX) {
        /* No file has a place that far from its end, so to GNU tail the start
           is not known before all is read: after an error nothing is written,
           and tail goes on. Reading twice keeps a large file out of memory. */
        char buf[BT_BLOCK];
        while (bt_read (fd, buf, sizeof buf) > 0)
            continue;
        if (bt_read_error)
            return 0;
        lseek (fd, begin, SEEK_SET);
    }
    return large ? bt_copy (fd, 0, 0) : bt_tail_stream (fd, c, 1, 0);
}

/* All but the first SKIP bytes from the current offset, as GNU tail does. A
   start behind the end is a place in the file too: there is nothing to read,
   and the offset, which others may share, stays there. */
static int
bt_tail_bytes_from (int fd, uintmax_t skip)
{
    char buf[8192];
    struct stat st;

    if (skip && (skip > LLONG_MAX || lseek (fd, (off_t) skip, SEEK_CUR) < 0)) {
        int seek_error = errno;
        if (skip <= LLONG_MAX && fstat (fd, &st) == 0 && S_ISREG (st.st_mode)) {
            bt_read_error = seek_error;
            bt_bad_offset = (off_t) skip;
            bt_given_up = 1;
            return 0;
        }
        /* Not seekable: read and drop them. */
        while (skip) {
            size_t got = bt_read (fd, buf, skip > sizeof buf ? sizeof buf : (size_t) skip);
            if (got == 0)
                return 0;
            skip -= got;
        }
    }
    return bt_copy (fd, 0, 0);
}

/* GNU's diagnostic for a bad -n/-c value: "invalid number of lines: 'V'"
   (or "bytes"), with no usage line. V is the value as given, except that a
   leading '-' (the default direction) is not shown. */
static void
bt_bad_count (int bytes, const char *shown)
{
    char *q = bos_quote (shown);
    builtin_error ("invalid number of %s: %s", bytes ? "bytes" : "lines", q ? q : shown);
    free (q);
}

static int
bt_parse_count (const char *s, int bytes, int *from_start, uintmax_t *out)
{
    uintmax_t n;
    int local_from_start = 0;
    const char *shown;

    if (s == NULL)
        s = "";
    shown = s;
    /* Once a count starts at the beginning, later counts keep that mode. */
    if (*s == '+') {
        local_from_start = 1;
    } else if (*s == '-') {
        s++;
        shown = s;
    }
    /* As in GNU tail, one too large to represent means "everything" (or, with
       +N, "nothing"): UINTMAX_MAX. */
    int r = bos_sized_number (s, 10, "bkmKMGTPEZYRQ", &n);
    if (r && r != BOS_SIZED_LARGE) {
        bt_bad_count (bytes, shown);
        return -1;
    }
    if (from_start && local_from_start)
        *from_start = 1;
    *out = n;
    return 0;
}

/* Follow mode (-f). After the initial tail of each file is printed,
   watches each FILE via inotify for IN_MODIFY / IN_MOVE_SELF /
   IN_DELETE_SELF and emits appended bytes. POSIX-shape: line-buffered
   writes; multi-file separators on source switch. Loops until SIGINT
   (the parent shell's signal disposition propagates here). */
/* --pid=PID: follow ends once PID has gone. Set per call. */
static pid_t *bt_watch_pids;
static int bt_watched;
/* -s SECONDS: pause between polling iterations. Inotify follow does
   not sleep this long; it wakes on events. Reset per call. */
static int bt_sleep_ms = 1000;
/* --max-unchanged-stats=N (default 5). With follow-by-name polling,
   reopen a quiet file after N unchanged iterations. Reset per call. */
static unsigned long long bt_max_unchanged = 5;

/* A file could not be followed to the end. */
static int bt_follow_errors;

/* PID exists and has not exited: a zombie (a child of the shell running
   this builtin, which cannot reap it meanwhile) has exited. */
static int
bt_pid_running (pid_t pid)
{
    char path[64], buf[512], *rp;
    if (kill (pid, 0) < 0 && errno == ESRCH) return 0;
    snprintf (path, sizeof path, "/proc/%d/stat", (int) pid);
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 1;
    ssize_t n = read (fd, buf, sizeof buf - 1);
    close (fd);
    if (n <= 0) return 1;
    buf[n] = '\0';
    rp = strrchr (buf, ')');
    return !(rp && rp[1] == ' ' && rp[2] == 'Z');
}

/* Whether every process of --pid has ended. */
static int
bt_writers_gone (void)
{
    for (int i = 0; i < bt_watched; i++)
        if (bt_pid_running (bt_watch_pids[i])) return 0;
    return bt_watched > 0;
}

struct bt_follow_file {
    char *path;
    int wd;
    int fd;
    int read_from_start;
    int missing_errno;
    int renamed;            /* -F: the name moved away, the file is still followed */
    int is_stdin;           /* descriptor follow of a regular file on stdin */
    int bad;                /* could not be read: not opened again, as long as */
    dev_t bad_dev;          /* the name stands for this file */
    ino_t bad_ino;
    unsigned long long unchanged_ms;
};

/* Where the first output of a regular file ended, for following it from there:
   what came since then is not lost, and a place behind the end means that the
   file is shorter now. */
struct bt_place { dev_t dev; ino_t ino; off_t at; int known; };

static struct bt_place
bt_place_of (int fd)
{
    struct stat st;
    struct bt_place p = { .at = lseek (fd, 0, SEEK_CUR) };

    if (p.at >= 0 && fstat (fd, &st) == 0 && S_ISREG (st.st_mode)) {
        p.dev = st.st_dev;
        p.ino = st.st_ino;
        p.known = 1;
    }
    return p;
}

/* Go to PLACE in F if it is still the same file. Returns whether that is not
   its end, so that there is something to do. */
static int
bt_follow_from (const struct bt_follow_file *f, const struct bt_place *place)
{
    struct stat st;

    return place->known && fstat (f->fd, &st) == 0 && st.st_dev == place->dev && st.st_ino == place->ino
           && lseek (f->fd, place->at, SEEK_SET) >= 0 && st.st_size != place->at;
}

static void
bt_follow_close_one (struct bt_follow_file *f)
{
    if (f->fd >= 0) close (f->fd);
    f->fd = -1;
    f->wd = -1;
}

static int
bt_follow_open_fd (struct bt_follow_file *f, int retry)
{
    struct stat st;
    int fd;

    if (f->bad && stat (f->path, &st) == 0 && st.st_dev == f->bad_dev && st.st_ino == f->bad_ino) {
        errno = EIO;
        return -1;
    }
    fd = open (f->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    f->bad = 0;
    if (fstat (fd, &st) == 0 && S_ISDIR (st.st_mode)) {
        close (fd);
        errno = EISDIR;
        return -1;
    }
    f->fd = fd;
    if (!S_ISREG (st.st_mode)) {
        int fl = fcntl (fd, F_GETFL);
        if (fl >= 0)
            fcntl (fd, F_SETFL, fl | O_NONBLOCK);
    }
    if (retry && f->read_from_start)
        lseek (f->fd, 0, SEEK_SET);
    else
        lseek (f->fd, 0, SEEK_END);
    return 0;
}

/* The name could not be opened. A folder counts as nothing: a file that takes
   its place has appeared. */
static void
bt_follow_note_missing (struct bt_follow_file *f)
{
    f->missing_errno = errno == EISDIR ? ENOENT : errno;
}

/* The name of F stands for another file now, NEU: say so and let the old one go. */
static void
bt_follow_replaced (struct bt_follow_file *f, const struct stat *neu)
{
    fprintf (stderr, S_ISDIR (neu->st_mode)
             ? "tail: %s has been replaced with an untailable file\n"
             : "tail: %s has been replaced;  following new file\n", bos_qaf (f->path));
    bt_follow_close_one (f);
    f->read_from_start = 1;
    f->missing_errno = 0;
    f->renamed = 0;
}

static int
bt_follow_open_one (int infd, struct bt_follow_file *f, int retry)
{
    int wd;

    if (bt_follow_open_fd (f, retry) < 0)
        return -1;
    wd = inotify_add_watch (infd, f->path,
                            IN_MODIFY | IN_MOVE_SELF | IN_DELETE_SELF |
                            IN_ATTRIB);
    if (wd < 0) {
        close (f->fd);
        f->fd = -1;
        return -1;
    }
    f->wd = wd;
    return 0;
}

static int
bt_follow_drain_one (struct bt_follow_file *f, int idx, int n_paths,
                     int *last_emitted, char *buf, size_t bufsz,
                     int show_headers)
{
    ssize_t r;
    int wrote = 0;

    if (f->fd < 0) return 0;
    /* A regular file shorter than the offset read so far was truncated
       (copytruncate rotation): say so and read again from the start. */
    struct stat st;
    off_t at = lseek (f->fd, 0, SEEK_CUR);
    if (at > 0 && fstat (f->fd, &st) == 0 && S_ISREG (st.st_mode) && st.st_size < at) {
        char *q = bos_quotef (f->path);
        fprintf (stderr, "tail: %s: file truncated\n", q ? q : f->path);
        free (q);
        lseek (f->fd, 0, SEEK_SET);
    }
    /* Header only when the bytes come from a file other than the one
       printed last (GNU tail), and never under -q. The leading newline
       separates it from the previous file's output. */
    while ((r = read (f->fd, buf, bufsz)) > 0) {
        if (show_headers && *last_emitted != idx) {
            if (printf ("\n==> %s <==\n", f->path) < 0 || ferror (stdout))
                return bt_write_error ();
            *last_emitted = idx;
        }
        if (bt_write (buf, (size_t) r) < 0) return -1;
        wrote = 1;
    }
    if (r == 0 && fstat (f->fd, &st) == 0 && S_ISCHR (st.st_mode)) {
        /* A terminal whose other side has gone reads as empty for ever. */
        struct pollfd p = { f->fd, POLLIN, 0 };
        if (poll (&p, 1, 0) > 0 && p.revents & (POLLHUP | POLLERR)) {
            errno = EIO;
            r = -1;
        }
    }
    if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        /* This one is given up; the others go on. */
        int err = errno;
        fflush (stdout);
        fprintf (stderr, "tail: error reading %s: %s\n", bos_qaf (f->path), strerror (err));
        if (fstat (f->fd, &st) == 0) {
            f->bad = 1;
            f->bad_dev = st.st_dev;
            f->bad_ino = st.st_ino;
        }
        if (f->is_stdin)
            f->fd = -1;
        else
            bt_follow_close_one (f);
        f->read_from_start = 1;
        f->missing_errno = err;
        bt_follow_errors = 1;
    }
    if (wrote)
        f->unchanged_ms = 0;
    if (fflush (stdout) == EOF)
        return bt_write_error ();
    return 0;
}

static void
bt_follow_sleep (void)
{
    struct timespec ts, rem;

    if (bt_sleep_ms <= 0)
        return;
    ts.tv_sec = bt_sleep_ms / 1000;
    ts.tv_nsec = (long) (bt_sleep_ms % 1000) * 1000000L;
    while (nanosleep (&ts, &rem) < 0 && errno == EINTR && !bos_program_is_dead ())
        ts = rem;
}

/* Follow-by-name polling: the pathname may now be a different inode
   (log rotation) or gone. Same inode keeps the descriptor we have. */
static int
bt_recheck_name (struct bt_follow_file *f, int idx, int n_paths,
                 int *last_emitted, char *buf, size_t bufsz, int show_headers)
{
    struct stat cur, neu;
    int nfd, err;

    if (f->is_stdin || f->fd < 0 || f->renamed || !f->path)
        return 0;
    nfd = open (f->path, O_RDONLY | O_CLOEXEC);
    if (nfd < 0) {
        err = errno;
        if (err == ENOENT && fstat (f->fd, &cur) == 0 && cur.st_nlink > 0) {
            f->renamed = 1;
            return 0;
        }
        fprintf (stderr, "tail: %s has become inaccessible: %s\n",
                 bos_qaf (f->path), strerror (err));
        close (f->fd);
        f->fd = -1;
        f->wd = -1;
        f->read_from_start = 1;
        f->missing_errno = err;
        return 0;
    }
    if (fstat (nfd, &neu) != 0) {
        close (nfd);
        return 0;
    }
    if (fstat (f->fd, &cur) == 0 &&
        cur.st_dev == neu.st_dev && cur.st_ino == neu.st_ino) {
        close (nfd);
        return 0;
    }
    close (nfd);
    bt_follow_replaced (f, &neu);
    if (bt_follow_open_fd (f, 1) < 0) {
        bt_follow_note_missing (f);
        return 0;
    }
    return bt_follow_drain_one (f, idx, n_paths, last_emitted,
                                buf, bufsz, show_headers);
}

/* Whether all have been given up: without -F none of them comes back. */
static int
bt_follow_none_left (const struct bt_follow_file *files, int n, int retry)
{
    for (int i = 0; i < n; i++)
        if (files[i].fd >= 0 || (retry && !files[i].is_stdin))
            return 0;
    fprintf (stderr, "tail: no files remaining\n");
    return 1;
}

static int
bt_follow_poll (struct bt_follow_file *files, int n_paths, int retry,
                int show_headers, int last_printed)
{
    char buf[8192];
    int last_emitted = last_printed;
    int follow_rc = 0;

    for (; follow_rc == 0;) {
        if (bt_writers_gone ())
            break;
        for (int i = 0; i < n_paths && follow_rc == 0; i++) {
            struct bt_follow_file *f = &files[i];
            struct stat st;
            off_t at;

            if (!f->is_stdin && f->fd >= 0 && f->renamed) {
                struct stat old_st, new_st;
                if (stat (f->path, &new_st) < 0)
                    continue;
                f->renamed = 0;
                if (fstat (f->fd, &old_st) == 0 &&
                    old_st.st_dev == new_st.st_dev && old_st.st_ino == new_st.st_ino)
                    continue;
                bt_follow_replaced (f, &new_st);
                if (bt_follow_open_fd (f, 1) < 0) {
                    bt_follow_note_missing (f);
                    continue;
                }
                if (bt_follow_drain_one (f, i, n_paths, &last_emitted,
                                         buf, sizeof buf, show_headers) < 0)
                    follow_rc = -1;
                continue;
            }
            if (f->fd < 0) {
                if (!retry || f->is_stdin)
                    continue;
                if (bt_follow_open_fd (f, 1) != 0)
                    continue;
                fprintf (stderr, f->missing_errno == ENOENT
                         ? "tail: %s has appeared;  following new file\n"
                         : "tail: %s has become accessible\n", bos_qaf (f->path));
                f->missing_errno = 0;
                if (bt_follow_drain_one (f, i, n_paths, &last_emitted,
                                         buf, sizeof buf, show_headers) < 0)
                    follow_rc = -1;
                continue;
            }
            at = lseek (f->fd, 0, SEEK_CUR);
            if (at < 0 || fstat (f->fd, &st) != 0 || !S_ISREG (st.st_mode) ||
                st.st_size != at) {
                if (bt_follow_drain_one (f, i, n_paths, &last_emitted,
                                         buf, sizeof buf, show_headers) < 0)
                    follow_rc = -1;
                continue;
            }
            /* Quiet regular file. Follow-by-name reopens after N iterations
               so a replacement inotify did not report is still noticed.
               Descriptor follow, including a regular file on stdin, keeps
               this fd. */
            if (!retry || f->is_stdin)
                continue;
            {
                unsigned long long step = bt_sleep_ms > 0
                    ? (unsigned long long) bt_sleep_ms : 1;
                f->unchanged_ms += step;
                if (bt_max_unchanged == 0 ||
                    f->unchanged_ms / step >= bt_max_unchanged) {
                    f->unchanged_ms = 0;
                    if (bt_recheck_name (f, i, n_paths, &last_emitted,
                                         buf, sizeof buf, show_headers) < 0)
                        follow_rc = -1;
                }
            }
        }
        if (follow_rc < 0 || (bt_follow_errors && bt_follow_none_left (files, n_paths, retry)))
            break;
        bt_follow_sleep ();
        if (bos_program_is_dead ())
            break;
    }
    return follow_rc;
}

static int
bt_follow (char **paths, int *initial_errors, const struct bt_place *places, int n_paths, int retry,
           int stdin_fd, int show_headers, int last_printed)
{
    /* A regular file on stdin is polled: inotify needs a path, and GNU
       tail does not watch stdin that way. Named files use inotify when
       it can be created, and the same polling loop otherwise. */
    int extra = stdin_fd >= 0;
    int n = n_paths + extra;
    int poll_mode = extra;
    int infd = -1;
    struct bt_follow_file *files;
    int last_emitted = last_printed;
    int follow_rc = 0;
    int more = 0;
    char buf[8192];
    char evbuf[4096] __attribute__((aligned (8)));

    if (n <= 0)
        return 0;
    bt_follow_errors = 0;
    /* A terminal gives no event when its other side goes. */
    for (int i = 0; i < n_paths && !poll_mode; i++) {
        struct stat st;
        poll_mode = stat (paths[i], &st) == 0 && !S_ISREG (st.st_mode) && !S_ISFIFO (st.st_mode)
                    && !S_ISDIR (st.st_mode);
    }
    if (!poll_mode) {
        infd = inotify_init1 (IN_CLOEXEC);
        if (infd < 0)
            poll_mode = 1;
    }
    files = calloc ((size_t) n, sizeof *files);
    if (!files) {
        if (infd >= 0)
            close (infd);
        return -1;
    }
    for (int i = 0; i < n_paths; i++) {
        files[i].path = paths[i];
        files[i].wd = -1;
        files[i].fd = -1;
        files[i].missing_errno = initial_errors ? initial_errors[i] : 0;
        files[i].read_from_start = files[i].missing_errno != 0;
        if ((poll_mode ? bt_follow_open_fd (&files[i], retry)
                       : bt_follow_open_one (infd, &files[i], retry)) < 0) {
            if (!retry)
                builtin_error ("inotify_add_watch %s: %s", paths[i], strerror (errno));
            if (retry && !files[i].missing_errno) {
                files[i].missing_errno = errno;
                fprintf (stderr, "tail: %s has become inaccessible: %s\n",
                         bos_qaf (files[i].path), strerror (errno));
            }
            files[i].read_from_start = 1;
        } else if (retry && files[i].missing_errno) {
            fprintf (stderr, files[i].missing_errno == ENOENT
                     ? "tail: %s has appeared;  following new file\n"
                     : "tail: %s has become accessible\n", bos_qaf (files[i].path));
        } else
            more |= bt_follow_from (&files[i], &places[i]);
    }
    if (extra) {
        files[n_paths].path = (char *) "standard input";
        files[n_paths].fd = stdin_fd;
        files[n_paths].wd = -1;
        files[n_paths].is_stdin = 1;
    }
    if (poll_mode) {
        follow_rc = bt_follow_poll (files, n, retry, show_headers, last_emitted);
        for (int i = 0; i < n; i++)
            if (files[i].fd >= 0 && !files[i].is_stdin)
                close (files[i].fd);
        free (files);
        return bt_follow_errors ? -1 : follow_rc;
    }
    /* A previously missing file can appear during follow setup, and a file can
       grow before it is watched. */
    for (int i = 0; i < n_paths; i++)
        if (files[i].fd >= 0 && (files[i].missing_errno || more) &&
            bt_follow_drain_one (&files[i], i, n_paths, &last_emitted,
                                 buf, sizeof buf, show_headers) < 0)
            follow_rc = -1;
    for (; follow_rc == 0;) {
        if (retry) {
            for (int i = 0; i < n_paths; i++) {
                if (files[i].fd >= 0 && files[i].renamed) {
                    struct stat old_st, new_st;
                    if (stat (files[i].path, &new_st) < 0)
                        continue;
                    files[i].renamed = 0;
                    if (fstat (files[i].fd, &old_st) == 0 && old_st.st_dev == new_st.st_dev &&
                        old_st.st_ino == new_st.st_ino)
                        continue;
                    inotify_rm_watch (infd, files[i].wd);
                    bt_follow_replaced (&files[i], &new_st);
                    if (bt_follow_open_one (infd, &files[i], retry) < 0) {
                        bt_follow_note_missing (&files[i]);
                        continue;
                    }
                    if (bt_follow_drain_one (&files[i], i, n_paths, &last_emitted,
                                             buf, sizeof buf, show_headers) < 0) {
                        follow_rc = -1;
                        break;
                    }
                    continue;
                }
                if (files[i].fd < 0 &&
                    bt_follow_open_one (infd, &files[i], retry) == 0) {
                    fprintf (stderr, files[i].missing_errno == ENOENT
                             ? "tail: %s has appeared;  following new file\n"
                             : "tail: %s has become accessible\n", bos_qaf (files[i].path));
                    files[i].missing_errno = 0;
                    if (bt_follow_drain_one (&files[i], i, n_paths, &last_emitted,
                                             buf, sizeof buf, show_headers) < 0) {
                        follow_rc = -1;
                        break;
                    }
                }
            }
            if (follow_rc < 0) break;
        }

        struct pollfd pfd;
        pfd.fd = infd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (bt_writers_gone ())
            break;
        int prc = poll (&pfd, 1, retry ? 250 : bt_watched ? 1000 : -1);
        if (prc < 0) {
            if (bos_program_is_dead ()) break;
            if (errno == EINTR) continue;
            builtin_error ("inotify poll: %s", strerror (errno));
            break;
        }
        if (prc == 0) continue;

        ssize_t nread = read (infd, evbuf, sizeof evbuf);
        if (nread < 0) {
            if (bos_program_is_dead ()) break;
            if (errno == EINTR) continue;
            builtin_error ("inotify read: %s", strerror (errno));
            break;
        }
        if (nread == 0) continue;
        for (char *p = evbuf; p < evbuf + nread; ) {
            struct inotify_event *e = (struct inotify_event *) p;
            int idx = -1;
            for (int i = 0; i < n_paths; i++) if (files[i].wd == e->wd) { idx = i; break; }
            p += sizeof (struct inotify_event) + e->len;
            if (idx < 0) continue;

            if ((e->mask & (IN_MOVE_SELF | IN_DELETE_SELF | IN_IGNORED)) ||
                (retry && (e->mask & IN_ATTRIB))) {
                /* -f follows the original file descriptor; -F follows the
                   pathname and retries after rotation or disappearance. */
                if (retry) {
                    struct stat old_st, new_st;
                    int old_ok = fstat (files[idx].fd, &old_st) == 0;
                    int new_ok = stat (files[idx].path, &new_st) == 0;
                    int err = errno;
                    if (new_ok && old_ok && old_st.st_dev == new_st.st_dev &&
                        old_st.st_ino == new_st.st_ino)
                        continue;
                    /* A rename leaves the file alive under another name.  GNU
                       tail keeps following it without a message until the
                       name exists again, and then reports a replacement.  */
                    if (!new_ok && err == ENOENT && old_ok && old_st.st_nlink > 0 &&
                        (e->mask & IN_MOVE_SELF)) {
                        files[idx].renamed = 1;
                        continue;
                    }
                    inotify_rm_watch (infd, files[idx].wd);
                    if (new_ok)
                        bt_follow_replaced (&files[idx], &new_st);
                    else {
                        fprintf (stderr, "tail: %s has become inaccessible: %s\n", bos_qaf (files[idx].path), strerror (err));
                        bt_follow_close_one (&files[idx]);
                        files[idx].renamed = 0;
                        files[idx].read_from_start = 1;
                        files[idx].missing_errno = err;
                    }
                    if (new_ok) {
                        if (bt_follow_open_one (infd, &files[idx], retry) < 0)
                            bt_follow_note_missing (&files[idx]);
                        else if (bt_follow_drain_one (&files[idx], idx, n_paths,
                                                      &last_emitted, buf, sizeof buf, show_headers) < 0) {
                            follow_rc = -1;
                            break;
                        }
                    }
                }
                continue;
            }
            if (!(e->mask & IN_MODIFY)) continue;

            if (bt_follow_drain_one (&files[idx], idx, n_paths, &last_emitted,
                                     buf, sizeof buf, show_headers) < 0) {
                follow_rc = -1;
                break;
            }
        }
        if (follow_rc < 0 || (bt_follow_errors && bt_follow_none_left (files, n_paths, retry))) break;
    }
    for (int i = 0; i < n_paths; i++) if (files[i].fd >= 0) close (files[i].fd);
    close (infd);
    free (files);
    return bt_follow_errors ? -1 : follow_rc;
}

/* The number of bytes when it is lines that are counted. */
#define BT_LINES UINTMAX_MAX

static int
bt_process (int fd, uintmax_t n_bytes, int from_start, uintmax_t skip,
            long long n_lines, char delim)
{
    if (n_bytes != BT_LINES) {
        if (from_start) return bt_tail_bytes_from (fd, skip);
        return bt_tail_bytes (fd, n_bytes);
    }
    if (from_start) return bt_copy (fd, skip, delim);
    return bt_tail_lines (fd, n_lines, delim);
}

/* NAME, NULL for standard input, could not be read to its end. */
static void
bt_say_read_error (const char *name)
{
    char *q = bt_bad_offset ? bos_quotef (name ? name : "standard input") : NULL;

    fflush (stdout);
    if (bt_bad_offset)
        fprintf (stderr, "tail: %s: cannot seek to relative offset %lld: %s\n", q ? q : name ? name : "standard input",
                 (long long) bt_bad_offset, strerror (bt_read_error));
    else
        fprintf (stderr, "tail: error reading %s: %s\n",
                 name ? bos_qaf (name) : "'standard input'", strerror (bt_read_error));
    free (q);
}

/* The same for the input NAME, with a word when it cannot be read to its end. */
static int
bt_process_named (const char *name, FILE *f, uintmax_t n_bytes, int from_start,
                  uintmax_t skip, long long n_lines, char delim)
{
    errno = bt_read_error = 0;
    bt_bad_offset = 0;
    int rc = bt_process (fileno (f), n_bytes, from_start, skip, n_lines, delim);
    if (!bt_read_error)
        return rc;
    bt_say_read_error (name);
    return -1;
}

static int
bt_stdin_regular (FILE *f)
{
    struct stat st;
    if (!f || fstat (fileno (f), &st) != 0)
        return 0;
    return S_ISREG (st.st_mode);
}

/* -n 0 did not read, so follow starts at the end. Otherwise keep the
   offset the initial tail left, which is where new bytes begin. */
static int
bt_position_stdin_follow (FILE *f, int initial_zero)
{
    int fd = fileno (f);
    if (initial_zero) {
        if (lseek (fd, 0, SEEK_END) < 0)
            return -1;
        return fd;
    }
    return lseek (fd, 0, SEEK_CUR) < 0 ? -1 : fd;
}

enum { BT_RETRY = BOS_OPT_FIRST, BT_PID, BT_UNCHANGED, BT_IGNORED };

static int
tail_main (bos_getopt *g, const char *obsolete, WORD_LIST *rest)
{
    int c;
    uintmax_t n;
    long long n_lines = 10;
    uintmax_t n_bytes = BT_LINES;
    int from_start = 0;
    uintmax_t start_count = 1;
    int follow = 0;
    int follow_retry = 0;
    int retry_opt = 0;
    int name_only = 0;
    int by_name = 0;
    bt_watched = 0;
    bt_sleep_ms = 1000;
    bt_max_unchanged = 5;
    int quiet = 0;
    int verbose = 0;
    char delim = '\n';     /* -z/--zero-terminated switches this to NUL */
    /* The obsolete usage GNU tail still accepts: a first argument
       [+-][N][b|c|l][f] followed by at most one file that is not an option.
       "+N" starts at line (or byte) N, "-N" keeps the last N; N defaults to
       10; b counts 512-byte blocks, c bytes, l lines; f follows. "-b" and
       "-l" (no digits) are this form. "-c" without digits stays the modern
       option. Another option or a second file makes a digit form "option
       used in invalid context" in the loop below. */
    if (obsolete) {
        const char *w = obsolete, *p = w + 1;
        int digits = 0, unit = 'l', fol = 0, over = 0, saw_unit = 0;
        n = 0;
        if (w[0] == '+' || w[0] == '-') {
            while (*p >= '0' && *p <= '9') {
                if (n > (LLONG_MAX - 9) / 10) over = 1; else n = n * 10 + (*p - '0');
                p++; digits++;
            }
            if (*p == 'b' || *p == 'c' || *p == 'l') { unit = *p++; saw_unit = 1; }
            if (*p == 'f') { fol = 1; p++; }
        }
        /* "-" needs a digit, or -b/-l (not -c). A following option is not a file. */
        int minus_ok = w[0] == '-' && (digits || (saw_unit && unit != 'c'));
        if ((w[0] == '+' || minus_ok) && !*p && !over) {
            if (!digits) n = 10;
            if (unit == 'b') n = n > LLONG_MAX / 512 ? LLONG_MAX : n * 512;
            if (w[0] == '+') {
                from_start = 1;
                start_count = n;
                n_bytes = unit == 'l' ? BT_LINES : 0;
            } else if (unit == 'l') {
                n_lines = (long long) n;
                n_bytes = BT_LINES;
            } else
                n_bytes = n;
            follow = fol;
            g->next = rest;     /* one file at most, and no options */
            g->ended = 1;
        }
    }
    while ((c = bos_getopt_next (g)) != -1)
        switch (c) {
        case 'n':
            if (bt_parse_count (g->optarg, 0, &from_start, &n) != 0) return EXECUTION_FAILURE;
            if (from_start) start_count = n;
            else            n_lines = n > LLONG_MAX ? LLONG_MAX : (long long) n;
            n_bytes = BT_LINES;
            break;
        case 'c':
            if (bt_parse_count (g->optarg, 1, &from_start, &n) != 0) return EXECUTION_FAILURE;
            if (from_start) { start_count = n; n_bytes = 0; }
            else            n_bytes = n == BT_LINES ? n - 1 : n;
            break;
        case 'f': {
            static const char *const names[] = { "descriptor", "name", NULL };
            int how = g->optarg ? bos_argmatch ("tail", "--follow", g->optarg, names, NULL) : 0;
            if (how < 0) return EXECUTION_FAILURE;
            follow = 1;
            /* --follow=name alone does not retry a name it cannot open at
               the start; -F is --follow=name --retry (G177). */
            if (how) follow_retry = by_name = name_only = 1;
            break;
        }
        case 'F':
            follow = follow_retry = by_name = retry_opt = 1;
            name_only = 0;
            break;
        /* --retry alone does not follow (GNU warns and prints the tail). */
        case BT_RETRY: retry_opt = 1; break;
        /* The pause between polling iterations. Inotify follow wakes on
           events and does not use this interval. */
        case 's': {
            char *e = NULL;
            double d = strtod (g->optarg, &e);
            if (e == g->optarg || *e || d < 0) {
                builtin_error ("invalid number of seconds: %s", bos_q (g->optarg));
                return EXECUTION_FAILURE;
            }
            if (d >= 2147483.0)
                bt_sleep_ms = 2147483000;
            else {
                double ms = d * 1000.0;
                int ms_i = (int) ms;
                if ((double) ms_i < ms)
                    ms_i++;
                bt_sleep_ms = ms_i;
            }
            break;
        }
        /* With -f, end when PID dies. */
        case BT_PID: {
            char *e = NULL;
            long pv = strtol (g->optarg, &e, 10);
            if (e == g->optarg || *e || pv < 0 || pv > INT_MAX) {
                builtin_error ("invalid PID: %s", bos_q (g->optarg));
                return EXECUTION_FAILURE;
            }
            pid_t *pids = realloc (bt_watch_pids, ((size_t) bt_watched + 1) * sizeof *pids);
            if (!pids) { builtin_error ("memory exhausted"); return EXECUTION_FAILURE; }
            bt_watch_pids = pids;
            pids[bt_watched++] = (pid_t) pv;
            break;
        }
        case 'q': quiet = 1; verbose = 0; break;
        case 'v': verbose = 1; quiet = 0; break;
        case 'z': delim = '\0'; break;
        /* GNU: with --follow=name, reopen after N quiet iterations
           (default 5) to notice a rename or replacement. */
        case BT_UNCHANGED: {
            const char *p = g->optarg;
            char *end = NULL;
            while (isspace ((unsigned char) *p))
                p++;
            errno = 0;
            unsigned long long mv = strtoull (p, &end, 10);
            if (*p == '-' || end == p || *end || (errno && errno != ERANGE)) {
                builtin_error ("invalid maximum number of unchanged stats between opens: %s", bos_q (g->optarg));
                return EXECUTION_FAILURE;
            }
            bt_max_unchanged = mv;      /* ULLONG_MAX for a greater one */
            break;
        }
        case BT_IGNORED: break;
        /* A digit form that was not the lone obsolete option. */
        case '0': case '1': case '2': case '3': case '4':
        case '5': case '6': case '7': case '8': case '9':
            builtin_error ("option used in invalid context -- %c", c);
            return EXECUTION_FAILURE;
        case BOS_OPT_HELP: builtin_help (); return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION: puts ("tail (bash-os) 1.0"); return EXECUTION_SUCCESS;
        default: return EXECUTION_FAILURE;
        }

    if (retry_opt) name_only = 0;
    if (retry_opt) {
        if (follow)
            follow_retry = 1;
        else
            fprintf (stderr, "tail: warning: --retry ignored; --retry is useful only when following\n");
    }
    if (bt_watched && !follow) {
        fprintf (stderr, "tail: warning: PID ignored; --pid=PID is useful only when following\n");
        bt_watched = 0;
    }
    char **names = g->operands;
    int n_files = g->noperands, stdin_operand = 0;
    int initial_zero = !from_start &&
        (n_bytes == 0 || (n_bytes == BT_LINES && n_lines == 0));
    /* Nothing is asked for, so no input is opened, not even one that is not
       there. */
    if (!follow && (initial_zero || (from_start && start_count == UINTMAX_MAX)))
        return EXECUTION_SUCCESS;
    uintmax_t skip = start_count ? start_count - 1 : 0;
    int show_follow = 0;
    for (int i = 0; i < n_files; i++)
        stdin_operand |= strcmp (names[i], "-") == 0;
    show_follow = !quiet && (verbose || n_files > 1);
    /* Standard input has no name to reopen: GNU refuses -F on it before
       printing anything. */
    if (follow && by_name && (n_files == 0 || stdin_operand)) {
        builtin_error ("cannot follow '-' by name");
        return EXECUTION_FAILURE;
    }
    int rc = EXECUTION_SUCCESS;
    FILE *stdin_f = NULL;
    bt_output_lost = bt_given_up = 0;
    if (n_files == 0) {
        /* No FILE reads standard input. -f is ignored for a pipe or FIFO.
           A regular file is followed, as GNU tail does. */
        stdin_f = bt_open_stdin ();
        if (!stdin_f) {
            bos_stdin_lost (1);
            return EXECUTION_FAILURE;
        }
        if (verbose && (!initial_zero || follow))
            puts ("==> standard input <==");
        if (!initial_zero &&
            bt_process_named (NULL, stdin_f, n_bytes, from_start, skip,
                              n_lines, delim) < 0)
            rc = EXECUTION_FAILURE;
        if (fflush (stdout) == EOF)
            bt_write_error (), rc = EXECUTION_FAILURE;
        /* No operand: -f follows a regular file on stdin. A pipe or FIFO
           is not followed (POSIX). -F was already refused above. */
        if (follow && rc == EXECUTION_SUCCESS && bt_stdin_regular (stdin_f)) {
            int sfd = bt_position_stdin_follow (stdin_f, initial_zero);
            if (sfd < 0 ||
                bt_follow (NULL, NULL, NULL, 0, 0, sfd, show_follow, 0) < 0)
                rc = EXECUTION_FAILURE;
        }
    } else {
        /* Initial tails. */
        char **paths = follow ? calloc ((size_t) n_files, sizeof (char *)) : NULL;
        int *initial_errors = follow ? calloc ((size_t) n_files, sizeof (int)) : NULL;
        struct bt_place *places = follow ? calloc ((size_t) n_files, sizeof *places) : NULL;
        if (follow && (!paths || !initial_errors || !places)) {
            free (paths);
            free (initial_errors);
            free (places);
            return EXECUTION_FAILURE;
        }
        int p_idx = 0;
        int first = 1;
        int named_files = 0;
        int follow_stdin = 0;
        /* -n 0 prints nothing, but under -f each file still gets its
           (empty) header first, as with GNU tail. */
        int show_headers = (!initial_zero || follow) && !quiet &&
                           (verbose || n_files > 1);
        /* Follow output from the last operand continues without a new
           header when that operand is followed (GNU starts from the last
           file): 1 = a named file (last in PATHS), 2 = standard input. */
        int last_followed = 0;
        for (int i = 0; i < n_files && !bt_output_lost && !bt_given_up && !bos_program_is_dead (); i++) {
            char *name = names[i];
            /* GNU treats "-" as standard input (header "standard input"). */
            int is_stdin = (strcmp (name, "-") == 0);
            FILE *f;
            named_files += !is_stdin;
            last_followed = 0;
            if (is_stdin) {
                if (show_headers && fcntl (STDIN_FILENO, F_GETFD) < 0) {
                    printf ("%s==> standard input <==\n", first ? "" : "\n");
                    fflush (stdout);
                    first = 0;
                }
                if (!stdin_f) stdin_f = bt_open_stdin ();
                f = stdin_f;
            } else {
                f = fopen (name, "r");
            }
            if (!f) {
                /* Match GNU tail's open-failure diagnostic. */
                int open_error = errno;
                fflush (stdout);
                if (!is_stdin)
                    fprintf (stderr, "tail: cannot open %s for reading: %s\n",
                             bos_qaf (name), strerror (open_error));
                rc = EXECUTION_FAILURE;
                if (paths && follow_retry && !name_only) {
                    initial_errors[p_idx] = open_error;
                    paths[p_idx++] = name;
                    last_followed = 1;
                }
                continue;
            }
            if (show_headers) {
                if (!first) putchar ('\n');
                printf ("==> %s <==\n", is_stdin ? "standard input" : name);
            }
            first = 0;
            {
                /* GNU reads a directory, which fails; it is not followed
                   (G170). */
                struct stat dst;
                if (!is_stdin && fstat (fileno (f), &dst) == 0 && S_ISDIR (dst.st_mode)) {
                    if (initial_zero) {
                        bt_read_error = EISDIR;
                        bt_bad_offset = 0;
                        bt_say_read_error (name);
                    } else
                        bt_process_named (name, f, n_bytes, from_start, skip, n_lines, delim);
                    if (follow && !bt_given_up) {
                        int again = follow_retry && !name_only;
                        char *q = bos_quotef (name);
                        fprintf (stderr, "tail: %s: cannot follow end of this type of file%s\n",
                                 q ? q : name, again ? "" : "; giving up on this name");
                        free (q);
                        if (paths && again) {
                            initial_errors[p_idx] = ENOENT;
                            paths[p_idx++] = name;
                            last_followed = 1;
                        }
                    }
                    rc = EXECUTION_FAILURE;
                    fclose (f);
                    continue;
                }
            }
            if (!initial_zero) {
                if (bt_process_named (is_stdin ? NULL : name, f, n_bytes,
                                      from_start, skip, n_lines, delim) < 0)
                    rc = EXECUTION_FAILURE;
            }
            /* A pipe or FIFO on "-" is not followed. A regular file is. */
            if (is_stdin && follow && bt_stdin_regular (f)) {
                follow_stdin = 1;
                last_followed = 2;
            }
            if (paths && !is_stdin && !initial_zero)
                places[p_idx] = bt_place_of (fileno (f));
            if (!is_stdin) fclose (f);
            if (paths && !is_stdin) {
                paths[p_idx++] = name;
                last_followed = 1;
            }
        }
        if (bt_output_lost || fflush (stdout) == EOF) {
            bt_write_error ();
            rc = EXECUTION_FAILURE;
            follow = 0;             /* nobody would see it */
        }
        if (bt_given_up || bos_program_is_dead ())
            follow = 0;
        /* -f with nothing left that can be followed ends, as GNU tail
           does; -F keeps trying the names. */
        if (follow && (!follow_retry || name_only) && p_idx == 0 &&
            named_files && !follow_stdin) {
            fflush (stdout);
            fprintf (stderr, "tail: no files remaining\n");
            rc = EXECUTION_FAILURE;
        }
        if (follow && (p_idx > 0 || follow_stdin)) {
            int sfd = -1;
            if (follow_stdin) {
                sfd = bt_position_stdin_follow (stdin_f, initial_zero);
                if (sfd < 0)
                    rc = EXECUTION_FAILURE;
            }
            if ((p_idx > 0 || sfd >= 0) &&
                bt_follow (paths, initial_errors, places, p_idx, follow_retry,
                           sfd, show_follow,
                           last_followed == 1 ? p_idx - 1
                           : last_followed == 2 ? p_idx : -1) < 0)
                rc = EXECUTION_FAILURE;
        }
        free (paths);
        free (initial_errors);
        free (places);
    }
    if (stdin_f && fclose (stdin_f) != 0)
        rc = EXECUTION_FAILURE;
    if (bos_stdin_lost (stdin_operand))
        rc = EXECUTION_FAILURE;
    return rc;
}

/* Options may follow the files and short options may share a word
   ("tail log -n5", "tail -fn2 log"), as getopt allows (round 69). */
int
tail_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "bytes", BOS_REQ_ARG, 'c' },
        { "follow", BOS_OPT_ARG, 'f' },
        { "lines", BOS_REQ_ARG, 'n' },
        { "max-unchanged-stats", BOS_REQ_ARG, BT_UNCHANGED },
        { "-disable-inotify", BOS_NO_ARG, BT_IGNORED },
        { "pid", BOS_REQ_ARG, BT_PID },
        { "-presume-input-pipe", BOS_NO_ARG, BT_IGNORED },
        { "quiet", BOS_NO_ARG, 'q' },
        { "retry", BOS_NO_ARG, BT_RETRY },
        { "silent", BOS_NO_ARG, 'q' },
        { "sleep-interval", BOS_REQ_ARG, 's' },
        { "verbose", BOS_NO_ARG, 'v' },
        { "zero-terminated", BOS_NO_ARG, 'z' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt g;

    bos_getopt_init (&g, "tail", "c:n:fFqs:vz0123456789", longopts, list);
    /* The obsolete form is the first word, with one more word at most. */
    const char *w = list ? list->word->word : "", *obsolete = NULL;
    WORD_LIST *rest = list ? list->next : NULL;
    if (w[0] == '+' || (w[0] == '-' &&
        ((w[1] >= '0' && w[1] <= '9') || w[1] == 'b' || w[1] == 'l'))) {
        if (rest && !strcmp (rest->word->word, "--"))
            rest = rest->next;
        if (!rest || (!rest->next && (rest->word->word[0] != '-' ||
            !rest->word->word[1] || rest != list->next)))
            obsolete = w;
    }
    int rc = tail_main (&g, obsolete, rest);
    bos_getopt_free (&g);
    return rc;
}

char *tail_doc[] = {
    "Print the last N lines (default 10) of FILE(s) or stdin.",
    "",
    "    bashtail [-n N|-n +N|-N] [-c BYTES|-c +BYTES] [-f|-F]",
    "             [-q|-v] [FILE...]",
    "",
    "    -n N       last N lines (default 10)",
    "    -n +N      start at line N (1-based)",
    "    -N         POSIX shorthand for -n N",
    "    -c BYTES   last BYTES bytes",
    "    -c +BYTES  start at byte BYTES (1-based)",
    "    +N, -N     obsolete forms, alone before at most one FILE: +N[bcl][f]",
    "               starts at line N (b: 512-byte blocks, c: bytes), -N[bcl][f]",
    "               keeps the last N; N defaults to 10",
    "    -f         follow: after the initial tail, watch each FILE via",
    "               inotify(7) and emit appended bytes until interrupted.",
    "               If inotify cannot be created, poll the files instead.",
    "               A regular file on standard input (no operand, or -)",
    "               is followed too; a pipe or FIFO on stdin is not",
    "    -F         follow by name: retry missing files and reopen after",
    "               rotation, emitting data from the replacement file",
    "    --max-unchanged-stats=N",
    "               with --follow=name, reopen a file whose size is",
    "               unchanged for N iterations (default 5)",
    "    -q         never print file-name headers, including while following",
    "    -v         always print file headers",
    "    -z         line delimiter is NUL, not newline (--zero-terminated)",
    "    -c N also accepts a GNU multiplier suffix (b=512, K=1024, kB=1000,",
    "    M=1024^2, MB=1000^2, G, GB, ...). A FILE of `-` reads standard input.",
    "    --help | --version",
    "               show usage or version",
    "",
    "Multi-file: prints `==> FILE <==` headers by default, including",
    "when -f switches files. -q prints none of them.",
    (char *)NULL
};

struct builtin tail_struct = {
    "tail",
    tail_builtin,
    BUILTIN_ENABLED,
    tail_doc,
    "tail [-n N|-n +N|-N] [-c BYTES|-c +BYTES] [-f|-F] [-q|-v] [FILE...]",
    0
};
