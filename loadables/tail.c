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
#include "shim-prog-name.h"
#include "argv-permute.h"
#include "utility-signal.h"

/* Never read through Bash's long-lived stdin FILE: its EOF flag and
   buffer survive a builtin call, so the second `tail -n 1 < file` in
   one shell prints nothing. Duplicate fd 0 for this invocation.
   A pipe is read in large blocks: tail reads it to EOF in every mode, so
   there is nothing to leave for a later reader, and unbuffered line reads
   would cost one system call per byte (musl's default buffer is 1 KiB). */
#define BT_PIPE_BUFSIZE 65536
static char *bt_stdin_buffer;

static FILE *
bt_open_stdin (void)
{
    int fd = dup (STDIN_FILENO);
    FILE *f = fd < 0 ? NULL : fdopen (fd, "r");
    if (!f) {
        int e = errno;
        if (fd >= 0) close (fd);
        builtin_error ("cannot fstat 'standard input': %s", strerror (e));
        return NULL;
    }
    if (lseek (fd, 0, SEEK_CUR) == (off_t) -1) {
        free (bt_stdin_buffer);
        bt_stdin_buffer = malloc (BT_PIPE_BUFSIZE);
        if (bt_stdin_buffer)
            setvbuf (f, bt_stdin_buffer, _IOFBF, BT_PIPE_BUFSIZE);
    }
    return f;
}

static int
bt_close_stdin (FILE *f)
{
    int rc = 0;
    if (!f) return 0;
    /* Return unread stdio bytes to the shared descriptor before fclose
       drops the duplicate. */
    if (lseek (fileno (f), 0, SEEK_CUR) != (off_t) -1 &&
        fseeko (f, 0, SEEK_CUR) != 0)
        rc = -1;
    if (fclose (f) != 0)
        rc = -1;
    free (bt_stdin_buffer);
    bt_stdin_buffer = NULL;
    return rc;
}

/* These find nothing more when a signal would have ended the program. */
static size_t
bt_read (void *to, size_t size, size_t n, FILE *f)
{
    return bos_program_is_dead () ? 0 : fread (to, size, n, f);
}

static ssize_t
bt_getdelim (char **line, size_t *cap, int delim, FILE *f)
{
    return bos_program_is_dead () ? -1 : getdelim (line, cap, delim, f);
}

static int
bt_write (const void *p, size_t n)
{
    if (n == 0) return 0;
    if (bos_program_is_dead ())
        return -1;
    if (fwrite (p, 1, n, stdout) != n || ferror (stdout)) {
        builtin_error ("write error: %s", strerror (errno ? errno : EIO));
        return -1;
    }
    return 0;
}

/* Why an input could not be read to its end, or 0. */
static int bt_read_error;

static void
bt_note_read_error (FILE *f)
{
    if (ferror (f) && !bt_read_error)
        bt_read_error = errno ? errno : EIO;
}

/* Print last N lines of a seekable file by reading it from the END: blocks
   backwards until N+1 delimiters (or the start) are found, then copy from
   there. Measured on the appliance (2026-09-06): the ring below read an
   89 KB log from the start for `tail -n 1` at 3.2 ms; `tail -c 100` on the
   same file, which seeks, took 0.55 ms. Returns 1 if it did the job, 0 if
   the stream is not seekable (a pipe, a tty) and the ring must run. */
static int
bt_tail_lines_seek (FILE *f, long long n, char delim)
{
    /* the stream may not be at its start (`{ read x; tail -n 5; } < file`):
       GNU tail reads from the current offset, so never look before it */
    off_t begin = ftello (f);
    if (begin < 0) { clearerr (f); return 0; }
    if (fseeko (f, 0, SEEK_END) != 0) { clearerr (f); return 0; }
    off_t size = ftello (f);
    if (size < 0) { clearerr (f); return 0; }
    /* The end may be unknown, as in /proc. */
    if (size <= begin) { if (fseeko (f, begin, SEEK_SET) != 0) clearerr (f); return 0; }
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
                : pread (fileno (f), buf + have, want - have, pos + (off_t) have);
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) {
                bt_read_error = errno;
                return 1;
            }
            if (r == 0) {               /* shorter now: read it as it comes */
                if (fseeko (f, begin, SEEK_SET) != 0) clearerr (f);
                return 0;
            }
            have += (size_t) r;
        }
        size_t i;
        for (i = want; i > 0; i--)
            /* A delimiter at the very end ends the last line; it is no
               boundary before it. */
            if (buf[i - 1] == delim && pos + (off_t) i != size && ++seen == n) {
                found = 1;
                break;
            }
        if (found || pos == begin) {
            /* Print from the block that is here; what follows is read on. */
            start = pos + (off_t) want;
            if (bt_write (buf + i, want - i) < 0) return -1;
        }
    }
    if (fseeko (f, start, SEEK_SET) != 0) { clearerr (f); return 0; }
    size_t r;
    while ((r = bt_read (buf, 1, sizeof buf, f)) > 0)
        if (bt_write (buf, r) < 0) return -1;
    bt_note_read_error (f);
    return 1;
}

/* Print last N lines of one file/stream. Implementation: ring buffer of
   size N, capturing recent lines. After EOF, emit the buffer in order.
   A seekable file takes the path above instead. */
static int
bt_tail_lines (FILE *f, long long n, char delim)
{
    if (n <= 0) return 0;
    int sk = bt_tail_lines_seek (f, n, delim);
    if (sk < 0) return -1;
    if (sk > 0) return 0;
    /* The ring grows as lines arrive, up to N slots: a count of 2^31 or
       more ("keep everything") must not allocate N slots up front. It
       only wraps once it holds N lines, so before that slot 0 is the
       oldest line. */
    size_t cap = 0;
    char **ring = NULL;
    size_t *rlen = NULL;
    size_t head = 0, count = 0;
    int oom = 0;
    char *line = NULL; size_t lcap = 0; ssize_t rd;
    errno = 0;
    while ((rd = bt_getdelim (&line, &lcap, delim, f)) != -1) {
        if (count == cap && (unsigned long long) cap < (unsigned long long) n) {
            size_t ncap = cap ? cap * 2 : 64;
            if (ncap < cap || (unsigned long long) ncap > (unsigned long long) n)
                ncap = (unsigned long long) n > SIZE_MAX / sizeof *ring
                       ? SIZE_MAX / sizeof *ring : (size_t) n;
            if (ncap <= cap) { oom = 1; break; }
            char **nr = realloc (ring, ncap * sizeof *ring);
            if (!nr) { oom = 1; break; }
            ring = nr;
            size_t *nl = realloc (rlen, ncap * sizeof *rlen);
            if (!nl) { oom = 1; break; }
            rlen = nl;
            for (size_t i = cap; i < ncap; i++) { ring[i] = NULL; rlen[i] = 0; }
            head = count;
            cap = ncap;
        }
        /* Grow the occupied slot in place. Freeing first, then failing
           malloc, left a dangling pointer for the emit/cleanup loops. */
        char *p = realloc (ring[head], (size_t) rd + 1);
        if (!p) { oom = 1; break; }
        memcpy (p, line, (size_t) rd);
        ring[head] = p;
        rlen[head] = (size_t) rd;
        head = (head + 1) % cap;
        if (count < cap) count++;
    }
    if (!oom && ferror (f) && errno == ENOMEM)
        oom = 1;
    else if (!oom)
        bt_note_read_error (f);
    free (line);
    int status = 0;
    if (oom) {
        builtin_error ("memory exhausted");
        status = -1;
    } else {
        size_t start = (count == cap) ? head : 0;
        for (size_t i = 0; i < count; i++) {
            size_t idx = (start + i) % cap;
            if (ring[idx] && bt_write (ring[idx], rlen[idx]) < 0) {
                status = -1;
                break;
            }
        }
    }
    for (size_t i = 0; i < cap; i++) free (ring[i]);
    free (ring); free (rlen);
    return status;
}

static int
bt_tail_lines_from (FILE *f, long long start, char delim)
{
    if (start < 1) start = 1;
    char *line = NULL;
    size_t cap = 0;
    ssize_t rd;
    long long nr = 1;
    while ((rd = bt_getdelim (&line, &cap, delim, f)) != -1) {
        if (nr >= start && bt_write (line, (size_t) rd) < 0) {
            free (line);
            return -1;
        }
        nr++;
    }
    bt_note_read_error (f);
    free (line);
    return 0;
}

/* Print last C bytes. Seek if regular file, else buffer-and-trim. */
static int
bt_tail_bytes (FILE *f, long long c)
{
    if (c <= 0) return 0;
    /* Try seek-end first, but never look behind the current offset. */
    off_t begin = ftello (f);
    if (begin >= 0 && fseeko (f, 0, SEEK_END) == 0) {
        off_t sz = ftello (f);
        if (sz >= 0) {
            off_t off = (sz - begin > c) ? sz - c : begin;
            if (fseeko (f, off, SEEK_SET) == 0) {
                char buf[8192];
                size_t r;
                while ((r = bt_read (buf, 1, sizeof buf, f)) > 0)
                    if (bt_write (buf, r) < 0) return -1;
                bt_note_read_error (f);
                return 0;
            }
        }
        clearerr (f);
        if (fseeko (f, begin, SEEK_SET) != 0) clearerr (f);
    } else {
        clearerr (f);
    }
    /* Stream fallback: keep the last C bytes. Must read to EOF before
       any output, matching GNU. The buffer grows with the input, so a
       count of 2^31 or more keeps all of it without allocating C bytes;
       once it holds twice C, the older half is dropped. */
    size_t keep = (unsigned long long) c > SIZE_MAX / 2 ? SIZE_MAX / 2 : (size_t) c;
    char *buf = NULL;
    size_t total = 0, bcap = 0;
    for (;;) {
        if (bcap - total < 8192) {
            size_t ncap = bcap ? bcap * 2 : 65536;
            if (ncap < bcap) { free (buf); builtin_error ("memory exhausted"); return -1; }
            char *nb = realloc (buf, ncap);
            if (!nb) { free (buf); builtin_error ("memory exhausted"); return -1; }
            buf = nb; bcap = ncap;
        }
        size_t r = bt_read (buf + total, 1, bcap - total, f);
        if (r == 0) break;
        total += r;
        if (total - keep >= keep && total > keep) {
            memmove (buf, buf + (total - keep), keep);
            total = keep;
        }
    }
    bt_note_read_error (f);
    size_t off = total > keep ? total - keep : 0;
    int status = bt_write (buf + off, total - off);
    free (buf);
    return status;
}

static int
bt_tail_bytes_from (FILE *f, long long start)
{
    char buf[8192];
    size_t r;
    if (start < 1) start = 1;
    off_t off = (off_t) (start - 1);
    /* Relative to the current offset, as GNU tail is. A start beyond the
       end of a regular file prints nothing without reading it. */
    struct stat st;
    off_t cur = ftello (f);
    if (off > 0 && cur >= 0 && fstat (fileno (f), &st) == 0 &&
        S_ISREG (st.st_mode) && st.st_size > 0 &&   /* /proc files say 0 */
        (st.st_size <= cur || off >= st.st_size - cur))
        return 0;
    if (off > 0 && fseeko (f, off, SEEK_CUR) != 0) {
        /* Not seekable (or no such offset): read and drop START-1 bytes. */
        clearerr (f);
        unsigned long long left = (unsigned long long) (start - 1);
        while (left > 0) {
            size_t want = left > sizeof buf ? sizeof buf : (size_t) left;
            r = bt_read (buf, 1, want, f);
            if (r == 0) {
                bt_note_read_error (f);
                return 0;
            }
            left -= r;
        }
    }
    while ((r = bt_read (buf, 1, sizeof buf, f)) > 0)
        if (bt_write (buf, r) < 0) return -1;
    bt_note_read_error (f);
    return 0;
}

/* GNU tail NUM multiplier suffixes (matching `tail --help`): b=512;
   K, M, G, T, P, E, Z, Y, R, Q are powers of 1024 (also KiB, MiB, ...;
   k and m are accepted for K and M); KB, MB, ... are powers of 1000.
   Returns 1 and the factor in *MULT (saturated at ULLONG_MAX), or 0 if
   SUF is not a suffix. */
static int
bt_suffix_mult (const char *suf, unsigned long long *mult)
{
    static const char powers[] = "KMGTPEZYRQ";
    int power, base = 1024;
    const char *q;
    unsigned long long m = 1;

    if (!strcmp (suf, "b")) { *mult = 512; return 1; }
    if (*suf == 'k') q = powers;
    else if (*suf == 'm') q = powers + 1;
    else if (!*suf || !(q = strchr (powers, *suf))) return 0;
    power = (int) (q - powers) + 1;
    suf++;
    if (!strcmp (suf, "B")) base = 1000;
    else if (*suf && strcmp (suf, "iB")) return 0;
    while (power-- > 0)
        m = m > ULLONG_MAX / (unsigned) base ? ULLONG_MAX : m * (unsigned) base;
    *mult = m;
    return 1;
}

/* GNU's diagnostic for a bad -n/-c value: "invalid number of lines: 'V'"
   (or "bytes"), with no usage line. V is the value as given, except that a
   leading '-' (the default direction) is not shown. */
static void
bt_bad_count (const char *what, const char *shown)
{
    int bytes = !strcmp (what, "-c") || !strcmp (what, "--bytes");
    char *q = bos_quote (shown);
    builtin_error ("invalid number of %s: %s", bytes ? "bytes" : "lines", q ? q : shown);
    free (q);
}

static int
bt_parse_count (const char *s, const char *what, int allow_sign,
                int *from_start, long long *out)
{
    char *end = NULL;
    unsigned long long n;
    int local_from_start = 0;
    const char *shown;

    if (s == NULL)
        s = "";
    shown = s;
    /* Once a count starts at the beginning, later counts keep that mode. */
    if (*s == '+') {
        local_from_start = 1;
        s++;
    } else if (allow_sign && *s == '-') {
        s++;
        shown = s;
    }
    if (!isdigit ((unsigned char) *s)) {
        bt_bad_count (what, shown);
        return -1;
    }
    /* Counts of 2^31 and more are valid (files over 2 GiB). As in GNU
       tail, a value too large to represent means "everything" (or, with
       +N, "nothing"): it saturates instead of being refused. */
    errno = 0;
    n = strtoull (s, &end, 10);
    if (end == s) {
        bt_bad_count (what, shown);
        return -1;
    }
    if (errno == ERANGE)
        n = ULLONG_MAX;
    /* Optional GNU multiplier suffix (e.g. 1K, 512b, 4M, 2GB). */
    if (*end) {
        unsigned long long mult;
        if (!bt_suffix_mult (end, &mult)) {
            bt_bad_count (what, shown);
            return -1;
        }
        n = (mult && n > ULLONG_MAX / mult) ? ULLONG_MAX : n * mult;
    }
    if (n > (unsigned long long) LLONG_MAX)
        n = (unsigned long long) LLONG_MAX;
    if (from_start && local_from_start)
        *from_start = 1;
    *out = (long long) n;
    return 0;
}

/* Follow mode (-f). After the initial tail of each file is printed,
   watches each FILE via inotify for IN_MODIFY / IN_MOVE_SELF /
   IN_DELETE_SELF and emits appended bytes. POSIX-shape: line-buffered
   writes; multi-file separators on source switch. Loops until SIGINT
   (the parent shell's signal disposition propagates here). */
/* --pid=PID: follow ends once PID has gone. Set per call. */
static pid_t bt_watch_pid;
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
            if (printf ("\n==> %s <==\n", f->path) < 0 || ferror (stdout)) {
                builtin_error ("write error: %s", strerror (errno ? errno : EIO));
                return -1;
            }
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
    if (fflush (stdout) == EOF) {
        builtin_error ("write error: %s", strerror (errno ? errno : EIO));
        return -1;
    }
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
        if (bt_watch_pid && !bt_pid_running (bt_watch_pid))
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
bt_follow (char **paths, int *initial_errors, int n_paths, int retry,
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
        }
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
    /* A previously missing file can appear during follow setup. */
    for (int i = 0; i < n_paths; i++)
        if (files[i].fd >= 0 && files[i].missing_errno &&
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
        if (bt_watch_pid && !bt_pid_running (bt_watch_pid))
            break;
        int prc = poll (&pfd, 1, retry ? 250 : bt_watch_pid ? 1000 : -1);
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

static int
bt_process (FILE *f, long long n_bytes, int from_start, long long start_count,
            long long n_lines, char delim)
{
    if (n_bytes >= 0) {
        if (from_start) return bt_tail_bytes_from (f, start_count);
        return bt_tail_bytes (f, n_bytes);
    }
    if (from_start) return bt_tail_lines_from (f, start_count, delim);
    return bt_tail_lines (f, n_lines, delim);
}

/* The same for the input NAME, NULL for standard input, with a word when it
   cannot be read to its end. */
static int
bt_process_named (const char *name, FILE *f, long long n_bytes, int from_start,
                  long long start_count, long long n_lines, char delim)
{
    struct stat st;
    int rc = 0;

    errno = bt_read_error = 0;
    if (fstat (fileno (f), &st) == 0 && S_ISDIR (st.st_mode))
        bt_read_error = EISDIR;
    else
        rc = bt_process (f, n_bytes, from_start, start_count, n_lines, delim);
    if (!bt_read_error)
        return rc;
    fflush (stdout);
    fprintf (stderr, "tail: error reading %s: %s\n",
             name ? bos_qaf (name) : "'standard input'", strerror (bt_read_error));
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
    if (fseeko (f, 0, SEEK_CUR) != 0) {
        clearerr (f);
        return -1;
    }
    return fd;
}

/* Follow reads the shared descriptor directly. Point stdio at that
   offset so closing it does not seek back over the bytes just read. */
static void
bt_sync_stdio_to_fd (FILE *f)
{
    off_t now;
    if (!f)
        return;
    now = lseek (fileno (f), 0, SEEK_CUR);
    if (now >= 0 && fseeko (f, now, SEEK_SET) != 0)
        clearerr (f);
}

static int tail_main (WORD_LIST *, int);

/* Options may follow the files and short options may share a word
   ("tail log -n5", "tail -fn2 log"), as getopt allows (round 69). */
int
tail_builtin (WORD_LIST *list)
{
    static const char *const long_args[] = { "lines", "bytes", "pid", "sleep-interval", "max-unchanged-stats", NULL };
    if (list) {
        const char *w = list->word->word;
        if (w[0] == '+' || (w[0] == '-' &&
            ((w[1] >= '0' && w[1] <= '9') || w[1] == 'b' || w[1] == 'l'))) {
            WORD_LIST *rest = list->next;
            if (rest && !strcmp (rest->word->word, "--"))
                rest = rest->next;
            if (!rest || (!rest->next && (rest->word->word[0] != '-' ||
                !rest->word->word[1] || rest != list->next))) {
                WORD_LIST first = { .word = list->word, .next = rest };
                return tail_main (&first, 1);
            }
        }
    }
    WORD_LIST *args = bos_permute (list, "c:n:fFqs:vz", long_args);
    int rc = tail_main (args, 0);
    dispose_words (args);
    return rc;
}

static int
tail_main (WORD_LIST *list, int obsolete)
{
    long long n_lines = 10;
    long long n_bytes = -1;
    int from_start = 0;
    long long start_count = 1;
    int follow = 0;
    int follow_retry = 0;
    int retry_opt = 0;
    int name_only = 0;
    int by_name = 0;
    bt_watch_pid = 0;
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
        const char *w = list->word->word, *p = w + 1;
        long long n = 0;
        int digits = 0, unit = 'l', fol = 0, over = 0, saw_unit = 0;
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
                n_bytes = unit == 'l' ? -1 : 0;
            } else if (unit == 'l') {
                n_lines = n;
                n_bytes = -1;
            } else
                n_bytes = n;
            follow = fol;
            list = list->next;
            goto operands;
        }
    }
    /* Parse flags. */
    while (list && list->word->word[0] == '-' && list->word->word[1]) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (!strcmp (w, "--help")) {
            builtin_help ();
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "--version") || !strcmp (w, "-V")) {
            puts ("tail (bash-os) 1.0");
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "-n")) {
            long long n;
            if (!list->next) { builtin_error ("option requires an argument -- 'n'"); bos_shim_try_help ("tail"); return EXECUTION_FAILURE; }
            list = list->next;
            if (bt_parse_count (list->word->word, "-n", 1, &from_start, &n) != 0) return EXECUTION_FAILURE;
            if (from_start) start_count = n;
            else            n_lines = n;
            n_bytes = -1;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "--lines")) {
            long long n;
            if (!list->next) { builtin_error ("option '--lines' requires an argument"); bos_shim_try_help ("tail"); return EXECUTION_FAILURE; }
            list = list->next;
            if (bt_parse_count (list->word->word, "--lines", 1, &from_start, &n) != 0) return EXECUTION_FAILURE;
            if (from_start) start_count = n;
            else            n_lines = n;
            n_bytes = -1;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--lines=", 8)) {
            long long n;
            const char *v = w + 8;
            if (bt_parse_count (v, "--lines", 1, &from_start, &n) != 0) return EXECUTION_FAILURE;
            if (from_start) start_count = n;
            else            n_lines = n;
            n_bytes = -1;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-n", 2) && (w[2] == '+' || w[2] == '-' || (w[2] >= '0' && w[2] <= '9'))) {
            long long n;
            if (bt_parse_count (w + 2, "-n", 1, &from_start, &n) != 0) return EXECUTION_FAILURE;
            if (from_start) start_count = n;
            else            n_lines = n;
            n_bytes = -1;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-c")) {
            long long n;
            if (!list->next) { builtin_error ("option requires an argument -- 'c'"); bos_shim_try_help ("tail"); return EXECUTION_FAILURE; }
            list = list->next;
            if (bt_parse_count (list->word->word, "-c", 1, &from_start, &n) != 0) return EXECUTION_FAILURE;
            if (from_start) { start_count = n; n_bytes = 0; }
            else            n_bytes = n;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "--bytes")) {
            long long n;
            if (!list->next) { builtin_error ("option '--bytes' requires an argument"); bos_shim_try_help ("tail"); return EXECUTION_FAILURE; }
            list = list->next;
            if (bt_parse_count (list->word->word, "--bytes", 1, &from_start, &n) != 0) return EXECUTION_FAILURE;
            if (from_start) { start_count = n; n_bytes = 0; }
            else            n_bytes = n;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--bytes=", 8)) {
            long long n;
            const char *v = w + 8;
            if (bt_parse_count (v, "--bytes", 1, &from_start, &n) != 0) return EXECUTION_FAILURE;
            if (from_start) { start_count = n; n_bytes = 0; }
            else            n_bytes = n;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-c", 2) && (w[2] == '+' || w[2] == '-' || (w[2] >= '0' && w[2] <= '9'))) {
            long long n;
            if (bt_parse_count (w + 2, "-c", 1, &from_start, &n) != 0) return EXECUTION_FAILURE;
            if (from_start) { start_count = n; n_bytes = 0; }
            else            n_bytes = n;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-f") || !strcmp (w, "--follow") || !strcmp (w, "--follow=descriptor")) {
            follow = 1;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-F") || !strcmp (w, "--follow=name")) {
            follow = 1;
            follow_retry = 1;
            by_name = 1;
            /* --follow=name alone does not retry a name it cannot open at
               the start; -F is --follow=name --retry (G177). */
            if (w[1] == '-') name_only = 1; else { name_only = 0; retry_opt = 1; }
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--follow=", 9)) {
            static const char *const names[] = { "descriptor", "name", NULL };
            static const int values[] = { 0, 1 };
            int how = bos_argmatch ("tail", "--follow", w + 9, names, values);
            if (how < 0) return EXECUTION_FAILURE;
            follow = 1;
            if (how) follow_retry = by_name = name_only = 1;
            list = list->next;
            continue;
        }
        /* --retry alone does not follow (GNU warns and prints the tail). */
        if (!strcmp (w, "--retry")) {
            retry_opt = 1;
            list = list->next;
            continue;
        }
        /* -s N / --sleep-interval=N: pause between polling iterations.
           Inotify follow wakes on events and does not use this interval. */
        if (!strcmp (w, "-s") || !strncmp (w, "-s", 2) ||
            !strcmp (w, "--sleep-interval") || !strncmp (w, "--sleep-interval=", 17)) {
            const char *v;
            if (!strcmp (w, "-s") || !strcmp (w, "--sleep-interval")) {
                if (!list->next) {
                    if (w[1] == '-') builtin_error ("option '%s' requires an argument", w);
                    else builtin_error ("option requires an argument -- 's'");
                    bos_shim_try_help ("tail");
                    return EXECUTION_FAILURE;
                }
                list = list->next;
                v = list->word->word;
            } else
                v = w[1] == '-' ? w + 17 : w + 2;
            char *e = NULL;
            double d = strtod (v, &e);
            if (e == v || *e || d < 0) {
                builtin_error ("invalid number of seconds: %s", bos_q (v));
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
            list = list->next;
            continue;
        }
        /* --pid=PID: with -f, end when PID dies. */
        if (!strcmp (w, "--pid") || !strncmp (w, "--pid=", 6)) {
            const char *v;
            if (!w[5]) {
                if (!list->next) {
                    builtin_error ("option '--pid' requires an argument");
                    bos_shim_try_help ("tail");
                    return EXECUTION_FAILURE;
                }
                list = list->next;
                v = list->word->word;
            } else
                v = w + 6;
            char *e = NULL;
            long pv = strtol (v, &e, 10);
            if (e == v || *e || pv <= 0 || pv > INT_MAX) {
                builtin_error ("invalid PID: %s", bos_q (v));
                return EXECUTION_FAILURE;
            }
            bt_watch_pid = (pid_t) pv;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-q") || !strcmp (w, "--quiet") || !strcmp (w, "--silent")) {
            quiet = 1;
            verbose = 0;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-v") || !strcmp (w, "--verbose")) {
            verbose = 1;
            quiet = 0;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-z") || !strcmp (w, "--zero-terminated")) {
            delim = '\0';
            list = list->next;
            continue;
        }
        /* GNU: with --follow=name, reopen after N quiet iterations
           (default 5) to notice a rename or replacement. */
        if (!strcmp (w, "--max-unchanged-stats") ||
            !strncmp (w, "--max-unchanged-stats=", 22)) {
            const char *v, *p;
            char *end = NULL;
            unsigned long long mv;
            if (w[21] == '\0') {
                if (!list->next) {
                    builtin_error ("option '--max-unchanged-stats' requires an argument");
                    bos_shim_try_help ("tail");
                    return EXECUTION_FAILURE;
                }
                list = list->next;
                v = list->word->word;
            } else
                v = w + 22;
            p = v;
            while (isspace ((unsigned char) *p))
                p++;
            if (*p == '-' || *p == '\0') {
                builtin_error ("invalid maximum number of unchanged stats between opens: %s", bos_q (v));
                return EXECUTION_FAILURE;
            }
            errno = 0;
            mv = strtoull (p, &end, 10);
            if (end == p || *end || (errno && errno != ERANGE)) {
                builtin_error ("invalid maximum number of unchanged stats between opens: %s", bos_q (v));
                return EXECUTION_FAILURE;
            }
            if (errno == ERANGE)
                mv = ULLONG_MAX;
            bt_max_unchanged = mv;
            list = list->next;
            continue;
        }
        /* A digit form that was not the lone obsolete option. */
        if (w[1] >= '0' && w[1] <= '9') {
            builtin_error ("option used in invalid context -- %c", w[1]);
            return EXECUTION_FAILURE;
        }
        /* glibc getopt's wording, then coreutils' help hint. */
        bos_shim_bad_option (w, (unsigned char) w[1], "tail");
        return EXECUTION_FAILURE;
    }

operands:;
    if (retry_opt) name_only = 0;
    if (retry_opt) {
        if (follow)
            follow_retry = 1;
        else
            fprintf (stderr, "tail: warning: --retry ignored; --retry is useful mainly when following\n");
    }
    if (bt_watch_pid && !follow) {
        fprintf (stderr, "tail: warning: PID ignored; --pid=PID is useful only when following\n");
        bt_watch_pid = 0;
    }
    int n_files = 0, stdin_operand = 0;
    int initial_zero = !from_start &&
        ((n_bytes >= 0 && n_bytes == 0) || (n_bytes < 0 && n_lines == 0));
    int show_follow = 0;
    for (WORD_LIST *p = list; p; p = p->next) {
        n_files++;
        stdin_operand |= strcmp (p->word->word, "-") == 0;
    }
    show_follow = !quiet && (verbose || n_files > 1);
    /* Standard input has no name to reopen: GNU refuses -F on it before
       printing anything. */
    if (follow && by_name && (n_files == 0 || stdin_operand)) {
        builtin_error ("cannot follow '-' by name");
        return EXECUTION_FAILURE;
    }
    int rc = EXECUTION_SUCCESS;
    FILE *stdin_f = NULL;
    if (n_files == 0) {
        /* No FILE reads standard input. -f is ignored for a pipe or FIFO.
           A regular file is followed, as GNU tail does. */
        stdin_f = bt_open_stdin ();
        if (!stdin_f) {
            bos_stdin_lost (1);
            return EXECUTION_FAILURE;
        }
        if (!initial_zero &&
            bt_process_named (NULL, stdin_f, n_bytes, from_start, start_count,
                              n_lines, delim) < 0)
            rc = EXECUTION_FAILURE;
        if (fflush (stdout) == EOF) {
            builtin_error ("write error: %s", strerror (errno ? errno : EIO));
            rc = EXECUTION_FAILURE;
        }
        /* No operand: -f follows a regular file on stdin. A pipe or FIFO
           is not followed (POSIX). -F was already refused above. */
        if (follow && rc == EXECUTION_SUCCESS && bt_stdin_regular (stdin_f)) {
            int sfd = bt_position_stdin_follow (stdin_f, initial_zero);
            if (sfd < 0 ||
                bt_follow (NULL, NULL, 0, 0, sfd, show_follow, 0) < 0)
                rc = EXECUTION_FAILURE;
            bt_sync_stdio_to_fd (stdin_f);
        }
    } else {
        /* Initial tails. */
        char **paths = follow ? calloc ((size_t) n_files, sizeof (char *)) : NULL;
        int *initial_errors = follow ? calloc ((size_t) n_files, sizeof (int)) : NULL;
        if (follow && (!paths || !initial_errors)) {
            free (paths);
            free (initial_errors);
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
        for (WORD_LIST *p = list; p && !bos_program_is_dead (); p = p->next) {
            /* GNU treats "-" as standard input (header "standard input"). */
            int is_stdin = (strcmp (p->word->word, "-") == 0);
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
                f = fopen (p->word->word, "r");
            }
            if (!f) {
                /* Match GNU tail's open-failure diagnostic. */
                int open_error = errno;
                fflush (stdout);
                if (!is_stdin)
                    fprintf (stderr, "tail: cannot open %s for reading: %s\n",
                             bos_qaf (p->word->word), strerror (open_error));
                rc = EXECUTION_FAILURE;
                if (paths && follow_retry && !name_only) {
                    initial_errors[p_idx] = open_error;
                    paths[p_idx++] = p->word->word;
                    last_followed = 1;
                }
                continue;
            }
            if (show_headers) {
                if (!first) putchar ('\n');
                printf ("==> %s <==\n", is_stdin ? "standard input" : p->word->word);
            }
            first = 0;
            {
                /* GNU reads a directory and reports EISDIR; it is not
                   followed (G170). */
                struct stat dst;
                if (!is_stdin && fstat (fileno (f), &dst) == 0 && S_ISDIR (dst.st_mode)) {
                    fflush (stdout);
                    fprintf (stderr, "tail: error reading %s: %s\n",
                             bos_qaf (p->word->word), strerror (EISDIR));
                    if (follow) {
                        int again = follow_retry && !name_only;
                        char *q = bos_quotef (p->word->word);
                        fprintf (stderr, "tail: %s: cannot follow end of this type of file%s\n",
                                 q ? q : p->word->word, again ? "" : "; giving up on this name");
                        free (q);
                        if (paths && again) {
                            initial_errors[p_idx] = ENOENT;
                            paths[p_idx++] = p->word->word;
                            last_followed = 1;
                        }
                    }
                    rc = EXECUTION_FAILURE;
                    fclose (f);
                    continue;
                }
            }
            if (!initial_zero) {
                if (bt_process_named (is_stdin ? NULL : p->word->word, f, n_bytes,
                                      from_start, start_count, n_lines, delim) < 0)
                    rc = EXECUTION_FAILURE;
            }
            /* A pipe or FIFO on "-" is not followed. A regular file is. */
            if (is_stdin && follow && bt_stdin_regular (f)) {
                follow_stdin = 1;
                last_followed = 2;
            }
            if (!is_stdin) fclose (f);
            if (paths && !is_stdin) {
                paths[p_idx++] = p->word->word;
                last_followed = 1;
            }
        }
        if (fflush (stdout) == EOF) {
            builtin_error ("write error: %s", strerror (errno ? errno : EIO));
            rc = EXECUTION_FAILURE;
            follow = 0;             /* nobody would see it */
        }
        if (bos_program_is_dead ())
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
                bt_follow (paths, initial_errors, p_idx, follow_retry,
                           sfd, show_follow,
                           last_followed == 1 ? p_idx - 1
                           : last_followed == 2 ? p_idx : -1) < 0)
                rc = EXECUTION_FAILURE;
            if (follow_stdin)
                bt_sync_stdio_to_fd (stdin_f);
        }
        free (paths);
        free (initial_errors);
    }
    if (stdin_f && bt_close_stdin (stdin_f) < 0)
        rc = EXECUTION_FAILURE;
    if (bos_stdin_lost (stdin_operand))
        rc = EXECUTION_FAILURE;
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
