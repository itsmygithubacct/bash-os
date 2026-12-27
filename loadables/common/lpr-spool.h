/* SPDX-License-Identifier: MIT */
#ifndef BOS_LPR_SPOOL_H
#define BOS_LPR_SPOOL_H
#include <poll.h>
#include <time.h>
#include <fcntl.h>
#include "utility-signal.h"

#define BLPR_ID_LEN      16
#define BLPR_CANCEL_MS   10000
static inline const char *
blpr_spool_root (void)
{
    const char *root = get_string_value ("BASHLPR_SPOOL");
    return (root && *root) ? root : "/var/spool/lpd";
}

/* Open the spool directory without following a final symlink and insist
 * it is private: owned by us and not writable by anyone else. Another
 * writer could plant FIFOs, symlinks or forged job files. */
static inline int
blpr_open_spool (const char *root, int create)
{
    if (create && mkdir (root, 0700) < 0 && errno != EEXIST) {
        builtin_error ("cannot create spool %s: %s", root, strerror (errno));
        return -1;
    }
    int dfd = open (root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        builtin_error ("cannot open spool %s: %s", root, strerror (errno));
        return -1;
    }
    struct stat st;
    if (fstat (dfd, &st) < 0 || st.st_uid != geteuid ()
        || (st.st_mode & (S_IWGRP | S_IWOTH))) {
        builtin_error ("spool %s is not private (must be owned by uid %ld "
                       "and not group/other writable)", root, (long) geteuid ());
        close (dfd);
        return -1;
    }
    return dfd;
}

static inline int
blpr_valid_id (const char *s, char *id)
{
    size_t n = strlen (s);
    if (n == BLPR_ID_LEN + 4 && !strcmp (s + BLPR_ID_LEN, ".lpr"))
        n = BLPR_ID_LEN;
    if (n != BLPR_ID_LEN) return 0;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
            return 0;
    memcpy (id, s, n);
    id[n] = '\0';
    return 1;
}

/* Opening the FIFO without writing probes for a live submitter. */
static inline int
blpr_live (int dfd, const char *id)
{
    char ctl[BLPR_ID_LEN + 8];
    snprintf (ctl, sizeof ctl, "%s.ctl", id);
    int fd = openat (dfd, ctl, O_WRONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    int live = fd >= 0 && fstat (fd, &st) == 0 && S_ISFIFO (st.st_mode);
    if (fd >= 0) close (fd);
    return live;
}

/* Report a failed write to stdout as the command's failure. */
static inline int
blpr_flush (const char *verb)
{
    if (fflush (stdout) == EOF || ferror (stdout)) {
        clearerr (stdout);
        builtin_error ("%s: write error on stdout", verb);
        return EXECUTION_FAILURE;
    }
    return EXECUTION_SUCCESS;
}

static inline long
blpr_ms_since (const struct timespec *start)
{
    struct timespec now;
    clock_gettime (CLOCK_MONOTONIC, &now);
    return (long) (now.tv_sec - start->tv_sec) * 1000
         + (now.tv_nsec - start->tv_nsec) / 1000000;
}

/* write(2) on a FIFO with no reader raises SIGPIPE and only then reports
 * EPIPE. The default disposition would kill the shell before the caller
 * could treat that as "already finished". Ignore SIGPIPE for this write
 * alone and put the caller's disposition back, so a trap or an explicit
 * ignore is unchanged. */
static inline ssize_t
blpr_write_caller_sigpipe (int fd, const void *buf, size_t n)
{
    struct sigaction saved, ignore;
    memset (&ignore, 0, sizeof ignore);
    ignore.sa_handler = SIG_IGN;
    sigemptyset (&ignore.sa_mask);
    if (sigaction (SIGPIPE, &ignore, &saved) < 0)
        return -1;
    ssize_t w;
    do
        w = write (fd, buf, n);
    while (w < 0 && errno == EINTR);
    int saved_errno = errno;
    sigaction (SIGPIPE, &saved, NULL);
    errno = saved_errno;
    return w;
}

/* Takes ownership of dfd. lprm reports the dequeued file itself. */
static inline int
blpr_cancel (int dfd, const char *root, const char *id, int quiet)
{
    char lpr[BLPR_ID_LEN + 8], ctl[BLPR_ID_LEN + 8], pid[BLPR_ID_LEN + 12];
    snprintf (lpr, sizeof lpr, "%s.lpr", id);
    snprintf (ctl, sizeof ctl, "%s.ctl", id);
    snprintf (pid, sizeof pid, "%s.lpr.pid", id);

    int fd = openat (dfd, ctl, O_WRONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd >= 0 && (fstat (fd, &st) < 0 || !S_ISFIFO (st.st_mode))) {
        close (fd);
        fd = -1;
        errno = ENXIO;
    }
    if (fd < 0) {
        int e = errno;
        int had = fstatat (dfd, lpr, &st, AT_SYMLINK_NOFOLLOW) == 0
               || fstatat (dfd, ctl, &st, AT_SYMLINK_NOFOLLOW) == 0
               || fstatat (dfd, pid, &st, AT_SYMLINK_NOFOLLOW) == 0;
        if (!had || (e != ENXIO && e != ENOENT)) {
            if (had)
                builtin_error ("cancel: %s: %s", ctl, strerror (e));
            else
                builtin_error ("cancel: no job %s in %s", id, root);
            close (dfd);
            return EXECUTION_FAILURE;
        }
        (void) unlinkat (dfd, lpr, 0);
        (void) unlinkat (dfd, ctl, 0);
        (void) unlinkat (dfd, pid, 0);
        close (dfd);
        if (!quiet) printf ("lpr: removed stale job %s (no live submitter; nothing signalled)\n", id);
        return blpr_flush ("cancel");
    }
    close (dfd);
    if (blpr_write_caller_sigpipe (fd, "c", 1) != 1) {
        int e = errno;
        close (fd);
        if (e == EPIPE) {
            if (!quiet) printf ("lpr: job %s already finished\n", id);
            return blpr_flush ("cancel");
        }
        builtin_error ("cancel: write %s: %s", ctl, strerror (e));
        return EXECUTION_FAILURE;
    }
    /* The submitter closes its read end only after reaping the backend
     * and removing the spool entry; POLLERR on our end reports that. */
    struct timespec start;
    clock_gettime (CLOCK_MONOTONIC, &start);
    int done = 0;
    for (;;) {
        long left = BLPR_CANCEL_MS - blpr_ms_since (&start);
        if (left <= 0) break;
        struct pollfd p = { fd, 0, 0 };
        int r = poll (&p, 1, (int) left);
        if (r < 0 && errno == EINTR) {
            if (interrupt_state || bos_program_is_dead ()) break;
            continue;
        }
        if (r > 0 && (p.revents & (POLLERR | POLLHUP))) { done = 1; break; }
        if (r < 0) break;
    }
    close (fd);
    if (!done) {
        builtin_error ("cancel: job %s did not finish within %d s",
                       id, BLPR_CANCEL_MS / 1000);
        return EXECUTION_FAILURE;
    }
    if (!quiet) printf ("lpr: cancel request for %s handled; job ended\n", id);
    return blpr_flush ("cancel");
}
#endif
