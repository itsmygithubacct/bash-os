/* SPDX-License-Identifier: MIT */
/* Block reads from a shared pipe or socket that never take a byte past the
   record a command needs. A line-oriented builtin that stops early (head -n,
   sed q) must leave the rest of a pipe to the next reader, but reading one
   byte per system call is slow. Instead, look at the queued bytes without
   removing them, pick the prefix to keep, then consume exactly that prefix.

   Linux pipes and FIFOs are peeked with tee(2) into a private pipe; stream
   sockets with recv(MSG_PEEK). Any other descriptor reports no peek support,
   and the caller keeps its byte-at-a-time path. A peek waits for data or EOF
   when the producer is still open, as read(2) does.

   The private pipe exists only while the caller holds a bos_peek. */
#ifndef BASHOS_PIPE_PEEK_H
#define BASHOS_PIPE_PEEK_H

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "utility-signal.h"
#if defined (__linux__)
# include <sys/syscall.h>
#endif

#define BOS_PEEK_NONE 0
#define BOS_PEEK_PIPE 1
#define BOS_PEEK_SOCKET 2

typedef struct {
    int fd, kind, scratch[2];
} bos_peek;

/* Returns the peek kind for FD (nonzero when supported). */
static inline int
bos_peek_open (bos_peek *p, int fd)
{
    struct stat st;

    p->fd = fd;
    p->kind = BOS_PEEK_NONE;
    p->scratch[0] = p->scratch[1] = -1;
    if (fstat (fd, &st) != 0)
        return 0;
#if defined (__linux__) && defined (SYS_tee) && !defined (BASHOS_PORTABLE_PEEK)
    if (S_ISFIFO (st.st_mode)) {
        if (pipe (p->scratch) != 0) {
            p->scratch[0] = p->scratch[1] = -1;
            return 0;
        }
        fcntl (p->scratch[0], F_SETFD, FD_CLOEXEC);
        fcntl (p->scratch[1], F_SETFD, FD_CLOEXEC);
        p->kind = BOS_PEEK_PIPE;
    }
#endif
    if (S_ISSOCK (st.st_mode)) {
        int type = 0;
        socklen_t len = sizeof type;
        if (getsockopt (fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0 && type == SOCK_STREAM)
            p->kind = BOS_PEEK_SOCKET;
    }
    return p->kind;
}

static inline void
bos_peek_close (bos_peek *p)
{
    int e = errno;
    if (p->scratch[0] >= 0) close (p->scratch[0]);
    if (p->scratch[1] >= 0) close (p->scratch[1]);
    p->scratch[0] = p->scratch[1] = -1;
    p->kind = BOS_PEEK_NONE;
    errno = e;
}

/* Copy up to LEN queued bytes into BUF, leaving them queued. Returns the
   count, 0 at EOF, or -1 with errno (EINTR is returned to the caller so it
   can honor an interrupt). */
static inline ssize_t
bos_peek_bytes (bos_peek *p, void *buf, size_t len)
{
    ssize_t n, got, r;

    if (len == 0)
        return 0;
    if (p->kind == BOS_PEEK_SOCKET)
        return recv (p->fd, buf, len, MSG_PEEK);
#if defined (__linux__) && defined (SYS_tee) && !defined (BASHOS_PORTABLE_PEEK)
    if (p->kind == BOS_PEEK_PIPE) {
        n = syscall (SYS_tee, p->fd, p->scratch[1], len, 0);
        if (n <= 0)
            return n;
        /* Drain the private copy completely, so the next tee starts empty. */
        for (got = 0; got < n; got += r) {
            r = read (p->scratch[0], (char *) buf + got, (size_t) (n - got));
            if (r < 0 && errno == EINTR && !bos_program_is_dead ()) { r = 0; continue; }
            if (r <= 0) { if (r == 0) errno = EIO; return -1; }
        }
        return n;
    }
#endif
    errno = EINVAL;
    return -1;
}

/* Remove exactly LEN bytes that a peek has already seen, storing them in
   BUF. Returns 0, or -1 with errno. A caller that writes the bytes it
   removed (head) needs no check; one that hands out its peeked copy uses
   bos_peek_consume_same. */
static inline int
bos_peek_consume (bos_peek *p, void *buf, size_t len)
{
    size_t got;
    ssize_t r;

    for (got = 0; got < len; got += (size_t) r) {
        r = read (p->fd, (char *) buf + got, len - got);
        if (r < 0 && errno == EINTR && !bos_program_is_dead ()) { r = 0; continue; }
        if (r <= 0) { if (r == 0) errno = EIO; return -1; }
    }
    return 0;
}

#define BOS_PEEK_CHANGED (-2)

/* Like bos_peek_consume, but check that the LEN bytes removed (stored in
   BUF) equal PEEKED, the copy a peek returned. Another reader of the same
   pipe or socket can take bytes between the peek and the consume; then the
   caller's copy no longer matches its input position. Returns 0, -1 with
   errno on a read error or early EOF, or BOS_PEEK_CHANGED on a mismatch. */
static inline int
bos_peek_consume_same (bos_peek *p, void *buf, const void *peeked, size_t len)
{
    if (bos_peek_consume (p, buf, len) < 0)
        return -1;
    if (len && memcmp (buf, peeked, len) != 0) {
        errno = EIO;
        return BOS_PEEK_CHANGED;
    }
    return 0;
}

#endif
