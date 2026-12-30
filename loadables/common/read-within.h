/* SPDX-License-Identifier: MIT */
/* read-within.h: one byte of a terminal, if it comes in time. */
#ifndef BASHOS_READ_WITHIN_H
#define BASHOS_READ_WITHIN_H

#include <errno.h>
#include <poll.h>
#include <unistd.h>

/* 1 with the byte in *OUT, 0 when MS milliseconds pass, -1 at the end or on an error. */
static inline int
bos_read_within (int fd, int ms, unsigned char *out)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int ready = poll (&p, 1, ms);
    ssize_t n;
    if (ready <= 0) return ready;
    do n = read (fd, out, 1); while (n < 0 && errno == EINTR);
    return n == 1 ? 1 : -1;
}
#endif
