/* SPDX-License-Identifier: MIT */
/* Write all of DATA, also where a pipe or a terminal takes it in parts. 0, or
   -1 with errno. An interrupted write goes on, unless the signal has ended the
   program: then nothing may wait any more. */
#ifndef BASHOS_WRITE_ALL_H
#define BASHOS_WRITE_ALL_H

#include "runtime.h"
#include <errno.h>
#include <stddef.h>
#include <unistd.h>
#include "utility-signal.h"

BOS_SHARED int bos_write_all (int fd, const void *data, size_t size);

#ifdef BOS_BODIES
BOS_SHARED int
bos_write_all (int fd, const void *data, size_t size)
{
    for (const char *at = data; size;) {
        ssize_t n = write (fd, at, size);
        if (n > 0) {
            at += n;
            size -= (size_t) n;
        } else if (n == 0) {
            errno = EIO;
            return -1;
        } else if (errno != EINTR || bos_program_is_dead ())
            return -1;
    }
    return 0;
}
#endif

#endif
