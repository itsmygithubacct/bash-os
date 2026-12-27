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
/* The same with a check of the caller's for the end. Returns how much was
   taken, with errno if that is less than SIZE. */
BOS_SHARED size_t bos_write_until (int fd, const void *data, size_t size, int (*stopped) (void));

#ifdef BOS_BODIES
BOS_SHARED size_t
bos_write_until (int fd, const void *data, size_t size, int (*stopped) (void))
{
    size_t done = 0;
    while (done < size) {
        ssize_t n = write (fd, (const char *) data + done, size - done);
        if (n > 0) {
            done += (size_t) n;
            if (done == size) break;
            errno = EINTR;   /* a signal cuts a write short that had begun */
        } else if (n == 0)
            errno = EIO;
        if (errno != EINTR || stopped ()) break;
    }
    return done;
}

static int
bos_write_ended (void)
{
    return bos_program_is_dead ();
}

BOS_SHARED int
bos_write_all (int fd, const void *data, size_t size)
{
    return bos_write_until (fd, data, size, bos_write_ended) == size ? 0 : -1;
}
#endif

#endif
