/* SPDX-License-Identifier: MIT */
/* Read a file, a pipe or a terminal up to its end, into memory for free ().
   There is a NUL behind the text, which *SIZE does not count; SIZE may be NULL.
   NULL with errno when that fails: EFBIG for more than LIMIT bytes (0 is no
   limit), EINTR when a signal ends the command while it waits. */
#ifndef BASHOS_READ_ALL_H
#define BASHOS_READ_ALL_H

#include "runtime.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "utility-signal.h"

BOS_SHARED char *bos_read_all (int fd, size_t limit, size_t *size);
BOS_SHARED char *bos_read_file (const char *name, size_t limit, size_t *size);
/* With a check of the caller's for the end. */
BOS_SHARED char *bos_read_until (int fd, size_t limit, size_t *size, int (*stopped) (void));

#ifdef BOS_BODIES
BOS_SHARED char *
bos_read_until (int fd, size_t limit, size_t *size, int (*stopped) (void))
{
    /* Two bytes more than a file has: one for the NUL, and one that finds the end. */
    size_t room = 16384, n = 0, most = limit && limit < SIZE_MAX - 2 ? limit + 2 : SIZE_MAX;
    struct stat st;
    if (fstat (fd, &st) == 0 && S_ISREG (st.st_mode)) {
        off_t at = lseek (fd, 0, SEEK_CUR);
        if (at >= 0 && st.st_size - at > 16382 && (uintmax_t) (st.st_size - at) < SIZE_MAX - 2)
            room = (size_t) (st.st_size - at) + 2;
    }
    if (room > most) room = most;
    if (size) *size = 0;
    char *text = malloc (room);
    while (text) {
        if (n + 1 == room) {
            char *more = room == most ? NULL : realloc (text, room = room > most / 2 ? most : room * 2);
            if (!more) { errno = ENOMEM; break; }
            text = more;
        }
        ssize_t got = -1;
        if (stopped ()) errno = EINTR;
        else got = read (fd, text + n, room - n - 1);
        if (got == 0) {
            text[n] = '\0';
            if (size) *size = n;
            return text;
        }
        if (got > 0 && limit && (n += (size_t) got) > limit) { errno = EFBIG; break; }
        if (got > 0 && !limit) n += (size_t) got;
        if (got < 0 && (errno != EINTR || stopped ())) break;
    }
    int wrong = errno;
    free (text);
    errno = wrong;
    return NULL;
}

static int
bos_read_ended (void)
{
    return bos_stopped ();
}

BOS_SHARED char *
bos_read_all (int fd, size_t limit, size_t *size)
{
    return bos_read_until (fd, limit, size, bos_read_ended);
}

BOS_SHARED char *
bos_read_file (const char *name, size_t limit, size_t *size)
{
    if (size) *size = 0;
    int fd = open (name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    char *text = bos_read_all (fd, limit, size);
    int wrong = errno;
    close (fd);
    errno = wrong;
    return text;
}
#endif

#endif
