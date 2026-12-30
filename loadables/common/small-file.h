/* SPDX-License-Identifier: MIT */
/* small-file.h: what a small file says, as those of /proc and /sys. */
#ifndef BASHOS_SMALL_FILE_H
#define BASHOS_SMALL_FILE_H

#include "runtime.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* Read at most ROOM - 1 bytes of the file NAME below the folder DIR (AT_FDCWD:
   the current one), at once, and put a NUL behind them. The number of bytes, or
   -1 with errno and nothing in TEXT. */
BOS_SHARED ssize_t bos_read_small (int dir, const char *name, char *text, size_t room);
/* The same; TEXT gets the first line only, without its end. 0: an empty file. */
BOS_SHARED ssize_t bos_read_line (int dir, const char *name, char *text, size_t room);
/* The same; TEXT gets everything but the line ends at the end. */
BOS_SHARED ssize_t bos_read_value (int dir, const char *name, char *text, size_t room);

#ifdef BOS_BODIES
BOS_SHARED ssize_t
bos_read_small (int dir, const char *name, char *text, size_t room)
{
    ssize_t n = -1;
    /* open for an ordinary path: the tests put their own files in its place. */
    int fd = dir == AT_FDCWD ? open (name, O_RDONLY | O_CLOEXEC)
                             : openat (dir, name, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        while ((n = read (fd, text, room - 1)) < 0 && errno == EINTR)
            ;
        int error = errno;
        close (fd);
        errno = error;
    }
    text[n > 0 ? n : 0] = '\0';
    return n;
}

BOS_SHARED ssize_t
bos_read_line (int dir, const char *name, char *text, size_t room)
{
    ssize_t n = bos_read_small (dir, name, text, room);
    text[strcspn (text, "\n")] = '\0';
    return n;
}

BOS_SHARED ssize_t
bos_read_value (int dir, const char *name, char *text, size_t room)
{
    ssize_t n = bos_read_small (dir, name, text, room);
    for (size_t end = strlen (text); end && (text[end - 1] == '\n' || text[end - 1] == '\r');)
        text[--end] = '\0';
    return n;
}
#endif
#endif
