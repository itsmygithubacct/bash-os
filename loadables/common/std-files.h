/* SPDX-License-Identifier: MIT */
/* std-files.h — commands run with input, output or errors that are not open
   (cmd <&-). Whatever they open next would get that number, and be taken for it.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BOS_STD_FILES_H
#define BOS_STD_FILES_H

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <unistd.h>

/* Put /dev/null where 0, 1 or 2 is closed. Returns which ones, a bit for each. */
static inline int
bos_hold_std_files (void)
{
    int held = 0;
    for (int fd = 0; fd < 3; fd++) {
        if (fcntl (fd, F_GETFD) >= 0 || errno != EBADF) continue;
        int null = open ("/dev/null", O_RDWR);      /* the lowest that is free */
        if (null == fd) held |= 1 << fd;
        else if (null >= 0) close (null);
    }
    return held;
}

/* Close those again. */
static inline void
bos_release_std_files (int held)
{
    if (held & 2) {
        fflush (stdout);
        __fpurge (stdout);
    }
    for (int fd = 0; fd < 3; fd++)
        if (held & 1 << fd) close (fd);
}

#endif
