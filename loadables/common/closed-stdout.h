/* SPDX-License-Identifier: MIT */
/* closed-stdout.h — commands run with a stdout that is not open (cmd >&-).
   Include after loadables.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BOS_CLOSED_STDOUT_H
#define BOS_CLOSED_STDOUT_H

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <unistd.h>

/* A file opened while stdout is closed would get its descriptor and then the
   command's output too. Keep an unwritable one there for the command's run:
   writing fails with EBADF, as it would on the closed stdout. Returns
   whether bos_release_stdout is needed. */
static inline int
bos_hold_stdout (void)
{
    int fd, held = 0;
    if (fcntl (STDOUT_FILENO, F_GETFD) >= 0 || errno != EBADF)
        return 0;
    fd = open ("/", O_PATH | O_CLOEXEC);
    if (fd == STDOUT_FILENO)
        return 1;
    if (fd >= 0) {
        held = dup3 (fd, STDOUT_FILENO, O_CLOEXEC) == STDOUT_FILENO;
        close (fd);
    }
    return held;
}

/* Close stdout again after bos_hold_stdout returned HELD, and forget what
   could not be written to it. The util-linux text tools say nothing about
   that; others report it themselves before this. */
static inline void
bos_release_stdout (int held)
{
    int saved = errno;
    if (held) {
        __fpurge (stdout);
        clearerr (stdout);
        close (STDOUT_FILENO);
    }
    errno = saved;
}

#endif
