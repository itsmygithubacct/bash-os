/* SPDX-License-Identifier: MIT */
/* Standard input as a stream of the command's own. */
#ifndef BASHOS_OWN_STDIN_H
#define BASHOS_OWN_STDIN_H

#include "runtime.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

/* The shell's stdin keeps its end of file and what it has read ahead from one
   command to the next, also across a redirection. This stream shares only the
   position with it. The command closes it, and opens it once for all its "-"
   operands. NULL, with errno, when standard input is not open. */
BOS_SHARED FILE *bos_own_stdin (void);

#ifdef BOS_BODIES
BOS_SHARED FILE *
bos_own_stdin (void)
{
    /* Not on 1 or 2: when those are closed, output would go to the input. A
       program that the command starts does not get this one. */
    int fd = fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
    FILE *in = fd < 0 ? NULL : fdopen (fd, "r");
    if (!in && fd >= 0)
    {
        int error = errno;
        close (fd);
        errno = error;
    }
    return in;
}
#endif
#endif
