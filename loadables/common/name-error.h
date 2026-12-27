/* SPDX-License-Identifier: MIT */
/* GNU coreutils' "NAME: reason" diagnostic for a file operand: the name is
   quoted only when it would be unclear bare (bos_quotef). Include
   loadables.h first, for builtin_error. */
#ifndef BASHOS_NAME_ERROR_H
#define BASHOS_NAME_ERROR_H

#include "runtime.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <string.h>
#include <unistd.h>

#include "gnu-quote.h"

BOS_SHARED void bos_name_error (const char *name, int err);

BOS_SHARED int bos_write_failed (void);

BOS_SHARED int bos_stdin_lost (int used);

#ifdef BOS_BODIES
/* ERR is an errno value. */
BOS_SHARED void
bos_name_error (const char *name, int err)
{
    char *q = bos_quotef (name);

    builtin_error ("%s: %s", q ? q : name, strerror (err));
    free (q);
}

/* At the end of a command: report a failed write to standard output. The
   coreutils give the reason only when the descriptor is not open, since
   otherwise the failure is seen after it. Returns whether one failed. */
BOS_SHARED int
bos_write_failed (void)
{
    errno = 0;
    if (fflush (stdout) == 0 && !ferror (stdout))
        return 0;
    if (errno == EBADF || fcntl (STDOUT_FILENO, F_GETFD) < 0)
        builtin_error ("write error: %s", strerror (EBADF));
    else
        builtin_error ("write error");
    __fpurge (stdout);
    clearerr (stdout);
    return 1;
}

/* The coreutils close standard input at the end when an operand used it, and
   report that it was not open. Returns whether it was not. */
BOS_SHARED int
bos_stdin_lost (int used)
{
    if (!used || fcntl (STDIN_FILENO, F_GETFD) >= 0 || errno != EBADF)
        return 0;
    fflush (stdout);
    bos_name_error ("-", EBADF);
    return 1;
}
#endif
#endif
