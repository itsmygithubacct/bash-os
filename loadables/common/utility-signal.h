/* SPDX-License-Identifier: MIT */
/* A signal that would have ended this tool, were it a program. The shell only
   notes it (patches/utility-signal.patch): the tool then ends as after an
   error, without a word, and the shell gives the status. */
#ifndef BASHOS_UTILITY_SIGNAL_H
#define BASHOS_UTILITY_SIGNAL_H

#include "runtime.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* A module may be loaded into a shell without it. */
extern volatile sig_atomic_t bashos_utility_signal __attribute__ ((weak));
/* A signal that ends the shell and that bash has only noted, as a trap on EXIT
   waits. bash looks at it when the tool is back, so the tool must not begin the
   call again that was interrupted. */
extern volatile sig_atomic_t terminating_signal;
extern volatile sig_atomic_t interrupt_state;

static inline int
bos_program_is_dead (void)
{
    return (&bashos_utility_signal && bashos_utility_signal) || terminating_signal;
}

/* Has ^C or another signal ended the program? */
static inline int
bos_stopped (void)
{
    return interrupt_state || bos_program_is_dead ();
}

/* A program that is dead reads nothing more, also not from a file, where no
   call is interrupted. For tools whose input only goes to their output: to
   bos_fread it looks like the end. */
static inline ssize_t
bos_read (int fd, void *buf, size_t n)
{
    if (bos_program_is_dead ()) {
        errno = EINTR;
        return -1;
    }
    return read (fd, buf, n);
}

static inline size_t
bos_fread (void *buf, size_t size, size_t n, FILE *f)
{
    return bos_program_is_dead () ? 0 : fread (buf, size, n, f);
}

BOS_SHARED pid_t bos_waitpid (pid_t pid, int *status, int options);

#ifdef BOS_BODIES
/* waitpid for a child of a tool. When the shell got a signal that ends it, the
   child is no longer waited for and goes on alone, as that of a program would;
   the tool is told that the signal ended it, so that it never goes on as after
   a success. */
BOS_SHARED pid_t
bos_waitpid (pid_t pid, int *status, int options)
{
    pid_t got;

    while ((got = waitpid (pid, status, options)) < 0 && errno == EINTR)
        if (bos_program_is_dead ()) {
            if (status)
                *status = &bashos_utility_signal && bashos_utility_signal ? bashos_utility_signal : SIGTERM;
            return pid;
        }
    return got;
}
#endif
#endif
