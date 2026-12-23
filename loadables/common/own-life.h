/* SPDX-License-Identifier: MIT
   Copyright (c) 2026 itsmygithubacct and bash-os contributors

   A program that changes "itself" changes only its own short life. A
   builtin does the same work in a child, so that the shell stays as it is. */
#ifndef BASHOS_OWN_LIFE_H
#define BASHOS_OWN_LIFE_H

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "child-wait.h"

extern int job_control;

/* Run WORK(ARG) in a child of the command NAME and return its status. With
   job control the child leads a process group, as a program would. */
static int
bos_own_life (const char *name, int (*work) (void *), void *arg)
{
    bos_child_wait guard;
    pid_t pid, w;
    int status = 0;

    if (bos_child_wait_begin (&guard) < 0) {
        fprintf (stderr, "%s: SIGCHLD setup: %s\n", name, strerror (errno));
        return EXECUTION_FAILURE;
    }
    fflush (stdout);
    fflush (stderr);
    pid = fork ();
    if (pid < 0) {
        bos_child_wait_end (&guard);
        fprintf (stderr, "%s: fork: %s\n", name, strerror (errno));
        return EXECUTION_FAILURE;
    }
    if (pid == 0) {
        bos_child_wait_child (&guard);
        if (job_control)
            setpgid (0, 0);
        /* A limit on CPU time or file size ends the child as it would end
           the program. */
        signal (SIGXCPU, SIG_DFL);
        signal (SIGXFSZ, SIG_DFL);
        int rc = work (arg);
        errno = 0;
        if ((fflush (stdout) == EOF || ferror (stdout)) && errno != EPIPE) {
            fprintf (stderr, "%s: write error: %s\n", name, strerror (errno ? errno : EIO));
            rc = EXECUTION_FAILURE;
        }
        fflush (stderr);
        _exit (rc);
    }
    while ((w = bos_waitpid (pid, &status, 0)) < 0 && errno == EINTR)
        ;
    bos_child_wait_end (&guard);
    if (w < 0) {
        fprintf (stderr, "%s: waitpid: %s\n", name, strerror (errno));
        return EXECUTION_FAILURE;
    }
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}
#endif
