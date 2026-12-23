/* SPDX-License-Identifier: MIT
   Copyright (c) 2026 itsmygithubacct and bash-os contributors

   A builtin that can wait for a long time, and ^C. An interactive shell
   leaves an interrupted builtin with a jump, past all its cleaning up; a
   shell with a trap on INT does not leave it at all. There the work is done
   in a child, which ^C ends as it ends a program: the memory, descriptors,
   handlers and working folder of the shell are never touched. */
#ifndef BASHOS_RUN_KILLABLE_H
#define BASHOS_RUN_KILLABLE_H

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include "child-wait.h"
#include "command-run.h"

/* Would ^C come back to this shell? A subshell is a process that can go. */
static int
bos_interrupt_returns (void)
{
    return !subshell_environment && (interactive_shell || signal_is_trapped (SIGINT));
}

/* Run WORK(LIST) in a child and return its status. ENDING, if not NULL, is
   the child's handler for INT, TERM and HUP: it removes temporary files. */
static int
bos_run_killable (int (*work) (WORD_LIST *), WORD_LIST *list, void (*ending) (int))
{
    static const int ends[] = { SIGINT, SIGTERM, SIGHUP };
    int status = 0, failed;
    bos_child_wait guard;

    fflush (stdout);
    fflush (stderr);
    if (bos_child_wait_begin (&guard) < 0) {
        builtin_error ("cannot guard SIGCHLD: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    pid_t shell = getpid (), pid = fork (), got;
    if (!pid) {
        unsigned char ignored[NSIG] = { 0 };
        for (int sig = 1; sig < NSIG; sig++)
            ignored[sig] = signal_is_ignored (sig) != 0;
        bos_child_wait_child (&guard);
        if (prctl (PR_SET_PDEATHSIG, SIGTERM) < 0 || getppid () != shell)
            _exit (128 + SIGTERM);
        bos_prepare_child ();
        signal (SIGCHLD, SIG_DFL);
        for (int sig = 1; sig < NSIG; sig++)
            if (ignored[sig])
                signal (sig, SIG_IGN);
        /* The child is in the group of the shell, which does not stop. */
        signal (SIGTSTP, SIG_IGN);
        for (size_t i = 0; ending && i < sizeof ends / sizeof *ends; i++)
            if (!ignored[ends[i]]) {
                struct sigaction act = { .sa_handler = ending }, old;
                sigaction (ends[i], NULL, &old);
                if (old.sa_handler != SIG_IGN)
                    sigaction (ends[i], &act, NULL);
            }
        int rc = setjmp_nosigs (top_level) ? EXECUTION_FAILURE : work (list);
        fflush (stdout);
        fflush (stderr);
        _exit (rc > 255 ? EX_BADUSAGE : rc);
    }
    /* ^C is for the child, which may go on after it. When it ends the child
       the shell gets it too, as after any other command. */
    struct sigaction ignore = { .sa_handler = SIG_IGN }, before;
    failed = errno;
    sigaction (SIGINT, &ignore, &before);
    while (pid > 0 && (got = waitpid (pid, &status, 0)) < 0 && errno == EINTR)
        ;
    sigaction (SIGINT, &before, NULL);
    bos_child_wait_end (&guard);
    if (pid < 0) {
        builtin_error ("fork: %s", strerror (failed));
        return EXECUTION_FAILURE;
    }
    if (got < 0)
        return EXECUTION_FAILURE;
    if (WIFSIGNALED (status) && WTERMSIG (status) == SIGINT)
        raise (SIGINT);
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}
#endif
