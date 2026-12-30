/* SPDX-License-Identifier: MIT */
/* Run a whole command in a process of its own, where every error may end it. */
#ifndef BASHOS_RUN_APART_H
#define BASHOS_RUN_APART_H

#include "runtime.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include "child-wait.h"
#include "command-run.h"

/* The script ignores SIGPIPE; known in the process bos_run_apart starts. */
BOS_STATE int bos_pipe_ignored;

BOS_SHARED void bos_pipe_as_given (void);

BOS_STATE int bos_no_child;    /* the status when there is no process for the program; 0: EXECUTION_FAILURE */

BOS_STATE int bos_becomes_program;    /* MAIN ends as another program: a command of its own keeps its process */

BOS_SHARED int bos_run_apart (WORD_LIST *list, void (*main_part) (int, char **));

#ifdef BOS_BODIES
/* SIGPIPE as a program of that name would have found it: a reader that has
   enough ends it, unless the script ignores the signal ("trap '' PIPE"). */
BOS_SHARED void
bos_pipe_as_given (void)
{
    signal (SIGPIPE, bos_pipe_ignored ? SIG_IGN : SIG_DFL);
}

/* Run MAIN in a process of its own, which ends with the shell. When the
   builtin already has a process for itself, that one is used. */
BOS_SHARED int
bos_run_apart (WORD_LIST *list, void (*main_part) (int, char **))
{
    extern char **environ;
    int argc = 1;
    for (WORD_LIST *w = list; w; w = w->next)
        argc++;
    char **argv = xmalloc ((argc + 1) * sizeof *argv);
    argv[0] = this_command_name;
    argc = 1;
    for (WORD_LIST *w = list; w; w = w->next)
        argv[argc++] = w->word->word;
    argv[argc] = NULL;
    fflush (stdout);
    fflush (stderr);
    int own = bos_owns_process () || (bos_becomes_program && bos_shim_standalone ());
    bos_child_wait guard;
    if (!own && bos_child_wait_begin (&guard) < 0) {
        builtin_error ("cannot guard SIGCHLD: %s", strerror (errno));
        free (argv);
        return bos_no_child ? bos_no_child : EXECUTION_FAILURE;
    }
    /* ^C and ^\ wait until bos_wait_program_masked is ready: MAIN may already
       ask for something, and has to restore the terminal before the shell ends. */
    sigset_t mask;
    sigemptyset (&mask);
    if (!own) {
        mask = guard.previous_mask;
        sigaddset (&mask, SIGCHLD);
        sigset_t keys = mask;
        sigaddset (&keys, SIGINT);
        sigaddset (&keys, SIGQUIT);
        sigprocmask (SIG_SETMASK, &keys, NULL);
    }
    pid_t shell = getpid (), pid = own ? 0 : fork ();
    if (!pid) {
        if (!own) {
            if (prctl (PR_SET_PDEATHSIG, SIGTERM) < 0 || getppid () != shell)
                _exit (128 + SIGTERM);
        }
        bos_prepare_child ();
        if (!own)
            bos_child_wait_child (&guard);
        bos_pipe_ignored = signal (SIGPIPE, SIG_IGN) == SIG_IGN;
        signal (SIGCHLD, SIG_DFL);
        /* A builtin before this one may have read stdin to its end. */
        clearerr (stdin);
        __fpurge (stdin);
        /* The programs that this one starts get the variables as they are now. */
        maybe_make_export_env ();
        environ = export_env;
        main_part (argc, argv);
        fflush (stdout);
        _exit (0);
    }
    int status = (bos_no_child ? bos_no_child : EXECUTION_FAILURE) << 8;
    if (pid < 0)
        builtin_error ("fork: %s", strerror (errno));
    else
        bos_wait_program_masked (pid, &status, &mask);
    bos_child_wait_end (&guard);
    free (argv);
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}
#endif
#endif
