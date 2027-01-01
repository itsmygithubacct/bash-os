/* SPDX-License-Identifier: MIT */
/* setsid.c — run a program in a new session, as a bash builtin.
 *
 *   setsid [-w] [-f] [-c] program [args...]
 *
 *   -w, --wait      wait for the program, then return its exit status
 *   -f, --fork      always fork (default: fork only if already a group leader)
 *   -c, --ctty      set the controlling terminal to the current stdin
 *
 * setsid(2) fails if the caller is a process-group leader, so we fork a child
 * that is guaranteed not to be one, call setsid() there, and exec the program.
 *
 * --- LICENSE --- MIT, same boilerplate as the other bash-os loadables.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <termios.h>

#include "loadables.h"
#include "child-wait.h"
#include "gnu-longopt.h"
#include "command-run.h"

extern char *setsid_doc[];
extern int job_control;

int
setsid_builtin (WORD_LIST *list)
{
    int do_wait = 0, set_ctty = 0, force_fork = 0;
    /* util-linux forks only for -f or a group-leader caller, and otherwise
       becomes the command: its caller then waits for the command and sees
       its status.  As the /bin command under the shim this builtin does the
       same; in a shell it runs the command in a child, and waits whenever
       util-linux would not have forked. */

    static const struct bos_longopt longopts[] = {
        { "ctty", BOS_NO_ARG, 'c' },
        { "fork", BOS_NO_ARG, 'f' },
        { "wait", BOS_NO_ARG, 'w' },
        { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' },
        { NULL, 0, 0 }
    };
    bos_getopt g;
    int c;

    bos_getopt_init (&g, "setsid", "Vhcfw", longopts, list);
    g.posix = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'c': set_ctty = 1; break;
        case 'f': force_fork = 1; break;
        case 'w': do_wait = 1; break;
        case 'h':
            bos_getopt_free (&g);
            for (char **lp = setsid_doc; *lp; lp++) puts (*lp);
            return EXECUTION_SUCCESS;
        case 'V':
            bos_getopt_free (&g);
            puts ("setsid from util-linux 2.41.5");
            return EXECUTION_SUCCESS;
        default:
            bos_getopt_free (&g);
            return EXECUTION_FAILURE;
        }

    char **argv = g.operands;
    if (g.noperands == 0) {
        builtin_error ("no command specified");
        bos_try_help ("setsid");
        return EXECUTION_FAILURE;
    }

    /* util-linux's setsid becomes the program unless it must fork (-f, or
       it leads its process group), so that $! is the program and the new
       session's leader (r84-a3-007). */
    bos_child_wait child_wait;
    pid_t pid = bos_program_start (&child_wait, !force_fork && getpgrp () != getpid ());
    if (pid < 0) { bos_getopt_free (&g); return EXECUTION_FAILURE; }
    if (pid == 0) {
        if (setsid () < 0) {
            fprintf (stderr, "setsid: setsid failed: %s\n", strerror (errno));
            _exit (EXECUTION_FAILURE);
        }
        if (set_ctty && ioctl (STDIN_FILENO, TIOCSCTTY, 1) < 0) {
            fprintf (stderr, "setsid: failed to set the controlling terminal: %s\n", strerror (errno));
            _exit (EXECUTION_FAILURE);
        }
        bos_exec_program (argv[0], argv, NULL, 1);
        bos_program_missed ("setsid: failed to execute ", argv[0], EXECUTION_FAILURE);
    }
    /* The /bin setsid a shell runs is its child and leads no process group
       unless job control gave it one, so it waits even when this shell is
       itself a group leader (a6-072). */
    if (!force_fork && !job_control)
        do_wait = 1;

    bos_getopt_free (&g);
    int status = EXECUTION_SUCCESS;
    if (do_wait) {
        int wst = 0; pid_t w;
        /* At a prompt setsid leads a job of its own, which ^C ends. */
        while ((w = interactive_shell ? waitpid (pid, &wst, 0) : bos_wait_program (pid, &wst)) < 0
               && errno == EINTR) ;
        if (w < 0) { builtin_error ("waitpid: %s", strerror (errno)); status = EXECUTION_FAILURE; }
        else if (WIFEXITED (wst))   status = WEXITSTATUS (wst);
        else if (WIFSIGNALED (wst)) status = 128 + WTERMSIG (wst);
    }
    bos_child_wait_end (&child_wait);
    return status;
}

char *setsid_doc[] = {
    "Run a program in a new session.",
    "",
    "    setsid [-cfw] program [args...]",
    "",
    "    -w, --wait   wait for the program and return its exit status",
    "    -f, --fork   return at once; without it the command is waited for unless the caller leads a process group",
    "    -c, --ctty   set the controlling terminal to the current stdin",
    "",
    "Without -w, setsid returns immediately and the program runs detached.",
    (char *) NULL
};

struct builtin setsid_struct = {
    "setsid",
    setsid_builtin,
    BUILTIN_ENABLED,
    setsid_doc,
    "setsid [-w] [-f] [-c] program [args...]",
    0
};
