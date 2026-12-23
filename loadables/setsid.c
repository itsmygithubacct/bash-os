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
#include "shim-prog-name.h"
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

    while (list && list->word->word[0] == '-' && list->word->word[1]) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (!strcmp (w, "--help")) { for (char **lp = setsid_doc; *lp; lp++) puts (*lp); return EXECUTION_SUCCESS; }
        if (!strcmp (w, "--version")) { puts ("setsid from util-linux 2.41.5"); return EXECUTION_SUCCESS; }
        if (!strcmp (w, "--wait")) { do_wait = 1; list = list->next; continue; }
        if (!strcmp (w, "--fork")) { force_fork = 1; list = list->next; continue; }
        if (!strcmp (w, "--ctty")) { set_ctty = 1; list = list->next; continue; }
        if (w[1] == '-') {
            bos_shim_bad_option (w, 0, "setsid");
            return EXECUTION_FAILURE;
        }
        /* Short options cluster: -fw is -f -w. */
        for (const char *c = w + 1; *c; c++) {
            switch (*c) {
            case 'w': do_wait = 1; break;
            case 'f': force_fork = 1; break;
            case 'c': set_ctty = 1; break;
            case 'h': for (char **lp = setsid_doc; *lp; lp++) puts (*lp); return EXECUTION_SUCCESS;
            case 'V': puts ("setsid from util-linux 2.41.5"); return EXECUTION_SUCCESS;
            default:
                bos_shim_bad_option (w, (unsigned char) *c, "setsid");
                return EXECUTION_FAILURE;
            }
        }
        list = list->next;
    }

    if (!list) {
        builtin_error ("no command specified");
        bos_shim_try_help ("setsid");
        return EXECUTION_FAILURE;
    }

    int argc = 0;
    for (WORD_LIST *p = list; p; p = p->next) argc++;
    char **argv = calloc ((size_t) argc + 1, sizeof *argv);
    if (!argv) { builtin_error ("calloc: %s", strerror (errno)); return EXECUTION_FAILURE; }
    int i = 0;
    for (WORD_LIST *p = list; p; p = p->next) argv[i++] = p->word->word;
    argv[argc] = NULL;

    bos_child_wait child_wait;
    if (bos_child_wait_begin (&child_wait) < 0) {
        builtin_error ("SIGCHLD setup: %s", strerror (errno));
        free (argv); return EXECUTION_FAILURE;
    }

    maybe_make_export_env ();
    /* util-linux's setsid becomes the program unless it must fork (-f, or
       it leads its process group): as the /bin command under the shim, and
       in a child bash forked just for this builtin (`setsid PROG &`, a
       pipeline element), so that $! is the program and the new session's
       leader (r84-a3-007). */
    if (!force_fork && getpgrp () != getpid ()) {
        int owned = !bos_shim_standalone () && bos_owns_process ();
        if (owned || bos_shim_standalone ()) {
            fflush (stdout);
            fflush (stderr);
            if (owned) {
                bos_prepare_child ();
                bos_child_wait_child (&child_wait);
            } else
                bos_child_wait_end (&child_wait);
            if (setsid () < 0) {
                builtin_error ("setsid failed: %s", strerror (errno));
                if (owned) _exit (EXECUTION_FAILURE);
                free (argv);
                return EXECUTION_FAILURE;
            }
            if (set_ctty && ioctl (STDIN_FILENO, TIOCSCTTY, 1) < 0) {
                builtin_error ("failed to set the controlling terminal: %s", strerror (errno));
                if (owned) _exit (EXECUTION_FAILURE);
                free (argv);
                return EXECUTION_FAILURE;
            }
            execvp (argv[0], argv);
            int saved = errno;
            fprintf (stderr, "setsid: failed to execute %s: %s\n", argv[0], strerror (saved));
            if (owned) _exit (saved == ENOENT ? 127 : 126);
            free (argv);
            return saved == ENOENT ? 127 : 126;
        }
    }
    /* The /bin setsid a shell runs is its child and leads no process group
       unless job control gave it one, so it waits even when this shell is
       itself a group leader (a6-072). */
    if (!force_fork && !job_control)
        do_wait = 1;
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid < 0) {
        builtin_error ("fork: %s", strerror (errno));
        bos_child_wait_end (&child_wait);
        free (argv);
        return EXECUTION_FAILURE;
    }
    if (pid == 0) {
        bos_child_wait_child (&child_wait);
        if (setsid () < 0) {
            fprintf (stderr, "setsid: %s\n", strerror (errno));
            _exit (126);
        }
        if (set_ctty) {
            if (ioctl (STDIN_FILENO, TIOCSCTTY, 0) < 0) {
                builtin_error ("failed to set the controlling terminal: %s", strerror (errno));
                _exit (EXECUTION_FAILURE);
            }
        }
        execvp (argv[0], argv);
        int saved = errno;
        fprintf (stderr, "setsid: failed to execute %s: %s\n", argv[0], strerror (saved));
        _exit (saved == ENOENT ? 127 : 126);
    }

    free (argv);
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
