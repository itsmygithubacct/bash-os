/* SPDX-License-Identifier: MIT */
/* rsync - copy files and folders, sending only what differs.
 *
 * Copies on this machine, over a remote shell in both directions, and with an
 * rsync daemon as a client; it is also what the other end of a remote shell
 * starts (rsync --server). It speaks protocols 30 to 32 of rsync, so either
 * side may be another rsync. No other program is called except the remote
 * shell. The parts are in loadables/common/rsync/*.h; docs/opus-rsync.md
 * says how they fit together.
 */
#include <config.h>

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "loadables.h"

#include "command-run.h"
#include "child-wait.h"
#include "rsync/rsync-main.h"

int
rsync_builtin (WORD_LIST *list)
{
    int argc = 0, st = 0;
    char **argv = NULL;
    bos_child_wait wait;
    pid_t pid;

    for (WORD_LIST *l = list; l; l = l->next)
        argc++;
    argv = xmalloc ((size_t) (argc + 1) * sizeof *argv);
    argc = 0;
    for (WORD_LIST *l = list; l; l = l->next)
        argv[argc++] = l->word->word;
    argv[argc] = NULL;
    if (argc == 1 && !strcmp (argv[0], "--help")) {
        fputs (rs_help, stdout);
        free (argv);
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    /* All work is done, and all state kept, in a process of its own. */
    if (bos_owns_process ()) {
        bos_prepare_child ();
        rs_main (argv, argc, export_env);
    }
    if (bos_child_wait_begin (&wait) < 0) {
        builtin_error ("signals: %s", strerror (errno));
        free (argv);
        return EXECUTION_FAILURE;
    }
    pid = fork ();
    if (pid == 0) {
        bos_child_wait_child (&wait);
        /* the transfer does not outlive a shell that is ended */
        prctl (PR_SET_PDEATHSIG, SIGTERM);
        bos_prepare_child ();
        rs_main (argv, argc, export_env);
    }
    if (pid < 0) {
        builtin_error ("fork: %s", strerror (errno));
        st = RX_IPC;
    } else {
        int status;
        while (bos_waitpid (pid, &status, 0) < 0)
            if (errno != EINTR) {
                status = RX_WAITCHILD << 8;
                break;
            }
        st = WIFEXITED (status) ? WEXITSTATUS (status) : 128 + WTERMSIG (status);
    }
    bos_child_wait_end (&wait);
    free (argv);
    return st;
}

char *rsync_doc[] = {
    "Copy files and folders, sending only what differs.",
    "",
    "rsync [OPTION]... SRC... [DEST]                 on this machine",
    "rsync [OPTION]... SRC... [USER@]HOST:DEST       to HOST, over ssh or -e",
    "rsync [OPTION]... [USER@]HOST:SRC... [DEST]     from there",
    "HOST::MODULE/PATH and rsync://HOST/MODULE/PATH name an rsync daemon.",
    "",
    "SRC/ (with the slash) stands for what is in SRC. Without DEST the files",
    "are listed. -a copies all below a folder with links, permissions, times,",
    "owners and devices; -v names the files, -n only says what would be done,",
    "--delete removes what SRC does not have. rsync --help lists all options.",
    (char *) NULL
};

struct builtin rsync_struct = {
    "rsync",
    rsync_builtin,
    BUILTIN_ENABLED,
    rsync_doc,
    "rsync [OPTION]... SRC... [[USER@]HOST:]DEST",
    0
};
