/* SPDX-License-Identifier: MIT */
/* mispipe: pipe two commands and return the status of the first. Written for
   bash-os from mispipe(1) and the observed behaviour of moreutils 0.69. */
#include "moreutils.h"

static void
mp_main (int argc, char **argv)
{
    if (argc != 3) mu_die (EXECUTION_FAILURE, "mispipe: Wrong number of args, aborting");
    int ends[2];
    pid_t pid[2];
    mu_pipe (ends);
    for (int i = 0; i < 2; i++)
        if (!(pid[i] = mu_fork ())) {
            close (ends[i]);
            mu_move (ends[!i], !i);
            mu_shell (argv[i + 1]);
        }
    close (ends[0]);
    close (ends[1]);
    int first = mu_wait (pid[0]);
    mu_wait (pid[1]);
    exit (mu_code (first));
}

int
mispipe_builtin (WORD_LIST *list)
{
    return mu_start (list, mp_main);
}

char *mispipe_doc[] = {
    "Pipe one command into another and return the status of the first.",
    "",
    "Both COMMANDs are lines for the shell sh:  mispipe 'make all' 'tee log'",
    "",
    "Exit status: that of the first command, 128+N when the signal N ended it.",
    (char *) NULL
};

struct builtin mispipe_struct = {
    "mispipe", mispipe_builtin, BUILTIN_ENABLED, mispipe_doc, "mispipe COMMAND1 COMMAND2", 0
};
