/* SPDX-License-Identifier: MIT */
/* pee: give the input to several commands. Written for bash-os from pee(1) and
   the observed behaviour of moreutils 0.69. */
#include "moreutils.h"

static void
pe_main (int argc, char **argv)
{
    static char space[1 << 16];
    int i = 1, sigpipe = 0, writes = 0, status = 0;
    for (; i < argc; i++) {
        if (!strcmp (argv[i], "--ignore-sigpipe")) sigpipe = 0;
        else if (!strcmp (argv[i], "--no-ignore-sigpipe")) sigpipe = 1;
        else if (!strcmp (argv[i], "--ignore-write-errors")) writes = 0;
        else if (!strcmp (argv[i], "--no-ignore-write-errors")) writes = 1;
        else break;
    }
    argv += i, argc -= i;
    int *to = xmalloc ((argc + 1) * sizeof *to);
    pid_t *pid = xmalloc ((argc + 1) * sizeof *pid);
    for (i = 0; i < argc; i++) {
        int ends[2];
        mu_pipe (ends);
        if (!(pid[i] = mu_fork ())) {
            mu_move (ends[0], STDIN_FILENO);
            mu_shell (argv[i]);
        }
        close (ends[0]);
        to[i] = ends[1];
    }
    if (!sigpipe) signal (SIGPIPE, SIG_IGN);
    int left = argc;
    ssize_t n = 0;
    /* Without a command it reads all the same. */
    while ((left || !argc) && (n = mu_read (STDIN_FILENO, space, sizeof space)) > 0)
        for (i = 0; i < argc; i++) {
            if (to[i] < 0 || mu_write (to[i], space, n) == 0) continue;
            if (writes) mu_die (EXECUTION_FAILURE, "Write error to `%s'", argv[i]);
            close (to[i]);
            to[i] = -1;
            left--;
        }
    if (n < 0) status = EXECUTION_FAILURE;
    for (i = 0; i < argc; i++)
        if (to[i] >= 0) close (to[i]);
    for (i = 0; i < argc; i++) {
        int end = mu_wait (pid[i]);
        status |= WIFSIGNALED (end) ? EXECUTION_FAILURE : WEXITSTATUS (end);
    }
    /* No command wanted all of the input. */
    exit (argc && !left ? EXECUTION_FAILURE : status);
}

int
pee_builtin (WORD_LIST *list)
{
    return mu_start (list, pe_main);
}

char *pee_doc[] = {
    "Give the input to several commands, as tee does for files.",
    "",
    "Each COMMAND is a line for the shell sh:  dmesg | pee 'grep usb' 'wc -l'",
    "",
    "  --no-ignore-sigpipe        end when a command stops reading",
    "  --no-ignore-write-errors   end with a message when one cannot be written to",
    "  --ignore-sigpipe, --ignore-write-errors   go on with the others (as usual)",
    "",
    "Exit status: the bits of all the statuses of the commands together; a command",
    "that a signal ended counts as 1.",
    (char *) NULL
};

struct builtin pee_struct = {
    "pee", pee_builtin, BUILTIN_ENABLED, pee_doc, "pee [OPTION]... [COMMAND]...", 0
};
