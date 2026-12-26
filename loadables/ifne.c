/* SPDX-License-Identifier: MIT */
/* ifne: run a command if there is input. Written for bash-os from ifne(1) and
   the observed behaviour of moreutils 0.69. */
#include "moreutils.h"

static void
in_become (char **argv)
{
    mu_exec (argv);
    mu_die (EXECUTION_FAILURE, "%s: %s", argv[0], strerror (errno));
}

/* The first N bytes of SPACE and what is left of the input. */
static void
in_pass (char *space, size_t size, ssize_t n, int to)
{
    int whole = 0;              /* the kernel can move it without us */
    do {
        if (mu_write (to, space, n) < 0) mu_die (EXECUTION_FAILURE, "write: %s", strerror (errno));
        while (!whole && (n = splice (STDIN_FILENO, NULL, to, NULL, 1 << 20, 0)) != 0)
            if (n < 0 && errno != EINTR) whole = 1;
        n = whole ? mu_read (STDIN_FILENO, space, size) : 0;
    } while (n > 0);
    if (n < 0) mu_die (EXECUTION_FAILURE, "read: %s", strerror (errno));
}

static void
in_main (int argc, char **argv)
{
    static char space[1 << 16];
    int empty = argc > 1 && !strcmp (argv[1], "-n");
    argv += 1 + empty;
    if (!*argv) mu_die (EXECUTION_FAILURE, "Usage: ifne [-n] command [args]");
    ssize_t n = mu_read (STDIN_FILENO, space, sizeof space);
    if (n < 0) mu_die (EXECUTION_FAILURE, "read: %s", strerror (errno));
    if (!n) {
        if (empty) in_become (argv);
        return;
    }
    if (empty) {
        in_pass (space, sizeof space, n, STDOUT_FILENO);
        return;
    }
    int ends[2];
    mu_pipe (ends);
    pid_t pid = mu_fork ();
    if (!pid) {
        close (ends[1]);
        mu_move (ends[0], STDIN_FILENO);
        in_become (argv);
    }
    close (ends[0]);
    in_pass (space, sizeof space, n, ends[1]);
    close (ends[1]);
    exit (mu_code (mu_wait (pid)));
}

int
ifne_builtin (WORD_LIST *list)
{
    return mu_start (list, in_main);
}

char *ifne_doc[] = {
    "Run a command if the input is not empty.",
    "",
    "The command gets the input:  find . -name core | ifne mail -s Cores root",
    "",
    "  -n   run the command if the input is empty; other input is passed on",
    "",
    "Exit status: that of the command, 0 when it did not run, or 1 when it",
    "cannot be started.",
    (char *) NULL
};

struct builtin ifne_struct = {
    "ifne", ifne_builtin, BUILTIN_ENABLED, ifne_doc, "ifne [-n] COMMAND [ARGUMENT]...", 0
};
