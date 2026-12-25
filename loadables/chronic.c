/* SPDX-License-Identifier: MIT */
/* chronic: run a command and show its output only when it fails. Written for
   bash-os from chronic(1) and the observed behaviour of moreutils 0.69. */
#include "moreutils.h"
#include <poll.h>

static void
ch_main (int argc, char **argv)
{
    int errors = 0, verbose = 0, i = 1;
    for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
        if (!strcmp (argv[i], "--")) { i++; break; }
        for (const char *c = argv[i] + 1; *c; c++)
            if (*c == 'e') errors = 1;
            else if (*c == 'v') verbose = 1;
            else fprintf (stderr, "Unknown option: %c\n", *c);
    }
    argv += i;
    if (!*argv) mu_die (255, "usage: chronic COMMAND...");
    int ends[2][2];
    volatile int *why = mmap (NULL, sizeof *why, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (why == MAP_FAILED) mu_die (EXECUTION_FAILURE, "chronic: %s", strerror (errno));
    mu_pipe (ends[0]);
    mu_pipe (ends[1]);
    pid_t pid = mu_fork ();
    if (!pid) {
        int out = fcntl (ends[0][1], F_DUPFD_CLOEXEC, 3), err = fcntl (ends[1][1], F_DUPFD_CLOEXEC, 3);
        close (ends[0][0]), close (ends[0][1]), close (ends[1][0]), close (ends[1][1]);
        mu_move (out, STDOUT_FILENO);
        mu_move (err, STDERR_FILENO);
        mu_exec (argv);
        *why = errno;
        _exit (127);
    }
    close (ends[0][1]);
    close (ends[1][1]);
    struct mu_text text[2] = { { 0 } };
    struct pollfd in[2] = { { ends[0][0], POLLIN, 0 }, { ends[1][0], POLLIN, 0 } };
    while (in[0].fd >= 0 || in[1].fd >= 0) {
        if (poll (in, 2, -1) < 0) continue;
        for (i = 0; i < 2; i++) {
            if (in[i].fd < 0 || !in[i].revents) continue;
            struct mu_text *t = &text[i];
            if (t->room - t->size < 1 << 16) t->at = xrealloc (t->at, t->room = t->room * 2 + (1 << 17));
            ssize_t n = mu_read (in[i].fd, t->at + t->size, t->room - t->size);
            if (n > 0) t->size += n;
            else in[i].fd = -1;
        }
    }
    int end = mu_wait (pid), status = WIFSIGNALED (end) ? EXECUTION_FAILURE : WEXITSTATUS (end);
    if (*why == ENOENT) mu_die (**argv ? 2 : 255, "Command '%s' not found", *argv);
    if (*why) mu_die (EXECUTION_FAILURE, "exec failed: %s: %s", *argv, strerror (*why));
    if (!status && errors && text[1].size) status = 2;
    if (!status) return;
    if (verbose) puts ("STDOUT:");
    fwrite (text[0].at, 1, text[0].size, stdout);
    if (verbose) puts ("\nSTDERR:");
    fflush (stdout);
    fwrite (text[1].at, 1, text[1].size, stderr);
    if (verbose) printf ("\nRETVAL: %d\n", WIFSIGNALED (end) ? 0 : WEXITSTATUS (end));
    exit (bos_finish_output (status));
}

int
chronic_builtin (WORD_LIST *list)
{
    return mu_start (list, ch_main);
}

char *chronic_doc[] = {
    "Run a command quietly unless it fails.",
    "",
    "The output and the messages of the command are held back. They are shown when",
    "its status is not 0 or a signal ended it. This is of use for cron jobs.",
    "",
    "  -e   show them also when the command wrote to stderr; the status is then 2",
    "  -v   show headings and the status as well",
    "",
    "Exit status: that of the command, 1 when a signal ended it, 2 when there is",
    "no such command, 255 for wrong use.",
    (char *) NULL
};

struct builtin chronic_struct = {
    "chronic", chronic_builtin, BUILTIN_ENABLED, chronic_doc, "chronic [-ev] COMMAND [ARGUMENT]...", 0
};
