/* SPDX-License-Identifier: MIT */
/* choom: show and set the score with which the kernel chooses processes to
   end when memory runs out. Written for bash-os from choom(1), proc(5) and the
   observed behaviour of util-linux 2.41. */
#include <config.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "namespace-run.h"

static WORD_LIST *co_words;
static const char *co_prog;

static int
co_number (const char *text, const char *what)
{
    char *end;
    errno = 0;
    long n = strtol (text, &end, 10);
    if (end != text && !*end && (errno || n < INT_MIN || n > INT_MAX)) {
        builtin_error ("invalid %s argument: '%s': %s", what, text, strerror (ERANGE));
        _exit (EXECUTION_FAILURE);
    }
    if (end == text || *end) {
        builtin_error ("invalid %s argument: '%s'", what, text);
        _exit (EXECUTION_FAILURE);
    }
    return (int) n;
}

static int
co_read (int pid, const char *file, const char *what)
{
    char path[64];
    int n = 0;
    snprintf (path, sizeof path, "/proc/%d/%s", pid, file);
    FILE *f = fopen (path, "re");
    if (!f || fscanf (f, "%d", &n) != 1) {
        fflush (stdout);
        builtin_error ("failed to read %s: %s", what, strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    fclose (f);
    return n;
}

static void
co_set (int pid, int score)
{
    char path[64];
    snprintf (path, sizeof path, "/proc/%d/oom_score_adj", pid);
    int fd = open (path, O_WRONLY | O_CLOEXEC);
    if (fd < 0 || dprintf (fd, "%d", score) < 0 || close (fd)) {
        builtin_error ("failed to set score adjust value: %s", strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
}

static void
co_main (int argc, char **unused)
{
    static const struct bos_longopt longs[] = {
        { "adjust", BOS_REQ_ARG, 'n' }, { "pid", BOS_REQ_ARG, 'p' }, { "help", BOS_NO_ARG, 'h' },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    int option, pid = 0, score = 0, given = 0;
    bos_getopt g;
    (void) argc;
    (void) unused;
    bos_getopt_init (&g, co_prog, "hn:p:V", longs, co_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'p': pid = co_number (g.optarg, "PID"); break;
        case 'n':
            score = co_number (g.optarg, "adjust");
            given = 1;
            break;
        case 'h':
            if (!bos_gnu_help ("choom"))
                builtin_help ();
            return;
        case 'V':
            puts ("choom from util-linux 2.41 (bash-os)");
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    if (!pid && !g.noperands)
        builtin_error ("no PID or COMMAND specified");
    else if (pid && g.noperands)
        builtin_error ("invalid argument: %s", g.operands[0]);
    else if (!pid && !given)
        builtin_error ("no OOM score adjust value specified");
    else if (!given) {
        printf ("pid %d's current OOM score: %d\n", pid, co_read (pid, "oom_score", "OOM score value"));
        printf ("pid %d's current OOM score adjust value: %d\n", pid,
                co_read (pid, "oom_score_adj", "OOM score adjust value"));
        return;
    } else if (pid) {
        int before = co_read (pid, "oom_score_adj", "OOM score adjust value");
        co_set (pid, score);
        printf ("pid %d's OOM score adjust value changed from %d to %d\n", pid, before, score);
        return;
    } else {
        co_set (getpid (), score);
        nr_exec (g.operands);
    }
    bos_try_help (co_prog);
    _exit (EXECUTION_FAILURE);
}

int
choom_builtin (WORD_LIST *list)
{
    co_prog = bos_shim_prog_name ("choom");
    co_words = list;
    bos_becomes_program = 1;
    return bos_run_apart_output (list, co_main);
}

char *choom_doc[] = {
    "Show or set how likely the kernel ends a process when memory runs out.",
    "",
    "Options:",
    "  -p, --pid PID     the process; without it, run PROGRAM with the score",
    "  -n, --adjust NUM  the score, from -1000 (never) to 1000 (first)",
    "  -h, --help        show this help",
    "  -V, --version     show the version",
    "",
    "Exit Status:",
    "0, or 1 for an error; with PROGRAM its status, or 126 or 127 when it",
    "cannot be run.",
    (char *) NULL
};

struct builtin choom_struct = {
    "choom", choom_builtin, BUILTIN_ENABLED, choom_doc,
    "choom -p PID | [-n NUM] -p PID | -n NUM PROGRAM [ARGUMENT]...", 0
};
