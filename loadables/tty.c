/* SPDX-License-Identifier: MIT */
/* Report the terminal attached to standard input. */
#ifndef _GNU_SOURCE
# define _GNU_SOURCE 1
#endif
#include <config.h>

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <unistd.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "utility-signal.h"

char *tty_doc[] = {
    "Display terminal name.",
    "",
    "Print the terminal device for standard input, or 'not a tty' when",
    "standard input is not connected to a terminal.",
    "  -s, --silent, --quiet  check standard input without printing a line",
    "      --help             show this description",
    "      --version          identify this implementation",
    "",
    "Return 0 for a terminal, 1 otherwise, 2 for bad arguments or 3 if",
    "the output could not be written.",
    NULL
};

enum { TTY_USAGE_ERROR = 2, TTY_WRITE_ERROR = 3 };

/* Check the output separately so a failed write can override either result
   of the terminal check. Silent mode never touches standard output. */
static int
tty_finish (int status)
{
    int rc = sh_chkwrite (EXECUTION_SUCCESS);
    if (rc == EXECUTION_FAILURE)
        return TTY_WRITE_ERROR;
    return rc == EXECUTION_SUCCESS ? status : rc;
}

static int
tty_report (int silent)
{
    char path[PATH_MAX];
    int rc;

    if (silent) {
        do {
            rc = isatty (STDIN_FILENO);
        } while (!rc && errno == EINTR && !bos_stopped ());
        return rc ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
    }

    do {
        rc = ttyname_r (STDIN_FILENO, path, sizeof path);
    } while (rc == EINTR && !bos_stopped ());
    if (bos_stopped ())
        return EXECUTION_FAILURE;
    puts (rc == 0 ? path : "not a tty");
    return tty_finish (rc == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE);
}

int
tty_builtin (WORD_LIST *list)
{
    static const struct bos_longopt options[] = {
        { "silent",  BOS_NO_ARG, 's' },
        { "quiet",   BOS_NO_ARG, 's' },
        { "help",    BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt args;
    int opt, silent = 0;

    bos_getopt_init (&args, "tty", "s", options, list);
    while ((opt = bos_getopt_next (&args)) != -1) {
        if (opt == 's') {
            silent = 1;
            continue;
        }
        bos_getopt_free (&args);
        if (opt == BOS_OPT_HELP) {
            puts ("Usage: tty [OPTION]...");
            for (int i = 0; tty_doc[i]; ++i)
                puts (tty_doc[i]);
        } else if (opt == BOS_OPT_VERSION)
            puts ("tty (bash-os) 1.0");
        else
            return TTY_USAGE_ERROR;
        return tty_finish (EXECUTION_SUCCESS);
    }
    if (args.noperands) {
        builtin_error ("extra operand %s", bos_q (args.operands[0]));
        bos_try_help ("tty");
        bos_getopt_free (&args);
        return TTY_USAGE_ERROR;
    }
    bos_getopt_free (&args);
    return tty_report (silent);
}

struct builtin tty_struct = {
    "tty",
    tty_builtin,
    BUILTIN_ENABLED,
    tty_doc,
    "tty [-s] [--help] [--version]",
    0
};
