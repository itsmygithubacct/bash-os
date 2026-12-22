/* SPDX-License-Identifier: MIT */
/* lsmod: the loaded kernel modules, as kmod 34 shows them. Written from the
   manual page and observed behaviour; the table is in common/kmod-loaded.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "kmod-loaded.h"
#include "run-apart.h"

static void
ls_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "syslog", BOS_NO_ARG, 's' }, { "verbose", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    WORD_LIST *words = NULL;
    bos_getopt g;
    int c, status = 1;

    signal (SIGPIPE, SIG_DFL);
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    bos_getopt_init (&g, "lsmod", "svVh", longs, words);
    g.no_hint = 1;
    kl_to_log = 0;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c)
        {
        case 's':
            kl_to_log = 1;
            openlog ("lsmod", LOG_CONS, LOG_DAEMON);
            break;
        case 'v':
            break;
        case 'V':
            puts ("kmod version 34.2\n+ZSTD +XZ -ZLIB +OPENSSL");
            status = 0;
            goto out;
        case 'h':
            if (!bos_gnu_help ("lsmod"))
                builtin_usage ();
            status = 0;
            goto out;
        default:
            goto out;
        }
    if (g.noperands)
        kl_error ("too many arguments provided.");
    else
        status = kl_list ();
out:
    fflush (stdout);
    _exit (status);
}

int
lsmod_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ls_main);
}

char *lsmod_doc[] = {
    "Show the kernel modules that are loaded.",
    "",
    "One line for each: its name, its size in memory, how often it is in use, and",
    "the modules that use it.",
    "",
    "  -s, --syslog      send errors to the system log, not to the terminal",
    "  -v, --verbose     say more",
    "  -V, --version     show the version",
    "  -h, --help        show this help",
    "",
    "Exit Status:",
    "0, or 1 when the list cannot be read or the use is wrong.",
    (char *) NULL
};

struct builtin lsmod_struct = {
    "lsmod", lsmod_builtin, BUILTIN_ENABLED, lsmod_doc, "lsmod [-svVh]", 0
};
