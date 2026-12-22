/* SPDX-License-Identifier: MIT */
/* pivot_root NEW_ROOT PUT_OLD: change the root file system.

   Written for bash-os from pivot_root(2), pivot_root(8) and the behaviour
   of util-linux 2.41. */
#include <config.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

static WORD_LIST *pr_words;
static const char *pr_prog;

static void
pr_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int option;
    bos_getopt_init (&g, pr_prog, "Vh", longs, pr_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'V':
            puts ("pivot_root from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("pivot_root"))
                builtin_help ();
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    if (argc != 3) {
        builtin_error ("bad usage");
        bos_try_help (pr_prog);
        _exit (EXECUTION_FAILURE);
    }
    if (syscall (SYS_pivot_root, argv[1], argv[2])) {
        builtin_error ("failed to change root from `%s' to `%s': %s", argv[1], argv[2], strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
}

int
pivot_root_builtin (WORD_LIST *list)
{
    pr_prog = bos_shim_prog_name ("pivot_root");
    pr_words = list;
    return bos_run_apart_output (list, pr_main);
}

char *pivot_root_doc[] = {
    "Change the root file system.",
    "",
    "NEW_ROOT, which has to be a mount point, becomes the root, and the root",
    "until now is mounted on PUT_OLD, a directory below NEW_ROOT. Processes",
    "whose root or working directory was the old root get the new one.",
    "",
    "Options:",
    "  -h, --help     show this help",
    "  -V, --version  show the version",
    "",
    "Exit Status:",
    "0, or 1 after an error.",
    (char *) NULL
};

struct builtin pivot_root_struct = {
    "pivot_root", pivot_root_builtin, BUILTIN_ENABLED, pivot_root_doc,
    "pivot_root [-hV] NEW_ROOT PUT_OLD", 0
};
