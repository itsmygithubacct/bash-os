/* SPDX-License-Identifier: MIT */
/* exch: exchange two files. Written for bash-os from exch(1), renameat2(2)
   and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/syscall.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"

int
exch_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    const char *prog = bos_shim_prog_name ("exch");
    int option, rc = EXECUTION_SUCCESS;
    bos_getopt g;
    bos_getopt_init (&g, prog, "Vh", longs, list);
    if ((option = bos_getopt_next (&g)) != -1) {
        if (option == 'V')
            puts ("exch from util-linux 2.41 (bash-os)");
        else if (option != 'h')
            rc = EXECUTION_FAILURE;
        else if (!bos_gnu_help ("exch"))
            builtin_help ();
    } else if (g.noperands != 2) {
        builtin_error (g.noperands < 2 ? "too few arguments" : "too many arguments");
        bos_try_help (prog);
        rc = EXECUTION_FAILURE;
    } else if (syscall (SYS_renameat2, AT_FDCWD, g.operands[0], AT_FDCWD, g.operands[1], 2 /* RENAME_EXCHANGE */)) {
        builtin_error ("failed to exchange \"%s\" and \"%s\": %s", g.operands[0], g.operands[1], strerror (errno));
        rc = EXECUTION_FAILURE;
    }
    bos_getopt_free (&g);
    return bos_finish_output (rc);
}

char *exch_doc[] = {
    "Exchange two files or directories in one step.",
    "",
    "Both must exist, on the same file system.",
    "  -h, --help     show this help",
    "  -V, --version  show the version",
    "",
    "Exit Status:",
    "0, or 1 for an error.",
    (char *) NULL
};

struct builtin exch_struct = {
    "exch", exch_builtin, BUILTIN_ENABLED, exch_doc, "exch OLDPATH NEWPATH", 0
};
