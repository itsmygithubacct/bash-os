/* SPDX-License-Identifier: MIT */
/* Remove one directory entry without opening or resolving its target. */

#include <config.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "utility-signal.h"

char *unlink_doc[] = {
    "Remove exactly one file name.",
    "",
    "Removing a symbolic link leaves its target intact. Other names for",
    "the same file also survive. Directories cannot be removed.",
    "",
    "  --          allow a name beginning with a dash",
    "  --help      display this guide",
    "  --version   print the builtin version",
    "",
    "Status is zero on success and one for a usage or removal error.",
    (char *) NULL
};

static const struct bos_longopt unlink_options[] = {
    { "help",    BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

static int
unlink_info (int option)
{
    if (option == BOS_OPT_VERSION)
        puts ("unlink (bash-os coreutils) 9.7-compat\n"
              "Bash OS file removal builtin, licensed under the MIT License.");
    else if (!bos_gnu_help ("unlink"))
    {
        puts ("Usage: unlink FILE");
        for (int i = 0; unlink_doc[i] && !ferror (stdout) && !bos_stopped (); i++)
            puts (unlink_doc[i]);
    }
    return sh_chkwrite (EXECUTION_SUCCESS);
}

int
unlink_builtin (WORD_LIST *list)
{
    bos_getopt args;
    int option, status = EXECUTION_FAILURE;

    /* Every option is terminal. Only end-of-options certifies that the
       scanner has seen all operands, including any after --. */
    bos_getopt_init (&args, "unlink", "", unlink_options, list);
    option = bos_getopt_next (&args);
    if (option != -1)
    {
        bos_getopt_free (&args);
        if (option == BOS_OPT_HELP || option == BOS_OPT_VERSION)
            return unlink_info (option);
        return EXECUTION_FAILURE;
    }

    if (args.noperands != 1)
    {
        if (args.noperands == 0)
            builtin_error ("missing operand");
        else
        {
            const char *extra = args.operands[1];
            char *quoted = bos_quote (extra);
            builtin_error ("extra operand %s", quoted ? quoted : extra);
            free (quoted);
        }
        bos_try_help ("unlink");
    }
    else if (!bos_stopped ())
    {
        const char *name = args.operands[0];
        if (unlink (name) == 0)
            status = EXECUTION_SUCCESS;
        else if (!bos_stopped ())
        {
            int error = errno;
            char *quoted = bos_quoteaf (name);
            builtin_error ("cannot unlink %s: %s",
                           quoted ? quoted : name, strerror (error));
            free (quoted);
        }
    }

    bos_getopt_free (&args);
    QUIT;
    return status;
}

struct builtin unlink_struct = {
    "unlink",
    unlink_builtin,
    BUILTIN_ENABLED,
    unlink_doc,
    "unlink name",
    0
};
