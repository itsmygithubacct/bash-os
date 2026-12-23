/* SPDX-License-Identifier: MIT */
/* findfs: the device with a label or UUID. Written for bash-os from findfs(8)
   and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <blkid/blkid.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "kernel-root.h"

enum { FF_NOT_FOUND = 1, FF_USAGE };

int
findfs_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    const char *prog = bos_shim_prog_name ("findfs"), *name;
    int option, rc = EXECUTION_SUCCESS;
    char *path;
    bos_getopt g;
    if (!list || list->next) {
        builtin_error ("bad usage");
        bos_try_help (prog);
        return FF_USAGE;
    }
    bos_getopt_init (&g, prog, "Vh", longs, list);
    if ((option = bos_getopt_next (&g)) != -1) {
        if (option == 'V')
            puts ("findfs from util-linux 2.41 (bash-os)");
        else if (option != 'h')
            rc = FF_USAGE;
        else if (!bos_gnu_help ("findfs"))
            builtin_help ();
    } else if (g.noperands != 1) {
        builtin_error ("bad usage");
        bos_try_help (prog);
        rc = FF_USAGE;
    } else {
        name = g.operands[0];
        /* What is no NAME=VALUE is taken for a device as it is. */
        if (!strchr (name, '='))
            puts (name);
        else if ((path = kr_resolve_tag (name)) || (path = blkid_evaluate_spec (name, NULL))) {
            puts (path);
            free (path);
        } else {
            builtin_error ("unable to resolve '%s'", name);
            rc = FF_NOT_FOUND;
        }
    }
    bos_getopt_free (&g);
    return bos_finish_output (rc);
}

char *findfs_doc[] = {
    "Show the device of the file system with a label or UUID.",
    "",
    "NAME is LABEL, UUID, PARTUUID or PARTLABEL. Anything else is printed as",
    "it is.",
    "  -h, --help     show this help",
    "  -V, --version  show the version",
    "",
    "Exit Status:",
    "0, 1 when there is no such device, or 2 for wrong use.",
    (char *) NULL
};

struct builtin findfs_struct = {
    "findfs", findfs_builtin, BUILTIN_ENABLED, findfs_doc, "findfs NAME=VALUE", 0
};
