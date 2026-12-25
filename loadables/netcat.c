/* SPDX-License-Identifier: MIT */
/* netcat: nc under its other name, see nc.c. */
#include <config.h>
#include "loadables.h"

extern int nc_builtin (WORD_LIST *);

int
netcat_builtin (WORD_LIST *list)
{
    return nc_builtin (list);
}

char *netcat_doc[] = {
    "Read and write data over network connections.",
    "",
    "The options are those of nc (see `help nc').",
    (char *) NULL
};

struct builtin netcat_struct = {
    "netcat", netcat_builtin, BUILTIN_ENABLED, netcat_doc, "netcat [OPTION]... [HOST] [PORT]...", 0
};
