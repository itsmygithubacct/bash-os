/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bm_maintenance (WORD_LIST *, const char *);

int
mandb_builtin (WORD_LIST *list)
{
    return bm_maintenance (list, "mandb");
}

char *mandb_doc[] = {
    "Build or update the index for a manual hierarchy.",
    (char *) NULL
};

struct builtin mandb_struct = {
    "mandb", mandb_builtin, BUILTIN_ENABLED, mandb_doc,
    "mandb [-cdpqstu] [-C FILE] [-f FILE] [MANPATH]", 0
};
