/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bm_maintenance (WORD_LIST *, const char *);

int
accessdb_builtin (WORD_LIST *list)
{
    return bm_maintenance (list, "accessdb");
}

char *accessdb_doc[] = {
    "Dump records from a manual page index.",
    (char *) NULL
};

struct builtin accessdb_struct = {
    "accessdb", accessdb_builtin, BUILTIN_ENABLED, accessdb_doc,
    "accessdb [MAN DATABASE]", 0
};
