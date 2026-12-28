/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bm_maintenance (WORD_LIST *, const char *);

int
catman_builtin (WORD_LIST *list)
{
    return bm_maintenance (list, "catman");
}

char *catman_doc[] = {
    "Format indexed pages in the selected sections.",
    (char *) NULL
};

struct builtin catman_struct = {
    "catman", catman_builtin, BUILTIN_ENABLED, catman_doc,
    "catman [-C FILE] [-M PATH] [SECTION...]", 0
};
