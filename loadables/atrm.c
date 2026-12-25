/* SPDX-License-Identifier: MIT */
/* atrm: at -r under its own name, see at.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_atrm (WORD_LIST *list);

int
atrm_builtin (WORD_LIST *list)
{
    return bashos_atrm (list);
}

char *atrm_doc[] = {
    "Remove jobs that wait for at and batch, by their numbers.",
    "",
    "  -V  print the version",
    "",
    "See `help atq' for the list of jobs.",
    (char *) NULL
};

struct builtin atrm_struct = {
    "atrm", atrm_builtin, BUILTIN_ENABLED, atrm_doc, "atrm [-V] JOB...", 0
};
