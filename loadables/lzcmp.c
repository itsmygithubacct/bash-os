/* SPDX-License-Identifier: MIT */
/* lzcmp is xzcmp under another name. */
#include <config.h>
#include "loadables.h"

extern int bashos_zdiff_run (WORD_LIST *list, int xz, const char *tool);

int
lzcmp_builtin (WORD_LIST *list)
{
    return bashos_zdiff_run (list, 1, "cmp");
}

char *lzcmp_doc[] = {
    "Compare compressed files with cmp.",
    "The same as xzcmp.",
    (char *) NULL
};

struct builtin lzcmp_struct = {
    "lzcmp", lzcmp_builtin, BUILTIN_ENABLED, lzcmp_doc,
    "lzcmp [OPTION]... FILE1 [FILE2]", 0
};
