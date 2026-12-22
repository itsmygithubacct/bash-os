/* SPDX-License-Identifier: MIT */
/* zcmp is zdiff with cmp. */
#include <config.h>
#include "loadables.h"

extern int bashos_zdiff_run (WORD_LIST *list, int xz, const char *tool);

int
zcmp_builtin (WORD_LIST *list)
{
    return bashos_zdiff_run (list, 0, "cmp");
}

char *zcmp_doc[] = {
    "Compare the bytes of gzip files with cmp.",
    "The same as zdiff, with cmp and its options.",
    (char *) NULL
};

struct builtin zcmp_struct = {
    "zcmp", zcmp_builtin, BUILTIN_ENABLED, zcmp_doc,
    "zcmp [OPTION]... FILE1 [FILE2]", 0
};
