/* SPDX-License-Identifier: MIT */
/* bzcmp is bzdiff with cmp. */
#include <config.h>
#include "loadables.h"

extern int bashos_bzdiff_run (WORD_LIST *list, const char *tool);

int
bzcmp_builtin (WORD_LIST *list)
{
    return bashos_bzdiff_run (list, "cmp");
}

char *bzcmp_doc[] = {
    "Compare the bytes of bzip2 files with cmp.",
    "The same as bzdiff, with cmp and its options.",
    (char *) NULL
};

struct builtin bzcmp_struct = {
    "bzcmp", bzcmp_builtin, BUILTIN_ENABLED, bzcmp_doc,
    "bzcmp [OPTION]... FILE1 [FILE2]", 0
};
