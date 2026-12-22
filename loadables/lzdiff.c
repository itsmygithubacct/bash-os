/* SPDX-License-Identifier: MIT */
/* lzdiff is xzdiff under another name. */
#include <config.h>
#include "loadables.h"

extern int bashos_zdiff_run (WORD_LIST *list, int xz, const char *tool);

int
lzdiff_builtin (WORD_LIST *list)
{
    return bashos_zdiff_run (list, 1, "diff");
}

char *lzdiff_doc[] = {
    "Compare compressed files with diff.",
    "The same as xzdiff.",
    (char *) NULL
};

struct builtin lzdiff_struct = {
    "lzdiff", lzdiff_builtin, BUILTIN_ENABLED, lzdiff_doc,
    "lzdiff [OPTION]... FILE1 [FILE2]", 0
};
