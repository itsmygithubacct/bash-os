/* SPDX-License-Identifier: MIT */
/* lzfgrep is xzgrep -F. */
#include <config.h>
#include "loadables.h"

extern int bashos_zgrep_run (WORD_LIST *list, int xz, int matcher);

int
lzfgrep_builtin (WORD_LIST *list)
{
    return bashos_zgrep_run (list, 1, 'F');
}

char *lzfgrep_doc[] = {
    "Search the text of compressed files for a fixed string.",
    "The same as xzgrep -F.",
    (char *) NULL
};

struct builtin lzfgrep_struct = {
    "lzfgrep", lzfgrep_builtin, BUILTIN_ENABLED, lzfgrep_doc,
    "lzfgrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
