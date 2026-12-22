/* SPDX-License-Identifier: MIT */
/* lzgrep is xzgrep under another name. */
#include <config.h>
#include "loadables.h"

extern int bashos_zgrep_run (WORD_LIST *list, int xz, int matcher);

int
lzgrep_builtin (WORD_LIST *list)
{
    return bashos_zgrep_run (list, 1, 0);
}

char *lzgrep_doc[] = {
    "Search the text of compressed files with grep.",
    "The same as xzgrep.",
    (char *) NULL
};

struct builtin lzgrep_struct = {
    "lzgrep", lzgrep_builtin, BUILTIN_ENABLED, lzgrep_doc,
    "lzgrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
