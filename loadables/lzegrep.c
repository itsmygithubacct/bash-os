/* SPDX-License-Identifier: MIT */
/* lzegrep is xzgrep -E. */
#include <config.h>
#include "loadables.h"

extern int bashos_zgrep_run (WORD_LIST *list, int xz, int matcher);

int
lzegrep_builtin (WORD_LIST *list)
{
    return bashos_zgrep_run (list, 1, 'E');
}

char *lzegrep_doc[] = {
    "Search the text of compressed files for an extended regular expression.",
    "The same as xzgrep -E.",
    (char *) NULL
};

struct builtin lzegrep_struct = {
    "lzegrep", lzegrep_builtin, BUILTIN_ENABLED, lzegrep_doc,
    "lzegrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
