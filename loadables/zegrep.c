/* SPDX-License-Identifier: MIT */
/* zegrep is zgrep -E. */
#include <config.h>
#include "loadables.h"

extern int bashos_zgrep_run (WORD_LIST *list, int xz, int matcher);

int
zegrep_builtin (WORD_LIST *list)
{
    return bashos_zgrep_run (list, 0, 'E');
}

char *zegrep_doc[] = {
    "Search the text of compressed files for an extended regular expression.",
    "The same as zgrep -E.",
    (char *) NULL
};

struct builtin zegrep_struct = {
    "zegrep", zegrep_builtin, BUILTIN_ENABLED, zegrep_doc,
    "zegrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
