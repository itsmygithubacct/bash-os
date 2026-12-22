/* SPDX-License-Identifier: MIT */
/* zfgrep is zgrep -F. */
#include <config.h>
#include "loadables.h"

extern int bashos_zgrep_run (WORD_LIST *list, int xz, int matcher);

int
zfgrep_builtin (WORD_LIST *list)
{
    return bashos_zgrep_run (list, 0, 'F');
}

char *zfgrep_doc[] = {
    "Search the text of compressed files for a fixed string.",
    "The same as zgrep -F.",
    (char *) NULL
};

struct builtin zfgrep_struct = {
    "zfgrep", zfgrep_builtin, BUILTIN_ENABLED, zfgrep_doc,
    "zfgrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
