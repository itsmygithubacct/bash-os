/* SPDX-License-Identifier: MIT */
/* xzfgrep is xzgrep -F. */
#include <config.h>
#include "loadables.h"

extern int bashos_zgrep_run (WORD_LIST *list, int xz, int matcher);

int
xzfgrep_builtin (WORD_LIST *list)
{
    return bashos_zgrep_run (list, 1, 'F');
}

char *xzfgrep_doc[] = {
    "Search the text of compressed files for a fixed string.",
    "The same as xzgrep -F.",
    (char *) NULL
};

struct builtin xzfgrep_struct = {
    "xzfgrep", xzfgrep_builtin, BUILTIN_ENABLED, xzfgrep_doc,
    "xzfgrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
