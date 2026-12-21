/* SPDX-License-Identifier: MIT */
/* bzfgrep is bzgrep with a fixed string. */
#include <config.h>
#include "loadables.h"

extern int bashos_bzgrep_run(WORD_LIST *list, int matcher);

int
bzfgrep_builtin(WORD_LIST *list)
{
    return bashos_bzgrep_run(list, 'F');
}

char *bzfgrep_doc[] = {
    "Search a bzip2 file for a fixed string.",
    "The same as bzgrep, with grep -F. The compressed file is kept.",
    (char *)NULL
};

struct builtin bzfgrep_struct = {
    "bzfgrep", bzfgrep_builtin, BUILTIN_ENABLED, bzfgrep_doc,
    "bzfgrep PATTERN FILE", 0
};
