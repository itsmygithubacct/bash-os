/* SPDX-License-Identifier: MIT */
/* bzfgrep is bzgrep -F. */
#include <config.h>
#include "loadables.h"

extern int bashos_bzgrep_run (WORD_LIST *list, int matcher);

int
bzfgrep_builtin (WORD_LIST *list)
{
    return bashos_bzgrep_run (list, 'F');
}

char *bzfgrep_doc[] = {
    "Search the text of bzip2 files for a fixed string.",
    "The same as bzgrep -F.",
    (char *) NULL
};

struct builtin bzfgrep_struct = {
    "bzfgrep", bzfgrep_builtin, BUILTIN_ENABLED, bzfgrep_doc,
    "bzfgrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
