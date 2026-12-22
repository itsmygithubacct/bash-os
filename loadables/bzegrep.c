/* SPDX-License-Identifier: MIT */
/* bzegrep is bzgrep -E. */
#include <config.h>
#include "loadables.h"

extern int bashos_bzgrep_run (WORD_LIST *list, int matcher);

int
bzegrep_builtin (WORD_LIST *list)
{
    return bashos_bzgrep_run (list, 'E');
}

char *bzegrep_doc[] = {
    "Search the text of bzip2 files for an extended regular expression.",
    "The same as bzgrep -E.",
    (char *) NULL
};

struct builtin bzegrep_struct = {
    "bzegrep", bzegrep_builtin, BUILTIN_ENABLED, bzegrep_doc,
    "bzegrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
