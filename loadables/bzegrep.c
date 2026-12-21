/* SPDX-License-Identifier: MIT */
/* bzegrep is bzgrep with an extended regular expression. */
#include <config.h>
#include "loadables.h"

extern int bashos_bzgrep_run(WORD_LIST *list, int matcher);

int
bzegrep_builtin(WORD_LIST *list)
{
    return bashos_bzgrep_run(list, 'E');
}

char *bzegrep_doc[] = {
    "Search a bzip2 file with an extended regular expression.",
    "The same as bzgrep, with grep -E. The compressed file is kept.",
    (char *)NULL
};

struct builtin bzegrep_struct = {
    "bzegrep", bzegrep_builtin, BUILTIN_ENABLED, bzegrep_doc,
    "bzegrep PATTERN FILE", 0
};
