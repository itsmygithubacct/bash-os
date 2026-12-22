/* SPDX-License-Identifier: MIT */
/* xzegrep is xzgrep -E. */
#include <config.h>
#include "loadables.h"

extern int bashos_zgrep_run (WORD_LIST *list, int xz, int matcher);

int
xzegrep_builtin (WORD_LIST *list)
{
    return bashos_zgrep_run (list, 1, 'E');
}

char *xzegrep_doc[] = {
    "Search the text of compressed files for an extended regular expression.",
    "The same as xzgrep -E.",
    (char *) NULL
};

struct builtin xzegrep_struct = {
    "xzegrep", xzegrep_builtin, BUILTIN_ENABLED, xzegrep_doc,
    "xzegrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
