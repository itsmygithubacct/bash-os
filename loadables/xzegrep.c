/* SPDX-License-Identifier: MIT */
/* xzegrep is xzgrep with an extended regular expression. */
#include <config.h>
#include "loadables.h"

extern int bashos_xzgrep_run(WORD_LIST *list, int matcher);

int
xzegrep_builtin(WORD_LIST *list)
{
    return bashos_xzgrep_run(list, 'E');
}

char *xzegrep_doc[] = {
    "Search an xz file with an extended regular expression.",
    "The same as xzgrep, with grep -E. The compressed file is kept.",
    (char *)NULL
};

struct builtin xzegrep_struct = {
    "xzegrep", xzegrep_builtin, BUILTIN_ENABLED, xzegrep_doc,
    "xzegrep PATTERN FILE", 0
};
