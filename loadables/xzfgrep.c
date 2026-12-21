/* SPDX-License-Identifier: MIT */
/* xzfgrep is xzgrep with a fixed string. */
#include <config.h>
#include "loadables.h"

extern int bashos_xzgrep_run(WORD_LIST *list, int matcher);

int
xzfgrep_builtin(WORD_LIST *list)
{
    return bashos_xzgrep_run(list, 'F');
}

char *xzfgrep_doc[] = {
    "Search an xz file for a fixed string.",
    "The same as xzgrep, with grep -F. The compressed file is kept.",
    (char *)NULL
};

struct builtin xzfgrep_struct = {
    "xzfgrep", xzfgrep_builtin, BUILTIN_ENABLED, xzfgrep_doc,
    "xzfgrep PATTERN FILE", 0
};
