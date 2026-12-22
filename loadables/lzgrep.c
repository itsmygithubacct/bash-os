/* SPDX-License-Identifier: MIT */
/* lzgrep searches an xz file. It is the xzgrep command under another name. */
#include <config.h>
#include "loadables.h"

extern int bashos_xzgrep_run(WORD_LIST *list, int matcher);

int
lzgrep_builtin(WORD_LIST *list)
{
    return bashos_xzgrep_run(list, 0);
}

char *lzgrep_doc[] = {
    "Search an xz file for lines that match a pattern.",
    "The same as xzgrep. The compressed file is kept.",
    (char *)NULL
};

struct builtin lzgrep_struct = {
    "lzgrep", lzgrep_builtin, BUILTIN_ENABLED, lzgrep_doc,
    "lzgrep PATTERN FILE", 0
};
