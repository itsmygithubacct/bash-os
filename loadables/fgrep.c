/* SPDX-License-Identifier: MIT */
/* fgrep is grep -F. The work is in grep.c. */
#include <config.h>
#include "loadables.h"

extern int grep_builtin(WORD_LIST *list);

int fgrep_builtin(WORD_LIST *list)
{
    return grep_builtin(list);
}

char *fgrep_doc[] = {
    "Search for a fixed string. The same as grep -F.",
    "With no FILE, read standard input.",
    "A different matcher option conflicts with -F.",
    (char *)NULL
};

struct builtin fgrep_struct = {
    "fgrep", fgrep_builtin, BUILTIN_ENABLED, fgrep_doc,
    "fgrep [OPTION]... PATTERNS [FILE...]", 0
};
