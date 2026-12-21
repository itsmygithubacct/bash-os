/* SPDX-License-Identifier: MIT */
/* egrep is grep -E. The work is in grep.c. */
#include <config.h>
#include "loadables.h"

extern int grep_builtin(WORD_LIST *list);

int egrep_builtin(WORD_LIST *list)
{
    return grep_builtin(list);
}

char *egrep_doc[] = {
    "Search for an extended regular expression. The same as grep -E.",
    "With no FILE, read standard input.",
    "A different matcher option conflicts with -E.",
    (char *)NULL
};

struct builtin egrep_struct = {
    "egrep", egrep_builtin, BUILTIN_ENABLED, egrep_doc,
    "egrep [OPTION]... PATTERNS [FILE...]", 0
};
