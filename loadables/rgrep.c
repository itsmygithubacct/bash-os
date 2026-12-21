/* SPDX-License-Identifier: MIT */
/* rgrep is grep -r. The work is in grep.c. */
#include <config.h>
#include "loadables.h"

extern int grep_builtin(WORD_LIST *list);

int rgrep_builtin(WORD_LIST *list)
{
    return grep_builtin(list);
}

char *rgrep_doc[] = {
    "Search a directory tree for a pattern. The same as grep -r.",
    "Named files are searched. A directory is searched through.",
    "With no FILE, search the current directory.",
    (char *)NULL
};

struct builtin rgrep_struct = {
    "rgrep", rgrep_builtin, BUILTIN_ENABLED, rgrep_doc,
    "rgrep [OPTION]... PATTERNS [FILE...]", 0
};
