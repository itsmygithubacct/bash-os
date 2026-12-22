/* SPDX-License-Identifier: MIT */
/* lzcat is xz --format=lzma -dc. xz_builtin looks at the command name. */
#include <config.h>
#include "loadables.h"

extern int xz_builtin (WORD_LIST *list);

int
lzcat_builtin (WORD_LIST *list)
{
    return xz_builtin (list);
}

char *lzcat_doc[] = {
    "Write the text of .lzma files to standard output.",
    "The same as xz --format=lzma -dc.",
    (char *) NULL
};

struct builtin lzcat_struct = {
    "lzcat", lzcat_builtin, BUILTIN_ENABLED, lzcat_doc,
    "lzcat [OPTION]... [FILE]...", 0
};
