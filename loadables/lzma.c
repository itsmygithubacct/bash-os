/* SPDX-License-Identifier: MIT */
/* lzma is xz --format=lzma. xz_builtin looks at the command name. */
#include <config.h>
#include "loadables.h"

extern int xz_builtin (WORD_LIST *list);

int
lzma_builtin (WORD_LIST *list)
{
    return xz_builtin (list);
}

char *lzma_doc[] = {
    "Compress files to the older .lzma format.",
    "The same as xz --format=lzma.",
    (char *) NULL
};

struct builtin lzma_struct = {
    "lzma", lzma_builtin, BUILTIN_ENABLED, lzma_doc,
    "lzma [OPTION]... [FILE]...", 0
};
