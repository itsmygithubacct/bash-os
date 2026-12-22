/* SPDX-License-Identifier: MIT */
/* unlzma is xz --format=lzma -d. xz_builtin looks at the command name. */
#include <config.h>
#include "loadables.h"

extern int xz_builtin (WORD_LIST *list);

int
unlzma_builtin (WORD_LIST *list)
{
    return xz_builtin (list);
}

char *unlzma_doc[] = {
    "Decompress .lzma files.",
    "The same as xz --format=lzma -d.",
    (char *) NULL
};

struct builtin unlzma_struct = {
    "unlzma", unlzma_builtin, BUILTIN_ENABLED, unlzma_doc,
    "unlzma [OPTION]... [FILE]...", 0
};
