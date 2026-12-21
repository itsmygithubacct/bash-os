/* SPDX-License-Identifier: MIT */
/* pzstd compresses like zstd. The work is in zstd.c. */
#include <config.h>
#include "loadables.h"

extern int zstd_builtin(WORD_LIST *list);

int pzstd_builtin(WORD_LIST *list)
{
    return zstd_builtin(list);
}

char *pzstd_doc[] = {
    "Compress files with zstd.",
    "The same as zstd. With no FILE, read standard input.",
    "-c writes the compressed bytes to standard output.",
    (char *)NULL
};

struct builtin pzstd_struct = {
    "pzstd", pzstd_builtin, BUILTIN_ENABLED, pzstd_doc,
    "pzstd [-1..-19] [-c] [FILE...]", 0
};
