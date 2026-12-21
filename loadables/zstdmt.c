/* SPDX-License-Identifier: MIT */
/* zstdmt compresses like zstd. The work is in zstd.c. */
#include <config.h>
#include "loadables.h"

extern int zstd_builtin(WORD_LIST *list);

int zstdmt_builtin(WORD_LIST *list)
{
    return zstd_builtin(list);
}

char *zstdmt_doc[] = {
    "Compress files with zstd.",
    "The same as zstd. With no FILE, read standard input.",
    "-c writes the compressed bytes to standard output.",
    (char *)NULL
};

struct builtin zstdmt_struct = {
    "zstdmt", zstdmt_builtin, BUILTIN_ENABLED, zstdmt_doc,
    "zstdmt [-1..-19] [-c] [FILE...]", 0
};
