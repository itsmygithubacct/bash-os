/* SPDX-License-Identifier: MIT */
/* unzstd is zstd -d. The work is in zstd.c. */
#include <config.h>
#include "loadables.h"

extern int zstd_builtin(WORD_LIST *list);

int unzstd_builtin(WORD_LIST *list)
{
    return zstd_builtin(list);
}

char *unzstd_doc[] = {
    "Decompress zstd files. The same as zstd -d.",
    "With no FILE, read standard input and write standard output.",
    "-c writes to standard output and keeps the input.",
    "A FILE.zst is written back to FILE. The compressed file stays unless --rm.",
    (char *)NULL
};

struct builtin unzstd_struct = {
    "unzstd", unzstd_builtin, BUILTIN_ENABLED, unzstd_doc,
    "unzstd [-cdfq] [FILE...]", 0
};
