/* SPDX-License-Identifier: MIT */
/* gunzip is gzip -d. The work is in gzip.c. */
#include <config.h>
#include "loadables.h"

extern int gzip_builtin(WORD_LIST *list);

int gunzip_builtin(WORD_LIST *list)
{
    return gzip_builtin(list);
}

char *gunzip_doc[] = {
    "Decompress gzip files. The same as gzip -d.",
    "With no FILE, read standard input and write standard output.",
    "-c writes to standard output and keeps the input. -k keeps the input.",
    "A FILE.gz is written back to FILE. FILE.tgz is written to FILE.tar.",
    (char *)NULL
};

struct builtin gunzip_struct = {
    "gunzip", gunzip_builtin, BUILTIN_ENABLED, gunzip_doc,
    "gunzip [-cfkntq] [FILE...]", 0
};
