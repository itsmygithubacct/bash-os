/* SPDX-License-Identifier: MIT */
/* uncompress is gzip -d. The work is in gzip.c. */
#include <config.h>
#include "loadables.h"

extern int gzip_builtin(WORD_LIST *list);

int uncompress_builtin(WORD_LIST *list)
{
    return gzip_builtin(list);
}

char *uncompress_doc[] = {
    "Decompress gzip files. The same as gzip -d.",
    "With no FILE, read standard input and write standard output.",
    "-c writes to standard output and keeps the input. -k keeps the input.",
    "A FILE.gz is written back to FILE. FILE.tgz is written to FILE.tar.",
    (char *)NULL
};

struct builtin uncompress_struct = {
    "uncompress", uncompress_builtin, BUILTIN_ENABLED, uncompress_doc,
    "uncompress [-cfkntq] [FILE...]", 0
};
