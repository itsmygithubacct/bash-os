/* SPDX-License-Identifier: MIT */
/* bunzip2 is bzip2 -d. The work is in bzip2.c. */
#include <config.h>
#include "loadables.h"

extern int bzip2_builtin(WORD_LIST *list);

int bunzip2_builtin(WORD_LIST *list)
{
    return bzip2_builtin(list);
}

char *bunzip2_doc[] = {
    "Decompress bzip2 files. The same as bzip2 -d.",
    "With no FILE, read standard input and write standard output.",
    "-c writes to standard output and keeps the input. -k keeps the input.",
    "A FILE.bz2 is written back to FILE. FILE.tbz2 is written to FILE.tar.",
    (char *)NULL
};

struct builtin bunzip2_struct = {
    "bunzip2", bunzip2_builtin, BUILTIN_ENABLED, bunzip2_doc,
    "bunzip2 [-cdfkLqstvVz123456789] [FILE...]", 0
};
