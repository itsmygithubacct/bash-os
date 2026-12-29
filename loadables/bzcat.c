/* SPDX-License-Identifier: MIT */
/* bzcat writes a bzip2 file to standard output. The work is in bzip2.c. */
#include <config.h>
#include "loadables.h"

extern int bzip2_builtin(WORD_LIST *list);

int bzcat_builtin(WORD_LIST *list)
{
    return bzip2_builtin(list);
}

char *bzcat_doc[] = {
    "Write bzip2 files to standard output. The same as bzip2 -dc.",
    "With no FILE, read standard input. The input file is left in place.",
    (char *)NULL
};

struct builtin bzcat_struct = {
    "bzcat", bzcat_builtin, BUILTIN_ENABLED, bzcat_doc,
    "bzcat [-cdfkLqstvVz123456789] [FILE...]", 0
};
