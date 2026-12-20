/* SPDX-License-Identifier: MIT */
/* unxz is xz -d. The work is in xz.c. */
#include <config.h>
#include "loadables.h"

extern int xz_builtin(WORD_LIST *list);

int unxz_builtin(WORD_LIST *list)
{
    return xz_builtin(list);
}

char *unxz_doc[] = {
    "Decompress xz files. The same as xz -d.",
    "With no FILE, read standard input and write standard output.",
    "-c writes to standard output and keeps the input. -k keeps the input.",
    "A FILE.xz is written back to FILE. FILE.txz is written to FILE.tar.",
    (char *)NULL
};

struct builtin unxz_struct = {
    "unxz", unxz_builtin, BUILTIN_ENABLED, unxz_doc,
    "unxz [-cfkqt0123456789] [FILE...]", 0
};
