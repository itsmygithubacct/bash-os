/* SPDX-License-Identifier: MIT */
/* xzcat writes an xz file to standard output. The work is in xz.c. */
#include <config.h>
#include "loadables.h"

extern int xz_builtin(WORD_LIST *list);

int xzcat_builtin(WORD_LIST *list)
{
    return xz_builtin(list);
}

char *xzcat_doc[] = {
    "Write xz files to standard output. The same as xz -dc.",
    "With no FILE, read standard input. The input file is left in place.",
    (char *)NULL
};

struct builtin xzcat_struct = {
    "xzcat", xzcat_builtin, BUILTIN_ENABLED, xzcat_doc,
    "xzcat [OPTION]... [FILE]...", 0
};
