/* SPDX-License-Identifier: MIT */
/* ranlib: the index of symbols of an archive, see ar.c. */
#include <config.h>
#include "loadables.h"

extern int bos_ranlib_run (WORD_LIST *list);

int
ranlib_builtin (WORD_LIST *list)
{
    return bos_ranlib_run (list);
}

char *ranlib_doc[] = {
    "Write the index of symbols by which a linker finds the members of an archive.",
    "",
    "This is what `ar s' does.",
    "",
    "  -D  the index has the date 0 (the default)",
    "  -U  the index has the date of today",
    "  -t  only make the archive newer than its index",
    "",
    "Exit status: 0, or 1 when an ARCHIVE could not be read or changed.",
    (char *) NULL
};

struct builtin ranlib_struct = {
    "ranlib", ranlib_builtin, BUILTIN_ENABLED, ranlib_doc, "ranlib [-DUt] ARCHIVE...", 0
};
