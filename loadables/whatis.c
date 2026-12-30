/* SPDX-License-Identifier: MIT */
/* whatis(1): the search itself is in common/man/man-index.h, which man.c has. */
#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <stdio.h>
#include "loadables.h"

extern int bm_query (WORD_LIST *, int apropos);

int
whatis_builtin (WORD_LIST *list)
{
    return bm_query (list, 0);
}

char *whatis_doc[] = {
    "Show the descriptions of the manual pages NAME.",
    "",
    "They come from the databases that mandb keeps (index.db), or from a file",
    "'whatis' in a tree. The trees are those of $MANPATH or the usual ones.",
    "With options as 'whatis --help' shows them. The status is 16 when nothing",
    "was found.",
    (char *) NULL
};

struct builtin whatis_struct = {
    "whatis", whatis_builtin, BUILTIN_ENABLED, whatis_doc,
    "whatis [-dlrvw] [-C FILE] [-L LOCALE] [-m SYSTEM] [-M PATH] [-s LIST] NAME ...", 0
};
