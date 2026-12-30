/* SPDX-License-Identifier: MIT */
/* apropos(1): the search itself is in common/man/man-index.h, which man.c has. */
#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <stdio.h>
#include "loadables.h"

extern int bm_query (WORD_LIST *, int apropos);

int
apropos_builtin (WORD_LIST *list)
{
    return bm_query (list, 1);
}

char *apropos_doc[] = {
    "Search the names and descriptions of the manual pages for PATTERN, a regular",
    "expression.",
    "",
    "They come from the databases that mandb keeps (index.db), or from a file",
    "'whatis' in a tree. The trees are those of $MANPATH or the usual ones.",
    "With options as 'apropos --help' shows them. The status is 16 when nothing",
    "was found.",
    (char *) NULL
};

struct builtin apropos_struct = {
    "apropos", apropos_builtin, BUILTIN_ENABLED, apropos_doc,
    "apropos [-adelrvw] [-C FILE] [-L LOCALE] [-m SYSTEM] [-M PATH] [-s LIST] PATTERN ...", 0
};
