/* SPDX-License-Identifier: MIT */
/* manpath(1): the work itself is in common/man/man-index.h, which man.c has. */
#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <stdio.h>
#include "loadables.h"

extern int bm_manpath (WORD_LIST *);

int
manpath_builtin (WORD_LIST *list)
{
    return bm_manpath (list);
}

char *manpath_doc[] = {
    "Show where man looks for manual pages.",
    "",
    "The list is $MANPATH, or it comes from $PATH, /etc/manpath.config and",
    "~/.manpath. With -c it has the places of the databases, with -g all trees of",
    "the system. 'manpath --help' shows the options.",
    (char *) NULL
};

struct builtin manpath_struct = {
    "manpath", manpath_builtin, BUILTIN_ENABLED, manpath_doc,
    "manpath [-cdgq] [-C FILE] [-m SYSTEM]", 0
};
