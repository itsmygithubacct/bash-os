/* SPDX-License-Identifier: MIT */
/* pager: the pager that update-alternatives names, or less. */
#include "sensible.h"

static void
ss_main (int argc, char **argv)
{
    ss_start (argc, argv);
    ss_alternative ("pager", "less");
}

int
pager_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ss_main);
}

char *pager_doc[] = {
    "Show files with the pager of this system.",
    "",
    "It is the one that update-alternatives has for `pager', or less.",
    "The arguments are those of that program.",
    (char *) NULL
};

struct builtin pager_struct = {
    "pager", pager_builtin, BUILTIN_ENABLED, pager_doc, "pager [ARGUMENT]...", 0
};
