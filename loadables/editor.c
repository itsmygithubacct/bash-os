/* SPDX-License-Identifier: MIT */
/* editor: the editor that update-alternatives names, or nano. */
#include "sensible.h"

static void
ss_main (int argc, char **argv)
{
    ss_start (argc, argv);
    ss_alternative ("editor", "nano");
}

int
editor_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ss_main);
}

char *editor_doc[] = {
    "Edit files with the editor of this system.",
    "",
    "It is the one that update-alternatives has for `editor', or nano.",
    "The arguments are those of that program.",
    (char *) NULL
};

struct builtin editor_struct = {
    "editor", editor_builtin, BUILTIN_ENABLED, editor_doc, "editor [ARGUMENT]...", 0
};
