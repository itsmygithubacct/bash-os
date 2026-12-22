/* SPDX-License-Identifier: MIT */
/* sg: see su.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bsu_group_shell (const char *, WORD_LIST *);

int
sg_builtin (WORD_LIST *list)
{
    return bsu_group_shell ("sg", list);
}

char *sg_doc[] = {
    "Start a shell, or run one command, with GROUP as the current group. Without",
    "GROUP it is the group of the account in /etc/passwd.",
    "",
    "  -c, --command COMMAND   the shell runs COMMAND; the word after GROUP can be",
    "                          the command too",
    "  -h, --help              show this help",
    "  -V, --version           show the version",
    "",
    "The present shell goes on when the new one ends. Except for root, the service",
    "`su --serve' changes the group; those who are not members give its password.",
    "`newgrp' does the same.",
    (char *) NULL
};

struct builtin sg_struct = {
    "sg", sg_builtin, BUILTIN_ENABLED, sg_doc,
    "sg [GROUP [[-c] COMMAND]]", 0
};
