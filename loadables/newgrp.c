/* SPDX-License-Identifier: MIT */
/* newgrp: see su.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bsu_group_shell (const char *, WORD_LIST *);

int
newgrp_builtin (WORD_LIST *list)
{
    return bsu_group_shell ("newgrp", list);
}

char *newgrp_doc[] = {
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
    "`sg' does the same.",
    (char *) NULL
};

struct builtin newgrp_struct = {
    "newgrp", newgrp_builtin, BUILTIN_ENABLED, newgrp_doc,
    "newgrp [GROUP [[-c] COMMAND]]", 0
};
