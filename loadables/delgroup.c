/* SPDX-License-Identifier: MIT */
/* delgroup: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
delgroup_builtin (WORD_LIST *list)
{
    return bos_accounts ("delgroup", list);
}

char *delgroup_doc[] = {
    "Delete a group.",
    "      --conf FILE            settings from FILE",
    "      --debug, --verbose     say more",
    "  -h, --help                 show this help",
    "      --only-if-empty        only when it has no members",
    "  -q, --quiet                only warnings and errors",
    "      --stdoutmsglevel LEVEL, --stderrmsglevel LEVEL",
    "                             print from this level on: trace, debug, info, warn,",
    "                             err or fatal",
    "      --system               only a system group",
    "",
    "Exit Status:",
    "0; 12 when the group does not exist, 13 when it is no system group, 41 when it",
    "is not empty, 51 for wrong use, 54 without root and 82 when another command",
    "failed.",
    (char *) NULL
};

struct builtin delgroup_struct = {
    "delgroup", delgroup_builtin, BUILTIN_ENABLED, delgroup_doc,
    "delgroup [OPTION]... GROUP", 0
};
