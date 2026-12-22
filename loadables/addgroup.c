/* SPDX-License-Identifier: MIT */
/* addgroup: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
addgroup_builtin (WORD_LIST *list)
{
    return bos_accounts ("addgroup", list);
}

char *addgroup_doc[] = {
    "Create a group by the settings in /etc/adduser.conf.",
    "      --allow-all-names      check the name only as useradd does",
    "      --allow-bad-names      do not check it against NAME_REGEX",
    "      --conf FILE            settings from FILE",
    "      --debug, --verbose     say more",
    "      --firstgid N, --lastgid N",
    "                             choose the number of the group from this range",
    "      --gid N                the number of the group",
    "  -h, --help                 show this help",
    "  -q, --quiet                only warnings and errors",
    "      --stdoutmsglevel LEVEL, --stderrmsglevel LEVEL",
    "                             print from this level on: trace, debug, info, warn,",
    "                             err or fatal",
    "      --system               a system group",
    "",
    "Exit Status:",
    "0; 11 when the name exists, 12 when it does not, 13 for one of another kind,",
    "21 and 22 for the number, 31 for the name, 51 for wrong use, 54 without root and",
    "82 when another command failed.",
    (char *) NULL
};

struct builtin addgroup_struct = {
    "addgroup", addgroup_builtin, BUILTIN_ENABLED, addgroup_doc,
    "addgroup [OPTION]... GROUP", 0
};
