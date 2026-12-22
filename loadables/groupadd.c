/* SPDX-License-Identifier: MIT */
/* groupadd: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
groupadd_builtin (WORD_LIST *list)
{
    return bos_accounts ("groupadd", list);
}

char *groupadd_doc[] = {
    "Create a group.",
    "",
    "Options:",
    "  -f, --force                succeed when the group exists; another number when",
    "                             that of -g is in use",
    "  -g, --gid NUMBER           the number of the group",
    "  -h, --help                 show this help",
    "  -K, --key KEY=VALUE        a setting in place of the one in login.defs",
    "  -o, --non-unique           with -g: the number may be in use",
    "  -p, --password HASH        the password as it is stored",
    "  -P, --prefix DIR           use the files below DIR",
    "  -r, --system               a system group",
    "  -R, --root DIR             work in DIR as the root directory",
    "  -U, --users USER,...       the members",
    (char *) NULL
};

struct builtin groupadd_struct = {
    "groupadd", groupadd_builtin, BUILTIN_ENABLED, groupadd_doc,
    "groupadd [OPTION]... GROUP", 0
};
