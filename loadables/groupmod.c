/* SPDX-License-Identifier: MIT */
/* groupmod: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
groupmod_builtin (WORD_LIST *list)
{
    return bos_accounts ("groupmod", list);
}

char *groupmod_doc[] = {
    "Change a group.",
    "",
    "Options:",
    "  -a, --append               with -U: keep the other members",
    "  -g, --gid NUMBER           a new number, also for users of this primary group",
    "  -h, --help                 show this help",
    "  -n, --new-name NAME        a new name",
    "  -o, --non-unique           with -g: the number may be in use",
    "  -p, --password HASH        the password as it is stored",
    "  -P, --prefix DIR           use the files below DIR",
    "  -R, --root DIR             work in DIR as the root directory",
    "  -U, --users USER,...       the members",
    (char *) NULL
};

struct builtin groupmod_struct = {
    "groupmod", groupmod_builtin, BUILTIN_ENABLED, groupmod_doc,
    "groupmod [OPTION]... GROUP", 0
};
