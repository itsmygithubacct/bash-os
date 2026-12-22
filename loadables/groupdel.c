/* SPDX-License-Identifier: MIT */
/* groupdel: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
groupdel_builtin (WORD_LIST *list)
{
    return bos_accounts ("groupdel", list);
}

char *groupdel_doc[] = {
    "Delete a group.",
    "",
    "Options:",
    "  -f, --force                also when it is the primary group of a user",
    "  -h, --help                 show this help",
    "  -P, --prefix DIR           use the files below DIR",
    "  -R, --root DIR             work in DIR as the root directory",
    (char *) NULL
};

struct builtin groupdel_struct = {
    "groupdel", groupdel_builtin, BUILTIN_ENABLED, groupdel_doc,
    "groupdel [-f] [-R DIR] [-P DIR] GROUP", 0
};
