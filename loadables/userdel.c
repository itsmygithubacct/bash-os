/* SPDX-License-Identifier: MIT */
/* userdel: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
userdel_builtin (WORD_LIST *list)
{
    return bos_accounts ("userdel", list);
}

char *userdel_doc[] = {
    "Delete an account.",
    "",
    "Options:",
    "  -f, --force                also when the user has processes, and files that",
    "                             belong to others",
    "  -h, --help                 show this help",
    "  -r, --remove               delete the home directory and the mail too",
    "  -R, --root DIR             work in DIR as the root directory",
    "  -P, --prefix DIR           use the files below DIR",
    (char *) NULL
};

struct builtin userdel_struct = {
    "userdel", userdel_builtin, BUILTIN_ENABLED, userdel_doc,
    "userdel [-f] [-r] [-R DIR] [-P DIR] LOGIN", 0
};
