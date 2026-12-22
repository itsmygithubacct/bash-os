/* SPDX-License-Identifier: MIT */
/* newusers: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
newusers_builtin (WORD_LIST *list)
{
    return bos_accounts ("newusers", list);
}

char *newusers_doc[] = {
    "Create or change accounts from lines like those of /etc/passwd.",
    "The password in a line is the plain one. Without a number the next free one is",
    "taken; the group can be a name or a number and is created when it is missing.",
    "",
    "  -b, --badname              do not check the names",
    "  -h, --help                 show this help",
    "  -r, --system               system accounts",
    "  -R, --root DIR             work in DIR as the root directory",
    (char *) NULL
};

struct builtin newusers_struct = {
    "newusers", newusers_builtin, BUILTIN_ENABLED, newusers_doc,
    "newusers [-b] [-r] [-R DIR] [FILE]", 0
};
