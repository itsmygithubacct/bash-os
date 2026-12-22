/* SPDX-License-Identifier: MIT */
/* grpck: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
grpck_builtin (WORD_LIST *list)
{
    return bos_accounts ("grpck", list);
}

char *grpck_doc[] = {
    "Check the files of the groups and offer to repair them.",
    "",
    "Options:",
    "  -h, --help                 show this help",
    "  -r, --read-only            change nothing",
    "  -R, --root DIR             work in DIR as the root directory",
    "  -s, --sort                 only sort the entries by number",
    "  -S, --silence-warnings     do not compare the members of the two files",
    "",
    "Exit Status:",
    "0; 1 for wrong use, 2 when something was wrong, 3 when a file cannot be read, 4",
    "when it cannot be locked and 5 when it cannot be written.",
    (char *) NULL
};

struct builtin grpck_struct = {
    "grpck", grpck_builtin, BUILTIN_ENABLED, grpck_doc,
    "grpck [-r] [-s] [-S] [-R DIR] [GROUP [GSHADOW]]", 0
};
