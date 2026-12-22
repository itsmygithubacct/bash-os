/* SPDX-License-Identifier: MIT */
/* pwck: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
pwck_builtin (WORD_LIST *list)
{
    return bos_accounts ("pwck", list);
}

char *pwck_doc[] = {
    "Check the files of the users and offer to repair them.",
    "",
    "Options:",
    "  -b, --badname              do not check the names",
    "  -h, --help                 show this help",
    "  -q, --quiet                only what breaks the files",
    "  -r, --read-only            change nothing",
    "  -R, --root DIR             work in DIR as the root directory",
    "  -s, --sort                 only sort the entries by number",
    "",
    "Exit Status:",
    "0; 1 for wrong use, 2 when something was wrong, 3 when a file cannot be read, 4",
    "when it cannot be locked and 5 when it cannot be written.",
    (char *) NULL
};

struct builtin pwck_struct = {
    "pwck", pwck_builtin, BUILTIN_ENABLED, pwck_doc,
    "pwck [-bqr] [-s] [-R DIR] [PASSWD [SHADOW]]", 0
};
