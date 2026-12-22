/* SPDX-License-Identifier: MIT */
/* expiry: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
expiry_builtin (WORD_LIST *list)
{
    return bos_accounts ("expiry", list);
}

char *expiry_doc[] = {
    "Check whether your password has expired.",
    "",
    "Options:",
    "  -c, --check                say so, with the exit status",
    "  -f, --force                ask for a new password when it has",
    "  -h, --help                 show this help",
    "",
    "Exit Status:",
    "With -c 0 when it is good, 1 when it has expired, 2 when it is inactive and 3",
    "when the account has ended.",
    (char *) NULL
};

struct builtin expiry_struct = {
    "expiry", expiry_builtin, BUILTIN_ENABLED, expiry_doc,
    "expiry -c|-f", 0
};
