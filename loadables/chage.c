/* SPDX-License-Identifier: MIT */
/* chage: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
chage_builtin (WORD_LIST *list)
{
    return bos_accounts ("chage", list);
}

char *chage_doc[] = {
    "Show or change when a password and an account end.",
    "Without an option for a value, ask for all of them. A DATE is YYYY-MM-DD or a",
    "count of days since 1970; -1 removes a value.",
    "",
    "  -d, --lastday DATE         the last change of the password; 0 asks for a new",
    "                             one at the next login",
    "  -E, --expiredate DATE      the end of the account",
    "  -h, --help                 show this help",
    "  -i, --iso8601              print dates as YYYY-MM-DD",
    "  -I, --inactive DAYS        days from the end of the password to the end of",
    "                             the account",
    "  -l, --list                 show the values",
    "  -m, --mindays DAYS         days before the password may change again",
    "  -M, --maxdays DAYS         days for which the password is good",
    "  -P, --prefix DIR           use the files below DIR",
    "  -R, --root DIR             work in DIR as the root directory",
    "  -W, --warndays DAYS        days of warning before that",
    (char *) NULL
};

struct builtin chage_struct = {
    "chage", chage_builtin, BUILTIN_ENABLED, chage_doc,
    "chage [OPTION]... LOGIN", 0
};
