/* SPDX-License-Identifier: MIT */
/* pwconv: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
pwconv_builtin (WORD_LIST *list)
{
    return bos_accounts ("pwconv", list);
}

char *pwconv_doc[] = {
    "Move the passwords of /etc/passwd to /etc/shadow.",
    "Entries of /etc/shadow without a user go away.",
    "",
    "  -h, --help                 show this help",
    "  -R, --root DIR             work in DIR as the root directory",
    (char *) NULL
};

struct builtin pwconv_struct = {
    "pwconv", pwconv_builtin, BUILTIN_ENABLED, pwconv_doc,
    "pwconv [-R DIR]", 0
};
