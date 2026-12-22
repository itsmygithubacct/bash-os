/* SPDX-License-Identifier: MIT */
/* pwunconv: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
pwunconv_builtin (WORD_LIST *list)
{
    return bos_accounts ("pwunconv", list);
}

char *pwunconv_doc[] = {
    "Move the passwords back to /etc/passwd and delete /etc/shadow.",
    "The dates in /etc/shadow are lost.",
    "",
    "  -h, --help                 show this help",
    "  -R, --root DIR             work in DIR as the root directory",
    (char *) NULL
};

struct builtin pwunconv_struct = {
    "pwunconv", pwunconv_builtin, BUILTIN_ENABLED, pwunconv_doc,
    "pwunconv [-R DIR]", 0
};
