/* SPDX-License-Identifier: MIT */
/* grpunconv: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
grpunconv_builtin (WORD_LIST *list)
{
    return bos_accounts ("grpunconv", list);
}

char *grpunconv_doc[] = {
    "Move the passwords back to /etc/group and delete /etc/gshadow.",
    "The administrators in /etc/gshadow are lost.",
    "",
    "  -h, --help                 show this help",
    "  -R, --root DIR             work in DIR as the root directory",
    (char *) NULL
};

struct builtin grpunconv_struct = {
    "grpunconv", grpunconv_builtin, BUILTIN_ENABLED, grpunconv_doc,
    "grpunconv [-R DIR]", 0
};
