/* SPDX-License-Identifier: MIT */
/* grpconv: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
grpconv_builtin (WORD_LIST *list)
{
    return bos_accounts ("grpconv", list);
}

char *grpconv_doc[] = {
    "Move the passwords of /etc/group to /etc/gshadow.",
    "Entries of /etc/gshadow without a group go away.",
    "",
    "  -h, --help                 show this help",
    "  -R, --root DIR             work in DIR as the root directory",
    (char *) NULL
};

struct builtin grpconv_struct = {
    "grpconv", grpconv_builtin, BUILTIN_ENABLED, grpconv_doc,
    "grpconv [-R DIR]", 0
};
