/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bm_maintenance (WORD_LIST *, const char *);

int
man_recode_builtin (WORD_LIST *list)
{
    return bm_maintenance (list, "man-recode");
}

char *man_recode_doc[] = {
    "Convert the character encoding of manual pages.",
    (char *) NULL
};

struct builtin man_recode_struct = {
    "man-recode", man_recode_builtin, BUILTIN_ENABLED, man_recode_doc,
    "man-recode -t CODE {--suffix SUFFIX | --in-place} FILE...", 0
};
