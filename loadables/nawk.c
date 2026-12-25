/* SPDX-License-Identifier: MIT */
/* nawk: awk under its other name, see awk.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_awk_as (WORD_LIST *list, const char *self);

int
nawk_builtin (WORD_LIST *list)
{
    return bashos_awk_as (list, "nawk");
}

char *nawk_doc[] = {
    "Search and process text by patterns.",
    "",
    "The options and the language are those of awk (see `help awk').",
    (char *) NULL
};

struct builtin nawk_struct = {
    "nawk", nawk_builtin, BUILTIN_ENABLED, nawk_doc, "nawk [-F SEP] [-v VAR=VAL] [-f FILE] [SCRIPT] [FILE...]", 0
};
