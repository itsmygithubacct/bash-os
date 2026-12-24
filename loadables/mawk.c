/* SPDX-License-Identifier: MIT */
/* mawk: awk under its other name, see awk.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_awk_as (WORD_LIST *list, const char *self);

int
mawk_builtin (WORD_LIST *list)
{
    return bashos_awk_as (list, "mawk");
}

char *mawk_doc[] = {
    "Search and process text by patterns, in the dialect of mawk.",
    "",
    "The options and the language are those of awk (see `help awk'). The",
    "variable BASHOS_AWK_DIALECT has no effect here.",
    "",
    "Exit status: 0, the number after exit, or 2 for an error.",
    (char *) NULL
};

struct builtin mawk_struct = {
    "mawk", mawk_builtin, BUILTIN_ENABLED, mawk_doc,
    "mawk [-F SEP] [-v VAR=VAL] [-f FILE] [-W OPTION] [SCRIPT] [FILE...]", 0
};
