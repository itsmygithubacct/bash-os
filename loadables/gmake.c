/* SPDX-License-Identifier: MIT */
/* gmake: make under its other name, see make.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_make_as (WORD_LIST *list, const char *name);

int
gmake_builtin (WORD_LIST *list)
{
    return bashos_make_as (list, "gmake");
}

char *gmake_doc[] = {
    "Bring files up to date by the rules of a makefile.",
    "",
    "The options are those of make (see `help make'). $(MAKE) is gmake too.",
    (char *) NULL
};

struct builtin gmake_struct = {
    "gmake", gmake_builtin, BUILTIN_ENABLED, gmake_doc, "gmake [OPTION]... [TARGET]...", 0
};
