/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bm_maintenance (WORD_LIST *, const char *);

int
lexgrog_builtin (WORD_LIST *list)
{
    return bm_maintenance (list, "lexgrog");
}

char *lexgrog_doc[] = {
    "Extract names, descriptions and preprocessor flags from manual pages.",
    (char *) NULL
};

struct builtin lexgrog_struct = {
    "lexgrog", lexgrog_builtin, BUILTIN_ENABLED, lexgrog_doc,
    "lexgrog [-cmfw] [-E ENCODING] FILE...", 0
};
