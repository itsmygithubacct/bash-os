/* SPDX-License-Identifier: MIT */
/* pico: nano under its other name, see nano.c. */
#include <config.h>
#include "loadables.h"

extern int nano_builtin (WORD_LIST *list);

int
pico_builtin (WORD_LIST *list)
{
    return nano_builtin (list);
}

char *pico_doc[] = {
    "Edit a file on the screen.",
    "",
    "The options and keys are those of nano (see `help nano').",
    (char *) NULL
};

struct builtin pico_struct = {
    "pico", pico_builtin, BUILTIN_ENABLED, pico_doc, "pico [OPTION]... [FILE]", 0
};
