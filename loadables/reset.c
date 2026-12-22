/* SPDX-License-Identifier: MIT */
/* reset: make a terminal usable again (tset.c). */
#include <config.h>
#include "loadables.h"

extern int bashos_tset (WORD_LIST *list, int reset);

int
reset_builtin (WORD_LIST *list)
{
    return bashos_tset (list, 1);
}

char *reset_doc[] = {
    "Make the terminal usable again after a program has left it confused.",
    "",
    "Set its modes back to usual values and send the strings that reset it. The",
    "options are those of tset. If Enter does not work, type a line feed,",
    "reset and a line feed: Ctrl-J.",
    (char *) NULL
};

struct builtin reset_struct = {
    "reset", reset_builtin, BUILTIN_ENABLED, reset_doc,
    "reset [OPTION]... [TERMINAL]", 0
};
