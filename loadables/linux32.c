/* SPDX-License-Identifier: MIT */
/* linux32 is setarch linux32. The work is in setarch.c. */
#include <config.h>
#include "loadables.h"

extern int sa_linux32 (WORD_LIST *list);

int
linux32_builtin (WORD_LIST *list)
{
    return sa_linux32 (list);
}

char *linux32_doc[] = {
    "Run a program, or /bin/sh, that sees an architecture with 32 bits.",
    "The same as setarch linux32, with the options of setarch except --list and --show.",
    (char *) NULL
};

struct builtin linux32_struct = {
    "linux32", linux32_builtin, BUILTIN_ENABLED, linux32_doc,
    "linux32 [OPTION]... [PROGRAM [ARGUMENT]...]", 0
};
