/* SPDX-License-Identifier: MIT */
/* linux64 is setarch linux64. The work is in setarch.c. */
#include <config.h>
#include "loadables.h"

extern int sa_linux64 (WORD_LIST *list);

int
linux64_builtin (WORD_LIST *list)
{
    return sa_linux64 (list);
}

char *linux64_doc[] = {
    "Run a program, or /bin/sh, that sees an architecture with 64 bits.",
    "The same as setarch linux64, with the options of setarch except --list and --show.",
    (char *) NULL
};

struct builtin linux64_struct = {
    "linux64", linux64_builtin, BUILTIN_ENABLED, linux64_doc,
    "linux64 [OPTION]... [PROGRAM [ARGUMENT]...]", 0
};
