/* SPDX-License-Identifier: MIT */
/* x86_64 is setarch x86_64. The work is in setarch.c. */
#include <config.h>
#include "loadables.h"

extern int sa_x86_64 (WORD_LIST *list);

int
x86_64_builtin (WORD_LIST *list)
{
    return sa_x86_64 (list);
}

char *x86_64_doc[] = {
    "Run a program, or /bin/sh, that sees an architecture of a 64-bit x86.",
    "The same as setarch x86_64, with the options of setarch except --list and --show.",
    (char *) NULL
};

struct builtin x86_64_struct = {
    "x86_64", x86_64_builtin, BUILTIN_ENABLED, x86_64_doc,
    "x86_64 [OPTION]... [PROGRAM [ARGUMENT]...]", 0
};
