/* SPDX-License-Identifier: MIT */
/* i386 is setarch i386. The work is in setarch.c. */
#include <config.h>
#include "loadables.h"

extern int sa_i386 (WORD_LIST *list);

int
i386_builtin (WORD_LIST *list)
{
    return sa_i386 (list);
}

char *i386_doc[] = {
    "Run a program, or /bin/sh, that sees an architecture of a 32-bit x86.",
    "The same as setarch i386, with the options of setarch except --list and --show.",
    (char *) NULL
};

struct builtin i386_struct = {
    "i386", i386_builtin, BUILTIN_ENABLED, i386_doc,
    "i386 [OPTION]... [PROGRAM [ARGUMENT]...]", 0
};
