/* SPDX-License-Identifier: MIT */
/* ex is vi -e. The work is in vi.c. */
#include <config.h>
#include "loadables.h"

extern int bv_editor (const char *who, WORD_LIST *list, int ex, int readonly);

int ex_builtin (WORD_LIST *list)
{
    return bv_editor ("ex", list, 1, 0);
}

char *ex_doc[] = {
    "Edit a file with ex commands, as `vi -e' does.",
    "Commands come from -c, +CMD, -S and standard input. Without a terminal",
    "nothing is said and the status is 1 when a command failed.",
    "`ex --help' lists the options and commands.",
    (char *)NULL
};

struct builtin ex_struct = {
    "ex", ex_builtin, BUILTIN_ENABLED, ex_doc,
    "ex [OPTION]... [+CMD] [FILE]...", 0
};
