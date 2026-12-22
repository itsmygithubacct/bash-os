/* SPDX-License-Identifier: MIT */
/* view is vi -R. The work is in vi.c. */
#include <config.h>
#include "loadables.h"

extern int bv_editor (const char *who, WORD_LIST *list, int ex, int readonly);

int view_builtin (WORD_LIST *list)
{
    return bv_editor ("view", list, 0, 1);
}

char *view_doc[] = {
    "Look at a file with vi. The same as `vi -R': :w needs a ! to write.",
    "`view --help' lists the options and commands.",
    (char *)NULL
};

struct builtin view_struct = {
    "view", view_builtin, BUILTIN_ENABLED, view_doc,
    "view [OPTION]... [+CMD] [FILE]...", 0
};
