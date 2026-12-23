/* SPDX-License-Identifier: MIT */
/* xzmore is bzmore with xz: see zmore.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_zmore_each (WORD_LIST *list, int xz, const char *program);

int
xzmore_builtin (WORD_LIST *list)
{
    return bashos_zmore_each (list, 1, "more");
}

char *xzmore_doc[] = {
    "Page the text of xz files with more.",
    "",
    "The files may have any form that xz reads, or be not compressed at all.",
    "With no FILE, read standard input. PAGER names another command than more.",
    "With several files, the name of the next one is shown in between, and a key",
    "starts it; s leaves it out, and q or e ends.",
    "",
    "Exit status: 0; for standard input, that of the pager.",
    (char *) NULL
};

struct builtin xzmore_struct = {
    "xzmore", xzmore_builtin, BUILTIN_ENABLED, xzmore_doc, "xzmore [FILE]...", 0
};
