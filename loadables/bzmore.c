/* SPDX-License-Identifier: MIT */
/* bzmore shows one file after the other: see zmore.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_zmore_each (WORD_LIST *list, int xz, const char *program);

int
bzmore_builtin (WORD_LIST *list)
{
    return bashos_zmore_each (list, 0, "more");
}

char *bzmore_doc[] = {
    "Page the text of bzip2 files with more.",
    "",
    "Files that are not compressed are shown as they are. With no FILE, read",
    "standard input.",
    "With several files, the name of the next one is shown in between, and a key",
    "starts it; s leaves it out, and q or e ends.",
    "",
    "Exit status: 0; for standard input, that of more.",
    (char *) NULL
};

struct builtin bzmore_struct = {
    "bzmore", bzmore_builtin, BUILTIN_ENABLED, bzmore_doc, "bzmore [FILE]...", 0
};
