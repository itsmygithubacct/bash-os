/* SPDX-License-Identifier: MIT */
/* bzless is bzmore with less. */
#include <config.h>
#include "loadables.h"

extern int bashos_zmore_each (WORD_LIST *list, int xz, const char *program);

int
bzless_builtin (WORD_LIST *list)
{
    return bashos_zmore_each (list, 0, "less");
}

char *bzless_doc[] = {
    "Page the text of bzip2 files with less.",
    "",
    "Each file gets a run of less for itself. Files that are not compressed are",
    "shown as they are. With no FILE, read standard input.",
    "With several files, the name of the next one is shown in between, and a key",
    "starts it; s leaves it out, and q or e ends.",
    "",
    "Exit status: 0; for standard input, that of less.",
    (char *) NULL
};

struct builtin bzless_struct = {
    "bzless", bzless_builtin, BUILTIN_ENABLED, bzless_doc, "bzless [FILE]...", 0
};
