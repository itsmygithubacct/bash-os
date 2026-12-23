/* SPDX-License-Identifier: MIT */
/* lzmore is xzmore under another name. */
#include <config.h>
#include "loadables.h"

extern int bashos_zmore_each (WORD_LIST *list, int xz, const char *program);

int
lzmore_builtin (WORD_LIST *list)
{
    return bashos_zmore_each (list, 1, "more");
}

char *lzmore_doc[] = {
    "Page the text of xz and lzma files with more.",
    "The same as xzmore.",
    (char *) NULL
};

struct builtin lzmore_struct = {
    "lzmore", lzmore_builtin, BUILTIN_ENABLED, lzmore_doc, "lzmore [FILE]...", 0
};
