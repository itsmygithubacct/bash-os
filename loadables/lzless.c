/* SPDX-License-Identifier: MIT */
/* lzless is xzless under another name. */
#include <config.h>
#include "loadables.h"

extern int bashos_zless_run (WORD_LIST *list, const char *unpack, const char *about);

int
lzless_builtin (WORD_LIST *list)
{
    return bashos_zless_run (list, "||-xz --format=auto -cdfqQ -- %s",
                             "Page the text of xz files, and of the other forms that xz reads.");
}

char *lzless_doc[] = {
    "Page the text of xz and lzma files with less.",
    "The same as xzless.",
    (char *) NULL
};

struct builtin lzless_struct = {
    "lzless", lzless_builtin, BUILTIN_ENABLED, lzless_doc, "lzless [OPTION]... [FILE]...", 0
};
