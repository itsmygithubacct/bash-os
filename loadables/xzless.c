/* SPDX-License-Identifier: MIT */
/* xzless is zless with xz. */
#include <config.h>
#include "loadables.h"

extern int bashos_zless_run (WORD_LIST *list, const char *unpack, const char *about);

int
xzless_builtin (WORD_LIST *list)
{
    return bashos_zless_run (list, "||-xz --format=auto -cdfqQ -- %s",
                             "Page the text of xz files, and of the other forms that xz reads.");
}

char *xzless_doc[] = {
    "Page the text of xz files with less.",
    "",
    "The files may have any form that xz reads, or be not compressed at all.",
    "The options are those of less.",
    "",
    "Exit status: that of less.",
    (char *) NULL
};

struct builtin xzless_struct = {
    "xzless", xzless_builtin, BUILTIN_ENABLED, xzless_doc, "xzless [OPTION]... [FILE]...", 0
};
