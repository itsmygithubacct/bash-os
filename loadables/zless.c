/* SPDX-License-Identifier: MIT */
/* zless is less with gzip in front of each file: see zmore.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_zless_run (WORD_LIST *list, const char *unpack, const char *about);

int
zless_builtin (WORD_LIST *list)
{
    return bashos_zless_run (list, "||-gzip -cdfq -- %s",
                             "Page the text of gzip files, and of files that are not compressed.");
}

char *zless_doc[] = {
    "Page the text of gzip files with less.",
    "",
    "Files that are not compressed are shown as they are. The options are those",
    "of less.",
    "",
    "Exit status: that of less.",
    (char *) NULL
};

struct builtin zless_struct = {
    "zless", zless_builtin, BUILTIN_ENABLED, zless_doc, "zless [OPTION]... [FILE]...", 0
};
