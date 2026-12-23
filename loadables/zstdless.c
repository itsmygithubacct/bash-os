/* SPDX-License-Identifier: MIT */
/* zstdless is zless with zstd, and leaves all options to less. */
#include <config.h>
#include "loadables.h"

extern int bashos_zless_run (WORD_LIST *list, const char *unpack, const char *about);

int
zstdless_builtin (WORD_LIST *list)
{
    return bashos_zless_run (list, "|-zstd -cdfq %s", NULL);
}

char *zstdless_doc[] = {
    "Page the text of zstd files with less.",
    "",
    "Files that are not compressed are shown as they are. The options are those",
    "of less.",
    "",
    "Exit status: that of less.",
    (char *) NULL
};

struct builtin zstdless_struct = {
    "zstdless", zstdless_builtin, BUILTIN_ENABLED, zstdless_doc, "zstdless [OPTION]... [FILE]...", 0
};
