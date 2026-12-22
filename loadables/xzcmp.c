/* SPDX-License-Identifier: MIT */
/* xzcmp is zdiff with cmp and the decompressor chosen by the file name. */
#include <config.h>
#include "loadables.h"

extern int bashos_zdiff_run (WORD_LIST *list, int xz, const char *tool);

int
xzcmp_builtin (WORD_LIST *list)
{
    return bashos_zdiff_run (list, 1, "cmp");
}

char *xzcmp_doc[] = {
    "Compare the text of compressed files with cmp.",
    "",
    "The name of a file selects xz, gzip, bzip2, lzop, zstd or lz4; a file with",
    "another name is compared as it is. With one FILE, compare it with the file of",
    "the same name without the suffix. The options are those of cmp and come first.",
    "",
    "Exit status: 0 for the same text, 1 for a difference, 2 after an error.",
    (char *) NULL
};

struct builtin xzcmp_struct = {
    "xzcmp", xzcmp_builtin, BUILTIN_ENABLED, xzcmp_doc,
    "xzcmp [OPTION]... FILE1 [FILE2]", 0
};
