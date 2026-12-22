/* SPDX-License-Identifier: MIT */
/* xzdiff is zdiff with the decompressor chosen by the file name. */
#include <config.h>
#include "loadables.h"

extern int bashos_zdiff_run (WORD_LIST *list, int xz, const char *tool);

int
xzdiff_builtin (WORD_LIST *list)
{
    return bashos_zdiff_run (list, 1, "diff");
}

char *xzdiff_doc[] = {
    "Compare the text of compressed files with diff.",
    "",
    "The name of a file selects xz, gzip, bzip2, lzop, zstd or lz4; a file with",
    "another name is compared as it is. With one FILE, compare it with the file of",
    "the same name without the suffix. The options are those of diff and come first.",
    "",
    "Exit status: 0 for the same text, 1 for a difference, 2 after an error.",
    (char *) NULL
};

struct builtin xzdiff_struct = {
    "xzdiff", xzdiff_builtin, BUILTIN_ENABLED, xzdiff_doc,
    "xzdiff [OPTION]... FILE1 [FILE2]", 0
};
