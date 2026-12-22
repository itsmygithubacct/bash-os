/* SPDX-License-Identifier: MIT */
/* xzgrep is zgrep with the decompressor chosen by the file name. */
#include <config.h>
#include "loadables.h"

extern int bashos_zgrep_run (WORD_LIST *list, int xz, int matcher);

int
xzgrep_builtin (WORD_LIST *list)
{
    return bashos_zgrep_run (list, 1, 0);
}

char *xzgrep_doc[] = {
    "Search the text of compressed files with grep.",
    "",
    "The name of a FILE selects xz, gzip, bzip2, lzop, zstd or lz4; any other",
    "name is given to xz, which copies a file that is not compressed. With no",
    "FILE, or for -, search standard input. With several files each line starts",
    "with the name of its file. The options are those of grep, apart from the",
    "ones for directories and for lines that end in a zero byte.",
    "",
    "Exit status: 0 for a match, 1 for none, 2 after an error.",
    (char *) NULL
};

struct builtin xzgrep_struct = {
    "xzgrep", xzgrep_builtin, BUILTIN_ENABLED, xzgrep_doc,
    "xzgrep [OPTION]... [-e] PATTERN [FILE]...", 0
};
