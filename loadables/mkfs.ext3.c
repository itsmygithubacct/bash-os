/* SPDX-License-Identifier: MIT */
/* mkfs.ext3: mke2fs that makes ext3; see mke2fs.c.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>
#include "loadables.h"

extern int bos_mke2fs (const char *, WORD_LIST *);

int
mkfs_ext3_builtin (WORD_LIST *list)
{
    return bos_mke2fs ("mkfs.ext3", list);
}

char *mkfs_ext3_doc[] = {
    "Make an ext3 filesystem on DEVICE, or in a file, of BLOCKS blocks or of a size",
    "such as 100M. The options are those of mke2fs; see `help mke2fs'.",
    (char *) NULL
};

struct builtin mkfs_ext3_struct = {
    "mkfs.ext3", mkfs_ext3_builtin, BUILTIN_ENABLED, mkfs_ext3_doc, "mkfs.ext3 [OPTION]... DEVICE [BLOCKS]", 0
};
