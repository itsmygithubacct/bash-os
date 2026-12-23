/* SPDX-License-Identifier: MIT */
/* mkfs.ext2: mke2fs that makes ext2; see mke2fs.c.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>
#include "loadables.h"

extern int bos_mke2fs (const char *, WORD_LIST *);

int
mkfs_ext2_builtin (WORD_LIST *list)
{
    return bos_mke2fs ("mkfs.ext2", list);
}

char *mkfs_ext2_doc[] = {
    "Make an ext2 filesystem on DEVICE, or in a file, of BLOCKS blocks or of a size",
    "such as 100M. The options are those of mke2fs; see `help mke2fs'.",
    (char *) NULL
};

struct builtin mkfs_ext2_struct = {
    "mkfs.ext2", mkfs_ext2_builtin, BUILTIN_ENABLED, mkfs_ext2_doc, "mkfs.ext2 [OPTION]... DEVICE [BLOCKS]", 0
};
