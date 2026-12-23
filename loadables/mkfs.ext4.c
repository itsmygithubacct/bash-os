/* SPDX-License-Identifier: MIT */
/* mkfs.ext4: mke2fs that makes ext4; see mke2fs.c.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>
#include "loadables.h"

extern int bos_mke2fs (const char *, WORD_LIST *);

int
mkfs_ext4_builtin (WORD_LIST *list)
{
    return bos_mke2fs ("mkfs.ext4", list);
}

char *mkfs_ext4_doc[] = {
    "Make an ext4 filesystem on DEVICE, or in a file, of BLOCKS blocks or of a size",
    "such as 100M. The options are those of mke2fs; see `help mke2fs'.",
    (char *) NULL
};

struct builtin mkfs_ext4_struct = {
    "mkfs.ext4", mkfs_ext4_builtin, BUILTIN_ENABLED, mkfs_ext4_doc, "mkfs.ext4 [OPTION]... DEVICE [BLOCKS]", 0
};
