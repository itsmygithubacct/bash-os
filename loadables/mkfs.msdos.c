/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int bos_mkfs_fat (const char *, WORD_LIST *);

int
mkfs_msdos_builtin (WORD_LIST *list)
{
    return bos_mkfs_fat ("mkfs.msdos", list);
}

char *mkfs_msdos_doc[] = {
    "Create a FAT filesystem on a device or in an image.",
    "Use mkfs.msdos --help for options.", NULL
};

struct builtin mkfs_msdos_struct = {
    "mkfs.msdos", mkfs_msdos_builtin, BUILTIN_ENABLED, mkfs_msdos_doc,
    "mkfs.msdos [OPTIONS] DEVICE [BLOCKS]", 0
};
