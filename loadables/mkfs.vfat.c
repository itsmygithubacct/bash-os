/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int bos_mkfs_fat (const char *, WORD_LIST *);

int
mkfs_vfat_builtin (WORD_LIST *list)
{
    return bos_mkfs_fat ("mkfs.vfat", list);
}

char *mkfs_vfat_doc[] = {
    "Create a FAT filesystem on a device or in an image.",
    "Use mkfs.vfat --help for options.", NULL
};

struct builtin mkfs_vfat_struct = {
    "mkfs.vfat", mkfs_vfat_builtin, BUILTIN_ENABLED, mkfs_vfat_doc,
    "mkfs.vfat [OPTIONS] DEVICE [BLOCKS]", 0
};
