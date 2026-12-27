/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "fat-format.h"

int
mkfs_vfat_builtin (WORD_LIST *list)
{
    fat_prog = bos_shim_prog_name ("mkfs.vfat");
    fat_words = list;
    return bos_run_apart_output (list, fat_format);
}

char *mkfs_vfat_doc[] = {
    "Create a FAT filesystem on a device or in an image.",
    "Use mkfs.vfat --help for options.", NULL
};

struct builtin mkfs_vfat_struct = {
    "mkfs.vfat", mkfs_vfat_builtin, BUILTIN_ENABLED, mkfs_vfat_doc,
    "mkfs.vfat [OPTIONS] DEVICE [BLOCKS]", 0
};
