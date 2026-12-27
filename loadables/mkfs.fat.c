/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "fat-format.h"

int
mkfs_fat_builtin (WORD_LIST *list)
{
    fat_prog = bos_shim_prog_name ("mkfs.fat");
    fat_words = list;
    return bos_run_apart_output (list, fat_format);
}

char *mkfs_fat_doc[] = {
    "Create a FAT filesystem on a device or in an image.",
    "Use mkfs.fat --help for options.", NULL
};

struct builtin mkfs_fat_struct = {
    "mkfs.fat", mkfs_fat_builtin, BUILTIN_ENABLED, mkfs_fat_doc,
    "mkfs.fat [OPTIONS] DEVICE [BLOCKS]", 0
};
