/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "fat-format.h"

int
mkfs_msdos_builtin (WORD_LIST *list)
{
    fat_prog = bos_shim_prog_name ("mkfs.msdos");
    fat_words = list;
    return bos_run_apart_output (list, fat_format);
}

char *mkfs_msdos_doc[] = {
    "Create a FAT filesystem on a device or in an image.",
    "Use mkfs.msdos --help for options.", NULL
};

struct builtin mkfs_msdos_struct = {
    "mkfs.msdos", mkfs_msdos_builtin, BUILTIN_ENABLED, mkfs_msdos_doc,
    "mkfs.msdos [OPTIONS] DEVICE [BLOCKS]", 0
};
