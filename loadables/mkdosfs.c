/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "fat-format.h"

int
mkdosfs_builtin (WORD_LIST *list)
{
    fat_prog = bos_shim_prog_name ("mkdosfs");
    fat_words = list;
    return bos_run_apart_output (list, fat_format);
}

char *mkdosfs_doc[] = {
    "Create a FAT filesystem on a device or in an image.",
    "Use mkdosfs --help for options.", NULL
};

struct builtin mkdosfs_struct = {
    "mkdosfs", mkdosfs_builtin, BUILTIN_ENABLED, mkdosfs_doc,
    "mkdosfs [OPTIONS] DEVICE [BLOCKS]", 0
};
