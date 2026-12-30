/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int bos_mkfs_fat (const char *, WORD_LIST *);

int
mkdosfs_builtin (WORD_LIST *list)
{
    return bos_mkfs_fat ("mkdosfs", list);
}

char *mkdosfs_doc[] = {
    "Create a FAT filesystem on a device or in an image.",
    "Use mkdosfs --help for options.", NULL
};

struct builtin mkdosfs_struct = {
    "mkdosfs", mkdosfs_builtin, BUILTIN_ENABLED, mkdosfs_doc,
    "mkdosfs [OPTIONS] DEVICE [BLOCKS]", 0
};
