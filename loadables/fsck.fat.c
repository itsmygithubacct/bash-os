/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "fat-check.h"

int
fsck_fat_builtin (WORD_LIST *list)
{
    fat_prog = bos_shim_prog_name ("fsck.fat");
    fat_words = list;
    return bos_run_apart_output (list, fsck_fat_main);
}

char *fsck_fat_doc[] = {
    "Check a FAT filesystem.",
    "Use fsck.fat --help for options.", NULL
};

struct builtin fsck_fat_struct = {
    "fsck.fat", fsck_fat_builtin, BUILTIN_ENABLED, fsck_fat_doc,
    "fsck.fat [OPTIONS] DEVICE", 0
};
