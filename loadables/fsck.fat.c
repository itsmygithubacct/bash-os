/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "fat-check.h"

/* The same program under NAME: dosfsck, fsck.msdos and fsck.vfat call it, too. */
int
bos_fsck_fat (const char *name, WORD_LIST *list)
{
    fat_prog = bos_shim_prog_name (name);
    fat_words = list;
    return bos_run_apart_output (list, fsck_fat_main);
}

int
fsck_fat_builtin (WORD_LIST *list)
{
    return bos_fsck_fat ("fsck.fat", list);
}

char *fsck_fat_doc[] = {
    "Check a FAT filesystem.",
    "Use fsck.fat --help for options.", NULL
};

struct builtin fsck_fat_struct = {
    "fsck.fat", fsck_fat_builtin, BUILTIN_ENABLED, fsck_fat_doc,
    "fsck.fat [OPTIONS] DEVICE", 0
};
