/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "fat-check.h"

int
fsck_vfat_builtin (WORD_LIST *list)
{
    fat_prog = bos_shim_prog_name ("fsck.vfat");
    fat_words = list;
    return bos_run_apart_output (list, fsck_fat_main);
}

char *fsck_vfat_doc[] = {
    "Check a FAT filesystem.",
    "Use fsck.vfat --help for options.", NULL
};

struct builtin fsck_vfat_struct = {
    "fsck.vfat", fsck_vfat_builtin, BUILTIN_ENABLED, fsck_vfat_doc,
    "fsck.vfat [OPTIONS] DEVICE", 0
};
