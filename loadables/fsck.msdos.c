/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "fat-check.h"

int
fsck_msdos_builtin (WORD_LIST *list)
{
    fat_prog = bos_shim_prog_name ("fsck.msdos");
    fat_words = list;
    return bos_run_apart_output (list, fsck_fat_main);
}

char *fsck_msdos_doc[] = {
    "Check a FAT filesystem.",
    "Use fsck.msdos --help for options.", NULL
};

struct builtin fsck_msdos_struct = {
    "fsck.msdos", fsck_msdos_builtin, BUILTIN_ENABLED, fsck_msdos_doc,
    "fsck.msdos [OPTIONS] DEVICE", 0
};
