/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "fat-check.h"

int
dosfsck_builtin (WORD_LIST *list)
{
    fat_prog = bos_shim_prog_name ("dosfsck");
    fat_words = list;
    return bos_run_apart_output (list, fsck_fat_main);
}

char *dosfsck_doc[] = {
    "Check a FAT filesystem.",
    "Use dosfsck --help for options.", NULL
};

struct builtin dosfsck_struct = {
    "dosfsck", dosfsck_builtin, BUILTIN_ENABLED, dosfsck_doc,
    "dosfsck [OPTIONS] DEVICE", 0
};
