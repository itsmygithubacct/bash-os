/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "fat-label.h"

int
dosfslabel_builtin (WORD_LIST *list)
{
    fat_prog = bos_shim_prog_name ("dosfslabel");
    fat_words = list;
    return bos_run_apart_output (list, fatlabel_main);
}

char *dosfslabel_doc[] = {
    "Read or change a FAT volume label or serial number.",
    "Use dosfslabel --help for options.", NULL
};

struct builtin dosfslabel_struct = {
    "dosfslabel", dosfslabel_builtin, BUILTIN_ENABLED, dosfslabel_doc,
    "dosfslabel [OPTIONS] DEVICE [NEW]", 0
};
