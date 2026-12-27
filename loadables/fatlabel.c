/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "fat-label.h"

int
fatlabel_builtin (WORD_LIST *list)
{
    fat_prog = bos_shim_prog_name ("fatlabel");
    fat_words = list;
    return bos_run_apart_output (list, fatlabel_main);
}

char *fatlabel_doc[] = {
    "Read or change a FAT volume label or serial number.",
    "Use fatlabel --help for options.", NULL
};

struct builtin fatlabel_struct = {
    "fatlabel", fatlabel_builtin, BUILTIN_ENABLED, fatlabel_doc,
    "fatlabel [OPTIONS] DEVICE [NEW]", 0
};
