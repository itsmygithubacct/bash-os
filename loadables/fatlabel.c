/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "fat-label.h"

/* The same program under NAME: dosfslabel calls it, too. */
int
bos_fatlabel (const char *name, WORD_LIST *list)
{
    fat_prog = bos_shim_prog_name (name);
    fat_words = list;
    return bos_run_apart_output (list, fatlabel_main);
}

int
fatlabel_builtin (WORD_LIST *list)
{
    return bos_fatlabel ("fatlabel", list);
}

char *fatlabel_doc[] = {
    "Read or change a FAT volume label or serial number.",
    "Use fatlabel --help for options.", NULL
};

struct builtin fatlabel_struct = {
    "fatlabel", fatlabel_builtin, BUILTIN_ENABLED, fatlabel_doc,
    "fatlabel [OPTIONS] DEVICE [NEW]", 0
};
