/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int bos_fatlabel (const char *, WORD_LIST *);

int
dosfslabel_builtin (WORD_LIST *list)
{
    return bos_fatlabel ("dosfslabel", list);
}

char *dosfslabel_doc[] = {
    "Read or change a FAT volume label or serial number.",
    "Use dosfslabel --help for options.", NULL
};

struct builtin dosfslabel_struct = {
    "dosfslabel", dosfslabel_builtin, BUILTIN_ENABLED, dosfslabel_doc,
    "dosfslabel [OPTIONS] DEVICE [NEW]", 0
};
