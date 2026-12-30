/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int bos_fsck_fat (const char *, WORD_LIST *);

int
fsck_msdos_builtin (WORD_LIST *list)
{
    return bos_fsck_fat ("fsck.msdos", list);
}

char *fsck_msdos_doc[] = {
    "Check a FAT filesystem.",
    "Use fsck.msdos --help for options.", NULL
};

struct builtin fsck_msdos_struct = {
    "fsck.msdos", fsck_msdos_builtin, BUILTIN_ENABLED, fsck_msdos_doc,
    "fsck.msdos [OPTIONS] DEVICE", 0
};
