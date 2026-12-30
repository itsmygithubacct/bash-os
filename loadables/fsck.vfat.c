/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int bos_fsck_fat (const char *, WORD_LIST *);

int
fsck_vfat_builtin (WORD_LIST *list)
{
    return bos_fsck_fat ("fsck.vfat", list);
}

char *fsck_vfat_doc[] = {
    "Check a FAT filesystem.",
    "Use fsck.vfat --help for options.", NULL
};

struct builtin fsck_vfat_struct = {
    "fsck.vfat", fsck_vfat_builtin, BUILTIN_ENABLED, fsck_vfat_doc,
    "fsck.vfat [OPTIONS] DEVICE", 0
};
