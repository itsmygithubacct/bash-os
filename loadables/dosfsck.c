/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int bos_fsck_fat (const char *, WORD_LIST *);

int
dosfsck_builtin (WORD_LIST *list)
{
    return bos_fsck_fat ("dosfsck", list);
}

char *dosfsck_doc[] = {
    "Check a FAT filesystem.",
    "Use dosfsck --help for options.", NULL
};

struct builtin dosfsck_struct = {
    "dosfsck", dosfsck_builtin, BUILTIN_ENABLED, dosfsck_doc,
    "dosfsck [OPTIONS] DEVICE", 0
};
