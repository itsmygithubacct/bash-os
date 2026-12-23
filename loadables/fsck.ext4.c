/* SPDX-License-Identifier: MIT */
/* fsck.ext4: e2fsck under another name; see e2fsck.c.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>
#include "loadables.h"

extern int bos_e2fsck (const char *, WORD_LIST *);

int
fsck_ext4_builtin (WORD_LIST *list)
{
    return bos_e2fsck ("fsck.ext4", list);
}

char *fsck_ext4_doc[] = {
    "Check an ext2, ext3 or ext4 filesystem on DEVICE, or in an image file, and",
    "repair it. This is e2fsck under another name; see `help e2fsck'.",
    (char *) NULL
};

struct builtin fsck_ext4_struct = {
    "fsck.ext4", fsck_ext4_builtin, BUILTIN_ENABLED, fsck_ext4_doc, "fsck.ext4 [OPTION]... DEVICE", 0
};
