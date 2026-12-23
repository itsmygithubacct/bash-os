/* SPDX-License-Identifier: MIT */
/* fsck.ext3: e2fsck under another name; see e2fsck.c.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>
#include "loadables.h"

extern int bos_e2fsck (const char *, WORD_LIST *);

int
fsck_ext3_builtin (WORD_LIST *list)
{
    return bos_e2fsck ("fsck.ext3", list);
}

char *fsck_ext3_doc[] = {
    "Check an ext2, ext3 or ext4 filesystem on DEVICE, or in an image file, and",
    "repair it. This is e2fsck under another name; see `help e2fsck'.",
    (char *) NULL
};

struct builtin fsck_ext3_struct = {
    "fsck.ext3", fsck_ext3_builtin, BUILTIN_ENABLED, fsck_ext3_doc, "fsck.ext3 [OPTION]... DEVICE", 0
};
