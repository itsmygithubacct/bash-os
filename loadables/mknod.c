/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int coreutils_builtin (WORD_LIST *);

int
mknod_builtin (WORD_LIST *list)
{
  WORD_DESC verb = { .word = "mknod" };
  WORD_LIST call = { .word = &verb, .next = list };
  return coreutils_builtin (&call);
}

char *mknod_doc[] = {
  "Create a FIFO or device node.",
  "See help coreutils for the shared implementation.",
  (char *)0
};

struct builtin mknod_struct = {
  "mknod", mknod_builtin, BUILTIN_ENABLED, mknod_doc,
  "mknod [OPTION]... NAME TYPE [MAJOR MINOR]", 0
};
