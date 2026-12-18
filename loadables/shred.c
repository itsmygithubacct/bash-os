/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int coreutils_builtin (WORD_LIST *);

int
shred_builtin (WORD_LIST *list)
{
  WORD_DESC verb = { .word = "shred" };
  WORD_LIST call = { .word = &verb, .next = list };
  return coreutils_builtin (&call);
}

char *shred_doc[] = {
  "Overwrite file contents and optionally remove the file.",
  "See help coreutils for the shared implementation.",
  (char *)0
};

struct builtin shred_struct = {
  "shred", shred_builtin, BUILTIN_ENABLED, shred_doc,
  "shred [OPTION]... FILE...", 0
};
