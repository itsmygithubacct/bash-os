/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int coreutils_builtin (WORD_LIST *);

int
nproc_builtin (WORD_LIST *list)
{
  WORD_DESC verb = { .word = "nproc" };
  WORD_LIST call = { .word = &verb, .next = list };
  return coreutils_builtin (&call);
}

char *nproc_doc[] = {
  "Report the available processor count.",
  "See help coreutils for the shared implementation.",
  (char *)0
};

struct builtin nproc_struct = {
  "nproc", nproc_builtin, BUILTIN_ENABLED, nproc_doc,
  "nproc [OPTION]...", 0
};
