/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int coreutils_builtin (WORD_LIST *);

int
tsort_builtin (WORD_LIST *list)
{
  WORD_DESC verb = { .word = "tsort" };
  WORD_LIST call = { .word = &verb, .next = list };
  return coreutils_builtin (&call);
}

char *tsort_doc[] = {
  "Order items according to pairs of dependencies.",
  "See help coreutils for the shared implementation.",
  (char *)0
};

struct builtin tsort_struct = {
  "tsort", tsort_builtin, BUILTIN_ENABLED, tsort_doc,
  "tsort [FILE]", 0
};
