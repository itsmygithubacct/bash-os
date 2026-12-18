/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int coreutils_builtin (WORD_LIST *);

int
yes_builtin (WORD_LIST *list)
{
  WORD_DESC verb = { .word = "yes" };
  WORD_LIST call = { .word = &verb, .next = list };
  return coreutils_builtin (&call);
}

char *yes_doc[] = {
  "Repeat a line until output stops.",
  "See help coreutils for the shared implementation.",
  (char *)0
};

struct builtin yes_struct = {
  "yes", yes_builtin, BUILTIN_ENABLED, yes_doc,
  "yes [STRING]...", 0
};
