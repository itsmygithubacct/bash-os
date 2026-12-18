/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int coreutils_builtin (WORD_LIST *);

int
numfmt_builtin (WORD_LIST *list)
{
  WORD_DESC verb = { .word = "numfmt" };
  WORD_LIST call = { .word = &verb, .next = list };
  return coreutils_builtin (&call);
}

char *numfmt_doc[] = {
  "Convert numbers to or from scaled units.",
  "See help coreutils for the shared implementation.",
  (char *)0
};

struct builtin numfmt_struct = {
  "numfmt", numfmt_builtin, BUILTIN_ENABLED, numfmt_doc,
  "numfmt [OPTION]... [NUMBER]...", 0
};
