/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int coreutils_builtin (WORD_LIST *);

int
shuf_builtin (WORD_LIST *list)
{
  WORD_DESC verb = { .word = "shuf" };
  WORD_LIST call = { .word = &verb, .next = list };
  return coreutils_builtin (&call);
}

char *shuf_doc[] = {
  "Shuffle records, arguments (-e), or a range (-i LO-HI).",
  "See help coreutils for the shared implementation.",
  (char *)0
};

struct builtin shuf_struct = {
  "shuf", shuf_builtin, BUILTIN_ENABLED, shuf_doc,
  "shuf [OPTION]... [FILE]", 0
};
