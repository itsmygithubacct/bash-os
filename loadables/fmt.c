/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int coreutils_builtin (WORD_LIST *);

int
fmt_builtin (WORD_LIST *list)
{
  WORD_DESC verb = { .word = "fmt" };
  WORD_LIST call = { .word = &verb, .next = list };
  return coreutils_builtin (&call);
}

char *fmt_doc[] = {
  "Wrap paragraphs to a chosen width.",
  "See help coreutils for the shared implementation.",
  (char *)0
};

struct builtin fmt_struct = {
  "fmt", fmt_builtin, BUILTIN_ENABLED, fmt_doc,
  "fmt [OPTION]... [FILE]...", 0
};
