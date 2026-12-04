/* SPDX-License-Identifier: MIT */
/* unlz4.c — unlz4(1), lz4 under another name; the work is in lz4.c, so this
 * builtin exists only where lz4 is compiled in alongside it. */
#include <config.h>
#include "loadables.h"

extern int bashos_lz4_run (WORD_LIST *list, const char *prog, int personality);

int
unlz4_builtin (WORD_LIST *list)
{
  return bashos_lz4_run (list, "unlz4", 1);
}

char *unlz4_doc[] = {
  "Decompress LZ4 files.",
  "",
  "The same as `lz4 -d`: FILE.lz4 becomes FILE, and the input is kept.",
  (char *)NULL
};

struct builtin unlz4_struct = {
  "unlz4", unlz4_builtin, BUILTIN_ENABLED, unlz4_doc, "unlz4 [arg] [input] [output]", 0
};
