/* SPDX-License-Identifier: MIT */
/* lz4c compresses like lz4. The work is in lz4.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_lz4_run (WORD_LIST *list, const char *prog, int personality);

int
lz4c_builtin (WORD_LIST *list)
{
  return bashos_lz4_run (list, "lz4c", 0);
}

char *lz4c_doc[] = {
  "Compress or decompress files in the LZ4 frame format.",
  "The same as lz4. With no output, read standard input and write standard output.",
  "-c writes the compressed bytes to standard output.",
  (char *)NULL
};

struct builtin lz4c_struct = {
  "lz4c", lz4c_builtin, BUILTIN_ENABLED, lz4c_doc, "lz4c [arg] [input] [output]", 0
};
