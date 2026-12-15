/* SPDX-License-Identifier: MIT */
/* lz4cat.c — lz4cat(1), lz4 under another name; the work is in lz4.c, so this
 * builtin exists only where lz4 is compiled in alongside it. */
#include <config.h>
#include "loadables.h"

extern int bashos_lz4_run (WORD_LIST *list, const char *prog, int personality);

int
lz4cat_builtin (WORD_LIST *list)
{
  return bashos_lz4_run (list, "lz4cat", 2);
}

char *lz4cat_doc[] = {
  "Decompress LZ4 files to standard output.",
  "",
  "The same as `lz4 -dcfm`: each FILE is decompressed to standard output;",
  "input that is not LZ4 is copied through. With no FILE, read standard input.",
  (char *)NULL
};

struct builtin lz4cat_struct = {
  "lz4cat", lz4cat_builtin, BUILTIN_ENABLED, lz4cat_doc, "lz4cat [FILE...]", 0
};
