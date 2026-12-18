/* SPDX-License-Identifier: MIT */
/* base32.c -- base32(1), basenc --base32 under its own name; the work is in
 * basenc.c, so this builtin exists only where basenc is compiled in too. */
#include <config.h>
#include "loadables.h"

extern int bashos_basenc_run (WORD_LIST *list, const char *name, int fixed);
extern int bashos_basenc_base32;

int
base32_builtin (WORD_LIST *list)
{
  return bashos_basenc_run (list, "base32", bashos_basenc_base32);
}

char *base32_doc[] = {
  "Encode or decode RFC 4648 base32.",
  "",
  "-d decodes, -i skips characters outside the alphabet, and -w COLS wraps",
  "encoded lines (76 by default, 0 for none). Reads FILE, or standard input.",
  (char *) NULL
};

struct builtin base32_struct = {
  "base32", base32_builtin, BUILTIN_ENABLED, base32_doc,
  "base32 [-di] [-w COLS] [FILE]", 0
};
