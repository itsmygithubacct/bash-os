/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "base-n.h"

int base32_builtin(WORD_LIST *list) { return bn_main(list, 1); }

char *base32_doc[] = {
    "Encode or decode Base32.",
    "Use -d to decode, -i to ignore garbage and -w0 to disable wrapping.", NULL
};
struct builtin base32_struct = {
    "base32", base32_builtin, BUILTIN_ENABLED, base32_doc,
    "base32 [-di] [-w COLS] [FILE]", 0
};
