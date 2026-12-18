/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "base-n.h"

int basenc_builtin(WORD_LIST *list) { return bn_main(list, 0); }

char *basenc_doc[] = {
    "Encode or decode Base64, Base32, hexadecimal, bit strings or Z85.",
    "Use -d to decode, -i to ignore garbage and -w0 to disable wrapping.", NULL
};
struct builtin basenc_struct = {
    "basenc", basenc_builtin, BUILTIN_ENABLED, basenc_doc,
    "basenc ENCODING [-di] [-w COLS] [FILE]", 0
};
