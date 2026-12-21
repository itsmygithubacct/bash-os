/* SPDX-License-Identifier: MIT */
/* hd is hexdump with the canonical layout as its default. The work is in hexdump.c. */
#include <config.h>
#include "loadables.h"

extern int hexdump_builtin(WORD_LIST *list);

int hd_builtin(WORD_LIST *list)
{
    return hexdump_builtin(list);
}

char *hd_doc[] = {
    "Show the bytes of files as hexadecimal beside their text.",
    "The same as hexdump -C. With no FILE, read standard input.",
    "An option that selects another layout still uses that layout.",
    (char *)NULL
};

struct builtin hd_struct = {
    "hd", hd_builtin, BUILTIN_ENABLED, hd_doc,
    "hd [options] [FILE...]", 0
};
