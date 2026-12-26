/* SPDX-License-Identifier: MIT */
/* mac2unix: line ends of old Macs to Unix, see dos2unix.c. */
#include <config.h>
#include "loadables.h"

extern int bos_dos2unix_run (WORD_LIST *list, const char *name, int to_unix, int mac);

int
mac2unix_builtin (WORD_LIST *list)
{
    return bos_dos2unix_run (list, "mac2unix", 1, 1);
}

char *mac2unix_doc[] = {
    "Change the line ends of text files from old Macs (CR) to Unix (LF).",
    "",
    "Each FILE is changed in place, and without one standard input is written to",
    "standard output. The options are those of dos2unix (see `help dos2unix'),",
    "and all of them are in the output of `mac2unix --help'.",
    (char *) NULL
};

struct builtin mac2unix_struct = {
    "mac2unix", mac2unix_builtin, BUILTIN_ENABLED, mac2unix_doc,
    "mac2unix [OPTION]... [FILE]... [-n INFILE OUTFILE]...", 0
};
