/* SPDX-License-Identifier: MIT */
/* unix2mac: line ends of old Macs, see dos2unix.c. */
#include <config.h>
#include "loadables.h"

extern int bos_dos2unix_run (WORD_LIST *list, const char *name, int to_unix, int mac);

int
unix2mac_builtin (WORD_LIST *list)
{
    return bos_dos2unix_run (list, "unix2mac", 0, 1);
}

char *unix2mac_doc[] = {
    "Change the line ends of text files from Unix (LF) to old Macs (CR).",
    "",
    "Each FILE is changed in place, and without one standard input is written to",
    "standard output. The options are those of dos2unix (see `help dos2unix'),",
    "and all of them are in the output of `unix2mac --help'.",
    (char *) NULL
};

struct builtin unix2mac_struct = {
    "unix2mac", unix2mac_builtin, BUILTIN_ENABLED, unix2mac_doc,
    "unix2mac [OPTION]... [FILE]... [-n INFILE OUTFILE]...", 0
};
