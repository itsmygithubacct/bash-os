/* SPDX-License-Identifier: MIT */
/* unix2dos: line ends of DOS, see dos2unix.c. */
#include <config.h>
#include "loadables.h"

extern int bos_dos2unix_run (WORD_LIST *list, const char *name, int to_unix, int mac);

int
unix2dos_builtin (WORD_LIST *list)
{
    return bos_dos2unix_run (list, "unix2dos", 0, 0);
}

char *unix2dos_doc[] = {
    "Change the line ends of text files from Unix (LF) to DOS (CR LF).",
    "",
    "Each FILE is changed in place, and without one standard input is written to",
    "standard output. The options are those of dos2unix (see `help dos2unix'),",
    "and all of them are in the output of `unix2dos --help'.",
    (char *) NULL
};

struct builtin unix2dos_struct = {
    "unix2dos", unix2dos_builtin, BUILTIN_ENABLED, unix2dos_doc,
    "unix2dos [OPTION]... [FILE]... [-n INFILE OUTFILE]...", 0
};
