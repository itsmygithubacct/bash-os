/* SPDX-License-Identifier: MIT */
/* bzexe is gzexe with bzip2; see gzexe.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_gzexe (WORD_LIST *, const char *, char *, char **);

char *bzexe_doc[] = {
    "Compress programs with bzip2 so that they still run.",
    "",
    "FILE becomes a shell script that unpacks the program and runs it; the",
    "program as it was gets the name FILE~. The script needs mktemp, tail,",
    "bzip2, chmod and rm.",
    "",
    "Options:",
    "  -d          give the programs back their old form",
    "  --help      show this help",
    "  --version   show the version",
    "",
    "Exit status: 0, also when a FILE was left out with a message, or 1 when",
    "one is no file or could not be converted.",
    (char *) NULL
};

int
bzexe_builtin (WORD_LIST *list)
{
    return bashos_gzexe (list, "bzexe", "bzip2", bzexe_doc);
}

struct builtin bzexe_struct = {
    "bzexe", bzexe_builtin, BUILTIN_ENABLED, bzexe_doc, "bzexe [-d] FILE...", 0
};
