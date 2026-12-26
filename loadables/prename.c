/* SPDX-License-Identifier: MIT */
/* prename is another name of rename. The work is in rename.c. */
#include <config.h>
#include "loadables.h"

extern int rename_builtin (WORD_LIST *list);

int
prename_builtin (WORD_LIST *list)
{
    return rename_builtin (list);
}

char *prename_doc[] = {
    "Rename each FILE by a Perl expression. It is the same command as rename.",
    "",
    "Exit Status:",
    "0, also if a file was not renamed; 2 for wrong options or wrong code.",
    (char *) NULL
};

struct builtin prename_struct = {
    "prename", prename_builtin, BUILTIN_ENABLED, prename_doc, "prename [-vnfd0] [-u ENCODING] CODE|-e CODE [FILE]...", 0
};
