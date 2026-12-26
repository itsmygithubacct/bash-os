/* SPDX-License-Identifier: MIT */
/* file-rename is another name of rename. The work is in rename.c. */
#include <config.h>
#include "loadables.h"

extern int rename_builtin (WORD_LIST *list);

int
file_rename_builtin (WORD_LIST *list)
{
    return rename_builtin (list);
}

char *file_rename_doc[] = {
    "Rename each FILE by a Perl expression. It is the same command as rename.",
    "",
    "Exit Status:",
    "0, also if a file was not renamed; 2 for wrong options or wrong code.",
    (char *) NULL
};

struct builtin file_rename_struct = {
    "file-rename", file_rename_builtin, BUILTIN_ENABLED, file_rename_doc, "file-rename [-vnfd0] [-u ENCODING] CODE|-e CODE [FILE]...", 0
};
