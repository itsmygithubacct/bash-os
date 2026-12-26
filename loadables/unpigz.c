/* SPDX-License-Identifier: MIT */
/* unpigz is pigz -d. The work is in pigz.c. */
#include <config.h>
#include "loadables.h"

extern int pigz_builtin (WORD_LIST *list);

int
unpigz_builtin (WORD_LIST *list)
{
    return pigz_builtin (list);
}

char *unpigz_doc[] = {
    "Expand each FILE that gzip, pigz, zlib or compress has made, or a zip archive",
    "with one file. The options are those of pigz.",
    "",
    "Exit Status:",
    "0; 1 if a file was left out; the number of the error if one ends the command.",
    (char *) NULL
};

struct builtin unpigz_struct = {
    "unpigz", unpigz_builtin, BUILTIN_ENABLED, unpigz_doc, "unpigz [-cfhklNqrtv] [FILE...]", 0
};
