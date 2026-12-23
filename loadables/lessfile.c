/* SPDX-License-Identifier: MIT */
/* lessfile is lesspipe with a file in place of the pipe; see lesspipe.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_lesspipe (WORD_LIST *, const char *);

char *lessfile_doc[] = {
    "Show what is in an archive or a compressed file, for less, by a file.",
    "",
    "Without arguments, print the commands that make less use lessfile; a",
    "login script can have the line  eval \"$(lessfile)\".",
    "",
    "With FILE, write what lesspipe would show into a new file in $TMPDIR, or",
    "in /tmp, and print its name. Nothing is printed, and no file stays, when",
    "less can show FILE itself.",
    "",
    "With FILE and SHOWN, as less calls it for LESSCLOSE, remove SHOWN if it",
    "has a name that lessfile gives: lessf and six letters or digits.",
    "",
    "Exit status: 0, or 1 when the new file cannot be made.",
    (char *) NULL
};

int
lessfile_builtin (WORD_LIST *list)
{
    CHECK_HELPOPT (list);
    return bashos_lesspipe (list, "lessfile");
}

struct builtin lessfile_struct = {
    "lessfile", lessfile_builtin, BUILTIN_ENABLED, lessfile_doc, "lessfile [FILE [SHOWN]]", 0
};
