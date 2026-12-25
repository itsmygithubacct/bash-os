/* SPDX-License-Identifier: MIT */
/* red: ed -r under its own name, see ed.c. */
#include <config.h>
#include "loadables.h"

extern int ed_builtin (WORD_LIST *);
extern char *this_command_name;

int
red_builtin (WORD_LIST *list)
{
    WORD_DESC restricted = { .word = (char *) "-r" };
    WORD_LIST call = { .word = &restricted, .next = list };
    char *saved = this_command_name;
    /* Its messages are those of ed, as with the program. */
    this_command_name = (char *) "ed";
    int rc = ed_builtin (&call);
    this_command_name = saved;
    return rc;
}

char *red_doc[] = {
    "Edit text files of the current folder by lines, without shell commands.",
    "",
    "The options and commands are those of ed (see `help ed').",
    (char *) NULL
};

struct builtin red_struct = {
    "red", red_builtin, BUILTIN_ENABLED, red_doc, "red [-EGlqsv] [-p PROMPT] [--strip-trailing-cr] [[+LINE] FILE]", 0
};
