/* SPDX-License-Identifier: MIT */
/* which: show the files that PATH leads to for command names. */
#include <config.h>
#include "loadables.h"
#include "which-files.h"

int
which_builtin (WORD_LIST *list)
{
    return wh_run (list, "which");
}

char *which_doc[] = {
    "Show the program file that each command NAME leads to.",
    "",
    "The directories in PATH are searched for a file that you can execute. Shell",
    "builtins, functions and aliases are not looked at; `type' shows those.",
    "",
    "Options:",
    "  -a   show every match in PATH and not only the first",
    "  -s   write nothing and only set the exit status",
    "",
    "Exit Status:",
    "0 when every NAME was found, 1 when one was not, 2 for a wrong option.",
    (char *) NULL
};

struct builtin which_struct = {
    "which", which_builtin, BUILTIN_ENABLED, which_doc,
    "which [-as] NAME...", 0
};
