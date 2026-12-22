/* SPDX-License-Identifier: MIT */
/* pidwait: wait for processes, chosen as pgrep does (pgrep.c). */
#include <config.h>
#include "loadables.h"

extern int bp_dispatch (WORD_LIST *list, int mode);

int
pidwait_builtin (WORD_LIST *list)
{
    return bp_dispatch (list, 4);
}

char *pidwait_doc[] = {
    "Wait until processes chosen by name or other properties have ended.",
    "",
    "PATTERN is an extended regular expression for the name, or with -f for",
    "the command line. The options are those of pgrep, without the ones for",
    "its output, and:",
    "",
    "  -e, --echo   name each process before waiting",
    "  -c, --count  print how many matched",
    "",
    "Exit status: 0 when processes matched, 1 for none, 2 for wrong options,",
    "3 after a fatal error.",
    (char *) NULL
};

struct builtin pidwait_struct = {
    "pidwait", pidwait_builtin, BUILTIN_ENABLED, pidwait_doc,
    "pidwait [OPTION]... [PATTERN]", 0
};
