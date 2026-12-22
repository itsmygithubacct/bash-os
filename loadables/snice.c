/* SPDX-License-Identifier: MIT */
/* snice: change the priority of processes chosen as skill does (skill.c). */
#include <config.h>
#include "loadables.h"

extern int bashos_skill (WORD_LIST *list, int nice_mode);

int
snice_builtin (WORD_LIST *list)
{
    return bashos_skill (list, 1);
}

char *snice_doc[] = {
    "Change the priority of processes chosen by number, name, terminal or user.",
    "",
    "An EXPRESSION is a process number or a command name. The PRIORITY is +4",
    "unless one is given. It goes from +20, the slowest, to -20, the fastest.",
    "",
    "  -c, --command NAME  processes with this name",
    "  -p, --pid PID       this process",
    "  -t, --tty TTY       processes on this terminal",
    "  -u, --user USER     processes of this user",
    "      --ns PID        processes in the namespaces of this process",
    "      --nslist LIST   the namespaces that --ns compares",
    "  -i, --interactive   ask before each process",
    "  -n, --no-action     only print the numbers of the processes",
    "  -v, --verbose       show each process and what happened",
    (char *) NULL
};

struct builtin snice_struct = {
    "snice", snice_builtin, BUILTIN_ENABLED, snice_doc,
    "snice [+PRIORITY|-PRIORITY] [OPTION]... EXPRESSION", 0
};
