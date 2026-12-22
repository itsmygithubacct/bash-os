/* SPDX-License-Identifier: MIT */
/* runuser: root's su, without a check of the account and with -u. The work
   is in su.c. */
#include <config.h>
#include "loadables.h"

extern int bsu_runuser (WORD_LIST *list);

int
runuser_builtin (WORD_LIST *list)
{
    return bsu_runuser (list);
}

char *runuser_doc[] = {
    "As root, run a program or a shell as another user.",
    "",
    "With -u, run PROGRAM without a shell. Else start a shell as su does.",
    "",
    "Options:",
    "  -u, --user USER           run PROGRAM as USER",
    "  -, -l, --login            a login shell in the home directory of USER",
    "  -c, --command CMD         the shell runs CMD, in a session of its own",
    "      --session-command CMD  the same, but keep the terminal",
    "  -s, --shell SHELL         run SHELL instead of the user's own",
    "  -f, --fast                pass -f to the shell",
    "  -m, -p, --preserve-environment  keep HOME, SHELL, USER and LOGNAME",
    "  -w, --whitelist-environment LIST  with -l, keep these variables too",
    "  -g, --group GROUP         the primary group",
    "  -G, --supp-group GROUP    another group; without -g, the first one",
    "                            is the primary group",
    "  -P, --pty                 give the program a new terminal",
    "  -T, --no-pty              undo -P",
    "  -h, --help                show this help",
    "  -V, --version             show the version",
    "",
    "Exit Status:",
    "That of the program or the shell, or 1 for an error.",
    (char *) NULL
};

struct builtin runuser_struct = {
    "runuser", runuser_builtin, BUILTIN_ENABLED, runuser_doc,
    "runuser -u USER [--] PROGRAM [ARGUMENT]... | runuser [OPTION]... [-] [USER [ARGUMENT]...]", 0
};
