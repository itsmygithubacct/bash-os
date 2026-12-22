/* SPDX-License-Identifier: MIT */
/* chsh: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
chsh_builtin (WORD_LIST *list)
{
    return bos_accounts ("chsh", list);
}

char *chsh_doc[] = {
    "Change the login shell of an account: your own, or as root that of LOGIN.",
    "Without -s, show the present shell and ask for the new one.",
    "",
    "  -h, --help          show this help",
    "  -R, --root DIR      work in DIR as the root directory",
    "  -s, --shell SHELL   the new shell; empty for the usual one of the system",
    "",
    "Except for root, the shell has to be in /etc/shells, the old one too, and the",
    "change is made by the service `passwd serve', which asks for your password.",
    (char *) NULL
};

struct builtin chsh_struct = {
    "chsh", chsh_builtin, BUILTIN_ENABLED, chsh_doc,
    "chsh [-s SHELL] [-R DIR] [LOGIN]", 0
};
