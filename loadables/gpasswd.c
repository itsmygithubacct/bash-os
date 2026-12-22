/* SPDX-License-Identifier: MIT */
/* gpasswd: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
gpasswd_builtin (WORD_LIST *list)
{
    return bos_accounts ("gpasswd", list);
}

char *gpasswd_doc[] = {
    "Change the members or the password of a group.",
    "Without an option, ask for a new password. Administrators of the group may do",
    "everything but -A and -M.",
    "",
    "  -a, --add USER             add a member",
    "  -A, --administrators USER,...",
    "                             set the administrators",
    "  -d, --delete USER          remove a member",
    "  -h, --help                 show this help",
    "  -M, --members USER,...     set the members",
    "  -Q, --root DIR             work in DIR as the root directory",
    "  -r, --remove-password      no password",
    "  -R, --restrict             only members may use the group",
    "",
    "Only -A and -M go together.",
    (char *) NULL
};

struct builtin gpasswd_struct = {
    "gpasswd", gpasswd_builtin, BUILTIN_ENABLED, gpasswd_doc,
    "gpasswd [OPTION] GROUP", 0
};
