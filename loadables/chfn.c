/* SPDX-License-Identifier: MIT */
/* chfn: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
chfn_builtin (WORD_LIST *list)
{
    return bos_accounts ("chfn", list);
}

char *chfn_doc[] = {
    "Change the name and the telephone numbers of an account: your own, or as root",
    "those of LOGIN. Without an option for a value, ask for each of them.",
    "",
    "  -f, --full-name NAME       the name",
    "  -h, --home-phone NUMBER    the telephone number at home",
    "  -o, --other TEXT           what else is to be kept there (only root)",
    "  -r, --room ROOM            the room number",
    "  -R, --root DIR             work in DIR as the root directory",
    "  -u, --help                 show this help",
    "  -w, --work-phone NUMBER    the telephone number at work",
    "",
    "Except for root, CHFN_RESTRICT in /etc/login.defs names the values that may be",
    "changed, and the service `passwd serve' makes the change after it has asked for",
    "your password.",
    (char *) NULL
};

struct builtin chfn_struct = {
    "chfn", chfn_builtin, BUILTIN_ENABLED, chfn_doc,
    "chfn [-f NAME] [-r ROOM] [-w NUMBER] [-h NUMBER] [-o TEXT] [-R DIR] [LOGIN]", 0
};
