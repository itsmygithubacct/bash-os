/* SPDX-License-Identifier: MIT */
/* vipw: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
vipw_builtin (WORD_LIST *list)
{
    return bos_accounts ("vipw", list);
}

char *vipw_doc[] = {
    "Edit /etc/passwd while it is locked.",
    "The editor is $VISUAL, $EDITOR, sensible-editor or vi.",
    "",
    "  -g, --group                edit /etc/group",
    "  -h, --help                 show this help",
    "  -p, --passwd               edit /etc/passwd",
    "  -q, --quiet                do not say that nothing changed",
    "  -R, --root DIR             work in DIR as the root directory",
    "  -s, --shadow               edit the file with the passwords",
    (char *) NULL
};

struct builtin vipw_struct = {
    "vipw", vipw_builtin, BUILTIN_ENABLED, vipw_doc,
    "vipw [-gpqs] [-R DIR]", 0
};
