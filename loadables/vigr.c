/* SPDX-License-Identifier: MIT */
/* vigr: see useradd.c, which does the work. */
#include <config.h>
#include "loadables.h"

extern int bos_accounts (const char *, WORD_LIST *);

int
vigr_builtin (WORD_LIST *list)
{
    return bos_accounts ("vigr", list);
}

char *vigr_doc[] = {
    "Edit /etc/group while it is locked.",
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

struct builtin vigr_struct = {
    "vigr", vigr_builtin, BUILTIN_ENABLED, vigr_doc,
    "vigr [-gpqs] [-R DIR]", 0
};
