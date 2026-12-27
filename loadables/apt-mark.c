/* SPDX-License-Identifier: MIT */
#include "loadables.h"

extern int apt_builtin (WORD_LIST *);

int
apt_mark_builtin (WORD_LIST *list)
{
    return apt_builtin (list);
}

char *apt_mark_doc[] = { "Inspect and change package selections.", (char *) NULL };
struct builtin apt_mark_struct = {
    "apt-mark", apt_mark_builtin, BUILTIN_ENABLED, apt_mark_doc,
    "apt-mark [OPTION]... COMMAND [ARG]...", 0
};
