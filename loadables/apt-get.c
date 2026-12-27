/* SPDX-License-Identifier: MIT */
#include "loadables.h"

extern int apt_builtin (WORD_LIST *);

int
apt_get_builtin (WORD_LIST *list)
{
    return apt_builtin (list);
}

char *apt_get_doc[] = { "Retrieve packages and manage installations.", (char *) NULL };
struct builtin apt_get_struct = {
    "apt-get", apt_get_builtin, BUILTIN_ENABLED, apt_get_doc,
    "apt-get [OPTION]... COMMAND [ARG]...", 0
};
