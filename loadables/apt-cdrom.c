/* SPDX-License-Identifier: MIT */
#include "loadables.h"

extern int apt_builtin (WORD_LIST *);

int
apt_cdrom_builtin (WORD_LIST *list)
{
    return apt_builtin (list);
}

char *apt_cdrom_doc[] = { "Inspect APT optical media options.", (char *) NULL };
struct builtin apt_cdrom_struct = {
    "apt-cdrom", apt_cdrom_builtin, BUILTIN_ENABLED, apt_cdrom_doc,
    "apt-cdrom [OPTION]... COMMAND [ARG]...", 0
};
