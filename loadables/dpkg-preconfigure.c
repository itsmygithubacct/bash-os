/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bos_debconf (WORD_LIST *);

int
dpkg_preconfigure_builtin (WORD_LIST *list)
{
    return bos_debconf (list);
}

char *dpkg_preconfigure_doc[] = { "Run configuration scripts from Debian package archives.", NULL };
struct builtin dpkg_preconfigure_struct = {
    "dpkg-preconfigure", dpkg_preconfigure_builtin, BUILTIN_ENABLED, dpkg_preconfigure_doc,
    "dpkg-preconfigure [options] [debs]", 0
};
