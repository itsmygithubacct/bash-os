/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bos_debconf (WORD_LIST *);

int
dpkg_reconfigure_builtin (WORD_LIST *list)
{
    return bos_debconf (list);
}

char *dpkg_reconfigure_doc[] = { "Run the configuration scripts of installed packages again.", NULL };
struct builtin dpkg_reconfigure_struct = {
    "dpkg-reconfigure", dpkg_reconfigure_builtin, BUILTIN_ENABLED, dpkg_reconfigure_doc,
    "dpkg-reconfigure [options] packages", 0
};
