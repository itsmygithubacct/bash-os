/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include "loadables.h"

extern int bos_debconf (WORD_LIST *);

int
debconf_apt_progress_builtin (WORD_LIST *list)
{
    return bos_debconf (list);
}

char *debconf_apt_progress_doc[] = { "Report package manager progress to a debconf frontend.", NULL };
struct builtin debconf_apt_progress_struct = {
    "debconf-apt-progress", debconf_apt_progress_builtin, BUILTIN_ENABLED, debconf_apt_progress_doc,
    "debconf-apt-progress [options] [--] command [args]", 0
};
