/* SPDX-License-Identifier: MIT */
/* ypdomainname: hostname under another name, see hostname.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_hostname_as (WORD_LIST *list, const char *self, int kind);

int
ypdomainname_builtin (WORD_LIST *list)
{
    return bashos_hostname_as (list, "ypdomainname", 'y');
}

char *ypdomainname_doc[] = {
    "Show or set the NIS domain of the system.",
    "",
    "Without a NAME, print the domain; it is an error when none is set.",
    "With a NAME, or with -F FILE the first line of FILE that is no comment, set",
    "it, which needs privilege and lasts until the next start of the system.",
    "",
    "The other options are those of hostname.",
    "",
    "Exit status: 0, 1 for an error, 255 for wrong use.",
    (char *) NULL
};

struct builtin ypdomainname_struct = {
    "ypdomainname", ypdomainname_builtin, BUILTIN_ENABLED, ypdomainname_doc, "ypdomainname [-b] [NAME | -F FILE]", 0
};
