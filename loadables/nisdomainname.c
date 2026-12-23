/* SPDX-License-Identifier: MIT */
/* nisdomainname: hostname under another name, see hostname.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_hostname_as (WORD_LIST *list, const char *self, int kind);

int
nisdomainname_builtin (WORD_LIST *list)
{
    return bashos_hostname_as (list, "nisdomainname", 'y');
}

char *nisdomainname_doc[] = {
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

struct builtin nisdomainname_struct = {
    "nisdomainname", nisdomainname_builtin, BUILTIN_ENABLED, nisdomainname_doc, "nisdomainname [-b] [NAME | -F FILE]", 0
};
