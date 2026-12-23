/* SPDX-License-Identifier: MIT */
/* dnsdomainname: hostname under another name, see hostname.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_hostname_as (WORD_LIST *list, const char *self, int kind);

int
dnsdomainname_builtin (WORD_LIST *list)
{
    return bashos_hostname_as (list, "dnsdomainname", 'd');
}

char *dnsdomainname_doc[] = {
    "Show the DNS domain of the system.",
    "",
    "The domain is what follows the first dot of the full name that the resolver",
    "has for the host name. It is set in /etc/hosts or in the DNS, not here.",
    "",
    "The options are those of hostname, without the ones that set a name.",
    "",
    "Exit status: 0, 1 when the name is not found, 255 for wrong use.",
    (char *) NULL
};

struct builtin dnsdomainname_struct = {
    "dnsdomainname", dnsdomainname_builtin, BUILTIN_ENABLED, dnsdomainname_doc, "dnsdomainname [-a | -A | -d | -f | -i | -I | -s | -y]", 0
};
