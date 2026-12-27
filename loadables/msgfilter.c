/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msgfilter_doc[];
int
msgfilter_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msgfilter", "[OPTION] FILTER [FILTER-OPTION]", msgfilter_doc[0]);
}

char *msgfilter_doc[] = {"Transform translations through a filter.", NULL};
struct builtin msgfilter_struct = {
    "msgfilter", msgfilter_builtin, BUILTIN_ENABLED, msgfilter_doc,
    "msgfilter [OPTION] FILTER [FILTER-OPTION]", 0
};
