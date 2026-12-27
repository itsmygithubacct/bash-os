/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msggrep_doc[];
int
msggrep_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msggrep", "[OPTION] [INPUTFILE]", msggrep_doc[0]);
}

char *msggrep_doc[] = {"Select messages by pattern or source location.", NULL};
struct builtin msggrep_struct = {
    "msggrep", msggrep_builtin, BUILTIN_ENABLED, msggrep_doc,
    "msggrep [OPTION] [INPUTFILE]", 0
};
