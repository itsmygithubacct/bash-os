/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *msgexec_doc[];
int
msgexec_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "msgexec", "[OPTION] COMMAND [COMMAND-OPTION]", msgexec_doc[0]);
}

char *msgexec_doc[] = {"Run a command for each translation.", NULL};
struct builtin msgexec_struct = {
    "msgexec", msgexec_builtin, BUILTIN_ENABLED, msgexec_doc,
    "msgexec [OPTION] COMMAND [COMMAND-OPTION]", 0
};
