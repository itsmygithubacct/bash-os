/* SPDX-License-Identifier: MIT */
/* dir: ls with other defaults, see ls.c. */
#include <config.h>
#include "loadables.h"

extern int bashos_ls_as_dir (WORD_LIST *list, int longer);

int
dir_builtin (WORD_LIST *list)
{
    return bashos_ls_as_dir (list, 0);
}

char *dir_doc[] = {
    "List directories in columns, with escapes for odd characters.",
    "",
    "The same as `ls -C -b', on a terminal and elsewhere. All options of ls can",
    "be given (see `help ls') and go before these defaults.",
    "",
    "Exit status: 0, 1 for a minor problem, 2 for a serious one.",
    (char *) NULL
};

struct builtin dir_struct = {
    "dir", dir_builtin, BUILTIN_ENABLED, dir_doc, "dir [OPTION]... [FILE]...", 0
};
