/* SPDX-License-Identifier: MIT */
/* NAME --help of a command that shows the text of `help NAME' as it is. */
#ifndef BASHOS_DOC_HELP_H
#define BASHOS_DOC_HELP_H

#include <stdio.h>

#include "loadables.h"

/* Show it. A text that could not be written, as on a full disk, is an error. */
static inline int
bos_doc_help (char *const *doc)
{
    for (; *doc; doc++)
        puts (*doc);
    return sh_chkwrite (EXECUTION_SUCCESS);
}
#endif
