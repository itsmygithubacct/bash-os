/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"

extern int bos_gpg_run (WORD_LIST *, int);

int
gpgv_builtin (WORD_LIST *list)
{
    return bos_gpg_run (list, 1);
}

char *gpgv_doc[] = { "Check OpenPGP signatures with a trusted keyring.", NULL };
