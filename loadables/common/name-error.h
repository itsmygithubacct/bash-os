/* SPDX-License-Identifier: MIT */
/* GNU coreutils' "NAME: reason" diagnostic for a file operand: the name is
   quoted only when it would be unclear bare (bos_quotef). Include
   loadables.h first, for builtin_error. */
#ifndef BASHOS_NAME_ERROR_H
#define BASHOS_NAME_ERROR_H

#include <string.h>

#include "gnu-quote.h"

/* ERR is an errno value. */
static inline void
bos_name_error (const char *name, int err)
{
    char *q = bos_quotef (name);

    builtin_error ("%s: %s", q ? q : name, strerror (err));
    free (q);
}

#endif
