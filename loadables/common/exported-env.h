/* SPDX-License-Identifier: MIT */
/* The value that a program started now would find for NAME in its
   environment, or NULL. A plain shell variable is not seen by programs, and
   so not by a builtin that stands in for one. */
#ifndef BASHOS_EXPORTED_ENV_H
#define BASHOS_EXPORTED_ENV_H

#include <string.h>

static inline const char *
bos_exported (const char *name)
{
    size_t n = strlen (name);
    maybe_make_export_env ();
    for (char **e = export_env; e && *e; e++)
        if (!strncmp (*e, name, n) && (*e)[n] == '=')
            return *e + n + 1;
    return NULL;
}
#endif
