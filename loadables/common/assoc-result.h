/* SPDX-License-Identifier: MIT */
/* The results of a command: as an associative array of the shell for its option
   -V NAME, or as lines KEY=VALUE. */
#ifndef BASHOS_ASSOC_RESULT_H
#define BASHOS_ASSOC_RESULT_H

#include "runtime.h"
#include <stdio.h>

/* The associative array NAME, made or emptied. NULL after a message. */
BOS_SHARED SHELL_VAR *bos_assoc_result (const char *name);
/* Sets KEY in V, or prints KEY=VALUE if V is NULL. */
BOS_SHARED void bos_put_result (SHELL_VAR *v, const char *key, const char *value);

#ifdef BOS_BODIES
BOS_SHARED SHELL_VAR *
bos_assoc_result (const char *name)
{
    if (!valid_identifier ((char *) name)) {
        sh_invalidid ((char *) name);
        return NULL;
    }
    SHELL_VAR *v = find_or_make_array_variable ((char *) name, 3);
    if (!v || readonly_p (v) || noassign_p (v))
        return NULL;
    if (!assoc_p (v)) {
        builtin_error ("%s: not an associative array", name);
        return NULL;
    }
    if (invisible_p (v))
        VUNSETATTR (v, att_invisible);
    assoc_flush (assoc_cell (v));
    return v;
}

BOS_SHARED void
bos_put_result (SHELL_VAR *v, const char *key, const char *value)
{
    /* the array keeps the key, and frees it later */
    if (v)
        bind_assoc_variable (v, name_cell (v), savestring (key), (char *) value, ASS_FORCE);
    else
        printf ("%s=%s\n", key, value);
}
#endif

#endif
