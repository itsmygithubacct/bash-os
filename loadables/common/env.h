/* SPDX-License-Identifier: MIT */
/* A variable of the environment that may be unset or empty. */
#ifndef BASHOS_ENV_H
#define BASHOS_ENV_H

#include <stdlib.h>

/* The value of NAME, or OTHERWISE. */
static inline const char *
bos_env (const char *name, const char *otherwise)
{
    const char *value = getenv (name);
    return value && *value ? value : otherwise;
}

/* The value of NAME or else of SECOND, or OTHERWISE. OTHERWISE must not come
   from getenv or these functions: the shell keeps the value of a variable that
   was set for one command in a single buffer. */
static inline const char *
bos_env2 (const char *name, const char *second, const char *otherwise)
{
    const char *value = bos_env (name, NULL);
    return value ? value : bos_env (second, otherwise);
}

#endif
