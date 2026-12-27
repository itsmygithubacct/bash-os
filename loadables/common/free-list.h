/* SPDX-License-Identifier: MIT */
/* Free an array and what its elements point to. */
#ifndef BASHOS_FREE_LIST_H
#define BASHOS_FREE_LIST_H

#include "runtime.h"
#include <stdlib.h>
#include <sys/types.h>

/* LIST is an array of N pointers, or NULL with an N of 0. */
BOS_SHARED void bos_free_list (void *list, ssize_t n);

#ifdef BOS_BODIES
BOS_SHARED void
bos_free_list (void *list, ssize_t n)
{
    typedef void *__attribute__ ((may_alias)) pointer;
    pointer *p = list;
    for (ssize_t i = 0; i < n; i++)
        free (p[i]);
    free (list);
}
#endif

#endif
