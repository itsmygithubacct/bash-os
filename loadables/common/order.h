/* SPDX-License-Identifier: MIT */
/* Orders for qsort and bsearch. */
#ifndef BASHOS_ORDER_H
#define BASHOS_ORDER_H

#include "runtime.h"
#include <stdint.h>
#include <string.h>

BOS_SHARED int bos_by_string (const void *a, const void *b);   /* char *, by bytes */
BOS_SHARED int bos_by_int (const void *a, const void *b);      /* int, pid_t */
BOS_SHARED int bos_by_uint64 (const void *a, const void *b);

#ifdef BOS_BODIES
BOS_SHARED int
bos_by_string (const void *a, const void *b)
{
    return strcmp (*(const char *const *) a, *(const char *const *) b);
}

BOS_SHARED int
bos_by_int (const void *a, const void *b)
{
    int x = *(const int *) a, y = *(const int *) b;
    return (x > y) - (x < y);
}

BOS_SHARED int
bos_by_uint64 (const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *) a, y = *(const uint64_t *) b;
    return (x > y) - (x < y);
}
#endif

#endif
