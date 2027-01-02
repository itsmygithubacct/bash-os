/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_GROW_ARRAY_H
#define BASHOS_GROW_ARRAY_H

#include "runtime.h"
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>

/* Double a full array, starting with eight elements. SLOT points to its
   base pointer. CAP counts elements of WIDTH bytes, excluding any EXTRA
   bytes after the array. On failure both the pointer and capacity stay put. */
BOS_SHARED int bos_grow_array (void *slot, size_t *cap, size_t width, size_t extra);
BOS_SHARED int bos_grow_list (void *slot, int *cap, size_t width);

#ifdef BOS_BODIES
BOS_SHARED int
bos_grow_array (void *slot, size_t *cap, size_t width, size_t extra)
{
    typedef void *__attribute__ ((may_alias)) pointer;
    pointer *p = slot;
    size_t n = *cap ? *cap * 2 : 8;
    size_t bytes;
    if (!width || n <= *cap || __builtin_mul_overflow (n, width, &bytes)
        || __builtin_add_overflow (bytes, extra, &bytes) || bytes > PTRDIFF_MAX)
    {
        errno = ENOMEM;
        return -1;
    }
    void *next = realloc (*p, bytes);
    if (!next) return -1;
    *p = next;
    *cap = n;
    return 0;
}

BOS_SHARED int
bos_grow_list (void *slot, int *cap, size_t width)
{
    size_t n = (size_t) *cap;
    if (n > INT_MAX / 2) { errno = ENOMEM; return -1; }
    if (bos_grow_array (slot, &n, width, 0) < 0) return -1;
    *cap = (int) n;
    return 0;
}
#endif
#endif
