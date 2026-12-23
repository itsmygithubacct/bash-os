/* SPDX-License-Identifier: MIT */
/* _git/idset.h — a set of object ids, asked in constant time.
 *
 * Walking what a history reaches asks of every id it meets whether it has
 * been met before, hundreds of thousands of times over. The ids stay in the
 * order they were added and each has a byte for the caller's own marks.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_IDSET_H
#define BASH_OS_GIT_IDSET_H

#include <stddef.h>

typedef struct {
    unsigned char (*ids)[20];
    unsigned char *marks;
    size_t n, cap;
    size_t *slots;           /* which id, plus one; 0 when empty */
    size_t n_slots;          /* a power of two, or none yet */
} bgit_idset;

/* Where ID is in the set, or -1. */
long bgit_idset_find (const bgit_idset *set, const unsigned char id[20]);

/* The same, adding it when it is not there; *IS_NEW says which it was. Returns
   its place, or -1 without memory. */
long bgit_idset_add (bgit_idset *set, const unsigned char id[20], int *is_new);

void bgit_idset_release (bgit_idset *set);

#endif /* BASH_OS_GIT_IDSET_H */
