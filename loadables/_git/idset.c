/* SPDX-License-Identifier: MIT */
/* _git/idset.c — a set of object ids, asked in constant time.
 *
 * An open table over the ids: a SHA-1 is as good as random already, so its
 * first bytes are the hash.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "idset.h"

/* The slot ID is in, or the empty one where it would go. */
static size_t
bgit_idset_slot (const bgit_idset *set, const unsigned char id[20])
{
    size_t slot;
    memcpy (&slot, id, sizeof slot);
    slot &= set->n_slots - 1;
    while (set->slots[slot] && memcmp (set->ids[set->slots[slot] - 1], id, 20))
        slot = (slot + 1) & (set->n_slots - 1);
    return slot;
}

long
bgit_idset_find (const bgit_idset *set, const unsigned char id[20])
{
    return set->n_slots ? (long) set->slots[bgit_idset_slot (set, id)] - 1 : -1;
}

/* Room for one more, the table at least twice what it holds. */
static int
bgit_idset_room (bgit_idset *set)
{
    if (set->n == set->cap) {
        size_t next = set->cap ? set->cap * 2 : 128;
        if (next > SIZE_MAX / sizeof *set->ids) return -1;
        void *ids = realloc (set->ids, next * sizeof *set->ids);
        if (!ids) return -1;
        set->ids = ids;
        unsigned char *marks = realloc (set->marks, next);
        if (!marks) return -1;
        set->marks = marks;
        set->cap = next;
    }
    if (set->n_slots >= (set->n + 1) * 2) return 0;
    size_t want = set->n_slots ? set->n_slots * 2 : 256;
    size_t *slots = calloc (want, sizeof *slots);
    if (!slots) return -1;
    free (set->slots);
    set->slots = slots;
    set->n_slots = want;
    for (size_t i = 0; i < set->n; i++)
        slots[bgit_idset_slot (set, set->ids[i])] = i + 1;
    return 0;
}

long
bgit_idset_add (bgit_idset *set, const unsigned char id[20], int *is_new)
{
    if (bgit_idset_room (set) < 0) return -1;
    size_t slot = bgit_idset_slot (set, id);
    if (is_new) *is_new = !set->slots[slot];
    if (!set->slots[slot]) {
        memcpy (set->ids[set->n], id, 20);
        set->marks[set->n] = 0;
        set->slots[slot] = ++set->n;
    }
    return (long) set->slots[slot] - 1;
}

void
bgit_idset_release (bgit_idset *set)
{
    free (set->ids);
    free (set->marks);
    free (set->slots);
    memset (set, 0, sizeof *set);
}
