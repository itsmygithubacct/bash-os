/* SPDX-License-Identifier: MIT */
/* _git/packing.h — making a pack out of objects a store holds.
 *
 * Most of what goes into a new pack stands in an older one already,
 * compressed and with its deltas worked out. Those bytes are taken as they
 * are, after their checksum in the older pack's index has been compared;
 * only what is loose, or a delta against something that is not coming along,
 * is worked on. What the pack holds is the same either way.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_PACKING_H
#define BASH_OS_GIT_PACKING_H

#include <stddef.h>
#include <stdint.h>

#include "odb.h"
#include "pack.h"

/* How many of the objects before it a new one is held against, and how long
   a chain of deltas may grow: git's own defaults. */
#define BGIT_PACK_WINDOW 10
#define BGIT_PACK_DEPTH 50

typedef struct {
    /* What to pack: ids without repeats, and for each bgit_name_hash of where
       it was found, or NULL when that is not known. */
    bgit_odb *odb;
    char (*ids)[41];
    const uint32_t *names;
    size_t n;
    /* A delta may name its base by how far back it stands, which is shorter
       and what git writes into a pack of its own. Without it the base is
       named by its id, which every reader takes. */
    int ofs_ok;
    /* The pack, its last twenty bytes being CHECKSUM, and the entries an
       index is made from. Both are the caller's to free. */
    unsigned char *body;
    size_t len;
    struct bgit_pack_idx_entry *entries;
    unsigned char checksum[20];
    char checksum_hex[41];
    /* The object that could not be read, when that is what went wrong. */
    char failed[41];
} bgit_packing;

/* Returns 0, or -1 with nothing to free. Silent. */
int bgit_pack_make (bgit_packing *packing);

#endif /* BASH_OS_GIT_PACKING_H */
