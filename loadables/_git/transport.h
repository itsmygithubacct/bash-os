/* SPDX-License-Identifier: MIT */
/* _git/transport.h — moving objects and refs between two repositories.
 *
 * What clone, fetch and push need when both ends are directories on this
 * machine: every object a set of commits reaches, copied into another
 * object store, and the refs that name them. Objects already at the far end
 * are not copied again, which is what makes a fetch cheap.
 *
 * Nothing here speaks a protocol; that is for the phase that follows.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_TRANSPORT_H
#define BASH_OS_GIT_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#include "idset.h"
#include "odb.h"

/* The path an object was found at, as git hashes one for packing: the last
   characters count most, so things whose names end alike come out alike. */
uint32_t bgit_name_hash (const char *path);

/* Name every object ROOTS reaches that STOP does not: what one end must
   send the other, given what the other says it already has. Something STOP
   reaches may still be named when that is only known deep in its history,
   which costs a few bytes and does no harm; nothing is ever left out that
   STOP does not reach. The ids are returned commits first, newest to oldest,
   then what they hold; NAMES, when asked for, has bgit_name_hash of where
   each was found. Both are the caller's to free. Blobs are not read: whoever
   sends them does that. Returns 0, or -1 with git's message said. With MISSING
   the first object that is not here is named there instead, files included,
   and the walk goes on without it; it is left empty when nothing is. */
int bgit_reachable_objects (bgit_odb *odb, const char *const *roots,
                            size_t n_roots, const char *const *stop,
                            size_t n_stop, char (**ids)[41],
                            uint32_t **names, size_t *n_ids,
                            char missing[41]);

/* What a partial clone leaves at the far end. Depths count from the tree of a
   commit, which is at 0; what is at DEPTH or below it stays away. */
struct bgit_filter {
    int no_blobs, by_size, by_depth;
    unsigned long long size;     /* files as large as this, or larger */
    unsigned long depth;
    unsigned kinds;              /* 1 << type for each one left out */
    int sparse;                  /* a "sparse:oid=" is in it, which is not done */
};

/* Read a filter as --filter names it. Returns 0, or -1 when it is none; the
   reason goes to WHY. */
int bgit_filter_read (const char *spec, struct bgit_filter *out, char *why, size_t whysz);

/* Whether FILTER leaves out a file or a tree at DEPTH. */
int bgit_filter_out (bgit_odb *odb, const struct bgit_filter *filter, const unsigned char id[20],
                     enum bgit_type type, unsigned long depth);

/* Where histories end besides the ends of this store: HELD for what the stops
   reach, FRESH for what the roots do. An end in OPENED is one no more: what lies
   behind it is wanted as a root is, its own files are there. Any of them may be
   NULL. */
struct bgit_cut {
    const bgit_idset *held, *fresh, *opened;
    const struct bgit_filter *filter;    /* what is not to be named, or NULL */
};

/* The same as bgit_reachable_objects for histories that are CUT short. */
int bgit_reachable_cut (bgit_odb *odb, const char *const *roots,
                        size_t n_roots, const char *const *stop,
                        size_t n_stop, const struct bgit_cut *cut,
                        char (**ids)[41], uint32_t **names, size_t *n_ids,
                        char missing[41]);

/* Whether all that ROOTS reach is here; what STOP reaches is taken to be.
   Returns 1, 0 with the first one MISSING, or -1. A submodule's commit is not
   looked for, nor what lies behind the end of a shallow history, nor in a partial
   clone what its far end keeps. CUT may be NULL. */
int bgit_connected (bgit_odb *odb, const char *const *roots, size_t n_roots,
                    const char *const *stop, size_t n_stop,
                    const struct bgit_cut *cut, char missing[41]);

/* What a fetch asks for that wants less than everything: so many commits down
   from what it wants, or from where its own history ends when RELATIVE; or
   the commits not older than SINCE and not reached by NOTS. */
enum { BGIT_DEPTH_ALL = 0x7fffffff };
struct bgit_deepen {
    int depth, relative, by_date;
    long long since;
    const char *const *nots;
    size_t n_nots;
    const char *const *tips;     /* what may be seen here, for RELATIVE */
    size_t n_tips;
};

/* What follows from that for one end that has the history THEIRS cuts short:
   the ENDS to tell it of, those of its own that are none any more (OPENED),
   and the two lists a walk needs. Without HOW, only the ends of this store
   count. Returns 0, 1 when no commit remains, or -1. */
struct bgit_shallow {
    bgit_idset held, fresh, ends, opened;
};
int bgit_shallow_plan (bgit_odb *odb, const char *const *wants, size_t n_wants,
                       const char *const *theirs, size_t n_theirs, const struct bgit_deepen *how,
                       struct bgit_shallow *out);
void bgit_shallow_release (struct bgit_shallow *plan);

/* Of the commits a walk from ROOTS comes to, those that STOP reaches as well go
   into OUT: all it has to be kept from. The history is only read as far as that
   takes. A commit that is not here is left out too. Returns 0, or -1. */
int bgit_commits_left_out (bgit_odb *odb, const char *const *roots,
                           size_t n_roots, const char *const *stop,
                           size_t n_stop, bgit_idset *out);

/* Give the objects directory INTO all that FROM holds, packs and loose
   objects as the files they are: by hard link, or as copies where a link
   cannot be made or COPY says so. ROOTS are what the new repository will name. Nothing is
   linked unless every file is whole and everything the roots reach is there.
   Returns 1 when it is done and everything is in INTO, 0 when it cannot be done
   this way (INTO may hold some of it then), or -1 with git's message said. */
int bgit_link_objects (bgit_odb *from, const char *into,
                       const char *const *roots, size_t n_roots, int copy);

#endif /* BASH_OS_GIT_TRANSPORT_H */
