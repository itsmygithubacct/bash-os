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

#include "odb.h"

/* Name every object ROOTS reaches that STOP does not: what one end must
   send the other, given what the other says it already has. The ids are
   returned in the order the walk found them, for the caller to free.
   Returns 0, or -1. The first object that is not here is named in MISSING,
   when asked, and leaves that empty otherwise. */
int bgit_reachable_objects (bgit_odb *odb, const char *const *roots,
                            size_t n_roots, const char *const *stop,
                            size_t n_stop, char (**ids)[41], size_t *n_ids,
                            char missing[41]);

/* Whether all that ROOTS reach is here; what STOP reaches is taken to be.
   Returns 1, 0 with the first one MISSING, or -1. A submodule's commit is not
   looked for, nor what lies behind the end of a shallow history. */
int bgit_connected (bgit_odb *odb, const char *const *roots, size_t n_roots,
                    const char *const *stop, size_t n_stop, char missing[41]);

#endif /* BASH_OS_GIT_TRANSPORT_H */
