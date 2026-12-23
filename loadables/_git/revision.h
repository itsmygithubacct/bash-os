/* SPDX-License-Identifier: MIT */
/* _git/revision.h — revision syntax: what a user may write instead of an id.
 *
 * Supported here, as gitrevisions(7) describes them:
 *   <id>            a full object id or a unique abbreviation
 *   <ref>           HEAD, a branch or tag name, or a full ref path
 *   <rev>^          the first parent; ^<n> the nth; ^0 the commit itself
 *   <rev>~          the first parent; ~<n> n first-parent steps back
 *   <rev>^{}        a tag peeled to what it points at
 *   <rev>^{<type>}  peeled to that type: commit, tree, blob or tag
 *   <rev>@{<n>}     the nth previous value of that ref, from its reflog
 *   <rev>:<path>    what that path held in that revision; <rev>: its tree
 *
 * Suffixes chain, left to right, as git applies them.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_REVISION_H
#define BASH_OS_GIT_REVISION_H

#include <stddef.h>

#include "idset.h"
#include "odb.h"
#include "repo.h"

/* The parents a commit may have before we stop counting. */
#define BGIT_MAX_PARENTS 1024

/* Resolve SPEC to an object id. With SYMREF, the ref name the base resolved
   through is returned there (malloc'd; NULL when the base was an id).
   Returns 0, or -1 without a message, so each command can word its own. */
int bgit_rev_parse (const bgit_repo *repo, bgit_odb *odb, const char *spec,
                    char out[41], char **symref);

/* What a commit says of itself that a walk over a history asks for: its tree,
   its parents, and when it was committed. Read once and kept with the store,
   since a walk asks for the same commit several times over. */
typedef struct {
    unsigned char id[20];
    unsigned char tree[20];
    int has_tree;                    /* the first line did name one */
    int n_parents;
    unsigned char (*parents)[20];
    long long date;                  /* in seconds; 0 when it says none */
} bgit_commit_facts;

/* The facts of the commit SHA, or NULL when it cannot be read or is no
   commit. They stay good until the store is released or another commit is
   asked for. */
const bgit_commit_facts *bgit_commit_get (bgit_odb *odb,
                                          const unsigned char sha[20]);

/* Whether a shallow history ends with this commit. It has parents, but they are
   no part of the history: the facts above name none. */
int bgit_commit_ends (bgit_odb *odb, const char *sha);

/* All commits a shallow history ends with: none in a whole one. SET puts others
   in their place, for this store only; WRITE puts them into the file, which
   goes away with the last of them. Both return 0, or -1; WRITE says why. */
const bgit_idset *bgit_odb_ends (bgit_odb *odb);
int bgit_odb_ends_set (bgit_odb *odb, const bgit_idset *ends);
int bgit_odb_ends_write (bgit_odb *odb);

/* Let go of all of them. */
void bgit_commits_forget (bgit_odb *odb);

/* A commit's parent ids, in order. Returns how many, or -1. */
int bgit_commit_parents (bgit_odb *odb, const char *sha,
                         char parents[][41], int max);

/* A commit's tree id. Returns 0, or -1. */
int bgit_commit_tree (bgit_odb *odb, const char *sha, char out[41]);

/* Follow tags until the object is of type WANT. With WANT as BGIT_UNKNOWN,
   peel exactly one tag, which is what ^{} means. Returns 0, or -1. */
int bgit_peel_to_type (bgit_odb *odb, const char *sha, enum bgit_type want,
                       char out[41]);

/* What kind of object SHA is. Returns 0, or -1. */
int bgit_object_type (bgit_odb *odb, const char *sha, enum bgit_type *type);

#endif /* BASH_OS_GIT_REVISION_H */
