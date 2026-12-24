/* SPDX-License-Identifier: MIT */
/* _git/refs.h — refs, packed-refs, symbolic refs and the reflog.
 *
 * A ref is a file under the git directory holding an object id, or a line in
 * packed-refs. A symbolic ref holds "ref: <other>"; HEAD is normally one.
 * Some refs belong to a single worktree (HEAD, ORIG_HEAD, MERGE_HEAD and the
 * rest of the in-progress state); the others are shared through commondir.
 *
 * Every change is made under a lock file and appends a reflog entry, so a
 * repository bash-os writes is one git can read, and the other way round.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_REFS_H
#define BASH_OS_GIT_REFS_H

#include <stddef.h>

#include "lock.h"
#include "repo.h"

typedef struct {
    char *name;
    char sha[41];
} bgit_ref;

/* 1 if NAME is a ref name git would accept (check-ref-format's rules). */
int bgit_ref_name_ok (const char *name);
int bgit_ref_inside (const char *refname);

/* Whether a ref may be written or deleted under REFNAME: one in refs/, or one
   as HEAD, in capital letters. The other files beside HEAD, such as config and
   packed-refs, are not refs. */
int bgit_ref_writable (const char *refname);

/* The file holding REFNAME for this repository, per-worktree names in the
   worktree's own git directory and the rest in commondir. Returns 0. */
int bgit_ref_path (const bgit_repo *repo, const char *refname,
                   char *out, size_t outsz);

/* Read one ref, loose or packed. Returns 0 with FULL set, 1 if there is no
   such ref, or -1 on an unreadable or malformed one. Does not follow
   symbolic refs. Silent. */
int bgit_ref_read (const bgit_repo *repo, const char *refname, char full[41]);

/* Read a symbolic ref's target, e.g. HEAD -> "refs/heads/main". Returns 0
   with *target malloc'd, 1 if NAME is not symbolic, -1 on error. Silent. */
int bgit_symref_read (const bgit_repo *repo, const char *name, char **target);

/* Resolve a ref name, HEAD, or a full object id, following symbolic refs up
   to a sane depth. With SYMREF, the last ref name reached is returned there
   (malloc'd, NULL when NAME resolved directly to an id). Returns 0, 1 when
   nothing is there (an unborn branch, say), or -1. Silent. */
int bgit_ref_resolve (const bgit_repo *repo, const char *name, char full[41],
                      char **symref);

/* Point NAME at TARGET, under a lock, with a reflog entry. */
int bgit_symref_write (const bgit_repo *repo, const char *name,
                       const char *target, const char *message);

/* Set REFNAME under a lock and write no log entry, which is what a clone
   does for the tracking refs it lays down. Same OLD_SHA rule as below. */
int bgit_ref_set (const bgit_repo *repo, const char *refname,
                  const char *new_sha, const char *old_sha);

/* A ref whose file holds no id, and may be written over all the same: whoever set
   this has a commit for it. */
extern char bgit_ref_mend[4096];

/* How the line begins that says why a ref does not move. */
extern const char *bgit_ref_says;

/* Create or change REFNAME under a lock, then append to its reflog.
   OLD_SHA, when given, must match what the ref holds: 40 digits for "must
   be this", or "" for "must not exist". NULL skips the check. */
int bgit_ref_update (const bgit_repo *repo, const char *refname,
                     const char *new_sha, const char *old_sha,
                     const char *message);

/* Delete REFNAME, loose and packed, with the same OLD_SHA rule. */
int bgit_ref_delete (const bgit_repo *repo, const char *refname,
                     const char *old_sha, const char *message);

/* The same for one that may name another ref ("ref: ..."): that other one is
   left alone, and need not be there. */
int bgit_ref_delete_itself (const bgit_repo *repo, const char *refname);

/* Lock the file PATH of a ref. Its folder can go away meanwhile, when the refs
   in it are packed. 0, or why not. */
int bgit_ref_own (bgit_lock *lock, const char *path);

/* Every ref whose name starts with PREFIX ("" for all), loose and packed,
   sorted by name, a loose ref hiding the packed one. */
int bgit_refs_list (const bgit_repo *repo, const char *prefix,
                    bgit_ref **out, size_t *n);
/* Told of a file among the refs that holds none, while listing them. */
extern void (*bgit_refs_broken) (const char *name);
/* While it is set, such a file is in the list too, with an id of zeros. */
extern int bgit_refs_all;
void bgit_refs_free (bgit_ref *refs, size_t n);

/* What bgit_refs_pack is to do. DATA is handed to each of the three. */
struct bgit_refs_packing {
    void *data;
    int (*choose) (void *data, const char *name);
    /* What the tag SHA stands for, into OUT: 0, also when it is no tag and OUT
       stays as it is, or -1 when that object is not there. */
    int (*peel) (void *data, const char *sha, char out[41]);
    /* How many there have to be at least, PACKED being the file; or NULL. */
    size_t (*least) (void *data, const char *packed);
    int prune;                     /* take away the files of those packed */
};

/* Write the refs that are chosen into packed-refs. Returns 0, or -1 with the
   reason said; no ref is lost then. */
int bgit_refs_pack (const bgit_repo *repo, const struct bgit_refs_packing *how);

/* Make N refs that are not there yet, all in packed-refs, as in a new clone; PEEL
   is as above. One that cannot be there gets a file. Returns 0, or -1 with the
   reason said. No log is written. */
int bgit_refs_new (const bgit_repo *repo, const bgit_ref *refs, size_t n,
                   int (*peel) (void *data, const char *sha, char out[41]), void *data);

/* Whether every line of packed-refs can be read; says which one cannot. */
int bgit_packed_whole (const bgit_repo *repo);

/* Take all of REFS away with their logs, or none: each is locked first, whether
   it has a file or is in packed-refs only. One that names another ref goes
   itself, and one that is not there any more is no fault. HOW: only those that
   still hold what REFS says; only find out whether it can be done. Returns 0,
   -1, or -2 where packed-refs is damaged, having said why. */
enum { BGIT_DELETE_SAME = 1, BGIT_DELETE_TRY = 2 };
int bgit_refs_delete (const bgit_repo *repo, const bgit_ref *refs, size_t n, int how);

/* core.logAllRefUpdates: 0 no new logs, 1 for branches and their like, 2 for
   every ref, -1 not set. */
extern int bgit_logs_wanted;

/* Several changes of refs that are made together or not at all. */
typedef struct {
    char *name;                 /* the ref as it was given */
    enum { BGIT_CHANGE_SET, BGIT_CHANGE_SYMREF, BGIT_CHANGE_DELETE, BGIT_CHANGE_VERIFY } what;
    int itself;                 /* and not the ref that it names */
    char new_sha[41], *new_target;
    int old;                    /* it has to hold OLD_SHA, or "": not be there */
    char old_sha[41], *old_target;
    /* What bgit_changes_prepare finds. */
    char *to;                   /* the ref that changes */
    char **way;                 /* the symbolic refs that lead there, and HEAD */
    size_t n_way;
    bgit_lock lock, *ways;
    char was[41], *was_target;
    int had, writes;
} bgit_change;

typedef struct bgit_changes {
    const bgit_repo *repo;
    const char *message;        /* for the logs */
    const char *says;           /* how a line begins that says what is wrong */
    int logs;                   /* each ref gets a log */
    int mend;                   /* a file that holds no id is no fault */
    /* May the ref NAME hold SHA? Returns 0, or -1 with the reason said. */
    int (*check) (const struct bgit_changes *set, const char *name, const char *sha);
    void *data;
    bgit_change **all;
    size_t n, cap;
    bgit_lock packed;
    int repack;
    char **notes;
    size_t n_notes;
} bgit_changes;

/* A new change of SET, or NULL. */
bgit_change *bgit_changes_add (bgit_changes *set, const char *name);

/* Lock all of them and see that each can be done. Returns 0, or -1 with the
   reason said; then, too, bgit_changes_free lets go of the locks. */
int bgit_changes_prepare (bgit_changes *set);

/* Make them, after bgit_changes_prepare. */
int bgit_changes_commit (bgit_changes *set);
void bgit_changes_free (bgit_changes *set);

/* Append "<old> <new> <ident> <time> <tz>\t<message>" to REFNAME's reflog,
   creating it for a branch or HEAD as git does. */
int bgit_reflog_append (const bgit_repo *repo, const char *refname,
                        const char *old_sha, const char *new_sha,
                        const char *message);

/* Make the folders PATH stands in. Returns 0, or -1. */
int bgit_mkdir_parents (const char *path);

/* Take away the empty folders that are where the file PATH is to be. */
void bgit_ref_clear_place (const char *path);

/* Where the reflog of REFNAME is kept, whether there is one or not. */
int bgit_reflog_path (const bgit_repo *repo, const char *refname, char *out, size_t outsz);

/* A ref's reflog, oldest first. Caller frees each line and the array. */
int bgit_reflog_lines (const bgit_repo *repo, const char *refname,
                       char ***lines, size_t *n);

/* The two ids such a line starts with, or two empty ones. */
void bgit_reflog_ids (const char *line, char old_id[41], char new_id[41]);

/* Remove entry INDEX, counting back from the newest, and join the entries
   either side so the chain of ids still reads straight — which is what
   `git stash drop` does to the stash's reflog. With the last entry gone the
   ref itself goes too. With ID the entry has to end there. A failure changes
   nothing. Returns 0, or -1. */
int bgit_reflog_drop (const bgit_repo *repo, const char *refname, size_t index, const char *id);

/* Give the log of REFNAME the LEN bytes of TEXT, all of them or none. */
int bgit_reflog_replace (const bgit_repo *repo, const char *refname, const char *text, size_t len);

/* "Name <email> 1750000100 +0000" from GIT_COMMITTER_NAME, _EMAIL and
   _DATE, falling back to a plain identity and the current time. */
int bgit_committer_ident (char *out, size_t outsz);

/* The identity reflog entries record. The git builtin sets it once per
   command, from the configuration; without it the environment is used. */
void bgit_refs_set_ident (const char *ident);

#endif /* BASH_OS_GIT_REFS_H */
