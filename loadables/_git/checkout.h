/* SPDX-License-Identifier: MIT */
/* _git/checkout.h — putting a tree into the working tree and the index.
 *
 * Moving to another commit rewrites files, and git refuses when that would
 * throw away work: a modified file, or an untracked file that the new tree
 * would overwrite. The check happens before anything is written, so a
 * refusal leaves the tree as it was.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_CHECKOUT_H
#define BASH_OS_GIT_CHECKOUT_H

#include <stddef.h>
#include <stdint.h>

#include "index.h"
#include <sys/stat.h>

#include "odb.h"
#include "repo.h"

/* Open FULL_PATH's parent by directory fd, refusing symlink ancestors.
   With CREATE, make missing directories. The caller closes the returned
   fd; *NAME borrows the final component from FULL_PATH. */
int bgit_worktree_parent (const char *full_path, int create, const char **name);

/* Unlink a worktree file without following any parent symlink. */
int bgit_worktree_unlink (const char *full_path);

/* Write one object into the working tree, with the mode a tree records. */
int bgit_checkout_file (bgit_odb *odb, const char *full_path, const char *sha,
                        uint32_t mode);

/* Put the file of an entry, or a submodule's directory, where it belongs, and
   note its stat in the entry. */
int bgit_checkout_entry (const bgit_repo *repo, bgit_odb *odb, bgit_index_entry *entry);

/* Is the file of ENTRY there, with a content that is not what the entry says?
   That it is marked skip-worktree makes no difference here. */
/* Set for a command that is asked to throw edits away: also one in a file that
   is marked assume-unchanged goes, where the entry stays the same. */
extern int bgit_checkout_all;
int bgit_checkout_edited (const bgit_repo *repo, bgit_odb *odb, const bgit_index_entry *entry);

/* Make the working tree and the index match TREE (NULL for an empty tree),
   whatever was in them. *index is replaced with the new entries. */
int bgit_checkout_tree (const bgit_repo *repo, bgit_odb *odb, const char *tree,
                        bgit_index_entry **index, size_t *n);

/* What a move would have lost, each kind a list of "\tPATH\n", or NULL. */
struct bgit_lost {
    char *changed;            /* files staged with something else */
    char *stale;              /* files that are not what is staged */
    char *untracked;          /* files the index does not hold */
    char *removed;            /* the same, where the move takes the path away */
    char *directories;        /* directories with such files in them */
    char *unmerged;           /* paths of a merge that is not concluded */
    char *first;              /* the first of them all, by itself, and its */
    int kind;                 /* list: 'c', 's', 'u', 'r' or 'd' */
};
/* A path that is about to be written, or else removed. */
struct bgit_checkout_change {
    const char *path;
    int written;
};
/* What these changes would destroy that nobody has a copy of: files that are
   not what is staged, and untracked ones in the way. Returns 1 with LOST
   filled in, 0 when nothing would be, -1 when that cannot be told. */
int bgit_checkout_lost (const bgit_repo *repo, bgit_odb *odb,
                        const struct bgit_checkout_change *changes, size_t n_changes,
                        const bgit_index_entry *index, size_t n, struct bgit_lost *lost);
/* Write DATA as the file or link MODE says, through no link on the way. */
int bgit_checkout_write (const char *full_path, const unsigned char *data, size_t len,
                         uint32_t mode);
/* What bgit_checkout_move, _reset and _lost have seen of the files they may
   replace is noted: a file that somebody changes after that is not written or
   removed, with a warning. This ends it; it has to come before anything that is
   to replace files as they are, and after the files of a merge are written. */
void bgit_checkout_forget (void);
/* The stat of FULL as it was when it was written, if it is the file that was
   written last; else as it is now. -1 when there is none, or somebody else's
   file was kept. */
int bgit_checkout_written (const char *full, struct stat *st);
void bgit_checkout_clear_dir (const char *full);
int bgit_lost_add (char **list, const char *path);
void bgit_lost_release (struct bgit_lost *lost);

/* Move the working tree and the index from the tree FROM to TREE (NULL being
   an empty one), as `git checkout <branch>` does: what differs between the
   index and FROM, or between the files and the index, is carried over or
   else stops everything. Returns 0; 1 with LOST filled in and nothing
   changed; or -1. */
int bgit_checkout_move (const bgit_repo *repo, bgit_odb *odb, const char *from,
                        const char *tree, bgit_index_entry **index, size_t *n,
                        struct bgit_lost *lost);

/* Bring the index to TREE, and with it the files that were staged or left in
   a conflict; a change that is not staged is left alone, or stops everything
   where the file has to move. Returns as bgit_checkout_move does. */
int bgit_checkout_reset (const bgit_repo *repo, bgit_odb *odb, const char *tree,
                         bgit_index_entry **index, size_t *n,
                         struct bgit_lost *lost);

/* Restore single paths from a tree or from the index, as `git restore` and
   `git checkout -- <path>` do. PATHS are worktree-relative. Returns -2,
   having said so, when a pathspec named nothing: git leaves with 1 there,
   not with the 128 a real failure gets. */
extern size_t bgit_checkout_count;             /* the files it had to write */
extern const char *const *bgit_checkout_given; /* the paths as they were typed */
int bgit_checkout_paths (const bgit_repo *repo, bgit_odb *odb,
                         const char *tree, bgit_index_entry **index, size_t *n,
                         const char *const *paths, size_t n_paths,
                         int to_index, int to_worktree);

/* `git reset <paths>` and `git restore --staged <paths>`: the index goes
   back to what TREE holds, and a path TREE does not have is dropped from
   the index instead. With MUST_MATCH a pathspec that names nothing in
   either place is an error, as it is for restore but not for reset. */
int bgit_reset_paths (const bgit_repo *repo, bgit_odb *odb, const char *tree,
                      bgit_index_entry **index, size_t *n,
                      const char *const *paths, size_t n_paths,
                      int to_worktree, int must_match);

/* Remove a file from the working tree, and the directories it leaves empty. */
void bgit_checkout_remove_path (const bgit_repo *repo, const char *path);

/* Set by a caller whose pathspecs may be patterns: is PATH named by them? */
extern int (*bgit_checkout_named) (const char *path, const char *const *specs,
                                   int n);

#endif /* BASH_OS_GIT_CHECKOUT_H */
