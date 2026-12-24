/* SPDX-License-Identifier: MIT */
/* _git/worktree.h — the working tree: walking it, and comparing it.
 *
 * git's status is two comparisons: HEAD against the index (what is staged),
 * and the index against the files on disk (what is not). A file the index
 * does not know about is untracked, unless an ignore rule covers it.
 *
 * The index records each file's stat data, so an unchanged file is usually
 * recognised without reading it. Only a file whose stat data has moved is
 * hashed to see whether its content really changed.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_WORKTREE_H
#define BASH_OS_GIT_WORKTREE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

#include "config.h"
#include "ignore.h"
#include "index.h"
#include "odb.h"
#include "repo.h"

/* Each file the walk reports, relative to the worktree root. FN returning
   non-zero stops the walk. Directories are reported before their contents,
   and returning 1 from FN for a directory skips it. PLAIN is 0 for what git
   cannot keep: a socket, a device. */
typedef int (*bgit_walk_fn) (void *ctx, const char *path, int is_dir, int plain);
int bgit_worktree_walk (const bgit_repo *repo, bgit_walk_fn fn, void *ctx);

/* One path's standing in the three places git compares. */
typedef struct {
    char *path;
    int staged;        /* HEAD -> index: 'A', 'M', 'D', or 0 */
    int unstaged;      /* index -> working tree: 'M', 'D', or 0 */
    int untracked;
    int ignored;
    int unmerged;      /* which stages the index holds: bit 1, 2 or 3 */
    char *renamed_from; /* where a staged rename came from, or NULL */
    int score;          /* how alike the two were, on git's 60000 scale */
    uint32_t head_mode, index_mode, worktree_mode, their_mode;
    char head_sha[41];
    char index_sha[41];
    char their_sha[41];   /* stage 3, when the path is unmerged */
} bgit_status_entry;

/* Compare HEAD, the index and the working tree. HEAD_TREE may be NULL for
   an unborn branch. With UNTRACKED_ALL every untracked file is listed;
   otherwise a directory holding only untracked files is listed once, with a
   trailing '/', as git does. WANT_IGNORED adds ignored paths.
   FIND_RENAMES is 0, 1, or the score that is enough, with BGIT_STATUS_COPIES
   added where copies are to be found as well.
   Entries come back sorted by path. */
#define BGIT_STATUS_COPIES (1 << 20)
int bgit_status (const bgit_repo *repo, bgit_odb *odb, const bgit_config *cfg,
                 const bgit_index_entry *index, size_t n_index,
                 const char *head_tree, int untracked_all, int want_ignored,
                 int find_renames, bgit_status_entry **out, size_t *n_out);

void bgit_status_free (bgit_status_entry *entries, size_t n);

/* Every path in the working tree the index does not hold, in path order.
   With DIRECTORY a directory holding none of the index's paths is named
   once, with a trailing '/', instead of what is under it, and with 2 there
   one that holds nothing is not named. What IGNORE has a rule for is left
   out, or is the only kind listed when ONLY_IGNORED.
   The caller frees the result with bgit_others_free. */
int bgit_worktree_others (const bgit_repo *repo, bgit_ignore *ignore,
                          const bgit_index_entry *index, size_t n_index,
                          int directory, int only_ignored,
                          char ***out, size_t *n_out);

void bgit_others_free (char **paths, size_t n);

/* The mode git records for a file: 100755 when it is executable, 120000 for
   a symbolic link, 100644 otherwise. */
uint32_t bgit_worktree_mode (const struct stat *st);

/* The same for a file the index has with the mode INDEXED, which stands where
   core.fileMode or core.symlinks says that the file system cannot tell. */
uint32_t bgit_worktree_mode_over (const struct stat *st, uint32_t indexed);
extern int bgit_no_filemode, bgit_no_symlinks;

/* What git.c has set up to change a file's content on its way into the
   repository and out of it; NULL for nothing. FULL is the file's whole path,
   or with BGIT_CONVERT_NAMED the one it has in the repository. DATA is
   replaced, or changed where it is. */
enum {
    BGIT_CONVERT_WRITE = 1,     /* it is kept: what is wrong with it is fatal */
    BGIT_CONVERT_TELL = 2,      /* say when line ends will change */
    BGIT_CONVERT_AGAIN = 4,     /* CRLF in the index does not count */
    BGIT_CONVERT_CRLF = 16,     /* CRLF stays as it is */
    BGIT_CONVERT_NAMED = 8
};
extern void (*bgit_convert_in) (const char *full, int flags, unsigned char **data,
                                size_t *len);
extern void (*bgit_convert_out) (const char *full, const char *sha, int flags,
                                 unsigned char **data, size_t *len);
/* INDEX is about to be checked out into REPO: its attributes hold. */
extern void (*bgit_convert_result) (const bgit_repo *repo, const bgit_index_entry *index,
                                    size_t n);
/* Go into another repository, and come back with what that gave. */
extern void *(*bgit_convert_enter) (const bgit_repo *repo, bgit_odb *odb,
                                    const bgit_config *cfg);
extern void (*bgit_convert_leave) (void *kept);
/* What to add to the flags of the functions here. */
extern int bgit_convert_flags;

/* The content of the file or link at PATH as git would store it. */
int bgit_worktree_read (const char *path, const struct stat *st, int flags,
                        unsigned char **out, size_t *len);

/* 1 when the file at PATH still matches ENTRY, by stat data where that is
   conclusive and by content otherwise. */
/* What the submodule at FULL_PATH has checked out. Returns 0 with the id,
   or -1 when there is no repository there — one that was never cloned. */
int bgit_submodule_head (const char *full_path, char out[41]);

/* Whether the submodule at FULL_PATH has changes of its own: tracked ones
   in *CHANGED, untracked ones in *UNTRACKED. Returns 0, or -1 when there
   is no repository there to ask. */
int bgit_submodule_dirt (const char *full_path, int *changed, int *untracked);

/* The same for the submodule at PATH in REPO, as far as it is not to be
   ignored: 1 for files that are not tracked, 2 for changed ones, or both. */
int bgit_submodule_state (const bgit_repo *repo, const char *path);

/* What of the submodule at PATH, seen from the repository, does not count: 1
   for untracked files, 2 for any change to its files, so that nothing in it is
   looked at but its HEAD, 3 for everything. NULL is 0 for all of them. */
extern int (*bgit_submodule_ignored) (const char *path);

/* Which entries of the index have just been found to be the same as their file.
   Only for the one bgit_status that follows, of that very list. */
struct bgit_status_known {
    const bgit_index_entry *index;
    size_t n;
    const unsigned char *same;
};
extern struct bgit_status_known bgit_status_known;

/* Whether the submodule that ENTRY stands for differs from it, as far as that
   counts. Reading its files runs the filters its settings name: only for those
   who are to show the state of it (status, diff). */
int bgit_submodule_differs (const char *full_path, const bgit_index_entry *entry);

/* Is a directory on the way to PATH, which the work tree has, a link? */
/* After an lstat of the file PATH that failed: is it there, or may be, and cannot be
   reached? That is said then, and the file is not to be taken for deleted. */
int bgit_worktree_unseen (const char *path);

int bgit_worktree_beyond_link (const bgit_repo *repo, const char *path);

int bgit_worktree_matches (bgit_odb *odb, const char *full_path,
                           const bgit_index_entry *entry, const struct stat *st);

#endif /* BASH_OS_GIT_WORKTREE_H */
