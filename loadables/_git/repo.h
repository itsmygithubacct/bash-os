/* SPDX-License-Identifier: MIT */
/* _git/repo.h — finding a repository and its object directories.
 *
 * Covers what git itself accepts: a .git directory, a .git *file* holding
 * "gitdir: PATH" (linked worktrees and submodules), a bare repository, the
 * commondir indirection a linked worktree uses for refs and objects, and the
 * GIT_DIR, GIT_WORK_TREE, GIT_OBJECT_DIRECTORY and
 * GIT_ALTERNATE_OBJECT_DIRECTORIES environment variables.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_REPO_H
#define BASH_OS_GIT_REPO_H

#include <dirent.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>

typedef struct {
    char *git_dir;       /* this worktree's git directory */
    char *common_dir;    /* where refs and objects live; == git_dir normally */
    char *work_tree;     /* NULL for a bare repository */
    int bare;
} bgit_repo;

/* Find the repository containing START (a directory; "." for the current one),
   honouring GIT_DIR and GIT_WORK_TREE, walking parents as git does up to
   GIT_CEILING_DIRECTORIES, and following a .git file to its target. Returns
   0, or -1 without a message, so the caller can word "not a git repository"
   its own way. A repository that belongs to someone else, or a bare one that
   safe.bareRepository rules out, is none either; bgit_repo_refused then says
   why. One that GIT_DIR names is taken as it is. */
int bgit_repo_discover (const char *start, bgit_repo *out);

/* What a repository says of itself is there, is not there, or cannot be told. Only
   ENOENT and ENOTDIR (or a folder of that name) mean that it is not there. With any
   other error, also one in the middle of a file or a folder, these call BGIT_UNREAD,
   when a program has set it, with the name and the error; it is to say so and to end
   the command, before anything is written that rests on a wrong picture. Without it
   they answer as fopen, opendir, readdir, getline and fgets do. */
extern void (*bgit_unread) (const char *path, int why);
FILE *bgit_fopen (const char *path, const char *how);
/* Read the whole of a file the repository keeps for itself: 0, or -1 when it is not
   there, without a word. Any other failure is bgit_unread's. */
int bgit_state_slurp (const char *path, unsigned char **out, size_t *len);

/* Open a file of attributes, or NULL. One closed to the user is said, once, and
   counts for nothing; any other failure is bgit_unread's. */
FILE *bgit_attr_fopen (const char *path);
DIR *bgit_opendir (const char *path);
struct dirent *bgit_readdir (DIR *dir);
ssize_t bgit_getline (char **line, size_t *room, FILE *file);
ssize_t bgit_getdelim (char **line, size_t *room, int end, FILE *file);
char *bgit_fgets (char *out, int size, FILE *file);
/* The same after a call of another kind that failed with WHY. */
void bgit_told (const char *path, int why);
void bgit_ended (FILE *file, int why);      /* after another way to read to the end */

/* Why the last repository that was found was not taken, or "". */
extern char bgit_repo_refused[];

/* Set while a repository is worked on that this command itself made, in a
   folder that may be another's. */
extern int bgit_repo_own_work;

/* One variable's value, copied away. bash hands a loadable a single
   buffer for a variable set for this command alone and frees it when the
   next one is asked for, so two values cannot be held at once. Returns
   OUT, or NULL when the variable is unset or empty. */
const char *bgit_env (const char *name, char *out, size_t outsz);

/* Open a known git directory (or a directory containing .git). */
int bgit_repo_open (const char *git_dir, bgit_repo *out);

/* The same for the far end of a clone, fetch or push. Returns -2 when the
   repository belongs to someone else, with the reason in bgit_repo_refused. */
int bgit_repo_enter (const char *git_dir, bgit_repo *out);

/* Resolve the exact server directory without trying a worktree or suffix.
   The caller owns the result. */
char *bgit_repo_strict_dir (const char *path);

/* Free what discover or open allocated. */
void bgit_repo_release (bgit_repo *repo);

/* The object directories to search, in order: this repository's own (or
   GIT_OBJECT_DIRECTORY), then every alternate from
   GIT_ALTERNATE_OBJECT_DIRECTORIES and objects/info/alternates. Returns a
   malloc'd array of malloc'd paths; the caller frees both with
   bgit_repo_free_object_dirs. */
int bgit_repo_object_dirs (const bgit_repo *repo, char ***dirs, size_t *n);
void bgit_repo_free_object_dirs (char **dirs, size_t n);

#endif /* BASH_OS_GIT_REPO_H */
