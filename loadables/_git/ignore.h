/* SPDX-License-Identifier: MIT */
/* _git/ignore.h — .gitignore matching.
 *
 * The rules gitignore(5) describes: patterns from .gitignore in each
 * directory from the repository root down, then $GIT_DIR/info/exclude, then
 * core.excludesFile; a later pattern wins; a leading '!' negates; a trailing
 * '/' matches only directories; a '/' anywhere but the end anchors the
 * pattern to the file holding it; '*' and '?' stop at '/' unless the pattern
 * uses '**'; and a directory that is ignored ignores everything under it.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_IGNORE_H
#define BASH_OS_GIT_IGNORE_H

#include <stddef.h>

#include "config.h"
#include "repo.h"

typedef struct {
    char *pattern;     /* for matching: without '!', a leading or trailing '/' */
    char *text;        /* the line as written, which check-ignore -v reports */
    char *source;      /* the file it came from, for check-ignore -v */
    long line;         /* its line number there */
    size_t base_len, plain;     /* of the base, and of what has no wildcard in front */
    char *base;        /* the directory the pattern is relative to, "" at the root */
    size_t first;      /* where the rules begin that stand together for that directory */
    int negated;
    int directory_only;
    int anchored;
    int rank;          /* a file of patterns 0, a directory's own 1, given 2 */
} bgit_ignore_rule;

typedef struct {
    bgit_ignore_rule *rules;
    size_t n, cap;
    const char *per_directory;  /* the file each directory may hold */
} bgit_ignore;

/* Match a whole path: '*', '?' and brackets stop at a '/', and "**" between
   slashes or at an end stands for any folders. */
int bgit_wild (const char *pattern, const char *path);
/* The same for a rule with a slash in it or a pathspec: git compares what is
   plain in front first, so that "**" behind it stands at the beginning. */
int bgit_wild_rule (const char *pattern, const char *path, int icase);
/* A name, or a pathspec without magic: '*', '?' and brackets take a '/' too. */
int bgit_glob (const char *pattern, const char *name, int icase);

/* Load the exclude files that apply to REPO: info/exclude, core.excludesFile,
   and the .gitignore at the top of the worktree. Directories deeper down are
   loaded as they are reached, by bgit_ignore_add_dir. */
int bgit_ignore_load (bgit_ignore *ignore, const bgit_repo *repo,
                      const bgit_config *cfg);

/* Add the .gitignore in one directory of the worktree, named relative to the
   worktree root ("" for the root itself). */
int bgit_ignore_add_dir (bgit_ignore *ignore, const bgit_repo *repo,
                         const char *relative);
/* The same for a walk that comes to RELATIVE now: the rules of folders it has
   left are forgotten, or each file would be held against all of them. */
int bgit_ignore_enter (bgit_ignore *ignore, const bgit_repo *repo, const char *relative);
/* The same, unless its rules are there already: read twice they would come
   behind those of the folders below. */
int bgit_ignore_add_once (bgit_ignore *ignore, const bgit_repo *repo, const char *relative);
/* The same for each folder above PATH. */
void bgit_ignore_on_the_way (bgit_ignore *ignore, const bgit_repo *repo, const char *path);

/* Add one pattern as it was given, or a file of them, to a set that is empty
   or loaded. Whatever the order they come in, a pattern given counts for more
   than a directory's, and that for more than a file's. */
int bgit_ignore_add_pattern (bgit_ignore *ignore, const char *pattern);
int bgit_ignore_add_file (bgit_ignore *ignore, const char *path);

void bgit_ignore_release (bgit_ignore *ignore);

/* Does PATH (relative to the worktree, no leading "./") match? IS_DIR says
   whether it is a directory. Returns 1 for ignored, 0 for not, and with
   MATCHED the rule that decided, which may be a negation. */
/* How many files with rules were there and could not be read. While there is one,
   nobody can say what is ignored. */
extern int bgit_ignore_blind;

int bgit_ignore_match (const bgit_ignore *ignore, const char *path, int is_dir,
                       const bgit_ignore_rule **matched);

/* A sparse checkout: files that no pattern of info/sparse-checkout names are in
   the index only, marked skip-worktree. */
typedef struct {
    int on;             /* core.sparseCheckout */
    int chosen;         /* and there are patterns to go by */
    bgit_ignore rules;
    char git_dir[4096];
} bgit_sparse;

/* core.sparseCheckout, as the caller found it for its repository. */
extern int bgit_sparse_wanted;

/* What REPO says about it, read once. */
const bgit_sparse *bgit_sparse_of (const bgit_repo *repo);

/* Is PATH a file that is not to be in the working tree? */
int bgit_sparse_out (const bgit_sparse *sparse, const char *path);

#endif /* BASH_OS_GIT_IGNORE_H */
