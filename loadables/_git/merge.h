/* SPDX-License-Identifier: MIT */
/* _git/merge.h — where two histories last agreed.
 *
 * The merge base of two commits is their best common ancestor: the commit
 * a three-way merge compares both sides against. Two histories that have
 * merged each other can have several, none of them an ancestor of another,
 * and git reports them all when asked.
 *
 * The walk is git's: paint every commit reachable from the first side with
 * one mark and from the others with a second, oldest last, and a commit
 * carrying both marks is a common ancestor; its own ancestors are then
 * stale and cannot be better. Commits come off the walk newest first, ties
 * in the order they went on, which is what makes the answer the same one
 * git gives when several commits share a date.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_MERGE_H
#define BASH_OS_GIT_MERGE_H

#include <stddef.h>

#include <stdint.h>

#include "odb.h"

/* The best common ancestors of ONE and each of TWOS. Caller frees *out. */
int bgit_merge_bases_many (bgit_odb *odb, const char *one,
                           const char *const *twos, int n_twos,
                           char (**out)[41], size_t *n_out);

/* The common ancestors of every commit named, as `merge-base --octopus`
   reduces them. */
int bgit_merge_bases_octopus (bgit_odb *odb, const char *const *commits, int n,
                              char (**out)[41], size_t *n_out);

/* Is ANCESTOR reachable from COMMIT? 1 yes, 0 no; -1 when that cannot be told,
   because a commit between them cannot be read, which is said and is in
   odb->lost then. */
int bgit_is_ancestor (bgit_odb *odb, const char *ancestor, const char *commit);

/* The same, but -1 as soon as any commit that was looked at has a parent that
   cannot be read, also when a way was found. */
int bgit_is_ancestor_whole (bgit_odb *odb, const char *ancestor, const char *commit);

/* The same question for many refs. ALL begins as NULL and keeps what is found
   on the way; with TIP it is COMMIT that stays the same, else ANCESTOR. WHOLE:
   as bgit_is_ancestor_whole. */
struct bgit_reach;
int bgit_reach_ask (struct bgit_reach **all, bgit_odb *odb, const char *ancestor,
                    const char *commit, int tip, int whole);
void bgit_reach_free (struct bgit_reach **all);

/* Those of COMMITS that no other reaches: `merge-base --independent`. */
int bgit_independent (bgit_odb *odb, const char *const *commits, int n,
                      char (**out)[41], size_t *n_out);

/* The result of merging one file's three versions. */
typedef struct {
    char *text;
    size_t len;
    int conflicts;        /* how many regions neither side could settle */
} bgit_merge_result;

/* Merge OURS and THEIRS over their common BASE, line by line, as git does:
   a region only one side changed is taken from that side, a region both
   changed the same way is taken once, and anything else is written out
   between conflict markers carrying the two labels. Caller frees
   result->text. */
int bgit_merge_content (const char *base, size_t base_len,
                        const char *ours, size_t ours_len,
                        const char *theirs, size_t theirs_len,
                        const char *our_label, const char *their_label,
                        bgit_merge_result *result);

/* The side whose lines settle a conflict, as `-X ours` and `-X theirs` ask;
   without one the conflict stays. */
enum bgit_merge_side { BGIT_FAVOR_NONE, BGIT_FAVOR_OURS, BGIT_FAVOR_THEIRS, BGIT_FAVOR_UNION };
extern enum bgit_merge_side bgit_merge_favor;

/* How a conflict is shown, and how lines are compared: STYLE as
   merge.conflictStyle names it, MARKER signs in a marker, SINGLE for
   merge-file, which joins conflicts more readily. */
struct bgit_merge_way {
    enum { BGIT_STYLE_MERGE, BGIT_STYLE_DIFF3, BGIT_STYLE_ZDIFF3 } style;
    int marker, single;
    int depth;                  /* above 0 for a base that is made on the way */
    int algorithm;              /* BGIT_XDIFF_ flags, or -1 for the usual */
    const char *base_label;
};
extern struct bgit_merge_way bgit_merge_way;

/* How the versions of one file are merged. The attributes of its path may ask
   for another way than by its lines: no way at all, the lines of both sides, or
   a command. */
struct bgit_merge_rule {
    enum { BGIT_RULE_TEXT, BGIT_RULE_BINARY, BGIT_RULE_UNION, BGIT_RULE_DRIVER } how;
    int marker;                 /* signs in a marker of a conflict */
    const char *command;        /* the driver's; it stays the caller's own */
};
/* Fills in RULE, which holds the usual, for PATH. Without it all is usual. */
extern void (*bgit_merge_rule_for) (const char *path, struct bgit_merge_rule *rule);
/* Runs a driver over the TEXTS of base, ours and theirs. Returns 0, 1 for a
   conflict with the text it left, or -1 after it said what is wrong. */
extern int (*bgit_merge_drive) (const struct bgit_merge_rule *rule, const char *path,
                                const char *const texts[3], const size_t sizes[3],
                                const char *const labels[3], int marker, char **out,
                                size_t *out_len);

/* How many files to compare when renames are looked for, as in bgit_rename_options. */
#define BGIT_MERGE_RENAME_LIMIT 7000
extern int bgit_merge_rename_limit;

/* What became of one path when two trees were merged. */
enum bgit_merge_kind {
    BGIT_MERGE_CLEAN,          /* settled, nothing to report */
    BGIT_MERGE_AUTO,           /* settled by merging the two sides' lines */
    BGIT_MERGE_CONTENT,        /* the lines could not be settled */
    BGIT_MERGE_ADD_ADD,        /* both sides added it, differently */
    BGIT_MERGE_MODIFY_DELETE,  /* one side deleted what the other changed */
    BGIT_MERGE_OTHER,          /* a conflict of names; the note says which */
};

typedef struct {
    char *path;
    enum bgit_merge_kind kind;
    uint32_t mode;             /* the settled mode; 0 when the path is gone */
    char sha[41];              /* the settled blob; empty when the path is gone */
    char *text;                /* what to put in the working tree on conflict */
    size_t len;
    uint32_t base_mode, our_mode, their_mode;
    char base_sha[41], our_sha[41], their_sha[41];
    int deleted_in_ours;       /* for modify/delete, which side let it go */
    int absent;                /* our side is known here, but not by this name:
                                  there is no file of it to replace or remove */
    int stale;                 /* our side is not what stands in the file yet */
    int lines;                 /* the two sides' lines were merged */
    char *note;                /* what git says about it, whole lines, or NULL */
    char *warning;             /* and what it says on standard error */
    char *advice;              /* a submodule that did not settle: the first
                                  step for a person, as hints; else NULL */
} bgit_merge_path;

/* Asked when both sides moved a submodule, with BASE NULL when both added it.
   Returns 1 with the commit to take in SHA, or 0. NOTE and ADVICE, malloc'd,
   go into the result. Without it a submodule both moved is a conflict. */
extern int (*bgit_merge_submodule) (const char *path, const char *base, const char *ours,
                                    const char *theirs, char sha[41], char **note,
                                    char **advice);

/* Merge two trees over their base. Blobs that merge cleanly are written to
   OBJECTS_DIR; a path that does not settle comes back with its three sides
   and the text to leave in the working tree. Caller frees with
   bgit_merge_paths_free. */
int bgit_merge_trees (bgit_odb *odb, const char *objects_dir,
                      const char *base_tree, const char *our_tree,
                      const char *their_tree, const char *our_label,
                      const char *their_label,
                      bgit_merge_path **out, size_t *n_out);
/* Compare lines the ordinary way in bgit_merge_trees too. */
extern int bgit_merge_plain;
void bgit_merge_paths_free (bgit_merge_path *paths, size_t n);

#endif /* BASH_OS_GIT_MERGE_H */
