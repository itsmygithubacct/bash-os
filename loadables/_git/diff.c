/* SPDX-License-Identifier: MIT */
/* _git/diff.c — what changed between two trees, or a tree and the index or
 * working tree. See diff.h.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "loadables.h"

#include "diff.h"
#include "index.h"
#include "odb.h"
#include "repo.h"
#include "tree.h"
#include "worktree.h"

struct bgit_diff_build {
    bgit_diff_entry *entries;
    size_t n, cap;
};

static int
bgit_diff_push (struct bgit_diff_build *build, const char *path, char status,
                uint32_t old_mode, const char *old_sha,
                uint32_t new_mode, const char *new_sha)
{
    if (build->n == build->cap) {
        size_t next = build->cap ? build->cap * 2 : 32;
        bgit_diff_entry *grown = realloc (build->entries, next * sizeof *grown);
        if (!grown) return -1;
        build->entries = grown;
        build->cap = next;
    }
    bgit_diff_entry *entry = &build->entries[build->n];
    memset (entry, 0, sizeof *entry);
    entry->path = strdup (path);
    if (!entry->path) return -1;
    /* A file that became a link, or the other way about, is a change of
       type, which has its own letter. */
    if (status == 'M' && old_mode && new_mode &&
        (old_mode & 0170000) != (new_mode & 0170000))
        status = 'T';
    entry->status = status;
    entry->old_mode = old_mode;
    entry->new_mode = new_mode;
    if (old_sha) snprintf (entry->old_sha, sizeof entry->old_sha, "%s", old_sha);
    if (new_sha) snprintf (entry->new_sha, sizeof entry->new_sha, "%s", new_sha);
    build->n++;
    return 0;
}

void
bgit_diff_gather (bgit_odb *odb, const bgit_diff_entry *entries, size_t n, int sides)
{
    if (!n || !bgit_odb_partial (odb)) return;
    unsigned char (*ids)[20] = malloc (2 * n * sizeof *ids);
    size_t many = 0;
    for (size_t i = 0; ids && i < n; i++) {
        if ((sides & BGIT_DIFF_OLD) && strlen (entries[i].old_sha) == 40 && (entries[i].old_mode & 0170000) != 0160000 &&
            entries[i].old_mode && bgit_hex_to_sha (entries[i].old_sha, ids[many]) == 0)
            many++;
        if ((sides & BGIT_DIFF_NEW) && strlen (entries[i].new_sha) == 40 && (entries[i].new_mode & 0170000) != 0160000 &&
            entries[i].new_mode && bgit_hex_to_sha (entries[i].new_sha, ids[many]) == 0)
            many++;
    }
    bgit_odb_gather (odb, (const unsigned char (*)[20]) ids, many);
    free (ids);
}

static int
bgit_diff_path_cmp (const void *a, const void *b)
{
    return strcmp (((const bgit_diff_entry *) a)->path,
                   ((const bgit_diff_entry *) b)->path);
}

/* By path, and "not merged" before how the file differs. */
static int
bgit_diff_cmp (const void *a, const void *b)
{
    const bgit_diff_entry *x = a, *y = b;
    int order = strcmp (x->path, y->path);
    return order ? order : (y->status == 'U') - (x->status == 'U');
}

/* Compare two sorted path lists. */
int
bgit_diff_entries (const bgit_index_entry *old, size_t n_old,
                 const bgit_index_entry *new_entries, size_t n_new,
                 bgit_diff_entry **out, size_t *n_out)
{
    struct bgit_diff_build build;
    memset (&build, 0, sizeof build);
    size_t i = 0, j = 0;
    while (i < n_old || j < n_new) {
        int order;
        if (i >= n_old) order = 1;
        else if (j >= n_new) order = -1;
        else order = strcmp (old[i].path, new_entries[j].path);
        char old_hex[41], new_hex[41];
        if (order < 0) {
            bgit_sha_to_hex (old[i].sha, old_hex);
            if (bgit_diff_push (&build, old[i].path, 'D', old[i].mode, old_hex,
                                0, NULL) < 0)
                goto oom;
            i++;
        } else if (order > 0) {
            bgit_sha_to_hex (new_entries[j].sha, new_hex);
            if (bgit_diff_push (&build, new_entries[j].path, 'A', 0, NULL,
                                new_entries[j].mode, new_hex) < 0)
                goto oom;
            j++;
        } else {
            if (memcmp (old[i].sha, new_entries[j].sha, 20) != 0 ||
                old[i].mode != new_entries[j].mode) {
                bgit_sha_to_hex (old[i].sha, old_hex);
                bgit_sha_to_hex (new_entries[j].sha, new_hex);
                if (bgit_diff_push (&build, old[i].path, 'M', old[i].mode,
                                    old_hex, new_entries[j].mode, new_hex) < 0)
                    goto oom;
            }
            i++; j++;
        }
    }
    if (build.n > 1)
        qsort (build.entries, build.n, sizeof *build.entries, bgit_diff_cmp);
    *out = build.entries;
    *n_out = build.n;
    return 0;
oom:
    bgit_diff_free (build.entries, build.n);
    return -1;
}

/* Two trees compared by reading them whole: for the ones that are not in
   git's order, which cannot be gone through side by side. */
static int
bgit_diff_trees_whole (bgit_odb *odb, const char *old_tree,
                       const char *new_tree, bgit_diff_entry **out,
                       size_t *n_out)
{
    bgit_index_entry *old = NULL, *new_entries = NULL;
    size_t n_old = 0, n_new = 0;
    if (old_tree && bgit_read_tree (odb, old_tree, &old, &n_old) < 0) return -1;
    if (new_tree && bgit_read_tree (odb, new_tree, &new_entries, &n_new) < 0) {
        bgit_index_free_entries (old, n_old);
        return -1;
    }
    int rc = bgit_diff_entries (old, n_old, new_entries, n_new, out, n_out);
    bgit_index_free_entries (old, n_old);
    bgit_index_free_entries (new_entries, n_new);
    return rc;
}

/* A comparison under way. */
struct bgit_diff_walk {
    bgit_odb *odb;
    const bgit_diff_limits *limits;
    struct bgit_diff_build build;
    char path[4096];
};

/* How a comparison ends early. */
enum { BGIT_DIFF_UNSORTED = 2, BGIT_DIFF_ENOUGH };

/* One side of a directory being compared. */
struct bgit_diff_side {
    unsigned char *data;
    bgit_tree_scan scan;
    int got;                 /* there is an entry in hand */
};

/* git's order: bytes, a directory as though its name ended in '/'. */
static int
bgit_scan_cmp (const char *a, size_t a_len, int a_dir,
               const char *b, size_t b_len, int b_dir)
{
    size_t n = a_len < b_len ? a_len : b_len;
    int order = memcmp (a, b, n);
    if (order) return order;
    int ca = a_len > n ? (unsigned char) a[n] : a_dir ? '/' : 0;
    int cb = b_len > n ? (unsigned char) b[n] : b_dir ? '/' : 0;
    return ca - cb;
}

/* On to the next entry, which has to stand after the last one. */
static int
bgit_diff_side_next (struct bgit_diff_side *side)
{
    const char *name = side->scan.name;
    size_t len = side->scan.name_len;
    int is_dir = side->scan.is_dir;
    int got = bgit_tree_next (&side->scan);
    if (got < 0) return -1;
    side->got = got;
    if (got && name &&
        bgit_scan_cmp (name, len, is_dir, side->scan.name, side->scan.name_len,
                       side->scan.is_dir) >= 0)
        return BGIT_DIFF_UNSORTED;
    return 0;
}

static int
bgit_diff_side_open (bgit_odb *odb, const unsigned char *sha,
                     struct bgit_diff_side *side)
{
    char hex[41];
    enum bgit_type type;
    memset (side, 0, sizeof *side);
    if (!sha) return 0;
    bgit_sha_to_hex (sha, hex);
    if (bgit_odb_read (odb, hex, &type, &side->data, &side->scan.len) < 0)
        return -1;
    side->scan.data = side->data;
    return type == BGIT_TREE ? bgit_diff_side_next (side) : -1;
}

/* Compare one directory, whose path and slash are the first AT bytes of the
   walk's. Either side may be NULL: it was not there. */
static int
bgit_diff_level (struct bgit_diff_walk *walk, const unsigned char *old_sha,
                 const unsigned char *new_sha, size_t at)
{
    struct bgit_diff_side old, new_side;
    int rc = bgit_diff_side_open (walk->odb, old_sha, &old);
    memset (&new_side, 0, sizeof new_side);
    if (!rc) rc = bgit_diff_side_open (walk->odb, new_sha, &new_side);
    while (!rc && (old.got || new_side.got)) {
        int order = !old.got ? 1 : !new_side.got ? -1
                  : bgit_scan_cmp (old.scan.name, old.scan.name_len,
                                   old.scan.is_dir, new_side.scan.name,
                                   new_side.scan.name_len, new_side.scan.is_dir);
        const bgit_tree_scan *was = order <= 0 ? &old.scan : NULL;
        const bgit_tree_scan *now = order >= 0 ? &new_side.scan : NULL;
        const bgit_tree_scan *any = was ? was : now;
        /* The same object on both sides, whatever it holds, is no change. */
        int same = was && now && !memcmp (was->sha, now->sha, 20) &&
                   (was->is_dir || was->mode == now->mode);
        if (!same) {
            const bgit_diff_limits *limits = walk->limits;
            if (any->name_len + 2 > sizeof walk->path - at) { rc = -1; break; }
            memcpy (walk->path + at, any->name, any->name_len + 1);
            if (limits && limits->wanted &&
                !limits->wanted (limits->ctx, walk->path, any->is_dir))
                ;
            else if (any->is_dir) {
                walk->path[at + any->name_len] = '/';
                walk->path[at + any->name_len + 1] = '\0';
                rc = bgit_diff_level (walk, was ? was->sha : NULL,
                                      now ? now->sha : NULL,
                                      at + any->name_len + 1);
            } else {
                char old_hex[41], new_hex[41];
                if (was) bgit_sha_to_hex (was->sha, old_hex);
                if (now) bgit_sha_to_hex (now->sha, new_hex);
                rc = bgit_diff_push (&walk->build, walk->path,
                                     was && now ? 'M' : was ? 'D' : 'A',
                                     was ? was->mode : 0, was ? old_hex : NULL,
                                     now ? now->mode : 0, now ? new_hex : NULL);
                if (!rc && limits && limits->enough) rc = BGIT_DIFF_ENOUGH;
            }
        }
        if (!rc && was) rc = bgit_diff_side_next (&old);
        if (!rc && now) rc = bgit_diff_side_next (&new_side);
    }
    free (old.data);
    free (new_side.data);
    return rc;
}

int
bgit_diff_trees_in (bgit_odb *odb, const char *old_tree, const char *new_tree,
                    const bgit_diff_limits *limits, bgit_diff_entry **out,
                    size_t *n_out)
{
    struct bgit_diff_walk walk;
    unsigned char old_sha[20], new_sha[20];
    *out = NULL;
    *n_out = 0;
    if ((old_tree && bgit_hex_to_sha (old_tree, old_sha) < 0) ||
        (new_tree && bgit_hex_to_sha (new_tree, new_sha) < 0))
        return -1;
    if (old_tree && new_tree && !memcmp (old_sha, new_sha, 20)) return 0;
    walk.odb = odb;
    walk.limits = limits;
    memset (&walk.build, 0, sizeof walk.build);
    int rc = bgit_diff_level (&walk, old_tree ? old_sha : NULL,
                              new_tree ? new_sha : NULL, 0);
    if (rc < 0 || rc == BGIT_DIFF_UNSORTED) {
        bgit_diff_free (walk.build.entries, walk.build.n);
        if (rc < 0) return -1;
        if (bgit_diff_trees_whole (odb, old_tree, new_tree, out, n_out) < 0)
            return -1;
        size_t kept = 0;
        for (size_t i = 0; i < *n_out; i++) {
            if (!limits || !limits->wanted ||
                limits->wanted (limits->ctx, (*out)[i].path, 0))
                (*out)[kept++] = (*out)[i];
            else free ((*out)[i].path);
        }
        *n_out = kept;
        return 0;
    }
    if (walk.build.n > 1)
        qsort (walk.build.entries, walk.build.n, sizeof *walk.build.entries,
               bgit_diff_cmp);
    *out = walk.build.entries;
    *n_out = walk.build.n;
    return 0;
}

int
bgit_diff_trees (bgit_odb *odb, const char *old_tree, const char *new_tree,
                 bgit_diff_entry **out, size_t *n_out)
{
    return bgit_diff_trees_in (odb, old_tree, new_tree, NULL, out, n_out);
}

int
bgit_diff_tree_index (bgit_odb *odb, const char *tree,
                      const bgit_index_entry *index, size_t n_index,
                      bgit_diff_entry **out, size_t *n_out)
{
    bgit_index_entry *old = NULL;
    size_t n_old = 0;
    if (tree && bgit_read_tree (odb, tree, &old, &n_old) < 0) return -1;
    /* A path with several stages is one path that is not merged; an entry
       that only means to add a file has nothing staged yet. */
    bgit_index_entry *settled = malloc ((n_index + 1) * sizeof *settled);
    struct bgit_diff_build unmerged;
    memset (&unmerged, 0, sizeof unmerged);
    size_t n = 0, kept = 0;
    int rc = settled ? 0 : -1;
    for (size_t i = 0; i < n_index && !rc; i++) {
        if (index[i].flags2 & 0x2000) continue;
        if (!((index[i].flags >> 12) & 3)) { settled[n++] = index[i]; continue; }
        if (unmerged.n && !strcmp (unmerged.entries[unmerged.n - 1].path, index[i].path))
            continue;
        rc = bgit_diff_push (&unmerged, index[i].path, 'U', 0, NULL, 0, NULL);
    }
    if (!rc) rc = bgit_diff_entries (old, n_old, settled, n, out, n_out);
    if (!rc && unmerged.n) {
        /* What HEAD has of such a path is no deletion. */
        for (size_t i = 0; i < *n_out; i++) {
            bgit_diff_entry *found = bsearch (&(*out)[i], unmerged.entries, unmerged.n,
                                              sizeof *found, bgit_diff_path_cmp);
            if (!found) { (*out)[kept++] = (*out)[i]; continue; }
            found->old_mode = (*out)[i].old_mode;
            memcpy (found->old_sha, (*out)[i].old_sha, sizeof found->old_sha);
            free ((*out)[i].path);
        }
        bgit_diff_entry *grown = realloc (*out, (kept + unmerged.n) * sizeof *grown);
        if (grown) {
            *out = grown;
            memcpy (grown + kept, unmerged.entries, unmerged.n * sizeof *grown);
            *n_out = kept + unmerged.n;
            qsort (grown, *n_out, sizeof *grown, bgit_diff_cmp);
            unmerged.n = 0;
        } else rc = -1;
    }
    bgit_diff_free (unmerged.entries, unmerged.n);
    free (settled);
    bgit_index_free_entries (old, n_old);
    return rc;
}

int
bgit_diff_index_worktree (const bgit_repo *repo, bgit_odb *odb,
                          const bgit_index_entry *index, size_t n_index,
                          bgit_diff_entry **out, size_t *n_out)
{
    struct bgit_diff_build build;
    memset (&build, 0, sizeof build);
    for (size_t i = 0; i < n_index; i++) {
        char full[4096];
        if (snprintf (full, sizeof full, "%s/%s", repo->work_tree,
                      index[i].path) >= (int) sizeof full)
            continue;
        char old_hex[41];
        bgit_sha_to_hex (index[i].sha, old_hex);
        struct stat st;
        /* A path that is not merged says so, and then how the file differs
           from the side that was here before. */
        int stage = (index[i].flags >> 12) & 3;
        if (stage && (!i || strcmp (index[i - 1].path, index[i].path)) &&
            bgit_diff_push (&build, index[i].path, 'U', 0, NULL,
                            lstat (full, &st) < 0 ? 0 : bgit_worktree_mode_over (&st, index[i].mode),
                            NULL) < 0)
            goto oom;
        if (stage && stage != 2) continue;
        if ((index[i].flags & 0x8000) || (index[i].flags2 & 0x4000)) continue;
        int module = index[i].mode == 0160000;
        if (module && bgit_submodule_ignored && bgit_submodule_ignored (index[i].path) > 2) continue;
        /* A file in the place of a submodule is a change like that of any file. */
        module = module && lstat (full, &st) == 0 && S_ISDIR (st.st_mode);
        int beyond = bgit_worktree_beyond_link (repo, index[i].path);
        int gone = lstat (full, &st) < 0;
        if (gone && !beyond && bgit_worktree_unseen (index[i].path)) continue;
        /* A directory where the file was is no change to the file. */
        if (beyond || gone ||
            (S_ISDIR (st.st_mode) && index[i].mode != 0160000)) {
            if (bgit_diff_push (&build, index[i].path, 'D', index[i].mode,
                                old_hex, 0, NULL) < 0)
                goto oom;
            continue;
        }
        int added = (index[i].flags2 & 0x2000) != 0;
        if (!added && (module ? !bgit_submodule_differs (full, &index[i])
                              : bgit_worktree_matches (odb, full, &index[i], &st))) continue;
        /* A submodule differs by what it has checked out, and is named by
           that rather than by anything read out of the directory. */
        if (module) {
            char head[41] = "";
            if (bgit_submodule_head (full, head) == 0 &&
                bgit_diff_push (&build, index[i].path, 'M', 0160000, old_hex,
                                0160000, head) < 0)
                goto oom;
            continue;
        }
        /* The file differs: name it by the id its content has now. */
        unsigned char *content = NULL;
        size_t len = 0;
        char new_hex[41] = "";
        uint32_t mode = bgit_worktree_mode_over (&st, index[i].mode);
        if (bgit_worktree_read (full, &st, BGIT_CONVERT_TELL, &content, &len) < 0)
            content = NULL;
        if (content) {
            bgit_write_object (NULL, "blob", content, len, 0, new_hex);
            free (content);
        }
        if (!added && !strcmp (old_hex, new_hex) && mode == index[i].mode) continue;
        if (bgit_diff_push (&build, index[i].path, added ? 'A' : 'M',
                            added ? 0 : index[i].mode, added ? NULL : old_hex,
                            mode, new_hex[0] ? new_hex : NULL) < 0)
            goto oom;
    }
    if (build.n > 1)
        qsort (build.entries, build.n, sizeof *build.entries, bgit_diff_cmp);
    *out = build.entries;
    *n_out = build.n;
    return 0;
oom:
    bgit_diff_free (build.entries, build.n);
    return -1;
}

void
bgit_diff_free (bgit_diff_entry *entries, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free (entries[i].path);
        free (entries[i].from);
    }
    free (entries);
}

int
bgit_worktree_entries (const bgit_repo *repo, bgit_odb *odb,
                       const char *objects_dir,
                       const bgit_index_entry *index, size_t n_index,
                       bgit_index_entry **out, size_t *n_out)
{
    bgit_index_entry *entries = calloc (n_index ? n_index : 1, sizeof *entries);
    if (!entries) return -1;
    size_t n = 0;
    for (size_t i = 0; i < n_index; i++) {
        char full[4096];
        if (snprintf (full, sizeof full, "%s/%s", repo->work_tree,
                      index[i].path) >= (int) sizeof full)
            continue;
        struct stat st;
        if (n && !strcmp (entries[n - 1].path, index[i].path)) continue;
        if (index[i].flags2 & BGIT_SKIP_WORKTREE) {
            /* Not looked at: the index stands for the file. */
            entries[n] = index[i];
            entries[n].flags2 = 0;
            if (!(entries[n].path = strdup (index[i].path))) {
                bgit_index_free_entries (entries, n);
                return -1;
            }
            n++;
            continue;
        }
        int beyond = bgit_worktree_beyond_link (repo, index[i].path);
        int gone = lstat (full, &st) < 0;
        int unseen = gone && !beyond && bgit_worktree_unseen (index[i].path);
        if (beyond || gone ||
            (S_ISDIR (st.st_mode) && index[i].mode != 0160000)) {
            /* Deleted: not in the tree, unless nobody is to look at the file, or
               can. */
            if (!unseen) if (((index[i].flags >> 12) & 3) ||
                (!(index[i].flags & 0x8000) && !(index[i].flags2 & 0x4000)))
                continue;
            entries[n] = index[i];
            entries[n].path = strdup (index[i].path);
            if (!entries[n].path) { bgit_index_free_entries (entries, n); return -1; }
            n++;
            continue;
        }
        bgit_index_entry *entry = &entries[n];
        memset (entry, 0, sizeof *entry);
        entry->path = strdup (index[i].path);
        if (!entry->path) { bgit_index_free_entries (entries, n); return -1; }
        entry->mode = bgit_worktree_mode_over (&st, index[i].mode);
        memcpy (entry->sha, index[i].sha, 20);
        /* A submodule's own HEAD stands for its content: there is nothing
           there to read, and reading it would be reading a directory. */
        if (index[i].mode == 0160000 && S_ISDIR (st.st_mode)) {
            char head[41];
            entry->mode = 0160000;
            if (bgit_submodule_head (full, head) == 0)
                bgit_hex_to_sha (head, entry->sha);
            n++;
            continue;
        }
        if (!bgit_worktree_matches (odb, full, &index[i], &st)) {
            unsigned char *content = NULL;
            size_t len = 0;
            char hex[41] = "";
            /* One that cannot be read differs, nobody can say how. */
            memset (entry->sha, 0, sizeof entry->sha);
            bgit_worktree_read (full, &st, objects_dir ? BGIT_CONVERT_WRITE | BGIT_CONVERT_TELL
                                                       : BGIT_CONVERT_TELL, &content, &len);
            if (content) {
                if (bgit_write_object (objects_dir, "blob", content, len,
                                       objects_dir != NULL, hex) == 0)
                    bgit_hex_to_sha (hex, entry->sha);
                free (content);
            }
        }
        n++;
    }
    *out = entries;
    *n_out = n;
    return 0;
}
