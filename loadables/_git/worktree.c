/* SPDX-License-Identifier: MIT */
/* _git/worktree.c — the working tree: walking it, and comparing it.
 * See worktree.h.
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
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>

#include "loadables.h"

#include "ignore.h"
#include "index.h"
#include "odb.h"
#include "rename.h"
#include "config.h"
#include "revision.h"
#include "refs.h"
#include "repo.h"
#include "tree.h"
#include "worktree.h"

int bgit_no_filemode, bgit_no_symlinks, bgit_convert_flags;
void (*bgit_convert_in) (const char *, int, unsigned char **, size_t *);
void (*bgit_convert_out) (const char *, const char *, int, unsigned char **, size_t *);
void (*bgit_convert_result) (const bgit_repo *, const bgit_index_entry *, size_t);
void *(*bgit_convert_enter) (const bgit_repo *, bgit_odb *, const bgit_config *);
void (*bgit_convert_leave) (void *);

uint32_t
bgit_worktree_mode_over (const struct stat *st, uint32_t indexed)
{
    if (S_ISDIR (st->st_mode) && indexed == 0160000) return indexed;
    if (S_ISREG (st->st_mode)) {
        if (bgit_no_symlinks && indexed == 0120000) return indexed;
        if (bgit_no_filemode && (indexed & 0170000) == 0100000) return indexed;
    }
    return bgit_worktree_mode (st);
}

uint32_t
bgit_worktree_mode (const struct stat *st)
{
    if (S_ISLNK (st->st_mode)) return 0120000;
    if (S_ISDIR (st->st_mode)) return 040000;
    return (st->st_mode & 0111) && !bgit_no_filemode ? 0100755 : 0100644;
}

/* A file's content as git would store it: a symbolic link is its target. */
int
bgit_worktree_read (const char *path, const struct stat *st, int flags,
                    unsigned char **out, size_t *len)
{
    if (S_ISLNK (st->st_mode)) {
        size_t size = (size_t) (st->st_size > 0 ? st->st_size : 4096);
        char *buf = malloc (size + 1);
        if (!buf) return -1;
        ssize_t got = readlink (path, buf, size);
        if (got < 0) { free (buf); return -1; }
        *out = (unsigned char *) buf;
        *len = (size_t) got;
        return 0;
    }
    /* To open a pipe would wait for somebody to write into it. */
    if (!S_ISREG (st->st_mode)) { errno = S_ISDIR (st->st_mode) ? EISDIR : EINVAL; return -1; }
    int fd = open (path, O_RDONLY);
    if (fd < 0) return -1;
    int rc = bgit_slurp_fd (fd, out, len);
    close (fd);
    if (rc == 0 && bgit_convert_in && S_ISREG (st->st_mode))
        bgit_convert_in (path, flags | bgit_convert_flags, out, len);
    return rc;
}

/* What HEAD names, following the symbolic step it normally is: reading a
   ref refuses a symbolic one, so the step is taken here. An unborn branch
   names nothing, and says so. */
static int
bgit_head_id (const bgit_repo *repo, char out[41])
{
    char name[256] = "HEAD";
    for (int step = 0; step < 5; step++) {
        if (bgit_ref_read (repo, name, out) == 0) return 0;
        char *target = NULL;
        if (bgit_symref_read (repo, name, &target) != 0) return -1;
        snprintf (name, sizeof name, "%s", target);
        free (target);
    }
    return -1;
}

int
bgit_submodule_head (const char *full_path, char out[41])
{
    bgit_repo repo;
    if (bgit_repo_open (full_path, &repo) < 0) return -1;
    char why[4096];
    if (bgit_repo_format (&repo, why, sizeof why)) {
        bgit_repo_release (&repo);
        return -1;
    }
    int rc = bgit_head_id (&repo, out);
    bgit_repo_release (&repo);
    return rc;
}

int
bgit_submodule_dirt (const char *full_path, int *changed, int *untracked)
{
    if (changed) *changed = 0;
    if (untracked) *untracked = 0;
    bgit_repo repo;
    bgit_odb odb;
    if (bgit_repo_open (full_path, &repo) < 0) return -1;
    char why[4096];
    if (bgit_repo_format (&repo, why, sizeof why)) {
        bgit_repo_release (&repo);
        return -1;
    }
    if (!repo.work_tree || bgit_odb_open (&repo, &odb) < 0) {
        bgit_repo_release (&repo);
        return -1;
    }
    odb.quiet = 1;
    char head[41], tree[41] = "";
    int have_head = bgit_head_id (&repo, head) == 0;
    int have_tree = have_head && bgit_commit_tree (&odb, head, tree) == 0;
    char index_path[4096];
    bgit_index_entry *index = NULL;
    size_t n_index = 0;
    snprintf (index_path, sizeof index_path, "%s/index", repo.git_dir);
    if (access (index_path, F_OK) < 0 ||
        bgit_index_read (index_path, &index, &n_index) < 0) {
        index = NULL;
        n_index = 0;
    }
    bgit_config cfg;
    memset (&cfg, 0, sizeof cfg);
    if (bgit_config_load (&cfg, &repo, NULL, 0) < 0) {
        bgit_config_release (&cfg);
        bgit_index_free_entries (index, n_index);
        bgit_odb_release (&odb);
        bgit_repo_release (&repo);
        return -1;
    }
    bgit_status_entry *entries = NULL;
    size_t n = 0;
    int rc = -1;
    void *kept = bgit_convert_enter ? bgit_convert_enter (&repo, &odb, &cfg) : NULL;
    if (bgit_status (&repo, &odb, &cfg, index, n_index,
                     have_tree ? tree : NULL, 0, 0, 0, &entries, &n) == 0) {
        for (size_t i = 0; i < n; i++) {
            if (entries[i].untracked) {
                if (untracked) *untracked = 1;
            } else if (entries[i].staged || entries[i].unstaged ||
                       entries[i].unmerged) {
                if (changed) *changed = 1;
            }
        }
        bgit_status_free (entries, n);
        rc = 0;
    }
    if (kept) bgit_convert_leave (kept);
    bgit_config_release (&cfg);
    bgit_index_free_entries (index, n_index);
    bgit_odb_release (&odb);
    bgit_repo_release (&repo);
    return rc;
}

int (*bgit_submodule_ignored) (const char *path);

int
bgit_submodule_differs (const char *full_path, const bgit_index_entry *entry)
{
    int (*ignored) (const char *) = bgit_submodule_ignored;
    int level = ignored ? ignored (entry->path) : 0, changed = 0, untracked = 0;
    char head[41], stored[41];
    if (level > 2 || bgit_submodule_head (full_path, head) < 0) return 0;
    bgit_sha_to_hex (entry->sha, stored);
    if (strcmp (head, stored)) return 1;
    if (level > 1) return 0;
    /* The same commit, but a working tree of its own that has moved on. */
    bgit_submodule_ignored = NULL;
    bgit_submodule_dirt (full_path, &changed, &untracked);
    bgit_submodule_ignored = ignored;
    return changed || (untracked && !level);
}

int
bgit_submodule_state (const bgit_repo *repo, const char *path)
{
    int (*ignored) (const char *) = bgit_submodule_ignored;
    int level = ignored ? ignored (path) : 0, changed = 0, untracked = 0;
    char full[4200];
    struct stat st;
    if (level > 1 || !repo->work_tree || bgit_worktree_beyond_link (repo, path) ||
        snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >= (int) sizeof full ||
        lstat (full, &st) < 0 || !S_ISDIR (st.st_mode))
        return 0;
    bgit_submodule_ignored = NULL;
    bgit_submodule_dirt (full, &changed, &untracked);
    bgit_submodule_ignored = ignored;
    return (changed ? 2 : 0) | (untracked && !level ? 1 : 0);
}

int
bgit_worktree_matches (bgit_odb *odb, const char *full_path,
                       const bgit_index_entry *entry, const struct stat *st)
{
    (void) odb;
    /* Told to take it as it stands, or to do without it. */
    if ((entry->flags & 0x8000) || (entry->flags2 & 0x4000)) return 1;
    /* A submodule is a commit id, not a file: what the repository over
       there has checked out is what it is held against, and the directory
       itself is never read. One that was never cloned has nothing to say,
       which is what git says about it. */
    if (entry->mode == 0160000) {
        if (!S_ISDIR (st->st_mode)) return 0;
        char head[41];
        if (bgit_submodule_head (full_path, head) < 0) return 1;
        char stored[41];
        bgit_sha_to_hex (entry->sha, stored);
        return !strcmp (head, stored);
    }
    /* A folder, a pipe or a device is no file of git's, and to open one may wait. */
    if (!S_ISREG (st->st_mode) && !S_ISLNK (st->st_mode)) return 0;
    if (entry->mode != bgit_worktree_mode_over (st, entry->mode)) return 0;
    /* The index records stat data; when it still agrees, the file is
       unchanged and need not be read — unless the entry is racy, written in
       the same tick as the index, when only the content can say. */
    /* Seconds only, which is what git compares: it records the finer part
       and reads it back, but only a build with USE_NSEC — which the stock
       one is not — holds a file against it. What that leaves open, a
       change made in the same second the index was written, is what the
       racy rule below covers. */
    if (!bgit_index_racy (entry) &&
        entry->size == (uint32_t) st->st_size &&
        entry->mtime_sec == (uint32_t) st->st_mtim.tv_sec &&
        entry->ctime_sec == (uint32_t) st->st_ctim.tv_sec &&
        entry->ino == (uint32_t) st->st_ino &&
        entry->uid == (uint32_t) st->st_uid && entry->gid == (uint32_t) st->st_gid)
        return 1;
    /* Another size is a change, whatever a filter would make of it. */
    if (entry->size && entry->size != (uint32_t) st->st_size) return 0;
    unsigned char *content = NULL;
    size_t len = 0;
    if (bgit_worktree_read (full_path, st, 0, &content, &len) < 0) return 0;
    char sha[41];
    int rc = bgit_write_object (NULL, "blob", content, len, 0, sha);
    free (content);
    if (rc < 0) return 0;
    char stored[41];
    bgit_sha_to_hex (entry->sha, stored);
    return strcmp (sha, stored) == 0;
}

/* ---- walking ----------------------------------------------------------- */

static int
bgit_name_cmp (const void *a, const void *b)
{
    return strcmp (*(const char *const *) a, *(const char *const *) b);
}

static int
bgit_walk_at (const bgit_repo *repo, const char *relative, bgit_walk_fn fn,
              void *ctx)
{
    char dir[4096];
    if (snprintf (dir, sizeof dir, "%s%s%s", repo->work_tree,
                  *relative ? "/" : "", relative) >= (int) sizeof dir)
        return -1;
    DIR *handle = opendir (dir);
    if (!handle) {
        if (errno != ENOENT && errno != ENOTDIR) {
            int why = errno;
            fflush (stdout);
            fprintf (stderr, "warning: could not open directory '%s%s': %s\n", relative,
                     *relative ? "/" : "./", strerror (why));
        }
        return 0;
    }
    char **names = NULL;
    size_t n = 0, cap = 0;
    struct dirent *entry;
    while ((entry = bgit_readdir (handle)) != NULL) {
        if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..")) continue;
        if (!*relative && !strcmp (entry->d_name, ".git")) continue;
        if (n == cap) {
            size_t next = cap ? cap * 2 : 32;
            char **grown = realloc (names, next * sizeof *grown);
            if (!grown) { closedir (handle); goto oom; }
            names = grown;
            cap = next;
        }
        /* What the folder says of its kind stands behind the name. */
        size_t len = strlen (entry->d_name);
        names[n] = malloc (len + 2);
        if (!names[n]) { closedir (handle); goto oom; }
        memcpy (names[n], entry->d_name, len + 1);
        names[n++][len + 1] = (char) entry->d_type;
    }
    closedir (handle);
    if (n > 1) qsort (names, n, sizeof *names, bgit_name_cmp);

    int rc = 0;
    for (size_t i = 0; i < n && rc >= 0; i++) {
        char path[4096], full[4096];
        if (snprintf (path, sizeof path, "%s%s%s", relative,
                      *relative ? "/" : "", names[i]) >= (int) sizeof path)
            continue;
        if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >=
            (int) sizeof full)
            continue;
        int kind = names[i][strlen (names[i]) + 1];
        if (kind != DT_DIR && kind != DT_REG && kind != DT_LNK) {
            struct stat st;
            if (lstat (full, &st) < 0) {
                bgit_worktree_unseen (path);
                continue;
            }
            kind = S_ISDIR (st.st_mode) ? DT_DIR : S_ISREG (st.st_mode) ? DT_REG
                   : S_ISLNK (st.st_mode) ? DT_LNK : DT_UNKNOWN;
        }
        int is_dir = kind == DT_DIR;
        int answer = fn (ctx, path, is_dir, is_dir || kind != DT_UNKNOWN);
        if (answer < 0) { rc = -1; break; }
        if (is_dir && answer == 0) {
            /* A directory holding its own .git is another repository. */
            char nested[4096];
            if (snprintf (nested, sizeof nested, "%s/.git", full) < (int) sizeof nested &&
                access (nested, F_OK) == 0)
                continue;
            rc = bgit_walk_at (repo, path, fn, ctx);
        }
    }
    for (size_t i = 0; i < n; i++) free (names[i]);
    free (names);
    return rc;
oom:
    for (size_t i = 0; i < n; i++) free (names[i]);
    free (names);
    return -1;
}

int
bgit_worktree_walk (const bgit_repo *repo, bgit_walk_fn fn, void *ctx)
{
    if (!repo->work_tree) return 0;
    return bgit_walk_at (repo, "", fn, ctx);
}

int
bgit_worktree_unseen (const char *path)
{
    int why = errno;
    if (why == ENOENT || why == ENOTDIR) return 0;
    fflush (stdout);
    fprintf (stderr, "%s: %s\n", path, strerror (why));
    errno = why;
    return 1;
}

/* Is a directory on the way to PATH a link? What is behind it is not the
   file the path means. */
int
bgit_worktree_beyond_link (const bgit_repo *repo, const char *path)
{
    /* Paths come in order, so most are in the directory of the one before. */
    static char last[4096];
    static int was;
    const char *end = strrchr (path, '/');
    char full[4096];
    if (!end) return 0;
    if ((size_t) snprintf (full, sizeof full, "%s/%.*s", repo->work_tree,
                           (int) (end - path), path) >= sizeof full)
        return 0;
    if (!strcmp (full, last)) return was;
    strcpy (last, full);
    was = 0;
    for (char *slash = full + strlen (repo->work_tree); slash && !was; ) {
        struct stat st;
        slash = strchr (slash + 1, '/');
        if (slash) *slash = '\0';
        was = lstat (full, &st) == 0 && S_ISLNK (st.st_mode);
        if (slash) *slash = '/';
    }
    return was;
}

/* ---- status ------------------------------------------------------------ */

struct bgit_status_build {
    bgit_status_entry *entries;
    size_t n, cap;
    /* Where a path already sits, so that finding it again is a lookup and
       not a walk: a status over a few thousand paths looks every one of
       them up at least twice. index+1, with 0 for an empty slot. */
    size_t *slots;
    size_t n_slots;
};

static unsigned long
bgit_status_hash (const char *path)
{
    unsigned long hash = (unsigned long) 1469598103934665603ULL;      /* FNV-1a */
    for (const unsigned char *p = (const unsigned char *) path; *p; p++) {
        hash ^= *p;
        hash *= 1099511628211UL;
    }
    return hash;
}

static void
bgit_status_place (struct bgit_status_build *build, size_t at)
{
    size_t mask = build->n_slots - 1;
    size_t slot = bgit_status_hash (build->entries[at].path) & mask;
    while (build->slots[slot]) slot = (slot + 1) & mask;
    build->slots[slot] = at + 1;
}

/* Put every entry back in the table, for when they have moved. */
static void
bgit_status_reindex (struct bgit_status_build *build)
{
    if (!build->slots) return;
    memset (build->slots, 0, build->n_slots * sizeof *build->slots);
    for (size_t i = 0; i < build->n; i++) bgit_status_place (build, i);
}

/* Keep the table at least twice the size of what it holds. Returns -1 only
   when there is no memory, and then the caller falls back to a walk. */
static int
bgit_status_room (struct bgit_status_build *build)
{
    if (build->slots && build->n_slots >= (build->n + 1) * 2) return 0;
    size_t want = build->n_slots ? build->n_slots * 2 : 64;
    while (want < (build->n + 1) * 2) want *= 2;
    size_t *grown = calloc (want, sizeof *grown);
    if (!grown) return -1;
    free (build->slots);
    build->slots = grown;
    build->n_slots = want;
    for (size_t i = 0; i < build->n; i++) bgit_status_place (build, i);
    return 0;
}

/* An untracked path is its own record: git lists a file that the index no
   longer has and an untracked file of the same name on separate lines. */
static bgit_status_entry *
bgit_status_append (struct bgit_status_build *build, const char *path)
{
    if (build->n == build->cap) {
        size_t next = build->cap ? build->cap * 2 : 32;
        bgit_status_entry *grown = realloc (build->entries, next * sizeof *grown);
        if (!grown) return NULL;
        build->entries = grown;
        build->cap = next;
    }
    bgit_status_entry *entry = &build->entries[build->n];
    memset (entry, 0, sizeof *entry);
    entry->path = strdup (path);
    if (!entry->path) return NULL;
    build->n++;
    if (bgit_status_room (build) == 0) bgit_status_place (build, build->n - 1);
    return entry;
}

static bgit_status_entry *
bgit_status_at (struct bgit_status_build *build, const char *path)
{
    if (build->slots) {
        size_t mask = build->n_slots - 1;
        size_t slot = bgit_status_hash (path) & mask;
        while (build->slots[slot]) {
            bgit_status_entry *entry = &build->entries[build->slots[slot] - 1];
            if (!strcmp (entry->path, path)) return entry;
            slot = (slot + 1) & mask;
        }
    } else
        for (size_t i = 0; i < build->n; i++)
            if (!strcmp (build->entries[i].path, path))
                return &build->entries[i];
    return bgit_status_append (build, path);
}

struct bgit_untracked_ctx {
    const bgit_repo *repo;
    const bgit_index_entry *index;
    size_t n_index;
    int index_sorted;
    bgit_ignore *ignore;
    struct bgit_status_build *build;
    int untracked_all;
    int want_ignored;
    /* A directory already named as untracked: below it only what an
       ignore rule covers is named again. */
    char untracked_root[4096];
};

/* Entries kept in path order — an index, or a tree read out whole — can be
   searched rather than walked, and a status over a few thousand paths is
   otherwise all walking: every path visited would be held against every
   entry there is. Whether they really are in order is worth the one pass
   it takes to find out, because nothing here writes them. */
static int
bgit_entries_sorted (const bgit_index_entry *entries, size_t n)
{
    for (size_t i = 1; i < n; i++)
        if (strcmp (entries[i - 1].path, entries[i].path) > 0) return 0;
    return 1;
}

/* The first entry that does not sort before PATH's first LEN bytes. */
static size_t
bgit_entry_lower_bound (const bgit_index_entry *entries, size_t n,
                        const char *path, size_t len)
{
    size_t low = 0, high = n;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        if (strncmp (entries[mid].path, path, len) < 0) low = mid + 1;
        else high = mid;
    }
    return low;
}

/* PATH's entry, or NULL. With several stages of it, the first — which is
   what a walk from the start would have found. */
static const bgit_index_entry *
bgit_entry_find (const bgit_index_entry *entries, size_t n, const char *path,
                 int sorted)
{
    if (!sorted) {
        for (size_t i = 0; i < n; i++)
            if (!strcmp (entries[i].path, path)) return &entries[i];
        return NULL;
    }
    size_t at = bgit_entry_lower_bound (entries, n, path, strlen (path));
    return at < n && !strcmp (entries[at].path, path) ? &entries[at] : NULL;
}

/* Does the index hold this path, or anything under it? */
static int
bgit_index_covers (const bgit_index_entry *index, size_t n, const char *path,
                   int is_dir, int sorted)
{
    size_t len = strlen (path);
    if (!sorted) {
        for (size_t i = 0; i < n; i++) {
            if (!is_dir) {
                if (!strcmp (index[i].path, path)) return 1;
                continue;
            }
            if (!strncmp (index[i].path, path, len) && index[i].path[len] == '/')
                return 1;
        }
        return 0;
    }
    if (!is_dir) {
        size_t at = bgit_entry_lower_bound (index, n, path, len);
        return at < n && !strcmp (index[at].path, path);
    }
    /* What is under a directory sorts after a sibling whose name carries
       the same prefix and then a byte below '/' — "t/git-http.py" comes
       before "t/git/x.sh" — so the slash is part of what is searched for. */
    char under[4096];
    if ((size_t) snprintf (under, sizeof under, "%s/", path) >= sizeof under) {
        for (size_t i = 0; i < n; i++)
            if (!strncmp (index[i].path, path, len) && index[i].path[len] == '/')
                return 1;
        return 0;
    }
    size_t at = bgit_entry_lower_bound (index, n, under, len + 1);
    return at < n && !strncmp (index[at].path, under, len + 1);
}

/* Does the index hold this directory whole, as a submodule? */
static int
bgit_index_links (const bgit_index_entry *index, size_t n, const char *path,
                  int sorted)
{
    const bgit_index_entry *entry = bgit_entry_find (index, n, path, sorted);
    return entry && entry->mode == 0160000;
}

/* Does this directory hold anything git would report? An empty one, or one
   holding only ignored files, is not mentioned at all. */
static int
bgit_dir_has_content (const bgit_repo *repo, const bgit_ignore *ignore,
                      const char *relative)   /* IGNORE may be NULL */
{
    char dir[4096];
    if (snprintf (dir, sizeof dir, "%s/%s", repo->work_tree, relative) >=
        (int) sizeof dir)
        return 0;
    DIR *handle = opendir (dir);
    if (!handle) {
        if (errno != ENOENT && errno != ENOTDIR) {
            int why = errno;
            fflush (stdout);
            fprintf (stderr, "warning: could not open directory '%s/': %s\n", relative,
                     strerror (why));
        }
        return 0;
    }
    struct dirent *entry;
    int found = 0;
    while (!found && (entry = bgit_readdir (handle)) != NULL) {
        if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..")) continue;
        char path[4096], full[4096];
        if (snprintf (path, sizeof path, "%s/%s", relative, entry->d_name) >=
            (int) sizeof path)
            continue;
        if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >=
            (int) sizeof full)
            continue;
        struct stat st;
        if (lstat (full, &st) < 0) {
            bgit_worktree_unseen (path);
            continue;
        }
        int is_dir = S_ISDIR (st.st_mode);
        if (!is_dir && !S_ISREG (st.st_mode) && !S_ISLNK (st.st_mode)) continue;
        const bgit_ignore_rule *rule = NULL;
        if (ignore && bgit_ignore_match (ignore, path, is_dir, &rule)) continue;
        found = is_dir ? bgit_dir_has_content (repo, ignore, path) : 1;
    }
    closedir (handle);
    return found;
}

/* Is there anything at all in this directory? An empty one is not named,
   however it is asked for. */
static int
bgit_dir_has_entries (const bgit_repo *repo, const char *relative)
{
    char dir[4096];
    if ((size_t) snprintf (dir, sizeof dir, "%s/%s", repo->work_tree,
                           relative) >= sizeof dir)
        return 0;
    DIR *handle = opendir (dir);
    if (!handle) return 0;
    struct dirent *entry;
    int found = 0;
    while (!found && (entry = bgit_readdir (handle)) != NULL)
        found = strcmp (entry->d_name, ".") && strcmp (entry->d_name, "..");
    closedir (handle);
    return found;
}

/* ---- what the index does not hold -------------------------------------- */

struct bgit_others_ctx {
    const bgit_repo *repo;
    const bgit_index_entry *index;
    size_t n_index;
    int index_sorted;
    bgit_ignore *ignore;
    int directory;              /* 2: but not one with nothing in it */
    int only_ignored;
    /* The ignored directory being listed from, so that what is under it is
       known to be ignored too however it is named. */
    char ignored_root[4096];
    char **paths;
    size_t n, cap;
};

static int
bgit_others_add (struct bgit_others_ctx *ctx, const char *path, int is_dir)
{
    if (ctx->n == ctx->cap) {
        size_t cap = ctx->cap ? ctx->cap * 2 : 32;
        char **grown = realloc (ctx->paths, cap * sizeof *grown);
        if (!grown) return -1;
        ctx->paths = grown;
        ctx->cap = cap;
    }
    char held[4096];
    snprintf (held, sizeof held, "%s%s", path, is_dir ? "/" : "");
    char *copy = strdup (held);
    if (!copy) return -1;
    ctx->paths[ctx->n++] = copy;
    return 0;
}

static int
bgit_path_under (const char *path, const char *root)
{
    size_t len = strlen (root);
    return len && !strncmp (path, root, len) && path[len] == '/';
}

static int
bgit_others_visit (void *vctx, const char *path, int is_dir,
                   int plain)
{
    struct bgit_others_ctx *ctx = vctx;
    if (!is_dir && !plain) return 0;
    int within = bgit_path_under (path, ctx->ignored_root);
    if (!within) *ctx->ignored_root = '\0';
    const bgit_ignore_rule *rule = NULL;
    int ignored = within ||
                  bgit_ignore_match (ctx->ignore, path, is_dir, &rule);
    if (is_dir) {
        if (bgit_index_links (ctx->index, ctx->n_index, path,
                              ctx->index_sorted))
            return 1;        /* the index holds it whole: a submodule */
        /* A directory can hold rules of its own, and they decide what is
           under it. */
        if (bgit_ignore_enter (ctx->ignore, ctx->repo, path) < 0) return -1;
        if (bgit_index_covers (ctx->index, ctx->n_index, path, 1,
                               ctx->index_sorted))
            return 0;        /* tracked files inside: whatever the rules say */
        if (ignored) {
            if (!ctx->only_ignored) return 1;
            if (ctx->directory)
                return bgit_others_add (ctx, path, 1) < 0 ? -1 : 1;
            if (!within)
                snprintf (ctx->ignored_root, sizeof ctx->ignored_root, "%s",
                          path);
            return 0;        /* everything below it is ignored as well */
        }
        if (ctx->only_ignored) {
            /* Ignored files may still be below. A directory holding those
               alone is named as well, where whole directories are named. */
            if (ctx->directory &&
                bgit_dir_has_entries (ctx->repo, path) &&
                !bgit_dir_has_content (ctx->repo, ctx->ignore, path) &&
                bgit_others_add (ctx, path, 1) < 0)
                return -1;
            return 0;
        }
        if (!ctx->directory) return 0;
        /* ls-files names every directory the index does not reach into,
           an empty one included, unless it was told not to. */
        if (ctx->directory == 2 &&
            !bgit_dir_has_content (ctx->repo, ctx->ignore, path))
            return 1;
        return bgit_others_add (ctx, path, 1) < 0 ? -1 : 1;
    }
    if (bgit_index_covers (ctx->index, ctx->n_index, path, 0, ctx->index_sorted))
        return 0;
    if (ctx->only_ignored ? !ignored : ignored) return 0;
    return bgit_others_add (ctx, path, 0) < 0 ? -1 : 0;
}

int
bgit_worktree_others (const bgit_repo *repo, bgit_ignore *ignore,
                      const bgit_index_entry *index, size_t n_index,
                      int directory, int only_ignored,
                      char ***out, size_t *n_out)
{
    *out = NULL;
    *n_out = 0;
    struct bgit_others_ctx ctx;
    memset (&ctx, 0, sizeof ctx);
    ctx.repo = repo;
    ctx.index = index;
    ctx.n_index = n_index;
    ctx.index_sorted = bgit_entries_sorted (index, n_index);
    ctx.ignore = ignore;
    ctx.directory = directory;
    ctx.only_ignored = only_ignored;
    int rc = bgit_worktree_walk (repo, bgit_others_visit, &ctx);
    if (rc < 0) {
        bgit_others_free (ctx.paths, ctx.n);
        return -1;
    }
    /* git lists them in path order, which is not the order a walk that
       sorts each directory's own names arrives at them in. */
    if (ctx.n > 1) qsort (ctx.paths, ctx.n, sizeof *ctx.paths, bgit_name_cmp);
    *out = ctx.paths;
    *n_out = ctx.n;
    return 0;
}

void
bgit_others_free (char **paths, size_t n)
{
    for (size_t i = 0; i < n; i++) free (paths[i]);
    free (paths);
}

/* The mode of something the index does not hold; 0 when it is gone. */
static uint32_t
bgit_worktree_mode_of (const bgit_repo *repo, const char *path)
{
    char full[4096];
    struct stat st;
    if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >= (int) sizeof full ||
        lstat (full, &st) < 0)
        return 0;
    return bgit_worktree_mode (&st);
}

static int
bgit_untracked_visit (void *vctx, const char *path, int is_dir,
                      int plain)
{
    if (!is_dir && !plain) return 0;
    struct bgit_untracked_ctx *ctx = vctx;
    int within = bgit_path_under (path, ctx->untracked_root);
    if (!within) *ctx->untracked_root = '\0';

    /* What the index holds is neither untracked nor ignored, whatever the
       rules say about the name. */
    if (is_dir ? bgit_index_links (ctx->index, ctx->n_index, path,
                                   ctx->index_sorted)
               : bgit_index_covers (ctx->index, ctx->n_index, path, 0,
                                    ctx->index_sorted))
        return is_dir ? 1 : 0;       /* a submodule, or a tracked file */
    if (is_dir) {
        /* A directory can hold rules of its own, and they decide what is
           under it. */
        if (bgit_ignore_enter (ctx->ignore, ctx->repo, path) < 0) return -1;
        if (bgit_index_covers (ctx->index, ctx->n_index, path, 1,
                               ctx->index_sorted))
            return 0;                /* tracked files inside: go on down */
        /* A directory where a file was is not named, only what is in it. */
        if (!ctx->untracked_all &&
            bgit_index_covers (ctx->index, ctx->n_index, path, 0,
                               ctx->index_sorted))
            return 1;
    }
    const bgit_ignore_rule *rule = NULL;
    int ignored = bgit_ignore_match (ctx->ignore, path, is_dir, &rule);
    if (ignored) {
        if (!ctx->want_ignored) return 1;
        /* With every untracked file named one by one, the ignored ones are
           named that way too. */
        if (is_dir && ctx->untracked_all && ctx->want_ignored < 2) return 0;
        if (!is_dir || bgit_dir_has_content (ctx->repo, NULL, path)) {
            char name[4096];
            snprintf (name, sizeof name, "%s%s", path, is_dir ? "/" : "");
            bgit_status_entry *entry = bgit_status_append (ctx->build, name);
            if (!entry) return -1;
            entry->ignored = 1;
        }
        return 1;      /* nothing below an ignored directory is reported */
    }
    if (is_dir) {
        if (!bgit_dir_has_content (ctx->repo, ctx->ignore, path)) {
            /* Nothing here but ignored files, if anything at all: git
               names the directory for them, and says nothing of an empty
               one. */
            if (!ctx->want_ignored) return 1;
            if (ctx->untracked_all || ctx->want_ignored > 1) return 0;
            if (bgit_dir_has_content (ctx->repo, NULL, path)) {
                char name[4096];
                snprintf (name, sizeof name, "%s/", path);
                bgit_status_entry *entry = bgit_status_append (ctx->build, name);
                if (!entry) return -1;
                entry->ignored = 1;
            }
            return 1;
        }
        char full[4200];
        snprintf (full, sizeof full, "%s/%s/.git", ctx->repo->work_tree, path);
        /* A repository of its own is named, never what is in it. */
        if (ctx->untracked_all && access (full, F_OK) < 0) return 0;
        if (within) return 0;   /* the name above it stands for this too */
        char name[4096];
        snprintf (name, sizeof name, "%s/", path);
        bgit_status_entry *entry = bgit_status_append (ctx->build, name);
        if (!entry) return -1;
        entry->untracked = 1;
        entry->worktree_mode = bgit_worktree_mode_of (ctx->repo, path);
        /* git names the directory, not its contents — but an ignored file
           under it is still named, so the walk goes on when it must. */
        if (!ctx->want_ignored) return 1;
        snprintf (ctx->untracked_root, sizeof ctx->untracked_root, "%s", path);
        return 0;
    }
    if (within) return 0;
    bgit_status_entry *entry = bgit_status_append (ctx->build, path);
    if (!entry) return -1;
    entry->untracked = 1;
    entry->worktree_mode = bgit_worktree_mode_of (ctx->repo, path);
    return 0;
}

/* git groups its report: everything tracked first, then untracked, then
   ignored, each group in path order. */
static int
bgit_status_rank (const bgit_status_entry *entry)
{
    return entry->ignored ? 2 : entry->untracked ? 1 : 0;
}

static int
bgit_status_cmp (const void *a, const void *b)
{
    const bgit_status_entry *left = a, *right = b;
    int order = bgit_status_rank (left) - bgit_status_rank (right);
    if (order) return order;
    return strcmp (left->path, right->path);
}

/* A symlink, a file and a submodule are different kinds of thing: a path
   that changed from one to another is a typechange, not a modification. */
static int
bgit_status_kind (uint32_t mode)
{
    return mode == 0120000 ? 1 : mode == 0160000 ? 2 : 0;
}

static int
bgit_change_cmp (const void *a, const void *b)
{
    const bgit_diff_entry *left = a, *right = b;
    return strcmp (left->path, right->path);
}

/* Pair what is staged, as git diff --cached does. FIND holds the score that is
   enough, or 1, and may hold BGIT_STATUS_COPIES. */
static int
bgit_status_renames (struct bgit_status_build *build, bgit_odb *odb, const bgit_config *cfg,
                     int find)
{
    size_t n = 0, removed = 0;
    int gone = 0, added = 0, status = -1;
    for (size_t i = 0; i < build->n; i++) {
        gone |= build->entries[i].staged == 'D' ||
                (find & BGIT_STATUS_COPIES && build->entries[i].staged);
        added |= build->entries[i].staged == 'A';
    }
    if (!gone || !added) return 0;
    bgit_diff_entry *changes = calloc (build->n, sizeof *changes);
    if (!changes) return -1;
    for (size_t i = 0; i < build->n; i++) {
        const bgit_status_entry *entry = &build->entries[i];
        if (!entry->staged || entry->unmerged) continue;
        bgit_diff_entry *change = &changes[n];
        if (!(change->path = strdup (entry->path))) goto done;
        n++;
        change->status = (char) entry->staged;
        change->old_mode = entry->head_mode;
        change->new_mode = entry->index_mode;
        memcpy (change->old_sha, entry->head_sha, 41);
        memcpy (change->new_sha, entry->index_sha, 41);
    }
    if (n > 1) qsort (changes, n, sizeof *changes, bgit_change_cmp);
    bgit_rename_options how;
    memset (&how, 0, sizeof how);
    how.copies = (find & BGIT_STATUS_COPIES) != 0;
    how.minimum = find & ~BGIT_STATUS_COPIES;
    if (how.minimum < 2) how.minimum = 0;
    how.limit = bgit_rename_limit (cfg, "status.renamelimit");
    if (bgit_detect_moves (odb, NULL, &how, &changes, &n) < 0) goto done;
    for (size_t i = 0; i < n; i++) {
        if (changes[i].status != 'R' && changes[i].status != 'C') continue;
        bgit_status_entry *entry = bgit_status_at (build, changes[i].path), *was;
        if (!entry || !(entry->renamed_from = strdup (changes[i].from))) goto done;
        entry->staged = changes[i].status;
        entry->score = changes[i].score;
        entry->head_mode = changes[i].old_mode;
        memcpy (entry->head_sha, changes[i].old_sha, 41);
        if (!(was = bgit_status_at (build, changes[i].from))) goto done;
        /* The deletion has been accounted for. */
        if (was->staged == 'D') {
            was->staged = 0;
            removed++;
        }
    }
    status = 0;
    if (removed) {
        size_t kept = 0;
        for (size_t i = 0; i < build->n; i++) {
            bgit_status_entry *entry = &build->entries[i];
            if (!entry->staged && !entry->unmerged && !entry->unstaged && !entry->untracked &&
                !entry->ignored && !*entry->index_sha) {
                free (entry->path);
                free (entry->renamed_from);
            } else
                build->entries[kept++] = *entry;
        }
        build->n = kept;
        /* Where each path sits has to be said again. */
        bgit_status_reindex (build);
    }
done:
    bgit_diff_free (changes, n);
    return status;
}

struct bgit_status_known bgit_status_known;

int
bgit_status (const bgit_repo *repo, bgit_odb *odb, const bgit_config *cfg,
             const bgit_index_entry *index, size_t n_index,
             const char *head_tree, int untracked_all, int want_ignored,
             int find_renames, bgit_status_entry **out, size_t *n_out)
{
    struct bgit_status_build build;
    memset (&build, 0, sizeof build);
    int index_sorted = bgit_entries_sorted (index, n_index);

    /* A path the index holds in more than one stage is unmerged: it is
       reported by which stages exist, not by comparing anything. */
    for (size_t j = 0; j < n_index; j++) {
        int stage = (index[j].flags >> 12) & 3;
        if (!stage) continue;
        bgit_status_entry *entry = bgit_status_at (&build, index[j].path);
        if (!entry) goto oom;
        entry->unmerged |= 1 << stage;
        if (stage == 1) {
            entry->head_mode = index[j].mode;
            bgit_sha_to_hex (index[j].sha, entry->head_sha);
        } else if (stage == 2) {
            entry->index_mode = index[j].mode;
            bgit_sha_to_hex (index[j].sha, entry->index_sha);
        } else {
            entry->their_mode = index[j].mode;
            bgit_sha_to_hex (index[j].sha, entry->their_sha);
        }
        char full[4096];
        struct stat st;
        if (snprintf (full, sizeof full, "%s/%s", repo->work_tree,
                      index[j].path) < (int) sizeof full &&
            lstat (full, &st) == 0)
            entry->worktree_mode = bgit_worktree_mode_over (&st, index[j].mode);
    }

    /* HEAD against the index: what is staged. */
    bgit_index_entry *head = NULL;
    size_t n_head = 0;
    if (head_tree && bgit_read_tree (odb, head_tree, &head, &n_head) < 0)
        return -1;
    int head_sorted = bgit_entries_sorted (head, n_head);
    for (size_t i = 0; i < n_head; i++) {
        const bgit_index_entry *staged = bgit_entry_find (index, n_index,
                                                          head[i].path,
                                                          index_sorted);
        if (staged && ((staged->flags >> 12) & 3)) continue;   /* unmerged */
        bgit_status_entry *entry = bgit_status_at (&build, head[i].path);
        if (!entry) goto oom;
        entry->head_mode = head[i].mode;
        bgit_sha_to_hex (head[i].sha, entry->head_sha);
        if (!staged || (staged->flags2 & 0x2000)) {
            entry->staged = 'D';
            continue;
        }
        entry->index_mode = staged->mode;
        bgit_sha_to_hex (staged->sha, entry->index_sha);
        if (bgit_status_kind (head[i].mode) != bgit_status_kind (staged->mode))
            entry->staged = 'T';        /* a file where a symlink was, or back */
        else if (memcmp (head[i].sha, staged->sha, 20) != 0 ||
                 head[i].mode != staged->mode)
            entry->staged = 'M';
    }
    for (size_t j = 0; j < n_index; j++) {
        if ((index[j].flags >> 12) & 3) continue;
        /* A path that is only meant to be added is not staged yet. */
        if (bgit_entry_find (head, n_head, index[j].path, head_sorted) ||
            (index[j].flags2 & 0x2000))
            continue;
        bgit_status_entry *entry = bgit_status_at (&build, index[j].path);
        if (!entry) goto oom;
        entry->index_mode = index[j].mode;
        bgit_sha_to_hex (index[j].sha, entry->index_sha);
        entry->staged = head_tree ? 'A' : 'A';
    }
    bgit_index_free_entries (head, n_head);
    head = NULL;
    n_head = 0;

    /* A staged deletion and a staged addition of much the same content are one
       rename: the same pairing git does, and reported the same way. */
    if (find_renames && bgit_status_renames (&build, odb, cfg, find_renames) < 0) goto oom;

    /* The index against the working tree: what is not staged. An unmerged
       path is left alone; its stages already say what happened. */
    for (size_t j = 0; j < n_index; j++) {
        if ((index[j].flags >> 12) & 3) continue;
        char full[4096];
        if (snprintf (full, sizeof full, "%s/%s", repo->work_tree,
                      index[j].path) >= (int) sizeof full)
            continue;
        struct stat st;
        bgit_status_entry *entry = NULL;
        if ((index[j].flags & 0x8000) || (index[j].flags2 & 0x4000)) continue;
        int module = index[j].mode == 0160000;
        if (module && bgit_submodule_ignored && bgit_submodule_ignored (index[j].path) > 2) continue;
        /* A file in the place of a submodule is a change like that of any file. */
        module = module && lstat (full, &st) == 0 && S_ISDIR (st.st_mode);
        if (bgit_status_known.index == index && bgit_status_known.n == n_index &&
            bgit_status_known.same[j] && !module && !(index[j].flags2 & 0x2000))
            continue;
        int beyond = bgit_worktree_beyond_link (repo, index[j].path);
        int gone = lstat (full, &st) < 0;
        if (gone && !beyond && bgit_worktree_unseen (index[j].path)) continue;
        /* A directory where the file was is no change to the file. */
        if (beyond || gone ||
            (S_ISDIR (st.st_mode) && index[j].mode != 0160000)) {
            entry = bgit_status_at (&build, index[j].path);
            if (!entry) goto oom;
            entry->unstaged = 'D';
        } else if (index[j].flags2 & 0x2000) {
            entry = bgit_status_at (&build, index[j].path);
            if (!entry) goto oom;
            entry->worktree_mode = bgit_worktree_mode_over (&st, index[j].mode);
            entry->unstaged = 'A';
            continue;
        } else if (module ? bgit_submodule_differs (full, &index[j])
                          : !bgit_worktree_matches (odb, full, &index[j], &st)) {
            entry = bgit_status_at (&build, index[j].path);
            if (!entry) goto oom;
            entry->worktree_mode = module
                                   ? 0160000 : bgit_worktree_mode_over (&st, index[j].mode);
            entry->unstaged = bgit_status_kind (index[j].mode) !=
                              bgit_status_kind (entry->worktree_mode)
                              ? 'T' : 'M';
        } else {
            continue;
        }
        if (!entry->index_mode) {
            entry->index_mode = index[j].mode;
            bgit_sha_to_hex (index[j].sha, entry->index_sha);
        }
    }

    /* Everything else in the working tree: untracked, or ignored. */
    bgit_ignore ignore;
    if (bgit_ignore_load (&ignore, repo, cfg) < 0) goto oom;
    struct bgit_untracked_ctx ctx = {
        .repo = repo, .index = index, .n_index = n_index,
        .index_sorted = index_sorted, .ignore = &ignore,
        .build = &build, .untracked_all = untracked_all,
        .want_ignored = want_ignored
    };
    int rc = bgit_worktree_walk (repo, bgit_untracked_visit, &ctx);
    bgit_ignore_release (&ignore);
    if (rc < 0) goto oom;

    /* Only what changed is reported; a file that matches everywhere is not
       mentioned, which is what git prints. */
    size_t kept = 0;
    for (size_t i = 0; i < build.n; i++) {
        bgit_status_entry *entry = &build.entries[i];
        if (entry->staged || entry->unstaged || entry->untracked ||
            entry->ignored || entry->unmerged) {
            if (kept != i) build.entries[kept] = *entry;
            kept++;
        } else {
            free (entry->path);
        }
    }
    build.n = kept;
    free (build.slots);                 /* the paths have moved; it is done */
    build.slots = NULL;
    build.n_slots = 0;

    if (build.n > 1)
        qsort (build.entries, build.n, sizeof *build.entries, bgit_status_cmp);
    *out = build.entries;
    *n_out = build.n;
    return 0;
oom:
    bgit_index_free_entries (head, n_head);
    free (build.slots);
    bgit_status_free (build.entries, build.n);
    return -1;
}

void
bgit_status_free (bgit_status_entry *entries, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        free (entries[i].path);
        free (entries[i].renamed_from);
    }
    free (entries);
}
