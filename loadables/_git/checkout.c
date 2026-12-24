/* SPDX-License-Identifier: MIT */
/* _git/checkout.c — putting a tree into the working tree and the index.
 * See checkout.h.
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
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <sys/stat.h>

#include "loadables.h"

#include "checkout.h"
#include "config.h"
#include "ignore.h"
#include "index.h"
#include "odb.h"
#include "repo.h"
#include "tree.h"
#include "worktree.h"

/* Walk through held directory descriptors: checking with lstat and then
   opening the full pathname would leave a symlink-swap window. O_PATH, because a
   folder on the way need not be one that the user may read. */
int
bgit_worktree_parent (const char *path, int create, const char **name)
{
    if (!path || !*path) { errno = EINVAL; return -1; }
    int fd = open (*path == '/' ? "/" : ".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    const char *part = path + (*path == '/');
    const char *slash;
    while ((slash = strchr (part, '/')) != NULL) {
        size_t len = (size_t) (slash - part);
        if (len == 0 || (len == 1 && part[0] == '.')) {
            part = slash + 1;
            continue;
        }
        if (len == 2 && !memcmp (part, "..", 2)) {
            close (fd); errno = EINVAL; return -1;
        }
        char *component = strndup (part, len);
        if (!component) { close (fd); return -1; }
        int next = openat (fd, component,
                           O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0 && errno == ENOENT && create &&
            (mkdirat (fd, component, 0777) == 0 || errno == EEXIST))
            next = openat (fd, component,
                           O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved_errno = errno;
        free (component);
        close (fd);
        if (next < 0) { errno = saved_errno; return -1; }
        fd = next;
        part = slash + 1;
    }
    if (!*part || !strcmp (part, ".") || !strcmp (part, "..")) {
        close (fd); errno = EINVAL; return -1;
    }
    *name = part;
    return fd;
}

int
bgit_worktree_unlink (const char *path)
{
    const char *name;
    int parent = bgit_worktree_parent (path, 0, &name);
    if (parent < 0) return -1;
    int rc = unlinkat (parent, name, 0);
    int saved_errno = errno;
    close (parent);
    errno = saved_errno;
    return rc;
}

/* The directory the last file of a checkout went to, held open. Files come in
   the order of their paths, so most go to where the one before them went, and
   the way there need not be walked again for each. */
struct bgit_checkout_place {
    int fd;                      /* -1 when none is held */
    size_t len;
    char dir[4096];              /* its path, up to and with the last slash */
};

/* How much of PATH is its directory, when that is the one held; else 0. */
static size_t
bgit_checkout_held (const struct bgit_checkout_place *place, const char *path)
{
    if (!place || place->fd < 0 || strncmp (path, place->dir, place->len) ||
        strchr (path + place->len, '/'))
        return 0;
    return place->len;
}

static void
bgit_checkout_leave (struct bgit_checkout_place *place)
{
    if (place->fd >= 0) close (place->fd);
    place->fd = -1;
}

/* bgit_worktree_parent, by way of PLACE when there is one. The caller closes
   what it gets either way. */
static int
bgit_checkout_parent (struct bgit_checkout_place *place, const char *path,
                      const char **name)
{
    size_t held = bgit_checkout_held (place, path);
    if (held && path[held] && strcmp (path + held, ".") &&
        strcmp (path + held, "..")) {
        *name = path + held;
        return fcntl (place->fd, F_DUPFD_CLOEXEC, 0);
    }
    int parent = bgit_worktree_parent (path, 1, name);
    const char *slash = strrchr (path, '/');
    if (parent < 0 || !place || !slash) return parent;
    bgit_checkout_leave (place);
    place->len = (size_t) (slash + 1 - path);
    if (place->len < sizeof place->dir) {
        memcpy (place->dir, path, place->len);
        place->dir[place->len] = '\0';
        place->fd = fcntl (parent, F_DUPFD_CLOEXEC, 0);
    }
    return parent;
}

/* ---- somebody else at the same files --------------------------------------

   All files are looked at before the first one is written, and with many of
   them that takes a while. What was seen of each is noted here, and held
   against the file right before it is replaced or removed. One that somebody
   has changed since then stays. */
struct bgit_noted {
    struct bgit_noted *next;
    size_t name;                        /* where the path in the repository begins */
    int there;
    struct stat st;                     /* what it was, if it was there */
    uint32_t mode;                      /* and what the index says; 0: nothing */
    unsigned char sha[20];
    char path[];
};

static struct bgit_noted *bgit_noted[4096];

/* The file that was written last, as it was when it was closed. */
static struct {
    char *path;
    int known;                          /* not so when the file was kept */
    struct stat st;
} bgit_written;

static struct bgit_noted **
bgit_noted_at (const char *full)
{
    unsigned hash = 5381;
    for (const char *p = full; *p; p++) hash = hash * 33 + (unsigned char) *p;
    struct bgit_noted **at = &bgit_noted[hash % (sizeof bgit_noted / sizeof *bgit_noted)];
    while (*at && strcmp ((*at)->path, full)) at = &(*at)->next;
    return at;
}

/* From here on every file may be replaced, whatever it is. */
void
bgit_checkout_forget (void)
{
    for (size_t i = 0; i < sizeof bgit_noted / sizeof *bgit_noted; i++)
        for (struct bgit_noted *one = bgit_noted[i], *next; one; one = next) {
            next = one->next;
            free (one);
            bgit_noted[i] = next;
        }
}

/* Set by a command that has noted the files itself, for one bgit_checkout_tree. */
int bgit_checkout_noted;

/* Note what is at PATH now, before it is looked at. ENTRY is what the index
   has for it, or NULL. Without memory there is no note, and no check. */
void
bgit_checkout_note (const bgit_repo *repo, const char *path, const bgit_index_entry *entry)
{
    char full[4096];
    struct stat st;
    if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >= (int) sizeof full)
        return;
    int there = lstat (full, &st) == 0;
    if ((there && S_ISDIR (st.st_mode)) || (entry && entry->mode == 0160000)) return;
    struct bgit_noted **at = bgit_noted_at (full), *one = *at;
    if (!one) {
        if (!(one = calloc (1, sizeof *one + strlen (full) + 1))) return;
        strcpy (one->path, full);
        one->name = strlen (full) - strlen (path);
        *at = one;
    }
    one->there = there;
    if (there) one->st = st;
    one->mode = entry ? entry->mode : 0;
    if (entry) memcpy (one->sha, entry->sha, 20);
}

static void
bgit_checkout_kept_say (const char *path)
{
    fflush (stdout);
    fprintf (stderr, "warning: '%s' was changed while files were being updated; "
                     "it is left as it is\n", path);
}

static int
bgit_noted_same (const struct stat *a, const struct stat *b)
{
    return a->st_ino == b->st_ino && a->st_dev == b->st_dev && a->st_size == b->st_size &&
           a->st_mode == b->st_mode && a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

/* Remove the file at FULL, which is NAME in the folder PARENT, unless somebody
   has changed it since it was looked at: then it stays, which is said. The last
   look and the removal follow each other at once. With AGAIN the path stays
   noted, as one with nothing there. Returns 0; 1 when the file is kept; -1. */
static int
bgit_checkout_take (const char *full, int parent, const char *name, int again)
{
    struct bgit_noted **at = bgit_noted_at (full), *one = *at;
    struct stat st;
    int rc = 0;
    while (one && fstatat (parent, name, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
           !S_ISDIR (st.st_mode) && !(one->there && bgit_noted_same (&st, &one->st))) {
        /* Touched, but with the same content all the same? */
        bgit_index_entry plain;
        memset (&plain, 0, sizeof plain);
        plain.mode = one->mode;
        memcpy (plain.sha, one->sha, 20);
        if (!one->mode || !bgit_worktree_matches (NULL, full, &plain, &st)) {
            bgit_checkout_kept_say (full + one->name);
            rc = 1;
            break;
        }
        one->there = 1;
        one->st = st;
    }
    if (!rc) rc = unlinkat (parent, name, 0);
    int saved_errno = errno;
    if (one && again && (!rc || (rc < 0 && errno == ENOENT))) {
        one->there = 0;
        one->mode = 0;
    } else if (one) {
        *at = one->next;
        free (one);
    }
    errno = saved_errno;
    return rc;
}

/* The same by the path alone. */
static int
bgit_checkout_unlink (const char *full, int again)
{
    const char *name;
    int parent = bgit_worktree_parent (full, 0, &name);
    if (parent < 0) return -1;
    int rc = bgit_checkout_take (full, parent, name, again);
    int saved_errno = errno;
    close (parent);
    errno = saved_errno;
    return rc;
}

static void
bgit_written_at (const char *full, const struct stat *st)
{
    free (bgit_written.path);
    bgit_written.path = strdup (full);
    if ((bgit_written.known = st != NULL)) bgit_written.st = *st;
}

int
bgit_checkout_written (const char *full, struct stat *st)
{
    if (!bgit_written.path || strcmp (bgit_written.path, full)) return lstat (full, st);
    if (bgit_written.known) *st = bgit_written.st;
    return bgit_written.known ? 0 : -1;
}

static int
bgit_checkout_write_in (struct bgit_checkout_place *place, const char *full_path,
                        const unsigned char *data, size_t len, uint32_t mode)
{
    const char *name;
    struct stat st;
    int known = 0;
    bgit_written_at (full_path, NULL);
    struct bgit_noted *noted = *bgit_noted_at (full_path);
    size_t shown = noted ? noted->name : 0;
    int parent = bgit_checkout_parent (place, full_path, &name);
    if (parent < 0) {
        builtin_error ("cannot write %s: %s", full_path, strerror (errno));
        return -1;
    }
    int taken = bgit_checkout_take (full_path, parent, name, 0);
    if (taken > 0) {
        close (parent);
        return 0;
    }
    if (taken < 0 && errno != ENOENT) {
        int saved = errno;
        close (parent);
        builtin_error ("cannot write %s: %s", full_path, strerror (saved));
        return -1;
    }
    int rc = 0;
    if (mode == 0120000 && !bgit_no_symlinks) {
        char *target = malloc (len + 1);
        if (!target) { close (parent); return -1; }
        memcpy (target, data, len);
        target[len] = '\0';
        rc = symlinkat (target, parent, name) < 0 ? -1 : 0;
        known = !rc && fstatat (parent, name, &st, AT_SYMLINK_NOFOLLOW) == 0;
        int saved = errno;
        free (target);
        errno = saved;
    } else {
        int fd = openat (parent, name, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC |
                                       O_APPEND | (noted ? O_EXCL : O_TRUNC),
                         mode == 0100755 ? 0777 : 0666);
        if (fd < 0) rc = -1;
        else {
            size_t off = 0;
            while (off < len) {
                ssize_t wrote = write (fd, data + off, len - off);
                if (wrote <= 0) {
                    if (wrote < 0 && errno == EINTR) continue;
                    rc = -1;
                    break;
                }
                off += (size_t) wrote;
            }
            /* With another size somebody has added to it already. */
            known = fstat (fd, &st) == 0 && (size_t) st.st_size == len;
            if (close (fd) < 0) rc = -1;
        }
    }
    int saved_errno = errno;
    close (parent);
    if (rc < 0 && noted && saved_errno == EEXIST) {     /* made just now */
        bgit_checkout_kept_say (full_path + shown);
        return 0;
    }
    errno = saved_errno;
    if (rc < 0)
        builtin_error ("cannot write %s: %s", full_path, strerror (errno));
    else if (known) bgit_written_at (full_path, &st);
    return rc;
}

int
bgit_checkout_write (const char *full_path, const unsigned char *data, size_t len,
                     uint32_t mode)
{
    return bgit_checkout_write_in (NULL, full_path, data, len, mode);
}

/* Say that the content of a file cannot be had. Returns -1. */
static int
bgit_checkout_unread (const char *path, const char *sha)
{
    fflush (stdout);
    fprintf (stderr, "error: unable to read sha1 file of %s (%s)\n", path, sha);
    return -1;
}

void
bgit_checkout_gather (bgit_odb *odb, const bgit_index_entry *entries, size_t n,
                      const char *wanted)
{
    if (!n || !bgit_odb_partial (odb)) return;
    unsigned char (*ids)[20] = malloc (n * sizeof *ids);
    size_t many = 0;
    for (size_t i = 0; ids && i < n; i++)
        if ((!wanted || wanted[i]) && entries[i].mode != 0160000)
            memcpy (ids[many++], entries[i].sha, 20);
    bgit_odb_gather (odb, (const unsigned char (*)[20]) ids, many);
    free (ids);
}

int
bgit_checkout_there (bgit_odb *odb, const char *path, const unsigned char sha[20],
                     uint32_t mode)
{
    char hex[41];
    if (mode == 0160000) return 1;
    bgit_sha_to_hex (sha, hex);
    if (bgit_odb_has (odb, hex)) return 1;
    bgit_checkout_unread (path, hex);
    return 0;
}

static int
bgit_checkout_file_in (struct bgit_checkout_place *place, bgit_odb *odb, const char *name,
                       const char *full_path, const char *sha, uint32_t mode)
{
    enum bgit_type type;
    unsigned char *data = NULL;
    size_t len = 0;
    if (mode == 0160000) {
        /* A submodule: SHA is a commit of the other repository. All that belongs
           here is a folder for it; what is there already is left alone. */
        const char *name;
        struct stat st;
        if (lstat (full_path, &st) == 0) return 0;
        int parent = bgit_worktree_parent (full_path, 1, &name);
        int rc = parent < 0 ? -1 : mkdirat (parent, name, 0777);
        if (rc < 0) builtin_error ("cannot write %s: %s", full_path, strerror (errno));
        if (parent >= 0) close (parent);
        return rc;
    }
    if (bgit_odb_read (odb, sha, &type, &data, &len) < 0)
        return bgit_checkout_unread (name, sha);
    if (type == BGIT_BLOB && bgit_convert_out && (mode & 0170000) == 0100000) {
        /* A filter that fails leaves no file, not the one that was there. And it
           may take its time: whatever is there after it is new. */
        if (bgit_checkout_unlink (full_path, 1) > 0) {
            bgit_written_at (full_path, NULL);
            free (data);
            return 0;
        }
        bgit_convert_out (full_path, sha, 0, &data, &len);
    }
    int rc = type == BGIT_BLOB ? bgit_checkout_write_in (place, full_path, data, len,
                                                      mode) : -1;
    free (data);
    return rc;
}

int
bgit_checkout_file (bgit_odb *odb, const char *full_path, const char *sha,
                    uint32_t mode)
{
    return bgit_checkout_file_in (NULL, odb, full_path, full_path, sha, mode);
}

/* ---- a submodule that gives way to a file ------------------------------ */

/* Is there a repository in the folder FULL? 1 also when that cannot be told. */
static int
bgit_folder_has_repo (const char *full, int deep)
{
    DIR *dir = deep > 64 ? NULL : opendir (full);
    if (!dir) return 1;
    int found = 0;
    for (struct dirent *entry; !found && (errno = 0, entry = bgit_readdir (dir)); ) {
        char inner[4096];
        struct stat st;
        if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..")) continue;
        if (snprintf (inner, sizeof inner, "%s/%s", full, entry->d_name) >= (int) sizeof inner ||
            lstat (inner, &st) < 0) found = 1;
        else if (!strcmp (entry->d_name, ".git")) found = 1;
        else if (S_ISDIR (st.st_mode)) found = bgit_folder_has_repo (inner, deep + 1);
    }
    if (errno) found = 1;
    closedir (dir);
    return found;
}

/* Is the folder PATH outside of TOP, also when links are followed? */
static int
bgit_folder_outside (const char *path, const char *top)
{
    char real[PATH_MAX], real_top[PATH_MAX];
    if (!path || !realpath (path, real) || !realpath (top, real_top)) return 0;
    size_t len = strlen (real_top);
    return strncmp (real, real_top, len) || (real[len] && real[len] != '/');
}

static int bgit_submodule_alone (const char *top, const char *full, const char *sha, int deep);
static const bgit_index_entry *bgit_entry_search (const bgit_index_entry *entries, size_t n,
                                                  const char *path);

/* Is every repository below REL in the submodule FULL one of its own submodules,
   in its INDEX, with nothing to lose either? */
static int
bgit_submodule_inner (const char *top, const char *full, const char *rel,
                      const bgit_index_entry *index, size_t n, int deep)
{
    char place[4096];
    struct stat st;
    int alone = 1;
    if (deep > 64 || snprintf (place, sizeof place, "%s%s%s", full, *rel ? "/" : "", rel) >=
        (int) sizeof place) return 0;
    DIR *dir = opendir (place);
    if (!dir) return 0;
    for (struct dirent *entry; alone && (errno = 0, entry = bgit_readdir (dir)); ) {
        char path[4096], inner[8200], sha[41];
        if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..") ||
            (!*rel && !strcmp (entry->d_name, ".git")))
            continue;
        if (snprintf (path, sizeof path, "%s%s%s", rel, *rel ? "/" : "", entry->d_name) >=
            (int) sizeof path) { alone = 0; break; }
        snprintf (inner, sizeof inner, "%s/%s/.git", full, path);
        int repo = lstat (inner, &st) == 0;
        inner[strlen (inner) - 5] = '\0';
        if (lstat (inner, &st) < 0) alone = 0;
        else if (!S_ISDIR (st.st_mode)) continue;
        else if (!repo) alone = bgit_submodule_inner (top, full, path, index, n, deep + 1);
        else {
            const bgit_index_entry *known = bgit_entry_search (index, n, path);
            if (!known || known->mode != 0160000) alone = 0;
            else {
                bgit_sha_to_hex (known->sha, sha);
                alone = bgit_submodule_alone (top, inner, sha, deep + 1);
            }
        }
    }
    if (errno) alone = 0;
    closedir (dir);
    return alone;
}

/* Does the folder FULL hold no more than the commit SHA of a submodule whose git
   directory is outside of the folder TOP? A file that is marked, so that its changes
   are not seen, counts as something, and so does any repository that is not a
   submodule in turn, ignored or not. */
static int
bgit_submodule_alone (const char *top, const char *full, const char *sha, int deep)
{
    char link[4200], head[41];
    struct stat st;
    int changed = 0, untracked = 0;
    snprintf (link, sizeof link, "%s/.git", full);
    if (deep > 64 || lstat (link, &st) < 0 || !S_ISREG (st.st_mode) ||
        bgit_submodule_head (full, head) < 0 || strcmp (head, sha) ||
        bgit_submodule_dirt (full, &changed, &untracked) < 0 || changed || untracked)
        return 0;
    bgit_repo repo;
    bgit_index_entry *index = NULL;
    size_t n = 0;
    if (bgit_repo_open (full, &repo) < 0) return 0;
    int alone = bgit_folder_outside (repo.git_dir, top) &&
                bgit_folder_outside (repo.common_dir, top) &&
                snprintf (link, sizeof link, "%s/index", repo.git_dir) < (int) sizeof link &&
                bgit_index_read (link, &index, &n) == 0;
    for (size_t i = 0; i < n && alone; i++)
        alone = !(index[i].flags & 0x8000) && !(index[i].flags2 & BGIT_SKIP_WORKTREE);
    if (alone) alone = bgit_submodule_inner (top, full, "", index, n, deep);
    if (index) bgit_index_free_entries (index, n);
    bgit_repo_release (&repo);
    return alone;
}

/* The same for one that is not in another: nothing is lost with it. */
static int
bgit_submodule_spent (const char *full, const char *sha)
{
    return bgit_submodule_alone (full, full, sha, 0);
}

/* The submodules that were looked at and may go, with the commit each is at. */
static struct { char *full, sha[41]; } *bgit_yielding;
static size_t bgit_n_yielding;

/* May the submodule ENTRY, in the folder FULL, give way to a file? */
static int
bgit_submodule_yields (const char *full, const bgit_index_entry *entry)
{
    char sha[41];
    if (!entry || entry->mode != 0160000) return 0;
    bgit_sha_to_hex (entry->sha, sha);
    if (!bgit_submodule_spent (full, sha)) return 0;
    void *more = realloc (bgit_yielding, (bgit_n_yielding + 1) * sizeof *bgit_yielding);
    if (!more) return 0;
    bgit_yielding = more;
    if (!(bgit_yielding[bgit_n_yielding].full = strdup (full))) return 0;
    strcpy (bgit_yielding[bgit_n_yielding++].sha, sha);
    return 1;
}

static void
bgit_folder_remove (const char *full)
{
    char inner[4096];
    const char *name;
    struct stat st;
    DIR *dir = opendir (full);
    for (struct dirent *entry; dir && (entry = bgit_readdir (dir)); ) {
        if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..") ||
            snprintf (inner, sizeof inner, "%s/%s", full, entry->d_name) >= (int) sizeof inner ||
            lstat (inner, &st) < 0)
            continue;
        int parent;
        if (S_ISDIR (st.st_mode)) bgit_folder_remove (inner);
        else if ((parent = bgit_worktree_parent (inner, 0, &name)) >= 0) {
            unlinkat (parent, name, 0);
            close (parent);
        }
    }
    if (dir) closedir (dir);
    int parent = bgit_worktree_parent (full, 0, &name);
    if (parent < 0) return;
    unlinkat (parent, name, AT_REMOVEDIR);
    close (parent);
}

/* Take a directory out of the way of a file. Whoever asks has made sure that
   what is left in it may go; another repository in it stays all the same. */
void
bgit_checkout_clear_dir (const char *full)
{
    char inner[4096];
    const char *name;
    struct stat st;
    if (snprintf (inner, sizeof inner, "%s/.git", full) >= (int) sizeof inner) return;
    if (lstat (inner, &st) == 0) {
        /* Looked at once more: somebody may have been in there since. */
        for (size_t i = 0; i < bgit_n_yielding; i++)
            if (!strcmp (bgit_yielding[i].full, full)) {
                if (bgit_submodule_spent (full, bgit_yielding[i].sha)) bgit_folder_remove (full);
                break;
            }
        return;
    }
    DIR *dir = opendir (full);
    struct dirent *entry;
    while (dir && (entry = bgit_readdir (dir)) != NULL) {
        if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..") ||
            snprintf (inner, sizeof inner, "%s/%s", full, entry->d_name) >=
            (int) sizeof inner || lstat (inner, &st) < 0)
            continue;
        if (S_ISDIR (st.st_mode)) {
            bgit_checkout_clear_dir (inner);
            continue;
        }
        int parent = bgit_worktree_parent (inner, 0, &name);
        if (parent < 0) continue;
        unlinkat (parent, name, 0);
        close (parent);
    }
    if (dir) closedir (dir);
    int parent = bgit_worktree_parent (full, 0, &name);
    if (parent < 0) return;
    unlinkat (parent, name, AT_REMOVEDIR);
    close (parent);
}

static void bgit_checkout_remove_above (const bgit_repo *repo, char *full);

/* Remove a file, and any directory it leaves empty but the one the command
   was run in. */
void
bgit_checkout_remove_path (const bgit_repo *repo, const char *path)
{
    char full[4096];
    if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >=
        (int) sizeof full)
        return;
    int rc = bgit_checkout_unlink (full, 0);
    if (rc < 0 && errno != ENOENT && errno != ENOTDIR && errno != ELOOP) {
        int why = errno;
        fflush (stdout);
        fprintf (stderr, "warning: unable to unlink '%s': %s\n", path, strerror (why));
    }
    if (rc) return;
    bgit_checkout_remove_above (repo, full);
}

/* Remove the folders above FULL that are left empty. */
static void
bgit_checkout_remove_above (const bgit_repo *repo, char *full)
{
    char here[4096];
    if (!getcwd (here, sizeof here)) *here = '\0';
    char *slash = strrchr (full, '/');
    while (slash && (size_t) (slash - full) > strlen (repo->work_tree)) {
        *slash = '\0';
        const char *name;
        if (!strcmp (full, here)) break;
        int parent = bgit_worktree_parent (full, 0, &name);
        if (parent < 0) break;
        int rc = unlinkat (parent, name, AT_REMOVEDIR);
        close (parent);
        if (rc < 0) break;
        slash = strrchr (full, '/');
    }
}

/* The same for an entry with MODE. In the place of a submodule only an empty folder
   goes: neither another repository nor a file of the user's is git's to take away. */
void
bgit_checkout_remove_entry (const bgit_repo *repo, const char *path, uint32_t mode)
{
    char full[4096];
    const char *name;
    struct stat st;
    if (mode != 0160000) {
        bgit_checkout_remove_path (repo, path);
        return;
    }
    if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >= (int) sizeof full ||
        lstat (full, &st) < 0)
        return;
    int parent = bgit_worktree_parent (full, 0, &name);
    if (parent < 0) return;
    int rc = unlinkat (parent, name, AT_REMOVEDIR);
    if (rc < 0) {
        fflush (stdout);
        fprintf (stderr, "warning: unable to rmdir '%s': %s\n", path, strerror (errno));
    }
    close (parent);
    if (rc == 0) bgit_checkout_remove_above (repo, full);
}

/* Fill in an index entry from what was just written. A file that somebody has
   changed since then is not looked at again: the entry would hide the edit. */
static int
bgit_checkout_stat (const bgit_repo *repo, bgit_index_entry *entry)
{
    char full[4096];
    if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, entry->path) >=
        (int) sizeof full)
        return -1;
    struct stat st;
    int kept = bgit_written.path && !bgit_written.known && !strcmp (bgit_written.path, full);
    if (bgit_checkout_written (full, &st) < 0) return kept ? 0 : -1;
    uint32_t mode = entry->mode;
    bgit_index_entry_set_stat (entry, &st);
    entry->mode = bgit_worktree_mode_over (&st, mode);
    return 0;
}

/* Where PATH is among N entries in order, or would be: before all of its stages. */
static size_t
bgit_entry_place (const bgit_index_entry *entries, size_t n, const char *path)
{
    size_t low = 0, high = n;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (strcmp (entries[middle].path, path) < 0) low = middle + 1;
        else high = middle;
    }
    return low;
}

static const bgit_index_entry *
bgit_entry_for (const bgit_index_entry *entries, size_t n, const char *path)
{
    size_t at = bgit_entry_place (entries, n, path);
    return at < n && !strcmp (entries[at].path, path) ? &entries[at] : NULL;
}

/* An index is in order as it is read; what somebody has put together is made so. */
static void
bgit_entries_order (bgit_index_entry *entries, size_t n)
{
    for (size_t i = 1; i < n; i++)
        if (bgit_index_path_cmp (&entries[i - 1], &entries[i]) > 0) {
            qsort (entries, n, sizeof *entries, bgit_index_path_cmp);
            return;
        }
}

/* ---- moving from one tree to another ------------------------------------ */

int
bgit_lost_add (char **list, const char *path)
{
    size_t had = *list ? strlen (*list) : 0;
    char *more = realloc (*list, had + strlen (path) + 3);
    if (!more) return -1;
    sprintf (more + had, "\t%s\n", path);
    *list = more;
    return 0;
}

void
bgit_lost_release (struct bgit_lost *lost)
{
    free (lost->changed);
    free (lost->untracked);
    free (lost->removed);
    free (lost->directories);
    free (lost->unmerged);
    free (lost->stale);
    free (lost->first);
    memset (lost, 0, sizeof *lost);
}

static const bgit_index_entry *
bgit_entry_search (const bgit_index_entry *entries, size_t n, const char *path)
{
    size_t low = 0, high = n;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        int order = strcmp (entries[middle].path, path);
        if (!order) return &entries[middle];
        if (order < 0) low = middle + 1;
        else high = middle;
    }
    return NULL;
}

static int bgit_path_ignored (const bgit_ignore *ignore, const char *path);

/* Is there a file in this directory that the index does not hold, and that
   is not one of the ignored ones? */
static int
bgit_dir_untracked (const bgit_repo *repo, const bgit_ignore *ignore, const char *path,
                    const bgit_index_entry *index, size_t n)
{
    char full[4096];
    if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >=
        (int) sizeof full)
        return 1;
    DIR *dir = opendir (full);
    if (!dir) return 1;
    struct dirent *entry;
    int found = 0;
    while (!found && (entry = bgit_readdir (dir)) != NULL) {
        char inner[4096], place[8192];
        struct stat st;
        if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..")) continue;
        if (snprintf (inner, sizeof inner, "%s/%s", path, entry->d_name) >=
            (int) sizeof inner) { found = 1; break; }
        snprintf (place, sizeof place, "%s/%s", repo->work_tree, inner);
        if (bgit_entry_search (index, n, inner)) continue;
        if (lstat (place, &st) < 0) continue;
        if (S_ISDIR (st.st_mode)) {
            /* Another repository in here is never one that may go. */
            char inside[8300];
            snprintf (inside, sizeof inside, "%s/.git", place);
            found = access (inside, F_OK) == 0 ||
                    bgit_dir_untracked (repo, ignore, inner, index, n);
        } else found = !bgit_path_ignored (ignore, inner);
    }
    closedir (dir);
    return found;
}

/* Is this untracked file one that may go: ignored, by itself or with a
   directory it is in? */
static int
bgit_path_ignored (const bgit_ignore *ignore, const char *path)
{
    char part[4096];
    if (strlen (path) >= sizeof part) return 0;
    strcpy (part, path);
    for (char *slash = strchr (part, '/'); slash; slash = strchr (slash + 1, '/')) {
        *slash = '\0';
        int all = bgit_ignore_match (ignore, part, 1, NULL);
        *slash = '/';
        if (all) return 1;
    }
    return bgit_ignore_match (ignore, path, 0, NULL);
}

/* What stands where PATH is to be written, that nobody has a copy of? Goes
   into LOST. With MODULE a submodule goes there, which leaves a folder and all in
   it as they are. */
static int
bgit_in_the_way (const bgit_repo *repo, const bgit_ignore *ignore,
                 const char *path, int module, const bgit_index_entry *index, size_t n,
                 struct bgit_lost *lost)
{
    char full[4096], part[4096];
    struct stat st;
    if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >=
        (int) sizeof full)
        return -1;
    strcpy (part, path);
    for (char *slash = strchr (part, '/'); slash; slash = strchr (slash + 1, '/')) {
        *slash = '\0';
        char place[4096];
        snprintf (place, sizeof place, "%.*s", (int) (sizeof place - 1), full);
        place[strlen (full) - strlen (path) + strlen (part)] = '\0';
        int gone = lstat (place, &st) < 0;
        if (!gone && !S_ISDIR (st.st_mode)) {
            /* A file in the place of a submodule is not the one that is tracked. */
            const bgit_index_entry *known = bgit_entry_search (index, n, part);
            if ((known && known->mode != 0160000) || bgit_path_ignored (ignore, part)) return 0;
            return bgit_lost_add (&lost->untracked, part);
        }
        *slash = '/';
        if (gone) return 0;
    }
    if (lstat (full, &st) < 0) return 0;
    /* A repository further down keeps its folder as well: found out now, and not
       when the files before it are written. */
    if (S_ISDIR (st.st_mode))
        return !module && (bgit_dir_untracked (repo, ignore, path, index, n) ||
                           bgit_folder_has_repo (full, 0)) &&
               !bgit_submodule_yields (full, bgit_entry_search (index, n, path))
               ? bgit_lost_add (&lost->directories, path) : 0;
    /* The same for PATH itself, unless a submodule stays one: then the file stays. */
    const bgit_index_entry *known = bgit_entry_search (index, n, path);
    if ((known && (module || known->mode != 0160000)) || bgit_path_ignored (ignore, path))
        return 0;
    return bgit_lost_add (&lost->untracked, path);
}

int
bgit_reset_lost (const bgit_repo *repo, const bgit_index_entry *tree, size_t n_tree,
                 const bgit_index_entry *index, size_t n, struct bgit_lost *lost)
{
    memset (lost, 0, sizeof *lost);
    if (!repo->work_tree) return 0;
    bgit_ignore none;                   /* ignored files count as well */
    memset (&none, 0, sizeof none);
    int rc = 0;
    for (size_t i = 0; !rc && i < n_tree; i++) {
        if (tree[i].mode == 0160000) continue;
        rc = bgit_in_the_way (repo, &none, tree[i].path, 0, index, n, lost);
    }
    return rc < 0 ? -1 : lost->untracked || lost->directories;
}

static int
bgit_same_content (const bgit_index_entry *a, const bgit_index_entry *b)
{
    return !memcmp (a->sha, b->sha, 20) && a->mode == b->mode;
}

/* Is WANTED one that stays out: taken out of the index, and the same in the tree
   that is left? */
static int
bgit_stays_out (const bgit_index_entry *wanted, const bgit_index_entry *before,
                size_t n_before, const bgit_index_entry *index, size_t n)
{
    const bgit_index_entry *old = bgit_entry_search (before, n_before, wanted->path);
    return old && bgit_same_content (old, wanted) &&
           !bgit_entry_search (index, n, wanted->path);
}

/* Is a file of the tree AFTER to stand where PATH, new in the index, has a
   folder: 1, or below PATH: 2? A submodule leaves its folder and all in it. */
static int
bgit_place_taken (const bgit_index_entry *after, size_t n_after,
                  const bgit_index_entry *before, size_t n_before,
                  const bgit_index_entry *index, size_t n, const char *path)
{
    char part[4096];
    size_t len = strlen (path), low = 0, high = n_after;
    if (len + 2 > sizeof part) return 1;
    memcpy (part, path, len + 1);
    for (char *slash = strchr (part, '/'); slash; slash = strchr (slash + 1, '/')) {
        *slash = '\0';
        const bgit_index_entry *file = bgit_entry_search (after, n_after, part);
        if (file && file->mode != 0160000 &&
            !bgit_stays_out (file, before, n_before, index, n))
            return 1;
        *slash = '/';
    }
    part[len] = '/';
    part[len + 1] = '\0';
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (strcmp (after[middle].path, part) < 0) low = middle + 1;
        else high = middle;
    }
    for (; low < n_after && !strncmp (after[low].path, part, len + 1); low++)
        if (!bgit_stays_out (&after[low], before, n_before, index, n)) return 2;
    return 0;
}

/* Copy an entry, path and all. */
static int
bgit_entry_copy (bgit_index_entry *to, const bgit_index_entry *from)
{
    *to = *from;
    to->path = strdup (from->path);
    return to->path ? 0 : -1;
}

/* Put a file, or a submodule's directory, where it belongs, and note what is
   there now in the entry. A file in the place of a submodule is the user's: git
   has no copy of it, and it goes only with OVER, for a command that is to throw
   changes away. */
static int
bgit_checkout_put (const bgit_repo *repo, bgit_odb *odb, bgit_index_entry *entry,
                   struct bgit_checkout_place *place, int over)
{
    char full[4096], sha[41];
    struct stat st;
    if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, entry->path) >=
        (int) sizeof full)
        return -1;
    /* Empty directories may be left where the file goes, and a file where
       a directory above it goes. */
    if ((over || entry->mode != 0160000) && !bgit_checkout_held (place, full)) {
        char part[4096];
        size_t top = strlen (full) - strlen (entry->path);
        strcpy (part, full);
        for (char *slash = strchr (part + top, '/'); slash; slash = strchr (slash + 1, '/')) {
            *slash = '\0';
            if (lstat (part, &st) < 0) break;
            /* A link to a directory is in the way too; what it leads to is not
               looked at. */
            if (!S_ISDIR (st.st_mode)) {
                bgit_checkout_unlink (part, 0);
                break;
            }
            *slash = '/';
        }
    }
    if (entry->mode == 0160000) {
        /* What is in a submodule is its own business. */
        const char *name;
        if (lstat (full, &st) == 0) {
            if (S_ISDIR (st.st_mode) || !over) return 0;
            if (bgit_checkout_unlink (full, 0) > 0) return 0;
        }
        int parent = bgit_worktree_parent (full, 1, &name);
        if (parent < 0) return -1;
        int rc = mkdirat (parent, name, 0777);
        close (parent);
        return rc;
    }
    if (lstat (full, &st) == 0 && S_ISDIR (st.st_mode)) bgit_checkout_clear_dir (full);
    bgit_sha_to_hex (entry->sha, sha);
    if (bgit_checkout_file_in (place, odb, entry->path, full, sha, entry->mode) < 0) return -1;
    return bgit_checkout_stat (repo, entry);
}

int
bgit_checkout_entry (const bgit_repo *repo, bgit_odb *odb, bgit_index_entry *entry,
                     struct bgit_checkout_place *place)
{
    return bgit_checkout_put (repo, odb, entry, place, 0);
}

int bgit_checkout_all;

/* FRESH takes the place of STAGED in the index: with the same content it keeps
   the marks. */
static void
bgit_checkout_keep_marks (bgit_index_entry *fresh, const bgit_index_entry *staged)
{
    if (!staged || (staged->flags & 0x3000) || !bgit_same_content (staged, fresh)) return;
    fresh->flags |= staged->flags & 0x8000;
}

int
bgit_checkout_edited (const bgit_repo *repo, bgit_odb *odb, const bgit_index_entry *entry)
{
    char full[4096];
    struct stat st;
    bgit_index_entry plain = *entry;
    plain.flags2 &= ~BGIT_SKIP_WORKTREE;
    plain.flags &= ~0x8000;
    if (entry->mode == 0160000 ||
        snprintf (full, sizeof full, "%s/%s", repo->work_tree, entry->path) >=
            (int) sizeof full || lstat (full, &st) < 0)
        return 0;
    return S_ISDIR (st.st_mode) || !bgit_worktree_matches (odb, full, &plain, &st);
}


/* What stands where the file PATH is to come back to a sparse checkout? Returns
   0: nothing, or a file above it that IGNORE covers, which gives way as with every
   checkout; 1: something at the path itself; 2: a file or a link in the place of a
   folder above it, whose name goes to PART; 3: a link there through which a file of that
   name is reached, which git's users see as there already. Whatever cannot be looked at counts as
   there. Nothing of it is git's, so the entry is not to be written over it. */
int
bgit_sparse_held (const bgit_repo *repo, bgit_ignore *ignore, const char *path,
                  char *part, size_t size)
{
    char full[4200];
    struct stat st;
    int base = snprintf (full, sizeof full, "%s/", repo->work_tree);
    snprintf (part, size, "%s", path);
    if (snprintf (full + base, sizeof full - (size_t) base, "%s", path) >= (int) sizeof full - base)
        return 2;
    for (char *at = full + base; (at = strchr (at, '/')); at++) {
        *at = '\0';
        int rc = lstat (full, &st);
        if (rc < 0 ? errno != ENOENT : !S_ISDIR (st.st_mode)) {
            snprintf (part, size, "%s", full + base);
            *at = '/';
            if (rc < 0) return 2;
            if (ignore) {
                bgit_ignore_on_the_way (ignore, repo, path);
                if (bgit_path_ignored (ignore, part)) return 0;
            }
            return lstat (full, &st) == 0 ? 3 : 2;
        }
        *at = '/';
        if (rc < 0) return 0;
    }
    return lstat (full, &st) == 0 || errno != ENOENT;
}

/* Set for reset --keep and --merge, which say each of them in a line of its own. */
int bgit_sparse_short;
/* Set by those for whom what is in the way stays also where changes give way. */
int bgit_sparse_spare;
int bgit_checkout_again;
void (*bgit_checkout_begins) (void);

/* Settle which of the N entries that are to be the index have a file. OLD is
   the index as it was, and WRITE says which files are to be written. In a sparse
   checkout the patterns decide: a file they leave out goes, but with an edit
   only when FORCE is given, and one they name comes back, without FORCE only where
   nothing stands in its way. Elsewhere an entry that was marked by hand stays so. */
static void
bgit_sparse_settle (const bgit_repo *repo, bgit_odb *odb, bgit_ignore *ignore,
                    const bgit_index_entry *old, size_t n_old,
                    bgit_index_entry *entries, size_t n, char *write, int force)
{
    const bgit_sparse *sparse = bgit_sparse_of (repo);
    char *left = NULL, *present = NULL;
    for (size_t i = 0; i < n; i++) {
        bgit_index_entry *entry = &entries[i];
        if ((entry->flags >> 12) & 3) continue;
        const bgit_index_entry *held = bgit_entry_search (old, n_old, entry->path);
        int had = held && (held->flags2 & BGIT_SKIP_WORKTREE);
        if (!sparse->chosen) {
            if (had) entry->flags2 |= BGIT_SKIP_WORKTREE;
            continue;
        }
        if (!bgit_sparse_out (sparse, entry->path)) {
            entry->flags2 &= ~BGIT_SKIP_WORKTREE;
            /* One that changes as well has been looked at before. */
            if (!had || (write[i] && !bgit_same_content (held, entry))) continue;
            write[i] = 0;
            char part[4200];
            bgit_checkout_note (repo, entry->path, held);
            int there = force ? 0 : bgit_sparse_held (repo, ignore, entry->path, part, sizeof part);
            if (there == 2) bgit_lost_add (&present, part);
            else if (!there) write[i] = 1;
            else if (there == 1 && entry->mode != 0160000 && !bgit_checkout_edited (repo, odb, held))
                bgit_checkout_stat (repo, entry);
            continue;
        }
        if (held && !had && !force && bgit_checkout_edited (repo, odb, held)) {
            bgit_lost_add (&left, entry->path);
            continue;
        }
        if (held && !had && entry->mode != 0160000)
            bgit_checkout_remove_path (repo, entry->path);
        entry->flags2 |= BGIT_SKIP_WORKTREE;
        write[i] = 0;
    }
    if (present) {
        fflush (stdout);
        if (!bgit_sparse_short)
            fprintf (stderr, "warning: The following paths were already present and thus not updated "
                             "despite sparse patterns:\n%s\nAfter fixing the above paths, you "
                             "may want to run `git sparse-checkout reapply`.\n", present);
        else for (char *at = strtok (present, "\n"); at; at = strtok (NULL, "\n"))
            fprintf (stderr, "error: Path '%s' already present; will not overwrite with sparse "
                             "update.\n", at + 1);
        free (present);
    }
    if (left && bgit_sparse_short) {
        fflush (stdout);
        for (char *at = strtok (left, "\n"); at; at = strtok (NULL, "\n"))
            fprintf (stderr, "error: Path '%s' not uptodate; will not remove from working tree.\n",
                     at + 1);
        free (left);
    } else if (left) {
        fflush (stdout);
        fprintf (stderr, "warning: The following paths are not up to date and were left "
                         "despite sparse patterns:\n%s\nAfter fixing the above paths, you "
                         "may want to run `git sparse-checkout reapply`.\n", left);
        free (left);
    }
}

/* The first thing in the way: PATH, or the file one of its directories is. */
static char *
bgit_lost_name (const struct bgit_lost *lost, const char *path)
{
    if (lost->kind != 'u') return strdup (path);
    const char *name = lost->untracked;
    while (*name == '\t' || *name == '\n') name++;
    return strndup (name, strcspn (name, "\n"));
}

/* Read the rules of the directories PATH is in. */
int
bgit_checkout_lost (const bgit_repo *repo, bgit_odb *odb,
                    const struct bgit_checkout_change *changes, size_t n_changes,
                    const bgit_index_entry *index, size_t n, struct bgit_lost *lost)
{
    memset (lost, 0, sizeof *lost);
    bgit_checkout_forget ();
    bgit_ignore ignore;
    bgit_config cfg;
    memset (&cfg, 0, sizeof cfg);
    if (bgit_config_load (&cfg, repo, NULL, 0) < 0) return -1;
    if (bgit_ignore_load (&ignore, repo, &cfg) < 0) {
        bgit_config_release (&cfg);
        return -1;
    }
    int rc = 0;
    for (size_t i = 0; !rc && i < n_changes; i++) {
        const char *path = changes[i].path;
        const bgit_index_entry *staged = bgit_entry_search (index, n, path);
        bgit_checkout_note (repo, path, staged);
        if (staged) {
            char full[4096];
            struct stat st;
            if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >=
                (int) sizeof full) rc = -1;
            else if (staged->mode == 0160000) {
                if (changes[i].written) {
                    bgit_ignore_on_the_way (&ignore, repo, path);
                    rc = bgit_in_the_way (repo, &ignore, path, changes[i].written == 2,
                                          index, n, lost);
                }
            }
            else if (lstat (full, &st) < 0) {
                /* ENOENT: the file was only taken away. ENOTDIR: a file of the
                   user's stands where a folder on the way was. */
                if (errno != ENOENT) rc = bgit_lost_add (&lost->stale, path);
            } else if (bgit_checkout_edited (repo, odb, staged))
                rc = bgit_lost_add (&lost->stale, path);
        } else if (changes[i].written) {
            bgit_ignore_on_the_way (&ignore, repo, path);
            rc = bgit_in_the_way (repo, &ignore, path, changes[i].written == 2, index, n, lost);
        }
        if (!lost->first) {
            lost->kind = lost->stale ? 's' : lost->directories ? 'd'
                       : lost->untracked ? 'u' : 0;
            if (lost->kind && !(lost->first = bgit_lost_name (lost, path))) rc = -1;
        }
    }
    bgit_ignore_release (&ignore);
    bgit_config_release (&cfg);
    return rc < 0 ? -1 : lost->stale || lost->untracked || lost->directories;
}

/* Did the same command, ended before it was done, put the file of WANTED back? */
static int
bgit_checkout_is_back (const bgit_repo *repo, bgit_odb *odb, const bgit_index_entry *wanted)
{
    char full[4096];
    struct stat st;
    return bgit_checkout_again && wanted && wanted->mode != 0160000 &&
           !bgit_worktree_beyond_link (repo, wanted->path) &&
           snprintf (full, sizeof full, "%s/%s", repo->work_tree, wanted->path) < (int) sizeof full &&
           lstat (full, &st) == 0 && !S_ISDIR (st.st_mode) &&
           bgit_worktree_matches (odb, full, wanted, &st);
}

/* The work behind the two below. With RESET there is no tree to come from:
   whatever the index has gives way, and so do the entries of a merge. */
static int
bgit_checkout_carry (const bgit_repo *repo, bgit_odb *odb, const char *from,
                     const char *tree, bgit_index_entry **index, size_t *n,
                     int reset, struct bgit_lost *lost)
{
    memset (lost, 0, sizeof *lost);
    bgit_checkout_forget ();
    if (!repo->work_tree) {
        builtin_error ("this operation must be run in a work tree");
        return -1;
    }
    bgit_index_entry *before = NULL, *after = NULL, *now = *index;
    size_t n_before = 0, n_after = 0, n_now = *n;
    int rc = -1;

    if (n_now > 1) qsort (now, n_now, sizeof *now, bgit_index_path_cmp);
    for (size_t i = 0; i < n_now && !reset; i++)
        if (((now[i].flags >> 12) & 3) &&
            (!i || strcmp (now[i - 1].path, now[i].path)) &&
            bgit_lost_add (&lost->unmerged, now[i].path) < 0)
            return -1;
    if (lost->unmerged) return 1;

    bgit_ignore ignore;
    bgit_config cfg;
    memset (&cfg, 0, sizeof cfg);
    if (bgit_config_load (&cfg, repo, NULL, 0) < 0) return -1;
    if (bgit_ignore_load (&ignore, repo, &cfg) < 0) {
        bgit_config_release (&cfg);
        return -1;
    }
    bgit_index_entry *result = NULL;
    char *write = NULL;
    size_t n_result = 0;

    if (from && bgit_read_tree (odb, from, &before, &n_before) < 0) goto out;
    if (tree && bgit_read_tree (odb, tree, &after, &n_after) < 0) goto out;
    if (n_before > 1) qsort (before, n_before, sizeof *before, bgit_index_path_cmp);
    if (n_after > 1) qsort (after, n_after, sizeof *after, bgit_index_path_cmp);
    result = calloc (n_now + n_after + 1, sizeof *result);
    write = calloc (n_now + n_after + 1, 1);
    if (!result || !write) goto out;

    /* Every path in turn, by what the tree that is left, the index and the
       tree that is wanted say about it. A change of one's own is carried
       over where the two trees agree, or where it already is what is wanted;
       anywhere else it stops the move. Nothing is written before all of them
       have been looked at. */
    size_t h = 0, i = 0, m = 0;
    while (h < n_before || i < n_now || m < n_after) {
        const char *path = NULL;
        if (h < n_before) path = before[h].path;
        if (i < n_now && (!path || strcmp (now[i].path, path) < 0)) path = now[i].path;
        if (m < n_after && (!path || strcmp (after[m].path, path) < 0))
            path = after[m].path;
        const bgit_index_entry *old = h < n_before && !strcmp (before[h].path, path)
                                      ? &before[h++] : NULL;
        const bgit_index_entry *mine = i < n_now && !strcmp (now[i].path, path)
                                       ? &now[i++] : NULL;
        int merging = mine && ((mine->flags >> 12) & 3);
        while (mine && i < n_now && !strcmp (now[i].path, path)) i++;
        if (reset) old = mine;
        const bgit_index_entry *wanted = m < n_after && !strcmp (after[m].path, path)
                                         ? &after[m++] : NULL;
        int moving = 0, stopped = 0, in_place = 0;
        /* What a merge has left is to go, whatever it is. */
        if (!merging && (!mine || !wanted || !bgit_same_content (mine, wanted)))
            bgit_checkout_note (repo, path, mine);
        if (merging) {
            if (!wanted) continue;
            moving = 1;
        } else if (!mine) {
            if (!wanted) {
                /* Taken out of the index already, and the file is still there. */
                if (!old || reset) continue;
                char *others = lost->untracked;
                lost->untracked = lost->removed;
                bgit_ignore_on_the_way (&ignore, repo, path);
                int looked = bgit_in_the_way (repo, &ignore, path, 0, now, n_now, lost);
                lost->removed = lost->untracked;
                lost->untracked = others;
                if (looked < 0) goto out;
                if (!lost->first && (lost->removed || lost->directories)) {
                    lost->kind = lost->directories ? 'd' : 'r';
                    if (!(lost->first = bgit_lost_name (lost, path))) goto out;
                }
                continue;
            }
            if (!old) {
                bgit_ignore_on_the_way (&ignore, repo, path);
                if (!bgit_checkout_is_back (repo, odb, wanted) &&
                    bgit_in_the_way (repo, &ignore, path, wanted->mode == 0160000, now, n_now, lost) < 0)
                    goto out;
                moving = 1;
            } else if (bgit_same_content (old, wanted)) continue;  /* taken out */
            else stopped = 1;
        } else if (!wanted) {
            int taken = old ? 0 : bgit_place_taken (after, n_after, before, n_before,
                                                  now, n_now, path);
            if (!old && !taken) {
                if (bgit_entry_copy (&result[n_result], mine) < 0) goto out;
                n_result++;
                continue;
            }
            /* A new file whose place is taken goes, when nothing is lost with it. One
               that is to become a folder stays, edited or not. */
            in_place = taken > 1;
            stopped = old && !bgit_same_content (old, mine);
        } else if (bgit_same_content (mine, wanted) ||
                   (old && !reset && bgit_same_content (old, wanted))) {
            if (bgit_entry_copy (&result[n_result], mine) < 0) goto out;
            n_result++;
            continue;
        } else if (old && bgit_same_content (old, mine)) moving = 1;
        else stopped = 1;

        /* The file has to be what the index says before it may change. */
        int stale = 0;
        if (!stopped && !merging && mine && mine->mode != 0160000) {
            char full[4096];
            struct stat st;
            if (snprintf (full, sizeof full, "%s/%s", repo->work_tree, path) >=
                (int) sizeof full) goto out;
            if (lstat (full, &st) == 0)
                stale = in_place ? !S_ISDIR (st.st_mode)
                                 : bgit_checkout_edited (repo, odb, mine) &&
                                   !bgit_checkout_is_back (repo, odb, wanted);
            else stale = errno != ENOENT;       /* as in bgit_checkout_lost */
        } else if (moving && !merging && mine) {
            bgit_ignore_on_the_way (&ignore, repo, path);
            if (bgit_in_the_way (repo, &ignore, path, wanted->mode == 0160000, now, n_now,
                                 lost) < 0)
                goto out;
        }
        if ((stopped && bgit_lost_add (&lost->changed, path) < 0) ||
            (stale && bgit_lost_add (in_place ? &lost->untracked : &lost->stale, path) < 0))
            goto out;
        if (!lost->first) {
            lost->kind = stopped ? 'c' : stale && !in_place ? 's' : lost->directories ? 'd'
                       : lost->untracked ? 'u' : 0;
            if (lost->kind && !(lost->first = bgit_lost_name (lost, path))) goto out;
        }
        if (moving) {
            if (bgit_entry_copy (&result[n_result], wanted) < 0) goto out;
            write[n_result++] = 1;
        }
    }
    if (lost->first) { rc = 1; goto out; }
    const bgit_sparse *sparse = bgit_sparse_of (repo);
    int whole = 1;
    char *needs = calloc (n_result + 1, 1);
    if (!needs) goto out;
    for (size_t k = 0; k < n_result; k++) {
        needs[k] = write[k];
        if (sparse->chosen)
            needs[k] = (write[k] || (result[k].flags2 & BGIT_SKIP_WORKTREE)) &&
                       !bgit_sparse_out (sparse, result[k].path);
    }
    bgit_checkout_gather (odb, result, n_result, needs);
    for (size_t k = 0; k < n_result; k++) {
        if (needs[k] && !bgit_checkout_there (odb, result[k].path, result[k].sha, result[k].mode))
            whole = 0;
    }
    free (needs);
    if (!whole) goto out;
    if (bgit_checkout_begins) bgit_checkout_begins ();
    bgit_sparse_settle (repo, odb, &ignore, now, n_now, result, n_result, write,
                        reset && !bgit_sparse_spare);

    for (size_t k = 0; k < n_now; k++)
        if (!bgit_entry_search (result, n_result, now[k].path))
            bgit_checkout_remove_entry (repo, now[k].path, now[k].mode);
    if (bgit_convert_result) bgit_convert_result (repo, result, n_result);
    for (size_t k = 0; k < n_result; k++)
        if (write[k]) {
            /* What was tracked there has been looked at above, and may go. */
            const bgit_index_entry *was = bgit_entry_search (now, n_now, result[k].path);
            if (bgit_checkout_put (repo, odb, &result[k], NULL, was && was->mode != 0160000) < 0)
                goto out;
        }
    bgit_index_free_entries (now, n_now);
    *index = result;
    *n = n_result;
    result = NULL;
    rc = 0;
out:
    bgit_checkout_forget ();
    if (result) bgit_index_free_entries (result, n_result);
    free (write);
    bgit_index_free_entries (before, n_before);
    bgit_index_free_entries (after, n_after);
    bgit_ignore_release (&ignore);
    bgit_config_release (&cfg);
    return rc;
}

int
bgit_checkout_move (const bgit_repo *repo, bgit_odb *odb, const char *from,
                    const char *tree, bgit_index_entry **index, size_t *n,
                    struct bgit_lost *lost)
{
    return bgit_checkout_carry (repo, odb, from, tree, index, n, 0, lost);
}

int
bgit_checkout_reset (const bgit_repo *repo, bgit_odb *odb, const char *tree,
                     bgit_index_entry **index, size_t *n, struct bgit_lost *lost)
{
    return bgit_checkout_carry (repo, odb, NULL, tree, index, n, 1, lost);
}

/* The submodule in the index that PATH is below, or NULL. */
static const bgit_index_entry *
bgit_module_above (const bgit_index_entry *index, size_t n, const char *path)
{
    char part[4096];
    if (strlen (path) >= sizeof part) return NULL;
    strcpy (part, path);
    for (char *slash = strchr (part, '/'); slash; slash = strchr (slash + 1, '/')) {
        *slash = '\0';
        const bgit_index_entry *known = bgit_entry_search (index, n, part);
        if (known && known->mode == 0160000) return known;
        *slash = '/';
    }
    return NULL;
}

/* A repository is never taken away for a file, not even by what throws changes
   away, unless it is a submodule in INDEX and all in it is kept elsewhere. TO are
   the entries to be written, but for those in LEAVE. The files of a folder that takes
   the place of a submodule are not written over what somebody has in there. Says which
   are in the way, before anything is written; returns -1 if there are any. */
static int
bgit_checkout_repos (const bgit_repo *repo, const bgit_index_entry *to, size_t n_to,
                     const char *leave, const bgit_index_entry *index, size_t n)
{
    int found = 0, busy = 0, modules = 0;
    char module[4096] = "";
    for (size_t i = 0; i < n && !modules; i++) modules = index[i].mode == 0160000;
    for (size_t i = 0; i < n_to; i++) {
        char full[4096], sha[41];
        struct stat st;
        const bgit_index_entry *above = leave[i] || !modules ? NULL :
                                        bgit_module_above (index, n, to[i].path);
        if (above && strcmp (module, above->path)) {
            snprintf (module, sizeof module, "%s", above->path);
            bgit_sha_to_hex (above->sha, sha);
            busy = snprintf (full, sizeof full, "%s/%s", repo->work_tree, module) <
                       (int) sizeof full && lstat (full, &st) == 0 && S_ISDIR (st.st_mode) &&
                   bgit_folder_has_repo (full, 0) && !bgit_submodule_spent (full, sha);
            if (busy) {
                fflush (stdout);
                if (!found++)
                    fprintf (stderr, "error: Updating the following directories would lose "
                                     "untracked files in them:\n");
                fprintf (stderr, "\t%s\n", module);
            }
        }
        if (leave[i] || (above && busy) || to[i].mode == 0160000 ||
            snprintf (full, sizeof full, "%s/%s", repo->work_tree, to[i].path) >= (int) sizeof full ||
            lstat (full, &st) < 0 || !S_ISDIR (st.st_mode) || !bgit_folder_has_repo (full, 0) ||
            bgit_submodule_yields (full, bgit_entry_search (index, n, to[i].path)))
            continue;
        fflush (stdout);
        if (!found++)
            fprintf (stderr, "error: Updating the following directories would lose "
                             "untracked files in them:\n");
        fprintf (stderr, "\t%s\n", to[i].path);
    }
    if (found) fprintf (stderr, "\nAborting\n");
    return found ? -1 : 0;
}

int
bgit_checkout_tree (const bgit_repo *repo, bgit_odb *odb, const char *tree,
                    bgit_index_entry **index, size_t *n)
{
    if (!repo->work_tree) {
        builtin_error ("this operation must be run in a work tree");
        return -1;
    }
    if (!bgit_checkout_noted) bgit_checkout_forget ();
    bgit_checkout_noted = 0;
    bgit_index_entry *target = NULL;
    size_t n_target = 0;
    if (tree && bgit_read_tree (odb, tree, &target, &n_target) < 0) return -1;
    if (n_target > 1) qsort (target, n_target, sizeof *target, bgit_index_path_cmp);
    if (*n > 1) qsort (*index, *n, sizeof **index, bgit_index_path_cmp);

    /* A file marked skip-worktree or assume-unchanged by hand may hold an edit
       nobody has seen. */
    for (size_t i = 0; i < *n; i++) {
        const bgit_index_entry *mine = &(*index)[i], *wanted;
        if ((!(mine->flags2 & BGIT_SKIP_WORKTREE) && !(mine->flags & 0x8000)) ||
            !bgit_checkout_edited (repo, odb, mine))
            continue;
        wanted = bgit_entry_search (target, n_target, mine->path);
        if (wanted && bgit_same_content (mine, wanted)) continue;
        fflush (stdout);
        fprintf (stderr, "error: Entry '%s' not uptodate. Cannot merge.\n", mine->path);
        bgit_index_free_entries (target, n_target);
        return -1;
    }

    /* Where the right content is there already, the file is left alone and
       keeps its stat. All of the others have to be there to be written. */
    const bgit_sparse *sparse = bgit_sparse_of (repo);
    char *right = calloc (n_target + 1, 1), *write = malloc (n_target + 1);
    int whole = right && write, missing = 0;
    if (write) memset (write, 0, n_target + 1);
    for (size_t i = 0; whole && i < n_target; i++) {
        char full[4096];
        struct stat st;
        const bgit_index_entry *staged = bgit_entry_search (*index, *n, target[i].path);
        right[i] = staged && bgit_same_content (staged, &target[i]) &&
                   !(staged->flags & 0x8000) && !(staged->flags2 & 0x4000) &&
                   snprintf (full, sizeof full, "%s/%s", repo->work_tree, target[i].path) <
                       (int) sizeof full &&
                   lstat (full, &st) == 0 && bgit_worktree_matches (odb, full, staged, &st);
        /* Those that stay without a file need not be there. */
        if (right[i] || (sparse->chosen ? bgit_sparse_out (sparse, target[i].path)
                                        : staged && (staged->flags2 & BGIT_SKIP_WORKTREE) &&
                                          bgit_same_content (staged, &target[i])))
            continue;
        write[i] = 1;
    }
    if (whole) bgit_checkout_gather (odb, target, n_target, write);
    for (size_t i = 0; whole && i < n_target; i++)
        if (write[i] && !bgit_checkout_there (odb, target[i].path, target[i].sha, target[i].mode))
            missing = 1;
    if (!whole || missing || bgit_checkout_repos (repo, target, n_target, right, *index, *n) < 0) {
        free (right);
        free (write);
        bgit_index_free_entries (target, n_target);
        return -1;
    }

    /* Remove what the new tree does not have, then write what it does. */
    for (size_t i = 0; i < *n; i++)
        if (!bgit_entry_search (target, n_target, (*index)[i].path))
            bgit_checkout_remove_entry (repo, (*index)[i].path, (*index)[i].mode);
    if (bgit_convert_result) bgit_convert_result (repo, target, n_target);
    memset (write, 1, n_target + 1);
    bgit_sparse_settle (repo, odb, NULL, *index, *n, target, n_target, write, !bgit_sparse_spare);
    struct bgit_checkout_place place;
    place.fd = -1;
    for (size_t i = 0; i < n_target; i++) {
        if (!write[i]) continue;
        const bgit_index_entry *staged = bgit_entry_search (*index, *n, target[i].path);
        char full[4096];
        struct stat st;
        int exists = staged &&
                     snprintf (full, sizeof full, "%s/%s", repo->work_tree, target[i].path) <
                         (int) sizeof full && lstat (full, &st) == 0;
        int same = staged && bgit_same_content (staged, &target[i]);
        /* A file that was marked by hand is not looked at where it is to stay. */
        if (same && (target[i].flags2 & BGIT_SKIP_WORKTREE)) continue;
        if (same && (staged->flags & 0x8000)) {
            char *path = target[i].path;
            target[i] = *staged;
            target[i].path = path;
            if (exists && !(bgit_checkout_all && bgit_checkout_edited (repo, odb, staged)))
                continue;
            exists = 0;
        }
        if ((right[i] ? target[i].mode == 0160000 ? 0
                                                  : bgit_checkout_stat (repo, &target[i])
                      : bgit_checkout_put (repo, odb, &target[i], &place, 1)) < 0) {
            bgit_checkout_leave (&place);
            free (right);
            free (write);
            bgit_index_free_entries (target, n_target);
            return -1;
        }
        bgit_checkout_keep_marks (&target[i], staged);
    }
    bgit_checkout_leave (&place);
    free (right);
    free (write);

    bgit_index_free_entries (*index, *n);
    *index = target;
    *n = n_target;
    return 0;
}

/* Does a pathspec name this path — the path itself, or a directory it is
   under? "." and "" name everything, as they do everywhere else in git. */
static int
bgit_spec_names (const char *path, const char *spec)
{
    size_t len = strlen (spec);
    if (!*spec || !strcmp (spec, ".")) return 1;
    return !strcmp (path, spec) ||
           (!strncmp (path, spec, len) && path[len] == '/');
}

int (*bgit_checkout_named) (const char *path, const char *const *specs, int n);

/* The same for one pathspec of several, with what the others leave out left
   out, where the caller has said how its pathspecs are read. */
static int
bgit_specs_name (const char *path, const char *const *paths, size_t n_paths,
                 size_t p)
{
    if (!bgit_checkout_named) return bgit_spec_names (path, paths[p]);
    return bgit_checkout_named (path, &paths[p], 1) &&
           bgit_checkout_named (path, paths, (int) n_paths);
}

size_t bgit_checkout_count;
const char *const *bgit_checkout_given;
const char *const *bgit_checkout_staged;
int bgit_checkout_spares;

/* Is the file of WANTED marked as one git is to do without, and the same there as
   in the index? With another content it is one like all others. */
static int
bgit_checkout_passed (const bgit_index_entry *index, size_t n, const bgit_index_entry *wanted)
{
    const bgit_index_entry *entry = bgit_entry_search (index, n, wanted->path);
    return entry && !(entry->flags & 0x3000) && (entry->flags2 & BGIT_SKIP_WORKTREE) &&
           bgit_same_content (entry, wanted);
}

/* Is PATH below what is a submodule in SOURCE, and named as well? Then the folder
   stays, and what is in it is for the other repository. */
static int
bgit_checkout_in_module (const bgit_index_entry *source, size_t n, const char *path,
                         const char *const *paths, size_t n_paths)
{
    char part[4096];
    if (strlen (path) >= sizeof part) return 0;
    strcpy (part, path);
    for (char *slash = strchr (part, '/'); slash; slash = strchr (slash + 1, '/')) {
        *slash = '\0';
        const bgit_index_entry *above = bgit_entry_for (source, n, part);
        for (size_t p = 0; above && above->mode == 0160000 && p < n_paths; p++)
            if (bgit_specs_name (part, paths, n_paths, p)) return 1;
        *slash = '/';
    }
    return 0;
}

/* Set while entries are staged back by git reset, where the files stay as they
   are: a path outside of a sparse checkout stays without its file. */
static int bgit_checkout_staging;

/* Does a file of SOURCE that is taken stand where PATH of the index has a folder, or
   the other way round? Then the entry is gone before anybody asks which pathspec
   names it, and with "a/ ." the first names nothing when the tree has a file a.
   SOURCE is in order. */
static int
bgit_checkout_displaced (const bgit_index_entry *source, size_t n_source, const char *path,
                         const char *const *paths, size_t n_paths)
{
    const char *const *all = bgit_checkout_staged ? bgit_checkout_staged : paths;
    size_t len = strlen (path);
    char *part = malloc (len + 2);
    int gone = 0;
    if (!part) return 0;
    sprintf (part, "%s/", path);
    for (size_t i = bgit_entry_place (source, n_source, part);
         !gone && i < n_source && !strncmp (source[i].path, part, len + 1); i++)
        for (size_t p = 0; p < n_paths && !gone; p++)
            gone = bgit_specs_name (source[i].path, all, n_paths, p);
    for (char *slash = strchr (part, '/'); !gone && slash && slash < part + len;
         slash = strchr (slash + 1, '/')) {
        *slash = '\0';
        const bgit_index_entry *file = bgit_entry_search (source, n_source, part);
        for (size_t p = 0; file && p < n_paths && !gone; p++)
            gone = bgit_specs_name (part, all, n_paths, p);
        *slash = '/';
    }
    free (part);
    return gone;
}

/* A path in conflict that the tree does not have, when it is named: what somebody
   has made of it so far is only in the file. Says which there are, and returns
   whether there are any. SOURCE is in order. */
static int
bgit_checkout_disputed (const bgit_index_entry *source, size_t n_source,
                        const bgit_index_entry *index, size_t n,
                        const char *const *paths, size_t n_paths)
{
    int found = 0;
    for (size_t j = 0; j < n; j++) {
        const char *path = index[j].path;
        if (!((index[j].flags >> 12) & 3) || (j && !strcmp (index[j - 1].path, path)) ||
            bgit_entry_search (source, n_source, path))
            continue;
        size_t p = 0;
        while (p < n_paths && !bgit_specs_name (path, paths, n_paths, p)) p++;
        if (p == n_paths) continue;
        fflush (stdout);
        if (bgit_checkout_spares < 2)
            fprintf (stderr, "%s: path '%s' is unmerged\n",
                     bgit_checkout_spares ? "warning" : "error", path);
        found = !bgit_checkout_spares;
    }
    return found;
}

/* The work behind bgit_checkout_paths. With PASS, a file git is to do without is
   one the pathspecs do not name. With MATCHED, a pathspec that names
   nothing is recorded there instead of being an error: the caller is
   looking somewhere else for it as well. */
static int
bgit_checkout_core (const bgit_repo *repo, bgit_odb *odb, const char *tree,
                    bgit_index_entry **index, size_t *n,
                    const char *const *paths, size_t n_paths,
                    int to_index, int to_worktree, int pass, char *matched)
{
    bgit_index_entry *source = NULL;
    size_t n_source = 0;
    if (tree && bgit_read_tree (odb, tree, &source, &n_source) < 0) return -1;
    bgit_entries_order (*index, *n);
    size_t n_order = *n;        /* what is new comes behind these for the time being */
    const bgit_index_entry *from = tree ? source : *index;
    size_t n_from = tree ? n_source : *n;
    const char *const *also = tree && to_index ? bgit_checkout_staged : NULL;
    char *passed = calloc (n_from + 1, 1);
    if (!passed) {
        bgit_index_free_entries (source, n_source);
        return -1;
    }
    int marks = 0;
    for (size_t j = 0; j < *n && !marks; j++) marks = (*index)[j].flags2 & 0x4000;
    for (size_t i = 0; pass && marks && i < n_from; i++)
        passed[i] = (char) bgit_checkout_passed (*index, *n, &from[i]);

    /* Nothing is written unless every path is there to be restored. */
    int held = 0;
    for (size_t p = 0; p < n_paths; p++) {
        int found = 0;
        for (size_t i = 0; i < n_from; i++) {
            if (passed[i] ||
                !(bgit_specs_name (from[i].path, paths, n_paths, p) ||
                  (also && bgit_specs_name (from[i].path, also, n_paths, p))))
                continue;
            found = 1;
            if (tree || !((from[i].flags >> 12) & 3) ||
                (i && !strcmp (from[i - 1].path, from[i].path)))
                continue;
            fflush (stdout);
            fprintf (stderr, "error: path '%s' is unmerged\n", from[i].path);
            held = 1;
        }
        /* One that names only what the tree does not have is as good. */
        for (size_t j = 0; !found && tree && to_worktree && !to_index && j < *n; j++)
            found = !(pass && ((*index)[j].flags2 & 0x4000)) &&
                    bgit_specs_name ((*index)[j].path, paths, n_paths, p) &&
                    !bgit_checkout_displaced (source, n_source, (*index)[j].path, paths, n_paths);
        if (!found && !matched) {
            fflush (stdout);
            fprintf (stderr, "error: pathspec '%s' did not match any file(s) "
                     "known to git\n", bgit_checkout_given ? bgit_checkout_given[p]
                                                           : paths[p]);
            held = 1;
        }
    }
    if (!held && tree && to_worktree && !to_index)
        held = bgit_checkout_disputed (source, n_source, *index, *n, paths, n_paths);
    /* Nor unless what is to be written can be had. */
    char *named = !held && to_worktree && bgit_odb_partial (odb) ? calloc (n_from + 1, 1) : NULL;
    for (size_t i = 0; named && i < n_from; i++)
        for (size_t p = 0; p < n_paths && !named[i]; p++)
            named[i] = !passed[i] && bgit_specs_name (from[i].path, paths, n_paths, p);
    if (named) bgit_checkout_gather (odb, from, n_from, named);
    free (named);
    for (size_t i = 0; !held && to_worktree && i < n_from; i++) {
        char full[4096], sha[41];
        struct stat st;
        int wanted = 0;
        for (size_t p = 0; p < n_paths && !wanted; p++)
            wanted = !passed[i] && bgit_specs_name (from[i].path, paths, n_paths, p);
        bgit_sha_to_hex (from[i].sha, sha);
        if (!wanted || from[i].mode == 0160000 || bgit_odb_has (odb, sha)) continue;
        snprintf (full, sizeof full, "%s/%s", repo->work_tree, from[i].path);
        if (lstat (full, &st) == 0 && !S_ISDIR (st.st_mode) &&
            bgit_worktree_matches (odb, full, &from[i], &st))
            continue;
        bgit_checkout_unread (from[i].path, sha);
        held = 2;
    }
    bgit_checkout_count = 0;
    if (held == 2) {
        free (passed);
        bgit_index_free_entries (source, n_source);
        return -1;
    }
    if (held) {
        bgit_index_free_entries (source, n_source);
        free (passed);
        return -2;
    }

    if (to_worktree) {
        char *leave = malloc (n_from + 1);
        for (size_t i = 0; leave && i < n_from; i++) {
            leave[i] = 1;
            for (size_t p = 0; p < n_paths && leave[i] && !passed[i]; p++)
                leave[i] = !bgit_specs_name (from[i].path, paths, n_paths, p);
        }
        int bad = !leave || bgit_checkout_repos (repo, from, n_from, leave, *index, *n) < 0;
        free (leave);
        if (bad) {
            bgit_index_free_entries (source, n_source);
            free (passed);
            return -1;
        }
    }

    /* git restore: a file the tree does not have is not to be there. */
    for (size_t j = 0; tree && to_worktree && !to_index && j < *n; j++) {
        const char *path = (*index)[j].path;
        if ((j && !strcmp ((*index)[j - 1].path, path)) ||
            bgit_entry_for (source, n_source, path) ||
            (pass && ((*index)[j].flags2 & 0x4000)) ||
            (bgit_checkout_spares && ((*index)[j].flags >> 12) & 3) ||
            bgit_checkout_in_module (source, n_source, path, paths, n_paths))
            continue;
        for (size_t p = 0; p < n_paths; p++)
            if (bgit_specs_name (path, paths, n_paths, p)) {
                bgit_checkout_remove_entry (repo, path, (*index)[j].mode);
                break;
            }
    }

    if (bgit_convert_result && to_worktree) bgit_convert_result (repo, *index, *n);
    /* What several pathspecs name is done once. */
    char *done = calloc (n_from + 1, 1);
    if (!done) {
        bgit_index_free_entries (source, n_source);
        free (passed);
        return -1;
    }
    for (size_t p = 0; p < n_paths; p++) {
        int found = 0;
        for (size_t i = 0; i < n_from; i++) {
            const char *path = from[i].path;
            if (passed[i]) continue;
            int named = bgit_specs_name (path, paths, n_paths, p);
            if (!named && !(also && bgit_specs_name (path, also, n_paths, p))) continue;
            found = 1;
            if (done[i] & (named ? 2 : 1)) continue;
            done[i] |= named ? 3 : 1;
            int file = to_worktree && named;
            if (!named) {
                const bgit_index_entry *there = bgit_entry_for (*index, n_order, path);
                if (there && !(there->flags & 0x3000) && bgit_same_content (there, &from[i]))
                    continue;
            }
            char full[4096];
            snprintf (full, sizeof full, "%s/%s", repo->work_tree, path);
            struct stat st;
            /* A file that is as it should be stays untouched; whether it is one
               to look at is no question when it is named. */
            bgit_index_entry plain = from[i];
            plain.flags &= (uint16_t) ~0x8000;
            plain.flags2 &= (uint16_t) ~BGIT_SKIP_WORKTREE;
            if (file &&
                !(lstat (full, &st) == 0 && !S_ISDIR (st.st_mode) &&
                  bgit_worktree_matches (odb, full, &plain, &st))) {
                bgit_index_entry fresh = from[i];
                if (bgit_checkout_put (repo, odb, &fresh, NULL, 1) < 0) {
                    bgit_index_free_entries (source, n_source);
                    free (passed);
                    free (done);
                    return -1;
                }
                bgit_checkout_count++;
            }
            if (to_index) {
                bgit_index_entry entry;
                memset (&entry, 0, sizeof entry);
                entry.mode = from[i].mode;
                memcpy (entry.sha, from[i].sha, 20);
                entry.path = strdup (path);
                if (!entry.path) {
                    bgit_index_free_entries (source, n_source);
                    free (passed);
                    free (done);
                    return -1;
                }
                entry.flags = (uint16_t) (strlen (path) > 0xFFF ? 0xFFF : strlen (path));
                if (file) bgit_checkout_stat (repo, &entry);
                else if (bgit_checkout_staging) {
                    const bgit_sparse *sparse = bgit_sparse_of (repo);
                    const bgit_index_entry *held = bgit_entry_for (*index, n_order, path);
                    if (sparse->chosen ? bgit_sparse_out (sparse, path)
                                       : held && (held->flags2 & BGIT_SKIP_WORKTREE))
                        entry.flags2 |= BGIT_SKIP_WORKTREE;
                }
                /* A file and a directory of one name cannot both be staged. */
                size_t length = strlen (path), had = *n;
                char *under = malloc (length + 2);
                if (!under) {
                    free (entry.path);
                    bgit_index_free_entries (source, n_source);
                    free (passed);
                    free (done);
                    return -1;
                }
                sprintf (under, "%s/", path);
                for (;;) {
                    size_t j = bgit_entry_place (*index, n_order, under);
                    if (j == n_order || strncmp ((*index)[j].path, under, length + 1)) break;
                    char *gone = strdup ((*index)[j].path);
                    if (!gone) break;
                    bgit_index_remove_path (index, n, gone);
                    n_order -= had - *n;
                    had = *n;
                    free (gone);
                }
                for (char *slash = strchr (under, '/'); slash && slash < under + length;
                     slash = strchr (slash + 1, '/')) {
                    *slash = '\0';
                    if (bgit_entry_for (*index, n_order, under)) {
                        bgit_index_remove_path (index, n, under);
                        n_order -= had - *n;
                        had = *n;
                    }
                    *slash = '/';
                }
                free (under);
                /* Replace whatever the index held for this path. */
                int replaced = 0;
                for (size_t j = bgit_entry_place (*index, n_order, path); j < n_order; j++) {
                    if (strcmp ((*index)[j].path, path)) break;
                    char *keep = (*index)[j].path;
                    /* The marks stay with the content they are for; git reset
                       leaves a file that is not to be there that way. */
                    if (!((*index)[j].flags & 0x3000)) {
                        int same = bgit_same_content (&(*index)[j], &entry);
                        if (same || bgit_checkout_staging)
                            entry.flags2 |= (*index)[j].flags2 & BGIT_SKIP_WORKTREE;
                        if (same) entry.flags |= (*index)[j].flags & 0x8000;
                    }
                    (*index)[j] = entry;
                    (*index)[j].path = keep;
                    free (entry.path);
                    replaced = 1;
                    /* The other sides of a conflict go with it. */
                    while (j + 1 < n_order && !strcmp ((*index)[j + 1].path, path)) {
                        free ((*index)[j + 1].path);
                        memmove (&(*index)[j + 1], &(*index)[j + 2],
                                 (*n - j - 2) * sizeof **index);
                        (*n)--;
                        n_order--;
                    }
                    break;
                }
                if (!replaced) {
                    bgit_index_entry *grown = realloc (*index, (*n + 1) * sizeof *grown);
                    if (!grown) {
                        free (entry.path);
                        bgit_index_free_entries (source, n_source);
                        free (passed);
                        free (done);
                        return -1;
                    }
                    *index = grown;
                    (*index)[(*n)++] = entry;
                }
            } else if (file) {
                /* The file now matches what the index holds, unless it came
                   from another commit: then the index is not to know of it. */
                for (size_t j = bgit_entry_place (*index, *n, path);
                     j < *n && !strcmp ((*index)[j].path, path); j++)
                    if (bgit_same_content (&(*index)[j], &from[i]))
                        bgit_checkout_stat (repo, &(*index)[j]);
            }
        }
        if (found && matched) matched[p] = 1;
    }
    if (*n > 1) qsort (*index, *n, sizeof **index, bgit_index_path_cmp);
    bgit_index_free_entries (source, n_source);
    free (passed);
    free (done);
    return 0;
}

int
bgit_checkout_paths (const bgit_repo *repo, bgit_odb *odb, const char *tree,
                     bgit_index_entry **index, size_t *n,
                     const char *const *paths, size_t n_paths,
                     int to_index, int to_worktree)
{
    return bgit_checkout_core (repo, odb, tree, index, n, paths, n_paths,
                               to_index, to_worktree, 1, NULL);
}

int
bgit_reset_paths (const bgit_repo *repo, bgit_odb *odb, const char *tree,
                  bgit_index_entry **index, size_t *n,
                  const char *const *paths, size_t n_paths,
                  int to_worktree, int must_match)
{
    char *matched = calloc (n_paths ? n_paths : 1, 1);
    if (!matched) return -1;
    bgit_index_entry *source = NULL;
    size_t n_source = 0;
    if (tree && bgit_read_tree (odb, tree, &source, &n_source) < 0) {
        free (matched);
        return -1;
    }

    int rc = 0;
    /* With one name that is nowhere nothing is done for the others either. */
    for (size_t p = 0; must_match && p < n_paths; p++) {
        int found = 0;
        for (size_t j = 0; !found && j < *n; j++)
            found = !((*index)[j].flags2 & 0x4000) &&
                    bgit_specs_name ((*index)[j].path, paths, n_paths, p) &&
                    !bgit_checkout_displaced (source, n_source, (*index)[j].path, paths, n_paths);
        for (size_t i = 0; !found && i < n_source; i++)
            found = !bgit_checkout_passed (*index, *n, &source[i]) &&
                    bgit_specs_name (source[i].path, paths, n_paths, p);
        if (found) continue;
        fflush (stdout);
        fprintf (stderr, "error: pathspec '%s' did not match any file(s) known to git\n",
                 bgit_checkout_given ? bgit_checkout_given[p] : paths[p]);
        rc = -2;
    }
    if (!rc && must_match && tree &&
        bgit_checkout_disputed (source, n_source, *index, *n, paths, n_paths))
        rc = -2;
    if (rc) {
        bgit_index_free_entries (source, n_source);
        free (matched);
        return rc;
    }
    /* A path the index holds and the tree does not is dropped: that is how
       a file that was only just added is taken back out of the index. */
    for (size_t p = 0; p < n_paths && !rc; p++) {
        size_t kept = 0;
        const char *gone = "";      /* all stages go with the first */
        for (size_t j = 0; j < *n; j++) {
            bgit_index_entry *entry = &(*index)[j];
            int again = !strcmp (entry->path, gone);
            if (!again && (!bgit_specs_name (entry->path, paths, n_paths, p) ||
                           bgit_entry_for (source, n_source, entry->path) ||
                           ((must_match || to_worktree) && (entry->flags2 & 0x4000)))) {
                (*index)[kept++] = *entry;
                continue;
            }
            matched[p] = 1;
            if (!again && to_worktree &&
                !(bgit_checkout_spares && (entry->flags >> 12) & 3) &&
                !bgit_checkout_in_module (source, n_source, entry->path, paths, n_paths))
                bgit_checkout_remove_entry (repo, entry->path, entry->mode);
            if (*gone && !again) free ((char *) gone);
            if (again) free (entry->path);
            else gone = entry->path;
        }
        if (*gone) free ((char *) gone);
        *n = kept;
    }
    bgit_index_free_entries (source, n_source);

    /* What the tree holds comes back. */
    bgit_checkout_staging = !must_match;
    if (!rc)
        rc = bgit_checkout_core (repo, odb, tree, index, n, paths, n_paths,
                                 1, to_worktree, must_match || to_worktree, matched);
    bgit_checkout_staging = 0;
    free (matched);
    return rc;
}
