/* SPDX-License-Identifier: MIT */
/* common/git-submodule-move.h: submodules under `git rm` and `git mv`.
 *
 * A submodule is three things: the commit in the index, a section in
 * .gitmodules, and a folder whose .git file and git directory name each other
 * by relative paths. What moves or removes one keeps the three together, and
 * the git directory, which may hold commits that are nowhere else, stays.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_SUBMODULE_MOVE_H
#define BASH_OS_GIT_SUBMODULE_MOVE_H

/* The path from the folder FROM to TO, both real and absolute. */
static char *
git_path_between (const char *from, const char *to)
{
    size_t shared = 0, at = 0;
    while (from[at] && from[at] == to[at]) {
        if (from[at] == '/') shared = at + 1;
        at++;
    }
    if (!from[at] && to[at] == '/') shared = at + 1;
    else if (!to[at] && from[at] == '/') shared = at + 1;
    struct git_text out = { NULL, 0, 0 };
    if (strlen (from) > shared) {
        git_text_put (&out, "../");
        for (const char *p = from + shared; *p; p++)
            if (*p == '/') git_text_put (&out, "../");
    }
    if (strlen (to) > shared) git_text_put (&out, to + shared);
    else if (out.s) out.s[strlen (out.s) - 1] = '\0';
    return out.s ? out.s : savestring (".");
}

/* Make the working tree WORK and the git directory GIT_DIR name each other. The
   last part of GIT_DIR is written as in NAME, where that is not NULL. */
static int
git_submodule_pair (const char *work, const char *git_dir, const char *as)
{
    char tree[PATH_MAX], store[PATH_MAX], name[PATH_MAX + 16];
    if (!realpath (work, tree) || !realpath (git_dir, store)) return -1;
    char *there = git_path_between (tree, store), *back = git_path_between (store, tree);
    if (as && strstr (as, "//")) {
        /* The same folder with each slash that the name has. */
        size_t len = 0, end = strlen (there);
        for (const char *p = as; *p; p++) len += !(*p == '/' && p[1] == '/');
        char *longer = xmalloc (end + strlen (as) + 1);
        snprintf (longer, end + strlen (as) + 1, "%.*s%s", (int) (end > len ? end - len : 0),
                  there, as);
        char again[PATH_MAX + 16], real[PATH_MAX];
        if (snprintf (again, sizeof again, "%s/%s", tree, longer) < (int) sizeof again &&
            realpath (again, real) && !strcmp (real, store)) {
            free (there);
            there = longer;
        } else free (longer);
    }
    snprintf (name, sizeof name, "%s/.git", tree);
    FILE *file = fopen (name, "w");
    int rc = file && fprintf (file, "gitdir: %s\n", there) > 0 ? 0 : -1;
    if (file && fclose (file)) rc = -1;
    snprintf (name, sizeof name, "%s/config", store);
    if (!rc) rc = bgit_config_set_file (name, "core.worktree", back, 0);
    free (there);
    free (back);
    return rc;
}

/* A .gitmodules in conflict cannot take a change. */
static int
git_gitmodules_unmerged (const struct git_state *state)
{
    size_t at = git_index_place (state->index, state->n_index, ".gitmodules");
    return at < state->n_index && !strcmp (state->index[at].path, ".gitmodules") &&
           ((state->index[at].flags >> 12) & 3);
}

/* Whether .gitmodules may be written: it stands as it is in the index. */
static int
git_gitmodules_settled (git_context *ctx, struct git_state *state)
{
    char full[4096];
    struct stat st;
    const bgit_index_entry *held =
        git_index_lookup (state->index, state->n_index, ".gitmodules");
    if (!held || git_gitmodules_unmerged (state) || snprintf (full, sizeof full, "%s/.gitmodules", ctx->repo.work_tree) >=
                     (int) sizeof full || lstat (full, &st) < 0)
        return 1;
    return bgit_worktree_matches (&ctx->odb, full, held, &st);
}

/* Write into .gitmodules that the submodule at PATH is at TO now, or with no
   TO that there is none. Returns whether the file changed. */
static int
git_gitmodules_change (git_context *ctx, const struct git_submodule *subs, size_t n,
                       const char *path, const char *to)
{
    char file[4096], key[4400];
    struct stat st;
    snprintf (file, sizeof file, "%s/.gitmodules", ctx->repo.work_tree);
    if (lstat (file, &st) < 0) return 0;
    for (size_t i = 0; i < n; i++) {
        if (strcmp (subs[i].path, path) || !subs[i].named) continue;
        snprintf (key, sizeof key, "submodule.%s%s", subs[i].name, to ? ".path" : "");
        if ((to ? bgit_config_set_file (file, key, to, 0)
                : bgit_config_remove_section_file (file, key)) == 0)
            return 1;
        fprintf (stderr, to ? "warning: Could not update .gitmodules entry %s\n"
                            : "warning: Could not remove .gitmodules entry for %s\n",
                 to ? key : path);
        return 0;
    }
    fprintf (stderr, "warning: Could not find section in .gitmodules where path=%s\n", path);
    return 0;
}

static int
git_gitmodules_stage (git_context *ctx, struct git_state *state)
{
    char file[4096];
    struct stat st;
    snprintf (file, sizeof file, "%s/.gitmodules", ctx->repo.work_tree);
    if (lstat (file, &st) < 0 || git_stage_file (ctx, state, ".gitmodules", &st) < 0)
        return git_fatal ("staging updated .gitmodules failed");
    return 0;
}

/* Bring the git directory of the submodule at PATH below the one of this
   repository, where it outlives the folder. A folder that holds no
   repository is left as it is. */
static int
git_submodule_absorb (git_context *ctx, const struct git_submodule *subs, size_t n,
                      const char *path)
{
    char full[4096], link[4200], to[4096], from[PATH_MAX], common[PATH_MAX];
    struct stat st;
    if (snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, path) >=
        (int) sizeof full)
        return git_fatal ("the path '%s' is too long", path);
    snprintf (link, sizeof link, "%s/.git", full);
    if (lstat (link, &st) < 0) return 0;
    const struct git_submodule *sub = NULL;
    for (size_t i = 0; i < n && !sub; i++)
        if (!strcmp (subs[i].path, path)) sub = &subs[i];
    bgit_repo repo;
    if (bgit_repo_open (full, &repo) < 0)
        return git_fatal ("the git directory of submodule '%s' cannot be read", path);
    int known = realpath (repo.git_dir, from) && realpath (ctx->repo.common_dir, common);
    size_t len = known ? strlen (common) : 0;
    int inside = known && !strncmp (from, common, len) && from[len] == '/';
    char other[4200];
    snprintf (other, sizeof other, "%s/worktrees", repo.git_dir);
    int shared = strcmp (repo.git_dir, repo.common_dir) || access (other, F_OK) == 0;
    bgit_repo_release (&repo);
    if (inside) return 0;
    if (!known) return git_fatal ("cannot tell where the git directory of '%s' is", path);
    if (shared)
        return git_fatal ("relocate_gitdir for submodule '%s' with more than one "
                          "worktree not supported", path);
    if (!sub || !sub->named)
        return git_fatal ("could not lookup name for submodule '%s'", path);
    if (snprintf (to, sizeof to, "%s/modules/%s", common, sub->name) >= (int) sizeof to)
        return git_fatal ("the name of submodule '%s' is too long", path);
    if (lstat (to, &st) == 0)
        return git_fatal ("refusing to move '%s' into an existing git dir", from);
    for (char *slash = strchr (to + 1, '/'); slash; slash = strchr (slash + 1, '/')) {
        *slash = '\0';
        /* A folder on the way that is a repository is another submodule's. */
        char head[4200];
        snprintf (head, sizeof head, "%s/HEAD", to);
        int taken = strlen (to) > len + 8 && access (head, F_OK) == 0;
        if (!taken) mkdir (to, 0777);
        *slash = '/';
        if (taken) return git_fatal ("refusing to move '%s' into an existing git dir", from);
    }
    fflush (stdout);
    fprintf (stderr, "Migrating git directory of '%s' from\n'%s' to\n'%s'\n", path, from, to);
    if (rename (from, to) < 0)
        return git_fatal ("could not migrate git directory from '%s' to '%s': %s", from,
                          to, strerror (errno));
    if (git_submodule_pair (full, to, NULL) < 0)
        return git_fatal ("could not point submodule '%s' at its git directory '%s'", path, to);
    return 0;
}

/* Whether taking away the folder of a submodule would lose something: another
   commit than the index holds, changes, or files git does not know. */
static int
git_submodule_in_use (const char *full, const bgit_index_entry *entry)
{
    char head[41], stored[41];
    struct stat st;
    if (lstat (full, &st) < 0) return 0;
    if (!S_ISDIR (st.st_mode)) return 1;
    DIR *dir = opendir (full);
    if (!dir) return 1;
    int empty = 1;
    for (struct dirent *e; empty && (e = readdir (dir)); )
        empty = !strcmp (e->d_name, ".") || !strcmp (e->d_name, "..");
    closedir (dir);
    if (empty) return 0;
    if (bgit_submodule_head (full, head) < 0) return 1;
    bgit_sha_to_hex (entry->sha, stored);
    int changed = 0, untracked = 0;
    return strcmp (head, stored) || bgit_submodule_dirt (full, &changed, &untracked) < 0 ||
           changed || untracked;
}

/* Take away the folder of a submodule whose git directory is not in it. */
static int
git_submodule_delete (git_context *ctx, const char *path)
{
    char full[4096], link[4200];
    struct stat st;
    const char *name;
    if (snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, path) >=
        (int) sizeof full)
        return -1;
    int parent = bgit_worktree_parent (full, 0, &name);
    if (parent < 0) return errno == ENOENT ? 0 : -1;
    close (parent);
    if (lstat (full, &st) < 0) return 0;
    if (!S_ISDIR (st.st_mode)) return -1;       /* a file of the user's */
    snprintf (link, sizeof link, "%s/.git", full);
    if (lstat (link, &st) == 0 && S_ISDIR (st.st_mode)) return -1;
    return git_remove_path (full);
}

/* The repositories in a folder that is to be moved, and their git directories
   where those stay behind. */
struct git_moved_repos {
    struct { char *below, *git_dir; } *at;
    size_t n;
};

static int
git_moved_find (struct git_moved_repos *all, const char *top, const char *below, int deep)
{
    char full[4096], file[4200], store[PATH_MAX], root[PATH_MAX];
    struct stat st;
    if (deep > 64 || snprintf (full, sizeof full, "%s%s", top, below) >= (int) sizeof full)
        return -1;
    snprintf (file, sizeof file, "%s/.git", full);
    if (lstat (file, &st) < 0) return 0;
    bgit_repo repo;
    if (bgit_repo_open (full, &repo) < 0) return -1;
    int rc = realpath (repo.git_dir, store) && realpath (top, root) ? 0 : -1;
    size_t len = rc ? 0 : strlen (root);
    /* What is in the folder itself comes along and is as far off as before. */
    if (!rc && S_ISREG (st.st_mode) &&
        (strncmp (store, root, len) || store[len] != '/')) {
        all->at = xrealloc (all->at, (all->n + 1) * sizeof *all->at);
        all->at[all->n].below = savestring (below);
        all->at[all->n++].git_dir = savestring (store);
    }
    bgit_index_entry *index = NULL;
    size_t n = 0;
    snprintf (file, sizeof file, "%s/index", repo.git_dir);
    if (!rc && access (file, F_OK) == 0) rc = bgit_index_read (file, &index, &n);
    for (size_t i = 0; i < n && !rc; i++) {
        if (index[i].mode != 0160000) continue;
        char next[4096];
        if (snprintf (next, sizeof next, "%s/%s", below, index[i].path) >= (int) sizeof next)
            rc = -1;
        else rc = git_moved_find (all, top, next, deep + 1);
    }
    bgit_index_free_entries (index, n);
    bgit_repo_release (&repo);
    return rc;
}

static int
git_moved_pair (const struct git_moved_repos *all, const char *top)
{
    int rc = 0;
    for (size_t i = 0; i < all->n; i++) {
        char full[8200];
        snprintf (full, sizeof full, "%s%s", top, all->at[i].below);
        if (git_submodule_pair (full, all->at[i].git_dir, NULL) < 0) rc = -1;
    }
    return rc;
}

static void
git_moved_release (struct git_moved_repos *all)
{
    for (size_t i = 0; i < all->n; i++) {
        free (all->at[i].below);
        free (all->at[i].git_dir);
    }
    free (all->at);
    memset (all, 0, sizeof *all);
}

#endif
