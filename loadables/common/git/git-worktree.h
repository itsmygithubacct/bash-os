/* SPDX-License-Identifier: MIT */
/* git-worktree.h - `git worktree`.

   Included by git.c behind the helpers for branches and their tracking.

   A linked worktree is two directories that name each other: the checkout,
   whose .git file names the administrative directory, and that directory
   under <common>/worktrees, whose gitdir file names the .git file. Nothing is
   removed or moved unless both agree, and nothing that is locked, changed or
   not tracked goes without being told to. */

#ifndef BASH_OS_GIT_WORKTREE_COMMAND_H
#define BASH_OS_GIT_WORKTREE_COMMAND_H

static const char git_worktree_usage[] =
    "git worktree add [-f] [-q] [-d | --detach] [--[no-]checkout] [--lock [--reason <text>]]\n"
    "                 [--orphan] [(-b | -B) <new-branch>] [--[no-]track] [--[no-]guess-remote]\n"
    "                 <path> [<commit-ish>]\n"
    "   or: git worktree list [-v | --porcelain [-z]] [--expire <time>]\n"
    "   or: git worktree lock [--reason <text>] <worktree>\n"
    "   or: git worktree unlock <worktree>\n"
    "   or: git worktree move [-f] <worktree> <new-path>\n"
    "   or: git worktree remove [-f] <worktree>\n"
    "   or: git worktree prune [-n] [-v] [--expire <time>]\n"
    "   or: git worktree repair [<path>...]";

/* The first line of FILE in the directory DIR, or all of it with WHOLE;
   newlines at the end are dropped. Returns -1 where there is none. */
static int
git_worktree_read (const char *dir, const char *file, int whole, char *out, size_t size)
{
    char path[4096];
    *out = '\0';
    if (snprintf (path, sizeof path, "%s%s%s", dir, *file ? "/" : "", file) >= (int) sizeof path)
        return -1;
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        bgit_told (path, errno);
        return -1;
    }
    size_t len = 0;
    ssize_t got;
    while (len < size - 1 && (got = read (fd, out + len, size - 1 - len)) != 0) {
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) {
            int why = errno;
            close (fd);
            *out = '\0';
            bgit_told (path, why);
            return -1;
        }
        len += (size_t) got;
    }
    close (fd);
    out[len] = '\0';
    if (!whole) out[strcspn (out, "\n")] = '\0';
    len = strlen (out);
    while (len && (out[len - 1] == '\n' || out[len - 1] == '\r')) out[--len] = '\0';
    return 0;
}

/* One line written into FILE of the directory DIR. */
static int
git_worktree_write_as (const char *dir, const char *file, const char *before, const char *text,
                       const char *how)
{
    char path[4096];
    if (snprintf (path, sizeof path, "%s/%s", dir, file) >= (int) sizeof path) return -1;
    FILE *out = fopen (path, how);
    if (!out) return -1;
    size_t len = strlen (text);
    fprintf (out, "%s%s%s", before, text, len && text[len - 1] == '\n' ? "" : len ? "\n" : "");
    int bad = ferror (out);
    if (!strcmp (file, "HEAD") || !strcmp (file, "ORIG_HEAD")) {
        /* A HEAD that names a branch is not waited for, as in git. */
        if (fflush (out) != 0 || (!*before && bgit_sync (fileno (out), BGIT_SYNC_REF) < 0)) bad = 1;
        bgit_share (path);
    }
    return fclose (out) != 0 || bad ? -1 : 0;
}

static int
git_worktree_write (const char *dir, const char *file, const char *before, const char *text)
{
    return git_worktree_write_as (dir, file, before, text, "we");
}

/* Whether the worktree with the administrative directory ADMIN is locked, and
   why. */
static int
git_worktree_locked (const char *admin, char *why, size_t size)
{
    char path[4096];
    struct stat st;
    *why = '\0';
    if (!*admin) return 0;
    if (snprintf (path, sizeof path, "%s/locked", admin) >= (int) sizeof path) return 1;
    if (lstat (path, &st) < 0) return errno != ENOENT;
    git_worktree_read (admin, "locked", 1, why, size);
    return 1;
}

/* Why the administrative directory ADMIN is of no use any more, or NULL. One
   whose checkout is gone is kept while it was in use after EXPIRE: the
   checkout may be on a disk that is not there now. */
static const char *
git_worktree_abandoned (const char *admin, time_t expire)
{
    static char because[256];
    char path[4096], line[4096], why[4096];
    struct stat st;
    int there = stat (admin, &st) == 0;
    if (!there && errno != ENOENT && errno != ENOTDIR) return NULL;
    if (!there || !S_ISDIR (st.st_mode)) return "not a valid directory";
    if (git_worktree_locked (admin, why, sizeof why)) return NULL;
    if (snprintf (path, sizeof path, "%s/gitdir", admin) >= (int) sizeof path) return NULL;
    if (stat (path, &st) < 0)
        return errno == ENOENT ? "gitdir file does not exist" : NULL;
    if (git_worktree_read (admin, "gitdir", 0, line, sizeof line) < 0) {
        snprintf (because, sizeof because, "unable to read gitdir file (%s)", strerror (errno));
        return because;
    }
    if (!*line) return "invalid gitdir file";
    if (*line != '/') {
        char joined[4096];
        if (snprintf (joined, sizeof joined, "%s/%s", admin, line) >= (int) sizeof joined)
            return NULL;
        memcpy (line, joined, sizeof line);
    }
    /* Only what is known to be missing counts as missing. */
    if (lstat (line, &st) == 0 || (errno != ENOENT && errno != ENOTDIR)) return NULL;
    if (snprintf (path, sizeof path, "%s/index", admin) >= (int) sizeof path) return NULL;
    if (stat (path, &st) == 0 ? st.st_mtime > expire : errno != ENOENT && errno != ENOTDIR)
        return NULL;
    return "gitdir file points to non-existent location";
}

static int
git_worktree_by_path (const void *a, const void *b)
{
    return strcmp (((const struct git_worktree *) a)->path,
                   ((const struct git_worktree *) b)->path);
}

/* The worktree that NAMED means: the only one whose path ends with it, or the
   one that is at that place. */
static struct git_worktree *
git_worktree_find (struct git_worktree *trees, size_t n, const char *named)
{
    struct git_worktree *found = NULL;
    size_t len = strlen (named), hits = 0;
    while (len && named[len - 1] == '/') len--;
    for (size_t i = 0; i < n && len; i++) {
        size_t whole = strlen (trees[i].path);
        if (whole < len || strncmp (trees[i].path + whole - len, named, len)) continue;
        if (whole > len && *named != '/' && trees[i].path[whole - len - 1] != '/') continue;
        if (*named == '/' && whole != len) continue;
        found = &trees[i];
        hits++;
    }
    if (hits == 1) return found;
    char real[PATH_MAX], other[PATH_MAX], given[4096];
    if (!realpath (named, real)) {
        if (git_absolute (named, given, sizeof given) < 0) return NULL;
        snprintf (real, sizeof real, "%s", given);
    }
    for (size_t i = 0; i < n; i++)
        if (!strcmp (trees[i].path, real) ||
            (realpath (trees[i].path, other) && !strcmp (other, real)))
            return &trees[i];
    return NULL;
}

/* Whether TREE's checkout belongs to it. With MISSING_OK one that is gone is
   fine, too. */
static int
git_worktree_valid (const struct git_worktree *tree, const char *doing, int missing_ok)
{
    char dotgit[4200], line[4200], mine[PATH_MAX], theirs[PATH_MAX];
    struct stat st;
    if (missing_ok && lstat (tree->path, &st) < 0 && (errno == ENOENT || errno == ENOTDIR))
        return 0;
    snprintf (dotgit, sizeof dotgit, "%s/.git", tree->path);
    if (lstat (dotgit, &st) < 0)
        return git_fatal ("validation failed, cannot %s working tree: '%s' does not exist",
                          doing, dotgit);
    int trouble = 0;
    if (!S_ISREG (st.st_mode)) trouble = 2;
    else if (git_worktree_read (dotgit, "", 0, line, sizeof line) < 0) trouble = 3;
    else if (strncmp (line, "gitdir: ", 8)) trouble = 5;
    else if (!line[8]) trouble = 6;
    else {
        char at[8400];
        if (line[8] == '/') snprintf (at, sizeof at, "%s", line + 8);
        else snprintf (at, sizeof at, "%s/%s", tree->path, line + 8);
        if (!realpath (at, theirs)) trouble = 7;
    }
    if (trouble)
        return git_fatal ("validation failed, cannot %s working tree: '%s' is not a .git "
                          "file, error code %d", doing, dotgit, trouble);
    if (!realpath (tree->admin, mine) || strcmp (mine, theirs))
        return git_fatal ("validation failed, cannot %s working tree: '%s' does not point "
                          "back to '%s'", doing, tree->path, tree->admin);
    return 0;
}

/* A worktree with submodules in it is neither moved nor removed. */
static int
git_worktree_plain (const struct git_worktree *tree, int moves)
{
    char path[4200];
    bgit_index_entry *index = NULL;
    size_t n = 0;
    int found = 0;
    snprintf (path, sizeof path, "%s/modules", tree->admin);
    DIR *dir = opendir (path);
    if (dir) {
        struct dirent *entry;
        while ((entry = bgit_readdir (dir)))
            if (strcmp (entry->d_name, ".") && strcmp (entry->d_name, "..")) found = 1;
        closedir (dir);
    }
    snprintf (path, sizeof path, "%s/index", tree->admin);
    if (!found && access (path, F_OK) == 0 && bgit_index_read (path, &index, &n) == 0) {
        for (size_t i = 0; !found && i < n; i++) {
            if (index[i].mode != 0160000) continue;
            /* One that is not checked out here has nothing that a move breaks, and
               an empty folder nothing that goes with it. */
            struct stat st;
            char sub[8300];
            snprintf (sub, sizeof sub, "%s/%s%s", tree->path, index[i].path, moves ? "/.git" : "");
            if (lstat (sub, &st) < 0) found = errno != ENOENT && errno != ENOTDIR;
            else found = moves || (S_ISDIR (st.st_mode) && !git_folder_empty (sub));
        }
        bgit_index_free_entries (index, n);
    }
    return found ? git_fatal ("working trees containing submodules cannot be moved or removed")
                 : 0;
}

/* The last administrative directory takes the one above it along. */
static void
git_worktree_tidy (git_context *ctx)
{
    char path[4200];
    snprintf (path, sizeof path, "%s/worktrees", ctx->repo.common_dir);
    rmdir (path);
}

/* An empty directory may become a worktree, anything else may not; and a
   place that is registered already needs FORCE. */
static int
git_worktree_place (struct git_worktree *trees, size_t n, const char *path, const char *shown,
                    int force, const char *doing, char *old_admin, size_t size)
{
    struct stat st;
    *old_admin = '\0';
    if (lstat (path, &st) == 0) {
        int taken = !S_ISDIR (st.st_mode);
        DIR *dir = taken ? NULL : opendir (path);
        struct dirent *entry;
        if (!dir) taken = 1;
        while (dir && (entry = bgit_readdir (dir)))
            if (strcmp (entry->d_name, ".") && strcmp (entry->d_name, "..")) taken = 1;
        if (dir) closedir (dir);
        if (taken) return git_fatal ("'%s' already exists", shown);
    }
    for (size_t i = 0; i < n; i++) {
        char why[4096];
        if (strcmp (trees[i].path, path)) continue;
        if (!i) return git_fatal ("'%s' is a main working tree", shown);
        int locked = git_worktree_locked (trees[i].admin, why, sizeof why);
        if (locked && force < 2)
            return git_fatal ("'%s' is a missing but locked worktree;\nuse '%s -f -f' to "
                              "override, or 'unlock' and 'prune' or 'remove' to clear",
                              shown, doing);
        if (!locked && !force)
            return git_fatal ("'%s' is a missing but already registered worktree;\nuse '%s -f' "
                              "to override, or 'prune' or 'remove' to clear", shown, doing);
        snprintf (old_admin, size, "%s", trees[i].admin);
    }
    return 0;
}

struct git_worktree_new {
    const char *branch;         /* -b, -B or a branch that is there; else NULL */
    const char *from;           /* what to start from, as given */
    const char *reason;
    char commit[41];
    int force, quiet, checkout, orphan, lock;
};

/* Read the config file PATH into CFG, which is empty. Has it a value for KEY? */
static int
git_config_file_has (bgit_config *cfg, const char *path, const char *key)
{
    memset (cfg, 0, sizeof *cfg);
    return bgit_config_read_file (cfg, path, 2) >= 0 && bgit_config_get (cfg, key) != NULL;
}

/* A new worktree of a sparse checkout is one too: it gets the patterns, and the
   settings that are for one worktree only, unless they say where that is. */
static void
git_worktree_sparse (git_context *ctx, const char *admin)
{
    static const char *const names[] = { "info/sparse-checkout", "config.worktree" };
    for (int i = 0; i < 2; i++) {
        char from[4096], to[4096];
        unsigned char *text = NULL;
        size_t len = 0;
        if (snprintf (from, sizeof from, "%s/%s", ctx->repo.git_dir, names[i]) >=
                (int) sizeof from ||
            snprintf (to, sizeof to, "%s/%s", admin, names[i]) >= (int) sizeof to ||
            access (from, R_OK) < 0 || bgit_slurp_file (from, &text, &len) < 0)
            continue;
        FILE *out = NULL;
        if (bgit_mkdir_parents (to) == 0 && (out = fopen (to, "wxe")))
            fwrite (text, 1, len, out);
        if (out) fclose (out);
        free (text);
        if (!out || !i) continue;
        /* Which files are looked at there is no matter of this one. */
        bgit_config own;
        memset (&own, 0, sizeof own);
        if (git_config_file_has (&own, to, "core.worktree")) bgit_config_unset_file (to, "core.worktree");
        bgit_config_release (&own);
        if (git_config_file_has (&own, to, "core.bare") && bgit_config_bool (&own, "core.bare", 0))
            bgit_config_unset_file (to, "core.bare");
        bgit_config_release (&own);
        if (git_config_file_has (&own, to, "core.worktree")) unlink (to);
        bgit_config_release (&own);
    }
}

/* The hook in the new checkout PATH, which finds the repository by itself. */
static int
git_worktree_made (git_context *ctx, const char *path, const char *commit)
{
    git_context there = *ctx;
    char own[4200];
    snprintf (own, sizeof own, "%s/.git", path);
    there.repo.work_tree = (char *) path;
    there.repo.git_dir = own;
    *there.prefix = '\0';
    char hook[8192], full[12400];
    if (git_hook_path (ctx, "post-checkout", hook, sizeof hook, full, sizeof full) < 0) return 1;
    full[strlen (full) - strlen ("/post-checkout")] = '\0';
    git_child_variable ("GIT_DIR", NULL);
    git_child_variable ("GIT_WORK_TREE", NULL);
    git_hooks_from = full;
    int status = git_post_checkout (&there, NULL, commit, 1);
    git_hooks_from = NULL;
    return status;
}

static int
git_worktree_make (git_context *ctx, const char *where, const struct git_worktree_new *want)
{
    char path[4096], admin[4200], old_admin[4096], ref[4200], text[8400];
    size_t len = strlen (where);
    char *shown = savestring (where);
    while (len > 1 && shown[len - 1] == '/') shown[--len] = '\0';
    int status = git_absolute (shown, path, sizeof path) < 0
        ? git_fatal ("cannot work out where '%s' is", where) : 0;
    free (shown);
    if (status) return status;
    /* The directory above is named as it really is, where it is there. */
    char *slash = strrchr (path, '/'), above[PATH_MAX];
    if (slash && slash != path) {
        char base[256];
        snprintf (base, sizeof base, "%s", slash + 1);
        *slash = '\0';
        char *found = realpath (path, above);
        *slash = '/';
        if (found && snprintf (text, sizeof text, "%s/%s", strcmp (above, "/") ? above : "",
                               base) < (int) sizeof path)
            snprintf (path, sizeof path, "%s", text);
    }

    struct git_worktree *trees = NULL;
    size_t n = 0;
    if (git_worktrees (ctx, &trees, &n) < 0) return GIT_EXIT_FATAL;
    status = git_worktree_place (trees, n, path, where, want->force, "add", old_admin,
                                 sizeof old_admin);
    snprintf (ref, sizeof ref, "refs/heads/%s", want->branch ? want->branch : "");
    if (!status && want->branch && !want->force) {
        const struct git_worktree *holder = git_worktree_holding (trees, n, ref);
        if (holder)
            status = git_fatal ("'%s' is already used by worktree at '%s'", want->branch,
                                holder->path);
    }
    free (trees);
    if (status) return status;
    if (*old_admin && git_remove_path (old_admin) < 0)
        return git_fatal ("failed to delete '%s': %s", old_admin, strerror (errno));

    /* The administrative directory has the name of the checkout, with what a
       ref could not hold replaced, and a number where that is taken. */
    char name[256];
    slash = strrchr (path, '/');
    snprintf (name, sizeof name, "%s", slash && slash[1] ? slash + 1 : "worktree");
    for (char *p = name; *p; p++)
        if ((unsigned char) *p <= ' ' || *p == 127 || strchr ("~^:?*[\\", *p) ||
            (*p == '.' && (p == name || p[1] == '.' || !p[1])) || (*p == '@' && p[1] == '{'))
            *p = '-';
    len = strlen (name);
    if (len > 5 && !strcmp (name + len - 5, ".lock")) name[len - 5] = '-';
    snprintf (admin, sizeof admin, "%s/worktrees", ctx->repo.common_dir);
    if (bgit_mkdir (admin) < 0 && errno != EEXIST)
        return git_fatal ("could not create directory of '%s': %s", admin, strerror (errno));
    for (int i = 0;; i++) {
        char number[16] = "";
        if (i) snprintf (number, sizeof number, "%d", i);
        snprintf (admin, sizeof admin, "%s/worktrees/%s%s", ctx->repo.common_dir, name, number);
        if (bgit_mkdir (admin) == 0) break;
        if (errno != EEXIST)
            return git_fatal ("could not create directory of '%s': %s", admin, strerror (errno));
    }

    /* Locked while it is being made, so that nobody prunes it. */
    struct stat st;
    int made = lstat (path, &st) < 0, ours = 0;
    snprintf (text, sizeof text, "%s/.git", path);
    char *dotgit = savestring (text);
    if (git_worktree_write (admin, "locked", "", want->lock ? want->reason : "initializing") < 0 ||
        bgit_mkdir_parents (path) < 0 || (made && mkdir (path, 0777) < 0) ||
        git_worktree_write (admin, "gitdir", "", dotgit) < 0 ||
        git_worktree_write_as (path, ".git", "gitdir: ", admin, "wxe") < 0 || !(ours = 1) ||
        git_worktree_write (admin, "commondir", "", "../..") < 0 ||
        git_worktree_write (admin, "HEAD", want->branch ? "ref: " : "",
                            want->branch ? ref : want->commit) < 0)
        status = git_fatal ("could not create the worktree '%s': %s", where, strerror (errno));
    free (dotgit);

    bgit_repo linked;
    memset (&linked, 0, sizeof linked);
    linked.git_dir = savestring (admin);
    linked.common_dir = savestring (ctx->repo.common_dir);
    linked.work_tree = savestring (path);
    if (!status) git_worktree_sparse (ctx, admin);
    bgit_index_entry *entries = NULL;
    size_t n_entries = 0;
    char tree[41];
    if (!status && !want->orphan)
        bgit_reflog_append (&linked, "HEAD", NULL, want->commit, "");
    if (!status && !want->orphan && want->checkout) {
        if (want->branch)
            bgit_reflog_append (&linked, "HEAD", want->commit, want->commit,
                                "reset: moving to HEAD");
        snprintf (text, sizeof text, "%s/index", admin);
        if (git_worktree_write (admin, "ORIG_HEAD", "", want->commit) < 0 ||
            bgit_commit_tree (&ctx->odb, want->commit, tree) < 0 ||
            bgit_checkout_tree (&linked, &ctx->odb, tree, &entries, &n_entries) < 0)
            status = git_fatal ("could not check out '%s' into '%s'", want->from, where);
        else {
            if (n_entries > 1) qsort (entries, n_entries, sizeof *entries, bgit_index_path_cmp);
            if (bgit_index_write (text, entries, n_entries) < 0)
                status = git_fatal ("could not write the index of '%s'", where);
        }
        bgit_index_free_entries (entries, n_entries);
    }
    bgit_repo_release (&linked);
    if (!status && !want->orphan && want->checkout && !want->quiet) {
        char abbreviated[41], subject[1024] = "";
        struct git_commit parsed;
        git_abbrev (ctx, want->commit, GIT_ABBREV, abbreviated, sizeof abbreviated);
        if (git_commit_read (ctx, want->commit, &parsed) == 0) {
            git_subject (&parsed, subject, sizeof subject);
            git_commit_release (&parsed);
        }
        printf ("HEAD is now at %s %s\n", abbreviated, subject);
        status = git_output_lost ("standard output");
    }
    if (status) {
        /* Whoever wrote the .git file has made all that is in there; a
           directory that somebody else was quicker to make is left alone. */
        if (ours) {
            git_remove_path (path);
            if (!made) mkdir (path, 0777);
        } else if (made) rmdir (path);
        git_remove_path (admin);
        git_worktree_tidy (ctx);
        return status;
    }
    if (!want->lock) {
        snprintf (text, sizeof text, "%s/locked", admin);
        unlink (text);
    }
    return want->orphan || !want->checkout ? 0 : git_worktree_made (ctx, path, want->commit);
}

static int
git_worktree_add (git_context *ctx, WORD_LIST *args)
{
    const char *where = NULL, *start = NULL, *created = NULL, *value;
    const char *reason = NULL;
    int again = 0, detach = 0, track = -1, guess = -1, both = 0;
    struct git_worktree_new want;
    memset (&want, 0, sizeof want);
    want.checkout = 1;

    int no_more = 0, words = 0;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        int trouble = 0;
        if (no_more || w[0] != '-' || !w[1]) {
            if (!words++) where = w;
            else start = w;
        }
        else if (!strcmp (w, "--")) no_more = 1;
        else if (!strcmp (w, "-f") || !strcmp (w, "--force")) want.force++;
        else if (!strcmp (w, "-q") || !strcmp (w, "--quiet")) want.quiet = 1;
        else if (!strcmp (w, "-d") || !strcmp (w, "--detach")) detach = 1;
        else if (!strcmp (w, "--checkout")) want.checkout = 1;
        else if (!strcmp (w, "--no-checkout")) want.checkout = 0;
        else if (!strcmp (w, "--orphan")) want.orphan = 1;
        else if (!strcmp (w, "--lock")) want.lock = 1;
        else if (!strcmp (w, "--guess-remote")) guess = 1;
        else if (!strcmp (w, "--no-guess-remote")) guess = 0;
        else if ((value = git_option_value (&p, NULL, "--reason"))) reason = value;
        else if ((w[1] == 'b' && w[2] && (value = w + 2)) ||
                 (value = git_option_value (&p, "-b", NULL))) {
            both |= created && again;
            created = value;
        } else if ((w[1] == 'B' && w[2] && (value = w + 2)) ||
                   (value = git_option_value (&p, "-B", NULL))) {
            both |= created && !again;
            created = value;
            again = 1;
        } else if (!strncmp (w, "--track", 7) || !strcmp (w, "--no-track"))
            trouble = git_track_option (w, &track);
        else return git_usage (git_worktree_usage);
        if (trouble) return trouble;
    }
    if (both || (detach && created))
        return git_fatal ("options '-b', '-B', and '--detach' cannot be used together");
    if (detach && want.orphan)
        return git_fatal ("options '--orphan' and '--detach' cannot be used together");
    if (want.orphan && track > 0)
        return git_fatal ("options '--orphan' and '--track' cannot be used together");
    if (want.orphan && !want.checkout)
        return git_fatal ("options '--orphan' and '--no-checkout' cannot be used together");
    if (want.orphan && words > 1)
        return git_fatal ("option '--orphan' and commit-ish cannot be used together");
    if (reason && !want.lock) return git_fatal ("the option '--reason' requires '--lock'");
    if (words < 1 || words > 2) return git_usage (git_worktree_usage);
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    want.reason = reason ? reason : "added with --lock";

    char previous[4096], base[256], guessed[4200], ref[4200], id[41];
    const char *shown = start;
    if (start && !strcmp (start, "-")) {
        shown = "@{-1}";
        start = git_previous_branch (ctx, 1, previous, sizeof previous) == 0 ? previous : shown;
    }
    size_t end = strlen (where), from = 0;
    while (end > 1 && where[end - 1] == '/') end--;
    for (size_t i = 0; i < end; i++) if (where[i] == '/' && i + 1 < end) from = i + 1;
    snprintf (base, sizeof base, "%.*s", (int) (end - from), where + from);

    if (created && again && !want.force && git_branch_name_ok (created)) {
        struct git_worktree *trees = NULL;
        size_t n = 0;
        int status = 0;
        snprintf (ref, sizeof ref, "refs/heads/%s", created);
        if (git_worktrees (ctx, &trees, &n) < 0) return GIT_EXIT_FATAL;
        const struct git_worktree *holder = git_worktree_holding (trees, n, ref);
        if (holder && bgit_ref_read (&ctx->repo, ref, id) == 0)
            status = git_fatal ("'%s' is already used by worktree at '%s'", created,
                                holder->path);
        free (trees);
        if (status) return status;
    }

    /* What is left out is worked out: a branch of the name of the directory,
       or one that a single remote has. */
    if (!start && !created && !detach) {
        snprintf (ref, sizeof ref, "refs/heads/%s", base);
        if (!want.orphan && git_branch_name_ok (base) &&
            bgit_ref_resolve (&ctx->repo, ref, id, NULL) == 0)
            start = shown = base;
        else {
            created = base;
            if (guess < 0) guess = bgit_config_bool (&ctx->cfg, "worktree.guessRemote", 0);
            if (guess > 0 && !want.orphan &&
                git_checkout_guess (ctx, base, guessed, sizeof guessed) == 1)
                start = shown = guessed;
        }
    } else if (start && !created && !detach && git_resolve (ctx, start, id, NULL) < 0) {
        int found = git_checkout_guess (ctx, start, guessed, sizeof guessed);
        if (found < 0) return GIT_EXIT_FATAL;
        if (found == 1) {
            created = start;
            start = shown = guessed;
        }
    }
    want.from = shown ? shown : "HEAD";
    if (!want.orphan &&
        (git_resolve (ctx, start ? start : "HEAD", id, NULL) < 0 ||
         bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, want.commit) < 0)) {
        bgit_ref *heads = NULL;
        size_t n = 0;
        if (!start && !detach && bgit_refs_list (&ctx->repo, "refs/", &heads, &n) == 0) {
            bgit_refs_free (heads, n);
            /* Nothing was ever committed: so it is in the new one. */
            if (!n) {
                want.orphan = 1;
                if (!want.quiet) {
                    fflush (stdout);
                    fprintf (stderr, "No possible source branch, inferring '--orphan'\n");
                }
            }
        }
        if (!want.orphan) return git_fatal ("invalid reference: %s", want.from);
    }
    if (start && !created && !detach) {
        snprintf (ref, sizeof ref, "refs/heads/%s", start);
        if (bgit_ref_resolve (&ctx->repo, ref, id, NULL) == 0) want.branch = start;
    } else if (created) want.branch = created;

    fflush (stdout);
    char abbreviated[41], was[41];
    int there = 0;
    if (created) {
        snprintf (ref, sizeof ref, "refs/heads/%s", created);
        int found = !git_branch_name_ok (created) ? 1
                    : bgit_ref_resolve (&ctx->repo, ref, was, NULL);
        there = found == 0;
        if (found < 0) {
            git_branch_broken (ref);
            return 255;
        }
    }
    if (want.quiet) ;
    else if (created && there && again) {
        git_abbrev (ctx, was, GIT_ABBREV, abbreviated, sizeof abbreviated);
        fprintf (stderr, "Preparing worktree (resetting branch '%s'; was at %s)\n", created,
                 abbreviated);
    } else if (created) fprintf (stderr, "Preparing worktree (new branch '%s')\n", created);
    else if (want.branch) fprintf (stderr, "Preparing worktree (checking out '%s')\n", shown);
    else {
        git_abbrev (ctx, want.commit, GIT_ABBREV, abbreviated, sizeof abbreviated);
        fprintf (stderr, "Preparing worktree (detached HEAD %s)\n", abbreviated);
    }

    if (created) {
        /* git leaves with this where its `git branch` fails. */
        if (!git_branch_name_ok (created)) {
            git_branch_misnamed (ctx, created);
            return 255;
        }
        if (there && !again) {
            git_fatal ("a branch named '%s' already exists", created);
            return 255;
        }
    }
    if (created && !want.orphan) {
        const char *source = start ? start : "HEAD";
        char *full = NULL, message[4300];
        struct git_track follows;
        git_resolve (ctx, source, id, &full);
        full = git_track_start (source, full);
        int status = git_track_find (ctx, created, source, full, track, &follows);
        free (full);
        if (status) return 255;
        snprintf (message, sizeof message, "branch: %s %s", there ? "Reset to" : "Created from",
                  source);
        if (bgit_ref_update (&ctx->repo, ref, want.commit, NULL, message) < 0 ||
            git_track_store (ctx, created, &follows))
            return 255;
        if (!want.quiet) git_track_say (created, &follows);
    } else if (track > 0)
        return git_fatal ("--[no-]track can only be used if a new branch is created");
    return git_worktree_make (ctx, where, &want);
}

static int
git_worktree_list (git_context *ctx, WORD_LIST *args)
{
    int verbose = 0, porcelain = 0, zero = 0;
    time_t expire = (time_t) 0x7fffffffffffffffLL;
    const char *value;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (!strcmp (w, "-v") || !strcmp (w, "--verbose")) verbose = 1;
        else if (!strcmp (w, "--porcelain")) porcelain = 1;
        else if (!strcmp (w, "-z")) zero = 1;
        else if ((value = git_option_value (&p, NULL, "--expire"))) {
            int status = git_expiry (value, &expire);
            if (status) return status;
        }
        else return git_usage (git_worktree_usage);
    }
    if (verbose && porcelain)
        return git_fatal ("options '--verbose' and '--porcelain' cannot be used together");
    if (zero && !porcelain) return git_fatal ("the option '-z' requires '--porcelain'");
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;

    struct git_worktree *trees = NULL;
    size_t n = 0, width = 0;
    int end = zero ? '\0' : '\n';
    if (git_worktrees (ctx, &trees, &n) < 0) return GIT_EXIT_FATAL;
    if (n > 2) qsort (trees + 1, n - 1, sizeof *trees, git_worktree_by_path);
    for (size_t i = 0; i < n; i++)
        if (strlen (trees[i].path) > width) width = strlen (trees[i].path);
    for (size_t i = 0; i < n; i++) {
        const struct git_worktree *tree = &trees[i];
        char why[4096], quoted[16400], abbreviated[41] = "0000000";
        static const char none[] = "0000000000000000000000000000000000000000";
        int locked = git_worktree_locked (tree->admin, why, sizeof why);
        const char *gone = i ? git_worktree_abandoned (tree->admin, expire) : NULL;
        int bare = !i && bgit_config_bool (&ctx->cfg, "core.bare", 0);
        const char *branch = tree->branch;
        if (*tree->head) git_abbrev (ctx, tree->head, GIT_ABBREV, abbreviated, sizeof abbreviated);
        if (porcelain) {
            printf ("worktree %s%c", tree->path, end);
            if (bare) printf ("bare%c", end);
            else {
                printf ("HEAD %s%c", *tree->head ? tree->head : none, end);
                if (*branch) printf ("branch %s%c", branch, end);
                else printf ("detached%c", end);
            }
            if (locked && *why)
                printf ("locked %s%c", zero ? why : bgit_quote_path (why, quoted, sizeof quoted),
                        end);
            else if (locked) printf ("locked%c", end);
            if (gone) printf ("prunable %s%c", gone, end);
            putchar (end);
            continue;
        }
        if (!strncmp (branch, "refs/heads/", 11)) branch += 11;
        if (bare) printf ("%-*s  (bare)", (int) width, tree->path);
        else if (*branch) printf ("%-*s  %s [%s]", (int) width, tree->path, abbreviated, branch);
        else printf ("%-*s  %s (detached HEAD)", (int) width, tree->path, abbreviated);
        if (locked && verbose && *why) printf ("\n\tlocked: %s", why);
        else if (locked) printf (" locked");
        if (gone && verbose) printf ("\n\tprunable: %s", gone);
        else if (gone) printf (" prunable");
        putchar ('\n');
    }
    free (trees);
    return 0;
}

/* `git gc` prunes, too, but says nothing and waits longer. */
static int
git_worktree_prune (git_context *ctx, int dry_run, int verbose, time_t expire)
{
    char path[4096], admin[8400];
    if (snprintf (path, sizeof path, "%s/worktrees", ctx->repo.common_dir) >= (int) sizeof path)
        return 0;
    struct dirent **names = NULL;
    int n = scandir (path, &names, NULL, alphasort), status = 0;
    for (int i = 0; i < n; i++) {
        const char *name = names[i]->d_name;
        snprintf (admin, sizeof admin, "%s/%s", path, name);
        const char *why = strcmp (name, ".") && strcmp (name, "..")
            ? git_worktree_abandoned (admin, expire) : NULL;
        if (why && (dry_run || verbose)) {
            fflush (stdout);
            fprintf (stderr, "Removing worktrees/%s: %s\n", name, why);
        }
        if (why && !dry_run && git_remove_path (admin) < 0) {
            fprintf (stderr, "error: failed to delete '%s': %s\n", admin, strerror (errno));
            status = 1;
        }
        free (names[i]);
    }
    free (names);
    if (!dry_run) git_worktree_tidy (ctx);
    return status;
}

/* lock, unlock, move and remove all name one worktree. */
static int
git_worktree_one (git_context *ctx, const char *verb, WORD_LIST *args)
{
    const char *reason = "", *words[2] = { NULL, NULL }, *value;
    int n_words = 0, force = 0, no_more = 0;
    int moving = !strcmp (verb, "move"), removing = !strcmp (verb, "remove");
    int locking = !strcmp (verb, "lock");
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (no_more || w[0] != '-' || !w[1]) {
            if (n_words < 2) words[n_words] = w;
            n_words++;
        }
        else if (!strcmp (w, "--")) no_more = 1;
        else if ((moving || removing) && (!strcmp (w, "-f") || !strcmp (w, "--force"))) force++;
        else if (locking && (value = git_option_value (&p, NULL, "--reason"))) reason = value;
        else return git_usage (git_worktree_usage);
    }
    if (n_words != 1 + moving) return git_usage (git_worktree_usage);
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;

    struct git_worktree *trees = NULL, tree;
    size_t n = 0;
    int status = 0;
    char path[4200], why[4096], unused[4096];
    if (git_worktrees (ctx, &trees, &n) < 0) return GIT_EXIT_FATAL;
    const struct git_worktree *found = git_worktree_find (trees, n, words[0]);
    if (!found) status = git_fatal ("'%s' is not a working tree", words[0]);
    else if (found == trees)
        status = moving || removing
            ? git_fatal ("'%s' is a main working tree", words[0])
            : git_fatal ("The main working tree cannot be locked or unlocked");
    if (status) {
        free (trees);
        return status;
    }
    tree = *found;
    int locked = git_worktree_locked (tree.admin, why, sizeof why);

    if (locking || (!moving && !removing)) {
        free (trees);
        if (locking && locked)
            return *why ? git_fatal ("'%s' is already locked, reason: %s", words[0], why)
                        : git_fatal ("'%s' is already locked", words[0]);
        if (!locking && !locked) return git_fatal ("'%s' is not locked", words[0]);
        snprintf (path, sizeof path, "%s/locked", tree.admin);
        if (locking ? git_worktree_write (tree.admin, "locked", "", reason) < 0
                    : unlink (path) < 0)
            return git_fatal ("could not %s '%s': %s", verb, words[0], strerror (errno));
        return 0;
    }

    if (moving) {
        char target[4096], shown[8400];
        struct stat st;
        const char *base = strrchr (tree.path, '/');
        snprintf (shown, sizeof shown, "%s", words[1]);
        if (stat (words[1], &st) == 0 && S_ISDIR (st.st_mode)) {
            size_t len = strlen (words[1]);
            snprintf (shown, sizeof shown, "%s%s%s", words[1],
                      len && words[1][len - 1] == '/' ? "" : "/", base ? base + 1 : tree.path);
        }
        status = git_worktree_plain (&tree, 1);
        if (!status && git_absolute (shown, target, sizeof target) < 0)
            status = git_fatal ("cannot work out where '%s' is", shown);
        if (!status && strcmp (target, tree.path))
            status = git_worktree_place (trees, n, target, shown, force, "move", unused,
                                         sizeof unused);
        free (trees);
        if (status) return status;
        if (locked && force < 2)
            return git_fatal ("cannot move a locked working tree%s%s\nuse 'move -f -f' to "
                              "override or unlock first", *why ? ", lock reason: " : ";", why);
        if ((status = git_worktree_valid (&tree, "move", 0))) return status;
        if (rename (tree.path, target) < 0)
            return git_fatal ("failed to move '%s' to '%s': %s", tree.path, shown,
                              strerror (errno));
        char real[PATH_MAX];
        snprintf (path, sizeof path, "%s/.git", realpath (target, real) ? real : target);
        if (git_worktree_write (tree.admin, "gitdir", "", path) < 0)
            return git_fatal ("could not write '%s/gitdir': %s", tree.admin, strerror (errno));
        return 0;
    }
    free (trees);

    if (locked && force < 2)
        return git_fatal ("cannot remove a locked working tree%s%s\nuse 'remove -f -f' to "
                          "override or unlock first", *why ? ", lock reason: " : ";", why);
    if ((status = git_worktree_valid (&tree, "remove", 1))) return status;
    struct stat st;
    int there = lstat (tree.path, &st) == 0;
    if (there && !force) {
        int changed = 0, untracked = 0;
        if ((status = git_worktree_plain (&tree, 0))) return status;
        if (bgit_submodule_dirt (tree.path, &changed, &untracked) < 0)
            return git_fatal ("failed to run 'git status' on '%s'", words[0]);
        if (changed || untracked)
            return git_fatal ("'%s' contains modified or untracked files, use --force to "
                              "delete it", words[0]);
    }
    if (there && git_remove_path (tree.path) < 0) {
        fflush (stdout);
        fprintf (stderr, "error: failed to delete '%s': %s\n", tree.path, strerror (errno));
        status = 255;
    }
    if (git_remove_path (tree.admin) < 0) {
        fprintf (stderr, "error: failed to delete '%s': %s\n", tree.admin, strerror (errno));
        status = 255;
    }
    git_worktree_tidy (ctx);
    return status;
}

/* Say what is mended, and mend it by writing TEXT into FILE. */
static int
git_worktree_mend (const char *what, const char *where, const char *dir, const char *file,
                   const char *before, const char *text)
{
    fflush (stdout);
    fprintf (stderr, "repair: %s: %s\n", what, where);
    if (git_worktree_write (dir, file, before, text) == 0) return 0;
    fprintf (stderr, "error: could not write '%s/%s': %s\n", dir, file, strerror (errno));
    return 1;
}

static int
git_worktree_repair (git_context *ctx, WORD_LIST *args)
{
    while (args && !strcmp (args->word->word, "--")) args = args->next;
    if (args && args->word->word[0] == '-') return git_usage (git_worktree_usage);
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    struct git_worktree *trees = NULL;
    size_t n = 0;
    int status = 0;
    if (git_worktrees (ctx, &trees, &n) < 0) return GIT_EXIT_FATAL;
    /* Checkouts that are where they belong, but do not point back. */
    for (size_t i = 1; i < n; i++) {
        char dotgit[4200], line[4200], mine[PATH_MAX], theirs[PATH_MAX];
        struct stat st;
        if (lstat (trees[i].path, &st) < 0) continue;
        snprintf (dotgit, sizeof dotgit, "%s/.git", trees[i].path);
        if (lstat (dotgit, &st) == 0 && !S_ISREG (st.st_mode)) {
            fflush (stdout);
            fprintf (stderr, "error: .git is not a file: %s\n", trees[i].path);
            status = 1;
            continue;
        }
        const char *what = NULL;
        if (git_worktree_read (dotgit, "", 0, line, sizeof line) < 0 ||
            strncmp (line, "gitdir: ", 8) || line[8] != '/' || !realpath (line + 8, theirs))
            what = ".git file broken";
        else if (realpath (trees[i].admin, mine) && strcmp (mine, theirs))
            what = ".git file incorrect";
        if (what)
            status |= git_worktree_mend (what, trees[i].path, trees[i].path, ".git", "gitdir: ",
                                         trees[i].admin);
    }
    /* Checkouts that were moved by hand: they still name their own place. */
    WORD_DESC here_word = { ".", 0 };
    WORD_LIST here = { NULL, &here_word };
    for (WORD_LIST *p = args ? args : &here; p; p = p->next) {
        char real[PATH_MAX], dotgit[PATH_MAX + 8], line[4200], admin[PATH_MAX], named[4200];
        char inside[4200], shown[PATH_MAX + 16];
        struct stat st;
        if (!realpath (p->word->word, real)) {
            if (args) {
                fflush (stdout);
                fprintf (stderr, "error: not a valid path: %s\n", p->word->word);
                status = 1;
            }
            continue;
        }
        if (!strcmp (real, trees[0].path)) continue;
        snprintf (dotgit, sizeof dotgit, "%s/.git", real);
        const char *what = NULL;
        if (lstat (dotgit, &st) == 0 && !S_ISREG (st.st_mode)) what = ".git is not a file";
        else if (git_worktree_read (dotgit, "", 0, line, sizeof line) < 0 ||
                 strncmp (line, "gitdir: ", 8))
            what = ".git file broken";
        else {
            snprintf (inside, sizeof inside, "%s/worktrees/", ctx->repo.common_dir);
            if (line[8] != '/' || !realpath (line + 8, admin) ||
                !realpath (inside, named) || strncmp (admin, named, strlen (named)))
                what = ".git file does not reference a repository";
        }
        if (what) {
            /* The current directory is not what was asked for. */
            if (!args) continue;
            fflush (stdout);
            fprintf (stderr, "error: unable to locate repository; %s: %s\n", what, dotgit);
            status = 1;
            continue;
        }
        what = NULL;
        if (git_worktree_read (admin, "gitdir", 0, named, sizeof named) < 0)
            what = "gitdir unreadable";
        else if (strcmp (named, dotgit)) what = "gitdir incorrect";
        snprintf (shown, sizeof shown, "%s/gitdir", admin);
        if (what) status |= git_worktree_mend (what, shown, admin, "gitdir", "", dotgit);
    }
    free (trees);
    return status;
}

static int
git_cmd_worktree (git_context *ctx, WORD_LIST *args)
{
    if (!args) {
        fflush (stdout);
        fprintf (stderr, "error: need a subcommand\n");
        return git_usage (git_worktree_usage);
    }
    const char *verb = args->word->word, *value;
    args = args->next;
    if (!strcmp (verb, "add")) return git_worktree_add (ctx, args);
    if (!strcmp (verb, "list")) return git_worktree_list (ctx, args);
    if (!strcmp (verb, "repair")) return git_worktree_repair (ctx, args);
    if (!strcmp (verb, "lock") || !strcmp (verb, "unlock") || !strcmp (verb, "move") ||
        !strcmp (verb, "remove"))
        return git_worktree_one (ctx, verb, args);
    if (!strcmp (verb, "prune")) {
        int dry_run = 0, verbose = 0;
        time_t expire = (time_t) 0x7fffffffffffffffLL;
        for (WORD_LIST *p = args; p; p = p->next) {
            const char *w = p->word->word;
            if (!strcmp (w, "-n") || !strcmp (w, "--dry-run")) dry_run = 1;
            else if (!strcmp (w, "-v") || !strcmp (w, "--verbose")) verbose = 1;
            else if ((value = git_option_value (&p, NULL, "--expire"))) {
                int status = git_expiry (value, &expire);
                if (status) return status;
            }
            else return git_usage (git_worktree_usage);
        }
        if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
        return git_worktree_prune (ctx, dry_run, verbose, expire);
    }
    if (*verb != '-') {
        fflush (stdout);
        fprintf (stderr, "error: unknown subcommand: `%s'\n", verb);
    }
    return git_usage (git_worktree_usage);
}

#endif
