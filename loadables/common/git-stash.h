/* SPDX-License-Identifier: MIT */
/* git-stash.h - `git stash`.

   Included by git.c behind the diff, merge, checkout, reset and status
   commands, which this code calls.

   A stash is a commit of the working tree whose parents are where HEAD was and
   a commit of the index; with -u a third one holds the untracked files. The
   stack of them is the reflog of refs/stash. Nothing is taken out of the
   working tree before all of that is written. */

#ifndef BASH_OS_GIT_STASH_H
#define BASH_OS_GIT_STASH_H

static const char git_stash_usage[] =
    "git stash [push] [-k] [-S] [-u | -a] [-q] [-m <message>] "
    "[--pathspec-from-file=<file> [--pathspec-file-nul]] [--] [<path>...] | "
    "save [-k] [-S] [-u | -a] [-q] [<message>] | list [<log option>...] | "
    "show [-u | --only-untracked] [<diff option>...] [<stash>] | "
    "(pop | apply) [--index] [-q] [<stash>] | drop [-q] [<stash>] | clear | "
    "branch <name> [<stash>] | create [<message>] | "
    "store [-m <message>] [-q] <commit>";

struct git_stash_how {
    const char *message;
    const char *const *paths;           /* as the repository names them */
    int n_paths;
    int quiet, keep, staged;
    int by_hand;                        /* ask what goes in */
    const char *const *said;            /* the paths as they were given */
    int untracked;                      /* 1 with -u, 2 with -a */
};

/* Entries that are put together one by one. */
struct git_stash_list {
    bgit_index_entry *entries;
    size_t n, cap;
};

static void
git_stash_sweep (git_context *ctx, const char *path)
{
    bgit_checkout_remove_path (&ctx->repo, path);
}

/* Run a command of git with these words. */
static int
git_stash_run (git_context *ctx, int (*command) (git_context *, WORD_LIST *),
               const char *const *args, int n)
{
    WORD_LIST *words = NULL;
    while (n-- > 0) words = make_word_list (make_word ((char *) args[n]), words);
    int rc = command (ctx, words);
    dispose_words (words);
    return rc;
}

static int
git_stash_complain (const char *text)
{
    fflush (stdout);
    fprintf (stderr, "%s\n", text);
    return 1;
}

/* Write what stands at PATH in the working tree into the object store and
   note it in ENTRY, whose path is left alone. Returns 1; 0 when there is no
   file; or -1, having said why, when it cannot be read. */
static int
git_stash_file (git_context *ctx, const char *path, bgit_index_entry *entry)
{
    char full[4096], id[41], target[4096];
    const char *name;
    struct stat st;
    if (snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, path) >=
        (int) sizeof full)
        return -1;
    int parent = bgit_worktree_parent (full, 0, &name);
    int seen = parent >= 0 && fstatat (parent, name, &st, AT_SYMLINK_NOFOLLOW) == 0;
    int cause = errno;
    if (!seen || (!S_ISREG (st.st_mode) && !S_ISLNK (st.st_mode))) {
        if (parent >= 0) close (parent);
        if (seen && !S_ISDIR (st.st_mode)) {
            fflush (stdout);
            fprintf (stderr, "error: %s: unsupported file type\n", path);
            return -1;
        }
        if (seen || cause == ENOENT || cause == ENOTDIR || cause == ELOOP) return 0;
        /* It cannot be reached. That is not to be taken for deleted. */
        fflush (stdout);
        fprintf (stderr, "error: lstat(\"%s\"): %s\n", path, strerror (cause));
        return -1;
    }
    unsigned char *content = NULL;
    size_t len = 0;
    int rc;
    if (S_ISLNK (st.st_mode)) {
        ssize_t got = readlinkat (parent, name, target, sizeof target);
        rc = got < 0 || got == sizeof target ? -1 : 0;
        len = rc ? 0 : (size_t) got;
    } else {
        int fd = open (full, O_RDONLY | O_CLOEXEC);
        rc = fd < 0 ? -1 : bgit_slurp_fd (fd, &content, &len);
        if (fd >= 0) close (fd);
        if (!rc && bgit_convert_in && entry->mode != 0120000)
            bgit_convert_in (full, BGIT_CONVERT_WRITE | BGIT_CONVERT_TELL, &content, &len);
    }
    int why = errno;
    close (parent);
    if (!rc)
        rc = bgit_write_object (ctx->odb.object_dirs[0], "blob",
                                content ? content : (unsigned char *) target, len, 1, id);
    else {
        fflush (stdout);
        fprintf (stderr, "error: open(\"%s\"): %s\n", path, strerror (why));
    }
    free (content);
    if (rc < 0) return -1;
    entry->mode = bgit_worktree_mode_over (&st, entry->mode);
    return bgit_hex_to_sha (id, entry->sha) < 0 ? -1 : 1;
}

/* Put a copy of ENTRY at the end of LIST. */
static int
git_stash_add (struct git_stash_list *list, const bgit_index_entry *from)
{
    if (list->n == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 64;
        bgit_index_entry *grown = realloc (list->entries, cap * sizeof *grown);
        if (!grown) return -1;
        list->entries = grown;
        list->cap = cap;
    }
    bgit_index_entry *entry = &list->entries[list->n];
    memset (entry, 0, sizeof *entry);
    if (!(entry->path = strdup (from->path))) return -1;
    size_t len = strlen (from->path);
    entry->flags = (uint16_t) (len > 0xFFF ? 0xFFF : len);
    entry->mode = from->mode;
    memcpy (entry->sha, from->sha, 20);
    list->n++;
    return 0;
}

static void
git_stash_free (struct git_stash_list *list)
{
    bgit_index_free_entries (list->entries, list->n);
    memset (list, 0, sizeof *list);
}

/* An untracked path, or every file below it when it is a directory; the
   repositories in there are none of ours. */
static int
git_stash_untracked (git_context *ctx, const struct git_stash_how *how,
                     const char *path, struct git_stash_list *list)
{
    char name[4096], full[4096];
    struct stat st;
    size_t len = strlen (path);
    while (len && path[len - 1] == '/') len--;
    if ((size_t) snprintf (name, sizeof name, "%.*s", (int) len, path) >= sizeof name ||
        (size_t) snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, name) >=
            sizeof full)
        return -1;
    if (lstat (full, &st) < 0) return bgit_worktree_unseen (name) ? -1 : 0;
    if (!S_ISDIR (st.st_mode)) {
        bgit_index_entry entry = { .path = name };
        git_spec_fresh = 1;
        int named = git_path_named (name, how->paths, how->n_paths);
        git_spec_fresh = 0;
        if (!named) return 0;
        /* One that is changed after this is not taken away. */
        bgit_checkout_note (&ctx->repo, name, NULL);
        int rc = git_stash_file (ctx, name, &entry);
        return rc <= 0 ? rc : git_stash_add (list, &entry);
    }
    char inner[4200];
    snprintf (inner, sizeof inner, "%s/.git", full);
    if (lstat (inner, &st) == 0) {
        fflush (stdout);
        fprintf (stderr, "Ignoring path %s/\n", name);
        return 0;
    }
    if ((size_t) snprintf (inner, sizeof inner, "%s/", name) >= sizeof inner) return -1;
    if (git_specs_spare (inner, how->paths, how->n_paths)) return 0;
    DIR *dir = opendir (full);
    if (!dir) {
        fflush (stdout);
        fprintf (stderr, "error: cannot open directory '%s/': %s\n", name, strerror (errno));
        return -1;
    }
    int rc = 0;
    for (struct dirent *at; !rc && (at = bgit_readdir (dir)); ) {
        if (!strcmp (at->d_name, ".") || !strcmp (at->d_name, "..")) continue;
        rc = (size_t) snprintf (inner, sizeof inner, "%s/%s", name, at->d_name) >=
                 sizeof inner ? -1
             : git_stash_untracked (ctx, how, inner, list);
    }
    closedir (dir);
    return rc;
}

static int
git_stash_commit (git_context *ctx, const char *tree, const char *const *parents,
                  int n_parents, const char *message, int newline, char out[41])
{
    char author[GIT_WHO_SIZE], committer[GIT_WHO_SIZE];
    if (bgit_ident (&ctx->cfg, 0, author, sizeof author) < 0 ||
        bgit_ident (&ctx->cfg, 1, committer, sizeof committer) < 0) {
        git_fatal ("cannot determine the identity to use");
        return -1;
    }
    char *body = NULL;
    size_t body_len = 0;
    FILE *builder = open_memstream (&body, &body_len);
    if (!builder) return -1;
    fprintf (builder, "tree %s\n", tree);
    for (int i = 0; i < n_parents; i++) fprintf (builder, "parent %s\n", parents[i]);
    fprintf (builder, "author %s\ncommitter %s\n\n", author, committer);
    /* The message of the working tree's commit has no newline at its end. */
    fprintf (builder, "%s%s", message, newline ? "\n" : "");
    fclose (builder);
    int rc = git_write_commit (ctx, body, body_len, out);
    free (body);
    return rc < 0 ? -1 : 0;
}

/* Is the new file PATH in a new directory that is left out as a whole? */
static int
git_stash_spared (const struct git_state *state, const struct git_stash_how *how, const char *path)
{
    char dir[4096];
    for (const char *slash = path; how->n_paths && (slash = strchr (slash, '/')); slash++) {
        size_t len = (size_t) (slash - path) + 1;
        if (len >= sizeof dir) return 0;
        memcpy (dir, path, len);
        dir[len] = '\0';
        size_t at = git_index_place (state->index, state->n_index, dir);
        if (at < state->n_index && !strncmp (state->index[at].path, dir, len)) continue;
        if (git_specs_spare (dir, how->paths, how->n_paths)) return 1;
    }
    return 0;
}

/* Everything a new stash is made of. */
struct git_stash_made {
    struct git_stash_list work, untracked;
    char index_tree[41], work_tree[41], commit[41];
    char *message;
};

static void
git_stash_made_release (struct git_stash_made *made)
{
    git_stash_free (&made->work);
    git_stash_free (&made->untracked);
    free (made->message);
}

/* Whether a file is as in the index, also one git was told not to look at. */
static int
git_stash_matches (git_context *ctx, const char *full, const bgit_index_entry *held,
                   const struct stat *st)
{
    bgit_index_entry seen = *held;
    seen.flags &= ~0x8000;
    seen.flags2 &= ~BGIT_SKIP_WORKTREE;
    return bgit_worktree_matches (&ctx->odb, full, &seen, st);
}

static int
git_stash_same (const bgit_index_entry *a, const bgit_index_entry *b)
{
    return a && b ? a->mode == b->mode && !memcmp (a->sha, b->sha, 20) : a == b;
}

/* Nothing, or a submodule: what becomes of one is no reason to stash. */
static int
git_stash_module (const bgit_index_entry *entry)
{
    return !entry || entry->mode == 0160000;
}

/* Put the working tree's side together: what is staged, and over it the files
   named as they stand now, those among them that HEAD has and the index has
   dropped. Returns 1 when any of it differs from HEAD or from what is staged,
   0 when there is nothing to save, -1 on a failure. */
static int
git_stash_gather (git_context *ctx, struct git_state *state,
                  const struct git_stash_how *how, struct git_stash_made *made)
{
    bgit_index_entry *head = NULL;
    size_t n_head = 0, h = 0, i = 0;
    int changed = 0, rc = 0;
    if (bgit_read_tree (&ctx->odb, state->head_tree, &head, &n_head) < 0) return -1;
    if (n_head > 1) qsort (head, n_head, sizeof *head, bgit_index_path_cmp);
    while (!rc && (h < n_head || i < state->n_index)) {
        int order = h == n_head ? 1 : i == state->n_index ? -1
                    : strcmp (head[h].path, state->index[i].path);
        const bgit_index_entry *was = order <= 0 ? &head[h++] : NULL;
        const bgit_index_entry *held = order >= 0 ? &state->index[i++] : NULL;
        const bgit_index_entry *known = held ? held : was;
        int named = git_path_named (known->path, how->paths, how->n_paths);
        bgit_index_entry now = *known;
        int there = held != NULL;
        if (named && !git_stash_same (was, held) &&
            !(git_stash_module (was) && git_stash_module (held)))
            changed = 1;
        if (named && !how->staged && known->mode != 0160000) {
            char full[4096];
            struct stat st;
            bgit_checkout_note (&ctx->repo, known->path, held);
            snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, known->path);
            int gone = lstat (full, &st) < 0;
            if (bgit_worktree_beyond_link (&ctx->repo, known->path)) {
                fflush (stdout);
                fprintf (stderr, "error: '%s' is beyond a symbolic link\n"
                                 "fatal: Unable to process path %s\n", known->path,
                         known->path);
                there = -1;
            } else if (held && (held->flags2 & BGIT_SKIP_WORKTREE) &&
                       (gone || !S_ISDIR (st.st_mode))) ;   /* as staged */
            else if (!gone && S_ISDIR (st.st_mode)) {
                /* One git was told not to look at is no reason to stash. Else the file
                   is put back; what a folder in its place holds is saved with -u only. */
                if (held && !(held->flags & 0x8000) && !(held->flags2 & BGIT_SKIP_WORKTREE))
                    changed = 1;
            }
            else if (gone && held && !was && !(held->flags2 & 0x2000)) {
                /* What is staged as new and stands nowhere else goes along. */
                changed = 1;
            }
            else if (gone || !held ||
                     (S_ISREG (st.st_mode) && access (full, R_OK) < 0) ||
                     !git_stash_matches (ctx, full, held, &st)) {
                there = git_stash_file (ctx, known->path, &now);
                if (there < 0)
                    fprintf (stderr, "fatal: Unable to process path %s\n", known->path);
                /* An edit git was told not to look at goes along, for the file is
                   put back, but is no reason to stash. */
                if (held && !(held->flags & 0x8000) &&
                    !(there > 0 && git_stash_same (held, &now))) changed = 1;
            }
        }
        if (named && !how->staged && known->mode == 0160000) {
            /* A file in the place of a submodule is the user's. It is no reason to
               stash either, but goes along with what is, for it is taken away. */
            char full[4096];
            struct stat st;
            snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, known->path);
            if (lstat (full, &st) == 0 && !S_ISDIR (st.st_mode) &&
                !bgit_worktree_beyond_link (&ctx->repo, known->path)) {
                now.mode = 0100644;
                there = git_stash_file (ctx, known->path, &now);
                if (there < 0)
                    fprintf (stderr, "fatal: Unable to process path %s\n", known->path);
            }
        }
        rc = there < 0 || (there && git_stash_add (&made->work, &now) < 0) ? -1 : 0;
    }
    bgit_index_free_entries (head, n_head);

    bgit_status_entry *entries = NULL;
    size_t n = 0;
    if (!rc && how->untracked) {
        git_submodules_look (ctx, 3);
        rc = bgit_status (&ctx->repo, &ctx->odb, &ctx->cfg, state->index, state->n_index,
                          state->head_tree, 1, how->untracked > 1, 0, &entries, &n);
        if (!rc && bgit_ignore_blind && how->untracked == 1) {
            git_fatal ("without the rules in it nobody can say what is ignored; make it readable first");
            rc = -1;
        }
        for (size_t k = 0; !rc && k < n; k++)
            if ((entries[k].untracked || entries[k].ignored) &&
                !git_stash_spared (state, how, entries[k].path))
                rc = git_stash_untracked (ctx, how, entries[k].path, &made->untracked);
        bgit_status_free (entries, n);
        if (made->untracked.n > 1)
            qsort (made->untracked.entries, made->untracked.n,
                   sizeof *made->untracked.entries, bgit_index_path_cmp);
        if (made->untracked.n) changed = 1;
    }
    return rc ? -1 : changed;
}

/* Ask what of the files goes into the stash, which is HEAD with that. Returns 1, 0 when
   nothing was chosen, or -1. */
static int
git_stash_by_hand (git_context *ctx, struct git_state *state, const struct git_stash_how *how,
                   struct git_stash_made *made)
{
    char path[4200];
    bgit_lock lock;
    bgit_index_entry *entries = NULL;
    size_t n = 0;
    snprintf (path, sizeof path, "%s/index.stash.%ld", ctx->repo.git_dir, (long) getpid ());
    if (bgit_lock_acquire (&lock, path) < 0) return -1;
    int rc = bgit_read_tree (&ctx->odb, state->head_tree, &entries, &n);
    if (rc >= 0 && n > 1) qsort (entries, n, sizeof *entries, bgit_index_path_cmp);
    if (rc >= 0) rc = bgit_index_write (lock.lock_path, entries, n);
    bgit_index_free_entries (entries, n);
    entries = NULL;
    n = 0;
    git_hand_index = lock.lock_path;
    if (rc >= 0 && git_by_hand (ctx, HAND_STASH, NULL, how->said, how->n_paths)) rc = -1;
    git_hand_index = NULL;
    if (rc >= 0) rc = bgit_index_read (lock.lock_path, &entries, &n);
    if (rc >= 0)
        rc = bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], entries, n, made->work_tree);
    bgit_index_free_entries (entries, n);
    bgit_lock_rollback (&lock);
    return rc < 0 ? -1 : strcmp (made->work_tree, state->head_tree) != 0;
}

/* Make the commits of a stash of STATE. Returns 0; -2 when there is nothing
   to save; or 1, having said why. */
static int
git_stash_make (git_context *ctx, struct git_state *state,
                const struct git_stash_how *how, struct git_stash_made *made)
{
    memset (made, 0, sizeof *made);
    if (!state->have_head)
        return how->quiet ? 1 : git_stash_complain ("You do not have the initial commit yet");
    int open = 0;
    for (size_t i = 0; i < state->n_index; i++) {
        if (!((state->index[i].flags >> 12) & 3)) continue;
        if (!open++) git_stash_complain ("error: could not write index");
        if (!i || strcmp (state->index[i - 1].path, state->index[i].path))
            printf ("%s: needs merge\n", state->index[i].path);
    }
    if (open) return 1;
    /* What is asked about warns of line ends itself. */
    git_convert_hushed = how->by_hand;
    int changed = git_stash_gather (ctx, state, how, made);
    git_convert_hushed = 0;
    if (changed < 0) return git_stash_complain ("Cannot save the current worktree state");
    if (!changed) return -2;
    const char *marked = how->by_hand ? NULL : git_index_marked (state);
    if (marked) {
        fflush (stdout);
        fprintf (stderr, "error: Entry '%s' not uptodate. Cannot merge.\n", marked);
        return git_stash_complain ("Cannot save the current worktree state");
    }
    if (how->by_hand) {
        changed = git_stash_by_hand (ctx, state, how, made);
        if (changed < 0) return git_stash_complain ("Cannot save the current worktree state");
        if (!changed) return how->quiet ? 1 : git_stash_complain ("No changes selected");
    }

    const char *branch = "(no branch)", *store = ctx->odb.object_dirs[0];
    if (state->branch)
        branch = strncmp (state->branch, "refs/heads/", 11) ? state->branch
                                                            : state->branch + 11;
    struct git_commit commit;
    char *subject = savestring (""), shorter[41], index_commit[41], untracked_commit[41], tree[41];
    if (git_commit_read (ctx, state->head, &commit) == 0) {
        size_t room = strlen (commit.message) + 2;
        subject = xrealloc (subject, room);
        git_subject (&commit, subject, room);
        git_commit_release (&commit);
    }
    git_abbrev (ctx, state->head, GIT_ABBREV, shorter, sizeof shorter);
    size_t size = strlen (branch) + strlen (subject) + 80 +
                  (how->message ? strlen (how->message) : 0);
    char *text = xmalloc (size);
    made->message = malloc (size);
    const char *parents[3] = { state->head, index_commit, untracked_commit };
    int rc = !made->message;
    if (!rc) {
        if (how->message && *how->message)
            snprintf (made->message, size, "On %s: %s", branch, how->message);
        else snprintf (made->message, size, "WIP on %s: %s %s", branch, shorter, subject);
        snprintf (text, size, "index on %s: %s %s", branch, shorter, subject);
        rc = bgit_write_tree (&ctx->odb, store, state->index, state->n_index,
                              made->index_tree) < 0 ||
             git_stash_commit (ctx, made->index_tree, parents, 1, text, 1, index_commit) < 0;
    }
    if (!rc && how->untracked) {     /* also when there are none, as git does */
        snprintf (text, size, "untracked files on %s: %s %s", branch, shorter, subject);
        rc = bgit_write_tree (&ctx->odb, store, made->untracked.entries, made->untracked.n,
                              tree) < 0 ||
             git_stash_commit (ctx, tree, NULL, 0, text, 1, untracked_commit) < 0;
    }
    if (!rc)
        rc = (!how->by_hand && bgit_write_tree (&ctx->odb, store, made->work.entries,
                                                made->work.n, made->work_tree) < 0) ||
             git_stash_commit (ctx, made->work_tree, parents, how->untracked ? 3 : 2,
                               made->message, 0, made->commit) < 0;
    free (text);
    free (subject);
    return rc ? git_stash_complain ("Cannot save the current worktree state") : 0;
}

/* The tree of the files as they are, when any was changed. */
static int
git_files_tree (git_context *ctx, struct git_state *state, char out[41])
{
    struct git_stash_how how = { .quiet = 1 };
    struct git_stash_made made;
    int rc = git_stash_make (ctx, state, &how, &made);
    if (!rc) memcpy (out, made.work_tree, 41);
    git_stash_made_release (&made);
    return rc ? -1 : 0;
}

/* How many lines around a change such a patch has, or -1 for the usual number. */
static int git_stash_context = -1;

/* Write the patch from one tree to another into a file of its own, whose name
   goes to PATH. */
static int
git_stash_patch (git_context *ctx, const bgit_diff_entry *changes, size_t n,
                 char *path, size_t size)
{
    char name[40];
    snprintf (name, sizeof name, "stash-patch.%ld", (long) getpid ());
    if (git_state_file (ctx, name, path, size) < 0) return -1;
    unlink (path);
    int fd = open (path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    FILE *file = fd < 0 ? NULL : fdopen (fd, "w");
    if (!file) return -1;
    struct git_diff_format format;
    git_diff_format_init (&format);
    format.patch = format.no_renames = 1;
    format.patch_abbrev = 40;
    /* It is to be applied: a file that is not shown by lines goes in whole. */
    format.binary = 1;
    if (git_stash_context >= 0) format.context = git_stash_context;
    git_diff_emit (ctx, file, &format, changes, n, 0, "");
    return fclose (file) ? -1 : 0;
}

static int
git_stash_apply_patch (git_context *ctx, const char *option, const bgit_diff_entry *changes,
                       size_t n)
{
    char path[4096];
    if (!n) return 0;
    if (git_stash_patch (ctx, changes, n, path, sizeof path) < 0) return 1;
    const char *args[] = { option, path };
    git_apply_top = git_apply_synced = 1;
    git_apply_input = "<stdin>";
    int rc = git_stash_run (ctx, git_cmd_apply, args, 2);
    git_apply_input = NULL;
    git_apply_top = git_apply_synced = 0;
    unlink (path);
    return rc;
}

/* Take what is staged out of the working tree. A file that has more changes
   loses only the staged ones, which has to work out for all of them. */
static int
git_stash_unstage_files (git_context *ctx, struct git_state *state,
                         const struct git_stash_made *made)
{
    bgit_diff_entry *changes = NULL;
    size_t n = 0, n_mixed = 0;
    if (bgit_diff_trees (&ctx->odb, state->head_tree, made->index_tree, &changes, &n) < 0)
        return -1;
    bgit_diff_entry *mixed = xmalloc ((n + 1) * sizeof *mixed);
    char *plain = xmalloc (n + 1);
    for (size_t i = 0; i < n; i++) {
        char full[4096];
        struct stat st;
        bgit_index_entry *held = git_index_lookup (state->index, state->n_index,
                                                   changes[i].path);
        snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, changes[i].path);
        int there = lstat (full, &st) == 0;
        plain[i] = held ? there && !S_ISDIR (st.st_mode) && git_stash_matches (ctx, full, held, &st)
                        : !there;
        if (!plain[i]) mixed[n_mixed++] = changes[i];
    }
    int rc = git_stash_apply_patch (ctx, "-R", mixed, n_mixed) ? -1 : 0;
    bgit_index_entry *head = NULL;
    size_t n_head = 0;
    if (!rc) rc = bgit_read_tree (&ctx->odb, state->head_tree, &head, &n_head);
    if (!rc && n_head > 1) qsort (head, n_head, sizeof *head, bgit_index_path_cmp);
    for (size_t i = 0; !rc && i < n; i++) {
        if (!plain[i]) continue;
        const bgit_index_entry *was = git_index_lookup (head, n_head, changes[i].path);
        char full[4096], sha[41];
        snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, changes[i].path);
        if (!was) git_stash_sweep (ctx, changes[i].path);
        else {
            bgit_sha_to_hex (was->sha, sha);
            rc = bgit_checkout_file (&ctx->odb, full, sha, was->mode);
        }
    }
    bgit_index_free_entries (head, n_head);
    bgit_diff_free (changes, n);
    free (mixed);
    free (plain);
    return rc;
}

/* The pathspec SPEC, typed as SAID, as git writes it where it names nothing. */
static const char *
git_stash_spec_said (const git_context *ctx, const char *spec, const char *said)
{
    static char out[8300];
    const char *path = git_spec_path (spec), *close = strchr (said, ')');
    int magic = !strncmp (said, ":(", 2) && close, top = !strncmp (said, ":/", 2);
    size_t kept = strlen (ctx->prefix);
    if (magic) top = strstr (said, "top") && strstr (said, "top") < close;
    if (top) kept = 0;
    /* Of the place only what is left of it after any .. */
    while (kept && strncmp (path, ctx->prefix, kept)) {
        kept--;
        while (kept && ctx->prefix[kept - 1] != '/') kept--;
    }
    snprintf (out, sizeof out, ":(%.*s%sprefix:%zu)%s", magic ? (int) (close - said - 2) : 0,
              magic ? said + 2 : "", magic ? "," : top ? "top," : "", kept, path);
    return out;
}

static int
git_stash_unmatched (git_context *ctx, struct git_state *state,
                     const struct git_stash_how *how, const char *const *said)
{
    int missing = 0;
    for (int i = 0; i < how->n_paths; i++) {
        const char *path = how->paths[i];
        int seen = *path == GIT_SPEC_MAGIC && path[1] == '!';
        for (size_t j = 0; j < state->n_index && !seen; j++)
            seen = git_path_in_spec (state->index[j].path, path);
        if (seen) continue;
        fflush (stdout);
        fprintf (stderr, "error: pathspec '%s' did not match any file(s) known to git\n",
                 git_stash_spec_said (ctx, path, said[i]));
        missing = 1;
    }
    return missing ? git_stash_complain ("Did you forget to 'git add'?") : 0;
}

/* The same where new files are taken too, once MADE says which there are. A path
   that is ignored is not taken in silence either. */
static int
git_stash_unfound (git_context *ctx, struct git_state *state, const struct git_stash_how *how,
                   const struct git_stash_made *made, const char *const *said)
{
    bgit_ignore ignore;
    int bad = 0, loaded = 0;
    for (int i = 0; i < how->n_paths && !bad; i++) {
        const char *spec = how->paths[i], *path = git_spec_path (spec);
        int seen = *spec == GIT_SPEC_MAGIC && spec[1] == '!';
        for (size_t j = 0; j < state->n_index && !seen; j++)
            seen = git_path_in_spec (state->index[j].path, spec);
        for (size_t j = 0; j < made->untracked.n && !seen; j++)
            seen = git_path_in_spec (made->untracked.entries[j].path, spec);
        char full[4200], part[4096];
        struct stat st;
        if (seen || !*path || !strcmp (path, ".")) continue;
        /* A pattern, or a name in any case, has to fit something; for any other it
           is enough that there is such a file. */
        int loose = *spec == GIT_SPEC_MAGIC && (spec[2] == 'g' || strchr ("iEN", spec[3]));
        if (loose || (size_t) snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, path) >=
                sizeof full || lstat (full, &st) < 0) {
            fflush (stdout);
            fprintf (stderr, "fatal: pathspec '%s' did not match any files\n",
                     git_stash_spec_said (ctx, spec, said[i]));
            bad = 1;
            break;
        }
        if (!loaded && bgit_ignore_load (&ignore, &ctx->repo, &ctx->cfg) < 0) break;
        loaded = 1;
        snprintf (part, sizeof part, "%s", path);
        for (char *at = part; !bad; ) {
            const bgit_ignore_rule *rule = NULL;
            char *slash = strchr (at, '/');
            if (slash) *slash = '\0';
            if (slash && !slash[1]) slash = NULL;
            bad = bgit_ignore_match (&ignore, part, slash || S_ISDIR (st.st_mode), &rule);
            if (!slash || bad) break;
            bgit_ignore_add_once (&ignore, &ctx->repo, part);
            *slash = '/';
            at = slash + 1;
        }
        if (!bad) continue;
        fflush (stdout);
        fprintf (stderr, "The following paths are ignored by one of your .gitignore files:\n"
                         "%s\n", part);
        if (git_advice_wanted (ctx, "addIgnoredFile"))
            fprintf (stderr, "hint: Use -f if you really want to add them.\n"
                             "hint: Disable this message with \"git config "
                             "advice.addIgnoredFile false\"\n");
    }
    if (loaded) bgit_ignore_release (&ignore);
    return bad;
}

/* Take away the directories below PATH, "" for the top, that hold nothing but
   directories, except those IGNORE covers. */
static void
git_stash_hollow (git_context *ctx, bgit_ignore *ignore, const char *path)
{
    char full[4096], here[4096], **names = NULL;
    size_t n = 0;
    snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, path);
    if (ignore && *path) bgit_ignore_enter (ignore, &ctx->repo, path);
    DIR *dir = opendir (full);
    if (!dir) return;
    for (struct dirent *at; (at = bgit_readdir (dir)); ) {
        struct stat st;
        char inner[4096], git[4200];
        if (!strcmp (at->d_name, ".") || !strcmp (at->d_name, "..") ||
            (!*path && !strcmp (at->d_name, ".git")) ||
            (size_t) snprintf (inner, sizeof inner, "%s%s%s", path, *path ? "/" : "",
                               at->d_name) >= sizeof inner ||
            (size_t) snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, inner) >=
                sizeof full || lstat (full, &st) < 0 || !S_ISDIR (st.st_mode))
            continue;
        snprintf (git, sizeof git, "%s/.git", full);
        if (access (git, F_OK) == 0 || errno != ENOENT) continue;
        const bgit_ignore_rule *rule = NULL;
        if (ignore && bgit_ignore_match (ignore, inner, 1, &rule)) continue;
        names = xrealloc (names, (n + 1) * sizeof *names);
        names[n++] = savestring (inner);
    }
    closedir (dir);
    if (!getcwd (here, sizeof here)) *here = '\0';
    for (size_t i = 0; i < n; i++) {
        git_stash_hollow (ctx, ignore, names[i]);
        snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, names[i]);
        if (strcmp (full, here)) rmdir (full);
        free (names[i]);
    }
    free (names);
}

/* Is the file PATH, which is there as ST says, in the stash that was MADE, byte for
   byte? */
static int
git_stash_holds (git_context *ctx, struct git_state *state, const struct git_stash_made *made,
                 const char *path, const struct stat *st)
{
    char full[4200];
    const bgit_index_entry *held = git_index_lookup (state->index, state->n_index, path);
    const bgit_index_entry *kept = git_index_lookup (made->untracked.entries, made->untracked.n,
                                                     path);
    if (!kept) kept = git_index_lookup (made->work.entries, made->work.n, path);
    if (!kept) return 0;
    snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, path);
    if (held && git_stash_same (held, kept)) return git_stash_matches (ctx, full, held, st);
    /* Without a time, so that the content is read. */
    bgit_index_entry plain;
    memset (&plain, 0, sizeof plain);
    plain.path = kept->path;
    plain.mode = kept->mode;
    memcpy (plain.sha, kept->sha, 20);
    return bgit_worktree_matches (&ctx->odb, full, &plain, st);
}

/* The same for all that the folder PATH holds. What cannot be looked at is not. */
static int
git_stash_holds_all (git_context *ctx, struct git_state *state,
                     const struct git_stash_made *made, const char *path)
{
    char full[4200];
    snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, path);
    DIR *dir = opendir (full);
    if (!dir) return 0;
    int holds = 1;
    for (struct dirent *at; holds && (at = bgit_readdir (dir)); ) {
        char inner[4096];
        struct stat st;
        if (!strcmp (at->d_name, ".") || !strcmp (at->d_name, "..")) continue;
        holds = snprintf (inner, sizeof inner, "%s/%s", path, at->d_name) < (int) sizeof inner &&
                snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, inner) <
                    (int) sizeof full &&
                lstat (full, &st) == 0 &&
                (S_ISDIR (st.st_mode) ? git_stash_holds_all (ctx, state, made, inner)
                                      : git_stash_holds (ctx, state, made, inner, &st));
    }
    closedir (dir);
    return holds;
}

/* Nothing goes that the stash does not have. Where files are named, look at what
   stands at each of them now, or where a folder above it was, as that is what gives
   way. Returns 0, or 1 having said what is in the way. */
static int
git_stash_uncovered (git_context *ctx, struct git_state *state, const struct git_stash_how *how,
                     const struct git_stash_made *made)
{
    bgit_index_entry *head = NULL;
    size_t n_head = 0, h = 0, i = 0;
    int found = 0;
    if (bgit_read_tree (&ctx->odb, state->head_tree, &head, &n_head) < 0) return 1;
    if (n_head > 1) qsort (head, n_head, sizeof *head, bgit_index_path_cmp);
    while (!found && (h < n_head || i < state->n_index)) {
        int order = h == n_head ? 1 : i == state->n_index ? -1
                    : strcmp (head[h].path, state->index[i].path);
        const bgit_index_entry *was = order <= 0 ? &head[h++] : NULL;
        const bgit_index_entry *held = order >= 0 ? &state->index[i++] : NULL;
        const bgit_index_entry *back = how->keep ? held : was, *known = held ? held : was;
        char part[4200], full[4200];
        struct stat st;
        const char *why = NULL;
        if (known->mode == 0160000 || (was && was->mode == 0160000) ||
            !git_path_named (known->path, how->paths, how->n_paths))
            continue;
        int there = bgit_sparse_held (&ctx->repo, NULL, known->path, part, sizeof part);
        if (!there || (there > 1 && !back)) continue;
        snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, part);
        if (lstat (full, &st) < 0) why = strerror (errno);
        else if (!S_ISDIR (st.st_mode)) {
            if (git_stash_holds (ctx, state, made, part, &st)) continue;
            why = there > 1 ? strerror (ENOTDIR) : "";
        } else if (back && !git_stash_holds_all (ctx, state, made, part))
            why = strerror (ENOTEMPTY);
        if (!why) continue;
        fflush (stdout);
        if (*why) fprintf (stderr, "error: unable to write file '%s' mode %o: %s\n", known->path,
                           known->mode, why);
        else fprintf (stderr, "error: '%s' has a change that would not be in the stash\n",
                      known->path);
        found = 1;
    }
    bgit_index_free_entries (head, n_head);
    return found ? git_stash_complain ("Cannot remove worktree changes") : 0;
}

static int
git_stash_push (git_context *ctx, struct git_state *state, const struct git_stash_how *how,
                const char *const *said)
{
    if (!how->untracked && git_stash_unmatched (ctx, state, how, said)) return 1;
    struct git_stash_made made;
    int rc = git_stash_make (ctx, state, how, &made);
    if (rc) {
        git_stash_made_release (&made);
        if (rc != -2) return rc;
        if (how->staged) return git_stash_complain ("No staged changes");
        if (!how->quiet) printf ("No local changes to save\n");
        return 0;
    }
    /* Git saves the entry before it finds that a path names nothing; here there is
       none, as the files stay. */
    if (how->n_paths && !how->staged && !how->by_hand &&
        ((how->untracked && git_stash_unfound (ctx, state, how, &made, said)) ||
         git_stash_uncovered (ctx, state, how, &made))) {
        git_stash_made_release (&made);
        return 1;
    }
    if (bgit_ref_update (&ctx->repo, "refs/stash", made.commit, NULL, made.message) < 0) {
        git_stash_made_release (&made);
        return git_stash_complain ("Cannot save the current status");
    }
    if (!how->quiet)
        printf ("Saved working directory and index state %s\n", made.message);

    /* All is kept, so that it can go. */
    static const char *const hard[] = { "--hard", "-q" }, *const mixed[] = { "-q" };
    if (how->by_hand) {
        /* Only what was chosen is taken out of the files, or nothing where it does not
           fit any more. */
        bgit_diff_entry *changes = NULL;
        size_t n = 0;
        /* A change that was not chosen can be two lines away. */
        git_stash_context = 1;
        rc = bgit_diff_trees (&ctx->odb, state->head_tree, made.work_tree, &changes, &n) < 0 ||
             git_stash_apply_patch (ctx, "-R", changes, n);
        git_stash_context = -1;
        bgit_diff_free (changes, n);
        if (rc) rc = how->quiet ? 1 : git_stash_complain ("Cannot remove worktree changes");
        else if (!how->keep) {
            const char **words = xmalloc ((size_t) (how->n_paths + 2) * sizeof *words);
            words[0] = "-q";
            words[1] = "--";
            for (int i = 0; i < how->n_paths; i++) words[i + 2] = how->said[i];
            rc = git_stash_run (ctx, git_cmd_reset, words, how->n_paths + 2);
            free (words);
        }
        git_stash_made_release (&made);
        return rc;
    }
    if (how->staged) {
        rc = git_stash_unstage_files (ctx, state, &made) < 0
             ? how->quiet ? 1 : git_stash_complain ("Cannot remove worktree changes")
             : git_stash_run (ctx, git_cmd_reset, mixed, 1);
        git_stash_made_release (&made);
        return rc;
    }
    git_convert_status = 1;
    for (size_t i = 0; i < made.untracked.n; i++)
        git_stash_sweep (ctx, made.untracked.entries[i].path);
    if (!how->n_paths) {
        /* The directories that hold no file go as well, but no file that is not in
           the stash, whatever is seen now. */
        bgit_ignore ignore;
        if (how->untracked && bgit_ignore_load (&ignore, &ctx->repo, &ctx->cfg) == 0) {
            git_stash_hollow (ctx, how->untracked == 1 ? &ignore : NULL, "");
            bgit_ignore_release (&ignore);
        }
        bgit_checkout_noted = 1;
        rc = git_stash_run (ctx, git_cmd_reset, hard, 2);
        bgit_checkout_noted = 0;
        if (!rc && how->keep) {
            struct git_state now;
            if (git_state_load (ctx, &now) < 0) rc = GIT_EXIT_FATAL;
            else {
                if (bgit_checkout_tree (&ctx->repo, &ctx->odb, made.index_tree, &now.index,
                                        &now.n_index) < 0 ||
                    git_index_store (ctx, now.index, now.n_index) < 0)
                    rc = GIT_EXIT_FATAL;
                git_state_release (&now);
            }
        }
    } else if (bgit_reset_paths (&ctx->repo, &ctx->odb,
                                 how->keep ? made.index_tree : state->head_tree,
                                 &state->index, &state->n_index, how->paths,
                                 (size_t) how->n_paths, 1, 0) < 0 ||
               git_index_store (ctx, state->index, state->n_index) < 0)
        rc = GIT_EXIT_FATAL;
    git_stash_made_release (&made);
    return rc ? 1 : 0;
}

/* The stash a command works on. */
struct git_stash_entry {
    char name[300];             /* what it is called when it is dropped */
    char id[41];
    long place;                 /* in the stack, or -1 for a commit that is not */
    struct git_commit commit;
};

/* Find the stash NAME, or the last one. Returns 0 or a status. */
static int
git_stash_find (git_context *ctx, const char *name, struct git_stash_entry *entry)
{
    char current[41];
    memset (entry, 0, sizeof *entry);
    entry->place = -1;
    int any = bgit_ref_read (&ctx->repo, "refs/stash", current) == 0;
    if (!name && !any) return git_stash_complain ("No stash entries found.");
    if (!name) strcpy (entry->name, "refs/stash@{0}");
    else if ((size_t) snprintf (entry->name, sizeof entry->name,
                                git_all_digits (name) ? "refs/stash@{%s}" : "%s", name) >=
             sizeof entry->name)
        return git_stash_complain ("error: the name of the stash is too long");
    const char *brace = strstr (entry->name, "@{");
    size_t base = brace ? (size_t) (brace - entry->name) : strlen (entry->name);
    int stack = (base == 5 && !strncmp (entry->name, "stash", 5)) ||
                (base == 10 && !strncmp (entry->name, "refs/stash", 10));
    if (stack && any && brace) {
        const char *close = strchr (brace, '}');
        char inside[256], id[41], name_only[16];
        if (close && !close[1] && (size_t) (close - brace - 2) < sizeof inside) {
            snprintf (inside, sizeof inside, "%.*s", (int) (close - brace - 2), brace + 2);
            snprintf (name_only, sizeof name_only, "%.*s", (int) base, entry->name);
            git_reflog_was (ctx, name_only, inside, id, &entry->place);
        }
    } else if (stack && !brace) entry->place = 0;
    if (git_resolve (ctx, entry->name, entry->id, NULL) < 0) {
        fflush (stdout);
        fprintf (stderr, "error: %s is not a valid reference\n", entry->name);
        return 1;
    }
    if (git_commit_read (ctx, entry->id, &entry->commit) < 0) return GIT_EXIT_FATAL;
    if (entry->commit.n_parents < 2) {
        git_commit_release (&entry->commit);
        return git_fatal ("'%s' is not a stash-like commit", entry->name);
    }
    return 0;
}

static int
git_stash_drop (git_context *ctx, const struct git_stash_entry *entry, int quiet)
{
    /* Only a place in the stack can be dropped, not its whole. */
    int whole = !strstr (entry->name, "@{");
    if (whole || bgit_reflog_drop (&ctx->repo, "refs/stash", (size_t) entry->place, entry->id) < 0) {
        fflush (stdout);
        if (whole) fprintf (stderr, "error: not a reflog: %s\n", entry->name);
        fprintf (stderr, "error: %s: Could not drop stash entry\n", entry->name);
        return 1;
    }
    if (!quiet) printf ("Dropped %s (%s)\n", entry->name, entry->id);
    return 0;
}

/* Bring back the untracked files of a stash. A file that is there already
   stays, and is named. */
static int
git_stash_restore_untracked (git_context *ctx, const struct git_stash_entry *entry)
{
    char tree[41];
    bgit_index_entry *files = NULL;
    size_t n = 0;
    int lost = 0;
    if (bgit_commit_tree (&ctx->odb, entry->commit.parents[2], tree) < 0 ||
        bgit_read_tree (&ctx->odb, tree, &files, &n) < 0)
        lost = 1;
    for (size_t i = 0; i < n; i++) {
        char full[4096], sha[41];
        struct stat st;
        if (snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, files[i].path) >=
            (int) sizeof full) {
            lost = 1;
            continue;
        }
        if (lstat (full, &st) == 0) {
            fflush (stdout);
            fprintf (stderr, "%s already exists, no checkout\n", files[i].path);
            lost = 1;
            continue;
        }
        bgit_sha_to_hex (files[i].sha, sha);
        if (bgit_checkout_file (&ctx->odb, full, sha, files[i].mode) < 0) lost = 1;
    }
    bgit_index_free_entries (files, n);
    return lost ? git_stash_complain ("error: could not restore untracked files from stash") : 0;
}

/* The index that --index asks for, as a tree: what the stash had staged, on
   what HEAD has now. Returns 0; 1 when nothing was staged; -1, having said
   why, when it does not fit; -2 when more is staged already. */
static int
git_stash_staged_tree (git_context *ctx, struct git_state *state,
                       const struct git_stash_entry *entry, const char *base,
                       const char *ours, char out[41])
{
    char staged[41];
    if (bgit_commit_tree (&ctx->odb, entry->commit.parents[1], staged) < 0) return -1;
    if (!strcmp (staged, base) || !strcmp (staged, ours)) return 1;
    bgit_diff_entry *changes = NULL;
    size_t n = 0;
    if (!strcmp (ours, base)) strcpy (out, staged);
    else {
        if (bgit_diff_trees (&ctx->odb, base, staged, &changes, &n) < 0) return -1;
        int rc = git_stash_apply_patch (ctx, "--cached", changes, n);
        bgit_diff_free (changes, n);
        bgit_index_entry *merged = NULL;
        size_t n_merged = 0;
        if (rc) {
            git_stash_complain ("error: conflicts in index. Try without --index.");
            return -1;
        }
        rc = git_index_load (ctx, &merged, &n_merged) < 0 ||
             bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], merged, n_merged, out) < 0;
        bgit_index_free_entries (merged, n_merged);
        /* The index of now comes back until the files are merged. */
        if (git_index_store (ctx, state->index, state->n_index) < 0 || rc) return -1;
    }
    /* git takes everything out of the index here, and where something was in
       it then finds that it is not what it was. */
    static const char *const mixed[] = { "-q" };
    git_stash_run (ctx, git_cmd_reset, mixed, 1);
    if (!strcmp (ours, state->head_tree)) return 0;
    if (bgit_diff_trees (&ctx->odb, state->head_tree, ours, &changes, &n) < 0) return -1;
    git_stash_complain ("error: Your local changes to the following files would be "
                        "overwritten by merge:");
    for (size_t i = 0; i < n; i++) fprintf (stderr, "  %s\n", changes[i].path);
    bgit_diff_free (changes, n);
    return -2;
}

/* Make the index TREE and, without --index, add the files that are new in what
   was merged. What was merged is in STATE, with the stat of its files. MARKED are
   the files git was told not to look at, as they were in the index before. */
static int
git_stash_settle_index (git_context *ctx, struct git_state *state, const char *tree,
                        int with_new, const struct git_stash_list *marked)
{
    bgit_index_entry *entries = NULL;
    size_t n = 0, cap = 0, n_tree;
    if (bgit_read_tree (&ctx->odb, tree, &entries, &n) < 0) return -1;
    if (n > 1) qsort (entries, n, sizeof *entries, bgit_index_path_cmp);
    cap = n_tree = n;
    int rc = 0;
    for (size_t i = 0; i < n_tree; i++) {
        const bgit_index_entry *now = git_index_lookup (state->index, state->n_index,
                                                        entries[i].path);
        if (git_stash_same (now, &entries[i])) {
            char *path = entries[i].path;
            entries[i] = *now;
            entries[i].path = path;
        }
        const bgit_index_entry *was = marked->n ? git_index_lookup (
            marked->entries, marked->n, entries[i].path) : NULL;
        if (was && git_stash_same (was, &entries[i])) {
            entries[i].flags |= was->flags & 0x8000;
            entries[i].flags2 |= was->flags2 & 0x4000;
        }
    }
    for (size_t i = 0; with_new && !rc && i < state->n_index; i++) {
        bgit_index_entry added = state->index[i];
        if (git_index_lookup (entries, n, added.path)) continue;
        /* A new file takes the place of a file its directory was, and of the
           directory its name was. */
        size_t len = strlen (added.path);
        for (size_t j = 0; j < n; ) {
            size_t other = strlen (entries[j].path);
            const char *longer = other > len ? entries[j].path : added.path;
            size_t less = other > len ? len : other;
            if (other == len || strncmp (entries[j].path, added.path, less) ||
                longer[less] != '/') {
                j++;
                continue;
            }
            free (entries[j].path);
            memmove (&entries[j], &entries[j + 1], (n - j - 1) * sizeof *entries);
            n--;
        }
        if (!(added.path = strdup (added.path)) ||
            git_index_put (&entries, &n, &cap, &added) < 0)
            rc = -1;
    }
    if (!rc) rc = git_index_store (ctx, entries, n);
    bgit_index_free_entries (entries, n);
    return rc;
}

/* Bring a stash back. Returns 0 when all of it is, or a status. With QUIET 2
   nothing is said about conflicts either. */
static int
git_stash_apply (git_context *ctx, const struct git_stash_entry *entry, int index, int quiet)
{
    git_index_locks = 1;
    git_strategy_usual ();
    struct git_state state;
    char base[41], ours[41], staged[41];
    int status = 0, given = index, back = 1;
    if (git_state_load (ctx, &state) < 0) return GIT_EXIT_FATAL;
    if (git_index_unmerged (&state)) {
        for (size_t i = 0; i < state.n_index; i++)
            if (((state.index[i].flags >> 12) & 3) &&
                (!i || strcmp (state.index[i - 1].path, state.index[i].path)))
                printf ("%s: needs merge\n", state.index[i].path);
        git_state_release (&state);
        return git_stash_complain ("error: could not write index");
    }
    const char *marked = git_index_marked (&state);
    if (bgit_commit_tree (&ctx->odb, entry->commit.parents[0], base) < 0 ||
        (!state.have_head && git_empty_tree (ctx, state.head_tree) < 0) ||
        bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], state.index, state.n_index,
                         ours) < 0) {
        git_state_release (&state);
        return GIT_EXIT_FATAL;
    }
    if (index) {
        int rc = git_stash_staged_tree (ctx, &state, entry, base, ours, staged);
        if (rc == -1) {
            git_state_release (&state);
            return 1;
        }
        if (rc == 1) index = 0;
        if (rc == -2) status = 1;
    }
    struct git_stash_list hidden = { 0 };
    for (size_t i = 0; i < state.n_index; i++) {
        const bgit_index_entry *entry_now = &state.index[i];
        if (!(entry_now->flags & 0x8000) && !(entry_now->flags2 & 0x4000)) continue;
        if (git_stash_add (&hidden, entry_now) < 0) {
            status = GIT_EXIT_FATAL;
            break;
        }
        hidden.entries[hidden.n - 1].flags |= entry_now->flags & 0x8000;
        hidden.entries[hidden.n - 1].flags2 = entry_now->flags2 & 0x4000;
    }
    bgit_merge_path *paths = NULL;
    size_t n = 0;
    if (status) ;
    else if (!strcmp (base, entry->commit.tree)) {
        if (quiet < 2) printf ("Already up to date.\n");
    }
    else if (marked) {
        git_stash_complain ("error: Your local changes to the following files would be "
                            "overwritten by merge:");
        for (size_t i = 0; i < state.n_index; i++)
            if (state.index[i].flags2 & 0x2000)
                fprintf (stderr, "  %s\n", state.index[i].path);
        status = 1;
    }
    else if (bgit_merge_way.base_label = "Stash base",
             git_merge_trees (ctx, base, ours,
                               entry->commit.tree, "Updated upstream", "Stashed changes",
                               &paths, &n) < 0) {
        status = git_merge_broke ? 1 : GIT_EXIT_FATAL;
        back = 0;
    } else if (git_merge_safe (ctx, &state, paths, n) < 0) status = 1;
    else {
        status = git_merge_report (ctx, stdout, paths, n) != 0;
        git_merge_brings = 1;
        if (git_merge_apply (ctx, &state, paths, n) < 0) {
            status = GIT_EXIT_FATAL;
            back = 0;
        } else git_auto_merge (ctx, NULL, paths, n);
        git_merge_brings = 0;
    }
    bgit_merge_paths_free (paths, n);
    if (!status && !marked &&
        git_stash_settle_index (ctx, &state, index ? staged : ours, !index, &hidden) < 0)
        status = GIT_EXIT_FATAL;
    git_stash_free (&hidden);
    git_state_release (&state);
    if (status && given) git_stash_complain ("Index was not unstashed.");
    if (back && entry->commit.n_parents > 2 &&
        git_stash_restore_untracked (ctx, entry))
        status = 1;
    if (!quiet) git_stash_run (ctx, git_cmd_status, NULL, 0);
    return status;
}

static int
git_stash_show (git_context *ctx, WORD_LIST *args)
{
    struct git_diff_format format;
    const char *name = NULL;
    int untracked = -1, given = 0, words;
    git_diff_format_init (&format);
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word, *next = p->next ? p->next->word->word : NULL;
        if (!strcmp (w, "-u") || !strcmp (w, "--include-untracked")) untracked = 1;
        else if (!strcmp (w, "--no-include-untracked")) untracked = 0;
        else if (!strcmp (w, "--only-untracked")) untracked = 2;
        else if (w[0] == '-' && w[1]) {
            if (!(words = git_diff_format_option (&format, w, next)))
                return git_usage (git_stash_usage);
            if (words == 2) p = p->next;
            given = 1;
        } else if (name) {
            fflush (stdout);
            fputs ("Too many revisions specified:", stderr);
            for (; args; args = args->next)
                if (args->word->word[0] != '-') fprintf (stderr, " '%s'", args->word->word);
            fputc ('\n', stderr);
            return 1;
        } else name = w;
    }
    if (git_diff_format_done (&format)) return GIT_EXIT_FATAL;
    struct git_stash_entry entry;
    int status = git_stash_find (ctx, name, &entry);
    if (status) return status;
    if (untracked < 0)
        untracked = bgit_config_bool (&ctx->cfg, "stash.showIncludeUntracked", 0);
    if (!given) {
        format.stat = bgit_config_bool (&ctx->cfg, "stash.showStat", 1);
        format.patch = bgit_config_bool (&ctx->cfg, "stash.showPatch", 0);
    }
    if (!given && !format.stat && !format.patch) {
        git_commit_release (&entry.commit);
        return 0;
    }
    char base[41] = "", tree[41], joined[41];
    int has = entry.commit.n_parents > 2;
    bgit_diff_entry *changes = NULL;
    size_t n = 0;
    strcpy (tree, entry.commit.tree);
    int rc = bgit_commit_tree (&ctx->odb, entry.commit.parents[0], base);
    if (!rc && untracked && has) {
        rc = bgit_commit_tree (&ctx->odb, entry.commit.parents[2], tree);
        if (!rc && untracked == 1) {
            /* One tree that has both the changed files and the untracked. */
            bgit_index_entry *all = NULL, *more = NULL;
            size_t n_all = 0, n_more = 0, cap;
            rc = bgit_read_tree (&ctx->odb, entry.commit.tree, &all, &n_all) < 0 ||
                 bgit_read_tree (&ctx->odb, tree, &more, &n_more) < 0;
            cap = n_all;
            if (n_all > 1) qsort (all, n_all, sizeof *all, bgit_index_path_cmp);
            for (size_t i = 0; !rc && i < n_more; i++) {
                bgit_index_entry one = more[i];
                rc = !(one.path = strdup (one.path)) ||
                     git_index_put (&all, &n_all, &cap, &one) < 0;
            }
            if (!rc)
                rc = bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], all, n_all, joined);
            strcpy (tree, joined);
            bgit_index_free_entries (all, n_all);
            bgit_index_free_entries (more, n_more);
        }
    }
    if (untracked == 2 && !has) {
        git_commit_release (&entry.commit);
        return 0;
    }
    if (rc || bgit_diff_trees (&ctx->odb, untracked == 2 ? NULL : base, tree, &changes, &n) < 0)
        status = GIT_EXIT_FATAL;
    else {
        git_find_renames (ctx, &format, &changes, &n, 0);
        git_diff_emit (ctx, stdout, &format, changes, n, 0, "");
        if (format.exit_code && n) status = 1;
    }
    bgit_diff_free (changes, n);
    git_commit_release (&entry.commit);
    return status;
}

static int
git_stash_list (git_context *ctx, WORD_LIST *args)
{
    if (args) {
        /* The rest is what git log makes of the reflog. */
        const char *words[64] = { "--format=%gd: %gs", "-g", "--first-parent" };
        int n_words = 3;
        char there[41];
        if (bgit_ref_read (&ctx->repo, "refs/stash", there) != 0) return 0;
        for (; args; args = args->next) {
            const char *w = args->word->word;
            if (n_words > 61) return git_usage (git_stash_usage);
            /* A path has no place here: what follows is the stash. */
            if (!strcmp (w, "--") && args->next) w = args->next->word->word;
            if (*w != '-' && strcmp (args->word->word, w)) {
                git_fatal ("bad revision '%s'", w);
                return 1;
            }
            words[n_words++] = w;
        }
        words[n_words++] = "refs/stash";
        words[n_words++] = "--";
        return git_stash_run (ctx, git_cmd_log, words, n_words) ? 1 : 0;
    }
    char **lines = NULL;
    size_t n = 0;
    if (bgit_reflog_lines (&ctx->repo, "refs/stash", &lines, &n) < 0) return 0;
    for (size_t i = n; i-- > 0; ) {
        const char *tab = strchr (lines[i], '\t');
        printf ("stash@{%zu}: %s\n", n - 1 - i, tab ? tab + 1 : "");
    }
    for (size_t i = 0; i < n; i++) free (lines[i]);
    free (lines);
    return 0;
}

static int
git_stash_clear (git_context *ctx)
{
    char log[4096], there[41];
    if (bgit_ref_read (&ctx->repo, "refs/stash", there) == 0 &&
        bgit_ref_delete (&ctx->repo, "refs/stash", NULL, NULL) < 0)
        return 1;
    if (snprintf (log, sizeof log, "%s/logs/refs/stash", ctx->repo.common_dir) <
        (int) sizeof log)
        unlink (log);
    return 0;
}

/* Words put together with a space between them. */
static char *
git_stash_words (WORD_LIST *args)
{
    char *text = NULL;
    size_t size = 0;
    FILE *file = open_memstream (&text, &size);
    if (!file) return NULL;
    for (WORD_LIST *p = args; p; p = p->next)
        fprintf (file, "%s%s", p == args ? "" : " ", p->word->word);
    fclose (file);
    return text;
}

static int
git_stash_create (git_context *ctx, WORD_LIST *args)
{
    git_index_locks = 2;
    struct git_state state;
    struct git_stash_made made;
    if (git_state_load (ctx, &state) < 0) return GIT_EXIT_FATAL;
    char *message = args ? git_stash_words (args) : NULL;
    struct git_stash_how how = { .message = message };
    int rc = git_stash_make (ctx, &state, &how, &made);
    if (!rc) printf ("%s\n", made.commit);
    git_stash_made_release (&made);
    git_state_release (&state);
    free (message);
    return rc ? 1 : 0;
}

static int
git_stash_store (git_context *ctx, WORD_LIST *args)
{
    const char *message = NULL, *name = NULL, *value;
    int quiet = 0, n = 0;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (!strcmp (w, "-q") || !strcmp (w, "--quiet")) quiet = 1;
        else if ((value = git_option_value (&p, "-m", "--message"))) message = value;
        else if (w[0] == '-' && w[1]) return git_usage (git_stash_usage);
        else { name = w; n++; }
    }
    if (n != 1)
        return quiet ? 1 : git_stash_complain ("\"git stash store\" requires one <commit> "
                                               "argument");
    struct git_stash_entry entry;
    char id[41];
    if (!strstr (name, "@{") && git_resolve (ctx, name, id, NULL) < 0) {
        if (!quiet) {
            fflush (stdout);
            fprintf (stderr, "Cannot update refs/stash with %s\n", name);
        }
        return 1;
    }
    const char *whole = strstr (name, "@{") ? name : id;
    int status = git_stash_find (ctx, whole, &entry);
    if (status) return status;
    if (bgit_ref_update (&ctx->repo, "refs/stash", entry.id, NULL,
                         message ? message : "Created via \"git stash store\".") < 0)
        status = 1;
    git_commit_release (&entry.commit);
    return status;
}

/* The commands that work on one stash: pop, apply, drop and branch. */
static int
git_stash_one (git_context *ctx, const char *verb, WORD_LIST *args)
{
    int quiet = 0, index = 0, n = 0, no_more = 0;
    int pop = !strcmp (verb, "pop"), branch = !strcmp (verb, "branch");
    int drop = !strcmp (verb, "drop");
    const char *names[git_words (args) + 1];
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (no_more || w[0] != '-' || !w[1]) names[n++] = w;
        else if (!strcmp (w, "--")) no_more = 1;
        else if (!branch && (!strcmp (w, "-q") || !strcmp (w, "--quiet"))) quiet = 1;
        else if (!branch && !strcmp (w, "--no-quiet")) quiet = 0;
        else if (!branch && !drop && !strcmp (w, "--index")) index = 1;
        else if (!branch && !drop && !strcmp (w, "--no-index")) index = 0;
        else return git_usage (git_stash_usage);
    }
    if (branch && !n) return git_stash_complain ("No branch name specified");
    if (n > 1 + branch) {
        fflush (stdout);
        fputs ("Too many revisions specified:", stderr);
        for (int i = branch; i < n; i++) fprintf (stderr, " '%s'", names[i]);
        fputc ('\n', stderr);
        return 1;
    }
    struct git_stash_entry entry;
    int status = git_stash_find (ctx, n > branch ? names[branch] : NULL, &entry);
    if (status) return status;
    if ((pop || drop) && entry.place < 0) {
        fflush (stdout);
        fprintf (stderr, "error: '%s' is not a stash reference\n", entry.name);
        git_commit_release (&entry.commit);
        return 1;
    }
    if (branch) {
        const char *go[] = { "-b", names[0], entry.commit.parents[0] };
        if (git_stash_run (ctx, git_cmd_checkout, go, 3)) {
            git_commit_release (&entry.commit);
            return 1;
        }
        index = 1;
    }
    if (!drop) status = git_stash_apply (ctx, &entry, index, quiet);
    if (pop && status) printf ("The stash entry is kept in case you need it again.\n");
    if (!status && (pop || drop || (branch && entry.place >= 0)))
        status = git_stash_drop (ctx, &entry, quiet);
    git_commit_release (&entry.commit);
    return status;
}

/* push and save. ASSUMED is a push that was not called so. */
static int
git_stash_save (git_context *ctx, WORD_LIST *args, int save, int assumed)
{
    git_index_locks = 2;
    struct git_stash_how how = { NULL };
    const char *list[git_words (args) + 1], **paths = list;
    const char *file = NULL, *value;
    int n = 0, no_more = 0, nul = 0, by_hand = 0, keep_said = -1;
    WORD_LIST *p = args;
    for (; p; p = p->next) {
        const char *w = p->word->word;
        if (!no_more && !strcmp (w, "--")) no_more = 1;
        else if (no_more || w[0] != '-' || !w[1]) {
            if (assumed && !no_more)
                return git_fatal ("subcommand wasn't specified; 'push' can't be assumed due "
                                  "to unexpected token '%s'", w);
            paths[n++] = w;
        }
        else if (!strcmp (w, "-k") || !strcmp (w, "--keep-index")) how.keep = keep_said = 1;
        else if (!strcmp (w, "--no-keep-index")) how.keep = keep_said = 0;
        else if (!strcmp (w, "-S") || !strcmp (w, "--staged")) how.staged = 1;
        else if (!strcmp (w, "--no-staged")) how.staged = 0;
        else if (!strcmp (w, "-q") || !strcmp (w, "--quiet")) how.quiet = 1;
        else if (!strcmp (w, "--no-quiet")) how.quiet = 0;
        else if (!strcmp (w, "-u") || !strcmp (w, "--include-untracked")) how.untracked = 1;
        else if (!strcmp (w, "--no-include-untracked") || !strcmp (w, "--no-all"))
            how.untracked = 0;
        else if (!strcmp (w, "-a") || !strcmp (w, "--all")) how.untracked = 2;
        else if (!strcmp (w, "-p") || !strcmp (w, "--patch")) by_hand = 1;
        else if ((value = git_option_value (&p, "-m", "--message"))) how.message = value;
        else if (!strcmp (w, "--no-message")) how.message = NULL;
        else if (!save && (value = git_option_value (&p, NULL, "--pathspec-from-file")))
            file = value;
        else if (!save && !strcmp (w, "--pathspec-file-nul")) nul = 1;
        else return git_usage (git_stash_usage);
    }
    char *words = NULL;
    if (save && n) {
        WORD_LIST *said = NULL;
        while (n > 0) said = make_word_list (make_word ((char *) list[--n]), said);
        how.message = words = git_stash_words (said);
        dispose_words (said);
    }
    if (by_hand && file)
        return git_fatal ("options '--pathspec-from-file' and '--patch' cannot be used together");
    int status = git_paths_given (file, nul, &paths, &n);
    if (status) return status;
    if (by_hand && how.untracked)
        return git_stash_complain ("Can't use --patch and --include-untracked or --all at the "
                                   "same time");
    how.by_hand = by_hand;
    /* What is staged stays so, unless it is said otherwise. */
    if (by_hand) {
        how.staged = 0;
        if (keep_said < 0) how.keep = 1;
    }
    if (how.staged && how.untracked)
        return git_stash_complain ("Can't use --staged and --include-untracked or --all at "
                                   "the same time");
    const char **said = xmalloc ((size_t) (n + 1) * sizeof *said);
    memcpy (said, paths, (size_t) n * sizeof *said);
    if (git_paths_from_here (ctx, paths, n) < 0) status = git_fatal ("too many paths");
    how.paths = paths;
    how.n_paths = n;
    how.said = said;
    struct git_state state;
    if (!status && git_state_load (ctx, &state) < 0) status = GIT_EXIT_FATAL;
    else if (!status) {
        status = git_specs_settle (ctx, &state, NULL, paths, n) < 0
                     ? git_fatal ("out of memory") : git_stash_push (ctx, &state, &how, said);
        git_state_release (&state);
    }
    free (said);
    free (words);
    return status;
}

static int
git_cmd_stash (git_context *ctx, WORD_LIST *args)
{
    static const char *const one[] = { "pop", "apply", "drop", "branch" };
    const char *verb = args ? args->word->word : "";
    WORD_LIST *rest = args ? args->next : NULL;
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    if (!ctx->repo.work_tree)
        return git_fatal ("this operation must be run in a work tree");
    for (size_t i = 0; i < sizeof one / sizeof *one; i++)
        if (!strcmp (verb, one[i])) return git_stash_one (ctx, verb, rest);
    if (!strcmp (verb, "push")) return git_stash_save (ctx, rest, 0, 0);
    if (!strcmp (verb, "save")) return git_stash_save (ctx, rest, 1, 0);
    if (!strcmp (verb, "show")) return git_stash_show (ctx, rest);
    if (!strcmp (verb, "list")) return git_stash_list (ctx, rest);
    if (!strcmp (verb, "create")) return git_stash_create (ctx, rest);
    if (!strcmp (verb, "store")) return git_stash_store (ctx, rest);
    if (!strcmp (verb, "clear")) {
        if (rest)
            return git_stash_complain ("error: git stash clear with arguments is "
                                       "unimplemented");
        return git_stash_clear (ctx);
    }
    return git_stash_save (ctx, args, 0, 1);
}

#endif /* BASH_OS_GIT_STASH_H */
