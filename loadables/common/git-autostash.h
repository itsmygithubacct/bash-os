/* SPDX-License-Identifier: MIT */
/* Changes put aside while a rebase or a merge runs, and put back after it.

   They are a stash of their own, whose id a file in the git directory names
   until they are back: "rebase-merge/autostash" or "MERGE_AUTOSTASH". That file
   is on the disk before anything is taken from the working tree, and it stays
   until the changes are back or in the list of stashes. */

#ifndef BASH_OS_GIT_AUTOSTASH_H
#define BASH_OS_GIT_AUTOSTASH_H

static int
git_autostash_path (git_context *ctx, const char *file, char *path, size_t size)
{
    return snprintf (path, size, "%s/%s", ctx->repo.git_dir, file) < (int) size ? 0 : -1;
}

/* Would clearing the working tree take files that no stash has? Says which. */
static int
git_autostash_loses (git_context *ctx, const struct git_state *state)
{
    bgit_index_entry *tree = NULL;
    size_t n = 0;
    struct bgit_lost lost;
    if (!state->have_head || bgit_read_tree (&ctx->odb, state->head_tree, &tree, &n) < 0) return -1;
    int rc = bgit_reset_lost (&ctx->repo, tree, n, state->index, state->n_index, &lost);
    bgit_index_free_entries (tree, n);
    if (rc > 0) git_lost_say (&lost, "reset");
    if (rc) git_fatal ("could not put the changes aside");
    return rc;
}

/* Put what is changed aside, noted in FILE, and read STATE anew. Returns 1, 0
   when nothing is changed, or -1 having said why it cannot be done. */
static int
git_autostash_begin (git_context *ctx, struct git_state *state, const char *file)
{
    int found = git_changed_since (ctx, state);
    if (!found) return 0;
    if (found < 0 || git_autostash_loses (ctx, state)) return -1;
    char path[4096], line[48], shown[41];
    struct git_stash_made made;
    const struct git_stash_how how = { .message = "autostash" };
    int rc = git_stash_make (ctx, state, &how, &made);
    if (rc) {
        git_stash_made_release (&made);
        if (rc != -2) git_fatal ("Cannot autostash");
        return rc == -2 ? 0 : -1;
    }
    snprintf (line, sizeof line, "%s\n", made.commit);
    git_abbrev (ctx, made.commit, GIT_ABBREV, shown, sizeof shown);
    git_stash_made_release (&made);
    rc = git_autostash_path (ctx, file, path, sizeof path) < 0 || bgit_loose_settle () < 0;
    char *slash = strchr (file, '/') ? strrchr (path, '/') : NULL;
    if (!rc && slash) {
        *slash = '\0';
        rc = bgit_mkdir (path) < 0 && errno != EEXIST;
        *slash = '/';
    }
    int fd = rc ? -1 : open (path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
    size_t len = strlen (line);
    rc = fd < 0 || write (fd, line, len) != (ssize_t) len || fsync (fd) < 0;
    if (fd >= 0 && close (fd) < 0) rc = 1;
    if (rc) {
        git_fatal ("could not note the changes put aside in '%s': %s", path, strerror (errno));
        if (fd >= 0) unlink (path);
        if (slash) { *slash = '\0'; rmdir (path); }
        return -1;
    }
    printf ("Created autostash: %s\n", shown);
    static const char *const hard[] = { "--hard", "-q" };
    git_autostash_kept = 1;
    rc = git_stash_run (ctx, git_cmd_reset, hard, 2);
    git_autostash_kept = 0;
    git_state_release (state);
    if (git_state_load (ctx, state) < 0) rc = 1;
    return rc ? -1 : 1;
}

/* Put back what FILE names, or with APPLY 0, and when it does not fit, leave it
   in the list of stashes. */
static void
git_autostash_end (git_context *ctx, const char *file, int apply)
{
    char path[4096], id[41] = "";
    if (git_autostash_kept || git_autostash_path (ctx, file, path, sizeof path) < 0) return;
    FILE *in = fopen (path, "re");
    if (!in) return;
    int known = fscanf (in, "%40[0-9a-f]", id) == 1 && strlen (id) == 40;
    fclose (in);
    if (!known) {
        fflush (stdout);
        fprintf (stderr, "error: cannot read which changes were put aside in '%s'\n", path);
        return;
    }
    struct git_stash_entry entry;
    int back = 0;
    git_index_drop ();
    if (apply && git_stash_find (ctx, id, &entry) == 0) {
        struct git_hush hush;
        git_hush_begin (&hush);
        back = git_stash_apply (ctx, &entry, 0, 1) == 0;
        git_hush_end (&hush);
        git_commit_release (&entry.commit);
    }
    fflush (stdout);
    if (back) fprintf (stderr, "Applied autostash.\n");
    else if (bgit_ref_update (&ctx->repo, "refs/stash", id, NULL, "autostash") < 0) {
        fprintf (stderr, "error: cannot store %s; it is still named in '%s'\n", id, path);
        return;
    } else
        fprintf (stderr, "%s\nYour changes are safe in the stash.\n"
                         "You can run \"git stash pop\" or \"git stash drop\" at any time.\n",
                 apply ? "Applying autostash resulted in conflicts."
                       : "Autostash exists; creating a new stash entry.");
    unlink (path);
    if (strchr (file, '/')) {
        *strrchr (path, '/') = '\0';
        rmdir (path);
    }
}

#endif /* BASH_OS_GIT_AUTOSTASH_H */
