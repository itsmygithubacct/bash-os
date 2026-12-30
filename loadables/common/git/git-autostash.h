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
    rc = fd < 0 || write (fd, line, len) != (ssize_t) len ||
         /* MERGE_AUTOSTASH is a ref to git, the note of a rebase is not. */
         (!slash && bgit_sync (fd, BGIT_SYNC_REF) < 0);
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

/* Do the files hold the changes of ENTRY already? After a kill they may. Only yes
   when each of them is as it was put aside. With LOOSE a file only has to be there
   when the changes have one, whatever is in it. */
static int
git_autostash_there (git_context *ctx, const struct git_stash_entry *entry, int loose)
{
    struct git_state now;
    bgit_index_entry *head = NULL;
    bgit_diff_entry *changes = NULL;
    size_t n = 0, n_head = 0;
    char base[41];
    if (!entry->commit.n_parents || git_state_load (ctx, &now) < 0) return 0;
    int there = now.have_head && bgit_commit_tree (&ctx->odb, entry->commit.parents[0], base) == 0 &&
                bgit_diff_trees (&ctx->odb, base, entry->commit.tree, &changes, &n) == 0 && n &&
                bgit_read_tree (&ctx->odb, now.head_tree, &head, &n_head) == 0;
    for (size_t i = 0; there && i < n; i++) {
        char full[4096], id[41] = "";
        struct stat st;
        const bgit_index_entry *held = git_index_lookup (head, n_head, changes[i].path);
        bgit_index_entry want;
        memset (&want, 0, sizeof want);
        if (held) bgit_sha_to_hex (held->sha, id);
        int fits = snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, changes[i].path) <
                   (int) sizeof full;
        if (loose) {
            there = changes[i].status == 'D' || changes[i].new_mode == 0160000 || !fits ||
                    lstat (full, &st) == 0;
            continue;
        }
        there = !fits ? 0 : held ? !strcmp (id, changes[i].old_sha)
                                              : changes[i].status == 'A';
        if (!there) break;
        if (changes[i].status == 'D') {
            there = lstat (full, &st) < 0 && errno == ENOENT;
            continue;
        }
        want.path = changes[i].path;
        want.mode = changes[i].new_mode;
        there = bgit_hex_to_sha (changes[i].new_sha, want.sha) == 0 && lstat (full, &st) == 0 &&
                bgit_worktree_matches (&ctx->odb, full, &want, &st);
    }
    if (head) bgit_index_free_entries (head, n_head);
    bgit_diff_free (changes, n);
    git_state_release (&now);
    return there;
}

/* Put back what FILE names, or with APPLY 0, and when it does not fit, leave it
   in the list of stashes. With APPLY 2 the state of the rebase stays for now. */
static void
git_autostash_end (git_context *ctx, const char *file, int apply)
{
    char path[4096], id[41] = "";
    if (git_autostash_kept || git_autostash_path (ctx, file, path, sizeof path) < 0) return;
    /* A driver that has failed in the merge has nothing to do with this one. */
    git_merge_broke = 0;
    FILE *in = bgit_fopen (path, "re");
    if (!in) return;
    int known = fscanf (in, "%40[0-9a-f]", id) == 1 && strlen (id) == 40;
    /* Ended before it was written: nothing was taken away yet. */
    int none = !known && !ferror (in) && fseek (in, 0, SEEK_END) == 0 && ftell (in) == 0;
    fclose (in);
    if (none) {
        unlink (path);
        return;
    }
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
        back = git_autostash_there (ctx, &entry, 0) ||
               (git_stash_apply (ctx, &entry, 0, 1) == 0 && git_autostash_there (ctx, &entry, 1));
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
    if (!strchr (file, '/')) {
        unlink (path);
        return;
    }
    git_autostash_over = 1;
    if (apply != 2) git_rebase_clear (ctx);
}

#endif /* BASH_OS_GIT_AUTOSTASH_H */
