/* SPDX-License-Identifier: MIT */
/* checkout -m and switch -m: another branch with what is changed here merged
   into its files.

   Before a file is touched the merge is made, of trees alone, and the changes
   are in the list of stashes. They leave it when the merged files are written. */

#ifndef BASH_OS_GIT_SWITCH_MERGE_H
#define BASH_OS_GIT_SWITCH_MERGE_H

/* Is A the path B, or one above or below it? */
static int
git_paths_meet (const char *a, const char *b)
{
    size_t i = 0;
    while (a[i] && a[i] == b[i]) i++;
    return (!a[i] && (!b[i] || b[i] == '/')) || (!b[i] && a[i] == '/');
}

/* Do the changed files of ENTRIES need a merge on the way to TREE? 1 when they
   do, 0 when they can stay as they are, -1 on an error. */
static int
git_switch_meets (git_context *ctx, const struct git_state *state, const char *tree,
                  const bgit_status_entry *entries, size_t n)
{
    bgit_diff_entry *moves = NULL;
    size_t n_moves = 0;
    int meets = 0;
    if (bgit_diff_trees (&ctx->odb, state->head_tree, tree, &moves, &n_moves) < 0) return -1;
    for (size_t i = 0; i < n && !meets; i++) {
        if ((!entries[i].unstaged && !entries[i].staged) || entries[i].untracked || entries[i].ignored) continue;
        for (size_t k = 0; k < n_moves && !meets; k++)
            meets = git_paths_meet (entries[i].path, moves[k].path);
    }
    bgit_diff_free (moves, n_moves);
    return meets;
}

/* Back in the index of STATE: TREE for all that is no conflict. What was merged
   is a change of the file, not one that is staged. */
static int
git_switch_unstage (git_context *ctx, struct git_state *state, const char *tree)
{
    bgit_index_entry *entries = NULL;
    size_t n = 0, cap;
    if (bgit_read_tree (&ctx->odb, tree, &entries, &n) < 0) return -1;
    if (n > 1) qsort (entries, n, sizeof *entries, bgit_index_path_cmp);
    cap = n;
    struct git_state want = { .index = entries, .n_index = n, .cap_index = cap };
    int rc = 0;
    for (size_t i = 0; i < state->n_index && !rc; i++) {
        const bgit_index_entry *now = &state->index[i];
        bgit_index_entry one = *now, *held = git_index_lookup (want.index, want.n_index, now->path);
        if ((now->flags >> 12) & 3) {
            /* The stages take the place of the entry without one. */
            if (held && !((held->flags >> 12) & 3)) {
                free (held->path);
                memmove (held, held + 1, (size_t) (want.index + want.n_index - held - 1) * sizeof *held);
                want.n_index--;
            }
            if (!(one.path = strdup (now->path)) || git_index_put_stage (&want, &one) < 0) rc = -1;
        } else if (held && held->mode == now->mode && !memcmp (held->sha, now->sha, 20)) {
            char *path = held->path;
            *held = *now;
            held->path = path;
        } else if (held) held->flags2 |= now->flags2 & BGIT_SKIP_WORKTREE;
    }
    bgit_index_free_entries (state->index, state->n_index);
    state->index = want.index;
    state->n_index = want.n_index;
    state->cap_index = want.cap_index;
    return rc;
}

/* Say where the changes are when they could not be put back. */
static int
git_switch_kept (const char *commit)
{
    fflush (stdout);
    fprintf (stderr, "Your changes are safe in the stash, as %s.\n"
                     "You can run \"git stash pop\" or \"git stash drop\" at any time.\n", commit);
    return GIT_EXIT_FATAL;
}

/* The files go to TREE, which TARGET names, with the changes in them merged.
   Returns -1 when there is nothing to merge and the usual way will do; else 0,
   with the index in STATE, or a status after saying what was wrong. */
static int
git_switch_merging (git_context *ctx, struct git_state *state, const char *target,
                    const char *tree, const char *style)
{
    bgit_status_entry *entries = NULL;
    size_t n = 0, n_paths = 0;
    if (!state->have_head) return -1;
    if (git_still_unmerged (state)) return 1;
    git_submodules_look (ctx, 3);
    if (bgit_status (&ctx->repo, &ctx->odb, &ctx->cfg, state->index, state->n_index,
                     state->head_tree, 0, 0, 0, &entries, &n) < 0)
        return GIT_EXIT_FATAL;
    int meets = git_switch_meets (ctx, state, tree, entries, n), staged = 0;
    for (size_t i = 0; i < n && meets > 0; i++) {
        if (!entries[i].staged && entries[i].unstaged != 'A') continue;
        fflush (stdout);
        if (!staged++)
            fprintf (stderr, "fatal: cannot continue with staged changes in the following files:\n");
        fprintf (stderr, "%s\n", entries[i].path);
    }
    bgit_status_free (entries, n);
    if (meets < 0 || staged) return GIT_EXIT_FATAL;
    if (!meets) return -1;
    if (git_autostash_loses (ctx, state)) return GIT_EXIT_FATAL;

    char was[128], message[4400];
    struct git_stash_made made;
    git_head_label (state, was, sizeof was);
    snprintf (message, sizeof message, "changes for %s, from %s", target, was);
    const struct git_stash_how how = { .message = message, .quiet = 1 };
    int rc = git_stash_make (ctx, state, &how, &made);
    if (rc) {
        git_stash_made_release (&made);
        return rc == -2 ? -1 : git_fatal ("cannot put the changes aside");
    }
    /* The merge, of trees alone. */
    bgit_merge_path *paths = NULL;
    git_strategy_usual ();
    git_style_given = style;
    if (!state->branch) git_abbrev (ctx, state->head, GIT_ABBREV, was, sizeof was);
    bgit_merge_way.base_label = was;
    if (git_merge_trees (ctx, state->head_tree, tree, made.work_tree, target, "local",
                         &paths, &n_paths) < 0) {
        git_stash_made_release (&made);
        return GIT_EXIT_FATAL;
    }
    char commit[41];
    memcpy (commit, made.commit, 41);
    rc = bgit_loose_settle () < 0 ||
         bgit_ref_update (&ctx->repo, "refs/stash", commit, NULL, made.message) < 0;
    git_stash_made_release (&made);
    if (rc) {
        bgit_merge_paths_free (paths, n_paths);
        return git_fatal ("cannot put the changes aside");
    }
    int gone = git_go_to (ctx, state, tree, 1), touched = gone < 0;
    if (!gone) {
        touched = 1;
        for (size_t i = 0; i < n_paths; i++)
            if (paths[i].warning) {
                fflush (stdout);
                fputs (paths[i].warning, stderr);
            }
        git_merge_brings = 1;
        gone = git_index_store (ctx, state->index, state->n_index) < 0 ||
               git_merge_apply (ctx, state, paths, n_paths) < 0 ||
               git_switch_unstage (ctx, state, tree) < 0;
        git_merge_brings = 0;
    }
    bgit_merge_paths_free (paths, n_paths);
    if (gone && touched) return git_switch_kept (commit);
    struct git_stash_entry entry;
    if (git_stash_find (ctx, "stash@{0}", &entry) == 0) {
        if (!strcmp (entry.id, commit)) git_stash_drop (ctx, &entry, 1);
        git_commit_release (&entry.commit);
    }
    return gone ? GIT_EXIT_FATAL : 0;
}

#endif /* BASH_OS_GIT_SWITCH_MERGE_H */
