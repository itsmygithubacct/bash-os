/* SPDX-License-Identifier: MIT */
/* Merging two trees that both moved a submodule: the newer of two commits is
   taken where one contains the other, and everything else is for a person.
   The submodule's own repository is read, never changed.
   Included by git.c. */
#ifndef BASH_OS_GIT_SUBMODULE_MERGE_H
#define BASH_OS_GIT_SUBMODULE_MERGE_H

/* The superproject of the merge that runs now. */
static git_context *git_merging;

static char *
git_said (const char *format, ...)
{
    va_list args;
    char *text;
    va_start (args, format);
    if (vasprintf (&text, format, args) < 0) text = NULL;
    va_end (args);
    return text;
}

/* Open the repository of the submodule at PATH: in its folder, or the one kept
   below .git/modules when the folder is not there or empty. */
static int
git_submodule_open (git_context *ctx, const char *path, git_context *sub)
{
    char at[4400], key[4200];
    bgit_config modules;
    memset (sub, 0, sizeof *sub);
    if (!ctx->repo.work_tree) return -1;
    if (snprintf (at, sizeof at, "%s/%s/.git", ctx->repo.work_tree, path) >= (int) sizeof at) return -1;
    if (access (at, F_OK) == 0) {
        at[strlen (at) - 5] = '\0';
        return git_open_remote (at, &sub->repo, &sub->odb);
    }
    memset (&modules, 0, sizeof modules);
    snprintf (at, sizeof at, "%s/.gitmodules", ctx->repo.work_tree);
    if (access (at, F_OK) == 0) bgit_config_read_file (&modules, at, 2);
    int rc = -1;
    for (size_t i = 0; i < modules.n && rc < 0; i++) {
        const char *name = modules.entries[i].key;
        size_t len = strlen (name);
        if (len < 16 || len >= sizeof key || strncmp (name, "submodule.", 10) || strcmp (name + len - 5, ".path") ||
            !modules.entries[i].value || strcmp (modules.entries[i].value, path)) continue;
        snprintf (key, sizeof key, "%.*s", (int) len - 15, name + 10);
        if (!git_submodule_name_ok (key)) break;
        snprintf (at, sizeof at, "%s/modules/%s", ctx->repo.common_dir, key);
        if (access (at, F_OK) == 0) rc = git_open_remote (at, &sub->repo, &sub->odb);
        break;
    }
    bgit_config_release (&modules);
    return rc;
}

/* The merges in SUB that already hold both commits, without those that only
   hold another of them. At most MAX. */
static size_t
git_submodule_merges (git_context *sub, const char *ours, const char *theirs, char (*out)[41], size_t max)
{
    bgit_ref *refs = NULL;
    size_t n_refs = 0, n = 0, cap = 0, found = 0;
    char (*seen)[41] = NULL, head[41];
    bgit_refs_list (&sub->repo, "refs/", &refs, &n_refs);
    for (size_t i = 0; i <= n_refs; i++) {
        const char *id = i < n_refs ? refs[i].sha : head;
        if (i == n_refs && bgit_ref_resolve (&sub->repo, "HEAD", head, NULL) != 0) break;
        for (size_t k = 0; k < n && id; k++) if (!strcmp (seen[k], id)) id = NULL;
        if (!id) continue;
        if (n == cap) seen = xrealloc (seen, (cap = cap * 2 + 64) * sizeof *seen);
        memcpy (seen[n++], id, 41);
    }
    /* From what the refs name back to what does not hold ours any more. */
    for (size_t i = 0; i < n && n < 20000; i++) {
        char commit[41], parents[BGIT_MAX_PARENTS][41];
        if (bgit_is_ancestor (&sub->odb, ours, seen[i]) <= 0 || !strcmp (seen[i], ours)) continue;
        memcpy (commit, seen[i], 41);
        int count = bgit_commit_parents (&sub->odb, commit, parents, BGIT_MAX_PARENTS);
        for (int p = 0; p < count; p++) {
            size_t k = 0;
            while (k < n && strcmp (seen[k], parents[p])) k++;
            if (k < n) continue;
            if (n == cap) seen = xrealloc (seen, (cap = cap * 2 + 64) * sizeof *seen);
            memcpy (seen[n++], parents[p], 41);
        }
        if (count < 2 || bgit_is_ancestor (&sub->odb, theirs, commit) <= 0) continue;
        size_t kept = 0;
        int needed = 1;
        for (size_t k = 0; k < found; k++) {
            if (bgit_is_ancestor (&sub->odb, out[k], commit) > 0) needed = 0;
            if (bgit_is_ancestor (&sub->odb, commit, out[k]) > 0) continue;
            if (kept != k) memcpy (out[kept], out[k], 41);
            kept++;
        }
        found = kept;
        if (needed && found < max) memcpy (out[found++], commit, 41);
    }
    free (seen);
    bgit_refs_free (refs, n_refs);
    return found;
}

/* Both sides moved the submodule at PATH away from BASE, which is NULL when
   both added it. Returns 1 with the commit to take in SHA, or 0. NOTE is what
   there is to say, ADVICE the first step for a person. */
static int
git_submodule_settle (const char *path, const char *base, const char *ours, const char *theirs,
                      char sha[41], char **note, char **advice)
{
    git_context sub;
    const char *why = NULL;
    char *list = NULL, shorter[41];
    size_t n = 0;
    int settled = 0, opened = 0;
    snprintf (shorter, sizeof shorter, "%.7s", theirs);
    if (!base) why = " (no merge base)";
    else if (!git_merging || git_submodule_open (git_merging, path, &sub) < 0) why = " (not checked out)";
    else {
        opened = 1;
        sub.odb.quiet = 1;
        const char *all[] = { base, ours, theirs };
        for (int i = 0; i < 3 && !why; i++) {
            char tree[41];
            if (bgit_commit_tree (&sub.odb, all[i], tree) < 0) why = " (commits not present)";
        }
        if (!why) git_abbrev (&sub, theirs, 7, shorter, sizeof shorter);
    }
    if (!why && (bgit_is_ancestor (&sub.odb, base, ours) <= 0 || bgit_is_ancestor (&sub.odb, base, theirs) <= 0))
        why = " (commits don't follow merge-base)";
    if (!why) {
        const char *newer = bgit_is_ancestor (&sub.odb, ours, theirs) > 0 ? theirs
                            : bgit_is_ancestor (&sub.odb, theirs, ours) > 0 ? ours : NULL;
        if (newer) {
            settled = 1;
            memcpy (sha, newer, 41);
            *note = git_said ("Note: Fast-forwarding submodule %s to %s\n", path, newer);
        } else {
            char merges[32][41];
            FILE *out = open_memstream (&list, &n);
            size_t found = git_submodule_merges (&sub, ours, theirs, merges, 32);
            for (size_t i = 0; i < found && out; i++) {
                struct git_commit commit;
                char id[41], subject[1024] = "";
                git_abbrev (&sub, merges[i], 7, id, sizeof id);
                if (git_commit_read (&sub, merges[i], &commit) == 0) {
                    git_subject (&commit, subject, sizeof subject);
                    git_commit_release (&commit);
                }
                fprintf (out, "    %s %s\n", id, subject);
            }
            if (out) fclose (out);
            why = !found ? "" : found == 1 ? ", but a possible merge resolution exists: " : ", but multiple possible merges exist:\n";
        }
    }
    if (!settled) {
        *note = git_said ("Failed to merge submodule %s%s%s\n", path, why, list ? list : "");
        if (strcmp (why, " (commits not present)") && strcmp (why, " (not checked out)"))
            *advice = git_said ("hint:  - go to submodule (%s), and either merge commit %s\n"
                                "hint:    or update to an existing commit which has merged those changes\n", path, shorter);
        else *advice = git_said ("%s", "");
    }
    free (list);
    if (opened) {
        bgit_odb_release (&sub.odb);
        bgit_repo_release (&sub.repo);
    }
    return settled;
}

/* bgit_merge_trees, with submodules looked into. */
static int
git_merge_trees (git_context *ctx, const char *base_tree, const char *our_tree, const char *their_tree,
                 const char *our_label, const char *their_label, bgit_merge_path **out, size_t *n_out)
{
    /* A driver that failed for the base leaves nothing to go on with. */
    if (git_merge_broke || git_conflict_style (ctx) < 0) return -1;
    git_merging = ctx;
    bgit_merge_submodule = git_submodule_settle;
    int rc = bgit_merge_trees (&ctx->odb, ctx->odb.object_dirs[0], base_tree, our_tree, their_tree,
                               our_label, their_label, out, n_out);
    bgit_merge_submodule = NULL;
    git_merging = NULL;
    bgit_merge_way.base_label = NULL;
    return rc;
}

/* How a person goes on with the submodules that did not settle. */
static void
git_submodule_advise (git_context *ctx, const bgit_merge_path *paths, size_t n)
{
    size_t open = 0;
    for (size_t i = 0; i < n; i++) open += paths[i].advice != NULL;
    if (!open || !git_advice_wanted (ctx, "submoduleMergeConflict")) return;
    fflush (stdout);
    fputs ("hint: Recursive merging with submodules currently only supports trivial cases.\n"
           "hint: Please manually handle the merging of each conflicted submodule.\n"
           "hint: This can be accomplished with the following steps:\n", stderr);
    for (size_t i = 0; i < n; i++) if (paths[i].advice) fputs (paths[i].advice, stderr);
    fputs ("hint:  - come back to superproject and run:\nhint:\nhint:       git add", stderr);
    for (size_t i = 0; i < n; i++) if (paths[i].advice) fprintf (stderr, " %s", paths[i].path);
    fputs ("\nhint:\n"
           "hint:    to record the above merge or update\n"
           "hint:  - resolve any other conflicts in the superproject\n"
           "hint:  - commit the resulting index in the superproject\n"
           "hint:\n"
           "hint: Disable this message with \"git config advice.submoduleMergeConflict false\"\n", stderr);
}

#endif
