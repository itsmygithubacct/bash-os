/* SPDX-License-Identifier: MIT */
/* git-sides.h - files of a merge that is not finished: git checkout and git
   restore with --ours, --theirs, --merge and --conflict. Included by git.c
   only. */
#ifndef BASH_OS_GIT_SIDES_H
#define BASH_OS_GIT_SIDES_H

static int git_conflict_style (git_context *ctx);

struct git_sides {
    int side;                   /* 2 for ours, 3 for theirs, 0 for neither */
    int merge;                  /* the conflict anew */
    int skip;                   /* pass over what is not merged */
    int quiet;                  /* and do not say so */
    const char *style;          /* of --conflict */
};

/* Is W one of the options? Then 1, or a status of 2 and more. */
static int
git_sides_option (struct git_sides *sides, const char *w, int numbers)
{
    if (!strcmp (w, "--ours") || (numbers && !strcmp (w, "-2"))) sides->side = 2;
    else if (!strcmp (w, "--theirs") || (numbers && !strcmp (w, "-3"))) sides->side = 3;
    else if (!strcmp (w, "-m") || !strcmp (w, "--merge")) sides->merge = 1;
    else if (!strncmp (w, "--conflict=", 11)) {
        sides->merge = 1;
        sides->style = w + 11;
        if (!strcmp (w + 11, "merge") || !strcmp (w + 11, "diff3") || !strcmp (w + 11, "zdiff3"))
            return 1;
        fprintf (stderr, "error: unknown conflict style '%s'\n", w + 11);
        return 129;
    }
    else return 0;
    return 1;
}

/* The conflict of PATH anew, from its three sides, as a blob for ENTRY. */
static int
git_sides_merge (git_context *ctx, const bgit_index_entry *const side[4], bgit_index_entry *entry)
{
    unsigned char *data[4] = { NULL, NULL, NULL, NULL };
    size_t len[4] = { 0, 0, 0, 0 };
    enum bgit_type type;
    int rc = 0, binary = 0;
    for (int s = 1; !rc && s < 4; s++) {
        char id[41];
        if (!side[s]) continue;
        bgit_sha_to_hex (side[s]->sha, id);
        rc = bgit_odb_read (&ctx->odb, id, &type, &data[s], &len[s]);
        if (!rc && len[s] && memchr (data[s], 0, len[s] < 8000 ? len[s] : 8000)) binary = 1;
    }
    if (!rc && (binary || !S_ISREG (side[2]->mode) || !S_ISREG (side[3]->mode))) {
        /* No lines to merge: our side stands there. */
        fflush (stdout);
        if (binary) fprintf (stderr, "warning: Cannot merge binary files: %s (ours vs. theirs)\n", entry->path);
    } else if (!rc) {
        bgit_merge_result merged;
        char id[41];
        memset (&merged, 0, sizeof merged);
        bgit_merge_way.base_label = "base";
        rc = bgit_merge_content ((char *) data[1], len[1], (char *) data[2], len[2],
                                 (char *) data[3], len[3], "ours", "theirs", &merged);
        bgit_merge_way.base_label = NULL;
        if (rc >= 0)
            rc = bgit_write_object (ctx->odb.object_dirs[0], "blob", (unsigned char *) merged.text,
                                    merged.len, 1, id) < 0 ||
                 bgit_hex_to_sha (id, entry->sha) < 0 ? -1 : 0;
        free (merged.text);
    }
    for (int s = 1; s < 4; s++) free (data[s]);
    return rc < 0 ? -1 : 0;
}

/* How many files were written with their conflict in them. */
static size_t git_sides_made;

/* Write the files that PATHS name from the index of STATE, and for one that is
   not merged what SIDES says. A file that its side does not have is an error,
   or goes away when that is what GOES asks. Returns 0, or a status. */
static int
git_sides_checkout (git_context *ctx, struct git_state *state, const struct git_sides *sides,
                    const char *const *paths, size_t n_paths, int goes)
{
    size_t n = 0, n_gone = 0;
    int bad = 0;
    git_sides_made = 0;
    bgit_index_entry *view = xmalloc ((state->n_index + 1) * sizeof *view);
    const bgit_index_entry **gone = xmalloc ((state->n_index + 1) * sizeof *gone);
    if (sides->merge && !sides->style && git_conflict_style (ctx) < 0) bad = GIT_EXIT_FATAL;
    if (sides->style)
        bgit_merge_way.style = !strcmp (sides->style, "diff3") ? BGIT_STYLE_DIFF3
                               : *sides->style == 'z' ? BGIT_STYLE_ZDIFF3 : BGIT_STYLE_MERGE;
    /* What the index would be if the conflicts were settled that way. */
    for (size_t i = 0, next; i < state->n_index && bad != GIT_EXIT_FATAL; i = next) {
        const bgit_index_entry *first = &state->index[i], *side[4] = { NULL, NULL, NULL, NULL };
        for (next = i; next < state->n_index && !strcmp (state->index[next].path, first->path); next++)
            side[(state->index[next].flags >> 12) & 3] = &state->index[next];
        const bgit_index_entry *from = side[0];
        if (!from) {
            int named = git_path_named (first->path, paths, (int) n_paths);
            from = sides->side ? side[sides->side] : side[2] && side[3] ? side[2] : NULL;
            if (!named) from = first;
            else if (sides->skip) {
                fflush (stdout);
                if (!sides->quiet)
                    fprintf (stderr, "warning: path '%s' is unmerged\n", first->path);
                from = first;
            } else if (!from && sides->side && goes) {
                gone[n_gone++] = first;
                from = first;
            } else if (!from) {
                fflush (stdout);
                if (sides->side)
                    fprintf (stderr, "error: path '%s' does not have %s version\n", first->path,
                             sides->side == 2 ? "our" : "their");
                else fprintf (stderr, "error: path '%s' does not have all necessary versions\n",
                              first->path);
                bad = 1;
                continue;
            }
            /* Passed over, or taken away below: marked as nothing to write. */
            if (sides->skip || (n_gone && gone[n_gone - 1] == first)) named = 0;
            view[n] = *from;
            view[n].flags &= (uint16_t) ~0x3000;
            view[n].flags2 = named ? 0 : BGIT_SKIP_WORKTREE;
        } else view[n] = *from;
        if (!(view[n].path = strdup (first->path))) bad = GIT_EXIT_FATAL;
        else n++;
        if (!bad && !side[0] && view[n - 1].flags2 != BGIT_SKIP_WORKTREE && sides->merge) {
            if (git_sides_merge (ctx, side, &view[n - 1]) < 0)
                bad = git_fatal ("path '%s': cannot merge", first->path);
            else git_sides_made++;
        }
    }
    /* A path that names nothing but what was passed over is no mistake. */
    const char **left = xmalloc ((n_paths + 1) * sizeof *left);
    const char *const *given = bgit_checkout_given;
    const char **left_given = xmalloc ((n_paths + 1) * sizeof *left_given);
    size_t n_left = 0, n_named = 0, n_took = 0;
    for (size_t p = 0; p < n_paths; p++) {
        int passed = 0, found = 0;
        /* What only leaves out goes along, but not alone: it would be about all. */
        if (*paths[p] == GIT_SPEC_MAGIC && paths[p][1] == '!') {
            left[n_left] = paths[p];
            left_given[n_left++] = given ? given[p] : paths[p];
            continue;
        }
        n_named++;
        for (size_t i = 0; i < n; i++)
            if (git_path_named (view[i].path, &paths[p], 1) &&
                git_path_named (view[i].path, paths, (int) n_paths)) {
                size_t k = 0;
                while (k < state->n_index && strcmp (state->index[k].path, view[i].path)) k++;
                if (((state->index[k].flags >> 12) & 3) && view[i].flags2 == BGIT_SKIP_WORKTREE) passed = 1;
                else if (!(view[i].flags2 & BGIT_SKIP_WORKTREE)) found = 1;
            }
        if (passed && !found) continue;
        n_took++;
        left[n_left] = paths[p];
        left_given[n_left++] = given ? given[p] : paths[p];
    }
    if (n_named && !n_took) n_left = 0;
    if (!bad && n_left) {
        bgit_checkout_given = left_given;
        /* A side that stands there already counts as well. */
        size_t there = 0;
        for (size_t i = 0, k = 0; i < n; i++) {
            char full[4200];
            struct stat st;
            while (strcmp (state->index[k].path, view[i].path)) k++;
            if (!((state->index[k].flags >> 12) & 3) || (view[i].flags2 & BGIT_SKIP_WORKTREE)) continue;
            snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, view[i].path);
            there += lstat (full, &st) == 0 && !S_ISDIR (st.st_mode) &&
                     bgit_worktree_matches (&ctx->odb, full, &view[i], &st);
        }
        int rc = bgit_checkout_paths (&ctx->repo, &ctx->odb, NULL, &view, &n, left, n_left, 0, 1);
        bgit_checkout_count += there;
        bgit_checkout_given = given;
        if (rc < 0) bad = rc == -2 ? 1 : GIT_EXIT_FATAL;
    } else if (!bad) bgit_checkout_count = 0;
    for (size_t i = 0; !bad && i < n_gone; i++)
        bgit_checkout_remove_entry (&ctx->repo, gone[i]->path, gone[i]->mode);
    /* What is merged is known to be as it stands there now. */
    for (size_t i = 0, k = 0; !bad && i < n; i++) {
        while (k < state->n_index && strcmp (state->index[k].path, view[i].path) < 0) k++;
        if (k == state->n_index || strcmp (state->index[k].path, view[i].path) ||
            ((state->index[k].flags >> 12) & 3))
            continue;
        char *path = state->index[k].path;
        state->index[k] = view[i];
        state->index[k].path = path;
    }
    free (left);
    free (left_given);
    free (gone);
    bgit_index_free_entries (view, n);
    return bad;
}
#endif
