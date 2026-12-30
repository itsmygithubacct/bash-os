/* SPDX-License-Identifier: MIT */
/* common/git/git-merge.h — `git merge`: join another line of history to this one.
 *
 * Written from the manual and from what Debian's git does. It is part of
 * git.c, which includes it once.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

struct git_merge_how {
    const char *unknown;        /* an -X option that there is not */
    const char *strategy;       /* "ort", or "recursive", which is the same; or "ours" */
    int quiet, stat, log;       /* LOG: how many subjects the message lists */
    int commit, squash;
    int ff;                     /* 0 never, 1 where it can be, 2 nothing else */
    int unrelated, signoff, edit, message, autostash;
    int unverified;             /* run no hook that may refuse */
};

/* Run git log with ARGS into FILE; -2, with errno, when it cannot be written. */
static int
git_merge_log (git_context *ctx, FILE *file, const char *const *args, int n)
{
    WORD_LIST *words = NULL;
    while (n-- > 0) words = make_word_list (make_word ((char *) args[n]), words);
    fflush (stdout);
    if (fflush (file)) {
        int cause = errno;
        dispose_words (words);
        errno = cause;
        return -2;
    }
    int held = fcntl (STDOUT_FILENO, F_DUPFD_CLOEXEC, 10);
    int rc = held < 0 || dup2 (fileno (file), STDOUT_FILENO) < 0 ? -1
             : git_cmd_log (ctx, words);
    errno = 0;
    int bad = fflush (stdout) || ferror (stdout), why = errno ? errno : EIO;
    if (bad) clearerr (stdout);
    if (held >= 0) {
        dup2 (held, STDOUT_FILENO);
        close (held);
    }
    dispose_words (words);
    fseek (file, 0, SEEK_END);
    errno = why;
    return bad ? -2 : rc ? -1 : 0;
}

/* The message of a squash: every commit that went into it. */
static int
git_merge_squash_message (git_context *ctx, const char *head, const char *theirs)
{
    char path[4096], range[100];
    if (git_state_file (ctx, "SQUASH_MSG", path, sizeof path) < 0) return -1;
    FILE *file = fopen (path, "w");
    if (!file) git_unwritten (path, errno);
    fputs ("Squashed commit of the following:\n\n", file);
    snprintf (range, sizeof range, "%s..%s", head, theirs);
    const char *args[] = { "--no-merges", "--no-decorate", "--no-color",
                           "--pretty=medium", range };
    int rc = git_merge_log (ctx, file, args, 5), why = errno;
    if (fclose (file) && rc != -2) {
        why = errno;
        rc = -2;
    }
    if (rc == -2) {
        /* Half a message would be taken for all of it. */
        unlink (path);
        git_unwritten (path, why);
    }
    return rc ? -1 : 0;
}

/* --log: the subjects of what is merged, below the message. */
static int
git_merge_subjects (git_context *ctx, struct git_text *text, const char *name,
                    const char *head, const char *theirs, int limit)
{
    FILE *file = tmpfile ();
    if (!file) return -1;
    char range[100], line[4096];
    snprintf (range, sizeof range, "%s..%s", head, theirs);
    const char *args[] = { "--no-merges", "--no-decorate", "--no-color",
                           "--pretty=tformat:%s", range };
    int rc = git_merge_log (ctx, file, args, 5), n = 0;
    rewind (file);
    while (bgit_fgets (line, sizeof line, file)) n++;
    if (n > limit) git_text_printf (text, "\n* %s: (%d commits)\n", name, n);
    else if (n) git_text_printf (text, "\n* %s:\n", name);
    rewind (file);
    for (int i = 0; i < limit && bgit_fgets (line, sizeof line, file); i++)
        git_text_printf (text, "  %s", line);
    if (n > limit) git_text_put (text, "  ...\n");
    fclose (file);
    return rc;
}

/* What the branch follows, by its whole name. */
static char *
git_merge_default (git_context *ctx, const struct git_state *state)
{
    char key[4200], id[41], *ref = NULL;
    const char *branch = state->branch ? state->branch + 11 : NULL;
    if (branch) snprintf (key, sizeof key, "branch.%s.remote", branch);
    if (!branch || !bgit_config_get (&ctx->cfg, key)) {
        git_fatal ("No remote for the current branch.");
        return NULL;
    }
    snprintf (key, sizeof key, "%s@{upstream}", branch);
    if (git_resolve (ctx, key, id, &ref) < 0 || !ref) {
        free (ref);
        git_fatal ("No default upstream defined for the current branch.");
        return NULL;
    }
    return ref;
}

/* Leave the merge to be concluded by hand. */
static void
git_merge_leave (git_context *ctx, const char *theirs, const char *text, int no_ff,
                 const bgit_merge_path *paths, size_t n)
{
    char id[50];
    struct git_text message = { NULL, 0, 0 };
    git_text_put (&message, text);
    if (paths) {
        git_text_put (&message, "\n# Conflicts:\n");
        for (size_t i = 0; i < n; i++)
            if (paths[i].kind != BGIT_MERGE_CLEAN && paths[i].kind != BGIT_MERGE_AUTO)
                git_text_printf (&message, "#\t%s\n", paths[i].path);
    }
    if (theirs) {
        snprintf (id, sizeof id, "%s\n", theirs);
        git_write_state_file (ctx, "MERGE_HEAD", id);
        git_write_state_file (ctx, "MERGE_MODE", no_ff ? "no-ff" : "");
    }
    git_write_state_file (ctx, "MERGE_MSG", message.s);
    free (message.s);
}

/* Tell the hook that waits for merges, and whether nothing was committed. */
static void
git_merge_done (git_context *ctx, int squash)
{
    const char *args[2] = { squash ? "1" : "0", NULL };
    git_index_drop ();
    git_run_hook (ctx, "post-merge", args, NULL, 0, NULL);
}

/* A hook or an empty message stands in the way of the commit. */
static int
git_merge_refused (void)
{
    fflush (stdout);
    fprintf (stderr, "Not committing merge; use 'git commit' to complete the merge.\n");
    return 1;
}

/* Write the commit with both parents and move the branch there. */
static int
git_merge_commit (git_context *ctx, struct git_state *state,
                  const struct git_merge_how *how, const char *theirs, const char *label,
                  struct git_text *text)
{
    char tree[41], commit[41], author[GIT_WHO_SIZE], committer[GIT_WHO_SIZE];
    /* What a hook stages is not part of the merge: it waits for the next commit. */
    if (bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], state->index, state->n_index,
                         tree) < 0)
        return GIT_EXIT_FATAL;
    git_hook_ran = 0;
    if (!how->unverified && git_hook_there (ctx, "pre-merge-commit")) {
        if (git_commit_hook (ctx, "pre-merge-commit", NULL, NULL, !how->edit)) {
            git_merge_leave (ctx, theirs, text->s, how->ff == 0 || !strcmp (how->strategy, "ours"), NULL, 0);
            return git_merge_refused ();
        }
    }
    int trouble = git_identities (ctx, author, sizeof author, committer, sizeof committer);
    if (trouble) return trouble;
    if (how->signoff) {
        size_t len = text->n;
        char *signed_off = git_message_signoff (text->s, &len, committer);
        if (!signed_off) return GIT_EXIT_FATAL;
        text->s = signed_off;
        text->n = strlen (signed_off);
        text->cap = text->n + 1;
    }
    int asked = git_hook_there (ctx, "prepare-commit-msg") ||
                (!how->unverified && git_hook_there (ctx, "commit-msg"));
    if (how->edit || asked) {
        /* The editor starts with what the merge would have said by itself. */
        char path[4096];
        size_t len = 0;
        git_merge_leave (ctx, theirs, text->s, how->ff == 0 || !strcmp (how->strategy, "ours"), NULL, 0);
        snprintf (path, sizeof path, "%s/MERGE_MSG", ctx->repo.git_dir);
        FILE *out = how->edit ? fopen (path, "a") : NULL;
        if (how->edit && !out) return git_fatal ("could not write '%s'", path);
        if (out) {
            fprintf (out, "%s Please enter a commit message to explain why this merge is "
                          "necessary,\n%s especially if it merges an updated upstream into a "
                          "topic branch.\n%s\n%s Lines starting with '%s' will be ignored, and "
                          "an empty message aborts\n%s the commit.\n", git_comment, git_comment,
                     git_comment, git_comment, git_comment, git_comment);
            fclose (out);
        } else if (!how->signoff && text->n && text->s[text->n - 1] == '\n' &&
                   git_message_put (ctx, "MERGE_MSG", text->s, text->n - 1) < 0)
            return GIT_EXIT_FATAL;
        if (git_commit_hook (ctx, "prepare-commit-msg", "MERGE_MSG", "merge", !how->edit))
            return git_merge_refused ();
        if (how->edit && git_edit_file (ctx, path, 0) < 0) return GIT_EXIT_FATAL;
        if (!how->unverified &&
            git_commit_hook (ctx, "commit-msg", "MERGE_MSG", NULL, !how->edit))
            return git_merge_refused ();
        char *edited = how->edit ? git_message_body (path, &len)
                                 : access (path, R_OK) < 0 ? NULL : git_message_get (ctx, "MERGE_MSG", &len);
        if (!edited)
            return git_fatal ("Could not read from '%s': %s", ".git/MERGE_MSG", strerror (errno));
        if (!how->edit) len = git_message_clean (edited, len, 0);
        if (!len) {
            free (edited);
            fflush (stdout);
            fprintf (stderr, "error: Empty commit message.\n");
            return git_merge_refused ();
        }
        free (text->s);
        text->s = edited;
        text->n = len;
        text->cap = len + 1;
    }
    if (git_hook_ran &&
        !git_head_stands (ctx, state, "fatal: update_ref failed for ref 'HEAD': "))
        return GIT_EXIT_FATAL;
    char *body = NULL;
    size_t body_len = 0;
    FILE *builder = open_memstream (&body, &body_len);
    if (!builder) return GIT_EXIT_FATAL;
    fprintf (builder, "tree %s\nparent %s\nparent %s\nauthor %s\ncommitter %s\n\n%s", tree,
             state->head, theirs, author, committer, text->s);
    if (text->n && text->s[text->n - 1] != '\n') fputc ('\n', builder);
    fclose (builder);
    int rc = git_write_commit (ctx, body, body_len, commit);
    free (body);
    if (rc < 0) return GIT_EXIT_FATAL;
    char reflog[1200];
    snprintf (reflog, sizeof reflog, "%s: Merge made by the '%s' strategy.", git_merge_action (label),
              how->strategy);
    bgit_ref_says = "fatal: update_ref failed for ref 'HEAD': ";
    if (bgit_ref_update (&ctx->repo, state->branch ? state->branch : "HEAD", commit,
                         state->head, reflog) < 0)
        return GIT_EXIT_FATAL;
    if (state->branch) bgit_reflog_append (&ctx->repo, "HEAD", state->head, commit, reflog);
    if (!how->quiet) {
        printf ("Merge made by the '%s' strategy.\n", how->strategy);
        if (how->stat) git_merge_summary (ctx, state->head_tree, tree);
    }
    /* To the hook the merge is still going on. */
    if (!how->edit && !asked && git_hook_there (ctx, "post-merge"))
        git_merge_leave (ctx, theirs, text->s, how->ff == 0 || !strcmp (how->strategy, "ours"),
                         NULL, 0);
    git_merge_done (ctx, 0);
    static const char *const over[] = { "MERGE_HEAD", "MERGE_MODE", "MERGE_MSG", "AUTO_MERGE" };
    for (int i = 0; i < 4; i++) git_remove_state_file (ctx, over[i]);
    return 0;
}

/* Catch up with THEIRS, which already holds all there is here. */
static int
git_merge_forward (git_context *ctx, struct git_state *state,
                   const struct git_merge_how *how, const char *theirs, const char *tree,
                   const char *label)
{
    char old_short[41], new_short[41], reflog[1200];
    git_abbrev (ctx, state->head, GIT_ABBREV, old_short, sizeof old_short);
    git_abbrev (ctx, theirs, GIT_ABBREV, new_short, sizeof new_short);
    if (!how->quiet) printf ("Updating %s..%s\n", old_short, new_short);
    git_index_locks = 1;
    git_index_take (ctx);
    if (git_index_moved (ctx)) return GIT_EXIT_FATAL;
    if (how->autostash && git_autostash_begin (ctx, state, "MERGE_AUTOSTASH") < 0)
        return GIT_EXIT_FATAL;
    int rc = git_move_to (ctx, state, tree, "merge");
    if (rc > 0) return 1;
    if (rc < 0 || git_index_store (ctx, state->index, state->n_index) < 0)
        return GIT_EXIT_FATAL;
    const char *ignored = how->message ? " (no commit created; -m option ignored)" : "";
    if (!how->quiet) printf ("Fast-forward%s\n", ignored);
    if (how->squash) {
        printf ("Squash commit -- not updating HEAD\n");
        fflush (stdout);
        if (git_merge_squash_message (ctx, state->head, theirs) < 0) return GIT_EXIT_FATAL;
    } else {
        snprintf (reflog, sizeof reflog, "%s: Fast-forward%s", git_merge_action (label), ignored);
        if (bgit_ref_update (&ctx->repo, state->branch ? state->branch : "HEAD", theirs,
                             state->head, reflog) < 0)
            return GIT_EXIT_FATAL;
        if (state->branch)
            bgit_reflog_append (&ctx->repo, "HEAD", state->head, theirs, reflog);
    }
    if (!how->quiet && how->stat) git_merge_summary (ctx, state->head_tree, tree);
    git_merge_done (ctx, how->squash);
    return 0;
}

/* The first commit of a branch is simply taken over. */
static int
git_merge_first (git_context *ctx, struct git_state *state, const char *theirs,
                 const char *tree)
{
    git_index_locks = 1;
    git_index_take (ctx);
    if (git_index_moved (ctx)) return GIT_EXIT_FATAL;
    int rc = git_move_to (ctx, state, tree, "merge");
    if (rc > 0) return GIT_EXIT_FATAL;
    if (rc < 0 || git_index_store (ctx, state->index, state->n_index) < 0 ||
        bgit_ref_update (&ctx->repo, state->branch ? state->branch : "HEAD", theirs, NULL,
                         "initial pull") < 0)
        return GIT_EXIT_FATAL;
    if (state->branch)
        bgit_reflog_append (&ctx->repo, "HEAD", NULL, theirs, "initial pull");
    return 0;
}

/* After a merge that was refused for what is staged Git puts that back, and a
   new file that is staged but gone from the folder is there again. */
static void
git_merge_put_back (git_context *ctx, struct git_state *state)
{
    char tree[41], sha[41];
    if (bgit_commit_tree (&ctx->odb, state->head, tree) < 0) return;
    for (size_t i = 0; i < state->n_index; i++) {
        bgit_index_entry *entry = &state->index[i];
        char full[4096];
        struct stat st;
        if (snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, entry->path) >= (int) sizeof full ||
            lstat (full, &st) == 0 || errno != ENOENT ||
            (entry->flags & 0x3000) || (entry->flags2 & 0x6000) || entry->mode == 0160000 ||
            bgit_tree_find (&ctx->odb, tree, entry->path, sha, NULL) == 0)
            continue;
        bgit_checkout_entry (&ctx->repo, &ctx->odb, entry, NULL);
    }
}

/* After a merge that could not begin git takes the changed files back out of a
   stash, which is a merge as well. */
static int git_files_tree (git_context *ctx, struct git_state *state, char out[41]);
static void
git_merge_restored (git_context *ctx, struct git_state *state)
{
    char tree[41];
    if (git_files_tree (ctx, state, tree) == 0) git_auto_merge_is (ctx, tree);
}

/* A merge is left for a commit of the user's. */
static int git_merge_waits;

/* The status of a merge that could not be made. */
static int
git_merge_gave_up (const char *strategy)
{
    if (!git_merge_broke) return GIT_EXIT_FATAL;
    fflush (stdout);
    fprintf (stderr, "Merge with strategy %s failed.\n", strategy);
    return 2;
}

static int
git_merge_join (git_context *ctx, struct git_state *state, const struct git_merge_how *how,
                const char *name, const char *theirs, const char *label,
                struct git_text *text)
{
    char (*bases)[41] = NULL, base_tree[41] = "", tree[41], reflog[1200];
    size_t n_bases = 0;
    const char *twos[1] = { theirs };
    if (bgit_commit_tree (&ctx->odb, theirs, tree) < 0) return GIT_EXIT_FATAL;
    if (!state->have_head) {
        if (how->squash) return git_fatal ("Squash commit into empty head not supported yet");
        if (how->ff == 0) return git_fatal ("Non-fast-forward commit does not make sense "
                                            "into an empty head");
        return git_merge_first (ctx, state, theirs, tree);
    }
    if (git_orig_head (ctx, state->head) < 0) return GIT_EXIT_FATAL;
    if (bgit_merge_bases_many (&ctx->odb, state->head, twos, 1, &bases, &n_bases) < 0)
        return GIT_EXIT_FATAL;
    if (!n_bases && !how->unrelated) {
        free (bases);
        return git_fatal ("refusing to merge unrelated histories");
    }
    if (n_bases && !strcmp (bases[0], theirs)) {
        free (bases);
        git_remove_state_file (ctx, "MERGE_MSG");
        if (!how->quiet)
            printf ("Already up to date.%s\n", how->squash ? " (nothing to squash)" : "");
        return 0;
    }
    int ours = !strcmp (how->strategy, "ours");
    if (n_bases && !strcmp (bases[0], state->head) && how->ff && !ours) {
        free (bases);
        return git_merge_forward (ctx, state, how, theirs, tree, label);
    }
    if (how->ff == 2 && !ours) {
        free (bases);
        if (bgit_config_bool (&ctx->cfg, "advice.diverging", 1)) {
            fflush (stdout);
            fputs ("hint: Diverging branches can't be fast-forwarded, you need to either:\n"
                   "hint:\nhint: \tgit merge --no-ff\nhint:\nhint: or:\nhint:\n"
                   "hint: \tgit rebase\nhint:\nhint: Disable this message with "
                   "\"git config advice.diverging false\"\n", stderr);
        }
        return git_fatal ("Not possible to fast-forward, aborting.");
    }
    /* Two branches that have merged each other have more than one base, and
       neither on its own is what the merge should be held against. */
    if (how->unknown && !ours) {
        free (bases);
        return git_fatal ("unknown strategy option: -X%s", how->unknown);
    }
    git_index_locks = 1;
    git_index_take (ctx);
    if (git_index_moved (ctx)) return GIT_EXIT_FATAL;
    char base_name[41];
    const char *base_label = git_base_label (ctx, bases, n_bases, base_name);
    int rc = n_bases && !ours ? git_base_tree (ctx, bases, n_bases, base_tree) : 0;
    free (bases);
    if (rc < 0) return git_merge_gave_up (how->strategy);

    if (how->autostash && git_autostash_begin (ctx, state, "MERGE_AUTOSTASH") < 0)
        return GIT_EXIT_FATAL;

    /* What is staged is no part of either side, and a merge commit made from
       the index would have it. */
    int staged = 0;
    char *names = git_staged_names (ctx, state, &staged);
    if (staged) {
        fflush (stdout);
        if (!ours && names)
            fprintf (stderr, "error: Your local changes to the following files would "
                             "be overwritten by merge:\n  %s\n", names);
        fprintf (stderr, "Merge with strategy %s failed.\n", how->strategy);
        free (names);
        git_merge_put_back (ctx, state);
        git_forget_operation (ctx);
        git_merge_restored (ctx, state);
        snprintf (reflog, sizeof reflog, "%s: updating HEAD", git_merge_action (label));
        bgit_reflog_append (&ctx->repo, "HEAD", state->head, state->head, reflog);
        return 2;
    }

    const char *marked = git_index_marked (state);
    if (marked) {
        fflush (stdout);
        fprintf (stderr, "error: Entry '%s' not uptodate. Cannot merge.\n"
                         "Cannot save the current worktree state\n", marked);
        return git_fatal ("stash failed");
    }

    bgit_merge_path *paths = NULL;
    size_t n_paths = 0;
    int conflicts = 0;
    if (!ours) {
        bgit_merge_way.base_label = base_label;
        if (git_merge_trees (ctx, *base_tree ? base_tree : NULL, state->head_tree, tree, "HEAD",
                              name, &paths, &n_paths) < 0)
            return git_merge_gave_up (how->strategy);
        if (git_merge_safe (ctx, state, paths, n_paths) < 0) {
            bgit_merge_paths_free (paths, n_paths);
            git_merge_restored (ctx, state);
            fprintf (stderr, "Merge with strategy %s failed.\n", how->strategy);
            return 2;
        }
        conflicts = git_merge_report (ctx, stdout, paths, n_paths);
        if (git_merge_apply (ctx, state, paths, n_paths) < 0) {
            bgit_merge_paths_free (paths, n_paths);
            return GIT_EXIT_FATAL;
        }
        git_auto_merge (ctx, how->strategy, paths, n_paths);
    }
    int status = 0;
    if (!conflicts && how->commit && !how->squash) {
        status = git_merge_commit (ctx, state, how, theirs, label, text);
        /* It is merged here already: the next commit has to know of what. */
        if (status > 1) git_merge_leave (ctx, theirs, text->s, how->ff == 0, NULL, 0);
    } else {
        git_merge_waits = 1;
        if (!conflicts && !how->squash) {
            fflush (stdout);
            fprintf (stderr, "Automatic merge went well; stopped before committing as "
                             "requested\n");
        }
        if (how->squash) {
            if (git_merge_squash_message (ctx, state->head, theirs) < 0)
                status = GIT_EXIT_FATAL;
            printf ("Squash commit -- not updating HEAD\n");
            if (conflicts) git_merge_leave (ctx, NULL, "", 0, paths, n_paths);
            git_merge_done (ctx, 1);
            if (!conflicts) {
                fprintf (stderr, "Automatic merge went well; stopped before committing as "
                                 "requested\n");
            }
        } else
            git_merge_leave (ctx, theirs, text->s, how->ff == 0 || ours,
                             conflicts ? paths : NULL, n_paths);
        if (conflicts) {
            printf ("Automatic merge failed; fix conflicts and then commit the result.\n");
            status = status ? status : 1;
        }
        char held[4096];
        if (git_autostash_path (ctx, "MERGE_AUTOSTASH", held, sizeof held) == 0 &&
            access (held, F_OK) == 0)
            printf ("When finished, apply stashed changes with `git stash pop`\n");
    }
    bgit_merge_paths_free (paths, n_paths);
    return status;
}

/* --abort, --quit and --continue. */
static int
git_merge_going (git_context *ctx, const char *verb)
{
    git_index_locks = 1;
    int status = 0;
    if (!strcmp (verb, "--quit")) {
        git_forget_operation (ctx);
        return 0;
    }
    /* Of one without a whole id commit says that it is damaged. */
    if (!git_merge_going_on (ctx))
        return git_fatal (!strcmp (verb, "--abort")
                          ? "There is no merge to abort (MERGE_HEAD missing)."
                          : "There is no merge in progress (MERGE_HEAD missing).");
    if (!strcmp (verb, "--continue")) return git_cmd_commit (ctx, NULL);
    struct git_state state;
    if (git_state_load (ctx, &state) < 0) return GIT_EXIT_FATAL;
    /* git aborts a merge by a reset to HEAD that keeps what was not part of
       it, and the reflog says so. */
    if (git_abort_reset (ctx, &state, state.head_tree, "merge", state.head))
        status = git_fatal ("Could not reset index file to revision 'HEAD'.");
    else {
        bgit_reflog_append (&ctx->repo, "HEAD", state.head, state.head,
                            git_reset_action ("reset: moving to HEAD"));
        git_autostash_kept = 1;
        git_forget_operation (ctx);
        git_autostash_kept = 0;
    }
    git_state_release (&state);
    if (!status) git_autostash_end (ctx, "MERGE_AUTOSTASH", 1);
    return status;
}

static int
git_cmd_merge (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git merge [-n] [--stat] [--log[=<n>]] [--no-commit] [--squash] "
                        "[--no-ff | --ff-only] [-e | --no-edit] [-s <strategy>] "
                        "[-X (ours | theirs)] [--allow-unrelated-histories] [--signoff] "
                        "[--autostash] [-q] [-m <message>] [-F <file>] [--into-name <branch>] [<commit>]\n"
                        "   or: git merge --abort | --continue | --quit";
    struct git_merge_how how = { .strategy = "ort", .stat = -1, .log = -1, .commit = 1,
                                 .ff = -1, .autostash = -1 };
    const char *going = NULL, *names[git_words (args)], *file = NULL, *into = NULL;
    int n_names = 0, no_more = 0, committing = 0, messages = 0;
    struct git_text text = { NULL, 0, 0 };
    git_strategy_usual ();

    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word, *value;
        if (no_more || w[0] != '-' || !w[1]) names[n_names++] = w;
        else if (!strcmp (w, "--")) no_more = 1;
        else if ((value = git_option_value (&p, "-m", "--message"))) {
            if (messages++) git_text_put (&text, "\n");
            git_text_put (&text, value);
            if (!text.n || text.s[text.n - 1] != '\n') git_text_put (&text, "\n");
        }
        else if ((value = git_option_value (&p, "-F", "--file"))) file = value;
        else if ((value = git_option_value (&p, "-s", "--strategy"))) how.strategy = value;
        else if ((value = git_option_value (&p, "-X", "--strategy-option"))) {
            if (git_strategy_option (value) < 0) how.unknown = value;
        }
        else if ((value = git_option_value (&p, NULL, "--into-name"))) into = value;
        else if (!strcmp (w, "--no-ff")) how.ff = 0;
        else if (!strcmp (w, "--ff")) how.ff = 1;
        else if (!strcmp (w, "--ff-only")) how.ff = 2;
        else if (!strcmp (w, "--commit")) how.commit = committing = 1;
        else if (!strcmp (w, "--no-commit")) how.commit = committing = 0;
        else if (!strcmp (w, "--squash")) how.squash = 1;
        else if (!strcmp (w, "--no-squash")) how.squash = 0;
        else if (!strcmp (w, "--abort") || !strcmp (w, "--quit") ||
                 !strcmp (w, "--continue")) going = w;
        else if (!strcmp (w, "-q") || !strcmp (w, "--quiet")) how.quiet = 1;
        else if (!strcmp (w, "-v") || !strcmp (w, "--verbose") ||
                 !strcmp (w, "--no-quiet")) how.quiet = 0;
        else if (!strcmp (w, "-n") || !strcmp (w, "--no-stat") ||
                 !strcmp (w, "--no-summary")) how.stat = 0;
        else if (!strcmp (w, "--stat") || !strcmp (w, "--summary")) how.stat = 1;
        else if (!strcmp (w, "--log")) how.log = 20;
        else if (!strncmp (w, "--log=", 6) && git_all_digits (w + 6)) how.log = atoi (w + 6);
        else if (!strcmp (w, "--no-log")) how.log = 0;
        else if (!strcmp (w, "--autostash")) how.autostash = 1;
        else if (!strcmp (w, "--no-autostash")) how.autostash = 0;
        else if (!strcmp (w, "--signoff")) how.signoff = 1;
        else if (!strcmp (w, "--no-signoff")) how.signoff = 0;
        else if (!strcmp (w, "--allow-unrelated-histories")) how.unrelated = 1;
        else if (!strcmp (w, "--no-allow-unrelated-histories")) how.unrelated = 0;
        /* A merge that settles is committed without asking, as git's is when
           it is not asked; -e says to write the message after all. */
        else if (!strcmp (w, "--no-edit")) how.edit = 0;
        else if (!strcmp (w, "-e") || !strcmp (w, "--edit")) how.edit = 1;
        else if (!strcmp (w, "--no-verify")) how.unverified = 1;
        else if (!strcmp (w, "--verify")) how.unverified = 0;
        else if (!strcmp (w, "--progress") || !strcmp (w, "--no-progress") ||
                 !strcmp (w, "--no-gpg-sign") ||
                 !strcmp (w, "--rerere-autoupdate") || !strcmp (w, "--overwrite-ignore") ||
                 !strcmp (w, "--no-rerere-autoupdate") ||
                 !strcmp (w, "--no-verify-signatures") || !strcmp (w, "--cleanup=strip") ||
                 !strcmp (w, "--cleanup=whitespace") || !strcmp (w, "--cleanup=default")) ;
        else {
            free (text.s);
            return git_usage (usage);
        }
    }
    int status = 0;
    char *followed = NULL, *body = NULL;
    size_t body_len = 0;
    if (going && n_names) {
        git_fatal ("%s expects no arguments", going);
        free (text.s);
        return 129;
    }
    if (how.squash && how.ff == 0)
        status = git_fatal ("options '--squash' and '--no-ff.' cannot be used together");
    else if (how.squash && committing)
        status = git_fatal ("options '--squash' and '--commit.' cannot be used together");
    else if (git_context_open (ctx) != 0) status = GIT_EXIT_FATAL;
    else if (!ctx->repo.work_tree)
        status = git_fatal ("this operation must be run in a work tree");
    if (status || going) {
        free (text.s);
        return status ? status : git_merge_going (ctx, going);
    }
    if (strcmp (how.strategy, "ort") && strcmp (how.strategy, "recursive") &&
        strcmp (how.strategy, "ours")) {
        free (text.s);
        fflush (stdout);
        fprintf (stderr, "Could not find merge strategy '%s'.\n"
                         "Available strategies are: ort ours recursive.\n", how.strategy);
        return 1;
    }
    if (file) {
        if (access (file, R_OK) < 0 ||
            bgit_slurp_file (file, (unsigned char **) &body, &body_len) < 0) {
            free (text.s);
            fflush (stdout);
            fprintf (stderr, "error: could not read file '%s'\n", file);
            return 129;
        }
        if (messages++) git_text_put (&text, "\n");
        git_text_add (&text, body, body_len);
        free (body);
    }
    if (how.ff < 0) {
        const char *ff = bgit_config_get (&ctx->cfg, "merge.ff");
        how.ff = !ff ? 1 : !strcmp (ff, "only") ? 2
                 : bgit_config_bool (&ctx->cfg, "merge.ff", 1);
    }
    if (how.autostash < 0) how.autostash = bgit_config_bool (&ctx->cfg, "merge.autoStash", 0);
    if (how.stat < 0)
        how.stat = bgit_config_bool (&ctx->cfg, bgit_config_get (&ctx->cfg, "merge.stat")
                                     ? "merge.stat" : "merge.diffstat", 1);
    if (how.log < 0) {
        const char *log = bgit_config_get (&ctx->cfg, "merge.log");
        how.log = !log ? 0 : git_all_digits (log) ? atoi (log)
                  : bgit_config_bool (&ctx->cfg, "merge.log", 0) ? 20 : 0;
    }

    how.message = messages;
    /* Whether there is anything to write is not known yet. */
    git_index_locks = 0;
    struct git_state state;
    if (git_state_load (ctx, &state) < 0) { free (text.s); return GIT_EXIT_FATAL; }
    char id[41], theirs[41], label[1024], subject[4200];
    const char *name = n_names ? names[0] : NULL;
    if (git_index_unmerged (&state)) {
        git_unmerged_error ("Merging");
        status = git_fatal ("Exiting because of an unresolved conflict.");
    } else if (git_merge_going_on (ctx))
        status = git_fatal ("You have not concluded your merge (MERGE_HEAD exists).\n"
                            "Please, commit your changes before you merge.");
    else if (git_read_state_id (ctx, "CHERRY_PICK_HEAD", id))
        status = git_fatal ("You have not concluded your cherry-pick (CHERRY_PICK_HEAD "
                            "exists).\nPlease, commit your changes before you merge.");
    else if (!name && !(name = followed = git_merge_default (ctx, &state)))
        status = GIT_EXIT_FATAL;
    else if (!state.have_head && n_names > 1)
        status = git_fatal ("Can merge only exactly one commit into empty head");
    git_resolve_quiet = 1;
    for (int i = 0; !status && (!i || i < n_names); i++) {
        const char *word = i ? names[i] : name;
        enum bgit_type type;
        if (git_resolve (ctx, word, id, NULL) == 0 &&
            bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, theirs) == 0) continue;
        fflush (stdout);
        if (git_resolve (ctx, word, id, NULL) == 0 &&
            bgit_object_type (&ctx->odb, id, &type) == 0)
            fprintf (stderr, "error: %s: expected commit type, but the object dereferences "
                             "to %s type\n", word, bgit_type_name (type));
        fprintf (stderr, "merge: %s - not something we can merge\n", word);
        status = 1;
    }
    git_resolve_quiet = 0;
    if (!status && n_names > 1)
        status = git_fatal ("this build's git merge takes one commit");
    if (!status) {
        git_merge_label (ctx, name, label, sizeof label, subject, sizeof subject,
                         into ? into : state.branch ? state.branch : "HEAD");
        /* The reflog and the conflict markers have the name as it was given, and
           for what was fetched its id. */
        char fetched[41];
        const char *shown = !strcmp (name, "FETCH_HEAD") &&
                            git_resolve (ctx, name, fetched, NULL) == 0 ? fetched : name;
        git_hook_action = git_merge_action (shown);
        if (!messages) {
            git_text_printf (&text, "%s\n", subject);
            char tagged[41];
            enum bgit_type type;
            unsigned char *data = NULL;
            size_t len = 0;
            if (git_resolve (ctx, name, tagged, NULL) == 0 && strcmp (tagged, theirs) &&
                bgit_odb_read (&ctx->odb, tagged, &type, &data, &len) == 0) {
                /* What an annotated tag says goes into the message. */
                char *said = NULL;
                if (type == BGIT_TAG && (said = malloc (len + 1))) {
                    memcpy (said, data, len);
                    said[len] = '\0';
                    char *from = strstr (said, "\n\n");
                    char *end = from ? strstr (from, "\n-----BEGIN ") : NULL;
                    if (end) end[1] = '\0';
                    if (from && from[2]) git_text_printf (&text, "\n%s", from + 2);
                }
                free (said);
                free (data);
            }
        }
        if (how.log > 0 && state.have_head)
            git_merge_subjects (ctx, &text, name, state.head, theirs, how.log);
        status = git_merge_join (ctx, &state, &how, shown, theirs, shown, &text);
        /* With a merge left to finish, what was put aside waits for its end. */
        if (!git_read_state_id (ctx, "MERGE_HEAD", id) && !git_merge_waits) {
            git_autostash_end (ctx, "MERGE_AUTOSTASH", 1);
            if (!status) git_remove_state_file (ctx, "AUTO_MERGE");
        }
    }
    free (followed);
    free (text.s);
    git_state_release (&state);
    return status;
}
