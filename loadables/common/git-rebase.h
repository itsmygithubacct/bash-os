/* git-rebase.h: what git rebase works out before it starts: where the branch
   goes, what is replayed there, and what waits in a stash meanwhile.

   Written for bash-os from observed behaviour and the manual. MIT. */

/* What the command line asks for. */
struct git_rebase_want {
    const char *upstream, *branch, *onto;
    int root, keep_base, force, fork;       /* fork is -1 until it is given */
    int stat, verbose, autostash, reapply;  /* so are stat, autostash and reapply */
    int empty;                              /* 1 to keep what adds nothing any more, 2 to
                                               stop there; -1 is for being told not to */
    int no_empty;                           /* leave out what never did anything */
};

/* What that comes to. */
struct git_rebase_plan {
    char onto_name[8400], upstream_name[4200], head_name[4096], shown[4096];
    char onto[41], upstream[41], fork[41], tip[41];
};

/* Set from the moment changes are put aside until the rebase has written down
   that it has begun. */
static int git_rebase_waits;

/* The commit a rebase --root starts on when it is given no other: a commit
   that is made on it has no parent. */
static char git_rebase_nothing[41];

/* Write down where a rebase comes from before the list goes to the editor or
   anything else happens, so that --abort can undo one that was ended there.
   What is missing yet, msgnum, says that nothing has been moved. */
static int
git_rebase_prepare (git_context *ctx, const char *head_name, const char *onto,
                    const char *orig)
{
    char path[4096], line[4200];
    if (git_rebase_path (ctx, "", path, sizeof path) < 0 ||
        (bgit_mkdir (path) < 0 && errno != EEXIST))
        return -1;
    snprintf (line, sizeof line, "%s\n", head_name);
    if (git_rebase_write (ctx, "head-name", line) < 0) return -1;
    snprintf (line, sizeof line, "%s\n", onto);
    if (git_rebase_write (ctx, "onto", line) < 0) return -1;
    snprintf (line, sizeof line, "%s\n", orig);
    return git_rebase_write (ctx, "orig-head", line);
}

/* The one commit where A and B parted. Returns how many there are. */
static int
git_parting (git_context *ctx, const char *a, const char *b, char out[41])
{
    const char *twos[1] = { b };
    char (*bases)[41] = NULL;
    size_t n = 0;
    if (bgit_merge_bases_many (&ctx->odb, a, twos, 1, &bases, &n) < 0) n = 0;
    if (n) memcpy (out, bases[0], 41);
    free (bases);
    return n > 1 ? 2 : (int) n;
}

/* Where COMMIT left the branch NAME, going by all that the branch has pointed
   at: a commit that was taken out of it since is still one of its own. Returns
   1 with the commit, 0, or -1 when there is no such branch. */
static int
git_fork_point (git_context *ctx, const char *name, const char *commit, char out[41])
{
    static const char *const places[] = { "", "refs/", "refs/tags/", "refs/heads/",
                                          "refs/remotes/" };
    char ref[4200], id[41], **lines = NULL;
    size_t n = 0, n_ids = 0;
    int found = 0;
    for (int i = 0; i < 5 && !found; i++)
        found = snprintf (ref, sizeof ref, "%s%s", places[i], name) < (int) sizeof ref &&
                bgit_ref_resolve (&ctx->repo, ref, id, NULL) == 0;
    if (!found) return -1;
    char *branch = NULL;
    if (!strcmp (ref, "HEAD") && bgit_symref_read (&ctx->repo, ref, &branch) == 0 && branch)
        snprintf (ref, sizeof ref, "%s", branch);
    free (branch);
    if (bgit_reflog_lines (&ctx->repo, ref, &lines, &n) != 0) n = 0;
    char (*ids)[41] = xmalloc ((2 * n + 1) * sizeof *ids);
    const char **list = xmalloc ((2 * n + 1) * sizeof *list);
    memcpy (ids[n_ids++], id, 41);
    for (size_t i = 0; i < n; i++) {
        char two[2][41];
        bgit_reflog_ids (lines[i], two[0], two[1]);
        for (int k = 0; k < 2; k++) {
            char whole[41];
            if (*two[k] && strcmp (ids[n_ids - 1], two[k]) && bgit_odb_has (&ctx->odb, two[k]) &&
                bgit_peel_to_type (&ctx->odb, two[k], BGIT_COMMIT, whole) == 0)
                memcpy (ids[n_ids++], whole, 41);
        }
        free (lines[i]);
    }
    free (lines);
    for (size_t i = 0; i < n_ids; i++) list[i] = ids[i];
    char (*bases)[41] = NULL;
    size_t n_bases = 0;
    found = 0;
    if (bgit_merge_bases_many (&ctx->odb, commit, list, (int) n_ids, &bases, &n_bases) == 0 &&
        n_bases == 1)
        for (size_t i = 0; i < n_ids && !found; i++) found = !strcmp (ids[i], bases[0]);
    if (found) memcpy (out, bases[0], 41);
    free (bases);
    free (list);
    free (ids);
    return found;
}

/* The commit NAME stands for, where A...B is the one at which the two parted.
   Returns 0, or -1 after saying what is wrong. */
static int
git_rebase_target (git_context *ctx, const char *name, char out[41])
{
    char id[41], side[2][41];
    const char *dots = strstr (name, "...");
    if (dots) {
        char left[4096];
        snprintf (left, sizeof left, "%.*s", (int) (dots - name), name);
        if (git_resolve (ctx, *left ? left : "HEAD", id, NULL) == 0 &&
            bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, side[0]) == 0 &&
            git_resolve (ctx, dots[3] ? dots + 3 : "HEAD", id, NULL) == 0 &&
            bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, side[1]) == 0 &&
            git_parting (ctx, side[0], side[1], out) == 1)
            return 0;
        git_fatal ("'%s': need exactly one merge base", name);
        return -1;
    }
    if (git_resolve (ctx, name, id, NULL) == 0) {
        if (bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, out) == 0) return 0;
        enum bgit_type type;
        unsigned char *data = NULL;
        size_t len = 0;
        if (bgit_odb_read (&ctx->odb, id, &type, &data, &len) == 0) {
            fflush (stdout);
            fprintf (stderr, "error: object %s is a %s, not a commit\n", id,
                     bgit_type_name (type));
        }
        free (data);
    }
    git_fatal ("Does not point to a valid commit '%s'", name);
    return -1;
}

/* The branch to go by when none is given is the one this one follows. */
static int
git_rebase_followed (git_context *ctx, struct git_state *state, char *out, size_t size)
{
    char key[4200], ref[4200];
    const char *branch = state->branch && !strncmp (state->branch, "refs/heads/", 11)
                         ? state->branch + 11 : NULL;
    const char *merge = NULL;
    if (branch) {
        snprintf (key, sizeof key, "branch.%s.merge", branch);
        merge = bgit_config_get (&ctx->cfg, key);
        if (merge && git_upstream_ref (ctx, branch, 0, ref, sizeof ref) > 0) {
            snprintf (out, size, "%s", ref);
            return 0;
        }
    }
    printf ("%s\nPlease specify which branch you want to rebase against.\n"
             "See git-rebase(1) for details.\n\n    git rebase '<branch>'\n\n",
             branch ? "There is no tracking information for the current branch."
                    : "You are not currently on a branch.");
    if (branch)
        printf ("If you wish to set tracking information for this branch you can do "
                "so with:\n\n    git branch --set-upstream-to=%s/<branch> %s\n\n",
                 git_only_remote (ctx), branch);
    return 1;
}

/* A commit that holds nothing. */
static int
git_rebase_from_nothing (git_context *ctx, char out[41])
{
    char tree[41], who[2][1024], text[2400];
    if (bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], NULL, 0, tree) < 0 ||
        bgit_ident (&ctx->cfg, 0, who[0], sizeof who[0]) < 0 ||
        bgit_ident (&ctx->cfg, 1, who[1], sizeof who[1]) < 0)
        return -1;
    int len = snprintf (text, sizeof text, "tree %s\nauthor %s\ncommitter %s\n\n", tree,
                        who[0], who[1]);
    return git_write_commit (ctx, text, (size_t) len, out);
}

/* Work out where to go and from where. Returns 0 or a status. */
static int
git_rebase_settle (git_context *ctx, struct git_state *state,
                   const struct git_rebase_want *want, struct git_rebase_plan *plan)
{
    char id[41];
    int status, fork = want->fork;
    const char *upstream = want->upstream;
    memset (plan, 0, sizeof *plan);
    if (!want->root) {
        if (!upstream) {
            if ((status = git_rebase_followed (ctx, state, plan->upstream_name,
                                               sizeof plan->upstream_name)))
                return status;
            if (fork < 0)
                fork = !want->keep_base && bgit_config_bool (&ctx->cfg, "rebase.forkPoint", 1);
        } else snprintf (plan->upstream_name, sizeof plan->upstream_name, "%s",
                         strcmp (upstream, "-") ? upstream : "@{-1}");
        if (strstr (plan->upstream_name, "...") ||
            git_resolve (ctx, plan->upstream_name, id, NULL) < 0 ||
            bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, plan->upstream) < 0)
            return git_fatal ("invalid upstream '%s'", plan->upstream_name);
    }
    if (want->onto && git_rebase_target (ctx, want->onto, plan->onto) < 0)
        return GIT_EXIT_FATAL;

    /* What is moved: a branch, or the commit that the word stands for. */
    if (want->branch) {
        snprintf (plan->head_name, sizeof plan->head_name, "refs/heads/%.4000s", want->branch);
        snprintf (plan->shown, sizeof plan->shown, "%s", want->branch);
        if (bgit_ref_resolve (&ctx->repo, plan->head_name, plan->tip, NULL) == 0) {
            if ((status = git_branch_held (ctx, want->branch))) return status;
        } else {
            if (!strcmp (want->branch, "-") || git_resolve (ctx, want->branch, id, NULL) < 0 ||
                bgit_peel_to_type (&ctx->odb, id, BGIT_COMMIT, plan->tip) < 0)
                return git_fatal ("no such branch/commit '%s'", want->branch);
            snprintf (plan->head_name, sizeof plan->head_name, "detached HEAD");
        }
    } else {
        if (!state->have_head) return git_fatal ("No such ref: HEAD");
        memcpy (plan->tip, state->head, 41);
        snprintf (plan->head_name, sizeof plan->head_name, "%s",
                  state->branch ? state->branch : "detached HEAD");
        snprintf (plan->shown, sizeof plan->shown, "%s", !state->branch ? "HEAD"
                  : state->branch + (strncmp (state->branch, "refs/heads/", 11) ? 0 : 11));
    }

    if (want->keep_base) {
        snprintf (plan->onto_name, sizeof plan->onto_name, "%s...%s", plan->upstream_name,
                  plan->shown);
        if (git_parting (ctx, plan->upstream, plan->tip, plan->onto) != 1)
            return git_fatal ("'%s': need exactly one merge base with branch",
                              plan->upstream_name);
    } else if (want->onto)
        snprintf (plan->onto_name, sizeof plan->onto_name, "%s", want->onto);
    else if (!want->root) {
        snprintf (plan->onto_name, sizeof plan->onto_name, "%s", plan->upstream_name);
        memcpy (plan->onto, plan->upstream, 41);
    } else {
        if (git_rebase_from_nothing (ctx, plan->onto) < 0) return GIT_EXIT_FATAL;
        snprintf (plan->onto_name, sizeof plan->onto_name, "%s", plan->onto);
        memcpy (git_rebase_nothing, plan->onto, 41);
    }
    if (want->root) memcpy (plan->upstream, plan->onto, 41);
    else if (fork > 0 && git_fork_point (ctx, plan->upstream_name, plan->tip, plan->fork) < 0)
        return git_fatal ("No such ref: '%s'", plan->upstream_name);
    return 0;
}

/* Does the branch already stand where it would end up? */
static int
git_rebase_there (git_context *ctx, const struct git_rebase_plan *plan)
{
    char base[41], (*ordered)[41] = NULL;
    size_t n = 0;
    if (git_parting (ctx, plan->onto, plan->tip, base) != 1 || strcmp (base, plan->onto) ||
        git_parting (ctx, *plan->fork ? plan->fork : plan->upstream, plan->tip, base) != 1 ||
        strcmp (base, plan->onto))
        return 0;
    const char *starts[1] = { plan->tip }, *excludes[1] = { plan->onto };
    if (git_collect_commits (ctx, starts, 1, excludes, 1, 0, -1, &ordered, &n) < 0) return 0;
    int straight = 1;
    for (size_t i = 0; i < n && straight; i++) {
        char parents[BGIT_MAX_PARENTS][41];
        straight = bgit_commit_parents (&ctx->odb, ordered[i], parents, BGIT_MAX_PARENTS) < 2;
    }
    free (ordered);
    return straight;
}

/* Show how many lines changed in which file between two commits; FROM may be
   empty for nothing at all. */
static void
git_rebase_stat (git_context *ctx, const char *from, const char *to, int summary)
{
    char trees[2][41];
    struct git_diff_format format;
    bgit_diff_entry *entries = NULL;
    size_t n = 0;
    if ((*from && bgit_commit_tree (&ctx->odb, from, trees[0]) < 0) ||
        bgit_commit_tree (&ctx->odb, to, trees[1]) < 0 ||
        bgit_diff_trees (&ctx->odb, *from ? trees[0] : NULL, trees[1], &entries, &n) < 0)
        return;
    git_diff_format_init (&format);
    format.stat = 1;
    format.summary = summary;
    git_diff_emit (ctx, stdout, &format, entries, n, 0, "");
    bgit_diff_free (entries, n);
    fflush (stdout);
}

/* Go to the branch or commit that was asked for, when nothing else is to do. */
static int
git_rebase_only_go (git_context *ctx, struct git_state *state,
                    const struct git_rebase_plan *plan)
{
    char tree[41], message[4200];
    int rc = bgit_commit_tree (&ctx->odb, plan->tip, tree) < 0 ? -1
             : git_move_to (ctx, state, tree, "checkout");
    if (rc > 0) return 1;
    if (rc < 0 || git_index_store (ctx, state->index, state->n_index) < 0) return GIT_EXIT_FATAL;
    snprintf (message, sizeof message, "%s: checkout %s", git_action ("rebase"), plan->shown);
    if (strncmp (plan->head_name, "refs/", 5)) {
        if (git_head_detach (ctx, state, plan->tip, message) < 0) return GIT_EXIT_FATAL;
        git_post_checkout (ctx, state->have_head ? state->head : NULL, plan->tip, 1);
        return 0;
    }
    if (git_head_attach (ctx, plan->head_name, state->have_head ? state->head : NULL, plan->tip,
                         message) < 0)
        return GIT_EXIT_FATAL;
    git_post_checkout (ctx, state->have_head ? state->head : NULL, plan->tip, 1);
    return 0;
}

/* In git-pick.h. */
static int git_empty_tree (git_context *ctx, char tree[41]);

/* Is this a commit that changed nothing from the start? */
static int
git_commit_is_empty (git_context *ctx, const char *commit)
{
    char parents[BGIT_MAX_PARENTS][41], trees[2][41];
    int n = bgit_commit_parents (&ctx->odb, commit, parents, BGIT_MAX_PARENTS);
    return n < 2 && bgit_commit_tree (&ctx->odb, commit, trees[0]) == 0 &&
           (n ? bgit_commit_tree (&ctx->odb, parents[0], trees[1])
              : git_empty_tree (ctx, trees[1])) == 0 &&
           !strcmp (trees[0], trees[1]);
}

/* Is a commit that is made now the first of its history? */
static int
git_rebase_at_nothing (const struct git_state *state)
{
    return *git_rebase_nothing && !strcmp (state->head, git_rebase_nothing);
}

static void
git_rebase_busy (git_context *ctx)
{
    char here[4096], path[4200];
    const char *name = git_rebase_applies ? "rebase-apply" : "rebase-merge";
    if (ctx->repo.work_tree && getcwd (here, sizeof here) &&
        !strcmp (here, ctx->repo.work_tree) &&
        !strncmp (ctx->repo.git_dir, here, strlen (here)))
        snprintf (path, sizeof path, "%s/%s", ctx->repo.git_dir + strlen (here) + 1, name);
    else snprintf (path, sizeof path, "%s/%s", ctx->repo.git_dir, name);
    git_fatal ("It seems that there is already a %s directory, and\n"
               "I wonder if you are in the middle of another rebase.  If that is the\n"
               "case, please try\n\tgit rebase (--continue | --abort | --skip)\n"
               "If that is not the case, please\n\trm -fr \"%s\"\n"
               "and run me again.  I am stopping in case you still have something\n"
               "valuable there.\n", name, path);
}

static int git_rebase_todo_sound (git_context *ctx, const char *last);

static const char git_rebase_fix_it[] =
    "You can fix this with 'git rebase --edit-todo' and then run 'git rebase --continue'.\n"
    "Or you can abort the rebase with 'git rebase --abort'.\n";

/* Is the list of what is left to do there? One that is missing or empty while
   commands are open is not taken for a rebase that is done. EDITING is for
   somebody who is about to put it right. Returns 0 after saying what is wrong. */
static int
git_rebase_todo_whole (git_context *ctx, int editing)
{
    char path[4096], text[32] = "", (*lines)[GIT_TODO_LINE] = NULL;
    int end = 0, n_did, n = -1;
    FILE *file = git_rebase_path (ctx, "git-rebase-todo", path, sizeof path) == 0
                 ? bgit_fopen (path, "r") : NULL;
    if (file) {
        while (fgetc (file) != EOF) ;
        if (!ferror (file)) n = 0;
        fclose (file);
    }
    fflush (stdout);
    if (n < 0) {
        fprintf (stderr, "error: could not read '%s'.\nWhat is left to do is not known. 'git "
                         "rebase --abort' brings back the state before the rebase.\n", path);
        return 0;
    }
    if (editing) return 1;
    n = git_rebase_list (ctx, "git-rebase-todo", &lines);
    free (lines);
    lines = NULL;
    n_did = git_rebase_list (ctx, "done", &lines);
    free (lines);
    if (git_rebase_read (ctx, "end", text, sizeof text) == 0) end = atoi (text);
    if (*text && n_did + n >= end) return 1;
    if (*text && n) {
        fprintf (stderr, "warning: the todo list of this rebase is %d shorter than it was\n",
                 end - n_did - n);
        return 1;
    }
    if (*text) fprintf (stderr, "error: the todo list is empty, but only %d of %d commands of this "
                                "rebase are done.\n", n_did, end);
    else fprintf (stderr, "error: it is not known how many commands this rebase has.\n");
    fprintf (stderr, "Write what is left to do with 'git rebase --edit-todo', or 'noop' if that is "
                     "nothing,\nor bring back the state before the rebase with 'git rebase "
                     "--abort'.\n");
    return 0;
}

/* Is HEAD what a pick of NAME made just before the rebase was ended? The list
   is written after the commit, so the pick is still in it. */
static int
git_rebase_made (git_context *ctx, struct git_state *state, const char *name)
{
    char id[41], author[2][GIT_WHO_SIZE];
    struct git_commit two[2];
    int same = 0;
    if (!state->have_head || !*name || git_resolve (ctx, name, id, NULL) < 0) return 0;
    if (!strcmp (id, state->head)) return 1;
    /* Two of the same that never changed anything are still two. */
    if (git_commit_is_empty (ctx, id) || git_commit_read (ctx, id, &two[0]) < 0) return 0;
    if (git_commit_read (ctx, state->head, &two[1]) == 0) {
        same = git_commit_author (&two[0], author[0], sizeof author[0]) == 0 &&
               git_commit_author (&two[1], author[1], sizeof author[1]) == 0 &&
               !strcmp (author[0], author[1]) && !strcmp (two[0].message, two[1].message);
        git_commit_release (&two[1]);
    }
    git_commit_release (&two[0]);
    return same;
}

/* A command of the list may have changed the list. What is left from FROM on is
   read again; returns how long the whole is now, or -1 when it cannot be read. */
static int
git_rebase_todo_again (git_context *ctx, char (**todo)[GIT_TODO_LINE], int n_todo, int from)
{
    char (*now)[GIT_TODO_LINE] = NULL, **shown = git_rebase_shown_of (ctx, *todo, n_todo);
    if (!git_rebase_todo_whole (ctx, 1)) return -1;
    int n = git_rebase_list (ctx, "git-rebase-todo", &now), same = n == n_todo - from;
    for (int i = 0; same && i < n; i++) same = !strcmp (now[i], shown[from + i]);
    if (!same) {
        if (!git_rebase_todo_sound (ctx, git_rebase_fix_it)) {
            free (now);
            return -1;
        }
        n_todo = from;
        for (int i = 0; i < n; i++) {
            git_rebase_room (todo, n_todo);
            snprintf ((*todo)[n_todo++], GIT_TODO_LINE, "%s", now[i]);
        }
        git_rebase_shown = NULL;
    }
    free (now);
    return n_todo;
}

/* Can all that is left to do be done? What cannot is said, with LAST after it. */
static int
git_rebase_todo_sound (git_context *ctx, const char *last)
{
    static char (*lines)[GIT_TODO_LINE];
    char path[4096], *text = NULL, (*did)[GIT_TODO_LINE] = NULL;
    size_t size = 0;
    int n = 0, sound = 1, n_did = git_rebase_list (ctx, "done", &did);
    free (did);
    FILE *file = git_rebase_path (ctx, "git-rebase-todo", path, sizeof path) == 0
                 ? bgit_fopen (path, "r") : NULL;
    fflush (stdout);
    while (file && bgit_getline (&text, &size, file) >= 0) {
        text[strcspn (text, "\r\n")] = '\0';
        git_rebase_room (&lines, n);
        int kept = snprintf (lines[n++], sizeof lines[0], "%s", text) < (int) sizeof lines[0] - 1;
        if (kept || text[strspn (text, " \t")] == '#') continue;
        fprintf (stderr, "error: line %d is longer than the %d bytes there is room for\n", n,
                 (int) sizeof lines[0] - 2);
        *lines[n - 1] = '\0';
        sound = 0;
    }
    if (file) fclose (file);
    free (text);
    if (git_rebase_check (ctx, lines, n, !n_did) < 0) sound = 0;
    if (!sound) fputs (last, stderr);
    return sound;
}

/* git rebase --edit-todo: what is left to do, changed by hand. */
static int
git_rebase_todo_edit (git_context *ctx)
{
    static char (*lines)[GIT_TODO_LINE];
    char path[4096], text[GIT_TODO_LINE];
    int n = 0;
    if (git_rebase_path (ctx, "git-rebase-todo", path, sizeof path) < 0) return GIT_EXIT_FATAL;
    if (!git_rebase_todo_whole (ctx, 1)) return 1;
    git_index_drop ();
    for (int full = 0; full < 2; full++) {
        /* Short names go to the editor, and whole ones come back. */
        FILE *file = bgit_fopen (path, "r");
        for (n = 0; file && bgit_fgets (text, sizeof text, file); ) {
            text[strcspn (text, "\r\n")] = '\0';
            if (!text[strspn (text, " \t")] || text[strspn (text, " \t")] == '#') continue;
            git_rebase_room (&lines, n);
            git_rebase_line_render (ctx, text, full, lines[n++], sizeof lines[0]);
        }
        if (file) fclose (file);
        if (!git_rebase_todo_sound (ctx, !full ? "" :
                                    git_rebase_fix_it) &&
            full)
            return 1;
        /* The list is written next to the old one, and then takes its place. */
        char fresh[4200];
        snprintf (fresh, sizeof fresh, "%s.new", path);
        file = fopen (fresh, "w");
        if (!file) return git_fatal ("could not write '%s'", fresh);
        for (int i = 0; i < n; i++) fprintf (file, "%s\n", lines[i]);
        if (!full) git_rebase_todo_note (file, ctx, NULL, NULL, NULL, 0);
        if (fclose (file)) {
            unlink (fresh);
            return git_fatal ("could not write '%s'", fresh);
        }
        if (full) {
            /* As many as this are to be done now. */
            char (*did)[GIT_TODO_LINE] = NULL, end[32];
            snprintf (end, sizeof end, "%d\n", git_rebase_list (ctx, "done", &did) + n);
            free (did);
            return rename (fresh, path) < 0 || git_rebase_write (ctx, "end", end) < 0
                   ? git_fatal ("could not write '%s'", path) : 0;
        }
        if (git_edit_file (ctx, fresh, 1) < 0) {
            unlink (fresh);
            return 1;
        }
        if (rename (fresh, path) < 0) return git_fatal ("could not write '%s'", path);
    }
    return 0;
}

/* The -X options, kept for --continue the way git keeps them. */
static void
git_rebase_strategy_read (git_context *ctx)
{
    char line[4096], *at = line, *end;
    git_strategy_usual ();
    if (git_rebase_read (ctx, "strategy_opts", line, sizeof line) < 0) return;
    while ((at = strchr (at, '"')) && (end = strchr (at + 1, '"'))) {
        *end = '\0';
        git_strategy_option (at + 1);
        at = end + 1;
    }
}

/* The strategy that this rebase was given. */
static const char *
git_rebase_strategy (git_context *ctx)
{
    static char name[32];
    return git_rebase_read (ctx, "strategy", name, sizeof name) < 0 || !*name ? NULL : name;
}

/* -1 when they could not be written: a --continue would go on without them. */
static int
git_rebase_strategy_write (git_context *ctx, const char *name, const char *const *options, int n)
{
    char line[32];
    snprintf (line, sizeof line, "%s\n", name ? name : "ort");
    if (!n) return name ? git_rebase_write (ctx, "strategy", line) : 0;
    struct git_text text = { NULL, 0, 0 };
    for (int i = 0; i < n; i++) git_text_printf (&text, "%s\"%s\"", i ? " " : "", options[i]);
    git_text_put (&text, "\n");
    int bad = git_rebase_write (ctx, "strategy", line) < 0 ||
        git_rebase_write (ctx, "strategy_opts", text.s) < 0;
    free (text.s);
    return bad ? -1 : 0;
}
