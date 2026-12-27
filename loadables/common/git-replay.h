/* SPDX-License-Identifier: MIT */
/* In-memory merges. Neither command checks out files or moves a branch. */
static int
git_plumbing_commit (git_context *ctx, const char *name, char id[41], char **ref)
{
    char raw[41];
    if (git_resolve (ctx, name, raw, ref) < 0 ||
        bgit_peel_to_type (&ctx->odb, raw, BGIT_COMMIT, id) < 0) return -1;
    if (ref && *ref && !strcmp (*ref, "HEAD")) {
        char *target = NULL;
        if (!bgit_symref_read (&ctx->repo, "HEAD", &target)) *ref = target;
    }
    return 0;
}

static int
git_cmd_merge_tree (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git merge-tree [--write-tree] [<options>] <branch1> <branch2>";
    const char *names[2], *base = NULL, *v;
    int n = 0, only = 0, messages = -1, unrelated = 0;
    if (git_context_open (ctx)) return GIT_EXIT_FATAL;
    for (; args; args = args->next) {
        const char *w = args->word->word;
        if (!strcmp (w, "--write-tree")) continue;
        if (!strcmp (w, "--name-only")) only = 1;
        else if (!strcmp (w, "--messages")) messages = 1;
        else if (!strcmp (w, "--no-messages")) messages = 0;
        else if (!strcmp (w, "--allow-unrelated-histories")) unrelated = 1;
        else if ((v = git_option_value (&args, NULL, "--merge-base"))) base = v;
        else if (*w == '-' || n == 2) return git_usage (usage);
        else names[n++] = w;
    }
    if (n != 2) return git_usage (usage);
    char ids[2][41], trees[2][41], root[41] = "", tree[41];
    for (int i = 0; i < 2; i++)
        if (git_plumbing_commit (ctx, names[i], ids[i], NULL) ||
            bgit_commit_tree (&ctx->odb, ids[i], trees[i])) {
            fprintf (stderr, "merge-tree: %s - not something we can merge\n", names[i]);
            return 1;
        }
    if (base) {
        char id[41];
        if (git_resolve (ctx, base, id, NULL) || bgit_peel_to_type (&ctx->odb, id, BGIT_TREE, root))
            return git_fatal ("not a valid object name %s", base);
    } else {
        char (*bases)[41];
        const char *other = ids[1];
        size_t count;
        if (bgit_merge_bases_many (&ctx->odb, ids[0], &other, 1, &bases, &count)) return GIT_EXIT_FATAL;
        if (!count && !unrelated) return git_fatal ("refusing to merge unrelated histories");
        if (count && git_base_tree (ctx, bases, count, root)) return GIT_EXIT_FATAL;
    }
    bgit_merge_path *paths;
    size_t count;
    if (git_merge_trees (ctx, *root ? root : NULL, trees[0], trees[1], names[0], names[1], &paths, &count) ||
        git_merged_tree (ctx, paths, count, tree)) return GIT_EXIT_FATAL;
    puts (tree);
    int conflict = 0;
    for (size_t i = 0; i < count; i++) {
        bgit_merge_path *p = paths+i;
        if (p->kind <= BGIT_MERGE_AUTO) continue;
        conflict = 1;
        char quoted[16384];
        const char *path = bgit_quote_path (p->path, quoted, sizeof quoted);
        if (only) puts (path);
        else {
            if (p->base_mode) printf ("%06o %s 1\t%s\n", p->base_mode, p->base_sha, path);
            if (p->our_mode) printf ("%06o %s 2\t%s\n", p->our_mode, p->our_sha, path);
            if (p->their_mode) printf ("%06o %s 3\t%s\n", p->their_mode, p->their_sha, path);
        }
    }
    if (messages > 0 || (messages < 0 && conflict)) {
        putchar ('\n');
        git_merge_report (ctx, stdout, paths, count);
    }
    return conflict;
}

/* Split A..B before resolving either side. An omitted endpoint means HEAD. */
static const char *
git_plumbing_range (const char *arg, const char **stop)
{
    const char *dots = strstr (arg, "..");
    *stop = NULL;
    if (!dots) return arg;
    *stop = arg == dots ? "HEAD" : strndup (arg, dots-arg);
    return dots[2] ? dots+2 : "HEAD";
}

static int
git_cmd_replay (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "(EXPERIMENTAL!) git replay ([--contained] --onto <newbase> | --advance <branch>) <revision-range>...";
    const char *onto = NULL, *advance = NULL, *range = NULL, *v;
    int contained = 0;
    if (git_context_open (ctx)) return GIT_EXIT_FATAL;
    for (; args; args = args->next) {
        const char *w = args->word->word;
        if ((v = git_option_value (&args, NULL, "--onto"))) onto = v;
        else if ((v = git_option_value (&args, NULL, "--advance"))) advance = v;
        else if (!strcmp (w, "--contained")) contained = 1;
        else if (*w == '-' || range) return git_usage (usage);
        else range = w;
    }
    if (advance && onto) return git_fatal ("--onto and --advance are incompatible");
    if (advance && contained) return git_fatal ("options '--advance' and '--contained' cannot be used together");
    if (!advance && !onto) {
        fprintf (stderr, "error: option --onto or --advance is mandatory\n");
        return git_usage (usage);
    }
    if (!range) return git_fatal ("need some commits to replay");
    const char *stop, *tip = git_plumbing_range (range, &stop);
    char old[41], base[41], *dest = NULL, *branch = NULL;
    if (git_plumbing_commit (ctx, tip, old, &branch)) return git_fatal_ambiguous (range);
    if (git_plumbing_commit (ctx, advance ? advance : onto, base, &dest) || (advance && !dest))
        return git_fatal (advance ? "argument to --advance must be a reference" :
                          "Replaying down to root commit is not supported yet!");
    char (*ids)[41];
    size_t n;
    if (git_collect_commits (ctx, &tip, 1, &stop, !!stop, 0, -1, &ids, &n) ||
        git_topo_order (ctx, ids, n)) return GIT_EXIT_FATAL;
    if (!n) return 1;
    char (*made)[41] = calloc (n, sizeof *made);
    if (!made) return GIT_EXIT_FATAL;
    for (size_t i = n; i-- > 0;) {
        struct git_commit c;
        if (git_commit_read (ctx, ids[i], &c) < 0 || c.cut) return GIT_EXIT_FATAL;
        if (!c.n_parents) return git_fatal ("replaying down to root commit is not supported yet!");
        if (c.n_parents > 1) return git_fatal ("cannot replay merge commits");
        const char *parent = base;
        for (size_t j = i+1; j < n; j++)
            if (!strcmp (ids[j], c.parents[0])) { parent = made[j]; break; }
        char before[41], current[41], tree[41], ours[41], theirs[41];
        git_abbrev (ctx, parent, GIT_ABBREV, ours, sizeof ours);
        git_abbrev (ctx, ids[i], GIT_ABBREV, theirs, sizeof theirs);
        bgit_merge_path *paths;
        size_t count;
        if (bgit_commit_tree (&ctx->odb, c.parents[0], before) ||
            bgit_commit_tree (&ctx->odb, parent, current) ||
            git_merge_trees (ctx, before, current, c.tree, ours, theirs, &paths, &count)) return GIT_EXIT_FATAL;
        if (git_merged_tree (ctx, paths, count, tree)) return GIT_EXIT_FATAL;
        for (size_t j = 0; j < count; j++) if (paths[j].kind > BGIT_MERGE_AUTO) return 1;
        bgit_merge_paths_free (paths, count);
        char author[GIT_WHO_SIZE], committer[GIT_WHO_SIZE], *body = NULL;
        size_t len;
        if (git_commit_author (&c, author, sizeof author) || bgit_ident (&ctx->cfg, 1, committer, sizeof committer) < 0)
            return GIT_EXIT_FATAL;
        FILE *out = open_memstream (&body, &len);
        if (!out) return GIT_EXIT_FATAL;
        int bad = fprintf (out, "tree %s\nparent %s\nauthor %s\ncommitter %s\n\n%s", tree, parent,
                           author, committer, c.message) < 0;
        if (fclose (out) || bad || git_write_commit (ctx, body, len, made[i]) < 0) return GIT_EXIT_FATAL;
        git_commit_release (&c);
        free (body);
    }
    if (advance) printf ("update %s %s %s\n", dest, made[0], base);
    else if (!contained) {
        if (branch) printf ("update %s %s %s\n", branch, made[0], old);
    } else {
        bgit_ref *refs;
        size_t nr;
        if (bgit_refs_list (&ctx->repo, "refs/heads/", &refs, &nr)) return GIT_EXIT_FATAL;
        for (size_t i = 0; i < nr; i++)
            for (size_t j = 0; j < n; j++) if (!strcmp (refs[i].sha, ids[j]))
                printf ("update %s %s %s\n", refs[i].name, made[j], ids[j]);
    }
    return 0;
}
