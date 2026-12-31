/* git-check-ignore.h — git check-ignore: which rule leaves a path out
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

struct git_ignore_ask {
    git_context *ctx;
    bgit_ignore rules;
    char (*loaded)[4096];               /* folders whose rules are in RULES */
    size_t n_loaded;
    int have_rules;
    bgit_index_entry *index;            /* what is there is not left out */
    size_t n_index;
    int verbose, others, silent, nul;   /* OTHERS: those without a rule too */
    int any;
};

enum { GIT_IGNORE_FOLDERS = 256 };

/* Answer for TYPED. Returns 0 or a status. */
static int
git_ignore_answer (struct git_ignore_ask *ask, const char *typed)
{
    const char *one[1] = { typed };
    git_context *ctx = ask->ctx;
    if (git_names_from_here (ctx, one, 1) < 0) return git_fatal ("path too long: %s", typed);
    const char *path = !strcmp (one[0], ".") ? "" : one[0];
    char full[8300], quoted[16500];
    size_t len = strlen (path), typed_len = strlen (typed), deep = 0;
    struct stat st;
    for (const char *c = path; *c; c++) deep += *c == '/';
    if (deep >= GIT_IGNORE_FOLDERS ||
        snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, path) >= (int) sizeof full)
        return git_fatal ("path too long: %s", typed);
    if (*path && git_path_beyond (ctx, path) == 1)
        return git_fatal ("pathspec '%s' is beyond a symbolic link", typed);

    const bgit_ignore_rule *rule = NULL;
    size_t at = git_index_place (ask->index, ask->n_index, path);
    int known = at < ask->n_index && !strncmp (ask->index[at].path, path, len) &&
                !ask->index[at].path[len];
    if (!known && *path && len + 1 < sizeof full - strlen (ctx->repo.work_tree) - 1) {
        /* A folder is there when something in it is. */
        char below[8300];
        snprintf (below, sizeof below, "%s/", path);
        at = git_index_place (ask->index, ask->n_index, below);
        known = at < ask->n_index && !strncmp (ask->index[at].path, below, len + 1);
    }
    if (*path && !known) {
        if (ask->have_rules && ask->n_loaded + deep >= GIT_IGNORE_FOLDERS) {
            bgit_ignore_release (&ask->rules);
            ask->have_rules = 0;
        }
        if (!ask->have_rules) {
            ask->n_loaded = 0;
            if (bgit_ignore_load (&ask->rules, &ctx->repo, &ctx->cfg) < 0)
                return git_fatal ("cannot read the exclude files");
            ask->have_rules = 1;
        }
        if (git_ignore_dirs_for (&ask->rules, ctx, path, ask->loaded, &ask->n_loaded,
                                 GIT_IGNORE_FOLDERS) < 0)
            return git_fatal ("cannot read the exclude files");
        int folder = (typed_len && typed[typed_len - 1] == '/') ||
                     (lstat (full, &st) == 0 && S_ISDIR (st.st_mode));
        bgit_ignore_match (&ask->rules, path, folder, &rule);
        /* A rule that takes a path back in is one to show, but no yes. */
        if (rule && rule->negated && !ask->verbose) rule = NULL;
    }
    if (rule) ask->any = 1;
    if (ask->silent || (!rule && !ask->others)) return 0;
    if (ask->nul) {
        if (ask->verbose && rule)
            printf ("%s%c%ld%c%s%c", rule->source, 0, rule->line, 0, rule->text, 0);
        else if (ask->verbose) printf ("%c%c%c", 0, 0, 0);
        printf ("%s%c", typed, 0);
        return 0;
    }
    if (ask->verbose && rule) {
        printf ("%s:%ld:%s\t", bgit_quote_path (rule->source, quoted, sizeof quoted), rule->line, rule->text);
    } else if (ask->verbose) printf ("::\t");
    printf ("%s\n", bgit_quote_path (typed, quoted, sizeof quoted));
    return 0;
}

static int
git_cmd_check_ignore (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git check-ignore [-q | -v [-n]] [--no-index] <pathname>...\n"
                        "   or: git check-ignore [-v [-n]] [--no-index] [-z] --stdin";
    struct git_ignore_ask ask;
    memset (&ask, 0, sizeof ask);
    ask.ctx = ctx;
    const char *paths[git_words (args) + 1];
    int n = 0, no_more = 0, no_index = 0, from_input = 0, status = 0;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (no_more || w[0] != '-' || !w[1]) paths[n++] = w;
        else if (!strcmp (w, "--")) no_more = 1;
        else if (!strcmp (w, "-v") || !strcmp (w, "--verbose")) ask.verbose = 1;
        else if (!strcmp (w, "-n") || !strcmp (w, "--non-matching")) ask.others = 1;
        else if (!strcmp (w, "-q") || !strcmp (w, "--quiet")) ask.silent = 1;
        else if (!strcmp (w, "--no-index")) no_index = 1;
        else if (!strcmp (w, "--stdin")) from_input = 1;
        else if (!strcmp (w, "-z")) ask.nul = 1;
        else return git_usage (usage);
    }
    if (from_input && n) return git_fatal ("cannot specify pathnames with --stdin");
    if (!from_input && ask.nul) return git_fatal ("-z only makes sense with --stdin");
    if (!from_input && !n) return git_fatal ("no path specified");
    if (ask.silent && n != 1) return git_fatal ("--quiet is only valid with a single pathname");
    if (ask.silent && ask.verbose) return git_fatal ("cannot have both --quiet and --verbose");
    if (ask.others && !ask.verbose) return git_fatal ("--non-matching is only valid with --verbose");
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    if (!ctx->repo.work_tree) return git_fatal ("this operation must be run in a work tree");
    if (!no_index && git_index_load (ctx, &ask.index, &ask.n_index) < 0) return GIT_EXIT_FATAL;
    ask.loaded = xmalloc (GIT_IGNORE_FOLDERS * sizeof *ask.loaded);
    for (int i = 0; i < n && !status; i++) status = git_ignore_answer (&ask, paths[i]);
    if (n) git_must_print ("'ignore to stdout'");
    char *line = NULL;
    size_t size = 0;
    ssize_t got;
    /* Each is answered at once, as who asks may wait for it. */
    while (from_input && !status && (got = getdelim (&line, &size, ask.nul ? 0 : '\n', stdin)) > 0) {
        if (line[got - 1] == (ask.nul ? '\0' : '\n')) line[got - 1] = '\0';
        if (!ask.nul && *line == '"') {
            const char *end = git_unquote (line);
            if (!end || *end) {
                status = git_fatal ("line is badly quoted");
                break;
            }
        }
        status = git_ignore_answer (&ask, line);
        git_must_print ("'check-ignore to stdout'");
    }
    free (line);
    free (ask.loaded);
    if (ask.have_rules) bgit_ignore_release (&ask.rules);
    bgit_index_free_entries (ask.index, ask.n_index);
    return status ? status : !ask.any;
}
