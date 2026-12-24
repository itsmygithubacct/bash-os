/* git-show.h — `git log` and `git show`: the options both read, and what is
 * shown of each commit that the walk in git-log.h finds.
 *
 * `git show` is a log that does not walk: its objects come one after another,
 * a tag before what it points at. A range among them makes it walk after all.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#ifndef BASHOS_GIT_SHOW_H
#define BASHOS_GIT_SHOW_H

/* One run of either command. */
struct git_log_run {
    git_context *ctx;
    struct git_log_look look;
    struct git_date_format date;
    struct git_log_filter filter;
    struct git_history history;
    struct git_diff_format diff;
    struct git_graph graph;
    const char *notes_ref;
    const char **paths;
    int n_paths;
    int show_signature, decorate, follow;
    int full_diff;                      /* the paths choose commits, not changes */
    int merges_alone;                   /* no other commit is shown */
    int into_file;                      /* where nobody waits for the first ones */
    int shown;                          /* something stands above */
    int changed;                        /* what --exit-code tells */
    char followed[4096];                /* what the file of --follow is called now */
};

static void
git_log_run_init (struct git_log_run *run, git_context *ctx, WORD_LIST *args)
{
    struct stat to;
    memset (run, 0, sizeof *run);
    run->ctx = ctx;
    git_stat_on_screen = 1;
    git_check_complained = 0;
    git_diff_instead = NULL;
    git_log_look_init (&run->look);
    git_date_format_init (&run->date);
    git_log_filter_init (&run->filter);
    git_history_init (&run->history, ctx, &run->filter);
    git_diff_format_init (&run->diff);
    run->diff.for_log = 1;
    run->diff.begin_strict = 0;
    run->diff.textconv = 1;
    run->show_signature = -1;
    run->decorate = GIT_DECORATE_UNSAID;
    run->paths = xmalloc ((size_t) git_words (args) * sizeof *run->paths);
    run->into_file = fstat (STDOUT_FILENO, &to) == 0 && S_ISREG (to.st_mode);
}

static void
git_log_run_release (struct git_log_run *run)
{
    git_diff_instead = NULL;
    git_graph_release (&run->graph);
    git_history_release (&run->history);
    free (run->paths);
}

/* Take W if it is about how a commit is shown. Returns how many words that
   took; *BAD is a status when it is not well made. */
static int
git_log_run_option (struct git_log_run *run, const char *w, const char *next, int *bad)
{
    static const char decorates[] = "--decorate=", notes[] = "--notes=";
    if (!strncmp (w, "--date=", 7) || (!strcmp (w, "--date") && next)) {
        *bad = git_date_format_read (&run->date, w[6] == '=' ? w + 7 : next);
        run->look.dated = 1;
        return w[6] == '=' ? 1 : 2;
    }
    if (!strcmp (w, "--relative-date")) {
        git_date_format_read (&run->date, "relative");
        run->look.dated = 1;
    }
    /* Each parent is to be seen, so none is walked past for another. */
    else if (!strcmp (w, "-m")) {
        run->diff.merges = GIT_MERGES_EACH;
        run->diff.merges_patch = 0;
        run->history.full = 1;
    }
    else if (!strcmp (w, "-q")) run->diff.no_patch = 1;
    else if (!strcmp (w, "--full-diff")) run->full_diff = 1;
    else if (!strcmp (w, "--pickaxe-all")) run->diff.pickaxe_all = 1;
    else if (!strcmp (w, "--decorate")) run->decorate = GIT_DECORATE_SHORT;
    else if (!strcmp (w, "--no-decorate")) run->decorate = GIT_DECORATE_NO;
    else if (!strcmp (w, "--clear-decorations")) git_decorate_any = 1;
    else if (!strncmp (w, decorates, sizeof decorates - 1)) {
        const char *which = w + sizeof decorates - 1;
        if (!strcmp (which, "short")) run->decorate = GIT_DECORATE_SHORT;
        else if (!strcmp (which, "full")) run->decorate = GIT_DECORATE_FULL;
        else if (!strcmp (which, "no")) run->decorate = GIT_DECORATE_NO;
        else if (!strcmp (which, "auto")) run->decorate = -1;
        else *bad = git_fatal ("invalid --decorate option: %s", which);
    }
    else if (!strcmp (w, "--show-signature")) run->show_signature = 1;
    else if (!strcmp (w, "--no-show-signature")) run->show_signature = 0;
    else if (!strncmp (w, "--encoding=", 11)) git_encoding_wanted = w + 11;
    else if (!strcmp (w, "--no-notes")) run->look.notes = 0;
    else if (!strcmp (w, "--notes") || !strncmp (w, notes, sizeof notes - 1)) {
        run->look.notes = 1;
        run->notes_ref = w[7] ? w + 8 : NULL;
    }
    else if (!strcmp (w, "--follow")) run->follow = 1;
    else return 0;
    return 1;
}

/* Read the words of the command. Returns 0, or a status. */
static int
git_log_run_read (struct git_log_run *run, WORD_LIST *args)
{
    int bad = 0, took;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (run->history.apart) { run->paths[run->n_paths++] = w; continue; }
        if (!strcmp (w, "--")) { run->history.apart = 1; continue; }
        /* A filter option may take the word after it; the helper says so
           by letting go of it. */
        const char *next = p->next ? p->next->word->word : NULL, *taken = next;
        if (git_log_look_option (&run->look, w)) {
            if (run->look.abbrev)
                run->diff.abbrev = run->diff.patch_abbrev = run->look.abbrev;
            took = 1;
        }
        else if ((took = git_log_run_option (run, w, next, &bad))) ;
        else if ((took = git_diff_format_option (&run->diff, w, next))) {
            if (run->diff.merges == GIT_MERGES_EACH || run->diff.merges == GIT_MERGES_FIRST)
                run->history.full = 1;
        }
        else if (git_log_filter_option (&run->filter, w, &taken))
            took = taken || !next ? 1 : 2;
        else if ((took = git_history_option (&run->history, w, next, &bad))) ;
        else if (w[0] == '-' && w[1])
            return git_fatal ("unrecognized argument: %s", w);
        else {
            git_history_revision (&run->history, w);
            took = 1;
        }
        if (bad) return bad;
        if (took == 2) p = p->next;
    }
    return git_diff_format_done (&run->diff);
}

/* A word that is not a revision but names a file is a path, which is how git
   reads `git log <file>`. The file is looked for from where the command was
   run, as git looks for it. */
static void
git_log_run_paths (struct git_log_run *run)
{
    struct git_history *history = &run->history;
    for (int i = 0; i < history->n_words;) {
        const char *word = history->words[i].word;
        char probe[41];
        if (history->words[i].kind != GIT_WORD_REVISION || *word == '^' ||
            git_resolve (run->ctx, word, probe, NULL) == 0 || !git_word_is_path (word)) {
            i++;
            continue;
        }
        run->paths[run->n_paths++] = word;
        memmove (history->words + i, history->words + i + 1,
                 (size_t) (--history->n_words - i) * sizeof *history->words);
    }
}

/* All words are read: settle what is shown, find what they name and get ready
   to walk. MERGES is how a merge is shown where nothing says so. */
static int
git_log_run_begin (struct git_log_run *run, int merges)
{
    git_context *ctx = run->ctx;
    struct git_history *history = &run->history;
    struct git_diff_format *diff = &run->diff;
    if (history->first_parent && (diff->merges == GIT_MERGES_EACH ||
                                  (!diff->merges && !git_headers_need_a_diff)))
        diff->merges = GIT_MERGES_FIRST;
    if (!diff->merges) diff->merges = merges;
    int bad = git_pickaxe_settle (&run->filter, diff);
    if (bad) return bad;
    /* With -L these say something else, see git_lines_left_out. */
    if (history->n_line_words) {
        if (diff->pickaxe || diff->filter || diff->filter_all) {
            struct git_diff_format *kept = xmalloc (sizeof *kept);
            *kept = *diff;
            history->line_filter = kept;
        }
        diff->filter_all = 0;
        diff->pickaxe = NULL;
        diff->filter = 0;
    }
    int leaves_out = diff->filter && !diff->filter_named && !diff->filter_all;
    diff->looks = diff->pickaxe || (diff->filter && !leaves_out) || diff->filter_all ||
                  run->follow ||
                  diff->exit_code || run->full_diff || git_headers_need_a_diff;
    if (git_headers_need_a_diff) history->full = 1;
    /* git's log looks at no changes when all it has is a filter that only
       leaves kinds out and nothing to print them in, and so shows nothing but
       the merges that --diff-merges= asks for. */
    if (leaves_out && !diff->looks && !diff->merges_patch && !git_diff_wanted (diff) &&
        !history->one_by_one) {
        if (diff->merges_only) run->merges_alone = 1;
        else history->nothing = 1;
    }
    if ((diff->merges_patch || diff->merges_only) && !git_diff_wanted (diff) &&
        !diff->no_patch) {
        diff->patch = 1;
        if (diff->merges_patch || diff->looks) diff->merges_only = 0;
    } else diff->merges_only = 0;
    if (git_headers_need_a_diff && !git_diff_wanted (diff) && !diff->no_patch)
        diff->raw = 1;
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    bad = git_diff_format_settle (ctx, diff);
    if (!bad) bad = git_log_look_done (ctx, &run->look, &run->date, &run->decorate,
                                       &run->show_signature);
    if (bad) return bad;
    git_notes_showing[0] = '\0';
    if (run->look.notes)
        git_notes_ref (ctx, run->notes_ref, git_notes_showing, sizeof git_notes_showing);
    git_log_run_paths (run);
    /* Every path, however it was given, is read from where it was written. */
    if (git_paths_from_here (ctx, run->paths, run->n_paths) < 0)
        return git_fatal ("too many paths");
    if (run->follow) {
        if (run->n_paths != 1)
            return git_fatal ("--follow requires exactly one pathspec");
        snprintf (run->followed, sizeof run->followed, "%s",
                  git_spec_path (run->paths[0]));
    }
    if (history->n_line_words) {
        if (run->n_paths) return git_fatal ("-L<range>:<file> cannot be used with pathspec");
        diff->patch = 0;
        if (git_diff_wanted (diff))
            return git_fatal ("-L does not yet support diff formats besides -p and -s");
        diff->patch = !diff->no_patch;
        diff->merges = GIT_MERGES_OFF;
        history->lines_stay = diff->no_renames;
        git_diff_instead = git_lines_show;
        git_lines_now.history = history;
    }
    if (!run->follow) {
        history->paths = run->paths;
        history->n_paths = run->n_paths;
    }
    history->log_dated = run->look.dated;
    history->log_date = &run->date;
    git_graph_init (&run->graph, history);
    /* Beside a graph the prefix stands in front of the graph. */
    if (history->graph) {
        run->graph.prefix = diff->line_prefix;
        diff->line_prefix = NULL;
    }
    return git_history_begin (history);
}

/* Is there a change to show in COMMIT, beside its parent number PARENT? */
static int
git_log_run_change (struct git_log_run *run, const struct git_commit *commit, int parent,
                    const char *const *paths, int n_paths)
{
    bgit_diff_entry *entries = NULL;
    size_t n = 0;
    if (git_parent_changes (run->ctx, commit, parent, &run->diff, paths, n_paths,
                            &entries, &n) < 0)
        return 0;
    git_find_renames (run->ctx, &run->diff, &entries, &n, 0);
    bgit_diff_free (entries, n);
    return n > 0;
}

/* Is COMMIT to be shown, going by what it changed? Mostly that need not be
   looked into. A merge that is shown against all its parents at once stays
   whatever is left of it, and does not count for --exit-code. */
static int
git_log_run_wants (struct git_log_run *run, const struct git_commit *commit,
                   const char *const *paths, int n_paths)
{
    const struct git_diff_format *diff = &run->diff;
    int needed = diff->pickaxe || diff->filter || diff->filter_all || run->follow ||
                 git_headers_need_a_diff;
    if (!needed && (!diff->exit_code || run->changed)) return 1;
    int change = 0;
    if (commit->n_parents < 2 && run->merges_alone) return 0;
    if (commit->n_parents > 1 && diff->merges <= GIT_MERGES_OFF) return !needed;
    if (commit->n_parents > 1 && (diff->merges == GIT_MERGES_COMBINED ||
                                  diff->merges == GIT_MERGES_DENSE))
        return 1;
    int sides = commit->n_parents > 1 && diff->merges == GIT_MERGES_EACH
                ? commit->n_parents : 1;
    for (int i = 0; i < sides && !change; i++)
        change = git_log_run_change (run, commit, i, paths, n_paths);
    if (change) run->changed = 1;
    return change || !needed;
}

/* ---- --line-prefix --------------------------------------------------------- */

/* The diff writes the prefix itself; the message in front of it is held back
   and gets it here. */
static struct {
    const char *prefix;
    FILE *out;
    char *text;
    size_t len, done;
    int ended;                          /* the message, with its last line */
} git_prefix_held;

static void
git_prefix_part (enum git_part part)
{
    fflush (git_prefix_held.out);
    const char *text = git_prefix_held.text + git_prefix_held.done;
    const char *end = git_prefix_held.text + git_prefix_held.len;
    git_prefix_held.done = git_prefix_held.len;
    if (part != GIT_PART_MESSAGE) {
        if (part == GIT_PART_END && git_prefix_held.ended) fputs (git_prefix_held.prefix, stdout);
        fwrite (text, 1, (size_t) (end - text), stdout);
        return;
    }
    if (text == end) fputs (git_prefix_held.prefix, stdout);
    git_prefix_held.ended = text < end && end[-1] == '\n';
    while (text < end) {
        const char *nl = memchr (text, '\n', (size_t) (end - text));
        const char *stop = nl ? nl + 1 : end;
        fputs (git_prefix_held.prefix, stdout);
        fwrite (text, 1, (size_t) (stop - text), stdout);
        text = stop;
    }
}

static FILE *
git_prefix_capture (const char *prefix)
{
    memset (&git_prefix_held, 0, sizeof git_prefix_held);
    git_prefix_held.prefix = prefix;
    git_prefix_held.out = open_memstream (&git_prefix_held.text, &git_prefix_held.len);
    if (git_prefix_held.out) git_part_done = git_prefix_part;
    return git_prefix_held.out;
}

static void
git_prefix_captured (void)
{
    git_part_done = NULL;
    fclose (git_prefix_held.out);
    free (git_prefix_held.text);
    memset (&git_prefix_held, 0, sizeof git_prefix_held);
}

/* ---- the commits ------------------------------------------------------------- */

/* Show NODE, unless its changes say that it is not to be shown. Returns 0, or
   a status; -1 when it cannot be read. */
static int
git_log_run_show (struct git_log_run *run, struct git_node *node)
{
    git_context *ctx = run->ctx;
    struct git_history *history = &run->history;
    const struct git_diff_format *diff = &run->diff;
    /* What is followed is one file, also where its name looks like a pattern. */
    char exact[2][sizeof run->followed + GIT_SPEC_HEAD];
    const char *const *against = run->paths, *names[2] = { exact[0], exact[1] };
    int n_against = run->full_diff ? 0 : run->n_paths;
    char *renamed = NULL;
    struct git_commit commit;
    if (git_commit_read (ctx, node->id, &commit) < 0) return -1;
    git_history_describe (history, node);
    /* The changes are those since the parents it is shown to have. */
    if (git_walked.parents && git_walked.n_parents <= BGIT_MAX_PARENTS &&
        !(run->full_diff && (history->parents || history->graph || history->children))) {
        commit.n_parents = git_walked.n_parents;
        memcpy (commit.parents, git_walked.parents,
                (size_t) commit.n_parents * sizeof *commit.parents);
    }
    if (run->follow) {
        against = names;
        n_against = 1;
        if (commit.n_parents == 1)
            renamed = git_blame_renamed_from (ctx, commit.parents[0], commit.id,
                                              run->followed);
        /* Until it had another name, the path is as it was given. */
        if (!strcmp (run->followed, git_spec_path (run->paths[0]))) names[0] = run->paths[0];
        else if (git_spec_exact (run->followed, exact[0], sizeof exact[0]) < 0) return -1;
        /* Both names, so that the change reads as the rename it is rather
           than as a file appearing from nowhere. */
        if (renamed && git_spec_exact (renamed, exact[1], sizeof exact[1]) == 0) n_against++;
    }
    int rc = 0;
    /* A rename cannot be followed through two parents at once, so --follow
       passes a merge by, as git passes it by. */
    if ((run->follow && commit.n_parents > 1 && diff->merges <= GIT_MERGES_OFF) ||
        !git_log_run_wants (run, &commit, against, n_against))
        git_history_unshown (history);
    else if (*ctx->odb.lost) rc = -1;
    else {
        const char *prefix = history->graph ? NULL : diff->line_prefix;
        /* A format that ends its own entries needs nothing between them. */
        if (!run->look.pretty.ends && run->shown) {
            if (history->graph && !git_message_unended && !diff->zero)
                git_graph_gap (&run->graph);
            if (prefix && !git_message_unended && !diff->zero) fputs (prefix, stdout);
            putchar (diff->zero ? '\0' : '\n');
        }
        FILE *out = history->graph ? git_graph_capture (&run->graph)
                  : prefix ? git_prefix_capture (prefix) : stdout;
        if (out) {
            git_lines_now.node = node;
            git_print_commit_all (ctx, out, &commit, &run->look.pretty, &run->date,
                                  run->decorate, run->show_signature, diff, against,
                                  n_against);
            if (history->graph) git_graph_captured ();
            else if (prefix) git_prefix_captured ();
            run->shown = 1;
            /* git sends each commit as it is found, except into a file. */
            if (!run->into_file && fflush (stdout) == EOF)
                rc = git_fatal ("write failure on 'stdout': %s", strerror (errno));
        } else rc = GIT_EXIT_FATAL;
        if (renamed) snprintf (run->followed, sizeof run->followed, "%s", renamed);
    }
    git_history_describe (history, NULL);
    git_commit_release (&commit);
    free (renamed);
    return rc;
}

/* Show what the walk finds. The commits are found as they are wanted, so that
   the first ones are shown before the whole history has been read. */
static int
git_log_run_walk (struct git_log_run *run)
{
    struct git_node *node;
    while ((node = git_history_next (&run->history))) {
        if (run->history.graph) git_graph_next (&run->graph, node);
        int rc = git_log_run_show (run, node);
        if (rc > 0) return rc;
        if (rc < 0) break;
    }
    if (run->history.failed) return run->history.failed;
    return git_something_lost (run->ctx) ? GIT_EXIT_FATAL : 0;
}

static int
git_log_run_status (const struct git_log_run *run)
{
    return (git_check_complained ? 2 : 0) | (run->diff.exit_code && run->changed);
}

static int
git_cmd_log (git_context *ctx, WORD_LIST *args)
{
    struct git_log_run run;
    git_log_run_init (&run, ctx, args);
    int bad = git_log_run_read (&run, args);
    if (!bad) bad = git_log_run_begin (&run, GIT_MERGES_OFF);
    if (!bad) bad = git_log_run_walk (&run);
    if (!bad) bad = git_log_run_status (&run);
    git_log_run_release (&run);
    return bad;
}

/* ---- git show ---------------------------------------------------------------- */

/* One object of git show, and what a tag leads to. */
static int
git_show_object (struct git_log_run *run, const char *name, const char *named)
{
    git_context *ctx = run->ctx;
    char id[41];
    memcpy (id, named, sizeof id);
    for (;;) {
        enum bgit_type type;
        unsigned char *data = NULL, sha[20];
        size_t len = 0;
        if (bgit_odb_read (&ctx->odb, id, &type, &data, &len) < 0)
            return git_fatal ("bad object %s", name);
        if (type == BGIT_TAG) {
            char tagged[41] = "";
            if (run->shown) putchar ('\n');
            run->shown = 1;
            git_show_tag (data, len, tagged, &run->date, &run->look.pretty);
            free (data);
            if (!tagged[0]) return 0;
            memcpy (id, tagged, sizeof id);
            continue;                   /* on to what the tag points at */
        }
        if (run->history.n_line_words && type != BGIT_COMMIT) {
            free (data);
            return git_fatal ("Non commit %s?", name);
        }
        const char *colon = type == BGIT_BLOB && run->diff.textconv > 1
                            ? strchr (name, ':') : NULL;
        if (colon && colon[1] &&
            git_blob_as_text (colon + 1 + (colon == name && colon[1] >= '0' &&
                                           colon[1] <= '3' && colon[2] == ':' ? 2 : 0),
                              id, 0, &data, &len) < 0) {
            free (data);
            return GIT_EXIT_FATAL;
        }
        if (type == BGIT_BLOB) fwrite (data, 1, len, stdout);
        free (data);
        if (type == BGIT_BLOB) return 0;
        if (type == BGIT_TREE) {
            if (run->shown) putchar ('\n');
            run->shown = 1;
            printf ("tree %s\n\n", name);
            bgit_tree_walk (&ctx->odb, id, "", 0, 1, git_show_tree_entry, NULL);
            return 0;
        }
        if (type != BGIT_COMMIT || bgit_hex_to_sha (id, sha) < 0)
            return git_fatal ("bad object %s", name);
        struct git_history *history = &run->history;
        struct git_node *node = git_history_node (history, sha);
        if (!node) return history->failed ? history->failed : GIT_EXIT_FATAL;
        if (history->n_line_words) {
            history->tips.n = 0;
            int bad = git_lines_of_one (history, name, id, &run->diff);
            if (bad) return bad;
        }
        if (!node->source) node->source = name;
        history->turned = history->at_edges = 0;
        history->next = 0;
        history->list.n = history->edges.n = 0;
        git_history_await (history, node);
        return git_log_run_walk (run);
    }
}

static int
git_cmd_show (git_context *ctx, WORD_LIST *args)
{
    struct git_log_run run;
    git_log_run_init (&run, ctx, args);
    run.history.no_walk = run.history.one_by_one = 1;
    int bad = git_log_run_read (&run, args);
    /* A patch is what show is for, unless another form was named. */
    if (!git_diff_wanted (&run.diff) && !run.diff.no_patch) run.diff.patch = 1;
    if (!bad) bad = git_log_run_begin (&run, GIT_MERGES_DENSE);
    if (!bad && run.history.n_line_words && run.history.n_named > 1)
        bad = git_fatal ("More than one commit to dig from: %s and %s?",
                         run.history.named[1].name, run.history.named[0].name);
    if (!bad && !run.history.no_walk) bad = git_log_run_walk (&run);
    /* What a reflog tells is no object. The status of one that has changed
       something, where that is asked for, ends it. */
    else
        for (int i = 0; !bad && !run.history.reflog && i < run.history.n_named; i++) {
            bad = git_show_object (&run, run.history.named[i].name, run.history.named[i].id);
            if (!bad) bad = git_log_run_status (&run);
        }
    if (!bad && git_something_lost (ctx)) bad = GIT_EXIT_FATAL;
    if (!bad) bad = git_log_run_status (&run);
    git_log_run_release (&run);
    return bad;
}

#endif /* BASHOS_GIT_SHOW_H */
