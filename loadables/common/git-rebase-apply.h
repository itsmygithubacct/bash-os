/* SPDX-License-Identifier: MIT */
/* git rebase --apply: a branch replayed by making a patch of each commit and
   applying it, as git am does with letters.

   This is the way --whitespace, -C and the like need. The state stands in
   rebase-apply, in the files that git has for it. A letter holds no more than the
   name of its commit: the patch and the message are taken from the commit. Where
   the branch was is written down before anything moves, so that --abort can go
   back after a kill at any moment. */

#ifndef BASH_OS_GIT_REBASE_APPLY_H
#define BASH_OS_GIT_REBASE_APPLY_H

static const char git_rebase_advice[] =
    "Resolve all conflicts manually, mark them as resolved with\n"
    "\"git add/rm <conflicted_files>\", then run \"git rebase --continue\".\n"
    "You can instead skip this commit: run \"git rebase --skip\".\n"
    "To abort and get back to the state before \"git rebase\", run "
    "\"git rebase --abort\".";

/* What the options say about the two ways to replay a branch: by patches, or
   with -i, -m, -x and what else needs a merge. */
struct git_rebase_way {
    int kind;                    /* 'a' by patches, 'm' by merges, 0 where nothing said */
    int force;
    int over;                    /* go over all commits, wherever they stand */
    int signoff, committer_date, ignore_date, ignore_space;
    WORD_LIST *options;          /* those for git apply, last one first */
};

static int
git_rebase_both_ways (void)
{
    return git_fatal ("apply options and merge options cannot be used together");
}

/* The option WHAT needs a merge. Returns 0 or a status. */
static int
git_rebase_by_merge (struct git_rebase_way *way, const char *what)
{
    if (way->kind == 'a') return git_fatal ("%s requires the merge backend", what);
    way->kind = 'm';
    return 0;
}

/* Is W, at *P, one of the options for a rebase by patches? Returns 0 when not, 1
   when it was taken, or a status. */
static int
git_rebase_way_option (WORD_LIST **p, struct git_rebase_way *way)
{
    const char *w = (*p)->word->word, *value;
    if (!strcmp (w, "--apply")) {
        if (way->kind == 'm') return git_rebase_both_ways ();
        way->kind = 'a';
    }
    else if (!strcmp (w, "--signoff")) way->signoff = way->force = 1;
    else if (!strcmp (w, "--no-signoff")) way->signoff = 0;
    else if (!strcmp (w, "--committer-date-is-author-date")) way->committer_date = way->force = 1;
    else if (!strcmp (w, "--ignore-date") || !strcmp (w, "--reset-author-date"))
        way->ignore_date = way->force = 1;
    else if (!strcmp (w, "--ignore-whitespace")) way->ignore_space = 1;
    else if ((value = git_option_value (p, NULL, "--whitespace"))) {
        static const char *const known[] = { "fix", "strip", "warn", "nowarn", "error", "error-all" };
        size_t i = 0;
        while (i < 6 && strcmp (value, known[i])) i++;
        if (i == 6) return git_fatal ("Invalid whitespace option: '%s'", value);
        if (i < 2) way->over = 1;
        char word[32];
        snprintf (word, sizeof word, "--whitespace=%s", value);
        way->options = make_word_list (make_word (word), way->options);
    }
    else if (!strncmp (w, "-C", 2)) {
        value = w + 2;
        if (!*value) {
            if (!(*p)->next) {
                fflush (stdout);
                fputs ("error: switch `C' requires a value\n", stderr);
                return GIT_EXIT_USAGE;
            }
            *p = (*p)->next;
            value = (*p)->word->word;
        }
        if (value[strspn (value, "0123456789")] || strlen (value) > 9)
            return git_fatal ("switch `C' expects a numerical value");
        char word[16];
        snprintf (word, sizeof word, "-C%s", value);
        way->options = make_word_list (make_word (word), way->options);
    }
    else return 0;
    return 1;
}

/* Choose the way, once all options are known. ROOT is for --root without --onto,
   UPDATE says whether --update-refs was left to the settings. */
static int
git_rebase_way_settle (git_context *ctx, struct git_rebase_way *way, int root, int update)
{
    int rc = root ? git_rebase_by_merge (way, "--root without --onto") : 0;
    if (rc) return rc;
    if (way->options || way->kind == 'a') {
        if (way->kind == 'm') return git_rebase_both_ways ();
        if (update && bgit_config_bool (&ctx->cfg, "rebase.updateRefs", 0))
            return git_fatal ("apply options are incompatible with rebase.updateRefs.  "
                              "Consider adding --no-update-refs");
        way->kind = 'a';
    }
    if (!way->kind) {
        const char *set = bgit_config_get (&ctx->cfg, "rebase.backend");
        if (set && strcmp (set, "apply") && strcmp (set, "merge"))
            return git_fatal ("Unknown rebase backend: %s", set);
        way->kind = set && *set == 'a' ? 'a' : 'm';
    }
    if (way->kind == 'm') {
        const char *what = way->signoff ? "--signoff"
            : way->committer_date ? "--committer-date-is-author-date"
            : way->ignore_date ? "--reset-author-date" : NULL;
        if (what) return git_fatal ("git rebase %s is not supported here without --apply", what);
        return 0;
    }
    if (way->ignore_space)
        way->options = make_word_list (make_word ("--ignore-whitespace"), way->options);
    return 0;
}

/* The state that am keeps, and the names that go with it. */
static void
git_rebase_am (git_context *ctx, struct git_am *am, int quiet)
{
    memset (am, 0, sizeof *am);
    am->ctx = ctx;
    am->rebasing = am->threeway = 1;
    am->quiet = quiet;
    am->advice = git_rebase_advice;
    am->how.keep_cr = 1;
}

/* All letters are through, or am has stopped with STATUS. */
static int
git_rebase_applied (git_context *ctx, int status, int quiet)
{
    struct git_state state;
    char head_name[4096], onto[41];
    if (status) return status == GIT_EXIT_FATAL ? 1 : status;
    if (git_rebase_read (ctx, "head-name", head_name, sizeof head_name) < 0 ||
        git_rebase_read (ctx, "onto", onto, sizeof onto) < 0)
        return git_fatal ("cannot read the rebase state");
    char *rewritten = git_rebase_slurp (ctx, "rewritten");
    if (rewritten && *rewritten) {
        const char *kind[] = { "rebase", NULL };
        git_run_hook (ctx, "post-rewrite", kind, NULL, 0, rewritten);
    }
    free (rewritten);
    git_index_drop ();
    if (git_state_load (ctx, &state) < 0) return GIT_EXIT_FATAL;
    int rc = git_rebase_finish (ctx, &state, head_name, onto, quiet);
    git_state_release (&state);
    return rc;
}

/* HEAD stands on the new base: replay the N commits in IDS, oldest first. */
static int
git_rebase_apply_start (git_context *ctx, const struct git_rebase_way *way, char (*ids)[41],
                        size_t n, int quiet)
{
    struct git_am am;
    git_rebase_am (ctx, &am, quiet);
    am.signoff = way->signoff;
    am.committer_date = way->committer_date;
    am.ignore_date = way->ignore_date;
    if (way->options) am.options = REVERSE_LIST (copy_word_list (way->options), WORD_LIST *);
    int bad = 0;
    for (size_t i = 0; i < n && !bad; i++) {
        char name[32], text[96];
        snprintf (name, sizeof name, "%04zu", i + 1);
        snprintf (text, sizeof text, "From %s Mon Sep 17 00:00:00 2001\n\n", ids[i]);
        bad = git_am_state_write (ctx, name, text) < 0;
    }
    am.next = 1;
    am.last = (long) n;
    if (bad || git_am_note (&am) < 0) {
        git_fatal ("could not write the state of the rebase");
        fputs ("hint: To bring everything back, run \"git rebase --abort\".\n", stderr);
        return GIT_EXIT_FATAL;
    }
    int rc = git_am_run (&am);
    dispose_words (am.options);
    return git_rebase_applied (ctx, rc, quiet);
}

/* Go on after a stop, with ACTION "--continue" or "--skip". */
static int
git_rebase_apply_resume (git_context *ctx, const char *action)
{
    char quiet[8] = "";
    git_rebase_read (ctx, "quiet", quiet, sizeof quiet);
    WORD_LIST *words = make_word_list (make_word ("--resolvemsg"),
                                       make_word_list (make_word (git_rebase_advice), NULL));
    words = make_word_list (make_word (action), words);
    int rc = git_cmd_am (ctx, words);
    dispose_words (words);
    return git_rebase_applied (ctx, rc, *quiet == 't');
}

#endif /* BASH_OS_GIT_REBASE_APPLY_H */
