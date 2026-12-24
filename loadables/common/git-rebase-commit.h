/* git-rebase-commit.h: the commits a rebase makes: the hooks that hear of them,
   the message the editor is asked for, a run of squash and fixup, and which
   commit took the place of which.

   Written for bash-os from observed behaviour and the manual. MIT. */

/* In git-rebase.h. */
static int git_rebase_at_nothing (const struct git_state *state);

/* The tree of HEAD as the rebase has left it. */
static char git_rebase_seen[41];

/* A state file of the rebase as a whole, or NULL. The caller frees it. */
static char *
git_rebase_slurp (git_context *ctx, const char *name)
{
    char path[4096];
    unsigned char *text = NULL;
    size_t len = 0;
    if (git_rebase_path (ctx, name, path, sizeof path) < 0 ||
        bgit_state_slurp (path, &text, &len) < 0)
        return NULL;
    return git_message_room ((char *) text, len);
}

/* ---- what replaced what ---- */

/* The commits that are waiting became the one at HEAD. */
static void
git_rebase_rewritten_now (git_context *ctx, const struct git_state *state)
{
    char *waiting = git_rebase_slurp (ctx, "rewritten-pending");
    if (!waiting) return;
    char *list = git_rebase_slurp (ctx, "rewritten-list");
    struct git_text text = { NULL, 0, 0 };
    if (list) git_text_put (&text, list);
    for (char *at = waiting; strlen (at) >= 40; at += 41) {
        git_text_printf (&text, "%.40s %s\n", at, state->head);
        if (!at[40]) break;
    }
    if (text.s && git_rebase_write (ctx, "rewritten-list", text.s) == 0)
        git_rebase_forget (ctx, "rewritten-pending");
    free (text.s);
    free (list);
    free (waiting);
}

/* The commit OLD was replayed. With HOLD it is not settled yet into what:
   something is still to be melded into it, or the rebase stops there. */
static void
git_rebase_rewritten (git_context *ctx, const struct git_state *state, const char *old, int hold)
{
    char *waiting = git_rebase_slurp (ctx, "rewritten-pending");
    struct git_text text = { NULL, 0, 0 };
    if (waiting) git_text_put (&text, waiting);
    git_text_printf (&text, "%s\n", old);
    git_rebase_must (ctx, "rewritten-pending", text.s);
    free (text.s);
    free (waiting);
    if (!hold) git_rebase_rewritten_now (ctx, state);
}

/* ---- messages ---- */

/* Let prepare-commit-msg look at the message of a commit nobody is asked
   about. Returns 1, with a word about it, when it refuses. */
static int
git_rebase_prepared (git_context *ctx, char **message)
{
    size_t len;
    if (!git_hook_there (ctx, "prepare-commit-msg")) return 0;
    if (git_message_put (ctx, "COMMIT_EDITMSG", *message, strlen (*message)) < 0) return 1;
    if (git_commit_hook (ctx, "prepare-commit-msg", "COMMIT_EDITMSG", "message", 1)) {
        fflush (stdout);
        fprintf (stderr, "error: 'prepare-commit-msg' hook failed\n");
        return 1;
    }
    char *text = git_message_get (ctx, "COMMIT_EDITMSG", &len);
    if (!text) return 1;
    free (*message);
    *message = text;
    return 0;
}

/* Ask for the message of a commit, starting from TEXT, with git's note under
   it. KIND is what prepare-commit-msg is told; AMEND says that a commit is
   there already, EDITING that it is only being edited, and VERIFY runs
   pre-commit and commit-msg too. Returns the message, for the caller to free,
   or NULL when a hook, the editor or an empty message stands in the way. */
static char *
git_rebase_message_edit (git_context *ctx, struct git_state *state, const char *text,
                         const char *author, const char *kind, int amend, int editing,
                         int verify)
{
    char path[4096];
    if (snprintf (path, sizeof path, "%s/COMMIT_EDITMSG", ctx->repo.git_dir) >=
        (int) sizeof path)
        return NULL;
    if (verify && git_hook_there (ctx, "pre-commit")) {
        char index[4096];
        if (git_commit_hook (ctx, "pre-commit", NULL, NULL, 0)) return NULL;
        git_index_path (ctx, index, sizeof index);
        if (git_state_reread (state, index) < 0) return NULL;
    }
    FILE *out = fopen (path, "w");
    if (!out) return NULL;
    fputs (text, out);
    if (*text && text[strlen (text) - 1] != '\n') fputc ('\n', out);
    char committer[GIT_WHO_SIZE] = "";
    bgit_ident (&ctx->cfg, 1, committer, sizeof committer);
    git_commit_template (ctx, out, state, author, committer, amend, editing);
    if (fclose (out)) return NULL;
    if (git_commit_hook (ctx, "prepare-commit-msg", "COMMIT_EDITMSG", kind, 0)) return NULL;
    if (git_edit_file (ctx, path, 0) < 0) {
        fprintf (stderr, "Please supply the message using either -m or -F option.\n");
        return NULL;
    }
    if (verify && git_commit_hook (ctx, "commit-msg", "COMMIT_EDITMSG", NULL, 0)) return NULL;
    size_t len = 0;
    char *written = git_message_body (path, &len);
    if (written && len) return written;
    free (written);
    fflush (stdout);
    fprintf (stderr, "Aborting commit due to empty commit message.\n");
    return NULL;
}

/* ---- the commit at HEAD ---- */

/* Move HEAD to COMMIT in a rebase. It stands on no branch then, but when a
   command or the user has gone to one meanwhile, that one goes along, as with
   any commit that is made there. */
static int
git_rebase_go (git_context *ctx, struct git_state *state, const char *commit,
               const char *message)
{
    if (!state->branch) return git_head_detach (ctx, state, commit, message);
    if (bgit_ref_update (&ctx->repo, state->branch, commit,
                         state->have_head ? state->head : NULL, message) < 0)
        return -1;
    if (message)
        bgit_reflog_append (&ctx->repo, "HEAD", state->have_head ? state->head : NULL,
                            commit, message);
    return 0;
}

/* What `git commit` says about the commit WRITTEN that a rebase has made of
   the tree BEFORE, or of nothing when that is empty. */
static void
git_rebase_say_commit (git_context *ctx, const char *written, const char *message,
                       const char *author, const char *committer, int dated,
                       const char *before, const char *tree)
{
    char abbreviated[41], author_who[GIT_WHO_SIZE], committer_who[GIT_WHO_SIZE], subject[4096];
    git_abbrev (ctx, written, GIT_ABBREV, abbreviated, sizeof abbreviated);
    git_message_subject (message, subject, sizeof subject);
    printf ("[detached HEAD %s] %s\n", abbreviated, subject);
    git_ident_who (author, author_who, sizeof author_who);
    git_ident_who (committer, committer_who, sizeof committer_who);
    if (strcmp (author_who, committer_who)) printf (" Author: %s\n", author_who);
    const char *stamp = strrchr (author, '>');
    if (dated && stamp) {
        char shown[128];
        git_format_date (stamp + 2, 0, shown, sizeof shown);
        printf (" Date: %s\n", shown);
    }
    struct git_diff_format format;
    git_diff_format_init (&format);
    format.shortstat = 1;
    format.summary = 1;
    bgit_diff_entry *entries = NULL;
    size_t n_entries = 0;
    if (before && bgit_diff_trees (&ctx->odb, *before ? before : NULL, tree,
                                   &entries, &n_entries) == 0) {
        format.rename_limit = BGIT_RENAME_LIMIT;
        format.rename_limit_set = 1;
        git_find_renames (ctx, &format, &entries, &n_entries, 0);
        git_diff_emit (ctx, stdout, &format, entries, n_entries, 0, "");
        bgit_diff_free (entries, n_entries);
    }
}

/* Make the commit at HEAD again, with MESSAGE and the tree the index holds
   now; who wrote it and its parents stay. With HOOKS those that hear of a
   commit are told. Returns 0, 1 when a hook has moved HEAD, or -1. */
static int
git_rebase_amend (git_context *ctx, struct git_state *state, const char *message,
                  const char *reflog, int hooks, int quiet)
{
    struct git_commit at;
    char tree[41], author[GIT_WHO_SIZE], committer[GIT_WHO_SIZE], parent[41] = "", old[41];
    if (bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], state->index,
                         state->n_index, tree) < 0 ||
        bgit_ident (&ctx->cfg, 1, committer, sizeof committer) < 0 ||
        git_commit_read (ctx, state->head, &at) < 0)
        return -1;
    struct git_text body = { NULL, 0, 0 };
    git_text_printf (&body, "tree %s\n", tree);
    for (int i = 0; i < at.n_parents; i++)
        git_text_printf (&body, "parent %s\n", at.parents[i]);
    if (at.n_parents) memcpy (parent, at.parents[0], 41);
    int rc = git_commit_author (&at, author, sizeof author);
    git_commit_release (&at);
    char written[41];
    if (rc == 0) {
        git_text_printf (&body, "author %s\ncommitter %s\n\n", author, committer);
        git_text_put (&body, message);
        if (body.s[body.n - 1] != '\n') git_text_put (&body, "\n");
        rc = git_write_commit (ctx, body.s, body.n, written);
    }
    free (body.s);
    if (rc < 0) return -1;
    if (git_hook_ran && !git_head_stands (ctx, state, "fatal: ")) return 1;

    char before[41] = "";
    if (*parent) bgit_commit_tree (&ctx->odb, parent, before);
    /* The same commit again is no step to write down. */
    memcpy (old, state->head, 41);
    if (strcmp (written, old) && git_rebase_go (ctx, state, written, reflog) < 0) return -1;
    memcpy (state->head, written, 41);
    memcpy (state->head_tree, tree, 41);
    memcpy (git_rebase_seen, tree, 41);
    if (hooks) {
        const char *kind[] = { "amend", NULL };
        char pair[90];
        snprintf (pair, sizeof pair, "%s %s\n", old, written);
        git_commit_hook (ctx, "post-commit", NULL, NULL, quiet);
        git_run_hook (ctx, "post-rewrite", kind, NULL, 0, pair);
    }
    if (!quiet)
        git_rebase_say_commit (ctx, written, message, author, committer, 1, before, tree);
    return hooks ? git_state_follow (ctx, state) : 0;
}

/* Ask for the message of the commit at HEAD, starting from TEXT, and make it
   again. DOING is what the reflog and the hooks are told. Returns 0, 1 when
   there is no message, or -1. */
static int
git_rebase_amend_asked (git_context *ctx, struct git_state *state, const char *text,
                        const char *doing, const char *kind, int editing, int verify,
                        int quiet)
{
    struct git_commit at;
    char author[GIT_WHO_SIZE], action[1100], reflog[2300];
    if (git_commit_read (ctx, state->head, &at) < 0) return -1;
    int rc = git_commit_author (&at, author, sizeof author);
    git_commit_release (&at);
    if (rc < 0) return -1;
    snprintf (action, sizeof action, "%s (%s)", git_action ("rebase"), doing);
    git_hook_action = action;
    char *written = git_rebase_message_edit (ctx, state, text, author, kind, 1, editing, verify);
    if (written) {
        snprintf (reflog, sizeof reflog, "%s: %.*s", action, (int) strcspn (written, "\n"),
                  written);
        rc = git_rebase_amend (ctx, state, written, reflog, 1, quiet);
    } else rc = 1;
    git_hook_action = NULL;
    free (written);
    return rc;
}

/* ---- a run of squash and fixup ---- */

#define GIT_MELD_BEGIN "# This is a combination of "

/* What has come together so far. It waits in the files git has for it when
   the rebase stops: message-squash, message-fixup and current-fixups. */
struct git_meld {
    char *text;                 /* all messages, under git's notes */
    char *first;                /* the message of the first, while there are only fixups */
    char *list;                 /* the commands */
    int n;
};

static void
git_meld_release (struct git_meld *meld)
{
    free (meld->text);
    free (meld->first);
    free (meld->list);
    memset (meld, 0, sizeof *meld);
}

static void
git_meld_forget (git_context *ctx)
{
    git_rebase_forget (ctx, "message-squash");
    git_rebase_forget (ctx, "message-fixup");
    git_rebase_forget (ctx, "current-fixups");
}

static void
git_meld_load (git_context *ctx, struct git_meld *meld)
{
    memset (meld, 0, sizeof *meld);
    meld->list = git_rebase_slurp (ctx, "current-fixups");
    for (const char *at = meld->list; at && *at; meld->n++) {
        at += strcspn (at, "\n");
        if (*at) at++;
    }
    if (!meld->n) return;
    meld->text = git_rebase_slurp (ctx, "message-squash");
    /* A squash among them needs all of the messages. */
    if (strncmp (meld->list, "squash ", 7) && !strstr (meld->list, "\nsquash "))
        meld->first = git_rebase_slurp (ctx, "message-fixup");
}

/* The files were not written after the last one was melded in, but the commit carries
   the message with all of git's notes. Take it from there: 1 when it could be. */
static int
git_meld_from_head (struct git_meld *meld, char *text)
{
    static const char skipped[] = "\n# The commit message #2 will be skipped:\n";
    if (!text || strncmp (text, GIT_MELD_BEGIN, sizeof GIT_MELD_BEGIN - 1)) return 0;
    int n = atoi (text + sizeof GIT_MELD_BEGIN - 1) - 1;
    if (n < 1 || n > 100000) return 0;
    int squash = strstr (text, "\n# This is the commit message #") != NULL;
    struct git_text list = { NULL, 0, 0 };
    for (int i = 0; i < n; i++)
        git_text_printf (&list, "%s %s\n", squash ? "squash" : "fixup", GIT_NULL_ID);
    const char *from = strstr (text, "1st commit message:\n\n"), *to = strstr (text, skipped);
    git_meld_release (meld);
    if (!squash && from && to && to > from) {
        from += strlen ("1st commit message:\n\n");
        meld->first = strndup (from, (size_t) (to - from));
    }
    meld->text = text;
    meld->list = list.s;
    meld->n = n;
    return 1;
}

static int
git_meld_save (git_context *ctx, const struct git_meld *meld)
{
    /* The list goes last: it says how many there are. */
    if ((meld->first && git_rebase_write (ctx, "message-fixup", meld->first) < 0) ||
        git_rebase_write (ctx, "message-squash", meld->text) < 0 ||
        git_rebase_write (ctx, "current-fixups", meld->list) < 0) return -1;
    if (!meld->first) git_rebase_forget (ctx, "message-fixup");
    return 0;
}

/* The message of a commit, with a newline at its end. The caller frees it. */
static char *
git_rebase_message_of (git_context *ctx, const char *commit)
{
    struct git_commit read;
    if (git_commit_read (ctx, commit, &read) < 0) return NULL;
    size_t len = strlen (read.message);
    char *text = xmalloc (len + 2);
    memcpy (text, read.message, len + 1);
    if (!len || text[len - 1] != '\n') strcpy (text + len, "\n");
    git_commit_release (&read);
    return text;
}

/* The C or c of `fixup -C` and `fixup -c`, or 0. */
static int
git_meld_kind (const char *command)
{
    const char *option = strstr (command, " -");
    return option ? option[2] : 0;
}

/* Does the message of a run need somebody to look at it? */
static int
git_meld_asks (const char *list)
{
    return list && (strstr (list, "squash ") || strstr (list, "fixup -c "));
}

/* MESSAGE under the notes, as one that does not count. */
static void
git_meld_skipped (struct git_text *text, const char *message, size_t len)
{
    for (const char *at = message, *end = message + len; at < end; ) {
        size_t line = strcspn (at, "\n");
        git_text_printf (text, "#%s%.*s\n", line ? " " : "", (int) line, at);
        at += line + 1;
    }
}

/* What came together so far does not count any more: fixup -C has another
   message. */
static void
git_meld_skip_all (struct git_text *out, const char *text)
{
    static const char first[] = "# This is the 1st commit message:", other[] = "# This is the commit message #";
    const char *at = text;
    while (*at) {
        size_t line = strcspn (at, "\n");
        int is_first = !strncmp (at, first, sizeof first - 1), number = 0;
        if (is_first || (!strncmp (at, other, sizeof other - 1) &&
                         sscanf (at + sizeof other - 1, "%d:", &number) == 1)) {
            if (is_first) git_text_put (out, "# The 1st commit message will be skipped:\n\n");
            else git_text_printf (out, "# The commit message #%d will be skipped:\n\n", number);
            at += line;
            while (*at == '\n') at++;
            /* Up to the blank line in front of the next note, or the end. */
            const char *end = at;
            while (*end && strncmp (end, "\n# This is the commit message #", 31) &&
                   strncmp (end, "\n# The commit message #", 23))
                end += strcspn (end, "\n") + (end[strcspn (end, "\n")] != 0);
            git_meld_skipped (out, at, (size_t) (end - at));
            at = end;
            continue;
        }
        git_text_printf (out, "%.*s\n", (int) line, at);
        at += line + (at[line] != 0);
    }
}

/* COMMIT comes into the commit at HEAD, by the command VERB, of the KIND that
   git_meld_kind names. */
static int
git_meld_add (git_context *ctx, const struct git_state *state, struct git_meld *meld,
              const char *verb, int kind, const char *commit)
{
    int fixup = !strcmp (verb, "fixup");
    struct git_text text = { NULL, 0, 0 }, list = { NULL, 0, 0 };
    git_meld_load (ctx, meld);
    char *more = git_rebase_message_of (ctx, commit);
    char *head = !meld->n || !meld->text ? git_rebase_message_of (ctx, state->head) : NULL;
    if (head && !git_meld_from_head (meld, head)) {
        meld->n = 0;
        free (meld->first);
        meld->first = head;
        if (meld->first)
            git_text_printf (&text, GIT_MELD_BEGIN "2 commits.\n# This is the 1st commit message:"
                                    "\n\n%s", meld->first);
    } else if (meld->text)
        git_text_printf (&text, GIT_MELD_BEGIN "%d commits.%s", meld->n + 2,
                         meld->text + strcspn (meld->text, "\n"));
    if (!more || !text.s) {
        free (more);
        free (text.s);
        return -1;
    }
    int squashed = meld->n && meld->list && strstr (meld->list, "squash ");
    if (!fixup || kind) {
        int asks = !fixup || kind == 'c' || (meld->n && git_meld_asks (meld->list));
        free (meld->first);
        meld->first = NULL;
        if (kind && !squashed) {
            struct git_text skipped = { NULL, 0, 0 };
            git_meld_skip_all (&skipped, text.s);
            free (text.s);
            text = skipped;
        }
        git_text_printf (&text, "\n# This is the commit message #%d:\n\n", meld->n + 2);
        const char *rest = more;
        /* The subject only said where the commit belongs. */
        if (!strncmp (more, "amend!", 6) || ((!kind || squashed) &&
            (!strncmp (more, "fixup!", 6) || !strncmp (more, "squash!", 7)))) {
            for (; *rest && *rest != '\n'; rest += strcspn (rest, "\n") + 1)
                git_text_printf (&text, "# %.*s\n", (int) strcspn (rest, "\n"), rest);
        }
        if (!asks) meld->first = savestring (rest + strspn (rest, "\n"));
        git_text_put (&text, rest);
    } else {
        git_text_printf (&text, "\n# The commit message #%d will be skipped:\n\n", meld->n + 2);
        git_meld_skipped (&text, more, strlen (more));
    }
    git_text_printf (&list, "%s%s%s%s%.1s %s\n", meld->n ? meld->list : "",
                     meld->n && meld->list[strlen (meld->list) - 1] != '\n' ? "\n" : "",
                     verb, kind ? " -" : "", kind == 'c' ? "c" : kind ? "C" : "", commit);
    free (more);
    free (meld->text);
    free (meld->list);
    meld->text = text.s;
    meld->list = list.s;
    meld->n++;
    return 0;
}

/* A rebase goes on behind a squash or fixup. With SKIPPED that one was left
   out. When no other follows, MORE being 0, a commit that still has the notes
   of the run gets its message now. Returns 0, 1 without a message, or -1. */
static int
git_meld_tidy (git_context *ctx, struct git_state *state, int skipped, int more, int quiet)
{
    struct git_meld meld;
    int rc = 0;
    git_meld_load (ctx, &meld);
    if (skipped && meld.n) {
        size_t len = strlen (meld.list);
        if (len && meld.list[len - 1] == '\n') len--;
        while (len && meld.list[len - 1] != '\n') len--;
        int own = !strncmp (meld.list + len, "fixup -", 7);
        meld.list[len] = '\0';
        meld.n--;
        /* Its message is not the one any more: the commit before it knows. */
        if (own) {
            free (meld.first);
            meld.first = meld.n && !git_meld_asks (meld.list) ? git_rebase_message_of (ctx, state->head) : NULL;
            if (meld.first) git_message_clean (meld.first, strlen (meld.first), 1);
        }
    }
    char *text = meld.n ? git_rebase_message_of (ctx, state->head) : NULL;
    if (text && more && skipped) {
        free (meld.text);
        meld.text = text;
        text = NULL;
        rc = git_meld_save (ctx, &meld);
    } else if (text && !more && !strncmp (text, GIT_MELD_BEGIN, strlen (GIT_MELD_BEGIN))) {
        if (git_meld_asks (meld.list))
            rc = git_rebase_amend_asked (ctx, state, text, "continue", "commit", 1, 0, quiet);
        else {
            char reflog[2300];
            if (!meld.first) {
                git_message_clean (text, strlen (text), 1);
                meld.first = text;
                text = NULL;
            }
            snprintf (reflog, sizeof reflog, "%s (continue): %.*s", git_action ("rebase"),
                      (int) strcspn (meld.first, "\n"), meld.first);
            rc = git_rebase_amend (ctx, state, meld.first, reflog, 0, 1);
        }
    }
    if (!rc && (!meld.n || !more)) git_meld_forget (ctx);
    free (text);
    git_meld_release (&meld);
    return rc;
}

static int git_commit_is_empty (git_context *ctx, const char *id);

/* Does COMMIT, whose changes are staged, take back all that the one at HEAD has
   done? One with nothing in it from the start does not. */
static int
git_meld_takes_all (git_context *ctx, const struct git_state *state, const char *commit)
{
    struct git_commit at;
    char staged[41], before[41] = "";
    if (bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], state->index, state->n_index, staged) < 0 ||
        git_commit_is_empty (ctx, commit) || git_commit_read (ctx, state->head, &at) < 0) return 0;
    if (at.n_parents == 1) bgit_commit_tree (&ctx->odb, at.parents[0], before);
    git_commit_release (&at);
    return !strcmp (staged, before);
}

/* Is what comes behind line I of the todo list a squash or a fixup? */
static int
git_meld_follows (char (*todo)[GIT_TODO_LINE], int n_todo, int i)
{
    while (++i < n_todo) {
        char command[32], name[GIT_TODO_LINE];
        const char *rest = "", *verb;
        if (!git_rebase_todo_parse (todo[i], command, sizeof command, name, sizeof name, &rest))
            continue;
        verb = git_rebase_command (command);
        if (verb && (!strcmp (verb, "drop") || !strcmp (verb, "noop"))) continue;
        return verb && (!strcmp (verb, "squash") || !strcmp (verb, "fixup"));
    }
    return 0;
}
