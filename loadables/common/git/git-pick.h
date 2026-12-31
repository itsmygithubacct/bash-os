/* SPDX-License-Identifier: MIT */
/* git-pick.h - `git cherry-pick` and `git revert`.

   Included by git.c after the merge, commit and message helpers it uses.

   Both are one operation with the sides swapped: take the change one commit
   made against its parent and merge it into HEAD, forwards for a pick and
   backwards for a revert. A list of commits is worked through one by one;
   what is left of it stands in .git/sequencer, in the form git itself
   keeps it, so that --continue, --skip and --abort can go on from there. */

#ifndef BASH_OS_GIT_PICK_H
#define BASH_OS_GIT_PICK_H

enum { GIT_EMPTY_STOP, GIT_EMPTY_DROP, GIT_EMPTY_KEEP };

struct git_pick {
    int reverting;
    int no_commit, signoff, origin, fast_forward, reference;
    int edit;                           /* -1 until --edit or --no-edit */
    int allow_empty, allow_no_message;
    int empty;                          /* what to do with one that has
                                           nothing left to change */
    int mainline;
    int was_empty;                      /* it stopped as nothing is left of it */
    int told;                           /* why it stopped was said */
    int dated;                          /* say when it was written */
    const char *strategy;
    const char *favor[8];               /* -X, as given */
    int n_favor;
};

#define GIT_PICK_VERB(pick) ((pick)->reverting ? "revert" : "cherry-pick")
#define GIT_PICK_HEAD(pick) ((pick)->reverting ? "REVERT_HEAD" : "CHERRY_PICK_HEAD")

/* The last word on a command that could not do its work. */
static int
git_pick_failed (const struct git_pick *pick)
{
    return git_fatal ("%s failed", GIT_PICK_VERB (pick));
}

static void
git_pick_error (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    fputs ("error: ", stderr);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
}

/* DOING cannot be done while paths are unmerged. */
static void
git_unmerged_error (const char *doing)
{
    git_pick_error ("%s is not possible because you have unmerged files.", doing);
    fputs ("hint: Fix them up in the work tree, and then use 'git add/rm <file>'\n"
           "hint: as appropriate to mark resolution and make a commit.\n", stderr);
}

static int
git_index_unmerged (const struct git_state *state)
{
    for (size_t i = 0; i < state->n_index; i++)
        if ((state->index[i].flags >> 12) & 3) return 1;
    return 0;
}

/* What `git commit` says when paths are unmerged, and its status. */
static int
git_commit_unmerged (const struct git_state *state)
{
    git_unmerged_error ("Committing");
    git_fatal ("Exiting because of an unresolved conflict.");
    const char *last = "";
    for (size_t i = 0; i < state->n_index; i++)
        if (((state->index[i].flags >> 12) & 3) && strcmp (state->index[i].path, last)) {
            char quoted[BGIT_QUOTED_PATH];
            last = state->index[i].path;
            printf ("U\t%s\n", bgit_quote_path (last, quoted, sizeof quoted));
        }
    return GIT_EXIT_FATAL;
}

/* The tree of nothing at all, which a first commit is held against. */
static int
git_empty_tree (git_context *ctx, char tree[41])
{
    return bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], NULL, 0, tree);
}

/* ---- the state of a sequence -------------------------------------------- */

/* Besides git's own files there is `begun`: the commit that is being taken over and
   where HEAD stood before. The list alone does not say whether its first line is done.
   It goes when a commit stops for somebody to look at it; whoever goes on after that
   without CHERRY_PICK_HEAD has left the commit out on purpose. When a commit could not
   even be tried, as with changes in the way, it stays with the word "seen": --continue
   tries again and --skip leaves the commit out. Without that word nobody was told of
   this commit, and --skip does not leave it out. */

static void
git_sequence_remove (git_context *ctx)
{
    /* The list goes last: as long as it is there, there is something to end. What a
       write that was cut off has left goes as well. */
    static const char *const files[] = { "head", "opts", "abort-safety", "begun", "todo",
                                         NULL };
    char name[64], path[4096];
    for (int i = 0; files[i]; i++) {
        snprintf (name, sizeof name, "sequencer/%s", files[i]);
        git_remove_state_file (ctx, name);
    }
    if (git_state_file (ctx, "sequencer", path, sizeof path) == 0) rmdir (path);
    git_remove_state_file (ctx, "ABORTING");
}

static int
git_sequence_exists (git_context *ctx)
{
    char path[4096];
    struct stat st;
    /* The list is written last; before it nothing has begun. */
    if (git_state_file (ctx, "sequencer/todo", path, sizeof path) < 0) return 0;
    if (lstat (path, &st) == 0) return 1;
    bgit_told (path, errno);
    return 0;
}

/* One of its files as a string the caller frees, or NULL when it is not there. */
static char *
git_sequence_read (git_context *ctx, const char *name)
{
    char path[4096];
    unsigned char *data = NULL;
    size_t len = 0;
    return git_state_file (ctx, name, path, sizeof path) < 0 ||
           bgit_state_slurp (path, &data, &len) < 0 ? NULL : (char *) data;
}

/* The same for a word about it only: NULL as well when it cannot be read. */
static char *
git_sequence_look (git_context *ctx, const char *name)
{
    char path[4096];
    unsigned char *data = NULL;
    size_t len = 0;
    if (git_state_file (ctx, name, path, sizeof path) < 0 ||
        access (path, R_OK) < 0 || bgit_slurp_file (path, &data, &len) < 0)
        return NULL;
    char *text = realloc (data, len + 1);
    if (!text) { free (data); return NULL; }
    text[len] = '\0';
    return text;
}

/* Which of the two is part way through a list: 1 for a pick, 2 for a
   revert, 0 for neither. */
static int
git_sequence_verb (git_context *ctx)
{
    char *todo = git_sequence_look (ctx, "sequencer/todo");
    int verb = !todo ? 0 : !strncmp (todo, "pick ", 5) ? 1
             : !strncmp (todo, "revert ", 7) ? 2 : 0;
    free (todo);
    return verb;
}

/* A commit was made some other way while a list was being worked through:
   if it was the last one, the list is done. */
static void
git_sequence_committed (git_context *ctx)
{
    char *todo = git_sequence_look (ctx, "sequencer/todo");
    if (!todo) return;
    const char *nl = strchr (todo, '\n');
    char *begun = git_sequence_look (ctx, "sequencer/begun");
    if (!begun && (!nl || !nl[1])) git_sequence_remove (ctx);
    free (begun);
    free (todo);
}

static int
git_sequence_mark (git_context *ctx)
{
    char head[41] = "", line[64] = "";
    if (bgit_ref_resolve (&ctx->repo, "HEAD", head, NULL) == 0)
        snprintf (line, sizeof line, "%s\n", head);
    return git_try_state_file (ctx, "sequencer/abort-safety", line);
}

static int
git_sequence_begin (git_context *ctx, const char *id, int seen)
{
    char head[41] = "", line[100];
    bgit_ref_resolve (&ctx->repo, "HEAD", head, NULL);
    snprintf (line, sizeof line, "%s %s%s\n", id, head, seen ? " seen" : "");
    return git_try_state_file (ctx, "sequencer/begun", line);
}

/* Is COMMIT what taking over TAKEN made? A pick keeps the author with the date, a
   revert says what it takes back. */
static int
git_sequence_is_of (git_context *ctx, const struct git_commit *commit, const char *taken,
                    int reverting)
{
    static const char says[] = "This reverts commit ";
    if (reverting) {
        const char *at = commit->message ? strstr (commit->message, says) : NULL;
        if (!at) return 0;
        at += sizeof says - 1;
        size_t n = strspn (at, "0123456789abcdef");
        return n >= 4 && n <= 40 && !strncmp (at, taken, n);
    }
    struct git_commit from;
    char one[GIT_WHO_SIZE], other[GIT_WHO_SIZE];
    if (git_commit_read (ctx, taken, &from) < 0) return 0;
    int same = git_commit_author (&from, one, sizeof one) == 0 &&
               git_commit_author (commit, other, sizeof other) == 0 && !strcmp (one, other);
    git_commit_release (&from);
    return same;
}

/* Was FIRST, the first of the list, begun but never made into a commit? */
static int
git_sequence_unmade (git_context *ctx, const char *first, int reverting)
{
    char *begun = git_sequence_read (ctx, "sequencer/begun");
    char at[41] = "", before[41] = "";
    int unmade = begun && !strncmp (begun, first, 40) && begun[40] == ' ';
    if (unmade) snprintf (before, sizeof before, "%.*s", (int) strcspn (begun + 41, " \n"),
                          begun + 41);
    free (begun);
    if (!unmade || bgit_ref_resolve (&ctx->repo, "HEAD", at, NULL) < 0) return unmade;
    for (int i = 0; i < 1000 && strcmp (at, before); i++) {
        struct git_commit commit;
        if (!strcmp (at, first)) return 0;
        if (git_commit_read (ctx, at, &commit) < 0) break;
        int made = git_sequence_is_of (ctx, &commit, first, reverting);
        if (commit.n_parents) memcpy (at, commit.parents[0], 41);
        int end = !commit.n_parents;
        git_commit_release (&commit);
        if (made) return 0;
        if (end) break;
    }
    return 1;
}

/* Has HEAD stayed where the last step left it? */
static int
git_sequence_safe (git_context *ctx)
{
    char *mark = git_sequence_read (ctx, "sequencer/abort-safety");
    char head[41] = "";
    bgit_ref_resolve (&ctx->repo, "HEAD", head, NULL);
    int safe = mark && !strncmp (mark, head, strlen (head)) &&
               strcspn (mark, "\n") == strlen (head);
    free (mark);
    return safe;
}

static int
git_sequence_write_options (git_context *ctx, const struct git_pick *pick)
{
    struct git_text text = { NULL, 0, 0 };
    int rc = 0;
    git_text_add (&text, "", 0);
    if (pick->no_commit) git_text_put (&text, "\tno-commit = true\n");
    if (pick->edit >= 0)
        git_text_printf (&text, "\tedit = %s\n", pick->edit ? "true" : "false");
    if (pick->allow_empty) git_text_put (&text, "\tallow-empty = true\n");
    if (pick->allow_no_message) git_text_put (&text, "\tallow-empty-message = true\n");
    if (pick->empty == GIT_EMPTY_DROP)
        git_text_put (&text, "\tdrop-redundant-commits = true\n");
    if (pick->empty == GIT_EMPTY_KEEP)
        git_text_put (&text, "\tkeep-redundant-commits = true\n");
    if (pick->signoff) git_text_put (&text, "\tsignoff = true\n");
    if (pick->origin) git_text_put (&text, "\trecord-origin = true\n");
    if (pick->fast_forward) git_text_put (&text, "\tallow-ff = true\n");
    if (pick->mainline) git_text_printf (&text, "\tmainline = %d\n", pick->mainline);
    if (pick->strategy) git_text_printf (&text, "\tstrategy = %s\n", pick->strategy);
    for (int i = 0; i < pick->n_favor; i++)
        git_text_printf (&text, "\tstrategy-option = %s\n", pick->favor[i]);
    if (text.n) {
        git_text_insert (&text, 0, "[options]\n", 10);
        rc = git_try_state_file (ctx, "sequencer/opts", text.s);
    }
    free (text.s);
    return rc;
}

/* The options a list was started with, over what this command was given.
   The text they are read from is kept: the options point into it. */
static void
git_sequence_read_options (git_context *ctx, struct git_pick *pick)
{
    char *text = git_sequence_read (ctx, "sequencer/opts");
    for (char *line = text; line && *line;) {
        char *nl = strchr (line, '\n'), *equals = strstr (line, " = ");
        if (nl) *nl = '\0';
        if (equals && (!nl || equals < nl)) {
            char *name = line + strspn (line, " \t"), *value = equals + 3;
            int yes = !strcmp (value, "true");
            *equals = '\0';
            if (!strcmp (name, "no-commit")) pick->no_commit = yes;
            else if (!strcmp (name, "edit")) pick->edit = yes;
            else if (!strcmp (name, "allow-empty")) pick->allow_empty = yes;
            else if (!strcmp (name, "allow-empty-message")) pick->allow_no_message = yes;
            else if (!strcmp (name, "signoff")) pick->signoff = yes;
            else if (!strcmp (name, "record-origin")) pick->origin = yes;
            else if (!strcmp (name, "allow-ff")) pick->fast_forward = yes;
            else if (!strcmp (name, "mainline")) pick->mainline = atoi (value);
            else if (!strcmp (name, "strategy")) pick->strategy = value;
            else if (!strcmp (name, "drop-redundant-commits") && yes)
                pick->empty = GIT_EMPTY_DROP;
            else if (!strcmp (name, "keep-redundant-commits") && yes)
                pick->empty = GIT_EMPTY_KEEP;
            else if (!strcmp (name, "strategy-option") && pick->n_favor < 8)
                pick->favor[pick->n_favor++] = value;
        }
        line = nl ? nl + 1 : NULL;
    }
}

/* What is left to do, the first line being the one at hand. */
static int
git_sequence_write_todo (git_context *ctx, const struct git_pick *pick,
                         char (*ids)[41], size_t n)
{
    struct git_text text = { NULL, 0, 0 };
    git_text_add (&text, "", 0);
    for (size_t i = 0; i < n; i++) {
        struct git_commit commit;
        char abbreviated[41], subject[4096] = "";
        git_abbrev (ctx, ids[i], GIT_ABBREV, abbreviated, sizeof abbreviated);
        if (git_commit_read (ctx, ids[i], &commit) == 0) {
            git_subject (&commit, subject, sizeof subject);
            git_commit_release (&commit);
        }
        git_text_printf (&text, "%s %s %s\n", pick->reverting ? "revert" : "pick",
                         abbreviated, subject);
    }
    int rc = git_try_state_file (ctx, "sequencer/todo", text.s);
    free (text.s);
    return rc;
}

/* The list as it was left: 0, or -1 when it cannot be read. */
static int
git_sequence_read_todo (git_context *ctx, struct git_pick *pick,
                        char (**ids)[41], size_t *n)
{
    char *todo = git_sequence_read (ctx, "sequencer/todo");
    if (!todo) return -1;
    size_t room = 1;
    for (const char *p = todo; *p; p++) room += *p == '\n';
    *ids = xmalloc (room * sizeof **ids);
    *n = 0;
    int bad = 0;
    for (char *line = todo; *line;) {
        size_t len = strcspn (line, "\n");
        char verb[16], name[128];
        if (len && *line != '#') {
            char object[41];
            if (sscanf (line, "%15s %127s", verb, name) != 2 ||
                (strcmp (verb, "pick") && strcmp (verb, "revert")) ||
                git_resolve (ctx, name, object, NULL) < 0 ||
                bgit_peel_to_type (&ctx->odb, object, BGIT_COMMIT, (*ids)[*n]) < 0)
                bad = 1;
            else {
                pick->reverting = !strcmp (verb, "revert");
                (*n)++;
            }
        }
        line += len + (line[len] == '\n');
    }
    free (todo);
    if (bad) free (*ids);
    return bad ? -1 : 0;
}

/* ---- going back --------------------------------------------------------- */

/* Put the index and the files it changed back to COMMIT, and HEAD with
   them. A change that was never staged stays where it is, and one in a file
   that would have to be written over stops the whole. */
static int
git_pick_reset (git_context *ctx, const char *commit, int aborting)
{
    struct git_state state;
    char tree[41];
    if (git_state_load (ctx, &state) < 0) return -1;
    int rc = bgit_commit_tree (&ctx->odb, commit, tree) < 0 ? -1
             : aborting ? git_abort_reset (ctx, &state, tree, "pick", commit)
                        : git_reset_merge (ctx, &state, tree);
    if (rc) git_fatal ("Could not reset index file to revision '%s'.", commit);
    else {
        char reflog_text[128];
        snprintf (reflog_text, sizeof reflog_text, "reset: moving to %s", commit);
        const char *reflog = git_reset_action (reflog_text);
        git_orig_head (ctx, state.head);
        if (strcmp (commit, state.head) &&
            bgit_ref_update (&ctx->repo, state.branch ? state.branch : "HEAD", commit,
                             state.head, reflog) < 0)
            rc = -1;
        if (!rc && (state.branch || !strcmp (commit, state.head)))
            bgit_reflog_append (&ctx->repo, "HEAD", state.head, commit, reflog);
        if (!rc) git_forget_operation (ctx);
    }
    git_state_release (&state);
    return rc ? -1 : 0;
}

/* ---- making the commit -------------------------------------------------- */

/* The summary a picked or reverted commit prints: where it landed, who
   wrote it and when, then what it changed. */
static void
git_pick_summary (git_context *ctx, const struct git_pick *pick,
                  const struct git_state *state,
                  const char *commit, const char *title, const char *author,
                  const char *committer, const char *old_tree,
                  const char *new_tree)
{
    char abbreviated[41], author_who[GIT_WHO_SIZE], committer_who[GIT_WHO_SIZE], shown[128];
    git_abbrev (ctx, commit, GIT_ABBREV, abbreviated, sizeof abbreviated);
    const char *branch = state->branch && !strncmp (state->branch, "refs/heads/", 11)
                         ? state->branch + 11 : "detached HEAD";
    printf ("[%s%s %s] %s\n", branch, state->have_head ? "" : " (root-commit)",
            abbreviated, title);
    git_ident_who (author, author_who, sizeof author_who);
    git_ident_who (committer, committer_who, sizeof committer_who);
    if (strcmp (author_who, committer_who)) printf (" Author: %s\n", author_who);
    const char *stamp = strrchr (author, '>');
    git_format_date (stamp ? stamp + 2 : "", 0, shown, sizeof shown);
    if (pick->dated) printf (" Date: %s\n", shown);

    struct git_diff_format format;
    git_diff_format_init (&format);
    format.shortstat = 1;
    format.summary = 1;
    bgit_diff_entry *entries = NULL;
    size_t n = 0;
    if (bgit_diff_trees (&ctx->odb, old_tree, new_tree, &entries, &n) == 0) {
        format.rename_limit = BGIT_RENAME_LIMIT;
        format.rename_limit_set = !pick->reverting;
        git_find_renames (ctx, &format, &entries, &n, 0);
        git_diff_emit (ctx, stdout, &format, entries, n, 0, "");
        bgit_diff_free (entries, n);
    }
}

/* Let the message be edited: 0, or the status to end with. */
static int
git_pick_edit (git_context *ctx, struct git_state *state, const char *author,
               const char *committer, char **message, int concluding)
{
    char path[4096];
    if (git_state_file (ctx, "COMMIT_EDITMSG", path, sizeof path) < 0)
        return GIT_EXIT_FATAL;
    FILE *out = fopen (path, "w");
    if (!out) return git_fatal ("could not write '%s'", path);
    fputs (*message, out);
    git_commit_template (ctx, out, state, author, committer, 0, 0);
    fclose (out);
    if (git_commit_hook (ctx, "prepare-commit-msg", "COMMIT_EDITMSG", "merge", 0)) return 1;
    if (git_edit_file (ctx, path, 0) < 0) {
        fputs ("Please supply the message using either -m or -F option.\n", stderr);
        return 1;
    }
    if (concluding && git_commit_hook (ctx, "commit-msg", "COMMIT_EDITMSG", NULL, 0)) return 1;
    char *text = git_sequence_read (ctx, "COMMIT_EDITMSG");
    if (!text || !(text = git_message_room (text, strlen (text))))
        return git_fatal ("could not read commit message");
    git_message_clean (text, strlen (text), 1);
    free (*message);
    *message = text;
    return 0;
}

/* The tree of the commit that was just made, when a hook has run there. */
static char git_pick_seen[41];

static void
git_pick_forget (git_context *ctx)
{
    git_remove_state_file (ctx, "CHERRY_PICK_HEAD");
    git_remove_state_file (ctx, "REVERT_HEAD");
    git_remove_state_file (ctx, "MERGE_MSG");
}

/* Write a commit of TREE, move the branch to it and say so. WHY is what
   the reflog says before the subject. */
static int
git_pick_commit (git_context *ctx, struct git_pick *pick, struct git_state *state,
                 const char *tree, char **message, const char *author,
                 const char *why)
{
    char committer[GIT_WHO_SIZE], commit[41];
    if (bgit_ident (&ctx->cfg, 1, committer, sizeof committer) < 0)
        return git_fatal ("cannot determine the identity to use");
    int edit = pick->edit >= 0 ? pick->edit : pick->reverting && isatty (STDIN_FILENO);
    /* What a stop left is committed as `git commit` does it. */
    int concluding = !strncmp (why, "commit", 6);
    if (edit) {
        int rc = git_pick_edit (ctx, state, author, committer, message, concluding);
        if (rc) return rc;
        if (!**message && !pick->allow_no_message) {
            fflush (stdout);
            fputs ("Aborting commit due to empty commit message.\n", stderr);
            return 1;
        }
    } else if (git_hook_there (ctx, "prepare-commit-msg") ||
               (concluding && git_hook_there (ctx, "commit-msg"))) {
        size_t len;
        if (git_message_put (ctx, "COMMIT_EDITMSG", *message, strlen (*message)) < 0)
            return GIT_EXIT_FATAL;
        if (git_commit_hook (ctx, "prepare-commit-msg", "COMMIT_EDITMSG",
                             concluding ? "merge" : "message", 1)) {
            if (concluding) return 1;
            fflush (stdout);
            fprintf (stderr, "error: 'prepare-commit-msg' hook failed\n");
            return git_pick_failed (pick);
        }
        if (concluding && git_commit_hook (ctx, "commit-msg", "COMMIT_EDITMSG", NULL, 1))
            return 1;
        char *text = git_message_get (ctx, "COMMIT_EDITMSG", &len);
        if (!text) return git_fatal ("could not read commit message");
        if (concluding) git_message_clean (text, len, 0);
        free (*message);
        *message = text;
        if (!*text && concluding) {
            fflush (stdout);
            fputs ("Aborting commit due to empty commit message.\n", stderr);
            return 1;
        }
    }
    if (git_hook_ran && !git_head_stands (ctx, state, concluding ? "fatal: " : "error: "))
        return concluding ? GIT_EXIT_FATAL : git_pick_failed (pick);
    struct git_text body = { NULL, 0, 0 };
    git_text_printf (&body, "tree %s\n", tree);
    if (state->have_head) git_text_printf (&body, "parent %s\n", state->head);
    git_text_printf (&body, "author %s\ncommitter %s\n\n", author, committer);
    if (pick->signoff || (pick->origin && !pick->reverting))
        git_message_clean (*message, strlen (*message), 0);
    git_text_put (&body, *message);
    if (bgit_config_bool (&ctx->cfg, "commit.gpgsign", 0)) {
        char *armour = NULL, *whole = NULL;
        size_t len = 0;
        git_commit_encoded (ctx, &body.s, &body.n);
        if (git_sign_object (ctx, NULL, committer, (const unsigned char *) body.s,
                             body.n, &armour) == 0)
            whole = git_commit_signed (body.s, body.n, armour, &len);
        free (armour);
        free (body.s);
        if (!whole) return git_fatal ("failed to write commit object");
        body.s = whole;
        body.n = len;
    }
    int rc = git_write_commit (ctx, body.s, body.n, commit);
    free (body.s);
    if (rc < 0) return GIT_EXIT_FATAL;

    /* The subject is the first paragraph, as one line. */
    struct git_commit written;
    size_t room = strlen (*message) + 1;
    char *title = xmalloc (room), *reflog = xmalloc (room + 64);
    memset (&written, 0, sizeof written);
    written.message = *message;
    git_subject (&written, title, room);
    /* The reflog has the first line, and no space at its end. */
    const char *line = git_message_start (*message);
    int len = snprintf (reflog, room + 64, "%s: %.*s", why,
                        (int) strcspn (line, "\n"), line);
    while (len && isspace ((unsigned char) reflog[len - 1])) reflog[--len] = '\0';
    if (bgit_ref_update (&ctx->repo, state->branch ? state->branch : "HEAD", commit,
                         state->have_head ? state->head : "", reflog) < 0)
        rc = git_pick_failed (pick);
    else {
        char before[41];
        if (state->branch)
            bgit_reflog_append (&ctx->repo, "HEAD",
                                state->have_head ? state->head : NULL, commit, reflog);
        if (state->have_head) memcpy (before, state->head_tree, 41);
        else git_empty_tree (ctx, before);
        if (concluding) git_pick_forget (ctx);
        git_commit_hook (ctx, "post-commit", NULL, NULL, !edit);
        if (!concluding) git_pick_forget (ctx);
        snprintf (git_pick_seen, sizeof git_pick_seen, "%s", git_hook_ran ? tree : "");
        git_hook_ran = 0;
        git_pick_summary (ctx, pick, state, commit, title, author, committer,
                          before, tree);
        git_must_print ("'stdout'");
        rc = 0;
    }
    free (title);
    free (reflog);
    return rc;
}

/* Nothing is left to commit: say how things stand, and what may be done
   about it when a cherry-pick is what came to nothing. */
static int
git_pick_empty (git_context *ctx, int picking)
{
    fflush (stdout);
    if (picking)
        fputs ("The previous cherry-pick is now empty, possibly due to conflict "
               "resolution.\nIf you wish to commit it anyway, use:\n\n"
               "    git commit --allow-empty\n\n"
               "Otherwise, please use 'git cherry-pick --skip'\n", stderr);
    git_cmd_status (ctx, NULL);
    return 1;
}

/* ---- one commit --------------------------------------------------------- */

/* Move to TARGET without a merge, HEAD being its parent. */
static int
git_pick_forward (git_context *ctx, struct git_state *state, const char *target,
                  const char *tree)
{
    if (git_move_to (ctx, state, tree, "merge") != 0) return -1;
    if (git_index_store (ctx, state->index, state->n_index) < 0 ||
        bgit_ref_update (&ctx->repo, state->branch ? state->branch : "HEAD", target,
                         state->have_head ? state->head : "",
                         git_action_did ("cherry-pick", "fast-forward")) < 0)
        return -1;
    if (state->branch)
        bgit_reflog_append (&ctx->repo, "HEAD", state->have_head ? state->head : NULL,
                            target, git_action_did ("cherry-pick", "fast-forward"));
    return 0;
}

/* The message of a revert of PICKED, whose parent used was PARENT. */
static void
git_revert_message (git_context *ctx, const struct git_pick *pick,
                    const struct git_commit *picked, const char *parent,
                    struct git_text *text)
{
    size_t room = strlen (picked->message) + 2;
    char *subject = xmalloc (room), name[64];
    git_first_line (picked, subject, room);
    snprintf (name, sizeof name, "%s", picked->id);
    if (pick->reference)
        git_text_put (text, "# *** SAY WHY WE ARE REVERTING ON THE TITLE LINE ***\n\n");
    else {
        size_t len = strlen (subject);
        /* Undoing an undoing is doing it again. */
        if (len > 9 && !strncmp (subject, "Revert \"", 8) && subject[len - 1] == '"' &&
            strncmp (subject + 8, "Revert \"", 8))
            git_text_printf (text, "Reapply %s\n\n", subject + 7);
        else git_text_printf (text, "Revert \"%s\"\n\n", subject);
    }
    git_text_put (text, "This reverts commit ");
    if (pick->reference) {
        size_t len;
        struct git_date_format date;
        git_date_format_init (&date);
        date.mode = GIT_DATE_SHORT;
        char *shown = git_format_commit (ctx, picked, "%h (%s, %ad)", &date, 0, GIT_ABBREV, &len);
        git_text_put (text, shown);
        free (shown);
    } else git_text_put (text, name);
    if (picked->n_parents > 1) {
        git_text_put (text, ", reversing\nchanges made to ");
        if (pick->reference) git_abbrev (ctx, parent, GIT_ABBREV, name, 41);
        else snprintf (name, sizeof name, "%s", parent);
        git_text_put (text, name);
    }
    git_text_put (text, ".\n");
    free (subject);
}

/* Add what -x and -s ask for at the end of a message. */
static int
git_pick_trailers (git_context *ctx, const struct git_pick *pick, const char *id,
                   char **message)
{
    if (pick->origin && !pick->reverting) {
        struct git_text text = { *message, strlen (*message), strlen (*message) + 1 };
        const char *from, *to;
        if (text.n && text.s[text.n - 1] != '\n') git_text_put (&text, "\n");
        if (!git_trailer_block (text.s, &from, &to)) git_text_put (&text, "\n");
        git_text_printf (&text, "(cherry picked from commit %s)\n", id);
        *message = text.s;
    }
    if (pick->signoff) {
        char committer[GIT_WHO_SIZE];
        size_t len = strlen (*message);
        if (bgit_ident (&ctx->cfg, 1, committer, sizeof committer) < 0)
            return git_fatal ("cannot determine the identity to use");
        *message = git_message_room (*message, len);
        if (*message && len && (*message)[len - 1] != '\n') {
            (*message)[len++] = '\n';
            (*message)[len] = '\0';
        }
        if (*message) *message = git_message_signoff (*message, &len, committer);
        if (!*message) return GIT_EXIT_FATAL;
    }
    return 0;
}

static void
git_pick_advice (git_context *ctx, const struct git_pick *pick)
{
    const char *verb = GIT_PICK_VERB (pick);
    if (!bgit_config_bool (&ctx->cfg, "advice.mergeConflict", 1)) return;
    if (pick->no_commit)
        fputs ("hint: after resolving the conflicts, mark the corrected paths\n"
               "hint: with 'git add <paths>' or 'git rm <paths>'\n", stderr);
    else
        fprintf (stderr, "hint: After resolving the conflicts, mark them with\n"
                         "hint: \"git add/rm <pathspec>\", then run\n"
                         "hint: \"git %s --continue\".\n"
                         "hint: You can instead skip this commit with \"git %s --skip\".\n"
                         "hint: To abort and get back to the state before \"git %s\",\n"
                         "hint: run \"git %s --abort\".\n", verb, verb, verb, verb);
    fputs ("hint: Disable this message with \"git config advice.mergeConflict false\"\n",
           stderr);
}

/* Take one commit over: 0, 1 when it stopped for somebody to look at it,
   or the status of a failure. */
static int
git_pick_one (git_context *ctx, struct git_pick *pick, const char *target)
{
    const char *verb = GIT_PICK_VERB (pick);
    struct git_state state;
    struct git_commit picked;
    if (git_state_load (ctx, &state) < 0) return GIT_EXIT_FATAL;
    if (git_index_unmerged (&state)) {
        git_state_release (&state);
        git_unmerged_error (pick->reverting ? "Reverting" : "Cherry-picking");
        return git_pick_failed (pick);
    }
    if (git_commit_read (ctx, target, &picked) < 0) {
        git_state_release (&state);
        return git_pick_failed (pick);
    }

    /* What HEAD holds, or what is staged when nothing is to be committed. */
    char staged[41], base[41], parent[41] = "", parent_tree[41], tree[41], id[80];
    char subject[4096], abbreviated[41], label[4200], base_label[4200];
    char *message = NULL;
    bgit_merge_path *paths = NULL;
    size_t n_paths = 0;
    int status = GIT_EXIT_FATAL;
    if (bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], state.index,
                         state.n_index, staged) < 0 ||
        (!state.have_head && git_empty_tree (ctx, state.head_tree) < 0))
        goto done;
    /* What the hook of the commit before has staged goes along with this one. */
    if (pick->no_commit) memcpy (state.head_tree, staged, 41);
    else if (*git_pick_seen ? strcmp (git_pick_seen, state.head_tree)
             : strcmp (staged, state.head_tree) || git_index_marked (&state)) {
        git_pick_error ("your local changes would be overwritten by %s.", verb);
        fputs ("hint: commit your changes or stash them to proceed.\n", stderr);
        status = git_pick_failed (pick);
        pick->told = 1;
        goto done;
    }

    if (picked.n_parents > 1 && !pick->mainline) {
        git_pick_error ("commit %s is a merge but no -m option was given.", target);
        status = git_pick_failed (pick);
        pick->told = 1;
        goto done;
    }
    if (pick->mainline > (picked.n_parents > 1 ? picked.n_parents : 1)) {
        git_pick_error ("commit %s does not have parent %d", target, pick->mainline);
        status = git_pick_failed (pick);
        pick->told = 1;
        goto done;
    }
    if (picked.n_parents)
        memcpy (parent, picked.parents[pick->mainline ? pick->mainline - 1 : 0], 41);
    if (*parent ? bgit_commit_tree (&ctx->odb, parent, parent_tree) < 0
                : git_empty_tree (ctx, parent_tree) < 0)
        goto done;

    if (pick->fast_forward && !pick->reverting &&
        (state.have_head ? !strcmp (parent, state.head) : !*parent)) {
        status = git_pick_forward (ctx, &state, target, picked.tree) < 0
                 ? git_pick_failed (pick) : 0;
        goto done;
    }

    /* Forwards, the commit's own tree is what is wanted; backwards, its
       parent's is, and the commit itself is what both are held against. */
    git_first_line (&picked, subject, sizeof subject);
    git_abbrev (ctx, target, GIT_ABBREV, abbreviated, sizeof abbreviated);
    if (pick->reverting && !*parent) snprintf (label, sizeof label, "(empty tree)");
    else snprintf (label, sizeof label, "%s%s (%s)", pick->reverting ? "parent of " : "",
                   abbreviated, subject);
    memcpy (base, pick->reverting ? picked.tree : parent_tree, 41);
    git_strategy_usual ();
    for (int i = 0; i < pick->n_favor; i++) git_strategy_option (pick->favor[i]);
    if (pick->reverting)
        snprintf (base_label, sizeof base_label, "%s (%s)", abbreviated, subject);
    else snprintf (base_label, sizeof base_label, "%s%s (%s)", *parent ? "parent of " : "",
                   abbreviated, subject);
    bgit_merge_way.base_label = pick->reverting || *parent ? base_label : "(empty tree)";
    char from[41];
    git_state_hooked = *git_pick_seen != '\0';
    if (git_merge_from (ctx, &state, from) < 0) goto done;
    int merged = git_merge_trees (ctx, base, from,
                                   pick->reverting ? parent_tree : picked.tree, "HEAD",
                                   label, &paths, &n_paths);
    git_strategy_usual ();
    if (merged < 0) {
        if (git_merge_broke) git_fatal (pick->reverting ? "revert failed" : "cherry-pick failed");
        goto done;
    }
    if (git_merge_over_staged (ctx, &state, from, paths, n_paths) ||
        git_merge_safe (ctx, &state, paths, n_paths) < 0) {
        status = git_pick_failed (pick);
        pick->told = 1;
        goto done;
    }
    int conflicts = git_merge_report (ctx, stdout, paths, n_paths);
    if (git_merge_apply (ctx, &state, paths, n_paths) < 0) goto done;
    git_auto_merge (ctx, pick->strategy, paths, n_paths);

    /* The message the commit will carry, whichever way this went. */
    if (pick->reverting) {
        struct git_text text = { NULL, 0, 0 };
        git_revert_message (ctx, pick, &picked, parent, &text);
        message = text.s;
    } else message = strdup (picked.message);
    if (!message) goto done;
    status = git_pick_trailers (ctx, pick, target, &message);
    if (status) goto done;
    snprintf (id, sizeof id, "%s\n", target);

    if (conflicts) {
        struct git_text text = { message, strlen (message), strlen (message) + 1 };
        if (text.n && text.s[text.n - 1] != '\n') git_text_put (&text, "\n");
        git_text_put (&text, "\n# Conflicts:\n");
        for (size_t i = 0; i < n_paths; i++)
            if (paths[i].kind != BGIT_MERGE_CLEAN && paths[i].kind != BGIT_MERGE_AUTO)
                git_text_printf (&text, "#\t%s\n", paths[i].path);
        message = text.s;
        git_write_state_file (ctx, "MERGE_MSG", message);
        if (!pick->no_commit) git_write_state_file (ctx, GIT_PICK_HEAD (pick), id);
        git_pick_error ("could not %s %s... %s", pick->reverting ? "revert" : "apply",
                        abbreviated, subject);
        git_pick_advice (ctx, pick);
        status = 1;
        goto done;
    }
    git_write_state_file (ctx, "MERGE_MSG", message);
    if (pick->no_commit) goto done;
    if (bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], state.index,
                         state.n_index, tree) < 0) {
        status = GIT_EXIT_FATAL;
        goto done;
    }

    if (!strcmp (tree, state.head_tree) && state.have_head) {
        int was_empty = !strcmp (picked.tree, parent_tree);
        if (!was_empty && pick->empty == GIT_EMPTY_DROP) {
            fflush (stdout);
            fprintf (stderr, "dropping %s %s -- patch contents already upstream\n",
                     target, subject);
            git_remove_state_file (ctx, "MERGE_MSG");
            git_remove_state_file (ctx, "AUTO_MERGE");
            goto done;
        }
        if (!(was_empty ? pick->allow_empty : pick->empty == GIT_EMPTY_KEEP)) {
            if (!pick->reverting) git_write_state_file (ctx, "CHERRY_PICK_HEAD", id);
            pick->was_empty = 1;
            status = git_pick_empty (ctx, !pick->reverting);
            goto done;
        }
    }
    char author[GIT_WHO_SIZE];
    if (!pick->reverting) {
        if (git_commit_author (&picked, author, sizeof author) < 0) goto done;
    } else if (bgit_ident (&ctx->cfg, 0, author, sizeof author) < 0) {
        status = git_fatal ("cannot determine the identity to use");
        goto done;
    }
    /* A hook that uses git sees what is under way. */
    if (!pick->reverting && (git_hook_there (ctx, "prepare-commit-msg") ||
                             git_hook_there (ctx, "post-commit")))
        git_write_state_file (ctx, "CHERRY_PICK_HEAD", id);
    status = git_pick_commit (ctx, pick, &state, tree, &message, author,
                              git_action (verb));
    /* It is applied already: the next commit has to know of what. */
    char now[41] = "";
    bgit_ref_resolve (&ctx->repo, "HEAD", now, NULL);
    if (status && !pick->reverting && !strcmp (now, state.have_head ? state.head : ""))
        git_write_state_file (ctx, "CHERRY_PICK_HEAD", id);

done:
    free (message);
    if (paths) bgit_merge_paths_free (paths, n_paths);
    git_commit_release (&picked);
    git_state_release (&state);
    return status;
}

/* ---- a list of them ----------------------------------------------------- */

/* The state could not be written. The list still has the commit before, which is
   done, so that --continue comes to the one at hand. */
static int
git_sequence_unwritten (git_context *ctx, const struct git_pick *pick, int fresh)
{
    int status = git_fatal ("could not write the state of the %s: %s", GIT_PICK_VERB (pick),
                            strerror (errno));
    if (fresh) git_sequence_remove (ctx);
    return status;
}

/* Work through what is left, the list on disk always beginning with the
   commit at hand. */
static int
git_pick_all (git_context *ctx, struct git_pick *pick, char (*ids)[41], size_t n, int fresh)
{
    for (size_t i = 0; i < n; i++) {
        char id[41];
        /* In this order, so that what is found after a sudden end can be told apart. */
        if ((!pick->no_commit && git_sequence_begin (ctx, ids[i], 0) < 0) ||
            git_sequence_mark (ctx) < 0 ||
            git_sequence_write_todo (ctx, pick, ids + i, n - i) < 0)
            return git_sequence_unwritten (ctx, pick, fresh && !i);
        pick->was_empty = pick->told = 0;
        int status = git_pick_one (ctx, pick, ids[i]);
        if (status) {
            if (pick->was_empty || git_read_state_id (ctx, "CHERRY_PICK_HEAD", id) ||
                git_read_state_id (ctx, "REVERT_HEAD", id))
                git_remove_state_file (ctx, "sequencer/begun");
            else if (pick->told && !pick->no_commit) git_sequence_begin (ctx, ids[i], 1);
            return status;
        }
    }
    git_sequence_remove (ctx);
    return 0;
}

/* Conclude the commit that stopped, its conflicts being settled. */
static int
git_pick_conclude (git_context *ctx, struct git_pick *pick)
{
    char pending[41];
    pick->reverting = !git_read_state_id (ctx, "CHERRY_PICK_HEAD", pending);
    if (pick->reverting) git_read_state_id (ctx, "REVERT_HEAD", pending);
    struct git_state state;
    struct git_commit picked;
    if (git_state_load (ctx, &state) < 0) return GIT_EXIT_FATAL;
    if (git_index_unmerged (&state)) {
        int status = git_commit_unmerged (&state);
        git_state_release (&state);
        return status;
    }
    if (git_hook_there (ctx, "pre-commit")) {
        /* It may stage something as well. */
        git_state_release (&state);
        if (git_commit_hook (ctx, "pre-commit", NULL, NULL, pick->edit == 0)) return 1;
        if (git_state_load (ctx, &state) < 0) return GIT_EXIT_FATAL;
    }
    char tree[41], author[GIT_WHO_SIZE];
    char *message = NULL;
    int status = GIT_EXIT_FATAL;
    if (git_commit_read (ctx, pending, &picked) < 0) {
        git_state_release (&state);
        return GIT_EXIT_FATAL;
    }
    if (bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], state.index,
                         state.n_index, tree) < 0)
        goto done;
    if (state.have_head && !strcmp (tree, state.head_tree)) {
        status = git_pick_empty (ctx, !pick->reverting);
        goto done;
    }
    /* The message was left in MERGE_MSG when the pick stopped. */
    message = git_sequence_read (ctx, "MERGE_MSG");
    if (!message || !(message = git_message_room (message, strlen (message)))) {
        status = git_fatal ("cannot read the message left by the %s",
                            GIT_PICK_VERB (pick));
        goto done;
    }
    git_message_clean (message, strlen (message), 1);
    if (!pick->reverting) {
        if (git_commit_author (&picked, author, sizeof author) < 0) goto done;
    } else if (bgit_ident (&ctx->cfg, 0, author, sizeof author) < 0) {
        status = git_fatal ("cannot determine the identity to use");
        goto done;
    }
    int edit = pick->edit;
    if (pick->edit < 0) pick->edit = isatty (STDIN_FILENO);
    /* The reflog of a concluded pick says that a commit concluded it. */
    pick->dated = !pick->reverting;
    status = git_pick_commit (ctx, pick, &state, tree, &message, author,
                              git_action (pick->reverting ? "commit" : "commit (cherry-pick)"));
    pick->dated = 1;
    pick->edit = edit;
    if (!status) git_remove_state_file (ctx, "AUTO_MERGE");
done:
    free (message);
    git_commit_release (&picked);
    git_state_release (&state);
    return status;
}

/* Go on after a stop: conclude what stopped, then do the rest. */
static int
git_pick_continue (git_context *ctx, struct git_pick *pick)
{
    char id[41];
    int stopped = git_read_state_id (ctx, "CHERRY_PICK_HEAD", id) ||
                  git_read_state_id (ctx, "REVERT_HEAD", id);
    if (!git_sequence_exists (ctx)) {
        if (stopped) return git_pick_conclude (ctx, pick);
        git_pick_error ("no cherry-pick or revert in progress");
        return git_pick_failed (pick);
    }
    char (*ids)[41] = NULL;
    size_t n = 0;
    int going = git_sequence_verb (ctx);
    if (going && going != (pick->reverting ? 2 : 1)) {
        git_pick_error (going == 1 ? "cannot revert during a cherry-pick."
                                   : "cannot cherry-pick during a revert.");
        return git_pick_failed (pick);
    }
    git_sequence_read_options (ctx, pick);
    if (git_sequence_read_todo (ctx, pick, &ids, &n) < 0) {
        git_pick_error ("unusable instruction sheet: '.git/sequencer/todo'");
        return git_pick_failed (pick);
    }
    if (!n) {
        free (ids);
        git_pick_error ("no commits parsed.");
        return git_pick_failed (pick);
    }
    size_t done = 1;
    if (stopped) {
        int status = git_pick_conclude (ctx, pick);
        if (status) { free (ids); return status; }
    } else {
        if (git_sequence_unmade (ctx, ids[0], pick->reverting)) {
            done = 0;
            char *begun = git_sequence_read (ctx, "sequencer/begun"), subject[4096] = "";
            struct git_commit left;
            if (begun && !strstr (begun, " seen") && git_commit_read (ctx, ids[0], &left) == 0) {
                git_first_line (&left, subject, sizeof subject);
                git_commit_release (&left);
                fflush (stdout);
                fprintf (stderr, "hint: %.7s (%s) was not finished when the last command ended; "
                                 "it is taken up again.\n", ids[0], subject);
            }
            free (begun);
        }
        struct git_state state;
        char staged[41];
        if (git_state_load (ctx, &state) < 0) { free (ids); return GIT_EXIT_FATAL; }
        int dirty = git_index_unmerged (&state) || git_index_marked (&state) ||
                    bgit_write_tree (&ctx->odb, ctx->odb.object_dirs[0], state.index,
                                     state.n_index, staged) < 0 ||
                    (state.have_head && strcmp (staged, state.head_tree));
        git_state_release (&state);
        if (dirty) {
            free (ids);
            git_pick_error ("your local changes would be overwritten by %s.",
                            GIT_PICK_VERB (pick));
            fputs ("hint: commit your changes or stash them to proceed.\n", stderr);
            return git_pick_failed (pick);
        }
    }
    int status = git_pick_all (ctx, pick, ids + done, n - done, 0);
    free (ids);
    return status;
}

static int
git_pick_skip (git_context *ctx, struct git_pick *pick)
{
    char id[41], head[41];
    if (!git_read_state_id (ctx, GIT_PICK_HEAD (pick), id)) {
        if (git_sequence_verb (ctx) != (pick->reverting ? 2 : 1)) {
            git_pick_error ("no %s in progress", GIT_PICK_VERB (pick));
            return git_pick_failed (pick);
        }
        if (!git_sequence_safe (ctx)) {
            git_pick_error ("there is nothing to skip");
            fprintf (stderr, "hint: have you committed already?\n"
                             "hint: try \"git %s --continue\"\n", GIT_PICK_VERB (pick));
            return git_pick_failed (pick);
        }
    }
    if (bgit_ref_resolve (&ctx->repo, "HEAD", head, NULL) < 0 ||
        git_pick_reset (ctx, head, 0) < 0) {
        git_pick_error ("failed to skip the commit");
        return git_pick_failed (pick);
    }
    char *begun = git_sequence_read (ctx, "sequencer/begun");
    if (begun && strstr (begun, " seen")) git_remove_state_file (ctx, "sequencer/begun");
    free (begun);
    return git_sequence_exists (ctx) ? git_pick_continue (ctx, pick) : 0;
}

static int
git_pick_abort (git_context *ctx, struct git_pick *pick)
{
    char head[41], id[41];
    char *start = git_sequence_read (ctx, "sequencer/head");
    if (!start) {
        int one = git_read_state_id (ctx, "CHERRY_PICK_HEAD", id) ||
                  git_read_state_id (ctx, "REVERT_HEAD", id);
        if (!one && git_sequence_exists (ctx)) {
            /* Something was ending it already, and was ended itself. */
            fflush (stdout);
            fputs ("warning: You seem to have moved HEAD. Not rewinding, check your "
                   "HEAD!\n", stderr);
            git_sequence_remove (ctx);
            return 0;
        }
        if (!one) {
            git_pick_error ("no cherry-pick or revert in progress");
            return git_pick_failed (pick);
        }
        if (bgit_ref_resolve (&ctx->repo, "HEAD", head, NULL) < 0) {
            git_pick_error ("cannot abort from a branch yet to be born");
            return git_pick_failed (pick);
        }
        if (git_pick_reset (ctx, head, 1) < 0) return GIT_EXIT_FATAL;
        git_sequence_remove (ctx);
        return 0;
    }
    int bad = strlen (start) < 40;
    snprintf (head, sizeof head, "%.40s", start);
    free (start);
    if (bad) {
        git_pick_error ("stored pre-cherry-pick HEAD file '.git/sequencer/head' "
                        "is corrupt");
        return git_pick_failed (pick);
    }
    if (!git_sequence_safe (ctx)) {
        /* HEAD is back already when an --abort was ended itself after that. The files
           were as well then, and whatever is staged now came later. */
        struct git_abort now, before;
        char at[41] = "";
        if (git_abort_look (ctx, &now, "pick", head) == 0 &&
            git_abort_noted (ctx, &now, &before) &&
            bgit_ref_resolve (&ctx->repo, "HEAD", at, NULL) == 0 && !strcmp (at, head)) {
            git_forget_operation (ctx);
            git_sequence_remove (ctx);
            return 0;
        }
        fflush (stdout);
        fputs ("warning: You seem to have moved HEAD. Not rewinding, check your "
               "HEAD!\n", stderr);
    } else if (git_pick_reset (ctx, head, 1) < 0) return git_pick_failed (pick);
    git_sequence_remove (ctx);
    return 0;
}

/* The commits NAMES stand for, in the order they are to be taken: as named,
   unless a range is among them; then oldest first for a pick and newest
   first for a revert. SINGLE is set when one was simply named. */
static int
git_pick_list (git_context *ctx, const struct git_pick *pick, WORD_LIST *names,
               char (**ids)[41], size_t *n, int *single)
{
    const char *starts[64], *excludes[64];
    int n_starts = 0, n_excludes = 0, ranges = 0;
    *ids = NULL;
    *n = 0;
    for (WORD_LIST *p = names; p; p = p->next) {
        char *w = p->word->word, object[41];
        char *dots = strstr (w, "..");
        const char *left = NULL, *right = NULL;
        if (n_starts == 64 || n_excludes == 64) return git_fatal ("too many revisions");
        if (dots && dots[2] == '.')
            return git_fatal ("this build's git %s has no A...B range yet",
                              GIT_PICK_VERB (pick));
        if (dots) {
            /* Both halves are used until the command ends. */
            char *half = savestring (w);
            half[dots - w] = '\0';
            left = *half ? half : "HEAD";
            right = dots[2] ? half + (dots - w) + 2 : "HEAD";
        } else if (*w == '^') left = w + 1;
        else right = w;
        if ((left && git_resolve (ctx, left, object, NULL) < 0) ||
            (right && git_resolve (ctx, right, object, NULL) < 0))
            return git_fatal ("bad revision '%s'", w);
        if (left) { excludes[n_excludes++] = left; ranges = 1; }
        if (right) starts[n_starts++] = right;
    }
    *single = !ranges && n_starts == 1;
    if (ranges) {
        if (n_starts && git_collect_commits (ctx, starts, n_starts, excludes, n_excludes,
                                             0, -1, ids, n) < 0)
            return git_fatal ("cannot read the history");
        for (size_t i = 0; !pick->reverting && i < *n / 2; i++) {
            char held[41];
            memcpy (held, (*ids)[i], 41);
            memcpy ((*ids)[i], (*ids)[*n - 1 - i], 41);
            memcpy ((*ids)[*n - 1 - i], held, 41);
        }
        return 0;
    }
    *ids = xmalloc ((size_t) (n_starts + 1) * sizeof **ids);
    for (int i = 0; i < n_starts; i++) {
        char object[41], commit[41];
        if (git_resolve (ctx, starts[i], object, NULL) < 0 ||
            bgit_peel_to_type (&ctx->odb, object, BGIT_COMMIT, commit) < 0) {
            git_pick_error ("%s: can't %s a tree or a blob", starts[i],
                            GIT_PICK_VERB (pick));
            return git_pick_failed (pick);
        }
        /* The same commit named twice is taken once. */
        int seen = 0;
        for (size_t j = 0; j < *n; j++) seen |= !strcmp ((*ids)[j], commit);
        if (!seen) memcpy ((*ids)[(*n)++], commit, 41);
    }
    return 0;
}

static int
git_pick_start (git_context *ctx, struct git_pick *pick, WORD_LIST *names)
{
    char (*ids)[41] = NULL;
    size_t n = 0;
    int single = 0;
    int status = git_pick_list (ctx, pick, names, &ids, &n, &single);
    if (status) { free (ids); return status; }
    if (!n) {
        free (ids);
        git_pick_error ("empty commit set passed");
        return git_pick_failed (pick);
    }
    if (single) {
        status = git_pick_one (ctx, pick, ids[0]);
        free (ids);
        return status;
    }
    struct git_state state;
    if (git_state_load (ctx, &state) < 0) { free (ids); return GIT_EXIT_FATAL; }
    int unmerged = git_index_unmerged (&state), have_head = state.have_head;
    char head[64], path[4096];
    snprintf (head, sizeof head, "%s\n", state.head);
    git_state_release (&state);
    if (git_sequence_exists (ctx)) {
        const char *going = git_sequence_verb (ctx) == 2 ? "revert" : "cherry-pick";
        git_pick_error ("%s is already in progress", going);
        fprintf (stderr, "hint: try \"git %s (--continue | %s--abort | --quit)\"\n",
                 going, git_sequence_safe (ctx) ? "--skip | " : "");
    }
    else if (unmerged)
        git_unmerged_error (pick->reverting ? "Reverting" : "Cherry-picking");
    else if (!have_head) git_pick_error (pick->reverting ? "can't revert as initial commit"
                                                         : "can't cherry-pick into empty head");
    else if (git_sequence_remove (ctx),
             git_state_file (ctx, "sequencer", path, sizeof path) < 0 ||
             mkdir (path, 0777) < 0)
        git_pick_error ("could not create sequencer directory '%s': %s", path,
                        strerror (errno));
    else {
        status = git_try_state_file (ctx, "sequencer/head", head) < 0 ||
                 git_sequence_write_options (ctx, pick) < 0
                 ? git_sequence_unwritten (ctx, pick, 1) : git_pick_all (ctx, pick, ids, n, 1);
        free (ids);
        return status;
    }
    free (ids);
    return git_pick_failed (pick);
}

/* ---- the commands ------------------------------------------------------- */

static int
git_cmd_pick (git_context *ctx, WORD_LIST *args, int reverting)
{
    const char *usage = reverting
        ? "git revert [--no-edit] [-n] [-m <parent>] [-s] [--reference] "
          "<commit>... | --continue | --skip | --abort | --quit"
        : "git cherry-pick [-e] [-n] [-m <parent>] [-s] [-x] [--ff] "
          "[--allow-empty] [--empty=(stop|drop|keep)] <commit>... "
          "| --continue | --skip | --abort | --quit";
    struct git_pick pick;
    memset (&pick, 0, sizeof pick);
    pick.reverting = reverting;
    pick.edit = -1;
    pick.dated = 1;
    const char *action = NULL;
    WORD_LIST *names = NULL;
    int no_more = 0;
    const char *given = NULL;           /* an option that --continue and the
                                           like do not take */

    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word, *value;
        if (no_more || w[0] != '-' || !w[1]) {
            names = make_word_list (make_word (w), names);
            continue;
        }
        if (!strcmp (w, "--")) { no_more = 1; continue; }
        if (!strcmp (w, "--abort") || !strcmp (w, "--continue") ||
            !strcmp (w, "--skip") || !strcmp (w, "--quit")) {
            if (action && strcmp (action, w)) {
                dispose_words (names);
                fflush (stdout);
                fprintf (stderr, "error: options '%s' and '%s' cannot be used "
                                 "together\n", w, action);
                return GIT_EXIT_USAGE;
            }
            action = w;
            continue;
        }
        if (strcmp (w, "--edit") && strcmp (w, "--no-edit") && strcmp (w, "-e") &&
            strncmp (w, "--cleanup", 9) && strncmp (w, "--allow-empty", 13))
            given = w;
        if (!strncmp (w, "--", 2)) {
            if ((value = git_option_value (&p, NULL, "--mainline"))) ;
            else if ((value = git_option_value (&p, NULL, "--strategy"))) {
                pick.strategy = value;
                continue;
            }
            else if ((value = git_option_value (&p, NULL, "--strategy-option"))) {
                if (pick.n_favor < 8) pick.favor[pick.n_favor++] = value;
                continue;
            }
            else if (!strncmp (w, "--cleanup", 9) &&
                     (value = git_option_value (&p, NULL, "--cleanup"))) continue;
            if (value) goto mainline;
            if (!strcmp (w, "--no-commit")) pick.no_commit = 1;
            else if (!strcmp (w, "--commit")) pick.no_commit = 0;
            else if (!strcmp (w, "--edit")) pick.edit = 1;
            else if (!strcmp (w, "--no-edit")) pick.edit = 0;
            else if (!strcmp (w, "--signoff")) pick.signoff = 1;
            else if (!strcmp (w, "--no-signoff")) pick.signoff = 0;
            else if (!strcmp (w, "--rerere-autoupdate") ||
                     !strcmp (w, "--no-rerere-autoupdate") ||
                     !strcmp (w, "--no-gpg-sign")) ;
            else if (reverting && !strcmp (w, "--reference")) pick.reference = 1;
            else if (reverting && !strcmp (w, "--no-reference")) pick.reference = 0;
            else if (reverting) goto bad;
            else if (!strcmp (w, "--ff")) pick.fast_forward = 1;
            else if (!strcmp (w, "--no-ff")) pick.fast_forward = 0;
            else if (!strcmp (w, "--allow-empty")) pick.allow_empty = 1;
            else if (!strcmp (w, "--no-allow-empty")) pick.allow_empty = 0;
            else if (!strcmp (w, "--allow-empty-message")) pick.allow_no_message = 1;
            else if (!strcmp (w, "--no-allow-empty-message")) pick.allow_no_message = 0;
            else if (!strcmp (w, "--keep-redundant-commits")) pick.empty = GIT_EMPTY_KEEP;
            else if ((value = git_option_value (&p, NULL, "--empty"))) {
                if (!strcmp (value, "stop")) pick.empty = GIT_EMPTY_STOP;
                else if (!strcmp (value, "drop")) pick.empty = GIT_EMPTY_DROP;
                else if (!strcmp (value, "keep")) pick.empty = GIT_EMPTY_KEEP;
                else {
                    dispose_words (names);
                    fflush (stdout);
                    fprintf (stderr, "error: invalid value for '--empty': '%s'\n", value);
                    return GIT_EXIT_USAGE;
                }
            }
            else goto bad;
            continue;
        }
        /* Short options may stand together; -m and -X take a value. */
        value = NULL;
        for (const char *c = w + 1; *c; c++) {
            if (*c == 'n') pick.no_commit = 1;
            else if (*c == 'e') pick.edit = 1;
            else if (*c == 's') pick.signoff = 1;
            else if (*c == 'x' && !reverting) pick.origin = 1;
            else if (*c == 'm' || *c == 'X') {
                value = c[1] ? c + 1 : p->next ? (p = p->next)->word->word : NULL;
                if (!value) goto bad;
                if (*c == 'X') {
                    if (pick.n_favor < 8) pick.favor[pick.n_favor++] = value;
                    value = NULL;
                }
                break;
            }
            else goto bad;
        }
        if (!value) continue;
mainline:
        pick.mainline = git_all_digits (value) ? atoi (value) : 0;
        if (pick.mainline <= 0) {
            dispose_words (names);
            fflush (stdout);
            fputs ("error: option `mainline' expects a number greater than zero\n",
                   stderr);
            return GIT_EXIT_USAGE;
        }
        continue;
bad:
        dispose_words (names);
        return git_usage (usage);
    }
    if (pick.empty == GIT_EMPTY_KEEP) pick.allow_empty = 1;
    names = REVERSE_LIST (names, WORD_LIST *);
    if (!names && !action) return git_usage (usage);
    if (action && (names || given)) {
        dispose_words (names);
        return given ? git_fatal ("%s: %s cannot be used with %s", GIT_PICK_VERB (&pick),
                                  !strcmp (given, "-n") ? "--no-commit"
                                  : !strcmp (given, "-s") ? "--signoff"
                                  : !strncmp (given, "-m", 2) ? "--mainline"
                                  : !strncmp (given, "-X", 2) ? "--strategy-option"
                                  : given, action)
                     : git_usage (usage);
    }
    if (pick.fast_forward) {
        const char *with = pick.signoff ? "--signoff" : pick.no_commit ? "--no-commit"
                         : pick.origin ? "-x" : pick.edit > 0 ? "--edit" : NULL;
        if (with) {
            dispose_words (names);
            return git_fatal ("cherry-pick: --ff cannot be used with %s", with);
        }
    }
    int status = git_context_open (ctx) != 0 ? GIT_EXIT_FATAL
               : !ctx->repo.work_tree
                 ? git_fatal ("this operation must be run in a work tree")
               : !action ? git_pick_start (ctx, &pick, names)
               : !strcmp (action, "--continue") ? git_pick_continue (ctx, &pick)
               : !strcmp (action, "--skip") ? git_pick_skip (ctx, &pick)
               : !strcmp (action, "--abort") ? git_pick_abort (ctx, &pick) : 0;
    if (action && !strcmp (action, "--quit") && !status) {
        git_sequence_remove (ctx);
        git_remove_state_file (ctx, "CHERRY_PICK_HEAD");
        git_remove_state_file (ctx, "REVERT_HEAD");
        git_remove_state_file (ctx, "MERGE_MSG");
        git_remove_state_file (ctx, "AUTO_MERGE");
    }
    dispose_words (names);
    return status;
}

static int
git_cmd_cherry_pick (git_context *ctx, WORD_LIST *args)
{
    return git_cmd_pick (ctx, args, 0);
}

static int
git_cmd_revert (git_context *ctx, WORD_LIST *args)
{
    return git_cmd_pick (ctx, args, 1);
}

#endif
