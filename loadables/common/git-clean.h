/* SPDX-License-Identifier: MIT */
/* git-clean.h - `git clean`.

   Included by git.c behind the helpers for the index and for paths.

   The tree is walked once. A directory without a tracked file is named as one
   when all in it is of one kind, and is taken apart otherwise, so that what is
   ignored, left out or a repository of its own survives. */

#ifndef BASH_OS_GIT_CLEAN_H
#define BASH_OS_GIT_CLEAN_H

/* What was met below a directory. */
enum { CLEAN_UNTRACKED = 1, CLEAN_IGNORED = 2, CLEAN_LEFT_OUT = 4 };

struct git_clean_list {
    char **paths;               /* a directory ends in a slash */
    size_t n, cap;
};

struct git_clean {
    git_context *ctx;
    struct git_state state;
    bgit_ignore ignore, extra;  /* the files' rules, and those of -e */
    const char *const *paths;
    int n_paths, directories, force, dry_run, quiet, with_ignored, only_ignored;
    struct git_clean_list found;
    int failed;
};

static int
git_clean_add (struct git_clean_list *list, const char *path, const char *end)
{
    if (list->n == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 32;
        char **grown = realloc (list->paths, cap * sizeof *grown);
        if (!grown) return -1;
        list->paths = grown;
        list->cap = cap;
    }
    size_t size = strlen (path) + strlen (end) + 1;
    char *copy = malloc (size);
    if (!copy) return -1;
    snprintf (copy, size, "%s%s", path, end);
    list->paths[list->n++] = copy;
    return 0;
}

static void
git_clean_cut (struct git_clean_list *list, size_t n)
{
    while (list->n > n) free (list->paths[--list->n]);
}

static int
git_clean_cmp (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

/* The names in a directory, sorted. */
static int
git_clean_names (const char *full, struct git_clean_list *names)
{
    memset (names, 0, sizeof *names);
    DIR *dir = opendir (full);
    if (!dir) return -1;
    int rc = 0;
    for (struct dirent *at; !rc && (at = bgit_readdir (dir)); )
        if (strcmp (at->d_name, ".") && strcmp (at->d_name, ".."))
            rc = git_clean_add (names, at->d_name, "");
    closedir (dir);
    if (names->n > 1) qsort (names->paths, names->n, sizeof *names->paths, git_clean_cmp);
    return rc;
}

static void
git_clean_free (struct git_clean_list *list)
{
    git_clean_cut (list, 0);
    free (list->paths);
    memset (list, 0, sizeof *list);
}

/* Is a repository of its own at FULL? */
static int
git_clean_repository (const char *full)
{
    char path[4200];
    struct stat st;
    if ((size_t) snprintf (path, sizeof path, "%s/.git", full) >= sizeof path) return 1;
    if (lstat (path, &st) < 0) return 0;
    if (!S_ISDIR (st.st_mode)) return 1;
    if ((size_t) snprintf (path, sizeof path, "%s/.git/HEAD", full) >= sizeof path) return 1;
    return lstat (path, &st) == 0;
}

/* Was PATH asked for? Without paths, all below where the command runs is. */
static int
git_clean_named (const struct git_clean *clean, const char *path)
{
    const char *prefix = clean->ctx->prefix;
    size_t len = strlen (path);
    if (clean->n_paths) return git_path_named (path, clean->paths, clean->n_paths);
    return !strncmp (path, prefix, strlen (prefix)) ||
           (!strncmp (path, prefix, len) && !strcmp (prefix + len, "/"));
}

/* Is the new directory PATH, written with a slash behind it, left out as a
   whole? A pattern with a slash at its end fits no file in it, so the files
   alone do not tell. */
static int
git_clean_spared (const struct git_clean *clean, const char *path)
{
    for (int i = 0; i < clean->n_paths; i++)
        if (!strncmp (clean->paths[i], "\001!", 2) && git_path_in_spec (path, clean->paths[i]))
            return 1;
    return 0;
}

static int
git_clean_ignored (const struct git_clean *clean, const char *path, int directory)
{
    const bgit_ignore_rule *rule = NULL;
    int ignored = bgit_ignore_match (&clean->extra, path, directory, &rule);
    if (rule) return ignored;
    return !clean->with_ignored &&
           bgit_ignore_match (&clean->ignore, path, directory, &rule);
}

/* Walk the directory DIR, "" for the top. TRACKED is whether the index holds
   something in it, IGNORED whether a rule covers all of it. Returns what was
   met, or -1. */
static int
git_clean_walk (struct git_clean *clean, const char *dir, int tracked, int ignored)
{
    char full[4096], path[4096];
    struct git_clean_list names;
    int met = 0;
    if ((size_t) snprintf (full, sizeof full, "%s/%s", clean->ctx->repo.work_tree, dir) >=
        sizeof full)
        return -1;
    if (*dir && !ignored && !clean->with_ignored)
        bgit_ignore_enter (&clean->ignore, &clean->ctx->repo, dir);
    if (git_clean_names (full, &names) < 0) {
        fflush (stdout);
        fprintf (stderr, "warning: could not open directory '%s/': %s\n", dir,
                 strerror (errno));
        /* What is in there is not known, so the directory stays whole. */
        git_clean_free (&names);
        return CLEAN_UNTRACKED | CLEAN_IGNORED;
    }
    for (size_t i = 0; met >= 0 && i < names.n; i++) {
        struct stat st;
        if (!*dir && !strcmp (names.paths[i], ".git")) continue;
        if ((size_t) snprintf (path, sizeof path, "%s%s%s", dir, *dir ? "/" : "",
                               names.paths[i]) >= sizeof path ||
            (size_t) snprintf (full, sizeof full, "%s/%s", clean->ctx->repo.work_tree,
                               path) >= sizeof full) {
            met = -1;
            break;
        }
        if (git_index_lookup (clean->state.index, clean->state.n_index, path)) continue;
        if (lstat (full, &st) < 0) {
            /* Not known, so the directory it is in stays. */
            if (bgit_worktree_unseen (path)) met |= CLEAN_UNTRACKED | CLEAN_IGNORED;
            continue;
        }
        /* A pipe or a socket is nothing git knows of. */
        if (!S_ISDIR (st.st_mode) && !S_ISREG (st.st_mode) && !S_ISLNK (st.st_mode)) continue;
        if (!S_ISDIR (st.st_mode)) {
            int kind = ignored || git_clean_ignored (clean, path, 0) ? CLEAN_IGNORED
                                                                     : CLEAN_UNTRACKED;
            met |= kind;
            if (!git_clean_named (clean, path)) met |= CLEAN_LEFT_OUT;
            else if (kind == (clean->only_ignored ? CLEAN_IGNORED : CLEAN_UNTRACKED) &&
                     git_clean_add (&clean->found, path, "") < 0)
                met = -1;
            continue;
        }
        size_t len = strlen (path);
        path[len] = '/';
        path[len + 1] = '\0';
        size_t at = git_index_place (clean->state.index, clean->state.n_index, path);
        int holds = at < clean->state.n_index &&
                    !strncmp (clean->state.index[at].path, path, len + 1);
        int spared = !holds && git_clean_spared (clean, path);
        path[len] = '\0';
        if (spared) {
            met |= CLEAN_UNTRACKED | CLEAN_LEFT_OUT;
            continue;
        }
        int away = ignored || (!holds && git_clean_ignored (clean, path, 1));
        if (!holds && git_clean_repository (full)) {
            /* Only a second -f takes one away. */
            int kind = away ? CLEAN_IGNORED : CLEAN_UNTRACKED;
            met |= kind;
            if (clean->force < 2) continue;
            if (!git_clean_named (clean, path)) met |= CLEAN_LEFT_OUT;
            else if (kind == (clean->only_ignored ? CLEAN_IGNORED : CLEAN_UNTRACKED) &&
                     git_clean_add (&clean->found, path, "/") < 0)
                met = -1;
            continue;
        }
        if (!holds && !clean->directories && !clean->only_ignored) {
            met |= CLEAN_UNTRACKED;
            continue;
        }
        size_t before = clean->found.n;
        int inside = git_clean_walk (clean, path, holds, away);
        if (inside < 0) met = -1;
        if (inside < 0 || holds) continue;
        if (!(inside & (CLEAN_UNTRACKED | CLEAN_IGNORED)))
            inside |= away ? CLEAN_IGNORED : CLEAN_UNTRACKED;
        int kinds = inside & (CLEAN_UNTRACKED | CLEAN_IGNORED);
        if (kinds != (CLEAN_UNTRACKED | CLEAN_IGNORED) && !(inside & CLEAN_LEFT_OUT) &&
            git_clean_named (clean, path)) {
            git_clean_cut (&clean->found, before);
            if (kinds == (clean->only_ignored ? CLEAN_IGNORED : CLEAN_UNTRACKED) &&
                git_clean_add (&clean->found, path, "/") < 0)
                met = -1;
        } else if (!git_clean_named (clean, path)) inside |= CLEAN_LEFT_OUT;
        if (met >= 0) met |= inside;
    }
    git_clean_free (&names);
    return met;
}

/* NAME as the messages have it, in quotes where it needs them. */
static const char *
git_clean_said (const char *name)
{
    static char quoted[16400];
    return bgit_quote_path (name, quoted, sizeof quoted);
}

/* Take the directory at FULL away with all in it. HERE is what it is called
   in the messages. Returns whether it is gone, and leaves in DONE what went if
   it is not. */
static int
git_clean_remove (struct git_clean *clean, const char *full, const char *here,
                  struct git_clean_list *done)
{
    if (clean->force < 2 && git_clean_repository (full)) {
        if (!clean->quiet)
            printf ("%s repository %s\n", clean->dry_run ? "Would skip" : "Skipping",
                    git_clean_said (here));
        return 0;
    }
    struct git_clean_list names;
    char path[4096], name[4200], cwd[4096];
    int gone = 1;
    if (git_clean_names (full, &names) < 0) {
        fflush (stdout);
        fprintf (stderr, "warning: failed to remove %s: %s\n", git_clean_said (here),
                 strerror (errno));
        git_clean_free (&names);
        clean->failed = 1;
        return 0;
    }
    size_t len = strlen (here);
    for (size_t i = 0; i < names.n; i++) {
        struct stat st;
        size_t before = done->n;
        int went = 0;
        if ((size_t) snprintf (path, sizeof path, "%s/%s", full, names.paths[i]) <
                sizeof path &&
            (size_t) snprintf (name, sizeof name, "%s%s%s", here,
                               len && here[len - 1] == '/' ? "" : "/", names.paths[i]) <
                sizeof name && lstat (path, &st) == 0) {
            if (S_ISDIR (st.st_mode)) {
                went = git_clean_remove (clean, path, name, done);
                if (went) git_clean_cut (done, before);
            } else {
                went = clean->dry_run || bgit_worktree_unlink (path) == 0;
                if (!went) {
                    fflush (stdout);
                    fprintf (stderr, "warning: failed to remove %s: %s\n",
                             git_clean_said (name),
                             strerror (errno));
                    clean->failed = 1;
                }
            }
        }
        if (went) git_clean_add (done, name, "");
        else gone = 0;
    }
    git_clean_free (&names);
    if (!gone) return 0;
    if (getcwd (cwd, sizeof cwd) && !strcmp (cwd, full)) {
        printf ("%s\n", clean->dry_run ? "Would refuse to remove current working directory"
                                       : "Refusing to remove current working directory");
        return 0;
    }
    if (!clean->dry_run && rmdir (full) < 0) {
        fflush (stdout);
        fprintf (stderr, "warning: failed to remove %s: %s\n", git_clean_said (here),
                 strerror (errno));
        clean->failed = 1;
        return 0;
    }
    return 1;
}

static void
git_clean_take (struct git_clean *clean, const char *path)
{
    const char *verb = clean->dry_run ? "Would remove" : "Removing";
    char full[4096], here[8192];
    size_t len = strlen (path);
    int directory = len && path[len - 1] == '/';
    if ((size_t) snprintf (full, sizeof full, "%s/%.*s", clean->ctx->repo.work_tree,
                           (int) (len - directory), path) >= sizeof full) {
        clean->failed = 1;
        return;
    }
    const char *name = git_path_from_here (clean->ctx, path, here, sizeof here);
    if (!*name) name = "./";
    if (directory) {
        struct git_clean_list done = { NULL, 0, 0 };
        int gone = git_clean_remove (clean, full, name, &done);
        if (gone && !clean->quiet) printf ("%s %s\n", verb, git_clean_said (name));
        for (size_t i = 0; !gone && !clean->quiet && i < done.n; i++)
            printf ("%s %s\n", verb, git_clean_said (done.paths[i]));
        git_clean_free (&done);
    } else if (clean->dry_run || bgit_worktree_unlink (full) == 0) {
        if (!clean->quiet) printf ("%s %s\n", verb, git_clean_said (name));
    } else {
        fflush (stdout);
        fprintf (stderr, "warning: failed to remove %s: %s\n", git_clean_said (name),
                 strerror (errno));
        clean->failed = 1;
    }
}

/* ---- choosing by hand ---------------------------------------------------- */

static const char *const git_clean_menu[][2] = {
    { "clean", "start cleaning" },
    { "filter by pattern", "exclude items from deletion" },
    { "select by numbers", "select items to be deleted by numbers" },
    { "ask each", "confirm each deletion (like \"rm -i\")" },
    { "quit", "stop cleaning" },
    { "help", "this screen" },
};
enum { CLEAN_NOW, CLEAN_FILTER, CLEAN_SELECT, CLEAN_ASK, CLEAN_QUIT, CLEAN_HELP, CLEAN_CHOICES };

/* What PATH is called from here, in a buffer that the next call takes. */
static const char *
git_clean_here (const struct git_clean *clean, const char *path)
{
    static char here[8192];
    const char *name = git_path_from_here (clean->ctx, path, here, sizeof here);
    return *name ? name : "./";
}

/* Keep in the list only the items that KEEP has. Returns how many went. */
static size_t
git_clean_keep (struct git_clean_list *list, const char *keep)
{
    size_t kept = 0, before = list->n;
    for (size_t i = 0; i < before; i++)
        if (keep[i]) list->paths[kept++] = list->paths[i];
        else free (list->paths[i]);
    list->n = kept;
    return before - kept;
}

/* All that is left to go, in columns. */
static void
git_clean_show (const struct git_clean *clean, const struct git_columns *columns)
{
    size_t n = clean->found.n;
    char **names = xmalloc ((n + 1) * sizeof *names);
    for (size_t i = 0; i < n; i++)
        names[i] = savestring (git_clean_said (git_clean_here (clean, clean->found.paths[i])));
    git_columns_print (columns, names, (int) n, "  ", 2, -1);
    for (size_t i = 0; i < n; i++) free (names[i]);
    free (names);
}

static void
git_clean_header (const struct git_clean *clean, const struct git_hand *hand,
                  const struct git_columns *columns)
{
    printf ("%sWould remove the following item%s:\n%s", hand->header, clean->found.n == 1 ? "" : "s",
            *hand->header ? hand->reset : "");
    git_clean_show (clean, columns);
}

/* A text in a colour, and the line's end before the colour's. */
static void
git_clean_error (const struct git_hand *hand, const char *text, const char *word)
{
    fputs (hand->error, stdout);
    printf (text, word);
    printf ("\n%s", *hand->error ? hand->reset : "");
}

/* Print a question and read a line, whose CR does not count. NULL at the end; EMPTY,
   where given, is whether there was nothing at all. */
static char *
git_clean_ask (struct git_hand *hand, const char *question, int *empty)
{
    printf ("%s%s>%s%s", hand->prompt, question, *hand->prompt ? " " : "", *hand->prompt ? hand->reset : " ");
    char *answer = git_hand_answer (hand);
    size_t len = answer ? strlen (answer) : 0;
    if (empty) *empty = !len;
    if (len > 1 && answer[len - 1] == '\r') answer[len - 1] = '\0';
    return answer;
}

/* Which of the N names WORD is the beginning of, whatever the case: its place from 1,
   or 0 when that is none or several. A number is a place. */
static size_t
git_clean_which (const char *const *names, size_t n, const char *word)
{
    size_t found = 0, len = strlen (word);
    if (len && strspn (word, "0123456789") == len) {
        found = git_menu_number (word, '\0', NULL);
        return found <= n ? found : 0;
    }
    for (size_t i = 0; len && i < n; i++)
        if (!strncasecmp (names[i], word, len)) {
            if (found) return 0;
            found = i + 1;
        }
    return found;
}

/* Let numbers, ranges and names say what is to go. */
static void
git_clean_select (struct git_clean *clean, struct git_hand *hand)
{
    const struct git_columns rows = { 1, 'r', 0 };
    size_t n = clean->found.n;
    char *keep = xmalloc (n + 1), **names = xmalloc ((n + 1) * sizeof *names);
    memset (keep, 0, n + 1);
    for (size_t i = 0; i < n; i++) names[i] = savestring (git_clean_here (clean, clean->found.paths[i]));
    for (int empty;;) {
        char **shown = xmalloc ((n + 1) * sizeof *shown);
        for (size_t i = 0; i < n; i++) {
            shown[i] = xmalloc (strlen (names[i]) + 32);
            sprintf (shown[i], "%c%2zu: %s", keep[i] ? '*' : ' ', i + 1, names[i]);
        }
        git_columns_print (&rows, shown, (int) n, "  ", 2, -1);
        for (size_t i = 0; i < n; i++) free (shown[i]);
        free (shown);
        char *answer = git_clean_ask (hand, "Select items to delete>", &empty);
        if (!answer) { memset (keep, 0, n); break; }        /* nothing is to go by an end */
        if (empty) { free (answer); break; }
        if (!strcmp (answer, "?")) {
            git_clean_error (hand, "%s", "Prompt help:\n"
                             "1          - select a single item\n"
                             "3-5        - select a range of items\n"
                             "2-3,6-9    - select multiple ranges\n"
                             "foo        - select item based on unique prefix\n"
                             "-...       - unselect specified items\n"
                             "*          - choose all items\n"
                             "           - (empty) finish selecting");
            free (answer);
            continue;
        }
        char *start = answer + strspn (answer, " \t"), *end = start + strlen (start);
        while (end > start && isspace ((unsigned char) end[-1])) *--end = '\0';
        for (char *word = strtok (start, " ,"); word; word = strtok (NULL, " ,")) {
            int drop = *word == '-';
            const char *dash;
            size_t from = 0, to = 0;
            word += drop;
            if (!strcmp (word, "*")) from = 1, to = n;
            else if ((from = git_menu_number (word, '-', &dash))) {
                to = dash[1] ? git_menu_number (dash + 1, '\0', NULL) : n;
                if (from > to || to > n) from = 0;
            }
            if (!from) from = to = git_clean_which ((const char *const *) names, n, word);
            if (!from) git_clean_error (hand, "Huh (%s)?", word);
            for (size_t i = from; from && i <= to; i++) keep[i - 1] = !drop;
        }
        free (answer);
    }
    git_clean_keep (&clean->found, keep);
    for (size_t i = 0; i < n; i++) free (names[i]);
    free (names);
    free (keep);
}

/* Is NAME, or a directory on the way to it, among those of RULES? */
static int
git_clean_matched (const bgit_ignore *rules, const char *name)
{
    char part[8192];
    const bgit_ignore_rule *rule;
    snprintf (part, sizeof part, "%s", name);
    for (char *slash = part; (slash = strchr (slash, '/')); slash++) {
        *slash = '\0';
        if (*part && bgit_ignore_match (rules, part, 1, &rule)) return 1;
        *slash = '/';
        if (!slash[1]) return 0;
    }
    return bgit_ignore_match (rules, part, 0, &rule);
}

/* Let patterns as in .gitignore say what is to stay. */
static void
git_clean_filter (struct git_clean *clean, struct git_hand *hand, const struct git_columns *columns)
{
    for (int changed = 1, empty; clean->found.n;) {
        if (changed) git_clean_show (clean, columns);
        char *answer = git_clean_ask (hand, "Input ignore patterns>", &empty);
        if (!answer) putchar ('\n');
        if (empty) { free (answer); return; }
        bgit_ignore rules;
        memset (&rules, 0, sizeof rules);
        char *words = savestring (answer), *keep = xmalloc (clean->found.n);
        for (char *word = strtok (words, " "); word; word = strtok (NULL, " "))
            bgit_ignore_add_pattern (&rules, word);
        for (size_t i = 0; i < clean->found.n; i++)
            keep[i] = !git_clean_matched (&rules, git_clean_here (clean, clean->found.paths[i]));
        changed = git_clean_keep (&clean->found, keep) != 0;
        if (!changed) git_clean_error (hand, "WARNING: Cannot find items matched by: %s", answer);
        bgit_ignore_release (&rules);
        free (keep);
        free (words);
        free (answer);
    }
}

static void
git_clean_each (struct git_clean *clean, struct git_hand *hand)
{
    char *keep = xmalloc (clean->found.n + 1);
    int over = 0;
    for (size_t i = 0; i < clean->found.n; i++) {
        keep[i] = 0;
        if (over) continue;
        printf ("Remove %s [y/N]? ", git_clean_said (git_clean_here (clean, clean->found.paths[i])));
        char *answer = git_hand_answer (hand);
        if (!answer) { putchar ('\n'); over = 1; continue; }
        size_t len = strlen (answer);
        keep[i] = len && len <= 3 && !strncasecmp (answer, "yes", len);
        free (answer);
    }
    git_clean_keep (&clean->found, keep);
    free (keep);
}

/* What is tracked by now, because it was added while the questions were open, stays. */
static void
git_clean_look_again (struct git_clean *clean)
{
    struct git_state state;
    if (!clean->found.n) return;
    if (git_state_load (clean->ctx, &state) < 0) {
        git_clean_cut (&clean->found, 0);
        clean->failed = 1;
        return;
    }
    char *keep = xmalloc (clean->found.n);
    for (size_t i = 0; i < clean->found.n; i++) {
        const char *path = clean->found.paths[i];
        size_t at = git_index_place (state.index, state.n_index, path), len = strlen (path);
        keep[i] = at >= state.n_index || (path[len - 1] == '/' ? strncmp (state.index[at].path, path, len)
                                                               : strcmp (state.index[at].path, path));
        if (keep[i]) continue;
        fflush (stdout);
        fprintf (stderr, "warning: %s was added to the index meanwhile; it stays\n",
                 git_clean_said (git_clean_here (clean, path)));
        clean->failed = 1;
    }
    git_clean_keep (&clean->found, keep);
    free (keep);
    git_state_release (&state);
}

/* Ask what of the list is to go, and leave that in it. Returns a status. */
static int
git_clean_by_hand (struct git_clean *clean)
{
    struct git_columns columns = { -1, 'c', 0 };
    const struct git_columns rows = { 1, 'r', 0 };
    struct git_hand hand;
    int status = git_columns_settle (clean->ctx, &columns, "column.clean");
    if (status || !clean->found.n) return status;
    status = git_hand_open (&hand, clean->ctx);
    char *reset = !status && hand.asking ? git_hand_color (clean->ctx, "reset", "\033[m") : savestring ("");
    hand.reset = reset;
    /* A choice that ends the questions is NOW or QUIT; the others come back here. */
    for (int chosen = CLEAN_HELP; !status && chosen != CLEAN_NOW;) {
        if (!clean->found.n) {
            if (chosen != CLEAN_ASK) git_clean_error (&hand, "%s", "No more files to clean, exiting.");
            break;
        }
        if (chosen == CLEAN_ASK) break;
        if (chosen >= 0) git_clean_header (clean, &hand, &columns);
        const char *names[CLEAN_CHOICES];
        char *shown[CLEAN_CHOICES];
        printf ("%s*** Commands ***%s\n", hand.header, *hand.header ? hand.reset : "");
        for (int i = 0; i < CLEAN_CHOICES; i++) {
            names[i] = git_clean_menu[i][0];
            shown[i] = xmalloc (strlen (names[i]) + strlen (hand.prompt) + strlen (hand.reset) + 16);
            sprintf (shown[i], " %2d: %s%c%s%s", i + 1, hand.prompt, *names[i],
                     *hand.prompt ? hand.reset : "", names[i] + 1);
        }
        git_columns_print (&rows, shown, CLEAN_CHOICES, "  ", 2, -1);
        for (int i = 0; i < CLEAN_CHOICES; i++) free (shown[i]);
        char *answer = git_clean_ask (&hand, "What now", NULL);
        chosen = -1;
        if (!answer) chosen = CLEAN_QUIT;
        else if (!strcmp (answer, "?"))
            git_clean_error (&hand, "%s", "Prompt help:\n"
                             "1          - select a numbered item\n"
                             "foo        - select item based on unique prefix\n"
                             "           - (empty) select nothing");
        else {
            char *word = answer + strspn (answer, " \t"), *end = word + strlen (word);
            while (end > word && isspace ((unsigned char) end[-1])) *--end = '\0';
            int drop = *word == '-', given = *word != 0;
            chosen = (int) git_clean_which (names, CLEAN_CHOICES, word + drop) - 1;
            if (given && chosen < 0) git_clean_error (&hand, "Huh (%s)?", word + drop);
            if (drop) chosen = -1;
        }
        free (answer);
        if (chosen == CLEAN_FILTER) git_clean_filter (clean, &hand, &columns);
        else if (chosen == CLEAN_SELECT) git_clean_select (clean, &hand);
        else if (chosen == CLEAN_ASK) git_clean_each (clean, &hand);
        else if (chosen == CLEAN_HELP) {
            fputs (hand.help, stdout);
            for (int i = 0; i < CLEAN_CHOICES; i++)
                printf ("%-19s - %s\n", git_clean_menu[i][0], git_clean_menu[i][1]);
            printf ("%-19s - %s\n%s", "?", "help for prompt selection", *hand.help ? hand.reset : "");
        } else if (chosen == CLEAN_QUIT) {
            printf ("Bye.\n");
            git_clean_cut (&clean->found, 0);
            break;
        }
    }
    git_hand_close (&hand);
    free (reset);
    if (!status) git_clean_look_again (clean);
    return status;
}

static int
git_cmd_clean (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git clean [-d] [-f] [-i] [-n] [-q] [-e <pattern>] [-x | -X] [--] "
                        "[<path>...]";
    struct git_clean clean;
    const char *paths[git_words (args) + 1], *value;
    int no_more = 0, by_hand = 0;
    memset (&clean, 0, sizeof clean);
    clean.ctx = ctx;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (no_more || w[0] != '-' || !w[1]) paths[clean.n_paths++] = w;
        else if (!strcmp (w, "--")) no_more = 1;
        else if (!strcmp (w, "-d")) clean.directories = 1;
        else if (!strcmp (w, "-f") || !strcmp (w, "--force")) clean.force++;
        else if (!strcmp (w, "--no-force")) clean.force = 0;
        else if (!strcmp (w, "-n") || !strcmp (w, "--dry-run")) clean.dry_run = 1;
        else if (!strcmp (w, "--no-dry-run")) clean.dry_run = 0;
        else if (!strcmp (w, "-q") || !strcmp (w, "--quiet")) clean.quiet = 1;
        else if (!strcmp (w, "--no-quiet")) clean.quiet = 0;
        else if (!strcmp (w, "-x")) clean.with_ignored = 1;
        else if (!strcmp (w, "-X")) clean.only_ignored = 1;
        else if (!strcmp (w, "-i") || !strcmp (w, "--interactive")) by_hand = 1;
        else if (!strcmp (w, "--no-interactive")) by_hand = 0;
        else if ((value = git_option_value (&p, "-e", "--exclude"))) {
            if (bgit_ignore_add_pattern (&clean.extra, value) < 0) return GIT_EXIT_FATAL;
        }
        else return git_usage (usage);
    }
    int status = git_context_open (ctx) ? GIT_EXIT_FATAL : 0;
    if (!status && !ctx->repo.work_tree)
        status = git_fatal ("this operation must be run in a work tree");
    if (!status && !clean.force && !clean.dry_run && !by_hand &&
        bgit_config_bool (&ctx->cfg, "clean.requireForce", 1))
        status = git_fatal ("clean.requireForce is true and -f not given: refusing to clean");
    if (!status && clean.with_ignored && clean.only_ignored)
        status = git_fatal ("options '-x' and '-X' cannot be used together");
    if (!status && git_paths_from_here (ctx, paths, clean.n_paths) < 0)
        status = git_fatal ("too many paths");
    /* Paths that only leave something out are about the folder it is run in. */
    int leaving = 0;
    while (!status && leaving < clean.n_paths && !strncmp (paths[leaving], "\001!", 2)) leaving++;
    if (!status && leaving && leaving == clean.n_paths && *ctx->prefix) {
        paths[clean.n_paths] = ".";
        if (git_paths_from_here (ctx, paths + clean.n_paths++, 1) < 0) status = git_fatal ("too many paths");
    }
    if (status || git_state_load (ctx, &clean.state) < 0) {
        bgit_ignore_release (&clean.extra);
        return status ? status : GIT_EXIT_FATAL;
    }
    clean.paths = paths;
    /* A path that is named is meant, directory or not. */
    int directories = clean.directories || clean.n_paths;
    clean.directories = directories;
    bgit_ignore_load (&clean.ignore, &ctx->repo, &ctx->cfg);
    if (git_clean_walk (&clean, "", 1, 0) < 0)
        status = git_fatal ("cannot read the working tree");
    if (!status && bgit_ignore_blind && !clean.with_ignored)
        status = git_fatal ("without the rules in it nobody can say what is ignored; make it readable first");
    if (clean.found.n > 1)
        qsort (clean.found.paths, clean.found.n, sizeof *clean.found.paths, git_clean_cmp);
    if (!status && by_hand) {
        /* Without -d a directory is not asked about. */
        char *keep = xmalloc (clean.found.n + 1);
        for (size_t i = 0; i < clean.found.n; i++)
            keep[i] = directories || clean.found.paths[i][strlen (clean.found.paths[i]) - 1] != '/';
        git_clean_keep (&clean.found, keep);
        free (keep);
        status = git_clean_by_hand (&clean);
    }
    for (size_t i = 0; !status && i < clean.found.n; i++) {
        const char *path = clean.found.paths[i];
        if (directories || path[strlen (path) - 1] != '/') git_clean_take (&clean, path);
    }
    git_clean_free (&clean.found);
    bgit_ignore_release (&clean.ignore);
    bgit_ignore_release (&clean.extra);
    git_state_release (&clean.state);
    return status ? status : clean.failed;
}

#endif /* BASH_OS_GIT_CLEAN_H */
