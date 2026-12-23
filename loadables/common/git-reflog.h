/* SPDX-License-Identifier: MIT */
/* git reflog delete, expire, exists and list. */

#ifndef BASH_OS_GIT_REFLOG_H
#define BASH_OS_GIT_REFLOG_H

/* The whole name of the ref whose reflog NAME means: 1 when there is one. */
static int
git_reflog_find (git_context *ctx, const char *name, char *full, size_t size)
{
    static const char *const places[] = { "%s", "refs/%s", "refs/tags/%s", "refs/heads/%s",
                                          "refs/remotes/%s", "refs/remotes/%s/HEAD" };
    char path[4300];
    struct stat st;
    if (!strcmp (name, "@")) name = "HEAD";
    for (size_t i = 0; i < sizeof places / sizeof *places; i++)
        if (snprintf (full, size, places[i], name) < (int) size && bgit_ref_name_ok (full) &&
            bgit_reflog_path (&ctx->repo, full, path, sizeof path) == 0 &&
            stat (path, &st) == 0 && S_ISREG (st.st_mode))
            return 1;
    return 0;
}

/* The reflogs below DIR, as names of refs. */
static void
git_reflog_names (const char *dir, const char *prefix, char ***names, size_t *n)
{
    DIR *handle = bgit_opendir (dir);
    struct dirent *entry;
    while (handle && (entry = bgit_readdir (handle))) {
        char path[4300], name[4300];
        struct stat st;
        if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..") ||
            snprintf (path, sizeof path, "%s/%s", dir, entry->d_name) >= (int) sizeof path ||
            snprintf (name, sizeof name, "%s%s%s", prefix, *prefix ? "/" : "", entry->d_name) >=
                (int) sizeof name ||
            lstat (path, &st) < 0)
            continue;
        if (S_ISDIR (st.st_mode)) {
            git_reflog_names (path, name, names, n);
            continue;
        }
        *names = xrealloc (*names, (*n + 1) * sizeof **names);
        (*names)[(*n)++] = savestring (name);
    }
    if (handle) closedir (handle);
}

/* All reflogs there are, in the order of their names; HEAD is that of this
   working tree. */
static size_t
git_reflog_all (git_context *ctx, char ***names)
{
    char dir[4200];
    size_t n = 0;
    *names = NULL;
    snprintf (dir, sizeof dir, "%s/logs/refs", ctx->repo.common_dir);
    git_reflog_names (dir, "refs", names, &n);
    if (strcmp (ctx->repo.common_dir, ctx->repo.git_dir)) {
        snprintf (dir, sizeof dir, "%s/logs/refs", ctx->repo.git_dir);
        git_reflog_names (dir, "refs", names, &n);
    }
    char full[64];
    if (git_reflog_find (ctx, "HEAD", full, sizeof full)) {
        *names = xrealloc (*names, (n + 1) * sizeof **names);
        (*names)[n++] = savestring ("HEAD");
    }
    if (n > 1) qsort (*names, n, sizeof **names, git_names_order);
    return n;
}

/* Prune the reflog of REF as HOW says. */
static int
git_reflog_prune (git_context *ctx, const char *ref, time_t keep_after,
                  time_t keep_unreachable_after, const struct git_reflog_edit *how)
{
    char path[4300], lock_path[4400];
    bgit_lock lock;
    char held[41], *leads = NULL;
    /* A log can lie beside a file that is no ref, such as config. */
    int none = !bgit_ref_writable (ref);
    if (!none && strncmp (ref, "refs/", 5) && bgit_symref_read (&ctx->repo, ref, &leads) != 0)
        none = bgit_ref_read (&ctx->repo, ref, held) < 0;
    free (leads);
    if (none) {
        fflush (stdout);
        fprintf (stderr, "error: %s points nowhere!\n", ref);
        return 255;
    }
    if (bgit_reflog_path (&ctx->repo, ref, path, sizeof path) < 0 ||
        bgit_ref_path (&ctx->repo, ref, lock_path, sizeof lock_path) < 0) return GIT_EXIT_FATAL;
    /* While the ref is locked nobody adds an entry that would be lost. */
    if (bgit_mkdir_parents (lock_path) < 0 || bgit_lock_try (&lock, lock_path, 100) < 0) {
        fflush (stdout);
        fprintf (stderr, "error: cannot lock ref '%s'\n", ref);
        return 255;
    }
    git_gc_expire_log (ctx, path, ref, keep_after, keep_unreachable_after, how);
    bgit_lock_rollback (&lock);
    if (how->updateref && !how->dry) {
        char **lines = NULL, id[41] = "", *to = NULL;
        size_t n = 0;
        int symbolic = bgit_symref_read (&ctx->repo, ref, &to) == 0 && to;
        free (to);
        if (!symbolic && bgit_reflog_lines (&ctx->repo, ref, &lines, &n) == 0) {
            if (n) git_reflog_new_id (lines[n - 1], strlen (lines[n - 1]), id);
            for (size_t i = 0; i < n; i++) free (lines[i]);
            free (lines);
        }
        /* The ref goes back without an entry of its own. */
        if (*id && bgit_all_hex (id)) {
            char line[48];
            snprintf (line, sizeof line, "%s\n", id);
            if (bgit_lock_try (&lock, lock_path, 100) < 0 || bgit_lock_write (&lock, line, 41) < 0 ||
                bgit_lock_commit_part (&lock, BGIT_SYNC_REF) < 0) {
                fflush (stdout);
                fprintf (stderr, "error: cannot update ref '%s'\n", ref);
                return 255;
            }
        }
    }
    return 0;
}

/* git reflog delete, expire, exists and list: MINE says whether it was one. */
static int
git_reflog_verb (git_context *ctx, WORD_LIST *args, int *mine)
{
    const char *verb = args ? args->word->word : "";
    const char *usage =
        !strcmp (verb, "delete") ? "git reflog delete [--rewrite] [--updateref] [--dry-run | -n] "
                                   "[--verbose] <ref>@{<specifier>}..."
        : !strcmp (verb, "expire") ? "git reflog expire [--expire=<time>] "
                                     "[--expire-unreachable=<time>] [--rewrite] [--updateref] "
                                     "[--dry-run | -n] [--verbose] [--all | <refs>...]"
        : !strcmp (verb, "exists") ? "git reflog exists <ref>\n"
        : !strcmp (verb, "list") ? "git reflog list" : NULL;
    if (!usage) return 0;
    *mine = 1;
    struct git_reflog_edit how = { 0 };
    int all = 0, dated[2] = { 0, 0 }, status = 0, expiring = *verb == 'e' && verb[2] == 'p';
    time_t when[2] = { 0, 0 };
    how.expiring = !strcmp (verb, "expire");
    WORD_LIST *p = args->next;
    for (; p && *p->word->word == '-' && p->word->word[1]; p = p->next) {
        const char *w = p->word->word;
        int unreachable = !strncmp (w, "--expire-unreachable", 20);
        if (!strcmp (w, "--")) { p = p->next; break; }
        if (*verb == 'l' || !strcmp (verb, "exists")) return git_usage (usage);
        if (!strcmp (w, "-n") || !strcmp (w, "--dry-run")) how.dry = 1;
        else if (!strcmp (w, "--no-dry-run")) how.dry = 0;
        else if (!strcmp (w, "--rewrite")) how.rewrite = 1;
        else if (!strcmp (w, "--no-rewrite")) how.rewrite = 0;
        else if (!strcmp (w, "--updateref")) how.updateref = 1;
        else if (!strcmp (w, "--no-updateref")) how.updateref = 0;
        else if (!strcmp (w, "--verbose")) how.verbose = 1;
        else if (!strcmp (w, "--no-verbose")) how.verbose = 0;
        else if (expiring && !strcmp (w, "--all")) all = 1;
        else if (expiring && !strcmp (w, "--single-worktree")) ;
        else if (expiring && (unreachable || !strncmp (w, "--expire", 8))) {
            const char *value = w + (unreachable ? 20 : 8);
            if (*value == '=') value++;
            else if (*value || !p->next) return git_usage (usage);
            else value = (p = p->next)->word->word;
            struct git_hush hush;
            git_hush_begin (&hush);
            int bad = git_expiry (value, &when[unreachable]);
            git_hush_end (&hush);
            if (bad)
                return git_fatal ("invalid timestamp '%s' given to '--expire%s'", value,
                                  unreachable ? "-unreachable" : "");
            dated[unreachable] = 1;
        } else return git_usage (usage);
    }
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;

    if (!strcmp (verb, "exists")) {
        char path[4300];
        struct stat st;
        if (!p || p->next) return git_usage (usage);
        if (!bgit_ref_name_ok (p->word->word) && strcmp (p->word->word, "HEAD"))
            return git_fatal ("invalid ref format: %s", p->word->word);
        return bgit_reflog_path (&ctx->repo, p->word->word, path, sizeof path) < 0 ||
               stat (path, &st) < 0 || !S_ISREG (st.st_mode);
    }
    if (*verb == 'l') {
        char **names;
        if (p) {
            fprintf (stderr, "error: list does not accept arguments: '%s'\n", p->word->word);
            return 255;
        }
        size_t n = git_reflog_all (ctx, &names);
        for (size_t i = 0; i < n; i++) {
            puts (names[i]);
            free (names[i]);
        }
        free (names);
        return 0;
    }

    char full[4300];
    if (!expiring) {
        if (!p) {
            fprintf (stderr, "error: no reflog specified to delete\n");
            return 255;
        }
        for (; p; p = p->next) {
            const char *w = p->word->word, *at = strstr (w, "@{");
            char name[4096], *end;
            if (!at) {
                fflush (stdout);
                fprintf (stderr, "error: not a reflog: %s\n", w);
                status = 255;
                continue;
            }
            snprintf (name, sizeof name, "%.*s", (int) (at - w), w);
            if (!*name || !git_reflog_find (ctx, name, full, sizeof full)) {
                fflush (stdout);
                fprintf (stderr, "error: no reflog for '%s'\n", w);
                status = 255;
                continue;
            }
            /* A number, or a time: then what was there by that time goes. */
            long which = strtol (at + 2, &end, 10);
            time_t by = 0;
            if (end == at + 2 || strcmp (end, "}")) {
                char date[256];
                snprintf (date, sizeof date, "%.*s", (int) strcspn (at + 2, "}"), at + 2);
                if (git_expiry (date, &by)) return git_fatal ("not a date: '%s'", date);
                which = 0;
            }
            how.drop = by ? NULL : &which;
            how.n_drop = 1;
            int rc = git_reflog_prune (ctx, full, by, 0, &how);
            if (rc) status = rc;
        }
        return status;
    }

    struct git_reflog_rule *rules = NULL;
    size_t n_rules = 0, n = 0;
    char **names = NULL;
    if ((status = git_reflog_rules (ctx, &rules, &n_rules))) return status;
    if (all) n = git_reflog_all (ctx, &names);
    for (; p; p = p->next) {
        if (!git_reflog_find (ctx, p->word->word, full, sizeof full)) {
            fflush (stdout);
            fprintf (stderr, "error: %s points nowhere!\n", p->word->word);
            status = 255;
            continue;
        }
        names = xrealloc (names, (n + 1) * sizeof *names);
        names[n++] = savestring (full);
    }
    for (size_t i = 0; i < n; i++) {
        struct git_reflog_rule rule = git_reflog_rule_for (rules, n_rules, names[i]);
        if (dated[0]) rule.keep_after = when[0];
        if (dated[1]) rule.keep_unreachable_after = when[1];
        int rc = git_reflog_prune (ctx, names[i], rule.keep_after, rule.keep_unreachable_after, &how);
        if (rc) status = rc;
        free (names[i]);
    }
    free (names);
    free (rules);
    return status;
}

#endif /* BASH_OS_GIT_REFLOG_H */
