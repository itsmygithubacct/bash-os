/* SPDX-License-Identifier: MIT */
/* common/git/git-remote.h: remotes as the configuration has them.
 *
 * Fetching from several of them in one go, and the parts of `git remote` that
 * change what is written down about one: add, set-url, rename, set-branches,
 * set-head and update. Where refs and settings change together, the new refs
 * are there before anything of the old ones goes.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_GIT_REMOTE_H
#define BASH_OS_GIT_REMOTE_H

static int git_cmd_fetch (git_context *ctx, WORD_LIST *args);

/* The names of the remotes there are, in the order of the configuration.
   Returns how many; each and the array are to be freed. */
static size_t
git_remote_names (const bgit_config *cfg, char ***out)
{
    char **names = NULL;
    size_t n = 0;
    for (size_t i = 0; i < cfg->n; i++) {
        const char *key = cfg->entries[i].key, *dot = strrchr (key, '.');
        if (strncmp (key, "remote.", 7) || dot <= key + 7) continue;
        char *name = substring (key, 7, (int) (dot - key));
        size_t k = 0;
        while (k < n && strcmp (names[k], name)) k++;
        if (k < n) free (name);
        else {
            names = xrealloc (names, (n + 1) * sizeof *names);
            names[n++] = name;
        }
    }
    *out = names;
    return n;
}

/* remote.NAME.KEY as a yes or no. */
static int
git_remote_truth (git_context *ctx, const char *name, const char *key, int otherwise)
{
    char *whole = NULL;
    if (asprintf (&whole, "remote.%s.%s", name, key) < 0) return otherwise;
    int is = bgit_config_bool (&ctx->cfg, whole, otherwise);
    free (whole);
    return is;
}

/* The remotes NAME stands for in remotes.NAME, added to LIST. Returns whether
   there is such a group. */
static int
git_remote_group (git_context *ctx, const char *name, char ***list, size_t *n)
{
    char *key = NULL;
    const char **values = NULL;
    if (asprintf (&key, "remotes.%s", name) < 0) return 0;
    size_t count = bgit_config_get_all (&ctx->cfg, key, &values);
    for (size_t i = 0; i < count; i++) {
        char *words = savestring (values[i]), *rest = words, *word;
        while ((word = strsep (&rest, " \t\n"))) {
            if (!*word) continue;
            *list = xrealloc (*list, (*n + 1) * sizeof **list);
            (*list)[(*n)++] = savestring (word);
        }
        free (words);
    }
    free (values);
    free (key);
    return count > 0;
}

/* Does this word of `git fetch` have its value in the next one? */
static int
git_fetch_takes_next (const char *word)
{
    static const char *const takes[] = { "--upload-pack", "--depth", "--deepen", "--shallow-since",
                                         "--shallow-exclude", "--refmap", "-j", "--jobs" };
    for (size_t i = 0; i < sizeof takes / sizeof *takes; i++)
        if (!strcmp (word, takes[i])) return 1;
    return 0;
}

/* Fetch from each of the remotes and groups in ARGS, or with EVERY from all
   there are. One that fails keeps nothing from the next. */
static int
git_fetch_many (git_context *ctx, WORD_LIST *args, int every)
{
    const char *said[git_words (args) + 1];
    char **names = NULL, **all = NULL;
    size_t n_said = 0, n = 0, n_all = 0;
    int quiet = 0, append = 0, kept = 1, given = 0, worst = 0;
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (w[0] != '-' || !w[1]) {
            given = 1;
            if (every) return git_fatal ("fetch --all does not take a repository argument");
            if (git_remote_group (ctx, w, &names, &n)) continue;
            if (!git_remote_url (ctx, w)) return git_fatal ("no such remote or remote group: %s", w);
            names = xrealloc (names, (n + 1) * sizeof *names);
            names[n++] = savestring (w);
            continue;
        }
        if (!strcmp (w, "--all") || !strcmp (w, "--multiple") || !strcmp (w, "--no-multiple")) continue;
        if (!strcmp (w, "-a") || !strcmp (w, "--append")) { append = 1; continue; }
        if (!strcmp (w, "-q") || !strcmp (w, "--quiet")) quiet = 1;
        if (!strcmp (w, "--dry-run") || !strcmp (w, "--no-write-fetch-head")) kept = 0;
        said[n_said++] = w;
        if (git_fetch_takes_next (w) && p->next) said[n_said++] = (p = p->next)->word->word;
    }
    if (every) {
        n_all = git_remote_names (&ctx->cfg, &all);
        for (size_t i = 0; i < n_all; i++) {
            if (git_remote_truth (ctx, all[i], "skipfetchall", 0) ||
                git_remote_truth (ctx, all[i], "skipdefaultupdate", 0) ||
                !git_remote_url (ctx, all[i])) continue;
            names = xrealloc (names, (n + 1) * sizeof *names);
            names[n++] = savestring (all[i]);
        }
    } else if (!given) return 0;
    if (kept && !append) {
        char path[4200];
        snprintf (path, sizeof path, "%s/FETCH_HEAD", ctx->repo.git_dir);
        FILE *out = fopen (path, "w");
        if (!out || fclose (out) != 0)
            return git_fatal ("cannot open '%s': %s", path, strerror (errno));
    }
    for (size_t i = 0; i < n; i++) {
        git_context one;
        memset (&one, 0, sizeof one);
        WORD_LIST *words = make_word_list (make_word (names[i]), NULL);
        for (size_t k = n_said; k-- > 0; ) words = make_word_list (make_word ((char *) said[k]), words);
        words = make_word_list (make_word ("--append"), words);
        if (!quiet && (n > 1 || !every)) {
            printf ("Fetching %s\n", names[i]);
            fflush (stdout);
        }
        if (git_cmd_fetch (&one, words)) {
            fflush (stdout);
            fprintf (stderr, "error: could not fetch %s\n", names[i]);
            worst = 1;
        }
        dispose_words (words);
    }
    while (n) free (names[--n]);
    while (n_all) free (all[--n_all]);
    free (names);
    free (all);
    return worst;
}

/* What KEY has in this repository's own file. The values are COUNT many in CFG,
   which is to be released, and the array to be freed. */
static const char **
git_remote_values (git_context *ctx, const char *key, bgit_config *cfg, size_t *count)
{
    char path[4096];
    const char **values = NULL;
    memset (cfg, 0, sizeof *cfg);
    bgit_config_repo_file (&ctx->repo, path, sizeof path);
    *count = bgit_config_read_alone (cfg, path, 2) < 0 ? 0 : bgit_config_get_all (cfg, key, &values);
    return values;
}

/* Is NAME one a remote may have, so that its refs can be? */
static int
git_remote_name_ok (const char *name)
{
    char *ref = NULL;
    if (!*name || asprintf (&ref, "refs/remotes/%s/test", name) < 0) return 0;
    int ok = bgit_ref_name_ok (ref);
    free (ref);
    return ok;
}

/* Is there anything about a remote NAME in the configuration? */
static int
git_remote_known (git_context *ctx, const char *name)
{
    char **all = NULL;
    size_t n = git_remote_names (&ctx->cfg, &all);
    int known = 0;
    while (n) {
        known |= !strcmp (all[--n], name);
        free (all[n]);
    }
    free (all);
    return known;
}

static int
git_remote_error (int status, const char *format, const char *name)
{
    fflush (stdout);
    fputs ("error: ", stderr);
    fprintf (stderr, format, name);
    putc ('\n', stderr);
    return status;
}

static int
git_remote_add (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git remote add [-t <branch>] [-m <master>] [-f] [--tags | --no-tags] "
                        "[--mirror=<fetch|push>] <name> <url>";
    const char *name = NULL, *url = NULL, *master = NULL, *value, *tags = NULL;
    const char *branches[git_words (args) + 1];
    size_t n = 0;
    int fetch = 0, of_fetch = 0, of_push = 0;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (!strcmp (w, "-f") || !strcmp (w, "--fetch")) fetch = 1;
        else if (!strcmp (w, "--tags")) tags = "--tags";
        else if (!strcmp (w, "--no-tags")) tags = "--no-tags";
        else if ((value = git_option_value (&p, "-t", "--track"))) branches[n++] = value;
        else if ((value = git_option_value (&p, "-m", "--master"))) master = value;
        else if (!strcmp (w, "--mirror=fetch")) of_fetch = 1;
        else if (!strcmp (w, "--mirror=push")) of_push = 1;
        else if (!strcmp (w, "--mirror")) of_fetch = of_push = 1;
        else if (w[0] == '-' && w[1]) return git_usage (usage);
        else if (!name) name = w;
        else if (!url) url = w;
        else return git_usage (usage);
    }
    if (!name || !url) return git_usage (usage);
    if (of_fetch && of_push)
        fprintf (stderr, "warning: --mirror without fetch or push stands for both, which is seldom "
                         "what is wanted;\n\t use --mirror=fetch or --mirror=push instead\n");
    if ((of_fetch || of_push) && master)
        return git_fatal ("specifying a master branch makes no sense with --mirror");
    if (of_push && !of_fetch && n)
        return git_fatal ("specifying branches to track makes sense only with fetch mirrors");
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    if (git_remote_known (ctx, name) && git_remote_url (ctx, name))
        return git_remote_error (3, "remote %s already exists.", name);
    if (!git_remote_name_ok (name)) return git_fatal ("'%s' is not a valid remote name", name);

    char *key = NULL, *made = NULL;
    int bad = asprintf (&key, "remote.%s.url", name) < 0 || git_config_write (ctx, key, url) < 0;
    free (key);
    if (!bad && (of_fetch || !of_push)) {
        char **specs = calloc (n + 1, sizeof *specs), path[4096];
        size_t k = 0;
        if (!n) branches[n++] = "*";
        for (; specs && k < n && !bad; k++)
            bad = (of_fetch ? asprintf (&specs[k], !strcmp (branches[k], "*") ? "+refs/%s:refs/%s"
                                        : "+refs/heads/%s:refs/heads/%s", branches[k], branches[k])
                            : asprintf (&specs[k], "+refs/heads/%s:refs/remotes/%s/%s", branches[k],
                                        name, branches[k])) < 0;
        bgit_config_repo_file (&ctx->repo, path, sizeof path);
        if (!bad && !(bad = !specs || asprintf (&key, "remote.%s.fetch", name) < 0)) {
            bad = bgit_config_set_all_file (path, key, (const char *const *) specs, n) < 0;
            free (key);
        }
        while (specs && k) free (specs[--k]);
        free (specs);
    }
    if (!bad && of_push && !(bad = asprintf (&key, "remote.%s.mirror", name) < 0)) {
        bad = git_config_write (ctx, key, "true") < 0;
        free (key);
    }
    if (!bad && tags && !(bad = asprintf (&key, "remote.%s.tagOpt", name) < 0)) {
        bad = git_config_write (ctx, key, tags) < 0;
        free (key);
    }
    if (bad) return GIT_EXIT_FATAL;
    if (fetch) {
        git_context again;
        memset (&again, 0, sizeof again);
        WORD_LIST *words = make_word_list (make_word ((char *) name), NULL);
        printf ("Updating %s\n", name);
        fflush (stdout);
        bad = git_cmd_fetch (&again, words) != 0;
        dispose_words (words);
        if (bad) return git_remote_error (1, "Could not fetch %s", name);
    }
    if (master) {
        if (asprintf (&key, "refs/remotes/%s/HEAD", name) < 0 ||
            asprintf (&made, "refs/remotes/%s/%s", name, master) < 0) return GIT_EXIT_FATAL;
        bad = bgit_symref_write (&ctx->repo, key, made, "remote add") < 0;
        free (key);
        free (made);
        if (bad) return git_remote_error (1, "Could not setup master '%s'", master);
    }
    return 0;
}

static int
git_remote_set_url (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git remote set-url [--push] <name> <newurl> [<oldurl>]\n"
                        "   or: git remote set-url --add <name> <newurl>\n"
                        "   or: git remote set-url --delete <name> <url>";
    const char *words[3] = { NULL, NULL, NULL };
    int n = 0, of_push = 0, add = 0, drop = 0, status = 0;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (!strcmp (w, "--push")) of_push = 1;
        else if (!strcmp (w, "--add")) add = 1;
        else if (!strcmp (w, "--delete")) drop = 1;
        else if ((w[0] == '-' && w[1]) || n == 3) return git_usage (usage);
        else words[n++] = w;
    }
    if (add && drop) return git_fatal ("--add --delete doesn't make sense");
    if (n < 2 || (n == 3 && (add || drop))) return git_usage (usage);
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    if (!git_remote_known (ctx, words[0]))
        return git_remote_error (2, "No such remote '%s'", words[0]);
    char *key = NULL, path[4096];
    if (asprintf (&key, "remote.%s.%s", words[0], of_push ? "pushurl" : "url") < 0) return GIT_EXIT_FATAL;
    bgit_config_repo_file (&ctx->repo, path, sizeof path);
    const char *old = drop ? words[1] : words[2];
    if (add) status = bgit_config_set_file (path, key, words[1], 1) < 0 ? GIT_EXIT_FATAL : 0;
    else if (!old) {
        bgit_config own;
        size_t have;
        free (git_remote_values (ctx, key, &own, &have));
        bgit_config_release (&own);
        if (have > 1) {
            fprintf (stderr, "warning: %s has multiple values\n", key);
            status = git_fatal ("could not set '%s' to '%s'", key, words[1]);
        } else status = git_config_write (ctx, key, words[1]) < 0 ? GIT_EXIT_FATAL : 0;
    } else {
        /* The old one is a pattern, as git has it. */
        regex_t pattern;
        bgit_config own;
        size_t have, left = 0, hits = 0;
        if (regcomp (&pattern, old, REG_EXTENDED | REG_NOSUB)) {
            free (key);
            return git_fatal ("Invalid old URL pattern: %s", old);
        }
        const char **values = git_remote_values (ctx, key, &own, &have);
        for (size_t i = 0; i < have; i++) {
            int hit = regexec (&pattern, values[i], 0, NULL, 0) == 0;
            hits += hit;
            if (hit && drop) continue;
            values[left++] = hit ? words[1] : values[i];
        }
        regfree (&pattern);
        if (!hits) status = git_fatal ("No such URL found: %s", old);
        else if (!left && !of_push) status = git_fatal ("Will not delete all non-push URLs");
        else status = bgit_config_set_all_file (path, key, values, left) < 0 ? GIT_EXIT_FATAL : 0;
        free (values);
        bgit_config_release (&own);
    }
    free (key);
    return status;
}

static int
git_remote_set_branches (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git remote set-branches [--add] <name> <branch>...";
    const char *name = NULL, *branches[git_words (args) + 1];
    size_t n = 0, have = 0;
    int add = 0;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (!strcmp (w, "--add")) add = 1;
        else if (w[0] == '-' && w[1]) return git_usage (usage);
        else if (!name) name = w;
        else branches[n++] = w;
    }
    if (!name) {
        git_remote_error (0, "%s", "no remote specified");
        return git_usage (usage);
    }
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    if (!git_remote_known (ctx, name)) return git_remote_error (2, "No such remote '%s'", name);
    char *key = NULL, path[4096];
    bgit_config own;
    if (asprintf (&key, "remote.%s.fetch", name) < 0) return GIT_EXIT_FATAL;
    const char **old = git_remote_values (ctx, key, &own, &have);
    char **all = calloc (n + have + 1, sizeof *all);
    size_t k = 0;
    int mirror = git_remote_truth (ctx, name, "mirror", 0), bad = !all;
    for (size_t i = 0; !bad && add && i < have; i++) all[k++] = savestring (old[i]);
    for (size_t i = 0; !bad && i < n; i++, k += !bad)
        bad = (mirror ? asprintf (&all[k], "+refs/heads/%s:refs/heads/%s", branches[i], branches[i])
                      : asprintf (&all[k], "+refs/heads/%s:refs/remotes/%s/%s", branches[i], name,
                                  branches[i])) < 0;
    bgit_config_repo_file (&ctx->repo, path, sizeof path);
    if (!bad && (k || have))
        bad = bgit_config_set_all_file (path, key, (const char *const *) all, k) < 0;
    while (all && k) free (all[--k]);
    free (all);
    free (old);
    free (key);
    bgit_config_release (&own);
    return bad ? GIT_EXIT_FATAL : 0;
}

/* The branch the far end of the remote NAME, at URL, has checked out, or NULL
   after a message. */
static char *
git_remote_far_head (git_context *ctx, const char *name, const char *url)
{
    git_conn conn;
    bgit_proto_ref *refs = NULL;
    size_t n = 0;
    char *found = NULL;
    const char *prefixes[] = { "HEAD" };
    const char *program;
    if (git_remote_program (ctx, name, "uploadpack", NULL, &program)) return NULL;
    if (git_far_end_open (&conn, ctx, url, program, 1) < 0) return NULL;
    if (bgit_proto_ls_refs (&conn.io, prefixes, 1, 1, 0, &refs, &n) < 0) {
        git_far_end_gone ();
        git_conn_close (&conn);
        return NULL;
    }
    for (size_t i = 0; i < n && !found; i++)
        if (!strcmp (refs[i].name, "HEAD") && refs[i].symref &&
            !strncmp (refs[i].symref, "refs/heads/", 11)) found = savestring (refs[i].symref + 11);
    bgit_proto_refs_release (refs, n);
    git_conn_close (&conn);
    if (!found) git_remote_error (0, "%s", "Cannot determine remote HEAD");
    return found;
}

static int
git_remote_set_head (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git remote set-head <name> (-a | --auto | -d | --delete | <branch>)";
    const char *words[2] = { NULL, NULL };
    int n = 0, ask = 0, drop = 0, status = 0;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (!strcmp (w, "-a") || !strcmp (w, "--auto")) ask = 1;
        else if (!strcmp (w, "-d") || !strcmp (w, "--delete")) drop = 1;
        else if ((w[0] == '-' && w[1]) || n == 2) return git_usage (usage);
        else words[n++] = w;
    }
    if (n != 2 - (ask || drop) || (ask && drop)) return git_usage (usage);
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    char *head = NULL, *ref = NULL, *branch = NULL, *target = NULL, id[41];
    if (asprintf (&head, "refs/remotes/%s/HEAD", words[0]) < 0) return GIT_EXIT_FATAL;
    if (drop) {
        int there = bgit_symref_read (&ctx->repo, head, &target) == 0;
        free (target);
        if (there && bgit_ref_delete_itself (&ctx->repo, head) < 0)
            status = git_remote_error (1, "Could not delete %s", head);
        free (head);
        return status;
    }
    if (ask) {
        const char *url = git_remote_url (ctx, words[0]);
        branch = git_remote_far_head (ctx, words[0], url ? url : words[0]);
    } else branch = savestring (words[1]);
    if (!branch || asprintf (&ref, "refs/remotes/%s/%s", words[0], branch) < 0) status = 1;
    else if (bgit_ref_resolve (&ctx->repo, ref, id, NULL) != 0)
        status = git_remote_error (1, "Not a valid ref: %s", ref);
    else if (bgit_symref_write (&ctx->repo, head, ref, "remote set-head") < 0)
        status = git_remote_error (1, "Could not setup %s", head);
    else if (ask) printf ("%s/HEAD set to %s\n", words[0], branch);
    free (branch);
    free (head);
    free (ref);
    return status;
}

static int
git_remote_update (git_context *ctx, WORD_LIST *args, int verbose)
{
    const char *usage = "git remote [-v | --verbose] update [-p | --prune] "
                        "[(<group> | <remote>)...]";
    WORD_LIST *words = NULL, *last = NULL;
    int names = 0;
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (!strcmp (w, "-p")) w = "--prune";
        else if (w[0] == '-' && w[1] && strcmp (w, "--prune") && strcmp (w, "--no-prune")) {
            dispose_words (words);
            return git_usage (usage);
        }
        WORD_LIST *one = make_word_list (make_word ((char *) w), NULL);
        names += *w != '-';
        if (last) last->next = one;
        else words = one;
        last = one;
    }
    if (verbose) words = make_word_list (make_word ("-v"), words);
    int every = !names && !bgit_config_get (&ctx->cfg, "remotes.default");
    if (!names && !every) words = make_word_list (make_word ("default"), words);
    git_context fresh;
    memset (&fresh, 0, sizeof fresh);
    int status = git_fetch_many (&fresh, words, every);
    dispose_words (words);
    return status;
}

/* The verbs of this file. -1: VERB is another one. */
static int
git_remote_change (git_context *ctx, const char *verb, WORD_LIST *args, int verbose)
{
    if (!strcmp (verb, "add")) return git_remote_add (ctx, args);
    if (!strcmp (verb, "set-url")) return git_remote_set_url (ctx, args);
    if (!strcmp (verb, "rename")) return git_remote_rename (ctx, args);
    if (!strcmp (verb, "set-branches")) return git_remote_set_branches (ctx, args);
    if (!strcmp (verb, "set-head")) return git_remote_set_head (ctx, args);
    if (!strcmp (verb, "update")) return git_remote_update (ctx, args, verbose);
    return -1;
}

#endif
