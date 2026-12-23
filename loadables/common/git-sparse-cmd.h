/* git-sparse-cmd.h — git sparse-checkout: which files are in the working tree
 *
 * In cone mode the patterns stand for folders: some with all that is in them,
 * and those above them with their own files only. Files that are left out stay in
 * the index, marked. One that was changed is never taken away, and one of the
 * user's is never written over.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

struct git_sparse_folders { char **at; size_t n; };     /* sorted, each once */

static size_t
git_sparse_place (const struct git_sparse_folders *all, const char *name, size_t len, int *there)
{
    size_t low = 0, high = all->n;
    *there = 0;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        int rc = strncmp (all->at[mid], name, len);
        if (!rc) rc = all->at[mid][len] != 0;
        if (!rc) { *there = 1; return mid; }
        if (rc < 0) low = mid + 1;
        else high = mid;
    }
    return low;
}

static void
git_sparse_put (struct git_sparse_folders *all, const char *name, size_t len)
{
    int there;
    size_t at = git_sparse_place (all, name, len, &there);
    if (there || !len) return;
    all->at = xrealloc (all->at, (all->n + 1) * sizeof *all->at);
    memmove (all->at + at + 1, all->at + at, (all->n - at) * sizeof *all->at);
    all->at[at] = strndup (name, len);
    all->n++;
}

static void
git_sparse_release (struct git_sparse_folders *all)
{
    for (size_t i = 0; i < all->n; i++) free (all->at[i]);
    free (all->at);
    memset (all, 0, sizeof *all);
}

/* Is a folder above NAME in ALL? */
static int
git_sparse_covered (const struct git_sparse_folders *all, const char *name)
{
    int there = 0;
    for (const char *slash = strchr (name, '/'); slash && !there; slash = strchr (slash + 1, '/'))
        git_sparse_place (all, name, (size_t) (slash - name), &there);
    return there;
}

static void
git_sparse_pattern (struct git_text *out, const char *before, const char *name, const char *after)
{
    char one[2] = "";
    git_text_put (out, before);
    for (; *name; name++) {
        if (strchr ("*?[\\", *name)) git_text_put (out, "\\");
        *one = *name;
        git_text_put (out, one);
    }
    git_text_put (out, after);
}

/* The patterns that stand for the folders WHOLE. */
static void
git_sparse_write (const struct git_sparse_folders *whole, struct git_text *out)
{
    struct git_sparse_folders above = { NULL, 0 };
    git_text_put (out, "/*\n!/*/\n");
    for (size_t i = 0; i < whole->n; i++) {
        const char *name = whole->at[i];
        if (git_sparse_covered (whole, name)) continue;
        for (const char *slash = strchr (name, '/'); slash; slash = strchr (slash + 1, '/'))
            git_sparse_put (&above, name, (size_t) (slash - name));
    }
    for (size_t i = 0; i < above.n; i++) {
        git_sparse_pattern (out, "/", above.at[i], "/\n");
        git_sparse_pattern (out, "!/", above.at[i], "/*/\n");
    }
    git_sparse_release (&above);
    for (size_t i = 0; i < whole->n; i++)
        if (!git_sparse_covered (whole, whole->at[i])) git_sparse_pattern (out, "/", whole->at[i], "/\n");
}

static int
git_sparse_strange (const char *line)
{
    fflush (stdout);
    fprintf (stderr, "warning: unrecognized pattern: '%s'\nwarning: disabling cone pattern matching\n", line);
    return -1;
}

/* Read such patterns again. Returns 0, or -1 for any that are not of that kind. */
static int
git_sparse_read (const char *text, struct git_sparse_folders *whole)
{
    char last[4096] = "";
    int rc = 0;
    while (*text && !rc) {
        size_t len = strcspn (text, "\n");
        char line[4096], name[4096];
        size_t n = 0;
        if (len >= sizeof line) return -1;
        memcpy (line, text, len);
        line[len] = '\0';
        text += len + (text[len] == '\n');
        if (len && line[len - 1] == '\r') line[--len] = '\0';
        if (!len || *line == '#' || !strcmp (line, "/*") || !strcmp (line, "!/*/")) continue;
        int above = *line == '!';
        const char *end = line + len, *at = line + above;
        if (above ? len < 6 || strcmp (end - 3, "/*/") : len < 3 || end[-1] != '/') return git_sparse_strange (line);
        end -= above ? 3 : 1;
        if (*at++ != '/') return git_sparse_strange (line);
        for (; at < end; at++) {
            if (*at == '\\' && at + 1 < end) at++;
            else if (strchr ("*?[\\", *at)) return git_sparse_strange (line);
            name[n++] = *at;
        }
        name[n] = '\0';
        if (above) {
            /* The folder of the line before has only its own files here. */
            int there;
            size_t place = git_sparse_place (whole, name, n, &there);
            if (strcmp (last, name) || !there) return git_sparse_strange (line);
            free (whole->at[place]);
            memmove (whole->at + place, whole->at + place + 1, (--whole->n - place) * sizeof *whole->at);
            *last = '\0';
        } else {
            git_sparse_put (whole, name, n);
            strcpy (last, name);
        }
    }
    return rc;
}

/* ---- the working tree ----------------------------------------------------- */

static void
git_sparse_left (const char *why, const struct git_sparse_folders *paths)
{
    if (!paths->n) return;
    fflush (stdout);
    fprintf (stderr, "warning: The following paths %s despite sparse patterns:\n", why);
    for (size_t i = 0; i < paths->n; i++) fprintf (stderr, "\t%s\n", paths->at[i]);
    fprintf (stderr, "\n");
}

/* Is one of the folders above PATH there as a file or a link? */
static int
git_sparse_blocked (git_context *ctx, const char *path)
{
    char full[4200];
    struct stat st;
    int base = snprintf (full, sizeof full, "%s/", ctx->repo.work_tree);
    if (snprintf (full + base, sizeof full - (size_t) base, "%s", path) >= (int) sizeof full - base) return 1;
    for (char *at = full + base; (at = strchr (at, '/')); at++) {
        *at = '\0';
        int rc = lstat (full, &st);
        *at = '/';
        if (rc < 0) return errno != ENOENT;
        if (!S_ISDIR (st.st_mode)) return 1;
    }
    return 0;
}

/* Bring the working tree and the marks in the index to TEXT, or with NULL to
   everything. The index is locked. Returns 0 or a status. */
static int
git_sparse_apply (git_context *ctx, const char *text)
{
    bgit_index_entry *entries = NULL;
    size_t n = 0;
    bgit_sparse want;
    memset (&want, 0, sizeof want);
    want.on = want.chosen = text != NULL;
    /* The file counts as much as it does later, when it is read. */
    if (text) {
        char *lines = savestring (text), *left = NULL;
        int bad = 0;
        for (char *line = strtok_r (lines, "\n", &left); line && !bad; line = strtok_r (NULL, "\n", &left))
            bad = bgit_ignore_add_pattern (&want.rules, line) < 0;
        free (lines);
        if (bad) return git_fatal ("out of memory");
    }
    if (git_index_load (ctx, &entries, &n) < 0) return GIT_EXIT_FATAL;
    struct git_sparse_folders changed = { NULL, 0 }, unmerged = { NULL, 0 }, present = { NULL, 0 };
    int status = 0;
    for (size_t i = 0; i < n && !status; i++) {
        bgit_index_entry *entry = &entries[i];
        char full[4200];
        struct stat st;
        int out = bgit_sparse_out (&want, entry->path), marked = (entry->flags2 & BGIT_SKIP_WORKTREE) != 0;
        if (snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, entry->path) >= (int) sizeof full) {
            status = git_fatal ("path too long: %s", entry->path);
            break;
        }
        if ((entry->flags >> 12) & 3) {
            if (out) git_sparse_put (&unmerged, entry->path, strlen (entry->path));
            continue;
        }
        if (out == marked) continue;
        int beyond = git_path_beyond (ctx, entry->path);
        int there = !beyond && lstat (full, &st) == 0;
        if (out) {
            if (there && entry->mode == 0160000 && S_ISDIR (st.st_mode)) {
                /* Only an empty folder goes. A submodule that is checked out stays. */
                if (!git_folder_empty (full)) continue;
                bgit_checkout_remove_entry (&ctx->repo, entry->path, entry->mode);
                if (lstat (full, &st) == 0) continue;
            } else if (there) {
                /* The file itself is looked at, whatever marks it has in the index. */
                if (bgit_checkout_edited (&ctx->repo, &ctx->odb, entry)) {
                    git_sparse_put (&changed, entry->path, strlen (entry->path));
                    continue;
                }
                bgit_checkout_remove_path (&ctx->repo, entry->path);
                if (lstat (full, &st) == 0) {
                    status = git_fatal ("unable to unlink '%s'", entry->path);
                    break;
                }
            }
            entry->flags2 |= BGIT_SKIP_WORKTREE;
            entry->flags |= 0x4000;
            continue;
        }
        /* What is in the way there, or above, is not git's. */
        entry->flags2 &= (unsigned) ~BGIT_SKIP_WORKTREE;
        if (there || (beyond && git_sparse_blocked (ctx, entry->path))) {
            if (!there || bgit_checkout_edited (&ctx->repo, &ctx->odb, entry))
                git_sparse_put (&present, entry->path, strlen (entry->path));
            continue;
        }
        if (bgit_checkout_entry (&ctx->repo, &ctx->odb, entry, NULL) < 0)
            status = git_fatal ("unable to write '%s'", entry->path);
    }
    /* Also after a stop the marks are those of what was done. */
    if (git_index_store (ctx, entries, n) < 0 && !status) status = GIT_EXIT_FATAL;
    git_sparse_left ("are not up to date and were left", &changed);
    git_sparse_left ("are unmerged and were left", &unmerged);
    git_sparse_left ("were already present and thus not updated", &present);
    if (changed.n || unmerged.n || present.n)
        fprintf (stderr, "After fixing the above paths, you may want to run `git sparse-checkout "
                         "reapply`.\n");
    git_sparse_release (&changed);
    git_sparse_release (&unmerged);
    git_sparse_release (&present);
    bgit_index_free_entries (entries, n);
    bgit_ignore_release (&want.rules);
    return status;
}

/* ---- settings ------------------------------------------------------------- */

/* Have settings of this worktree alone, and move there what is only for the
   first one. */
static int
git_sparse_own_config (git_context *ctx)
{
    static const char *const first[] = { "core.worktree", "core.bare" };
    char common[4200], own[4200];
    snprintf (common, sizeof common, "%s/config", ctx->repo.common_dir);
    snprintf (own, sizeof own, "%s/config.worktree", ctx->repo.common_dir);
    bgit_config file;
    memset (&file, 0, sizeof file);
    if (bgit_config_read_file (&file, common, 2) < 0) return -1;
    int rc = 0;
    if (bgit_config_bool (&file, "extensions.worktreeconfig", 0) != 1) {
        rc = bgit_config_set_file (common, "extensions.worktreeConfig", "true", 0);
        for (int i = 0; i < 2 && !rc; i++) {
            const char *value = bgit_config_get (&file, first[i]);
            if (!value || (i && bgit_config_bool (&file, first[i], 0) != 1)) continue;
            rc = bgit_config_set_file (own, first[i], value, 0) < 0 ||
                 bgit_config_unset_file (common, first[i]) < 0 ? -1 : 0;
        }
    }
    bgit_config_release (&file);
    return rc;
}

static int
git_sparse_set_config (git_context *ctx, int on, int cone, int index)
{
    char own[4200];
    snprintf (own, sizeof own, "%s/config.worktree", ctx->repo.git_dir);
    if (git_sparse_own_config (ctx) < 0 ||
        bgit_config_set_file (own, "core.sparseCheckout", on ? "true" : "false", 0) < 0 ||
        bgit_config_set_file (own, "core.sparseCheckoutCone", cone ? "true" : "false", 0) < 0 ||
        (index >= 0 && bgit_config_set_file (own, "index.sparse", index ? "true" : "false", 0) < 0))
        return -1;
    bgit_sparse_wanted = on;
    return 0;
}

static int
git_sparse_store (const char *file, const char *text)
{
    bgit_lock lock;
    memset (&lock, 0, sizeof lock);
    if (bgit_lock_try (&lock, file, 0) < 0)
        return git_fatal ("unable to create '%s.lock': %s", file, strerror (errno));
    if (bgit_lock_write (&lock, text, strlen (text)) < 0 || bgit_lock_commit (&lock) < 0) {
        bgit_lock_rollback (&lock);
        return git_fatal ("cannot write %s: %s", file, strerror (errno));
    }
    return 0;
}

/* ---- the command ---------------------------------------------------------- */

/* One folder of the command line or of standard input, from the top. */
static int
git_sparse_folder (git_context *ctx, struct git_sparse_folders *whole, const char *word)
{
    char path[4096];
    const char *prefix = *word == '/' ? "" : ctx->prefix;
    if (git_path_leaves (prefix, word) || git_path_join_prefix (prefix, word, path, sizeof path) < 0)
        return git_fatal ("could not normalize path %s", word);
    git_sparse_put (whole, path, strlen (path));
    return 0;
}

static int
git_sparse_check (git_context *ctx, const char *word, const char *path, int cone)
{
    if (cone && *word == '/')
        return git_fatal ("specify directories rather than patterns (no leading slash)");
    if (cone && *word == '!')
        return git_fatal ("specify directories rather than patterns.  If your directory starts with a "
                          "'!', pass --skip-checks");
    if (cone && strpbrk (word, "*?[]"))
        return git_fatal ("specify directories rather than patterns.  If your directory really has any "
                          "of '*?[]\\' in it, pass --skip-checks");
    bgit_index_entry *entries = NULL;
    size_t n = 0;
    if (git_index_load (ctx, &entries, &n) < 0) return GIT_EXIT_FATAL;
    const bgit_index_entry *held = git_index_lookup (entries, n, path);
    int file = held && held->mode != 0160000;
    bgit_index_free_entries (entries, n);
    if (file && cone)
        return git_fatal ("'%s' is not a directory; to treat it as a directory anyway, rerun with "
                          "--skip-checks", word);
    if (file && *word != '/') {
        fflush (stdout);
        fprintf (stderr, "warning: pass a leading slash before paths such as '%s' if you want a single "
                         "file (see NON-CONE PROBLEMS in the git-sparse-checkout manual).\n", word);
    }
    return 0;
}

/* The lines of IN: folders, which join WHOLE, or patterns, which go to TEXT. */
static int
git_sparse_rules (git_context *ctx, FILE *in, int cone, struct git_sparse_folders *whole,
                  struct git_text *text)
{
    char *line = NULL;
    size_t size = 0;
    ssize_t got;
    int status = 0;
    while (!status && (got = bgit_getline (&line, &size, in)) > 0) {
        if (line[got - 1] == '\n') line[got - 1] = '\0';
        if (cone && *line == '"') {
            const char *end = git_unquote (line);
            if (!end || *end) status = git_fatal ("unable to unquote C-style string '%s'", line);
        }
        if (status) break;
        if (cone) {
            if (*line) status = git_sparse_folder (ctx, whole, line);
        } else {
            git_text_put (text, line);
            git_text_put (text, "\n");
        }
    }
    free (line);
    return status;
}

static int
git_cmd_sparse_checkout (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git sparse-checkout (init | list | set | add | reapply | disable | check-rules) "
                        "[--[no-]cone] [--skip-checks] [--stdin] [<path>...]";
    static const char *const verbs[] = { "init", "list", "set", "add", "reapply", "disable",
                                         "check-rules", NULL };
    const char *verb = args ? args->word->word : NULL, *rules_file = NULL, *value;
    const char *words[git_words (args) + 1];
    int known = 0, n = 0, cone = -1, index = -1, skip = 0, from_input = 0, nul = 0, no_more = 0;
    while (verb && verbs[known] && strcmp (verbs[known], verb)) known++;
    if (!verb || !verbs[known]) {
        fflush (stdout);
        if (verb) fprintf (stderr, "error: unknown subcommand: `%s'\n", verb);
        else fprintf (stderr, "error: need a subcommand\n");
        return git_usage (usage);
    }
    int change = !strcmp (verb, "set") || !strcmp (verb, "add"), check = !strcmp (verb, "check-rules");
    int shape = !strcmp (verb, "init") || !strcmp (verb, "set") || !strcmp (verb, "reapply");
    for (WORD_LIST *p = args->next; p; p = p->next) {
        const char *w = p->word->word;
        if (no_more) words[n++] = w;
        else if (!strcmp (w, "--")) no_more = 1;
        else if ((shape || check) && !strcmp (w, "--cone")) cone = 1;
        else if ((shape || check) && !strcmp (w, "--no-cone")) cone = 0;
        /* The index is always whole here. */
        else if (shape && !strcmp (w, "--sparse-index")) index = 1;
        else if (shape && !strcmp (w, "--no-sparse-index")) index = 0;
        else if (change && !strcmp (w, "--skip-checks")) skip = 1;
        else if (change && !strcmp (w, "--stdin")) from_input = 1;
        else if (check && !strcmp (w, "-z")) nul = 1;
        else if (check && (value = git_option_value (&p, NULL, "--rules-file"))) rules_file = value;
        else if ((*w == '-' && w[1]) || !change) return git_usage (usage);
        else words[n++] = w;
    }
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    if (!ctx->repo.work_tree) return git_fatal ("this operation must be run in a work tree");

    char file[4200], *old = NULL;
    unsigned char *data = NULL;
    size_t len = 0;
    struct git_sparse_folders whole = { NULL, 0 };
    struct git_text text = { NULL, 0, 0 };
    int on = bgit_config_bool (&ctx->cfg, "core.sparseCheckout", 0) == 1, status = 0;
    int was_cone = bgit_config_bool (&ctx->cfg, "core.sparseCheckoutCone", 1) != 0;
    snprintf (file, sizeof file, "%s/info/sparse-checkout", ctx->repo.git_dir);
    if (access (file, F_OK) == 0 && bgit_slurp_file (file, &data, &len) == 0) {
        old = xmalloc (len + 1);
        memcpy (old, data, len);
        old[len] = '\0';
        free (data);
    }
    if (!strcmp (verb, "list")) {
        if (!on) status = git_fatal ("this worktree is not sparse");
        else if (!old) {
            fflush (stdout);
            fprintf (stderr, "warning: this worktree is not sparse (sparse-checkout file may not exist)\n");
        } else if (was_cone && git_sparse_read (old, &whole) == 0)
            for (size_t i = 0; i < whole.n; i++) {
                char quoted[16500];
                puts (bgit_quote_path (whole.at[i], quoted, sizeof quoted));
            }
        else fputs (old, stdout);
        goto out;
    }
    if (check) {
        if (cone < 0) cone = was_cone;
        if (rules_file) {
            FILE *in = fopen (rules_file, "r");
            if (!in) status = git_fatal ("could not open '%s': %s", rules_file, strerror (errno));
            else {
                status = git_sparse_rules (ctx, in, cone, &whole, &text);
                fclose (in);
            }
            if (!status && cone) git_sparse_write (&whole, &text);
        } else if (!old) status = git_fatal ("unable to load existing sparse-checkout patterns");
        else git_text_put (&text, old);
        bgit_sparse want;
        memset (&want, 0, sizeof want);
        want.on = want.chosen = 1;
        char *left = NULL, *line = NULL;
        for (char *l = text.s && !status ? strtok_r (text.s, "\n", &left) : NULL; l; l = strtok_r (NULL, "\n", &left))
            bgit_ignore_add_pattern (&want.rules, l);
        size_t size = 0;
        ssize_t got;
        while (!status && (got = getdelim (&line, &size, nul ? 0 : '\n', stdin)) > 0) {
            char quoted[16500];
            if (line[got - 1] == (nul ? '\0' : '\n')) line[got - 1] = '\0';
            if (!nul && *line == '"' && !git_unquote (line)) {
                status = git_fatal ("unable to unquote C-style string '%s'", line);
                break;
            }
            if (bgit_sparse_out (&want, line)) continue;
            if (nul) printf ("%s%c", line, 0);
            else puts (bgit_quote_path (line, quoted, sizeof quoted));
        }
        free (line);
        bgit_ignore_release (&want.rules);
        goto out;
    }
    if (!strcmp (verb, "add") && !on) status = git_fatal ("no sparse-checkout to add to");
    if (!strcmp (verb, "reapply") && !on)
        status = git_fatal ("must be in a sparse-checkout to reapply sparsity patterns");
    if (status) goto out;
    int as_it_was = !strcmp (verb, "reapply") && cone < 0 && index < 0;
    if (cone < 0) cone = was_cone;
    if (!strcmp (verb, "disable")) {
        git_index_take (ctx);
        if (git_sparse_set_config (ctx, 0, 0, 0) < 0) status = GIT_EXIT_FATAL;
        else status = git_sparse_apply (ctx, NULL);
        goto out;
    }
    if (change) {
        if (!cone && *ctx->prefix && !skip) {
            status = git_fatal ("please run from the toplevel directory in non-cone mode");
            goto out;
        }
        for (int i = 0; i < n && !status && !from_input; i++) {
            char path[4096];
            if (skip) break;
            if (git_path_join_prefix (cone ? ctx->prefix : "", words[i], path, sizeof path) < 0) *path = '\0';
            status = git_sparse_check (ctx, words[i], path, cone);
        }
        if (status) goto out;
        int adding = !strcmp (verb, "add");
        if (adding && cone && old && git_sparse_read (old, &whole) < 0) {
            status = git_fatal ("existing sparse-checkout patterns do not use cone mode");
            goto out;
        }
        if (adding && !cone && old) {
            git_text_put (&text, old);
            if (len && old[len - 1] != '\n') git_text_put (&text, "\n");
        }
        if (from_input) status = git_sparse_rules (ctx, stdin, cone, &whole, &text);
        else for (int i = 0; i < n && !status; i++) {
            if (cone) status = git_sparse_folder (ctx, &whole, words[i]);
            else {
                git_text_put (&text, words[i]);
                git_text_put (&text, "\n");
            }
        }
        if (cone) git_sparse_write (&whole, &text);
        else if (!adding && !n && !from_input) git_text_put (&text, "/*\n!/*/\n");
    } else {
        /* init and reapply go by what is there. */
        git_text_put (&text, old && (len || *verb == 'r') ? old : "/*\n!/*/\n");
    }
    if (status) goto out;
    git_index_take (ctx);
    if (!as_it_was && git_sparse_set_config (ctx, 1, cone, index) < 0) {
        status = GIT_EXIT_FATAL;
        goto out;
    }
    char folder[4200];
    snprintf (folder, sizeof folder, "%s/info", ctx->repo.git_dir);
    if (bgit_mkdir (folder) < 0 && errno != EEXIST)
        status = git_fatal ("cannot mkdir %s: %s", folder, strerror (errno));
    if (!status && (!old || strcmp (old, text.s))) status = git_sparse_store (file, text.s);
    if (!status) status = git_sparse_apply (ctx, text.s);
out:
    git_sparse_release (&whole);
    free (text.s);
    free (old);
    return status;
}
