/* git-remote-rename.h: git remote rename.

   Written for bash-os from observed behaviour and the manual. MIT. */

/* Whether the settings of the repository say anything of the remote NAME. */
static int
git_remote_is_known (const git_context *ctx, const char *name)
{
    size_t len = strlen (name);
    for (size_t i = 0; i < ctx->cfg.n; i++) {
        const char *key = ctx->cfg.entries[i].key;
        if (ctx->cfg.entries[i].level == 2 &&
            !strncmp (key, "remote.", 7) && !strncmp (key + 7, name, len) &&
            key[7 + len] == '.' && !strchr (key + 8 + len, '.')) return 1;
    }
    return 0;
}

/* Let the setting KEY of the repository at PATH, which names OLD, name NEW. */
static int
git_remote_named_by (const char *path, const char *key, const char *new)
{
    return bgit_config_set_file (path, key, new, 0) < 0 ? GIT_EXIT_FATAL : 0;
}

/* The settings: the section, what is fetched where, and who follows it. *MOVED:
   what it fetched was kept below its name, and will be below the new one. */
static int
git_remote_rename_settings (git_context *ctx, const char *old, const char *new, int *moved)
{
    char path[4096], from[4200], to[4200], key[4300], into[4300];
    bgit_config_repo_file (&ctx->repo, path, sizeof path);
    snprintf (from, sizeof from, "remote.%s", old);
    snprintf (to, sizeof to, "remote.%s", new);
    if (bgit_config_move_section_file (path, from, to, 0) != 0) {
        fflush (stdout);
        fprintf (stderr, "error: Could not rename config section '%s' to '%s'\n", from, to);
        return 1;
    }
    int status = 0, first = 1;
    snprintf (key, sizeof key, "%s.fetch", from);
    snprintf (into, sizeof into, ":refs/remotes/%s/", old);
    for (size_t i = 0; i < ctx->cfg.n && !status; i++) {
        const char *value = ctx->cfg.entries[i].value;
        if (ctx->cfg.entries[i].level != 2 || !value || strcmp (ctx->cfg.entries[i].key, key))
            continue;
        char whole[4300];
        snprintf (whole, sizeof whole, "%s.fetch", to);
        if (first && bgit_config_unset_file (path, whole) < 0) return GIT_EXIT_FATAL;
        first = 0;
        struct git_text spec = { NULL, 0, 0 };
        const char *at = strstr (value, into);
        if (at) {
            *moved = 1;
            git_text_add (&spec, value, (size_t) (at - value));
            git_text_put (&spec, ":refs/remotes/");
            git_text_put (&spec, new);
            git_text_put (&spec, at + strlen (into) - 1);
        } else {
            git_text_put (&spec, value);
            fflush (stdout);
            fprintf (stderr, "warning: Not updating non-default fetch refspec\n\t%s\n"
                             "\tPlease update the configuration manually if necessary.\n", value);
        }
        if (bgit_config_set_file (path, whole, spec.s, 1) < 0) status = GIT_EXIT_FATAL;
        free (spec.s);
    }
    for (size_t i = 0; i < ctx->cfg.n && !status; i++) {
        const char *set = ctx->cfg.entries[i].key, *value = ctx->cfg.entries[i].value;
        size_t len = strlen (set);
        if (ctx->cfg.entries[i].level != 2 || !value || strcmp (value, old)) continue;
        if (!strcmp (set, "remote.pushdefault"))
            status = git_remote_named_by (path, "remote.pushDefault", new);
        else if (!strncmp (set, "branch.", 7) && len > 14 && !strcmp (set + len - 7, ".remote"))
            status = git_remote_named_by (path, set, new);
        else if (!strncmp (set, "branch.", 7) && len > 18 &&
                 !strcmp (set + len - 11, ".pushremote")) {
            snprintf (key, sizeof key, "%.*s.pushRemote", (int) (len - 11), set);
            status = git_remote_named_by (path, key, new);
        }
    }
    return status;
}

/* Is REF where the folder PLACE, which ends with a slash, has to be? */
static int
git_ref_in_the_way (const char *ref, const char *place)
{
    size_t len = strlen (ref);
    return !strncmp (ref, place, len) && place[len] == '/';
}

/* All refs of the remote NAME, with one that names a branch that is gone, which
   no list has. 0, or -1; -2 when packed-refs is damaged. */
static int
git_remote_refs (git_context *ctx, const char *name, bgit_ref **refs, size_t *n)
{
    char prefix[4096], head[4200], *target = NULL;
    snprintf (prefix, sizeof prefix, "refs/remotes/%s/", name);
    snprintf (head, sizeof head, "%sHEAD", prefix);
    if (bgit_refs_list (&ctx->repo, prefix, refs, n) < 0) return -1;
    size_t at = 0;
    while (at < *n && strcmp ((*refs)[at].name, head)) at++;
    if (at == *n && bgit_symref_read (&ctx->repo, head, &target) == 0) {
        *refs = xrealloc (*refs, (*n + 1) * sizeof **refs);
        memset (&(*refs)[*n], 0, sizeof **refs);
        (*refs)[(*n)++].name = strdup (head);
        free (target);
    }
    if (bgit_packed_whole (&ctx->repo)) return 0;
    bgit_refs_free (*refs, *n);
    return -2;
}

/* Take those of REFS away that LATER marks, which have their new names now. */
static int
git_remote_rename_drop (git_context *ctx, const bgit_ref *refs, const char *later, size_t n)
{
    bgit_ref *old = xmalloc ((n + 1) * sizeof *old);
    size_t n_old = 0;
    int status = 0;
    for (size_t i = 0; i < n; i++)
        if (later[i]) old[n_old++] = refs[i];
    if (bgit_refs_delete (&ctx->repo, old, n_old, 0) < 0) status = GIT_EXIT_FATAL;
    for (size_t i = 0; i < n_old; i++) git_ref_sweep (ctx, "logs/", old[i].name);
    free (old);
    return status;
}

/* The branches of OLD that are kept here, each with its log. */
static int
git_remote_rename_refs (git_context *ctx, const char *old, const char *new)
{
    char from[4200], to[4200], ref[8400], message[17000];
    snprintf (from, sizeof from, "refs/remotes/%s/", old);
    snprintf (to, sizeof to, "refs/remotes/%s/", new);
    bgit_ref *refs = NULL;
    size_t n = 0, skip = strlen (from);
    if (bgit_refs_list (&ctx->repo, from, &refs, &n) < 0) return GIT_EXIT_FATAL;
    char **points = xmalloc ((n + 1) * sizeof *points);
    int status = 0;
    /* Those that name another one go first and come back last. */
    for (size_t i = 0; i < n; i++) {
        points[i] = NULL;
        if (status || bgit_symref_read (&ctx->repo, refs[i].name, &points[i]) != 0) {
            points[i] = NULL;
            continue;
        }
        if (bgit_ref_delete_itself (&ctx->repo, refs[i].name) < 0) status = GIT_EXIT_FATAL;
    }
    /* Where one name lies within the other, a branch can stand where a folder
       has to be: make that room before the others, or once they are gone. */
    char *later = xmalloc (n + 1);
    memset (later, 0, n + 1);
    for (int turn = 0; turn < 3; turn++) {
        if (turn == 2 && !status) status = git_remote_rename_drop (ctx, refs, later, n);
        for (size_t i = 0; i < n && !status; i++) {
            if (points[i]) continue;
            snprintf (ref, sizeof ref, "%s%s", to, refs[i].name + skip);
            int when = git_ref_in_the_way (refs[i].name, to) ? 0
                     : git_ref_in_the_way (ref, from) ? 2 : 1;
            if (when != turn) continue;
            char existing[41], file[8400];
            struct stat st;
            snprintf (message, sizeof message, "remote: renamed %s to %s", refs[i].name, ref);
            /* Those of packed-refs are made first and taken out of it together. */
            snprintf (file, sizeof file, "%s/%s", ctx->repo.common_dir, refs[i].name);
            later[i] = when == 1 && !(lstat (file, &st) == 0 && S_ISREG (st.st_mode));
            if (git_ref_move (ctx, refs[i].name, ref, refs[i].sha, later[i],
                              bgit_ref_read (&ctx->repo, ref, existing) == 0, message) < 0)
                status = git_fatal ("renaming '%s' failed", refs[i].name);
        }
    }
    free (later);
    for (size_t i = 0; i < n; i++) {
        if (!points[i]) continue;
        char target[8400];
        int within = !strncmp (points[i], from, skip);
        snprintf (target, sizeof target, "%s%s", within && !status ? to : "",
                  points[i] + (within && !status ? skip : 0));
        snprintf (ref, sizeof ref, "%s%s", status ? from : to, refs[i].name + skip);
        snprintf (message, sizeof message, "remote: renamed %s to %s", refs[i].name, ref);
        if (bgit_symref_write (&ctx->repo, ref, target, status ? NULL : message) < 0 && !status)
            status = git_fatal ("creating '%s' failed", ref);
        free (points[i]);
    }
    free (points);
    bgit_refs_free (refs, n);
    return status;
}

static int
git_remote_rename (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git remote rename [--[no-]progress] <old> <new>", *names[2];
    int n = 0, words = 0;
    for (; args; args = args->next) {
        const char *w = args->word->word;
        if (!words && !strcmp (w, "--")) words = 1;
        else if (!words && (!strcmp (w, "--progress") || !strcmp (w, "--no-progress"))) ;
        else if ((!words && w[0] == '-' && w[1]) || n == 2) return git_usage (usage);
        else names[n++] = w;
    }
    if (n < 2) return git_usage (usage);
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    fflush (stdout);
    if (!git_remote_is_known (ctx, names[0])) {
        fprintf (stderr, "error: No such remote: '%s'\n", names[0]);
        return 2;
    }
    if (git_remote_is_known (ctx, names[1])) {
        fprintf (stderr, "error: remote %s already exists.\n", names[1]);
        return 3;
    }
    char ref[4200];
    if (snprintf (ref, sizeof ref, "refs/remotes/%s/test", names[1]) > 4000 ||
        !bgit_ref_name_ok (ref))
        return git_fatal ("'%s' is not a valid remote name", names[1]);
    /* Nothing is changed unless all of its refs can be moved. git changes the
       settings first, and cannot be asked again once a ref was in the way. */
    bgit_ref *refs = NULL;
    size_t n_refs = 0;
    if (git_remote_refs (ctx, names[0], &refs, &n_refs) < 0) return GIT_EXIT_FATAL;
    int stays = bgit_refs_delete (&ctx->repo, refs, n_refs, BGIT_DELETE_TRY) < 0;
    bgit_refs_free (refs, n_refs);
    if (stays) return GIT_EXIT_FATAL;
    int moved = 0, status = git_remote_rename_settings (ctx, names[0], names[1], &moved);
    return status || !moved ? status : git_remote_rename_refs (ctx, names[0], names[1]);
}
