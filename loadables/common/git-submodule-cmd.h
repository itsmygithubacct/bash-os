/* git-submodule-cmd.h — git submodule: update, sync, and those inside others
 *
 * A submodule that has submodules is worked on by a git of its own that runs
 * in it, and is told what stands before its paths where they are shown.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

struct git_submodule_how {
    int quiet, init, recursive, force, remote, no_fetch, cached, single, progress;
    char mode;                  /* 'c' checkout, 'm' merge, 'r' rebase, 0 as set */
    const char *depth, *reference, *branch, *name, *filter;
    int dissociate, shallow;    /* SHALLOW: as .gitmodules recommends, unless 0 */
};

static const char *
git_submodule_shown (const git_context *ctx, const char *path, char *buf, size_t size)
{
    char here[4200];
    const char *from = git_path_from_here (ctx, path, here, sizeof here);
    if (!*git_submodule_above) return from == path ? path : (snprintf (buf, size, "%s", from), buf);
    snprintf (buf, size, "%s%s", git_submodule_above, from);
    return buf;
}

/* A setting of the submodule: from the configuration, else from .gitmodules,
   into OUT. Returns 1, 2 for .gitmodules, or 0. */
static int
git_submodule_setting (git_context *ctx, const struct git_submodule *sub, const char *what,
                       char *out, size_t size)
{
    char key[4400], where[4200];
    snprintf (key, sizeof key, "submodule.%s.%s", sub->name, what);
    const char *value = bgit_config_get (&ctx->cfg, key);
    if (value) return snprintf (out, size, "%s", value) < (int) size;
    bgit_config file;
    memset (&file, 0, sizeof file);
    if (snprintf (where, sizeof where, "%s/.gitmodules", ctx->repo.work_tree) < (int) sizeof where &&
        access (where, F_OK) == 0)
        bgit_config_read_file (&file, where, 2);
    value = bgit_config_get (&file, key);
    int found = value && git_submodule_value_ok (key, value) &&
                snprintf (out, size, "%s", value) < (int) size ? 2 : 0;
    bgit_config_release (&file);
    return found;
}

/* Does .gitmodules say how to update in a way that is none, or that only the own
   configuration may ask for? */
static int
git_submodule_settings_wrong (git_context *ctx)
{
    char where[4200];
    int wrong = 0;
    bgit_config file;
    memset (&file, 0, sizeof file);
    if (snprintf (where, sizeof where, "%s/.gitmodules", ctx->repo.work_tree) < (int) sizeof where &&
        access (where, F_OK) == 0)
        wrong = bgit_config_read_file (&file, where, 2) < 0;
    for (size_t i = 0; i < file.n && !wrong; i++) {
        const char *key = file.entries[i].key, *value = file.entries[i].value;
        size_t len = strlen (key);
        if (strncmp (key, "submodule.", 10) || len < 18 || strcmp (key + len - 7, ".update")) continue;
        wrong = !value || (strcmp (value, "checkout") && strcmp (value, "merge") &&
                           strcmp (value, "rebase") && strcmp (value, "none"));
        if (wrong) git_fatal ("invalid value for '%s'", key);
    }
    bgit_config_release (&file);
    return wrong;
}

/* Run this command again in the submodule at FULL for those it has itself. */
static int
git_submodule_deeper (const char *full, const char *shown, const char *verb,
                      const struct git_submodule_how *how, const char *const *words, int n_words)
{
    char modules[4200], above[4300], depth[64], reference[4300];
    struct stat st;
    if (snprintf (modules, sizeof modules, "%s/.gitmodules", full) >= (int) sizeof modules ||
        lstat (modules, &st) < 0)
        return 0;
    const char **args = xmalloc ((size_t) (n_words + 20) * sizeof *args);
    int n = 0;
    snprintf (above, sizeof above, "--super-prefix=%s/", shown);
    args[n++] = "submodule";
    args[n++] = verb;
    args[n++] = above;
    args[n++] = "--recursive";
    if (how->quiet) args[n++] = "-q";
    if (how->init) args[n++] = "--init";
    if (how->force) args[n++] = "--force";
    if (how->remote) args[n++] = "--remote";
    if (how->no_fetch) args[n++] = "--no-fetch";
    if (how->cached) args[n++] = "--cached";
    if (how->single) args[n++] = "--single-branch";
    if (how->mode) args[n++] = how->mode == 'm' ? "--merge" : how->mode == 'r' ? "--rebase" : "--checkout";
    if (how->depth) {
        snprintf (depth, sizeof depth, "--depth=%.40s", how->depth);
        args[n++] = depth;
    }
    if (how->reference) {
        snprintf (reference, sizeof reference, "--reference=%s", how->reference);
        args[n++] = reference;
    }
    if (how->dissociate) args[n++] = "--dissociate";
    for (int i = 0; i < n_words; i++) args[n++] = words[i];
    int status = git_run_in (full, args, n, 1);
    free (args);
    return status;
}

/* Is the submodule one that is wanted here: by its own setting, by the paths in
   submodule.active, or because it has an address? */
static int
git_submodule_active (git_context *ctx, const struct git_submodule *sub)
{
    char key[4400];
    if (!sub->named) return 0;
    snprintf (key, sizeof key, "submodule.%s.active", sub->name);
    int own = bgit_config_bool (&ctx->cfg, key, -1);
    if (own >= 0) return own;
    const char **chosen = NULL;
    size_t n = bgit_config_get_all (&ctx->cfg, "submodule.active", &chosen);
    if (n) {
        const char **specs = xmalloc (n * sizeof *specs);
        for (size_t i = 0; i < n; i++) {
            char how[GIT_SPEC_HEAD + 1] = "";
            const char *path = chosen[i];
            int top = 0;
            if (*path == ':' && path[1] && !(path = git_spec_magic (chosen[i], how, &top)))
                exit (GIT_EXIT_FATAL);
            char *spec = xmalloc (strlen (path) + sizeof how);
            sprintf (spec, "%s%s", how, path);
            specs[i] = spec;
        }
        own = git_path_named (sub->path, specs, (int) n);
        for (size_t i = 0; i < n; i++) free ((char *) specs[i]);
        free (specs);
        free (chosen);
        return own;
    }
    snprintf (key, sizeof key, "submodule.%s.url", sub->name);
    return bgit_config_get (&ctx->cfg, key) != NULL;
}

/* The same of the one at PATH. */
static int
git_submodule_used (git_context *ctx, const char *path)
{
    char where[4200];
    struct git_submodule sub;
    bgit_config file;
    memset (&file, 0, sizeof file);
    if (!ctx->repo.work_tree ||
        snprintf (where, sizeof where, "%s/.gitmodules", ctx->repo.work_tree) >= (int) sizeof where ||
        access (where, F_OK) || bgit_config_read_file (&file, where, 2) < 0) {
        bgit_config_release (&file);
        return 0;
    }
    int used = 0;
    for (size_t i = 0; i < file.n && !used; i++) {
        const char *key = file.entries[i].key;
        size_t len = strlen (key);
        if (len < 16 || len > sizeof sub.name || strncmp (key, "submodule.", 10) ||
            strcmp (key + len - 5, ".path") || !file.entries[i].value ||
            strcmp (file.entries[i].value, path))
            continue;
        memset (&sub, 0, sizeof sub);
        snprintf (sub.name, sizeof sub.name, "%.*s", (int) len - 15, key + 10);
        snprintf (sub.path, sizeof sub.path, "%s", path);
        sub.named = 1;
        used = git_submodule_active (ctx, &sub);
    }
    bgit_config_release (&file);
    return used;
}

/* What the first of PATHS that names no submodule is told. Returns 1, or 0. */
static int
git_submodule_unknown (const struct git_submodule *subs, size_t n, const char *const *paths,
                       const char *const *typed, int n_paths)
{
    for (int i = 0; i < n_paths; i++) {
        int known = 0;
        for (size_t k = 0; k < n && !known; k++)
            known = git_submodule_wanted (&subs[k], &paths[i], 1);
        if (known) continue;
        fflush (stdout);
        fprintf (stderr, "error: pathspec '%s' did not match any file(s) known to git\n", typed[i]);
        return 1;
    }
    return 0;
}

/* ---- status --------------------------------------------------------------- */

/* The name of COMMIT over there, as git asks for it: by a tag, from a tag that
   comes later, or by whatever ref is near. */
static int
git_submodule_describe (const char *full, const char *commit, char *out, size_t size)
{
    static const char *const ways[4][3] = {
        { NULL }, { "--tags" }, { "--contains" }, { "--all", "--always" }
    };
    for (int i = 0; i < 4; i++) {
        const char *args[5] = { "describe" };
        int n = 1;
        for (int k = 0; k < 2 && ways[i][k]; k++) args[n++] = ways[i][k];
        args[n++] = commit;
        char *said = NULL;
        size_t len = 0;
        FILE *to = open_memstream (&said, &len);
        if (!to) return -1;
        int status = git_run_in_to (full, args, n, 1, to, 1);
        fclose (to);
        if (!status && len) {
            said[strcspn (said, "\n")] = '\0';
            snprintf (out, size, "%s", said);
            free (said);
            return 0;
        }
        free (said);
    }
    return -1;
}

static int
git_submodule_status (git_context *ctx, struct git_state *state, const struct git_submodule_how *how,
                      const char *const *paths, const char *const *typed, int n_paths)
{
    struct git_submodule *subs = NULL;
    size_t n = 0;
    if (git_submodules (ctx, state, &subs, &n) < 0) return GIT_EXIT_FATAL;
    int status = git_submodule_unknown (subs, n, paths, typed, n_paths);
    for (size_t i = 0; i < n && !status; i++) {
        if (!git_submodule_wanted (&subs[i], paths, n_paths)) continue;
        char full[4200], head[41], buf[8400];
        const char *shown = git_submodule_shown (ctx, subs[i].path, buf, sizeof buf);
        snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, subs[i].path);
        if (!subs[i].named) {
            status = git_fatal ("no submodule mapping found in .gitmodules for path '%s'", subs[i].path);
            break;
        }
        if (subs[i].unmerged) {
            if (!how->quiet) printf ("U%s %s\n", GIT_NULL_ID, shown);
            continue;
        }
        if (!git_submodule_active (ctx, &subs[i]) || bgit_submodule_head (full, head) < 0) {
            /* Nothing checked out there: git says so with a minus. */
            if (!how->quiet) printf ("-%s %s\n", subs[i].sha, shown);
            continue;
        }
        const char *at = how->cached ? subs[i].sha : head;
        char described[256] = "";
        if (!how->quiet) {
            git_submodule_describe (full, at, described, sizeof described);
            printf ("%c%s %s%s%s%s\n", strcmp (head, subs[i].sha) ? '+' : ' ', at, shown,
                    *described ? " (" : "", described, *described ? ")" : "");
        }
        if (how->recursive && git_submodule_deeper (full, shown, "status", how, NULL, 0))
            status = GIT_EXIT_FATAL;
    }
    free (subs);
    return status;
}

/* ---- init ----------------------------------------------------------------- */

/* Write submodule.<name>.url into this repository's own configuration, which is
   what tells update where to clone from. */
static int
git_submodule_register (git_context *ctx, const struct git_submodule *sub, int quiet,
                        char *resolved_out, size_t outsz)
{
    char buf[8400], resolved[4096], key[4400], mode[4096], config_path[4200];
    const char *shown = git_submodule_shown (ctx, sub->path, buf, sizeof buf);
    if (!sub->url[0]) {
        git_fatal ("No url found for submodule path '%s' in .gitmodules", shown);
        return -1;
    }
    git_submodule_url (ctx, sub->url, resolved, sizeof resolved);
    snprintf (config_path, sizeof config_path, "%s/config", ctx->repo.common_dir);
    snprintf (key, sizeof key, "submodule.%s.active", sub->name);
    if (!git_submodule_active (ctx, sub) &&
        bgit_config_set_file (config_path, key, "true", 0) < 0) return -1;
    snprintf (key, sizeof key, "submodule.%s.url", sub->name);
    if (bgit_config_set_file (config_path, key, resolved, 0) < 0) return -1;
    if (!quiet) {
        fflush (stdout);
        fprintf (stderr, "Submodule '%s' (%s) registered for path '%s'\n", sub->name, resolved, shown);
    }
    /* A command to run is never taken from what comes with the repository, nor is
       such a file read at all. */
    if (git_submodule_setting (ctx, sub, "update", mode, sizeof mode) == 2 && *mode != '!') {
        snprintf (key, sizeof key, "submodule.%s.update", sub->name);
        if (bgit_config_set_file (config_path, key, mode, 0) < 0) return -1;
    }
    if (resolved_out) snprintf (resolved_out, outsz, "%s", resolved);
    return 0;
}

static int
git_submodule_init (git_context *ctx, struct git_state *state, const struct git_submodule_how *how,
                    const char *const *paths, const char *const *typed, int n_paths)
{
    struct git_submodule *subs = NULL;
    size_t n = 0;
    if (git_submodules (ctx, state, &subs, &n) < 0) return GIT_EXIT_FATAL;
    int status = git_submodule_unknown (subs, n, paths, typed, n_paths);
    for (size_t i = 0; i < n && !status; i++) {
        char key[4400];
        if (!git_submodule_wanted (&subs[i], paths, n_paths)) continue;
        if (!n_paths && bgit_config_get (&ctx->cfg, "submodule.active") &&
            !git_submodule_active (ctx, &subs[i])) continue;
        snprintf (key, sizeof key, "submodule.%s.url", subs[i].name);
        if (bgit_config_get (&ctx->cfg, key)) continue;    /* already known */
        if (git_submodule_register (ctx, &subs[i], how->quiet, NULL, 0) < 0) status = GIT_EXIT_FATAL;
    }
    free (subs);
    return status;
}

/* ---- where its repository is ---------------------------------------------- */

/* Point a submodule's working tree at the git directory kept for it, and
   that git directory back at the working tree. */
static int
git_submodule_link (git_context *ctx, const struct git_submodule *sub)
{
    char to[4200], made[4200];
    if (snprintf (to, sizeof to, "%s/modules/%s", ctx->repo.common_dir, sub->name) >= (int) sizeof to ||
        snprintf (made, sizeof made, "%s/%s", ctx->repo.work_tree, sub->path) >= (int) sizeof made)
        return -1;
    /* The working tree's own directory, and every one above it. */
    for (char *slash = strchr (made + 1, '/'); slash; slash = strchr (slash + 1, '/')) {
        *slash = '\0';
        mkdir (made, 0777);
        *slash = '/';
    }
    mkdir (made, 0777);
    return git_submodule_pair (made, to, sub->name);
}

/* Put the submodule's git directory where git keeps it — .git/modules/<name>
   under the superproject — and leave a .git file pointing at it. */
static int
git_submodule_relocate (git_context *ctx, const struct git_submodule *sub)
{
    char from[4200], to[4200];
    if (snprintf (from, sizeof from, "%s/%s/.git", ctx->repo.work_tree, sub->path) >= (int) sizeof from ||
        snprintf (to, sizeof to, "%s/modules/%s", ctx->repo.common_dir, sub->name) >= (int) sizeof to)
        return -1;
    for (char *slash = strchr (to + 1, '/'); slash; slash = strchr (slash + 1, '/')) {
        *slash = '\0';
        bgit_mkdir (to);
        *slash = '/';
    }
    return rename (from, to) < 0 ? -1 : git_submodule_link (ctx, sub);
}

static int
git_folder_empty (const char *path)
{
    DIR *dir = opendir (path);
    struct dirent *entry;
    int empty = dir != NULL;
    while (empty && (entry = bgit_readdir (dir)))
        empty = !strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..");
    if (dir) closedir (dir);
    return empty;
}

/* Clone the submodule from URL to its place, FULL. Returns 0, or -1. */
static int
git_submodule_clone (git_context *ctx, const struct git_submodule *sub, const char *url,
                     const char *full, const struct git_submodule_how *how)
{
    const char *args[16];
    char depth[64], reference[4300], wish[16];
    int n = 0;
    struct stat st;
    if (!how->quiet && (*url != '/' || access (url, F_OK) == 0) &&
        (lstat (full, &st) < 0 || git_folder_empty (full))) {
        fflush (stdout);
        fprintf (stderr, "Cloning into '%s'...\n", full);
    }
    args[n++] = "clone";
    args[n++] = "-q";
    args[n++] = "--no-checkout";
    const char *deep = how->depth;
    if (!deep && how->shallow && git_submodule_setting (ctx, sub, "shallow", wish, sizeof wish) &&
        git_option_bool (wish, strlen (wish)) == 1)
        deep = "1";
    if (deep) {
        snprintf (depth, sizeof depth, "--depth=%.40s", deep);
        args[n++] = depth;
    }
    if (how->reference) {
        snprintf (reference, sizeof reference, "--reference=%s", how->reference);
        args[n++] = reference;
    }
    if (how->dissociate) args[n++] = "--dissociate";
    if (how->single) args[n++] = "--single-branch";
    if (how->filter) {
        args[n++] = "--filter";
        args[n++] = how->filter;
    }
    args[n++] = "--";
    args[n++] = url;
    args[n++] = sub->path;
    if (git_run_in (ctx->repo.work_tree, args, n, 0) != 0) return -1;
    if (git_submodule_relocate (ctx, sub) < 0) {
        git_fatal ("could not set up submodule path '%s'", full);
        return -1;
    }
    if (!how->quiet && git_local_only (url)) fprintf (stderr, "done.\n");
    return 0;
}

/* Does the submodule have COMMIT? */
static int
git_submodule_has (const char *full, const char *commit)
{
    bgit_repo repo;
    bgit_odb odb;
    if (git_open_remote (full, &repo, &odb) < 0) return 0;
    int has = bgit_odb_has (&odb, commit);
    bgit_odb_release (&odb);
    bgit_repo_release (&repo);
    return has;
}

/* The commit of REF in the submodule. */
static int
git_submodule_ref (const char *full, const char *ref, char out[41])
{
    bgit_repo repo;
    if (bgit_repo_open (full, &repo) < 0) return -1;
    int rc = bgit_ref_resolve (&repo, ref, out, NULL);
    bgit_repo_release (&repo);
    return rc == 0 ? 0 : -1;
}

static int
git_submodule_fetch (const char *full, const struct git_submodule_how *how, const char *commit)
{
    const char *args[6];
    char depth[64];
    int n = 0;
    args[n++] = "fetch";
    if (how->quiet) args[n++] = "-q";
    if (how->depth) {
        snprintf (depth, sizeof depth, "--depth=%.40s", how->depth);
        args[n++] = depth;
    }
    if (commit) {
        args[n++] = "origin";
        args[n++] = commit;
    }
    return git_run_in (full, args, n, 1);
}

/* ---- update --------------------------------------------------------------- */

/* The way the submodule is brought to its commit: HOW's, or the one that is set.
   Returns 'c', 'm', 'r', 'n' for not at all, '!' for the command in COMMAND, or 0
   after a complaint. */
static char
git_submodule_mode (git_context *ctx, const struct git_submodule *sub, const char *shown,
                    const struct git_submodule_how *how, char *command, size_t size)
{
    if (how->mode) return how->mode;
    int from = git_submodule_setting (ctx, sub, "update", command, size);
    if (!from || !strcmp (command, "checkout")) return 'c';
    if (!strcmp (command, "merge")) return 'm';
    if (!strcmp (command, "rebase")) return 'r';
    if (!strcmp (command, "none")) return 'n';
    if (*command == '!' && from == 1) {
        memmove (command, command + 1, strlen (command));
        return '!';
    }
    if (from == 2) git_fatal ("invalid value for 'submodule.%s.update'", sub->name);
    else git_fatal ("Invalid update mode '%s' configured for submodule path '%s'", command, shown);
    return 0;
}

/* The branch of the far end that --remote goes by: the commit of it here goes to
   OUT. Returns 0, or -1 after a complaint. */
static int
git_submodule_far_branch (git_context *ctx, const struct git_submodule *sub, const char *full,
                          const char *shown, const struct git_submodule_how *how, char out[41])
{
    char branch[1024], ref[1100];
    if (git_submodule_setting (ctx, sub, "branch", branch, sizeof branch) && !strcmp (branch, ".")) {
        char *on = NULL;
        if (bgit_symref_read (&ctx->repo, "HEAD", &on) != 0 || strncmp (on, "refs/heads/", 11)) {
            free (on);
            git_fatal ("Submodule (%s) branch configured to inherit branch from superproject, but the "
                       "superproject is not on any branch", sub->name);
            return -1;
        }
        snprintf (branch, sizeof branch, "%s", on + 11);
        free (on);
    } else if (!git_submodule_setting (ctx, sub, "branch", branch, sizeof branch)) strcpy (branch, "HEAD");
    if (!how->no_fetch && git_submodule_fetch (full, how, NULL) != 0) {
        git_fatal ("Unable to fetch in submodule path '%s'", shown);
        return -1;
    }
    snprintf (ref, sizeof ref, "refs/remotes/origin/%s", branch);
    if (git_submodule_ref (full, ref, out) == 0) return 0;
    git_fatal ("Unable to find current origin/%s revision in submodule path '%s'", branch, shown);
    return -1;
}

/* Bring one that is there to its commit. FRESH says that nothing of it is checked
   out yet. Returns a status: 1 lets the others go on. */
static int
git_submodule_bring (git_context *ctx, const struct git_submodule *sub, const char *full,
                     const char *shown, int fresh, const struct git_submodule_how *how)
{
    char command[4096], target[41], head[41] = "";
    char mode = git_submodule_mode (ctx, sub, shown, how, command, sizeof command);
    if (!mode) return GIT_EXIT_FATAL;
    if (fresh) mode = 'c';
    strcpy (target, sub->sha);
    if (how->remote && git_submodule_far_branch (ctx, sub, full, shown, how, target) < 0)
        return GIT_EXIT_FATAL;
    if (!fresh && bgit_submodule_head (full, head) == 0 && !strcmp (head, target) && !how->force) return 0;
    if (!git_submodule_has (full, target) && !how->no_fetch) {
        if (git_submodule_fetch (full, how, NULL) != 0) {
            fflush (stdout);
            fprintf (stderr, "Unable to fetch in submodule path '%s'; trying to directly fetch %s:\n",
                     shown, target);
        }
        if (!git_submodule_has (full, target) &&
            (git_submodule_fetch (full, how, target) != 0 || !git_submodule_has (full, target)))
            return git_fatal ("Fetched in submodule path '%s', but it did not contain %s. "
                              "Direct fetching of that commit failed.", shown, target);
    }
    const char *args[4];
    int n = 0;
    fflush (stdout);
    if (mode == '!') {
        struct git_text script = { NULL, 0, 0 };
        size_t size = strlen (full) * 4 + 3;
        char *quoted = xmalloc (size);
        git_sq_quote (full, quoted, size);
        git_text_printf (&script, "cd %s || exit 1; export GIT_DIR=.git; %s %s", quoted, command, target);
        free (quoted);
        int rc = git_run_shell (script.s);
        free (script.s);
        if (rc) return git_fatal ("Execution of '%s %s' failed in submodule path '%s'", command, target, shown);
        if (!how->quiet) printf ("Submodule path '%s': '%s %s'\n", shown, command, target);
        return 0;
    }
    args[n++] = mode == 'm' ? "merge" : mode == 'r' ? "rebase" : "checkout";
    if (mode == 'c' || how->quiet) args[n++] = "-q";
    if (mode == 'c' && (fresh || how->force)) args[n++] = "-f";
    args[n++] = target;
    if (git_run_in (full, args, n, 1) != 0) {
        git_fatal ("Unable to %s '%s' in submodule path '%s'", args[0], target, shown);
        return mode == 'c' ? 1 : GIT_EXIT_FATAL;
    }
    if (!how->quiet)
        printf ("Submodule path '%s': %s '%s'\n", shown,
                mode == 'm' ? "merged in" : mode == 'r' ? "rebased into" : "checked out", target);
    return 0;
}

static int
git_submodule_update (git_context *ctx, struct git_state *state, const struct git_submodule_how *how,
                      const char *const *paths, const char *const *typed, int n_paths)
{
    struct git_submodule *subs = NULL;
    size_t n = 0;
    if (git_submodules (ctx, state, &subs, &n) < 0) return GIT_EXIT_FATAL;
    char *todo = calloc (n + 1, 1);         /* 1 is there, 2 has just come */
    int status = !todo ? GIT_EXIT_FATAL : git_submodule_unknown (subs, n, paths, typed, n_paths);
    char buf[8400], full[4200], head[41], command[4096];

    for (size_t i = 0; i < n && !status; i++) {
        if (!git_submodule_wanted (&subs[i], paths, n_paths)) continue;
        const char *shown = git_submodule_shown (ctx, subs[i].path, buf, sizeof buf);
        if (subs[i].unmerged) {
            fflush (stdout);
            fprintf (stderr, "Skipping unmerged submodule %s\n", shown);
            continue;
        }
        char key[4400];
        snprintf (key, sizeof key, "submodule.%s.url", subs[i].name);
        const char *url = bgit_config_get (&ctx->cfg, key);
        int active = git_submodule_active (ctx, &subs[i]);
        if (!active && !n_paths && bgit_config_get (&ctx->cfg, "submodule.active")) continue;
        if (!active && !how->init) url = NULL;
        if (url && snprintf (subs[i].url, sizeof subs[i].url, "%s", url) >= (int) sizeof subs[i].url)
            status = git_fatal ("the address of submodule '%s' is too long", subs[i].name);
        else if (!url && how->init) {
            char resolved[4096];
            if (git_submodule_register (ctx, &subs[i], how->quiet, resolved, sizeof resolved) < 0)
                status = GIT_EXIT_FATAL;
            else strcpy (subs[i].url, resolved);
        } else if (!url && active) {
            char resolved[4096];
            git_submodule_url (ctx, subs[i].url, resolved, sizeof resolved);
            strcpy (subs[i].url, resolved);
        } else if (!url) {
            /* One nobody asked for is passed over; one that was named is said. */
            if (n_paths) {
                fflush (stdout);
                fprintf (stderr, "Submodule path '%s' not initialized\n"
                                 "Maybe you want to use 'update --init'?\n", shown);
            }
            continue;
        }
        if (!how->mode && git_submodule_setting (ctx, &subs[i], "update", command, sizeof command) &&
            (!strcmp (command, "none") || (!url && *command == '!'))) {
            fflush (stdout);
            fprintf (stderr, "Skipping submodule '%s'\n", shown);
            continue;
        }
        todo[i] = 1;
    }

    /* All that are missing are fetched before the first one is touched. */
    for (size_t i = 0; i < n && !status; i++) {
        if (!todo[i]) continue;
        if (git_submodule_through_link (ctx, subs[i].path)) {
            status = 1;
            break;
        }
        if (git_submodule_inside_other (ctx, subs[i].name)) {
            status = GIT_EXIT_FATAL;
            break;
        }
        snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, subs[i].path);
        if (bgit_submodule_head (full, head) == 0) continue;
        /* Its git directory may still be here from before, and then there is
           nothing to clone. */
        char module[4200];
        struct stat st;
        snprintf (module, sizeof module, "%s/modules/%s", ctx->repo.common_dir, subs[i].name);
        todo[i] = 2;
        if (lstat (module, &st) == 0 && S_ISDIR (st.st_mode)) {
            if (git_submodule_link (ctx, &subs[i]) < 0)
                status = git_fatal ("could not reattach submodule path '%s'", subs[i].path);
            continue;
        }
        /* git tries each a second time before it gives up. */
        for (int again = 0; git_submodule_clone (ctx, &subs[i], subs[i].url, full, how) < 0; again = 1) {
            git_fatal ("clone of '%s' into submodule path '%s' failed", subs[i].url, full);
            fprintf (stderr, again ? "Failed to clone '%s' a second time, aborting\n"
                                   : "Failed to clone '%s'. Retry scheduled\n", subs[i].path);
            if (again) { status = 1; break; }
        }
    }

    int trouble = 0;
    for (size_t i = 0; i < n && !status; i++) {
        if (!todo[i]) continue;
        const char *shown = git_submodule_shown (ctx, subs[i].path, buf, sizeof buf);
        snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, subs[i].path);
        int rc = git_submodule_bring (ctx, &subs[i], full, shown, todo[i] == 2, how);
        if (!rc && how->recursive) {
            fflush (stdout);
            rc = git_submodule_deeper (full, shown, "update", how, NULL, 0);
            if (rc) {
                fprintf (stderr, "%sFailed to recurse into submodule path '%s'\n",
                         rc == 1 ? "" : "fatal: ", shown);
                if (rc != 1) rc = GIT_EXIT_FATAL;
            }
        }
        if (rc == 1) trouble = 1;
        else status = rc;
    }
    free (todo);
    free (subs);
    return status ? status : trouble;
}

/* ---- foreach -------------------------------------------------------------- */

/* Run a command in each submodule that is there, with the same handful of
   variables set that git sets. */
static int
git_submodule_foreach (git_context *ctx, struct git_state *state, const struct git_submodule_how *how,
                       const char *const *words, int n_words)
{
    /* The first word is shell text, those after it are its arguments. */
    struct git_text command = { NULL, 0, 0 };
    if (n_words > 1) git_text_put (&command, "set --");
    for (int i = 1; i < n_words; i++) {
        size_t size = strlen (words[i]) * 4 + 3;
        char *quoted = xmalloc (size);
        git_sq_quote (words[i], quoted, size);
        git_text_put (&command, " ");
        git_text_put (&command, quoted);
        free (quoted);
    }
    if (n_words > 1) git_text_put (&command, "; ");
    git_text_put (&command, words[0]);
    if (n_words > 1) git_text_put (&command, " \"$@\"");
    struct git_submodule *subs = NULL;
    size_t n = 0;
    if (git_submodules (ctx, state, &subs, &n) < 0) return GIT_EXIT_FATAL;
    int status = 0;
    for (size_t i = 0; i < n && !status; i++) {
        char full[4200], head[41], buf[8400];
        const char *shown = git_submodule_shown (ctx, subs[i].path, buf, sizeof buf);
        snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, subs[i].path);
        if (!subs[i].named) {
            status = git_fatal ("No url found for submodule path '%s' in .gitmodules", shown);
            break;
        }
        if (bgit_submodule_head (full, head) < 0) continue;   /* not there */
        if (!how->quiet) printf ("Entering '%s'\n", shown);
        char quoted_dir[16900], quoted_name[16500], quoted_path[16500], quoted_top[16500];
        char quoted_shown[33700];
        git_sq_quote (full, quoted_dir, sizeof quoted_dir);
        git_sq_quote (subs[i].name, quoted_name, sizeof quoted_name);
        git_sq_quote (subs[i].path, quoted_path, sizeof quoted_path);
        git_sq_quote (shown, quoted_shown, sizeof quoted_shown);
        git_sq_quote (ctx->repo.work_tree, quoted_top, sizeof quoted_top);
        /* Only a command in one word is told where it is, as in git. */
        const char *const parts[] = {
            "cd ", quoted_dir, " || exit 1; export GIT_DIR=.git; ",
            "export name=", quoted_name, " sm_path=", quoted_path, " displaypath=", quoted_shown,
            " sha1=", subs[i].sha, " toplevel=", quoted_top, "; path=", quoted_path, "; "
        };
        struct git_text script = { NULL, 0, 0 };
        for (size_t k = 0; k < (n_words > 1 ? 3 : sizeof parts / sizeof *parts); k++)
            git_text_put (&script, parts[k]);
        git_text_put (&script, command.s);
        fflush (stdout);
        int rc = git_run_shell (script.s);
        free (script.s);
        if (rc != 0)
            status = git_fatal ("run_command returned non-zero status for %s\n.", shown);
        else if (how->recursive &&
                 git_submodule_deeper (full, shown, "foreach", how, words, n_words) != 0)
            status = git_fatal ("run_command returned non-zero status while recursing in the nested "
                                "submodules of %s\n.", shown);
    }
    free (command.s);
    free (subs);
    return status;
}

/* ---- sync, set-url, set-branch -------------------------------------------- */

static int
git_submodule_sync (git_context *ctx, struct git_state *state, const struct git_submodule_how *how,
                    const char *const *paths, const char *const *typed, int n_paths)
{
    struct git_submodule *subs = NULL;
    size_t n = 0;
    if (git_submodules (ctx, state, &subs, &n) < 0) return GIT_EXIT_FATAL;
    int status = git_submodule_unknown (subs, n, paths, typed, n_paths);
    for (size_t i = 0; i < n && !status; i++) {
        if (!git_submodule_wanted (&subs[i], paths, n_paths)) continue;
        char key[4400], where[4200], full[4200], buf[8400], resolved[4096] = "";
        const char *shown = git_submodule_shown (ctx, subs[i].path, buf, sizeof buf);
        snprintf (key, sizeof key, "submodule.%s.url", subs[i].name);
        if (!git_submodule_active (ctx, &subs[i])) continue;
        if (*subs[i].url) git_submodule_url_maybe (ctx, subs[i].url, resolved, sizeof resolved, 0);
        if (!how->quiet) printf ("Synchronizing submodule url for '%s'\n", shown);
        snprintf (where, sizeof where, "%s/config", ctx->repo.common_dir);
        if (bgit_config_set_file (where, key, resolved, 0) < 0) {
            status = git_fatal ("failed to register url for submodule path '%s'", shown);
            break;
        }
        snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, subs[i].path);
        bgit_repo repo;
        char head[41];
        if (bgit_submodule_head (full, head) < 0 || bgit_repo_open (full, &repo) < 0) continue;
        snprintf (where, sizeof where, "%s/config", repo.common_dir);
        bgit_repo_release (&repo);
        if (bgit_config_set_file (where, "remote.origin.url", resolved, 0) < 0)
            status = git_fatal ("failed to update remote for submodule '%s'", shown);
        else if (how->recursive) {
            fflush (stdout);
            if (git_submodule_deeper (full, shown, "sync", how, NULL, 0))
                status = git_fatal ("failed to recurse into submodule '%s'", shown);
        }
    }
    free (subs);
    return status;
}

/* Set WHAT of the submodule at PATH in .gitmodules to VALUE, or take it out. */
static int
git_submodule_note_down (git_context *ctx, struct git_state *state, const char *path,
                         const char *typed, const char *what, const char *value)
{
    struct git_submodule *subs = NULL;
    size_t n = 0, i = 0;
    char where[4200], key[4400];
    if (git_submodules (ctx, state, &subs, &n) < 0) return GIT_EXIT_FATAL;
    while (i < n && (strcmp (subs[i].path, path) || !subs[i].named)) i++;
    if (i == n) {
        free (subs);
        return git_fatal ("no submodule mapping found in .gitmodules for path '%s'", typed);
    }
    snprintf (where, sizeof where, "%s/.gitmodules", ctx->repo.work_tree);
    snprintf (key, sizeof key, "submodule.%s.%s", subs[i].name, what);
    free (subs);
    if (value) return bgit_config_set_file (where, key, value, 0) < 0 ? GIT_EXIT_FATAL : 0;
    bgit_config file;
    memset (&file, 0, sizeof file);
    int there = bgit_config_read_file (&file, where, 2) == 0 && bgit_config_get (&file, key);
    bgit_config_release (&file);
    return there && bgit_config_unset_file (where, key) == 0 ? 0 : 1;
}

/* ---- deinit ---------------------------------------------------------------- */

/* Undo what init did: empty the working tree of the submodule and forget
   where it came from. What is under .git/modules stays, so that taking it
   up again costs nothing. */
static int
git_submodule_deinit (git_context *ctx, struct git_state *state,
                      const struct git_submodule_how *how, int all,
                      const char *const *paths, const char *const *typed, int n_paths)
{
    if (!all && !n_paths)
        return git_fatal ("Use '--all' if you really want to deinitialize all "
                          "submodules");
    struct git_submodule *subs = NULL;
    size_t n = 0;
    if (git_submodules (ctx, state, &subs, &n) < 0) return GIT_EXIT_FATAL;
    int status = git_submodule_unknown (subs, n, paths, typed, n_paths);
    char config_path[4096];
    snprintf (config_path, sizeof config_path, "%s/config", ctx->repo.git_dir);
    for (size_t i = 0; i < n && !status; i++) {
        if (!all && !git_submodule_wanted (&subs[i], paths, n_paths)) continue;
        char full[4096];
        snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree,
                  subs[i].path);
        char head[41];
        struct stat st;
        if (git_submodule_through_link (ctx, subs[i].path)) {
            status = GIT_EXIT_FATAL;
            break;
        }
        /* A link of the user's in its place leads elsewhere, and stays. */
        int there = lstat (full, &st) == 0 && S_ISDIR (st.st_mode) && !git_folder_empty (full);
        char own[4200];
        snprintf (own, sizeof own, "%s/.git", full);
        if (there) {
            /* What is in the folder goes with it, so its history must not be there:
               not its own, nor that of a submodule it has. */
            if (lstat (own, &st) == 0 && S_ISDIR (st.st_mode) && !how->quiet) {
                fflush (stdout);
                fprintf (stderr, "warning: Submodule work tree '%s' contains a .git directory. This will "
                                 "be replaced with a .git file by using absorbgitdirs.\n", subs[i].path);
            }
            if ((status = git_submodule_make_safe (ctx, subs, n, full, subs[i].path))) break;
        }
        if (there && !how->force) {
            int changed = 0, untracked = 0;
            if (bgit_submodule_head (full, head) < 0 || strcmp (head, subs[i].sha) ||
                bgit_submodule_dirt (full, &changed, &untracked) < 0 || changed || untracked) {
                fflush (stdout);
                fprintf (stderr, "error: the following file has local "
                                 "modifications:\n    %s\n(use --cached to keep "
                                 "the file, or -f to force removal)\n",
                         subs[i].path);
                status = git_fatal ("Submodule work tree '%s' contains local "
                                    "modifications; use '-f' to discard them",
                                    subs[i].path);
                break;
            }
        }
        if (there && (status = git_submodule_may_go (full, subs[i].path, how->force))) break;
        if (there && git_empty_directory (full) < 0) {
            status = git_fatal ("could not empty '%s'", subs[i].path);
            break;
        }
        if (!how->quiet) printf ("Cleared directory '%s'\n", subs[i].path);
        char key[4400];
        snprintf (key, sizeof key, "submodule.%s.url", subs[i].name);
        const char *known = bgit_config_get (&ctx->cfg, key);
        bgit_config_unset_file (config_path, key);
        snprintf (key, sizeof key, "submodule.%s.active", subs[i].name);
        bgit_config_unset_file (config_path, key);
        if (!how->quiet && known) printf ("Submodule '%s' (%s) unregistered for path '%s'\n",
                subs[i].name, subs[i].url, subs[i].path);
    }
    free (subs);
    return status;
}

/* ---- add ------------------------------------------------------------------ */

/* Is PATH left out by the rules of .gitignore? */
static int
git_submodule_left_out (git_context *ctx, const char *path)
{
    const char *args[] = { "check-ignore", "-q", "--", path };
    return git_run_in_to (ctx->repo.work_tree, args, 4, 0, NULL, 1) == 0;
}

/* Take a repository in as a submodule: clone it where it is to live, write
   it down in .gitmodules, say here where it really came from, and stage
   both the file and the gitlink. PATH is from the top, or NULL. */
static int
git_submodule_add (git_context *ctx, struct git_state *state, const char *url,
                   const char *given, const struct git_submodule_how *how)
{
    char path[4096], full[8400], resolved[4096], key[4400], where[4200], module[8400], head[41];
    struct stat st;
    if (given) snprintf (path, sizeof path, "%s", given);
    else {
        /* The last part of the url, without the .git a bare one carries. */
        char last[4096];
        snprintf (last, sizeof last, "%s", url);
        size_t end = strlen (last);
        while (end && last[end - 1] == '/') last[--end] = '\0';
        if (end > 5 && !strcmp (last + end - 5, "/.git")) last[end - 5] = '\0';
        else if (end > 4 && !strcmp (last + end - 4, ".git")) last[end - 4] = '\0';
        char *base = last + strlen (last);
        while (base > last && base[-1] != '/' && base[-1] != ':') base--;
        if (snprintf (path, sizeof path, "%s%s", ctx->prefix, base) >= (int) sizeof path) *path = '\0';
    }
    size_t len = strlen (path);
    while (len && path[len - 1] == '/') path[--len] = '\0';
    int by_place = !strncmp (url, "./", 2) || !strncmp (url, "../", 3);
    if (!len || (!by_place && *url != '/' && !strchr (url, ':')))
        return git_fatal ("repo URL: '%s' must be absolute or begin with ./|../", url);
    if (by_place) git_submodule_url_maybe (ctx, url, resolved, sizeof resolved, 0);
    else snprintf (resolved, sizeof resolved, "%s", url);
    if (!*resolved || strlen (url) >= sizeof resolved) return git_fatal ("the address is too long");
    for (size_t i = 0; i < state->n_index; i++) {
        const char *name = state->index[i].path;
        if (strncmp (name, path, len) || (name[len] && name[len] != '/')) continue;
        if (how->force && !name[len] && state->index[i].mode == 0160000) break;
        return git_fatal ("'%s' already exists in the index%s", path,
                          how->force ? " and is not a submodule" : "");
    }
    if (git_submodule_through_link (ctx, path)) return 1;
    struct git_submodule sub;
    memset (&sub, 0, sizeof sub);
    snprintf (sub.name, sizeof sub.name, "%s", how->name ? how->name : path);
    snprintf (sub.path, sizeof sub.path, "%s", path);
    snprintf (sub.url, sizeof sub.url, "%s", url);
    if (!git_submodule_name_ok (sub.name)) return git_fatal ("'%s' is not a valid submodule name", sub.name);
    if (git_submodule_inside_other (ctx, sub.name)) return GIT_EXIT_FATAL;
    if (!how->force && git_submodule_left_out (ctx, path)) {
        fflush (stdout);
        fprintf (stderr, "The following paths are ignored by one of your .gitignore files:\n%s\n"
                         "hint: Use -f if you really want to add them.\n"
                         "hint: Disable this message with \"git config advice.addIgnoredFile false\"\n",
                 path);
        return 1;
    }
    snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, path);
    snprintf (module, sizeof module, "%s/modules/%s", ctx->repo.common_dir, sub.name);
    /* A name may be taken by a submodule at another path. */
    int at_hand = lstat (module, &st) == 0;
    snprintf (where, sizeof where, "%s/.gitmodules", ctx->repo.work_tree);
    snprintf (key, sizeof key, "submodule.%s.path", sub.name);
    bgit_config modules;
    memset (&modules, 0, sizeof modules);
    if (access (where, F_OK) == 0) bgit_config_read_file (&modules, where, 2);
    const char *taken = bgit_config_get (&modules, key);
    int elsewhere = taken && strcmp (taken, path);
    if (elsewhere && !how->force && !at_hand)
        git_fatal ("submodule name '%s' already used for path '%s'", sub.name, taken);
    if (elsewhere && how->force)
        for (int i = 1; taken && strcmp (taken, path); i++) {
            /* With -f it gets a name of its own. */
            snprintf (sub.name, sizeof sub.name, "%.4000s%d", how->name ? how->name : path, i);
            snprintf (key, sizeof key, "submodule.%s.path", sub.name);
            taken = bgit_config_get (&modules, key);
        }
    bgit_config_release (&modules);
    if (elsewhere && !how->force && !at_hand) return GIT_EXIT_FATAL;

    snprintf (module, sizeof module, "%s/modules/%s", ctx->repo.common_dir, sub.name);
    /* Also an empty folder is not where git puts one. */
    int used = lstat (full, &st) == 0;
    if (used) {
        char inner[8500];
        snprintf (inner, sizeof inner, "%s/.git", full);
        if (access (inner, F_OK) < 0)
            return git_fatal ("'%s' already exists and is not a valid git repo", path);
        printf ("Adding existing repo at '%s' to the index\n", path);
        fflush (stdout);
    } else if (lstat (module, &st) == 0) {
        if (!how->force) {
            char *remotes = NULL, *said = NULL;
            size_t n_said = 0;
            const char *args[] = { "remote", "-v" };
            FILE *out = open_memstream (&said, &n_said);
            snprintf (where, sizeof where, "--git-dir=%s", module);
            const char *all[] = { where, args[0], args[1] };
            if (out) {
                git_run_in_to (NULL, all, 3, 0, out, 1);
                fclose (out);
            }
            fflush (stdout);
            fprintf (stderr, "fatal: A git directory for '%s' is found locally with remote(s):\n", sub.name);
            for (char *line = said ? strtok_r (said, "\n", &remotes) : NULL; line;
                 line = strtok_r (NULL, "\n", &remotes)) {
                char *kind = strstr (line, " (fetch)");
                if (kind) fprintf (stderr, "  %.*s\n", (int) (kind - line), line);
            }
            fprintf (stderr, "If you want to reuse this local git directory instead of cloning again from\n"
                             "  %s\nuse the '--force' option. If the local git directory is not the correct "
                             "repo\nor you are unsure what this means choose another name with the "
                             "'--name' option.\n", resolved);
            free (said);
            return GIT_EXIT_FATAL;
        }
        fflush (stdout);
        fprintf (stderr, "Reactivating local git directory for submodule '%s'\n", sub.name);
        if (git_submodule_link (ctx, &sub) < 0) return git_fatal ("unable to checkout submodule '%s'", path);
    } else if (git_submodule_clone (ctx, &sub, resolved, full, how) < 0)
        return git_fatal ("clone of '%s' into submodule path '%s' failed", resolved, full);
    if (!used) {
        const char *args[6] = { "checkout", "-f", "-q" };
        char far[1100];
        int n = 3;
        if (how->branch) {
            snprintf (far, sizeof far, "origin/%s", how->branch);
            args[n++] = "-B";
            args[n++] = how->branch;
            args[n++] = far;
        }
        if (bgit_submodule_head (full, head) < 0) {
            /* An empty one: there is no commit to record, so nothing is. */
            git_fatal ("You are on a branch yet to be born");
            return git_fatal ("unable to checkout submodule '%s'", path);
        }
        if (git_run_in (full, args, n, 1) != 0) return git_fatal ("unable to checkout submodule '%s'", path);
    }

    /* Where it really is, which is this repository's own business. */
    snprintf (where, sizeof where, "%s/config", ctx->repo.common_dir);
    snprintf (key, sizeof key, "submodule.%s.url", sub.name);
    if (bgit_config_set_file (where, key, resolved, 0) < 0) return GIT_EXIT_FATAL;
    /* And what it is called and where it came from, for whoever clones this
       repository next; the url stays as it was given, relative and all. */
    const char *add_args[6] = { "add", "--no-warn-embedded-repo" };
    int n_add = 2;
    if (how->force) add_args[n_add++] = "--force";
    add_args[n_add++] = "--";
    add_args[n_add++] = path;
    if (git_run_in (ctx->repo.work_tree, add_args, n_add, 0) != 0)
        return git_fatal ("Failed to add submodule '%s'", path);
    snprintf (where, sizeof where, "%s/.gitmodules", ctx->repo.work_tree);
    snprintf (key, sizeof key, "submodule.%s.path", sub.name);
    int bad = bgit_config_set_file (where, key, path, 0) < 0;
    snprintf (key, sizeof key, "submodule.%s.url", sub.name);
    bad = bad || bgit_config_set_file (where, key, url, 0) < 0;
    snprintf (key, sizeof key, "submodule.%s.branch", sub.name);
    bad = bad || (how->branch && bgit_config_set_file (where, key, how->branch, 0) < 0);
    add_args[n_add - 1] = ".gitmodules";
    if (bad || git_run_in (ctx->repo.work_tree, add_args, n_add, 0) != 0)
        return git_fatal ("Failed to register submodule '%s'", path);
    sub.named = 1;
    if (bgit_config_get (&ctx->cfg, "submodule.active") && git_submodule_active (ctx, &sub)) return 0;
    snprintf (where, sizeof where, "%s/config", ctx->repo.common_dir);
    snprintf (key, sizeof key, "submodule.%s.active", sub.name);
    return bgit_config_set_file (where, key, "true", 0) < 0 ? GIT_EXIT_FATAL : 0;
}

/* ---- summary -------------------------------------------------------------- */

/* The commits by which each submodule moved between COMMIT and what is checked
   out, or with KIND 'c' what is staged, or 'f' from what is staged to what is
   checked out. */
static int
git_submodule_summary (git_context *ctx, struct git_state *state, char kind, const char *commit,
                       const char *limit, const char *const *paths, int n_paths)
{
    if (limit && git_all_digits (limit) && !atoi (limit)) return 0;
    const char *args[n_paths + 10];
    char *said = NULL, *left = NULL;
    size_t len = 0;
    int n = 0;
    args[n++] = kind == 'f' ? "diff-files" : "diff-index";
    if (kind == 'c') args[n++] = "--cached";
    args[n++] = "--ignore-submodules=dirty";
    args[n++] = "--raw";
    args[n++] = "--no-abbrev";
    if (kind != 'f') args[n++] = commit ? commit : *state->head ? "HEAD" : "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    args[n++] = "--";
    for (int i = 0; i < n_paths; i++) args[n++] = paths[i];
    FILE *out = open_memstream (&said, &len);
    if (!out) return git_fatal ("out of memory");
    int status = git_run_in_to (ctx->repo.work_tree, args, n, 0, out, 0);
    fclose (out);
    for (char *line = strtok_r (said, "\n", &left); line && !status; line = strtok_r (NULL, "\n", &left)) {
        unsigned from_mode, to_mode;
        char from[41], to[41], how, *path = strchr (line, '\t');
        if (!path || sscanf (line, ":%o %o %40s %40s %c", &from_mode, &to_mode, from, to, &how) != 5) continue;
        path++;
        if (*path == '"') git_unquote (path);
        int was = from_mode == 0160000, is = to_mode == 0160000;
        if (!was && !is) continue;
        char full[4200], range[90], count[64], head[41];
        snprintf (full, sizeof full, "%s/%s", ctx->repo.work_tree, path);
        int there = bgit_submodule_head (full, head) == 0;
        if (!there && how != 'D' && how != 'T') continue;
        if (is && there && !strcmp (to, GIT_NULL_ID)) strcpy (to, head);
        int lost_from = there && was && !git_submodule_has (full, from);
        int lost_to = there && is && !git_submodule_has (full, to);
        char here[4200];
        const char *shown = git_path_from_here (ctx, path, here, sizeof here);
        if (how == 'T')
            printf ("* %s %.7s(%s)->%.7s(%s)", shown, from, was ? "submodule" : "blob",
                    to, is ? "submodule" : "blob");
        else printf ("* %s %.7s...%.7s", shown, from, to);
        fflush (stdout);
        if (lost_from || lost_to || !there || how == 'D') {
            printf (":\n");
            if (lost_from && lost_to)
                printf ("  Warn: %s doesn't contain commits %s and %s\n", shown, from, to);
            else if (lost_from || lost_to)
                printf ("  Warn: %s doesn't contain commit %s\n", shown, lost_from ? from : to);
            printf ("\n");
            continue;
        }
        char *number = NULL;
        size_t n_number = 0;
        if (was && is) snprintf (range, sizeof range, "%s...%s", from, to);
        else snprintf (range, sizeof range, "%s", was ? from : to);
        const char *counting[] = { "rev-list", "--first-parent", "--count", range, "--" };
        strcpy (count, "0");
        if ((out = open_memstream (&number, &n_number))) {
            git_run_in_to (full, counting, 5, 1, out, 1);
            fclose (out);
            snprintf (count, sizeof count, "%.*s", (int) strcspn (number, "\n"), number);
            free (number);
        }
        printf (" (%s):\n", count);
        fflush (stdout);
        char most[64];
        const char *listing[8] = { "log" };
        n = 1;
        if (was && is) {
            listing[n++] = "--pretty=  %m %s";
            listing[n++] = "--first-parent";
            if (limit && *limit != '-') {
                snprintf (most, sizeof most, "-%.40s", limit);
                listing[n++] = most;
            }
        } else {
            listing[n++] = is ? "--pretty=  > %s" : "--pretty=  < %s";
            listing[n++] = "-1";
        }
        listing[n++] = range;
        listing[n++] = "--";
        git_run_in (full, listing, n, 1);
        printf ("\n");
        fflush (stdout);
    }
    free (said);
    return status;
}

/* ---- absorbgitdirs -------------------------------------------------------- */

/* Move the repository of a submodule that has it in itself to where git keeps
   them, under this one's. */
static int
git_submodule_take_over (git_context *ctx, struct git_state *state, const char *const *paths,
                      const char *const *typed, int n_paths)
{
    struct git_submodule *subs = NULL;
    size_t n = 0;
    if (git_submodules (ctx, state, &subs, &n) < 0) return GIT_EXIT_FATAL;
    int status = git_submodule_unknown (subs, n, paths, typed, n_paths);
    for (size_t i = 0; i < n && !status; i++) {
        if (!git_submodule_wanted (&subs[i], paths, n_paths)) continue;
        if (git_submodule_through_link (ctx, subs[i].path)) status = 1;
        else if (git_submodule_inside_other (ctx, subs[i].name)) status = GIT_EXIT_FATAL;
        else status = git_submodule_absorb (ctx, subs, n, subs[i].path);
    }
    free (subs);
    return status;
}

/* ---- the command ---------------------------------------------------------- */

static int
git_cmd_submodule (git_context *ctx, WORD_LIST *args)
{
    const char *usage = "git submodule [-q] [status [--cached] [--recursive] [<path>...]]\n"
        "   or: git submodule [-q] add [-b <branch>] [-f] [--name <name>] [--depth <n>] "
        "[--reference <repository>] <url> [<path>]\n"
        "   or: git submodule [-q] init [<path>...]\n"
        "   or: git submodule [-q] update [--init] [--remote] [-N | --no-fetch] [-f] "
        "[--checkout | --merge | --rebase] [--[no-]recommend-shallow] [--depth <n>] "
        "[--reference <repository>] [--recursive] [--[no-]single-branch] [-j <n>] [<path>...]\n"
        "   or: git submodule [-q] deinit [-f] (--all | <path>...)\n"
        "   or: git submodule [-q] summary [--cached | --files] [-n <n>] [<commit>] [<path>...]\n"
        "   or: git submodule [-q] absorbgitdirs [<path>...]\n"
        "   or: git submodule [-q] foreach [--recursive] <command> [<argument>...]\n"
        "   or: git submodule [-q] sync [--recursive] [<path>...]\n"
        "   or: git submodule [-q] set-url <path> <url>\n"
        "   or: git submodule [-q] set-branch (-b <branch> | -d) <path>";
    static const char *const verbs[] = { "status", "init", "update", "add", "deinit", "foreach",
                                         "sync", "set-url", "set-branch", "summary",
                                         "absorbgitdirs", NULL };
    const char *verb = NULL, *value;
    const char *typed[git_words (args) + 1], *paths[git_words (args) + 1];
    char *held[git_words (args) + 1];
    int n = 0, all = 0, no_more = 0, usual = 0, first_free = 0;
    char kind = 0;
    const char *limit = NULL, *commit = NULL;
    struct git_submodule_how how;
    memset (&how, 0, sizeof how);
    how.shallow = 1;
    git_submodule_above = "";

    for (WORD_LIST *p = args; p; p = p->next) {
        const char *w = p->word->word;
        if (!verb && !strcmp (w, "--cached")) { how.cached = 1; continue; }
        if (!verb && (!strcmp (w, "-q") || !strcmp (w, "--quiet"))) { how.quiet = 1; continue; }
        if (!verb) {
            int i = 0;
            while (verbs[i] && strcmp (verbs[i], w)) i++;
            if (!(verb = verbs[i])) return git_usage (usage), 1;
            continue;
        }
        int add = !strcmp (verb, "add"), update = !strcmp (verb, "update");
        int summary = !strcmp (verb, "summary");
        int branch = !strcmp (verb, "set-branch"), each = !strcmp (verb, "foreach");
        int recurses = update || each || !strcmp (verb, "status") || !strcmp (verb, "sync") ||
                       !strcmp (verb, "absorbgitdirs");
        /* What foreach is to run is a command, not an option of ours. */
        if (no_more || (each && n)) { typed[n++] = w; continue; }
        if (!strcmp (w, "--")) { no_more = 1; continue; }
        if (!strcmp (w, "-q") || !strcmp (w, "--quiet")) how.quiet = 1;
        else if (!strncmp (w, "--super-prefix=", 15)) git_submodule_above = w + 15;
        else if (recurses && !strcmp (w, "--recursive")) how.recursive = 1;
        else if (!strcmp (verb, "status") && !strcmp (w, "--cached")) how.cached = 1;
        else if ((add || update || !strcmp (verb, "deinit")) && (!strcmp (w, "-f") || !strcmp (w, "--force")))
            how.force = 1;
        else if (!strcmp (verb, "deinit") && !strcmp (w, "--all")) all = 1;
        else if (branch && (!strcmp (w, "-d") || !strcmp (w, "--default"))) usual = 1;
        else if ((add || branch) && (value = git_option_value (&p, "-b", "--branch"))) how.branch = value;
        else if (add && (value = git_option_value (&p, NULL, "--name"))) how.name = value;
        else if ((add || update) && (value = git_option_value (&p, NULL, "--depth"))) {
            if (!git_all_digits (value) || !strspn (value, "123456789"))
                return git_fatal ("depth %s is not a positive number", value);
            how.depth = value;
        }
        else if ((add || update) && (value = git_option_value (&p, NULL, "--reference"))) how.reference = value;
        else if ((add || update) && !strcmp (w, "--dissociate")) how.dissociate = 1;
        else if ((add || update) && (!strcmp (w, "--progress") || !strcmp (w, "--no-progress"))) ;
        else if (update && !strcmp (w, "--init")) how.init = 1;
        else if (update && (value = git_option_value (&p, NULL, "--filter"))) {
            struct bgit_filter read;
            char why[300];
            if (bgit_filter_read (value, &read, why, sizeof why) < 0) return git_fatal ("%s", why);
            how.filter = value;
        }
        else if (update && !strcmp (w, "--remote")) how.remote = 1;
        else if (update && (!strcmp (w, "-N") || !strcmp (w, "--no-fetch"))) how.no_fetch = 1;
        else if (update && !strcmp (w, "--checkout")) how.mode = 'c';
        else if (update && (!strcmp (w, "-m") || !strcmp (w, "--merge"))) how.mode = 'm';
        else if (update && (!strcmp (w, "-r") || !strcmp (w, "--rebase"))) how.mode = 'r';
        else if (update && !strcmp (w, "--recommend-shallow")) how.shallow = 1;
        else if (update && !strcmp (w, "--no-recommend-shallow")) how.shallow = 0;
        else if (update && !strcmp (w, "--single-branch")) how.single = 1;
        else if (update && !strcmp (w, "--no-single-branch")) how.single = 0;
        /* One after the other. */
        else if (update && (git_option_value (&p, "-j", "--jobs") || !strncmp (w, "-j", 2))) ;
        else if (summary && !strcmp (w, "--cached")) kind = 'c';
        else if (summary && !strcmp (w, "--files")) kind = 'f';
        else if (summary && (value = git_option_value (&p, "-n", "--summary-limit"))) limit = value;
        else if (w[0] == '-' && w[1]) return git_usage (usage), 1;
        else {
            typed[n++] = w;
            if (summary && n == 1 && !no_more) first_free = 1;
        }
    }
    if (!verb) verb = "status";
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    if (!ctx->repo.work_tree) return git_fatal ("this operation must be run in a work tree");

    /* The first word of summary is a commit when it can be one. */
    char id[41];
    if (how.filter && !how.init) return git_usage (usage), 1;
    if (first_free && kind != 'f' && git_resolve (ctx, typed[0], id, NULL) == 0) {
        commit = typed[0];
        memmove (typed, typed + 1, (size_t) --n * sizeof *typed);
    }

    /* From here on paths are those of the repository. The first word of add is
       an address, and those of foreach are none. */
    int from = !strcmp (verb, "foreach") ? n : !strcmp (verb, "add"), status = 0, n_held = 0;
    int to = !strcmp (verb, "set-url") && n > 1 ? 1 : n;
    for (int i = 0; i < n; i++) paths[i] = typed[i];
    if (to > from && git_names_from_here (ctx, paths + from, to - from) < 0)
        status = git_fatal ("path too long");
    for (int i = from; i < to && !status; i++) {
        char path[4096];
        snprintf (path, sizeof path, "%s", strcmp (paths[i], ".") ? paths[i] : "");
        for (size_t len = strlen (path); len && path[len - 1] == '/'; ) path[--len] = '\0';
        paths[i] = held[n_held++] = savestring (path);
        /* The whole tree is all of them. */
        if (!*path) n = i;
    }
    struct git_state state;
    if (!status && git_state_load (ctx, &state) < 0) status = GIT_EXIT_FATAL;
    if (status) goto out;
    if (git_submodule_settings_wrong (ctx)) status = GIT_EXIT_FATAL;
    else if (!strcmp (verb, "status")) status = git_submodule_status (ctx, &state, &how, paths, typed, n);
    else if (!strcmp (verb, "init")) status = git_submodule_init (ctx, &state, &how, paths, typed, n);
    else if (!strcmp (verb, "update")) status = git_submodule_update (ctx, &state, &how, paths, typed, n);
    else if (!strcmp (verb, "sync")) status = git_submodule_sync (ctx, &state, &how, paths, typed, n);
    else if (!strcmp (verb, "deinit")) status = git_submodule_deinit (ctx, &state, &how, all, paths, typed, n);
    else if (!strcmp (verb, "add"))
        status = n < 1 || n > 2 ? (git_usage (usage), 1)
               : git_submodule_add (ctx, &state, paths[0], n > 1 ? paths[1] : NULL, &how);
    else if (!strcmp (verb, "summary"))
        status = git_submodule_summary (ctx, &state, kind, commit, limit, paths, n);
    else if (!strcmp (verb, "absorbgitdirs")) status = git_submodule_take_over (ctx, &state, paths, typed, n);
    else if (!strcmp (verb, "foreach"))
        status = !n ? git_usage (usage) : git_submodule_foreach (ctx, &state, &how, paths, n);
    else if (!strcmp (verb, "set-url")) {
        status = n != 2 ? git_usage (usage)
               : git_submodule_note_down (ctx, &state, paths[0], typed[0], "url", typed[1]);
        if (!status) status = git_submodule_sync (ctx, &state, &how, paths, typed, 1);
    } else if (usual && how.branch)
        status = git_fatal ("options '--branch' and '--default' cannot be used together");
    else if (!usual && !how.branch)
        status = git_fatal ("--branch or --default required");
    else status = n != 1 ? git_usage (usage)
                : git_submodule_note_down (ctx, &state, paths[0], typed[0], "branch", how.branch);
    git_state_release (&state);
out:
    while (n_held) free (held[--n_held]);
    return status;
}
