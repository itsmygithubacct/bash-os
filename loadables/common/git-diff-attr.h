/* SPDX-License-Identifier: MIT */
/* git-diff-attr.h - what the attributes ask for where a file is compared: diff,
   with the drivers of diff.NAME.*, and conflict-marker-size for --check; and the
   commands that write a comparison in place of a patch.

   Included by git.c behind git-merge-attr.h. The writer of patches,
   _git/patch.c, comes here by the pointers in _git/patch.h, which
   git_diff_attr_use sets.

   --- LICENSE ---
   MIT License - same boilerplate as binhex.c.  */

#ifndef BASH_OS_GIT_DIFF_ATTR_H
#define BASH_OS_GIT_DIFF_ATTR_H

/* Whose files are compared, and whether the index has been looked at: then a
   version that stands in the working tree unchanged is read from there. */
static git_context *git_diff_ctx;
static int git_diff_by_index;
/* The versions are any two files, of --no-index. */
static int git_diff_files_only;
/* How many comparisons a trusted command has called equal, and how many commands
   have been run for this one. */
static size_t git_external_same, git_external_run;

/* diff.NAME.* as far as it is known. */
struct git_diff_driver {
    struct git_diff_driver *next;
    char *name;
    struct bgit_diff_rule rule;
    struct bgit_headings headings;
};
static struct git_diff_driver *git_diff_drivers;

/* The lines of TEXT are one pattern each, with ! before those that a heading may
   not fit. */
static void
git_diff_headings (struct bgit_headings *to, const char *text, int extended)
{
    for (size_t i = 0; i < to->n; i++) regfree (&to->lines[i].pattern);
    free (to->lines);
    to->lines = NULL;
    to->n = 0;
    for (const char *at = text; ; at++) {
        const char *end = strchr (at, '\n');
        size_t len = end ? (size_t) (end - at) : strlen (at);
        char *line = xmalloc (len + 1);
        memcpy (line, at, len);
        line[len] = '\0';
        to->lines = xrealloc (to->lines, (to->n + 1) * sizeof *to->lines);
        to->lines[to->n].no = *line == '!';
        if (*line == '!' && !end) {
            git_fatal ("Last expression must not be negated: %s", line);
            git_convert_die ();
        }
        if (regcomp (&to->lines[to->n].pattern, line + (*line == '!'),
                     (extended ? REG_EXTENDED : 0) | REG_NEWLINE)) {
            git_fatal ("Invalid regexp to look for hunk header: %s", line + (*line == '!'));
            git_convert_die ();
        }
        to->n++;
        free (line);
        if (!end) return;
        at = end;
    }
}

static int
git_diff_algorithm_called (const char *name)
{
    return !name ? -1 : !strcasecmp (name, "minimal") ? BGIT_DIFF_ALGORITHM_MINIMAL
           : !strcasecmp (name, "patience") ? BGIT_DIFF_ALGORITHM_PATIENCE
           : !strcasecmp (name, "histogram") ? BGIT_DIFF_ALGORITHM_HISTOGRAM
           : !strcasecmp (name, "myers") || !strcasecmp (name, "default")
           ? BGIT_DIFF_ALGORITHM_DEFAULT : -1;
}

static int
git_diff_is_true (const char *value, const char *key)
{
    int is = !value ? 1 : !*value ? 0 : git_option_bool (value, strlen (value));
    if (is < 0) {
        git_fatal ("bad boolean config value '%s' for '%s'", value, key);
        git_convert_die ();
    }
    return is;
}

static const struct git_diff_driver *
git_diff_driver_called (const char *name)
{
    for (struct git_diff_driver *known = git_diff_drivers; known; known = known->next)
        if (!strcmp (known->name, name)) return known;
    struct git_diff_driver *made = xmalloc (sizeof *made);
    memset (made, 0, sizeof *made);
    made->rule.binary = made->rule.algorithm = -1;
    made->name = savestring (name);
    made->next = git_diff_drivers;
    git_diff_drivers = made;
    size_t len = strlen (name);
    const bgit_config *cfg = git_convert.cfg;
    for (size_t i = 0; cfg && i < cfg->n; i++) {
        const char *key = cfg->entries[i].key, *value = cfg->entries[i].value;
        if (strncmp (key, "diff.", 5) || strncmp (key + 5, name, len) || key[5 + len] != '.')
            continue;
        const char *what = key + 6 + len;
        if (strchr (what, '.')) continue;
        if (!strcasecmp (what, "binary"))
            made->rule.binary = value && !strcasecmp (value, "auto") ? -1
                                : git_diff_is_true (value, key);
        else if (!strcasecmp (what, "trustexitcode"))
            made->rule.trusted = git_diff_is_true (value, key);
        else if (!value) continue;
        else if (!strcasecmp (what, "textconv")) made->rule.textconv = value;
        else if (!strcasecmp (what, "command")) made->rule.command = value;
        else if (!strcasecmp (what, "wordregex")) made->rule.words = value;
        else if (!strcasecmp (what, "algorithm"))
            made->rule.algorithm = git_diff_algorithm_called (value);
        else if (!strcasecmp (what, "funcname") || !strcasecmp (what, "xfuncname")) {
            git_diff_headings (&made->headings, value, *what == 'x' || *what == 'X');
            made->rule.headings = &made->headings;
        }
    }
    return made;
}

/* What the attributes of PATH say of its comparison. */
static void
git_diff_rule_for (const char *path, struct bgit_diff_rule *rule)
{
    if (!git_convert.repo) return;
    git_convert_load_rules (path, 0);
    struct git_attr_state *rules = &git_convert.rules;
    for (size_t i = rules->n_rules; i--;)
        if (git_attr_match (&rules->rules[i], path))
            git_attr_words (rules, rules->rules[i].words, 0);
    int marker = 0;
    for (size_t i = 0; i < rules->n_values; i++) {
        const char *name = rules->values[i].name, *value = rules->values[i].value;
        if (!value) continue;
        if (!strcmp (name, "diff")) {
            if (rules->values[i].given) *rule = git_diff_driver_called (value)->rule;
            else rule->binary = !strcmp (value, "unset");
        } else if (!strcmp (name, "conflict-marker-size") && atoi (value) > 0)
            marker = atoi (value);
    }
    if (marker) rule->marker = marker;
    for (size_t i = 0; i < rules->n_values; i++) {
        free (rules->values[i].name);
        free (rules->values[i].value);
    }
    rules->n_values = 0;
}

/* A file that a command can read a version from. */
struct git_diff_file {
    char *name;                 /* what the command is told */
    char *folder;               /* what goes away again with the file in it, or NULL */
    int known;                  /* the id is that of what stands in it */
};

/* Does the working tree hold this version, and the index know it? */
static int
git_diff_stands (const bgit_diff_side *side)
{
    static bgit_index_entry *entries;
    static size_t n;
    static int loaded;
    if (!git_diff_by_index || !git_diff_ctx || !*git_convert.tree) return 0;
    if (!loaded) {
        loaded = 1;
        if (git_index_load (git_diff_ctx, &entries, &n) < 0) n = 0;
    }
    const bgit_index_entry *entry = git_index_lookup (entries, n, side->path);
    char id[41], full[sizeof git_convert.tree + 4096];
    struct stat st;
    if (!entry || ((entry->flags >> 12) & 3) || (entry->flags2 & 0x6000)) return 0;
    bgit_sha_to_hex (entry->sha, id);
    return !strcmp (id, side->sha) &&
           snprintf (full, sizeof full, "%s/%s", git_convert.tree, side->path) <
               (int) sizeof full &&
           lstat (full, &st) == 0 && S_ISREG (st.st_mode) &&
           bgit_worktree_matches (git_convert.odb, full, entry, &st);
}

static int
git_diff_file_make (const bgit_diff_side *side, const char *data, size_t len,
                    struct git_diff_file *file)
{
    memset (file, 0, sizeof *file);
    int plain = (side->mode & 0170000) == 0100000;
    int stands = plain && git_diff_stands (side);
    file->known = stands || !(side->worktree || git_diff_files_only);
    struct stat st;
    if (plain && git_diff_files_only && lstat (side->path, &st) == 0 && S_ISREG (st.st_mode)) {
        const char *before = *side->path != '/' && *git_convert.tree && git_convert.prefix
                             ? git_convert.prefix : "";
        file->name = xmalloc (strlen (before) + strlen (side->path) + 1);
        sprintf (file->name, "%s%s", before, side->path);
        return 0;
    }
    if (stands || (plain && side->worktree)) {
        file->name = savestring (side->path);
        return 0;
    }
    const char *place = getenv ("TMPDIR"), *base = strrchr (side->path, '/');
    base = base ? base + 1 : side->path;
    if (!place || !*place) place = "/tmp";
    file->folder = xmalloc (strlen (place) + 18);
    sprintf (file->folder, "%s/git-blob-XXXXXX", place);
    if (!mkdtemp (file->folder)) {
        git_fatal ("unable to create temp-file: %s", strerror (errno));
        free (file->folder);
        file->folder = NULL;
        return -1;
    }
    file->name = xmalloc (strlen (file->folder) + strlen (base) + 2);
    sprintf (file->name, "%s/%s", file->folder, base);
    /* The command sees the file as it would stand in the working tree. */
    unsigned char *shown = NULL;
    if (plain && bgit_convert_out) {
        shown = xmalloc (len + 1);
        memcpy (shown, data, len);
        git_convert_shown = 1;
        bgit_convert_out (side->path, strspn (side->sha, "0") < 40 && strlen (side->sha) == 40
                                      ? side->sha : NULL,
                          BGIT_CONVERT_NAMED, &shown, &len);
        git_convert_shown = 0;
        data = (const char *) shown;
    }
    int fd = open (file->name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    FILE *to = fd < 0 ? NULL : fdopen (fd, "w");
    int bad = !to || fwrite (data, 1, len, to) != len;
    if (to && fclose (to) == EOF) bad = 1;
    if (bad) git_fatal ("unable to write temp-file");
    free (shown);
    return bad ? -1 : 0;
}

static void
git_diff_file_drop (struct git_diff_file *file)
{
    if (file->folder) {
        if (file->name) unlink (file->name);
        rmdir (file->folder);
    }
    free (file->folder);
    free (file->name);
    memset (file, 0, sizeof *file);
}

/* Run COMMAND with the N WORDS behind it at the top of the working tree. What it
   writes goes to *OUT, or where our own goes, or with NOWHERE to nobody. Returns
   its status, or -1. */
static const char *git_difftool_script, *git_difftool_prompt;

static int
git_diff_run (const char *command, char **words, int n, char **out, size_t *out_len, int nowhere)
{
    int ends[2] = { -1, -1 };
    fflush (stdout);
    if (!*command || git_filter_missing (command)) {
        fprintf (stderr, "error: cannot run %s: No such file or directory\n", command);
        return -1;
    }
    fflush (stderr);
    if (out && pipe2 (ends, O_CLOEXEC) < 0) return -1;
    char *script = xmalloc (strlen (command) + 6);
    if (command == git_difftool_script) strcpy (script, command);
    else sprintf (script, "%s \"$@\"", command);
    pid_t child = fork ();
    if (!child) {
        git_restore_caller_pipe ();
        if (*git_convert.tree && chdir (git_convert.tree) < 0) _exit (127);
        if (nowhere && (ends[1] = open ("/dev/null", O_WRONLY | O_CLOEXEC)) < 0) _exit (127);
        if (ends[1] >= 0 && dup2 (ends[1], STDOUT_FILENO) < 0) _exit (127);
        git_child_variable ("GIT_PREFIX", git_convert.prefix ? git_convert.prefix : "");
        array_needs_making = 1;
        maybe_make_export_env ();
        char **argv = xmalloc ((size_t) (n + 7) * sizeof *argv);
        int at = 0;
        argv[at++] = "bash";
        argv[at++] = "--noprofile";
        argv[at++] = "--norc";
        argv[at++] = "-c";
        argv[at++] = script;
        argv[at++] = (char *) command;
        for (int i = 0; i < n; i++) argv[at++] = words[i];
        argv[at] = NULL;
        execve ("/proc/self/exe", argv, export_env);
        _exit (127);
    }
    free (script);
    if (ends[1] >= 0) close (ends[1]);
    int status = 0, bad = child < 0;
    if (out) {
        unsigned char *data = NULL;
        *out_len = 0;
        if (!bad && bgit_slurp_fd (ends[0], &data, out_len) < 0) bad = 1;
        *out = (char *) data;
        close (ends[0]);
    }
    while (child > 0 && waitpid (child, &status, 0) < 0)
        if (errno != EINTR) return -1;
    return bad || !WIFEXITED (status) ? -1 : WEXITSTATUS (status);
}

/* What the command for text makes of one version. */
static int
git_diff_convert (const char *command, const bgit_diff_side *side, char **data, size_t *len)
{
    struct git_diff_file file;
    char *text = NULL;
    size_t text_len = 0;
    int bad = git_diff_file_make (side, *data, *len, &file) < 0 ||
              git_diff_run (command, &file.name, 1, &text, &text_len, 0) != 0;
    git_diff_file_drop (&file);
    if (bad) {
        free (text);
        git_fatal ("unable to read files to diff");
        git_convert_die ();
    }
    if (!text) {
        text = xmalloc (1);
        *text = '\0';
    }
    free (*data);
    *data = text;
    *len = text_len;
    return 0;
}

/* A version in DATA as the driver of PATH has it for a person. SHA is "" for the
   file on disk. */
static int
git_blob_as_text (const char *path, const char *sha, int worktree, unsigned char **data,
                  size_t *len)
{
    struct bgit_diff_rule rule;
    bgit_patch_options options;
    bgit_diff_side side = { path, sha, 0100644, worktree };
    bgit_diff_rule_of (path, 0100644, &rule);
    bgit_patch_options_init (&options);
    options.textconv = 1;
    return bgit_patch_as_text (&options, &rule, &side, (char **) data, len);
}

/* The command that is to write the change of PATH, or NULL. */
static const char *
git_diff_command_of (const struct bgit_diff_rule *rule, int *trusted)
{
    const char *command = rule->command;
    if (git_difftool_script) { *trusted = 0; return git_difftool_script; }
    *trusted = rule->trusted;
    if (command) return command;
    if ((command = getenv ("GIT_EXTERNAL_DIFF"))) {
        const char *trust = getenv ("GIT_EXTERNAL_DIFF_TRUST_EXIT_CODE");
        *trusted = trust && git_diff_is_true (trust, "GIT_EXTERNAL_DIFF_TRUST_EXIT_CODE");
        return command;
    }
    if (!git_convert.cfg || !(command = bgit_config_get (git_convert.cfg, "diff.external")))
        return NULL;
    *trusted = bgit_config_bool (git_convert.cfg, "diff.trustExitCode", 0);
    return command;
}

/* Let a command tell the change of NAME, with NOWHERE only by its status. Returns
   0 when there is none for it, else 1. SIDES is NULL for a file that is not
   merged; OTHER and SAID are the new name and what the head of a patch says. */
static int
git_diff_external (const struct bgit_diff_rule *rule, const char *name,
                   const bgit_diff_side *sides, char *const data[2], const size_t len[2],
                   const char *other, const char *said, size_t number, size_t all, int nowhere)
{
    int trusted, n = 0;
    const char *command = git_diff_command_of (rule, &trusted);
    if (!command || (nowhere && !trusted)) return 0;
    if (!name) return 1;
    if (git_difftool_prompt) {
        printf ("\nViewing (%zu/%zu): '%s'\nLaunch '%s' [Y/n]? ", number, all, name, git_difftool_prompt);
        fflush (stdout);
        char *answer = NULL;
        size_t cap = 0;
        int skip = getline (&answer, &cap, stdin) < 0 || *answer == 'n' || *answer == 'N';
        free (answer);
        if (skip) return 1;
    }
    struct git_diff_file files[2];
    char *words[9], modes[2][16], count[32], total[32];
    memset (files, 0, sizeof files);
    words[n++] = (char *) name;
    for (int i = 0; sides && i < 2; i++) {
        if (!sides[i].mode) {
            words[n++] = "/dev/null";
            words[n++] = ".";
            words[n++] = ".";
            continue;
        }
        if (git_diff_file_make (&sides[i], data[i], len[i], &files[i]) < 0) {
            git_diff_file_drop (&files[0]);
            git_diff_file_drop (&files[1]);
            git_convert_die ();
        }
        snprintf (modes[i], sizeof modes[i], "%06o", sides[i].mode);
        words[n++] = files[i].name;
        words[n++] = files[i].known && *sides[i].sha
                     ? (char *) sides[i].sha : "0000000000000000000000000000000000000000";
        words[n++] = modes[i];
    }
    if (sides && other) {
        words[n++] = (char *) other;
        words[n++] = (char *) (said ? said : "");
    }
    snprintf (count, sizeof count, "%zu", number);
    snprintf (total, sizeof total, "%zu", all);
    git_child_variable ("GIT_DIFF_PATH_COUNTER", count);
    git_child_variable ("GIT_DIFF_PATH_TOTAL", total);
    int status = git_diff_run (command, words, n, NULL, NULL, nowhere);
    git_child_variable ("GIT_DIFF_PATH_COUNTER", NULL);
    git_child_variable ("GIT_DIFF_PATH_TOTAL", NULL);
    git_diff_file_drop (&files[0]);
    git_diff_file_drop (&files[1]);
    git_external_run++;
    if (trusted && !status) git_external_same++;
    else if (status && !(trusted && status == 1)) {
        git_fatal ("external diff died, stopping at %s", name);
        git_convert_die ();
    }
    return 1;
}

static void
git_diff_attr_use (void)
{
    bgit_diff_rule_for = git_diff_rule_for;
    bgit_diff_convert = git_diff_convert;
    bgit_diff_external = git_diff_external;
}

/* Outside of a repository there are no attributes, only the settings. */
static void
git_diff_attr_alone (const bgit_config *cfg)
{
    git_convert.cfg = cfg;
    git_diff_attr_use ();
}

#endif
