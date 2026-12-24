/* SPDX-License-Identifier: MIT */
/* git-merge-attr.h - what the attributes ask for where both sides changed a
   file: merge, with the drivers of merge.NAME.driver, and
   conflict-marker-size.

   Included by git.c behind git-convert.h. The merge of _git/merge.c comes here
   by the pointers in _git/merge.h, which git_merge_attr_use sets.

   --- LICENSE ---
   MIT License - same boilerplate as binhex.c.  */

#ifndef BASH_OS_GIT_MERGE_ATTR_H
#define BASH_OS_GIT_MERGE_ATTR_H

/* merge.NAME.LAST, or NULL. */
static const char *
git_merge_setting (const char *name, const char *last)
{
    char *key = xmalloc (strlen (name) + strlen (last) + 8);
    sprintf (key, "merge.%s.%s", name, last);
    const char *value = bgit_config_get (git_convert.cfg, key);
    free (key);
    return value;
}

/* The way that is called NAME: one that is configured, or one of git's own.
   One that nobody knows is that of text. */
static void
git_merge_way_called (const char *name, struct bgit_merge_rule *rule)
{
    const char *command = git_merge_setting (name, "driver");
    if (command || git_merge_setting (name, "name") || git_merge_setting (name, "recursive")) {
        const char *inner = bgit_merge_way.depth ? git_merge_setting (name, "recursive") : NULL;
        if (inner && strcmp (inner, name)) {
            /* A base that is made on the way has one of its own. */
            static int within;
            if (!within) {
                within = 1;
                git_merge_way_called (inner, rule);
                within = 0;
                return;
            }
        }
        if (!command) {
            git_fatal ("custom merge driver %s lacks command line.", name);
            git_convert_die ();
        }
        rule->how = BGIT_RULE_DRIVER;
        rule->command = command;
    } else if (!strcmp (name, "binary")) rule->how = BGIT_RULE_BINARY;
    else if (!strcmp (name, "union")) rule->how = BGIT_RULE_UNION;
}

/* What the attributes of PATH, a name in the result, say of its merge. */
static void
git_merge_rule_for (const char *path, struct bgit_merge_rule *rule)
{
    if (!git_convert.repo) return;
    git_convert_load_rules (path, GIT_ATTR_TREE);
    struct git_attr_state *rules = &git_convert.rules;
    const char *way = NULL;
    int given = 0;
    for (size_t i = rules->n_rules; i--;)
        if (git_attr_match (&rules->rules[i], path))
            git_attr_words (rules, rules->rules[i].words, 0);
    for (size_t i = 0; i < rules->n_values; i++) {
        const char *name = rules->values[i].name, *value = rules->values[i].value;
        if (!value) continue;
        if (!strcmp (name, "merge")) {
            way = value;
            given = rules->values[i].given;
        } else if (!strcmp (name, "conflict-marker-size") && atoi (value) > 0)
            rule->marker = atoi (value);
    }
    if (!way && (way = bgit_config_get (git_convert.cfg, "merge.default"))) given = 1;
    if (way && given) git_merge_way_called (way, rule);
    else if (way && !strcmp (way, "unset")) rule->how = BGIT_RULE_BINARY;
    for (size_t i = 0; i < rules->n_values; i++) {
        free (rules->values[i].name);
        free (rules->values[i].value);
    }
    rules->n_values = 0;
}

static void
git_text_quoted (struct git_text *text, const char *word)
{
    git_text_put (text, "'");
    for (; *word; word++)
        if (*word == '\'' || *word == '!') git_text_printf (text, "'\\%c'", *word);
        else git_text_add (text, word, 1);
    git_text_put (text, "'");
}

/* The command of a driver with what it asks for by a percent sign. FILES and
   LABELS are those of the base, of ours and of theirs. */
static char *
git_driver_words (const char *command, const char *path, char files[3][32],
                  const char *const labels[3], int marker)
{
    struct git_text text = { NULL, 0, 0 };
    for (const char *p = command; *p; p++) {
        static const char asked[] = "OABSXY";
        const char *at = *p == '%' && p[1] ? strchr (asked, p[1]) : NULL;
        if (at) git_text_quoted (&text, at < asked + 3 ? files[at - asked]
                                                       : labels[at - asked - 3]);
        else if (*p == '%' && p[1] == 'P') git_text_quoted (&text, path);
        else if (*p == '%' && p[1] == 'L') git_text_printf (&text, "%d", marker);
        else {
            git_text_add (&text, p, 1);
            if (*p != '%' || p[1] != '%') continue;
        }
        p++;
    }
    return text.s ? text.s : savestring ("");
}

/* Run a driver's COMMAND at the top of the working tree. Returns its status,
   or -1 when a signal ended it. */
static int
git_driver_run (const char *command, const char *top)
{
    fflush (stdout);
    fflush (stderr);
    pid_t child = fork ();
    if (!child) {
        git_restore_caller_pipe ();
        if (chdir (top) < 0) _exit (127);
        git_child_variable ("GIT_PREFIX", git_convert.prefix ? git_convert.prefix : "");
        array_needs_making = 1;
        maybe_make_export_env ();
        char *argv[] = { "bash", "--noprofile", "--norc", "-c", (char *) command, NULL };
        execve ("/proc/self/exe", argv, export_env);
        _exit (127);
    }
    int status = 0;
    if (child < 0) return -1;
    while (waitpid (child, &status, 0) < 0)
        if (errno != EINTR) return -1;
    return WIFEXITED (status) ? WEXITSTATUS (status) : -1;
}

/* Let a driver merge the three TEXTS. The result is what it leaves in the file
   of ours: *OUT, malloc'd. Returns 0, 1 for a conflict, -1 when it failed. */
static int
git_merge_drive (const struct bgit_merge_rule *rule, const char *path,
                 const char *const texts[3], const size_t sizes[3],
                 const char *const labels[3], int marker, char **out, size_t *out_len)
{
    const char *top = *git_convert.tree ? git_convert.tree : ".";
    char files[3][32], full[3][sizeof git_convert.tree + 40];
    int made = 0, rc = 0;
    for (; made < 3 && !rc; made++) {
        snprintf (full[made], sizeof full[made], "%s/.merge_file_XXXXXX", top);
        int fd = mkstemp (full[made]);
        if (fd < 0) { rc = -1; break; }
        snprintf (files[made], sizeof files[made], "%s", strrchr (full[made], '/') + 1);
        FILE *file = fdopen (fd, "w");
        if (!file) close (fd);
        if (!file || fwrite (texts[made], 1, sizes[made], file) != sizes[made]) rc = -1;
        if (file && fclose (file) == EOF) rc = -1;
    }
    if (rc) {
        fflush (stdout);
        fprintf (stderr, "error: unable to write a file for the merge driver: %s\n",
                 strerror (errno));
    } else {
        char *words = git_driver_words (rule->command, path, files, labels, marker);
        if (!*rule->command || git_filter_missing (words)) {
            fflush (stdout);
            fprintf (stderr, "error: cannot run %s: No such file or directory\n", words);
            rc = 1;
        } else {
            int status = git_driver_run (words, top);
            rc = status < 0 || status > 128 ? -1 : status > 0;
        }
        free (words);
        unsigned char *data = NULL;
        struct stat st;
        if (rc >= 0 && (stat (full[1], &st) < 0 || !S_ISREG (st.st_mode) ||
                        bgit_slurp_file (full[1], &data, out_len) < 0)) rc = -1;
        *out = (char *) data;
    }
    while (made-- > 0) unlink (full[made]);
    if (rc < 0) {
        git_merge_broke = 1;
        fflush (stdout);
        fprintf (stderr, "error: failed to execute internal merge for %s\n", path);
    }
    return rc;
}

static void
git_merge_attr_use (void)
{
    bgit_merge_rule_for = git_merge_rule_for;
    bgit_merge_drive = git_merge_drive;
}

#endif
