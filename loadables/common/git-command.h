/* git-command.h: what "git NAME" does when git has no command of that name:
   the program git-NAME of PATH, or what alias.NAME says.

   Written for bash-os from observed behaviour and the manual. MIT. */

/* Take the settings that a git before this one was given with -c. */
static void
git_given_settings (void)
{
    static int done;
    if (done) return;
    done = 1;
    const char *given = getenv ("GIT_CONFIG_COUNT");
    int count = given ? atoi (given) : 0;
    for (int i = 0; i < count && git_n_overrides < GIT_MAX_OVERRIDES; i++) {
        char name[48];
        snprintf (name, sizeof name, "GIT_CONFIG_KEY_%d", i);
        const char *found = getenv (name);
        if (!found) continue;
        struct git_text text = { NULL, 0, 0 };
        git_text_put (&text, found);
        snprintf (name, sizeof name, "GIT_CONFIG_VALUE_%d", i);
        const char *value = getenv (name);
        if (!value) { free (text.s); continue; }
        git_text_put (&text, "=");
        git_text_put (&text, value);
        git_overrides[git_n_overrides++] = text.s;
    }
    /* 'KEY'='VALUE' with a space between two, or 'KEY=VALUE' of an old git;
       a quote inside is written '\'' and an exclamation mark '\!'. */
    given = getenv ("GIT_CONFIG_PARAMETERS");
    while (given && *given && git_n_overrides < GIT_MAX_OVERRIDES) {
        struct git_text text = { NULL, 0, 0 };
        int quoted = 0;
        given += strspn (given, " \t\n");
        if (!*given) break;
        for (; *given && (quoted || !strchr (" \t\n", *given)); given++) {
            if (*given == '\'') quoted = !quoted;
            else if (!quoted && *given == '\\' && given[1]) git_text_add (&text, ++given, 1);
            else git_text_add (&text, given, 1);
        }
        /* 'KEY'= is a key that was given no value. */
        if (text.n > 1 && given[-1] == '=' && !quoted) text.s[text.n - 1] = '\0';
        if (text.s) git_overrides[git_n_overrides++] = text.s;
    }
}

static void
git_setting_quoted (struct git_text *text, const char *s, size_t len)
{
    git_text_put (text, "'");
    for (size_t i = 0; i < len; i++) {
        int apart = s[i] == '\'' || s[i] == '!';
        if (apart) git_text_put (text, "'\\");
        git_text_add (text, s + i, 1);
        if (apart) git_text_put (text, "'");
    }
    git_text_put (text, "'");
}

/* Make the environment for a program this process is about to become. */
static void
git_command_environment (void)
{
    static const char *const places[] = { "GIT_DIR", "GIT_WORK_TREE" };
    for (size_t i = 0; i < 2; i++) {
        const char *value = getenv (places[i]);
        char *copy = value ? savestring (value) : NULL;
        if (copy) git_child_variable (places[i], copy);
        free (copy);
    }
    if (git_n_overrides) {
        struct git_text text = { NULL, 0, 0 };
        for (size_t i = 0; i < git_n_overrides; i++) {
            const char *one = git_overrides[i], *equal = strchr (one, '=');
            if (i) git_text_put (&text, " ");
            git_setting_quoted (&text, one, equal ? (size_t) (equal - one) : strlen (one));
            git_text_put (&text, "=");
            if (equal) git_setting_quoted (&text, equal + 1, strlen (equal + 1));
        }
        git_child_variable ("GIT_CONFIG_PARAMETERS", text.s);
        git_child_variable ("GIT_CONFIG_COUNT", NULL);
        free (text.s);
    }
    array_needs_making = 1;
    maybe_make_export_env ();
}

/* Become git-NAME with the rest of LIST, if PATH has it. */
static void
git_command_of_path (WORD_LIST *list)
{
    const char *command = list->word->word;
    if (!*command || strchr (command, '/')) return;
    struct git_text name = { NULL, 0, 0 };
    git_text_put (&name, "git-");
    git_text_put (&name, command);
    char *found = find_user_command (name.s);
    struct stat st;
    if (!found || stat (found, &st) < 0 || !S_ISREG (st.st_mode) || access (found, X_OK) < 0) {
        free (found);
        free (name.s);
        return;
    }
    size_t n = 0;
    for (WORD_LIST *w = list; w; w = w->next) n++;
    /* A file without a first line that names its shell is one for sh. */
    char **argv = xmalloc ((n + 2) * sizeof *argv);
    n = 1;
    argv[n++] = name.s;
    for (WORD_LIST *w = list->next; w; w = w->next) argv[n++] = w->word->word;
    argv[n] = NULL;
    fflush (stdout);
    fflush (stderr);
    git_command_environment ();
    git_restore_caller_pipe ();
    execve (found, argv + 1, export_env);
    if (errno == ENOEXEC) {
        argv[0] = "bash";
        argv[1] = found;
        execve ("/proc/self/exe", argv, export_env);
    }
    fprintf (stderr, "fatal: cannot exec '%s': %s\n", name.s, strerror (errno));
    _exit (GIT_EXIT_FATAL);
}

struct git_alias {
    char *names[64];
    int n;
};

/* The words of TEXT, with quotes and \ as in a shell. */
static WORD_LIST *
git_alias_words (const char *text, const char **wrong)
{
    WORD_LIST *words = NULL;
    struct git_text word = { NULL, 0, 0 };
    char quote = 0;
    git_text_put (&word, "");
    for (const char *p = text; ; p++) {
        if (*p && !quote && isspace ((unsigned char) *p)) {
            while (isspace ((unsigned char) p[1])) p++;
        } else if (*p && !quote && (*p == '\'' || *p == '"')) {
            quote = *p;
            continue;
        } else if (*p && *p == quote) {
            quote = 0;
            continue;
        } else if (*p) {
            if (*p == '\\' && quote != '\'' && !*++p) {
                *wrong = "cmdline ends with \\";
                break;
            }
            git_text_add (&word, p, 1);
            continue;
        }
        words = make_word_list (make_word (word.s), words);
        word.n = 0;
        *word.s = '\0';
        if (!*p) break;
    }
    if (quote && !*wrong) *wrong = "unclosed quote";
    free (word.s);
    return words ? REVERSE_LIST (words, WORD_LIST *) : NULL;
}

/* Run the TEXT behind the ! of an alias in the shell, from the top of the
   working tree, with REST as its arguments. */
static int
git_alias_shell (const bgit_repo *repo, const char *name, const char *text, WORD_LIST *rest)
{
    char prefix[4096] = "", here[4096];
    fflush (stdout);
    if (git_filter_missing (text) || !*text) {
        fprintf (stderr, "error: cannot run %s: No such file or directory\n"
                         "fatal: while expanding alias '%s': '%s': No such file or directory\n",
                 text, name, text);
        return GIT_EXIT_FATAL;
    }
    if (repo && repo->work_tree && getcwd (here, sizeof here)) {
        size_t top = strlen (repo->work_tree);
        if (!strncmp (here, repo->work_tree, top) && (!here[top] || here[top] == '/')) {
            if (here[top] && here[top + 1])
                snprintf (prefix, sizeof prefix, "%s/", here + top + 1);
            if (chdir (repo->work_tree) < 0)
                return git_fatal ("cannot change to '%s': %s", repo->work_tree,
                                  strerror (errno));
        }
    }
    git_child_variable ("GIT_PREFIX", prefix);
    size_t n = 0;
    for (WORD_LIST *w = rest; w; w = w->next) n++;
    char **argv = xmalloc ((n + 7) * sizeof *argv);
    struct git_text line = { NULL, 0, 0 };
    git_text_put (&line, text);
    if (rest) git_text_put (&line, " \"$@\"");
    n = 0;
    argv[n++] = "bash";
    argv[n++] = "--noprofile";
    argv[n++] = "--norc";
    argv[n++] = "-c";
    argv[n++] = line.s;
    argv[n++] = (char *) text;
    for (WORD_LIST *w = rest; w; w = w->next) argv[n++] = w->word->word;
    argv[n] = NULL;
    fflush (stderr);
    git_command_environment ();
    git_restore_caller_pipe ();
    execve ("/proc/self/exe", argv, export_env);
    fprintf (stderr, "fatal: cannot run the shell: %s\n", strerror (errno));
    return GIT_EXIT_FATAL;
}

/* Put what alias.NAME says in the place of the first word of *LIST. Returns
   1 when it did; otherwise *STATUS is what to end with, 0 for no alias. */
static int
git_alias_expand (struct git_alias *seen, WORD_LIST **list, int *status)
{
    char *name = (*list)->word->word, key[1100];
    if (!*name || strpbrk (name, "\n=") ||
        snprintf (key, sizeof key, "alias.%s", name) >= (int) sizeof key) return 0;
    for (char *p = key; *p; p++) *p = (char) tolower ((unsigned char) *p);
    for (int i = 0; i < seen->n; i++) {
        if (strcasecmp (seen->names[i], name)) continue;
        fflush (stdout);
        fprintf (stderr, "fatal: alias loop detected: expansion of '%s' does not "
                         "terminate:\n", seen->names[0]);
        for (int j = 0; j < seen->n; j++)
            fprintf (stderr, "  %s%s\n", seen->names[j],
                     j == i ? " <==" : j + 1 == seen->n ? " ==>" : "");
        *status = GIT_EXIT_FATAL;
        return 0;
    }
    bgit_repo repo;
    bgit_config cfg;
    int have = bgit_repo_discover (".", &repo) == 0;
    bgit_config_load (&cfg, have ? &repo : NULL, git_overrides, git_n_overrides);
    const char *held = bgit_config_get (&cfg, key);
    char *text = held ? savestring (held) : NULL;
    bgit_config_release (&cfg);
    if (text && *text == '!')
        *status = git_alias_shell (have ? &repo : NULL, name, text + 1, (*list)->next);
    if (have) bgit_repo_release (&repo);
    if (!text || *status) return 0;
    const char *wrong = NULL;
    WORD_LIST *words = git_alias_words (text, &wrong);
    free (text);
    if (wrong) *status = git_fatal ("bad alias.%s string: %s", name, wrong);
    else if (words && !strcmp (words->word->word, name))
        *status = git_fatal ("recursive alias: %s", name);
    else if (seen->n == (int) (sizeof seen->names / sizeof *seen->names))
        *status = git_fatal ("too many aliases in one another");
    if (*status) return 0;
    seen->names[seen->n++] = name;
    WORD_LIST *last = words;
    while (last->next) last = last->next;
    last->next = (*list)->next;
    *list = words;
    return 1;
}
