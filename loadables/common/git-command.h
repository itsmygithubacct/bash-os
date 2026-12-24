/* git-command.h: what "git NAME" does when git has no command of that name:
   the program git-NAME of PATH, or what alias.NAME says.

   Written for bash-os from observed behaviour and the manual. MIT. */

/* What is wrong with the settings given, once something is. */
static char *git_settings_wrong;

static void
git_setting_wrong (const char *what, const char *which, size_t len)
{
    if (git_settings_wrong) return;
    struct git_text text = { NULL, 0, 0 };
    git_text_put (&text, what);
    git_text_add (&text, which, len);
    git_settings_wrong = text.s;
}

/* Add the setting KEY, of LEN bytes, with VALUE or without one (NULL). It is
   kept as KEY, a line feed and the value: a key has no line feed in it, but
   its middle part may have a "=". */
static void
git_setting_add (const char *key, size_t len, const char *value)
{
    const char *last = len ? memrchr (key, '.', len) : NULL;
    if (!len) git_setting_wrong ("empty config key", "", 0);
    else if (!last || last == key) git_setting_wrong ("key does not contain a section: ", key, len);
    else if (last + 1 == key + len) git_setting_wrong ("key does not contain variable name: ", key, len);
    int middle = 0;
    for (const char *p = key; p < key + len && !git_settings_wrong; p++) {
        if (*p == '.' && p <= last) middle = 1;
        else if (middle && p < last) {
            if (*p == '\n') git_setting_wrong ("invalid key (newline): ", key, len);
        } else if ((!isalnum ((unsigned char) *p) && *p != '-') ||
                   (p == last + 1 && !isalpha ((unsigned char) *p)))
            git_setting_wrong ("invalid key: ", key, len);
    }
    if (git_settings_wrong) return;
    struct git_text text = { NULL, 0, 0 };
    git_text_add (&text, key, len);
    if (value) {
        git_text_put (&text, "\n");
        git_text_put (&text, value);
    }
    if (git_n_overrides == git_overrides_cap) {
        git_overrides_cap = git_overrides_cap ? git_overrides_cap * 2 : 16;
        git_overrides = xrealloc (git_overrides, git_overrides_cap * sizeof *git_overrides);
    }
    git_overrides[git_n_overrides++] = text.s;
}

/* The same for "KEY=VALUE" or "KEY". */
static void
git_setting_add_text (const char *text)
{
    size_t len = strcspn (text, "=");
    git_setting_add (text, len, text[len] ? text + len + 1 : NULL);
}

/* Read what stands in single quotes at *FROM, where a quote is written '\''
   and an exclamation mark '\!', and go past it. NULL when it is not that. */
static char *
git_setting_unquoted (const char **from)
{
    struct git_text text = { NULL, 0, 0 };
    const char *p = *from;
    git_text_put (&text, "");
    while (*p == '\'') {
        size_t len = strcspn (++p, "'");
        git_text_add (&text, p, len);
        p += len;
        if (!*p++) break;
        if (*p != '\\' || (p[1] != '\'' && p[1] != '!') || p[2] != '\'') {
            *from = p;
            return text.s;
        }
        git_text_add (&text, p + 1, 1);
        p += 2;
    }
    free (text.s);
    return NULL;
}

/* Take the settings that a git before this one was given with -c, or that
   the caller put into the environment. */
static void
git_given_settings (void)
{
    static int done;
    if (done) return;
    done = 1;
    const char *given = getenv ("GIT_CONFIG_COUNT");
    char *end = NULL;
    unsigned long count = given ? strtoul (given, &end, 10) : 0;
    if (given && *end) git_setting_wrong ("bogus count in GIT_CONFIG_COUNT", "", 0);
    else if (count > INT_MAX) git_setting_wrong ("too many entries in GIT_CONFIG_COUNT", "", 0);
    for (unsigned long i = 0; i < count && !git_settings_wrong; i++) {
        char name[48];
        snprintf (name, sizeof name, "GIT_CONFIG_KEY_%lu", i);
        /* The shell's getenv may use one buffer for every answer. */
        const char *found = getenv (name);
        char *key = found ? savestring (found) : NULL;
        if (!key) git_setting_wrong ("missing config key ", name, strlen (name));
        snprintf (name, sizeof name, "GIT_CONFIG_VALUE_%lu", i);
        const char *value = getenv (name);
        if (!value) git_setting_wrong ("missing config value ", name, strlen (name));
        if (key && value) git_setting_add (key, strlen (key), value);
        free (key);
    }
    /* 'KEY'='VALUE' or, without a value, 'KEY'=; an old git wrote
       'KEY=VALUE'. White space stands between two. */
    given = getenv ("GIT_CONFIG_PARAMETERS");
    char *held = given ? savestring (given) : NULL;
    const char *at = held;
    while (at && *at && !git_settings_wrong) {
        char *key = git_setting_unquoted (&at), *value = NULL;
        int joined = key && (!*at || isspace ((unsigned char) *at));
        if (key && !joined && *at == '=') {
            at++;
            if (*at == '\'') value = git_setting_unquoted (&at);
        }
        if (!key || (*at && !isspace ((unsigned char) *at)))
            git_setting_wrong ("bogus format in GIT_CONFIG_PARAMETERS", "", 0);
        else if (!joined) git_setting_add (key, strlen (key), value);
        else if (*key == '=') git_setting_wrong ("bogus config parameter: ", key, strlen (key));
        else {
            size_t from = strspn (key, " \t\n\r\f\v"), len = strcspn (key, "=");
            const char *equal = key[len] ? key + len + 1 : NULL;
            while (len > from && isspace ((unsigned char) key[len - 1])) len--;
            if (from > len) from = len;
            git_setting_add (key + from, len - from, equal);
        }
        free (key);
        free (value);
        while (isspace ((unsigned char) *at)) at++;
    }
    free (held);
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

/* The settings of this command, those of -c among them, for a git it starts. */
static void
git_settings_environment (void)
{
    if (git_n_overrides) {
        struct git_text text = { NULL, 0, 0 };
        for (size_t i = 0; i < git_n_overrides; i++) {
            const char *one = git_overrides[i], *equal = strchr (one, '\n');
            if (i) git_text_put (&text, " ");
            git_setting_quoted (&text, one, equal ? (size_t) (equal - one) : strlen (one));
            git_text_put (&text, "=");
            if (equal) git_setting_quoted (&text, equal + 1, strlen (equal + 1));
        }
        git_child_variable ("GIT_CONFIG_PARAMETERS", text.s);
        git_child_variable ("GIT_CONFIG_COUNT", NULL);
        free (text.s);
    }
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
    git_settings_environment ();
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

/* What alias.NAME says, for the caller to free, or NULL. */
static char *
git_alias_text (const char *name)
{
    char key[1100];
    if (!*name || strpbrk (name, "\n=") ||
        snprintf (key, sizeof key, "alias.%s", name) >= (int) sizeof key) return NULL;
    for (char *p = key; *p; p++) *p = (char) tolower ((unsigned char) *p);
    bgit_repo repo;
    bgit_config cfg;
    int have = bgit_repo_discover (".", &repo) == 0;
    const char *held = bgit_config_load (&cfg, have ? &repo : NULL, git_overrides, git_n_overrides) < 0
                       ? NULL : bgit_config_get (&cfg, key);
    char *text = held ? savestring (held) : NULL;
    bgit_config_release (&cfg);
    if (have) bgit_repo_release (&repo);
    return text;
}

static void
git_alias_say (FILE *out, const char *name, const char *text)
{
    fflush (stdout);
    fprintf (out, "'%s' is aliased to '%s'\n", name, text);
}

/* Put what alias.NAME says in the place of the first word of *LIST. Returns
   1 when it did; otherwise *STATUS is what to end with, 0 for no alias
   and -1 when all is said. */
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
    if (bgit_config_load (&cfg, have ? &repo : NULL, git_overrides, git_n_overrides) < 0) {
        bgit_config_release (&cfg);
        if (have) bgit_repo_release (&repo);
        *status = GIT_EXIT_FATAL;
        return 0;
    }
    const char *held = bgit_config_get (&cfg, key);
    char *text = held ? savestring (held) : NULL;
    bgit_config_release (&cfg);
    const char *first = (*list)->next ? (*list)->next->word->word : "";
    int paged = !strcmp (first, "--help");
    if (text && (paged || !strcmp (first, "-h")))
        git_alias_say (paged && *text == '!' ? stdout : stderr, name, text);
    if (text && *text == '!' && paged) {
        /* It has no page, and is not run to be asked for one. */
        free (text);
        if (have) bgit_repo_release (&repo);
        *status = -1;
        return 0;
    }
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
    /* The page is that of the command, whatever else the alias says. */
    while (!paged && last->next) last = last->next;
    last->next = (*list)->next;
    *list = words;
    return 1;
}
