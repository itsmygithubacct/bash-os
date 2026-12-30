/* git-config-cmd.h: git config, with its options (--get, --unset ...) and with
   its verbs (get, set, unset, list ...).

   Written for bash-os from observed behaviour and the manual. MIT. */

/* ---- values ---------------------------------------------------------------- */

/* A number with the k, m or g that git allows: 0, or what is wrong with it. */
static const char *
git_config_number (const char *text, long long most, long long *out)
{
    char *end = NULL;
    errno = 0;
    long long number = strtoll (text, &end, 0), scale = 1;
    int range = errno == ERANGE;
    if (end == text) return "invalid unit";
    if (*end) {
        const char *units = "kKmMgG", *unit = strchr (units, *end);
        if (end[1] || !unit) return "invalid unit";
        scale = 1LL << (10 * ((unit - units) / 2 + 1));
    }
    if (range || number > most / scale || number < -most / scale) return "out of range";
    *out = number * scale;
    return NULL;
}

/* VALUE as a yes or no: 1, 0, or -1 for neither. None at all is a yes. */
static int
git_config_truth (const char *value)
{
    long long number;
    if (value && !*value) return 0;
    int said = git_option_bool (value, value ? strlen (value) : 0);
    if (said >= 0) return said;
    return git_config_number (value, INT_MAX, &number) ? -1 : number != 0;
}

/* The place in a message from which a value is that is no good. */
static int
git_config_bad_place (const bgit_config_entry *from)
{
    char shown[8192];
    if (!from) return GIT_EXIT_FATAL;
    if (!from->origin) return git_fatal ("unable to parse command-line config");
    return git_fatal ("bad config line %d in file %s", from->line,
                      bgit_config_shown_path (from->origin, shown, sizeof shown));
}

/* VALUE, or none, as the type asked for writes it, into *OUT for the caller to
   free. FROM is where it is set, if it is. 0, or a status after a message. */
static int
git_config_typed (const char *type, const char *key, const char *value,
                  const bgit_config_entry *from, char **out)
{
    char number[32], shown[8192];
    *out = NULL;
    if (!type || !strcmp (type, "string")) {
        *out = savestring (value ? value : "");
        return 0;
    }
    int either = !strcmp (type, "bool-or-int"), any = !strcmp (type, "bool-or-str");
    if (!strcmp (type, "int") || either) {
        long long n;
        int truth = !value ? 1 : git_option_bool (value, strlen (value));
        const char *wrong = value && *value ? git_config_number (value, LLONG_MAX, &n)
                                            : "invalid unit";
        if (!wrong) {
            snprintf (number, sizeof number, "%lld", n);
            *out = savestring (number);
            return 0;
        }
        if (either && value && !*value) truth = 0;
        if (either && truth >= 0) {
            *out = savestring (truth ? "true" : "false");
            return 0;
        }
        if (from && from->origin)
            return git_fatal ("bad numeric config value '%s' for '%s' in file %s: %s",
                              value ? value : "", key,
                              bgit_config_shown_path (from->origin, shown, sizeof shown), wrong);
        return git_fatal ("bad numeric config value '%s' for '%s': %s", value ? value : "", key,
                          wrong);
    }
    if (!strcmp (type, "bool") || any) {
        int truth = git_config_truth (value);
        if (truth < 0 && !any)
            return git_fatal ("bad boolean config value '%s' for '%s'", value, key);
        *out = savestring (truth < 0 ? value : truth ? "true" : "false");
        return 0;
    }
    if (!value) {
        fflush (stdout);
        fprintf (stderr, "error: missing value for '%s'\n", key);
        return git_config_bad_place (from);
    }
    if (!strcmp (type, "path")) {
        char *whole = bgit_config_home (value);
        if (!whole) return git_fatal ("failed to expand user dir in: '%s'", value);
        *out = savestring (whole);
        free (whole);
        return 0;
    }
    if (!strcmp (type, "color")) {
        if ((*out = git_color_text (value))) return 0;
        fflush (stdout);
        fprintf (stderr, "error: invalid color value: %s\n", value);
        return git_config_bad_place (from);
    }
    if (!strcmp (type, "expiry-date")) {
        long long when;
        if (!strcmp (value, "never") || !strcmp (value, "false")) when = 0;
        else if (!strcmp (value, "now") || !strcmp (value, "all")) when = -1;
        else if (!value[strcspn (value, "0123456789")] && strcmp (value, "yesterday") &&
                 strcmp (value, "today") && strcmp (value, "noon") && strcmp (value, "midnight")) {
            fflush (stdout);
            fprintf (stderr, "error: '%s' for '%s' is not a valid timestamp\n", value, key);
            return git_config_bad_place (from);
        } else when = git_approxidate (value);
        snprintf (number, sizeof number, when < 0 ? "%llu" : "%lld", when);
        *out = savestring (number);
        return 0;
    }
    return git_fatal ("unrecognized --type argument, %s", type);
}

/* The same into a buffer: 0, or -1. */
static int
git_config_shown (git_context *ctx, const char *type, const char *key,
                  const char *value, char *out, size_t outsz)
{
    char *text;
    (void) ctx;
    if (git_config_typed (type, key, value, NULL, &text)) return -1;
    snprintf (out, outsz, "%s", text);
    free (text);
    return 0;
}

/* VALUE as it is written for the type asked for: numbers and yes and no in one
   form, a colour and a path as they were typed. */
static int
git_config_stored (const char *type, const char *key, const char *value, char **out)
{
    if (type && !strcmp (type, "color")) {
        char *escape = git_color_text (value);
        if (!escape) {
            fflush (stdout);
            fprintf (stderr, "error: invalid color value: %s\n", value);
            return git_fatal ("cannot parse color '%s'", value);
        }
        free (escape);
        type = NULL;
    }
    if (type && (!strcmp (type, "path") || !strcmp (type, "expiry-date"))) type = NULL;
    return git_config_typed (type, key, value, NULL, out);
}

/* ---- what was asked for ----------------------------------------------------- */

enum git_config_verb {
    GIT_CONFIG_NOTHING, GIT_CONFIG_LIST, GIT_CONFIG_GET, GIT_CONFIG_GET_ALL, GIT_CONFIG_GET_REGEXP,
    GIT_CONFIG_GET_URLMATCH, GIT_CONFIG_SET, GIT_CONFIG_REPLACE_ALL, GIT_CONFIG_ADD,
    GIT_CONFIG_UNSET, GIT_CONFIG_UNSET_ALL, GIT_CONFIG_RENAME, GIT_CONFIG_REMOVE, GIT_CONFIG_EDIT,
    GIT_CONFIG_GET_COLOR, GIT_CONFIG_GET_COLORBOOL
};

struct git_config_ask {
    enum git_config_verb verb;
    const char *said;                   /* the option that named it */
    int new_form;                       /* a verb was given in its place */
    const char *type, *fallback, *comment, *pattern, *url;
    int fixed, all, append, regexp;
    int zero, name_only, show_names, show_origin, show_scope, includes;
    int global, system, local, worktree;
    const char *file, *blob;
    const char *words[4];
    int n_words;
    /* The settings, and the repository, if there is one. */
    bgit_config cfg;
    bgit_repo repo;
    int have_repo;
    char path[4096];                    /* the one file, or "" */
};

static int
git_config_error (int status, const char *format, ...)
{
    va_list args;
    fflush (stdout);
    fputs ("error: ", stderr);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
    return status;
}

/* Are there between LEAST and MOST words? 0, or a status after a message. */
static int
git_config_words (const struct git_config_ask *ask, int least, int most)
{
    if (ask->n_words >= least && ask->n_words <= most) return 0;
    if (least == most)
        return git_config_error (GIT_EXIT_USAGE, "wrong number of arguments, should be %d", least);
    return git_config_error (GIT_EXIT_USAGE, "wrong number of arguments, should be from %d to %d",
                             least, most);
}

static int
git_config_usage (const struct git_config_ask *ask)
{
    static const char *const files = "[--global | --local | --system | --worktree | --file <file>] ";
    char text[1024];
    if (!ask->new_form) {
        fflush (stdout);
        fprintf (stderr, "usage: git config [<file-option>] [<display-option>] [<type>] "
                 "(--get | --get-all | --get-regexp) <name> [<pattern>]\n"
                 "   or: git config [<file-option>] [<type>] [--add | --replace-all] <name> <value>\n"
                 "   or: git config [<file-option>] (--unset | --unset-all) <name> [<pattern>]\n"
                 "   or: git config [<file-option>] (--rename-section <old> <new> | "
                 "--remove-section <name> | --list | --edit)\n"
                 "   or: git config (list | get | set | unset | rename-section | remove-section | "
                 "edit) ...\n");
        return GIT_EXIT_USAGE;
    }
    const char *rest = "";
    if (ask->verb == GIT_CONFIG_LIST)
        rest = "[-z] [--name-only] [--show-origin] [--show-scope] [--[no-]includes]";
    if (ask->verb == GIT_CONFIG_GET)
        rest = "[-z] [--type=<type>] [--all] [--regexp] [--value=<pattern>] [--fixed-value] "
               "[--url=<url>] [--default=<value>] [--show-names] [--show-origin] [--show-scope] "
               "[--[no-]includes] <name>";
    if (ask->verb == GIT_CONFIG_SET)
        rest = "[--type=<type>] [--all | --append] [--value=<pattern>] [--fixed-value] "
               "[--comment=<text>] <name> <value>";
    if (ask->verb == GIT_CONFIG_UNSET)
        rest = "[--all] [--value=<pattern>] [--fixed-value] <name>";
    if (ask->verb == GIT_CONFIG_RENAME) rest = "<old-name> <new-name>";
    if (ask->verb == GIT_CONFIG_REMOVE) rest = "<name>";
    snprintf (text, sizeof text, "git config %s %s%s", ask->said, files, rest);
    return git_usage (text);
}

/* Where an option of the list below may stand. */
enum { GIT_CONFIG_IN_OLD = 1, GIT_CONFIG_IN_LIST = 2, GIT_CONFIG_IN_GET = 4, GIT_CONFIG_IN_SET = 8,
       GIT_CONFIG_IN_UNSET = 16, GIT_CONFIG_IN_ALL = 255 };

/* Set down the type NAME; only one of them may be given. */
static int
git_config_type (struct git_config_ask *ask, const char *name)
{
    static const char *const known[] = { "bool", "int", "bool-or-int", "bool-or-str", "path",
                                         "expiry-date", "color" };
    int found = 0;
    for (size_t i = 0; i < sizeof known / sizeof *known; i++) found |= !strcmp (known[i], name);
    if (!found) return git_fatal ("unrecognized --type argument, %s", name);
    if (ask->type && strcmp (ask->type, name))
        return git_config_error (GIT_EXIT_USAGE, "only one type at a time");
    ask->type = name;
    return 0;
}

/* Read the options, up to the first word that is none. */
static int
git_config_options (struct git_config_ask *ask, WORD_LIST *args)
{
    static const struct { const char *name; enum git_config_verb verb; } verbs[] = {
        { "--get", GIT_CONFIG_GET }, { "--get-all", GIT_CONFIG_GET_ALL },
        { "--get-regexp", GIT_CONFIG_GET_REGEXP }, { "--get-urlmatch", GIT_CONFIG_GET_URLMATCH },
        { "--replace-all", GIT_CONFIG_REPLACE_ALL }, { "--add", GIT_CONFIG_ADD },
        { "--unset", GIT_CONFIG_UNSET }, { "--unset-all", GIT_CONFIG_UNSET_ALL },
        { "--rename-section", GIT_CONFIG_RENAME }, { "--remove-section", GIT_CONFIG_REMOVE },
        { "--list", GIT_CONFIG_LIST }, { "-l", GIT_CONFIG_LIST }, { "--edit", GIT_CONFIG_EDIT },
        { "-e", GIT_CONFIG_EDIT }, { "--get-color", GIT_CONFIG_GET_COLOR },
        { "--get-colorbool", GIT_CONFIG_GET_COLORBOOL } };
    const struct { const char *name; int *place; int where; } flags[] = {
        { "--global", &ask->global, GIT_CONFIG_IN_ALL }, { "--system", &ask->system, GIT_CONFIG_IN_ALL },
        { "--local", &ask->local, GIT_CONFIG_IN_ALL },
        { "--worktree", &ask->worktree, GIT_CONFIG_IN_ALL },
        { "--null", &ask->zero, GIT_CONFIG_IN_OLD | GIT_CONFIG_IN_LIST | GIT_CONFIG_IN_GET },
        { "--name-only", &ask->name_only, GIT_CONFIG_IN_OLD | GIT_CONFIG_IN_LIST | GIT_CONFIG_IN_GET },
        { "--show-names", &ask->show_names, GIT_CONFIG_IN_OLD | GIT_CONFIG_IN_LIST | GIT_CONFIG_IN_GET },
        { "--show-origin", &ask->show_origin,
          GIT_CONFIG_IN_OLD | GIT_CONFIG_IN_LIST | GIT_CONFIG_IN_GET },
        { "--show-scope", &ask->show_scope, GIT_CONFIG_IN_OLD | GIT_CONFIG_IN_LIST | GIT_CONFIG_IN_GET },
        { "--includes", &ask->includes, GIT_CONFIG_IN_OLD | GIT_CONFIG_IN_LIST | GIT_CONFIG_IN_GET },
        { "--fixed-value", &ask->fixed,
          GIT_CONFIG_IN_OLD | GIT_CONFIG_IN_GET | GIT_CONFIG_IN_SET | GIT_CONFIG_IN_UNSET },
        { "--all", &ask->all, GIT_CONFIG_IN_GET | GIT_CONFIG_IN_SET | GIT_CONFIG_IN_UNSET },
        { "--append", &ask->append, GIT_CONFIG_IN_SET }, { "--regexp", &ask->regexp, GIT_CONFIG_IN_GET } };
    const struct { const char *name; const char **place; int where; } values[] = {
        { "--file", &ask->file, GIT_CONFIG_IN_ALL }, { "--blob", &ask->blob, GIT_CONFIG_IN_ALL },
        { "--default", &ask->fallback, GIT_CONFIG_IN_OLD | GIT_CONFIG_IN_GET },
        { "--comment", &ask->comment, GIT_CONFIG_IN_OLD | GIT_CONFIG_IN_SET },
        { "--value", &ask->pattern, GIT_CONFIG_IN_GET | GIT_CONFIG_IN_SET | GIT_CONFIG_IN_UNSET },
        { "--url", &ask->url, GIT_CONFIG_IN_GET } };
    int here = !ask->new_form ? GIT_CONFIG_IN_OLD : ask->verb == GIT_CONFIG_LIST ? GIT_CONFIG_IN_LIST
               : ask->verb == GIT_CONFIG_GET ? GIT_CONFIG_IN_GET
               : ask->verb == GIT_CONFIG_SET ? GIT_CONFIG_IN_SET
               : ask->verb == GIT_CONFIG_UNSET ? GIT_CONFIG_IN_UNSET : 128;
    int typed = here & (GIT_CONFIG_IN_OLD | GIT_CONFIG_IN_LIST | GIT_CONFIG_IN_GET | GIT_CONFIG_IN_SET);
    WORD_LIST *p = args;
    for (; p; p = p->next) {
        const char *w = p->word->word, *value;
        if (!strcmp (w, "--")) { p = p->next; break; }
        if (*w != '-' || !w[1]) break;
        int known = 0, bad;
        for (size_t i = 0; !ask->new_form && !known && i < sizeof verbs / sizeof *verbs; i++) {
            if (strcmp (w, verbs[i].name)) continue;
            if (ask->verb && ask->verb != verbs[i].verb)
                return git_config_error (GIT_EXIT_USAGE,
                                         "options '%s' and '%s' cannot be used together", w, ask->said);
            ask->verb = verbs[i].verb;
            ask->said = w;
            known = 1;
        }
        if (!strcmp (w, "-z")) w = "--null";
        for (size_t i = 0; !known && i < sizeof flags / sizeof *flags; i++) {
            if (!(flags[i].where & here)) continue;
            int no = !strncmp (w, "--no-", 5) && !strcmp (w + 5, flags[i].name + 2);
            if (!no && strcmp (w, flags[i].name)) continue;
            *flags[i].place = !no;
            known = 1;
        }
        for (size_t i = 0; !known && i < sizeof values / sizeof *values; i++) {
            if (!(values[i].where & here)) continue;
            const char *name = !strcmp (w, "-f") && !i ? "-f" : values[i].name;
            if (!strcmp (w, name) && !p->next)
                return git_config_error (GIT_EXIT_USAGE, name[1] == '-' ? "option `%s' requires a value"
                                         : "switch `%s' requires a value", name + 1 + (name[1] == '-'));
            if (!(value = git_option_value (&p, !i ? "-f" : NULL, values[i].name))) continue;
            *values[i].place = value;
            known = 1;
        }
        if (known) continue;
        if (typed && !strcmp (w, "--type") && !p->next)
            return git_config_error (GIT_EXIT_USAGE, "option `type' requires a value");
        if (typed && !strcmp (w, "--no-type")) { ask->type = NULL; continue; }
        if (typed && (value = git_option_value (&p, NULL, "--type"))) {
            if ((bad = git_config_type (ask, value))) return bad;
            continue;
        }
        if (typed && (!strcmp (w, "--bool") || !strcmp (w, "--int") || !strcmp (w, "--bool-or-int") ||
                      !strcmp (w, "--bool-or-str") || !strcmp (w, "--path") ||
                      !strcmp (w, "--expiry-date"))) {
            if ((bad = git_config_type (ask, w + 2))) return bad;
            continue;
        }
        if (strcmp (w, "-h"))
            git_config_error (0, w[1] == '-' ? "unknown option `%s'" : "unknown switch `%.1s'",
                              w + 1 + (w[1] == '-'));
        return git_config_usage (ask);
    }
    for (; p; p = p->next) {
        if (ask->n_words < 4) ask->words[ask->n_words] = p->word->word;
        ask->n_words++;
    }
    return 0;
}

/* ---- which settings --------------------------------------------------------- */

/* Read what BLOB names. 0, or a status. */
static int
git_config_read_blob (git_context *ctx, struct git_config_ask *ask)
{
    char id[41], name[4200];
    unsigned char *data = NULL;
    size_t len = 0;
    enum bgit_type type;
    if (git_context_open (ctx) != 0) return GIT_EXIT_FATAL;
    if (git_resolve (ctx, ask->blob, id, NULL) < 0) {
        git_config_error (0, "unable to resolve config blob '%s'", ask->blob);
        return git_fatal ("error processing config file(s)");
    }
    if (bgit_odb_read (&ctx->odb, id, &type, &data, &len) < 0) {
        git_config_error (0, "unable to load config blob object '%s'", ask->blob);
        return git_fatal ("error processing config file(s)");
    }
    if (type != BGIT_BLOB) {
        free (data);
        git_config_error (0, "reference '%s' does not point to a blob", ask->blob);
        return git_fatal ("error processing config file(s)");
    }
    char *text = strndup ((const char *) data, len);
    free (data);
    snprintf (name, sizeof name, "blob:%s", ask->blob);
    int rc = text ? bgit_config_read_text (&ask->cfg, name, text, 3, ask->includes > 0) : -1;
    free (text);
    return rc < 0 ? GIT_EXIT_FATAL : 0;
}

/* The one file that --worktree means, or that there is none. */
static int
git_config_worktree_file (struct git_config_ask *ask)
{
    bgit_config cfg;
    char path[4200];
    if (bgit_config_load (&cfg, &ask->repo, NULL, 0) < 0) {
        bgit_config_release (&cfg);
        return GIT_EXIT_FATAL;
    }
    int apart = bgit_config_apart (&cfg);
    bgit_config_release (&cfg);
    if (apart) {
        snprintf (ask->path, sizeof ask->path, "%s/config.worktree", ask->repo.git_dir);
        return 0;
    }
    snprintf (path, sizeof path, "%s/worktrees", ask->repo.common_dir);
    DIR *others = opendir (path);
    int several = 0;
    for (struct dirent *entry; others && (entry = readdir (others)); ) several |= entry->d_name[0] != '.';
    if (others) closedir (others);
    if (several)
        return git_fatal ("--worktree cannot be used with multiple working trees unless the config\n"
                          "extension worktreeConfig is enabled. Please read \"CONFIGURATION FILE\"\n"
                          "section in \"git help worktree\" for details");
    bgit_config_repo_file (&ask->repo, ask->path, sizeof ask->path);
    return 0;
}

/* Find the repository and the one file that is meant, if one is. */
static int
git_config_place (struct git_config_ask *ask)
{
    char why[4096], held[4096];
    if (ask->global + ask->system + ask->local + ask->worktree + !!ask->file + !!ask->blob > 1)
        return git_config_error (GIT_EXIT_USAGE, "only one config file at a time");
    ask->have_repo = bgit_repo_discover (".", &ask->repo) == 0;
    /* One that no git may touch counts as none, as git has it here. */
    if (ask->have_repo && bgit_repo_format (&ask->repo, why, sizeof why) == 1) {
        if (!*why) return GIT_EXIT_FATAL;
        fflush (stdout);
        fprintf (stderr, "warning: %s\n", why);
        bgit_repo_release (&ask->repo);
        ask->have_repo = 0;
    }
    const char *needs = ask->local ? "--local" : ask->blob ? "--blob" : ask->worktree ? "--worktree"
                                                                                     : NULL;
    if (needs && !ask->have_repo)
        return git_fatal ("%s can only be used inside a git repository", needs);
    if (!ask->global && !ask->system && !ask->local && !ask->worktree && !ask->file && !ask->blob) {
        const char *named = bgit_env ("GIT_CONFIG", held, sizeof held);
        if (named) ask->file = savestring (named);
    }
    if (ask->file) snprintf (ask->path, sizeof ask->path, "%s", ask->file);
    else if (ask->local) bgit_config_repo_file (&ask->repo, ask->path, sizeof ask->path);
    else if (ask->worktree) return git_config_worktree_file (ask);
    else if ((ask->global && bgit_config_global_file (ask->path, sizeof ask->path) < 0) ||
             (ask->system && bgit_config_system_file (ask->path, sizeof ask->path) < 0))
        return git_fatal ("$HOME not set");
    return 0;
}

/* Is a single file, or what stands in one, the place? */
static int
git_config_one_file (const struct git_config_ask *ask)
{
    return ask->file || ask->global || ask->system || ask->local || ask->worktree;
}

/* Read the settings that are asked for. 0, or a status. */
static int
git_config_read (git_context *ctx, struct git_config_ask *ask)
{
    int rc;
    if (ask->blob) return git_config_read_blob (ctx, ask);
    if (!git_config_one_file (ask))
        rc = bgit_config_load_how (&ask->cfg, ask->have_repo ? &ask->repo : NULL, git_overrides,
                                   git_n_overrides, ask->includes != 0);
    else {
        /* A single file is taken without those that it includes. */
        int level = ask->file ? 3 : ask->global ? 1 : ask->system ? 0 : 2;
        rc = ask->includes > 0 ? bgit_config_read_for (&ask->cfg, ask->have_repo ? &ask->repo : NULL,
                                                             ask->path, level)
                               : bgit_config_read_alone (&ask->cfg, ask->path, level);
        for (size_t i = 0; ask->worktree && i < ask->cfg.n; i++)
            ask->cfg.entries[i].own = strstr (ask->path, "/config.worktree") != NULL;
        if (rc > 0 && ask->verb == GIT_CONFIG_LIST)
            return git_fatal ("unable to read config file '%s': %s", ask->path, strerror (ENOENT));
    }
    return rc < 0 ? GIT_EXIT_FATAL : 0;
}

/* The file that is to be changed, in ASK->path. 0, or a status. */
static int
git_config_writable (struct git_config_ask *ask)
{
    if (ask->blob) return git_fatal ("writing config blobs is not supported");
    if (ask->file && !strcmp (ask->file, "-")) return git_fatal ("writing to stdin is not supported");
    if (!git_config_one_file (ask)) {
        if (!ask->have_repo) return git_fatal ("not in a git directory");
        bgit_config_repo_file (&ask->repo, ask->path, sizeof ask->path);
    }
    if (*ask->path) return 0;
    return git_config_error (4, "could not write config file %s: %s", ask->path, strerror (ENOTDIR));
}

/* ---- reading ---------------------------------------------------------------- */

/* Write what is to stand before a setting that ENTRY has, or, without it, one
   that stands nowhere. */
static void
git_config_show_place (const struct git_config_ask *ask, const bgit_config_entry *entry)
{
    static const char *const scopes[] = { "system", "global", "local", "command" };
    char end = ask->zero ? '\0' : '\t';
    if (ask->show_scope)
        printf ("%s%c", !entry ? "command" : entry->own ? "worktree" : scopes[entry->level], end);
    if (!ask->show_origin) return;
    if (!entry || !entry->origin) printf ("command line:%c", end);
    else if (!strcmp (entry->origin, "-")) printf ("standard input:%c", end);
    else if (!strncmp (entry->origin, "blob:", 5)) printf ("%s%c", entry->origin, end);
    else {
        char shown[8192], quoted[BGIT_QUOTED_PATH];
        bgit_config_shown_path (entry->origin, shown, sizeof shown);
        printf ("file:%s%c", ask->zero ? shown : bgit_quote_path (shown, quoted, sizeof quoted), end);
    }
}

/* Is the name of ENTRY one of those that are asked for? NAME is what it is to
   be, else it has to fit the expression KEYS. */
static int
git_config_key_fits (const bgit_config_entry *entry, const char *name, const regex_t *keys)
{
    return name ? !strcmp (entry->key, name) : !regexec (keys, entry->key, 0, NULL, 0);
}

/* NAME with its first and last part in small letters, for the caller to free.
   An expression has its dots where they stand. */
static char *
git_config_folded (const char *name)
{
    char *out = savestring (name), *first = strchr (out, '.'), *last = strrchr (out, '.');
    for (char *p = out; *p; p++)
        if (!first || p < first || p > last) *p = (char) tolower ((unsigned char) *p);
    return out;
}

/* Is NAME one for a setting? 0, or the status STATUS or the one of what is
   wrong, after a message. */
static int
git_config_key_check (const char *name, int status)
{
    int wrong = bgit_config_key_wrong (name);
    const char *dot = strchr (name, '.');
    if (!wrong) return 0;
    git_config_error (0, wrong == 1 ? "invalid key: %s"
                         : dot && dot > name ? "key does not contain variable name: %s"
                                             : "key does not contain a section: %s", name);
    return status ? status : wrong;
}

/* All the ways to get values. With EACH every one that fits, else the last. */
static int
git_config_get (struct git_config_ask *ask, int each)
{
    const char *name = ask->words[0], *pattern = ask->pattern;
    char *folded = git_config_folded (name), *last = NULL;
    const bgit_config_entry *last_entry = NULL;
    regex_t keys, values;
    int status = 0, found = 0, with_values = pattern && !ask->fixed;
    if (ask->regexp && regcomp (&keys, folded, REG_EXTENDED)) {
        status = git_config_error (6, "invalid key pattern: %s", name);
        free (folded);
        return status;
    }
    if (!ask->regexp && (status = git_config_key_check (name, 1))) {
        free (folded);
        return status;
    }
    if (with_values && bgit_config_pattern (&values, pattern) < 0) {
        status = git_config_error (6, "invalid pattern: %s", pattern);
        with_values = 0;
    }
    char delimiter = ask->zero ? '\n' : ' ', end = ask->zero ? '\0' : '\n';
    for (size_t i = 0; !status && i <= ask->cfg.n; i++) {
        const bgit_config_entry *entry = i < ask->cfg.n ? &ask->cfg.entries[i] : NULL;
        const char *key = entry ? entry->key : name, *value = entry ? entry->value : ask->fallback;
        if (!entry && (found || !value)) break;
        if (entry) {
            if (!git_config_key_fits (entry, ask->regexp ? NULL : folded, &keys)) continue;
            const char *is = value ? value : "";
            if (pattern && ask->fixed && strcmp (is, pattern)) continue;
            if (with_values && !regexec (&values, is, 0, NULL, 0) == (*pattern == '!')) continue;
        }
        char *text = NULL;
        if (!ask->name_only) status = git_config_typed (ask->type, key, value, entry, &text);
        if (status) break;
        found = 1;
        /* One that is not the last is kept back until that is known. */
        if (each) {
            git_config_show_place (ask, entry);
            if (ask->show_names) printf ("%s", key);
            if (ask->show_names && text && (value || ask->type)) putchar (delimiter);
            printf ("%s%c", text ? text : "", end);
            FREE (text);
            continue;
        }
        FREE (last);
        last = text;
        last_entry = entry;
    }
    if (!status && found && !each) {
        const char *key = last_entry ? last_entry->key : name;
        int valued = !last_entry || last_entry->value || ask->type;
        git_config_show_place (ask, last_entry);
        if (ask->show_names) printf ("%s", key);
        if (ask->show_names && last && valued) putchar (delimiter);
        printf ("%s%c", last ? last : "", end);
    }
    FREE (last);
    if (ask->regexp) regfree (&keys);
    if (with_values) regfree (&values);
    free (folded);
    return status ? status : !found;
}

static int
git_config_list (const struct git_config_ask *ask)
{
    for (size_t i = 0; i < ask->cfg.n; i++) {
        const bgit_config_entry *entry = &ask->cfg.entries[i];
        git_config_show_place (ask, entry);
        printf ("%s", entry->key);
        /* A key without a value stands alone. */
        if (!ask->name_only && entry->value)
            printf ("%c%s", ask->zero ? '\n' : '=', entry->value);
        putchar (ask->zero ? '\0' : '\n');
    }
    return 0;
}

/* config --get-urlmatch: SECTION[.NAME] as it counts for URL. */
static int
git_config_for_url (const struct git_config_ask *ask, const char *what, const char *url)
{
    const bgit_config *cfg = &ask->cfg;
    struct git_url_form form;
    char *section = savestring (what), *dot = strchr (section, '.');
    size_t n = 0;
    if (git_url_form_make (&form, url, 0) < 0) {
        free (section);
        return git_fatal ("not an address: %s", url);
    }
    if (dot) *dot = '\0';
    for (char *p = section; *p; p++) *p = (char) tolower ((unsigned char) *p);
    for (char *p = dot ? dot + 1 : NULL; p && *p; p++) *p = (char) tolower ((unsigned char) *p);
    /* Of every name the one that counts, in the order of the names. */
    const char **names = xmalloc ((cfg->n + 1) * sizeof *names), *name;
    struct git_url_fit fit;
    if (dot) names[n++] = dot + 1;
    for (size_t i = 0; !dot && i < cfg->n; i++) {
        if (!git_url_setting_fits (&cfg->entries[i], section, &form, &name, &fit)) continue;
        size_t at = 0;
        while (at < n && strcmp (names[at], name) < 0) at++;
        if (at < n && !strcmp (names[at], name)) continue;
        memmove (names + at + 1, names + at, (n++ - at) * sizeof *names);
        names[at] = name;
    }
    int found = 0, bad = 0;
    for (size_t i = 0; i < n && !bad; i++) {
        const bgit_config_entry *entry = git_url_setting (cfg, section, names[i], &form);
        const char *value = entry ? entry->value : ask->fallback;
        if (!entry && !value) continue;
        found = 1;
        char *shown;
        if ((bad = git_config_typed (ask->type, names[i], value, entry, &shown))) break;
        git_config_show_place (ask, entry);
        if (!dot) printf ("%s.%s%s", section, names[i], !value && !ask->type ? "" : ask->zero ? "\n" : " ");
        printf ("%s%c", shown, ask->zero ? '\0' : '\n');
        free (shown);
    }
    free (names);
    free (section);
    git_url_form_clear (&form);
    return bad ? bad : !found;
}

/* --get-color NAME [DEFAULT]: the escape for it, and nothing behind it. */
static int
git_config_get_color (const struct git_config_ask *ask)
{
    const char *otherwise = ask->n_words > 1 ? ask->words[1] : NULL;
    char *folded = git_config_folded (ask->words[0]), *escape = NULL;
    int status = 0;
    /* Each of them has to be a colour, the last one counts. */
    for (size_t i = 0; !status && i < ask->cfg.n; i++) {
        const bgit_config_entry *entry = &ask->cfg.entries[i];
        if (strcmp (entry->key, folded)) continue;
        FREE (escape);
        status = git_config_typed ("color", entry->key, entry->value, entry, &escape);
    }
    free (folded);
    if (status) return status;
    if (!escape && otherwise && !(escape = git_color_text (otherwise))) {
        git_config_error (0, "invalid color value: %s", otherwise);
        return git_fatal ("unable to parse default color value");
    }
    if (escape) fputs (escape, stdout);
    FREE (escape);
    return 0;
}

/* --get-colorbool NAME [TERMINAL]: are colours to be used for it? */
static int
git_config_get_colorbool (const struct git_config_ask *ask)
{
    char *folded = git_config_folded (ask->words[0]);
    const char *names[] = { folded, "diff.color", "color.ui" };
    int found[3] = { -1, -1, -1 }, terminal = isatty (STDOUT_FILENO), status = 0;
    int differ = !strcmp (folded, "color.diff");
    for (size_t i = 0; !status && i < ask->cfg.n; i++) {
        const bgit_config_entry *entry = &ask->cfg.entries[i];
        int at = 0;
        while (at < 3 && (strcmp (entry->key, names[at]) || (at == 1 && !differ))) at++;
        if (at == 3) continue;
        int when = git_color_when (entry->value ? entry->value : "true");
        if (when < 0 && (when = git_config_truth (entry->value)) == 1) when = 2;
        if (when < 0)
            status = git_fatal ("bad boolean config value '%s' for '%s'", entry->value, entry->key);
        found[at] = when;
    }
    free (folded);
    if (status) return status;
    int when = found[0] >= 0 ? found[0] : found[1] >= 0 ? found[1] : found[2] >= 0 ? found[2] : 2;
    if (ask->n_words > 1 && (terminal = git_config_truth (ask->words[1])) < 0)
        return git_fatal ("bad boolean config value '%s' for 'command line'", ask->words[1]);
    char term[256];
    const char *kind = bgit_env ("TERM", term, sizeof term);
    int yes = when == 2 ? terminal && kind && strcmp (kind, "dumb") : when;
    if (ask->n_words > 1) {
        printf ("%s\n", yes ? "true" : "false");
        return 0;
    }
    return !yes;
}

/* ---- changing --------------------------------------------------------------- */

/* The comment behind a value, as it is written: 0, or a status. */
static int
git_config_comment (const char *text, char **out)
{
    *out = NULL;
    if (!text) return 0;
    if (strchr (text, '\n')) return git_fatal ("no multi-line comment allowed: '%s'", text);
    size_t blanks = strspn (text, " \t");
    *out = xmalloc (strlen (text) + 4);
    sprintf (*out, "%s%s", text[blanks] != '#' ? " # " : blanks ? "" : " ", text);
    return 0;
}

static int
git_config_change (struct git_config_ask *ask, enum bgit_config_how how)
{
    struct bgit_config_change change = { .how = how, .key = ask->words[0], .pattern = ask->pattern,
                                         .fixed = ask->fixed };
    int setting = how == BGIT_CONFIG_SET || how == BGIT_CONFIG_SET_ALL || how == BGIT_CONFIG_ADD;
    char *value = NULL, *comment = NULL, *folded;
    int status = git_config_comment (ask->comment, &comment);
    if (!status && setting) status = git_config_stored (ask->type, ask->words[0], ask->words[1], &value);
    if (!status) status = git_config_key_check (ask->words[0], 0);
    if (!status) status = git_config_writable (ask);
    if (!status) {
        change.values = (const char *const *) &value;
        change.n_values = setting ? 1 : 0;
        change.comment = comment;
        switch (bgit_config_change_file (ask->path, &change)) {
        case 0: break;
        case BGIT_CONFIG_SEVERAL:
            fflush (stdout);
            folded = git_config_folded (ask->words[0]);
            fprintf (stderr, "warning: %s has multiple values\n", folded);
            free (folded);
            if (setting && !ask->pattern)
                git_config_error (0, "cannot overwrite multiple values with a single value\n"
                                  "       Use a regexp, --add or --replace-all to change %s.",
                                  ask->words[0]);
            status = 5;
            break;
        case BGIT_CONFIG_NONE: status = 5; break;
        case BGIT_CONFIG_PATTERN:
            status = git_config_error (6, "invalid pattern: %s", ask->pattern);
            break;
        case BGIT_CONFIG_UNREADABLE: status = GIT_EXIT_FATAL; break;
        default: status = 255;
        }
    }
    FREE (value);
    FREE (comment);
    return status;
}

/* Rename the section, or with one word remove it. */
static int
git_config_section (struct git_config_ask *ask)
{
    const char *to = ask->verb == GIT_CONFIG_RENAME ? ask->words[1] : NULL;
    int status = git_config_writable (ask);
    if (status) return status;
    if (to) {
        size_t part = strspn (to, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-");
        if (!part || (to[part] && to[part] != '.') || strchr (to, '\n'))
            return git_config_error (255, "invalid section name: %s", to);
    }
    int rc = to ? bgit_config_move_section_file (ask->path, ask->words[0], to, 0)
                : bgit_config_remove_section_file (ask->path, ask->words[0]);
    if (rc > 0) return git_fatal ("no such section: %s", ask->words[0]);
    return rc < 0 ? 255 : 0;
}

/* Open the file in an editor. */
static int
git_config_edit (git_context *ctx, struct git_config_ask *ask)
{
    int status;
    if (ask->blob) return git_fatal ("editing blobs is not supported");
    if (ask->file && !strcmp (ask->file, "-")) return git_fatal ("editing stdin is not supported");
    if ((status = git_config_writable (ask))) return status;
    if (ask->global) {
        int fd = open (ask->path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0666);
        if (fd >= 0) {
            static const char start[] = "# The settings of git for this user.\n[user]\n"
                                        "# Take the marks away and write your own:\n"
                                        "#\tname = Your Name\n#\temail = you@example.com\n";
            int wrote = write (fd, start, sizeof start - 1) == (ssize_t) sizeof start - 1;
            if (close (fd) || !wrote)
                return git_fatal ("cannot create configuration file %s: %s", ask->path, strerror (errno));
        } else if (errno != EEXIST)
            return git_fatal ("cannot create configuration file %s: %s", ask->path, strerror (errno));
    }
    if (!ctx->open &&
        bgit_config_load (&ctx->cfg, ask->have_repo ? &ask->repo : NULL, git_overrides,
                          git_n_overrides) < 0)
        return GIT_EXIT_FATAL;
    git_edit_file (ctx, ask->path, 0);
    return 0;
}

/* ---- the command ------------------------------------------------------------ */

/* Do the options of the old form fit together? 0, or a status after a message. */
static int
git_config_old_check (struct git_config_ask *ask)
{
    enum git_config_verb verb = ask->verb;
    int getting = verb == GIT_CONFIG_GET || verb == GIT_CONFIG_GET_ALL || verb == GIT_CONFIG_GET_REGEXP;
    int showing = getting || verb == GIT_CONFIG_LIST;
    int setting = verb == GIT_CONFIG_SET || verb == GIT_CONFIG_REPLACE_ALL || verb == GIT_CONFIG_ADD;
    static const struct { signed char least, most; } words[] = {
        [GIT_CONFIG_LIST] = { 0, 0 }, [GIT_CONFIG_GET] = { 1, 2 }, [GIT_CONFIG_GET_ALL] = { 1, 2 },
        [GIT_CONFIG_GET_REGEXP] = { 1, 2 }, [GIT_CONFIG_GET_URLMATCH] = { 2, 2 },
        [GIT_CONFIG_SET] = { 2, 3 }, [GIT_CONFIG_REPLACE_ALL] = { 2, 3 }, [GIT_CONFIG_ADD] = { 2, 2 },
        [GIT_CONFIG_UNSET] = { 1, 2 }, [GIT_CONFIG_UNSET_ALL] = { 1, 2 },
        [GIT_CONFIG_RENAME] = { 2, 2 }, [GIT_CONFIG_REMOVE] = { 1, 1 }, [GIT_CONFIG_EDIT] = { 0, 127 },
        [GIT_CONFIG_GET_COLOR] = { 1, 2 }, [GIT_CONFIG_GET_COLORBOOL] = { 1, 2 } };
    if (ask->name_only && verb != GIT_CONFIG_LIST && verb != GIT_CONFIG_GET_REGEXP)
        return git_config_error (GIT_EXIT_USAGE,
                                 "--name-only is only applicable to --list or --get-regexp");
    if (ask->show_origin && !showing)
        return git_config_error (GIT_EXIT_USAGE, "--show-origin is only applicable to --get, --get-all, "
                                 "--get-regexp, and --list");
    if (ask->fallback && verb != GIT_CONFIG_GET)
        return git_config_error (GIT_EXIT_USAGE, "--default is only applicable to --get");
    if (ask->comment && !setting)
        return git_config_error (GIT_EXIT_USAGE,
                                 "--comment is only applicable to add/set/replace operations");
    int pattern_at = verb == GIT_CONFIG_SET || verb == GIT_CONFIG_REPLACE_ALL ? 2
                   : getting || verb == GIT_CONFIG_UNSET || verb == GIT_CONFIG_UNSET_ALL ? 1 : 0;
    if (ask->fixed && (!pattern_at || ask->n_words <= pattern_at))
        return git_config_error (GIT_EXIT_USAGE, "--fixed-value only applies with 'value-pattern'");
    int status = git_config_words (ask, words[verb].least, words[verb].most);
    if (!status && pattern_at && ask->n_words > pattern_at) ask->pattern = ask->words[pattern_at];
    return status;
}

/* And those of the verbs? What they mean is one of the old ones. */
static int
git_config_new_check (struct git_config_ask *ask)
{
    int words = ask->verb == GIT_CONFIG_LIST || ask->verb == GIT_CONFIG_EDIT ? 0
              : ask->verb == GIT_CONFIG_SET || ask->verb == GIT_CONFIG_RENAME ? 2 : 1;
    int status = git_config_words (ask, words, words);
    if (status) return status;
    if (ask->verb == GIT_CONFIG_SET) {
        if (ask->append && ask->pattern) return git_fatal ("--append cannot be used with --value=<pattern>");
        if (ask->fixed && !ask->pattern)
            return git_fatal ("--fixed-value only applies with --value=<pattern>");
    } else if (ask->fixed && !ask->pattern)
        return git_fatal ("--fixed-value only applies with 'value-pattern'");
    if (ask->fallback && (ask->all || ask->url))
        return git_fatal ("--default= cannot be used with --all or --url=");
    if (ask->url && (ask->all || ask->regexp || ask->pattern))
        return git_fatal ("--url= cannot be used with --all, --regexp or --value");
    return 0;
}

static int
git_config_run (git_context *ctx, struct git_config_ask *ask)
{
    int status;
    switch (ask->verb) {
    case GIT_CONFIG_SET:
        return git_config_change (ask, ask->append ? BGIT_CONFIG_ADD
                                       : ask->all ? BGIT_CONFIG_SET_ALL : BGIT_CONFIG_SET);
    case GIT_CONFIG_REPLACE_ALL: return git_config_change (ask, BGIT_CONFIG_SET_ALL);
    case GIT_CONFIG_ADD: return git_config_change (ask, BGIT_CONFIG_ADD);
    case GIT_CONFIG_UNSET:
        return git_config_change (ask, ask->all ? BGIT_CONFIG_UNSET_ALL : BGIT_CONFIG_UNSET);
    case GIT_CONFIG_UNSET_ALL: return git_config_change (ask, BGIT_CONFIG_UNSET_ALL);
    case GIT_CONFIG_RENAME: case GIT_CONFIG_REMOVE: return git_config_section (ask);
    case GIT_CONFIG_EDIT: return git_config_edit (ctx, ask);
    default: break;
    }
    if ((status = git_config_read (ctx, ask))) return status;
    if (ask->url) return git_config_for_url (ask, ask->words[0], ask->url);
    switch (ask->verb) {
    case GIT_CONFIG_LIST: return git_config_list (ask);
    case GIT_CONFIG_GET_ALL: return git_config_get (ask, 1);
    case GIT_CONFIG_GET_REGEXP:
        ask->regexp = ask->show_names = 1;
        return git_config_get (ask, 1);
    case GIT_CONFIG_GET_URLMATCH: return git_config_for_url (ask, ask->words[0], ask->words[1]);
    case GIT_CONFIG_GET_COLOR: return git_config_get_color (ask);
    case GIT_CONFIG_GET_COLORBOOL: return git_config_get_colorbool (ask);
    default: return git_config_get (ask, ask->all);
    }
}

static int
git_cmd_config (git_context *ctx, WORD_LIST *args)
{
    static const struct { const char *name; enum git_config_verb verb; } verbs[] = {
        { "list", GIT_CONFIG_LIST }, { "get", GIT_CONFIG_GET }, { "set", GIT_CONFIG_SET },
        { "unset", GIT_CONFIG_UNSET }, { "rename-section", GIT_CONFIG_RENAME },
        { "remove-section", GIT_CONFIG_REMOVE }, { "edit", GIT_CONFIG_EDIT } };
    struct git_config_ask ask;
    memset (&ask, 0, sizeof ask);
    ask.includes = -1;
    for (size_t i = 0; args && i < sizeof verbs / sizeof *verbs; i++)
        if (!strcmp (args->word->word, verbs[i].name)) {
            ask.verb = verbs[i].verb;
            ask.said = verbs[i].name;
            ask.new_form = 1;
        }
    int status = git_config_options (&ask, ask.new_form ? args->next : args);
    if (status) return status;
    if (!ask.verb) {
        ask.verb = ask.n_words == 1 ? GIT_CONFIG_GET
                 : ask.n_words == 2 || ask.n_words == 3 ? GIT_CONFIG_SET : GIT_CONFIG_NOTHING;
        if (!ask.verb) return git_config_error (GIT_EXIT_USAGE, "no action specified");
    }
    status = ask.new_form ? git_config_new_check (&ask) : git_config_old_check (&ask);
    if (!status) status = git_config_place (&ask);
    if (!status) status = git_config_run (ctx, &ask);
    bgit_config_release (&ask.cfg);
    if (ask.have_repo) bgit_repo_release (&ask.repo);
    return status;
}
