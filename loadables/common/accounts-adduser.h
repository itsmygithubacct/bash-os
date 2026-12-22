/* SPDX-License-Identifier: MIT */
/* adduser, addgroup, deluser and delgroup; a part of useradd.c. They choose
   numbers and groups by /etc/adduser.conf and /etc/deluser.conf and let
   useradd, groupadd and the others change the files, each in a process of its
   own. */
#ifndef BASHOS_ACCOUNTS_ADDUSER_H
#define BASHOS_ACCOUNTS_ADDUSER_H

#include <ftw.h>
#include <regex.h>

enum { AU_TRACE, AU_DEBUG, AU_INFO, AU_WARN, AU_ERR, AU_FATAL };
static const char *const au_levels[] = { "trace", "debug", "info", "warn", "err", "fatal" };
static int au_out = AU_WARN, au_err = AU_WARN;

static void au_say (int, const char *, ...) __attribute__ ((format (printf, 2, 3)));
static void
au_say (int level, const char *format, ...)
{
    FILE *to = level >= au_err ? stderr : level >= au_out ? stdout : NULL;
    va_list ap;
    if (!to)
        return;
    fflush (stdout);
    fprintf (to, "%s: ", au_levels[level]);
    va_start (ap, format);
    vfprintf (to, format, ap);
    va_end (ap);
    putc ('\n', to);
    fflush (to);
}
#define au_die(status, ...) do { au_say (AU_FATAL, __VA_ARGS__); ac_exit (status); } while (0)

/* ---- settings ---- */

static struct { const char *name, *value; } au_conf[] = {
    { "STDOUTMSGLEVEL", "warn" }, { "STDERRMSGLEVEL", "warn" }, { "LOGMSGLEVEL", "info" },
    { "ADD_EXTRA_GROUPS", "0" }, { "EXTRA_GROUPS", "users" }, { "DHOME", "/home" }, { "DSHELL", "/bin/bash" },
    { "DIR_MODE", "0700" }, { "SYS_DIR_MODE", "0755" }, { "FIRST_SYSTEM_UID", "100" }, { "LAST_SYSTEM_UID", "999" },
    { "FIRST_SYSTEM_GID", "100" }, { "LAST_SYSTEM_GID", "999" }, { "FIRST_UID", "1000" }, { "LAST_UID", "59999" },
    { "FIRST_GID", "1000" }, { "LAST_GID", "59999" }, { "GROUPHOMES", "no" }, { "LETTERHOMES", "no" },
    { "NAME_REGEX", "^[a-zA-Z][a-zA-Z0-9_-]*\\$?$" }, { "SYS_NAME_REGEX", "^[a-zA-Z_][a-zA-Z0-9_-]*\\$?$" },
    { "QUOTAUSER", "" }, { "SETGID_HOME", "no" }, { "SKEL", "/etc/skel" },
    { "SKEL_IGNORE_REGEX", "\\.(dpkg|ucf)-(old|new|dist)$" }, { "USERGROUPS", "yes" }, { "USERS_GID", NULL },
    { "USERS_GROUP", NULL }, { "UID_POOL", "" }, { "GID_POOL", "" }, { "RESERVE_UID_POOL", "yes" },
    { "RESERVE_GID_POOL", "yes" }, { "REMOVE_HOME", "0" }, { "REMOVE_ALL_FILES", "0" }, { "BACKUP", "0" },
    { "BACKUP_TO", "." }, { "BACKUP_SUFFIX", ".gz" }, { "ONLY_IF_EMPTY", "0" },
    { "EXCLUDE_FSTYPES", "(proc|sysfs|usbfs|devtmpfs|devpts|afs)" },
    { "NO_DEL_PATHS", "^/bin$ ^/boot$ ^/dev$ ^/etc$ ^/initrd ^/lib ^/lost+found$ ^/media$ ^/mnt$ ^/opt$ ^/proc$ "
                      "^/root$ ^/run$ ^/sbin$ ^/srv$ ^/sys$ ^/tmp$ ^/usr$ ^/var$ ^/vmlinu" }
};
#define AU_CONF (sizeof au_conf / sizeof *au_conf)

static const char *
au_get (const char *name)
{
    for (size_t i = 0; i < AU_CONF; i++)
        if (!strcasecmp (au_conf[i].name, name))
            return au_conf[i].value;
    return NULL;
}

static void
au_put (const char *name, const char *value)
{
    for (size_t i = 0; i < AU_CONF; i++)
        if (!strcasecmp (au_conf[i].name, name))
            au_conf[i].value = value;
}

static int au_yes (const char *name) { return !strcmp (au_get (name), "yes"); }

static void
au_read (const char *path)
{
    char *line = NULL;
    size_t size = 0;
    FILE *in = fopen (path, "re");
    if (!in && errno == ENOENT) {
        au_say (AU_WARN, "`%s' does not exist. Using defaults.", path);
        return;
    }
    if (!in)
        au_die (72, "cannot open configuration file %s: `%s'\n", path, strerror (errno));
    for (int number = 1; getline (&line, &size, in) >= 0; number++) {
        char *name = line + strspn (line, " \t"), *end, *value, *last;
        line[strcspn (line, "\n")] = 0;
        if (!*name || *name == '#')
            continue;
        end = name + strspn (name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-");
        value = end + strspn (end, " \t");
        if (end == name || *value != '=') {
            au_say (AU_WARN, "Couldn't parse `%s', line %d.", path, number);
            continue;
        }
        *end = 0;
        value += 1 + strspn (value + 1, " \t");
        for (last = value + strlen (value); last > value && (last[-1] == ' ' || last[-1] == '\t');)
            *--last = 0;
        if (last > value + 1 && *value == '"' && last[-1] == '"') {
            *--last = 0;
            value++;
        }
        size_t i = 0;
        while (i < AU_CONF && strcasecmp (au_conf[i].name, name))
            i++;
        if (i == AU_CONF) {
            au_say (AU_WARN, "Unknown variable `%s' at `%s', line %d.", name, path, number);
            continue;
        }
        /* In a regular expression of the file a dollar sign may be quoted. */
        char *copy = ac_text ("%s", value), *to = copy;
        for (const char *p = value; *p; p++)
            if (p[0] != '\\' || p[1] != '$' || strcmp (au_conf[i].name, "NO_DEL_PATHS"))
                *to++ = *p;
        *to = 0;
        au_conf[i].value = copy;
    }
    free (line);
    fclose (in);
}

static int
au_match (const char *pattern, const char *text)
{
    regex_t r;
    if (regcomp (&r, pattern, REG_EXTENDED | REG_NOSUB))
        return 0;
    int found = regexec (&r, text, 0, NULL, 0) == 0;
    regfree (&r);
    return found;
}

/* ---- other commands ---- */

/* Run one of the commands of this file, or with RUN NULL a command line of
   the shell. TITLE is how a failure names it. */
static int
au_run (void (*run) (WORD_LIST *), const char *title, char *const *argv)
{
    int status;
    au_say (AU_DEBUG, "executing systemcall: %s", title);
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid < 0)
        au_die (84, "fork: %s", strerror (errno));
    if (!pid) {
        WORD_LIST *words = NULL;
        if (run) {
            ac_prog = argv[0];
            this_command_name = (char *) argv[0];
            for (int i = 1; argv[i]; i++)
                words = make_word_list (make_word (argv[i]), words);
            ac_forget ();
            run (REVERSE_LIST (words, WORD_LIST *));
            ac_exit (0);
        }
        char *line = savestring ("");
        for (int i = 0; argv[i]; i++) {
            char *quoted = sh_single_quote (argv[i]);
            line = savestring (ac_text ("%s%s ", line, quoted));
        }
        subshell_environment |= SUBSHELL_FORK;
        signal (SIGPIPE, SIG_DFL);
        status = parse_and_execute (line, argv[0], SEVAL_NOHIST);
        fflush (stdout);
        _exit (status);
    }
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    return WIFEXITED (status) ? WEXITSTATUS (status) : 128 + WTERMSIG (status);
}

/* The words of a command as a message shows them. */
static char *
au_title (const char *path, char *const *argv)
{
    char *text = ac_text ("%s", path);
    for (int i = 1; argv[i]; i++)
        text = ac_text ("%s %s", text, argv[i]);
    return text;
}

static void
au_must (void (*run) (WORD_LIST *), const char *path, char *const *argv)
{
    char *title = au_title (path, argv);
    int status = au_run (run, title, argv);
    if (status > 128)
        au_die (83, "`%s' exited from signal %d. Exiting.", title, status - 128);
    if (status)
        au_die (status == 19 ? 33 : 82, "`%s' returned error code %d. Exiting.", title, status);
}

static void
au_reload (void)
{
    ac_forget ();
    ac_peek (AC_PASSWD);
    ac_peek (AC_GROUP);
}

/* ---- names and numbers ---- */

enum { AU_WEAK = 1, AU_ANY = 2 };

static void
au_check_name (const char *name, int system, int weak)
{
    const char *setting = system ? "SYS_NAME_REGEX" : "NAME_REGEX";
    size_t n = strlen (name);
    if (n > 32) {
        au_say (AU_ERR, "Usernames must be no more than 32 bytes in length.");
        ac_exit (31);
    }
    if (strspn (name + (*name == '-'), "0123456789") == n - (*name == '-') && n > (size_t) (*name == '-')) {
        au_say (AU_ERR, "To avoid ambiguity with numerical UIDs, usernames which\n"
                        "            resemble numbers or negative numbers are not allowed.");
        ac_exit (31);
    }
    if (!strcmp (name, ".") || !strcmp (name, "..")) {
        au_say (AU_ERR, "Usernames must not be a single or a double period.");
        ac_exit (31);
    }
    if (strchr ("-+~", *name) || strpbrk (name, ":,/ \t\n\r\f\v")) {
        au_say (AU_ERR, "To avoid problems, the username must not start with a\n"
                        "            dash, plus sign, or tilde, and it must not contain any of the\n"
                        "            following: colon, comma, slash, or any whitespace characters\n"
                        "            including spaces, tabs, and newlines.");
        ac_exit (31);
    }
    if (weak & AU_ANY)
        return;
    if (!au_match ("^[A-Za-z0-9_.][A-Za-z0-9@_.-]*\\$?$", name)) {
        au_say (AU_ERR, "To avoid problems, the username should consist only of\n"
                        "            letters, digits, underscores, periods, at signs and dashes, and\n"
                        "            not start with a dash (as defined by IEEE Std 1003.1-2001). For\n"
                        "            compatibility with Samba machine accounts, $ is also supported\n"
                        "            at the end of the username.  (Use the `--allow-all-names' option\n"
                        "            to bypass this restriction.)");
        ac_exit (31);
    }
    if (!(weak & AU_WEAK) && !au_match (au_get (setting), name)) {
        au_say (AU_ERR, "Please enter a username matching the regular expression\n"
                        "            configured via the %s configuration variable.  Use the\n"
                        "            `--allow-bad-names' option to relax this check or reconfigure\n"
                        "            %s in configuration.", setting, setting);
        ac_exit (31);
    }
}

typedef struct { char *name, *f[5]; unsigned long id; } au_pooled;
static struct { au_pooled *e; size_t n; } au_pool[2];

static void
au_read_pool (int kind, const char *path)
{
    char *line = NULL;
    size_t size = 0;
    FILE *in = fopen (path, "re");
    if (!in)
        au_die (73, "cannot open pool file %s: %s", path, strerror (errno));
    for (int number = 1; getline (&line, &size, in) >= 0; number++) {
        au_pooled p = { 0 };
        int k = 0;
        line[strcspn (line, "\n")] = 0;
        if (!*line || *line == '#')
            continue;
        char *copy = ac_text ("%s", line);
        for (int i = 0; i < 5; i++)
            p.f[i] = "";
        p.f[k++] = copy;
        for (char *c = copy; *c; c++)
            if (*c == ':') {
                *c = 0;
                if (k < 5)
                    p.f[k++] = c + 1;
            }
        p.name = p.f[0];
        if (!ac_number (p.f[1], &p.id))
            au_die (74, "cannot parse pool file %s, line %d", path, number);
        au_pool[kind].e = realloc (au_pool[kind].e, (au_pool[kind].n + 1) * sizeof p);
        if (!au_pool[kind].e)
            au_die (84, "%s", strerror (ENOMEM));
        au_pool[kind].e[au_pool[kind].n++] = p;
    }
    free (line);
    fclose (in);
}

static void
au_load_pool (int kind)
{
    const char *path = au_get (kind ? "GID_POOL" : "UID_POOL");
    struct stat st;
    if (!*path)
        return;
    if (stat (path, &st) == 0 && S_ISDIR (st.st_mode)) {
        DIR *d = opendir (path);
        struct dirent *entry;
        while (d && (entry = readdir (d))) {
            size_t n = strlen (entry->d_name);
            if (n > 5 && !strcmp (entry->d_name + n - 5, ".conf"))
                au_read_pool (kind, ac_text ("%s/%s", path, entry->d_name));
        }
        if (d)
            closedir (d);
    } else
        au_read_pool (kind, path);
}

static au_pooled *
au_pool_find (int kind, const char *name)
{
    for (size_t i = 0; i < au_pool[kind].n; i++)
        if (!strcmp (au_pool[kind].e[i].name, name))
            return &au_pool[kind].e[i];
    return NULL;
}

static int
au_reserved (int kind, unsigned long id)
{
    if (!au_yes (kind ? "RESERVE_GID_POOL" : "RESERVE_UID_POOL"))
        return 0;
    for (size_t i = 0; i < au_pool[kind].n; i++)
        if (au_pool[kind].e[i].id == id)
            return 1;
    return 0;
}

static unsigned long
au_setting_id (const char *name)
{
    unsigned long id;
    if (!ac_number (au_get (name), &id))
        au_die (52, "%s is not a number: `%s'", name, au_get (name));
    return id;
}

/* The lowest number that no user has, or no group, or with PAIR neither. */
static unsigned long
au_free (int kind, int pair, unsigned long low, unsigned long high)
{
    for (unsigned long id = low; id <= high && id >= low; id++) {
        int user = !kind || pair, group = kind || pair;
        if (user && (ac_find_id (AC_PASSWD, id) || au_reserved (0, id)))
            continue;
        if (group && (ac_find_id (AC_GROUP, id) || au_reserved (1, id)))
            continue;
        return id;
    }
    return AC_NONE;
}

/* ---- options ---- */

enum { AU_ALLOW_ALL = BOS_OPT_FIRST, AU_ALLOW_BAD, AU_COMMENT, AU_CONFIG, AU_DEBUGGING, AU_NO_LOGIN, AU_NO_PASSWORD,
       AU_EXTRA, AU_FIRST_UID, AU_LAST_UID, AU_FIRST_GID, AU_LAST_GID, AU_GID, AU_GROUP, AU_HOME, AU_INGROUP,
       AU_NO_HOME, AU_SHELL, AU_SYSTEM, AU_UID, AU_LEVEL_OUT, AU_LEVEL_ERR, AU_LEVEL_LOG, AU_VERBOSE,
       AU_REMOVE_HOME, AU_REMOVE_ALL, AU_BACKUP, AU_BACKUP_TO, AU_BACKUP_SUFFIX, AU_IF_EMPTY, AU_ROOT_TOO, AU_LAST };

static const struct bos_longopt au_common[] = {
    { "conf", BOS_REQ_ARG, AU_CONFIG }, { "debug", BOS_NO_ARG, AU_DEBUGGING }, { "group", BOS_NO_ARG, AU_GROUP },
    { "help", BOS_NO_ARG, 'h' }, { "quiet", BOS_NO_ARG, 'q' }, { "system", BOS_NO_ARG, AU_SYSTEM },
    { "verbose", BOS_NO_ARG, AU_VERBOSE }, { "version", BOS_NO_ARG, 'v' },
    { "stdoutmsglevel", BOS_REQ_ARG, AU_LEVEL_OUT }, { "stderrmsglevel", BOS_REQ_ARG, AU_LEVEL_ERR },
    { "logmsglevel", BOS_REQ_ARG, AU_LEVEL_LOG }
}, au_adding[] = {
    { "add-extra-groups", BOS_NO_ARG, AU_EXTRA }, { "add_extra_groups", BOS_NO_ARG, AU_EXTRA },
    { "allow-all-names", BOS_NO_ARG, AU_ALLOW_ALL }, { "allow-bad-names", BOS_NO_ARG, AU_ALLOW_BAD },
    { "allow-badname", BOS_NO_ARG, AU_ALLOW_BAD }, { "force-badname", BOS_NO_ARG, AU_ALLOW_BAD },
    { "comment", BOS_REQ_ARG, AU_COMMENT }, { "gecos", BOS_REQ_ARG, AU_COMMENT },
    { "disabled-login", BOS_NO_ARG, AU_NO_LOGIN }, { "disabled-password", BOS_NO_ARG, AU_NO_PASSWORD },
    { "firstuid", BOS_REQ_ARG, AU_FIRST_UID }, { "lastuid", BOS_REQ_ARG, AU_LAST_UID },
    { "firstgid", BOS_REQ_ARG, AU_FIRST_GID }, { "lastgid", BOS_REQ_ARG, AU_LAST_GID },
    { "gid", BOS_REQ_ARG, AU_GID }, { "uid", BOS_REQ_ARG, AU_UID }, { "home", BOS_REQ_ARG, AU_HOME },
    { "ingroup", BOS_REQ_ARG, AU_INGROUP }, { "no-create-home", BOS_NO_ARG, AU_NO_HOME },
    { "shell", BOS_REQ_ARG, AU_SHELL }
}, au_removing[] = {
    { "backup", BOS_NO_ARG, AU_BACKUP }, { "backup-to", BOS_REQ_ARG, AU_BACKUP_TO },
    { "backup-suffix", BOS_REQ_ARG, AU_BACKUP_SUFFIX }, { "only-if-empty", BOS_NO_ARG, AU_IF_EMPTY },
    { "remove-home", BOS_NO_ARG, AU_REMOVE_HOME }, { "remove-all-files", BOS_NO_ARG, AU_REMOVE_ALL },
    { "no-preserve-root", BOS_NO_ARG, AU_ROOT_TOO }
};

typedef struct { const char *arg[AU_LAST]; int set[AU_LAST]; bos_getopt g; } au_options;

static int
au_level (const char *name)
{
    for (int i = 0; i <= AU_FATAL; i++)
        if (!strcasecmp (name, au_levels[i]))
            return i;
    au_die (51, "`%s' is not a level of messages.", name);
}

/* Wrong options are reported in the words of Perl's Getopt::Long. */
static void
au_wrong (const bos_getopt *g, WORD_LIST *list, const struct bos_longopt *longs)
{
    /* The word at fault is the last one that the scan took. */
    const char *word = NULL;
    for (WORD_LIST *l = list; l && l != g->next; l = l->next)
        if (*l->word->word == '-')
            word = l->word->word;
    word = word ? word + 1 + (word[1] == '-') : "";
    char *name = ac_text ("%.*s", (int) strcspn (word, "="), word);
    int found = 0;
    for (const struct bos_longopt *o = longs; o->name; o++)
        found |= !strcmp (o->name, name) && o->has_arg;
    fflush (stdout);
    if (found)
        fprintf (stderr, "Option %s requires an argument\n", name);
    else
        fprintf (stderr, "Unknown option: %s\n", name);
}

static void
au_parse (au_options *o, WORD_LIST *list, int removing)
{
    static struct bos_longopt longs[sizeof au_common / sizeof *au_common + sizeof au_adding / sizeof *au_adding + 1];
    size_t common = sizeof au_common / sizeof *au_common, n = common, confs = 0;
    size_t more = removing ? sizeof au_removing / sizeof *au_removing : sizeof au_adding / sizeof *au_adding;
    const char *conf[16];
    int c;
    memcpy (longs, au_common, sizeof au_common);
    memcpy (longs + n, removing ? au_removing : au_adding, more * sizeof *longs);
    bos_getopt_init (&o->g, ac_prog, "hqv", longs, list);
    o->g.silent = o->g.no_hint = 1;
    while ((c = bos_getopt_next (&o->g)) != -1) {
        unsigned long id;
        const char *arg = o->g.optarg;
        if (c == BOS_OPT_ERROR) {
            au_wrong (&o->g, list, longs);
            bos_gnu_help (ac_prog);
            ac_exit (51);
        }
        if (c == 'h') {
            bos_gnu_help (ac_prog);
            ac_exit (0);
        }
        if (c == 'v') {
            printf ("%s (bash-os), with the options of adduser 3.152\n", ac_prog);
            ac_exit (0);
        }
        if ((c == AU_UID || c == AU_GID || (c >= AU_FIRST_UID && c <= AU_LAST_GID)) && !ac_number (arg, &id)) {
            const char *name = "";
            for (size_t i = common; i < n + more; i++)
                if (longs[i].val == c)
                    name = longs[i].name;
            fflush (stdout);
            fprintf (stderr, "Value \"%s\" invalid for option %s (number expected)\n", arg, name);
            bos_gnu_help (ac_prog);
            ac_exit (51);
        }
        if (c == AU_CONFIG && confs < sizeof conf / sizeof *conf)
            conf[confs++] = arg;
        if (c < AU_LAST) {
            o->set[c] = 1;
            o->arg[c] = arg;
        }
    }
    if (geteuid ())
        au_die (54, removing ? "Only root may remove a user or group from the system."
                             : "Only root may add a user or group to the system.");
    if (!confs) {
        au_read ("/etc/adduser.conf");
        if (removing)
            au_read ("/etc/deluser.conf");
    }
    for (size_t i = 0; i < confs; i++)
        au_read (conf[i]);
    au_out = au_level (au_get ("STDOUTMSGLEVEL"));
    au_err = au_level (au_get ("STDERRMSGLEVEL"));
    if (o->set['q'])
        au_out = AU_WARN;
    if (o->set[AU_VERBOSE])
        au_out = AU_INFO;
    if (o->set[AU_DEBUGGING])
        au_out = AU_DEBUG;
    if (o->set[AU_LEVEL_OUT] && !o->set[AU_VERBOSE] && !o->set[AU_DEBUGGING])
        au_out = au_level (o->arg[AU_LEVEL_OUT]);
    if (o->set[AU_LEVEL_ERR])
        au_err = au_level (o->arg[AU_LEVEL_ERR]);
    /* An empty name counts as none. */
    int kept = 0;
    for (int i = 0; i < o->g.noperands; i++)
        if (*o->g.operands[i])
            o->g.operands[kept++] = o->g.operands[i];
    o->g.noperands = kept;
    if (kept < 1 || kept > 2)
        au_die (51, "Only one or two names allowed.");
    au_reload ();
}

/* ---- adduser and addgroup ---- */

static int
au_is_system (int kind, unsigned long id)
{
    return id >= au_setting_id (kind ? "FIRST_SYSTEM_GID" : "FIRST_SYSTEM_UID")
           && id <= au_setting_id (kind ? "LAST_SYSTEM_GID" : "LAST_SYSTEM_UID");
}

/* Put USER into the group NAME; "is in it already" is only a warning. */
static void
au_join (const char *user, const char *name)
{
    ac_entry *g = ac_find (AC_GROUP, name);
    if (!g) {
        au_say (AU_WARN, "The group `%s' does not exist.", name);
        return;
    }
    if (ac_list_has (g->f[GR_MEMBERS], user)) {
        au_say (AU_WARN, "The user `%s' is already a member of `%s'.", user, name);
        return;
    }
    au_say (AU_INFO, "Adding user `%s' to group `%s' ...", user, name);
    char *members = ac_list_add (g->f[GR_MEMBERS], user);
    au_must (ac_gpasswd, "/bin/gpasswd", (char *[]) { "gpasswd", "-M", members, (char *) name, NULL });
    au_reload ();
}

static void
au_new_group (const char *name, unsigned long gid)
{
    au_must (ac_groupadd, "/sbin/groupadd",
             (char *[]) { "groupadd", "-g", ac_text ("%lu", gid), (char *) name, NULL });
    au_reload ();
}

/* The files of SKEL that SKEL_IGNORE_REGEX names are taken away again. */
static void
au_unwanted (int dir, const char *name)
{
    int fd = openat (dir, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    DIR *d = fd < 0 ? NULL : fdopendir (fd);
    struct dirent *entry;
    while (d && (entry = readdir (d))) {
        struct stat st;
        if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..")
            || fstatat (dirfd (d), entry->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0)
            continue;
        if (S_ISDIR (st.st_mode))
            au_unwanted (dirfd (d), entry->d_name);
        else if (au_match (au_get ("SKEL_IGNORE_REGEX"), entry->d_name))
            unlinkat (dirfd (d), entry->d_name, 0);
    }
    if (d)
        closedir (d);
}

/* Create the home directory; the reason why not in errno. */
static int
au_make_home (const char *home, unsigned long uid, unsigned long gid, int system, int own_group)
{
    long mode = strtol (au_get (system ? "SYS_DIR_MODE" : "DIR_MODE"), NULL, 8);
    if (!system && own_group && au_yes ("SETGID_HOME"))
        mode |= 02000;
    au_say (AU_INFO, "Creating home directory `%s' ...", home);
    if (ac_make_home (home, (mode_t) (mode & 07777), uid, gid) < 0)
        return -1;
    const char *skel = au_get ("SKEL");
    if (system || !*skel)
        return 0;
    au_say (AU_INFO, "Copying files from `%s' ...", skel);
    ac_copy copy = { .uid = uid, .gid = gid, .old_uid = AC_NONE, .old_gid = AC_NONE };
    if (ac_copy_home (skel, home, copy) < 0)
        au_say (AU_WARN, "Couldn't copy the files of `%s': %s", skel, strerror (errno));
    au_unwanted (AT_FDCWD, home);
    return chmod (home, (mode_t) (mode & 07777));
}

/* Ask for the parts of the comment, as chfn does. */
static char *
au_ask_comment (const char *name)
{
    static const char *const parts[] = { "Full Name", "Room Number", "Work Phone", "Home Phone", "Other" };
    char line[256], *text = NULL;
    for (;;) {
        printf ("Changing the user information for %s\nEnter the new value, or press ENTER for the default\n", name);
        text = NULL;
        for (int i = 0; i < 5; i++) {
            printf ("\t%s []: ", parts[i]);
            fflush (stdout);
            if (!fgets (line, sizeof line, stdin))
                *line = 0;
            line[strcspn (line, "\n")] = 0;
            for (char *p = line; *p; p++)
                if (*p == ':' || *p == ',' || iscntrl ((unsigned char) *p))
                    *p = ' ';
            if (i < 4 || *line)
                text = text ? ac_text ("%s,%s", text, line) : ac_text ("%s", line);
        }
        printf ("Is the information correct? [Y/n] ");
        fflush (stdout);
        if (!fgets (line, sizeof line, stdin) || (*line != 'n' && *line != 'N'))
            return text;
    }
}

static void
au_add_group (au_options *o, const char *name, int system)
{
    ac_entry *g = ac_find (AC_GROUP, name);
    unsigned long gid = AC_NONE;
    au_pooled *pooled;
    if (o->set[AU_GID])
        ac_number (o->arg[AU_GID], &gid);
    if (system) {
        if (g && !au_is_system (1, ac_id (g, GR_GID))) {
            au_say (AU_ERR, "The group `%s' already exists and is not a system group. Exiting.", name);
            ac_exit (13);
        }
        if ((g && gid != AC_NONE && ac_id (g, GR_GID) != gid) || (!g && gid != AC_NONE && ac_find_id (AC_GROUP, gid))) {
            au_say (AU_ERR, "The group `%s' already exists, but has a different GID. Exiting.", name);
            ac_exit (13);
        }
        if (g) {
            au_say (AU_INFO, "The group `%s' already exists as a system group.", name);
            return;
        }
    } else {
        if (g)
            au_die (11, "The group `%s' already exists.", name);
        if (gid != AC_NONE && ac_find_id (AC_GROUP, gid))
            au_die (21, "The GID `%lu' is already in use.", gid);
    }
    if (gid == AC_NONE && (pooled = au_pool_find (1, name)) && !ac_find_id (AC_GROUP, pooled->id))
        gid = pooled->id;
    if (gid == AC_NONE) {
        unsigned long low = au_setting_id (system ? "FIRST_SYSTEM_GID" : "FIRST_GID");
        unsigned long high = au_setting_id (system ? "LAST_SYSTEM_GID" : "LAST_GID");
        au_say (AU_INFO, "Selecting GID from range %lu to %lu ...", low, high);
        if ((gid = au_free (1, 0, low, high)) == AC_NONE) {
            au_say (AU_WARN, "No GID is available in the range %lu-%lu (%s - %s).", low, high,
                    system ? "FIRST_SYS_GID" : "FIRST_GID", system ? "LAST_SYS_GID" : "LAST_GID");
            au_say (system ? AU_ERR : AU_FATAL, "The group `%s' was not created.", name);
            ac_exit (22);
        }
    }
    au_say (AU_INFO, "Adding group `%s' (GID %lu) ...", name, gid);
    au_new_group (name, gid);
}

static void
au_add_user (au_options *o, const char *name, int system)
{
    ac_entry *u = ac_find (AC_PASSWD, name), *g = NULL;
    unsigned long uid = AC_NONE, gid = AC_NONE;
    const char *shell = o->arg[AU_SHELL], *home = o->arg[AU_HOME], *comment = o->arg[AU_COMMENT];
    const char *users = au_get ("USERS_GROUP"), *users_gid = au_get ("USERS_GID");
    struct stat st;

    if (o->set[AU_UID])
        ac_number (o->arg[AU_UID], &uid);
    if (system && u && !au_is_system (0, ac_id (u, PW_UID)))
        au_die (13, "The user `%s' already exists, but is not a system user. Exiting.", name);
    if (system && ((u && uid != AC_NONE && ac_id (u, PW_UID) != uid) || (!u && uid != AC_NONE && ac_find_id (AC_PASSWD, uid))))
        au_die (13, "The user `%s' already exists with a different UID. Exiting.", name);
    if (system && u) {
        au_say (AU_INFO, "The system user `%s' already exists. Exiting.\n", name);
        return;
    }
    if (!system && u)
        au_die (11, "The user `%s' already exists.", name);
    if (comment && strpbrk (comment, ":\n"))
        au_die (51, "The comment must not contain a colon or a new line.");

    au_pooled *pooled = system ? NULL : au_pool_find (0, name);
    if (pooled) {
        if (uid == AC_NONE)
            uid = pooled->id;
        if (!comment && *pooled->f[2])
            comment = pooled->f[2];
        if (!home && *pooled->f[3])
            home = pooled->f[3];
        if (!shell && *pooled->f[4])
            shell = pooled->f[4];
    }
    if (!system && users_gid && *users_gid && users) {
        au_say (AU_WARN, "USERS_GID and USERS_GROUP both given in configuration. This is an error.");
        au_die (52, "The user `%s' was not created.", name);
    }
    if (!users && !(users_gid && *users_gid))
        users = "users";
    ac_entry *common = users && *users ? ac_find (AC_GROUP, users) : NULL;
    if (!common && users_gid && *users_gid && strcmp (users_gid, "-1")) {
        unsigned long id;
        common = ac_number (users_gid, &id) ? ac_find_id (AC_GROUP, id) : NULL;
    }
    char *supplemental = common ? ac_text ("%s", common->f[GR_NAME]) : NULL;

    /* The primary group: a named one, one of the same name, or the common one. */
    int own = system ? o->set[AU_GROUP] : !o->set[AU_INGROUP] && !o->set[AU_GID] && au_yes ("USERGROUPS");
    if (o->set[AU_INGROUP]) {
        if (!(g = ac_find (AC_GROUP, o->arg[AU_INGROUP])))
            au_die (12, "The group `%s' does not exist.", o->arg[AU_INGROUP]);
    } else if (o->set[AU_GID]) {
        ac_number (o->arg[AU_GID], &gid);
        if (!(g = ac_find_id (AC_GROUP, gid)))
            au_die (12, "No group with GID %lu found.", gid);
    } else if (system && !own) {
        if (!(g = ac_find_id (AC_GROUP, 65534)))
            au_die (12, "No group with GID %d found.", 65534);
    } else if (!own) {
        if (!(g = common))
            au_die (43, "No primary group for the user `%s'.", name);
        supplemental = NULL;
    }
    if (g)
        gid = ac_id (g, GR_GID);
    char *group = g ? ac_text ("%s", g->f[GR_NAME]) : ac_text ("%s", name);

    if (system) {
        if (uid == AC_NONE) {
            unsigned long low = au_setting_id ("FIRST_SYSTEM_UID"), high = au_setting_id ("LAST_SYSTEM_UID");
            au_say (AU_INFO, "Selecting UID from range %lu to %lu ...\n", low, high);
            if ((uid = au_free (0, 0, low, high)) == AC_NONE) {
                au_say (AU_WARN, "No UID is available in the range %lu-%lu (%s - %s).", low, high, "FIRST_SYS_UID", "LAST_SYS_UID");
                au_die (22, "The user `%s' was not created.", name);
            }
        }
        if (own) {
            unsigned long low = au_setting_id ("FIRST_SYSTEM_GID"), high = au_setting_id ("LAST_SYSTEM_GID");
            au_say (AU_INFO, "Selecting GID from range %lu to %lu ...", low, high);
            if ((g = ac_find (AC_GROUP, name)))
                gid = ac_id (g, GR_GID);
            else if ((gid = au_free (1, 0, low, high)) == AC_NONE) {
                au_say (AU_WARN, "No GID is available in the range %lu-%lu (%s - %s).", low, high, "FIRST_SYS_GID", "LAST_SYS_GID");
                au_die (22, "The user `%s' was not created.", name);
            }
        }
        au_say (AU_INFO, "Adding system user `%s' (UID %lu) ...", name, uid);
        if (own && !g) {
            au_say (AU_INFO, "Adding new group `%s' (GID %lu) ...", name, gid);
            au_new_group (name, gid);
        }
        if (home && strcmp (home, "/nonexistent")) {
            if (stat (home, &st) == 0)
                au_say (AU_INFO, "The home dir %s you specified already exists.\n", home);
            else if (o->set[AU_NO_HOME])
                au_say (AU_INFO, "The home dir %s you specified can't be accessed: %s\n", home, strerror (errno));
        }
        if (!home)
            home = "/nonexistent";
        if (!shell)
            shell = "/usr/sbin/nologin";
        au_say (AU_INFO, "Adding new user `%s' (UID %lu) with group `%s' ...", name, uid, group);
    } else {
        if (uid != AC_NONE && own && ac_find_id (AC_GROUP, uid))
            au_die (21, "The GID %lu is already in use.", uid);
        au_say (AU_INFO, "Adding user `%s' ...", name);
        if (uid == AC_NONE) {
            int alone = o->set[AU_INGROUP];
            unsigned long low = au_setting_id ("FIRST_UID"), high = au_setting_id ("LAST_UID");
            au_say (AU_INFO, "Selecting %s from range %lu to %lu ...%s", alone ? "UID" : "UID/GID", low, high, alone ? "\n" : "");
            if ((uid = au_free (0, own, low, high)) == AC_NONE) {
                au_say (AU_WARN, "No UID/GID pair is available in the range %lu-%lu (FIRST_UID - LAST_UID).", low, high);
                au_die (22, "The user `%s' was not created.", name);
            }
        }
        if (own) {
            if (ac_find (AC_GROUP, name))
                au_die (11, "The group `%s' already exists.", name);
            gid = uid;
            au_say (AU_INFO, "Adding new group `%s' (%lu) ...", name, gid);
            au_new_group (name, gid);
        }
        if (!home) {
            const char *base = au_get ("DHOME");
            if (au_yes ("GROUPHOMES"))
                base = ac_text ("%s/%s", base, group);
            if (au_yes ("LETTERHOMES"))
                base = ac_text ("%s/%c", base, *name);
            home = ac_text ("%s/%s", base, name);
        }
        if (!shell)
            shell = o->set[AU_NO_LOGIN] ? "/usr/sbin/nologin" : au_get ("DSHELL");
        au_say (AU_INFO, "Adding new user `%s' (%lu) with group `%s (%lu)' ...", name, uid, group, gid);
    }
    char *id = ac_text ("%lu", uid), *primary = ac_text ("%lu", gid);
    if (system)
        au_must (ac_useradd, "/sbin/useradd",
                 (char *[]) { "useradd", "-r", "-K", "SYS_UID_MIN=0", "-d", (char *) home, "-g", primary, "-s", (char *) shell,
                              "-u", id, (char *) name, NULL });
    else
        au_must (ac_useradd, "/sbin/useradd",
                 (char *[]) { "useradd", "-d", (char *) home, "-g", primary, "-s", (char *) shell, "-u", id, (char *) name, NULL });

    int there = 0, foreign = 0;
    if (!strcmp (home, "/nonexistent"))
        au_say (AU_INFO, "Not creating `%s'.", home);
    else if (o->set[AU_NO_HOME])
        au_say (AU_INFO, "Not creating home directory `%s' as requested.", home);
    else if (stat (home, &st) == 0) {
        there = 1;
        foreign = st.st_uid != uid || st.st_gid != gid;
    } else if (au_make_home (home, uid, gid, system, own) < 0) {
        /* Take back what was made. */
        au_say (AU_ERR, "Couldn't create home directory `%s': %s.", home, strerror (errno));
        au_run (ac_userdel, "/sbin/userdel", (char *[]) { "userdel", (char *) name, NULL });
        au_reload ();
        if (own && (g = ac_find (AC_GROUP, name)) && !*g->f[GR_MEMBERS] && ac_id (g, GR_GID) == gid)
            au_run (ac_groupdel, "/sbin/groupdel", (char *[]) { "groupdel", (char *) name, NULL });
        ac_exit (61);
    }
    if (!system && !o->set[AU_NO_PASSWORD] && !o->set[AU_NO_LOGIN])
        for (;;) {
            char *argv[] = { "passwd", (char *) name, NULL }, line[64];
            int status = au_run (NULL, "/bin/passwd", argv);
            if (!status)
                break;
            au_say (AU_WARN, "`/bin/passwd %s' failed with status %d. Continuing.", name, status);
            au_say (AU_WARN, "wrong password given or password retyped incorrectly");
            printf ("Try again? [y/N] ");
            fflush (stdout);
            if (!fgets (line, sizeof line, stdin) || (*line != 'y' && *line != 'Y'))
                break;
        }
    if (!comment && !system)
        comment = au_ask_comment (name);
    if (comment)
        au_must (ac_usermod, "/sbin/usermod", (char *[]) { "usermod", "-c", (char *) comment, (char *) name, NULL });
    au_reload ();
    if (!system) {
        char *list = supplemental, *word, *copy, *save = NULL;
        if (o->set[AU_EXTRA] || strcmp (au_get ("ADD_EXTRA_GROUPS"), "0")) {
            copy = ac_text ("%s", au_get ("EXTRA_GROUPS"));
            for (word = strtok_r (copy, " \t", &save); word; word = strtok_r (NULL, " \t", &save))
                list = list ? ac_text ("%s, %s", list, word) : ac_text ("%s", word);
        }
        if (list) {
            au_say (AU_INFO, "Adding new user `%s' to supplemental / extra groups `%s' ...", name, list);
            copy = ac_text ("%s", list);
            for (word = strtok_r (copy, ", ", &save); word; word = strtok_r (NULL, ", ", &save))
                au_join (name, word);
        }
        if (*au_get ("QUOTAUSER")) {
            au_say (AU_INFO, "Setting quota for user `%s' to values of user `%s' ...", name, au_get ("QUOTAUSER"));
            au_run (NULL, "/usr/sbin/edquota",
                    (char *[]) { "edquota", "-p", (char *) au_get ("QUOTAUSER"), (char *) name, NULL });
        }
        if (there)
            au_say (AU_WARN, "The home directory `%s' already exists.  Not touching this directory.", home);
        if (foreign)
            au_say (AU_WARN, "Warning: The home directory `%s' does not belong to the user you are currently creating.", home);
    }
    if (access ("/usr/local/sbin/adduser.local", X_OK) == 0)
        au_must (NULL, "/usr/local/sbin/adduser.local",
                 (char *[]) { "/usr/local/sbin/adduser.local", (char *) name, id, primary, (char *) home, NULL });
}

static void
ac_adduser (WORD_LIST *list)
{
    static au_options o;
    int is_group = !strcmp (ac_prog, "addgroup");
    au_parse (&o, list, 0);
    const char *name = o.g.operands[0];
    if (o.g.noperands == 2) {
        const char *group = o.g.operands[1];
        if (is_group)
            au_die (51, "addgroup with two arguments is an unspecified operation.");
        if (!ac_find (AC_PASSWD, name))
            au_die (12, "The user `%s' does not exist.", name);
        if (!ac_find (AC_GROUP, group))
            au_die (12, "The group `%s' does not exist.", group);
        au_join (name, group);
        return;
    }
    int system = o.set[AU_SYSTEM];
    is_group |= o.set[AU_GROUP] && !system;
    if (o.set[AU_GROUP] + o.set[AU_INGROUP] + o.set[AU_GID] > 1 && !is_group)
        au_die (53, "The --group, --ingroup, and --gid options are mutually exclusive.");
    if (o.set[AU_HOME] && *o.arg[AU_HOME] != '/')
        au_die (32, "The home dir must be an absolute path.");
    static const struct { int option; const char *setting[2]; } ranges[] = {
        { AU_FIRST_UID, { "FIRST_UID", "FIRST_SYSTEM_UID" } }, { AU_LAST_UID, { "LAST_UID", "LAST_SYSTEM_UID" } },
        { AU_FIRST_GID, { "FIRST_GID", "FIRST_SYSTEM_GID" } }, { AU_LAST_GID, { "LAST_GID", "LAST_SYSTEM_GID" } }
    };
    for (int i = 0; i < 4; i++)
        if (o.set[ranges[i].option])
            au_put (ranges[i].setting[system], o.arg[ranges[i].option]);
    au_load_pool (0);
    au_load_pool (1);
    au_check_name (name, system, (o.set[AU_ALLOW_BAD] ? AU_WEAK : 0) | (o.set[AU_ALLOW_ALL] ? AU_ANY : 0));
    if (is_group)
        au_add_group (&o, name, system);
    else
        au_add_user (&o, name, system);
}

/* ---- deluser and delgroup ---- */

static struct { char **path; size_t n, cap; } au_files;
static unsigned long au_owner;
static char **au_kept, **au_skipped;

static int
au_is_kept (const char *path)
{
    for (char **p = au_kept; p && *p; p++)
        if (au_match (*p, path)) {
            au_say (AU_WARN, "Not backing up/removing `%s', it matches %s.", path, *p);
            return 1;
        }
    return 0;
}

static void
au_remember (const char *path)
{
    if (au_files.n == au_files.cap) {
        au_files.cap = au_files.cap * 2 + 64;
        if (!(au_files.path = realloc (au_files.path, au_files.cap * sizeof *au_files.path)))
            au_die (84, "%s", strerror (ENOMEM));
    }
    if (!(au_files.path[au_files.n++] = strdup (path)))
        au_die (84, "%s", strerror (ENOMEM));
}

static int
au_home_file (const char *path, const struct stat *st, int type, struct FTW *ftw)
{
    (void) st, (void) type, (void) ftw;
    if (!au_is_kept (path))
        au_remember (path);
    return 0;
}

/* Go through PATH and all below it, except the skipped trees, and remember what
   belongs to the owner. A folder is read to its end and closed before the next
   one is opened. Symbolic links are not followed. */
static void
au_any_file (const char *path)
{
    struct stat st;
    char **names = NULL;
    size_t n = 0, room = 0;
    if (lstat (path, &st) < 0)
        return;
    for (char **p = au_skipped; S_ISDIR (st.st_mode) && p && *p; p++)
        if (!strcmp (*p, path))
            return;
    if (st.st_uid == au_owner && !au_is_kept (path))
        au_remember (path);
    DIR *d = S_ISDIR (st.st_mode) ? opendir (path) : NULL;
    if (!d)
        return;
    for (struct dirent *e; (e = readdir (d));) {
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, ".."))
            continue;
        if (n == room && !(names = realloc (names, (room = room ? room * 2 : 16) * sizeof *names)))
            au_die (84, "%s", strerror (ENOMEM));
        names[n++] = ac_text ("%s/%s", strcmp (path, "/") ? path : "", e->d_name);
    }
    closedir (d);
    for (size_t k = 0; k < n; k++) {
        au_any_file (names[k]);
        free (names[k]);
    }
    free (names);
}

static int
au_deepest_first (const void *a, const void *b)
{
    return -strcmp (*(char *const *) a, *(char *const *) b);
}

/* Remove PATH, which has no links in it: one that the user has put into the
   place of a folder meanwhile is not followed. */
static int
au_remove (const char *path)
{
    char *copy = ac_text ("%s", path), *name = copy + 1, *slash;
    int dir = open ("/", O_PATH | O_DIRECTORY | O_CLOEXEC), status;
    while (dir >= 0 && (slash = strchr (name, '/'))) {
        *slash = 0;
        int next = openat (dir, name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int error = errno;
        close (dir);
        errno = error;
        dir = next;
        name = slash + 1;
    }
    if (dir < 0)
        return -1;
    status = unlinkat (dir, name, 0);
    if (status < 0 && (errno == EISDIR || errno == EPERM)) {
        int error = errno;
        status = unlinkat (dir, name, AT_REMOVEDIR);
        if (status < 0 && errno == ENOTDIR)
            errno = error;
    }
    int error = errno;
    close (dir);
    errno = error;
    return status;
}

/* The mounts of the kinds that EXCLUDE_FSTYPES names. */
static void
au_find_skipped (void)
{
    char *line = NULL, path[PATH_MAX], kind[64];
    size_t size = 0, n = 0;
    FILE *in = fopen ("/proc/self/mounts", "re");
    au_skipped = calloc (1, sizeof *au_skipped);
    while (in && au_skipped && getline (&line, &size, in) >= 0)
        if (sscanf (line, "%*s %4095s %63s", path, kind) == 2 && au_match (au_get ("EXCLUDE_FSTYPES"), kind)) {
            char **more = realloc (au_skipped, (n + 2) * sizeof *more);
            if (!more)
                break;
            au_skipped = more;
            au_skipped[n++] = ac_text ("%s", path);
            au_skipped[n] = NULL;
        }
    free (line);
    if (in)
        fclose (in);
}

static void
au_back_up (const char *name)
{
    const char *to = au_get ("BACKUP_TO"), *suffix = au_get ("BACKUP_SUFFIX");
    char *archive = ac_text ("%s/%s.tar%s%s", to, name, *suffix && *suffix != '.' ? "." : "", suffix);
    char listed[] = "/tmp/deluser.XXXXXX";
    int fd = mkostemp (listed, O_CLOEXEC);
    FILE *out = fd < 0 ? NULL : fdopen (fd, "w");
    size_t count = 0;
    if (!out)
        au_die (84, "%s: %s", listed, strerror (errno));
    for (size_t i = au_files.n; i-- > 0;) {
        struct stat st;
        if (lstat (au_files.path[i], &st) == 0 && !S_ISDIR (st.st_mode) && !S_ISSOCK (st.st_mode)) {
            fprintf (out, "%s%c", au_files.path[i] + 1, 0);
            count++;
        }
    }
    au_say (AU_INFO, "Backing up %zu files to be removed to %s ...", count, to);
    int bad = fclose (out);
    /* An older archive is not written to: it could be a link. */
    if (unlink (archive) < 0 && errno != ENOENT)
        bad = 1;
    int status = bad ? 1 : au_run (NULL, "/bin/tar",
                                   (char *[]) { "tar", "-C", "/", "--auto-compress", "--null", "--no-recursion", "-cf", archive, "-T", listed, NULL });
    unlink (listed);
    if (status)
        au_die (82, "`/bin/tar' returned error code %d. Exiting.", status);
}

static void
au_remove_files (const char *name, const char *home, int all)
{
    char *patterns = ac_text ("%s", au_get ("NO_DEL_PATHS")), *save = NULL;
    size_t n = 0;
    struct stat st;
    if (!(au_kept = calloc (strlen (patterns) / 2 + 2, sizeof *au_kept)))
        au_die (84, "%s", strerror (ENOMEM));
    for (char *word = strtok_r (patterns, " \t", &save); word; word = strtok_r (NULL, " \t", &save))
        au_kept[n++] = word;
    au_say (AU_INFO, "Looking for files to backup/remove ...");
    if (all) {
        au_find_skipped ();
        au_any_file ("/");
    } else {
        /* A home that is no directory of its own is left alone. */
        char *real = realpath (home, NULL), *mail = realpath ("/var/mail", NULL);
        if (real && *home == '/' && strcmp (real, "/") && lstat (home, &st) == 0 && S_ISDIR (st.st_mode)
            && !au_is_kept (home) && !au_is_kept (real))
            nftw (real, au_home_file, 64, FTW_PHYS);
        else if (*home == '/' && strcmp (home, "/") && lstat (home, &st) == 0 && S_ISLNK (st.st_mode) && !au_is_kept (home)) {
            /* Only the link goes away, not what it points to. */
            char *parent = ac_text ("%s", home), *base = strrchr (parent, '/');
            *base++ = 0;
            if (*base && (parent = realpath (*parent ? parent : "/", NULL)))
                au_remember (ac_text ("%s/%s", strcmp (parent, "/") ? parent : "", base));
        }
        if (mail && !strchr (name, '/') && lstat (mail = ac_text ("%s/%s", mail, name), &st) == 0
            && !S_ISDIR (st.st_mode))
            au_remember (mail);
    }
    if (au_files.n)
        qsort (au_files.path, au_files.n, sizeof *au_files.path, au_deepest_first);
    if (strcmp (au_get ("BACKUP"), "0") && au_files.n)
        au_back_up (name);
    if (au_files.n)
        au_say (AU_INFO, "Removing files ...");
    for (size_t i = 0; i < au_files.n; i++)
        if (au_remove (au_files.path[i]) < 0 && errno != ENOENT && errno != ENOTEMPTY)
            au_say (AU_WARN, "Cannot remove `%s': %s", au_files.path[i], strerror (errno));
}

static void
ac_deluser (WORD_LIST *list)
{
    static au_options o;
    int is_group = !strcmp (ac_prog, "delgroup");
    au_parse (&o, list, 1);
    const char *name = o.g.operands[0];
    static const struct { int option; const char *setting; } flags[] = {
        { AU_BACKUP, "BACKUP" }, { AU_REMOVE_HOME, "REMOVE_HOME" }, { AU_REMOVE_ALL, "REMOVE_ALL_FILES" },
        { AU_IF_EMPTY, "ONLY_IF_EMPTY" }
    };
    for (int i = 0; i < 4; i++)
        if (o.set[flags[i].option])
            au_put (flags[i].setting, "1");
    if (o.set[AU_BACKUP_TO]) {
        au_put ("BACKUP_TO", o.arg[AU_BACKUP_TO]);
        au_put ("BACKUP", "1");
    }
    if (o.set[AU_BACKUP_SUFFIX])
        au_put ("BACKUP_SUFFIX", o.arg[AU_BACKUP_SUFFIX]);
    int system = o.set[AU_SYSTEM];
    ac_entry *u = ac_find (AC_PASSWD, name), *g;
    if (o.g.noperands == 2) {
        const char *group = o.g.operands[1];
        if (!u)
            au_die (12, "The user `%s' does not exist.\n", name);
        if (!(g = ac_find (AC_GROUP, group)))
            au_die (12, "The group `%s' does not exist.\n", group);
        if (ac_id (u, PW_GID) == ac_id (g, GR_GID))
            au_die (43, "You may not remove the user from their primary group.");
        if (!ac_list_has (g->f[GR_MEMBERS], name))
            au_die (42, "The user `%s' is not a member of group `%s'.", name, group);
        au_say (AU_INFO, "Removing user `%s' from group `%s' ...", name, group);
        char *members = ac_list_drop (g->f[GR_MEMBERS], name);
        au_must (ac_gpasswd, "/usr/bin/gpasswd", (char *[]) { "gpasswd", "-M", members, (char *) group, NULL });
        return;
    }
    if (is_group) {
        if (!(g = ac_find (AC_GROUP, name))) {
            au_say (AU_WARN, "The group `%s' does not exist.", name);
            ac_exit (system ? 0 : 12);
        }
        if (system && !au_is_system (1, ac_id (g, GR_GID)))
            au_die (13, "The group `%s' is not a system group. Exiting.", name);
        if (strcmp (au_get ("ONLY_IF_EMPTY"), "0") && *g->f[GR_MEMBERS])
            au_die (41, "The group `%s' is not empty!", name);
        au_say (AU_INFO, "Removing group `%s' ...", name);
        au_must (ac_groupdel, "/sbin/groupdel", (char *[]) { "groupdel", (char *) name, NULL });
        return;
    }
    if (!u) {
        if (system)
            ac_exit (0);
        au_die (12, "The user `%s' does not exist.", name);
    }
    if (system && !au_is_system (0, ac_id (u, PW_UID))) {
        au_say (AU_WARN, "The user `%s' is not a system user. Exiting.", name);
        ac_exit (13);
    }
    if (ac_id (u, PW_UID) == 0 && !o.set[AU_ROOT_TOO])
        au_die (55, "WARNING: You are just about to delete the root account (uid 0). "
                    "Usually this is never required as it may render the whole system unusable. "
                    "If you really want this, call deluser with parameter --no-preserve-root. "
                    "Stopping now without having performed any action");
    au_owner = ac_id (u, PW_UID);
    int all = strcmp (au_get ("REMOVE_ALL_FILES"), "0") != 0;
    if (all || strcmp (au_get ("REMOVE_HOME"), "0"))
        au_remove_files (name, u->f[PW_DIR], all);
    au_say (AU_INFO, "Removing crontab ...");
    if (!strchr (name, '/'))
        unlink (ac_text ("/var/spool/cron/crontabs/%s", name));
    au_say (AU_INFO, "Removing user `%s' ...", name);
    au_must (ac_userdel, "/usr/sbin/userdel", (char *[]) { "userdel", (char *) name, NULL });
    if (access ("/usr/local/sbin/deluser.local", X_OK) == 0)
        au_must (NULL, "/usr/local/sbin/deluser.local",
                 (char *[]) { "/usr/local/sbin/deluser.local", (char *) name, u->f[PW_UID], u->f[PW_GID], u->f[PW_DIR], NULL });
}

#endif
