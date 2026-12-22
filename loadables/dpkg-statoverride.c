/* SPDX-License-Identifier: MIT */
/* dpkg-statoverride: owners and modes that files of packages get instead of
   those in the package. Written for bash-os from the manual page and the
   observed behaviour of dpkg 1.22. */
#include <config.h>
#include <sys/types.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "dpkg-tool.h"

static const char *ds_quiet, *ds_update;
static int ds_pipe_ignored;

/* ---- what may be forced ---- */

enum { DS_ALL, DS_SECURITY_MAC, DS_NOT_ROOT = 5, DS_ADD = 21, DS_REMOVE = 22 };

static const char *const ds_things[] = {
    "all", "security-mac", "downgrade", "configure-any", "hold", "not-root", "remove-reinstreq", "remove-protected",
    "remove-essential", "depends", "depends-version", "breaks", "conflicts", "confmiss", "confnew", "confold",
    "confdef", "confask", "overwrite", "overwrite-dir", "overwrite-diverted", "statoverride-add",
    "statoverride-remove", "unsafe-io", "script-chrootless", "architecture", "bad-version", "bad-path", "bad-verify",
    NULL
};

static char ds_force[sizeof ds_things / sizeof *ds_things];

static void __attribute__ ((noreturn))
ds_force_help (void)
{
    static const struct { int thing; const char *text; } known[] = {
        { DS_ALL, "[!] all                  everything" },
        { DS_SECURITY_MAC, "[*] security-mac         set the security labels of files if there are any" },
        { DS_NOT_ROOT, "    not-root             go on where only root can do something" },
        { DS_ADD, "    statoverride-add     --add takes the place of an entry that is there" },
        { DS_REMOVE, "    statoverride-remove  --remove of an entry that is not there is no error" },
    };
    const char *comma = "";

    puts ("dpkg-statoverride can go on after some problems:\n"
          "  with a warning:    --force-THING[,THING]...\n"
          "  or stop there:     --no-force-THING[,THING]... or --refuse-THING[,THING]...\n\n"
          " THING is one of:");
    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        printf ("  %s\n", known[i].text);
    puts ("\nThe one with [*] is in force from the start; the one with [!] can do much harm.\n\nIn force now:");
    putchar (' ');
    for (size_t i = 1; i < sizeof known / sizeof *known; i++)
        if (ds_force[known[i].thing]) {
            printf ("%s%s", comma, ds_things[known[i].thing]);
            comma = ",";
        }
    putchar ('\n');
    dp_exit (0);
}

/* Take the names in LIST. The first one that is unknown is named with OPTION;
   without it, the list comes from the environment. */
static void
ds_set_force (const char *list, int on, int option)
{
    if (!strcmp (list, "help"))
        ds_force_help ();
    for (const char *s = list;; s++) {
        size_t n = strcspn (s, ",");
        int i;
        for (i = 0; ds_things[i] && (strlen (ds_things[i]) != n || strncmp (ds_things[i], s, n)); i++)
            ;
        if (!ds_things[i]) {
            const char *hint = dp_hint;
            dp_hint = option ? hint : "(null)";         /* as dpkg says it */
            dp_usage ("unknown force/refuse option '%.*s'", (int) n, s);
        }
        if (i == DS_ALL)
            memset (ds_force, on, sizeof ds_force);
        ds_force[i] = (char) on;
        s += n;
        if (!*s)
            break;
    }
}

static void
ds_set_on (const char *list)
{
    ds_set_force (list, 1, 1);
}

static void
ds_set_off (const char *list)
{
    ds_set_force (list, 0, 1);
}

static void
ds_set_all (const char *none)
{
    dp_warning ("deprecated --%s option; use --%s instead", "force", "force-all");
    ds_set_force ("all", 1, 1);
}

/* ---- names of users and groups ---- */

/* The files of the other root know them if they are there. ID, or the number
   of NAME, in FILE below its etc; 0 if FILE says nothing of it, -1 if there
   is no FILE. */
static int
ds_look_up (const char *file, const char **name, unsigned int *id)
{
    char *text = dp_read_file (dp_text ("%s/etc/%s", dp_instdir, file), NULL), *line;

    if (!text)
        return -1;
    while ((line = strsep (&text, "\n"))) {
        char *who = strsep (&line, ":"), *end;
        strsep (&line, ":");
        if (!line || !isdigit ((unsigned char) *line))
            continue;
        unsigned long n = strtoul (line, &end, 10);
        if (*end != ':')
            continue;
        if (*name ? !strcmp (who, *name) : n == *id) {
            *name = who;
            *id = (unsigned int) n;
            return 1;
        }
    }
    return 0;
}

/* The user, or the GROUP, that TEXT, a name or #NUMBER, means: *NAME and *ID.
   What is wrong with TEXT, or NULL. A name that is not known stays as it is
   with the number -1. */
static const char *
ds_who (const char *text, int group, const char **name, unsigned int *id)
{
    *name = NULL;
    *id = (unsigned int) -1;
    if (*text == '#') {
        char *end;
        errno = 0;
        long n = strtol (text + 1, &end, 10);
        if (end == text + 1 || *end || errno || n < 0)
            return dp_text ("invalid statoverride %s %s", group ? "gid" : "uid", text);
        *id = (unsigned int) n;
    } else
        *name = text;
    int found = *dp_instdir ? ds_look_up (group ? "group" : "passwd", name, id) : -1;
    if (found < 0) {
        const struct passwd *p = group ? NULL : *name ? getpwnam (*name) : getpwuid (*id);
        const struct group *g = !group ? NULL : *name ? getgrnam (*name) : getgrgid (*id);
        if (p || g) {
            *id = p ? p->pw_uid : g->gr_gid;
            *name = savestring (p ? p->pw_name : g->gr_name);
        }
    }
    return NULL;
}

static const char *
ds_mode (const char *text, unsigned int *mode)
{
    char *end;
    long n = strtol (text, &end, 8);

    if (end == text || *end || n < 0 || n > 07777)
        return dp_text ("invalid statoverride mode %s", text);
    *mode = (unsigned int) n;
    return NULL;
}

/* ---- the table ---- */

struct ds_entry {
    const char *path, *user, *group;
    unsigned int uid, gid, mode;
};

static struct ds_entry *ds_entries;
static size_t ds_count;

static struct ds_entry *
ds_find (const char *path)
{
    for (size_t i = 0; i < ds_count; i++)
        if (!strcmp (ds_entries[i].path, path))
            return ds_entries + i;
    return NULL;
}

static struct ds_entry *
ds_new (const char *path)
{
    ds_entries = xrealloc (ds_entries, (ds_count + 1) * sizeof *ds_entries);
    ds_entries[ds_count] = (struct ds_entry) { .path = path };
    return ds_entries + ds_count++;
}

static void
ds_load (void)
{
    const char *path = dp_text ("%s/statoverride", dp_admindir), *why;
    size_t size = 0;
    char *text = dp_read_file (path, &size);

    if (!text && errno == ENOENT)
        return;
    if (!text)
        dp_fatal (errno == EISDIR ? "reading statoverride file '%s': %s" : "cannot open %s file: %s", path,
                  strerror (errno));
    for (char *s = text, *end = text + size; s < end;) {
        char *line = s;
        if (!(s = memchr (s, '\n', (size_t) (end - s))))
            dp_fatal ("statoverride file is missing final newline");
        *s++ = '\0';
        if (line == s - 1)
            dp_fatal ("statoverride file contains empty line");
        struct ds_entry e;
        for (int i = 0; i < 3; i++) {
            const char *word = line;
            if (!(line = memchr (line, ' ', (size_t) (s - line))))
                dp_fatal ("syntax error in statoverride file");
            *line++ = '\0';
            why = i == 0 ? ds_who (word, 0, &e.user, &e.uid) : i == 1 ? ds_who (word, 1, &e.group, &e.gid)
                : ds_mode (word, &e.mode);
            if (why)
                dp_fatal ("%s", why);
        }
        e.path = dp_path (line);
        if (ds_find (e.path))
            dp_fatal ("multiple statoverrides present for file '%s'", e.path);
        *ds_new (e.path) = e;
    }
}

static int
ds_compare (const void *a, const void *b)
{
    const struct ds_entry *x = *(struct ds_entry *const *) a, *y = *(struct ds_entry *const *) b;
    unsigned long m = dp_path_bin (x->path), n = dp_path_bin (y->path);

    return m != n ? m < n ? -1 : 1 : x < y ? -1 : x > y;
}

/* All entries in the order in which dpkg writes them; NULL after them. */
static struct ds_entry **
ds_sorted (void)
{
    struct ds_entry **all = xmalloc ((ds_count + 1) * sizeof *all);

    for (size_t i = 0; i < ds_count; i++)
        all[i] = ds_entries + i;
    if (ds_count)
        qsort (all, ds_count, sizeof *all, ds_compare);
    all[ds_count] = NULL;
    return all;
}

static void
ds_print (const struct ds_entry *e, FILE *out)
{
    fputs (e->user ? e->user : dp_text ("#%u", e->uid), out);
    fprintf (out, " %s %o %s\n", e->group ? e->group : dp_text ("#%u", e->gid), e->mode, e->path);
}

static void
ds_write (const struct ds_entry *gone)
{
    const char *path = dp_text ("%s/statoverride", dp_admindir);
    FILE *out = dp_replace_begin (path);

    for (struct ds_entry **e = ds_sorted (); *e; e++)
        if (*e != gone)
            ds_print (*e, out);
    dp_replace_end (out, path);
}

/* ---- the actions ---- */

/* The operand NAME without slashes at its end. */
static const char *
ds_strip (const char *name)
{
    char *s = savestring (name);
    size_t n = strlen (name);

    if (n > 1 && name[n - 1] == '/') {
        if (!ds_quiet)
            dp_warning ("stripping trailing /");
        while (n > 1 && s[n - 1] == '/')
            s[--n] = '\0';
    }
    return s;
}

static int
ds_add (char **args)
{
    const char *why;
    struct ds_entry e;

    if (!args[0] || !args[1] || !args[2] || !args[3] || args[4])
        dp_usage ("--%s needs four arguments", "add");
    if (strchr (args[3], '\n'))
        dp_usage ("path may not contain newlines");
    if ((why = ds_who (args[0], 0, &e.user, &e.uid)))
        dp_error ("%s", why);
    if (e.uid == (unsigned int) -1)
        dp_error ("user '%s' does not exist", args[0]);
    if ((why = ds_who (args[1], 1, &e.group, &e.gid)))
        dp_error ("%s", why);
    if (e.gid == (unsigned int) -1)
        dp_error ("group '%s' does not exist", args[1]);
    if ((why = ds_mode (args[2], &e.mode)))
        dp_error ("%s", why);
    const char *path = ds_strip (args[3]);
    e.path = dp_path (path);
    ds_load ();
    struct ds_entry *old = ds_find (e.path);
    if (old && !ds_force[DS_ADD])
        dp_error ("an override for '%s' already exists; aborting", path);
    if (old)
        dp_warning ("an override for '%s' already exists, but --force specified so will be ignored", path);
    *(old ? old : ds_new (e.path)) = e;
    if (ds_update) {
        const char *file = dp_text ("%s%s", dp_instdir, e.path);
        struct stat st;
        if (stat (file, &st)) {
            if (!ds_quiet)
                dp_warning ("--update given but %s does not exist", file);
        } else {
            if (chown (file, e.uid, e.gid) && !ds_force[DS_NOT_ROOT])
                dp_error ("error setting ownership of '%s': %s", file, strerror (errno));
            if (chmod (file, e.mode & ~S_IFMT))
                dp_error ("error setting permissions of '%s': %s", file, strerror (errno));
        }
    }
    ds_write (NULL);
    return 0;
}

static int
ds_remove (char **args)
{
    if (!args[0] || args[1])
        dp_usage ("--%s needs a single argument", "remove");
    const char *path = dp_path (ds_strip (args[0]));
    ds_load ();
    const struct ds_entry *old = ds_find (path);
    if (!old) {
        if (!ds_quiet)
            dp_warning ("no override present");
        return ds_force[DS_REMOVE] ? 0 : 2;
    }
    if (ds_update && !ds_quiet)
        dp_warning ("--update is useless for --remove");
    ds_write (old);
    return 0;
}

static int
ds_list (char **args)
{
    int status = 1;

    for (char **a = args; *a; a++)
        *a = (char *) ds_strip (*a);
    ds_load ();
    for (struct ds_entry **e = ds_sorted (); *e; e++) {
        int wanted = !args[0];
        for (char **a = args; *a && !wanted; a++)
            wanted = !fnmatch (*a, (*e)->path, 0);
        if (wanted) {
            ds_print (*e, stdout);
            status = 0;
        }
    }
    return status;
}

static int
ds_help (char **args)
{
    if (!bos_gnu_help ("dpkg-statoverride"))
        builtin_help ();
    dp_exit (0);
}

static int
ds_version (char **args)
{
    puts ("Debian dpkg-statoverride version 1.22.22 (" DP_NATIVE ").");
    dp_exit (0);
}

/* ---- the command line ---- */

static const struct dp_option ds_options[] = {
    { "add", 0, DO_FLAG, ds_add, NULL, NULL }, { "remove", 0, DO_FLAG, ds_remove, NULL, NULL },
    { "list", 0, DO_FLAG, ds_list, NULL, NULL }, { "help", '?', DO_FLAG, ds_help, NULL, NULL },
    { "version", 0, DO_FLAG, ds_version, NULL, NULL }, { "admindir", 0, DO_VALUE, NULL, &dp_admindir, NULL },
    { "instdir", 0, DO_VALUE, NULL, &dp_instdir, NULL }, { "root", 0, DO_VALUE, NULL, NULL, dp_set_root },
    { "quiet", 0, DO_FLAG, NULL, &ds_quiet, NULL }, { "update", 0, DO_FLAG, NULL, &ds_update, NULL },
    { "force", 0, DO_FLAG, NULL, NULL, ds_set_all }, { "force", 0, DO_REST, NULL, NULL, ds_set_on },
    { "no-force", 0, DO_REST, NULL, NULL, ds_set_off }, { "refuse", 0, DO_REST, NULL, NULL, ds_set_off },
    { NULL, 0, 0, NULL, NULL, NULL }
};

static void
ds_main (int argc, char **argv)
{
    const char *force = bos_exported ("DPKG_FORCE");

    ds_quiet = ds_update = NULL;
    memset (ds_force, 0, sizeof ds_force);
    ds_force[DS_SECURITY_MAC] = 1;
    dp_hint = "Use --help for help about overriding file stat information.";
    dp_begin ("dpkg-statoverride", ds_pipe_ignored);
    dp_folders_begin ();
    if (force && *force)
        ds_set_force (savestring (force), 1, 0);
    int at = dp_options (argc, argv, ds_options);
    dp_folders_end ();
    if (!dp_action)
        dp_usage ("need an action option");
    int status = dp_action->action (argv + at);
    fflush (stdout);
    dp_end (status);
}

int
dpkg_statoverride_builtin (WORD_LIST *list)
{
    struct sigaction now;

    ds_pipe_ignored = !sigaction (SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
    return bos_run_apart (list, ds_main);
}

char *dpkg_statoverride_doc[] = {
    "Keep owners and modes of your own for files that come with packages.",
    "",
    "Commands:",
    "  --add USER GROUP MODE FILE",
    "                           packages install FILE with these from now on",
    "  --remove FILE            end that",
    "  --list [PATTERN]...      all entries, or those for files like PATTERN",
    "",
    "Options:",
    "  --update                 also change FILE now, if it is there",
    "  --admindir FOLDER        the folder of the database; /var/lib/dpkg is usual",
    "  --instdir FOLDER         the folder that has the files",
    "  --root FOLDER            the folder that has both",
    "  --force-THING[,THING]... go on where there is a problem with THING;",
    "                           --force-help lists them",
    "  --no-force-THING[,THING]..., --refuse-THING[,THING]...",
    "                           stop there",
    "  --force                  old name of --force-all",
    "  --quiet                  say less",
    "  --help                   show this help",
    "  --version                show the version",
    "",
    "USER and GROUP are names, or numbers with # before them; MODE is octal.",
    "",
    "Exit Status:",
    "0; 1 if --list found nothing; 2 for errors.",
    (char *) NULL
};

struct builtin dpkg_statoverride_struct = {
    "dpkg-statoverride", dpkg_statoverride_builtin, BUILTIN_ENABLED, dpkg_statoverride_doc,
    "dpkg-statoverride [OPTION]... COMMAND [ARGUMENT]...", 0
};
