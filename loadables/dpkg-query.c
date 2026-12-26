/* SPDX-License-Identifier: MIT */
/* dpkg-query: show what the package database of Debian knows. Written for
   bash-os from the manual page and the observed behaviour of dpkg 1.22. */
#include <config.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#include <locale.h>
#include <wchar.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "exported-env.h"
#include "run-apart.h"
#include "dpkg-state.h"

static struct {
    const char *dir, *format;
    int available, no_pager, pipe_ignored;
} dq;

/* ---- the pager ---- */

static int
dq_in_path (const char *name)
{
    const char *path = bos_exported ("PATH");

    if (strchr (name, '/'))
        return !access (name, X_OK);
    for (path = path ? path : "/usr/bin:/bin"; *path;) {
        size_t n = strcspn (path, ":");
        if (!access (dp_text ("%.*s/%s", (int) n, path, name), X_OK))
            return 1;
        path += n + (path[n] == ':');
    }
    return 0;
}

/* On a terminal let a pager show what is written from now on. */
static pid_t
dq_pager_begin (void)
{
    static const char *const from[] = { "DPKG_PAGER", "PAGER", NULL };
    const char *pager = NULL, *shell;
    int fd[2];

    if (dq.no_pager || !isatty (0) || !isatty (1))
        return 0;
    for (int i = 0; i < 3 && !pager; i++) {
        const char *value = from[i] ? bos_exported (from[i]) : "pager";
        if (value && *value && dq_in_path (value))
            pager = savestring (value);
    }
    if (!pager || !strcmp (pager, "cat"))
        return 0;
    fflush (stdout);
    if (pipe2 (fd, O_CLOEXEC) < 0)
        dp_error ("cannot create a pipe: %s", strerror (errno));
    pid_t pid = fork ();
    if (pid < 0)
        dp_error ("fork failed: %s", strerror (errno));
    if (!pid) {
        dup2 (fd[0], 0);
        shell = bos_exported ("SHELL");
        if (!bos_exported ("LESS")) {
            extern char **environ;
            size_t n = 0;
            while (environ[n])
                n++;
            char **more = xmalloc ((n + 2) * sizeof *more);
            memcpy (more, environ, n * sizeof *more);
            more[n] = "LESS=-FRSXMQ";
            more[n + 1] = NULL;
            environ = more;
        }
        execlp (shell && *shell ? shell : "sh", "sh", "-c", pager, (char *) NULL);
        execl ("/bin/sh", "sh", "-c", pager, (char *) NULL);
        dp_error ("unable to execute %s: %s", pager, strerror (errno));
    }
    dup2 (fd[1], 1);
    close (fd[0]);
    close (fd[1]);
    signal (SIGPIPE, SIG_IGN);
    return pid;
}

static void
dq_pager_end (pid_t pid, const char *what)
{
    int status;

    if (!pid)
        return;
    if (fflush (stdout) && errno != EPIPE)
        dp_error ("error writing to '<standard output>': %s", strerror (errno));
    clearerr (stdout);
    close (1);
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (WIFSIGNALED (status) && WTERMSIG (status) != SIGPIPE)
        dp_error ("%s subprocess was killed by signal (%s)", what, strsignal (WTERMSIG (status)));
    if (WIFEXITED (status) && WEXITSTATUS (status))
        dp_error ("%s subprocess returned error exit status %d", what, WEXITSTATUS (status));
}

/* ---- the actions ---- */

/* The database, with what is available if MORE. */
static struct dp_db *
dq_open (int more)
{
    struct dp_db *db = dp_open (dq.dir, 0);
    if (more)
        dp_join (db, dp_open (dq.dir, 1));
    dp_load_interests (db);
    /* what dpkg-trigger set off since dpkg ran last */
    dp_admindir = dq.dir;
    dp_instdir = "";
    dk.db = db;
    dk_list_packages ();
    dk_incorporate ();
    return db;
}

/* The packages that the patterns ARGS match, or all installed ones. */
static struct dp_pkg **
dq_select (const struct dp_db *db, char **args, size_t *count, int *status)
{
    struct dp_pkg **list = NULL;
    size_t n = 0, given = 0;
    char *used;

    while (args[given])
        given++;
    used = xmalloc (given + 1);
    memset (used, 0, given + 1);
    for (size_t i = 0; i < db->nsets; i++)
        for (size_t j = 0; j < db->sets[i]->count; j++) {
            struct dp_pkg *p = db->sets[i]->pkgs[j];
            int take = !given && p->state != DP_NOT_INSTALLED;
            for (size_t k = 0; k < given; k++) {
                const char *colon = strchr (args[k], ':');
                const char *name = colon ? dp_text ("%.*s", (int) (colon - args[k]), args[k]) : args[k];
                if (!fnmatch (name, p->set->name, 0) && (!colon || !fnmatch (colon + 1, dp_arch (p), 0)))
                    take = used[k] = 1;
            }
            if (take) {
                list = xrealloc (list, (n + 1) * sizeof *list);
                list[n++] = p;
            }
        }
    for (size_t k = 0; k < given; k++)
        if (!used[k]) {
            dp_notice ("no packages found matching %s", args[k]);
            *status = 1;
        }
    *count = n;
    return list;
}

/* The columns that S takes on a screen. */
static int
dq_width (const char *s)
{
    mbstate_t state;
    wchar_t c;
    int width = 0;

    memset (&state, 0, sizeof state);
    while (*s) {
        size_t n = mbrtowc (&c, s, MB_CUR_MAX, &state);
        if (n == (size_t) -1 || n == (size_t) -2) {
            memset (&state, 0, sizeof state);
            n = 1;
            width++;
        } else
            width += wcwidth (c) > 0 ? wcwidth (c) : 0;
        s += n;
    }
    return width;
}

static int
dq_list (char **args, const char *option)
{
    enum { NAME, VERSION, ARCH, TEXT, COLUMNS };
    static const char *const head[] = { "Name", "Version", "Architecture", "Description" };
    int width[] = { 14, 12, 12, 33 }, status = 0;
    struct dp_db *db = dq_open (dq.available);
    size_t n;
    struct dp_pkg **list = dq_select (db, args, &n, &status);
    const char *(*cell)[COLUMNS] = xmalloc ((n + 1) * sizeof *cell);

    (void) option;
    if (!n)
        return status;
    for (size_t i = 0; i < n; i++) {
        struct dp_pkg *p = list[i], *text = p->state == DP_NOT_INSTALLED && p->avail ? p->avail : p;
        cell[i][NAME] = dp_name (p);
        cell[i][VERSION] = p->value[DF_VERSION] ? p->value[DF_VERSION] : "<none>";
        cell[i][ARCH] = *dp_arch (p) ? dp_arch (p) : p->entry ? "<empty>" : "<none>";
        cell[i][TEXT] = dp_synopsis (text);
        for (int c = 0; c < COLUMNS; c++)
            if (dq_width (cell[i][c]) > width[c])
                width[c] = dq_width (cell[i][c]);
    }
    pid_t pager = dq_pager_begin ();
    printf ("Desired=Unknown/Install/Remove/Purge/Hold\n"
            "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n"
            "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n"
            "||/ %-*s %-*s %-*s %s\n+++", width[0], head[0], width[1], head[1], width[2], head[2], head[3]);
    for (int c = 0; c < COLUMNS; c++) {
        putchar ('-');
        for (int i = 0; i < width[c]; i++)
            putchar ('=');
    }
    putchar ('\n');
    for (size_t i = 0; i < n; i++) {
        printf ("%s ", dp_abbreviation (list[i]));
        for (int c = 0; c < TEXT; c++)
            printf ("%s%*s ", cell[i][c], width[c] - dq_width (cell[i][c]), "");
        puts (cell[i][TEXT]);
    }
    dq_pager_end (pager, "showing package list on pager");
    return status;
}

static int
dq_show (char **args, const char *option)
{
    const char *why = NULL;
    struct dp_format *format = dp_parse_format (dq.format ? dq.format : "${binary:Package}\\t${Version}\\n", &why);
    int status = 0;
    size_t n;

    (void) option;
    if (why) {
        dp_notice ("error in show format: %s", why);
        return 2;
    }
    struct dp_db *db = dq_open (dq.available);
    struct dp_pkg **list = dq_select (db, args, &n, &status);
    for (const struct dp_format *f = format; f; f = f->next)
        if (f->field && !strcasecmp (f->text, "db-fsys:Files")) {
            size_t all;
            dp_load_all_files (db, &all, 1);
            break;
        }
    for (size_t i = 0; i < n; i++)
        dp_show (db, list[i], format, stdout);
    return status;
}

/* Whether something is known about P although it is not installed. */
static int
dq_known (const struct dp_pkg *p)
{
    if (p->state != DP_NOT_INSTALLED || p->want != DP_UNKNOWN || p->eflag)
        return 1;
    return p->value[DF_PRIORITY] || p->value[DF_SECTION];
}

/* -s and -p. */
static int
dq_entries (char **args, const char *option)
{
    int available = !strcmp (option, "print-avail"), status = 0;
    struct dp_db *db = dq_open (available);

    if (!*args)
        for (size_t i = 0; i < db->nsets; i++)
            for (size_t j = 0; j < db->sets[i]->count; j++) {
                struct dp_pkg *p = db->sets[i]->pkgs[j];
                if (available ? !p->avail : p->state == DP_NOT_INSTALLED && p->want == DP_UNKNOWN)
                    continue;
                dp_write (available ? p->avail : p, stdout);
                putchar ('\n');
            }
    for (; *args; args++) {
        struct dp_pkg *p = dp_find (db, *args, option);
        const char *name = dp_spec_name (*args);
        if (available && p && p->avail)
            dp_write (p->avail, stdout);
        else if (available)
            dp_notice ("package '%s' is not available", name);
        else if (p && dq_known (p))
            dp_write (p, stdout);
        else
            dp_notice ("package '%s' is not installed and no information is available", name);
        if (available ? !p || !p->avail : !p || !dq_known (p))
            status = 1;
        if (args[1])
            putchar ('\n');
    }
    if (status && !available) {
        fflush (stdout);
        fputs ("Use dpkg --info (= dpkg-deb --info) to examine archive files.\n", stderr);
    }
    return status;
}

static const struct dp_diversion *
dq_diversion (const char *path, int to)
{
    for (size_t i = 0; i < dp_ndiversions; i++)
        if (!strcmp (to ? dp_diversions[i].to : dp_diversions[i].from, path))
            return dp_diversions + i;
    return NULL;
}

static int
dq_files (char **args, const char *option)
{
    struct dp_db *db = dq_open (0);
    int status = 0;

    if (!*args)
        dp_usage ("--%s needs at least one package name argument", option);
    dp_load_diversions (db);
    for (; *args; args++) {
        struct dp_pkg *p = dp_find (db, *args, option);
        if (!p || p->state == DP_NOT_INSTALLED) {
            dp_notice ("package '%s' is not installed", dp_spec_name (*args));
            status = 1;
        } else {
            dp_load_files (db, p);
            if (!p->nfiles)
                printf ("Package '%s' does not contain any files (!)\n", dp_name (p));
            for (size_t i = 0; i < p->nfiles; i++) {
                const struct dp_diversion *d = dq_diversion (p->files[i], 0);
                puts (p->files[i]);
                if (d && !strcmp (d->pkg, ":"))
                    printf ("locally diverted to: %s\n", d->to);
                else if (d && !strcmp (d->pkg, p->set->name))
                    printf ("package diverts others to: %s\n", d->to);
                else if (d)
                    printf ("diverted by %s to: %s\n", d->pkg, d->to);
            }
        }
        if (args[1])
            putchar ('\n');
    }
    if (status) {
        fflush (stdout);
        fputs ("Use dpkg --contents (= dpkg-deb --contents) to list archive files contents.\n", stderr);
    }
    return status;
}

/* ---- the search for owners ---- */

struct dq_owner { struct dp_pkg *pkg; struct dq_owner *next; };
struct dq_path { const char *name; const struct dp_diversion *diversion; struct dq_owner *owners; struct dq_path *next; };

enum { DQ_BINS = 262139 };              /* as many as dpkg has: the order shows */

static struct dq_path *
dq_find_path (struct dq_path **bins, const char *name, int make)
{
    const char *key = name + strspn (name, "/");
    struct dq_path **at = &bins[dp_hash (key) % DQ_BINS];

    for (; *at; at = &(*at)->next)
        if (!strcmp ((*at)->name, key))
            return *at;
    if (!make)
        return NULL;
    *at = xmalloc (sizeof **at);
    **at = (struct dq_path) { .name = key };
    return *at;
}

/* NAME with the slash before it that is not kept. */
static const char *
dq_slash (const char *name)
{
    static struct dp_buffer b;
    b.size = 0;
    dp_adds (&b, "/");
    dp_adds (&b, name);
    return b.text;
}

static int
dq_show_path (const struct dq_path *path)
{
    const struct dp_diversion *d = path->diversion;

    if (d && !strcmp (d->pkg, ":"))
        printf ("local diversion from: %s\nlocal diversion to: %s\n", d->from, d->to);
    else if (d)
        printf ("diversion by %s from: %s\ndiversion by %s to: %s\n", d->pkg, d->from, d->pkg, d->to);
    for (const struct dq_owner *o = path->owners; o; o = o->next)
        printf ("%s%s", dp_name (o->pkg), o->next ? ", " : "");
    if (path->owners)
        printf (": /%s\n", path->name);
    return d || path->owners;
}

static int
dq_search (char **args, const char *option)
{
    struct dq_path **bins = xmalloc (DQ_BINS * sizeof *bins);
    struct dp_db *db = dq_open (0);
    int status = 0;
    size_t n;

    if (!*args)
        dp_usage ("--%s needs at least one file name pattern argument", option);
    memset (bins, 0, DQ_BINS * sizeof *bins);
    struct dp_pkg **all = dp_load_all_files (db, &n, 0);
    /* dpkg knows the paths of triggers first; that shows in the order too */
    for (size_t i = 0; i < dp_ninterests; i++)
        dq_find_path (bins, dp_interests[i].path, 1);
    for (size_t i = 0; i < n; i++)
        for (size_t j = 0; j < all[i]->nfiles; j++) {
            struct dq_path *path = dq_find_path (bins, all[i]->files[j], 1);
            struct dq_owner *o = xmalloc (sizeof *o);
            *o = (struct dq_owner) { all[i], path->owners };
            path->owners = o;
        }
    dp_load_diversions (db);
    for (size_t i = 0; i < dp_ndiversions; i++) {
        dq_find_path (bins, dp_diversions[i].from, 1)->diversion = dp_diversions + i;
        dq_find_path (bins, dp_diversions[i].to, 1)->diversion = dp_diversions + i;
    }
    for (; *args; args++) {
        const char *pattern = *args;
        int found = 0;
        if (!strchr ("*[?/", *pattern))
            pattern = dp_text ("*%s*", pattern);
        if (strpbrk (pattern, "*[?\\")) {
            for (size_t i = 0; i < DQ_BINS; i++)
                for (const struct dq_path *path = bins[i]; path; path = path->next)
                    if (!fnmatch (pattern, dq_slash (path->name), 0))
                        found |= dq_show_path (path);
        } else {
            char *name = savestring (pattern);
            size_t len = strlen (name);
            if (len > 1 && !strcmp (name + len - 2, "/."))
                name[len - 2] = '\0';
            else if (len && name[len - 1] == '/')
                name[len - 1] = '\0';
            const struct dq_path *path = dq_find_path (bins, name, 0);
            found = path && dq_show_path (path);
        }
        if (!found) {
            dp_notice ("no path found matching pattern %s", pattern);
            status = 1;
        }
        if (fflush (stdout))
            dp_exit (0);
    }
    return status;
}

/* ---- control files ---- */

static struct dp_pkg *
dq_installed (struct dp_db *db, const char *spec, const char *option)
{
    struct dp_pkg *p = dp_find (db, spec, option);

    if (!p || p->state == DP_NOT_INSTALLED)
        dp_error ("package '%s' is not installed", dp_spec_name (spec));
    return p;
}

static void
dq_control_name (const char *name)
{
    if (strchr (name, '/'))
        dp_usage ("control file contains /");
}

/* Files that dpkg itself keeps there; those are not shown. */
static int
dq_internal (const char *kind)
{
    return !strcmp (kind, "list") || !strcmp (kind, "conffiles");
}

/* Show the names, or the paths, of the control files of P. */
static void
dq_control_files (const struct dp_db *db, const struct dp_pkg *p, int paths)
{
    const char *start = dp_info_path (db, p, "x");
    const char *folder = dp_text ("%s/info", db->dir);
    size_t n;
    DIR *d = opendir (folder);

    start = strrchr (start, '/') + 1;
    n = strlen (start) - 1;
    if (!d)
        dp_error ("cannot read info directory: %s", strerror (errno));
    for (struct dirent *e; (e = readdir (d));) {
        const char *kind = e->d_name + n;
        if (strncmp (e->d_name, start, n) || !*kind || strchr (kind, '.') || dq_internal (kind))
            continue;
        if (paths)
            printf ("%s/%s\n", folder, e->d_name);
        else
            puts (kind);
    }
    closedir (d);
}

static int
dq_control_list (char **args, const char *option)
{
    if (!args[0] || args[1])
        dp_usage ("--%s takes one package name argument", option);
    struct dp_db *db = dq_open (0);
    dq_control_files (db, dq_installed (db, args[0], option), 0);
    return 0;
}

static int
dq_control_path (char **args, const char *option)
{
    if (!args[0])
        dp_usage ("--%s needs at least one package name argument", option);
    if (args[1] && args[2])
        dp_usage ("--%s takes at most two arguments", option);
    if (args[1])
        dq_control_name (args[1]);
    struct dp_db *db = dq_open (0);
    struct dp_pkg *p = dq_installed (db, args[0], option);
    if (!args[1])
        dq_control_files (db, p, 1);
    else if (!dq_internal (args[1]) && !access (dp_info_path (db, p, args[1]), F_OK))
        puts (dp_info_path (db, p, args[1]));
    return 0;
}

static int
dq_control_show (char **args, const char *option)
{
    char buffer[65536];
    ssize_t n = 0;

    if (!args[0] || !args[1] || args[2])
        dp_usage ("--%s takes exactly two arguments", option);
    dq_control_name (args[1]);
    struct dp_db *db = dq_open (0);
    struct dp_pkg *p = dq_installed (db, args[0], option);
    int fd = open (dp_info_path (db, p, args[1]), O_RDONLY | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT)
        dp_error ("control file '%s' does not exist", args[1]);
    if (fd < 0)
        dp_error ("cannot open file '%s': %s", dp_info_path (db, p, args[1]), strerror (errno));
    pid_t pager = dq_pager_begin ();
    while ((n = read (fd, buffer, sizeof buffer)) > 0)
        if (fwrite (buffer, 1, (size_t) n, stdout) != (size_t) n)
            break;
    if (n < 0)
        dp_error ("cannot write file %s into the pager: %s", dp_info_path (db, p, args[1]), strerror (errno));
    dq_pager_end (pager, "showing control file on pager");
    return 0;
}

/* ---- the command line ---- */

enum { DQ_ADMINDIR = 1, DQ_ROOT, DQ_AVAILABLE, DQ_NO_PAGER, DQ_FORMAT, DQ_HELP, DQ_VERSION };

static const struct dq_option {
    const char *name;
    int letter;
    int value;                          /* takes one */
    int id;                             /* or an action: */
    int (*action) (char **, const char *);
} dq_options[] = {
    { "status", 's', 0, 0, dq_entries }, { "print-avail", 'p', 0, 0, dq_entries },
    { "listfiles", 'L', 0, 0, dq_files }, { "list", 'l', 0, 0, dq_list }, { "show", 'W', 0, 0, dq_show },
    { "search", 'S', 0, 0, dq_search }, { "control-list", 0, 0, 0, dq_control_list },
    { "control-show", 0, 0, 0, dq_control_show }, { "control-path", 'c', 0, 0, dq_control_path },
    { "admindir", 0, 1, DQ_ADMINDIR, NULL }, { "root", 0, 1, DQ_ROOT, NULL },
    { "load-avail", 0, 0, DQ_AVAILABLE, NULL }, { "no-pager", 0, 0, DQ_NO_PAGER, NULL },
    { "showformat", 'f', 1, DQ_FORMAT, NULL }, { "help", '?', 0, DQ_HELP, NULL },
    { "version", 0, 0, DQ_VERSION, NULL }, { NULL, 0, 0, 0, NULL }
};

static const char *
dq_option_text (const struct dq_option *o)
{
    return o->letter ? dp_text ("-%c (--%s)", o->letter, o->name) : dp_text ("-\b (--%s)", o->name);   /* as dpkg says it */
}

static void
dq_main (int argc, char **argv)
{
    const struct dq_option *action = NULL, *o;
    const char *root = bos_exported ("DPKG_ROOT"), *dir;
    int at = 1, root_given = 0;

    root = savestring (root ? root : "");
    dir = bos_exported ("DPKG_ADMINDIR");
    dir = dir ? savestring (dir) : NULL;
    dp_begin ("dpkg-query", dq.pipe_ignored);
    for (; at < argc && argv[at][0] == '-' && argv[at][1]; at++) {
        char *word = argv[at] + 1, *value;
        int is_long = *word == '-';
        if (is_long && !word[1]) {
            at++;
            break;
        }
        do {
            value = NULL;
            if (is_long) {
                value = strchr (++word, '=');
                size_t n = value ? (size_t) (value++ - word) : strlen (word);
                for (o = dq_options; o->name && (strlen (o->name) != n || strncmp (o->name, word, n)); o++)
                    ;
                if (!o->name)
                    dp_usage ("unknown option --%.*s", (int) n, word);
                if (value && !o->value)
                    dp_usage ("--%s option does not take a value", o->name);
                if (!value && o->value && !(value = argv[++at]))
                    dp_usage ("--%s option takes a value", o->name);
                word = "";
            } else {
                for (o = dq_options; o->name && o->letter != *word; o++)
                    ;
                if (!o->name)
                    dp_usage ("unknown option -%c", *word);
                word++;
                if (o->value) {
                    if (*word)
                        value = word + (*word == '=');
                    else if (!(value = argv[++at]))
                        dp_usage ("-%c option takes a value", o->letter);
                    word = "";
                }
            }
            switch (o->id) {
            case DQ_ADMINDIR: dir = value; break;
            case DQ_ROOT: root = value; root_given = 1; dir = NULL; break;
            case DQ_AVAILABLE: dq.available = 1; break;
            case DQ_NO_PAGER: dq.no_pager = 1; break;
            case DQ_FORMAT: dq.format = value; break;
            default:
                if (action && (o->action || o->id == DQ_VERSION || o->id == DQ_HELP))
                    dp_usage ("conflicting actions %s and %s", dq_option_text (o), dq_option_text (action));
                action = o;
            }
        } while (*word);
    }
    if (action && action->id == DQ_HELP) {
        if (!bos_gnu_help ("dpkg-query"))
            builtin_help ();
        dp_exit (0);
    }
    if (action && action->id == DQ_VERSION) {
        puts ("Debian dpkg-query package management program query tool version 1.22.22 (" DP_NATIVE ").");
        dp_exit (0);
    }
    if (dir)
        dq.dir = dp_folder (dir);
    else if (root_given)
        dq.dir = dp_folder (dp_text ("%s/var/lib/dpkg", root));
    else
        dq.dir = dp_text ("%s/var/lib/dpkg", *root ? dp_folder (root) : "");
    if (!action)
        dp_usage ("need an action option");
    dp_exit (action->action (argv + at, action->name));
}

int
dpkg_query_builtin (WORD_LIST *list)
{
    struct sigaction now;

    memset (&dq, 0, sizeof dq);
    dq.pipe_ignored = !sigaction (SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
    return bos_run_apart (list, dq_main);
}

char *dpkg_query_doc[] = {
    "Show what the package database of a Debian system knows.",
    "",
    "Actions, one of them:",
    "  -W, --show [PATTERN]...      one line for each package, as --showformat says",
    "  -l, --list [PATTERN]...      a table of the packages with their state",
    "  -s, --status [PACKAGE]...    the entry of each package in the database",
    "  -p, --print-avail [PACKAGE]...",
    "                               the entry in the list of available packages",
    "  -L, --listfiles PACKAGE...   the files that came with each package",
    "  -S, --search PATTERN...      the packages that a file came from",
    "  -c, --control-path PACKAGE [FILE]",
    "                               where the control files are",
    "      --control-list PACKAGE   the names of the control files",
    "      --control-show PACKAGE FILE",
    "                               the text of one control file",
    "  -?, --help                   show this help",
    "      --version                show the version",
    "",
    "Options, before the first operand:",
    "  -f, --showformat=FORMAT      what --show writes for each package",
    "      --admindir=FOLDER        the folder of the database; /var/lib/dpkg is usual",
    "      --root=FOLDER            the folder that has the system in it",
    "      --load-avail             let --show and --list read what is available too",
    "      --no-pager               write a long list to the terminal as it is",
    "",
    "Without PATTERN or PACKAGE, all that are installed are shown. In PATTERN the",
    "signs *, ? and [...] work as in names of files, also in NAME:ARCHITECTURE.",
    "In FORMAT, ${FIELD} is a field of the entry and ${FIELD;WIDTH} gives it a",
    "width, with - for text at the left; \\n, \\r, \\t and \\\\ are signs of their own.",
    "",
    "Exit Status:",
    "0; 1 if a package or a file was not found; 2 for errors.",
    (char *) NULL
};

struct builtin dpkg_query_struct = {
    "dpkg-query", dpkg_query_builtin, BUILTIN_ENABLED, dpkg_query_doc,
    "dpkg-query [OPTION]... ACTION [ARGUMENT]...", 0
};
