/* SPDX-License-Identifier: MIT */
/* dpkg-divert: let a file of a package go to another place. Written for
   bash-os from the manual page and the observed behaviour of dpkg 1.22. */
#include <config.h>
#include <sys/types.h>
#include <signal.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "dpkg-tool.h"

static const char *dv_package, *dv_to, *dv_test, *dv_quiet;
static int dv_local, dv_rename, dv_pipe_ignored;

/* ---- the table ---- */

/* The diversion that has something to do with PATH, or NULL. */
static struct dp_diversion *
dv_find (const char *path)
{
    for (size_t i = 0; i < dp_ndiversions; i++)
        if (!strcmp (dp_diversions[i].from, path))
            return dp_diversions + i;
    for (size_t i = 0; i < dp_ndiversions; i++)
        if (!strcmp (dp_diversions[i].to, path))
            return dp_diversions + i;
    return NULL;
}

static int
dv_compare (const void *a, const void *b)
{
    const struct dp_diversion *x = *(struct dp_diversion *const *) a, *y = *(struct dp_diversion *const *) b;
    unsigned long m = dp_path_bin (x->from), n = dp_path_bin (y->from);

    return m != n ? m < n ? -1 : 1 : x < y ? -1 : x > y;
}

/* All diversions in the order in which dpkg writes them; NULL after them. */
static struct dp_diversion **
dv_sorted (void)
{
    struct dp_diversion **all = xmalloc ((dp_ndiversions + 1) * sizeof *all);
    size_t n = 0;

    for (size_t i = 0; i < dp_ndiversions; i++)
        if (strcmp (dp_diversions[i].from, dp_diversions[i].to))
            all[n++] = dp_diversions + i;
    if (n)
        qsort (all, n, sizeof *all, dv_compare);
    all[n] = NULL;
    return all;
}

/* What D is, in words. PKG is NULL for any package, ":" for none. */
static const char *
dv_text (const char *from, const char *to, const char *pkg)
{
    int local = pkg && !strcmp (pkg, ":");

    return dp_text ("%sdiversion of %s%s%s%s%s", !pkg ? "any " : local ? "local " : "", from, to ? " to " : "",
                    to ? to : "", pkg && !local ? " by " : "", pkg && !local ? pkg : "");
}

/* Write the table without the diversion GONE. */
static void
dv_write (const struct dp_diversion *gone)
{
    const char *path = dp_text ("%s/diversions", dp_admindir);
    FILE *out = dp_replace_begin (path);

    for (struct dp_diversion **d = dv_sorted (); *d; d++)
        if (*d != gone)
            fprintf (out, "%s\n%s\n%s\n", (*d)->from, (*d)->to, (*d)->pkg);
    dp_replace_end (out, path);
}

/* ---- the files ---- */

struct dv_file { const char *path; struct stat st; int there; };

static struct dv_file
dv_file (const char *name)
{
    struct dv_file f = { .path = dp_text ("%s%s", dp_instdir, name) };

    f.there = !lstat (f.path, &f.st);
    if (!f.there && errno != ENOENT)
        dp_error ("cannot stat file '%s': %s", f.path, strerror (errno));
    return f;
}

/* End if no file can be made beside F. */
static void
dv_check_folder (const struct dv_file *f)
{
    const char *probe = dp_text ("%s.dpkg-divert.tmp", f->path);
    int fd = open (probe, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);

    if (fd < 0)
        dp_error ("error checking '%s': %s", f->path, strerror (errno));
    close (fd);
    unlink (probe);
}

/* Is there something to move from FROM to TO? End if that must not be. */
static int
dv_check_move (const struct dv_file *from, const struct dv_file *to)
{
    if (!from->there)
        return 0;
    dv_check_folder (from);
    dv_check_folder (to);
    if (to->there && (from->st.st_dev != to->st.st_dev || from->st.st_ino != to->st.st_ino))
        dp_error ("rename involves overwriting '%s' with\n  different file '%s', not allowed", to->path, from->path);
    return 1;
}

/* Copy the file FROM to TO on another file system. */
static void
dv_copy (const struct dv_file *from, const char *to)
{
    const char *part = dp_text ("%s.dpkg-divert.tmp", to);
    const struct stat *st = &from->st;
    struct timespec times[2] = { st->st_atim, st->st_mtim };
    char buffer[65536];
    ssize_t n;

    if (S_ISLNK (st->st_mode)) {
        if ((n = readlink (from->path, buffer, sizeof buffer - 1)) < 0)
            dp_error ("unable to read link '%s': %s", from->path, strerror (errno));
        buffer[n] = '\0';
        unlink (part);
        if (symlink (buffer, part) || lchown (part, st->st_uid, st->st_gid))
            dp_error ("cannot copy '%s' to '%s': %s", from->path, to, strerror (errno));
    } else if (S_ISREG (st->st_mode)) {
        int in = open (from->path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW), out = -1, bad;
        if (in < 0)
            dp_error ("unable to open file '%s': %s", from->path, strerror (errno));
        unlink (part);
        if ((out = open (part, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600)) < 0)
            dp_error ("unable to create file '%s': %s", part, strerror (errno));
        while ((n = read (in, buffer, sizeof buffer)) > 0)
            for (ssize_t done = 0, put; done < n; done += put)
                if ((put = write (out, buffer + done, (size_t) (n - done))) < 0) {
                    int e = errno;
                    unlink (part);
                    dp_error ("cannot copy '%s' to '%s': %s", from->path, part, strerror (e));
                }
        bad = n < 0 || (geteuid () == 0 && fchown (out, st->st_uid, st->st_gid)) || fchmod (out, st->st_mode & 07777)
            || futimens (out, times) || fsync (out) || close (out);
        if (bad) {
            int e = errno;
            unlink (part);
            dp_error ("cannot copy '%s' to '%s': %s", from->path, part, strerror (e));
        }
        close (in);
    } else
        dp_error ("cannot rename '%s' to '%s': %s", from->path, to, strerror (EXDEV));
    if (rename (part, to))
        dp_error ("cannot rename '%s' to '%s': %s", part, to, strerror (errno));
}

static void
dv_move (const struct dv_file *from, const struct dv_file *to)
{
    if (rename (from->path, to->path)) {
        if (errno != EXDEV)
            dp_error ("cannot rename '%s' to '%s': %s", from->path, to->path, strerror (errno));
        dv_copy (from, to->path);
    }
    /* two names of one file: rename left both of them */
    if (unlink (from->path) && errno != ENOENT)
        dp_error ("unable to remove copied source file '%s': %s", from->path, strerror (errno));
}

/* ---- the actions ---- */

static struct dp_db *
dv_open (void)
{
    struct dp_db *db = dp_open (dp_admindir, 0);

    dp_load_diversions (db);
    for (size_t i = 0; i < dp_ndiversions; i++)
        dp_lower (dp_diversions[i].pkg);
    return db;
}

static void
dv_check_name (const char *name)
{
    if (*name != '/')
        dp_usage ("filename \"%s\" is not absolute", name);
    if (strchr (name, '\n'))
        dp_usage ("file may not contain newlines");
}

static void
dv_ask_rename (void)
{
    if (dv_rename < 0) {
        dp_warning ("please specify --no-rename explicitly, the default will change to --rename in 1.20.x");
        dv_rename = 0;
    }
}

/* Which package was meant: ":" for a local diversion, NULL for any. */
static const char *
dv_owner (int adding)
{
    if (dv_local || (adding && !dv_package))
        return ":";
    return dv_package ? dp_lower (savestring (dv_package)) : NULL;
}

static void __attribute__ ((format (printf, 1, 2)))
dv_say (const char *format, ...)
{
    va_list args;

    if (dv_quiet)
        return;
    va_start (args, format);
    vprintf (format, args);
    va_end (args);
    putchar ('\n');
    fflush (stdout);
}

/* Does one of the packages of SET have the file NAME? */
static int
dv_has (const struct dp_db *db, const struct dp_set *set, const char *name)
{
    for (size_t i = 0; set && i < set->count; i++) {
        dp_load_files (db, set->pkgs[i]);
        for (size_t j = 0; j < set->pkgs[i]->nfiles; j++)
            if (!strcmp (set->pkgs[i]->files[j], name))
                return 1;
    }
    return 0;
}

/* Does the package PKG, which moves its file NAME away, have that file? If
   not, warn if an essential one has it. */
static int
dv_owned (struct dp_db *db, const char *name, const char *pkg)
{
    if (dv_has (db, dp_find_set (db, pkg, 0), name))
        return 1;
    for (size_t i = 0; i < db->nsets; i++) {
        const char *value = NULL;
        for (size_t j = 0; j < db->sets[i]->count && !value; j++)
            value = db->sets[i]->pkgs[j]->value[DF_ESSENTIAL];
        if (value && !strcasecmp (value, "yes") && dv_has (db, db->sets[i], name)) {
            dp_warning ("diverting file '%s' from an Essential package with rename is dangerous, use --no-rename", name);
            break;
        }
    }
    return 0;
}

static int
dv_add (char **args)
{
    dv_ask_rename ();
    if (!args[0] || args[1])
        dp_usage ("--%s needs a single argument", "add");
    dv_check_name (args[0]);
    struct dp_db *db = dv_open ();
    struct dv_file from = dv_file (args[0]);
    if (from.there && S_ISDIR (from.st.st_mode))
        dp_usage ("cannot divert directories");

    const char *name = dp_path (args[0]), *to = dp_path (dv_to ? dv_to : dp_text ("%s.distrib", name));
    const char *pkg = dv_owner (1), *text = dv_text (name, to, pkg);
    if (!strcmp (name, to))
        dp_usage ("cannot divert file '%s' to itself", name);
    const struct dp_diversion *old = dv_find (name);
    if (!old || !strcmp (old->from, old->to))
        old = dv_find (to);
    if (old && strcmp (old->from, old->to)) {
        if (strcmp (old->from, name) || strcmp (old->to, to) || strcmp (old->pkg, pkg))
            dp_error ("'%s' clashes with '%s'", dv_text (name, to, dv_local || !dv_package ? pkg : dv_package), dv_text (old->from, old->to, old->pkg));
        dv_say ("Leaving '%s'", text);
        return 0;
    }
    dv_say ("Adding '%s'", text);
    from.path = dp_text ("%s%s", dp_instdir, name);
    struct dv_file target = { 0 };
    if (dv_rename) {
        target = (struct dv_file) { .path = dp_text ("%s%s", dp_instdir, to) };
        target.there = !lstat (target.path, &target.st);
        dv_rename = dv_check_move (&from, &target);
        if (dv_rename && dv_owned (db, name, pkg)) {
            dv_say ("Ignoring request to rename file '%s' owned by diverting package '%s'", name, pkg);
            dv_rename = 0;
        }
    }
    if (dv_test)
        return 0;
    dp_diversions = xrealloc (dp_diversions, (dp_ndiversions + 1) * sizeof *dp_diversions);
    dp_diversions[dp_ndiversions++] = (struct dp_diversion) { (char *) name, (char *) to, (char *) pkg };
    dv_write (NULL);
    if (dv_rename)
        dv_move (&from, &target);
    return 0;
}

static int
dv_remove (char **args)
{
    dv_ask_rename ();
    if (!args[0] || args[1])
        dp_usage ("--%s needs a single argument", "remove");
    dv_check_name (args[0]);
    dv_open ();
    const char *name = dp_path (args[0]), *to = dv_to ? dp_path (dv_to) : NULL, *pkg = dv_owner (0);
    const struct dp_diversion *old = NULL;

    for (size_t i = 0; i < dp_ndiversions && !old; i++)
        if (!strcmp (dp_diversions[i].from, name) && strcmp (name, dp_diversions[i].to))
            old = dp_diversions + i;
    if (!old) {
        dv_say ("No diversion '%s', none removed.", dv_text (name, to, pkg));
        return 0;
    }
    const char *text = dv_text (old->from, old->to, old->pkg);
    if (to && strcmp (to, old->to))
        dp_error ("mismatch on divert-to\n  when removing '%s'\n  found '%s'", dv_text (name, to, pkg), text);
    if (pkg && strcmp (pkg, old->pkg))
        dp_error ("mismatch on package\n  when removing '%s'\n  found '%s'", dv_text (name, to, pkg), text);
    dv_say ("Removing '%s'", text);
    struct dv_file from = { 0 }, target = { 0 };
    if (dv_rename) {
        from = dv_file (old->to);
        target = dv_file (old->from);
        dv_rename = dv_check_move (&from, &target);
    }
    if (dv_test)
        return 0;
    dv_write (old);
    if (dv_rename)
        dv_move (&from, &target);
    return 0;
}

static int
dv_list (char **args)
{
    dv_open ();
    for (struct dp_diversion **d = dv_sorted (); *d; d++) {
        int wanted = !args[0];
        for (char **a = args; *a && !wanted; a++)
            wanted = !fnmatch (*a, (*d)->from, 0) || !fnmatch (*a, (*d)->to, 0)
                || (strcmp ((*d)->pkg, ":") && !fnmatch (*a, (*d)->pkg, 0));
        if (wanted)
            puts (dv_text ((*d)->from, (*d)->to, (*d)->pkg));
    }
    return 0;
}

static int
dv_true_name (char **args)
{
    if (!args[0] || args[1])
        dp_usage ("--%s needs a single argument", "truename");
    dv_check_name (args[0]);
    dv_open ();
    const char *name = dp_path (args[0]);
    const struct dp_diversion *d = dv_find (name);
    puts (d ? d->to : name);
    return 0;
}

static int
dv_list_package (char **args)
{
    if (!args[0] || args[1])
        dp_usage ("--%s needs a single argument", "listpackage");
    dv_check_name (args[0]);
    dv_open ();
    const struct dp_diversion *d = dv_find (dp_path (args[0]));
    if (d && strcmp (d->from, d->to))
        puts (strcmp (d->pkg, ":") ? d->pkg : "LOCAL");
    return 0;
}

static int
dv_help (char **args)
{
    if (!bos_gnu_help ("dpkg-divert"))
        builtin_help ();
    dp_exit (0);
}

static int
dv_version (char **args)
{
    puts ("Debian dpkg-divert version 1.22.22 (" DP_NATIVE ").");
    dp_exit (0);
}

/* ---- the command line ---- */

static void
dv_set_package (const char *name)
{
    if (strchr (name, '\n'))
        dp_usage ("package may not contain newlines");
    dv_package = name;
    dv_local = 0;
}

static void
dv_set_local (const char *none)
{
    dv_local = 1;
}

static void
dv_set_to (const char *to)
{
    if (*to != '/')
        dp_usage ("filename \"%s\" is not absolute", to);
    if (strchr (to, '\n'))
        dp_usage ("divert-to may not contain newlines");
    dv_to = to;
}

static void
dv_set_rename (const char *none)
{
    dv_rename = 1;
}

static void
dv_set_no_rename (const char *none)
{
    dv_rename = 0;
}

static const struct dp_option dv_options[] = {
    { "add", 0, DO_FLAG, dv_add, NULL, NULL }, { "remove", 0, DO_FLAG, dv_remove, NULL, NULL },
    { "list", 0, DO_FLAG, dv_list, NULL, NULL }, { "listpackage", 0, DO_FLAG, dv_list_package, NULL, NULL },
    { "truename", 0, DO_FLAG, dv_true_name, NULL, NULL }, { "help", '?', DO_FLAG, dv_help, NULL, NULL },
    { "version", 0, DO_FLAG, dv_version, NULL, NULL }, { "admindir", 0, DO_VALUE, NULL, &dp_admindir, NULL },
    { "instdir", 0, DO_VALUE, NULL, &dp_instdir, NULL }, { "root", 0, DO_VALUE, NULL, NULL, dp_set_root },
    { "quiet", 0, DO_FLAG, NULL, &dv_quiet, NULL }, { "test", 0, DO_FLAG, NULL, &dv_test, NULL },
    { "local", 0, DO_FLAG, NULL, NULL, dv_set_local }, { "package", 0, DO_VALUE, NULL, NULL, dv_set_package },
    { "divert", 0, DO_VALUE, NULL, NULL, dv_set_to }, { "rename", 0, DO_FLAG, NULL, NULL, dv_set_rename },
    { "no-rename", 0, DO_FLAG, NULL, NULL, dv_set_no_rename }, { NULL, 0, 0, NULL, NULL, NULL }
};

static void
dv_main (int argc, char **argv)
{
    const char *script = bos_exported ("DPKG_MAINTSCRIPT_PACKAGE");

    dv_package = script ? savestring (script) : NULL;
    dv_to = dv_test = dv_quiet = NULL;
    dv_local = 0;
    dv_rename = -1;
    dp_hint = "Use --help for help about diverting files.";
    dp_begin ("dpkg-divert", dv_pipe_ignored);
    dp_folders_begin ();
    int at = dp_options (argc, argv, dv_options);
    dp_folders_end ();
    int status = dp_action ? dp_action->action (argv + at) : dv_add (argv + at);
    fflush (stdout);
    dp_end (status);
}

int
dpkg_divert_builtin (WORD_LIST *list)
{
    struct sigaction now;

    dv_pipe_ignored = !sigaction (SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
    return bos_run_apart (list, dv_main);
}

char *dpkg_divert_doc[] = {
    "Let a file of a package go to another place, so that one of your own can",
    "take its name.",
    "",
    "Commands; --add is meant when there is none:",
    "  --add FILE               from now on packages install FILE elsewhere",
    "  --remove FILE            end that",
    "  --list [PATTERN]...      all diversions, or those with a name like PATTERN",
    "  --listpackage FILE       the package that asked for the diversion of FILE;",
    "                           LOCAL if it was the administrator",
    "  --truename FILE          where FILE of a package really is",
    "",
    "Options:",
    "  --divert NAME            the other place; FILE.distrib is usual",
    "  --package PACKAGE        PACKAGE asks for it, and its own FILE stays",
    "  --local                  the administrator does, for all packages (usual)",
    "  --rename                 also move the file that is there now, or back",
    "  --no-rename              leave it where it is",
    "  --admindir FOLDER        the folder of the database; /var/lib/dpkg is usual",
    "  --instdir FOLDER         the folder that has the files",
    "  --root FOLDER            the folder that has both",
    "  --test                   only say what would be done",
    "  --quiet                  say less",
    "  --help                   show this help",
    "  --version                show the version",
    "",
    "With --remove, --package or --local and --divert have to fit if they are given.",
    "",
    "Exit Status:",
    "0; 2 for errors.",
    (char *) NULL
};

struct builtin dpkg_divert_struct = {
    "dpkg-divert", dpkg_divert_builtin, BUILTIN_ENABLED, dpkg_divert_doc,
    "dpkg-divert [OPTION]... [COMMAND] [FILE]", 0
};
