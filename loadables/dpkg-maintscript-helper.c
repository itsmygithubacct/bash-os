/* SPDX-License-Identifier: MIT */
/* dpkg-maintscript-helper: for the scripts of a package, the removal and new
   name of configuration files, and folders that become links or the reverse.
   Written for bash-os from the manual page and the observed behaviour of dpkg
   1.22. */
#include <config.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "command-run.h"
#include "run-apart.h"
#include "dpkg-tool.h"
#include "dpkg-md5.h"

static int dm_pipe_ignored;

/* What the call is about: the script, its arguments, and the package. */
static struct {
    const char *script, *action, *version;
    const char *prior, *package;
    struct dp_pkg *entry;
} dm;

/* An error, with status 1. */
#define DM_FAIL(...) (dp_notice ("error: " __VA_ARGS__), fflush (stdout), dp_end (1))

static void __attribute__ ((noreturn))
dm_usage (const char *text)
{
    dp_notice ("error: %s\n\nUse '%s --help' for program usage information.", text, dp_program);
    dp_end (1);
}

/* ---- files; all paths are in the system below dp_root ---- */

static const char *
dm_disk (const char *path, const char *end)
{
    return dp_text ("%s%s%s", dp_root, path, end);
}

static mode_t
dm_type (const char *at)
{
    struct stat st;

    return lstat (at, &st) ? 0 : st.st_mode & S_IFMT;
}

/* Is there something at AT, where links are followed? */
static int
dm_there (const char *at, mode_t type)
{
    struct stat st;

    return !stat (at, &st) && (!type || (st.st_mode & S_IFMT) == type);
}

/* PROGRAM with up to four arguments; the script ends if it fails. */
static void
dm_run (const char *program, const char *a, const char *b, const char *c, const char *d)
{
    const char *argv[] = { program, a, b, c, d, NULL };
    int status;

    fflush (stdout);
    pid_t pid = fork ();
    if (!pid) {
        bos_exec_program (program, (char **) argv, environ, 1);
        fprintf (stderr, "%s: error: %s: %s\n", dp_program, program, strerror (errno));
        _exit (127);
    }
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (pid < 0 || status)
        dp_end (pid > 0 && WIFEXITED (status) ? WEXITSTATUS (status) : 1);
}

static void
dm_move (const char *from, const char *to)
{
    if (dm_there (to, S_IFDIR) || rename (from, to))
        dm_run ("mv", "-f", "--", from, to);
}

/* ---- the package ---- */

static struct dp_pkg *
dm_entry (void)
{
    static struct dp_db *db;

    if (!db) {
        const char *admin = bos_exported ("DPKG_ADMINDIR"), *why;
        dp_admindir = admin && *admin ? savestring (admin) : dp_text ("%s/var/lib/dpkg", dp_root);
        dp_instdir = "";
        db = dp_open (dp_admindir, 0);
        dm.entry = dp_look_up (db, dm.package, &why);
        if (dm.entry && dm.entry->state == DP_NOT_INSTALLED)
            dm.entry = NULL;
        if (dm.entry)
            dp_load_files (db, dm.entry);
    }
    return dm.entry;
}

static int
dm_owns (const char *path)
{
    static struct dp_db paths;
    struct dp_pkg *p = dm_entry ();

    if (!p) {
        fflush (stdout);
        fprintf (stderr, "dpkg-query: package '%s' is not installed\n"
                 "Use dpkg --contents (= dpkg-deb --contents) to list archive files contents.\n", dp_spec_name (dm.package));
        return 0;
    }
    if (!paths.nsets)
        for (size_t i = 0; i < p->nfiles; i++)
            dp_find_set (&paths, p->files[i], 1);
    return dp_find_set (&paths, path, 0) != NULL;
}

/* The next configuration file of the package in *TEXT, and its sum. */
static char *
dm_next_conf (char **text, char **sum)
{
    for (char *line; *text && (line = strsep (text, "\n"));) {
        line += strspn (line, " ");
        char *end = line + strlen (line);
        for (const char *const *word = (const char *const []) { " remove-on-upgrade", " obsolete", NULL }; *word; word++) {
            size_t n = strlen (*word);
            if ((size_t) (end - line) > n && !strcmp (end - n, *word))
                *(end -= n) = '\0';
        }
        if (*line && (*sum = strrchr (line, ' '))) {
            *(*sum)++ = '\0';
            return line;
        }
    }
    return NULL;
}

static char *
dm_confs (void)
{
    struct dp_pkg *p = dm_entry ();
    const char *text = p ? p->value[DF_CONFFILES] : NULL;

    if (!p)
        fprintf (stderr, "dpkg-query: no packages found matching %s\n", dm.package);
    return savestring (text ? text : "");
}

/* Did nobody change the configuration file PATH? */
static int
dm_unchanged (const char *path)
{
    char *text = dm_confs (), *name, *sum, now[33];

    while ((name = dm_next_conf (&text, &sum)))
        if (!strcmp (name, path))
            return !dk_md5 (dm_disk (path, ""), now) && !strcmp (now, sum);
    return 0;
}

/* Is this an update from a version that the change is for? */
static int
dm_applies (void)
{
    struct dp_version a, b;
    int hard;

    if (!dm.version || !*dm.version)
        return 0;
    if (!*dm.prior)
        return 1;
    const char *why = dp_parse_version (savestring (dm.version), &a, &hard);
    if (why)
        fprintf (stderr, "dpkg: %s: version '%s' has bad syntax: %s\n", hard ? "error" : "warning", dm.version, why);
    if (hard)
        return 0;
    dp_parse_version (savestring (dm.prior), &b, &hard);
    return dp_compare (&a, &b) <= 0;
}

/* The three moments that matter. */
static int
dm_before (void)
{
    return !strcmp (dm.script, "preinst") && (!strcmp (dm.action, "install") || !strcmp (dm.action, "upgrade"))
        && dm_applies ();
}

static int
dm_after (void)
{
    return !strcmp (dm.script, "postinst") && !strcmp (dm.action, "configure");
}

static int
dm_undo (void)
{
    return !strcmp (dm.script, "postrm") && (!strcmp (dm.action, "abort-install") || !strcmp (dm.action, "abort-upgrade"))
        && dm_applies ();
}

static int
dm_purge (void)
{
    return !strcmp (dm.script, "postrm") && !strcmp (dm.action, "purge");
}

/* ---- configuration files ---- */

/* Move PATH out of the way; what the user has changed goes to another name. */
static void
dm_conf_aside (const char *path, const char *changed)
{
    const char *at = dm_disk (path, "");

    if (!dm_there (at, 0) || !dm_owns (path))
        return;
    if (dm_unchanged (path))
        dm_move (at, dm_disk (path, ".dpkg-remove"));
    else if (changed)
        dm_move (at, dm_disk (path, changed));
}

static void
dm_conf_back (const char *path, const char *end, const char *how)
{
    if (!dm_there (dm_disk (path, end), 0))
        return;
    printf ("Reinstalling %s that was %s\n", dm_disk (path, ""), how);
    dm_move (dm_disk (path, end), dm_disk (path, ""));
}

static void
dm_remove_conf (char **args)
{
    const char *path = args[0], *at = dm_disk (path, ""), *changed = dm_disk (path, ".dpkg-backup");
    const char *old = dm_disk (path, ".dpkg-remove"), *kept = dm_disk (path, ".dpkg-bak");

    if (dm_before ())
        dm_conf_aside (path, ".dpkg-backup");
    else if (dm_after () && dm_applies ()) {
        if (dm_there (changed, 0)) {
            printf ("Obsolete conffile %s has been modified by you.\nSaving as %s ...\n", at, kept);
            dm_move (changed, kept);
        }
        if (dm_there (old, 0)) {
            printf ("Removing obsolete conffile %s ...\n", at);
            unlink (old);
        }
    } else if (dm_purge ()) {
        unlink (kept);
        unlink (old);
        unlink (changed);
    } else if (dm_undo ()) {
        dm_conf_back (path, ".dpkg-remove", "moved away");
        dm_conf_back (path, ".dpkg-backup", "backed-up");
    }
}

static void
dm_rename_conf (char **args)
{
    const char *from = dm_disk (args[0], ""), *to = dm_disk (args[1], ""), *old = dm_disk (args[0], ".dpkg-remove");

    if (dm_before ())
        dm_conf_aside (args[0], NULL);
    else if (dm_after () && dm_applies ()) {
        unlink (old);
        if (dm_there (from, 0) && dm_owns (args[0])) {
            printf ("Preserving user changes to %s (renamed from %s)...\n", to, from);
            if (dm_there (to, 0))
                dm_move (to, dm_disk (args[1], ".dpkg-new"));
            dm_move (from, to);
        }
    } else if (dm_undo ())
        dm_conf_back (args[0], ".dpkg-remove", "moved away");
}

/* ---- folders and links ---- */

/* Where a link at PATH with the text TO leads. */
static const char *
dm_target (const char *path, const char *to)
{
    return *to == '/' ? to : dp_text ("%.*s/%s", (int) (strrchr (path, '/') - path), path, to);
}

/* Is there a link at AT that says TO, or that leads to the full path TO? */
static int
dm_leads (const char *at, const char *to)
{
    char now[PATH_MAX];
    ssize_t n = readlink (at, now, sizeof now - 1);

    if (n < 0)
        return 0;
    now[n] = '\0';
    if (!strcmp (now, to))
        return 1;
    char *here = realpath (at, NULL);
    if (!here && errno == ENOENT) {     /* the last part may be missing */
        const char *next = dm_target (at, now), *slash = strrchr (next, '/');
        char *folder = realpath (slash == next ? "/" : dp_text ("%.*s", (int) (slash - next), next), NULL);
        if (folder)
            here = (char *) dp_text ("%s%s", strcmp (folder, "/") ? folder : "", slash);
    }
    return here && !strcmp (here, to);
}

static void
dm_link_to_folder (char **args)
{
    const char *at = dm_disk (args[0], ""), *saved = dm_disk (args[0], ".dpkg-backup");

    if (dm_before ()) {
        if (dm_leads (at, args[1]))
            dm_move (at, saved);
    } else if (dm_after ()) {
        if (dm_leads (saved, args[1]))
            unlink (saved);
    } else if (dm_purge ()) {
        if (S_ISLNK (dm_type (saved)))
            unlink (saved);
    } else if (dm_undo () && !dm_there (at, 0) && dm_leads (saved, args[1])) {
        printf ("Restoring backup of %s ...\n", at);
        dm_move (saved, at);
    }
}

/* Tell what is in the folder PATH and not from the package. */
static int
dm_strangers (const char *path)
{
    int found = 0;

    if (!dm_owns (path)) {
        dp_notice ("error: file '%s' not owned by package '%s'", path, dm.package);
        found = 1;
    }
    if (!S_ISDIR (dm_type (dm_disk (path, ""))))
        return found;
    DIR *dir = opendir (dm_disk (path, ""));
    for (struct dirent *e; dir && (e = readdir (dir));)
        if (strcmp (e->d_name, ".") && strcmp (e->d_name, ".."))
            found |= dm_strangers (dp_text ("%s%s%s", path, path[strlen (path) - 1] == '/' ? "" : "/", e->d_name));
    if (dir)
        closedir (dir);
    return found;
}

/* The file that marks a folder as one that is to become a link. dpkg keeps the
   folder for it, and unpacks into it. */
#define DM_MARK "/.dpkg-staging-dir"

static void
dm_folder_aside (const char *path)
{
    char *text = dm_confs (), *name, *sum;
    size_t n = strlen (path);

    while ((name = dm_next_conf (&text, &sum)))
        if (!strncmp (name, path, n) && name[n] == '/')
            DM_FAIL ("directory '%s' contains conffiles, cannot switch to symlink", path);
    if (dm_strangers (path))
        DM_FAIL ("directory '%s' contains files not owned by package %s, cannot switch to symlink", path, dm.package);
    dm_move (dm_disk (path, ""), dm_disk (path, ".dpkg-backup"));
    int fd = mkdir (dm_disk (path, ""), 0777) ? -1 : open (dm_disk (path, DM_MARK), O_WRONLY | O_CREAT | O_CLOEXEC, 0666);
    if (fd < 0)
        DM_FAIL ("cannot create '%s': %s", dm_disk (path, DM_MARK), strerror (errno));
    close (fd);
}

static void
dm_folder_done (const char *path, const char *to)
{
    const char *at = dm_disk (path, ""), *into = dm_disk (dm_target (path, to), "");

    unlink (dm_disk (path, DM_MARK));
    DIR *dir = opendir (at);
    for (struct dirent *e; dir && (e = readdir (dir));)
        if (strcmp (e->d_name, ".") && strcmp (e->d_name, ".."))
            dm_run ("mv", "-f", "--", dp_text ("%s/%s", at, e->d_name), dp_text ("%s/", into));
    if (dir)
        closedir (dir);
    if (rmdir (at) || symlink (to, at))
        DM_FAIL ("cannot make '%s' a link: %s", at, strerror (errno));
    dm_run ("rm", "-rf", "--", dm_disk (path, ".dpkg-backup"), NULL);
}

static void
dm_folder_to_link (char **args)
{
    const char *path = args[0], *at = dm_disk (path, ""), *saved = dm_disk (path, ".dpkg-backup");

    if (dm_before ()) {
        if (S_ISDIR (dm_type (at)))
            dm_folder_aside (path);
    } else if (dm_after ()) {
        if (dm_there (saved, S_IFDIR) && S_ISDIR (dm_type (at)) && dm_there (dm_disk (path, DM_MARK), S_IFREG))
            dm_folder_done (path, args[1]);
    } else if (dm_purge ()) {
        if (dm_there (saved, S_IFDIR))
            dm_run ("rm", "-rf", "--", saved, NULL);
    } else if (dm_undo () && dm_there (saved, S_IFDIR)) {
        int folder = S_ISDIR (dm_type (at)) && dm_there (dm_disk (path, DM_MARK), S_IFREG);
        if (!folder && !dm_leads (at, args[1]))
            return;
        printf ("Restoring backup of %s ...\n", at);
        if (folder) {
            unlink (dm_disk (path, DM_MARK));
            dm_run ("rmdir", at, NULL, NULL, NULL);
        } else
            unlink (at);
        dm_move (saved, at);
    }
}

/* ---- the program ---- */

static const struct {
    const char *name;
    void (*run) (char **args);
    const char *first, *second;         /* messages for the paths; the second may be another text */
    int paths, no_slash;
} dm_actions[] = {
    { "rm_conffile", dm_remove_conf, "conffile '%s' is not an absolute path", NULL, 1, 0 },
    { "mv_conffile", dm_rename_conf, "old-conffile '%s' is not an absolute path", "new-conffile '%s' is not an absolute path", 2, 0 },
    { "symlink_to_dir", dm_link_to_folder, "symlink pathname is not an absolute path", "original symlink target is missing", 1, 1 },
    { "dir_to_symlink", dm_folder_to_link, "directory parameter is not an absolute path", "new symlink target is missing", 1, 0 },
};

static int
dm_find (const char *name)
{
    int count = sizeof dm_actions / sizeof *dm_actions;

    for (int i = 0; i < count; i++)
        if (!strcmp (dm_actions[i].name, name))
            return i;
    return -1;
}

static void
dm_supports (const char *name)
{
    int missing = 0;

    for (const char *const *v = (const char *const []) { "DPKG_MAINTSCRIPT_NAME", "DPKG_MAINTSCRIPT_PACKAGE", NULL }; *v; v++) {
        const char *value = bos_exported (*v);
        if (!value || !*value) {
            dp_notice ("warning: environment variable %s missing", *v);
            missing = 1;
        }
    }
    dp_exit (missing || !name || dm_find (name) < 0);
}

static void
dm_main (int argc, char **argv)
{
    const char *root = bos_exported ("DPKG_ROOT"), *name = argc > 1 ? argv[1] : "", *value;
    char *args[4] = { "", "", "", "" };

    dp_root = savestring (root ? root : "");
    dp_begin ("dpkg-maintscript-helper", dm_pipe_ignored);
    dp_in_order = 1;
    if (!*name)
        dm_usage ("missing command");
    if (!strcmp (name, "help") || !strcmp (name, "--help") || !strcmp (name, "-?") || !strcmp (name, "-h")) {
        if (!bos_gnu_help ("dpkg-maintscript-helper"))
            builtin_help ();
        dp_exit (0);
    }
    if (!strcmp (name, "--version")) {
        puts ("Debian dpkg-maintscript-helper version 1.22.22.");
        dp_exit (0);
    }
    if (!strcmp (name, "supports"))
        dm_supports (argv[2]);
    int k = dm_find (name);
    if (k < 0)
        dm_usage (dp_text ("command %s is unknown\nHint: upgrading dpkg to a newer version might help.", name));

    /* the action's own arguments, then "--" and those of the script */
    int at = 2, own = k ? 4 : 3;
    while (at < argc && strcmp (argv[at], "--"))
        at++;
    for (int i = 0; i < own && 2 + i < argc; i++)
        args[i] = argv[2 + i];
    if (!strcmp (args[own - 2], "--"))
        args[own - 2] = args[own - 1] = "";
    dm.prior = args[own - 2];
    if (at >= argc)
        dm_usage ("missing arguments after --");
    dm.package = args[own - 1];
    if (!*dm.package || !strcmp (dm.package, "--")) {
        const char *package = bos_exported ("DPKG_MAINTSCRIPT_PACKAGE"), *arch = bos_exported ("DPKG_MAINTSCRIPT_ARCH");
        dm.package = arch && *arch ? dp_text ("%s:%s", package ? package : "", arch) : savestring (package ? package : "");
    }
    int nothing = at + 1 >= argc || !*argv[at + 1], conffile = !strstr (name, "symlink");       /* these two look in another order */
    if (conffile && !*dm.package)
        DM_FAIL ("couldn't identify the package");
    if (conffile && nothing)
        DM_FAIL ("maintainer script parameters are missing");
    value = bos_exported ("DPKG_MAINTSCRIPT_NAME");
    if (!value || !*value)
        DM_FAIL ("environment variable DPKG_MAINTSCRIPT_NAME is required");
    dm.script = savestring (value);
    value = bos_exported ("DPKG_MAINTSCRIPT_PACKAGE");
    if (!value || !*value)
        DM_FAIL ("environment variable DPKG_MAINTSCRIPT_PACKAGE is required");
    if (!conffile && !dm_actions[k].no_slash && args[0][0] && args[0][strlen (args[0]) - 1] == '/')
        args[0][strlen (args[0]) - 1] = '\0';
    if (!conffile && !*args[0])
        DM_FAIL ("%s parameter is missing", dm_actions[k].no_slash ? "symlink" : "directory");
    if (*args[0] != '/')
        DM_FAIL ("%s", dp_text (dm_actions[k].first, args[0]));
    if (dm_actions[k].no_slash && args[0][strlen (args[0]) - 1] == '/')
        DM_FAIL ("symlink pathname ends with a slash");
    if (k && (dm_actions[k].paths == 2 ? *args[1] != '/' : !*args[1]))
        DM_FAIL ("%s", dp_text (dm_actions[k].second, args[1]));
    if (!*dm.package)
        DM_FAIL ("couldn't identify the package");
    if (nothing)
        DM_FAIL ("maintainer script parameters are missing");
    dm.action = argv[at + 1];
    dm.version = argv[at + 2];
    if (*dm.prior) {
        struct dp_version v;
        int hard;
        const char *why = dp_parse_version (savestring (dm.prior), &v, &hard);
        if (why)
            DM_FAIL ("dpkg: %s: version '%s' has bad syntax: %s", hard ? "error" : "warning", dm.prior, why);
    }
    dm_actions[k].run (args);
    dp_exit (0);
}

int
dpkg_maintscript_helper_builtin (WORD_LIST *list)
{
    struct sigaction now;

    dm_pipe_ignored = !sigaction (SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
    return bos_run_apart (list, dm_main);
}

char *dpkg_maintscript_helper_doc[] = {
    "Changes that dpkg does not make by itself when a package is updated. The",
    "same line belongs in preinst, postinst and postrm of the package; what is",
    "done depends on the script and on ARGUMENT, the arguments of the script.",
    "",
    "Commands:",
    "  supports COMMAND         succeed if COMMAND can be used here",
    "  rm_conffile FILE         delete a configuration file that the package has no",
    "                           longer; FILE.dpkg-bak has it if the user changed it",
    "  mv_conffile OLD NEW      give a configuration file another name, with the",
    "                           changes of the user",
    "  symlink_to_dir PATH OLD  PATH was a link to OLD and becomes a folder",
    "  dir_to_symlink PATH NEW  PATH was a folder and becomes a link to NEW",
    "  help, -?, --help         show this help",
    "      --version            show the version",
    "",
    "PRIOR is the last version that needs the change; without it every update has",
    "it. PACKAGE is the one that dpkg runs the script for if it is not given.",
    "",
    "Exit Status:",
    "0; 1 for errors, or if a COMMAND is not supported.",
    (char *) NULL
};

struct builtin dpkg_maintscript_helper_struct = {
    "dpkg-maintscript-helper", dpkg_maintscript_helper_builtin, BUILTIN_ENABLED, dpkg_maintscript_helper_doc,
    "dpkg-maintscript-helper COMMAND PATH... [PRIOR [PACKAGE]] -- ARGUMENT...", 0
};
