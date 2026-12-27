/* SPDX-License-Identifier: MIT */
/* dpkg: install, configure and remove the packages of a Debian system.
   Written for bash-os from the manual page, deb(5), deb-triggers(5), the
   Debian policy and the observed behaviour of dpkg 1.22. */
#include <config.h>
#include <sys/types.h>
#include <signal.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "dpkg-unpack.h"

static struct {
    int pipe_ignored, robot, recursive, pending, no_pager, no_check;
    const char *assertion, *verify_format, *config;
    char **before, **after;             /* the hooks */
    size_t nbefore, nafter;
} du;

static int
du_none (char **args)
{
    if (*args)
        dp_usage ("--%s takes no arguments", dp_action->name);
    return 0;
}

/* ---- --install, --unpack and --record-avail ---- */

static char **du_archives;
static size_t du_count;

static void
du_add (const char *path)
{
    du_archives = xrealloc (du_archives, (du_count + 1) * sizeof *du_archives);
    du_archives[du_count++] = savestring (path);
}

static int
du_find_one (const char *path, const struct stat *st, int type, struct FTW *where)
{
    size_t n = strlen (path);

    (void) where;
    if (type == FTW_F && S_ISREG (st->st_mode) && n > 4 && !strcmp (path + n - 4, ".deb"))
        du_add (path);
    return 0;
}

/* In the order of the names, folder by folder. */
static int
du_cmp_paths (const void *a, const void *b)
{
    const char *x = *(char *const *) a, *y = *(char *const *) b;

    while (*x && *x == *y)
        x++, y++;
    return (*x == '/' ? 1 : (unsigned char) *x) - (*y == '/' ? 1 : (unsigned char) *y);
}

static void
du_hooks (char **list, size_t n, const char *action)
{
    for (size_t i = 0; i < n; i++) {
        int status;
        pid_t pid = dk_fork ();
        if (!pid)
            dk_shell (list[i], (char *[]) { dp_text ("DPKG_HOOK_ACTION=%s", action), NULL });
        while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
            ;
        if (status)
            dp_error ("error executing hook '%s', exit code %d", list[i], status);
    }
}

/* The programs that the scripts of packages need. A builtin will do. */
static void
du_check_path (void)
{
    static const char *const names[] = { "sh", "rm", "tar", "diff", "dpkg-deb", "ldconfig", "start-stop-daemon" };
    const char *path = bos_exported ("PATH");
    int missing = 0;

    if (!path)
        dp_error ("PATH is not set");
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        char *list = savestring (path);
        int found = find_shell_builtin ((char *) names[i]) != NULL;
        if (!strcmp (names[i], "ldconfig") && access ("/usr/sbin/ldconfig", X_OK) && access ("/sbin/ldconfig", X_OK))
            found = 1;                  /* a system without shared libraries */
        for (char *folder; !found && (folder = strsep (&list, ":"));)
            found = !access (dp_text ("%s/%s", *folder ? folder : ".", names[i]), X_OK);
        if (!found) {
            dp_warning ("'%s' not found in PATH or not executable", names[i]);
            missing++;
        }
    }
    if (!missing || dk_forces[FO_BAD_PATH].on)
        return;
    dp_error ("%d expected program%s not found in PATH or not executable\n"
              "Note: the PATH of root should have /usr/local/sbin, /usr/sbin and /sbin", missing, missing > 1 ? "s" : "");
}

static void
du_remove_folder (void)
{
    if (dk.folder)
        dk_wipe (dk.folder);
}

/* What is said and done at the end of all changes. */
static int
du_finish (void)
{
    dk_run_todo ();
    dk_checkpoint ();
    dp_catch = NULL;
    if (!dk.no_act)
        du_hooks (du.after, du.nafter, dp_action->name);
    fflush (stdout);
    if (dk.nfailed) {
        fputs ("Errors were encountered while processing:\n", stderr);
        for (size_t i = 0; i < dk.nfailed; i++)
            fprintf (stderr, " %s\n", dk.failed[i]);
    }
    if (dk.stop)
        fputs ("Processing was halted because there were too many errors.\n", stderr);
    return dk.nfailed != 0;
}

static void
du_begin (void)
{
    if (!dk.no_act)
        du_hooks (du.before, du.nbefore, dp_action->name);
    dk_open (DK_ROOT, 0);
    du_check_path ();
}

static void
du_write_available (struct dp_db *db)
{
    const char *path = dp_text ("%s/available", dp_admindir);

    dp_sort (db);
    FILE *out = dp_replace_begin (path);
    for (size_t i = 0; i < db->nsets; i++)
        for (size_t j = 0; j < db->sets[i]->count; j++) {
            const struct dp_pkg *p = db->sets[i]->pkgs[j];
            if (!p->value[DF_VERSION] && !p->value[DF_DESCRIPTION])
                continue;
            dp_write (p, out);
            putc ('\n', out);
        }
    dp_replace_end (out, path);
}

static int
du_install (char **args)
{
    int record = dp_action->letter == 'A';
    struct stat st;

    if (!record)
        du_begin ();
    dk_log ("startup archives %s", dp_action->name);
    if (!*args)
        dp_usage (du.recursive ? "--%s --recursive needs at least one path argument"
                  : "--%s needs at least one package archive file argument", dp_action->name);
    for (; *args; args++)
        if (du.recursive) {
            size_t before = du_count;
            if (stat (*args, &st))
                dp_error ("cannot stat pathname '%s': %s", *args, strerror (errno));
            if (nftw (*args, du_find_one, 32, 0))
                dp_error ("cannot access archive '%s': %s", *args, strerror (errno));
            if (du_count > before)
                qsort (du_archives + before, du_count - before, sizeof *du_archives, du_cmp_paths);
        } else
            du_add (*args);
    if (!du_count)
        dp_error ("searched, but found no packages (files matching *.deb)");
    for (size_t i = 0; i < du_count; i++) {
        if (stat (du_archives[i], &st))
            dp_error ("cannot access archive '%s': %s", du_archives[i], strerror (errno));
        if (!S_ISREG (st.st_mode))
            dp_error ("archive '%s' is not a regular file", du_archives[i]);
    }
    if (record)
        dk_open (DK_READ, 1);
    if (dk.no_act || record) {
        const char *tmp = bos_exported ("TMPDIR");
        char *folder = dp_text ("%s/dpkg.XXXXXX", tmp && *tmp ? tmp : "/tmp");
        if (!mkdtemp (folder))
            dp_error ("unable to create temporary directory: %s", strerror (errno));
        dk.folder = folder;
        dp_at_end = du_remove_folder;
    } else
        dk.folder = dp_text ("%s/tmp.ci", dp_admindir);
    for (size_t i = 0; i < du_count && !dk.stop; i++) {
        if (dk_try (dk_unpack, du_archives[i])) {
            dk_failed ("archive", du_archives[i]);
            dk_unwind ();
        }
        dk_nundos = 0;
        for (size_t j = 0; j < dj.nleaving; j++)
            dk_own (dj.leaving[j])->leaving = 0;
        dj.nleaving = 0;
        if (!record)
            dk_incorporate ();
        dk_wipe (dk.folder);
    }
    if (record) {
        struct dp_db *db = xmalloc (sizeof *db);
        memset (db, 0, sizeof *db);
        for (size_t i = 0; i < dk.nall; i++)
            if (dk.all[i]->avail)
                dp_add_pkg (dp_find_set (db, dk.all[i]->set->name, 1), dk.all[i]->avail);
        dp_catch = NULL;
        if (!dk.no_act)
            du_write_available (db);
        return dk.nfailed != 0;
    }
    if (dp_action->letter == 'i')
        dk_run_queue ();
    return du_finish ();
}

/* ---- --configure, --triggers-only, --remove and --purge ---- */

static int
du_change (char **args)
{
    int configure = !strcmp (dp_action->name, "configure"), triggers = !strcmp (dp_action->name, "triggers-only");
    int purge = dp_action->letter == 'P', job = configure || triggers ? DK_CONFIGURE : purge ? DK_PURGE : DK_REMOVE;

    du_begin ();
    dk_log ("startup packages %s", dp_action->name);
    if (*args && du.pending)
        dp_usage ("--%s --pending does not take any non-option arguments", dp_action->name);
    if (!*args && !du.pending)
        dp_usage ("--%s (without --pending) needs at least one package name argument", dp_action->name);
    struct dp_pkg **list = xmalloc ((dk.nall + 1) * sizeof *list);
    size_t n = 0;
    if (du.pending) {
        struct dp_pkg **all = dk_by_hash ();
        for (size_t i = 0; i < dk.nall; i++) {
            struct dp_pkg *p = all[i];
            int take = triggers ? p->value[DF_PENDING] != NULL
                : configure ? (p->want == DP_INSTALL || p->want == DP_HOLD || dk_forces[FO_HOLD].on)
                    && (p->state == DP_UNPACKED || p->state == DP_HALF_CONFIGURED || p->value[DF_PENDING])
                : (p->want == DP_PURGE && p->state != DP_NOT_INSTALLED)
                    || (p->want == DP_DEINSTALL && p->state > DP_CONFIG_FILES);
            if (take)
                list[n++] = p;
        }
    }
    for (; *args; args++) {
        struct dp_pkg *p = dp_find (dk.db, *args, dp_action->name);
        if (!p) {
            /* a name that is not in the database at all */
            char *name = dp_lower (savestring (*args)), *arch = strchr (name, ':');
            if (arch)
                *arch++ = '\0';
            p = dk_new_package (name);
            if (arch && !*dp_arch (p))
                p->value[DF_ARCH] = arch;
        }
        list = xrealloc (list, (n + dk.nall + 2) * sizeof *list);
        list[n++] = p;
    }
    for (size_t i = 0; i < n; i++) {
        struct dp_pkg *p = list[i];
        dk_own (p)->named = !du.pending;
        dk_enqueue (p, job);
    }
    if (triggers)
        dk_ntodo = 0;                   /* of these packages alone */
    if (configure) {
        /* the triggers that wait from earlier runs are done too */
        struct dp_pkg **all = dk_by_hash ();
        dk_ntodo = 0;
        for (size_t i = 0; i < dk.nall; i++)
            if (all[i]->value[DF_PENDING])
                dk_add_todo (all[i]);
    }
    dk_run_queue ();
    return du_finish ();
}

/* ---- questions about packages ---- */

/* The packages that ARGS name, or all of LIST; NULL ends the list. Those that
   are not there are told. */
static struct dp_pkg **
du_packages (struct dp_pkg **list, char **args, int *status)
{
    size_t n = 0;

    if (!*args) {
        list[dk.nall] = NULL;
        return list;
    }
    for (size_t given = 0; args[given]; given++) {
        struct dp_pkg *p = dp_find (dk.db, args[given], dp_action->name);
        if (!p || p->state == DP_NOT_INSTALLED) {
            dp_notice ("package '%s' is not installed", dp_spec_name (args[given]));
            *status = 1;
            continue;
        }
        if (n >= dk.nall)
            list = xrealloc (list, (n + 2) * sizeof *list);
        list[n++] = p;
    }
    list[n] = NULL;
    return list;
}

/* A line about P for a person. */
static void
du_describe (const struct dp_pkg *p)
{
    const char *name = dp_name (p), *text = p->value[DF_DESCRIPTION];
    int size = (int) strlen (name), over = size > 20 ? size - 20 : 0;

    if (!text || !*text)
        text = "(no description available)";
    int width = (int) strcspn (text, "\n");
    printf (" %-20s %.*s\n", name, width < 57 - over ? width : over < 57 ? 57 - over : 0, text);
}

static int
du_has_info (const struct dp_pkg *p, const char *kind)
{
    return !access (dp_info_path (dk.db, p, kind), F_OK);
}

static int
du_unknown_arch (const char *arch)
{
    char *list = dp_read_file (dp_text ("%s/arch", dp_admindir), NULL);

    for (char *line; list && (line = strsep (&list, "\n"));)
        if (!strcmp (line, arch))
            return 0;
    return dp_foreign (arch);
}

/* Whether P is one of the bad cases number KIND. */
static int
du_is_bad (const struct dp_pkg *p, int kind)
{
    const char *arch = dp_arch (p);
    int there = p->state > DP_CONFIG_FILES;

    switch (kind) {
    case 0: return p->eflag;
    case 1: return !p->eflag && p->state == DP_UNPACKED;
    case 2: return !p->eflag && p->state == DP_HALF_CONFIGURED;
    case 3: return !p->eflag && p->state == DP_HALF_INSTALLED;
    case 4: return p->state == DP_TRIGGERS_AWAITED;
    case 5: return p->state == DP_TRIGGERS_PENDING;
    case 6: return there && !du_has_info (p, "list");
    case 7: return there && !du_has_info (p, "md5sums");
    case 8: return there && !*arch;
    case 9: return there && *arch && dp_bad_arch (arch) != NULL;
    default: return there && *arch && !dp_bad_arch (arch) && du_unknown_arch (arch);
    }
}

static int
du_audit (char **args)
{
    static const char *const heads[] = {
        "These packages were left in a bad state when they were installed, and have\n"
        "to be installed again before they, and what depends on them, can be used:\n",
        "These packages are unpacked but not configured. \"dpkg --configure\" does that,\n"
        "and they will not work before:\n",
        "The configuration of these packages began but did not end, most likely after\n"
        "an error. Try again with \"dpkg --configure PACKAGE\":\n",
        "These packages are only half installed. Install them again to complete that,\n"
        "or remove them with \"dpkg --remove\":\n",
        "These packages wait for the triggers that they set off in other packages.\n"
        "\"dpkg --configure --pending\" or \"dpkg --triggers-only --pending\" runs them:\n",
        "Triggers of these packages were set off but have not been run yet.\n"
        "\"dpkg --configure --pending\" or \"dpkg --triggers-only --pending\" does that:\n",
        "The database has no list of the files of these packages (the control file\n"
        "\"list\"). Install them again:\n",
        "The database has no sums of the files of these packages (the control file\n"
        "\"md5sums\"). Install them again:\n",
        "These packages have no architecture:\n",
        "The architecture of these packages is no valid name:\n",
        "The architecture of these packages is not known here, so that programs that\n"
        "install packages cannot resolve their dependencies. \"dpkg --add-architecture\"\n"
        "makes it known:\n" };
    int status = 0;

    dk_open (DK_READ, 0);
    dk.all = xrealloc (dk.all, (dk.nall + 1) * sizeof *dk.all);
    struct dp_pkg **list = du_packages (*args ? dk_by_hash () : dk.all, args, &status);
    for (int kind = 0; kind < (int) (sizeof heads / sizeof *heads); kind++) {
        int told = 0;
        for (struct dp_pkg **p = list; *p; p++)
            if (du_is_bad (*p, kind)) {
                if (!told++)
                    fputs (heads[kind], stdout);
                du_describe (*p);
            }
        if (told)
            putchar ('\n');
    }
    return 0;
}

static int
du_yet_to_unpack (char **args)
{
    du_none (args);
    dk_open (DK_READ, 0);
    struct dp_pkg **list = dk_by_hash ();
    for (size_t i = 0; i < dk.nall; i++)
        if (list[i]->want == DP_INSTALL && (list[i]->state <= DP_HALF_INSTALLED))
            du_describe (list[i]);
    return 0;
}

/* For dselect: a package that others need before they can be unpacked. */
static int
du_predep (char **args)
{
    du_none (args);
    dk_open (DK_READ, 1);
    for (size_t i = 0; i < dk.nall; i++) {
        struct dp_pkg *p = dk.all[i];
        size_t n;
        if (p->want != DP_INSTALL || p->state >= DP_UNPACKED || !p->avail || !p->avail->value[DF_FILENAME])
            continue;
        struct dk_dep *list = dk_deps (p->avail, DF_PRE_DEPENDS, &n);
        for (size_t k = 0; k < n; k++) {
            struct dp_pkg *best = NULL;
            int met = 0;
            for (size_t m = 0; m < list[k].n; m++)
                for (size_t j = 0; j < dk.nall; j++) {
                    struct dp_pkg *q = dk.all[j];
                    met |= q->state >= DP_TRIGGERS_AWAITED && dk_fits (list[k].alts + m, p, q, 0) >= FIT_NAME;
                    if (!best && q->avail && q->avail->value[DF_FILENAME] && dk_fits (list[k].alts + m, p, q->avail, 0) >= FIT_NAME)
                        best = q;
                }
            if (!met && best) {
                dp_write (best->avail, stdout);
                return 0;
            }
        }
    }
    return 1;
}

/* Compare the files of packages with the sums that came with them. */
static int
du_verify (char **args)
{
    int status = 0;

    /* Report each discrepancy as it is found. A reader such as head can
       finish long before we have checked another block of output. */
    setvbuf (stdout, NULL, _IOLBF, 0);
    dk_open (DK_READ, 0);
    dk_load_tables ();
    struct dp_pkg **list = du_packages (dk_by_hash (), args, &status);
    for (; *list; list++) {
        struct dp_pkg *p = *list;
        struct dp_db sums = { .nsets = 0 };
        size_t n;
        if (p->state == DP_NOT_INSTALLED || p->state == DP_CONFIG_FILES)
            continue;
        dp_load_files (dk.db, p);
        struct dk_conf *confs = dk_confs (p, &n);
        char *text = dp_read_file (dp_info_path (dk.db, p, "md5sums"), NULL);
        for (char *line; text && (line = strsep (&text, "\n"));) {
            size_t size = strcspn (line, " ");
            if (size != 32 || !line[33])
                continue;
            line[32] = '\0';
            struct dp_set *set = dp_find_set (&sums, dp_path (line + 34), 1);
            set->pkgs = (struct dp_pkg **) (void *) line;       /* the sum of the path */
        }
        for (size_t i = 0; i < p->nfiles; i++) {
            const char *path = p->files[i];
            const struct dk_conf *c = dk_find_conf (confs, n, path);
            struct dp_set *set = dp_find_set (&sums, path, 0);
            const char *sum = c ? c->hash : set ? (const char *) (void *) set->pkgs : NULL;
            char *at = dk_disk (dk_real (dk_file (path, 1), p), ""), now[33];
            struct stat st;
            if (c && c->kind != CONF_USUAL)
                continue;
            if (lstat (at, &st)) {
                printf ("missing   %c %s%s\n", c ? 'c' : ' ', path,
                        errno == ENOENT ? "" : dp_text (" (%s)", strerror (errno)));
                continue;
            }
            if (!sum || !strcmp (sum, "newconffile"))
                continue;
            int bad = !S_ISREG (st.st_mode) && !S_ISLNK (st.st_mode) ? 1 : dk_md5 (at, now) ? -1 : strcmp (now, sum) != 0;
            if (bad)
                printf ("??%c?????? %c %s\n", bad < 0 ? '?' : '5', c ? 'c' : ' ', path);
        }
    }
    return status;
}

/* ---- the selections ---- */

static void
du_selection (const struct dp_pkg *p)
{
    const char *name = dp_name (p);
    int tabs = 6 - (int) (strlen (name) / 8);

    printf ("%s%.*s%s\n", name, tabs < 1 ? 1 : tabs, "\t\t\t\t\t\t", dp_wants[p->want]);
}

static int
du_get_selections (char **args)
{
    dk_open (DK_READ, 0);
    if (!*args)
        for (size_t i = 0; i < dk.nall; i++)
            if (dk.all[i]->state != DP_NOT_INSTALLED)
                du_selection (dk.all[i]);
    for (; *args; args++) {
        const char *colon = strchr (*args, ':');
        const char *name = colon ? dp_text ("%.*s", (int) (colon - *args), *args) : *args;
        int found = 0;
        for (size_t i = 0; i < dk.nall; i++) {
            struct dp_pkg *p = dk.all[i];
            if (fnmatch (name, p->set->name, 0) || (colon && fnmatch (colon + 1, dp_arch (p), 0))
                || (p->state == DP_NOT_INSTALLED && p->want == DP_UNKNOWN))
                continue;
            du_selection (p);
            found = 1;
        }
        if (!found)
            dp_notice ("no packages found matching %s", *args);
    }
    return 0;
}

static int
du_set_selections (char **args)
{
    size_t size;
    int number = 0, unknown = 0;

    du_none (args);
    dk_open (DK_WRITE, 1);
    char *text = dp_read_all (0, &size);
    if (!text)
        dp_error ("read error on standard input: %s", strerror (errno));
    for (char *line; text && (line = strsep (&text, "\n"));) {
        const char *why;
        size_t want;
        number++;
        line = dp_skip (line);
        if (!*line || *line == '#')
            continue;
        char *name = line;
        line += strcspn (line, " \t\r\f\v");
        if (*line)
            *line++ = '\0';
        line = dp_skip (line);
        if (!*line)
            dp_error (text ? "unexpected end of line in package name at line %d"
                      : "unexpected end of file in package name at line %d", number);
        char *word = line;
        line += strcspn (line, " \t\r\f\v");
        if (*line)
            *line++ = '\0';
        if (*dp_skip (line))
            dp_error ("unexpected data after package and selection at line %d", number);
        struct dp_pkg *p = dp_look_up (dk.db, name, &why);
        if (why)
            dp_error ("illegal package name at line %d: %s", number, why);
        for (want = 0; want < 5 && strcmp (dp_wants[want], word); want++)
            ;
        if (want == 5)
            dp_error ("unknown wanted status at line %d: %s", number, word);
        if (!p || (!dk_informative (p) && !p->avail)) {
            dp_warning ("package not in status nor available database at line %d: %s", number, name);
            unknown = 1;
            continue;
        }
        p->want = (int) want;
    }
    dk_checkpoint ();
    if (unknown)
        dp_warning ("found unknown packages; the list of available packages may be too old.\n"
                    "Bring it up to date, for example with apt-cache dumpavail | dpkg --merge-avail");
    return 0;
}

static int
du_clear_selections (char **args)
{
    du_none (args);
    dk_open (DK_WRITE, 0);
    for (size_t i = 0; i < dk.nall; i++)
        if (!dk.all[i]->value[DF_ESSENTIAL])
            dk.all[i]->want = DP_DEINSTALL;
    dk_checkpoint ();
    return 0;
}

/* ---- the list of available packages ---- */

static int
du_available (char **args)
{
    int merge = !strcmp (dp_action->name, "merge-avail"), entries = 0;
    const char *file = args[0] ? args[0] : "-";

    if (args[0] && args[1])
        dp_usage ("--%s takes at most one Packages-file argument", dp_action->name);
    if (!dk.no_act) {
        if (access (dp_admindir, W_OK))
            dp_error ("required write access to dpkg database directory '%s' for bulk available update", dp_admindir);
        dk_lock_all ();
    }
    printf (merge ? "Updating available packages info, using %s.\n" : "Replacing available packages info, using %s.\n",
            file);
    struct dp_db *db = xmalloc (sizeof *db);
    memset (db, 0, sizeof *db);
    db->available = 1;
    if (merge)
        dp_load (db, dp_text ("%s/available", dp_admindir), 0);
    if (!strcmp (file, "-")) {
        db->fd = fcntl (0, F_DUPFD_CLOEXEC, 3);
    }
    entries = dp_load (db, file, 0);
    if (!dk.no_act)
        du_write_available (db);
    entries -= entries > 0;
    printf (entries == 1 ? "Information about %d package was updated.\n" : "Information about %d packages was updated.\n",
            entries);
    return 0;
}

static int
du_clear_available (char **args)
{
    struct dp_db *db = xmalloc (sizeof *db);

    du_none (args);
    memset (db, 0, sizeof *db);
    if (dk.no_act)
        return 0;
    if (access (dp_admindir, W_OK))
        dp_error ("required write access to dpkg database directory '%s' for bulk available update", dp_admindir);
    dk_lock_all ();
    du_write_available (db);
    return 0;
}

static int
du_forget_old (char **args)
{
    du_none (args);
    dp_warning ("obsolete '--%s' option; unavailable packages are automatically cleaned up", dp_action->name);
    return 0;
}

/* ---- architectures ---- */

static int
du_architecture (char **args)
{
    du_none (args);
    puts (DP_NATIVE);
    return 0;
}

static int
du_foreign (char **args)
{
    du_none (args);
    char *list = dp_read_file (dp_text ("%s/arch", dp_admindir), NULL);
    for (char *line; list && (line = strsep (&list, "\n"));)
        if (*line && strcmp (line, DP_NATIVE))
            puts (line);
    return 0;
}

static int
du_change_architecture (char **args)
{
    int add = *dp_action->name == 'a', known = 0;
    const char *arch = args[0], *path = dp_text ("%s/arch", dp_admindir), *why;

    if (!args[0] || args[1])
        dp_usage ("--%s takes exactly one argument", dp_action->name);
    if (add && !strcmp (arch, DP_NATIVE))
        return 0;
    if (add && (!*arch || !strcmp (arch, "all") || !strcmp (arch, "any")))
        dp_error ("architecture '%s' is reserved and cannot be added", arch);
    if (add && (why = dp_bad_arch (arch)))
        dp_error ("architecture '%s' is illegal: %s", arch, why);
    struct dp_buffer b = { NULL, 0, 0 };
    dp_adds (&b, DP_NATIVE "\n");
    char *list = dp_read_file (path, NULL);
    for (char *line; list && (line = strsep (&list, "\n"));) {
        if (!*line || !strcmp (line, DP_NATIVE))
            continue;
        if (!strcmp (line, arch) && ++known && !add)
            continue;
        dp_adds (&b, line);
        dp_adds (&b, "\n");
    }
    if (add && known)
        return 0;
    if (!add && !known) {
        dp_warning ("cannot remove non-foreign architecture '%s'", arch);
        return 0;
    }
    if (add) {
        dp_adds (&b, arch);
        dp_adds (&b, "\n");
    } else {
        dk_open (DK_READ, 0);
        for (size_t i = 0; i < dk.nall; i++)
            if (dk.all[i]->state != DP_NOT_INSTALLED && !strcmp (dp_arch (dk.all[i]), arch)) {
                if (!dk_forces[FO_ARCHITECTURE].on)
                    dp_error ("cannot remove architecture '%s' currently in use by the database", arch);
                dp_warning ("removing architecture '%s' currently in use by database", arch);
                break;
            }
    }
    if (dk.no_act)
        return 0;
    FILE *out = dp_replace_begin (path);
    fputs (b.text, out);
    dp_replace_end (out, path);
    unlink (dp_text ("%s-old", path));
    return 0;
}

/* ---- small checks ---- */

/* The version TEXT; an error if nothing can be done with it. *BAD: whether it
   is wrong. */
static struct dp_version
du_version (const char *text, int *bad)
{
    struct dp_version v;
    int hard;
    const char *why = dp_parse_version (savestring (text), &v, &hard);

    if (why && hard)
        dp_error ("version '%s' has bad syntax: %s", text, why);
    if (why)
        dp_warning ("version '%s' has bad syntax: %s", text, why);
    *bad = why != NULL;
    return v;
}

static int
du_compare (char **args)
{
    /* the results for less, equal and greater, and for an empty version on
       the left, on both and on the right side */
    static const struct { const char *name; int less, equal, more, left, both, right, old; } relations[] = {
        { "lt", 1, 0, 0, 1, 0, 0, 0 }, { "le", 1, 1, 0, 1, 1, 0, 0 }, { "eq", 0, 1, 0, 0, 1, 0, 0 },
        { "ne", 1, 0, 1, 1, 0, 1, 0 }, { "ge", 0, 1, 1, 0, 1, 1, 0 }, { "gt", 0, 0, 1, 0, 0, 1, 0 },
        { "lt-nl", 1, 0, 0, 0, 0, 1, 0 }, { "le-nl", 1, 1, 0, 0, 1, 1, 0 }, { "ge-nl", 0, 1, 1, 1, 1, 0, 0 },
        { "gt-nl", 0, 0, 1, 1, 0, 0, 0 }, { "<", 1, 1, 0, 1, 1, 0, 1 }, { "<=", 1, 1, 0, 1, 1, 0, 0 },
        { "<<", 1, 0, 0, 1, 0, 0, 0 }, { "=", 0, 1, 0, 0, 1, 0, 0 }, { ">", 0, 1, 1, 0, 1, 1, 1 },
        { ">=", 0, 1, 1, 0, 1, 1, 0 }, { ">>", 0, 0, 1, 0, 0, 1, 0 } }, *r;
    size_t n = sizeof relations / sizeof *relations;

    if (!args[0] || !args[1] || !args[2] || args[3])
        dp_usage ("--%s takes three arguments: <version> <relation> <version>", dp_action->name);
    for (r = relations; r < relations + n && strcmp (r->name, args[1]); r++)
        ;
    if (r == relations + n)
        dp_usage ("--%s bad relation", dp_action->name);
    if (r->old)
        dp_warning ("--%s used with obsolete relation operator '%s'", dp_action->name, r->name);
    struct dp_version a = { 0, "", "" }, b = a;
    int bad;
    if (*args[0])
        a = du_version (args[0], &bad);
    if (*args[2])
        b = du_version (args[2], &bad);
    if (!*args[0] || !*args[2])
        return !(*args[0] ? r->right : *args[2] ? r->left : r->both);
    int c = dp_compare (&a, &b);
    return !(c < 0 ? r->less : c > 0 ? r->more : r->equal);
}

static int
du_validate (char **args)
{
    const char *what = dp_action->name + strlen ("validate-"), *why = NULL;

    if (!args[0] || args[1])
        dp_usage ("--%s takes one <%s> argument", dp_action->name, what);
    if (!strcmp (what, "version")) {
        int bad;
        du_version (args[0], &bad);
        return bad;
    }
    if (!strcmp (what, "pkgname"))
        why = dp_bad_name (args[0]);
    else if (!strcmp (what, "archname"))
        why = dp_bad_arch (args[0]);
    else {
        if (!*args[0])
            why = "empty trigger names are not permitted";
        for (const char *s = args[0]; *s && !why; s++)
            if (*s <= ' ' || *s > '~')
                why = "trigger name contains invalid character";
    }
    if (why)
        dp_error ("%s name '%s' is invalid: %s", *what == 'p' ? "package" : *what == 'a' ? "architecture" : "trigger",
                  args[0], why);
    return 0;
}

static const struct { const char *name, *since, *text; } du_features[] = {
    { "support-predepends", "1.1.0", "dependencies of the kind Pre-Depends" },
    { "working-epoch", "1.4.0.7", "versions with an epoch" },
    { "long-filenames", "1.4.1.17", "long names of files in packages" },
    { "multi-conrep", "1.4.1.19", "more than one package in Conflicts and Replaces" },
    { "multi-arch", "1.16.2", "packages of several architectures at once" },
    { "versioned-provides", "1.17.11", "versions in the field Provides" },
    { "protected-field", "1.20.1", "the field Protected" }
};

static int
du_assert (char **args)
{
    size_t n = sizeof du_features / sizeof *du_features;

    if (!strcmp (du.assertion, "help")) {
        puts ("What --assert-FEATURE knows, and the version of dpkg that brought it:");
        for (size_t i = 0; i < n; i++)
            printf ("  %-19s %-9s %s\n", du_features[i].name, du_features[i].since, du_features[i].text);
        return 0;
    }
    du_none (args);
    for (size_t i = 0; i < n; i++)
        if (!strcmp (du.assertion, du_features[i].name))
            return 0;
    dp_usage ("unknown --assert-<feature>");
}

static int
du_show_version (char **args)
{
    (void) args;
    if (du.robot)
        printf ("%s", DK_VERSION);
    else
        puts ("Debian 'dpkg' package management program version " DK_VERSION " (" DP_NATIVE ").");
    return 0;
}

/* ---- what other programs of dpkg do ---- */

static int
du_other (char **args)
{
    static const char query[] = "lsLSp";
    const char *program = dp_action->letter && strchr (query, dp_action->letter) ? "dpkg-query" : "dpkg-deb";
    size_t n = 0, at = 0;

    while (args[n])
        n++;
    char **argv = xmalloc ((n + 5) * sizeof *argv);
    argv[at++] = (char *) program;
    if (du.no_pager && !strcmp (program, "dpkg-query"))
        argv[at++] = "--no-pager";
    argv[at++] = dp_text ("--%s", dp_action->name);
    argv[at++] = "--";
    memcpy (argv + at, args, (n + 1) * sizeof *argv);
    signal (SIGPIPE, du.pipe_ignored ? SIG_IGN : SIG_DFL);
    dk_become (program, argv, (char *[]) { dp_text ("DPKG_ADMINDIR=%s", dp_admindir), dp_text ("DPKG_ROOT=%s", dp_root),
                                           NULL });
}

/* ---- the command line ---- */

static void
du_force_help (void)
{
    puts ("What --force-THING lets pass, and --no-force-THING or --refuse-THING does not:\n"
          "  [!] all                  all of these");
    for (int i = 0; i < FO_COUNT; i++)
        printf ("  %s %-20s %s\n", dk_forces[i].danger ? "[!]" : dk_forces[i].usual ? "[*]" : "   ", dk_forces[i].name,
                dk_forces[i].text);
    printf ("\nThings with [!] can damage the system. Those with [*] are on if nothing else\n"
            "is said. Several are separated by commas, also in the variable DPKG_FORCE.\n\n"
            "Currently enabled options:\n %s\n", dk_force_names ());
    dp_exit (0);
}

static void
du_set_force (const char *value, int on)
{
    char *list = savestring (value);

    if (!strcmp (value, "help"))
        du_force_help ();
    for (char *name; (name = strsep (&list, ","));) {
        int i = 0, all = !strcmp (name, "all");
        for (; i < FO_COUNT; i++)
            if (all || !strcmp (name, dk_forces[i].name)) {
                dk_forces[i].on = on;
                if (!all)
                    break;
            }
        if (i == FO_COUNT && !all)
            dp_usage ("unknown force/refuse option '%s'", name);
    }
}

static void du_force (const char *value) { du_set_force (value, 1); }
static void du_refuse (const char *value) { du_set_force (value, 0); }
static void du_no_downgrade (const char *value) { (void) value; dk_forces[FO_DOWNGRADE].on = 0; }
static void du_no_act (const char *value) { (void) value; dk.no_act = 1; }
static void du_triggers (const char *value) { (void) value; dk.triggers = 1; }
static void du_no_triggers (const char *value) { (void) value; dk.triggers = 0; }
static void du_recursive (const char *value) { (void) value; du.recursive = 1; }
static void du_pending (const char *value) { (void) value; du.pending = 1; }
static void du_robot (const char *value) { (void) value; du.robot = 1; }
static void du_no_pager (const char *value) { (void) value; du.no_pager = 1; }
static void du_no_debsig (const char *value) { (void) value; du.no_check = 1; }
static void du_selected (const char *value) { (void) value; dk.selected_only = 1; }
static void du_skip_same (const char *value) { (void) value; dk.skip_same = 1; }
static void du_deconfigure (const char *value) { (void) value; dk.deconfigure = 1; }
static void du_set_admindir (const char *value) { dp_admindir = value; }
static void du_set_instdir (const char *value) { dp_instdir = value; }
static void du_set_log (const char *value) { dk.log = value; }

static void
du_help (const char *value)
{
    (void) value;
    if (!bos_gnu_help ("dpkg"))
        builtin_help ();
    dp_exit (0);
}

static long
du_integer (const char *option, const char *value)
{
    char *end;
    errno = 0;
    long n = strtol (value, &end, 0);

    if (end == value || *end || errno || n < 0 || n > INT_MAX)
        dp_usage ("invalid integer for --%s: '%s'", option, value);
    return n;
}

static void du_abort_after (const char *value) { dk.limit = du_integer ("abort-after", value); }

static void
du_add_fd (int fd)
{
    dk.fds = xrealloc (dk.fds, (dk.nfds + 1) * sizeof *dk.fds);
    dk.fds[dk.nfds++] = fd;
}

static void
du_status_fd (const char *value)
{
    int fd = (int) du_integer ("status-fd", value);

    if (fd > 2)
        fcntl (fd, F_SETFD, FD_CLOEXEC);
    du_add_fd (fd);
}

static void
du_status_logger (const char *command)
{
    int ends[2];

    if (pipe2 (ends, O_CLOEXEC))
        dp_error ("failed to create pipe: %s", strerror (errno));
    pid_t pid = dk_fork ();
    if (!pid) {
        dup2 (ends[0], 0);
        dk_shell (command, (char *[]) { NULL });
    }
    close (ends[0]);
    du_add_fd (ends[1]);
}

static void
du_debug (const char *value)
{
    static const struct { int bit; const char *name, *text; } bits[] = {
        { 1, "general", "what is being done" }, { 2, "scripts", "the scripts of packages that are run" },
        { 10, "eachfile", "each file" }, { 100, "eachfiledetail", "more about each file" },
        { 20, "conff", "each configuration file" }, { 200, "conffdetail", "more about each configuration file" },
        { 40, "depcon", "dependencies and conflicts" }, { 400, "depcondetail", "more about these" },
        { 10000, "triggers", "triggers" }, { 20000, "triggersdetail", "more about triggers" },
        { 40000, "triggersstupid", "still more about triggers" }, { 1000, "veryverbose", "the database" },
        { 2000, "stupidlyverbose", "more about the database" } };
    char *end;

    if (*value == 'h') {
        puts ("The sum of these octal numbers is what --debug=NUMBER or -DNUMBER takes:\n\n"
              " Number  Name             What is told");
        for (size_t i = 0; i < sizeof bits / sizeof *bits; i++)
            printf (" %6d  %-15s  %s\n", bits[i].bit, bits[i].name, bits[i].text);
        puts ("\nThis dpkg tells of scripts only.");
        dp_exit (0);
    }
    dk.debug = strtoul (value, &end, 8);
    if (!isdigit ((unsigned char) *value) || *end)
        dp_usage ("--debug requires a positive octal argument");
}

static void
du_ignore (const char *value)
{
    char *list = savestring (value);
    const char *why;

    for (char *name; (name = strsep (&list, ","));) {
        if ((why = dp_bad_name (name)))
            dp_usage ("--ignore-depends needs a valid package name but '%s' is not: illegal package name in specifier "
                      "'%s': %s", name, name, why);
        dk.ignored = xrealloc (dk.ignored, (dk.nignored + 1) * sizeof *dk.ignored);
        dk.ignored[dk.nignored++] = dp_lower (name);
    }
}

static void
du_add_path (int sign, const char *value)
{
    dk_paths.patterns = xrealloc (dk_paths.patterns, (dk_paths.n + 1) * sizeof *dk_paths.patterns);
    dk_paths.patterns[dk_paths.n++] = dp_text ("%c%s", sign, value);
}

static void du_exclude (const char *value) { du_add_path ('-', value); }
static void du_include (const char *value) { du_add_path ('+', value); }

static void
du_add_hook (char ***list, size_t *n, const char *command)
{
    *list = xrealloc (*list, (*n + 1) * sizeof **list);
    (*list)[(*n)++] = savestring (command);
}

static void du_pre_invoke (const char *value) { du_add_hook (&du.before, &du.nbefore, value); }
static void du_post_invoke (const char *value) { du_add_hook (&du.after, &du.nafter, value); }

static void
du_set_verify_format (const char *value)
{
    if (strcmp (value, "rpm"))
        dp_usage ("unknown verify output format '%s'", value);
}

static void du_set_assertion (const char *value);

static const struct dp_option du_options[] = {
    { "install", 'i', DO_FLAG, du_install, NULL, NULL },
    { "unpack", 0, DO_FLAG, du_install, NULL, NULL },
    { "record-avail", 'A', DO_FLAG, du_install, NULL, NULL },
    { "configure", 0, DO_FLAG, du_change, NULL, NULL },
    { "remove", 'r', DO_FLAG, du_change, NULL, NULL },
    { "purge", 'P', DO_FLAG, du_change, NULL, NULL },
    { "triggers-only", 0, DO_FLAG, du_change, NULL, NULL },
    { "verify", 'V', DO_FLAG, du_verify, NULL, NULL },
    { "audit", 'C', DO_FLAG, du_audit, NULL, NULL },
    { "yet-to-unpack", 0, DO_FLAG, du_yet_to_unpack, NULL, NULL },
    { "predep-package", 0, DO_FLAG, du_predep, NULL, NULL },
    { "get-selections", 0, DO_FLAG, du_get_selections, NULL, NULL },
    { "set-selections", 0, DO_FLAG, du_set_selections, NULL, NULL },
    { "clear-selections", 0, DO_FLAG, du_clear_selections, NULL, NULL },
    { "update-avail", 0, DO_FLAG, du_available, NULL, NULL },
    { "merge-avail", 0, DO_FLAG, du_available, NULL, NULL },
    { "clear-avail", 0, DO_FLAG, du_clear_available, NULL, NULL },
    { "forget-old-unavail", 0, DO_FLAG, du_forget_old, NULL, NULL },
    { "print-architecture", 0, DO_FLAG, du_architecture, NULL, NULL },
    { "print-foreign-architectures", 0, DO_FLAG, du_foreign, NULL, NULL },
    { "add-architecture", 0, DO_FLAG, du_change_architecture, NULL, NULL },
    { "remove-architecture", 0, DO_FLAG, du_change_architecture, NULL, NULL },
    { "compare-versions", 0, DO_FLAG, du_compare, NULL, NULL },
    { "validate-pkgname", 0, DO_FLAG, du_validate, NULL, NULL },
    { "validate-archname", 0, DO_FLAG, du_validate, NULL, NULL },
    { "validate-trigname", 0, DO_FLAG, du_validate, NULL, NULL },
    { "validate-version", 0, DO_FLAG, du_validate, NULL, NULL },
    { "version", 0, DO_FLAG, du_show_version, NULL, NULL },
    { "assert", 0, DO_REST, NULL, NULL, du_set_assertion },
    { "list", 'l', DO_FLAG, du_other, NULL, NULL },
    { "status", 's', DO_FLAG, du_other, NULL, NULL },
    { "listfiles", 'L', DO_FLAG, du_other, NULL, NULL },
    { "search", 'S', DO_FLAG, du_other, NULL, NULL },
    { "print-avail", 'p', DO_FLAG, du_other, NULL, NULL },
    { "build", 'b', DO_FLAG, du_other, NULL, NULL },
    { "contents", 'c', DO_FLAG, du_other, NULL, NULL },
    { "control", 'e', DO_FLAG, du_other, NULL, NULL },
    { "info", 'I', DO_FLAG, du_other, NULL, NULL },
    { "field", 'f', DO_FLAG, du_other, NULL, NULL },
    { "extract", 'x', DO_FLAG, du_other, NULL, NULL },
    { "vextract", 'X', DO_FLAG, du_other, NULL, NULL },
    { "ctrl-tarfile", 0, DO_FLAG, du_other, NULL, NULL },
    { "fsys-tarfile", 0, DO_FLAG, du_other, NULL, NULL },
    { "help", '?', DO_FLAG, NULL, NULL, du_help },
    { "force", 0, DO_REST, NULL, NULL, du_force },
    { "no-force", 0, DO_REST, NULL, NULL, du_refuse },
    { "refuse", 0, DO_REST, NULL, NULL, du_refuse },
    { "pending", 'a', DO_FLAG, NULL, NULL, du_pending },
    { "recursive", 'R', DO_FLAG, NULL, NULL, du_recursive },
    { "no-act", 0, DO_FLAG, NULL, NULL, du_no_act },
    { "dry-run", 0, DO_FLAG, NULL, NULL, du_no_act },
    { "simulate", 0, DO_FLAG, NULL, NULL, du_no_act },
    { "refuse-downgrade", 'G', DO_FLAG, NULL, NULL, du_no_downgrade },
    { "selected-only", 'O', DO_FLAG, NULL, NULL, du_selected },
    { "skip-same-version", 'E', DO_FLAG, NULL, NULL, du_skip_same },
    { "auto-deconfigure", 'B', DO_FLAG, NULL, NULL, du_deconfigure },
    { "triggers", 0, DO_FLAG, NULL, NULL, du_triggers },
    { "no-triggers", 0, DO_FLAG, NULL, NULL, du_no_triggers },
    { "no-pager", 0, DO_FLAG, NULL, NULL, du_no_pager },
    { "no-debsig", 0, DO_FLAG, NULL, NULL, du_no_debsig },
    { "robot", 0, DO_FLAG, NULL, NULL, du_robot },
    { "admindir", 0, DO_VALUE, NULL, NULL, du_set_admindir },
    { "instdir", 0, DO_VALUE, NULL, NULL, du_set_instdir },
    { "root", 0, DO_VALUE, NULL, NULL, dp_set_root },
    { "debug", 'D', DO_VALUE, NULL, NULL, du_debug },
    { "log", 0, DO_VALUE, NULL, NULL, du_set_log },
    { "abort-after", 0, DO_VALUE, NULL, NULL, du_abort_after },
    { "status-fd", 0, DO_VALUE, NULL, NULL, du_status_fd },
    { "status-logger", 0, DO_VALUE, NULL, NULL, du_status_logger },
    { "ignore-depends", 0, DO_VALUE, NULL, NULL, du_ignore },
    { "path-exclude", 0, DO_VALUE, NULL, NULL, du_exclude },
    { "path-include", 0, DO_VALUE, NULL, NULL, du_include },
    { "pre-invoke", 0, DO_VALUE, NULL, NULL, du_pre_invoke },
    { "post-invoke", 0, DO_VALUE, NULL, NULL, du_post_invoke },
    { "verify-format", 0, DO_VALUE, NULL, NULL, du_set_verify_format },
    { NULL, 0, 0, NULL, NULL, NULL }
};

static void
du_set_assertion (const char *value)
{
    static struct dp_option action = { "assert", 0, DO_FLAG, du_assert, NULL, NULL };

    if (dp_action)
        dp_usage ("conflicting actions %s and %s", dp_option_text (&action), dp_option_text (dp_action));
    du.assertion = value;
    dp_action = &action;
}

/* The options in the file PATH, one on a line. */
static void
du_read_config (const char *path)
{
    char *text = dp_read_file (path, NULL);
    int number = 0;

    if (!text && errno != ENOENT)
        dp_warning ("failed to open configuration file '%s' for reading: %s", path, strerror (errno));
    for (char *line; text && (line = strsep (&text, "\n"));) {
        const struct dp_option *o;
        number++;
        line = dp_skip (line);
        for (size_t n = strlen (line); n && isspace ((unsigned char) line[n - 1]);)
            line[--n] = '\0';
        if (!*line || *line == '#')
            continue;
        size_t size = strcspn (line, " \t=");
        char *value = line + size;
        if (*value) {
            int equals = *value == '=';
            *value++ = '\0';
            value = dp_skip (value);
            if (!equals && *value == '=')
                value = dp_skip (value + 1);
            size_t n = strlen (value);
            if (n > 1 && (*value == '"' || *value == '\'') && value[n - 1] == *value) {
                value[n - 1] = '\0';
                value++;
            }
        } else
            value = NULL;
        for (o = du_options; o->name; o++) {
            size_t n = strlen (o->name);
            if (o->kind == DO_REST ? !strncmp (line, o->name, n) && line[n] == '-' : !strcmp (line, o->name))
                break;
        }
        if (!o->name)
            dp_usage ("configuration error: %s:%d: unknown option '%s'", path, number, line);
        if (o->kind == DO_VALUE && !value)
            dp_usage ("configuration error: %s:%d: '%s' needs a value", path, number, line);
        if (o->kind != DO_VALUE && value)
            dp_usage ("configuration error: %s:%d: '%s' does not take a value", path, number, line);
        if (o->call)
            o->call (o->kind == DO_REST ? line + strlen (o->name) + 1 : value);
        else {
            if (dp_action)
                dp_usage ("conflicting actions %s and %s", dp_option_text (o), dp_option_text (dp_action));
            dp_action = o;
        }
    }
}

static void
du_read_configs (void)
{
    DIR *d = opendir ("/etc/dpkg/dpkg.cfg.d");
    char **names = NULL;
    size_t n = 0;

    for (struct dirent *e; d && (e = readdir (d));) {
        const char *s = e->d_name;
        while (isalnum ((unsigned char) *s) || *s == '-' || *s == '_')
            s++;
        if (*s)
            continue;
        names = xrealloc (names, (n + 1) * sizeof *names);
        names[n++] = savestring (e->d_name);
    }
    if (d)
        closedir (d);
    if (n)
        qsort (names, n, sizeof *names, dp_cmp_names);
    for (size_t i = 0; i < n; i++)
        du_read_config (dp_text ("/etc/dpkg/dpkg.cfg.d/%s", names[i]));
    du_read_config ("/etc/dpkg/dpkg.cfg");
    const char *home = bos_exported ("HOME");
    if (home && *home)
        du_read_config (dp_text ("%s/.dpkg.cfg", home));
}

static void
du_main (int argc, char **argv)
{
    dp_hint = "Use dpkg --help for help, --force-help for what can be forced, and\n"
        "dpkg-deb --help for the actions on package archives.";
    dp_begin ("dpkg", du.pipe_ignored);
    dp_in_order = 1;
    umask (022);
    dp_folders_begin ();
    const char *force = bos_exported ("DPKG_FORCE");
    if (force && *force) {
        for (int i = 0; i < FO_COUNT; i++)
            dk_forces[i].on = 0;
        du_set_force (force, 1);
    }
    du_read_configs ();
    int at = dp_options (argc, argv, du_options);
    if (!dp_action)
        dp_usage ("need an action option");
    dp_folders_end ();
    if (!dk.no_act && (dp_action->action == du_install || dp_action->action == du_change
                       || dp_action->action == du_available))
        setvbuf (stdout, NULL, _IONBF, 0);      /* in order with the errors and the scripts */
    dp_exit (dp_action->action (argv + at));
}

int
dpkg_builtin (WORD_LIST *list)
{
    struct sigaction now;

    memset (&du, 0, sizeof du);
    dp_action = NULL;
    dp_at_end = NULL;
    for (int i = 0; i < FO_COUNT; i++)
        dk_forces[i].on = dk_forces[i].usual;
    du.pipe_ignored = !sigaction (SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
    return bos_run_apart (list, du_main);
}

char *dpkg_doc[] = {
    "Install, configure and remove the packages of a Debian system.",
    "",
    "Actions, one of them:",
    "  -i, --install FILE...        unpack the package archives and configure them",
    "      --unpack FILE...         only unpack them",
    "      --configure PACKAGE...   configure packages that are unpacked",
    "      --triggers-only PACKAGE...",
    "                               only run the triggers that wait",
    "  -r, --remove PACKAGE...      remove packages, but not their configuration files",
    "  -P, --purge PACKAGE...       remove these too",
    "  -V, --verify [PACKAGE]...    compare the files with the sums that came with them",
    "  -C, --audit [PACKAGE]...     look for packages that are not completely installed",
    "      --get-selections [PATTERN]...",
    "      --set-selections         show what is wanted of packages, or read it",
    "      --clear-selections       want no package that is not essential",
    "      --yet-to-unpack          show packages that are wanted but not installed",
    "      --predep-package         show a package that has to be installed first",
    "  -A, --record-avail FILE...   add the archives to the list of available packages",
    "      --update-avail [FILE]    replace that list with FILE",
    "      --merge-avail [FILE]     add FILE to that list",
    "      --clear-avail            empty that list",
    "      --forget-old-unavail     accepted, without effect",
    "      --print-architecture     show the architecture of the system",
    "      --print-foreign-architectures",
    "      --add-architecture ARCH",
    "      --remove-architecture ARCH",
    "                               the others from which packages may be installed",
    "      --compare-versions A RELATION B",
    "                               succeed if the relation is true: lt, le, eq, ne, ge",
    "                               or gt, for which no version is the lowest one; lt-nl,",
    "                               le-nl, ge-nl, gt-nl, for which it is the highest;",
    "                               or <<, <=, =, >= and >>",
    "      --validate-pkgname, --validate-archname, --validate-trigname or",
    "      --validate-version TEXT  succeed if TEXT is a valid name or version",
    "      --assert-FEATURE         succeed if this dpkg has it; see --assert-help",
    "  -?, --help                   show this help",
    "      --version                show the version",
    "",
    "-l, -s, -L, -S and -p are done by dpkg-query, and -b, -c, -e, -I, -f, -x, -X,",
    "--ctrl-tarfile and --fsys-tarfile by dpkg-deb.",
    "",
    "Options, before the first operand:",
    "  -a, --pending                all packages that wait for the action",
    "  -R, --recursive              take the archives in the folders that are named",
    "  -O, --selected-only          pass over packages that are not selected",
    "  -E, --skip-same-version      pass over versions that are installed",
    "  -G, --refuse-downgrade       pass over older versions",
    "  -B, --auto-deconfigure       deconfigure packages that would break",
    "      --no-act, --dry-run, --simulate",
    "                               only say what would be done",
    "      --no-triggers, --triggers",
    "                               do not run triggers at the end, or do",
    "      --force-THING[,THING]... go on in spite of a problem; see --force-help",
    "      --no-force-THING, --refuse-THING",
    "                               stop there",
    "      --ignore-depends=PACKAGE[,PACKAGE]...",
    "                               do not look at dependencies on these",
    "      --path-exclude=PATTERN, --path-include=PATTERN",
    "                               do not install files that match, or do after all",
    "      --root=FOLDER            the folder that has the system in it",
    "      --instdir=FOLDER         the same for files of packages only",
    "      --admindir=FOLDER        the folder of the database; /var/lib/dpkg is usual",
    "      --pre-invoke=COMMAND, --post-invoke=COMMAND",
    "                               run COMMAND before or after changes",
    "      --log=FILE               write down there what is done",
    "      --status-fd=N, --status-logger=COMMAND",
    "                               tell a program what is done",
    "      --abort-after=N          stop after N errors; 50 is usual",
    "      --verify-format=rpm      the only one that --verify has",
    "      --no-pager, --no-debsig, --robot",
    "                               no pager; no check of signatures, which is not done",
    "                               anyway; --version as a number only",
    "  -D, --debug=NUMBER           tell more; see -Dhelp",
    "",
    "Options are also read from /etc/dpkg/dpkg.cfg.d, /etc/dpkg/dpkg.cfg and",
    "~/.dpkg.cfg, one on a line without \"--\".",
    "",
    "Exit Status:",
    "0; 1 if a package failed or a comparison is false; 2 for errors.",
    (char *) NULL
};

struct builtin dpkg_struct = {
    "dpkg", dpkg_builtin, BUILTIN_ENABLED, dpkg_doc,
    "dpkg [OPTION]... ACTION [ARGUMENT]...", 0
};
