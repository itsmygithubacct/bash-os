/* SPDX-License-Identifier: MIT */
/* dpkg-state.h: what dpkg needs around the changes of packages: errors that
   end the work on one package only, the --force options, the log, the
   database as it changes, the scripts of packages, the table of all paths,
   triggers and dependencies. For a program in a process of its own, with
   dpkg-tool.h. Written for bash-os from the manual pages, deb-triggers(5),
   the Debian policy and the observed behaviour of dpkg 1.22. */
#ifndef BASHOS_DPKG_STATE_H
#define BASHOS_DPKG_STATE_H

#pragma GCC diagnostic ignored "-Wunused-function"

#include <ftw.h>
#include <grp.h>
#include <pwd.h>
#include <setjmp.h>
#include <sys/wait.h>
#include <time.h>
#include "dpkg-tool.h"
#include "command-run.h"

#define DK_VERSION "1.22.22"

struct dk_file;

/* What is known of a package beyond its entry. */
struct dk_own {
    int named;                          /* by the user, not found by --pending */
    int job, logged, unpacked, looked;  /* the work to do; the state last told; unpacked now; mark of a search */
    int rounds;                         /* how often its triggers were run */
    struct dp_pkg *ignore;              /* the end of a dependency that a circle lost */
    int tried;                          /* its place in the queue was given up once */
    struct dk_dep *deps[DF_KNOWN];
    size_t ndeps[DF_KNOWN];
    char parsed[DF_KNOWN];
    int said;                           /* that files of it are replaced */
    int leaving;                        /* it makes room for the package that is unpacked */
};

static struct {
    struct dp_db *db;
    struct dp_pkg **all;
    size_t nall, updates;
    int no_act, triggers, writing, lists, tables, stop;
    int deconfigure, selected_only, skip_same;  /* -B, -O and -E */
    long limit;                         /* of errors */
    unsigned long debug;
    const char *log;
    int *fds;
    size_t nfds;
    char **failed;
    size_t nfailed;
    const char *folder;                 /* of the control files of a new package */
    char **ignored;                     /* names whose dependencies do not count */
    size_t nignored;
} dk = { .triggers = 1, .limit = 50 };

/* ---- errors that end one step ---- */

static jmp_buf *dk_place;
static char *dk_text;

static void
dk_caught (const char *text)
{
    dk_text = savestring (text);
    if (dk_place)
        longjmp (*dk_place, 1);
}

/* Do CALL (ARG); 0, or 1 with dk_text if it ended with an error. */
static int
dk_try (void (*call) (void *), void *arg)
{
    jmp_buf here, *before = dk_place;

    if (setjmp (here)) {
        dk_place = before;
        return 1;
    }
    dk_place = &here;
    dp_catch = dk_caught;
    call (arg);
    dk_place = before;
    return 0;
}

/* An error that nothing can go on after. */
#define DK_FATAL(...) do { dk_place = NULL; dp_catch = NULL; dp_error (__VA_ARGS__); } while (0)

/* What puts things back if a step fails. */
struct dk_undo { void (*call) (void *); void *arg; };

static struct dk_undo *dk_undos;
static size_t dk_nundos;

static void
dk_on_failure (void (*call) (void *), void *arg)
{
    dk_undos = xrealloc (dk_undos, (dk_nundos + 1) * sizeof *dk_undos);
    dk_undos[dk_nundos++] = (struct dk_undo) { call, arg };
}

static void
dk_unwind (void)
{
    while (dk_nundos) {
        struct dk_undo u = dk_undos[--dk_nundos];
        if (dk_try (u.call, u.arg)) {
            dp_notice ("error while cleaning up:\n %s", dk_text);
            dk_nundos = 0;
        }
    }
}

/* ---- the --force options ---- */

enum { FO_MAC, FO_DOWNGRADE, FO_CONFIGURE_ANY, FO_HOLD, FO_NOT_ROOT, FO_BAD_PATH, FO_BAD_VERIFY, FO_BAD_VERSION,
    FO_STAT_ADD, FO_STAT_REMOVE, FO_OVERWRITE, FO_DIVERTED, FO_OVERWRITE_DIR, FO_UNSAFE_IO, FO_CHROOTLESS,
    FO_CONFNEW, FO_CONFOLD, FO_CONFDEF, FO_CONFMISS, FO_CONFASK, FO_ARCHITECTURE, FO_BREAKS, FO_CONFLICTS,
    FO_DEPENDS, FO_DEPENDS_VERSION, FO_REINSTREQ, FO_PROTECTED, FO_ESSENTIAL, FO_COUNT };

static struct dk_force { const char *name; int usual, danger; const char *text; int on; } dk_forces[FO_COUNT] = {
    { "security-mac", 1, 0, "Set the security labels of files where the system has them", 0 },
    { "downgrade", 1, 0, "Let an older version replace a newer one", 0 },
    { "configure-any", 0, 0, "Configure other packages too that this one waits for", 0 },
    { "hold", 0, 0, "Work on packages although they are on hold", 0 },
    { "not-root", 0, 0, "Install and remove as an ordinary user", 0 },
    { "bad-path", 0, 0, "Go on although PATH lacks programs that are needed", 0 },
    { "bad-verify", 0, 0, "Install a package whose signature is wrong", 0 },
    { "bad-version", 0, 0, "Work on packages with versions that are wrong", 0 },
    { "statoverride-add", 0, 0, "Add an override of mode and owner where there is one", 0 },
    { "statoverride-remove", 0, 0, "Say nothing if there is no such override to remove", 0 },
    { "overwrite", 0, 0, "Take over files that belong to another package", 0 },
    { "overwrite-diverted", 0, 0, "Take over files that another package has diverted", 0 },
    { "overwrite-dir", 0, 1, "Put a file where another package has a folder", 0 },
    { "unsafe-io", 0, 1, "Do not wait until files are on the disk", 0 },
    { "script-chrootless", 0, 1, "Run scripts outside of the folder of --root", 0 },
    { "confnew", 0, 1, "Take the new version of configuration files, unasked", 0 },
    { "confold", 0, 1, "Keep the old version of configuration files, unasked", 0 },
    { "confdef", 0, 1, "Do the usual with configuration files, unasked", 0 },
    { "confmiss", 0, 1, "Put back configuration files that were deleted", 0 },
    { "confask", 0, 1, "Ask even if there is no new version of a configuration file", 0 },
    { "architecture", 0, 1, "Install packages for another or no architecture", 0 },
    { "breaks", 0, 1, "Install although that breaks another package", 0 },
    { "conflicts", 0, 1, "Install packages next to those they conflict with", 0 },
    { "depends", 0, 1, "Only warn of dependencies that are not met", 0 },
    { "depends-version", 0, 1, "Only warn of dependencies with a wrong version", 0 },
    { "remove-reinstreq", 0, 1, "Remove packages that were left half installed", 0 },
    { "remove-protected", 0, 1, "Remove protected packages", 0 },
    { "remove-essential", 0, 1, "Remove essential packages", 0 },
};

/* The names of those that are on. */
static char *
dk_force_names (void)
{
    char *list = NULL;

    for (int i = 0; i < FO_COUNT; i++)
        if (dk_forces[i].on)
            list = list ? dp_text ("%s,%s", list, dk_forces[i].name) : savestring (dk_forces[i].name);
    return list ? list : savestring ("");
}

/* Warn of the problem if FORCE lets it pass; else it is an error. */
static void __attribute__ ((format (printf, 2, 3)))
dk_problem (int force, const char *format, ...)
{
    va_list args;
    char *text;

    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        text = "cannot allocate memory";
    va_end (args);
    if (!dk_forces[force].on)
        dp_error ("%s", text);
    dp_warning ("overriding problem because --force enabled:");
    dp_warning ("%s", text);
}

/* ---- the log and the status lines ---- */

static struct dk_own *
dk_own (struct dp_pkg *p)
{
    if (!p->own) {
        p->own = xmalloc (sizeof (struct dk_own));
        memset (p->own, 0, sizeof (struct dk_own));
    }
    return p->own;
}

static void __attribute__ ((format (printf, 1, 2)))
dk_log (const char *format, ...)
{
    static FILE *out;
    char when[64];
    time_t now = time (NULL);
    va_list args;

    if (!dk.log)
        return;
    if (!out && !(out = fopen (dk.log, "ae"))) {
        dp_notice ("could not open log '%s': %s", dk.log, strerror (errno));
        dk.log = NULL;
        return;
    }
    strftime (when, sizeof when, "%Y-%m-%d %H:%M:%S", localtime (&now));
    fprintf (out, "%s ", when);
    va_start (args, format);
    vfprintf (out, format, args);
    va_end (args);
    putc ('\n', out);
    fflush (out);
}

static void __attribute__ ((format (printf, 1, 2)))
dk_status (const char *format, ...)
{
    va_list args;
    char *text;

    if (!dk.nfds)
        return;
    va_start (args, format);
    int n = vasprintf (&text, format, args);
    va_end (args);
    for (int i = 0; i < n; i++)
        if (text[i] == '\n')
            text[i] = ' ';
    if (n >= 0)
        text[n++] = '\n';               /* in place of the NUL */
    for (size_t i = 0; i < dk.nfds; i++)
        for (ssize_t done = 0, now; done < n; done += now)
            if ((now = write (dk.fds[i], text + done, (size_t) (n - done))) < 0) {
                if (errno != EINTR)
                    DK_FATAL ("unable to write to status fd %d: %s", dk.fds[i], strerror (errno));
                now = 0;
            }
    free (text);
}

static const char *
dk_full (const struct dp_pkg *p)
{
    return dp_text ("%s:%s", p->set->name, dp_arch (p));
}

static const char *
dk_version (const struct dp_pkg *p)
{
    return p->value[DF_VERSION] ? p->value[DF_VERSION] : "<none>";
}

/* ---- the database as it changes ---- */

/* Write the entry of P as the state that it has allows. */
static void
dk_entry (const struct dp_pkg *p, FILE *out)
{
    struct dp_pkg copy = *p;

    copy.value[DF_STATUS] = "";
    copy.value[DF_PACKAGE] = p->set->name;
    if (p->state != DP_TRIGGERS_AWAITED)
        copy.value[DF_AWAITED] = NULL;
    if (p->state != DP_TRIGGERS_AWAITED && p->state != DP_TRIGGERS_PENDING)
        copy.value[DF_PENDING] = NULL;
    if (p->state == DP_NOT_INSTALLED || p->state >= DP_TRIGGERS_PENDING)
        copy.value[DF_CONFIG_VERSION] = NULL;
    if (p->state == DP_NOT_INSTALLED) {
        copy.value[DF_CONFFILES] = NULL;
        if (p->want == DP_DEINSTALL || p->want == DP_PURGE)
            copy.want = DP_UNKNOWN;
    }
    dp_write (&copy, out);
}

/* Whether an entry says more than a name. */
static int
dk_informative (const struct dp_pkg *p)
{
    const char *text = p->value[DF_DESCRIPTION];

    if (p->state != DP_NOT_INSTALLED || p->eflag || p->want == DP_INSTALL || p->want == DP_HOLD)
        return 1;
    return p->value[DF_VERSION] || p->value[DF_MAINTAINER] || p->value[DF_DEPENDS] || (text && *text);
}

/* Write the whole status file, and drop the files of single changes. */
static void
dk_checkpoint (void)
{
    const char *path = dp_text ("%s/status", dp_admindir);

    if (dk.no_act || !dk.writing)
        return;
    jmp_buf *before = dk_place;
    dk_place = NULL;                    /* no way around an error here */
    dp_sort (dk.db);
    FILE *out = dp_replace_begin (path);
    for (size_t i = 0; i < dk.db->nsets; i++)
        for (size_t j = 0; j < dk.db->sets[i]->count; j++)
            if (dk_informative (dk.db->sets[i]->pkgs[j])) {
                dk_entry (dk.db->sets[i]->pkgs[j], out);
                putc ('\n', out);
            }
    dp_replace_end (out, path);
    DIR *updates = opendir (dp_text ("%s/updates", dp_admindir));
    for (struct dirent *e; updates && (e = readdir (updates));)
        if (isdigit ((unsigned char) *e->d_name) || !strcmp (e->d_name, "tmp.i"))
            unlinkat (dirfd (updates), e->d_name, 0);
    if (updates)
        closedir (updates);
    dk.updates = 0;
    dk_place = before;
}

/* Say and store that the entry of P changed. */
static void
dk_note (struct dp_pkg *p)
{
    struct dk_own *own = dk_own (p);
    char *tmp, *path;

    if (dk.no_act || !dk.writing)
        return;
    if (own->logged != p->state + 1) {
        dk_log ("status %s %s %s", dp_states[p->state], dk_full (p), dk_version (p));
        dk_status ("status: %s: %s", dp_name (p), dp_states[p->state]);
        own->logged = p->state + 1;
    }
    tmp = dp_text ("%s/updates/tmp.i", dp_admindir);
    path = dp_text ("%s/updates/%04zu", dp_admindir, dk.updates);
    FILE *out = fopen (tmp, "we");
    if (!out)
        DK_FATAL ("unable to create '%s': %s", tmp, strerror (errno));
    dk_entry (p, out);
    if (fflush (out) || ferror (out) || (!dk_forces[FO_UNSAFE_IO].on && fsync (fileno (out))) || fclose (out))
        DK_FATAL ("unable to write updated status of '%s': %s", dp_name (p), strerror (errno));
    if (rename (tmp, path))
        DK_FATAL ("unable to install updated status of '%s': %s", dp_name (p), strerror (errno));
    free (tmp);
    free (path);
    if (++dk.updates > 250)
        dk_checkpoint ();
}

static void dk_incorporate (void);

static void
dk_state (struct dp_pkg *p, int state)
{
    if (state < DP_TRIGGERS_AWAITED)
        dk_incorporate ();              /* what scripts have set off comes first in the log */
    if (p->state >= DP_TRIGGERS_AWAITED && state < DP_TRIGGERS_AWAITED)
        p->value[DF_CONFIG_VERSION] = p->value[DF_VERSION];
    p->state = state;
    dk_note (p);
}

static void
dk_list_packages (void)
{
    size_t n = 0;

    dp_sort (dk.db);
    for (size_t i = 0; i < dk.db->nsets; i++)
        n += dk.db->sets[i]->count;
    free (dk.all);
    dk.all = xmalloc ((n + 1) * sizeof *dk.all);
    dk.nall = 0;
    for (size_t i = 0; i < dk.db->nsets; i++)
        for (size_t j = 0; j < dk.db->sets[i]->count; j++)
            dk.all[dk.nall++] = dk.db->sets[i]->pkgs[j];
}

static int
dk_cmp_hash (const void *a, const void *b)
{
    const struct dp_pkg *x = *(struct dp_pkg *const *) a, *y = *(struct dp_pkg *const *) b;

    if (x->set->bin != y->set->bin)
        return x->set->bin < y->set->bin ? -1 : 1;
    if (x->set->order != y->set->order)
        return x->set->order < y->set->order ? -1 : 1;
    return x->order < y->order ? -1 : x->order > y->order;
}

/* All packages in the order in which dpkg goes through its table. */
static struct dp_pkg **
dk_by_hash (void)
{
    struct dp_pkg **list = xmalloc ((dk.nall + 1) * sizeof *list);

    memcpy (list, dk.all, dk.nall * sizeof *list);
    qsort (list, dk.nall, sizeof *list, dk_cmp_hash);
    return list;
}

/* Take the lock FILE, called WHAT, until the program ends. */
static void
dk_lock (const char *file, const char *what)
{
    const char *path = dp_text ("%s/%s", dp_admindir, file);
    int fd = open (path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
    struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };

    if (fd < 0)
        dp_error ("unable to open/create %s file '%s': %s", what, path, strerror (errno));
    if (!fcntl (fd, F_SETLK, &lock))
        return;
    if (errno != EACCES && errno != EAGAIN)
        dp_error ("unable to lock %s: %s", what, strerror (errno));
    lock = (struct flock) { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    fcntl (fd, F_GETLK, &lock);
    char *name = lock.l_pid > 0 ? dp_read_file (dp_text ("/proc/%d/comm", (int) lock.l_pid), NULL) : NULL;
    if (name)
        name[strcspn (name, "\n")] = '\0';
    dp_error ("%s was locked by %s process with pid %d\n"
              "Note: do not delete the lock file, that can destroy the database; wait\n"
              "until the other program is done.", what, name && *name ? name : "<unknown>", (int) lock.l_pid);
}

static void
dk_lock_all (void)
{
    if (!bos_exported ("DPKG_FRONTEND_LOCKED"))
        dk_lock ("lock-frontend", "dpkg frontend lock");
    dk_lock ("lock", "dpkg database lock");
}

static void
dk_folder (const char *name)
{
    char *path = dp_text ("%s/%s", dp_admindir, name);

    for (char *s = path + 1; (s = strchr (s, '/')); *s++ = '/') {
        *s = '\0';
        mkdir (path, 0755);
    }
    if (mkdir (path, 0755) && errno != EEXIST)
        dp_error ("cannot create the dpkg %s directory %s: %s", name, path, strerror (errno));
}

enum { DK_READ, DK_WRITE, DK_ROOT };

/* Read the database, to change it if HOW says so. AVAILABLE: also what is
   available. */
static void
dk_open (int how, int available)
{
    if (how != DK_READ && !dk.no_act) {
        if (how == DK_ROOT && geteuid () && !dk_forces[FO_NOT_ROOT].on)
            dp_error ("requested operation requires superuser privilege");
        if (access (dp_admindir, W_OK) && errno != ENOENT)
            dp_error ("required read/write access to the dpkg database directory %s", dp_admindir);
        int fresh = access (dp_text ("%s/info/format", dp_admindir), F_OK);
        dk_folder ("updates");
        dk_folder ("triggers");
        dk_folder ("info");
        dk_lock_all ();
        FILE *out = fresh ? fopen (dp_text ("%s/info/format", dp_admindir), "we") : NULL;
        if (out) {
            fputs ("1\n", out);
            fclose (out);
        }
        /* dpkg-trigger writes there only if the file exists */
        int fd = open (dp_text ("%s/triggers/Unincorp", dp_admindir), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
        if (fd >= 0)
            close (fd);
        dk.writing = 1;
    }
    dk.db = dp_open (dp_admindir, 0);
    if (available)
        dp_join (dk.db, dp_open (dp_admindir, 1));
    dk_list_packages ();
    dk_checkpoint ();
    dk_incorporate ();
}

/* A new entry in the set of the package NAME. */
static struct dp_pkg *
dk_new_package (const char *name)
{
    struct dp_set *set = dp_find_set (dk.db, name, 1);

    struct dp_pkg *p = set->count == 1 ? set->pkgs[0] : NULL;

    if (!p || dk_informative (p) || *dp_arch (p))
        p = dp_add_pkg (set, NULL);
    dk_list_packages ();
    return p;
}

/* The package that SPEC, a name from the database, means. */
static struct dp_pkg *
dk_known (const char *spec)
{
    const char *why;
    struct dp_pkg *p = dp_look_up (dk.db, spec, &why);

    return why ? NULL : p;
}

/* Forget all about P but its name. */
static void
dk_blank (struct dp_pkg *p)
{
    struct dk_own *own = dk_own (p);
    const char *arch = p->value[DF_ARCH], *multi = p->value[DF_MULTI];

    for (int i = 0; i < DF_KNOWN; i++)
        p->value[i] = NULL;
    p->extra = NULL;
    p->files = NULL;
    p->nfiles = 0;
    p->version = (struct dp_version) { 0, "", "" };
    p->want = DP_UNKNOWN;
    p->eflag = 0;
    memset (own->parsed, 0, sizeof own->parsed);
    p->value[DF_ARCH] = arch;           /* the state is told with it */
    p->value[DF_MULTI] = multi;
    dk_state (p, DP_NOT_INSTALLED);
    p->value[DF_ARCH] = p->value[DF_MULTI] = NULL;
}

/* ---- the table of paths ---- */

struct dk_owner { struct dp_pkg *p; struct dk_owner *next; };

struct dk_file {
    const char *path;
    struct dk_file *next;
    struct dk_owner *owners;
    const struct dp_diversion *away, *here;     /* it is diverted from here, or to here */
    struct dk_override *override;
    /* for the package that is unpacked now */
    unsigned long archive;              /* the number of the one that has it */
    int is_dir, conffile, stays, skipped, left_out, linked, later, placed, saved, fresh, shared;
    char hash[33];
};

struct dk_override { unsigned int uid, gid, mode; };

enum { DK_BINS = 1 << 18 };
static struct dk_file **dk_bins;
static size_t dk_nfiles;

static struct dk_file *
dk_file (const char *path, int make)
{
    if (!dk_bins) {
        dk_bins = xmalloc (DK_BINS * sizeof *dk_bins);
        memset (dk_bins, 0, DK_BINS * sizeof *dk_bins);
    }
    struct dk_file **at = &dk_bins[dp_hash (path) % DK_BINS];
    for (; *at; at = &(*at)->next)
        if (!strcmp ((*at)->path, path))
            return *at;
    if (!make)
        return NULL;
    struct dk_file *f = xmalloc (sizeof *f);
    *f = (struct dk_file) { .path = path };
    dk_nfiles++;
    return *at = f;
}

static int
dk_owns (const struct dk_file *f, const struct dp_pkg *p)
{
    for (const struct dk_owner *o = f->owners; o; o = o->next)
        if (o->p == p)
            return 1;
    return 0;
}

static void
dk_add_owner (struct dk_file *f, struct dp_pkg *p)
{
    struct dk_owner **at = &f->owners;

    for (; *at; at = &(*at)->next)
        if ((*at)->p == p)
            return;
    *at = xmalloc (sizeof **at);
    **at = (struct dk_owner) { .p = p };
}

static void
dk_drop_owner (struct dk_file *f, const struct dp_pkg *p)
{
    for (struct dk_owner **at = &f->owners; *at; at = &(*at)->next)
        if ((*at)->p == p) {
            *at = (*at)->next;
            return;
        }
}

/* The file that F of package P is on the disk. */
static struct dk_file *
dk_real (struct dk_file *f, const struct dp_pkg *p)
{
    const struct dp_diversion *d = f->away;

    return d && (!p || strcmp (d->pkg, p->set->name)) ? dk_file (d->to, 1) : f;
}

static char *
dk_disk (const struct dk_file *f, const char *more)
{
    return dp_text ("%s%s%s", dp_instdir, !strcmp (f->path, "/.") ? "/" : f->path, more);
}

/* The number of the user or the group TEXT of the other root, or -1. */
static unsigned int
dk_id (const char *text, int group)
{
    if (*text == '#')
        return (unsigned int) strtoul (text + 1, NULL, 10);
    char *list = *dp_instdir ? dp_read_file (dp_text ("%s/etc/%s", dp_instdir, group ? "group" : "passwd"), NULL) : NULL;
    if (list) {
        for (char *line; (line = strsep (&list, "\n"));) {
            char *who = strsep (&line, ":");
            strsep (&line, ":");
            if (line && isdigit ((unsigned char) *line) && !strcmp (who, text))
                return (unsigned int) strtoul (line, NULL, 10);
        }
        return (unsigned int) -1;
    }
    const struct passwd *p = group ? NULL : getpwnam (text);
    const struct group *g = group ? getgrnam (text) : NULL;
    return p ? p->pw_uid : g ? g->gr_gid : (unsigned int) -1;
}

static void
dk_load_overrides (void)
{
    char *text = dp_read_file (dp_text ("%s/statoverride", dp_admindir), NULL);

    for (char *line; text && (line = strsep (&text, "\n"));) {
        char *user = strsep (&line, " "), *group = strsep (&line, " "), *mode = strsep (&line, " ");
        if (!line || !*line)
            continue;
        struct dk_override *o = xmalloc (sizeof *o);
        *o = (struct dk_override) { dk_id (user, 0), dk_id (group, 1), (unsigned int) strtoul (mode, NULL, 8) };
        if (o->uid == (unsigned int) -1)
            dp_fatal ("unknown system user '%s' in statoverride file; the system user got removed\n"
                      "before the override", user);
        if (o->gid == (unsigned int) -1)
            dp_fatal ("unknown system group '%s' in statoverride file; the system group got removed\n"
                      "before the override", group);
        dk_file (dp_path (line), 1)->override = o;
    }
}

/* ---- triggers: who waits for what ---- */

struct dk_interest { const char *name, *pkg; int no_await; };

static struct dk_interest *dk_interests;
static size_t dk_ninterests;

static void
dk_load_file_triggers (void)
{
    const char *path = dp_text ("%s/triggers/File", dp_admindir);
    char *text = dp_read_file (path, NULL);

    if (!text && errno != ENOENT)
        dp_error ("unable to read file triggers file '%s': %s", path, strerror (errno));
    while (text && *text) {
        char *line = dp_next_line (&text), *pkg, *slash;
        if (!line)
            dp_error ("too-long line or missing newline in '%s'", path);
        if (*line != '/' || !(pkg = strchr (line, ' ')))
            dp_error ("syntax error in file triggers file '%s'", path);
        *pkg++ = '\0';
        if ((slash = strchr (pkg, '/')))
            *slash = '\0';
        dk_interests = xrealloc (dk_interests, (dk_ninterests + 1) * sizeof *dk_interests);
        dk_interests[dk_ninterests++] = (struct dk_interest) { line, pkg, slash != NULL };
        dk_file (line, 1);
    }
}

/* Read what the paths of files depend on. */
static void
dk_load_tables (void)
{
    if (dk.tables++)
        return;
    dp_load_diversions (dk.db);
    for (size_t i = 0; i < dp_ndiversions; i++) {
        dk_file (dp_diversions[i].from, 1)->away = dp_diversions + i;
        dk_file (dp_diversions[i].to, 1)->here = dp_diversions + i;
    }
    dk_load_overrides ();
    dk_load_file_triggers ();
}

/* Read the lists of the files of all packages. */
static void
dk_load_lists (void)
{
    size_t n;

    if (dk.lists++)
        return;
    int screen = isatty (1), told = 0;
    if (screen) {
        printf ("(Reading database ... ");
        fflush (stdout);
    }
    dk_load_tables ();
    struct dp_pkg **list = dp_load_all_files (dk.db, &n, 0);
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < list[i]->nfiles; j++)
            dk_add_owner (dk_file (list[i]->files[j], 1), list[i]);
        for (; screen && told < (int) ((i + 1) * 20 / n); told++)
            printf ("\r(Reading database ... %d%%", (told + 1) * 5);
    }
    printf (screen ? "\r(Reading database ... " : "(Reading database ... ");
    printf (dk_nfiles == 1 ? "%zu file or directory currently installed.)\n"
            : "%zu files and directories currently installed.)\n", dk_nfiles);
}

/* Write FOLDER/NAME anew with TEXT. */
static void
dk_write_file (const char *path, const char *text, size_t size)
{
    const char *new = dp_text ("%s.new", path);
    int fd = open (new, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);

    if (fd < 0)
        dp_error ("unable to create new file '%s': %s", new, strerror (errno));
    fchmod (fd, 0644);
    for (size_t done = 0; done < size;) {
        ssize_t n = write (fd, text + done, size - done);
        if (n < 0 && errno != EINTR)
            dp_error ("unable to write new file '%s': %s", new, strerror (errno));
        done += n > 0 ? (size_t) n : 0;
    }
    if (!dk_forces[FO_UNSAFE_IO].on)
        fsync (fd);
    if (close (fd) || rename (new, path))
        dp_error ("error installing new file '%s': %s", path, strerror (errno));
}

static void
dk_save_list (const struct dp_pkg *p)
{
    struct dp_buffer b = { NULL, 0, 0 };

    for (size_t i = 0; i < p->nfiles; i++) {
        dp_adds (&b, p->files[i]);
        dp_adds (&b, "\n");
    }
    dk_write_file (dp_info_path (dk.db, p, "list"), b.text ? b.text : "", b.size);
}

/* Whether WORD is in the LIST of words. */
static int
dk_in_list (const char *list, const char *word)
{
    size_t n = strlen (word);

    for (const char *s = list; s && *s; s += strcspn (s, " "), s += *s == ' ')
        if (strcspn (s, " ") == n && !strncmp (s, word, n))
            return 1;
    return 0;
}

/* Let NAME wait for the trigger, a word of its own or a path, or not any
   more. */
static void
dk_set_interest (const char *trigger, const char *name, int on, int no_await)
{
    struct dp_buffer b = { NULL, 0, 0 };

    if (*trigger == '/') {
        size_t kept = 0;
        for (size_t i = 0; i < dk_ninterests; i++)
            if (strcmp (dk_interests[i].name, trigger) || strcmp (dk_interests[i].pkg, name))
                dk_interests[kept++] = dk_interests[i];
        dk_ninterests = kept;
        if (on) {
            dk_interests = xrealloc (dk_interests, (dk_ninterests + 1) * sizeof *dk_interests);
            dk_interests[dk_ninterests++] = (struct dk_interest) { trigger, name, no_await };
            dk_file (trigger, 1);
        }
        for (size_t i = 0; i < dk_ninterests; i++) {
            dp_adds (&b, dk_interests[i].name);
            dp_adds (&b, " ");
            dp_adds (&b, dk_interests[i].pkg);
            dp_adds (&b, dk_interests[i].no_await ? "/noawait\n" : "\n");
        }
        dk_write_file (dp_text ("%s/triggers/File", dp_admindir), b.text ? b.text : "", b.size);
        return;
    }
    const char *path = dp_text ("%s/triggers/%s", dp_admindir, trigger);
    char *text = dp_read_file (path, NULL);
    for (char *line; text && (line = strsep (&text, "\n"));)
        if (*line && (strcspn (line, "/") != strlen (name) || strncmp (line, name, strlen (name)))) {
            dp_adds (&b, line);
            dp_adds (&b, "\n");
        }
    if (on) {
        dp_adds (&b, name);
        dp_adds (&b, no_await ? "/noawait\n" : "\n");
    }
    if (b.size)
        dk_write_file (path, b.text, b.size);
    else
        unlink (path);
}

/* What the file "triggers" of a package says, line by line. */
struct dk_directive { const char *name; int activate, no_await; };

static struct dk_directive *
dk_read_triggers (const char *path, size_t *count)
{
    static const struct { const char *word; int activate, no_await; } words[] = {
        { "interest", 0, 0 }, { "interest-await", 0, 0 }, { "interest-noawait", 0, 1 },
        { "activate", 1, 0 }, { "activate-await", 1, 0 }, { "activate-noawait", 1, 1 } };
    char *text = dp_read_file (path, NULL);
    struct dk_directive *list = NULL;
    size_t n = 0;

    *count = 0;
    if (!text && errno != ENOENT)
        dp_error ("unable to open triggers ci file '%s': %s", path, strerror (errno));
    for (char *line; text && (line = strsep (&text, "\n"));) {
        line[strcspn (line, "#")] = '\0';
        line = dp_skip (line);
        for (size_t k = strlen (line); k && isspace ((unsigned char) line[k - 1]);)
            line[--k] = '\0';
        if (!*line)
            continue;
        size_t size = strcspn (line, " \t"), i;
        char *name = line + size;
        if (!*name)
            dp_error ("triggers ci file contains unknown directive syntax");
        *name++ = '\0';
        name = dp_skip (name);
        for (i = 0; i < sizeof words / sizeof *words && strcmp (words[i].word, line); i++)
            ;
        if (i == sizeof words / sizeof *words)
            dp_error ("triggers ci file contains unknown directive '%s'", line);
        for (const char *s = name; *s; s++)
            if (*s <= ' ' || *s > '~')
                dp_error ("triggers ci file '%s' contains illegal trigger syntax in trigger name '%s': "
                          "trigger name contains invalid character", path, name);
        list = xrealloc (list, (n + 1) * sizeof *list);
        list[n++] = (struct dk_directive) { name, words[i].activate, words[i].no_await };
    }
    *count = n;
    return list;
}

/* Register or drop what P waits for, from the file PATH. */
static void
dk_register (struct dp_pkg *p, const char *path, int on)
{
    size_t n;
    struct dk_directive *list = dk_read_triggers (path, &n);

    dk_load_tables ();
    for (size_t i = 0; i < n; i++)
        if (!list[i].activate)
            dk_set_interest (list[i].name, dp_name (p), on, list[i].no_await);
}

/* ---- triggers: what was set off ---- */

static struct dp_pkg **dk_todo;         /* packages with triggers to run */
static size_t dk_ntodo;

static void
dk_drop_todo (const struct dp_pkg *p)
{
    size_t kept = 0;
    for (size_t i = 0; i < dk_ntodo; i++)
        if (dk_todo[i] != p)
            dk_todo[kept++] = dk_todo[i];
    dk_ntodo = kept;
}

static void
dk_add_todo (struct dp_pkg *p)
{
    for (size_t i = 0; i < dk_ntodo; i++)
        if (dk_todo[i] == p)
            return;
    dk_todo = xrealloc (dk_todo, (dk_ntodo + 1) * sizeof *dk_todo);
    dk_todo[dk_ntodo++] = p;
}

/* The state of a configured package. */
static int
dk_ready_state (const struct dp_pkg *p)
{
    return p->value[DF_AWAITED] ? DP_TRIGGERS_AWAITED : p->value[DF_PENDING] ? DP_TRIGGERS_PENDING : DP_INSTALLED;
}

/* Q has to run the trigger NAME, and WAITS waits for that unless it is NULL. */
static void
dk_pend (struct dp_pkg *q, const char *name, struct dp_pkg *waits)
{
    if (!q || q->state < DP_TRIGGERS_AWAITED)
        return;                         /* its configuration does everything */
    const char *list = q->value[DF_PENDING];
    if (!dk_in_list (list, name)) {
        q->value[DF_PENDING] = list ? dp_text ("%s %s", name, list) : savestring (name);
        q->state = dk_ready_state (q);
        dk_note (q);
    }
    dk_add_todo (q);
    if (!waits || waits == q || waits->state <= DP_CONFIG_FILES)
        return;
    list = waits->value[DF_AWAITED];
    if (dk_in_list (list, dp_name (q)))
        return;
    if (waits->state >= DP_TRIGGERS_PENDING && !waits->value[DF_CONFIG_VERSION] && !dk_own (waits)->unpacked)
        waits->value[DF_CONFIG_VERSION] = waits->value[DF_VERSION];
    waits->value[DF_AWAITED] = list ? dp_text ("%s %s", list, dp_name (q)) : savestring (dp_name (q));
    if (waits->state >= DP_TRIGGERS_AWAITED)
        dk_state (waits, DP_TRIGGERS_AWAITED);
}

/* The path of a file was installed or removed. */
static void
dk_touch (const char *path, struct dp_pkg *waits)
{
    for (size_t i = dk_ninterests; i--;) {
        const struct dk_interest *t = dk_interests + i;
        size_t n = strlen (t->name);
        if (!strncmp (path, t->name, n) && (path[n] == '/' || !path[n]))
            dk_pend (dk_known (t->pkg), t->name, t->no_await ? NULL : waits);
    }
}

static void
dk_set_off (const char *trigger, struct dp_pkg *waits)
{
    if (*trigger == '/') {
        dk_touch (trigger, waits);
        return;
    }
    char *text = dp_read_file (dp_text ("%s/triggers/%s", dp_admindir, trigger), NULL);
    for (char *line; text && (line = strsep (&text, "\n"));)
        if (*line) {
            char *slash = strchr (line, '/');
            if (slash)
                *slash = '\0';
            dk_pend (dk_known (line), trigger, slash ? NULL : waits);
        }
}

/* The state of P changes: set off the triggers that the file PATH names for
   that. */
static void
dk_activate (struct dp_pkg *p, const char *path)
{
    size_t n;
    struct dk_directive *list = dk_read_triggers (path, &n);

    for (size_t i = 0; i < n; i++)
        if (list[i].activate) {
            dk_load_tables ();
            dk_set_off (list[i].name, list[i].no_await ? NULL : p);
        }
}

/* Take over what dpkg-trigger wrote down. */
static void
dk_incorporate (void)
{
    const char *path = dp_text ("%s/triggers/Unincorp", dp_admindir);
    struct flock all = { .l_type = F_WRLCK, .l_whence = SEEK_SET };

    static int busy;

    if (dk.no_act || busy || (!dk.writing && access (path, R_OK)))
        return;
    busy = 1;
    if (dk.writing)
        dk_load_tables ();
    else if (!dk.tables)
        dk_load_file_triggers ();
    int fd = dk.writing ? open (dp_text ("%s/triggers/Lock", dp_admindir), O_RDWR | O_CREAT | O_CLOEXEC, 0600) : -1;
    while (fd >= 0 && fcntl (fd, F_SETLKW, &all) < 0 && errno == EINTR)
        ;
    char *text = dp_read_file (path, NULL);
    int some = dk.writing && text && *text;
    for (char *line; text && (line = strsep (&text, "\n"));) {
        char *name = strsep (&line, " ");
        if (!*name || *name == '#')
            continue;
        for (char *who; line && (who = strsep (&line, " "));)
            if (*who)
                dk_set_off (name, strcmp (who, "-") ? dk_known (who) : NULL);
    }
    if (some)
        dk_write_file (path, "", 0);
    if (fd >= 0)
        close (fd);
    busy = 0;
}

/* Nobody waits for the triggers of Q any more. */
static void
dk_release (struct dp_pkg *q)
{
    const char *name = dp_name (q);

    q->value[DF_PENDING] = NULL;
    for (size_t i = 0; i < dk.nall; i++) {
        struct dp_pkg *p = dk.all[i];
        if (!dk_in_list (p->value[DF_AWAITED], name))
            continue;
        char *rest = savestring (p->value[DF_AWAITED]), *list = NULL;
        for (char *word; (word = strsep (&rest, " "));)
            if (*word && strcmp (word, name))
                list = list ? dp_text ("%s %s", list, word) : word;
        p->value[DF_AWAITED] = list;
        if (p->state == DP_TRIGGERS_AWAITED && !list)
            dk_state (p, dk_ready_state (p));
    }
}

/* ---- the scripts of packages ---- */

static pid_t
dk_fork (void)
{
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid < 0)
        dp_error ("fork failed: %s", strerror (errno));
    if (!pid) {
        dp_catch = NULL;
        dk_place = NULL;
        dp_at_end = NULL;
    }
    return pid;
}

/* Wait for PID, which did WHAT; NULL if it went well, or what went wrong. */
static char *
dk_wait (pid_t pid, const char *what)
{
    int status;

    while (waitpid (pid, &status, 0) < 0)
        if (errno != EINTR)
            dp_error ("wait for %s subprocess failed: %s", what, strerror (errno));
    if (WIFSIGNALED (status))
        return dp_text ("%s subprocess was killed by signal (%s)%s", what, strsignal (WTERMSIG (status)),
                        WCOREDUMP (status) ? ", core dumped" : "");
    if (WEXITSTATUS (status))
        return dp_text ("%s subprocess returned error exit status %d", what, WEXITSTATUS (status));
    return NULL;
}

/* The environment with MORE, a list of NAME=VALUE, in it. */
static char **
dk_environment (char *const *more)
{
    extern char **environ;
    size_t n = 0, extra = 0, at = 0;

    while (environ && environ[n])
        n++;
    while (more[extra])
        extra++;
    char **list = xmalloc ((n + extra + 1) * sizeof *list);
    for (size_t i = 0; i < n; i++) {
        size_t size = strcspn (environ[i], "=") + 1, j;
        for (j = 0; j < extra && strncmp (more[j], environ[i], size); j++)
            ;
        if (j == extra)
            list[at++] = environ[i];
    }
    memcpy (list + at, more, (extra + 1) * sizeof *list);
    return list;
}

static const char *
dk_kind (const char *kind)
{
    return !strcmp (kind, "preinst") ? "pre-installation" : !strcmp (kind, "postinst") ? "post-installation"
        : !strcmp (kind, "prerm") ? "pre-removal" : "post-removal";
}

enum { DK_ARGS = 10 };

/* Run the script PATH, which is the KIND of the WHOSE package P, with ARGS.
   NULL if it went well or if there is no such script; else what went wrong. */
static char *
dk_run_script (struct dp_pkg *p, const struct dp_pkg *entry, const char *whose, const char *kind, const char *path,
               const char *const *args)
{
    const char *what = dp_text ("%s %s package %s script", whose, dp_name (entry), dk_kind (kind));
    struct stat st;
    size_t instances = 0;

    if (stat (path, &st)) {
        if (errno == ENOENT)
            return NULL;
        dp_error ("unable to stat %s '%s': %s", what, path, strerror (errno));
    }
    if (dk.no_act)
        return NULL;
    if (!(st.st_mode & 0111))
        chmod (path, 0755);
    for (size_t i = 0; i < p->set->count; i++)
        instances += p->set->pkgs[i] == p || p->set->pkgs[i]->state > DP_CONFIG_FILES;
    if (dk.debug & 2) {
        struct dp_buffer b = { NULL, 0, 0 };
        for (int i = 0; args[i]; i++) {
            dp_adds (&b, args[i]);
            dp_adds (&b, " ");
        }
        fflush (stdout);
        fprintf (stderr, "D000002: fork/exec %s ( %s)\n", path, b.text ? b.text : "");
    }
    int inside = *dp_instdir && !dk_forces[FO_CHROOTLESS].on;
    size_t cut = inside && !strncmp (path, dp_instdir, strlen (dp_instdir)) ? strlen (dp_instdir) : 0;
    const char *admin = dp_admindir;
    if (inside && !strncmp (admin, dp_instdir, strlen (dp_instdir)))
        admin += strlen (dp_instdir);

    struct sigaction ignore = { .sa_handler = SIG_IGN }, interrupt, quit;
    sigaction (SIGINT, &ignore, &interrupt);
    sigaction (SIGQUIT, &ignore, &quit);
    pid_t pid = dk_fork ();
    if (!pid) {
        const char *argv[DK_ARGS + 4];
        int n = 0;
        sigaction (SIGINT, &interrupt, NULL);
        sigaction (SIGQUIT, &quit, NULL);
        argv[n++] = "/bin/sh";          /* for a script that names no program */
        argv[n++] = path + cut;
        for (int i = 0; args[i] && i < DK_ARGS; i++)
            argv[n++] = args[i];
        argv[n] = NULL;
        char *more[] = {
            dp_text ("DPKG_MAINTSCRIPT_PACKAGE=%s", entry->set->name),
            dp_text ("DPKG_MAINTSCRIPT_PACKAGE_REFCOUNT=%zu", instances ? instances : 1),
            dp_text ("DPKG_MAINTSCRIPT_ARCH=%s", dp_arch (entry)), dp_text ("DPKG_MAINTSCRIPT_NAME=%s", kind),
            dp_text ("DPKG_MAINTSCRIPT_DEBUG=%d", dk.debug & 2 ? 1 : 0), "DPKG_RUNNING_VERSION=" DK_VERSION,
            dp_text ("DPKG_FORCE=%s", dk_force_names ()), dp_text ("DPKG_ADMINDIR=%s", admin),
            dp_text ("DPKG_ROOT=%s", inside ? "" : dp_instdir), NULL };
        char **env = dk_environment (more);
        const char *folder = inside || !*dp_instdir ? "/" : dp_instdir;
        if (inside && chroot (dp_instdir)) {
            fprintf (stderr, "%s (subprocess): failed to chroot to '%s': %s\n", dp_program, dp_instdir, strerror (errno));
            _exit (2);
        }
        if (chdir (folder)) {
            fprintf (stderr, "%s (subprocess): failed to chdir to '%s': %s\n", dp_program, folder, strerror (errno));
            _exit (2);
        }
        execve (path + cut, (char **) argv + 1, env);
        if (errno == ENOEXEC)
            execve ("/bin/sh", (char **) argv, env);
        fprintf (stderr, "%s (subprocess): unable to execute %s (%s): %s\n", dp_program, what, path + cut,
                 strerror (errno));
        _exit (2);
    }
    char *why = dk_wait (pid, what);
    sigaction (SIGINT, &interrupt, NULL);
    sigaction (SIGQUIT, &quit, NULL);
    return why;
}

#define DK_LIST(...) ((const char *const[DK_ARGS + 1]) { __VA_ARGS__, NULL })

/* A script of P from the database; a failure is an error. */
static void
dk_script (struct dp_pkg *p, const char *kind, const char *const *args)
{
    char *why = dk_run_script (p, p, "installed", kind, dp_info_path (dk.db, p, kind), args);

    if (why)
        dp_error ("%s", why);
}

/* A script of the package NEW that is being unpacked. */
static void
dk_new_script (struct dp_pkg *p, const struct dp_pkg *new, const char *kind, const char *const *args)
{
    char *why = dk_run_script (p, new, "new", kind, dp_text ("%s/%s", dk.folder, kind), args);

    if (why)
        dp_error ("%s", why);
}

/* The script of the old package with ARGS, and if that fails, the one of the
   new package with AGAIN. */
static void
dk_old_script (struct dp_pkg *p, const struct dp_pkg *new, const char *kind, const char *const *args,
               const char *const *again)
{
    char *why = dk_run_script (p, p, "old", kind, dp_info_path (dk.db, p, kind), args);

    if (!why)
        return;
    dp_warning ("%s", why);
    dp_notice ("trying script from the new package instead ...");
    dk_new_script (p, new, kind, again);
    dp_notice ("... it looks like that went OK");
}

/* Run COMMAND with a shell, with MORE in the environment. */
static void __attribute__ ((noreturn))
dk_shell (const char *command, char *const *more)
{
    char **env = dk_environment (more);

    execle ("/bin/sh", "sh", "-c", "--", command, (char *) NULL, env);
    execle ("/proc/self/exe", "bash", "--posix", "-c", "--", command, (char *) NULL, env);
    dp_error ("unable to execute %s: %s", "sh", strerror (errno));
}

/* Become the PROGRAM of dpkg or of the system with ARGV. */
static void __attribute__ ((noreturn))
dk_become (const char *program, char **argv, char *const *more)
{
    char **env = dk_environment (more);

    fflush (stdout);
    bos_run_program (program, argv, env);
    bos_exec_program (program, argv, env, 1);
    dp_error ("unable to execute %s (%s): %s", program, program, strerror (errno));
}

/* ---- dependencies ---- */

enum { OP_NONE, OP_LT, OP_LE, OP_EQ, OP_GE, OP_GT };

struct dk_alt { const char *name, *arch, *text; int op; struct dp_version version; };
struct dk_dep { const char *text; struct dk_alt *alts; size_t n; };

static int
dk_op_holds (const struct dp_version *a, int op, const struct dp_version *b)
{
    int r = dp_compare (a, b);

    return op == OP_LT ? r < 0 : op == OP_LE ? r <= 0 : op == OP_EQ ? !r : op == OP_GE ? r >= 0 : op == OP_GT ? r > 0 : 1;
}

/* The dependencies in the field ID of P, taken apart. */
static struct dk_dep *
dk_deps (struct dp_pkg *p, int id, size_t *count)
{
    struct dk_own *own = dk_own (p);

    if (!own->parsed[id]) {
        own->parsed[id] = 1;
        own->deps[id] = NULL;
        own->ndeps[id] = 0;
        char *text = p->value[id] ? savestring (p->value[id]) : NULL;
        for (char *item; text && (item = text);) {
            if ((text = strstr (item, ", "))) {
                *text = '\0';
                text += 2;
            }
            struct dk_dep d = { savestring (item), NULL, 0 };
            for (char *one; item && (one = item);) {
                if ((item = strstr (one, " | "))) {
                    *item = '\0';
                    item += 3;
                }
                struct dk_alt a = { .text = savestring (one), .version = { 0, "", "" } };
                char *paren = strstr (one, " ("), *colon;
                if (paren) {
                    *paren = '\0';
                    paren += 2;
                    char *space = strchr (paren, ' ');
                    if (space)
                        *space++ = '\0';
                    a.op = !strcmp (paren, "<<") ? OP_LT : !strcmp (paren, "<=") ? OP_LE : !strcmp (paren, ">=") ? OP_GE
                        : !strcmp (paren, ">>") ? OP_GT : OP_EQ;
                    int hard;
                    space[strcspn (space, ")")] = '\0';
                    dp_parse_version (space, &a.version, &hard);
                }
                if ((colon = strchr (one, ':'))) {
                    *colon = '\0';
                    a.arch = colon + 1;
                }
                a.name = one;
                d.alts = xrealloc (d.alts, (d.n + 1) * sizeof *d.alts);
                d.alts[d.n++] = a;
            }
            own->deps[id] = xrealloc (own->deps[id], (own->ndeps[id] + 1) * sizeof *own->deps[id]);
            own->deps[id][own->ndeps[id]++] = d;
        }
    }
    *count = own->ndeps[id];
    return own->deps[id];
}

static const char *
dk_native (const char *arch)
{
    return !*arch || !strcmp (arch, "all") || !strcmp (arch, "native") ? DP_NATIVE : arch;
}

/* Whether the architecture of Q is right for A in an entry of P. NEGATIVE:
   for one that keeps packages away. */
static int
dk_arch_fits (const struct dk_alt *a, const struct dp_pkg *p, const struct dp_pkg *q, int negative)
{
    const char *multi = q->value[DF_MULTI] ? q->value[DF_MULTI] : "";

    if (a->arch && !strcmp (a->arch, "any"))
        return negative || !strcmp (multi, "allowed");
    if (a->arch)
        return !strcmp (dk_native (a->arch), dk_native (dp_arch (q)));
    return negative || !strcmp (multi, "foreign") || !strcmp (dk_native (dp_arch (p)), dk_native (dp_arch (q)));
}

/* How the entry Q fits A: by its name, by what it provides, or not. With
   ANY, its version does not matter. */
enum { FIT_NOT, FIT_VERSION, FIT_NAME, FIT_PROVIDES };

static int
dk_fits (const struct dk_alt *a, const struct dp_pkg *p, struct dp_pkg *q, int negative)
{
    size_t n;

    if (!strcmp (a->name, q->set->name))
        return !dk_arch_fits (a, p, q, negative) ? FIT_NOT : a->op == OP_NONE
            || (q->value[DF_VERSION] && dk_op_holds (&q->version, a->op, &a->version)) ? FIT_NAME : FIT_VERSION;
    if (!q->value[DF_PROVIDES] || !strstr (q->value[DF_PROVIDES], a->name))
        return FIT_NOT;
    struct dk_dep *list = dk_deps (q, DF_PROVIDES, &n);
    for (size_t i = 0; i < n; i++) {
        const struct dk_alt *has = list[i].alts;
        if (!strcmp (has->name, a->name) && dk_arch_fits (a, p, q, negative)
            && (a->op == OP_NONE || (has->op == OP_EQ && dk_op_holds (&has->version, a->op, &a->version))))
            return FIT_PROVIDES;
    }
    return FIT_NOT;
}

/* Whether the dependencies between P and Q do not count. */
static int
dk_ignored (const struct dp_pkg *p, const struct dk_alt *a)
{
    for (size_t i = 0; i < dk.nignored; i++)
        if (!strcmp (dk.ignored[i], p->set->name) || (a && !strcmp (dk.ignored[i], a->name)))
            return 1;
    return 0;
}

#endif
