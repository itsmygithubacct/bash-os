/* SPDX-License-Identifier: MIT */
/* dpkg-change.h: configure and remove packages, and run their triggers, in an
   order that their dependencies allow. With dpkg-state.h. Written for
   bash-os from the manual pages, the Debian policy and the observed behaviour
   of dpkg 1.22. */
#ifndef BASHOS_DPKG_CHANGE_H
#define BASHOS_DPKG_CHANGE_H

#include "dpkg-state.h"
#include "md5-digest.h"

enum { DK_NO_JOB, DK_CONFIGURE, DK_REMOVE, DK_PURGE };

/* Say that the work on NAME, a WHAT, failed with dk_text. */
static void
dk_failed (const char *what, const char *name)
{
    fflush (stdout);
    dp_notice ("error processing %s %s (--%s):\n %s", what, name, dp_action->name, dk_text);
    dk_status ("status: %s : error : %s", name, dk_text);
    dk.failed = xrealloc (dk.failed, (dk.nfailed + 1) * sizeof *dk.failed);
    dk.failed[dk.nfailed++] = savestring (name);
    if ((long) dk.nfailed >= dk.limit) {
        dp_notice ("too many errors, stopping");
        dk.stop = 1;
    }
}

/* ---- configuration files ---- */

enum { CONF_USUAL, CONF_OBSOLETE, CONF_REMOVE };

struct dk_conf { char *path, *hash; int kind; };

static struct dk_conf *
dk_confs (const struct dp_pkg *p, size_t *count)
{
    char *text = p->value[DF_CONFFILES] ? savestring (p->value[DF_CONFFILES]) : NULL;
    struct dk_conf *list = NULL;
    size_t n = 0;

    for (char *line; text && (line = strsep (&text, "\n"));) {
        struct dk_conf c = { .path = dp_skip (line) };
        char *space = strrchr (c.path, ' ');
        if (space && (!strcmp (space, " obsolete") || !strcmp (space, " remove-on-upgrade"))) {
            c.kind = space[1] == 'o' ? CONF_OBSOLETE : CONF_REMOVE;
            *space = '\0';
            space = strrchr (c.path, ' ');
        }
        if (!space)
            continue;
        *space = '\0';
        c.hash = space + 1;
        list = xrealloc (list, (n + 1) * sizeof *list);
        list[n++] = c;
    }
    *count = n;
    return list;
}

static void
dk_set_confs (struct dp_pkg *p, const struct dk_conf *list, size_t n)
{
    static const char *const words[] = { "", " obsolete", " remove-on-upgrade" };
    struct dp_buffer b = { NULL, 0, 0 };

    for (size_t i = 0; i < n; i++)
        dp_adds (&b, dp_text ("%s %s %s%s", i ? "\n" : "", list[i].path, list[i].hash, words[list[i].kind]));
    p->value[DF_CONFFILES] = b.text;
}

static const struct dk_conf *
dk_find_conf (const struct dk_conf *list, size_t n, const char *path)
{
    for (size_t i = 0; i < n; i++)
        if (!strcmp (list[i].path, path))
            return list + i;
    return NULL;
}

static void
dk_hex (bos_md5 *m, char hash[33])
{
    unsigned char digest[16];

    bos_md5_end (m, digest);
    for (int i = 0; i < 16; i++)
        sprintf (hash + 2 * i, "%02x", digest[i]);
}

/* The MD5 sum of the file PATH; -1 if it cannot be read. */
static int
dk_md5 (const char *path, char hash[33])
{
    static char block[65536];
    bos_md5 m;
    ssize_t n;
    int fd = open (path, O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        return -1;
    bos_md5_init (&m);
    while ((n = read (fd, block, sizeof block)) > 0 || (n < 0 && errno == EINTR))
        if (n > 0)
            bos_md5_add (&m, block, (size_t) n);
    int e = errno;
    close (fd);
    errno = e;
    dk_hex (&m, hash);
    return n < 0 ? -1 : 0;
}

/* The place on the disk of the configuration file PATH of P behind all links;
   NULL with a warning if there is something else than a file. */
static char *
dk_conf_place (const struct dp_pkg *p, const char *path)
{
    char *at = dk_disk (dk_real (dk_file (savestring (path), 1), p), "");
    struct stat st;

    for (int links = 0;; links++) {
        if (lstat (at, &st)) {
            if (errno == ENOENT)
                return at;
            dp_warning ("%s: unable to stat config file '%s'\n (= '%s'): %s", dp_name (p), path, at, strerror (errno));
            return NULL;
        }
        if (S_ISREG (st.st_mode))
            return at;
        if (!S_ISLNK (st.st_mode)) {
            dp_warning ("%s: conffile '%s' is not a plain file or symlink (= '%s')", dp_name (p), path, at);
            return NULL;
        }
        char to[PATH_MAX];
        ssize_t n = links < 25 ? readlink (at, to, sizeof to - 1) : -1;
        if (n < 0) {
            dp_warning ("%s: config file '%s' is a circular link\n (= '%s')", dp_name (p), path, at);
            return NULL;
        }
        to[n] = '\0';
        char *slash = strrchr (at, '/');
        at = *to == '/' ? dp_text ("%s%s", dp_instdir, to) : dp_text ("%.*s/%s", (int) (slash - at), at, to);
    }
}

/* A line of the answer from standard input, or NULL at its end. */
static char *
dk_answer (void)
{
    static char line[256];
    size_t n = 0;
    char c;
    ssize_t got;

    while ((got = read (0, &c, 1)) == 1 ? c != '\n' : got < 0 && errno == EINTR)
        if (got == 1 && n < sizeof line - 1)
            line[n++] = c;
    if (got < 0)
        dp_error ("read error on stdin at conffile prompt: %s", strerror (errno));
    if (!got)
        dp_error ("end of file on stdin at conffile prompt");
    line[n] = '\0';
    return dp_skip (line);
}

static void
dk_look (int shell, const char *old, const char *new)
{
    char *more[] = { "DPKG_SHELL_REASON=conffile-prompt", dp_text ("DPKG_CONFFILE_OLD=%s", old),
        dp_text ("DPKG_CONFFILE_NEW=%s", new), "LESS=-FRSXMQ", NULL };

    if (shell)
        fputs ("The shell has the names of both files in these variables:\n"
               " - DPKG_CONFFILE_OLD\n - DPKG_CONFFILE_NEW\nLeave it with \"exit\".\n", stderr);
    pid_t pid = dk_fork ();
    if (!pid)
        dk_shell (shell ? "exec \"${SHELL:-sh}\" -i" :
                  "diff -Nu -- \"$DPKG_CONFFILE_OLD\" \"$DPKG_CONFFILE_NEW\" |\n"
                  "if [ -t 1 ]; then eval \"${DPKG_PAGER:-${PAGER:-pager}}\"; else cat; fi", more);
    while (waitpid (pid, NULL, 0) < 0 && errno == EINTR)
        ;
}

/* Ask what to do with the configuration file at OLD: 1 to install the new
   version. EDITED: here; SHIPPED: in the package; NOW is what is there. */
static int
dk_ask (const char *path, const char *old, const char *new, int created, int edited, int shipped, int gone)
{
    const struct dk_force *f = dk_forces;
    const char *slash = strrchr (path, '/');

    dk_status ("status: %s : conffile-prompt : '%s' '%s' %i %i ", path, old, new, edited, shipped);
    for (;;) {
        fflush (stdout);
        fprintf (stderr, "\nConfiguration file '%s'", path);
        fprintf (stderr, strcmp (path, old) ? " (actually '%s')\n" : "\n", old);
        if (created)
            fputs (" ==> File on system created by you or by a script.\n"
                   " ==> File also in package provided by package maintainer.\n", stderr);
        else
            fprintf (stderr, "%s%s", gone ? " ==> Deleted (by you or by a script) since installation.\n"
                     : edited ? " ==> Modified (by you or by a script) since installation.\n"
                     : "     Not modified since installation.\n",
                     shipped ? " ==> Package distributor has shipped an updated version.\n"
                     : "     Version in package is the same as at last installation.\n");
        if (f[FO_CONFDEF].on) {
            fputs (" ==> Keeping old config file as default.\n", stderr);
            return 0;
        }
        if (f[FO_CONFNEW].on || f[FO_CONFOLD].on) {
            fputs (f[FO_CONFNEW].on ? " ==> Using new file as you requested.\n"
                   : " ==> Using current old file as you requested.\n", stderr);
            return f[FO_CONFNEW].on;
        }
        fprintf (stderr, "   What should be done with it? Answer with one of these:\n"
                 "    Y or I  : install the version of the package\n"
                 "    N or O  : keep the version that is there now\n"
                 "      D     : show how the two differ\n"
                 "      Z     : look around in a shell, then answer\n"
                 " An empty answer keeps the version that is there.\n"
                 "*** %s (Y/I/N/O/D/Z) [default=N] ? ", slash ? slash + 1 : path);
        fflush (stderr);
        const char *answer = dk_answer ();
        switch (answer[0] && answer[1] && !isspace ((unsigned char) answer[1]) ? '?' : tolower ((unsigned char) *answer)) {
        case 'y': case 'i': return 1;
        case 'n': case 'o': case '\0': return 0;
        case 'd': dk_look (0, old, new); break;
        case 'z': dk_look (1, old, new); break;
        }
    }
}

/* Put the new version of C into place, or not. 1 if its sum is now that of
   the package. */
static int
dk_configure_file (struct dp_pkg *p, struct dk_conf *c)
{
    char now[33] = "", new[33];
    struct stat st;

    if (c->kind != CONF_USUAL)
        return 0;
    char *at = dk_conf_place (p, c->path);
    if (!at)
        return 0;
    char *from = dp_text ("%s.dpkg-new", at), *dist = dp_text ("%s.dpkg-dist", at);
    if (lstat (from, &st)) {
        if (errno != ENOENT)
            dp_error ("unable to stat new distributed conffile '%s': %s", from, strerror (errno));
        return 0;                       /* that was done before */
    }
    int gone = lstat (at, &st) != 0;
    if ((!gone && dk_md5 (at, now)) || dk_md5 (from, new))
        dp_error ("%s: cannot compute MD5 digest for file '%s': %s", dp_name (p), at, strerror (errno));
    int created = !strcmp (c->hash, "newconffile") && !gone;
    int edited = strcmp (c->hash, now) != 0, shipped = strcmp (c->hash, new) != 0, asked = 0, take;

    if (!strcmp (c->hash, "newconffile") && gone)
        take = 1;
    else if (!strcmp (now, new))
        take = 0;
    else if (!edited)
        take = shipped;
    else if (gone && dk_forces[FO_CONFMISS].on) {
        fflush (stdout);
        fprintf (stderr, "\nConfiguration file '%s', does not exist on system.\n"
                 "Installing new config file as you requested.\n", c->path);
        take = 1;
    } else if (created || shipped || dk_forces[FO_CONFASK].on) {
        take = dk_ask (c->path, at, from, created, edited, shipped, gone);
        dk_log ("conffile %s %s", at, take ? "install" : "keep");
        asked = 1;
    } else
        take = 0;

    if (!take && asked) {
        unlink (dp_text ("%s.dpkg-old", at));
        if (rename (from, dist))
            dp_warning ("%s: failed to rename '%s' to '%s': %s", dp_name (p), from, dist, strerror (errno));
    }
    if (!take && !asked && unlink (from))
        dp_warning ("%s: failed to remove '%s': %s", dp_name (p), from, strerror (errno));
    if (take) {
        if (!gone) {
            char *old = dp_text ("%s.dpkg-old", at);
            if (asked && ((unlink (old) && errno != ENOENT) || link (at, old)))
                dp_warning ("%s: failed to link '%s' to '%s': %s", dp_name (p), at, old, strerror (errno));
            if (lchown (from, st.st_uid, st.st_gid) && errno != EPERM && errno != EINVAL)
                dp_error ("unable to change ownership of target file '%s': %s", from, strerror (errno));
            chmod (from, st.st_mode & 07777);
        }
        if (asked || !gone) {
            unlink (dist);
            printf ("Installing new version of config file %s ...\n", c->path);
        }
        if (rename (from, at))
            dp_error ("unable to install '%s' as '%s': %s", from, at, strerror (errno));
    }
    c->hash = savestring (new);
    return 1;
}

/* ---- what a package waits for ---- */

static struct dp_pkg **dk_queue;
static size_t dk_nqueue;
static int dk_give_up;                  /* waiting for others does not help any more */

/* How far the queue has gone without success, a step for every round in which
   all waited. Triggers of packages in the queue run from DK_LATE on, those that
   other packages wait for from DK_LAST on, so that few run more than once. */
enum { DK_EARLY = 1, DK_LATE, DK_LATER, DK_LAST };
static int dk_level = DK_LAST;
static int dk_waits;                    /* something waits for its level */

/* What dk_may_configure () is asked for: the package, triggers of a package in
   the queue, or those that are done when the queue is empty and may stay. */
enum { DK_WHOLE, DK_QUEUED, DK_LEFT_OVER };

static void
dk_enqueue (struct dp_pkg *p, int job)
{
    dk_own (p)->job = job;
    dk_queue = xrealloc (dk_queue, (dk_nqueue + 1) * sizeof *dk_queue);
    dk_queue[dk_nqueue++] = p;
}

static int
dk_job (struct dp_pkg *p)
{
    return dk_own (p)->job;
}

/* Whether the circle that P and Q are in was cut between them. */
static int
dk_cut (struct dp_pkg *p, const struct dp_pkg *q)
{
    return dk_own (p)->ignore == q || dk_own (p)->tried;
}

static void dk_run_triggers (struct dp_pkg *);

/* What comes of the entry Q, which fits A of P, for the configuration of P:
   DEP_OK, DEP_LATER, or DEP_NO with a reason in WHY. */
enum { DEP_NO, DEP_LATER, DEP_OK };

static int
dk_supplies (struct dp_pkg *p, const struct dk_alt *a, struct dp_pkg *q, int fit, struct dp_buffer *why)
{
    const char *through = fit == FIT_PROVIDES ? dp_text (" which provides %s", a->name) : "";

    if (q == p)
        return DEP_OK;
    if (q->state <= DP_HALF_INSTALLED) {
        dp_adds (why, dp_text ("  Package %s%s is not installed.\n", dp_name (q), through));
        return DEP_NO;
    }
    if (fit == FIT_VERSION && !dk_forces[FO_DEPENDS_VERSION].on) {
        dp_adds (why, dp_text ("  Version of %s on system is %s.\n", dp_name (q), dk_version (q)));
        return DEP_NO;
    }
    if (q->state == DP_TRIGGERS_AWAITED && dk.triggers && !dk.no_act) {
        if (dk_level < DK_LAST) {
            dk_waits = 1;
            return DEP_LATER;
        }
        dk_run_triggers (q);
    }
    if (q->state >= DP_TRIGGERS_AWAITED || dk_cut (p, q))
        return DEP_OK;
    if (dk_job (q) == DK_CONFIGURE && !dk_give_up)
        return DEP_LATER;
    if (!dk_job (q) && dk_forces[FO_CONFIGURE_ANY].on && !dk_give_up) {
        dp_notice ("also configuring '%s' (required by '%s')", dp_name (q), dp_name (p));
        dk_enqueue (q, DK_CONFIGURE);
        return DEP_LATER;
    }
    dp_adds (why, dp_text ("  Package %s%s is not configured yet.\n", dp_name (q), through));
    return DEP_NO;
}

/* Whether D of P is met for its configuration. */
static int
dk_met (struct dp_pkg *p, const struct dk_dep *d, struct dp_buffer *why)
{
    int best = DEP_NO;

    for (size_t i = 0; i < d->n; i++) {
        const struct dk_alt *a = d->alts + i;
        struct dp_set *set = dp_find_set (dk.db, a->name, 0);
        int named = 0;
        if (dk_ignored (p, a))
            return DEP_OK;
        for (size_t j = 0; set && j < set->count; j++) {
            int fit = dk_fits (a, p, set->pkgs[j], 0);
            if (fit == FIT_NOT || set->pkgs[j]->state <= DP_HALF_INSTALLED)
                continue;
            named = 1;
            int r = dk_supplies (p, a, set->pkgs[j], fit, why);
            best = r > best ? r : best;
        }
        if (best == DEP_OK)
            return DEP_OK;
        if (!named)
            dp_adds (why, dp_text ("  Package %s is not installed.\n", a->name));
        for (size_t j = 0; j < dk.nall; j++) {
            if (dk.all[j]->set == set || !dk.all[j]->value[DF_PROVIDES] || dk_fits (a, p, dk.all[j], 0) != FIT_PROVIDES)
                continue;
            int r = dk_supplies (p, a, dk.all[j], FIT_PROVIDES, why);
            if (r == DEP_OK)
                return DEP_OK;
            best = r > best ? r : best;
        }
    }
    return best;
}

/* Whether P can be configured now: 0 if it has to wait for others. */
static int
dk_may_configure (struct dp_pkg *p, int kind)
{
    static const int fields[] = { DF_DEPENDS, DF_PRE_DEPENDS };
    struct dp_buffer text = { NULL, 0, 0 };
    size_t n;
    int wrong = 0, breaks = 0, wait = 0;

    for (int k = 0; k < 2; k++) {
        struct dk_dep *list = dk_deps (p, fields[k], &n);
        for (size_t i = 0; i < n; i++) {
            struct dp_buffer why = { NULL, 0, 0 };
            int r = dk_met (p, list + i, &why);
            wait |= r == DEP_LATER;
            if (r == DEP_NO) {
                wrong = 1;
                dp_adds (&text, dp_text (" %s depends on %s; however:\n%s", dp_name (p), list[i].text, why.text));
            }
        }
    }
    for (size_t j = 0; j < dk.nall; j++) {
        struct dp_pkg *q = dk.all[j];
        if (q == p || q->state < DP_UNPACKED || !q->value[DF_BREAKS] || dk_ignored (q, NULL))
            continue;
        struct dk_dep *list = dk_deps (q, DF_BREAKS, &n);
        for (size_t i = 0; i < n; i++)
            if (dk_fits (list[i].alts, q, p, 1) >= FIT_NAME) {
                breaks = 1;
                dp_adds (&text, dp_text (" %s (%s) breaks %s and is %s.\n", dp_name (q), dk_version (q), list[i].text,
                                         q->state >= DP_TRIGGERS_AWAITED ? "installed" : "unpacked but not configured"));
                if (list[i].alts->op != OP_NONE)
                    dp_adds (&text, dp_text ("  Version of %s to be configured is %s.\n", dp_name (p), dk_version (p)));
            }
    }
    if (!wrong && !breaks)
        return !wait;
    const char *what = kind ? "processing triggers for" : "configuration of";
    int force = (!wrong || dk_forces[FO_DEPENDS].on) && (!breaks || dk_forces[FO_BREAKS].on || dk_forces[FO_DEPENDS].on);
    if (kind == DK_LEFT_OVER)
        return force;
    if (force && !dk_give_up)
        return 0;                       /* after all others */
    fflush (stdout);
    if (force) {
        dp_notice ("%s: dependency problems, but %s anyway as you requested:\n%s", dp_name (p),
                   kind ? "processing triggers" : "configuring", text.text);
        return 1;
    }
    dp_notice ("dependency problems prevent %s %s:\n%s", what, dp_name (p), text.text);
    dp_error ("dependency problems - leaving %s", kind ? "triggers unprocessed" : "unconfigured");
}

/* ---- the triggers of a package ---- */

static void
dk_trigger (void *arg)
{
    struct dp_pkg *p = arg;
    const char *names = p->value[DF_PENDING];

    printf ("Processing triggers for %s (%s) ...\n", dp_name (p), dk_version (p));
    dk_log ("trigproc %s %s <none>", dk_full (p), dk_version (p));
    dk_status ("processing: trigproc: %s", dp_name (p));
    if (dk.no_act) {
        p->value[DF_PENDING] = NULL;
        p->state = dk_ready_state (p);
        return;
    }
    p->value[DF_PENDING] = NULL;
    dk_drop_todo (p);                   /* set off again, it is the last one */
    dk_state (p, DP_HALF_CONFIGURED);
    if (++dk_own (p)->rounds > 20)
        dp_error ("triggers looping, abandoned");
    dk_release (p);
    dk_script (p, "postinst", DK_LIST ("triggered", names));
    dk_state (p, dk_ready_state (p));
}

/* Run the triggers that Q waits for, or those of Q itself. */
static void
dk_run_triggers (struct dp_pkg *q)
{
    char *list = savestring (q->value[DF_AWAITED] ? q->value[DF_AWAITED] : "");

    for (char *name; (name = strsep (&list, " "));) {
        struct dp_pkg *p = *name ? dk_known (name) : NULL;
        if (p && p->value[DF_PENDING] && dk_may_configure (p, DK_LEFT_OVER) && dk_try (dk_trigger, p))
            dk_failed ("package", dp_name (p));
    }
}

/* Run all triggers that were set off. */
static void
dk_run_todo (void)
{
    dk_incorporate ();
    while (dk.triggers && !dk.no_act && dk_ntodo && !dk.stop) {
        struct dp_pkg *p = dk_todo[0];
        memmove (dk_todo, dk_todo + 1, --dk_ntodo * sizeof *dk_todo);
        if (!p->value[DF_PENDING] || p->state < DP_TRIGGERS_AWAITED)
            continue;
        if (dk_may_configure (p, DK_LEFT_OVER) && dk_try (dk_trigger, p))
            dk_failed ("package", dp_name (p));
        dk_incorporate ();
    }
}

/* ---- configuring ---- */

static const char *const dk_bad_state = "package is in a very bad inconsistent state; you should\n reinstall it before %s";

/* 0 if P has to wait. */
static int
dk_configure (struct dp_pkg *p)
{
    struct dk_own *own = dk_own (p);

    if (!p->value[DF_PENDING] && !strcmp (dp_action->name, "triggers-only"))
        dp_error ("package %s is not ready for trigger processing\n (current status '%s' with no pending triggers)",
                  dp_name (p), dp_states[p->state]);
    if (p->state == DP_NOT_INSTALLED)
        dp_error ("no package named '%s' is installed, cannot configure", dp_name (p));
    if (p->value[DF_PENDING] && p->state >= DP_TRIGGERS_AWAITED) {
        if (dk_level < DK_LATE) {
            dk_waits = 1;               /* others may set off the same triggers */
            return 0;
        }
        if (!dk_may_configure (p, DK_QUEUED))
            return 0;
        dk_trigger (p);
        return 1;
    }
    if (p->state == DP_INSTALLED)
        dp_error ("package %s is already installed and configured", dp_name (p));
    if (p->state != DP_UNPACKED && p->state != DP_HALF_CONFIGURED)
        dp_error ("package %s is not ready for configuration\n cannot configure (current status '%s')", dp_name (p),
                  dp_states[p->state]);
    for (size_t i = 0; i < p->set->count; i++) {
        const struct dp_pkg *q = p->set->pkgs[i];
        if (q == p || q->state <= DP_CONFIG_FILES || !dp_compare (&p->version, &q->version))
            continue;
        if (dk_job (p->set->pkgs[i]) == DK_CONFIGURE && !dk_give_up)
            return 0;
        dp_error ("package %s %s cannot be configured because %s is at a different version (%s)", dp_name (p),
                  dk_version (p), dp_name (q), dk_version (q));
    }
    if (!dk_may_configure (p, DK_WHOLE))
        return 0;
    if (p->eflag)
        dp_error (dk_bad_state, "attempting configuration");
    printf ("Setting up %s (%s) ...\n", dp_name (p), dk_version (p));
    dk_log ("configure %s %s %s", dk_full (p), dk_version (p), own->unpacked ? dk_version (p) : "<none>");
    dk_status ("processing: configure: %s", dp_name (p));
    if (dk.no_act) {
        p->state = DP_INSTALLED;
        return 1;
    }
    dk_note (p);
    dk_load_tables ();
    dk_activate (p, dp_info_path (dk.db, p, "triggers"));
    if (p->state == DP_UNPACKED) {
        size_t n;
        struct dk_conf *list = dk_confs (p, &n);
        for (size_t i = 0; i < n; i++)
            if (dk_configure_file (p, list + i)) {
                dk_set_confs (p, list, n);
                dk_note (p);
            }
        dk_state (p, DP_HALF_CONFIGURED);
    }
    const char *before = p->value[DF_CONFIG_VERSION];
    dk_script (p, "postinst", DK_LIST ("configure", before ? before : ""));
    p->eflag = 0;
    dk_release (p);
    dk_state (p, dk_ready_state (p));
    return 1;
}

/* ---- removing ---- */

/* Delete the file PATH so that a program with special rights is gone in all
   its copies. */
static int
dk_unlink (const char *path)
{
    struct stat st;

    if (lstat (path, &st))
        return -1;
    if (S_ISDIR (st.st_mode))
        return rmdir (path);
    if (S_ISREG (st.st_mode) && (st.st_mode & 06111))
        chmod (path, 0600);
    return unlink (path);
}

static int
dk_wipe_one (const char *path, const struct stat *st, int type, struct FTW *where)
{
    (void) st;
    (void) type;
    (void) where;
    return dk_unlink (path);
}

/* Delete PATH and all in it. */
static int
dk_wipe (const char *path)
{
    struct stat st;

    if (lstat (path, &st))
        return errno == ENOENT || errno == ENOTDIR ? 0 : -1;
    return S_ISDIR (st.st_mode) ? nftw (path, dk_wipe_one, 32, FTW_DEPTH | FTW_PHYS) : dk_unlink (path);
}

/* Call WITH for each file that the info folder has for P: its path and its
   kind. */
static void
dk_info_files (struct dp_pkg *p, void (*with) (struct dp_pkg *, const char *, const char *))
{
    const char *path = dp_info_path (dk.db, p, ""), *name = strrchr (path, '/') + 1;
    size_t size = strlen (name), n = 0;
    char *folder = dp_text ("%.*s", (int) (name - path - 1), path), **found = NULL;
    DIR *d = opendir (folder);

    for (struct dirent *e; d && (e = readdir (d));)
        if (!strncmp (e->d_name, name, size) && e->d_name[size] == '.' && !strchr (e->d_name + size + 1, '.')) {
            found = xrealloc (found, (n + 1) * sizeof *found);
            found[n++] = savestring (e->d_name);
        }
    if (d)
        closedir (d);
    for (size_t i = 0; i < n; i++)
        with (p, dp_text ("%s/%s", folder, found[i]), found[i] + size + 1);
}

static void
dk_drop_info (struct dp_pkg *p, const char *path, const char *kind)
{
    if (p->state != DP_CONFIG_FILES && (!strcmp (kind, "list") || !strcmp (kind, "postrm")))
        return;
    if (!strcmp (kind, "triggers"))
        dk_register (p, path, 0);
    if (unlink (path) && errno != ENOENT)
        dp_error ("unable to delete control info file '%s': %s", path, strerror (errno));
}

/* Whether the folder PATH has a configuration file of the LIST in it. */
static int
dk_has_conf (const char *path, const struct dk_conf *list, size_t n)
{
    size_t size = strlen (path);

    for (size_t i = 0; i < n; i++)
        if (!strncmp (list[i].path, path, size) && list[i].path[size] == '/')
            return 1;
    return 0;
}

/* Delete the files of P. Its configuration files and their folders stay, and
   until the LAST time also folders with something in them. */
static void
dk_delete_files (struct dp_pkg *p, int last)
{
    size_t n, kept = 0;
    struct dk_conf *confs = dk_confs (p, &n);
    char *keep = xmalloc (p->nfiles + 1);
    const char *left = NULL;            /* a folder that could not be deleted */

    for (size_t i = p->nfiles; i--;) {
        struct dk_file *f = dk_file (p->files[i], 1);
        struct stat st;
        keep[i] = 1;
        if (dk_find_conf (confs, n, f->path) || dk_has_conf (f->path, confs, n))
            continue;
        keep[i] = 0;
        dk_drop_owner (f, p);
        if (!strcmp (f->path, "/.") && !last && !f->owners) {
            keep[i] = 1;
            dk_add_owner (f, p);
        }
        if (f->owners || !strcmp (f->path, "/."))
            continue;
        char *at = dk_disk (dk_real (f, p), "");
        dk_touch (f->path, NULL);
        unlink (dp_text ("%s.dpkg-tmp", at));
        unlink (dp_text ("%s.dpkg-new", at));
        if (lstat (at, &st)) {
            if (errno != ENOENT && errno != ENOTDIR && errno != ELOOP)
                dp_error ("unable to stat '%s': %s", at, strerror (errno));
            continue;
        }
        if (!dk_unlink (at) || errno == ENOENT)
            continue;
        if (S_ISDIR (st.st_mode) && (errno == ENOTEMPTY || errno == EEXIST) && !last) {
            keep[i] = 1;
            dk_add_owner (f, p);
        } else if (S_ISDIR (st.st_mode) && left && !strncmp (left, f->path, strlen (f->path)))
            ;                           /* because of the one that stayed in it */
        else if (S_ISDIR (st.st_mode) && (errno == ENOTEMPTY || errno == EEXIST))
            dp_warning ("while removing %s, directory '%s' not empty so not removed", dp_name (p), f->path);
        else if (S_ISDIR (st.st_mode))
            dp_warning ("while removing %s, unable to remove directory '%s': %s - directory may be a mount point?",
                        dp_name (p), f->path, strerror (errno));
        else
            dp_error ("unable to securely remove '%s': %s", f->path, strerror (errno));
        left = f->path;
    }
    for (size_t i = 0; i < p->nfiles; i++)
        if (keep[i])
            p->files[kept++] = p->files[i];
    p->nfiles = kept;
    dk_save_list (p);
}

/* Forget P, of which nothing is left. */
static void
dk_forget (struct dp_pkg *p)
{
    dk_info_files (p, dk_drop_info);
    for (size_t i = 0; i < p->nfiles; i++)
        dk_drop_owner (dk_file (p->files[i], 1), p);
    dk_blank (p);
}

/* The second half of a removal, which nothing takes back. */
static void
dk_take_away (struct dp_pkg *p, const char *const *args)
{
    dk_delete_files (p, 0);
    dk_script (p, "postrm", args);
    dk_info_files (p, dk_drop_info);
    dk_incorporate ();
    p->eflag = 0;
    p->value[DF_AWAITED] = NULL;
    dk_release (p);
    dk_state (p, DP_CONFIG_FILES);
    if (!p->value[DF_CONFFILES] && access (dp_info_path (dk.db, p, "postrm"), F_OK)) {
        dk_delete_files (p, 1);
        dk_forget (p);
    }
}

/* The configuration file C and the copies that dpkg and editors make. */
static void
dk_purge_conf (struct dp_pkg *p, const struct dk_conf *c)
{
    static const char *const ends[] = { "", "~", ".bak", ".dpkg-new", ".dpkg-old", ".dpkg-dist", ".dpkg-tmp" };
    char *at = dk_conf_place (p, c->path);
    struct dk_file *f = dk_file (c->path, 1);

    dk_drop_owner (f, p);
    if (!at || f->owners)
        return;
    dk_touch (c->path, NULL);
    const char *slash = strrchr (at, '/');
    DIR *d = opendir (dp_text ("%.*s/", (int) (slash - at), at));
    for (struct dirent *e; d && (e = readdir (d));) {
        const char *name = e->d_name;
        size_t n = strlen (slash + 1);
        int ours = *name == '#' && !strncmp (name + 1, slash + 1, n) && !strcmp (name + 1 + n, "#");
        if (!ours && !strncmp (name, slash + 1, n)) {
            for (size_t i = 0; i < sizeof ends / sizeof *ends && !ours; i++)
                ours = !strcmp (name + n, ends[i]);
            size_t digits = !strncmp (name + n, ".~", 2) ? strspn (name + n + 2, "0123456789") : 0;
            ours |= digits && !strcmp (name + n + 2 + digits, "~");
        }
        if (ours && unlinkat (dirfd (d), name, 0) && errno != ENOENT && errno != EISDIR)
            dp_error ("cannot remove old backup config file '%.*s/%s' (of '%s'): %s", (int) (slash - at), at, name, c->path,
                      strerror (errno));
    }
    if (d)
        closedir (d);
    if (unlink (at) && errno != ENOENT && errno != ENOTDIR && errno != EISDIR)
        dp_error ("cannot remove old config file '%s' (= '%s'): %s", c->path, at, strerror (errno));
}

static void
dk_purge (struct dp_pkg *p)
{
    size_t n;

    printf ("Purging configuration files for %s (%s) ...\n", dp_name (p), dk_version (p));
    dk_log ("purge %s %s <none>", dk_full (p), dk_version (p));
    dk_status ("processing: purge: %s", dp_name (p));
    struct dk_conf *list = dk_confs (p, &n);
    for (size_t i = 0; i < n; i++)
        dk_purge_conf (p, list + i);
    p->value[DF_CONFFILES] = p->value[DF_CONFIG_VERSION] = NULL;
    dk_note (p);
    dk_script (p, "postrm", DK_LIST ("purge"));
    dk_delete_files (p, 1);
    dk_forget (p);
}

/* What would be missing for others without P: 0 if others that go too have to
   go first. */
static int
dk_may_remove (struct dp_pkg *p)
{
    static const int fields[] = { DF_DEPENDS, DF_PRE_DEPENDS };
    struct dp_buffer text = { NULL, 0, 0 };
    int wait = 0;

    for (size_t j = dk.nall; j--;) {
        struct dp_pkg *d = dk.all[j];
        if (d == p || d->state < DP_UNPACKED)
            continue;
        for (int k = 0; k < 2; k++) {
            size_t n;
            struct dk_dep *list = d->value[fields[k]] ? dk_deps (d, fields[k], &n) : (n = 0, NULL);
            for (size_t i = 0; i < n; i++) {
                struct dp_buffer why = { NULL, 0, 0 };
                int needs = 0, other = 0;
                for (size_t m = 0; m < list[i].n && !needs; m++)
                    needs = dk_fits (list[i].alts + m, d, p, 0) != FIT_NOT && !dk_ignored (d, list[i].alts + m);
                if (!needs)
                    continue;
                for (size_t m = 0; m < list[i].n && !other; m++) {
                    const struct dk_alt *a = list[i].alts + m;
                    int named = 0;
                    for (size_t q = 0; q < dk.nall && !other; q++) {
                        int fit = dk_fits (a, d, dk.all[q], 0);
                        if (fit == FIT_NOT || dk.all[q]->state < DP_UNPACKED)
                            continue;
                        int leaves = dk.all[q] == p;
                        named |= fit != FIT_PROVIDES;
                        if (!leaves && fit == FIT_VERSION)
                            dp_adds (&why, dp_text ("  Version of %s on system is %s.\n", dp_name (dk.all[q]),
                                                    dk_version (dk.all[q])));
                        else if (!leaves)
                            other = 1;
                        else if (fit != FIT_PROVIDES)
                            dp_adds (&why, dp_text ("  Package %s is to be removed.\n", dp_name (dk.all[q])));
                        else {
                            if (!named)
                                dp_adds (&why, dp_text ("  Package %s is not installed.\n", a->name));
                            named = 1;
                            dp_adds (&why, dp_text ("  Package %s which provides %s is to be removed.\n",
                                                    dp_name (dk.all[q]), a->name));
                        }
                    }
                    if (!named && !other)
                        dp_adds (&why, dp_text ("  Package %s is not installed.\n", a->name));
                }
                if (other || dk_cut (d, p))
                    continue;
                if (dk_job (d) >= DK_REMOVE && !dk_give_up) {
                    wait = 1;
                    continue;
                }
                int plain = list[i].n == 1 && !strcmp (list[i].alts->name, p->set->name);
                dp_adds (&text, dp_text (" %s depends on %s%s%s", dp_name (d), list[i].text, plain ? "." : "; however:",
                                         plain ? "\n" : dp_text ("\n%s", why.text)));
            }
        }
    }
    if (!text.text)
        return !wait;
    if (dk_forces[FO_DEPENDS].on && !dk_give_up)
        return 0;                       /* after all others */
    fflush (stdout);
    if (dk_forces[FO_DEPENDS].on) {
        dp_notice ("%s: dependency problems, but removing anyway as you requested:\n%s", dp_name (p), text.text);
        return 1;
    }
    dp_notice ("dependency problems prevent removal of %s:\n%s", dp_name (p), text.text);
    dp_error ("dependency problems - not removing");
}

static void
dk_undo_remove (void *arg)
{
    struct dp_pkg *p = arg;

    dk_script (p, "postinst", DK_LIST ("abort-remove"));
    p->value[DF_CONFIG_VERSION] = NULL;
    dk_state (p, dk_ready_state (p));
}

/* 0 if P has to wait. */
static int
dk_remove (struct dp_pkg *p)
{
    int purge = dk_job (p) == DK_PURGE;

    if (dk_own (p)->named && p->want != DP_UNKNOWN) {
        p->want = purge ? DP_PURGE : DP_DEINSTALL;
        dk_note (p);
    }
    if (p->state == DP_NOT_INSTALLED) {
        dp_warning ("ignoring request to remove %s which isn't installed", dp_name (p));
        return 1;
    }
    if (p->state == DP_CONFIG_FILES && !purge) {
        dp_warning ("ignoring request to remove %s, only the config\n"
                    " files of which are on the system; use --purge to remove them too", dp_name (p));
        return 1;
    }
    if (p->state != DP_CONFIG_FILES) {
        if (p->value[DF_ESSENTIAL])
            dk_problem (FO_ESSENTIAL, "this is an essential package; it should not be removed");
        if (p->value[DF_PROTECTED])
            dk_problem (FO_PROTECTED, "this is a protected package; it should not be removed");
        if (!dk_may_remove (p))
            return 0;
        if (p->eflag)
            dk_problem (FO_REINSTREQ, dk_bad_state, "attempting a removal");
    }
    if (dk.no_act) {
        dk_load_lists ();
        printf ("Would remove or purge %s (%s) ...\n", dp_name (p), dk_version (p));
        p->state = DP_NOT_INSTALLED;
        return 1;
    }
    dk_load_lists ();
    if (p->state != DP_CONFIG_FILES) {
        printf ("Removing %s (%s) ...\n", dp_name (p), dk_version (p));
        dk_log ("remove %s %s <none>", dk_full (p), dk_version (p));
        dk_status ("processing: remove: %s", dp_name (p));
        dk_activate (p, dp_info_path (dk.db, p, "triggers"));
        if (p->state >= DP_HALF_CONFIGURED) {
            if (p->state != DP_HALF_CONFIGURED)
                dk_state (p, DP_HALF_CONFIGURED);
            dk_on_failure (dk_undo_remove, p);
            dk_script (p, "prerm", DK_LIST ("remove"));
            dk_nundos = 0;
        }
        if (p->state != DP_HALF_INSTALLED)
            dk_state (p, DP_HALF_INSTALLED);
        dk_take_away (p, DK_LIST ("remove"));
    }
    if (purge && p->state == DP_CONFIG_FILES)
        dk_purge (p);
    return 1;
}

/* ---- the order of the work ---- */

/* Look from P for a circle of dependencies among the packages with a job.
   PATH has the packages on the way to P; at the end it has the circle from
   *START on. Its length on success. */
static size_t
dk_circle (struct dp_pkg *p, struct dp_pkg **path, size_t depth, int mark, size_t *start)
{
    static const int fields[] = { DF_DEPENDS, DF_PRE_DEPENDS };

    path[depth++] = p;
    dk_own (p)->looked = mark;
    for (int k = 0; k < 2; k++) {
        size_t n;
        struct dk_dep *list = dk_deps (p, fields[k], &n);
        for (size_t i = 0; i < n; i++)
            for (size_t m = 0; m < list[i].n; m++)
                for (size_t j = 0; j < dk_nqueue; j++) {
                    struct dp_pkg *q = dk_queue[j];
                    size_t found;
                    if (q == p || dk_cut (p, q) || dk_fits (list[i].alts + m, p, q, 0) < FIT_NAME)
                        continue;
                    if (dk_own (q)->looked != mark) {
                        if ((found = dk_circle (q, path, depth, mark, start)))
                            return found;
                        continue;
                    }
                    for (*start = 0; *start < depth && path[*start] != q; ++*start)
                        ;
                    if (*start < depth)
                        return depth;
                }
    }
    return 0;
}

/* Cut one circle behind a package that has nothing to do when it is
   configured, or else at its start. 0 if there is none. */
static int
dk_cut_circle (void)
{
    static int mark;
    struct dp_pkg **path = xmalloc ((dk_nqueue + 1) * sizeof *path);
    size_t n = 0, start, at;

    for (size_t i = 0; i < dk_nqueue && !n; i++)
        n = dk_circle (dk_queue[i], path, 0, ++mark, &start);
    if (n) {
        for (at = n - 1; at > start && !access (dp_info_path (dk.db, path[at], "postinst"), F_OK); at--)
            ;
        struct dk_own *own = dk_own (path[at]);
        if (own->ignore)
            own->tried = 1;             /* in more than one: all of them */
        own->ignore = path[at + 1 < n ? at + 1 : start];
    }
    free (path);
    return n != 0;
}

struct dk_step { struct dp_pkg *p; int done; };

static void
dk_do_step (void *arg)
{
    struct dk_step *s = arg;

    if (dk_job (s->p) == DK_NO_JOB)
        return;
    s->done = dk_job (s->p) == DK_CONFIGURE ? dk_configure (s->p) : dk_remove (s->p);
}

/* Work off the queue. */
static void
dk_run_queue (void)
{
    size_t idle = 0, round = 0, kept = 0;


    for (size_t i = 0; i < dk_nqueue; i++) {
        size_t j = 0;
        while (j < kept && dk_queue[j] != dk_queue[i])
            j++;
        if (j == kept)
            dk_queue[kept++] = dk_queue[i];
        else if (dp_action->letter == 'i')
            printf ("More than one copy of package %s has been unpacked\n in this run !  Only configuring it once.\n",
                    dp_name (dk_queue[i]));
        else
            printf ("Package %s listed more than once, only processing once.\n", dp_name (dk_queue[i]));
    }
    dk_nqueue = kept;

    dk_level = DK_EARLY;
    while (dk_nqueue && !dk.stop) {
        struct dk_step step = { dk_queue[0], 1 };
        int triggers = step.p->value[DF_PENDING] != NULL;
        if (round++ > dk_nqueue) {
            round = 1;
            dk_level++;
        }
        memmove (dk_queue, dk_queue + 1, --dk_nqueue * sizeof *dk_queue);
        if (dk_try (dk_do_step, &step)) {
            dk_failed ("package", dp_name (step.p));
            dk_unwind ();
        } else if (!step.done) {
            dk_queue[dk_nqueue++] = step.p;
            if (++idle >= dk_nqueue) {
                idle = 0;
                if (dk_cut_circle ()) {
                    round = 0;          /* one of the circle goes first */
                    dk_level = DK_EARLY;
                } else
                    dk_give_up = !dk_waits;
                dk_waits = 0;
            }
            continue;
        }
        dk_own (step.p)->job = DK_NO_JOB;
        idle = 0;
        dk_give_up = 0;
        round = triggers;
        if (!triggers)
            dk_level = DK_EARLY;
        dk_incorporate ();
    }
    dk_level = DK_LAST;
}

#endif
