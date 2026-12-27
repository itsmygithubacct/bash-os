/* SPDX-License-Identifier: MIT */
/* cron.c - minimal cron/at daemon loop for bash-os.
 *
 *   cron run [--once] [--interval SEC]
 *   cron next [--from EPOCH] MIN HOUR DOM MONTH DOW
 *
 * Polls ${BASHCRON_SPOOL_DIR:-/var/spool/cron}/atjobs and /tabs plus
 * ${BASHCRON_ETC_DIR:-/etc}/crontab and
 * ${BASHCRON_CROND_DIR:-/etc/cron.d}.
 * Per-user crontabs are "min hour dom mon dow command"; system crontabs are
 * "min hour dom mon dow user command".
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <netdb.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>

#include "loadables.h"
#include "cron-table.h"

static int bc_log_level = 1;
static int bc_mail_fqdn;
static volatile sig_atomic_t bc_stop;
static volatile sig_atomic_t bc_reload;
static int bc_detach;           /* jobs run beside the daemon, not one by one */
static int bc_spool_fd = -1;

#define BC_SMALL_MISSED_MINUTES 5

static void
bc_on_signal (int sig)
{
    (void) sig;
    bc_stop = 1;
}

/* Tables are read again every minute, so this matters only to a daemon with
   a given clock. */
static void
bc_on_reload (int sig)
{
    (void) sig;
    bc_reload = 1;
}

static const char *
bc_spool_root (void)
{
    const char *s = getenv ("BASHCRON_SPOOL_DIR");
    return (s && *s) ? s : "/var/spool/cron";
}

static const char *
bc_etc_crontab_path (void)
{
    static char path[PATH_MAX];
    const char *s = getenv ("BASHCRON_ETC_DIR");
    const char *dir = (s && *s) ? s : "/etc";
    if (snprintf (path, sizeof path, "%s/crontab", dir) >= (int) sizeof path)
        return "";
    return path;
}

static const char *
bc_crond_dir (void)
{
    const char *s = getenv ("BASHCRON_CROND_DIR");
    return (s && *s) ? s : "/etc/cron.d";
}

static const char *
bc_output_dir (void)
{
    const char *s = getenv ("BASHCRON_OUTPUT_DIR");
    return (s && *s) ? s : "/var/spool/cron/out";
}

static const char *
bc_mail_dir (void)
{
    const char *s = getenv ("BASHCRON_MAIL_DIR");
    return (s && *s) ? s : "/var/spool/mail";
}

/* Operator-tunable replay/catch-up window. Default preserves the prior
   hard-coded 5-minute policy; values outside (0, 1440] fall back to the
   default. The 1440-minute (24h) ceiling is a deliberate sanity cap. */
static int
bc_catchup_max_minutes (void)
{
    const char *s = getenv ("BASHCRON_CATCHUP_MAX_MIN");
    if (s && *s) {
        char *end;
        long v = strtol (s, &end, 10);
        if (end != s && *end == '\0' && v > 0 && v <= 1440)
            return (int) v;
    }
    return BC_SMALL_MISSED_MINUTES;
}

static time_t
bc_parse_epoch_value (const char *s, int *ok)
{
    char *end;
    long long v;

    if (ok)
        *ok = 0;
    if (!s || !*s)
        return (time_t) 0;
    errno = 0;
    v = strtoll (s, &end, 10);
    while (end && isspace ((unsigned char)*end))
        end++;
    if (end == s || (end && *end != '\0') || errno == ERANGE || v < 0)
        return (time_t) 0;
    if (ok)
        *ok = 1;
    return (time_t) v;
}

static time_t
bc_now (void)
{
    const char *epoch = getenv ("BASHCRON_NOW_EPOCH");
    const char *path = getenv ("BASHCRON_NOW_FILE");
    static FILE *test_now;
    static char opened[PATH_MAX];
    static time_t last_test_now;
    int ok;

    if (epoch && *epoch) {
        time_t injected = bc_parse_epoch_value (epoch, &ok);
        if (ok)
            return injected;
    }

    if (!path || !*path)
        path = getenv ("BASHCRON_TEST_NOW_FILE");

    if (path && *path) {
        if (!test_now || strcmp (opened, path) != 0) {
            if (test_now)
                fclose (test_now);
            test_now = fopen (path, "r");
            if (test_now)
                (void) snprintf (opened, sizeof opened, "%s", path);
            else
                opened[0] = '\0';
            last_test_now = 0;
        }
        if (test_now) {
            char line[64];
            if (fgets (line, sizeof line, test_now)) {
                time_t injected = bc_parse_epoch_value (line, &ok);
                if (ok) {
                    last_test_now = injected;
                    return last_test_now;
                }
            }
            if (last_test_now != 0)
                return last_test_now;
        }
    }

    return time (NULL);
}

/* Operator-supplied state file for last_cron_minute persistence across
   daemon restarts. No default: when unset, bc_state_load / bc_state_save
   are no-ops and behavior is byte-identical to the pre-2026-05-19 daemon.
   When set, the daemon writes the most recently evaluated cron-minute on
   every poll and reads it on startup so a restart that lands within
   bc_catchup_max_minutes() of the prior minute replays the gap. */
static const char *
bc_state_file_path (void)
{
    const char *s = getenv ("BASHCRON_STATE_FILE");
    return (s && *s) ? s : NULL;
}

/* Returns 0 + writes *out on success, -1 if state file absent/unparseable. */
static int
bc_state_load (time_t *out)
{
    const char *path = bc_state_file_path ();
    if (!path || !out)
        return -1;
    int fd = open (path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    FILE *fp = fdopen (fd, "r");
    if (!fp) {
        int saved = errno;
        close (fd);
        errno = saved;
        return -1;
    }
    char line[64];
    int ok = 0;
    if (fgets (line, sizeof line, fp)) {
        char *end;
        long long v = strtoll (line, &end, 10);
        if (end != line && v >= 0) {
            *out = (time_t) v;
            ok = 1;
        }
    }
    fclose (fp);
    return ok ? 0 : -1;
}

/* Atomic write: <path>.tmp -> rename(). 0600 perms match the crontab
   safety contract. Silent best-effort; bc_state_save never aborts the
   poll loop on persistence failure. */
static void
bc_state_save (time_t v)
{
    const char *path = bc_state_file_path ();
    if (!path)
        return;
    struct stat st;
    if (lstat (path, &st) == 0 && S_ISLNK (st.st_mode))
        return;
    char tmp[PATH_MAX];
    if (snprintf (tmp, sizeof tmp, "%s.tmp", path) >= (int) sizeof tmp)
        return;
    int fd = open (tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return;
    char buf[64];
    int n = snprintf (buf, sizeof buf, "%lld\n", (long long) v);
    if (n > 0 && (int) write (fd, buf, (size_t) n) == n) {
        close (fd);
        if (lstat (path, &st) == 0 && S_ISLNK (st.st_mode)) {
            unlink (tmp);
            return;
        }
        if (rename (tmp, path) != 0)
            unlink (tmp);
    } else {
        close (fd);
        unlink (tmp);
    }
}

static char *
bc_policy_trim (char *s)
{
    while (isspace ((unsigned char)*s))
        s++;
    char *e = s + strlen (s);
    while (e > s && isspace ((unsigned char)e[-1]))
        *--e = '\0';
    return s;
}

static int
bc_user_list_contains (const char *path, const char *user)
{
    FILE *f = fopen (path, "r");
    if (!f)
        return 0;
    char line[256];
    int found = 0;
    while (fgets (line, sizeof line, f)) {
        char *s = bc_policy_trim (line);
        if (*s == '\0' || *s == '#')
            continue;
        if (!strcmp (s, user)) {
            found = 1;
            break;
        }
    }
    fclose (f);
    return found;
}

static int
bc_user_allowed (const char *user)
{
    char path[PATH_MAX];
    if (!user || !*user || strchr (user, '/') || strstr (user, ".."))
        return 0;

    if (snprintf (path, sizeof path, "%s/cron.allow", bc_spool_root ()) >= (int) sizeof path)
        return 0;
    if (access (path, F_OK) == 0)
        return bc_user_list_contains (path, user);

    if (snprintf (path, sizeof path, "%s/cron.deny", bc_spool_root ()) >= (int) sizeof path)
        return 0;
    if (access (path, F_OK) == 0)
        return !bc_user_list_contains (path, user);

    return 1;
}

static int
bc_crontab_secure (const char *path)
{
    struct stat st;
    if (stat (path, &st) < 0)
        return 0;
    if (!S_ISREG (st.st_mode))
        return 0;
    if ((st.st_mode & S_IRUSR) == 0)
        return 0;
    if ((st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH | S_IWGRP | S_IWOTH)) != 0)
        return 0;
    return 1;
}

/* Open PATH without following a final symlink. The directory must be
   owned by this user and not writable by group or other, matching the
   lpr spool rule: another writer could plant a job or a link. */
static int
bc_open_private_dir (const char *path, int create)
{
    if (!path || !*path) {
        errno = EINVAL;
        return -1;
    }
    if (create && mkdir (path, 0700) < 0 && errno != EEXIST)
        return -1;
    int dfd = open (path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0)
        return -1;
    struct stat st;
    if (fstat (dfd, &st) < 0) {
        int saved = errno;
        close (dfd);
        errno = saved;
        return -1;
    }
    if (st.st_uid != geteuid () || (st.st_mode & (S_IWGRP | S_IWOTH))) {
        close (dfd);
        errno = EPERM;
        return -1;
    }
    return dfd;
}

/* atjobs may also be the shared spool at(1) uses: group-writable for
   the setgid at-spool helper, and then sticky, so each user can rename
   or remove only their own jobs. Never writable by others. */
static int
bc_open_atjobs_dir (const char *path)
{
    if (mkdir (path, 0700) < 0 && errno != EEXIST)
        return -1;
    int dfd = open (path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0)
        return -1;
    struct stat st;
    if (fstat (dfd, &st) < 0 || st.st_uid != geteuid () || (st.st_mode & S_IWOTH)
        || ((st.st_mode & S_IWGRP) && !(st.st_mode & S_ISVTX))) {
        close (dfd);
        errno = EPERM;
        return -1;
    }
    return dfd;
}

static int
bc_mkdir_p (const char *path)
{
    char tmp[PATH_MAX];
    size_t len = strlen (path);
    if (len == 0 || len >= sizeof tmp)
        return -1;
    memcpy (tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir (tmp, 0700) < 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    if (mkdir (tmp, 0700) < 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int
bc_child_status (int st)
{
    if (WIFEXITED (st))
        return WEXITSTATUS (st);
    if (WIFSIGNALED (st))
        return 128 + WTERMSIG (st);
    return 1;
}

static int
bc_wait_child (pid_t pid)
{
    int st;
    while (waitpid (pid, &st, 0) < 0) {
        if (errno == EINTR)
            continue;
        return 1;
    }
    return bc_child_status (st);
}

struct bc_child_guard {
    struct sigaction old_action;
    sigset_t old_mask;
};

static void
bc_child_guard_begin (struct bc_child_guard *g)
{
    struct sigaction chld_dfl;
    memset (&chld_dfl, 0, sizeof chld_dfl);
    chld_dfl.sa_handler = SIG_DFL;
    sigemptyset (&chld_dfl.sa_mask);
    sigaction (SIGCHLD, &chld_dfl, &g->old_action);

    sigset_t chld_set;
    sigemptyset (&chld_set);
    sigaddset (&chld_set, SIGCHLD);
    sigprocmask (SIG_BLOCK, &chld_set, &g->old_mask);
}

static void
bc_child_guard_parent_end (struct bc_child_guard *g)
{
    sigprocmask (SIG_SETMASK, &g->old_mask, NULL);
    sigaction (SIGCHLD, &g->old_action, NULL);
}

static void
bc_child_guard_child_end (struct bc_child_guard *g)
{
    sigprocmask (SIG_SETMASK, &g->old_mask, NULL);
}

/* Start a job. The daemon hands it to a process of its own, so a long job
   delays nothing else, and returns 0 at once, or -1 if it cannot; that
   process gets 1. With --once the caller runs the job itself, also as 1. */
static int
bc_job_begin (void)
{
    if (!bc_detach)
        return 1;
    struct bc_child_guard guard;
    bc_child_guard_begin (&guard);
    pid_t pid = fork ();
    if (pid == 0) {
        bc_child_guard_child_end (&guard);
        /* The middle process ends at once: init collects the job's. */
        pid = fork ();
        if (pid != 0)
            _exit (pid < 0);
        (void) setsid ();
        if (bc_spool_fd >= 0)
            close (bc_spool_fd);    /* the lock belongs to the daemon */
        signal (SIGHUP, SIG_DFL);
        signal (SIGTERM, SIG_DFL);
        signal (SIGINT, SIG_DFL);
        signal (SIGCHLD, SIG_DFL);
        return 1;
    }
    int rc = pid < 0 ? 1 : bc_wait_child (pid);
    bc_child_guard_parent_end (&guard);
    if (rc != 0) {
        openlog ("cron", LOG_PID, LOG_CRON);
        syslog (LOG_ERR, "(CRON) can't fork");
        closelog ();
        return -1;
    }
    return 0;
}

static void
bc_job_end (void)
{
    if (bc_detach)
        _exit (0);
}

/* The umask of a new session, as pam_umask sets it: UMASK from login.defs,
   with the owner's bits for the group too when USERGROUPS_ENAB is on and
   the user has a group of their own. */
static mode_t
bc_session_umask (const struct passwd *pw)
{
    mode_t mask = 022;
    int usergroups = 0;
    FILE *f = fopen ("/etc/login.defs", "re");
    if (f) {
        char line[512], word[16];
        unsigned value;
        while (fgets (line, sizeof line, f)) {
            if (sscanf (line, " UMASK %o", &value) == 1) mask = value & 0777;
            else if (sscanf (line, " USERGROUPS_ENAB %15s", word) == 1) usergroups = !strcasecmp (word, "yes");
        }
        fclose (f);
    }
    if (usergroups && pw && pw->pw_uid != 0) {
        struct group *gr = getgrgid (pw->pw_gid);
        if (gr && !strcmp (gr->gr_name, pw->pw_name))
            mask = (mask & ~(mode_t) 070) | ((mask >> 3) & 070);
    }
    return mask;
}

/* One line of a table's environment. */
struct bc_env_var { char *name, *value; };

struct bc_file_env {
    struct bc_env_var *var;
    size_t count;
};

static void
bc_env_free (struct bc_file_env *e)
{
    for (size_t i = 0; i < e->count; i++) {
        free (e->var[i].name);
        free (e->var[i].value);
    }
    free (e->var);
    memset (e, 0, sizeof *e);
}

static void
bc_env_set (struct bc_file_env *e, const char *name, size_t name_len, const char *value, size_t value_len)
{
    char *n = strndup (name, name_len), *v = strndup (value, value_len);
    struct bc_env_var *grown = n && v ? realloc (e->var, (e->count + 1) * sizeof *grown) : NULL;
    if (!grown) {
        free (n);
        free (v);
        return;
    }
    e->var = grown;
    e->var[e->count++] = (struct bc_env_var) { n, v };
}

/* The value of NAME, the last one given; NULL when the table has none. */
static const char *
bc_env_get (const struct bc_file_env *e, const char *name)
{
    for (size_t i = e ? e->count : 0; i-- > 0;)
        if (!strcmp (e->var[i].name, name)) return e->var[i].value;
    return NULL;
}

static int
bc_write_all_fd (int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write (fd, buf, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        buf += n;
        len -= (size_t) n;
    }
    return 0;
}

static int
bc_recipient_safe (const char *s)
{
    if (!s || !*s || strchr (s, '/') || strstr (s, ".."))
        return 0;
    for (const unsigned char *p = (const unsigned char *) s; *p; p++) {
        if (!(isalnum (*p) || *p == '_' || *p == '-' || *p == '.'))
            return 0;
    }
    return 1;
}

static int
bc_open_job_tmpfile (char *path, size_t pathsz)
{
    const char *dir = bc_output_dir ();
    if (bc_mkdir_p (dir) < 0)
        return -1;
    if (snprintf (path, pathsz, "%s/job.XXXXXX", dir) >= (int) pathsz)
        return -1;
    int fd = mkstemp (path);
    if (fd < 0)
        return -1;
    (void) fchmod (fd, 0600);
    int flags = fcntl (fd, F_GETFD);
    if (flags >= 0)
        (void) fcntl (fd, F_SETFD, flags | FD_CLOEXEC);
    return fd;
}

static void
bc_sweep_output_dir (void)
{
    const char *dir = bc_output_dir ();
    /* Follow the configured directory. job.* entries are still removed
       only when lstat says they are regular files. */
    int dfd = open (dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0)
        return;
    DIR *d = fdopendir (dfd);
    if (!d) {
        close (dfd);
        return;
    }
    struct dirent *de;
    while ((de = readdir (d)) != NULL) {
        if (strncmp (de->d_name, "job.", 4) != 0)
            continue;
        if (strchr (de->d_name, '/'))
            continue;
        char path[PATH_MAX];
        if (snprintf (path, sizeof path, "%s/%s", dir, de->d_name) >= (int) sizeof path)
            continue;
        struct stat st;
        if (lstat (path, &st) == 0 && S_ISREG (st.st_mode))
            unlink (path);
    }
    closedir (d);
}

static void
bc_prepare_output_dir (void)
{
    if (bc_mkdir_p (bc_output_dir ()) == 0)
        bc_sweep_output_dir ();
}

static void
bc_subject_command (const char *cmd, char *out, size_t outsz)
{
    size_t i = 0;
    if (outsz == 0)
        return;
    for (; cmd && *cmd && i + 1 < outsz && i < 80; cmd++) {
        unsigned char c = (unsigned char) *cmd;
        out[i++] = (c == '\n' || c == '\r') ? ' ' : (char) c;
    }
    out[i] = '\0';
}

/* Mail what a job wrote. AT_JOB is the number of an at job, NULL for a
   crontab line. EMPTY sends the mail even when the job wrote nothing. */
static void
bc_deliver_job_output (const char *user, const char *cmd,
                       const struct bc_file_env *env, const char *at_job, int empty,
                       int tmpfd, const char *tmppath)
{
    struct stat st;
    if (tmpfd < 0 || fstat (tmpfd, &st) < 0 || (st.st_size <= 0 && !empty))
        goto out;

    const char *recipient = bc_env_get (env, "MAILTO");
    if (!recipient)
        recipient = user;
    else if (!*recipient)
        goto out;                   /* MAILTO="" suppresses delivery. */
    if (!bc_recipient_safe (recipient))
        goto out;

    struct passwd *pw = getpwnam (recipient);
    if (!pw)
        goto out;

    const char *maildir = bc_mail_dir ();
    if (bc_mkdir_p (maildir) < 0)
        goto out;
    char inbox[PATH_MAX];
    if (snprintf (inbox, sizeof inbox, "%s/%s", maildir, recipient) >= (int) sizeof inbox)
        goto out;

    int mfd = open (inbox, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0600);
    if (mfd < 0)
        goto out;
    (void) fchmod (mfd, 0600);
    (void) fchown (mfd, pw->pw_uid, pw->pw_gid);
    (void) flock (mfd, LOCK_EX);

    char host[128];
    if (gethostname (host, sizeof host) != 0 || host[0] == '\0')
        snprintf (host, sizeof host, "localhost");
    host[sizeof host - 1] = '\0';

    char subject_host[256];
    snprintf (subject_host, sizeof subject_host, "%s", host);
    if (bc_mail_fqdn) {
        struct addrinfo hints = { .ai_flags = AI_CANONNAME }, *info;
        if (getaddrinfo (host, NULL, &hints, &info) == 0) {
            if (info->ai_canonname) snprintf (subject_host, sizeof subject_host, "%s", info->ai_canonname);
            freeaddrinfo (info);
        }
    }
    time_t now = time (NULL);
    char datebuf[64];
    struct tm tm;
    localtime_r (&now, &tm);
    if (strftime (datebuf, sizeof datebuf, "%a %b %e %H:%M:%S %Y", &tm) == 0)
        snprintf (datebuf, sizeof datebuf, "%lld", (long long) now);

    char subj_cmd[96];
    bc_subject_command (cmd, subj_cmd, sizeof subj_cmd);

    char hdr[1024];
    int hn = at_job
             ? snprintf (hdr, sizeof hdr,
                         "From %s@%s %s\n"
                         "From: %s@%s\n"
                         "To: %s\n"
                         "Subject: Output from your job %8s\n"
                         "\n",
                         user, host, datebuf, user, host, recipient, at_job)
             : snprintf (hdr, sizeof hdr,
                       "From cron@%s %s\n"
                       "From: cron@%s\n"
                       "To: %s\n"
                       "Subject: Cron <%s@%s> %s\n"
                       "\n",
                       host, datebuf, host, recipient,
                       (user && *user) ? user : "unknown", subject_host, subj_cmd);
    if (hn > 0 && hn < (int) sizeof hdr)
        (void) bc_write_all_fd (mfd, hdr, (size_t) hn);

    if (lseek (tmpfd, 0, SEEK_SET) == 0) {
        char buf[4096];
        ssize_t n;
        while ((n = read (tmpfd, buf, sizeof buf)) > 0)
            if (bc_write_all_fd (mfd, buf, (size_t) n) < 0)
                break;
    }
    (void) bc_write_all_fd (mfd, "\n\n", 2);
    (void) flock (mfd, LOCK_UN);
    close (mfd);

out:
    if (tmpfd >= 0)
        close (tmpfd);
    if (tmppath && *tmppath)
        unlink (tmppath);
}

static int
bc_drop_to_user (const char *user, struct passwd **out_pw)
{
    struct passwd *pw = NULL;
    if (out_pw)
        *out_pw = NULL;

    if (user && *user)
        pw = getpwnam (user);
    if (out_pw)
        *out_pw = pw;

    if (geteuid () != 0)
        return 0;

    if (!pw)
        return -1;
    if (pw->pw_uid == 0)
        return 0;

    if (setgid (pw->pw_gid) != 0)
        return -1;
    if (initgroups (pw->pw_name, pw->pw_gid) != 0)
        return -1;
    if (setuid (pw->pw_uid) != 0)
        return -1;
    return 0;
}

/* Print TEXT to IN with its %s as cron reads them: \% is a percent sign and
   a bare % a newline. */
static void
bc_write_input (FILE *in, const char *text)
{
    int last = 0;
    for (const char *r = text; *r; r++) {
        if (*r == '\\' && r[1] == '%')
            last = *++r;
        else
            last = *r == '%' ? '\n' : *r;
        fputc (last, in);
    }
    if (last && last != '\n')
        fputc ('\n', in);
}

/* Set NAME in the job's environment, which has room for it. The shell's own
   setenv would set a shell variable instead. */
static void
bc_job_setenv (char **envp, const char *name, const char *value)
{
    size_t n = strlen (name);
    char *entry = NULL;
    if (asprintf (&entry, "%s=%s", name, value) < 0)
        _exit (127);
    while (*envp && (strncmp (*envp, entry, n + 1) != 0))
        envp++;
    *envp = entry;
}

static const char *
bc_job_getenv (char *const *envp, const char *name)
{
    size_t n = strlen (name);
    for (; *envp; envp++)
        if (!strncmp (*envp, name, n) && (*envp)[n] == '=')
            return *envp + n + 1;
    return "";
}

/* Become the job: its account, environment, directory and input. */
static void
bc_exec_command (const char *user, const char *cmd, const struct bc_file_env *env)
{
    struct passwd *pw = NULL;
    if (bc_drop_to_user (user, &pw) != 0)
        _exit (127);
    umask (bc_session_umask (pw));

    /* Only the job defaults and assignments from its own table are exported.
       SHELL is /bin/sh unless the crontab sets it, as in cron(8); the user's
       login shell is not used. LOGNAME cannot be changed. */
    size_t room = (env ? env->count : 0) + 6;
    char **envp = calloc (room, sizeof *envp);
    if (!envp)
        _exit (127);
    bc_job_setenv (envp, "USER", user);
    bc_job_setenv (envp, "PATH", "/usr/bin:/bin");
    bc_job_setenv (envp, "SHELL", "/bin/sh");
    bc_job_setenv (envp, "HOME", pw && pw->pw_dir && *pw->pw_dir ? pw->pw_dir : "/");
    for (size_t i = 0; env && i < env->count; i++)
        bc_job_setenv (envp, env->var[i].name, env->var[i].value);
    bc_job_setenv (envp, "LOGNAME", user);
    if (chdir (bc_job_getenv (envp, "HOME")) != 0 && chdir ("/") != 0)
        _exit (127);

    /* The command ends at its first unescaped %; the rest is its standard
       input, each later unescaped % a newline (x6-024). */
    char *own = strdup (cmd);
    if (!own)
        _exit (127);
    char *w = own;
    const char *input = NULL;
    for (char *r = own; *r; r++) {
        if (*r == '\\' && r[1] == '%')
            r++;
        else if (*r == '%') {
            input = r + 1;
            break;
        }
        *w++ = *r;
    }
    FILE *in = tmpfile ();
    if (in) {
        if (input)
            bc_write_input (in, input);
        fflush (in);
        rewind (in);
        (void) dup2 (fileno (in), STDIN_FILENO);
        if (fileno (in) > STDERR_FILENO)
            fclose (in);
    }
    *w = '\0';
    openlog ("CRON", LOG_PID, LOG_CRON);
    if (bc_log_level & 1) {
        if (bc_log_level & 8) syslog (LOG_INFO, "(%s) CMD ([%ld] %s)", user, (long) getpid (), own);
        else syslog (LOG_INFO, "(%s) CMD (%s)", user, own);
    }
    closelog ();
    const char *shell = bc_job_getenv (envp, "SHELL");
    execle (shell, shell, "-c", own, (char *) NULL, envp);
    fprintf (stderr, "execl: couldn't exec `%s'\nexecl: %s\n", shell, strerror (errno));
    if (!bc_env_get (env, "SHELL")) {
        execle ("/bin/bash", "bash", "-c", own, (char *) NULL, envp);
        execvpe ("bash", (char *const[]) { (char *) "bash", (char *) "-c", own, NULL }, envp);
    }
    _exit (1);
}

/* Fork the job itself, with its output in *TMPFD. Returns 0 in the job, its
   process ID in the caller, or -1. */
static pid_t
bc_fork_job (struct bc_child_guard *guard, int tmpfd)
{
    fflush (stdout);
    bc_child_guard_begin (guard);
    pid_t pid = fork ();
    if (pid < 0)
        bc_child_guard_parent_end (guard);
    if (pid != 0)
        return pid;
    bc_child_guard_child_end (guard);
    (void) setsid ();
    if (tmpfd >= 0) {
        (void) dup2 (tmpfd, STDOUT_FILENO);
        (void) dup2 (tmpfd, STDERR_FILENO);
        if (tmpfd > STDERR_FILENO)
            close (tmpfd);
    }
    signal (SIGHUP, SIG_DFL);
    signal (SIGTERM, SIG_DFL);
    signal (SIGINT, SIG_DFL);
    return 0;
}

static void
bc_run_command (const char *user, const char *cmd, const struct bc_file_env *env)
{
    if (bc_job_begin () != 1)
        return;
    char tmppath[PATH_MAX] = "";
    int tmpfd = bc_open_job_tmpfile (tmppath, sizeof tmppath);
    struct bc_child_guard guard;
    pid_t pid = bc_fork_job (&guard, tmpfd);
    if (pid == 0)
        bc_exec_command (user, cmd, env);
    if (pid > 0) {
        int rc = bc_wait_child (pid);
        bc_child_guard_parent_end (&guard);
        if ((bc_log_level & 2) || ((bc_log_level & 4) && rc)) {
            openlog ("CRON", LOG_PID, LOG_CRON);
            syslog (rc ? LOG_WARNING : LOG_INFO, "(%s) END (%s) status=%d", user, cmd, rc);
            closelog ();
        }
    }
    bc_deliver_job_output (user, cmd, env, NULL, 0, tmpfd, tmppath);
    bc_job_end ();
}

/* An at job runs as the owner of its file, as atd runs it, with the file as
   the shell's standard input: the owner may not be able to reach the spool.
   Root runs any job; another daemon user only its own. PATH is gone once the
   job has it open. Returns -1 when the job could not be started. */
static int
bc_run_at_job (const char *path, const char *id, char queue)
{
    int begun = bc_job_begin ();
    if (begun != 1)
        return begun;
    int fd = open (path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    int ok = fd >= 0 && fstat (fd, &st) == 0 && S_ISREG (st.st_mode) && st.st_nlink == 1
             && (geteuid () == 0 || st.st_uid == geteuid ());
    unlink (path);
    struct passwd *pw = ok ? getpwuid (st.st_uid) : NULL;
    if (!ok || !pw)
        goto out;

    /* at -m asks for mail in any case, at -M for none: "# mail USER N". */
    int mail = 0;
    char line[512], to[256] = "";
    int hfd = fcntl (fd, F_DUPFD_CLOEXEC, 3);
    FILE *head = hfd < 0 ? NULL : fdopen (hfd, "r");
    for (int i = 0; head && i < 8 && fgets (line, sizeof line, head) && line[0] == '#'; i++)
        (void) sscanf (line, "# mail %255s %d", to, &mail);
    if (head) fclose (head);
    lseek (fd, 0, SEEK_SET);

    char tmppath[PATH_MAX] = "";
    int tmpfd = bc_open_job_tmpfile (tmppath, sizeof tmppath);
    struct bc_child_guard guard;
    pid_t pid = bc_fork_job (&guard, tmpfd);
    if (pid == 0) {
        /* Queue letters after a run at a lower priority, two steps each. */
        int step = 2 * (tolower ((unsigned char) queue) - 'a');
        if (step > 0)
            (void) !nice (step);
        if (geteuid () == 0 && pw->pw_uid != 0
            && (setgid (pw->pw_gid) != 0 || initgroups (pw->pw_name, pw->pw_gid) != 0
                || setuid (pw->pw_uid) != 0 || setuid (0) == 0))
            _exit (127);
        if (dup2 (fd, STDIN_FILENO) < 0)
            _exit (127);
        /* The job sets the environment it was queued with. */
        char *none[] = { NULL };
        execle ("/bin/sh", "sh", (char *) NULL, none);
        execle ("/bin/bash", "bash", (char *) NULL, none);
        execvpe ("bash", (char *const[]) { (char *) "bash", NULL }, none);
        _exit (127);
    }
    if (pid > 0) {
        (void) bc_wait_child (pid);
        bc_child_guard_parent_end (&guard);
    }
    struct bc_env_var mailto = { (char *) "MAILTO", mail < 0 ? (char *) "" : to };
    struct bc_file_env env = { &mailto, mail < 0 || *to };
    bc_deliver_job_output (pw->pw_name, "", &env, id, mail > 0, tmpfd, tmppath);
out:
    if (fd >= 0)
        close (fd);
    bc_job_end ();
    return 0;
}

/* Batch IDs have decimal seconds, PID and a six-digit spool-wide
   sequence. Other at-job names retain their lexical order as a group. */
static int
bc_batch_key (const char *s, unsigned long long *sec, unsigned long *seq)
{
    const char *p = s;
    char *end;
    if (!isdigit ((unsigned char) *p)) return 0;
    errno = 0;
    *sec = strtoull (p, &end, 10);
    if (errno || *end++ != '.') return 0;
    p = end;
    while (isdigit ((unsigned char) *end)) end++;
    if (end == p || *end++ != '.') return 0;
    p = end;
    while (isdigit ((unsigned char) *end)) end++;
    if (end - p != 6 || strcmp (end, ".job") != 0) return 0;
    *seq = strtoul (p, NULL, 10);
    return 1;
}

static int
bc_strcmp_cb (const void *a, const void *b)
{
    const char *x = *(const char *const *) a, *y = *(const char *const *) b;
    unsigned long long sx, sy;
    unsigned long qx, qy;
    int bx = bc_batch_key (x, &sx, &qx), by = bc_batch_key (y, &sy, &qy);
    if (bx != by) return bx ? -1 : 1;
    if (bx) {
        if (sx != sy) return sx < sy ? -1 : 1;
        if (qx != qy) return qx < qy ? -1 : 1;
    }
    /* New job files have integer IDs. Legacy batch tuples still sort above. */
    if (!bx) {
        char *ex, *ey;
        unsigned long long ix = strtoull (x, &ex, 10), iy = strtoull (y, &ey, 10);
        int nx = ex != x && !strcmp (ex, ".job"), ny = ey != y && !strcmp (ey, ".job");
        if (nx != ny) return nx ? -1 : 1;
        if (nx && ix != iy) return ix < iy ? -1 : 1;
    }
    return strcmp (x, y);
}

/* A batch queue (b, or a capital letter) starts a job only while the system
   is quiet, and one a minute at most, as atd does. */
static int
bc_batch_may_start (char queue, time_t now)
{
    static time_t last;
    double load;
    if (!bc_detach || (queue != 'b' && !isupper ((unsigned char) queue)))
        return 1;
    if (now >= last && now - last < 60)
        return 0;
    if (getloadavg (&load, 1) == 1 && load >= 1.5)
        return 0;
    last = now;
    return 1;
}

/* Start the at jobs that are due. Returns when to look again without a
   change in the spool: the earliest time among the jobs left, 0 for none. */
static time_t
bc_poll_atjobs (time_t now)
{
    time_t next = 0;
    char dir[PATH_MAX];
    if (snprintf (dir, sizeof dir, "%s/atjobs", bc_spool_root ()) >= (int) sizeof dir)
        return 0;
    int dfd = bc_open_atjobs_dir (dir);
    if (dfd < 0)
        return 0;
    DIR *d = fdopendir (dfd);
    if (!d) {
        close (dfd);
        return 0;
    }
    /* Batch sequence numbers order submissions across processes. */
    char **names = NULL;
    size_t n_names = 0, cap_names = 0;
    struct dirent *de;
    while ((de = readdir (d)) != NULL) {
        size_t nlen = strlen (de->d_name);
        if (de->d_name[0] == '.' || nlen < 5 ||
            strcmp (de->d_name + nlen - 4, ".job") != 0)
            continue;
        if (n_names == cap_names) {
            size_t new_cap = cap_names ? cap_names * 2 : 16;
            char **grown = realloc (names, new_cap * sizeof *names);
            if (!grown) break;
            names = grown;
            cap_names = new_cap;
        }
        names[n_names] = strdup (de->d_name);
        if (!names[n_names]) break;
        n_names++;
    }
    closedir (d);
    if (n_names > 1)
        qsort (names, n_names, sizeof *names, bc_strcmp_cb);
    for (size_t i = 0; i < n_names; i++) {
        char path[PATH_MAX], runpath[PATH_MAX];
        if (snprintf (path, sizeof path, "%s/%s", dir, names[i]) >= (int) sizeof path) {
            free (names[i]);
            continue;
        }
        FILE *f = fopen (path, "r");
        if (!f) { free (names[i]); continue; }
        long long run_at = 0;
        char line[256], queue = 'a';
        int known = 0;
        for (int k = 0; k < 3 && fgets (line, sizeof line, f); k++) {
            if (k == 0 && sscanf (line, "# run_at=%lld", &run_at) != 1) break;
            known = 1;
            (void) sscanf (line, "# queue=%c", &queue);
        }
        fclose (f);
        if (known && (time_t) run_at <= now && bc_batch_may_start (queue, now)) {
            names[i][strlen (names[i]) - 4] = '\0';
            if (snprintf (runpath, sizeof runpath, "%s.running.%ld", path, (long) getpid ()) < (int) sizeof runpath
                && rename (path, runpath) == 0 && bc_run_at_job (runpath, names[i], queue) < 0)
                (void) rename (runpath, path);      /* tried again at the next look */
        } else if (known) {
            time_t due = (time_t) run_at > now ? (time_t) run_at : now + 5;
            if (!next || due < next) next = due;
        }
        free (names[i]);
    }
    free (names);
    return next;
}

/* Minutes since 1970 on the local clock. Counting there lets a job run once
   when daylight saving time skips or repeats its hour. */
static long
bc_civil_minute (time_t t)
{
    struct tm tm;
    if (!localtime_r (&t, &tm))
        return (long) (t / 60);
    return (long) ((t + tm.tm_gmtoff) / 60);
}

static int
bc_times_match (const struct ct_times *times, long civil)
{
    time_t t = (time_t) civil * 60;
    struct tm tm;
    return gmtime_r (&t, &tm)
           && ct_match (times, tm.tm_min, tm.tm_hour, tm.tm_mday, tm.tm_mon + 1, tm.tm_wday);
}

static int
bc_next_schedule_time (const struct ct_times *times, time_t from, time_t *out)
{
    time_t start = from - (from % 60);
    if (from % 60)
        start += 60;

    /* Ten years is a bounded guardrail, not a semantic limit. It covers
       leap-year and sparse annual schedules while preventing accidental
       infinite scans for impossible expressions. */
    const time_t max_minutes = (time_t) 10 * 366 * 24 * 60;
    for (time_t i = 0; i <= max_minutes; i++) {
        *out = start + i * 60;
        if (bc_times_match (times, bc_civil_minute (*out)))
            return 0;
    }
    return -1;
}

/* The crontabs as read for one minute. */
struct bc_entry {
    struct ct_times times;
    char *user, *command;
    size_t vars;                /* how many of the table's variables come before it */
};

struct bc_table {
    struct bc_file_env env;
    struct bc_entry *entry;
    size_t count;
};

struct bc_tables {
    struct bc_table *table;
    size_t count;
};

static void
bc_table_free (struct bc_table *t)
{
    for (size_t i = 0; i < t->count; i++) {
        free (t->entry[i].user);
        free (t->entry[i].command);
    }
    free (t->entry);
    bc_env_free (&t->env);
    memset (t, 0, sizeof *t);
}

static void
bc_tables_free (struct bc_tables *all)
{
    for (size_t i = 0; i < all->count; i++)
        bc_table_free (&all->table[i]);
    free (all->table);
    memset (all, 0, sizeof *all);
}

/* Read one line of a table. USER is its owner, NULL for a system table,
   whose lines name their user. Returns NULL or what is wrong. */
static const char *
bc_read_line (struct bc_table *t, char *line, const char *user)
{
    const char *p = line + strspn (line, " \t"), *name, *value;
    size_t name_len, value_len;
    if (!*p || *p == '\n' || *p == '#')
        return NULL;
    if (ct_assignment (p, &name, &name_len, &value, &value_len)) {
        bc_env_set (&t->env, name, name_len, value, value_len);
        return NULL;
    }
    struct bc_entry e;
    memset (&e, 0, sizeof e);
    const char *bad = ct_schedule (&p, &e.times, NULL);
    if (bad)
        return bad;
    p += strspn (p, " \t");
    char named[256];
    int allowed = 1;
    if (!user) {
        size_t n = strcspn (p, " \t\n");
        if (n == 0 || n >= sizeof named)
            return "username";
        memcpy (named, p, n);
        named[n] = '\0';
        if (!getpwnam (named))
            return "username";
        user = named;
        allowed = bc_user_allowed (user);
        p += n;
        p += strspn (p, " \t");
    } else if (*p == '*')
        return "command";
    size_t len = strcspn (p, "\n");
    if (len >= CT_MAX_COMMAND)
        return "command length";
    if (!allowed || !len)
        return NULL;
    struct bc_entry *grown = realloc (t->entry, (t->count + 1) * sizeof *grown);
    if (!grown)
        return NULL;
    t->entry = grown;
    e.user = strdup (user);
    e.command = strndup (p, len);
    e.vars = t->env.count;
    if (e.user && e.command)
        t->entry[t->count++] = e;
    else {
        free (e.user);
        free (e.command);
    }
    return NULL;
}

/* Add the table at PATH. One bad line, or a last line with no newline, sets
   the whole file aside, as Debian's cron does. That is logged when the file
   is new to this daemon: since the last look, or at the first. */
static void
bc_load_table (struct bc_tables *all, const char *path, const char *user, time_t since)
{
    FILE *f = fopen (path, "re");
    if (!f)
        return;
    struct bc_table t;
    memset (&t, 0, sizeof t);
    char *line = NULL;
    const char *bad = NULL;
    size_t cap = 0;
    ssize_t n;
    int cut = 0;
    while (!bad && !cut && (n = getline (&line, &cap, f)) > 0) {
        if (line[n - 1] != '\n')
            cut = 1;
        else
            bad = bc_read_line (&t, line, user);
    }
    free (line);
    struct stat st;
    if ((bad || cut) && fstat (fileno (f), &st) == 0 && st.st_ctime >= since) {
        const char *base = strrchr (path, '/');
        openlog ("cron", LOG_PID, LOG_CRON);
        if (bad) syslog (LOG_ERR, "Error: bad %s; while reading %s", bad, path);
        syslog (LOG_ERR, "(%s%s) ERROR (%s, this crontab file will be ignored)", user ? "" : "*system*",
                user ? user : base ? base + 1 : path, bad ? "Syntax error" : "Missing newline before EOF");
        closelog ();
    }
    fclose (f);
    struct bc_table *grown = bad || cut || !t.count ? NULL : realloc (all->table, (all->count + 1) * sizeof *grown);
    if (!grown) {
        bc_table_free (&t);
        return;
    }
    all->table = grown;
    all->table[all->count++] = t;
}

static int
bc_crond_name_ok (const char *name)
{
    if (!name || !*name || name[0] == '.')
        return 0;
    for (const unsigned char *p = (const unsigned char *) name; *p; p++) {
        if (!(isalnum (*p) || *p == '_' || *p == '-'))
            return 0;
    }
    return 1;
}

static void
bc_load_crond (struct bc_tables *all, time_t since)
{
    const char *dir = bc_crond_dir ();
    /* Follow the configured cron.d directory. Each file is still named
       and mode-checked before it is read. */
    int dfd = open (dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0)
        return;
    DIR *d = fdopendir (dfd);
    if (!d) {
        close (dfd);
        return;
    }
    struct dirent *de;
    while ((de = readdir (d)) != NULL) {
        char path[PATH_MAX];
        if (bc_crond_name_ok (de->d_name)
            && snprintf (path, sizeof path, "%s/%s", dir, de->d_name) < (int) sizeof path
            && bc_crontab_secure (path))
            bc_load_table (all, path, NULL, since);
    }
    closedir (d);
}

static void
bc_load_tables (struct bc_tables *all)
{
    static time_t since;
    time_t started = time (NULL);
    memset (all, 0, sizeof *all);
    const char *system = bc_etc_crontab_path ();
    if (*system && bc_crontab_secure (system))
        bc_load_table (all, system, NULL, since);
    bc_load_crond (all, since);

    char dir[PATH_MAX];
    int tabs_fd = -1;
    if (snprintf (dir, sizeof dir, "%s/tabs", bc_spool_root ()) < (int) sizeof dir)
        tabs_fd = bc_open_private_dir (dir, 1);
    DIR *d = tabs_fd < 0 ? NULL : fdopendir (tabs_fd);
    if (d) {
        struct dirent *de;
        while ((de = readdir (d)) != NULL) {
            char path[PATH_MAX];
            if (de->d_name[0] != '.' && bc_user_allowed (de->d_name)
                && snprintf (path, sizeof path, "%s/%s", dir, de->d_name) < (int) sizeof path
                && bc_crontab_secure (path))
                bc_load_table (all, path, de->d_name, since);
        }
        closedir (d);
    } else if (tabs_fd >= 0)
        close (tabs_fd);
    since = started;
}

/* Lines with a '*' minute or hour follow the clock as it stands. The rest
   name a time of day, and run once however the clock gets past it. */
enum { BC_WILD = 1, BC_FIXED = 2, BC_REBOOT = 4 };

static void
bc_run_tables (const struct bc_tables *all, long civil, int which)
{
    for (size_t i = 0; i < all->count; i++) {
        const struct bc_table *t = &all->table[i];
        for (size_t k = 0; k < t->count; k++) {
            const struct bc_entry *e = &t->entry[k];
            int kind = e->times.flags & CT_REBOOT ? BC_REBOOT
                       : e->times.flags & (CT_MIN_STAR | CT_HOUR_STAR) ? BC_WILD : BC_FIXED;
            if (!(kind & which) || (kind != BC_REBOOT && !bc_times_match (&e->times, civil)))
                continue;
            struct bc_file_env env = { t->env.var, e->vars };
            bc_run_command (e->user, e->command, &env);
        }
    }
}

/* @reboot lines run at the first start after a boot, not when the daemon is
   restarted. A private spool has no such record: there every start counts. */
static int
bc_first_start (void)
{
    const char *spool = getenv ("BASHCRON_SPOOL_DIR"), *mark = "/run/crond.reboot";
    char boot[64] = "", seen[64] = "";
    if (spool && *spool)
        return 1;
    FILE *f = fopen ("/proc/sys/kernel/random/boot_id", "re");
    if (f) {
        if (!fgets (boot, sizeof boot, f)) boot[0] = '\0';
        fclose (f);
    }
    int fd = open (mark, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return 1;
    ssize_t n = read (fd, seen, sizeof seen - 1);
    int again = n > 0 && !strcmp (seen, boot);
    if (!again && (lseek (fd, 0, SEEK_SET) < 0 || ftruncate (fd, 0) < 0
                   || bc_write_all_fd (fd, boot, strlen (boot)) < 0))
        (void) 0;
    close (fd);
    if (again) {
        openlog ("cron", LOG_PID, LOG_CRON);
        syslog (LOG_INFO, "(CRON) INFO (Skipping @reboot jobs -- not system startup)");
        closelog ();
    }
    return !again;
}

static void
bc_run_reboot (void)
{
    struct bc_tables all;
    if (!bc_first_start ())
        return;
    bc_load_tables (&all);
    bc_run_tables (&all, 0, BC_REBOOT);
    bc_tables_free (&all);
}

/* Where the daemon has got to: the last minute it looked at, and the last
   minute of local time whose jobs have run. MINUTE is -1 before the first. */
struct bc_clock { time_t minute; long civil; };

/* The latest local minute seen by MINUTE. It is later than the clock's own in
   an hour that daylight saving time repeats. */
static long
bc_latest_civil (time_t minute)
{
    long latest = bc_civil_minute (minute * 60);
    for (time_t back = 1; back <= 180; back++) {
        long civil = bc_civil_minute ((minute - back) * 60);
        if (civil > latest) latest = civil;
    }
    return latest;
}

static void
bc_clock_set (struct bc_clock *c, time_t minute)
{
    c->minute = minute;
    c->civil = bc_latest_civil (minute);
}

/* Run what is due at NOW. After a short gap every minute in it runs. When
   daylight saving time skips up to three hours, or the clock of a running
   daemon is set that much forward, the times of day in between run and the
   '*' lines only now. When local time has gone back by up to three hours,
   only the '*' lines run until it catches up. A larger change starts afresh.
   FORCE runs this minute again. */
static void
bc_tick (struct bc_clock *c, time_t now, int force)
{
    time_t minute = now / 60;
    if (!force && minute == c->minute)
        return;
    long civil = bc_civil_minute (minute * 60);
    long gap = civil - c->civil;
    struct bc_tables all;
    bc_load_tables (&all);
    if (force || c->minute < 0)
        bc_run_tables (&all, civil, bc_latest_civil (minute - 1) >= civil ? BC_WILD : BC_WILD | BC_FIXED);
    else if (gap <= 0 && gap > -180) {
        bc_run_tables (&all, civil, BC_WILD);
        civil = c->civil;
    } else if (gap > 0 && gap <= bc_catchup_max_minutes ())
        for (long m = c->civil + 1; m <= civil; m++)
            bc_run_tables (&all, m, BC_WILD | BC_FIXED);
    else if (gap > 0 && gap < 180 && (bc_detach || minute - c->minute <= bc_catchup_max_minutes ())) {
        bc_run_tables (&all, civil, BC_WILD);
        for (long m = c->civil + 1; m <= civil; m++)
            bc_run_tables (&all, m, BC_FIXED);
    } else
        bc_run_tables (&all, civil, BC_WILD | BC_FIXED);
    bc_tables_free (&all);
    c->minute = minute;
    c->civil = civil;
    bc_state_save (minute);
}

/* A clock given by the caller advances once a poll, so the daemon then polls
   every --interval seconds, runs its first minute at once, finishes each job
   before the next, and takes SIGHUP as a request to poll. */
static int
bc_clock_is_given (void)
{
    static const char *const names[] = { "BASHCRON_NOW_EPOCH", "BASHCRON_NOW_FILE", "BASHCRON_TEST_NOW_FILE" };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        const char *v = getenv (names[i]);
        if (v && *v) return 1;
    }
    return 0;
}

static void
bc_loop_given_clock (struct bc_clock *c, int interval)
{
    while (!bc_stop) {
        int force = bc_reload;
        bc_reload = 0;
        time_t now = bc_now ();
        (void) bc_poll_atjobs (now);
        bc_tick (c, now, force);
        for (int i = 0; i < interval && !bc_stop && !bc_reload; i++)
            sleep (1);
    }
}

/* Look each second, just after it begins: at the crontabs when the minute
   has changed, and at the at jobs when one is due or the spool changed. */
static void
bc_loop (struct bc_clock *c)
{
    char dir[PATH_MAX];
    struct timespec seen = { 0, 0 };
    time_t next = 0;
    int first = 1;
    if (snprintf (dir, sizeof dir, "%s/atjobs", bc_spool_root ()) >= (int) sizeof dir)
        dir[0] = '\0';
    time_t now = time (NULL) / 60;
    if (c->minute < 0 || now - c->minute > bc_catchup_max_minutes ())
        bc_clock_set (c, now);      /* this minute has begun already */
    while (!bc_stop) {
        struct timespec ts;
        clock_gettime (CLOCK_REALTIME, &ts);
        struct stat st;
        int there = stat (dir, &st) == 0;
        if (first || (next && next <= ts.tv_sec)
            || (there && (st.st_mtim.tv_sec != seen.tv_sec || st.st_mtim.tv_nsec != seen.tv_nsec))) {
            /* Noted before the look, so a job queued during it is seen next.
               Two changes within one tick of the kernel's clock get the same
               time: one less than a second old is not noted, but looked at
               again. */
            seen = (struct timespec) { 0, 0 };
            if (there) {
                long long age = (ts.tv_sec - st.st_mtim.tv_sec) * 1000000000LL + ts.tv_nsec - st.st_mtim.tv_nsec;
                if (age >= 1000000000LL || age <= -1000000000LL) seen = st.st_mtim;
            }
            next = bc_poll_atjobs (ts.tv_sec);
            first = 0;
        }
        bc_tick (c, ts.tv_sec, 0);
        clock_gettime (CLOCK_REALTIME, &ts);
        struct timespec rest = { 0, 1000000000L - ts.tv_nsec + 1000000L };
        if (rest.tv_nsec >= 1000000000L) {
            rest.tv_sec = 1;
            rest.tv_nsec -= 1000000000L;
        }
        if (!bc_stop)
            nanosleep (&rest, NULL);
    }
}

extern char *cron_doc[];

int
cron_builtin (WORD_LIST *list)
{
    if (list && list->word && list->word->word &&
        (!strcmp (list->word->word, "-h") ||
         !strcmp (list->word->word, "--help"))) {
        for (char **lp = cron_doc; *lp; lp++)
            puts (*lp);
        return EXECUTION_SUCCESS;
    }
    if (list && !strcmp (list->word->word, "next")) {
        time_t from = bc_now ();
        const char *fields[5];
        int n_fields = 0;
        struct ct_times times;
        for (list = list->next; list; list = list->next) {
            const char *w = list->word->word;
            if (!strcmp (w, "--from")) {
                int ok = 0;
                if (!list->next)
                    return EX_USAGE;
                list = list->next;
                from = bc_parse_epoch_value (list->word->word, &ok);
                if (!ok)
                    return EX_USAGE;
            } else {
                if (n_fields >= 5)
                    return EX_USAGE;
                fields[n_fields++] = list->word->word;
            }
        }
        if (n_fields == 1 && fields[0][0] == '@') {
            if (ct_nickname (fields[0], strlen (fields[0]), &times) < 0 || times.flags & CT_REBOOT) {
                builtin_error ("unsupported schedule nickname: %s", fields[0]);
                return EX_USAGE;
            }
        } else if (n_fields != 5) {
            builtin_error ("usage: cron next [--from EPOCH] {MIN HOUR DOM MONTH DOW|@daily}");
            return EX_USAGE;
        } else {
            char line[1024];
            const char *p = line, *bad;
            if (snprintf (line, sizeof line, "%s %s %s %s %s", fields[0], fields[1], fields[2], fields[3],
                          fields[4]) >= (int) sizeof line)
                bad = "schedule";
            else
                bad = ct_fields (&p, &times, NULL);
            if (bad) {
                builtin_error ("bad %s", bad);
                return EX_USAGE;
            }
        }
        time_t next;
        if (bc_next_schedule_time (&times, from, &next) != 0) {
            builtin_error ("no matching schedule within search horizon");
            return EXECUTION_FAILURE;
        }
        printf ("%lld\n", (long long) next);
        return EXECUTION_SUCCESS;
    }

    int native = list && !strcmp (list->word->word, "run");
    int foreground = native, log_level = 1, fqdn = 0, once = 0, interval = 60;
    if (native) list = list->next;
    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (!native) {
            if (!strcmp (w, "-f")) foreground = 1;
            else if (!strcmp (w, "-n")) fqdn = 1;
            else if (!strncmp (w, "-L", 2)) {
                const char *v = w + 2;
                if (!*v && list->next) { list = list->next; v = list->word->word; }
                if (!*v || strspn (v, "0123456789") != strlen (v) || strlen (v) > 2 || atoi (v) > 15)
                    return EX_USAGE;
                log_level = atoi (v);
            } else { builtin_usage (); return EX_USAGE; }
            continue;
        }
        if (!strcmp (w, "--once")) {
            once = 1;
        } else if (!strcmp (w, "--interval")) {
            if (!list->next)
                return EX_USAGE;
            list = list->next;
            interval = atoi (list->word->word);
            if (interval <= 0)
                return EX_USAGE;
        } else {
            builtin_error ("unknown arg: %s", w);
            return EX_USAGE;
        }
    }

    char root[PATH_MAX];
    if (snprintf (root, sizeof root, "%s", bc_spool_root ()) >= (int) sizeof root) {
        builtin_error ("spool path too long");
        return EXECUTION_FAILURE;
    }
    int spool_fd = bc_open_private_dir (root, 1);
    if (spool_fd < 0) {
        builtin_error ("spool %s is not private: %s", root, strerror (errno));
        return EXECUTION_FAILURE;
    }
    if (!once && flock (spool_fd, LOCK_EX | LOCK_NB) < 0) {
        builtin_error ("cannot lock cron spool: %s", strerror (errno));
        close (spool_fd);
        return EXECUTION_FAILURE;
    }
    if (!foreground) {
        /* Stdio may already be closed when a caller launches the daemon. */
        if (spool_fd < 3) {
            int lock_fd = fcntl (spool_fd, F_DUPFD_CLOEXEC, 3);
            close (spool_fd);
            if (lock_fd < 0) return EXECUTION_FAILURE;
            spool_fd = lock_fd;
        }
        pid_t pid = fork ();
        if (pid < 0) { close (spool_fd); return EXECUTION_FAILURE; }
        if (pid > 0) { close (spool_fd); return EXECUTION_SUCCESS; }
        if (setsid () < 0) _exit (1);
        int null = open ("/dev/null", O_RDWR);
        if (null < 0) _exit (1);
        for (int fd = 0; fd < 3; fd++) if (dup2 (null, fd) < 0) _exit (1);
        if (null > 2) close (null);
        /* Keep only the spool lock in the detached process. */
        if (spool_fd != 3 && dup2 (spool_fd, 3) < 0) _exit (1);
        spool_fd = 3;
        fcntl (spool_fd, F_SETFD, FD_CLOEXEC);
#ifdef SYS_close_range
        if (syscall (SYS_close_range, 4u, ~0u, 0u) < 0)
#endif
            for (long fd = sysconf (_SC_OPEN_MAX) - 1; fd >= 4; fd--) close ((int) fd);
        signal (SIGCHLD, SIG_DFL);
    }
    bc_log_level = log_level;
    bc_mail_fqdn = fqdn;
    bc_prepare_output_dir ();

    bc_spool_fd = spool_fd;
    struct bc_clock clock = { -1, 0 };
    time_t saved;
    if (bc_state_load (&saved) == 0)
        bc_clock_set (&clock, saved);
    if (once) {
        /* One look at the minute that is now. With BASHCRON_STATE_FILE it
           carries on from the minute saved there. */
        time_t now = bc_now ();
        (void) bc_poll_atjobs (now);
        bc_tick (&clock, now, 0);
        close (spool_fd);
        bc_spool_fd = -1;
        return EXECUTION_SUCCESS;
    }

    bc_stop = bc_reload = 0;
    int given = bc_clock_is_given ();
    bc_detach = !given;
    void (*oldterm)(int) = signal (SIGTERM, bc_on_signal);
    void (*oldint)(int) = signal (SIGINT, bc_on_signal);
    void (*oldhup)(int) = signal (SIGHUP, bc_on_reload);
    bc_run_reboot ();
    if (given)
        bc_loop_given_clock (&clock, interval);
    else
        bc_loop (&clock);
    bc_detach = 0;
    bc_spool_fd = -1;
    close (spool_fd);
    if (!foreground) _exit (0);
    signal (SIGTERM, oldterm);
    signal (SIGINT, oldint);
    signal (SIGHUP, oldhup);
    return EXECUTION_SUCCESS;
}

char *cron_doc[] = {
    "Run the bash-os cron/at polling daemon.",
    "",
    "    cron [-f] [-n] [-L LEVEL]",
    "    cron run [--once] [--interval SEC]",
    "    cron next [--from EPOCH] {MIN HOUR DOM MONTH DOW|@daily}",
    "",
    "Polls ${BASHCRON_SPOOL_DIR:-/var/spool/cron}/atjobs and /tabs,",
    "  ${BASHCRON_ETC_DIR:-/etc}/crontab, and",
    "  ${BASHCRON_CROND_DIR:-/etc/cron.d} drop-ins.",
    "",
    "Per-user crontab fields: MIN HOUR DOM MONTH DOW COMMAND.",
    "System crontab fields: MIN HOUR DOM MONTH DOW USER COMMAND.",
    "Each field accepts *, comma-separated values, ranges (N-M),",
    "steps (*/N, N-M/S), and month/DOW abbreviations (JAN-DEC, SUN-SAT).",
    "Nicknames: @hourly, @daily/@midnight, @weekly, @monthly,",
    "  @yearly/@annually. @reboot runs once when daemon mode starts, at",
    "  the first start after a boot; it is not a cron next schedule and is",
    "  not run by --once.",
    "A file with a bad line, or no newline at its end, is ignored and logged.",
    "",
    "The daemon wakes each second. It starts crontab commands as a minute",
    "  begins and at jobs when they are due, each beside the others. --interval",
    "  applies only with BASHCRON_NOW_EPOCH or BASHCRON_NOW_FILE: seconds",
    "  between polls, each of which then finishes its jobs before the next.",
    "",
    "BASHCRON_CATCHUP_MAX_MIN: minutes (1..1440) the daemon will replay",
    "  minute-by-minute after a forward gap. Default: 5. After a longer gap",
    "  only the current minute runs. But when daylight saving time skips an",
    "  hour, or the clock is set forward by less than three hours, lines that",
    "  name an hour and a minute still run for the times passed over.",
    "BASHCRON_STATE_FILE: persist last-evaluated cron-minute across",
    "  daemon restarts. When set, the daemon reads it on startup and",
    "  writes it after every poll (atomic rename, mode 0600); restart",
    "  catch-up reuses the same window as forward-gap catch-up. Unset",
    "  by default: no state file is created or consulted.",
    "BASHCRON_NOW_EPOCH: fixed Unix epoch-second clock source for",
    "  deterministic scheduler operation. Invalid values are ignored.",
    "BASHCRON_NOW_FILE: newline-delimited Unix epoch-second clock source;",
    "  each poll consumes one line and EOF reuses the last valid value.",
    "  BASHCRON_TEST_NOW_FILE remains accepted as a compatibility alias.",
    "BASHCRON_ETC_DIR: directory containing system crontab. Default: /etc.",
    "BASHCRON_CROND_DIR: directory containing cron.d drop-ins. Default:",
    "  /etc/cron.d.",
    "",
    "System crontab rows run as their USER column. When cron is root,",
    "  it drops privileges with setgid, initgroups, then setuid before exec;",
    "  failures exit 127 without executing the command. Non-root daemon runs",
    "  keep the daemon uid but still set USER, LOGNAME, HOME, SHELL, and PATH.",
    "",
    "cron next prints the next matching Unix epoch-second for a",
    "  five-field or supported nickname schedule using the same matcher as",
    "  the daemon.",
    "",
    "Crontab command output: stdout and stderr from matching crontab",
    "  entries are captured together. If any output is produced, cron",
    "  appends an mbox-shaped local notification to the crontab owner's",
    "  inbox under ${BASHCRON_MAIL_DIR:-/var/spool/mail}. MAILTO=user",
    "  redirects delivery to that local user; MAILTO=\"\" suppresses it.",
    "BASHCRON_OUTPUT_DIR: private temporary capture directory. Default:",
    "  /var/spool/cron/out. Stale job.* files are swept on startup.",
    (char *)NULL
};

struct builtin cron_struct = {
    "cron",
    cron_builtin,
    BUILTIN_ENABLED,
    cron_doc,
    "cron run [--once] [--interval SEC] | cron next [--from EPOCH] {MIN HOUR DOM MONTH DOW|@daily}",
    0
};
