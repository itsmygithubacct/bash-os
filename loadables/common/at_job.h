/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_AT_JOB_H
#define BASHOS_AT_JOB_H
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <time.h>
#include <pwd.h>
#include <signal.h>
#include <sys/wait.h>
#include "utility-signal.h"

static const char *
bat_spool_root (void)
{
    const char *s = getenv ("BASHCRON_SPOOL_DIR");
    return (s && *s) ? s : "/var/spool/cron";
}

static int
bat_mkdir_p (const char *path)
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
bat_at_dir (char *buf, size_t buflen)
{
    if (snprintf (buf, buflen, "%s/atjobs", bat_spool_root ()) >= (int) buflen)
        return -1;
    return bat_mkdir_p (buf);
}

static void
bat_warn_shell (void)
{
    fputs ("warning: commands will be executed using /bin/sh\n", stderr);
}

/* Read the job to run at RUN_AT from standard input. On a terminal show the
   time and a prompt for each line. Returns -1 having said why; Ctrl-C queues
   nothing. */
static int
bat_read_job (time_t run_at, char **out, size_t *outlen)
{
    size_t cap = 4096, len = 0;
    char *buf = malloc (cap), when[64];
    struct tm tm;
    int tty = isatty (STDIN_FILENO);
    if (tty && localtime_r (&run_at, &tm) && strftime (when, sizeof when, "%a %b %e %H:%M:%S %Y", &tm))
        fprintf (stderr, "at %s\nat> ", when);
    while (buf) {
        if (len + 2048 + 1 > cap) {
            char *nb = cap > SIZE_MAX / 2 ? NULL : realloc (buf, cap *= 2);
            if (!nb) break;
            buf = nb;
        }
        fflush (stderr);
        ssize_t n = read (STDIN_FILENO, buf + len, 2048);
        if (n < 0 && errno == EINTR && !interrupt_state && !bos_program_is_dead ()) continue;
        if (n < 0) {
            if (errno == EINTR) fputc ('\n', stderr);
            else builtin_error ("Input error");
            free (buf);
            return -1;
        }
        if (n == 0) {
            if (tty) fputs ("<EOT>\n", stderr);
            buf[len] = '\0';
            *out = buf;
            *outlen = len;
            return 0;
        }
        len += (size_t) n;
        if (tty && buf[len - 1] == '\n') fputs ("at> ", stderr);
    }
    free (buf);
    builtin_error ("out of memory");
    return -1;
}

/* Quote V so that the shell reads it back as it is. */
static void
bat_quote (FILE *f, const char *v)
{
    for (; *v; v++) {
        if (*v == '\n') {
            fputs ("\"\n\"", f);
            continue;
        }
        if (!isalnum ((unsigned char) *v) && !strchr ("%@_.,:/=+-#", *v) && !((unsigned char) *v & 0x80))
            fputc ('\\', f);
        fputc (*v, f);
    }
}

static int
bat_valid_name (const char *s, size_t n)
{
    if (!n || !(isalpha ((unsigned char) *s) || *s == '_')) return 0;
    for (size_t i = 1; i < n; i++)
        if (!(isalnum ((unsigned char) s[i]) || s[i] == '_')) return 0;
    return 1;
}

static const char *
bat_user (void)
{
    struct passwd *pw = getpwuid (geteuid ());
    if (pw && pw->pw_name) return pw->pw_name;
    const char *u = getenv ("USER");
    return u && *u ? u : "unknown";
}

/* Whether a variable stays out of the job: what belongs to this shell or
   terminal, and this system's own settings (r134-a6-038). */
static int
bat_skip_name (const char *name, size_t n)
{
    static const char *const skip[] = { "TERM", "DISPLAY", "_", "SHELL", "SHELLOPTS", "BASHOPTS",
        "BASH_VERSINFO", "EUID", "GROUPS", "PPID", "UID", NULL };
    static const char *const prefix[] = { "BASHPKG_", "BASHOS_", "BASHCRON_", "BASHAT_",
        "bl_9p_", "SV_NAME=", NULL };
    for (int k = 0; skip[k]; k++)
        if (strlen (skip[k]) == n && !strncmp (name, skip[k], n)) return 1;
    for (int k = 0; prefix[k]; k++)
        if (!strncmp (name, prefix[k], strlen (prefix[k]))) return 1;
    return 0;
}

/* The job runs where it was submitted, with the submitter's umask and
   exported variables, as at(1) jobs do (x6-107). MAIL is 1 for at -m, -1
   for at -M, else 0; MAIL_TO is at -u's user or NULL. */
static void
bat_write_context (FILE *f, int mail, const char *mail_to)
{
    mode_t mask = umask (0);
    umask (mask);
    fprintf (f, "#!/bin/sh\n# atrun uid=%ld gid=%ld\n# mail %s %d\numask %o\n",
             (long) getuid (), (long) getgid (), mail_to ? mail_to : bat_user (), mail, (unsigned) mask);
    maybe_make_export_env ();
    for (char **e = export_env; e && *e; e++) {
        const char *eq = strchr (*e, '=');
        if (!eq || !bat_valid_name (*e, (size_t) (eq - *e))) continue;
        if (bat_skip_name (*e, (size_t) (eq - *e))) continue;
        fprintf (f, "%.*s=", (int) (eq - *e), *e);
        bat_quote (f, eq + 1);
        fprintf (f, "; export %.*s\n", (int) (eq - *e), *e);
    }
    char cwd[PATH_MAX];
    if (getcwd (cwd, sizeof cwd)) {
        fputs ("cd ", f);
        bat_quote (f, cwd);
        fputs (" || {\n\t echo 'Execution directory inaccessible' >&2\n\t exit 1\n}\n", f);
    }
}

/* Import existing numeric job IDs when initializing an upgraded spool. */
static long
bat_highest_job (const char *dir)
{
    DIR *d = opendir (dir);
    if (!d) return -1;
    long highest = 0;
    struct dirent *de;
    while ((de = readdir (d)) != NULL) {
        char *end;
        long id = strtol (de->d_name, &end, 10);
        if (end != de->d_name && !strncmp (end, ".job", 4) && id > highest) highest = id;
    }
    closedir (d);
    return highest;
}

/* The number in RECORD, which is written in BASE; -1 when there is none. */
static long
bat_parse_seq (const char *record, int base)
{
    char *end;
    errno = 0;
    long last = strtol (record, &end, base);
    return errno || end == record || last < 0 || (*end && !isspace ((unsigned char) *end)) ? -1 : last;
}

/* The counter is atjobs/.SEQ, as at(1) keeps it: the last number, in at least
   five hexadecimal digits, 0 on a new system. A record that is not a number
   counts as none; then the jobs that are there say what is free. (Earlier
   versions wrote it in decimal. Read as hexadecimal that is never less, so
   no number comes twice.) It is updated in place under
   flock so the setgid at-spool helper, which may not replace a file in
   the sticky spool, shares it with root. An older spool kept the counter
   in the spool root as .at-sequence; its value carries over. Reserve the
   ID durably before publishing so removing or executing a job cannot
   cause a later submission to reuse its number. */
static long
bat_reserve_id (int dirfd, const char *dir)
{
    int fd = -1;
    for (int tries = 0; fd < 0 && tries < 4; tries++) {
        fd = openat (dirfd, ".SEQ", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0 || errno != ENOENT) break;
        fd = openat (dirfd, ".SEQ", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0660);
        if (fd < 0 && errno != EEXIST) break;
        /* Shared with the daemon group whatever the creator's umask. */
        if (fd >= 0) (void) fchmod (fd, 0660);
    }
    if (fd < 0) return -1;
    struct stat st;
    char record[40];
    long last = 0;
    if (flock (fd, LOCK_EX) < 0 || fstat (fd, &st) < 0 || !S_ISREG (st.st_mode)) goto fail;
    ssize_t n = pread (fd, record, sizeof record - 1, 0);
    if (n < 0) goto fail;
    record[n] = 0;
    last = bat_parse_seq (record, 16);
    if (last <= 0) {
        last = 0;
        char legacy[PATH_MAX];
        int lfd = -1;
        if (snprintf (legacy, sizeof legacy, "%s/.at-sequence", bat_spool_root ()) < (int) sizeof legacy)
            lfd = open (legacy, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (lfd >= 0) {
            ssize_t ln = read (lfd, record, sizeof record - 1);
            close (lfd);
            if (ln > 0) { record[ln] = 0; if ((last = bat_parse_seq (record, 10)) < 0) last = 0; }
        }
        long highest = bat_highest_job (dir);
        if (highest > last) last = highest;
    }
    if (last == LONG_MAX) { errno = EOVERFLOW; goto fail; }
    int len = snprintf (record, sizeof record, "%05lx\n", last + 1);
    if (pwrite (fd, record, len, 0) != len || ftruncate (fd, len) < 0 || fsync (fd) < 0) goto fail;
    if (close (fd) < 0) return -1;
    return last + 1;
fail:
    {
        int saved = errno;
        close (fd);
        errno = saved ? saved : EIO;
    }
    return -1;
}

#define BAT_HELPER_DEFAULT "/bash-os/lib/at-spool"

/* A user other than root reaches the system spool through the setgid
   at-spool helper, as at(1) is setgid daemon on Debian. A private spool
   named by BASHCRON_SPOOL_DIR is written directly. */
static const char *
bat_helper (void)
{
    if (geteuid () == 0) return NULL;
    const char *s = getenv ("BASHCRON_SPOOL_DIR");
    if (s && *s) return NULL;
    const char *h = getenv ("BASHAT_HELPER");
    if (!h || !*h) h = BAT_HELPER_DEFAULT;
    return access (h, X_OK) == 0 ? h : NULL;
}

/* Run the helper with ARGV, feeding IN to its standard input. With OUT,
   its standard output is collected there (NUL-terminated); otherwise it
   is shared. Returns the helper's exit status, or -1. */
static int
bat_run_helper (const char *helper, char *const argv[], const char *in, size_t inlen,
                char **out)
{
    int ip[2] = { -1, -1 }, op[2] = { -1, -1 };
    if (pipe (ip) < 0) return -1;
    if (out && pipe (op) < 0) { close (ip[0]); close (ip[1]); return -1; }
    sigset_t chld, old;
    sigemptyset (&chld);
    sigaddset (&chld, SIGCHLD);
    sigprocmask (SIG_BLOCK, &chld, &old);
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid == 0) {
        sigprocmask (SIG_SETMASK, &old, NULL);
        signal (SIGPIPE, SIG_DFL);
        dup2 (ip[0], STDIN_FILENO);
        if (out) dup2 (op[1], STDOUT_FILENO);
        close (ip[1]);
        if (ip[0] != STDIN_FILENO) close (ip[0]);
        if (out) { close (op[0]); if (op[1] != STDOUT_FILENO) close (op[1]); }
        execv (helper, argv);
        _exit (127);
    }
    close (ip[0]);
    if (out) close (op[1]);
    int rc = -1;
    if (pid > 0) {
        void (*oldpipe) (int) = signal (SIGPIPE, SIG_IGN);
        for (size_t off = 0; off < inlen; ) {
            ssize_t w = write (ip[1], in + off, inlen - off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) break;
            off += (size_t) w;
        }
        signal (SIGPIPE, oldpipe);
    }
    close (ip[1]);
    if (out) {
        size_t len = 0, cap = 256;
        char *buf = malloc (cap);
        for (;;) {
            if (!buf) break;
            if (len + 128 > cap) {
                char *g = realloc (buf, cap *= 2);
                if (!g) { free (buf); buf = NULL; break; }
                buf = g;
            }
            ssize_t r = read (op[0], buf + len, cap - len - 1);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) break;
            len += (size_t) r;
        }
        if (buf) buf[len] = 0;
        *out = buf;
        close (op[0]);
    }
    if (pid > 0) {
        int st;
        while (waitpid (pid, &st, 0) < 0 && errno == EINTR)
            ;
        rc = WIFEXITED (st) ? WEXITSTATUS (st) : 128 + (WIFSIGNALED (st) ? WTERMSIG (st) : 0);
    }
    sigprocmask (SIG_SETMASK, &old, NULL);
    if (out && rc < 0) { free (*out); *out = NULL; }
    return rc;
}

/* bash-os cron holds an exclusive lock on the spool directory and
   notices new jobs by directory mtime. Private queues never belong to
   the system atd, even when no consumer is currently polling them. */
static int
bat_notify (void)
{
    if (strcmp (bat_spool_root (), "/var/spool/cron") != 0)
        return EXECUTION_SUCCESS;
    int dir = open (bat_spool_root (), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir >= 0) {
        int polling = flock (dir, LOCK_SH | LOCK_NB) < 0 && errno == EWOULDBLOCK;
        close (dir);
        if (polling) return EXECUTION_SUCCESS;
    }

    int fd = open ("/run/atd.pid", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        fputs ("Can't open /run/atd.pid to signal atd. No atd running?\n", stderr);
        return EXECUTION_SUCCESS;
    }
    char buf[64], *end;
    struct stat st;
    ssize_t n = fstat (fd, &st) == 0 && S_ISREG (st.st_mode)
                ? read (fd, buf, sizeof buf - 1) : -1;
    close (fd);
    if (n <= 0) return EXECUTION_SUCCESS;
    buf[n] = 0;
    errno = 0;
    long pid = strtol (buf, &end, 10);
    /* Never turn a damaged pid file into a group signal or hang up Bash. */
    if (end == buf || errno || pid <= 0 || pid > INT_MAX || pid == getpid ())
        return EXECUTION_SUCCESS;
    if (kill ((pid_t) pid, SIGHUP) < 0) {
        switch (errno) {
        case ESRCH:
            fputs ("Warning: at daemon not running\n", stderr);
            break;
        case EPERM:
            fputs ("Can't signal atd (permission denied)\n", stderr);
            break;
        case EINVAL:
            fputs ("at: kill returned EINVAL\n", stderr);
            return EXECUTION_FAILURE;
        default:
            fputs ("at: kill returned impossible error number\n", stderr);
            return EXECUTION_FAILURE;
        }
    }
    return EXECUTION_SUCCESS;
}

static int
bat_announce (long seq, time_t run_at)
{
    char when[64];
    struct tm tm;
    if (!localtime_r (&run_at, &tm) || !strftime (when, sizeof when, "%a %b %e %H:%M:%S %Y", &tm))
        return EXECUTION_FAILURE;
    int failed = fprintf (stderr, "job %ld at %s\n", seq, when) < 0;
    int rc = bat_notify ();
    return failed ? EXECUTION_FAILURE : rc;
}

/* The helper writes the header from the caller's real user ID and owns
   the job number; the builtin supplies the context and the script. */
static int
bat_schedule_helper (const char *helper, time_t run_at, const char *script,
                     size_t script_len, char queue, int mail, const char *mail_to)
{
    char *body = NULL;
    size_t body_len = 0;
    FILE *f = open_memstream (&body, &body_len);
    if (!f) { builtin_error ("create job: %s", strerror (errno)); return EXECUTION_FAILURE; }
    bat_write_context (f, mail, mail_to);
    if (script_len) fwrite (script, 1, script_len, f);
    fputc ('\n', f);
    int bad = ferror (f);
    if (fclose (f) != 0) bad = 1;
    if (bad || !body) { free (body); builtin_error ("create job: %s", strerror (errno)); return EXECUTION_FAILURE; }
    char when[32], q[2] = { queue, 0 }, *out = NULL;
    snprintf (when, sizeof when, "%lld", (long long) run_at);
    char *argv[] = { (char *) "at-spool", (char *) "submit", when, q, NULL };
    int rc = bat_run_helper (helper, argv, body, body_len, &out);
    free (body);
    char *end = NULL;
    long seq = out ? strtol (out, &end, 10) : 0;
    int ok = rc == 0 && out && end != out && seq > 0;
    free (out);
    if (!ok) return EXECUTION_FAILURE;   /* the helper said why */
    return bat_announce (seq, run_at);
}

static int
bat_schedule (time_t run_at, const char *script, size_t script_len, char queue, int mail, const char *mail_to)
{
    char dir[PATH_MAX], path[PATH_MAX], tmp[PATH_MAX];
    const char *helper = bat_helper ();
    if (helper)
        return bat_schedule_helper (helper, run_at, script, script_len, queue, mail, mail_to);
    if (bat_at_dir (dir, sizeof dir) < 0) {
        builtin_error ("mkdir atjobs: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    if (snprintf (tmp, sizeof tmp, "%s/.new.%ld.XXXXXX", dir, (long) getpid ()) >= (int) sizeof tmp) {
        builtin_error ("job path too long");
        return EXECUTION_FAILURE;
    }
    /* Cron scans only *.job. Keep an incomplete script hidden until close. */
    int fd = mkstemp (tmp);
    if (fd < 0) { builtin_error ("create job: %s", strerror (errno)); return EXECUTION_FAILURE; }
    FILE *f = NULL;
    if (fcntl (fd, F_SETFD, FD_CLOEXEC) >= 0) f = fdopen (fd, "w");
    if (!f) {
        close (fd);
        unlink (tmp);
        builtin_error ("create job: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    int bad = fprintf (f, "# run_at=%lld\n# queue=%c\n# user=%s\n",
                       (long long) run_at, queue, bat_user ()) < 0;
    bat_write_context (f, mail, mail_to);
    if (script_len && fwrite (script, 1, script_len, f) != script_len) bad = 1;
    if (fputc ('\n', f) == EOF) bad = 1;
    if (ferror (f)) bad = 1;
    if (fclose (f) != 0) bad = 1;
    if (bad) {
        unlink (tmp);
        builtin_error ("write job: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    /* link publishes atomically without replacing an existing job. */
    int root = open (dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    long seq = -1;
    if (root >= 0) seq = bat_reserve_id (root, dir);
    int linked = -1;
    if (seq > 0) {
        if (snprintf (path, sizeof path, "%s/%ld.job", dir, seq) >= (int)sizeof path)
            errno = ENAMETOOLONG;
        else
            linked = link (tmp, path);
    }
    int saved = errno;
    if (root >= 0) close (root);
    if (linked < 0) {
        unlink (tmp);
        builtin_error ("publish job: %s", strerror (saved));
        return EXECUTION_FAILURE;
    }
    if (unlink (tmp) < 0) builtin_warning ("remove job temp: %s", strerror (errno));
    return bat_announce (seq, run_at);
}

#endif
