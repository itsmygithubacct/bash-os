/* SPDX-License-Identifier: MIT */
/* The account files, for the commands that change them: reading, locking,
   replacing, the settings of login.defs, free numbers and password hashes.
   Part of useradd.c. Written for bash-os from passwd(5), shadow(5), group(5),
   gshadow(5), subuid(5), login.defs(5) and observed behaviour.

   Everything here runs in a process of its own (run-apart.h), so memory is
   left to its end, and ac_exit is the way out: it gives up the locks.

   A file is a list of lines. A line that no command changed is written back
   byte for byte, also when it makes no sense. */
#ifndef BASHOS_ACCOUNTS_DB_H
#define BASHOS_ACCOUNTS_DB_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include "date-parse.h"

#define AC_NONE ((unsigned long) (uid_t) -1)

enum { AC_PASSWD, AC_SHADOW, AC_GROUP, AC_GSHADOW, AC_SUBUID, AC_SUBGID, AC_FILES };
/* The fields of an entry. */
enum { PW_NAME, PW_PASS, PW_UID, PW_GID, PW_GECOS, PW_DIR, PW_SHELL };
enum { SP_NAME, SP_PASS, SP_LAST, SP_MIN, SP_MAX, SP_WARN, SP_INACT, SP_EXPIRE, SP_FLAG };
enum { GR_NAME, GR_PASS, GR_GID, GR_MEMBERS };
enum { SG_NAME, SG_PASS, SG_ADMINS, SG_MEMBERS };
enum { SU_NAME, SU_START, SU_COUNT };

typedef struct {
    char *text;                 /* as read, without the newline */
    size_t length;
    char *f[9];
    int valid, changed;
} ac_entry;

typedef struct {
    const char *name;
    int fields;
    char *path;
    ac_entry **e;
    size_t n, cap;
    int open, exists, dirty, no_newline;
    char *lock;                 /* the lock file, while it is ours */
    struct stat st;
    int fail;                   /* exit status when this file cannot be used */
} ac_file;

static ac_file ac_db[AC_FILES] = {
    { "/etc/passwd", 7 }, { "/etc/shadow", 9 }, { "/etc/group", 4 }, { "/etc/gshadow", 4 },
    { "/etc/subuid", 3 }, { "/etc/subgid", 3 },
};
static const char *ac_prog, *ac_prefix;

/* ---- messages and the way out ---- */

static void
ac_unlock (void)
{
    for (int i = AC_FILES; i-- > 0;)
        if (ac_db[i].lock) {
            unlink (ac_db[i].lock);
            ac_db[i].lock = NULL;
        }
}

static void ac_exit (int) __attribute__ ((noreturn));
static void
ac_exit (int status)
{
    ac_unlock ();
    fflush (stdout);
    fflush (stderr);
    _exit (status);
}

static void ac_say (const char *, ...) __attribute__ ((format (printf, 1, 2)));
static void
ac_say (const char *format, ...)
{
    va_list ap;
    fflush (stdout);
    fprintf (stderr, "%s: ", ac_prog);
    va_start (ap, format);
    vfprintf (stderr, format, ap);
    va_end (ap);
    fputc ('\n', stderr);
}
#define ac_die(status, ...) do { ac_say (__VA_ARGS__); ac_exit (status); } while (0)

static void ac_log (const char *, ...) __attribute__ ((format (printf, 1, 2)));
static void
ac_log (const char *format, ...)
{
    va_list ap;
    openlog (ac_prog, LOG_PID, LOG_AUTHPRIV);
    va_start (ap, format);
    vsyslog (LOG_INFO, format, ap);
    va_end (ap);
    closelog ();
}

static char *ac_text (const char *, ...) __attribute__ ((format (printf, 1, 2)));
static char *
ac_text (const char *format, ...)
{
    va_list ap;
    char *text = NULL;
    va_start (ap, format);
    if (vasprintf (&text, format, ap) < 0)
        text = NULL;
    va_end (ap);
    if (!text)
        ac_die (1, "%s", strerror (ENOMEM));
    return text;
}

/* PATH below the directory of -P. */
static char *
ac_path (const char *path)
{
    return ac_prefix ? ac_text ("%s/%s", ac_prefix, path) : ac_text ("%s", path);
}

static int
ac_number (const char *s, unsigned long *out)
{
    char *end;
    if (!*s)
        return 0;
    errno = 0;
    long long v = strtoll (s, &end, 10);
    if (*end || errno || v < 0 || v >= (long long) AC_NONE)
        return 0;
    *out = (unsigned long) v;
    return 1;
}

/* A field of shadow(5): empty is -1. */
static int
ac_days (const char *s, long *out)
{
    char *end;
    *out = -1;
    if (!s || !*s)
        return 1;
    errno = 0;
    long v = strtol (s, &end, 10);
    if (end == s || *end || errno || v < -1)
        return 0;
    *out = v;
    return 1;
}

static long
ac_today (void)
{
    return (long) (time (NULL) / 86400);
}

/* ---- lists of names ---- */

static int
ac_list_has (const char *list, const char *name)
{
    size_t n = strlen (name);
    for (const char *p = list; p && *p;) {
        size_t k = strcspn (p, ",");
        if (k == n && !memcmp (p, name, n))
            return 1;
        p += k;
        p += *p == ',';
    }
    return 0;
}

static char *
ac_list_add (const char *list, const char *name)
{
    return *list ? ac_text ("%s,%s", list, name) : ac_text ("%s", name);
}

static char *
ac_list_drop (const char *list, const char *name)
{
    size_t n = strlen (name);
    char *new = ac_text ("%s", list), *to = new;
    for (const char *p = list; *p;) {
        size_t k = strcspn (p, ",");
        if (k != n || memcmp (p, name, n)) {
            if (to != new)
                *to++ = ',';
            memcpy (to, p, k);
            to += k;
        }
        p += k;
        p += *p == ',';
    }
    *to = 0;
    return new;
}

/* The next name of a list, "" between two commas; NULL at its end. */
static char *
ac_list_next (const char **at)
{
    if (!*at)
        return NULL;
    size_t k = strcspn (*at, ",");
    char *name = ac_text ("%.*s", (int) k, *at);
    *at = (*at)[k] ? *at + k + 1 : NULL;
    return name;
}

/* ---- lines ---- */

static void
ac_parse (int which, ac_entry *e)
{
    int want = ac_db[which].fields, n = 0;
    unsigned long id;
    long days;
    char *copy = ac_text ("%s", e->text);

    e->valid = 0;
    if (strlen (e->text) != e->length)
        return;                                 /* it holds a null byte */
    e->f[n++] = copy;
    for (char *p = copy; *p; p++)
        if (*p == ':') {
            if (n == want) {
                if (which == AC_GSHADOW)
                    break;                      /* the rest is one field */
                return;
            }
            *p = 0;
            e->f[n++] = p + 1;
        }
    if (which == AC_GSHADOW)
        while (n < want)
            e->f[n++] = ac_text ("%s", "");
    if (n != want)
        return;
    if (which == AC_PASSWD && (!ac_number (e->f[PW_UID], &id) || !ac_number (e->f[PW_GID], &id))
        && strcmp (e->f[PW_UID], "4294967295"))
        return;
    if (which == AC_GROUP && !ac_number (e->f[GR_GID], &id) && strcmp (e->f[GR_GID], "4294967295"))
        return;
    if (which == AC_SHADOW)
        for (int i = SP_LAST; i <= SP_FLAG; i++)
            if (!ac_days (e->f[i], &days))
                return;
    if (which >= AC_SUBUID && (!ac_number (e->f[SU_START], &id) || !ac_number (e->f[SU_COUNT], &id)))
        return;
    e->valid = 1;
}

static ac_entry *
ac_insert (ac_file *d, size_t at)
{
    if (d->n == d->cap) {
        size_t cap = d->cap ? d->cap * 2 : 64;
        ac_entry **e = realloc (d->e, cap * sizeof *e);
        if (!e)
            ac_die (1, "%s", strerror (ENOMEM));
        d->e = e;
        d->cap = cap;
    }
    ac_entry *e = calloc (1, sizeof *e);
    if (!e)
        ac_die (1, "%s", strerror (ENOMEM));
    memmove (d->e + at + 1, d->e + at, (d->n - at) * sizeof *d->e);
    d->e[at] = e;
    d->n++;
    return e;
}

/* A new entry with empty fields. It goes before the first +NAME or -NAME,
   which ask other sources, or to the end. */
static ac_entry *
ac_new (int which)
{
    ac_file *d = &ac_db[which];
    size_t at = 0;
    while (at < d->n && *d->e[at]->text != '+' && *d->e[at]->text != '-')
        at++;
    ac_entry *e = ac_insert (d, at);
    e->text = ac_text ("%s", "");
    for (int i = 0; i < d->fields; i++)
        e->f[i] = e->text;
    e->valid = e->changed = d->dirty = 1;
    return e;
}

static void
ac_set (int which, ac_entry *e, int field, const char *value)
{
    e->f[field] = ac_text ("%s", value);
    e->changed = ac_db[which].dirty = 1;
}

static void
ac_set_number (int which, ac_entry *e, int field, long value)
{
    ac_set (which, e, field, value == -1 ? "" : ac_text ("%ld", value));
}

static void
ac_remove (int which, ac_entry *e)
{
    ac_file *d = &ac_db[which];
    for (size_t i = 0; i < d->n; i++)
        if (d->e[i] == e) {
            memmove (d->e + i, d->e + i + 1, (d->n - i - 1) * sizeof *d->e);
            d->n--;
            d->dirty = 1;
            return;
        }
}

static ac_entry *
ac_find (int which, const char *name)
{
    ac_file *d = &ac_db[which];
    for (size_t i = 0; i < d->n; i++)
        if (d->e[i]->valid && !strcmp (d->e[i]->f[0], name))
            return d->e[i];
    return NULL;
}

/* The entry NAME, which is about to change: there may be only one. */
static ac_entry *
ac_only (int which, const char *name)
{
    ac_file *d = &ac_db[which];
    ac_entry *found = NULL;
    for (size_t i = 0; i < d->n; i++)
        if (d->e[i]->valid && !strcmp (d->e[i]->f[0], name)) {
            if (found) {
                fflush (stdout);
                fprintf (stderr, "Multiple entries named '%s' in %s. Please fix this with pwck or grpck.\n",
                         name, d->path);
                return NULL;
            }
            found = d->e[i];
        }
    return found;
}

static unsigned long
ac_id (const ac_entry *e, int field)
{
    return strtoul (e->f[field], NULL, 10);
}

static ac_entry *
ac_find_id (int which, unsigned long id)
{
    ac_file *d = &ac_db[which];
    for (size_t i = 0; i < d->n; i++)
        if (d->e[i]->valid && ac_id (d->e[i], 2) == id)
            return d->e[i];
    return NULL;
}

/* A group by number or name, as in -g. */
static ac_entry *
ac_find_group (const char *word)
{
    unsigned long gid;
    if (ac_number (word, &gid))
        return ac_find_id (AC_GROUP, gid);
    return ac_find (AC_GROUP, word);
}

/* ---- reading and replacing the files ---- */

static int
ac_present (int which)
{
    if (!ac_db[which].path)
        ac_db[which].path = ac_path (ac_db[which].name);
    return access (ac_db[which].path, F_OK) == 0;
}

/* 0, or -1 when the file is there and cannot be read. A file that is not
   there is empty. */
static int
ac_read (int which)
{
    ac_file *d = &ac_db[which];
    ac_present (which);
    int fd = open (d->path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        d->open = errno == ENOENT;
        return d->open ? 0 : -1;
    }
    FILE *in = fdopen (fd, "r");
    if (!in || fstat (fd, &d->st) < 0 || !S_ISREG (d->st.st_mode)) {
        close (fd);
        return -1;
    }
    char *line = NULL;
    size_t size = 0;
    for (ssize_t n; (n = getline (&line, &size, in)) >= 0;) {
        d->no_newline = line[n - 1] != '\n';
        if (!d->no_newline)
            line[--n] = 0;
        ac_entry *e = ac_insert (d, d->n);
        if (!(e->text = malloc ((size_t) n + 1)))
            ac_die (1, "%s", strerror (ENOMEM));
        memcpy (e->text, line, (size_t) n + 1);
        e->length = (size_t) n;
        ac_parse (which, e);
    }
    int bad = ferror (in);
    free (line);
    fclose (in);
    d->exists = 1;
    d->open = !bad;
    return bad ? -1 : 0;
}

static void
ac_open (int which)
{
    if (ac_read (which) < 0)
        ac_die (ac_db[which].fail, "cannot open %s", ac_db[which].path);
}

/* Create PATH.lock holding our process number. A lock whose process has
   ended is taken over. */
static int
ac_lock_file (const char *path, char **lock)
{
    char *mine = ac_text ("%s.%ld", path, (long) getpid ()), *name = ac_text ("%s.lock", path);
    char text[32];
    int n = snprintf (text, sizeof text, "%ld", (long) getpid ()), done = 0;
    int fd = open (mine, O_CREAT | O_TRUNC | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        int saved = errno;
        ac_say ("%s: %s", mine, strerror (saved));
        errno = saved;
        return 0;
    }
    /* The null byte belongs to it, as other programs write it. */
    int written = write (fd, text, (size_t) n + 1) == n + 1;
    if (close (fd) < 0 || !written) {
        ac_say ("%s: %s", mine, strerror (errno));
        unlink (mine);
        return 0;
    }
    for (int tries = 0; tries < 3 && !done; tries++) {
        if (link (mine, name) == 0) {
            *lock = name;
            done = 1;
            break;
        }
        int error = errno;
        if (error != EEXIST) {
            ac_say ("%s: %s", name, strerror (error));
            errno = error;
            break;
        }
        char held[32] = "", *end;
        fd = open (name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) {
            if (errno == ENOENT)
                continue;
            ac_say ("%s: %s", name, strerror (errno));
            break;
        }
        ssize_t got = read (fd, held, sizeof held - 1);
        close (fd);
        held[got > 0 ? got : 0] = 0;
        errno = EEXIST;
        if (got <= 0) {
            ac_say ("existing lock file %s without a PID", name);
            break;
        }
        long pid = strtol (held, &end, 10);
        if (end == held || *end || pid <= 0 || pid > INT_MAX) {
            ac_say ("existing lock file %s with an invalid PID '%s'", name, held);
            errno = EINVAL;
            break;
        }
        if (kill ((pid_t) pid, 0) == 0 || errno != ESRCH) {
            ac_say ("lock %s already used by PID %ld", name, pid);
            errno = EEXIST;
            break;
        }
        if (unlink (name) < 0 && errno != ENOENT) {
            ac_say ("cannot get lock %s: %s", name, strerror (errno));
            break;
        }
    }
    int saved = errno;
    unlink (mine);
    errno = saved;
    return done;
}

/* What everyone who changes the accounts holds: the lock of lckpwdf(3), and
   the lock of the directory that the passwd of bash-os takes. */
static int
ac_lock_all (const char *path)
{
    static int held;
    struct flock whole = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    if (held)
        return 1;
    if (!ac_prefix) {
        if (geteuid ()) {
            ac_say ("Permission denied.");
            errno = EACCES;
            return 0;
        }
        int fd = open ("/etc/.pwd.lock", O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0)
            return 0;
        for (int tries = 0; fcntl (fd, F_SETLK, &whole) < 0; tries++) {
            if ((errno != EAGAIN && errno != EACCES && errno != EINTR) || tries == 150)
                return 0;
            nanosleep (&(struct timespec) { .tv_nsec = 100000000 }, NULL);
        }
    }
    char *slash = strrchr (path, '/'), *dir = slash ? ac_text ("%.*s", (int) (slash - path) + 1, path) : ".";
    int fd = open (dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (int tries = 0; fd >= 0 && flock (fd, LOCK_EX | LOCK_NB) < 0; tries++) {
        if ((errno != EWOULDBLOCK && errno != EINTR) || tries == 150)
            return 0;
        nanosleep (&(struct timespec) { .tv_nsec = 100000000 }, NULL);
    }
    held = 1;                   /* until this process ends */
    return 1;
}

static void
ac_lock (int which)
{
    ac_file *d = &ac_db[which];
    ac_present (which);
    if (!ac_lock_all (d->path) || !ac_lock_file (d->path, &d->lock))
        ac_die (d->fail, "cannot lock %s; try again later.", d->path);
}

/* Lock and read a file that is about to change. Without it, shadow, gshadow,
   subuid and subgid are not used: 0. */
static int
ac_take (int which)
{
    if (which != AC_PASSWD && which != AC_GROUP && !ac_present (which))
        return 0;
    ac_lock (which);
    ac_open (which);
    return 1;
}

static int
ac_copy_owner (int fd, const struct stat *st)
{
    return fchown (fd, st->st_uid, st->st_gid) == 0 && fchmod (fd, st->st_mode & 07777) == 0;
}

static FILE *
ac_create (const char *path, const struct stat *st)
{
    if (unlink (path) < 0 && errno != ENOENT)
        return NULL;
    int fd = open (path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return NULL;
    FILE *out = ac_copy_owner (fd, st) ? fdopen (fd, "w") : NULL;
    if (!out) {
        int saved = errno;
        close (fd);
        unlink (path);
        errno = saved;
    }
    return out;
}

static int
ac_finish (FILE *out)
{
    int bad = fflush (out) || ferror (out) || fsync (fileno (out)) < 0;
    return (fclose (out) == 0 && !bad) ? 0 : -1;
}

static int
ac_backup (const char *path, const struct stat *st)
{
    char *backup = ac_text ("%s-", path), buffer[65536];
    int in = open (path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    FILE *out = in < 0 ? NULL : ac_create (backup, st);
    if (!out)
        return -1;
    ssize_t n;
    while ((n = read (in, buffer, sizeof buffer)) > 0)
        fwrite (buffer, 1, (size_t) n, out);
    struct timespec times[2] = { st->st_atim, st->st_mtim };
    fflush (out);
    futimens (fileno (out), times);
    close (in);
    if (ac_finish (out) < 0 || n < 0) {
        unlink (backup);
        return -1;
    }
    return 0;
}

static int
ac_store (int which)
{
    ac_file *d = &ac_db[which];
    struct stat st = d->st;

    if (d->exists) {
        if (ac_backup (d->path, &st) < 0)
            return -1;
    } else {
        int secret = which == AC_SHADOW || which == AC_GSHADOW;
        ac_entry *g = NULL;
        if (secret) {
            if (!ac_db[AC_GROUP].open)
                ac_read (AC_GROUP);
            g = ac_find (AC_GROUP, "shadow");
        }
        st.st_mode = secret ? 0440 : 0644;
        st.st_uid = 0;
        st.st_gid = g ? (gid_t) ac_id (g, GR_GID) : 0;
    }
    for (size_t i = 0; i < d->n; i++)
        for (int k = 0; d->e[i]->changed && k < d->fields; k++)
            if (strpbrk (d->e[i]->f[k], "\n") || (strchr (d->e[i]->f[k], ':')
                                                  && (which != AC_GSHADOW || k != SG_MEMBERS)))
                return -1;
    char *new = ac_text ("%s+", d->path);
    FILE *out = ac_create (new, &st);
    if (!out)
        return -1;
    for (size_t i = 0; i < d->n; i++) {
        ac_entry *e = d->e[i];
        if (!e->changed)
            fwrite (e->text, 1, e->length, out);
        else
            for (int k = 0; k < d->fields; k++)
                fprintf (out, k ? ":%s" : "%s", e->f[k]);
        putc ('\n', out);
    }
    if (ac_finish (out) < 0 || rename (new, d->path) < 0) {
        int saved = errno;
        unlink (new);
        errno = saved;
        return -1;
    }
    char *slash = strrchr (d->path, '/');
    int dir = open (slash ? ac_text ("%.*s", (int) (slash - d->path) + 1, d->path) : ".",
                    O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir >= 0) {
        fsync (dir);
        close (dir);
    }
    d->dirty = 0;
    d->exists = 1;
    return 0;
}

/* Write what changed. No signal comes between two files. */
static void
ac_commit (void)
{
    sigset_t all, before;
    struct sigaction ignore = { .sa_handler = SIG_IGN };
    sigfillset (&all);
    sigprocmask (SIG_BLOCK, &all, &before);
    sigaction (SIGPIPE, &ignore, NULL);
    for (int i = 0; i < AC_FILES; i++)
        if (ac_db[i].dirty && ac_store (i) < 0)
            ac_die (ac_db[i].fail, "failure while writing changes to %s", ac_db[i].path);
    ac_unlock ();
    sigprocmask (SIG_SETMASK, &before, NULL);
}

/* ---- login.defs ---- */

typedef struct ac_setting { struct ac_setting *next; char *name, *value; } ac_setting;
static ac_setting *ac_settings;
static int ac_settings_read;

static const char ac_known[] =
    " CHFN_RESTRICT CONSOLE CONSOLE_GROUPS CREATE_HOME DEFAULT_HOME ENCRYPT_METHOD ENV_HZ ENV_PATH ENV_SUPATH"
    " ENV_TZ ENVIRON_FILE ERASECHAR FAIL_DELAY FAILLOG_ENAB FAKE_SHELL FORCE_SHADOW FTMP_FILE GID_MAX GID_MIN"
    " GRANT_AUX_GROUP_SUBIDS HMAC_CRYPTO_ALGO HOME_MODE HUSHLOGIN_FILE ISSUE_FILE KILLCHAR LASTLOG_ENAB"
    " LASTLOG_UID_MAX LOG_OK_LOGINS LOG_UNKFAIL_ENAB LOGIN_RETRIES LOGIN_STRING LOGIN_TIMEOUT MAIL_CHECK_ENAB"
    " MAIL_DIR MAIL_FILE MAX_MEMBERS_PER_GROUP MD5_CRYPT_ENAB MOTD_FILE NOLOGINS_FILE NONEXISTENT"
    " OBSCURE_CHECKS_ENAB PASS_ALWAYS_WARN PASS_CHANGE_TRIES PASS_MAX_DAYS PASS_MIN_DAYS PASS_WARN_AGE"
    " PORTTIME_CHECKS_ENAB PREVENT_NO_AUTH QUOTAS_ENAB SHA_CRYPT_MAX_ROUNDS SHA_CRYPT_MIN_ROUNDS SU_NAME"
    " SU_WHEEL_ONLY SUB_GID_COUNT SUB_GID_MAX SUB_GID_MIN SUB_UID_COUNT SUB_UID_MAX SUB_UID_MIN SULOG_FILE"
    " SYS_GID_MAX SYS_GID_MIN SYS_UID_MAX SYS_UID_MIN SYSLOG_SG_ENAB SYSLOG_SU_ENAB TCB_AUTH_GROUP TCB_SYMLINKS"
    " TTYGROUP TTYPERM TTYTYPE_FILE UID_MAX UID_MIN ULIMIT UMASK USE_TCB USERDEL_CMD USERGROUPS_ENAB"
    " YESCRYPT_COST_FACTOR ";

static int
ac_setting_known (const char *name)
{
    if (*name && !strchr (name, ' ') && strstr (ac_known, ac_text (" %s ", name)))
        return 1;
    fflush (stdout);
    fprintf (stderr, "configuration error - unknown item '%s' (notify administrator)\n", name);
    return 0;
}

static void
ac_setting_put (const char *name, const char *value)
{
    ac_setting *s;
    for (s = ac_settings; s; s = s->next)
        if (!strcmp (s->name, name))
            break;
    if (!s) {
        if (!(s = calloc (1, sizeof *s)))
            ac_die (1, "%s", strerror (ENOMEM));
        s->name = ac_text ("%s", name);
        s->next = ac_settings;
        ac_settings = s;
    }
    s->value = ac_text ("%s", value);
}

static void
ac_settings_load (void)
{
    if (ac_settings_read)
        return;
    ac_settings_read = 1;
    FILE *in = fopen (ac_path ("/etc/login.defs"), "re");
    char *line = NULL;
    size_t size = 0;
    while (in && getline (&line, &size, in) >= 0) {
        char *name = line + strspn (line, " \t"), *value = name + strcspn (name, " \t\n");
        if (*name == '#' || *name == '\n' || !*name)
            continue;
        if (*value)
            *value++ = 0;
        value += strspn (value, " \"\t");
        value[strcspn (value, "\"\n")] = 0;
        for (size_t n = strlen (value); n && isspace ((unsigned char) value[n - 1]);)
            value[--n] = 0;
        if (ac_setting_known (name))
            ac_setting_put (name, value);
    }
    free (line);
    if (in)
        fclose (in);
}

static const char *
ac_get (const char *name)
{
    ac_settings_load ();
    for (ac_setting *s = ac_settings; s; s = s->next)
        if (!strcmp (s->name, name))
            return s->value;
    return NULL;
}

static int
ac_get_yes (const char *name)
{
    const char *value = ac_get (name);
    return value && !strcasecmp (value, "yes");
}

static long
ac_get_number (const char *name, long otherwise)
{
    const char *value = ac_get (name);
    char *end;
    if (!value)
        return otherwise;
    errno = 0;
    long v = strtol (value, &end, 0);
    if (*value && !*end && !errno && v >= -1)
        return v;
    fflush (stdout);
    fprintf (stderr, "configuration error - cannot parse %s value: '%s'", name, value);
    return otherwise;
}

/* -K KEY=VALUE */
static void
ac_setting_option (const char *word)
{
    const char *eq = strchr (word, '=');
    if (!eq)
        ac_die (3, "-K requires KEY=VALUE");
    char *name = ac_text ("%.*s", (int) (eq - word), word);
    ac_settings_load ();
    if (!ac_setting_known (name))
        ac_exit (3);
    ac_setting_put (name, eq + 1);
}

/* ---- free numbers ---- */

/* A number for a new user (KIND "UID") or group ("GID"). A system account
   goes below the lowest one in use, any other above the highest. WISH is
   taken when it is free and in the range, which for a system account begins
   at 1. */
static int
ac_free_id (int which, int system, unsigned long wish, unsigned long *out)
{
    const char *kind = which == AC_PASSWD ? "UID" : "GID";
    ac_file *d = &ac_db[which];
    long min, max, low = ac_get_number (ac_text ("%s_MIN", kind), 1000);
    if (system) {
        min = ac_get_number (ac_text ("SYS_%s_MIN", kind), 101);
        max = ac_get_number (ac_text ("SYS_%s_MAX", kind), low - 1);
        if (min > max || min < 0) {
            ac_say ("Invalid configuration: SYS_%s_MIN (%ld), %s_MIN (%ld), SYS_%s_MAX (%ld)",
                    kind, min, kind, low, kind, max);
            return 0;
        }
    } else {
        min = low;
        max = ac_get_number (ac_text ("%s_MAX", kind), 60000);
        if (min > max || min < 0) {
            ac_say ("Invalid configuration: %s_MIN (%ld), %s_MAX (%ld)", kind, min, kind, max);
            return 0;
        }
    }
    if (wish != AC_NONE && wish >= (system ? 1 : (unsigned long) min) && wish <= (unsigned long) max
        && !ac_find_id (which, wish)) {
        *out = wish;
        return 1;
    }
    unsigned long first = (unsigned long) min, last = (unsigned long) max, id = system ? last : first;
    for (size_t i = 0; i < d->n; i++) {
        unsigned long used = d->e[i]->valid ? ac_id (d->e[i], 2) : AC_NONE;
        if (used < first || used > last)
            continue;
        if (system && used <= id)
            id = used - 1;              /* below FIRST at the end of the range */
        else if (!system && used >= id)
            id = used + 1;
    }
    if (id < first || id > last) {
        /* The range is used up to its end: look for a gap. */
        size_t span = (size_t) (last - first) + 1, k;
        unsigned char *used = calloc (span / 8 + 1, 1);
        if (!used)
            ac_die (1, "%s", strerror (ENOMEM));
        for (size_t i = 0; i < d->n; i++) {
            unsigned long u = d->e[i]->valid ? ac_id (d->e[i], 2) : AC_NONE;
            if (u >= first && u <= last)
                used[(u - first) / 8] |= (unsigned char) (1 << (u - first) % 8);
        }
        for (k = 0; k < span; k++) {
            size_t at = system ? span - 1 - k : k;
            if (!(used[at / 8] >> at % 8 & 1)) {
                id = first + at;
                break;
            }
        }
        free (used);
        if (k == span) {
            ac_say ("Can't get unique %s (no more available %ss)", kind, kind);
            return 0;
        }
    }
    *out = id;
    return 1;
}

/* ---- ranges of subordinate ids ---- */

static int
ac_range_order (const void *a, const void *b)
{
    unsigned long x = ac_id (*(ac_entry *const *) a, SU_START), y = ac_id (*(ac_entry *const *) b, SU_START);
    return x < y ? -1 : x > y;
}

static void
ac_range_add (int which, const char *user, unsigned long start, unsigned long count)
{
    ac_entry *e = ac_new (which);
    ac_set (which, e, SU_NAME, user);
    ac_set (which, e, SU_START, ac_text ("%lu", start));
    ac_set (which, e, SU_COUNT, ac_text ("%lu", count));
}

/* Whether all of FIRST to LAST belongs to USER. */
static int
ac_range_has (int which, const char *user, unsigned long first, unsigned long last)
{
    ac_file *d = &ac_db[which];
    for (size_t i = 0; i < d->n; i++) {
        ac_entry *e = d->e[i];
        if (!e->valid || strcmp (e->f[SU_NAME], user))
            continue;
        unsigned long start = ac_id (e, SU_START), count = ac_id (e, SU_COUNT);
        if (count && first >= start && first - start < count) {
            if (last - start < count)
                return 1;
            first = start + count;
            i = (size_t) -1;            /* the rest may be in any other one */
        }
    }
    return 0;
}

static void
ac_range_remove (int which, const char *user, unsigned long first, unsigned long last)
{
    ac_file *d = &ac_db[which];
    for (size_t i = 0; i < d->n; i++) {
        ac_entry *e = d->e[i];
        if (!e->valid || strcmp (e->f[SU_NAME], user) || !ac_id (e, SU_COUNT))
            continue;
        unsigned long start = ac_id (e, SU_START), end = start + ac_id (e, SU_COUNT) - 1;
        if (end < first || start > last)
            continue;
        if (start < first && end > last) {
            ac_set (which, e, SU_COUNT, ac_text ("%lu", first - start));
            ac_range_add (which, user, last + 1, end - last);
            return;
        }
        if (start >= first && end <= last) {
            ac_remove (which, e);
            i--;
        } else if (start < first)
            ac_set (which, e, SU_COUNT, ac_text ("%lu", first - start));
        else {
            ac_set (which, e, SU_START, ac_text ("%lu", last + 1));
            ac_set (which, e, SU_COUNT, ac_text ("%lu", end - last));
        }
    }
}

static void
ac_range_forget (int which, const char *user)
{
    ac_file *d = &ac_db[which];
    for (size_t i = 0; i < d->n; i++)
        if (d->e[i]->valid && !strcmp (d->e[i]->f[SU_NAME], user))
            ac_remove (which, d->e[i--]);
}

/* Give USER a range of the usual size unless there is one. */
static void
ac_range_new (int which, const char *user)
{
    const char *kind = which == AC_SUBUID ? "UID" : "GID";
    ac_file *d = &ac_db[which];
    long min = ac_get_number (ac_text ("SUB_%s_MIN", kind), 100000);
    long max = ac_get_number (ac_text ("SUB_%s_MAX", kind), 600100000);
    long count = ac_get_number (ac_text ("SUB_%s_COUNT", kind), 65536);
    if (ac_find (which, user))
        return;
    int wrong = min < 0 || max < 0 || count < 1 || min > max || count > max || min + count - 1 > max;
    if (wrong && !(min >= 0 && min <= max))
        ac_say ("Invalid configuration: SUB_%s_MIN (%ld), SUB_%s_MAX (%ld), SUB_%s_COUNT (%ld)",
                kind, min, kind, max, kind, count);
    else if (!wrong) {
        unsigned long low = (unsigned long) min;
        size_t n = 0;
        ac_entry **e = calloc (d->n + 1, sizeof *e);
        if (!e)
            ac_die (1, "%s", strerror (ENOMEM));
        for (size_t i = 0; i < d->n; i++)
            if (d->e[i]->valid && ac_id (d->e[i], SU_COUNT))
                e[n++] = d->e[i];
        qsort (e, n, sizeof *e, ac_range_order);
        for (size_t i = 0; i < n; i++) {
            unsigned long start = ac_id (e[i], SU_START), end = start + ac_id (e[i], SU_COUNT);
            if (start >= low && start - low >= (unsigned long) count)
                break;
            if (end > low)
                low = end;
        }
        if (low + (unsigned long) count - 1 <= (unsigned long) max) {
            ac_range_add (which, user, low, (unsigned long) count);
            return;
        }
        ac_say ("Can't get unique subordinate %s range", kind);
    } else
        ac_say ("Can't get unique subordinate %s range", kind);
    ac_die (d->fail, "can't create subordinate %s IDs", which == AC_SUBUID ? "user" : "group");
}

/* ---- names, dates, shells ---- */

/* Letters, digits, "_", "." and "-", at the end also "$"; not only digits,
   and not one that an option or a directory could be. */
static int
ac_good_name (const char *name, size_t max)
{
    size_t n = strlen (name), digits = strspn (name, "0123456789");
    if (!n || n > max || digits == n || *name == '-' || !strcmp (name, ".") || !strcmp (name, ".."))
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!((name[i] >= 'a' && name[i] <= 'z') || (name[i] >= 'A' && name[i] <= 'Z')
              || (name[i] >= '0' && name[i] <= '9') || strchr ("_.-", name[i]) || (name[i] == '$' && i && i == n - 1)))
            return 0;
    return 1;
}
#define AC_USER_MAX 255
#define AC_GROUP_MAX 32

/* A field of /etc/passwd that TEXT can be. */
static int
ac_good_field (const char *text)
{
    return !strpbrk (text, ":\n");
}

/* "", a count of days, or a date: days since 1970, -1 for none, -2 wrong. */
static long
ac_date (const char *text)
{
    struct timespec now;
    time_t t;
    long ns = 0, days;
    int y, m, d, used = 0;
    char *end;
    if (!*text || !strcmp (text, "-1"))
        return -1;
    if (text[strspn (text, "0123456789")] == 0) {
        errno = 0;
        days = strtol (text, &end, 10);
        return errno ? -2 : days;
    }
    if (isdigit ((unsigned char) *text) && sscanf (text, "%4d-%2d-%2d%n", &y, &m, &d, &used) == 3 && !text[used]) {
        struct tm tm = { .tm_year = y - 1900, .tm_mon = m - 1, .tm_mday = d };
        return (long) (timegm (&tm) / 86400);
    }
    if (*text == '@' || !text[1])
        return -2;                      /* no seconds, no zone of one letter */
    clock_gettime (CLOCK_REALTIME, &now);
    if (bd_parse_date_nc (text, &now, &t, &ns, 0) < 0)
        return -2;
    return (long) (t / 86400);
}

/* ---- passwords ---- */

static const char *const ac_methods[] = { "NONE", "DES", "MD5", "SHA256", "SHA512", "YESCRYPT", NULL };

static int
ac_method_known (const char *name)
{
    for (int i = 0; ac_methods[i]; i++)
        if (!strcmp (ac_methods[i], name))
            return 1;
    return 0;
}

static void
ac_random (void *to, size_t n)
{
    for (unsigned char *p = to; n;) {
        ssize_t got = getrandom (p, n, 0);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            ac_die (1, "getrandom: %s", strerror (errno));
        p += got;
        n -= (size_t) got;
    }
}

/* How crypt(3) is asked for METHOD. ROUNDS 0 means the usual number. */
static void
ac_salt (const char *method, long rounds, char *out, size_t size)
{
    static const char digits[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    unsigned char raw[22];
    char salt[23];
    int sha = !strncmp (method, "SHA", 3);
    int n = !strcmp (method, "DES") ? 2 : !strcmp (method, "MD5") ? 8 : sha ? 16 : 22;
    ac_random (raw, sizeof raw);
    for (int i = 0; i < n; i++)
        salt[i] = digits[raw[i] & 63];
    salt[n] = 0;
    if (sha) {
        char count[40] = "";
        if (!rounds) {
            long low = ac_get_number ("SHA_CRYPT_MIN_ROUNDS", -1), high = ac_get_number ("SHA_CRYPT_MAX_ROUNDS", -1);
            rounds = low < 0 && high < 0 ? 5000 : low > high ? low : high;
        }
        rounds = rounds < 1000 ? 1000 : rounds > 999999999 ? 999999999 : rounds;
        if (rounds != 5000)
            snprintf (count, sizeof count, "rounds=%ld$", rounds);
        snprintf (out, size, "$%c$%s%s", !strcmp (method, "SHA256") ? '5' : '6', count, salt);
    } else if (!strcmp (method, "YESCRYPT")) {
        if (!rounds)
            rounds = ac_get_number ("YESCRYPT_COST_FACTOR", 5);
        rounds = rounds < 1 ? 1 : rounds > 11 ? 11 : rounds;
        /* The last digit of 16 bytes holds two bits. */
        salt[21] = digits[raw[21] & 3];
        /* Cost factors 1 and 2 have blocks of a quarter of the size. */
        snprintf (out, size, rounds < 3 ? "$y$j%c5$%s" : "$y$j%cT$%s", digits[rounds < 3 ? rounds + 9 : rounds + 6], salt);
    } else
        snprintf (out, size, !strcmp (method, "MD5") ? "$1$%s" : "%s", salt);
}

/* The hash of PASSWORD, or NULL when this C library does not know METHOD. */
static char *
ac_crypt (const char *password, const char *method, long rounds)
{
    char salt[80];
    if (!strcmp (method, "NONE"))
        return ac_text ("%s", password);
    ac_salt (method, rounds, salt, sizeof salt);
    struct crypt_data *data = calloc (1, sizeof *data);
    char *hash = data ? crypt_r (password, salt, data) : NULL, *copy = NULL;
    /* A library that does not know "$y$" may take it for the salt of DES. */
    size_t head = *salt == '$' ? strcspn (salt + 1, "$") + 2 : 2;
    if (hash && *hash != '*' && !strncmp (hash, salt, head))
        copy = ac_text ("%s", hash);
    if (data) {
        explicit_bzero (data, sizeof *data);
        free (data);
    }
    return copy;
}

/* The same kind of hash as the passwd of bash-os makes. */
static char *
ac_argon2 (const char *password)
{
    enum { MEMORY = 19456, PASSES = 2 };
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    unsigned char bytes[2][32];
    char text[2][45];
    void *work = malloc ((size_t) MEMORY * 1024);
    if (!work)
        ac_die (1, "%s", strerror (ENOMEM));
    ac_random (bytes[0], 16);
    crypto_argon2 (bytes[1], 32, work,
                   (crypto_argon2_config) { .algorithm = CRYPTO_ARGON2_ID, .nb_blocks = MEMORY,
                                            .nb_passes = PASSES, .nb_lanes = 1 },
                   (crypto_argon2_inputs) { .pass = (const uint8_t *) password, .salt = bytes[0],
                                            .pass_size = (uint32_t) strlen (password), .salt_size = 16 },
                   crypto_argon2_no_extras);
    crypto_wipe (work, (size_t) MEMORY * 1024);
    free (work);
    for (int k = 0; k < 2; k++) {
        size_t size = k ? 32 : 16, at = 0;
        uint32_t bits = 0;
        int have = 0;
        for (size_t i = 0; i < size; i++) {
            bits = bits << 8 | bytes[k][i];
            for (have += 8; have >= 6;)
                text[k][at++] = digits[bits >> (have -= 6) & 63];
        }
        if (have)
            text[k][at++] = digits[bits << (6 - have) & 63];
        text[k][at] = 0;
    }
    return ac_text ("$argon2id$v=19$m=%d,t=%d,p=1$%s$%s", MEMORY, PASSES, text[0], text[1]);
}

/* A hash of the kind that login.defs names. Without a name there it is the
   one that the logins of bash-os check; a kind that this C library does not
   know becomes SHA512, which every one knows. */
static char *
ac_hash (const char *password)
{
    const char *method = ac_get ("ENCRYPT_METHOD");
    char *hash;
    if (!method || !strcasecmp (method, "ARGON2ID"))
        return ac_argon2 (password);
    if (ac_method_known (method) && strcmp (method, "NONE") && (hash = ac_crypt (password, method, 0)))
        return hash;
    if (!(hash = ac_crypt (password, "SHA512", 0)))
        ac_die (1, "crypt: %s", strerror (errno));
    return hash;
}

/* Fill the fields of a new shadow entry from login.defs. */
static ac_entry *
ac_new_shadow (const char *name, const char *password, int aging)
{
    ac_entry *e = ac_new (AC_SHADOW);
    ac_set (AC_SHADOW, e, SP_NAME, name);
    ac_set (AC_SHADOW, e, SP_PASS, password);
    ac_set_number (AC_SHADOW, e, SP_LAST, ac_today ());
    if (aging) {
        ac_set_number (AC_SHADOW, e, SP_MIN, ac_get_number ("PASS_MIN_DAYS", -1));
        ac_set_number (AC_SHADOW, e, SP_MAX, ac_get_number ("PASS_MAX_DAYS", -1));
        ac_set_number (AC_SHADOW, e, SP_WARN, ac_get_number ("PASS_WARN_AGE", -1));
    }
    return e;
}

#endif
