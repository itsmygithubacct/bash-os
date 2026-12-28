/* SPDX-License-Identifier: MIT */
/* Local BSD queues. Paths from job files are always single components
   relative to an open spool. Never use a recorded PID as authority. */
#ifndef BOS_LP_PRINTCAP_H
#define BOS_LP_PRINTCAP_H
#include <dirent.h>
#include <fcntl.h>
#include <pwd.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <time.h>
#include "lpr-spool.h"

typedef struct {
    const char *name, *path, *lock, *status;
    int private, fd;
} lp_printer;

typedef struct {
    char file[256], owner[256];
    struct timespec time;
    off_t size;
    int active;
} lp_job;

static inline int lp_start_daemon (lp_printer *q, const char *prog)
{
    if (q->private) return 0;
    struct sockaddr_un addr = { .sun_family = AF_UNIX, .sun_path = "/dev/printer" };
    int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || connect (fd, (struct sockaddr *)&addr, sizeof addr)) {
        fprintf (stderr, "%s: connect: %s\nIs lpd daemon running?\n", prog, strerror (errno));
        if (fd >= 0) close (fd);
        return 0;
    }
    struct timeval tv = { 5, 0 };
    setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char reply;
    int ok = dprintf (fd, "\001%s\n", q->name) > 0 && read (fd, &reply, 1) == 1 && !reply;
    close (fd);
    return ok;
}

static inline int lp_component (const char *s)
{
    return *s && !strchr (s, '/') && strcmp (s, ".") && strcmp (s, "..");
}

static inline int lp_open (lp_printer *q, const char *file, int flags)
{
    if (!lp_component (file)) { errno = EINVAL; return -1; }
    int fd = openat (q->fd, file, flags | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0660);
    struct stat st;
    if (fd >= 0 && (fstat (fd, &st) || !S_ISREG (st.st_mode) ||
                    ((flags & O_ACCMODE) != O_RDONLY && st.st_nlink != 1))) {
        close (fd);
        errno = EINVAL;
        return -1;
    }
    return fd;
}

static inline FILE *lp_read (lp_printer *q, const char *file)
{
    int fd = lp_open (q, file, O_RDONLY);
    if (fd < 0) return NULL;
    FILE *fp = fdopen (fd, "r");
    if (!fp) close (fd);
    return fp;
}

static inline const char *lp_user (void)
{
    struct passwd *pw = getpwuid (getuid ());
    return pw ? pw->pw_name : "";
}

static inline int lp_job_cmp (const void *a, const void *b)
{
    const lp_job *x = a, *y = b;
    if (x->time.tv_sec != y->time.tv_sec)
        return x->time.tv_sec < y->time.tv_sec ? -1 : 1;
    return (x->time.tv_nsec > y->time.tv_nsec) - (x->time.tv_nsec < y->time.tv_nsec);
}

static inline int lp_jobs (lp_printer *q, lp_job **jobs, int sort)
{
    *jobs = NULL;
    int fd = openat (q->fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    DIR *d = fdopendir (fd);
    if (!d) { close (fd); return -1; }
    int n = 0, cap = 0;
    struct dirent *e;
    while ((e = readdir (d))) {
        char *file = e->d_name, id[BLPR_ID_LEN + 1];
        if (q->private ? (strlen (file) != BLPR_ID_LEN + 4 || !blpr_valid_id (file, id))
                       : strncmp (file, "cf", 2) != 0) continue;
        struct stat st;
        if (fstatat (fd, file, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG (st.st_mode)) continue;
        if (n == cap) {
            if (cap >= 131072) { n = -1; break; }
            cap = cap ? cap * 2 : 16;
            lp_job *more = realloc (*jobs, cap * sizeof **jobs);
            if (!more) { n = -1; break; }
            *jobs = more;
        }
        lp_job *j = &(*jobs)[n++];
        *j = (lp_job){ .time = st.st_mtim, .size = st.st_size };
        snprintf (j->file, sizeof j->file, "%s", file);
        if (q->private) {
            snprintf (j->owner, sizeof j->owner, "%s", lp_user ());
            j->active = blpr_live (fd, id);
        } else {
            FILE *f = lp_read (q, file);
            if (!f) continue;
            char line[8192];
            while (fgets (line, sizeof line, f))
                if (*line == 'P') {
                    line[strcspn (line, "\n")] = 0;
                    snprintf (j->owner, sizeof j->owner, "%.255s", line + 1);
                    break;
                }
            fclose (f);
        }
    }
    closedir (d);
    if (sort && n > 1) qsort (*jobs, n, sizeof **jobs, lp_job_cmp);
    return n;
}

static inline mode_t lp_lock (lp_printer *q, int *busy, char *current)
{
    *busy = 0;
    struct stat st;
    if (fstatat (q->fd, q->lock, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG (st.st_mode)) return 0;
    FILE *f = lp_read (q, q->lock);
    if (f) {
        *busy = flock (fileno (f), LOCK_SH | LOCK_NB) < 0 && errno == EWOULDBLOCK;
        char line[256];
        if (*busy && current && fgets (line, sizeof line, f) && fgets (line, sizeof line, f)) {
            line[strcspn (line, "\n")] = 0;
            strcpy (current, line);
        }
        fclose (f);
    }
    return st.st_mode;
}

/* The lock text is untrusted. Pin the process, compare its executable
   with the installed daemon, then require its exclusive flock on this
   queue's lock inode. Fail closed on systems without pidfds or procfs. */
static inline pid_t lp_abort_daemon (lp_printer *q)
{
#if defined (SYS_pidfd_open) && defined (SYS_pidfd_send_signal)
    if (q->private) return -1;
    FILE *lock = lp_read (q, q->lock);
    if (!lock) return -1;
    struct stat info, daemon, exe;
    char buf[512];
    long pid = fgets (buf, sizeof buf, lock) ? strtol (buf, NULL, 10) : -1;
    int valid = !fstat (fileno (lock), &info) && pid > 1 && pid <= 0x7fffffff;
    fclose (lock);
    if (!valid) return -1;
    int fd = syscall (SYS_pidfd_open, (pid_t)pid, 0);
    if (fd < 0) return -1;
    snprintf (buf, sizeof buf, "/proc/%ld/exe", pid);
    pid_t result = -1;
    if (!stat (buf, &exe) && !stat ("/usr/sbin/lpd", &daemon) &&
        exe.st_dev == daemon.st_dev && exe.st_ino == daemon.st_ino) {
        FILE *locks = fopen ("/proc/locks", "r");
        if (locks) {
            while (fgets (buf, sizeof buf, locks)) {
                unsigned maj, min;
                unsigned long long ino;
                long owner;
                if (sscanf (buf, "%*s FLOCK ADVISORY WRITE %ld %x:%x:%llu",
                            &owner, &maj, &min, &ino) == 4 &&
                    owner == pid && ino == info.st_ino && makedev (maj, min) == info.st_dev) {
                    if (!syscall (SYS_pidfd_send_signal, fd, SIGINT, NULL, 0))
                        result = pid;
                    break;
                }
            }
            fclose (locks);
        }
    }
    close (fd);
    return result;
#else
    return -1;
#endif
}

static inline void lp_show_status (lp_printer *q)
{
    FILE *f = lp_read (q, q->status);
    if (!f) { putchar ('\n'); return; }
    char line[4096];
    while (fgets (line, sizeof line, f)) fputs (line, stdout);
    fclose (f);
}

typedef int (*lp_action) (lp_printer *, void *);

static inline int lp_visit (lp_printer *q, lp_action action, void *arg)
{
    if (q->private) {
        struct stat st;
        if (!lstat (q->path, &st) || errno != ENOENT) {
            q->fd = blpr_open_spool (q->path, 0);
            if (q->fd < 0) return 1;
        }
    } else q->fd = open (q->path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int rc = action (q, arg);
    if (q->fd >= 0) close (q->fd);
    return rc;
}

/* A null name enumerates the database. Keep capability strings alive only
   during the callback, including across continued printcap lines. */
static inline int lp_each (const char *name, lp_action action, void *arg)
{
    const char *root = get_string_value ("BASHLPR_SPOOL");
    if (root && *root) {
        if (name && strcmp (name, "lp")) return -1;
        lp_printer q = { "lp", root, "lock", "status", 1, -1 };
        return lp_visit (&q, action, arg);
    }
    FILE *db = fopen ("/etc/printcap", "r");
    if (!db) return name ? -2 : 0;
    int rc = name ? -1 : 0;
    char buf[16384];
    while (fgets (buf, sizeof buf, db)) {
        char *s = buf + strspn (buf, " \t");
        if (*s == '#' || *s == '\n') continue;
        size_t n = strcspn (buf, "\n");
        while (n && buf[n-1] == '\\' && fgets (buf+n-1, sizeof buf-n+1, db))
            n = strcspn (buf, "\n");
        if (!buf[n] && !feof (db)) {
            int c;
            while ((c = getc (db)) != EOF && c != '\n') {}
            continue;
        }
        buf[n] = 0;
        char *aliases = strsep (&s, ":");
        if (!s || !*aliases) continue;
        char *first = aliases, *alias;
        while ((alias = strsep (&aliases, "|")) && name && strcmp (alias, name)) {}
        if (!alias) continue;
        lp_printer q = { name ? name : first, "/var/spool/lpd", "lock", "status", 0, -1 };
        char *field;
        while ((field = strsep (&s, ":"))) {
            field += strspn (field, " \t");
            if (!strncmp (field, "sd=", 3)) q.path = field+3;
            if (!strncmp (field, "lo=", 3) && lp_component (field+3)) q.lock = field+3;
            if (!strncmp (field, "st=", 3) && lp_component (field+3)) q.status = field+3;
        }
        rc = lp_visit (&q, action, arg);
        if (name || rc) break;
    }
    fclose (db);
    return rc;
}
#endif
