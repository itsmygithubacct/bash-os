/* SPDX-License-Identifier: MIT */
/* The server side of SFTP version 3 with the extensions that OpenSSH describes
   in its PROTOCOL file. It reads requests from standard input and answers on
   standard output with the rights of the process, for sftp-server and for the
   internal-sftp of sshd. It runs in a process of its own and ends it. */
#ifndef BASHOS_SFTP_SERVER_H
#define BASHOS_SFTP_SERVER_H

#include <dirent.h>
#include <fcntl.h>
#include <getopt.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/statvfs.h>
#include <syslog.h>
#include <time.h>
#include "sftp-wire.h"
#include "ssh-user.h"

/* ---- the log ---- */

enum { SV_QUIET = -1, SV_FATAL, SV_ERROR, SV_INFO, SV_VERBOSE, SV_DEBUG1, SV_DEBUG2, SV_DEBUG3 };

static struct {
    const char *name;                   /* for the system log */
    int level, facility, to_stderr, read_only;
    char *denied, *allowed;             /* lists of requests, or NULL */
    char *user, *home, *client;
    const char *from;                   /* in place of SSH_CONNECTION, from sshd */
    unsigned version;
} sv = { "sftp-server", SV_ERROR, LOG_AUTH, 0, 0, NULL, NULL, NULL, NULL, "UNKNOWN", NULL, 0 };

static void sv_log (int level, const char *format, ...) __attribute__ ((format (printf, 2, 3)));
static void
sv_log (int level, const char *format, ...)
{
    static const char *const marks[] = { "fatal: ", "error: ", "", "", "debug1: ", "debug2: ", "debug3: " };
    static const int priorities[] = { LOG_CRIT, LOG_ERR, LOG_INFO, LOG_INFO, LOG_DEBUG, LOG_DEBUG, LOG_DEBUG };
    char *text = NULL, *safe;
    va_list args;
    if (level > sv.level)
        return;
    va_start (args, format);
    if (vasprintf (&text, format, args) >= 0) {
        safe = sf_safe (text, 1);
        if (sv.to_stderr)
            dprintf (2, "%s%s\r\n", level > SV_INFO ? marks[level] : "", safe);
        else {
            openlog (sv.name, LOG_PID, sv.facility);
            syslog (priorities[level], "%s%.500s", marks[level], safe);
            closelog ();
        }
        free (safe);
    }
    va_end (args);
    free (text);
}

static const struct { const char *name; int value; } sv_levels[] = {
    { "QUIET", SV_QUIET }, { "FATAL", SV_FATAL }, { "ERROR", SV_ERROR }, { "INFO", SV_INFO }, { "VERBOSE", SV_VERBOSE },
    { "DEBUG", SV_DEBUG1 }, { "DEBUG1", SV_DEBUG1 }, { "DEBUG2", SV_DEBUG2 }, { "DEBUG3", SV_DEBUG3 }, { NULL, 0 }
}, sv_facilities[] = {
    { "DAEMON", LOG_DAEMON }, { "USER", LOG_USER }, { "AUTH", LOG_AUTH }, { "AUTHPRIV", LOG_AUTHPRIV },
    { "LOCAL0", LOG_LOCAL0 }, { "LOCAL1", LOG_LOCAL1 }, { "LOCAL2", LOG_LOCAL2 }, { "LOCAL3", LOG_LOCAL3 },
    { "LOCAL4", LOG_LOCAL4 }, { "LOCAL5", LOG_LOCAL5 }, { "LOCAL6", LOG_LOCAL6 }, { "LOCAL7", LOG_LOCAL7 }, { NULL, 0 }
};

/* ---- open files and folders ---- */

struct sv_handle {
    int fd, flags, used;
    DIR *dir;
    char *name;
    uint64_t got, put;
    int next;                           /* the free one that is taken after this one */
};

static struct sv_handle *sv_handles;
static int sv_n_handles, sv_free = -1;

static int
sv_handle_new (const char *name, int fd, int flags, DIR *dir)
{
    int i = sv_free;
    if (i >= 0)
        sv_free = sv_handles[i].next;
    else {
        sv_handles = xrealloc (sv_handles, (sv_n_handles + 1) * sizeof *sv_handles);
        i = sv_n_handles++;
    }
    sv_handles[i] = (struct sv_handle) { .fd = fd, .flags = flags, .used = 1, .dir = dir, .name = savestring (name) };
    return i;
}

/* Close handle I, or return the error. HOW is for the log. */
static int
sv_handle_close (int i, const char *how)
{
    struct sv_handle *h = i >= 0 ? &sv_handles[i] : NULL;
    int rc;
    if (h && !h->dir)
        sv_log (SV_INFO, "%sclose \"%s\" bytes read %llu written %llu", how, h->name,
                (unsigned long long) h->got, (unsigned long long) h->put);
    else
        sv_log (SV_INFO, "%sclosedir \"%s\"", how, h ? h->name : "(null)");
    if (!h) {
        errno = ENOENT;
        return -1;
    }
    rc = h->dir ? closedir (h->dir) : close (h->fd);
    int e = errno;
    free (h->name);
    h->used = 0;
    h->next = sv_free;
    sv_free = i;
    errno = e;
    return rc;
}

static struct sf_buf sv_out;           /* answers; what is before .at is sent */

/* Send what can be sent now. Returns -1 when nobody takes it. */
static int
sv_flush (void)
{
    ssize_t w = write (1, sv_out.p + sv_out.at, sv_out.n - sv_out.at);
    if (w < 0 && errno != EINTR && errno != EAGAIN)
        return -1;
    if (w > 0)
        sv_out.at += w;
    if (sv_out.at == sv_out.n)
        sv_out.at = sv_out.n = 0;
    return 0;
}

static void sv_exit (int status) __attribute__ ((noreturn));
static void
sv_exit (int status)
{
    struct pollfd ready = { 1, POLLOUT, 0 };
    while (sv_out.n && poll (&ready, 1, 0) > 0 && sv_flush () == 0)
        ;
    for (int i = 0; i < sv_n_handles; i++)
        if (sv_handles[i].used)
            sv_handle_close (i, "forced ");
    if (sv.user)
        sv_log (SV_INFO, "session closed for local user %s from [%s]", sv.user, sv.client);
    _exit (status);
}

/* ---- requests ---- */

struct sv_request;
struct sv_kind {
    const char *name, *extension, *version;
    int type, writes;
    const char *part;                   /* what the log calls it when it is damaged */
    void (*run) (struct sv_request *);
};

static struct sv_request {
    unsigned id;
    const char *part;
    struct sf_buf *b;
} sv_now;

static void
sf_cut (int wrong)
{
    sv_log (SV_ERROR, "%s: %s", sv_now.part, wrong ? "invalid format" : "incomplete message");
    sv_exit (255);
}

/* A name may not have a NUL in it, but may end in one. */
static char *
sv_text (struct sf_buf *b)
{
    size_t n;
    const unsigned char *p = sf_get_data (b, &n);
    if (n && memchr (p, 0, n - 1))
        sf_cut (1);
    char *text = xmalloc (n + 1);
    memcpy (text, p, n);
    text[n] = 0;
    return text;
}

/* The handle in the request, or -1. */
static int
sv_take_handle (struct sf_buf *b)
{
    size_t n;
    const unsigned char *p = sf_get_data (b, &n);
    unsigned i = n == 4 ? (unsigned) p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3] : ~0u;
    return i < (unsigned) sv_n_handles && sv_handles[i].used ? (int) i : -1;
}

static int
sv_file (int i)
{
    return i >= 0 && !sv_handles[i].dir;
}

static const char *
sv_name (int i)
{
    return i >= 0 ? sv_handles[i].name : "(null)";
}

/* ---- answers ---- */

static void
sv_send (struct sf_buf *b)
{
    sf_put_data (&sv_out, b->p, b->n);
    free (b->p);
}

static struct sf_buf
sv_begin (int type)
{
    struct sf_buf b = { 0 };
    sf_put_number (&b, type, 1);
    sf_put_number (&b, sv_now.id, 4);
    return b;
}

static int
sv_code (int error)
{
    switch (error) {
    case 0:
        return SF_OK;
    case ENOENT: case ENOTDIR: case EBADF: case ELOOP:
        return SF_NO_FILE;
    case EPERM: case EACCES: case EFAULT:
        return SF_DENIED;
    case ENAMETOOLONG: case EINVAL:
        return SF_BAD_MESSAGE;
    case ENOSYS:
        return SF_UNSUPPORTED;
    default:
        return SF_FAILURE;
    }
}

static void
sv_status_text (int code, const char *text)
{
    static const char *const texts[] = { "Success", "End of file", "No such file", "Permission denied", "Failure", "Bad message",
                                         "No connection", "Connection lost", "Operation unsupported" };
    sv_log (SV_DEBUG3, "request %u: sent status %u", sv_now.id, code);
    if (sv.level > SV_VERBOSE || (code != SF_OK && code != SF_EOF))
        sv_log (SV_INFO, "sent status %s", texts[code]);
    struct sf_buf b = sv_begin (SF_STATUS);
    sf_put_number (&b, code, 4);
    sf_put_text (&b, text ? text : texts[code]);
    sf_put_text (&b, "");
    sv_send (&b);
}

static void
sv_status (int code)
{
    sv_status_text (code, NULL);
}

/* The answer to something that returned RC and maybe set errno. */
static void
sv_result (int rc)
{
    sv_status (rc < 0 ? sv_code (errno) : SF_OK);
}

static void
sv_send_attr (const struct stat *st)
{
    struct sf_attr a = sf_attr_of (st);
    sv_log (SV_DEBUG1, "request %u: sent attrib have 0x%x", sv_now.id, a.flags);
    struct sf_buf b = sv_begin (SF_ATTRS);
    sf_put_attr (&b, &a);
    sv_send (&b);
}

static void
sv_send_handle (int i)
{
    sv_log (SV_DEBUG1, "request %u: sent handle %d", sv_now.id, i);
    struct sf_buf b = sv_begin (SF_HANDLE);
    sf_put_number (&b, 4, 4);
    sf_put_number (&b, i, 4);
    sv_send (&b);
}

/* One name and nothing else about it. */
static void
sv_send_name (const char *name)
{
    struct sf_attr none = { 0 };
    sv_log (SV_DEBUG1, "request %u: sent names count 1", sv_now.id);
    struct sf_buf b = sv_begin (SF_NAME);
    sf_put_number (&b, 1, 4);
    sf_put_text (&b, name);
    sf_put_text (&b, name);
    sf_put_attr (&b, &none);
    sv_send (&b);
}

/* ---- files ---- */

static void
sv_open (struct sv_request *r)
{
    char *name = sv_text (r->b), how[64] = "";
    unsigned flags = sf_get_number (r->b, 4);
    sv_log (SV_DEBUG3, "request %u: open flags %u", r->id, flags);
    struct sf_attr a = sf_get_attr (r->b);
    static const struct { int flag, open; const char *name; } known[] = {
        { SF_FOR_READ, 0, "READ" }, { SF_FOR_WRITE, 0, "WRITE" }, { SF_APPEND, O_APPEND, "APPEND" }, { SF_CREATE, O_CREAT, "CREATE" },
        { SF_TRUNCATE, O_TRUNC, "TRUNCATE" }, { SF_EXCLUSIVE, O_EXCL, "EXCL" } };
    int to = (flags & 3) == 3 ? O_RDWR : flags & SF_FOR_WRITE ? O_WRONLY : O_RDONLY;
    int mode = a.flags & SF_HAS_MODE ? a.mode : 0666;
    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        if (flags & known[i].flag) {
            to |= known[i].open;
            sprintf (how + strlen (how), "%s%s", *how ? "," : "", known[i].name);
        }
    sv_log (SV_INFO, "open \"%s\" flags %s mode 0%o", name, how, mode);
    if (sv.read_only && ((to & O_ACCMODE) != O_RDONLY || to & (O_CREAT | O_TRUNC))) {
        sv_log (SV_VERBOSE, "Refusing open request in read-only mode");
        sv_status (SF_DENIED);
    } else {
        int fd = open (name, to | O_CLOEXEC, mode);
        if (fd < 0)
            sv_result (-1);
        else
            sv_send_handle (sv_handle_new (name, fd, to, NULL));
    }
    free (name);
}

static void
sv_close (struct sv_request *r)
{
    int i = sv_take_handle (r->b);
    sv_log (SV_DEBUG3, "request %u: close handle %u", r->id, (unsigned) i);
    sv_result (sv_handle_close (i, ""));
}

static void
sv_read (struct sv_request *r)
{
    int i = sv_take_handle (r->b);
    uint64_t at = sf_get_number (r->b, 8);
    size_t n = sf_get_number (r->b, 4), most = SF_MOST - 1024;
    sv_log (SV_DEBUG1, "request %u: read \"%s\" (handle %d) off %llu len %zu", r->id, sv_name (i), i, (unsigned long long) at, n);
    if (!sv_file (i)) {
        sv_status (SF_FAILURE);
        return;
    }
    struct sv_handle *h = &sv_handles[i];
    if (n > most) {
        sv_log (SV_DEBUG2, "read change len %zu to %zu", n, most);
        n = most;
    }
    if (lseek (h->fd, at, SEEK_SET) < 0) {
        int e = errno;
        sv_log (SV_ERROR, "process_read: seek \"%.100s\": %s", h->name, strerror (e));
        sv_status (sv_code (e));
        return;
    }
    /* The data goes straight to its place in the answer. */
    size_t start = sv_out.n;
    sf_put_number (&sv_out, 0, 4);
    sf_put_number (&sv_out, SF_DATA, 1);
    sf_put_number (&sv_out, r->id, 4);
    sf_put_number (&sv_out, 0, 4);
    if (sv_out.cap - sv_out.n < n)
        sv_out.p = xrealloc (sv_out.p, sv_out.cap = sv_out.n + n);
    ssize_t got = n ? read (h->fd, sv_out.p + sv_out.n, n) : 0;
    if (got < 0 || (!got && n)) {
        int e = errno;
        sv_out.n = start;
        if (got < 0)
            sv_log (SV_ERROR, "process_read: read \"%.100s\": %s", h->name, strerror (e));
        sv_status (got < 0 ? sv_code (e) : SF_EOF);
        return;
    }
    struct sf_buf fix = { sv_out.p + start, 0, 13, 0 };
    sf_put_number (&fix, got + 9, 4);
    fix.n = 9;
    sf_put_number (&fix, got, 4);
    sv_out.n += got;
    h->got += got;
    sv_log (SV_DEBUG1, "request %u: sent data len %zd", r->id, got);
}

static ssize_t
sv_write_all (int fd, const unsigned char *p, size_t n)
{
    size_t done = 0;
    while (done < n) {
        ssize_t w = write (fd, p + done, n - done);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return done ? (ssize_t) done : w;
        done += w;
    }
    return done;
}

static void
sv_write (struct sv_request *r)
{
    int i = sv_take_handle (r->b);
    uint64_t at = sf_get_number (r->b, 8);
    size_t n;
    const unsigned char *p = sf_get_data (r->b, &n);
    sv_log (SV_DEBUG1, "request %u: write \"%s\" (handle %d) off %llu len %zu", r->id, sv_name (i), i, (unsigned long long) at, n);
    if (!sv_file (i)) {
        sv_status (SF_FAILURE);
        return;
    }
    struct sv_handle *h = &sv_handles[i];
    if (!(h->flags & O_APPEND) && lseek (h->fd, at, SEEK_SET) < 0) {
        int e = errno;
        sv_log (SV_ERROR, "process_write: seek \"%.100s\": %s", h->name, strerror (e));
        sv_status (sv_code (e));
        return;
    }
    /* Even no bytes are written, so that the wrong kind of handle is told. */
    ssize_t w = n ? sv_write_all (h->fd, p, n) : write (h->fd, p, 0);
    if (w < 0) {
        int e = errno;
        sv_log (SV_ERROR, "process_write: write \"%.100s\": %s", h->name, strerror (e));
        sv_status (sv_code (e));
        return;
    }
    h->put += w;
    if ((size_t) w != n)
        sv_log (SV_DEBUG2, "process_write: nothing at all written");
    sv_status ((size_t) w == n ? SF_OK : SF_FAILURE);
}

static void
sv_stat (struct sv_request *r)
{
    struct stat st;
    char *name = sv_text (r->b);
    sv_log (SV_DEBUG3, "request %u: stat", r->id);
    sv_log (SV_VERBOSE, "stat name \"%s\"", name);
    if (stat (name, &st) < 0)
        sv_result (-1);
    else
        sv_send_attr (&st);
    free (name);
}

static void
sv_lstat (struct sv_request *r)
{
    struct stat st;
    char *name = sv_text (r->b);
    sv_log (SV_DEBUG3, "request %u: lstat", r->id);
    sv_log (SV_VERBOSE, "lstat name \"%s\"", name);
    if (lstat (name, &st) < 0)
        sv_result (-1);
    else
        sv_send_attr (&st);
    free (name);
}

static void
sv_fstat (struct sv_request *r)
{
    struct stat st;
    int i = sv_take_handle (r->b);
    sv_log (SV_DEBUG1, "request %u: fstat \"%s\" (handle %u)", r->id, sv_name (i), (unsigned) i);
    if (!sv_file (i))
        sv_status (SF_FAILURE);
    else if (fstat (sv_handles[i].fd, &st) < 0)
        sv_result (-1);
    else
        sv_send_attr (&st);
}

/* Set what A has on NAME, or on FD when that is one. Every part is tried, and
   the last error is the answer. With LINK a link itself is changed. */
static void
sv_set (const char *name, int fd, int link, const struct sf_attr *a)
{
    int status = SF_OK;
    if (a->flags & SF_HAS_SIZE) {
        if (link) {
            sv_status (SF_BAD_MESSAGE);
            return;
        }
        sv_log (SV_INFO, "set \"%s\" size %llu", name, (unsigned long long) a->size);
        if ((fd < 0 ? truncate (name, a->size) : ftruncate (fd, a->size)) < 0)
            status = sv_code (errno);
    }
    if (a->flags & SF_HAS_MODE) {
        sv_log (SV_INFO, "set \"%s\" mode %04o", name, a->mode);
        if ((link ? fchmodat (AT_FDCWD, name, a->mode & 07777, AT_SYMLINK_NOFOLLOW)
             : fd < 0 ? chmod (name, a->mode & 07777) : fchmod (fd, a->mode & 07777)) < 0)
            status = sv_code (errno);
    }
    if (a->flags & SF_HAS_TIMES) {
        struct timespec times[2] = { { .tv_sec = a->atime }, { .tv_sec = a->mtime } };
        time_t t = a->mtime;
        char text[64] = "";
        struct tm *tm = localtime (&t);
        if (tm)
            strftime (text, sizeof text, "%Y%m%d-%H:%M:%S", tm);
        sv_log (SV_INFO, "set \"%s\" modtime %s", name, text);
        if ((fd < 0 ? utimensat (AT_FDCWD, name, times, link ? AT_SYMLINK_NOFOLLOW : 0) : futimens (fd, times)) < 0)
            status = sv_code (errno);
    }
    if (a->flags & SF_HAS_OWNER) {
        sv_log (SV_INFO, "set \"%s\" owner %lu group %lu", name, (unsigned long) a->uid, (unsigned long) a->gid);
        if ((link ? lchown (name, a->uid, a->gid) : fd < 0 ? chown (name, a->uid, a->gid) : fchown (fd, a->uid, a->gid)) < 0)
            status = sv_code (errno);
    }
    sv_status (status);
}

static void
sv_setstat (struct sv_request *r)
{
    char *name = sv_text (r->b);
    struct sf_attr a = sf_get_attr (r->b);
    sv_log (SV_DEBUG1, "request %u: setstat name \"%s\"", r->id, name);
    sv_set (name, -1, 0, &a);
    free (name);
}

static void
sv_lsetstat (struct sv_request *r)
{
    char *name = sv_text (r->b);
    struct sf_attr a = sf_get_attr (r->b);
    sv_log (SV_DEBUG1, "request %u: lsetstat name \"%s\"", r->id, name);
    sv_set (name, -1, 1, &a);
    free (name);
}

static void
sv_fsetstat (struct sv_request *r)
{
    int i = sv_take_handle (r->b);
    struct sf_attr a = sf_get_attr (r->b);
    sv_log (SV_DEBUG1, "request %u: fsetstat handle %d", r->id, i);
    if (sv_file (i))
        sv_set (sv_handles[i].name, sv_handles[i].fd, 0, &a);
    else
        sv_status (SF_FAILURE);
}

/* ---- folders ---- */

static void
sv_opendir (struct sv_request *r)
{
    char *name = sv_text (r->b);
    sv_log (SV_DEBUG3, "request %u: opendir", r->id);
    sv_log (SV_INFO, "opendir \"%s\"", name);
    DIR *d = opendir (name);
    if (d)
        sv_send_handle (sv_handle_new (name, -1, 0, d));
    else
        sv_result (-1);
    free (name);
}

/* The name of a user or group, or its number. The last one is kept, as most
   files in a folder have the same owner. */
static const char *
sv_owner (unsigned id, int group)
{
    static struct { unsigned id; char name[64]; } last[2];
    if (!*last[group].name || last[group].id != id) {
        struct passwd *pw = group ? NULL : getpwuid (id);
        struct group *gr = group ? getgrgid (id) : NULL;
        last[group].id = id;
        if (pw || gr)
            snprintf (last[group].name, sizeof last->name, "%s", pw ? pw->pw_name : gr->gr_name);
        else
            snprintf (last[group].name, sizeof last->name, "%u", id);
    }
    return last[group].name;
}

/* What ls -l shows. */
static char *
sv_long_name (const char *name, const struct stat *st)
{
    static const char types[] = "?pc?d?b?-?l?s???";
    char mode[12], when[32] = "";
    time_t now = time (NULL);
    struct tm *tm = localtime (&st->st_mtime);
    mode[0] = types[st->st_mode >> 12 & 15];
    for (int i = 0; i < 9; i++)
        mode[i + 1] = st->st_mode & 0400 >> i ? "rwxrwxrwx"[i] : '-';
    if (st->st_mode & S_ISUID)
        mode[3] = mode[3] == 'x' ? 's' : 'S';
    if (st->st_mode & S_ISGID)
        mode[6] = mode[6] == 'x' ? 's' : 'S';
    if (st->st_mode & S_ISVTX)
        mode[9] = mode[9] == 'x' ? 't' : 'T';
    mode[10] = ' ';
    mode[11] = 0;
    if (tm) {
        int recent = now >= st->st_mtime && now - st->st_mtime < 365 * 24 * 60 * 60 / 2;
        strftime (when, sizeof when, recent ? "%b %e %H:%M" : "%b %e  %Y", tm);
    }
    return sf_fmt ("%s %3u %-8s %-8s %8llu %s %s", mode, (unsigned) st->st_nlink, sv_owner (st->st_uid, 0), sv_owner (st->st_gid, 1),
                   (unsigned long long) st->st_size, when, name);
}

static void
sv_readdir (struct sv_request *r)
{
    int i = sv_take_handle (r->b), n = 0;
    sv_log (SV_DEBUG1, "request %u: readdir \"%s\" (handle %d)", r->id, sv_name (i), i);
    if (i < 0 || !sv_handles[i].dir) {
        sv_status (SF_FAILURE);
        return;
    }
    struct sf_buf names = { 0 };
    struct dirent *e;
    while (n < 100 && names.n < SF_MOST / 2 && (e = readdir (sv_handles[i].dir))) {
        struct stat st;
        if (fstatat (dirfd (sv_handles[i].dir), e->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0)
            continue;
        struct sf_attr a = sf_attr_of (&st);
        char *line = sv_long_name (e->d_name, &st);
        sf_put_text (&names, e->d_name);
        sf_put_text (&names, line);
        sf_put_attr (&names, &a);
        free (line);
        n++;
    }
    if (!n)
        sv_status (SF_EOF);
    else {
        sv_log (SV_DEBUG1, "request %u: sent names count %d", r->id, n);
        struct sf_buf b = sv_begin (SF_NAME);
        sf_put_number (&b, n, 4);
        sf_put (&b, names.p, names.n);
        sv_send (&b);
    }
    free (names.p);
}

static void
sv_mkdir (struct sv_request *r)
{
    char *name = sv_text (r->b);
    struct sf_attr a = sf_get_attr (r->b);
    int mode = a.flags & SF_HAS_MODE ? a.mode & 07777 : 0777;
    sv_log (SV_DEBUG3, "request %u: mkdir", r->id);
    sv_log (SV_INFO, "mkdir name \"%s\" mode 0%o", name, mode);
    sv_result (mkdir (name, mode));
    free (name);
}

static void
sv_rmdir (struct sv_request *r)
{
    char *name = sv_text (r->b);
    sv_log (SV_DEBUG3, "request %u: rmdir", r->id);
    sv_log (SV_INFO, "rmdir name \"%s\"", name);
    sv_result (rmdir (name));
    free (name);
}

/* ---- names ---- */

static void
sv_remove (struct sv_request *r)
{
    char *name = sv_text (r->b);
    sv_log (SV_DEBUG3, "request %u: remove", r->id);
    sv_log (SV_INFO, "remove name \"%s\"", name);
    sv_result (unlink (name));
    free (name);
}

/* The absolute name of PATH without links, "." and "..", or NULL. Unlike
   realpath, the last part may be missing. */
static char *
sv_real (const char *path)
{
    char *rest = savestring (path), *done, cwd[PATH_MAX];
    int links = 0, error = 0;
    if (strlen (path) >= PATH_MAX)
        error = ENAMETOOLONG;
    if (*path == '/')
        done = savestring ("");
    else if (getcwd (cwd, sizeof cwd))
        done = savestring (strcmp (cwd, "/") ? cwd : "");
    else {
        free (rest);
        return NULL;
    }
    char *at = rest;
    while (!error && *at) {
        size_t n = strcspn (at, "/");
        int last = !at[n];
        char *part = sf_fmt ("%.*s", (int) n, at), *target = NULL;
        struct stat st;
        at += n + !last;
        if (!strcmp (part, "..")) {
            char *slash = strrchr (done, '/');
            if (slash)
                *slash = 0;
        } else if (*part && strcmp (part, ".")) {
            char *next = sf_fmt ("%s/%s", done, part);
            if (strlen (next) >= PATH_MAX)
                error = ENAMETOOLONG;
            else if (lstat (next, &st) < 0)
                error = errno == ENOENT && last ? 0 : errno;
            else if (S_ISLNK (st.st_mode)) {
                target = xmalloc (PATH_MAX + 1);
                ssize_t len = readlink (next, target, PATH_MAX);
                if (len <= 0)
                    error = len < 0 ? errno : ENOENT;
                else if (++links > 40)
                    error = ELOOP;
                else
                    target[len] = 0;
            }
            if (!error && target) {
                /* Go on with what the link names. */
                char *more = last ? savestring (target) : sf_fmt ("%s/%s", target, at);
                free (rest);
                at = rest = more;
                if (*rest == '/')
                    *done = 0;
                free (next);
                if (strlen (rest) >= PATH_MAX)
                    error = ENAMETOOLONG;
            } else {
                free (done);
                done = next;
            }
            free (target);
        }
        free (part);
    }
    free (rest);
    if (error) {
        free (done);
        errno = error;
        return NULL;
    }
    if (!*done) {
        free (done);
        done = savestring ("/");
    }
    return done;
}

static void
sv_send_real (const char *path)
{
    char *real = sv_real (path);
    if (real)
        sv_send_name (real);
    else
        sv_result (-1);
    free (real);
}

static void
sv_realpath (struct sv_request *r)
{
    char *name = sv_text (r->b);
    const char *path = *name ? name : ".";
    sv_log (SV_DEBUG3, "request %u: realpath", r->id);
    sv_log (SV_VERBOSE, "realpath \"%s\"", path);
    sv_send_real (path);
    free (name);
}

/* A new file must not replace another one, so a file gets its new name first
   and loses the old one then. */
static int
sv_move (const char *from, const char *to)
{
    struct stat st;
    if (lstat (from, &st) < 0)
        return -1;
    if (S_ISREG (st.st_mode)) {
        if (link (from, to) == 0) {
            if (unlink (from) == 0)
                return 0;
            int e = errno;
            unlink (to);
            errno = e;
            return -1;
        }
        if (errno != EOPNOTSUPP && errno != ENOSYS && errno != EXDEV && errno != EPERM)
            return -1;
    }
    /* A folder, a link, or a file system without hard links. */
    if (lstat (to, &st) == 0) {
        errno = EEXIST;
        return -1;
    }
    return rename (from, to);
}

static void
sv_rename (struct sv_request *r)
{
    char *from = sv_text (r->b), *to = sv_text (r->b);
    sv_log (SV_DEBUG3, "request %u: rename", r->id);
    sv_log (SV_INFO, "rename old \"%s\" new \"%s\"", from, to);
    sv_result (sv_move (from, to));
    free (from);
    free (to);
}

static void
sv_posix_rename (struct sv_request *r)
{
    char *from = sv_text (r->b), *to = sv_text (r->b);
    sv_log (SV_DEBUG3, "request %u: posix-rename", r->id);
    sv_log (SV_INFO, "posix-rename old \"%s\" new \"%s\"", from, to);
    sv_result (rename (from, to));
    free (from);
    free (to);
}

static void
sv_hardlink (struct sv_request *r)
{
    char *from = sv_text (r->b), *to = sv_text (r->b);
    sv_log (SV_DEBUG3, "request %u: hardlink", r->id);
    sv_log (SV_INFO, "hardlink old \"%s\" new \"%s\"", from, to);
    sv_result (link (from, to));
    free (from);
    free (to);
}

static void
sv_readlink (struct sv_request *r)
{
    char *name = sv_text (r->b), target[PATH_MAX];
    sv_log (SV_DEBUG3, "request %u: readlink", r->id);
    sv_log (SV_VERBOSE, "readlink \"%s\"", name);
    ssize_t n = readlink (name, target, sizeof target - 1);
    if (n < 0)
        sv_result (-1);
    else {
        target[n] = 0;
        sv_send_name (target);
    }
    free (name);
}

/* The two names come in the order of OpenSSH: what the link says, then the
   link. The draft has them the other way round. */
static void
sv_symlink (struct sv_request *r)
{
    char *target = sv_text (r->b), *name = sv_text (r->b);
    sv_log (SV_DEBUG3, "request %u: symlink", r->id);
    sv_log (SV_INFO, "symlink old \"%s\" new \"%s\"", target, name);
    sv_result (symlink (target, name));
    free (target);
    free (name);
}

/* ---- extensions ---- */

static void
sv_send_statvfs (const struct statvfs *v)
{
    struct sf_buf b = sv_begin (SF_EXTENDED_REPLY);
    sf_put_number (&b, v->f_bsize, 8);
    sf_put_number (&b, v->f_frsize, 8);
    sf_put_number (&b, v->f_blocks, 8);
    sf_put_number (&b, v->f_bfree, 8);
    sf_put_number (&b, v->f_bavail, 8);
    sf_put_number (&b, v->f_files, 8);
    sf_put_number (&b, v->f_ffree, 8);
    sf_put_number (&b, v->f_favail, 8);
    sf_put_number (&b, v->f_fsid, 8);
    sf_put_number (&b, (v->f_flag & ST_RDONLY ? 1 : 0) | (v->f_flag & ST_NOSUID ? 2 : 0), 8);
    sf_put_number (&b, v->f_namemax, 8);
    sv_send (&b);
}

static void
sv_statvfs (struct sv_request *r)
{
    struct statvfs v;
    char *name = sv_text (r->b);
    sv_log (SV_DEBUG3, "request %u: statvfs", r->id);
    sv_log (SV_INFO, "statvfs \"%s\"", name);
    if (statvfs (name, &v) < 0)
        sv_result (-1);
    else
        sv_send_statvfs (&v);
    free (name);
}

static void
sv_fstatvfs (struct sv_request *r)
{
    struct statvfs v;
    int i = sv_take_handle (r->b);
    sv_log (SV_DEBUG1, "request %u: fstatvfs \"%s\" (handle %u)", r->id, sv_name (i), (unsigned) i);
    if (!sv_file (i))
        sv_status (SF_FAILURE);
    else if (fstatvfs (sv_handles[i].fd, &v) < 0)
        sv_result (-1);
    else
        sv_send_statvfs (&v);
}

static void
sv_fsync (struct sv_request *r)
{
    int i = sv_take_handle (r->b);
    sv_log (SV_DEBUG3, "request %u: fsync (handle %u)", r->id, (unsigned) i);
    sv_log (SV_VERBOSE, "fsync \"%s\"", sv_name (i));
    if (sv_file (i))
        sv_result (fsync (sv_handles[i].fd));
    else
        sv_status (SF_NO_FILE);
}

static void
sv_limits (struct sv_request *r)
{
    struct rlimit files;
    uint64_t handles = 0;
    sv_log (SV_DEBUG1, "request %u: limits", r->id);
    /* Five are for the server itself. */
    if (getrlimit (RLIMIT_NOFILE, &files) == 0 && files.rlim_cur != RLIM_INFINITY && files.rlim_cur > 5)
        handles = files.rlim_cur - 5;
    struct sf_buf b = sv_begin (SF_EXTENDED_REPLY);
    sf_put_number (&b, SF_MOST, 8);
    sf_put_number (&b, SF_MOST - 1024, 8);
    sf_put_number (&b, SF_MOST - 1024, 8);
    sf_put_number (&b, handles, 8);
    sv_send (&b);
}

/* ~ is the folder of the session, ~USER the home of a user. */
static void
sv_expand (struct sv_request *r)
{
    char *name = sv_text (r->b), cwd[PATH_MAX], *path;
    sv_log (SV_DEBUG3, "request %u: expand, original \"%s\"", r->id, name);
    if (!getcwd (cwd, sizeof cwd)) {
        sv_result (-1);
        free (name);
        return;
    }
    size_t n = strcspn (name, "/");
    if (*name == '~' && n > 1) {
        char *user = sf_fmt ("%.*s", (int) n - 1, name + 1);
        struct passwd *pw = getpwnam (user);
        if (!pw) {
            sv_log (SV_INFO, "tilde_expand: No such user %.100s", user);
            sv_status_text (SF_NO_FILE, "no such user");
            free (user);
            free (name);
            return;
        }
        path = sf_fmt ("%s/%s", pw->pw_dir, name + n + (name[n] == '/'));
        free (user);
    } else if (*name == '~')
        path = sf_fmt ("%s%s", cwd, name + 1);
    else
        path = !*name ? savestring (".") : *name == '/' ? savestring (name) : sf_fmt ("%s/%s", cwd, name);
    sv_log (SV_VERBOSE, "expand \"%s\"", path);
    sv_send_real (path);
    free (path);
    free (name);
}

static void
sv_home (struct sv_request *r)
{
    char *name = sv_text (r->b);
    sv_log (SV_DEBUG3, "request %u: home-directory \"%s\"", r->id, name);
    struct passwd *pw = getpwnam (*name ? name : sv.user);
    if (pw) {
        sv_log (SV_VERBOSE, "home-directory \"%s\"", pw->pw_dir);
        sv_send_name (pw->pw_dir);
    } else
        sv_status (SF_FAILURE);
    free (name);
}

static int
sv_put_names (struct sf_buf *ids, struct sf_buf *names, int group)
{
    static char where[] = "process_extended_get_users_groups_by_id";
    int count = 0;
    sv_now.part = group ? "process_extended_get_users_groups_by_id: parse inner gid"
                  : "process_extended_get_users_groups_by_id: parse inner uid";
    for (; ids->at < ids->n; count++) {
        unsigned id = sf_get_number (ids, 4);
        struct passwd *pw = group ? NULL : getpwuid (id);
        struct group *gr = group ? getgrgid (id) : NULL;
        const char *name = pw ? pw->pw_name : gr ? gr->gr_name : "";
        sv_log (SV_DEBUG3, "%s: %s %u => \"%s\"", where, group ? "gid" : "uid", id, name);
        sf_put_text (names, name);
    }
    return count;
}

static void
sv_names (struct sv_request *r)
{
    struct sf_buf uids = { 0 }, gids = { 0 }, users = { 0 }, groups = { 0 };
    uids.p = (unsigned char *) sf_get_data (r->b, &uids.n);
    gids.p = (unsigned char *) sf_get_data (r->b, &gids.n);
    sv_log (SV_DEBUG1, "process_extended_get_users_groups_by_id: uids len = %zu, gids len = %zu", uids.n, gids.n);
    int n = sv_put_names (&uids, &users, 0);
    n += sv_put_names (&gids, &groups, 1);
    /* Debian's server counts them all as users. */
    sv_log (SV_VERBOSE, "users-groups-by-id: %d users, 0 groups", n);
    struct sf_buf b = sv_begin (SF_EXTENDED_REPLY);
    sf_put_data (&b, users.p, users.n);
    sf_put_data (&b, groups.p, groups.n);
    sv_send (&b);
    free (users.p);
    free (groups.p);
}

/* Copy inside the server. A length of 0 means up to the end. */
static void
sv_copy (struct sv_request *r)
{
    static char data[64 * 1024];
    int from = sv_take_handle (r->b);
    uint64_t at = sf_get_number (r->b, 8), n = sf_get_number (r->b, 8);
    int to = sv_take_handle (r->b);
    uint64_t put_at = sf_get_number (r->b, 8);
    int status = SF_OK, to_end = !n;
    sv_log (SV_DEBUG1, "request %u: copy-data from \"%s\" (handle %d) off %llu len %llu to \"%s\" (handle %d) off %llu", r->id,
            sv_name (from), from, (unsigned long long) at, (unsigned long long) n, sv_name (to), to, (unsigned long long) put_at);
    /* Never from a file to itself. */
    if (from == to || !sv_file (from) || !sv_file (to) || !strcmp (sv_handles[from].name, sv_handles[to].name)) {
        sv_status (SF_FAILURE);
        return;
    }
    struct sv_handle *in = &sv_handles[from], *out = &sv_handles[to];
    if (lseek (in->fd, at, SEEK_SET) < 0) {
        status = sv_code (errno);
        sv_log (SV_ERROR, "process_extended_copy_data: read_seek failed");
    } else if (!(out->flags & O_APPEND) && lseek (out->fd, put_at, SEEK_SET) < 0) {
        status = sv_code (errno);
        sv_log (SV_ERROR, "process_extended_copy_data: write_seek failed");
    } else
        while (to_end || n) {
            ssize_t got = read (in->fd, data, !to_end && n < sizeof data ? n : sizeof data);
            if (got < 0 && errno == EINTR)
                continue;
            if (got < 0) {
                sv_log (SV_ERROR, "process_extended_copy_data: read failed: %s", strerror (errno));
                status = sv_code (errno);
                break;
            }
            if (!got) {
                /* Less than a block missing at the end is no error. */
                status = to_end || n <= sizeof data ? SF_OK : SF_EOF;
                break;
            }
            if (!to_end)
                n -= got;
            in->got += got;
            ssize_t w = sv_write_all (out->fd, (unsigned char *) data, got);
            if (w > 0)
                out->put += w;
            if (w != got) {
                sv_log (SV_ERROR, "process_extended_copy_data: write failed: %zd: %s", w, strerror (errno));
                status = w < 0 ? sv_code (errno) : SF_FAILURE;
                break;
            }
        }
    sv_status (status);
}

/* ---- what there is ---- */

static const struct sv_kind sv_kinds[] = {
    { "open", NULL, NULL, SF_OPEN, 0, "process_open: parse", sv_open },
    { "close", NULL, NULL, SF_CLOSE, 0, "process_close: parse", sv_close },
    { "read", NULL, NULL, SF_READ, 0, "process_read: parse", sv_read },
    { "write", NULL, NULL, SF_WRITE, 1, "process_write: parse", sv_write },
    { "lstat", NULL, NULL, SF_LSTAT, 0, "process_do_stat: parse", sv_lstat },
    { "fstat", NULL, NULL, SF_FSTAT, 0, "process_fstat: parse", sv_fstat },
    { "setstat", NULL, NULL, SF_SETSTAT, 1, "process_setstat: parse", sv_setstat },
    { "fsetstat", NULL, NULL, SF_FSETSTAT, 1, "process_fsetstat: parse", sv_fsetstat },
    { "opendir", NULL, NULL, SF_OPENDIR, 0, "process_opendir: parse", sv_opendir },
    { "readdir", NULL, NULL, SF_READDIR, 0, "process_readdir: parse", sv_readdir },
    { "remove", NULL, NULL, SF_REMOVE, 1, "process_remove: parse", sv_remove },
    { "mkdir", NULL, NULL, SF_MKDIR, 1, "process_mkdir: parse", sv_mkdir },
    { "rmdir", NULL, NULL, SF_RMDIR, 1, "process_rmdir: parse", sv_rmdir },
    { "realpath", NULL, NULL, SF_REALPATH, 0, "process_realpath: parse", sv_realpath },
    { "stat", NULL, NULL, SF_STAT, 0, "process_do_stat: parse", sv_stat },
    { "rename", NULL, NULL, SF_RENAME, 1, "process_rename: parse", sv_rename },
    { "readlink", NULL, NULL, SF_READLINK, 0, "process_readlink: parse", sv_readlink },
    { "symlink", NULL, NULL, SF_SYMLINK, 1, "process_symlink: parse", sv_symlink },
    { "posix-rename", "posix-rename@openssh.com", "1", 0, 1, "process_extended_posix_rename: parse", sv_posix_rename },
    { "statvfs", "statvfs@openssh.com", "2", 0, 0, "process_extended_statvfs: parse", sv_statvfs },
    { "fstatvfs", "fstatvfs@openssh.com", "2", 0, 0, "process_extended_fstatvfs: parse", sv_fstatvfs },
    { "hardlink", "hardlink@openssh.com", "1", 0, 1, "process_extended_hardlink: parse", sv_hardlink },
    { "fsync", "fsync@openssh.com", "1", 0, 1, "process_extended_fsync: parse", sv_fsync },
    { "lsetstat", "lsetstat@openssh.com", "1", 0, 1, "process_extended_lsetstat: parse", sv_lsetstat },
    { "limits", "limits@openssh.com", "1", 0, 0, "process_extended_limits: parse", sv_limits },
    { "expand-path", "expand-path@openssh.com", "1", 0, 0, "process_extended_expand: parse", sv_expand },
    { "copy-data", "copy-data", "1", 0, 1, "process_extended_copy_data: buffer error", sv_copy },
    { "home-directory", "home-directory", "1", 0, 0, "process_extended_home_directory: parse", sv_home },
    { "users-groups-by-id", "users-groups-by-id@openssh.com", "1", 0, 0, "process_extended_get_users_groups_by_id: parse", sv_names },
    { NULL, NULL, NULL, 0, 0, NULL, NULL }
};

static int
sv_listed (const char *name, const char *list)
{
    size_t n = strlen (name);
    for (; list; list = strchr (list, ',') ? strchr (list, ',') + 1 : NULL)
        if (!strncmp (list, name, n) && (!list[n] || list[n] == ','))
            return 1;
    return 0;
}

static int
sv_permitted (const struct sv_kind *k)
{
    if (sv.read_only && k->writes) {
        sv_log (SV_VERBOSE, "Refusing %s request in read-only mode", k->name);
        return 0;
    }
    if (sv_listed (k->name, sv.denied)) {
        sv_log (SV_VERBOSE, "Refusing denylisted %s request", k->name);
        return 0;
    }
    if (sv.allowed && !sv_listed (k->name, sv.allowed)) {
        sv_log (SV_VERBOSE, "Refusing non-allowlisted %s request", k->name);
        return 0;
    }
    if (sv.allowed)
        sv_log (SV_DEBUG2, "Permitting allowlisted %s request", k->name);
    return 1;
}

static void
sv_hello (struct sf_buf *in)
{
    sv_now.part = "parse";
    sv.version = sf_get_number (in, 4);
    sv_log (SV_VERBOSE, "received client version %u", sv.version);
    struct sf_buf b = { 0 };
    sf_put_number (&b, SF_VERSION, 1);
    sf_put_number (&b, 3, 4);
    for (const struct sv_kind *k = sv_kinds; k->name; k++) {
        if (!k->extension)
            continue;
        if (sv_permitted (k)) {
            sf_put_text (&b, k->extension);
            sf_put_text (&b, k->version);
        } else
            sv_log (SV_DEBUG2, "compose_extension: refusing to advertise disallowed extension %s", k->extension);
    }
    sv_send (&b);
}

/* One request. IN has exactly its bytes. */
static void
sv_request (struct sf_buf *in)
{
    static int begun;
    unsigned type = sf_get_number (in, 1);
    char *extension = NULL;
    const struct sv_kind *k = sv_kinds;
    if (type == SF_INIT) {
        sv_hello (in);
        begun = 1;
        return;
    }
    if (!begun) {
        sv_log (SV_ERROR, "Received %u request before init", type);
        sv_exit (255);
    }
    sv_now.part = "process: parse ID";
    sv_now.id = sf_get_number (in, 4);
    sv_now.b = in;
    if (type == SF_EXTENDED) {
        sv_now.part = "process_extended: parse";
        extension = sv_text (in);
    }
    while (k->name && (extension ? !k->extension || strcmp (k->extension, extension) : k->type != (int) type))
        k++;
    if (!k->name && extension) {
        sv_log (SV_ERROR, "Unknown extended request \"%.100s\"", extension);
        sv_status (SF_UNSUPPORTED);
    } else if (!k->name)
        sv_log (SV_ERROR, "Unknown message %u", type);
    else if (!sv_permitted (k))
        sv_status (SF_DENIED);
    else {
        sv_now.part = k->part;
        k->run (&sv_now);
    }
    free (extension);
}

/* Answer the requests at the start of IN until one is not complete or enough
   waits to be sent. Returns 1 when there may be another one. */
static int
sv_answer (struct sf_buf *in)
{
    size_t at = 0;
    int more = 0;
    while (in->n - at >= 5) {
        struct sf_buf one = { in->p + at, 4, 0, 0 };
        size_t n = sf_get_number (&one, 4);
        if (n > SF_MOST) {
            sv_log (SV_ERROR, "bad message from %s local user %s", sv.client, sv.user);
            sv_exit (11);
        }
        if (in->n - at - 4 < n)
            break;
        /* A client may ask for much and take nothing. */
        if (sv_out.n > 4 * SF_MOST) {
            more = 1;
            break;
        }
        sv_now.part = "parse";
        one = (struct sf_buf) { in->p + at + 4, n, 0, 0 };
        sv_request (&one);
        at += 4 + n;
    }
    memmove (in->p, in->p + at, in->n -= at);
    return more;
}

static void sv_serve (void) __attribute__ ((noreturn));
static void
sv_serve (void)
{
    struct sf_buf in = { 0 };
    in.p = xmalloc (in.cap = 2 * (SF_MOST + 4));
    for (int more = 0;;) {
        struct pollfd fds[2] = { { more ? -1 : 0, POLLIN, 0 }, { sv_out.n ? 1 : -1, POLLOUT, 0 } };
        if (poll (fds, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            sv_log (SV_ERROR, "poll: %s", strerror (errno));
            sv_exit (2);
        }
        if (fds[1].revents && sv_flush () < 0) {
            sv_log (SV_ERROR, "write: %s", strerror (errno));
            sv_out.n = 0;
            sv_exit (1);
        }
        if (fds[0].revents) {
            ssize_t got = read (0, in.p + in.n, in.cap - in.n);
            if (!got) {
                sv_log (SV_DEBUG1, "read eof");
                sv_exit (0);
            }
            if (got < 0 && errno != EINTR && errno != EAGAIN) {
                sv_log (SV_ERROR, "read: %s", strerror (errno));
                sv_exit (1);
            }
            if (got > 0)
                in.n += got;
        } else if (!more)
            continue;
        if (sv_out.at) {
            memmove (sv_out.p, sv_out.p + sv_out.at, sv_out.n -= sv_out.at);
            sv_out.at = 0;
        }
        more = sv_answer (&in);
    }
}

/* ---- the command line ---- */

static void sv_usage (void) __attribute__ ((noreturn));
static void
sv_usage (void)
{
    fputs ("usage: sftp-server [-ehR] [-d start_directory] [-f log_facility] [-l log_level]\n"
           "\t[-P denied_requests] [-p allowed_requests] [-u umask]\n"
           "       sftp-server -Q protocol_feature\n", stderr);
    _exit (1);
}

static char *
sv_start_dir (const char *text)
{
    struct sf_buf b = { 0 };
    for (; *text; text++) {
        const char *what = text;
        size_t n = 1;
        if (*text == '%') {
            text++;
            what = *text == 'd' ? sv.home : *text == 'u' ? sv.user : *text == '%' ? "%" : NULL;
            if (!what) {
                sv_log (SV_FATAL, *text ? "percent_expand: unknown key %%%c" : "percent_expand: invalid format", *text);
                _exit (255);
            }
            n = strlen (what);
        }
        sf_put (&b, what, n);
    }
    sf_put (&b, "", 1);
    return (char *) b.p;
}

static void
sv_main (int argc, char **argv)
{
    struct passwd *pw = bos_ssh_user ("No user found for uid", "\n");
    const char *from = sv.from ? sv.from : getenv ("SSH_CONNECTION");
    char *dir = NULL, *end;
    int opt, i, to_stderr = 0, facility = LOG_AUTH;
    if (!pw)
        _exit (1);
    /* The log, %u and %d name the effective user, where that is another one. */
    if (geteuid () != getuid () && getpwuid (geteuid ()))
        pw = getpwuid (geteuid ());
    sv.user = savestring (pw->pw_name);
    sv.home = savestring (pw->pw_dir);
    sv.name = argv[0];
    /* The client may open files, but not the memory of this process in /proc. */
    if (prctl (PR_SET_DUMPABLE, 0) < 0) {
        sv_log (SV_FATAL, "unable to make the process undumpable");
        _exit (255);
    }
    /* Errors in the options go to the system log even with -e. */
    optind = 0;
    opterr = 0;
    while ((opt = getopt (argc, argv, "+d:f:l:P:p:Q:u:cehR")) != -1)
        switch (opt) {
        case 'Q':
            if (strcasecmp (optarg, "requests")) {
                fputs ("Invalid query type\n", stderr);
                _exit (1);
            }
            for (i = 0; sv_kinds[i].name; i++)
                puts (sv_kinds[i].name);
            fflush (stdout);
            _exit (0);
        case 'R':
            sv.read_only = 1;
            break;
        case 'c':
            break;
        case 'e':
            to_stderr = 1;
            break;
        case 'l':
            for (i = 0; sv_levels[i].name && strcasecmp (sv_levels[i].name, optarg); i++)
                ;
            if (!sv_levels[i].name) {
                sv_log (SV_ERROR, "Invalid log level \"%s\"", optarg);
                fputs ("Unrecognized internal syslog level code -1\n", stderr);
                _exit (1);
            }
            sv.level = sv_levels[i].value;
            break;
        case 'f':
            for (i = 0; sv_facilities[i].name && strcasecmp (sv_facilities[i].name, optarg); i++)
                ;
            if (!sv_facilities[i].name)
                sv_log (SV_ERROR, "Invalid log facility \"%s\"", optarg);
            facility = sv_facilities[i].name ? sv_facilities[i].value : -1;
            break;
        case 'd':
            dir = sv_start_dir (optarg);
            break;
        case 'p':
            if (sv.allowed) {
                sv_log (SV_FATAL, "Permitted requests already set");
                _exit (255);
            }
            sv.allowed = savestring (optarg);
            break;
        case 'P':
            if (sv.denied) {
                sv_log (SV_FATAL, "Refused requests already set");
                _exit (255);
            }
            sv.denied = savestring (optarg);
            break;
        case 'u': {
            long mask = strtol (optarg, &end, 8);
            if (mask < 0 || mask > 0777 || *end || !*optarg) {
                sv_log (SV_FATAL, "Invalid umask \"%s\"", optarg);
                _exit (255);
            }
            umask (mask);
            break;
        }
        default:
            sv_usage ();
        }
    if (facility < 0 && !to_stderr) {
        fputs ("Unrecognized internal syslog facility code -1\n", stderr);
        _exit (1);
    }
    sv.facility = facility;
    sv.to_stderr = to_stderr;
    if (from && *from) {
        sv.client = sf_fmt ("%.*s", (int) strcspn (from, " "), from);
        if (!strchr (from, ' ')) {
            sv_log (SV_ERROR, "Malformed SSH_CONNECTION variable: \"%s\"", from);
            sv_exit (255);
        }
    }
    sv_log (SV_INFO, "session opened for local user %s from [%s]", sv.user, sv.client);
    if (dir && chdir (dir) < 0)
        sv_log (SV_ERROR, "chdir to \"%s\" failed: %s", dir, strerror (errno));
    signal (SIGPIPE, SIG_IGN);
    sv_serve ();
}
#endif
