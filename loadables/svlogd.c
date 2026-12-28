/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <dirent.h>
#include <poll.h>
#include <arpa/inet.h>
#include "runit.h"

struct logdir {
    const char *name;
    int dir, lock, fd, udp, remote_only, selected;
    struct sockaddr_in peer;
    size_t size, limit, keep, minimum, seconds;
    time_t deadline;
    char *config, *end, *prefix, *processor;
    pid_t job;
    char pending[28];
};
static size_t match_len = 1000;
static int verbose, timestamps;
static volatile sig_atomic_t rotate_logs, reopen_logs, stop_logs;

static void
log_signal (int sig)
{
    if (sig == SIGALRM) rotate_logs = 1;
    if (sig == SIGHUP) reopen_logs = 1;
    if (sig == SIGTERM) stop_logs = 1;
}

static void
log_warning (struct logdir *l, const char *action)
{
    fprintf (stderr, "svlogd: warning: unable to %s: %s: %s\n", action, l->name, svr_why (errno));
}

static void
log_info (struct logdir *l, const char *action, const char *file)
{
    if (verbose) fprintf (stderr, "svlogd: info: %s: %s%s%s\n", action, l->name, file ? "/" : "", file ? file : "");
}

static void
log_stamp (char *out, int format)
{
    if (format == 1) {
        unsigned char b[12];
        ru_tai (b);
        *out++ = '@';
        for (int i = 0; i < 12; i++) sprintf (out + i*2, "%02x", b[i]);
    } else {
        struct timespec now;
        clock_gettime (CLOCK_REALTIME, &now);
        strftime (out, 21, format == 2 ? "%Y-%m-%d_%H:%M:%S." : "%Y-%m-%dT%H:%M:%S.", gmtime (&now.tv_sec));
        sprintf (out+20, "%05ld", now.tv_nsec / 10000);
    }
}

/* Only one processor per directory. Its input survives unsuccessful runs. */
static void
log_process (struct logdir *l, int wait)
{
    while (*l->pending) {
        char tmp[28];
        strcpy (tmp, l->pending);
        tmp[26] = 't';
        if (!l->job) {
            log_info (l, "processing", l->pending);
            pid_t p = fork ();
            if (!p) {
                if (fchdir (l->dir)) _exit (111);
                const char *files[] = { l->pending, tmp, "state", "newstate" };
                int targets[] = {0, 1, 4, 5};
                for (int i = 0; i < 4; i++) {
                    int flags = i%2 ? O_WRONLY | O_TRUNC : O_RDONLY;
                    int fd = open (files[i], flags | O_NOFOLLOW | (i ? O_CREAT : 0), 0644);
                    if (fd < 0 || dup2 (fd, targets[i]) < 0) _exit (111);
                    if (fd != targets[i]) close (fd);
                }
                bos_pipe_as_given ();
                execl ("/bin/sh", "sh", "-c", l->processor, (char *)NULL);
                _exit (111);
            }
            if (p < 0) { log_warning (l, "fork"); sleep (3); continue; }
            l->job = p;
        }
        int status;
        pid_t p = waitpid (l->job, &status, wait ? 0 : WNOHANG);
        if (!p) return;
        if (p < 0 && errno == EINTR) continue;
        l->job = 0;
        if (p < 0 || status) {
            unlinkat (l->dir, tmp, 0);
            fprintf (stderr, "svlogd: warning: processor failed: %s/%s\n", l->name, l->pending);
            sleep (3);
            continue;
        }
        char done[28];
        strcpy (done, tmp);
        done[26] = 's';
        if (renameat (l->dir, tmp, l->dir, done)) { log_warning (l, "rename"); continue; }
        if (fchmodat (l->dir, done, 0744, 0)) log_warning (l, "chmod");
        renameat (l->dir, "newstate", l->dir, "state");
        unlinkat (l->dir, l->pending, 0);
        log_info (l, "processed", done);
        *l->pending = 0;
    }
}

static int
log_prune (struct logdir *l, size_t keep)
{
    int fd = openat (l->dir, ".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    DIR *d = fdopendir (fd);
    if (!d) { close (fd); return 0; }
    struct dirent *e;
    char oldest[28] = "";
    size_t n = 0;
    while ((e = readdir (d))) {
        const char *s = e->d_name;
        if (strlen (s) != 27 || *s != '@' || s[25] != '.' ||
            !strchr ("su", s[26]) || strspn (s+1, "0123456789abcdef") != 24) continue;
        if (!strcmp (s, l->pending)) continue;
        n++;
        if (!*oldest || strcmp (s, oldest) < 0) strcpy (oldest, s);
    }
    closedir (d);
    if (n <= keep || !*oldest || unlinkat (l->dir, oldest, 0)) return 0;
    log_info (l, "delete", oldest);
    return 1;
}

static int
log_current (struct logdir *l)
{
    l->fd = openat (l->dir, "current", O_WRONLY | O_APPEND | O_CREAT | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (l->fd < 0) return -1;
    fchmod (l->fd, 0644);
    l->deadline = time (NULL) + l->seconds;
    return 0;
}

static void
log_rotate (struct logdir *l)
{
    l->deadline = time (NULL) + l->seconds;
    if (!l->size) return;
    log_process (l, 1);
    char name[28];
    log_stamp (name, 1);
    strcpy (name+25, l->processor ? ".u" : ".s");
    if (verbose) fprintf (stderr, "svlogd: info: rename: %s/current %s %zu\n", l->name, name, l->size);
    if (fsync (l->fd) || fchmod (l->fd, 0744) || renameat (l->dir, "current", l->dir, name)) {
        log_warning (l, "rotate");
        _exit (111);
    }
    close (l->fd);
    l->size = 0;
    while (log_current (l)) { log_warning (l, "open current"); sleep (3); }
    if (l->processor) {
        strcpy (l->pending, name);
        log_process (l, 0);
    }
    if (l->keep) log_prune (l, l->keep);
}

static void
log_config (struct logdir *l)
{
    int fd = openat (l->dir, "config", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return;
    log_info (l, "read", "config");
    l->config = calloc (1, 65537);
    if (!l->config) _exit (111);
    ssize_t n = read (fd, l->config, 65536);
    close (fd);
    if (n <= 0) { free (l->config); l->config = NULL; return; }
    l->end = l->config + n;
    char *rest = l->config, *line;
    while ((line = strsep (&rest, "\n"))) {
        if (!*line) continue;
        char *v = line+1;
        char *suffix;
        unsigned long value = strtoul (v, &suffix, 10);
        if (*line == 's') {
            if (*suffix == 'k') value *= 1024;
            if (*suffix == 'm') value *= 1024 * 1024;
        } else if (*line == 't') {
            if (*suffix == 'm') value *= 60;
            if (*suffix == 'h') value *= 3600;
        }
        switch (*line) {
        case 's': l->limit = value; break;
        case 'n': l->keep = value; break;
        case 'N': l->minimum = value; break;
        case 't': l->seconds = (unsigned)value; break;
        case 'p': l->prefix = v; break;
        case '!': if (*v) l->processor = v; break;
        case 'u': case 'U': {
            char *port = strchr (v, ':');
            if (port) *port++ = 0;
            l->peer.sin_family = AF_INET;
            l->peer.sin_port = htons (port ? strtoul (port, NULL, 10) : 514);
            if (inet_pton (AF_INET, v, &l->peer.sin_addr) == 1) {
                if (l->udp < 0) l->udp = socket (AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                l->remote_only = *line == 'U';
            }
            break;
        }
        }
    }
}

static void
log_close (struct logdir *l)
{
    if (l->fd >= 0) {
        log_process (l, 1);
        log_info (l, "close", NULL);
        fsync (l->fd);
        fchmod (l->fd, 0744);
        close (l->fd);
    }
    if (l->lock >= 0) close (l->lock);
    if (l->dir >= 0) close (l->dir);
    if (l->udp >= 0) close (l->udp);
    free (l->config);
}

static int
log_open (struct logdir *l, const char *name)
{
    *l = (struct logdir){ .name = name, .limit = 1000000, .keep = 10,
                         .prefix = "", .lock = -1, .udp = -1, .fd = -1 };
    l->dir = open (name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (l->dir < 0) {
        log_warning (l, errno == ENOTDIR ? "change directory" : "open log directory");
        return 0;
    }
    l->lock = openat (l->dir, "lock", O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (l->lock < 0 || flock (l->lock, LOCK_EX | LOCK_NB)) {
        log_warning (l, "lock directory");
        return 0;
    }
    log_config (l);
    struct stat st;
    int append = !fstatat (l->dir, "current", &st, AT_SYMLINK_NOFOLLOW);
    if (append && !S_ISREG (st.st_mode)) { errno = EINVAL; log_warning (l, "open current"); return 0; }
    if (append && st.st_size && !(st.st_mode & 0100)) {
        char old[28];
        log_stamp (old, 1);
        strcpy (old+25, ".u");
        if (renameat (l->dir, "current", l->dir, old)) { log_warning (l, "rename"); return 0; }
        append = 0;
    }
    if (append) l->size = st.st_size;
    if (log_current (l)) { log_warning (l, "open current"); return 0; }
    log_info (l, append ? "append" : "new", "current");
    return 1;
}

static void
log_write (struct logdir *l, const char *data, size_t len)
{
    while (len) {
        if (l->limit && l->size >= l->limit) log_rotate (l);
        size_t n = len;
        if (l->limit && n > l->limit - l->size) n = l->limit - l->size;
        ssize_t wrote = write (l->fd, data, n);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) {
            if (errno == ENOSPC && l->minimum && log_prune (l, l->minimum)) continue;
            log_warning (l, "write current");
            sleep (3);
            continue;
        }
        data += wrote;
        len -= wrote;
        l->size += wrote;
        if (l->limit && (l->size >= l->limit ||
            (data[-1] == '\n' && l->limit >= match_len && l->size >= l->limit-match_len)))
            log_rotate (l);
    }
}

/* The first occurrence after a star is final. There is no backtracking. */
static int
log_match (const char *p, const char *s, size_t n)
{
    const char *end = s+n;
    while (*p) {
        char c = *p++;
        if (c == '*') {
            if (!*p) return 1;
            while (s < end && *s != *p) s++;
        } else if (c == '+') {
            if (!*p || s == end || *s != *p) return 0;
            while (s < end && *s == *p) s++;
            p++;
        } else if (s == end || *s++ != c) return 0;
    }
    return s == end;
}

static void
log_chunk (struct logdir *logs, int count, char *buf, size_t n, int first, int newline)
{
    char stamp[32] = "";
    if (first && timestamps) { log_stamp (stamp, timestamps); strcat (stamp, " "); }
    for (int i = 0; i < count; i++) {
        struct logdir *l = logs+i;
        if (l->fd < 0) continue;
        if (first) {
            l->selected = 1;
            int alert = 0;
            for (char *p = l->config; p && p < l->end; p += strlen (p)+1) {
                if (!*p || !strchr ("+-eE", *p) || !log_match (p+1, buf, n)) continue;
                if (*p == 'e' || *p == 'E') alert = *p == 'e';
                else l->selected = *p == '+';
            }
            if (alert) {
                fprintf (stderr, "%s%s", stamp, l->prefix);
                fwrite (buf, 1, n, stderr);
                fputs (newline ? "\n" : "...\n", stderr);
            }
            if (l->selected && l->udp >= 0) {
                struct iovec vec[] = {
                    {stamp, strlen (stamp)}, {l->prefix, strlen (l->prefix)}, {buf, n},
                    {newline ? "\n" : "...\n", newline ? 1 : 4}
                };
                struct msghdr msg = { .msg_name = &l->peer, .msg_namelen = sizeof l->peer,
                                       .msg_iov = vec, .msg_iovlen = 4 };
                if (sendmsg (l->udp, &msg, 0) < 0) log_warning (l, "send udp");
                if (l->remote_only) l->selected = 0;
            }
            if (l->selected) {
                log_write (l, stamp, strlen (stamp));
                log_write (l, l->prefix, strlen (l->prefix));
            }
        }
        if (l->selected) {
            log_write (l, buf, n);
            if (newline) log_write (l, "\n", 1);
        }
    }
}

static void
svlogd_main (int argc, char **argv)
{
    struct ru_options o = {argv+1, "svlogd [-ttv] [-r c] [-R abc] [-l len] [-b buflen] dir ...",
                           "66d40067fb843ee6cde160e47c9dee5c73986f6d", 111};
    int c, replace = 0;
    char *charset = "";
    size_t capacity = 1024;
    while ((c = ru_next (&o, "tvr:R:l:b:"))) {
        switch (c) {
        case 't': if (timestamps < 3) timestamps++; break;
        case 'v': verbose = 1; break;
        case 'r': if (strlen (o.arg) != 1) ru_usage (o.usage, 111); replace = *o.arg; break;
        case 'R': charset = o.arg; if (!replace) replace = '_'; break;
        case 'l': match_len = *o.arg == '-' ? 0 : strtoul (o.arg, NULL, 10); if (!match_len) match_len = 1000; break;
        case 'b': capacity = *o.arg == '-' ? 0 : strtoul (o.arg, NULL, 10); if (!capacity) capacity = 1024; break;
        }
    }
    int count = argc - (o.args-argv);
    if (!count || capacity <= match_len || capacity > 64*1024*1024) ru_usage (o.usage, 111);
    struct logdir *logs = calloc (count, sizeof *logs);
    char *buf = malloc (capacity), *line = malloc (match_len);
    if (!logs || !buf || !line) _exit (111);
    ru_signal (SIGTERM, log_signal);
    ru_signal (SIGHUP, log_signal);
    ru_signal (SIGALRM, log_signal);
    size_t len = 0;
    int first = 1, opened = 0;
    reopen_logs = 1;
    while (!stop_logs) {
        if (reopen_logs) {
            reopen_logs = 0;
            int good = 0;
            for (int i = 0; i < count; i++) {
                if (opened) log_close (logs+i);
                good += log_open (logs+i, o.args[i]);
            }
            if (!good) { fputs ("svlogd: fatal: no functional log directories.\n", stderr); _exit (111); }
            opened = 1;
        }
        int force = rotate_logs;
        rotate_logs = 0;
        for (int i = 0; i < count; i++) if (logs[i].fd >= 0) {
            log_process (logs+i, 0);
            if (force || (logs[i].seconds && time (NULL) >= logs[i].deadline)) log_rotate (logs+i);
        }
        struct pollfd input = {0, POLLIN, 0};
        if (poll (&input, 1, 500) <= 0) continue;
        ssize_t n = read (0, buf, capacity);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        for (ssize_t j = 0; j < n; j++) {
            unsigned char ch = buf[j];
            if (ch == '\n') {
                log_chunk (logs, count, line, len, first, 1);
                len = 0;
                first = 1;
            } else {
                line[len++] = replace && (ch < 32 || ch > 126 || strchr (charset, ch)) ? replace : ch;
                if (len == match_len) {
                    log_chunk (logs, count, line, len, first, 0);
                    len = first = 0;
                }
            }
        }
    }
    if (!first) log_chunk (logs, count, line, len, 0, 1);
    for (int i = 0; i < count; i++) log_close (logs+i);
}
RU_COMMAND (svlogd, "[-tttv] [-r C] [-R CHARS] [-l LEN] [-b SIZE] DIR...",
            "Filter and timestamp input lines and rotate each DIR/current according to DIR/config.");
