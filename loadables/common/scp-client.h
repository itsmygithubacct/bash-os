/* SPDX-License-Identifier: MIT */
/* The scp command as the scp of Debian 13 has it: transfers with SFTP, the
   older protocol of rcp with -O, both sides of it, and copies between two
   other hosts. The SFTP part is in sftp-client.h. */
#ifndef BASHOS_SCP_CLIENT_H
#define BASHOS_SCP_CLIENT_H

#include <ctype.h>
#include "sftp-client.h"
#include "ssh-user.h"
#include "std-files.h"

static struct {
    struct sf_args ssh, far;            /* for a connection from here, and for one from another host */
    char *program, *direct;
    int port, preserve, tree, into, old, from_there, trusting, remote, errors;
    int in, out;                        /* the older protocol */
    pid_t pid;
} sn;

static int
sn_flags (void)
{
    return (sn.preserve ? SF_PRESERVE : 0) | SF_FOLLOW;
}

static void
sn_plain (const char *format, ...)
{
    char *text = NULL, *safe;
    va_list args;
    va_start (args, format);
    if (vasprintf (&text, format, args) >= 0) {
        safe = sf_safe (text, 0);
        dprintf (2, "%s", safe);
        free (safe);
    }
    va_end (args);
    free (text);
}

/* ---- other programs ---- */

/* The arguments of ssh for a command on the host of P, or a subsystem. */
static struct sf_args
sn_ssh (const struct sf_place *p, int subsystem, const char *command, int batch)
{
    struct sf_args a = { 0 };
    int port = p->port ? p->port : sn.port;
    sf_arg (&a, "%s", sn.program ? sn.program : "ssh");
    for (int i = 0; i < sn.ssh.n; i++)
        sf_arg (&a, "%s", sn.ssh.v[i]);
    if (port) {
        sf_arg (&a, "-p");
        sf_arg (&a, "%d", port);
    }
    if (p->user) {
        sf_arg (&a, "-l");
        sf_arg (&a, "%s", p->user);
    }
    if (subsystem)
        sf_arg (&a, "-s");
    if (batch)
        sf_arg (&a, "-oBatchMode=yes");
    sf_arg (&a, "--");
    sf_arg (&a, "%s", p->host);
    sf_arg (&a, "%s", command);
    if (sf_how.verbose)
        sn_plain ("Executing: program %s host %s, user %s, command %s\n", sn.program ? sn.program : "/usr/bin/ssh", p->host,
                  p->user ? p->user : "(unspecified)", command);
    return a;
}

static void
sn_connect (struct sf_conn *c, const struct sf_place *p)
{
    if (sn.direct) {
        char *argv[] = { sn.direct, NULL };
        sf_start (c, argv, "", 0);
    } else {
        struct sf_args a = sn_ssh (p, 1, "sftp", 0);
        sf_start (c, a.v, "", 0);
    }
    sf_hello (c);
}

/* Run a program and wait for it. */
static int
sn_call (char **argv)
{
    int status;
    pid_t pid = fork ();
    if (!pid) {
        bos_prepare_child ();
        signal (SIGINT, SIG_DFL);
        signal (SIGPIPE, SIG_DFL);
        bos_run_program (argv[0], argv, NULL);
        bos_exec_program (argv[0], argv, NULL, 1);
        dprintf (2, "%s: %s\n", argv[0], strerror (errno));
        _exit (1);
    }
    if (pid < 0)
        sf_die ("fork: %s", strerror (errno));
    sf_children[3] = pid;
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    sf_children[3] = 0;
    return WIFEXITED (status) && !WEXITSTATUS (status) ? 0 : -1;
}

static void
sn_copy_here (const char *from, const char *to)
{
    struct sf_args a = { 0 };
    sf_arg (&a, "cp");
    if (sn.tree)
        sf_arg (&a, "-r");
    if (sn.preserve)
        sf_arg (&a, "-p");
    sf_arg (&a, "--");
    sf_arg (&a, "%s", from);
    sf_arg (&a, "%s", to);
    if (sf_how.verbose) {
        char *text = savestring ("Executing: cp");
        for (int i = 1; i < a.n; i++) {
            char *more = sf_fmt ("%s '%s'", text, a.v[i]);
            free (text);
            text = more;
        }
        sn_plain ("%s\n", text);
        free (text);
    }
    if (sn_call (a.v))
        sn.errors++;
}

/* ---- the older protocol ---- */

static void
sn_lost (void)
{
    if (!sn.remote)
        sn_plain ("lost connection\n");
    sf_quit (1);
}

static void
sn_send (const void *data, size_t n)
{
    for (const char *p = data; n;) {
        ssize_t k = write (sn.out, p, n);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            sn_lost ();
        p += k;
        n -= k;
    }
}

static size_t
sn_receive (void *data, size_t n)
{
    size_t at = 0;
    while (at < n) {
        ssize_t k = read (sn.in, (char *) data + at, n - at);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            break;
        at += k;
    }
    return at;
}

/* An error of this side, for the user and for the other side. */
static void sn_error (const char *format, ...) __attribute__ ((format (printf, 1, 2)));
static void
sn_error (const char *format, ...)
{
    char *text = NULL;
    va_list args;
    sn.errors++;
    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        sf_quit (1);
    va_end (args);
    if (sn.out >= 0) {
        char *line = sf_fmt ("\1scp: %s\n", text);
        ssize_t n = write (sn.out, line, strlen (line));
        (void) n;
        free (line);
    }
    if (!sn.remote)
        sn_plain ("%s\n", text);
    free (text);
}

static void sn_broken (const char *why) __attribute__ ((noreturn));
static void
sn_broken (const char *why)
{
    sn_error ("protocol error: %s", why);
    sf_quit (1);
    _exit (1);
}

/* The answer to a message: 0 when all is well. */
static int
sn_answer (void)
{
    char ch, line[2048];
    size_t n = 0;
    if (!sn_receive (&ch, 1))
        sn_lost ();
    if (!ch)
        return 0;
    if (ch != 1 && ch != 2)
        line[n++] = ch;
    do {
        if (!sn_receive (&line[n], 1))
            sn_lost ();
    } while (line[n++] != '\n' && n < sizeof line - 1);
    line[n] = 0;
    if (!sn.remote)
        sn_plain ("%s", line);
    sn.errors++;
    if (ch == 1)
        return -1;
    sf_quit (1);
    return -1;
}

static void
sn_send_text (const char *format, ...)
{
    char *text = NULL;
    va_list args;
    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        sf_quit (1);
    va_end (args);
    if (sf_how.verbose && *text == 'C')
        sn_plain ("Sending file modes: %s", text);
    sn_send (text, strlen (text));
    free (text);
}

/* A name on a line of its own. */
static char *
sn_one_line (const char *name)
{
    char *out = xmalloc (4 * strlen (name) + 1), *to = out;
    for (; *name; name++)
        if (*name == '\n')
            to += sprintf (to, "\\^J");
        else
            *to++ = *name;
    *to = 0;
    return out;
}

static void
sn_source (const char *given, int depth)
{
    struct stat st;
    char *name = savestring (given);
    size_t n = strlen (name);
    while (n > 1 && name[n - 1] == '/')
        name[--n] = 0;
    int fd = open (name, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0 || fstat (fd, &st)) {
        sn_error ("%s: %s", name, strerror (errno));
        goto done;
    }
    int dir = S_ISDIR (st.st_mode) && sn.tree;
    if (!dir && !S_ISREG (st.st_mode)) {
        sn_error ("%s: not a regular file", name);
        goto done;
    }
    const char *last = strrchr (name, '/');
    char *shown = sn_one_line (last ? last + 1 : name);
    int refused = 0;
    if (sn.preserve) {
        sn_send_text ("T%llu 0 %llu 0\n", (unsigned long long) (st.st_mtime < 0 ? 0 : st.st_mtime),
                      (unsigned long long) (st.st_atime < 0 ? 0 : st.st_atime));
        refused = sn_answer ();
    }
    if (!refused) {
        sn_send_text ("%c%04o %lld %s\n", dir ? 'D' : 'C', (unsigned) (st.st_mode & 07777), dir ? 0LL : (long long) st.st_size, shown);
        refused = sn_answer ();
    }
    free (shown);
    if (refused)
        goto done;
    if (dir) {
        DIR *d = depth < 1000 ? opendir (name) : NULL;
        if (!d)
            sn_error ("%s: %s", name, strerror (depth < 1000 ? errno : ELOOP));
        for (struct dirent *e; d && (e = readdir (d));) {
            if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, ".."))
                continue;
            char *path = sf_fmt ("%s/%s", name, e->d_name);
            sn_source (path, depth + 1);
            free (path);
        }
        if (d)
            closedir (d);
        sn_send ("E\n", 2);
        sn_answer ();
        goto done;
    }
    char data[32768];
    int error = 0;
    sf_bar_start (name, 0, st.st_size);
    for (off_t left = st.st_size; left > 0;) {
        size_t want = left < (off_t) sizeof data ? (size_t) left : sizeof data;
        ssize_t k = error ? 0 : read (fd, data, want);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0) {                   /* the other side waits for all of it */
            if (!error)
                error = k ? errno : EIO;
            memset (data, 0, k = want);
        }
        sn_send (data, k);
        sf_bar_move (k);
        sf_slow_down (k);
        left -= k;
    }
    sf_bar_stop ();
    if (error)
        sn_error ("%s: %s", name, strerror (error));
    else
        sn_send ("", 1);
    sn_answer ();
done:
    if (fd >= 0)
        close (fd);
    free (name);
}

/* Does a name fit what was asked for? {a,b} counts, as in a shell there. */
static int
sn_asked_for (const char *pattern, const char *name)
{
    int depth = 0;
    const char *open_at = NULL;
    for (const char *p = pattern; *p; p++) {
        if (*p == '\\' && p[1])
            p++;
        else if (*p == '{' && !depth++)
            open_at = p;
        else if (*p == '}' && depth && !--depth) {
            const char *from = open_at + 1;
            int inner = 0;
            for (const char *q = from; q <= p; q++) {
                if (*q == '\\' && q < p)
                    q++;
                else if (*q == '{')
                    inner++;
                else if (*q == '}' && q < p)
                    inner--;
                else if ((*q == ',' && !inner) || q == p) {
                    char *one = sf_fmt ("%.*s%.*s%s", (int) (open_at - pattern), pattern, (int) (q - from), from, p + 1);
                    int fits = sn_asked_for (one, name);
                    free (one);
                    if (fits)
                        return 1;
                    from = q + 1;
                }
            }
            return 0;
        }
    }
    return !fnmatch (pattern, name, FNM_PERIOD);
}

static unsigned long long
sn_take_number (char **p, const char *missing, int end)
{
    if (!isdigit ((unsigned char) **p))
        sn_broken (missing);
    errno = 0;
    unsigned long long v = strtoull (*p, p, 10);
    if (**p != end)
        sn_broken (missing);
    if (end)
        ++*p;
    return errno ? ULLONG_MAX : v;
}

static void
sn_check_dir (const char *path)
{
    struct stat st;
    if (!stat (path, &st)) {
        if (S_ISDIR (st.st_mode))
            return;
        errno = ENOTDIR;
    }
    sn_error ("%s: %s", path, strerror (errno));
    sf_quit (1);
}

/* Take files for TARGET. PATTERN is what was asked for, or NULL. */
static void
sn_sink (const char *target, const char *pattern, int depth)
{
    struct stat st;
    char line[8192];
    struct timespec times[2];
    int timed = 0, first = 1;
    mode_t mask = umask (0);
    if (!sn.preserve)
        umask (mask);
    if (sn.into && !depth)
        sn_check_dir (target);
    sn_send ("", 1);
    int into = !stat (target, &st) && S_ISDIR (st.st_mode);
    for (;; first = 0) {
        size_t n = 0;
        if (!sn_receive (line, 1))
            break;
        if (*line == '\n')
            sn_broken ("unexpected <newline>");
        for (n = 1; line[n - 1] != '\n' && n < sizeof line - 1; n++)
            if (!sn_receive (line + n, 1))
                sn_broken ("lost connection");
        line[n] = 0;
        if (sf_how.verbose)
            sn_plain ("Sink: %s", line);
        if (*line == 1 || *line == 2) {
            if (!sn.remote)
                sn_plain ("%s", line + 1);
            if (*line == 2)
                sf_quit (1);
            sn.errors++;
            continue;
        }
        if (*line == 'E') {
            sn_send ("", 1);
            break;
        }
        line[--n] = 0;
        char *p = line + 1;
        if (*line == 'T') {
            unsigned long long at = sn_take_number (&p, "mtime.sec not delimited", ' ');
            sn_take_number (&p, "mtime.usec not delimited", ' ');
            unsigned long long used = sn_take_number (&p, "atime.sec not delimited", ' ');
            sn_take_number (&p, "atime.usec not delimited", 0);
            times[0] = (struct timespec) { used > LLONG_MAX ? 0 : (time_t) used, 0 };
            times[1] = (struct timespec) { at > LLONG_MAX ? 0 : (time_t) at, 0 };
            timed = 1;
            sn_send ("", 1);
            continue;
        }
        if (*line != 'C' && *line != 'D') {
            if (first) {
                sn_error ("%s", line);
                sf_quit (1);
            }
            sn_broken ("expected control record");
        }
        unsigned mode = 0;
        for (int i = 0; i < 4; i++, p++) {
            if (*p < '0' || *p > '7')
                sn_broken ("bad mode");
            mode = mode << 3 | (*p - '0');
        }
        if (!sn.preserve)
            mode &= ~mask;
        if (*p++ != ' ')
            sn_broken ("mode not delimited");
        if (!isdigit ((unsigned char) *p))
            sn_broken ("size not present");
        unsigned long long size = sn_take_number (&p, "size not delimited", ' ');
        if (size > LLONG_MAX)
            sn_broken ("size out of range");
        /* A name is one name: nothing may lead out of the target. */
        if (!*p || strchr (p, '/') || !strcmp (p, ".") || !strcmp (p, "..")) {
            sn_error ("error: unexpected filename: %s", p);
            sf_quit (1);
        }
        if (pattern && *pattern && !sn_asked_for (pattern, p))
            sn_broken ("filename does not match request");
        char *path = into ? sf_join (target, p) : savestring (target);
        int there = !stat (path, &st), timed_now = timed;
        struct timespec now[2] = { timed ? times[0] : (struct timespec) { 0 }, timed ? times[1] : (struct timespec) { 0 } };
        timed = 0;
        if (*line == 'D') {
            if (!sn.tree)
                sn_broken ("received directory without -r");
            if (depth > 1000)
                sn_broken ("too many directories");
            int made = 0;
            if (there) {
                if (!S_ISDIR (st.st_mode)) {
                    sn_error ("%s: %s", path, strerror (ENOTDIR));
                    free (path);
                    continue;
                }
                if (sn.preserve)
                    chmod (path, mode);
            } else if (mkdir (path, mode | S_IRWXU) < 0) {
                sn_error ("%s: %s", path, strerror (errno));
                free (path);
                continue;
            } else
                made = 1;
            sn_sink (path, NULL, depth + 1);
            if (timed_now && utimensat (AT_FDCWD, path, now, 0) < 0)
                sn_error ("%s: set times: %s", path, strerror (errno));
            if (made)
                chmod (path, mode);
            free (path);
            continue;
        }
        int fd = open (path, O_WRONLY | O_CREAT | O_CLOEXEC, mode | S_IWUSR);
        if (fd < 0) {
            sn_error ("%s: %s", path, strerror (errno));
            free (path);
            continue;
        }
        sn_send ("", 1);
        int error = 0;
        char data[32768];
        sf_bar_start (p, 0, size);
        for (unsigned long long left = size; left;) {
            ssize_t k = read (sn.in, data, left < sizeof data ? left : sizeof data);
            if (k < 0 && errno == EINTR)
                continue;
            if (k <= 0) {
                sn_error ("%s", strerror (k ? errno : EPIPE));
                sf_quit (1);
            }
            for (ssize_t at = 0, w; at < k && !error; at += w)
                if ((w = write (fd, data + at, k - at)) <= 0) {
                    error = w ? errno : EIO;
                    break;
                }
            left -= k;
            sf_bar_move (k);
            sf_slow_down (k);
        }
        sf_bar_stop ();
        if (!error && (!there || S_ISREG (st.st_mode)) && ftruncate (fd, size) < 0)
            error = errno;
        if (sn.preserve ? there || !(mode & S_IWUSR) : !there && !(mode & S_IWUSR))
            if (fchmod (fd, mode) < 0 && !error)
                error = errno;
        if (close (fd) < 0 && !error)
            error = errno;
        sn_answer ();
        if (timed_now && !error && utimensat (AT_FDCWD, path, now, 0) < 0)
            error = errno;
        if (error)
            sn_error ("%s: %s", path, strerror (error));
        else
            sn_send ("", 1);
        free (path);
    }
    if (sn.preserve)
        umask (mask);
}

/* Start the scp of the other host. */
static void
sn_open_old (const struct sf_place *p, const char *side, const char *path)
{
    char *command = sf_fmt ("scp%s%s%s%s -%s %s", sf_how.verbose ? " -v" : "", sn.tree ? " -r" : "", sn.preserve ? " -p" : "",
                            sn.into && *side == 't' ? " -d" : "", side, path);
    struct sf_args a = sn_ssh (p, 0, command, 0);
    struct sf_conn c;
    sf_start (&c, a.v, "", 0);
    sn.in = c.in;
    sn.out = c.out;
    sn.pid = c.pid;
}

static void
sn_close_old (void)
{
    struct sf_conn c = { .in = sn.in, .out = sn.out, .pid = sn.pid };
    if (sn.pid > 0 && sf_end (&c))
        sn.errors++;
    sn.in = sn.out = -1;
    sn.pid = 0;
}

/* From one host to another through this one: two of them, joined. */
static void
sn_cross_old (const struct sf_place *from, const struct sf_place *to)
{
    char *one = sf_fmt ("scp%s%s%s -f %s", sf_how.verbose ? " -v" : "", sn.tree ? " -r" : "", sn.preserve ? " -p" : "", from->path);
    char *two = sf_fmt ("scp%s%s%s%s -t %s", sf_how.verbose ? " -v" : "", sn.tree ? " -r" : "", sn.preserve ? " -p" : "",
                        sn.into ? " -d" : "", to->path);
    struct sf_args a = sn_ssh (from, 0, one, 0), b = sn_ssh (to, 0, two, 1);
    struct sf_conn c;
    int status;
    sf_start (&c, a.v, "", 0);
    pid_t pid = fork ();
    if (!pid) {
        bos_prepare_child ();
        signal (SIGINT, SIG_DFL);
        signal (SIGPIPE, SIG_DFL);
        if (dup2 (c.in, 0) < 0 || dup2 (c.out, 1) < 0)
            _exit (1);
        bos_run_program (b.v[0], b.v, NULL);
        bos_exec_program (b.v[0], b.v, NULL, 1);
        dprintf (2, "%s: %s\n", b.v[0], strerror (errno));
        _exit (1);
    }
    if (pid < 0)
        sf_die ("fork: %s", strerror (errno));
    sf_children[3] = pid;
    if (sf_end (&c))
        sn.errors++;
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    sf_children[3] = 0;
    if (!WIFEXITED (status) || WEXITSTATUS (status))
        sn.errors++;
}

/* ---- transfers with SFTP ---- */

/* The path to ask the server for: "~" is where it starts. */
static char *
sn_path (struct sf_conn *c, const char *path)
{
    if (!*path || !strcmp (path, "~"))
        return savestring (".");
    if (*path != '~')
        return savestring (path);
    if (path[1] == '/') {
        path += 2;
        while (*path == '/')
            path++;
        return savestring (*path ? path : ".");
    }
    if (!(c->extensions & SF_X_EXPAND)) {
        sf_say ("server expand-path extension is required for ~user paths in SFTP mode");
        return NULL;
    }
    return sf_real (c, path, 1);
}

static void
sn_upload (struct sf_conn *c, const char *from, const char *given)
{
    struct stat st;
    char *to = sn_path (c, given), *base = sf_base (from);
    int bad;
    if (!to) {
        sn.errors++;
        free (base);
        return;
    }
    char *path = sf_remote_dir (c, to) ? sf_join (to, base) : savestring (to);
    if (sn.tree && !stat (from, &st) && S_ISDIR (st.st_mode)) {
        if ((bad = sf_upload_dir (c, from, path, sn_flags ())))
            sf_say ("failed to upload directory %s to %s", from, given);
    } else if ((bad = sf_upload (c, from, path, sn_flags ())))
        sf_say ("failed to upload file %s to %s", from, given);
    if (bad)
        sn.errors++;
    free (path);
    free (base);
    free (to);
}

static void
sn_download (struct sf_conn *c, const char *given, const char *to)
{
    char *from = sn_path (c, given);
    if (!from) {
        sn.errors++;
        return;
    }
    struct sf_found f = sf_glob (c, from, SF_MARK | SF_SORT);
    if (!f.matched) {
        sf_say ("%s: No such file or directory", given);
        sn.errors++;
    } else if (f.l.n > 1 && !sf_local_dir (to) && !access (to, F_OK)) {
        sf_say ("%s: Not a directory", to);
        sn.errors++;
    } else
        for (size_t i = 0; i < f.l.n; i++) {
            const char *name = f.l.e[i].name;
            char *base = sf_base (name), *path = sf_local_dir (to) ? sf_join (to, base) : savestring (to);
            if (sf_how.verbose)
                sf_say ("debug1: Fetching %s to %s\n", name, path);
            if (sf_ends_in_slash (name) && sn.tree ? sf_download_dir (c, name, path, NULL, sn_flags ())
                                                   : sf_download (c, name, path, NULL, sn_flags ()))
                sn.errors++;
            free (path);
            free (base);
        }
    sf_free_list (&f.l);
    free (from);
}

/* A file from one server to another. */
static int
sn_cross_file (struct sf_conn *from, struct sf_conn *to, const char *source, const char *target, const struct sf_attr *given)
{
    struct sf_attr a;
    struct sf_buf handle;
    struct sf_sink s = { .fd = -1, .to = to };
    uint64_t end;
    if (given)
        a = *given;
    else if (sf_look (from, SF_STAT, source, &a, 0))
        return -1;
    if (a.flags & SF_HAS_MODE && a.mode & S_IFMT && !S_ISREG (a.mode)) {
        sf_say ("download \"%s\": not a regular file", source);
        return -1;
    }
    struct sf_attr new = sf_new_attr (a, sn_flags ());
    if (!(a.flags & SF_HAS_MODE)) {
        new.flags |= SF_HAS_MODE;
        new.mode = 0666;
    }
    unsigned status = sf_open (from, source, SF_FOR_READ, NULL, &handle);
    if (status) {
        sf_say ("origin open \"%s\": %s", source, sf_error (status));
        return -1;
    }
    /* The target is opened once the source can be read. */
    uint64_t had = sf_had (to, target), begin = 0;
    enum ce_end last = CE_KEEP;
    s.path = target;
    s.new = &new;
    uint64_t size = a.flags & SF_HAS_SIZE ? a.size : 0;
    if (size)
        sf_bar_start (source, 0, size);
    sf_target = had ? target : NULL;
    for (struct ce_run run = { 0 };;) {
        status = sf_stream (from, &handle, begin, size, &s, &end);
        begin = end;
        if (!status && !sf_interrupted)
            sf_sink_begin (&s);         /* an empty file */
        int whole = !(status || s.status || sf_interrupted);
        if (s.path || (had <= end && whole))
            break;
        struct ce_side there = sf_target_there (to, &s.handle, target, end),
                       here = sf_side_there (from, SF_FSTAT, handle.p, handle.n);
        if (!had)                       /* pieces that came before one that did not */
            last = whole || (there.has_size && there.size <= end) ? CE_KEEP : CE_CUT;
        else if (s.status)              /* not known what is written of the last ones */
            last = CE_MIXED;
        else
            last = ce_decide (whole, end, &run, &there, &here);
        if (last != CE_MORE)
            break;
    }
    if (last == CE_MIXED)
        sf_mixed ();
    sf_target = NULL;
    sf_bar_stop ();
    int bad = last == CE_MIXED;
    if (status) {
        sf_say ("read origin \"%s\": %s", source, sf_error (status));
        bad = 1;
    } else if (s.status) {
        if (!s.path)
            sf_say ("write dest \"%s\": %s", target, sf_error (s.status));
        bad = 1;
    }
    if (last == CE_CUT) {
        struct sf_attr cut = { .flags = SF_HAS_SIZE, .size = end };
        if (sf_set_handle (to, &s.handle, &cut))
            bad = 1;
    }
    if (!bad && !s.path && sn.preserve)
        sf_set_handle (to, &s.handle, &new);
    if (sf_close (from, &handle))
        bad = 1;
    if (!s.path && sf_close (to, &s.handle))
        bad = 1;
    return bad ? -1 : 0;
}

static int
sn_cross_tree (struct sf_conn *from, struct sf_conn *to, const char *source, const char *target, int depth, const struct sf_attr *given)
{
    struct sf_attr a, there;
    struct sf_list l;
    int bad = 0;
    if (sf_deep (depth))
        return -1;
    if (given)
        a = *given;
    else if (sf_look (from, SF_STAT, source, &a, 1)) {
        sf_say ("stat remote \"%s\" directory failed", source);
        return -1;
    }
    if (!sf_is_dir (&a)) {
        sf_say ("\"%s\" is not a directory", source);
        return -1;
    }
    struct sf_attr new = sf_new_attr (a, sn_flags ());
    new.mode = a.mode & 01777;
    if (sf_mkdir (to, target, new.mode | S_IWUSR | S_IXUSR, 1)) {
        if (sf_look (to, SF_STAT, target, &there, 0))
            return -1;
        if (!sf_is_dir (&there)) {
            sf_say ("\"%s\" exists but is not a directory", target);
            return -1;
        }
    }
    if (sf_read_dir (from, source, &l, 0)) {
        sf_say ("origin readdir \"%s\" failed", source);
        return -1;
    }
    for (size_t i = 0; i < l.n; i++) {
        const char *name = l.e[i].name;
        struct sf_attr one = l.e[i].a;
        if (!*name || !strcmp (name, ".") || !strcmp (name, ".."))
            continue;
        char *in = sf_join (source, name), *out = sf_join (target, name);
        if (S_ISLNK (one.mode) && sf_look (from, SF_STAT, in, &one, 1)) {
            sf_say ("remote stat \"%s\" failed", in);
            bad = 1;
        } else if (sf_is_dir (&one)) {
            if (sn_cross_tree (from, to, in, out, depth + 1, &one))
                bad = 1;
        } else if (S_ISREG (one.mode)) {
            if (sn_cross_file (from, to, in, out, &one)) {
                sf_say ("crossload \"%s\" to \"%s\" failed", in, out);
                bad = 1;
            }
        } else {
            sf_say ("origin \"%s\": not a regular file", in);
            bad = 1;
        }
        free (in);
        free (out);
    }
    sf_free_list (&l);
    sf_set (to, target, &new, 0);
    return bad ? -1 : 0;
}

static void
sn_cross (struct sf_conn *from, struct sf_conn *to, const char *given, const char *target)
{
    char *source = sn_path (from, given), *there = sn_path (to, target);
    if (!source || !there) {
        sn.errors++;
        free (source);
        free (there);
        return;
    }
    struct sf_found f = sf_glob (from, source, SF_MARK | SF_SORT);
    int into = sf_remote_dir (to, there);
    if (!f.matched) {
        sf_say ("%s: No such file or directory", given);
        sn.errors++;
    } else if (sn.into && !into) {
        sf_say ("%s: destination is not a directory", target);
        sn.errors++;
    } else
        for (size_t i = 0; i < f.l.n; i++) {
            const char *name = f.l.e[i].name;
            char *base = sf_base (name), *path = into ? sf_join (there, base) : savestring (there), *full = NULL;
            int bad;
            if (sf_ends_in_slash (name) && sn.tree)
                bad = !(full = sf_real (from, name, 0)) || sn_cross_tree (from, to, full, path, 0, NULL);
            else
                bad = sn_cross_file (from, to, name, path, NULL);
            if (bad)
                sn.errors++;
            free (full);
            free (path);
            free (base);
        }
    sf_free_list (&f.l);
    free (source);
    free (there);
}

/* ---- arguments ---- */

/* Where TEXT is: 1 on another host, 0 here, -1 after a message. */
static int
sn_place (const char *text, struct sf_place *p)
{
    memset (p, 0, sizeof *p);
    int kind = sf_uri ("scp", text, p);
    if (kind < 0) {
        sn_plain ("%s: invalid uri\n", text);
        return -1;
    }
    if (!kind) {
        const char *colon = sf_colon (text);
        if (!colon)
            return 0;
        sf_take_host (text, colon - text, p);
        p->path = savestring (colon + 1);
    }
    if (!p->path || !*p->path)
        p->path = savestring (".");
    /* Nothing that a shell on the way could take for more than a name. */
    for (const char *s = p->user; s && *s; s++)
        if (*(const unsigned char *) s & 0x80 || iscntrl ((unsigned char) *s) || strchr ("'\"`", *s)) {
            sn_plain ("%s: invalid user name\n", p->user);
            return -1;
        }
    return 1;
}

/* Let the first host copy to the second by itself. */
static void
sn_delegate (const struct sf_place *from, const struct sf_place *to)
{
    struct sf_args a = { 0 };
    int port = from->port ? from->port : sn.port;
    if (to->port)
        sf_die ("target port not supported with two remote hosts and the -R option");
    sf_arg (&a, "%s", sn.program ? sn.program : "ssh");
    sf_arg (&a, "-x");
    sf_arg (&a, "-oClearAllForwardings=yes");
    sf_arg (&a, "-n");
    for (int i = 0; i < sn.far.n; i++)
        sf_arg (&a, "%s", sn.far.v[i]);
    if (port) {
        sf_arg (&a, "-p");
        sf_arg (&a, "%d", port);
    }
    if (from->user) {
        sf_arg (&a, "-l");
        sf_arg (&a, "%s", from->user);
    }
    sf_arg (&a, "--");
    sf_arg (&a, "%s", from->host);
    sf_arg (&a, "scp%s%s%s", sf_how.verbose ? " -v" : "", sn.tree ? " -r" : "", sn.preserve ? " -p" : "");
    sf_arg (&a, "%s", from->path);
    if (to->user)
        sf_arg (&a, "%s@%s:%s", to->user, to->host, to->path);
    else
        sf_arg (&a, "%s:%s", to->host, to->path);
    if (sn_call (a.v))
        sn.errors++;
}

static void
sn_usage (void)
{
    dprintf (2, "usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n"
                "           [-i identity_file] [-J destination] [-l limit] [-o ssh_option]\n"
                "           [-P port] [-S program] [-X sftp_option] source ... target\n");
    sf_quit (1);
}

static void
sn_to_there (char **v, int n, const struct sf_place *to)
{
    struct sf_conn c = { 0 }, other;
    struct sf_place p;
    struct stat st;
    int ready = 0;
    for (int i = 0; i < n; i++) {
        int kind = sn_place (v[i], &p);
        if (kind < 0) {
            sn.errors++;
        } else if (kind && sn.from_there) {
            sn_delegate (&p, to);
        } else if (kind && sn.old) {
            sn_cross_old (&p, to);
        } else if (kind) {
            if (!c.pid)
                sn_connect (&c, to);
            sn_connect (&other, &p);
            sn_cross (&other, &c, p.path, to->path);
            sf_end (&other);
        } else if (sn.old) {
            if (!sn.pid) {
                sn_open_old (to, "t", to->path);
                if (sn_answer ())
                    sf_quit (1);
            }
            sn_source (v[i], 0);
        } else {
            if (stat (v[i], &st))
                sf_die ("stat local \"%s\": %s", v[i], strerror (errno));
            if (!c.pid)
                sn_connect (&c, to);
            if (sn.into && !ready++) {
                char *path = sn_path (&c, to->path);
                if (path && !sf_remote_dir (&c, path) && sf_mkdir (&c, path, 0777, 0))
                    sf_quit (255);
                free (path);
            }
            sn_upload (&c, v[i], to->path);
        }
    }
    if (sn.pid)
        sn_close_old ();
    if (c.pid)
        sf_end (&c);
}

static void
sn_to_here (char **v, int n, const char *to)
{
    struct sf_place p;
    for (int i = 0; i < n; i++) {
        int kind = sn_place (v[i], &p);
        if (kind < 0)
            sn.errors++;
        else if (!kind)
            sn_copy_here (v[i], to);
        else if (sn.old) {
            const char *last = strrchr (p.path, '/');
            sn_open_old (&p, "f", p.path);
            sn_sink (to, sn.trusting ? NULL : last ? last + 1 : p.path, 0);
            sn_close_old ();
        } else {
            struct sf_conn c;
            sn_connect (&c, &p);
            sn_download (&c, p.path, to);
            sf_end (&c);
        }
    }
}

static void
sn_main (int argc, char **argv)
{
    struct sf_options o = { argv, argc, 1, NULL };
    struct sf_place to;
    char *value;
    int ch, source = 0, sink = 0;
    bos_hold_std_files ();              /* for the ssh this one starts too */
    memset (&sn, 0, sizeof sn);
    sn.in = sn.out = -1;
    sf_how.prefix = "scp: ";
    sf_how.meter = 1;
    static const char *const always[] = { "-x", "-oPermitLocalCommand=no", "-oClearAllForwardings=yes", "-oRemoteCommand=none",
                                          "-oRequestTTY=no", "-oControlMaster=no" };
    for (size_t i = 0; i < sizeof always / sizeof *always; i++)
        sf_arg (&sn.ssh, "%s", always[i]);
    int agent = 0;
    while ((ch = sf_option (&o, "12346ABCTdfOpqRrstvD:F:J:M:P:S:c:i:l:o:X:", &value)))
        switch (ch) {
        case '1': sf_die ("SSH protocol v.1 is no longer supported");
        case '2': break;
        case 'A':
            agent = 1;
            /* fall through */
        case '4': case '6': case 'C':
            sf_arg (&sn.ssh, "-%c", ch);
            sf_arg (&sn.far, "-%c", ch);
            break;
        case 'B':
            sf_arg (&sn.ssh, "-oBatchmode=yes");
            sf_arg (&sn.far, "-oBatchmode=yes");
            break;
        case 'c': case 'i': case 'F': case 'J': case 'o':
            for (int i = 0; i < 2; i++) {
                sf_arg (i ? &sn.far : &sn.ssh, "-%c", ch);
                sf_arg (i ? &sn.far : &sn.ssh, "%s", value);
            }
            break;
        case 'q':
            sf_arg (&sn.ssh, "-q");
            sf_arg (&sn.far, "-q");
            sf_how.meter = 0;
            break;
        case 'v':
            sf_arg (&sn.ssh, "-v");
            sf_arg (&sn.far, "-v");
            sf_how.verbose++;
            break;
        case '3': sn.from_there = 0; break;
        case 'R': sn.from_there = 1; break;
        case 'O': sn.old = 1; break;
        case 's': sn.old = 0; break;
        case 'T': sn.trusting = 1; break;
        case 'p': sn.preserve = 1; break;
        case 'r': sn.tree = 1; break;
        case 'd': sn.into = 1; break;
        case 'f': sn.remote = source = 1; break;
        case 't': sn.remote = sink = 1; break;
        case 'D': sn.direct = value; break;
        case 'S': sn.program = value; break;
        case 'P': {
            int v = ssh_option_port (value);
            if (!v)
                sf_die ("bad port \"%s\"\n", value);
            sn.port = v;
            break;
        }
        case 'l': {
            long long v = sf_number (value, 1, 100 * 1024 * 1024);
            if (v < 0)
                sn_usage ();
            sf_how.bits = v * 1024;
            break;
        }
        case 'X': sf_special (value); break;
        default: sn_usage ();
        }
    /* OpenSSH does this here: a wrong option is told first, a wrong operand is not. */
    if (!bos_ssh_user ("scp: unknown user", "\r\n"))
        sf_quit (255);
    (void) agent;
    sf_arg (&sn.ssh, "-oForwardAgent=no");
    signal (SIGINT, sf_killed);
    signal (SIGTERM, sf_killed);
    signal (SIGHUP, sf_killed);
    char **v = argv + o.at;
    int n = argc - o.at;
    if (source || sink) {               /* the other side of -O */
        sn.in = 0;
        sn.out = 1;
        sf_how.meter = 0;
        if (source) {
            sn_answer ();
            for (int i = 0; i < n; i++)
                sn_source (v[i], 0);
        } else {
            if (n != 1) {
                sn_error ("ambiguous target");
                sf_quit (1);
            }
            sn_sink (v[0], NULL, 0);
        }
        sf_quit (sn.errors ? 1 : 0);
    }
    if (n < 2)
        sn_usage ();
    if (n > 2)
        sn.into = 1;
    int kind = sn_place (v[n - 1], &to);
    if (kind < 0)
        sf_quit (1);
    if (kind)
        sn_to_there (v, n - 1, &to);
    else {
        if (sn.into)
            sn_check_dir (v[n - 1]);
        sn_to_here (v, n - 1, v[n - 1]);
    }
    sf_quit (sn.errors ? 1 : 0);
}

#endif
