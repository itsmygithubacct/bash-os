/* SPDX-License-Identifier: MIT */
/* rsync: talking to an rsync daemon (HOST::MODULE and rsync://). */
#ifndef BASHOS_RSYNC_DAEMON_H
#define BASHOS_RSYNC_DAEMON_H

#include "_mbedtls_sha256.h"
#include "_mbedtls_sha512.h"

/* What was asked for, so that nothing else is taken. */
static void
rs_ask_names (const rs_place *p, int n, int daemon)
{
    rs_ask_known = 1;
    for (int i = 0; i < n; i++) {
        const char *s = p[i].path;
        if (daemon) {
            /* the module is the top */
            s = strchr (s, '/');
            s = s ? s + 1 : "";
        }
        char *w = rs_dup (s);
        size_t k = strlen (w);
        if (o.relative) {
            char *dot = strstr (w, "/./");
            char *name = rs_dup (dot ? dot + 3 : w + strspn (w, "/"));
            rs_clean_path (name, 0);
            rs_word (&rs_asked, name);
        } else if (!k || w[k - 1] == '/' || !strcmp (w, ".") || !strcmp (w, "..") || (k > 1 && !strcmp (w + k - 2, "/."))
                   || (k > 2 && !strcmp (w + k - 3, "/..")))
            rs_word (&rs_asked, rs_dup ("."));
        else
            rs_word (&rs_asked, rs_dup (strrchr (w, '/') ? strrchr (w, '/') + 1 : w));
        free (w);
    }
}

static int
rs_connect (const char *host, const char *port)
{
    struct addrinfo want, *list, *a;
    int fd = -1, r, e = 0;
    char at[128] = "?";
    memset (&want, 0, sizeof want);
    want.ai_family = o.ipv == 4 ? AF_INET : o.ipv == 6 ? AF_INET6 : AF_UNSPEC;
    want.ai_socktype = SOCK_STREAM;
    r = getaddrinfo (host, port, &want, &list);
    if (r) {
        rs_msg (M_ERROR, "rsync: getaddrinfo: %s %s: %s\n", host, port, gai_strerror (r));
        rs_exit (RX_SOCKETIO, "clientserver.c(165)");
    }
    for (a = list; a && fd < 0; a = a->ai_next) {
        fd = socket (a->ai_family, a->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, a->ai_protocol);
        if (fd < 0) {
            e = errno;
            continue;
        }
        if (o.bind_address) {
            struct addrinfo *b;
            want.ai_family = a->ai_family;
            if (getaddrinfo (o.bind_address, NULL, &want, &b) == 0) {
                if (bind (fd, b->ai_addr, b->ai_addrlen) < 0)
                    rs_msg (M_ERROR, "rsync: unable to bind to %s: %s (%d)\n", o.bind_address, strerror (errno), errno);
                freeaddrinfo (b);
            }
        }
        getnameinfo (a->ai_addr, a->ai_addrlen, at, sizeof at, NULL, 0, NI_NUMERICHOST);
        e = connect (fd, a->ai_addr, a->ai_addrlen) == 0 ? 0 : errno;
        while (e == EINPROGRESS) {
            struct pollfd p = { fd, POLLOUT, 0 };
            socklen_t n = sizeof e;
            r = poll (&p, 1, o.contimeout > 0 && o.contimeout < 2000000 ? o.contimeout * 1000 : -1);
            rs_signal_check ();
            if (r == 0)
                rs_exit (RX_CONTIMEOUT, "socket.c(278)");
            if (r > 0)
                getsockopt (fd, SOL_SOCKET, SO_ERROR, &e, &n);
        }
        if (e) {
            close (fd);
            fd = -1;
        }
    }
    freeaddrinfo (list);
    if (fd < 0) {
        rs_msg (M_ERROR, "rsync: [%s] failed to connect to %s (%s): %s (%d)\n", rs_whoami (), host, at, strerror (e), e);
        rs_exit (RX_SOCKETIO, "clientserver.c(165)");
    }
    return fd;
}

/* A line of the greeting, without its end. */
static char *
rs_daemon_line (void)
{
    rs_buf b = { 0 };
    char c;
    rs_adds (&b, "");
    while (rs_raw (&c, 1), c != '\n') {
        if (b.n > 4096) {
            rs_msg (M_ERROR, "rsync: the daemon sent a line that is too long\n");
            rs_exit (RX_STARTCLIENT, "clientserver.c(180)");
        }
        rs_add (&b, &c, 1);
    }
    if (b.n && b.d[b.n - 1] == '\r')
        b.d[--b.n] = 0;
    return b.d;
}

static void
rs_daemon_say (const char *s)
{
    rs_adds (&io.wire, s);
    io.sent += strlen (s);
    rs_flush ();
}

static size_t
rs_auth_digest (const char *kind, const char *pass, const char *challenge, unsigned char *out)
{
    rs_buf b = { 0 };
    size_t n;
    rs_adds (&b, pass);
    rs_adds (&b, challenge);
    if (!strcmp (kind, "sha512")) {
        mbedtls_sha512 ((unsigned char *) b.d, b.n, out, 0);
        n = 64;
    } else if (!strcmp (kind, "sha256")) {
        mbedtls_sha256 ((unsigned char *) b.d, b.n, out, 0);
        n = 32;
    } else {
        rs_hash h;
        int k = !strcmp (kind, "sha1") ? CS_SHA1 : !strcmp (kind, "md4") ? CS_MD4 : CS_MD5;
        rs_hash_init (&h, k);
        rs_hash_add (&h, b.d, b.n);
        rs_hash_end (&h, out);
        n = k == CS_SHA1 ? 20 : 16;
    }
    memset (b.d, 0, b.n);
    free (b.d);
    return n;
}

static char *
rs_password (void)
{
    char line[1024];
    size_t n = 0;
    if (o.password_file) {
        struct stat st;
        int fd = !strcmp (o.password_file, "-") ? 0 : open (o.password_file, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            rs_msg (M_ERROR, "rsync: [%s] could not open password file %s: %s (%d)\n", rs_whoami (), o.password_file, strerror (errno), errno);
            rs_exit (RX_SYNTAX, "authenticate.c(247)");
        }
        if (fd && fstat (fd, &st) == 0) {
            if (st.st_mode & 06) {
                rs_msg (M_ERROR, "ERROR: password file must not be other-accessible\n");
                rs_exit (RX_SYNTAX, "authenticate.c(196)");
            }
            if (rs_am_root && st.st_uid) {
                rs_msg (M_ERROR, "ERROR: password file must be owned by root when running as root\n");
                rs_exit (RX_SYNTAX, "authenticate.c(200)");
            }
        }
        while (n + 1 < sizeof line && read (fd, line + n, 1) == 1 && line[n] != '\n' && line[n] != '\r')
            n++;
        line[n] = 0;
        if (fd)
            close (fd);
        return rs_dup (line);
    }
    const char *e = getenv ("RSYNC_PASSWORD");
    if (e && *e)
        return rs_dup (e);
    int tty = open ("/dev/tty", O_RDWR | O_CLOEXEC);
    struct termios was, now;
    if (tty < 0 || tcgetattr (tty, &was) < 0)
        return rs_dup ("");
    now = was;
    now.c_lflag &= ~(tcflag_t) ECHO;
    tcsetattr (tty, TCSAFLUSH, &now);
    if (write (tty, "Password: ", 10) == 10)
        while (n + 1 < sizeof line && !rs_signal && read (tty, line + n, 1) == 1 && line[n] != '\n')
            n++;
    line[n] = 0;
    tcsetattr (tty, TCSAFLUSH, &was);
    if (write (tty, "\n", 1) < 0)
        n = 0;
    close (tty);
    rs_signal_check ();
    char *r = rs_dup (line);
    memset (line, 0, sizeof line);
    return r;
}

static void
rs_daemon_auth (const char *user, const char *challenge, const char *kinds)
{
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    static const char *const known[] = { "sha512", "sha256", "sha1", "md5", "md4" };
    const char *kind = "md5";
    if (!user) {
        const char *e = getenv ("USER");
        if (!e || !*e) e = getenv ("LOGNAME");
        user = e && *e ? rs_dup (e) : "nobody";
    }
    for (int i = 0, hit = 0; kinds && i < 5 && !hit; i++)
        for (const char *k = kinds; *k; k += strspn (k, " ")) {
            size_t n = strcspn (k, " ");
            if (strlen (known[i]) == n && !strncmp (k, known[i], n)) {
                kind = known[i];
                hit = 1;
                break;
            }
            k += n;
        }
    char *pass = rs_password ();
    unsigned char d[64];
    size_t n = rs_auth_digest (kind, pass, challenge, d);
    memset (pass, 0, strlen (pass));
    free (pass);
    rs_buf b = { 0 };
    rs_adds (&b, user);
    rs_adds (&b, " ");
    for (size_t i = 0; i < n * 8; i += 6) {
        unsigned v = (unsigned) d[i / 8] << 8 | (i / 8 + 1 < n ? d[i / 8 + 1] : 0);
        rs_add (&b, &b64[v >> (10 - i % 8) & 63], 1);
    }
    rs_adds (&b, "\n");
    rs_daemon_say (b.d);
    free (b.d);
}

/* Go through the greeting up to where the two rsyncs talk. */
static void
rs_start_daemon (const rs_place *p, const rs_place *paths, int n)
{
    char *port = p->port && *p->port ? p->port : o.port ? rs_fmt ("%d", o.port) : rs_dup ("873");
    const char *path = paths[0].path;
    int minor = 0, major = 0;
    char *line, *kinds = NULL;
    size_t mod = strcspn (path, "/");
    if (*path == '/') {
        rs_msg (M_ERROR, "ERROR: The remote path must start with a module name not a /\n");
        rs_exit (RX_STARTCLIENT, "main.c(1660)");
    }
    if (o.verbose > 1)
        rs_msg (M_INFO, "opening tcp connection to %s port %s\n", p->host, port);
    int fd = rs_connect (p->host, port);
    io.in = fd;
    io.out = fcntl (fd, F_DUPFD_CLOEXEC, 3);
    int own = o.protocol ? o.protocol : RS_PROTOCOL;
    rs_daemon_say (own >= 31 ? rs_fmt ("@RSYNCD: %d.0 sha512 sha256 sha1 md5 md4\n", own) : rs_fmt ("@RSYNCD: %d.0\n", own));
    line = rs_daemon_line ();
    if (sscanf (line, "@RSYNCD: %d.%d", &major, &minor) < 1) {
        rs_msg (M_ERROR, "rsync: server sent \"%s\" rather than greeting\n", line);
        rs_exit (RX_STARTCLIENT, "main.c(1660)");
    }
    char *s = line + 9;
    s += strcspn (s, " ");
    if (*s)
        kinds = rs_dup (s + strspn (s, " "));
    free (line);
    rs_proto = major;
    rs_words w = { 0 };
    rs_server_args (&w);
    rs_word (&w, rs_dup ("."));
    for (int i = 0; i < n; i++)
        rs_word (&w, paths[i].path);
    if (o.verbose > 1) {
        rs_buf b = { 0 };
        for (int i = 0; i < w.n; i++) {
            rs_adds (&b, w.v[i]);
            rs_adds (&b, " ");
        }
        rs_msg (M_INFO, "sending daemon args: %s (%d args)\n", b.d, w.n);
        free (b.d);
    }
    char *module = rs_fmt ("%.*s\n", (int) mod, path);
    rs_daemon_say (*path ? module : "#list\n");
    for (;;) {
        line = rs_daemon_line ();
        if (!strncmp (line, "@RSYNCD: AUTHREQD ", 18))
            rs_daemon_auth (p->user, line + 18, kinds);
        else if (!strcmp (line, "@RSYNCD: OK"))
            break;
        else if (!strcmp (line, "@RSYNCD: EXIT"))
            rs_exit (0, NULL);
        else if (!strncmp (line, "@ERROR", 6)) {
            rs_msg (M_ERROR, "%s\n", line);
            rs_exit (RX_STARTCLIENT, "main.c(1954)");
        } else if (!o.no_motd)
            rs_msg (M_INFO, "%s\n", line);
        free (line);
    }
    for (int i = 0; i < w.n; i++)
        rs_write (w.v[i], strlen (w.v[i]) + 1);
    rs_write ("", 1);
    rs_flush ();
}

#endif
