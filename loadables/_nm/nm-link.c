/* SPDX-License-Identifier: MIT */
/* D-Bus connections over Unix sockets, written from the public D-Bus specification. */
#define _GNU_SOURCE
#include "nm-bus.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

enum { NL_FLOW, NL_WAIT_OK, NL_WAIT_FD, NL_NUL, NL_AUTH, NL_DATA, NL_BEGIN };
#define NL_LINE 4096

static void
nl_bytes (struct nb_out *o, const void *d, size_t n)
{
    if (o->cap - o->n < n) {
        o->cap = (o->n + n) * 2 + 256;
        if (!(o->d = realloc (o->d, o->cap))) abort ();
    }
    if (n) memcpy (o->d + o->n, d, n);
    o->n += n;
}

static void
nl_drop (struct nb_out *o, size_t n)
{
    if (n) memmove (o->d, o->d + n, o->n - n);
    o->n -= n;
}

static void nl_say (struct nb_conn *c, const char *s) { nl_bytes (&c->out, s, strlen (s)); }

static long long
nl_now (void)
{
    struct timespec t;
    clock_gettime (CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000ll + t.tv_nsec / 1000000;
}

static int
nl_dead (struct nb_conn *c, int e)
{
    if (!c->dead) c->dead = e ? e : ECONNRESET;
    return -1;
}

int
nb_flush (struct nb_conn *c)
{
    while (c->out.n && !c->dead) {
        ssize_t n = send (c->fd, c->out.d, c->out.n, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) { nl_drop (&c->out, n); continue; }
        if (errno == EINTR) continue;
        if (errno == EAGAIN) return 1;
        nl_dead (c, errno);
    }
    return c->dead ? -1 : 0;
}

static int
nl_wait (struct nb_conn *c, long long until)
{
    struct pollfd p = { c->fd, POLLIN | (c->out.n ? POLLOUT : 0), 0 };
    long long left = until - nl_now ();
    int r;
    if (left <= 0) return 0;
    r = poll (&p, 1, left > 60000 ? 60000 : left);
    return r >= 0 || errno == EINTR ? 1 : nl_dead (c, errno);
}

/* Takes what the socket has. Descriptors come with the first byte of a message. */
static void
nl_fill (struct nb_conn *c)
{
    char d[65536];
    union { char b[CMSG_SPACE (NB_MAX_FDS * sizeof (int))]; struct cmsghdr h; } u;
    struct iovec v = { d, sizeof d };
    struct msghdr h = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = u.b, .msg_controllen = sizeof u.b };
    ssize_t n = recvmsg (c->fd, &h, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);

    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
    if (n < 0) { nl_dead (c, errno); return; }
    for (struct cmsghdr *m = CMSG_FIRSTHDR (&h); m; m = CMSG_NXTHDR (&h, m))
        if (m->cmsg_level == SOL_SOCKET && m->cmsg_type == SCM_RIGHTS)
            for (size_t i = 0; i < (m->cmsg_len - CMSG_LEN (0)) / sizeof (int); i++) {
                int fd;
                memcpy (&fd, CMSG_DATA (m) + i * sizeof fd, sizeof fd);
                if (c->n_in < NB_MAX_FDS && c->fds_ok) c->fd_in[c->n_in++] = fd;
                else { close (fd); nl_dead (c, EPROTO); }
            }
    if (h.msg_flags & MSG_CTRUNC) nl_dead (c, EPROTO);
    if (!n) nl_dead (c, ECONNRESET);
    nl_bytes (&c->in, d, n);
}

/* The next line of the greeting, without its end; NULL when there is none yet. */
static char *
nl_line (struct nb_conn *c)
{
    unsigned char *e = c->in.n ? memmem (c->in.d, c->in.n, "\r\n", 2) : NULL;
    char *line;
    if (!e) { if (c->in.n > NL_LINE) nl_dead (c, EPROTO); return NULL; }
    if (!(line = strndup ((char *) c->in.d, e - c->in.d))) abort ();
    nl_drop (&c->in, e + 2 - c->in.d);
    return line;
}

static void
nl_external (struct nb_conn *c, const char *hex)
{
    char id[32], want[65];
    size_t n = snprintf (id, sizeof id, "%lu", (unsigned long) c->uid);
    for (size_t i = 0; i < n; i++) sprintf (want + 2 * i, "%02x", id[i]);
    if (*hex && strcasecmp (hex, want)) { nl_say (c, "REJECTED EXTERNAL\r\n"); c->state = NL_AUTH; return; }
    nl_say (c, "OK 00000000000000000000000000000001\r\n");
    c->state = NL_BEGIN;
}

static void
nl_greet (struct nb_conn *c)
{
    char *l;
    if (c->state == NL_NUL && c->in.n) {
        if (c->in.d[0]) { nl_dead (c, EPROTO); return; }
        nl_drop (&c->in, 1);
        c->state = NL_AUTH;
    }
    while (c->state && c->state != NL_NUL && !c->dead && (l = nl_line (c))) {
        if (c->state == NL_WAIT_OK) {
            if (strncmp (l, "OK ", 3)) nl_dead (c, EACCES);
            else { nl_say (c, "NEGOTIATE_UNIX_FD\r\n"); c->state = NL_WAIT_FD; }
        } else if (c->state == NL_WAIT_FD) {
            c->fds_ok = !strcmp (l, "AGREE_UNIX_FD");
            nl_say (c, "BEGIN\r\n");
            c->state = NL_FLOW;
        } else if (!strcmp (l, "BEGIN") && c->state == NL_BEGIN) c->state = NL_FLOW;
        else if (!strcmp (l, "NEGOTIATE_UNIX_FD") && c->state == NL_BEGIN) { c->fds_ok = 1; nl_say (c, "AGREE_UNIX_FD\r\n"); }
        else if (!strcmp (l, "AUTH EXTERNAL") && c->state == NL_AUTH) { nl_say (c, "DATA\r\n"); c->state = NL_DATA; }
        else if (!strncmp (l, "AUTH EXTERNAL ", 14) && c->state == NL_AUTH) nl_external (c, l + 14);
        else if (!strncmp (l, "DATA", 4) && c->state == NL_DATA) nl_external (c, l[4] == ' ' ? l + 5 : "");
        else if (!strncmp (l, "AUTH", 4) || !strcmp (l, "CANCEL") || !strncmp (l, "ERROR", 5)) { nl_say (c, "REJECTED EXTERNAL\r\n"); c->state = NL_AUTH; }
        else nl_say (c, "ERROR\r\n");
        free (l);
    }
}

static struct nb_msg *
nl_message (struct nb_conn *c)
{
    long long n;
    struct nb_msg *m;

    if (c->state) { nl_greet (c); nb_flush (c); if (c->state) return NULL; }
    if (!c->in.n) return NULL;
    n = nb_length (c->in.d, c->in.n);
    if (n < 0) { nl_dead (c, EPROTO); return NULL; }
    if (!n || (size_t) n > c->in.n) return NULL;
    m = nb_decode (c->in.d, n);
    if (!m) { nl_dead (c, EPROTO); return NULL; }
    if (m->nfds > (uint32_t) c->n_in) { m->nfds = 0; nb_free (m); nl_dead (c, EPROTO); return NULL; }
    memcpy (m->fd, c->fd_in, m->nfds * sizeof (int));
    c->n_in -= m->nfds;
    memmove (c->fd_in, c->fd_in + m->nfds, c->n_in * sizeof (int));
    nl_drop (&c->in, n);
    return m;
}

static struct nb_msg *
nl_arrive (struct nb_conn *c)
{
    struct nb_msg *m = nl_message (c);
    if (m || c->dead) return m;
    nl_fill (c);
    return nl_message (c);
}

struct nb_msg *
nb_next (struct nb_conn *c)
{
    if (c->queued) {
        struct nb_msg *m = c->queue[0];
        memmove (c->queue, c->queue + 1, --c->queued * sizeof *c->queue);
        return m;
    }
    return nl_arrive (c);
}

uint32_t
nb_send (struct nb_conn *c, struct nb_msg *m)
{
    struct nb_out o = { 0 };

    if (c->dead) return 0;
    if (!++c->serial) c->serial = 1;
    m->serial = c->serial;
    nb_encode (m, &o);
    if (o.n > NB_MAX_MESSAGE) { free (o.d); errno = EMSGSIZE; return 0; }
    if (m->nfds) {
        /* The descriptors go with the first byte, so everything before must be out. */
        union { char b[CMSG_SPACE (NB_MAX_FDS * sizeof (int))]; struct cmsghdr h; } u;
        struct iovec v = { o.d, 1 };
        struct msghdr h = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = u.b, .msg_controllen = CMSG_SPACE (m->nfds * sizeof (int)) };
        ssize_t n;
        if (!c->fds_ok) { free (o.d); errno = EOPNOTSUPP; return 0; }
        while (nb_flush (c) == 1) if (nl_wait (c, nl_now () + 60000) < 0) break;
        memset (&u, 0, sizeof u);
        u.h.cmsg_level = SOL_SOCKET;
        u.h.cmsg_type = SCM_RIGHTS;
        u.h.cmsg_len = CMSG_LEN (m->nfds * sizeof (int));
        memcpy (CMSG_DATA (&u.h), m->fd, m->nfds * sizeof (int));
        while ((n = sendmsg (c->fd, &h, MSG_NOSIGNAL)) < 0 && (errno == EINTR || errno == EAGAIN)) {
            struct pollfd p = { c->fd, POLLOUT, 0 };
            poll (&p, 1, 1000);
        }
        if (n != 1) { nl_dead (c, errno); free (o.d); return 0; }
        nl_drop (&o, 1);
    }
    nl_bytes (&c->out, o.d, o.n);
    free (o.d);
    return nb_flush (c) < 0 ? 0 : m->serial;
}

struct nb_msg *
nb_call (struct nb_conn *c, struct nb_msg *call, int ms)
{
    long long until = nl_now () + ms;
    uint32_t serial = nb_send (c, call);

    nb_free (call);
    if (!serial) { errno = c->dead ? c->dead : errno; return NULL; }
    for (;;) {
        struct nb_msg *m = nl_arrive (c);
        if (m && (m->type == NB_RETURN || m->type == NB_ERROR) && m->reply_to == serial) return m;
        if (m) {
            if (!(c->queue = realloc (c->queue, (c->queued + 1) * sizeof *c->queue))) abort ();
            c->queue[c->queued++] = m;
            continue;
        }
        if (c->dead) { errno = c->dead; return NULL; }
        if (!nl_wait (c, until)) { errno = ETIMEDOUT; return NULL; }
        nb_flush (c);
    }
}

struct nb_msg *
nb_method (const char *to, const char *path, const char *interface, const char *member)
{
    struct nb_msg *m = nb_new (NB_CALL);
    nb_set (&m->destination, to);
    nb_set (&m->path, path);
    nb_set (&m->interface, interface);
    nb_set (&m->member, member);
    return m;
}

struct nb_msg *
nb_answer (const struct nb_msg *call)
{
    struct nb_msg *m = nb_new (NB_RETURN);
    m->reply_to = call->serial;
    m->flags = NB_NO_REPLY;
    nb_set (&m->destination, call->sender);
    return m;
}

struct nb_msg *
nb_refuse (const struct nb_msg *call, const char *name, const char *text)
{
    struct nb_msg *m = nb_answer (call);
    m->type = NB_ERROR;
    nb_set (&m->error, name);
    nb_set (&m->sig, "s");
    nb_text (&m->body, text);
    return m;
}

void
nb_close (struct nb_conn *c)
{
    if (!c) return;
    nb_flush (c);
    close (c->fd);
    while (c->n_in) close (c->fd_in[--c->n_in]);
    for (size_t i = 0; i < c->queued; i++) nb_free (c->queue[i]);
    free (c->queue); free (c->name); free (c->in.d); free (c->out.d);
    free (c);
}

static struct nb_conn *
nl_new (int fd, int state)
{
    struct nb_conn *c = calloc (1, sizeof *c);
    if (!c) abort ();
    c->fd = fd;
    c->state = state;
    return c;
}

struct nb_conn *
nb_accept (int fd)
{
    struct ucred who;
    socklen_t n = sizeof who;
    struct nb_conn *c;
    if (getsockopt (fd, SOL_SOCKET, SO_PEERCRED, &who, &n)) return NULL;
    c = nl_new (fd, NL_NUL);
    c->server = 1;
    c->uid = who.uid;
    return c;
}

/* One value of "unix:path=...,guid=...", with %XX decoded. */
static int
nl_value (const char *s, size_t n, char *to, size_t max)
{
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned v = (unsigned char) s[i];
        if (s[i] == '%') { if (n - i < 3) return -1; if (sscanf (s + i + 1, "%2x", &v) != 1) return -1; i += 2; }
        if (k + 1 >= max) return -1;
        to[k++] = v;
    }
    to[k] = 0;
    return k;
}

static int
nl_socket (const char *s, size_t n)
{
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    int fd, len = -1, e;
    if (n < 5 || strncmp (s, "unix:", 5)) { errno = EAFNOSUPPORT; return -1; }
    for (const char *p = s + 5, *end = s + n; p < end; ) {
        size_t k = strcspn (p, ",;");
        if (k > (size_t) (end - p)) k = end - p;
        if (k > 5 && !strncmp (p, "path=", 5)) len = nl_value (p + 5, k - 5, a.sun_path, sizeof a.sun_path);
        if (k > 9 && !strncmp (p, "abstract=", 9)) len = nl_value (p + 9, k - 9, a.sun_path + 1, sizeof a.sun_path - 1);
        p += k + 1;
    }
    if (len < 1) { errno = EINVAL; return -1; }
    if ((fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)) < 0) return -1;
    if (!connect (fd, (struct sockaddr *) &a, offsetof (struct sockaddr_un, sun_path) + len + 1)) return fd;
    e = errno; close (fd); errno = e;
    return -1;
}

struct nb_conn *
nb_connect (const char *address, int bus)
{
    struct nb_conn *c;
    char id[32], line[128] = "AUTH EXTERNAL ";
    int fd = -1, n;
    long long until = nl_now () + 25000;

    errno = EINVAL;
    for (const char *s = address; *s && fd < 0; ) {
        size_t k = strcspn (s, ";");
        fd = nl_socket (s, k);
        s += k + (s[k] == ';');
    }
    if (fd < 0) return NULL;
    c = nl_new (fd, NL_WAIT_OK);
    n = snprintf (id, sizeof id, "%lu", (unsigned long) geteuid ());
    for (int i = 0; i < n; i++) sprintf (line + strlen (line), "%02x", id[i]);
    nl_bytes (&c->out, "", 1);
    nl_say (c, line);
    nl_say (c, "\r\n");
    nb_flush (c);
    while (c->state && !c->dead) {
        if (!nl_wait (c, until)) nl_dead (c, ETIMEDOUT);
        nl_fill (c);
        nl_greet (c);
        nb_flush (c);
    }
    if (!c->dead && bus) {
        struct nb_msg *m = nb_call (c, nb_method ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello"), 25000);
        if (m && m->type == NB_RETURN && m->sig && !strcmp (m->sig, "s")) { struct nb_in i = nb_read (m); nb_set (&c->name, nb_get_text (&i)); }
        else nl_dead (c, EACCES);
        nb_free (m);
    }
    if (c->dead) { n = c->dead; nb_close (c); errno = n; return NULL; }
    return c;
}
