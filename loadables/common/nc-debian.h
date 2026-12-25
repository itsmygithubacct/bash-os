/* SPDX-License-Identifier: MIT */
/* The command line of the nc that Debian installs (OpenBSD netcat 1.229-1).
   Written for bash-os from its manual page and its observed behaviour. */
#ifndef BOS_NC_DEBIAN_H
#define BOS_NC_DEBIAN_H

#include <poll.h>
#include <setjmp.h>
#include <stdarg.h>
#include <netinet/ip.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <termios.h>
#include "child-wait.h"
#include "gai-text.h"

#define ND_BUFFER 16384

enum { ND_NO_PROXY, ND_SOCKS4, ND_SOCKS5, ND_CONNECT };

static struct {
    jmp_buf out;
    int status, fds[3];                 /* what to close at the end */
    char *tmp_dir, *tmp_sock;
    int family, udp, dccp, listen, keep, zero, verbose, numeric, no_stdin, crlf, half, pass_fd, telnet, random, debug,
        broadcast, tos, ttl, min_ttl, in_room, out_room, proxy;
    long long wait, interval, quit, most;    /* -1: none */
    const char *source, *source_port, *proxy_at, *proxy_user;
} nd;

static void nd_end (int status) __attribute__ ((noreturn));

static void
nd_end (int status)
{
    nd.status = status;
    longjmp (nd.out, 1);
}

extern char *this_command_name;

/* The name in messages: the command is called netcat, too. */
static const char *
nd_name (void)
{
    return this_command_name && !strcmp (this_command_name, "netcat") ? "netcat" : "nc";
}

static void
nd_tell (const char *format, ...)
{
    va_list args;
    fprintf (stderr, "%s: ", nd_name ());
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
}

static void nd_die (const char *format, ...) __attribute__ ((noreturn, format (printf, 1, 2)));

static void
nd_die (const char *format, ...)
{
    va_list args;
    fprintf (stderr, "%s: ", nd_name ());
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
    nd_end (1);
}

static const char nd_usage_text[] =
    "usage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n"
    "\t  [-m minttl] [-O length] [-P proxy_username] [-p source_port]\n"
    "\t  [-q seconds] [-s sourceaddr] [-T keyword] [-V rtable] [-W recvlimit]\n"
    "\t  [-w timeout] [-X proxy_protocol] [-x proxy_address[:port]]\n"
    "\t  [destination] [port]\n";

static void
nd_usage (void)
{
    fputs (nd_usage_text, stderr);
    nd_end (1);
}

/* A number from MIN to MAX for the option that WHAT names. */
static long long
nd_number (const char *text, long long min, long long max, const char *what)
{
    char *end;
    errno = 0;
    long long n = strtoll (text, &end, 10);
    if (!*text || *end)
        nd_die ("%s invalid: %s", what, text);
    if (n < min || (errno && n < 0))
        nd_die ("%s too small: %s", what, text);
    if (n > max || errno)
        nd_die ("%s too large: %s", what, text);
    return n;
}

static int
nd_tos (const char *text)
{
    static const struct { const char *name; int value; } names[] = {
        { "af11", 0x28 }, { "af12", 0x30 }, { "af13", 0x38 }, { "af21", 0x48 }, { "af22", 0x50 }, { "af23", 0x58 },
        { "af31", 0x68 }, { "af32", 0x70 }, { "af33", 0x78 }, { "af41", 0x88 }, { "af42", 0x90 }, { "af43", 0x98 },
        { "critical", 0xa0 }, { "cs0", 0 }, { "cs1", 0x20 }, { "cs2", 0x40 }, { "cs3", 0x60 }, { "cs4", 0x80 },
        { "cs5", 0xa0 }, { "cs6", 0xc0 }, { "cs7", 0xe0 }, { "ef", 0xb8 }, { "inetcontrol", 0xc0 },
        { "lowcost", 0x02 }, { "lowdelay", 0x10 }, { "netcontrol", 0xe0 }, { "reliability", 0x04 },
        { "throughput", 0x08 }
    };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (!strcasecmp (names[i].name, text))
            return names[i].value;
    char *end;
    long n = strtol (text, &end, 0);
    if (end == text || n < 0 || n > 255)
        nd_die ("illegal tos value %s", text);
    return n;
}

/* ---- sockets ---- */

static const char *
nd_kind (void)
{
    return nd.dccp ? "dccp" : nd.udp ? "udp" : "tcp";
}

static struct addrinfo *
nd_look_up (const char *host, const char *port, int passive, int *error)
{
    struct addrinfo hints = { .ai_family = nd.family, .ai_socktype = nd.udp ? SOCK_DGRAM : SOCK_STREAM }, *found = NULL;
    unsigned char address[16];
    hints.ai_flags = (passive ? AI_PASSIVE : 0) | (nd.numeric ? AI_NUMERICHOST : 0);
    *error = getaddrinfo (host, port, &hints, &found);
#ifdef EAI_ADDRFAMILY
    if (*error && host && ((nd.family == AF_INET6 && inet_pton (AF_INET, host, address) == 1) ||
                           (nd.family == AF_INET && inet_pton (AF_INET6, host, address) == 1)))
        *error = EAI_ADDRFAMILY;
#endif
    return found;
}

static int
nd_socket (const struct addrinfo *a)
{
    return socket (a->ai_family, (nd.dccp ? SOCK_DCCP : a->ai_socktype) | SOCK_CLOEXEC,
                   nd.dccp ? IPPROTO_DCCP : a->ai_protocol);
}

static void
nd_socket_options (int fd, int family)
{
    int on = 1, v6 = family == AF_INET6;
    if (nd.broadcast && setsockopt (fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof on))
        nd_die ("%s", strerror (errno));
    if (nd.debug && setsockopt (fd, SOL_SOCKET, SO_DEBUG, &on, sizeof on))
        nd_die ("%s", strerror (errno));
    if (nd.tos >= 0 && setsockopt (fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_TCLASS : IP_TOS, &nd.tos, sizeof nd.tos))
        nd_die ("set IP%s: %s", v6 ? "v6 traffic class" : " ToS", strerror (errno));
    if (nd.in_room && setsockopt (fd, SOL_SOCKET, SO_RCVBUF, &nd.in_room, sizeof nd.in_room))
        nd_die ("set TCP receive buffer size: %s", strerror (errno));
    if (nd.out_room && setsockopt (fd, SOL_SOCKET, SO_SNDBUF, &nd.out_room, sizeof nd.out_room))
        nd_die ("set TCP send buffer size: %s", strerror (errno));
    if (nd.ttl >= 0 && setsockopt (fd, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_UNICAST_HOPS : IP_TTL, &nd.ttl,
                                   sizeof nd.ttl))
        nd_die ("set IP%s: %s", v6 ? "v6 unicast hops" : " TTL", strerror (errno));
#ifdef IP_MINTTL
    if (nd.min_ttl >= 0 && !v6 && setsockopt (fd, IPPROTO_IP, IP_MINTTL, &nd.min_ttl, sizeof nd.min_ttl))
        nd_die ("set IP min TTL: %s", strerror (errno));
#endif
}

/* Connect within the time of -w; 0 or -1 with errno. */
static int
nd_connect (int fd, const struct sockaddr *to, socklen_t len)
{
    int flags = fcntl (fd, F_GETFL), error = 0;
    socklen_t size = sizeof error;
    if (nd.wait >= 0)
        fcntl (fd, F_SETFL, flags | O_NONBLOCK);
    int r = connect (fd, to, len);
    if (r && (errno == EINPROGRESS || errno == EINTR)) {
        struct pollfd p = { .fd = fd, .events = POLLOUT };
        int ready;
        do
            ready = poll (&p, 1, nd.wait);
        while (ready < 0 && errno == EINTR);
        if (!ready)
            errno = ETIMEDOUT;
        else if (ready > 0 && !getsockopt (fd, SOL_SOCKET, SO_ERROR, &error, &size)) {
            errno = error;
            r = error ? -1 : 0;
        }
    }
    int saved = errno;
    fcntl (fd, F_SETFL, flags);
    errno = saved;
    return r;
}

/* " (ADDRESS)" when HOST is a name. */
static void
nd_address (const struct sockaddr *at, socklen_t len, const char *host, char *out, size_t size)
{
    char text[NI_MAXHOST];
    *out = '\0';
    if (!getnameinfo (at, len, text, sizeof text, NULL, 0, NI_NUMERICHOST) && strcmp (text, host))
        snprintf (out, size, " (%s)", text);
}

/* A socket connected to HOST and PORT, or -1. ADDRESS gets where to. */
static int
nd_reach (const char *host, const char *port, char *address, size_t size)
{
    int error;
    struct addrinfo *found = nd_look_up (host, port, 0, &error), *a;
    if (error)
        nd_die ("getaddrinfo for host \"%s\" port %s: %s", host, port, bos_gai_text (error));
    int fd = -1;
    for (a = found; a; a = a->ai_next) {
        fd = nd_socket (a);
        if (fd < 0)
            continue;
        nd.fds[0] = fd;
        if (nd.source || nd.source_port) {
            int family = nd.family, on = 1;
            nd.family = a->ai_family;
            struct addrinfo *own = nd_look_up (nd.source, nd.source_port, 1, &error);
            nd.family = family;
            if (error)
                nd_die ("getaddrinfo: %s", bos_gai_text (error));
            setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
            int bad = bind (fd, own->ai_addr, own->ai_addrlen);
            freeaddrinfo (own);
            if (bad)
                nd_die ("bind failed: %s", strerror (errno));
        }
        nd_socket_options (fd, a->ai_family);
        nd_address (a->ai_addr, a->ai_addrlen, host, address, size);
        if (!nd_connect (fd, a->ai_addr, a->ai_addrlen))
            break;
        if (nd.verbose)
            nd_tell ("connect to %s%s port %s (%s) failed: %s", host, address, port, nd_kind (), strerror (errno));
        close (fd);
        nd.fds[0] = fd = -1;
    }
    freeaddrinfo (found);
    return fd;
}

/* ---- moving data ---- */

/* Refuse what the other side asks for by TELNET. */
static void
nd_refuse (int fd, const unsigned char *data, size_t n)
{
    for (size_t i = 0; i + 2 < n; i++) {
        if (data[i] != 255 || data[i + 1] < 251 || data[i + 1] > 254)
            continue;
        unsigned char answer[3] = { 255, data[i + 1] >= 253 ? 252 : 254, data[i + 2] };
        if (bnc_write_all (fd, answer, 3, 1))
            nd_tell ("Write Error!: %s", strerror (errno));
        i += 2;
    }
}

static long long
nd_now (void)
{
    struct timespec now;
    clock_gettime (CLOCK_MONOTONIC, &now);
    return now.tv_sec * 1000LL + now.tv_nsec / 1000000;
}

/* What was read, with CR LF line ends for -C. LAST is the byte before. */
static size_t
nd_line_ends (const unsigned char *in, size_t n, unsigned char *out, int *last)
{
    size_t made = 0;
    for (size_t i = 0; i < n; i++) {
        if (in[i] == '\n' && *last != '\r')
            out[made++] = '\r';
        out[made++] = *last = in[i];
    }
    return made;
}

/* Move data between the socket and standard input and output until both
   sides are done. */
static void
nd_transfer (int fd)
{
    static unsigned char raw[ND_BUFFER], to_net[2 * ND_BUFFER], from_net[ND_BUFFER];
    size_t n_net = 0, at_net = 0;
    int in_open = !nd.no_stdin, net_open = 1, out_open = 1, shut = 0, last = 0;
    long received = 0;
    long long next_line = 0;
    for (;;) {
        long long now = nd_now ();
        int sent_all = !in_open && at_net == n_net && now >= next_line;
        /* With -q a listener does not wait for the other side. */
        if (sent_all && (!net_open || (nd.quit >= 0 && (nd.listen || nd.udp))))
            return;
        /* Debian's nc notices the missing input of -d when something comes. */
        if (sent_all && !shut && (!nd.no_stdin || received) && (nd.half || nd.quit >= 0)) {
            shutdown (fd, SHUT_WR);
            shut = 1;
        }
        struct pollfd p[2] = { { .fd = in_open && at_net == n_net ? STDIN_FILENO : -1, .events = POLLIN },
                               { .fd = fd, .events = net_open ? POLLIN : 0 } };
        long long limit = nd.wait >= 0 ? now + nd.wait : -1;
        int own = 0;                    /* the limit is the time of the next line */
        if (next_line > now) {
            if (limit < 0 || next_line < limit)
                limit = next_line, own = 1;
        } else if (at_net < n_net)
            p[1].events |= POLLOUT;
        /* A listener whose caller is done sends what is there, and ends. */
        if (!net_open && nd.listen && at_net == n_net)
            limit = own = 0;
        int ready = poll (p, 2, limit < 0 ? -1 : limit > now ? (int) (limit - now) : 0);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0)
            nd_die ("polling error: %s", strerror (errno));
        if (!ready) {
            if (own)
                continue;
            return;
        }
        if (p[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
            ssize_t got = net_open ? read (fd, from_net, sizeof from_net) : 0;
            if (got < 0 && (errno == EINTR || errno == EAGAIN))
                got = 0;
            else if (got < 0 && nd.udp)
                return;
            else if (got <= 0 && !(nd.udp && !got)) {
                /* Nothing can be sent either after an error or a reset. */
                if (got < 0 || !net_open || p[1].revents & (POLLERR | POLLNVAL))
                    return;
                net_open = 0;
            }
            if (got > 0) {
                if (nd.telnet)
                    nd_refuse (fd, from_net, got);
                if (out_open && bnc_write_all (STDOUT_FILENO, from_net, got, 0)) {
                    out_open = net_open = 0;
                    shutdown (fd, SHUT_RD);
                }
                if (++received >= nd.most && nd.most > 0)
                    return;
            }
        }
        if (p[1].revents & POLLOUT && at_net < n_net) {
            size_t n = n_net - at_net;
            if (nd.interval > 0) {
                unsigned char *end = memchr (to_net + at_net, '\n', n);
                if (end)
                    n = end + 1 - (to_net + at_net);
            }
            ssize_t sent = send (fd, to_net + at_net, n, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (sent > 0)
                at_net += sent;
            else if (sent < 0 && errno != EINTR && errno != EAGAIN) {
                if (nd.udp && errno == ENOBUFS)
                    continue;
                if (!net_open || nd.udp)
                    return;
                at_net = n_net = 0;
                in_open = 0;
                shut = 1;
                continue;
            }
            if (nd.interval > 0 && sent > 0)
                next_line = nd_now () + nd.interval;
        }
        if (p[0].revents) {
            ssize_t got = read (STDIN_FILENO, raw, sizeof raw);
            if (got < 0 && (errno == EINTR || errno == EAGAIN))
                continue;
            if (got <= 0)
                in_open = 0;
            else {
                at_net = 0;
                if (nd.crlf)
                    n_net = nd_line_ends (raw, got, to_net, &last);
                else
                    memcpy (to_net, raw, n_net = got);
            }
        }
    }
}

/* The same, then close the socket unless it serves again, and wait for the
   time of -q. */
static void
nd_session (int fd)
{
    nd_transfer (fd);
    for (int i = 0; i < 3 && !(nd.udp && nd.keep); i++)
        if (nd.fds[i] == fd) {
            close (fd);
            nd.fds[i] = -1;
        }
    struct timespec left = { .tv_sec = nd.quit > 0 ? nd.quit / 1000 : 0 };
    while (nanosleep (&left, &left) && errno == EINTR)
        ;
}

/* Whether anything answers at a UDP port: silence counts as yes. */
static int
nd_udp_answers (int fd)
{
    long seconds = nd.wait >= 0 ? nd.wait / 1000 : 3;
    if (write (fd, "X", 1) != 1)
        return 0;
    for (long i = 0; i <= seconds; i++) {
        if (write (fd, "X", 1) != 1)
            return 0;
        if (i < seconds) {
            struct timespec second = { .tv_sec = 1 };
            while (nanosleep (&second, &second) && errno == EINTR)
                ;
        }
    }
    return 1;
}

/* Give the socket to the process at the other end of standard output. */
static void
nd_pass (int fd)
{
    char byte = 0;
    union { struct cmsghdr head; char room[CMSG_SPACE (sizeof (int))]; } control = { 0 };
    struct iovec data = { .iov_base = &byte, .iov_len = 1 };
    struct msghdr message = { .msg_iov = &data, .msg_iovlen = 1, .msg_control = &control,
                              .msg_controllen = sizeof control.room };
    struct cmsghdr *c = CMSG_FIRSTHDR (&message);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN (sizeof (int));
    memcpy (CMSG_DATA (c), &fd, sizeof fd);
    ssize_t r;
    do
        r = sendmsg (STDOUT_FILENO, &message, MSG_NOSIGNAL);
    while (r < 0 && errno == EINTR);
    if (r != 1)
        nd_die ("sendmsg: %s", strerror (errno));
    nd_end (0);
}

/* ---- proxies ---- */

static void
nd_proxy_read (int fd, unsigned char *data, size_t n, size_t shown)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = read (fd, data + got, n - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            if (!r)
                errno = EPIPE;
            nd_die ("read failed (%zu/%zu): %s", got, shown, strerror (errno));
        }
        got += r;
    }
}

static void
nd_proxy_write (int fd, const void *data, size_t n)
{
    if (bnc_write_all (fd, data, n, 1))
        nd_die ("write failed (%d/%zu): %s", 0, n, strerror (errno));
}

/* One line of a proxy's answer, without its end. */
static void
nd_proxy_line (int fd, char *line, size_t size)
{
    size_t n = 0;
    for (;;) {
        ssize_t r = read (fd, line + n, 1);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            if (!r)
                errno = EPIPE;
            nd_die ("proxy read: %s", strerror (errno));
        }
        if (line[n] == '\n')
            break;
        if (line[n] != '\r' && ++n == size)
            nd_die ("proxy read too long");
    }
    line[n] = '\0';
}

static char *
nd_proxy_password (void)
{
    static char line[256];
    struct termios was, quiet;
    FILE *tty = fopen ("/dev/tty", "r+e");
    if (!tty)
        return NULL;
    int terminal = !tcgetattr (fileno (tty), &was);
    if (terminal) {
        quiet = was;
        quiet.c_lflag &= ~(ECHO | ECHONL);
        tcsetattr (fileno (tty), TCSAFLUSH, &quiet);
    }
    /* Asked once nothing typed is shown or thrown away any more. */
    fprintf (tty, "Proxy password for %s@%s: ", nd.proxy_user, nd.proxy_at);
    fflush (tty);
    char *got = fgets (line, sizeof line, tty);
    if (terminal)
        tcsetattr (fileno (tty), TCSAFLUSH, &was);
    fputc ('\n', tty);
    fclose (tty);
    if (got)
        line[strcspn (line, "\n")] = '\0';
    return got;
}

static void
nd_base64 (const unsigned char *data, size_t n, char *out)
{
    static const char letters[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        unsigned x = data[i] << 16 | (i + 1 < n ? data[i + 1] << 8 : 0) | (i + 2 < n ? data[i + 2] : 0);
        *out++ = letters[x >> 18];
        *out++ = letters[x >> 12 & 63];
        *out++ = i + 1 < n ? letters[x >> 6 & 63] : '=';
        *out++ = i + 2 < n ? letters[x & 63] : '=';
    }
    *out = '\0';
}

/* A connection to HOST and PORT made by the proxy of -x. */
static int
nd_reach_by_proxy (const char *host, const char *port, const char *port_text)
{
    char at[NI_MAXHOST], *colon, unused[NI_MAXHOST + 4], line[1024];
    const char *proxy_port = nd.proxy == ND_CONNECT ? "3128" : "1080";
    unsigned char m[300];
    struct in_addr v4;
    struct in6_addr v6;
    int number = atoi (port), n = 0;
    snprintf (at, sizeof at, "%s", nd.proxy_at);
    if (*at == '[' && (colon = strchr (at, ']'))) {
        memmove (at, at + 1, strlen (at));
        *--colon = '\0';
        if (colon[1] == ':')
            proxy_port = nd.proxy_at + (colon + 3 - at);
    } else if ((colon = strrchr (at, ':'))) {
        *colon = '\0';
        proxy_port = colon + 1;
    }
    for (int attempt = 0; attempt < 3; attempt++) {
        int fd = nd_reach (at, proxy_port, unused, sizeof unused);
        if (fd < 0)
            return -1;
        if (nd.proxy == ND_SOCKS5) {
            nd_proxy_write (fd, "\5\1\0", 3);
            nd_proxy_read (fd, m, 2, 3);
            if (m[1] == 255)
                nd_die ("authentication method negotiation failed");
            m[0] = 5, m[1] = 1, m[2] = 0;
            if (inet_pton (AF_INET, host, &v4) == 1) {
                m[3] = 1;
                memcpy (m + 4, &v4, 4);
                n = 8;
            } else if (inet_pton (AF_INET6, host, &v6) == 1) {
                m[3] = 4;
                memcpy (m + 4, &v6, 16);
                n = 20;
            } else {
                size_t len = strlen (host);
                if (len > 255)
                    nd_die ("hostname too long");
                m[3] = 3;
                m[4] = len;
                memcpy (m + 5, host, len);
                n = 5 + len;
            }
            m[n++] = number >> 8;
            m[n++] = number;
            nd_proxy_write (fd, m, n);
            nd_proxy_read (fd, m, 4, 4);
            if (m[1]) {
                static const char *const why[] = {
                    "General SOCKS server failure", "Connection not allowed by ruleset", "Network unreachable",
                    "Host unreachable", "Connection refused", "TTL expired", "Command not supported",
                    "Address type not supported" };
                nd_die ("connection failed, SOCKSv5 error: %s", m[1] <= 8 ? why[m[1] - 1] : "Unknown error");
            }
            if (m[3] != 1 && m[3] != 4)
                nd_die ("connection failed, unsupported address type");
            nd_proxy_read (fd, m + 4, m[3] == 1 ? 6 : 18, m[3] == 1 ? 6 : 18);
            return fd;
        }
        if (nd.proxy == ND_SOCKS4) {
            struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *found;
            int error = getaddrinfo (host, port, &hints, &found);
            if (error)
                nd_die ("getaddrinfo(\"%s\", \"%s\"): %s", host, port, bos_gai_text (error));
            m[0] = 4, m[1] = 1, m[2] = number >> 8, m[3] = number;
            memcpy (m + 4, &((struct sockaddr_in *) found->ai_addr)->sin_addr, 4);
            m[8] = 0;
            freeaddrinfo (found);
            nd_proxy_write (fd, m, 9);
            nd_proxy_read (fd, m, 8, 8);
            if (m[1] != 90)
                nd_die ("connection failed, SOCKSv4 error: %s",
                        m[1] == 91 ? "Request rejected or failed"
                        : m[1] == 92 ? "Request rejected because SOCKS server cannot connect to identd on the client"
                        : m[1] == 93 ? "Request rejected because the client program and identd report different user-ids"
                        : "Unknown error");
            return fd;
        }
        char *password = attempt ? nd_proxy_password () : NULL;
        if (attempt && !password)
            nd_die ("Unable to read proxy passphrase");
        int v6_host = strchr (host, ':') != NULL;
        n = snprintf (line, sizeof line, "CONNECT %s%s%s:%s HTTP/1.0\r\n", v6_host ? "[" : "", host, v6_host ? "]" : "",
                      port_text);
        nd_proxy_write (fd, line, n);
        if (password) {
            char both[600], coded[804];
            n = snprintf (both, sizeof both, "%.300s:%s", nd.proxy_user, password);
            nd_base64 ((unsigned char *) both, n, coded);
            n = snprintf (line, sizeof line, "Proxy-Authorization: Basic %s\r\n", coded);
            nd_proxy_write (fd, line, n);
            memset (password, 0, strlen (password));
        }
        nd_proxy_write (fd, "\r\n", 2);
        nd_proxy_line (fd, line, sizeof line);
        int again = nd.proxy_user && (!strncmp (line, "HTTP/1.0 407 ", 13) || !strncmp (line, "HTTP/1.1 407 ", 13));
        if (!again && strncmp (line, "HTTP/1.0 200 ", 13) && strncmp (line, "HTTP/1.1 200 ", 13))
            nd_die ("Proxy error: \"%s\"", line);
        while (!again && *line)
            nd_proxy_line (fd, line, sizeof line);
        if (!again)
            return fd;
        close (fd);
        nd.fds[0] = -1;
    }
    nd_end (1);
}

/* ---- ports ---- */

struct nd_ports { int *list; size_t n, room; };

static void
nd_add_port (struct nd_ports *ports, int port)
{
    if (ports->n == ports->room)
        ports->list = xrealloc (ports->list, (ports->room = ports->room * 2 + 16) * sizeof *ports->list);
    ports->list[ports->n++] = port;
}

/* The ports that TEXT names: a service, a number or a range. */
static void
nd_read_ports (struct nd_ports *ports, const char *text)
{
    struct servent *service = getservbyname (text, nd_kind ());
    if (service) {
        nd_add_port (ports, ntohs (service->s_port));
        return;
    }
    const char *dash = strchr (text, '-');
    if (!dash || dash == text) {
        nd_add_port (ports, nd_number (text, 1, 65535, "port number"));
        return;
    }
    char *low = savestring (text);
    low[dash - text] = '\0';
    int from = nd_number (low, 1, 65535, "port number"), to = nd_number (dash + 1, 1, 65535, "port number");
    free (low);
    if (from > to) {
        int other = from;
        from = to;
        to = other;
    }
    for (int port = from; port <= to; port++)
        nd_add_port (ports, port);
}

/* ---- the two sides ---- */

static void
nd_say_where (const char *what, const struct sockaddr *at, socklen_t len, const char *path)
{
    char host[NI_MAXHOST], port[NI_MAXSERV];
    if (at->sa_family == AF_UNIX) {
        fprintf (stderr, "%s on %s\n", what, path);
        return;
    }
    int error = getnameinfo (at, len, host, sizeof host, port, sizeof port,
                             NI_NUMERICSERV | (nd.numeric ? NI_NUMERICHOST : 0));
    if (error)
        nd_tell ("getnameinfo: %s", bos_gai_text (error));
    else
        fprintf (stderr, "%s on %s %s\n", what, host, port);
}

/* A socket that waits at PATH, or at HOST and PORT. */
static int
nd_wait_at (const char *host, const char *port)
{
    int fd = -1, error, on = 1;
    if (nd.family == AF_UNIX) {
        struct sockaddr_un at = { .sun_family = AF_UNIX };
        struct stat st;
        if (strlen (host) >= sizeof at.sun_path)
            nd_die ("%s", strerror (ENAMETOOLONG));
        strcpy (at.sun_path, host);
        nd.fds[0] = fd = socket (AF_UNIX, (nd.udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC, 0);
        /* A socket left there by an earlier run goes; other files stay. */
        if (!lstat (host, &st) && S_ISSOCK (st.st_mode))
            unlink (host);
        if (fd < 0 || bind (fd, (struct sockaddr *) &at, sizeof at))
            nd_die ("%s", strerror (errno));
        if (nd.verbose)
            nd_say_where ("Bound", (struct sockaddr *) &at, sizeof at, host);
        if (!nd.udp && listen (fd, 5))
            nd_die ("%s", strerror (errno));
        if (nd.verbose && !nd.udp)
            nd_say_where ("Listening", (struct sockaddr *) &at, sizeof at, host);
        return fd;
    }
    struct addrinfo *found = nd_look_up (host, port, 1, &error), *a;
    if (error)
        nd_die ("getaddrinfo: %s", bos_gai_text (error));
    for (a = found; a; a = a->ai_next) {
        fd = nd_socket (a);
        if (fd < 0)
            continue;
        nd.fds[0] = fd;
        setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
        setsockopt (fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof on);
        nd_socket_options (fd, a->ai_family);
        if (!bind (fd, a->ai_addr, a->ai_addrlen))
            break;
        error = errno;
        close (fd);
        nd.fds[0] = fd = -1;
        errno = error;
    }
    error = errno;
    freeaddrinfo (found);
    errno = error;
    if (fd < 0 || (!nd.udp && listen (fd, 1)))
        nd_die ("%s", strerror (errno));
    if (nd.verbose) {
        struct sockaddr_storage at;
        socklen_t len = sizeof at;
        if (!getsockname (fd, (struct sockaddr *) &at, &len))
            nd_say_where (nd.udp ? "Bound" : "Listening", (struct sockaddr *) &at, len, NULL);
    }
    return fd;
}

static void
nd_serve (const char *host, const char *port)
{
    int fd = nd_wait_at (host, port);
    do {
        struct sockaddr_storage peer;
        socklen_t len = sizeof peer;
        if (nd.udp && nd.keep) {
            nd_session (fd);
            continue;
        }
        if (nd.udp) {
            /* The first to send something is the other side from then on. */
            char byte;
            ssize_t r;
            do
                r = recvfrom (fd, &byte, 1, MSG_PEEK, (struct sockaddr *) &peer, &len);
            while (r < 0 && errno == EINTR);
            if (r < 0)
                nd_die ("%s", strerror (errno));
            if (len > sizeof (sa_family_t) && connect (fd, (struct sockaddr *) &peer, len))
                nd_die ("%s", strerror (errno));
            if (nd.verbose)
                nd_say_where ("Connection received", (struct sockaddr *) &peer, len, host);
            nd_session (fd);
            continue;
        }
        int other;
        do
            other = accept4 (fd, (struct sockaddr *) &peer, &len, SOCK_CLOEXEC);
        while (other < 0 && errno == EINTR);
        if (other < 0)
            nd_die ("%s", strerror (errno));
        nd.fds[1] = other;
        if (nd.verbose) {
            peer.ss_family = nd.family == AF_UNIX ? AF_UNIX : peer.ss_family;
            nd_say_where ("Connection received", (struct sockaddr *) &peer, len, host);
        }
        nd_session (other);
    } while (nd.keep);
}

static int
nd_reach_unix (const char *path)
{
    struct sockaddr_un to = { .sun_family = AF_UNIX }, own = { .sun_family = AF_UNIX };
    int fd = nd.fds[0] = socket (AF_UNIX, (nd.udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC, 0);
    if (fd < 0)
        nd_die ("%s", strerror (errno));
    if (strlen (path) >= sizeof to.sun_path)
        nd_die ("%s: %s", path, strerror (ENAMETOOLONG));
    strcpy (to.sun_path, path);
    if (nd.udp) {
        /* It needs a name for the answers. */
        const char *name = nd.source;
        if (!name) {
            const char *base = getenv ("TMPDIR");
            nd.tmp_dir = xmalloc ((base ? strlen (base) : 4) + 32);
            sprintf (nd.tmp_dir, "%s/nc-XXXXXX", base && *base ? base : "/tmp");
            if (!mkdtemp (nd.tmp_dir)) {
                free (nd.tmp_dir);
                nd.tmp_dir = NULL;
                nd_die ("mktemp failed: %s", strerror (errno));
            }
            nd.tmp_sock = xmalloc (strlen (nd.tmp_dir) + 12);
            sprintf (nd.tmp_sock, "%s/recv.sock", nd.tmp_dir);
            name = nd.tmp_sock;
        }
        if (strlen (name) >= sizeof own.sun_path)
            nd_die ("%s", strerror (ENAMETOOLONG));
        strcpy (own.sun_path, name);
        if (bind (fd, (struct sockaddr *) &own, sizeof own))
            nd_die ("%s", strerror (errno));
        if (nd.verbose)
            nd_say_where ("Bound", (struct sockaddr *) &own, sizeof own, name);
    }
    if (nd_connect (fd, (struct sockaddr *) &to, sizeof to))
        nd_die ("%s: %s", path, strerror (errno));
    return fd;
}

static void
nd_call (const char *host, char **words)
{
    struct nd_ports ports = { 0 };
    int status = 1;
    for (; *words; words++)
        nd_read_ports (&ports, *words);
    if (nd.random)
        for (size_t i = ports.n; i > 1; i--) {
            size_t other = random () % i;
            int port = ports.list[i - 1];
            ports.list[i - 1] = ports.list[other];
            ports.list[other] = port;
        }
    for (size_t i = 0; i < ports.n; i++) {
        char port[8], address[NI_MAXHOST + 4] = "";
        snprintf (port, sizeof port, "%d", ports.list[i]);
        int fd = nd.proxy_at ? nd_reach_by_proxy (host, port, port) : nd_reach (host, port, address, sizeof address);
        if (nd.proxy_at)
            *address = '\0';
        if (fd < 0)
            continue;
        status = 0;
        if (nd.zero && nd.udp && !nd_udp_answers (fd))
            status = 1;
        else if (nd.zero || (nd.verbose && !nd.udp)) {
            struct servent *service = nd.numeric ? NULL : getservbyport (htons (ports.list[i]), nd_kind ());
            fprintf (stderr, "Connection to %s%s %s port [%s/%s] succeeded!\n", host, address, port, nd_kind (),
                     service ? service->s_name : "*");
        }
        if (nd.pass_fd)
            nd_pass (fd);
        if (!nd.zero)
            nd_session (fd);
        else {
            close (fd);
            nd.fds[0] = -1;
        }
    }
    free (ports.list);
    nd_end (status);
}

static void
nd_help (void)
{
    fputs ("OpenBSD netcat (Debian patchlevel 1.229-1)\n", stderr);
    fputs (nd_usage_text, stderr);
    fputs ("\tOptions:\n"
           "\t\t-4, -6\t\tOnly IPv4, or only IPv6\n"
           "\t\t-b\t\tLet UDP packets go to broadcast addresses\n"
           "\t\t-C\t\tEnd the lines that are sent with CR and LF\n"
           "\t\t-D\t\tTurn on debugging of the socket\n"
           "\t\t-d\t\tDo not read standard input\n"
           "\t\t-F\t\tHand the connected socket to standard output\n"
           "\t\t-h\t\tShow this text\n"
           "\t\t-I, -O length\tSize of the receive or send buffer\n"
           "\t\t-i interval\tSeconds between the lines that are sent\n"
           "\t\t-k\t\tWith -l: wait for the next connection after one ends\n"
           "\t\t-l\t\tWait for a connection\n"
           "\t\t-M, -m ttl\tHops for sent packets, and the fewest for received ones\n"
           "\t\t-N\t\tClose the sending side at the end of standard input\n"
           "\t\t-n\t\tDo not look up names\n"
           "\t\t-P proxyuser\tName to log in at the proxy\n"
           "\t\t-p port\t\tUse this port on this side\n"
           "\t\t-q secs\t\tEnd this long after the end of standard input\n"
           "\t\t-r\t\tTake the ports in random order\n"
           "\t\t-s sourceaddr\tUse this address on this side\n"
           "\t\t-T keyword\tType of service\n"
           "\t\t-t\t\tRefuse the options that TELNET asks for\n"
           "\t\t-U\t\tUse a Unix socket\n"
           "\t\t-u\t\tUse UDP\n"
           "\t\t-v\t\tSay more\n"
           "\t\t-W recvlimit\tEnd after receiving this many packets\n"
           "\t\t-w timeout\tSeconds to connect, and to wait when nothing happens\n"
           "\t\t-X proto\tKind of proxy: 4, 5 (SOCKS) or connect\n"
           "\t\t-x addr[:port]\tConnect by this proxy\n"
           "\t\t-Z\t\tUse DCCP\n"
           "\t\t-z\t\tOnly connect, and send nothing\n"
           "\tA port may be a number, a name or a range: low-high\n", stderr);
    nd_end (0);
}

static void
nd_main (WORD_LIST *list)
{
    static const char takes_value[] = "IiMmOPpqsTVWwXx";
    const char *proxy_kind = NULL;
    char *words[4096];
    int n = 0, stop = 0, posix = getenv ("POSIXLY_CORRECT") != NULL;
    for (; list; list = list->next) {
        char *word = list->word->word;
        if (stop || word[0] != '-' || !word[1]) {
            if (n < 4095)
                words[n++] = word;
            stop |= posix;
            continue;
        }
        if (!strcmp (word, "--")) {
            stop = 1;
            continue;
        }
        for (char *p = word + 1; *p; p++) {
            char *value = NULL;
            if (strchr (takes_value, *p)) {
                char *option = p;
                if (p[1])
                    value = p + 1;
                else if (list->next)
                    value = (list = list->next)->word->word;
                else {
                    nd_tell ("option requires an argument -- '%c'", *option);
                    nd_usage ();
                }
            }
            switch (*p) {
            case '4': nd.family = AF_INET; break;
            case '6': nd.family = AF_INET6; break;
            case 'b': nd.broadcast = 1; break;
            case 'C': nd.crlf = 1; break;
            case 'D': nd.debug = 1; break;
            case 'd': nd.no_stdin = 1; break;
            case 'F': nd.pass_fd = 1; break;
            case 'h': nd_help (); break;
            case 'I': nd.in_room = nd_number (value, 1, 65536 << 14, "TCP receive window"); break;
            case 'i': nd.interval = nd_number (value, 0, UINT_MAX, "interval") * 1000; break;
            case 'k': nd.keep = 1; break;
            case 'l': nd.listen = 1; break;
            case 'M':
            case 'm': {
                char *end;
                long n = strtol (value, &end, 10);
                if (!*value || *end || n < 0)
                    nd_die ("%s is invalid", *p == 'M' ? "ttl" : "minttl");
                if (n > 255)
                    nd_die ("%s is too large", *p == 'M' ? "ttl" : "minttl");
                *(*p == 'M' ? &nd.ttl : &nd.min_ttl) = n;
                break;
            }
            case 'N': nd.half = 1; break;
            case 'n': nd.numeric = 1; break;
            case 'O': nd.out_room = nd_number (value, 1, 65536 << 14, "TCP send window"); break;
            case 'P': nd.proxy_user = value; break;
            case 'p': nd.source_port = value; break;
            case 'q': nd.quit = nd_number (value, INT_MIN, INT_MAX / 1000, "quit timer") * 1000; break;
            case 'r': nd.random = 1; break;
            case 'S': nd_die ("TCP MD5 signatures are not supported"); break;
            case 's': nd.source = value; break;
            case 'T': nd.tos = nd_tos (value); break;
            case 't': nd.telnet = 1; break;
            case 'U': nd.family = AF_UNIX; break;
            case 'u': nd.udp = 1; break;
            case 'V': nd_die ("no alternate routing table support available"); break;
            case 'v': nd.verbose = 1; break;
            case 'W': nd.most = nd_number (value, 1, INT_MAX, "receive limit"); break;
            case 'w': nd.wait = nd_number (value, 0, INT_MAX / 1000, "timeout") * 1000; break;
            case 'X': proxy_kind = value; break;
            case 'x': nd.proxy_at = value; break;
            case 'Z': nd.dccp = 1; break;
            case 'z': nd.zero = 1; break;
            default:
                nd_tell ("invalid option -- '%c'", *p);
                nd_usage ();
            }
            if (proxy_kind) {
                nd.proxy = !strcasecmp (proxy_kind, "connect") ? ND_CONNECT : !strcmp (proxy_kind, "4") ? ND_SOCKS4
                    : !strcmp (proxy_kind, "5") ? ND_SOCKS5 : ND_NO_PROXY;
                if (!nd.proxy)
                    nd_die ("unsupported proxy protocol");
                proxy_kind = NULL;
            }
            if (value)
                break;
        }
    }
    words[n] = NULL;
    const char *host = words[0], *port = NULL;
    int unix_socket = nd.family == AF_UNIX;
    if (nd.dccp && nd.udp)
        nd_die ("cannot use -u and -Z");
    if (unix_socket) {
        if (nd.source && !(nd.udp && !nd.listen))
            nd_usage ();
        if (n > 1 || nd.source_port)
            nd_die ("cannot use port with -U");
        if (!n && nd.listen)
            nd_die ("missing socket pathname");
        if (!n)
            nd_usage ();
    } else if (nd.listen) {
        if (n > 2 || (n && (nd.source || nd.source_port)))
            nd_usage ();
        port = n ? words[n - 1] : nd.source_port;
        host = n > 1 ? words[0] : n ? NULL : nd.source;
        if (!port)
            nd_die ("missing port number");
    } else {
        if (!n)
            nd_usage ();
        if (n < 2)
            nd_die ("missing port number");
    }
    if (nd.listen && nd.zero)
        nd_die ("cannot use -z and -l");
    if (nd.keep && !nd.listen)
        nd_die ("must use -l with -k");
    if (nd.proxy_at) {
        if (nd.udp)
            nd_die ("no proxy support for UDP mode");
        if (nd.listen)
            nd_die ("no proxy support for listen");
        if (unix_socket)
            nd_die ("no proxy support for unix sockets");
        if (nd.source)
            nd_die ("no proxy support for local source address");
        if (!nd.proxy)
            nd.proxy = ND_SOCKS5;
    }
    if (nd.listen) {
        nd_serve (host, port);
        nd_end (0);
    }
    if (unix_socket) {
        int fd = nd_reach_unix (host);
        if (nd.pass_fd)
            nd_pass (fd);
        if (!nd.zero)
            nd_session (fd);
        nd_end (0);
    }
    nd_call (host, words + 1);
}

static int
nd_run (WORD_LIST *list)
{
    memset (&nd, 0, sizeof nd);
    nd.fds[0] = nd.fds[1] = nd.fds[2] = nd.tos = nd.ttl = nd.min_ttl = -1;
    nd.wait = nd.quit = -1;
    if (!setjmp (nd.out))
        nd_main (list);
    for (int i = 0; i < 3; i++)
        if (nd.fds[i] >= 0)
            close (nd.fds[i]);
    if (nd.tmp_sock) {
        unlink (nd.tmp_sock);
        free (nd.tmp_sock);
    }
    if (nd.tmp_dir) {
        rmdir (nd.tmp_dir);
        free (nd.tmp_dir);
    }
    fflush (stderr);
    return nd.status;
}

/* Without a child: signals end this process as they end any program, unless
   the script has a trap for them. */
static int
nd_run_here (WORD_LIST *list)
{
    static const int numbers[] = { SIGHUP, SIGINT, SIGTERM };
    struct sigaction before[3], usual = { .sa_handler = SIG_DFL };
    int changed[3] = { 0 };
    for (int i = 0; i < 3; i++)
        if (!sigaction (numbers[i], NULL, &before[i]) && before[i].sa_handler != SIG_IGN &&
            !signal_is_trapped (numbers[i]))
            changed[i] = !sigaction (numbers[i], &usual, NULL);
    int status = nd_run (list);
    for (int i = 0; i < 3; i++)
        if (changed[i])
            sigaction (numbers[i], &before[i], NULL);
    return status;
}

/* A child does the work, so that ^C ends it and not the shell. A process
   that the shell started for this command alone, as for `nc -l 1 &', does it
   itself: a signal to it must reach nc. */
static int
nd_command (WORD_LIST *list)
{
    fflush (stdout);
    if (subshell_environment & (SUBSHELL_ASYNC | SUBSHELL_PIPE) || find_variable ("BASHOS_SHIM_COMMAND"))
        return nd_run_here (list);
    bos_child_wait guard;
    if (bos_child_wait_begin (&guard) < 0) {
        builtin_error ("cannot guard SIGCHLD: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    pid_t shell = getpid (), pid = fork ();
    if (!pid) {
        bos_child_wait_child (&guard);
        /* `bash -c "nc -l 1"' is nc itself elsewhere: when that process is
           ended, nothing may go on listening. */
        if (prctl (PR_SET_PDEATHSIG, SIGTERM) < 0 || getppid () != shell)
            _exit (128 + SIGTERM);
        _exit (nd_run (list));
    }
    int status = 1 << 8;
    if (pid < 0)
        builtin_error ("fork: %s", strerror (errno));
    else
        while (bos_waitpid (pid, &status, 0) < 0 && errno == EINTR)
            ;
    bos_child_wait_end (&guard);
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

#endif
