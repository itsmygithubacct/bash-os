/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* Debian nc. The poll loop, TOS handling and help are adapted from
   netcat-openbsd 1.229, netcat.c, with Debian's observed option meanings. */
/*
 * Copyright (c) 2001 Eric Jackson <ericj@monkey.org>
 * Copyright (c) 2015 Bob Beck.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *   notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *   notice, this list of conditions and the following disclaimer in the
 *   documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *   derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
#ifndef BOS_NC_DEBIAN_H
#define BOS_NC_DEBIAN_H

#include <poll.h>
#include "clock.h"
#include <setjmp.h>
#include <stdarg.h>
#include <netinet/ip.h>
#include <termios.h>
#include "run-apart.h"
#include "gai-text.h"
#include "base64.h"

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
        if (!strcmp (names[i].name, text))
            return names[i].value;
    char *end;
    int hex = text[0] == '0' && text[1] == 'x';
    long n = strtol (text, &end, hex ? 16 : 10);
    if (end == text || (!hex && *end) || n < 0 || n > 255)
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
    unsigned char raw[ND_BUFFER], to_net[2 * ND_BUFFER], from_net[ND_BUFFER];
    size_t n_out = 0, at_out = 0;
    size_t n_net = 0, at_net = 0;
    int in_open = !nd.no_stdin, net_open = 1, shut = 0, last = 0;
    struct stat output;
    size_t write_size = !fstat (STDOUT_FILENO, &output) && !S_ISFIFO (output.st_mode) ? ND_BUFFER : PIPE_BUF;
    unsigned long long received = 0;
    long long next_line = 0;
    for (;;) {
        long long now = bos_now_ms ();
        int sent_all = !in_open && at_net == n_net && now >= next_line;
        /* With -q a listener does not wait for the other side. */
        if (at_out == n_out && sent_all && (!net_open || (nd.quit >= 0 && (nd.listen || nd.udp))))
            return;
        /* Debian's nc notices the missing input of -d when something comes. */
        if (sent_all && !shut && (!nd.no_stdin || received) && (nd.half || nd.quit >= 0)) {
            shutdown (fd, SHUT_WR);
            shut = 1;
        }
        /* Keep each direction moving independently under back pressure. */
        struct pollfd p[] = {
            { .fd = in_open && at_net == n_net ? STDIN_FILENO : -1, .events = POLLIN },
            { .fd = fd, .events = net_open && at_out == n_out ? POLLIN : 0 },
            { .fd = at_out < n_out ? STDOUT_FILENO : -1, .events = POLLOUT }
        };
        long long limit = nd.wait >= 0 ? now + nd.wait : -1;
        int own = 0;                    /* the limit is the time of the next line */
        if (next_line > now) {
            if (limit < 0 || next_line < limit)
                limit = next_line, own = 1;
        } else if (at_net < n_net)
            p[1].events |= POLLOUT;
        /* A listener whose caller is done sends what is there, and ends. */
        if (!net_open && nd.listen && at_net == n_net && at_out == n_out)
            limit = own = 0;
        if (!p[1].events)
            p[1].fd = -1;
        int delay = limit < 0 ? -1 : limit <= now ? 0 : limit - now > INT_MAX ? INT_MAX : (int) (limit - now);
        int ready = poll (p, 3, delay);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0)
            nd_die ("polling error: %s", strerror (errno));
        if (!ready) {
            if (own)
                continue;
            return;
        }
        if (p[2].revents) {
            /* A pipe may have just PIPE_BUF bytes free after POLLOUT. */
            size_t n = n_out - at_out;
            ssize_t written = write (STDOUT_FILENO, from_net + at_out, n > write_size ? write_size : n);
            if (written > 0)
                at_out += written;
            else if (!written || (errno != EINTR && errno != EAGAIN)) {
                at_out = n_out = 0;
                net_open = 0;
                shutdown (fd, SHUT_RD);
            }
        }
        if ((p[1].events & POLLIN) && (p[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            ssize_t got = recv (fd, from_net, sizeof from_net, MSG_DONTWAIT);
            if (got < 0 && (errno == EINTR || errno == EAGAIN))
                continue;
            if (got < 0 || (!got && !nd.udp)) {
                net_open = 0;
                if (got < 0)
                    in_open = 0;
            } else {
                n_out = got;
                at_out = 0;
                if (nd.telnet)
                    nd_refuse (fd, from_net, got);
                if (++received == (unsigned long long) nd.most)
                    net_open = in_open = 0;
            }
        }
        if (p[1].revents & (POLLERR | POLLNVAL | POLLHUP) && !(p[1].revents & POLLOUT)) {
            in_open = 0;
            at_net = n_net;
        }
        if (p[1].revents & POLLOUT && at_net < n_net) {
            size_t n = n_net - at_net;
            const unsigned char *data = to_net + at_net;
            int crlf = 0;
            if (nd.udp && nd.crlf) {
                /* Debian writes a replacement CRLF separately. Each
                   such write is a datagram, even for consecutive LFs. */
                const unsigned char *lf = memchr (data, '\n', n);
                if (lf) {
                    int prev = lf == to_net ? last : lf[-1];
                    if (prev == '\r') n = lf - data + 1;
                    else if (lf != data) n = lf - data;
                    else {
                        data = (const unsigned char *) "\r\n";
                        n = 2;
                        crlf = 1;
                    }
                }
            } else if (nd.interval > 0) {
                const unsigned char *end = memchr (data, '\n', n);
                if (end) n = end - data + 1;
            }
            ssize_t sent = send (fd, data, n, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (sent > 0) {
                at_net += crlf ? 1 : (size_t) sent;
                if (nd.udp && nd.crlf && at_net == n_net) last = to_net[n_net - 1];
            } else if (sent < 0 && errno != EINTR && errno != EAGAIN) {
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
                next_line = bos_now_ms () + nd.interval;
        }
        if (in_open && p[0].revents) {
            int convert = nd.crlf && !nd.udp;
            ssize_t got = read (STDIN_FILENO, convert ? raw : to_net, ND_BUFFER);
            if (got < 0 && (errno == EINTR || errno == EAGAIN))
                continue;
            if (got <= 0)
                in_open = 0;
            else {
                at_net = 0;
                n_net = convert ? nd_line_ends (raw, got, to_net, &last) : (size_t) got;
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
    bos_base64_encode (data, n, out, bos_base64_letters, 1);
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
    if (strlen (nd.proxy_at) >= sizeof at)
        nd_die ("hostname too long");
    strcpy (at, nd.proxy_at);
    if (*at == '[') {
        char *end = strchr (at, ']');
        if (!end)
            nd_die ("missing closing bracket in proxy");
        if (end[1] && end[1] != ':')
            nd_die ("garbage proxy port delimiter");
    }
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
        if (n < 0 || (size_t) n >= sizeof line || strpbrk (host, "\r\n"))
            nd_die ("invalid destination");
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
    if (ports->n >= 65535)
        nd_die ("too many ports");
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
            nd.tmp_dir = savestring ("/tmp/nc-XXXXXX");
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
    fputs ("\tCommand Summary:\n"
           "\t\t-4\t\tUse IPv4\n"
           "\t\t-6\t\tUse IPv6\n"
           "\t\t-b\t\tAllow broadcast\n"
           "\t\t-C\t\tSend CRLF as line-ending\n"
           "\t\t-D\t\tEnable the debug socket option\n"
           "\t\t-d\t\tDetach from stdin\n"
           "\t\t-F\t\tPass socket fd\n"
           "\t\t-h\t\tThis help text\n"
           "\t\t-I length\tTCP receive buffer length\n"
           "\t\t-i interval\tDelay interval for lines sent, ports scanned\n"
           "\t\t-k\t\tKeep inbound sockets open for multiple connects\n"
           "\t\t-l\t\tListen mode, for inbound connects\n"
           "\t\t-M ttl\t\tOutgoing TTL / Hop Limit\n"
           "\t\t-m minttl\tMinimum incoming TTL / Hop Limit\n"
           "\t\t-N\t\tShutdown the network socket after EOF on stdin\n"
           "\t\t-n\t\tSuppress name/port resolutions\n"
           "\t\t-O length\tTCP send buffer length\n"
           "\t\t-P proxyuser\tUsername for proxy authentication\n"
           "\t\t-p port\t\tSpecify local port for remote connects\n"
           "\t\t-q secs\t\tquit after EOF on stdin and delay of secs\n"
           "\t\t-r\t\tRandomize remote ports\n"
           "\t\t-S\t\tEnable the TCP MD5 signature option\n"
           "\t\t-s sourceaddr\tLocal source address\n"
           "\t\t-T keyword\tTOS value\n"
           "\t\t-t\t\tAnswer TELNET negotiation\n"
           "\t\t-U\t\tUse UNIX domain socket\n"
           "\t\t-u\t\tUDP mode\n"
           "\t\t-V rtable\tSpecify alternate routing table\n"
           "\t\t-v\t\tVerbose\n"
           "\t\t-W recvlimit\tTerminate after receiving a number of packets\n"
           "\t\t-w timeout\tTimeout for connects and final net reads\n"
           "\t\t-X proto\tProxy protocol: \"4\", \"5\" (SOCKS) or \"connect\"\n"
           "\t\t-x addr[:port]\tSpecify proxy address and port\n"
           "\t\t-Z\t\tDCCP mode\n"
           "\t\t-z\t\tZero-I/O mode [used for scanning]\n"
           "\tPort numbers can be individual or ranges: lo-hi [inclusive]\n", stderr);
    nd_end (0);
}

static void
nd_main (char **args)
{
    static const char takes_value[] = "IiMmOPpqsTVWwXx";
    const char *proxy_kind = NULL;
    char **words = args;
    int n = 0, stop = 0, posix = getenv ("POSIXLY_CORRECT") != NULL;
    for (; *args; args++) {
        char *word = *args;
        if (stop || word[0] != '-' || !word[1]) {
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
                else if (args[1])
                    value = *++args;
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
                if (!*value || *end)
                    nd_die ("%s is invalid", *p == 'M' ? "ttl" : "minttl");
                if (n < 0)
                    nd_die ("%s is too small", *p == 'M' ? "ttl" : "minttl");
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
            case 'q': nd.quit = nd_number (value, INT_MIN, INT_MAX, "quit timer") * 1000; break;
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
    if (nd.dccp && unix_socket && (n || nd.listen))
        nd_die ("cannot use -Z and -U");
    if (unix_socket) {
        if (nd.pass_fd && (n || nd.listen))
            nd_die ("cannot use -F and -U");
        if (nd.listen && !n && nd.source) {
            host = nd.source;
            nd.source = NULL;
            n = 1;
        }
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
    if (nd.udp) nd.dccp = 0;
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
        if (!nd.zero)
            nd_session (fd);
        nd_end (0);
    }
    nd_call (host, words + 1);
}

static void
nd_run (int argc, char **argv)
{
    (void) argc;
    /* Do not let a socket reuse a closed standard descriptor. */
    for (int i = 0; i <= STDERR_FILENO; i++)
        if (fcntl (i, F_GETFD) < 0 && open ("/dev/null", O_RDONLY) < 0)
            _exit (1);
    memset (&nd, 0, sizeof nd);
    nd.fds[0] = nd.fds[1] = nd.fds[2] = nd.tos = nd.ttl = nd.min_ttl = -1;
    nd.wait = nd.quit = -1;
    if (!setjmp (nd.out))
        nd_main (argv + 1);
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
    _exit (nd.status);
}

static int
nd_command (WORD_LIST *list)
{
    return bos_run_apart (list, nd_run);
}

#endif
