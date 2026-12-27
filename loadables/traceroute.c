/* SPDX-License-Identifier: MIT */
/* traceroute: the routers on the way to a host. Written for bash-os from
   traceroute(8), the RFCs of the protocols and the observed behaviour of
   version 2.1.6 of the one for Linux. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netinet/icmp6.h>
#include <netinet/ip_icmp.h>
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "trace-net.h"

#ifndef SOCK_DCCP
#  define SOCK_DCCP 6
#endif
#ifndef IPPROTO_DCCP
#  define IPPROTO_DCCP 33
#endif
#ifndef IPPROTO_UDPLITE
#  define IPPROTO_UDPLITE 136
#endif

extern char *this_command_name;

enum tr_method { TR_PORTS, TR_UDP, TR_UDPLITE, TR_ICMP, TR_TCP, TR_CONNECT, TR_DCCP, TR_RAW, TR_METHODS };
static const char *const tr_names[TR_METHODS] =
    { "default", "udp", "udplite", "icmp", "tcp", "tcpconn", "dccp", "raw" };

enum { TR_FIN = 1, TR_SYN = 2, TR_RST = 4, TR_PSH = 8, TR_ACK = 16, TR_URG = 32, TR_ECE = 64, TR_CWR = 128 };
enum { TR_MOST = 65000, TR_GATES = 127, TR_WINDOW = 5840, TR_SCALE = 2 };

struct tr_probe {
    int sent, done, last;               /* last: the way ends at this hop */
    int fd;                             /* its own socket, or -1 */
    int port;                           /* or the sequence number */
    int holder;                         /* keeps the source port for -T */
    double start, end;
    union tn_address from;              /* family 0: from nobody else */
    int ttl;                            /* of the answer */
    char note[32], size[24];            /* "!H", "F=1500" */
    char *more;                         /* the extensions, or the flags of the answer */
};

static struct {
    enum tr_method method;
    int family, debug, whole, numeric, direct, extensions, registry, mtu, back;
    int first, hops, queries, together, port, source_port, tos, label, mark;
    int has_tos, has_label, has_mark;
    double longest, here, near, pause;
    const char *device, *host;
    int source;                         /* there is an address for it */
    union tn_address from, to, gate[TR_GATES];
    int gates;
    size_t size, header, data;          /* the packet, its IP header, the rest */
    /* of -O */
    int protocol, coverage, only_raw, only_dgram, flags, sack, stamps, scaling, system, fastopen, reuse, info;
    int show_mss, mss, tcp_wrapper;
    unsigned service;
    /* at work */
    int fd, is_dgram, id, next_port, last_mss;
    struct tr_probe *probes;
    int count, end;
} tr;

static unsigned char tr_packet[TR_MOST + 100];

/* ---- messages ---- */

static void __attribute__ ((format (printf, 1, 2), noreturn))
tr_misuse (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
    exit (2);
}

static void __attribute__ ((noreturn))
tr_fail (const char *what)
{
    int error = errno;
    fflush (stdout);
    fprintf (stderr, "\n%s: %s\n", what, strerror (error));
    exit (EXECUTION_FAILURE);
}

static int
tr_socket (int family, int type, int protocol)
{
    int fd = socket (family, type | SOCK_CLOEXEC, protocol);
    if (fd < 0 && errno == EPERM) {
        fflush (stdout);
        fprintf (stderr, "You do not have enough privileges to use this traceroute method.\nsocket: %s\n",
                 strerror (EPERM));
        exit (EXECUTION_FAILURE);
    }
    if (fd < 0)
        tr_fail ("socket");
    return fd;
}

/* ---- sockets ---- */

/* Give FD what the options ask for, and connect it to PORT of the host. */
static void
tr_prepare (int fd, int port, int source_port, int stream)
{
    int on = 1, value;
    union tn_address to = tr.to, from = tr.from;
    if (tr.debug && setsockopt (fd, SOL_SOCKET, SO_DEBUG, &on, sizeof on) < 0)
        tr_fail ("setsockopt SO_DEBUG");
    if (tr.has_mark && setsockopt (fd, SOL_SOCKET, SO_MARK, &tr.mark, sizeof tr.mark) < 0)
        tr_fail ("setsockopt SO_MARK");
    if (tr.device && setsockopt (fd, SOL_SOCKET, SO_BINDTODEVICE, tr.device, strlen (tr.device) + 1) < 0)
        tr_fail ("setsockopt SO_BINDTODEVICE");
    if (tr.reuse && setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) < 0)
        tr_fail ("setsockopt SO_REUSEADDR");
    if (tr.direct && setsockopt (fd, SOL_SOCKET, SO_DONTROUTE, &on, sizeof on) < 0)
        tr_fail ("setsockopt SO_DONTROUTE");
    if (tr.source || source_port) {
        from.sa.sa_family = tr.family;
        tn_set_port (&from, source_port);
        if (bind (fd, &from.sa, tn_size (&from)) < 0)
            tr_fail ("bind");
    }
    if (tr.family == AF_INET6) {
        value = tr.whole ? IPV6_PMTUDISC_PROBE : IPV6_PMTUDISC_DONT;
        if (setsockopt (fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &value, sizeof value) < 0
            && (!tr.whole || setsockopt (fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &(int){ IPV6_PMTUDISC_DO }, sizeof value) < 0))
            tr_fail ("setsockopt IPV6_MTU_DISCOVER");
        if (tr.has_tos && setsockopt (fd, IPPROTO_IPV6, IPV6_TCLASS, &tr.tos, sizeof tr.tos) < 0)
            tr_fail ("setsockopt IPV6_TCLASS");
        if (tr.has_label) {
            struct { struct in6_addr to; uint32_t label; uint8_t action, share; uint16_t flags, expires, linger;
                uint32_t pad; } ask = { .to = tr.to.in6.sin6_addr, .label = htonl (tr.label & 0xfffff),
                .share = 255, .flags = 1 };     /* create it, for anybody */
            if (setsockopt (fd, IPPROTO_IPV6, 32 /* IPV6_FLOWLABEL_MGR */, &ask, sizeof ask) < 0)
                tr_fail ("setsockopt IPV6_FLOWLABEL_MGR");
            if (setsockopt (fd, IPPROTO_IPV6, 33 /* IPV6_FLOWINFO_SEND */, &on, sizeof on) < 0)
                tr_fail ("setsockopt IPV6_FLOWINFO_SEND");
        }
        if (tr.has_label || tr.has_tos)
            to.in6.sin6_flowinfo = htonl ((tr.has_tos ? (tr.tos & 255) << 20 : 0)
                                          | (tr.has_label ? tr.label & 0xfffff : 0));
        if (tr.gates) {
            unsigned char route[8 + 16 * TR_GATES] = { 0, 2 * tr.gates, 2, tr.gates };
            for (int i = 0; i < tr.gates; i++)
                memcpy (route + 8 + 16 * i, &tr.gate[i].in6.sin6_addr, 16);
            if (setsockopt (fd, IPPROTO_IPV6, IPV6_RTHDR, route, 8 + 16 * tr.gates) < 0)
                tr_fail ("setsockopt IPV6_RTHDR");
        }
    } else {
        value = tr.whole ? IP_PMTUDISC_PROBE : IP_PMTUDISC_DONT;
        if (setsockopt (fd, IPPROTO_IP, IP_MTU_DISCOVER, &value, sizeof value) < 0)
            tr_fail ("setsockopt IP_MTU_DISCOVER");
        if (tr.has_tos && setsockopt (fd, IPPROTO_IP, IP_TOS, &tr.tos, sizeof tr.tos) < 0)
            tr_fail ("setsockopt IP_TOS");
        if (tr.gates) {                 /* no operation, then a loose source route */
            unsigned char route[4 + 4 * 9] = { 1, 131, 3 + 4 * (tr.gates + 1), 4 };
            for (int i = 0; i < tr.gates; i++)
                memcpy (route + 4 + 4 * i, &tr.gate[i].in.sin_addr, 4);
            memcpy (route + 4 + 4 * tr.gates, &tr.to.in.sin_addr, 4);
            if (setsockopt (fd, IPPROTO_IP, IP_OPTIONS, route, 8 + 4 * tr.gates) < 0)
                tr_fail ("setsockopt IP_OPTIONS");
        }
    }
    tn_want_details (fd, tr.family);
    if (stream)
        return;
    tn_set_port (&to, port);
    if (connect (fd, &to.sa, tn_size (&to)) < 0)
        tr_fail ("connect");
}

static int
tr_path_mtu (int fd)
{
    int mtu = 0;
    socklen_t size = sizeof mtu;
    if (tr.family == AF_INET6 ? getsockopt (fd, IPPROTO_IPV6, IPV6_MTU, &mtu, &size)
        : getsockopt (fd, IPPROTO_IP, IP_MTU, &mtu, &size))
        return 0;
    return mtu;
}

/* ---- TCP ---- */

static void
tr_put (unsigned char *to, unsigned value, int size)
{
    while (size--) {
        to[size] = value;
        value >>= 8;
    }
}

static unsigned
tr_get (const unsigned char *from, int size)
{
    unsigned value = 0;
    while (size--)
        value = value << 8 | *from++;
    return value;
}

static unsigned
tr_add (unsigned sum, const void *data, size_t size)
{
    const unsigned char *p = data;
    for (size_t i = 0; i < size; i++)
        sum += i % 2 ? p[i] : p[i] << 8;
    return (sum & 0xffff) + (sum >> 16);
}

static unsigned
tr_close_sum (unsigned sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return ~sum & 0xffff;
}

/* The setting NAME of the system for TCP. */
static int
tr_setting (const char *name)
{
    char path[64];
    int value = 0;
    snprintf (path, sizeof path, "/proc/sys/net/ipv4/tcp_%s", name);
    FILE *f = fopen (path, "re");
    if (f) {
        if (fscanf (f, "%d", &value) != 1)
            value = 0;
        fclose (f);
    }
    return value;
}

/* Make a TCP header in TO; how long it is. */
static size_t
tr_tcp_header (unsigned char *to, int source_port)
{
    size_t size = 20;
    memset (to, 0, 60);
    tr_put (to, source_port, 2);
    tr_put (to + 2, tr.port, 2);
    if (getentropy (to + 4, 4) < 0)
        tr_put (to + 4, tn_now () * 1000, 4);
    if (tr.flags & TR_ACK)
        if (getentropy (to + 8, 4) < 0)
            tr_put (to + 8, tn_now () * 999, 4);
    to[13] = tr.flags;
    tr_put (to + 14, TR_WINDOW, 2);
    if (tr.flags & TR_SYN) {
        to[size++] = 2;
        to[size++] = 4;
        tr_put (to + size, tr.last_mss, 2);
        size += 2;
        if (tr.stamps) {
            to[size++] = tr.sack ? 4 : 1;
            to[size++] = tr.sack ? 2 : 1;
            to[size++] = 8;
            to[size++] = 10;
            tr_put (to + size, (unsigned) (tn_now () * 1000), 4);
            size += 8;
        } else if (tr.sack) {
            to[size++] = 1;
            to[size++] = 1;
            to[size++] = 4;
            to[size++] = 2;
        }
        if (tr.scaling) {
            to[size++] = 1;
            to[size++] = 3;
            to[size++] = 3;
            to[size++] = TR_SCALE;
        }
        if (tr.fastopen) {
            to[size++] = 1;
            to[size++] = 1;
            to[size++] = 34;
            to[size++] = 2;
        }
    }
    to[12] = size / 4 << 4;
    return size;
}

/* Find the size of a segment among the options of the header AT; 0 for none. */
static unsigned
tr_find_mss (const unsigned char *at, size_t size, char *names, size_t room)
{
    unsigned mss = 0;
    size_t end = size > 12 ? (at[12] >> 4) * 4 : 0;
    if (end > size)
        end = size;
    for (size_t i = 20; i < end && at[i];) {
        size_t n = strlen (names);
        if (at[i] == 1) {
            i++;
            continue;
        }
        if (i + 1 >= end || at[i + 1] < 2 || i + at[i + 1] > end)
            break;
        if (at[i] == 2 && at[i + 1] == 4) {
            mss = tr_get (at + i + 2, 2);
            snprintf (names + n, room - n, ",mss=%u", mss);
        } else if (at[i] == 4)
            snprintf (names + n, room - n, ",sack");
        else if (at[i] == 8)
            snprintf (names + n, room - n, ",timestamps");
        else if (at[i] == 3)
            snprintf (names + n, room - n, ",window_scaling");
        i += at[i + 1];
    }
    return mss;
}

/* Describe the answer to a TCP packet. */
static char *
tr_tcp_answer (const unsigned char *at, size_t size)
{
    static const char *const flags[] = { "fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr" };
    char text[256] = "";
    for (int i = 0; i < 8; i++)
        if (at[13] >> i & 1)
            snprintf (text + strlen (text), sizeof text - strlen (text), ",%s", flags[i]);
    tr_find_mss (at, size, text, sizeof text);
    return *text ? strdup (text + 1) : NULL;
}

/* ---- sending ---- */

/* Open what all the probes share. */
static void
tr_open (void)
{
    tr.fd = -1;
    tr.id = getpid () & 0xffff;
    switch (tr.method) {
    case TR_ICMP: {
        int protocol = tr.family == AF_INET6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
        if (!tr.only_dgram)
            tr.fd = socket (tr.family, SOCK_RAW | SOCK_CLOEXEC, protocol);
        if (tr.fd < 0 && !tr.only_raw && (tr.fd = socket (tr.family, SOCK_DGRAM | SOCK_CLOEXEC, protocol)) >= 0)
            tr.is_dgram = 1;
        if (tr.fd < 0) {
            errno = EPERM;
            tr.fd = tr_socket (tr.family, SOCK_RAW, protocol);
        }
        tr_prepare (tr.fd, 0, 0, 0);
        break;
    }
    case TR_TCP:
        tr.fd = tr_socket (tr.family, SOCK_RAW, IPPROTO_TCP);
        tr_prepare (tr.fd, 0, 0, 0);
        if (tr.mss)
            tr.last_mss = tr.mss;
        else {
            tr.last_mss = tr_path_mtu (tr.fd) - (int) tr.header - 20;
            if (tr.last_mss <= 0 || tr.last_mss > 65535)
                tr.last_mss = tr.last_mss <= 0 ? 1460 : 65535;
        }
        tr.size = tr.header + tr_tcp_header (tr_packet, 0);
        break;
    case TR_RAW:
        tr.fd = tr_socket (tr.family, SOCK_RAW, tr.protocol);
        tr_prepare (tr.fd, 0, 0, 0);
        break;
    case TR_DCCP:
        tr.size = tr.header + 20;
        break;
    default: break;
    }
}

/* Wait for the errors of FD to be taken before it can send again. */
static ssize_t
tr_write (int fd, const void *data, size_t size)
{
    ssize_t n = send (fd, data, size, 0);
    if (n < 0 && fd == tr.fd && errno != EMSGSIZE)
        n = send (fd, data, size, 0);   /* that was an error of an earlier one */
    return n;
}

static int
tr_send_once (struct tr_probe *p, int ttl)
{
    size_t size = tr.data;
    int fd = tr.fd;
    ssize_t n;
    if (p->fd >= 0)
        fd = p->fd;                     /* the same probe again, but smaller */
    else
        switch (tr.method) {
        case TR_PORTS:
        case TR_UDP:
        case TR_UDPLITE:
            p->port = tr.port;
            if (tr.method == TR_PORTS)
                p->port = tr.next_port++;
            fd = p->fd = tr_socket (tr.family, SOCK_DGRAM, tr.method == TR_UDPLITE ? IPPROTO_UDPLITE : IPPROTO_UDP);
            if (tr.method == TR_UDPLITE)
                setsockopt (fd, IPPROTO_UDPLITE, 10 /* UDPLITE_SEND_CSCOV */, &tr.coverage, sizeof tr.coverage);
            tr_prepare (fd, p->port & 0xffff, tr.source_port, 0);
            break;
        case TR_CONNECT:
        case TR_DCCP:
            fd = p->fd = tr_socket (tr.family, (tr.method == TR_DCCP ? SOCK_DCCP : SOCK_STREAM) | SOCK_NONBLOCK,
                                    tr.method == TR_DCCP ? IPPROTO_DCCP : IPPROTO_TCP);
            tr_prepare (fd, tr.port, tr.source_port, 1);
            if (tr.method == TR_DCCP)
                setsockopt (fd, 269 /* SOL_DCCP */, 2 /* DCCP_SOCKOPT_SERVICE */, &tr.service, sizeof tr.service);
            break;
        case TR_ICMP: p->port = tr.next_port++ & 0xffff; break;
        case TR_TCP:
            p->port = tr.source_port;
            if (!p->port) {             /* one that nobody else has */
                union tn_address here;
                socklen_t length = sizeof here;
                if (getsockname (tr.fd, &here.sa, &length) < 0)
                    tr_fail ("getsockname");
                tn_set_port (&here, 0);
                p->holder = tr_socket (tr.family, SOCK_STREAM, IPPROTO_TCP);
                length = tn_size (&here);
                if (bind (p->holder, &here.sa, length) < 0 || getsockname (p->holder, &here.sa, &length) < 0)
                    tr_fail ("bind");
                p->port = tn_port (&here);
            }
            break;
        default: break;
        }
    if (tn_set_ttl (fd, tr.family, ttl) < 0)
        tr_fail ("setsockopt IP_TTL");
    if (tr.method == TR_ICMP) {
        struct icmphdr h = { .type = tr.family == AF_INET6 ? ICMP6_ECHO_REQUEST : ICMP_ECHO };
        h.un.echo.id = htons (tr.id);
        h.un.echo.sequence = htons (p->port);
        memcpy (tr_packet, &h, sizeof h);
        size += sizeof h;
        for (size_t i = sizeof h; i < size; i++)
            tr_packet[i] = 0x40 + ((i - sizeof h) & 0x3f);
        h.checksum = tr.family == AF_INET6 ? 0 : htons (tr_close_sum (tr_add (0, tr_packet, size)));
        memcpy (tr_packet, &h, sizeof h);
    } else if (tr.method == TR_TCP) {
        union tn_address here;
        socklen_t length = sizeof here;
        unsigned char tail[4] = { 0, IPPROTO_TCP, 0, 0 };
        unsigned sum;
        size = tr_tcp_header (tr_packet, p->port);
        tail[3] = size;
        if (getsockname (fd, &here.sa, &length) < 0)
            tr_fail ("getsockname");
        if (tr.family == AF_INET6)
            sum = tr_add (tr_add (0, &here.in6.sin6_addr, 16), &tr.to.in6.sin6_addr, 16);
        else
            sum = tr_add (tr_add (0, &here.in.sin_addr, 4), &tr.to.in.sin_addr, 4);
        sum = tr_add (tr_add (sum, tail, 4), tr_packet, size);
        tr_put (tr_packet + 16, tr_close_sum (sum), 2);
    } else
        for (size_t i = 0; i < size; i++)
            tr_packet[i] = 0x40 + (i & 0x3f);
    p->start = tn_now ();
    if (tr.method == TR_CONNECT || tr.method == TR_DCCP) {
        union tn_address to = tr.to;
        tn_set_port (&to, tr.port);
        n = connect (fd, &to.sa, tn_size (&to));
        if (n < 0 && errno == EINPROGRESS)
            n = 0;
        if (n < 0 && errno != ECONNREFUSED)
            tr_fail ("connect");
        return 1;
    }
    n = tr_write (fd, tr_packet, size);
    if (n < 0) {
        if (errno != EMSGSIZE)
            tr_fail ("send");
        return 0;
    }
    return 1;
}

static void
tr_finish (struct tr_probe *p)
{
    p->done = 1;
    if (p->fd >= 0)
        close (p->fd);
    if (p->holder >= 0)
        close (p->holder);
    p->fd = p->holder = -1;
}

static void
tr_set_size (size_t size)
{
    size_t fixed = tr.header + (tr.method == TR_RAW ? 0 : 8);
    if (size < fixed)
        size = fixed;
    tr.size = size;
    tr.data = size - fixed;
}

/* The packets must not be larger than MTU: send P again if they can shrink. */
static int
tr_shrink (struct tr_probe *p, unsigned mtu)
{
    if (!tr.mtu || !mtu || mtu >= tr.size || mtu < tr.header + 8)
        return 0;
    tr_set_size (mtu);
    snprintf (p->size, sizeof p->size, "F=%u", mtu);
    return 1;
}

static void
tr_send (struct tr_probe *p, int ttl)
{
    p->sent = 1;
    while (!tr_send_once (p, ttl)) {
        int fd = p->fd >= 0 ? p->fd : tr.fd, mtu = tr_path_mtu (fd);
        struct tn_message m;
        while (tn_receive (fd, 1, &m) >= 0)
            if (m.origin == SO_EE_ORIGIN_LOCAL && m.error == EMSGSIZE && m.info)
                mtu = m.info;
        if (tr_shrink (p, mtu))
            continue;
        p->end = tn_now ();
        p->last = 1;
        snprintf (p->note, sizeof p->note, "!F-%d", mtu);
        tr_finish (p);
        return;
    }
}

/* ---- answers ---- */

/* Read the extensions (RFC 4884) that follow the quoted packet. */
static char *
tr_extensions (const unsigned char *at, ssize_t size)
{
    char *text = NULL;
    size_t length = 0;
    unsigned sum = tr_get (at + 2, 2);
    if (size < 8 || at[0] >> 4 != 2 || (sum && tr_close_sum (tr_add (0, at, size))))
        return NULL;
    FILE *f = open_memstream (&text, &length);
    if (!f)
        return NULL;
    for (ssize_t i = 4; i + 4 <= size;) {
        ssize_t n = tr_get (at + i, 2);
        if (n < 4 || n % 4 || i + n > size)
            break;
        if (n > 4) {
            const unsigned char *p = at + i;
            if (i > 4)
                putc (';', f);
            if (p[2] == 1 && p[3] == 1)
                fputs ("MPLS:", f);
            else
                fprintf (f, "%u/%u:", p[2], p[3]);
            for (ssize_t k = 4; k < n; k += 4) {
                unsigned word = tr_get (p + k, 4);
                if (p[2] == 1 && p[3] == 1)
                    fprintf (f, "%sL=%u,E=%u,S=%u,T=%u", k > 4 ? "/" : "", word >> 12, word >> 9 & 7, word >> 8 & 1,
                             word & 255);
                else
                    fprintf (f, "%s%08x", k > 4 ? "," : "", word);
            }
        }
        i += n;
    }
    fclose (f);
    if (!length) {
        free (text);
        return NULL;
    }
    return text;
}

/* What an ICMP message says about the way. */
static void
tr_judge (struct tr_probe *p, const struct tn_message *m)
{
    const char *note = NULL;
    int v6 = m->origin == SO_EE_ORIGIN_ICMP6;
    if (m->type == (v6 ? ICMP6_TIME_EXCEEDED : ICMP_TIME_EXCEEDED) && !m->code)
        return;
    p->last = 1;
    if (v6 ? m->type == ICMP6_PACKET_TOO_BIG : m->type == ICMP_DEST_UNREACH && m->code == ICMP_FRAG_NEEDED) {
        snprintf (p->note, sizeof p->note, "!F-%u", m->info);
        return;
    }
    if (m->type != (v6 ? ICMP6_DST_UNREACH : ICMP_DEST_UNREACH)) {
        snprintf (p->note, sizeof p->note, "!<%d-%d>", m->type, m->code);
        return;
    }
    if (v6)
        switch (m->code) {
        case ICMP6_DST_UNREACH_NOPORT: return;
        case ICMP6_DST_UNREACH_NOROUTE: note = "!N"; break;
        case ICMP6_DST_UNREACH_ADMIN: note = "!X"; break;
        case ICMP6_DST_UNREACH_ADDR:
        case ICMP6_DST_UNREACH_BEYONDSCOPE: note = "!H"; break;
        }
    else
        switch (m->code) {
        case ICMP_PORT_UNREACH: return;
        case ICMP_NET_UNREACH:
        case ICMP_NET_UNKNOWN:
        case ICMP_HOST_ISOLATED:
        case ICMP_NET_UNR_TOS: note = "!N"; break;
        case ICMP_HOST_UNREACH:
        case ICMP_HOST_UNKNOWN:
        case ICMP_HOST_UNR_TOS: note = "!H"; break;
        case ICMP_PROT_UNREACH: note = "!P"; break;
        case ICMP_SR_FAILED: note = "!S"; break;
        case ICMP_NET_ANO:
        case ICMP_HOST_ANO:
        case ICMP_PKT_FILTERED: note = "!X"; break;
        case ICMP_PREC_VIOLATION: note = "!V"; break;
        case ICMP_PREC_CUTOFF: note = "!C"; break;
        }
    if (note)
        strcpy (p->note, note);
    else
        snprintf (p->note, sizeof p->note, "!<%d>", m->code);
}

/* The probe that waits for an answer with this port or number. */
static struct tr_probe *
tr_find (int port)
{
    for (int i = 0; i < tr.count; i++)
        if (tr.probes[i].sent && !tr.probes[i].done && (port < 0 || tr.probes[i].port == port))
            return &tr.probes[i];
    return NULL;
}

/* An error has come for P, or for one of the probes on the shared socket. */
static void
tr_take_error (struct tr_probe *p, const struct tn_message *m)
{
    /* where the extensions begin, behind the 128 bytes of the quoted packet */
    ssize_t skip = 128 - (ssize_t) tr.header;
    if (tr.method == TR_ICMP || tr.method == TR_TCP) {
        if (m->size < 8)
            return;
        if (tr.method == TR_ICMP && !tr.is_dgram && (int) tr_get (m->data + 4, 2) != tr.id)
            return;
        p = tr_find (tr_get (m->data + (tr.method == TR_ICMP ? 6 : 0), 2));
    } else if (tr.method == TR_RAW)
        p = tr_find (-1);
    else
        skip -= tr.method == TR_CONNECT || tr.method == TR_DCCP ? 0 : 8;
    if (!p || p->done)
        return;
    if (!tn_is_icmp (m)) {
        if (m->error == EMSGSIZE && tr_shrink (p, m->info)) {
            tr_send (p, (p - tr.probes) / tr.queries + 1);
            return;
        }
        p->end = tn_now ();
        p->last = 1;
        if (m->error == EMSGSIZE)
            snprintf (p->note, sizeof p->note, "!F-%u", m->info);
        else
            strcpy (p->note, m->error == ENETUNREACH ? "!N" : "!H");
        tr_finish (p);
        return;
    }
    if (m->error == EMSGSIZE && tr_shrink (p, m->info)) {
        tr_send (p, (p - tr.probes) / tr.queries + 1);
        return;
    }
    p->end = m->when;
    p->from = m->from;
    p->ttl = m->ttl;
    if (tr.method == TR_TCP && tr.show_mss && m->size > 24) {
        char names[256] = "";
        unsigned mss = tr_find_mss (m->data, m->size, names, sizeof names);
        if (mss && mss < (unsigned) tr.last_mss) {
            snprintf (p->size, sizeof p->size, "M=%u", mss);
            tr.last_mss = mss;
        }
    }
    if (tr.extensions && skip >= 0 && m->size > skip + 4)
        p->more = tr_extensions (m->data + skip, m->size - skip);
    tr_judge (p, m);
    tr_finish (p);
}

/* Data has come: the host itself has answered. */
static void
tr_take_data (struct tr_probe *p, const struct tn_message *m)
{
    const unsigned char *at = m->data;
    ssize_t size = m->size;
    if (tr.family == AF_INET && (tr.method == TR_TCP || (tr.method == TR_ICMP && !tr.is_dgram))) {
        ssize_t skip = size ? (at[0] & 15) * 4 : 0;
        at += skip;
        size -= skip;
    }
    if (tr.method == TR_ICMP) {
        if (size < 8 || at[0] != (tr.family == AF_INET6 ? ICMP6_ECHO_REPLY : ICMP_ECHOREPLY)
            || (!tr.is_dgram && (int) tr_get (at + 4, 2) != tr.id))
            return;
        p = tr_find (tr_get (at + 6, 2));
    } else if (tr.method == TR_TCP) {
        if (size < 20 || (int) tr_get (at, 2) != tr.port)
            return;
        p = tr_find (tr_get (at + 2, 2));
    } else if (tr.method == TR_RAW)
        p = tr_find (-1);
    if (!p || p->done || (m->peer.sa.sa_family && !tn_same_host (&m->peer, &tr.to)))
        return;
    if (tr.method == TR_TCP && tr.info)
        p->more = tr_tcp_answer (at, size);
    p->end = m->when;
    p->from = tr.to;
    p->ttl = m->ttl;
    p->last = 1;
    tr_finish (p);
}

/* Take all that has come on FD, the socket of P or that of all probes. */
static void
tr_read (int fd, struct tr_probe *p, int events)
{
    static struct tn_message m;
    while (tn_receive (fd, 1, &m) >= 0) {
        tr_take_error (p, &m);
        if (p && p->fd != fd)
            return;
    }
    if (tr.method == TR_CONNECT || tr.method == TR_DCCP) {
        int error = 0;
        socklen_t size = sizeof error;
        if (!(events & (POLLOUT | POLLERR | POLLHUP)))
            return;
        getsockopt (fd, SOL_SOCKET, SO_ERROR, &error, &size);
        p->end = tn_now ();
        p->last = 1;
        p->from = tr.to;
        p->ttl = -1;
        if (error && error != ECONNREFUSED && error != ECONNRESET)
            strcpy (p->note, error == ENETUNREACH ? "!N" : "!H");
        tr_finish (p);
        return;
    }
    for (;;) {
        if (tn_receive (fd, 0, &m) < 0) {
            if (errno == EAGAIN)
                break;
            if (tn_receive (fd, 1, &m) >= 0) {
                tr_take_error (p, &m);
                if (p && p->fd != fd)
                    return;
            }
            continue;
        }
        tr_take_data (p, &m);
        if (p && p->fd != fd)
            return;
    }
}

/* ---- the registry of routes, for -A ---- */

/* The networks that announce the route to A, as "AS1/AS2". */
static char *
tr_networks (const union tn_address *a)
{
    static struct addrinfo *found;
    const char *server = getenv ("RA_SERVER"), *service = getenv ("RA_SERVICE");
    char digits[INET6_ADDRSTRLEN + 20], line[1024], *text = xmalloc (1024);
    int error, longest = -1, length = -1, fd;
    if (!server)
        server = "whois.radb.net";
    if (!service)
        service = "nicname";
    if (!found) {
        struct addrinfo want = { .ai_socktype = SOCK_STREAM, .ai_flags = AI_ADDRCONFIG };
        error = getaddrinfo (server, service, &want, &found);
        if (error == EAI_SERVICE && !strcmp (service, "nicname"))
            error = getaddrinfo (server, "43", &want, &found);  /* there is no /etc/services */
        if (error)
            tr_misuse ("%s/%s: %s", server, service, bos_gai_text (error));
    }
    strcpy (text, "*");
    fd = socket (found->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return text;
    FILE *f = NULL;
    if (connect (fd, found->ai_addr, found->ai_addrlen) < 0 || !(f = fdopen (fd, "r+"))) {
        close (fd);
        strcpy (text, "!!");
        return text;
    }
    fprintf (f, "%s\r\n", tn_text (a, digits, sizeof digits));
    fflush (f);
    while (fgets (line, sizeof line, f)) {
        char *value = line + strcspn (line, " \t\r\n");
        if (*value)
            *value++ = 0;
        value += strspn (value, " \t");
        value[strcspn (value, " \t\r\n#")] = 0;
        if (!strcmp (line, "route:") || !strcmp (line, "route6:")) {
            char *slash = strchr (value, '/');
            length = slash ? atoi (slash + 1) : 0;
        } else if (!strcmp (line, "origin:") && length >= longest) {
            char *at = text;
            size_t size = strlen (value);
            if (length > longest)
                *text = 0;
            longest = length;
            while ((at = strstr (at, value)) && at[size] && at[size] != '/')
                at += size;
            if (!at && strlen (text) + size < 1000)
                sprintf (text + strlen (text), "%s%s", *text ? "/" : "", value);
        }
    }
    fclose (f);
    return text;
}

/* ---- the answer ---- */

static void
tr_show (int i)
{
    static const struct tr_probe *before;       /* the last one in this hop with an address */
    const struct tr_probe *p = &tr.probes[i];
    if (i % tr.queries == 0) {
        printf ("\n%2d ", i / tr.queries + 1);
        before = NULL;
    }
    if (!p->end) {
        printf (" *");
        fflush (stdout);
        return;
    }
    if (!p->from.sa.sa_family)
        printf (" *");
    else {
        if (!before || !tn_same_host (&before->from, &p->from)
            || strcmp (before->more ? before->more : "", p->more ? p->more : "")
            || (tr.back && before->ttl != p->ttl)) {
            char digits[INET6_ADDRSTRLEN + 20], name[NI_MAXHOST];
            tn_text (&p->from, digits, sizeof digits);
            if (tr.numeric)
                printf (" %s", digits);
            else
                printf (" %s (%s)", tn_name (&p->from, name, sizeof name) ? name : digits, digits);
            if (tr.registry) {
                char *networks;
                fflush (stdout);
                networks = tr_networks (&p->from);
                printf (" [%s]", networks);
                free (networks);
            }
            if (p->more)
                printf (" <%s>", p->more);
            if (tr.back && p->ttl >= 0 && tn_hops_back (p->ttl) != i / tr.queries + 1)
                printf (" '-%d'", tn_hops_back (p->ttl));
        }
        before = p;
    }
    printf ("  %.3f ms", p->end > p->start ? (p->end - p->start) * 1000 : 0.0);
    if (*p->size)
        printf (" %s", p->size);
    if (*p->note)
        printf (" %s", p->note);
    fflush (stdout);
}

/* How long to wait for probe I. A hop that has answered, or one behind it, says
   what is usual on this way. */
static double
tr_patience (int i)
{
    int hop = i / tr.queries * tr.queries, k;
    double wait = tr.longest, usual;
    if (tr.here)
        for (k = hop; k < hop + tr.queries; k++)
            if (tr.probes[k].end && tr.probes[k].from.sa.sa_family) {
                usual = (tr.probes[k].end - tr.probes[k].start) * tr.here + 0.01;
                return usual < wait ? usual : wait;
            }
    if (tr.near)
        for (k = hop + tr.queries; k < tr.end; k++)
            if (tr.probes[k].end && tr.probes[k].from.sa.sa_family) {
                usual = (tr.probes[k].end - tr.probes[k].start) * tr.near + 0.01;
                return usual < wait ? usual : wait;
            }
    return wait;
}

static void
tr_trace (void)
{
    int next = (tr.first - 1) * tr.queries, shown = next, first = next;
    double last_sent = 0;
    struct pollfd *wait = xmalloc ((tr.count + 1) * sizeof *wait);
    int *whose = xmalloc ((tr.count + 1) * sizeof *whose);
    tr.end = tr.count;
    while (shown < tr.end) {
        double now = tn_now (), wake = now + 3600;
        int waiting = 0, polled = 0;
        for (int i = first; i < next; i++) {
            struct tr_probe *p = &tr.probes[i];
            if (p->done)
                continue;
            double end = p->start + tr_patience (i);
            if (end <= now) {
                p->end = 0;
                tr_finish (p);
                continue;
            }
            if (end < wake)
                wake = end;
            waiting++;
        }
        while (next < tr.end && waiting < tr.together) {
            now = tn_now ();
            if (tr.pause && last_sent && now < last_sent + tr.pause) {
                if (last_sent + tr.pause < wake)
                    wake = last_sent + tr.pause;
                break;
            }
            tr_send (&tr.probes[next], next / tr.queries + 1);
            last_sent = now;
            if (!tr.probes[next].done) {
                double end = tr.probes[next].start + tr_patience (next);
                if (end < wake)
                    wake = end;
                waiting++;
            }
            next++;
        }
        for (int i = first; i < next && i < tr.end; i++)
            if (tr.probes[i].last && (i / tr.queries + 1) * tr.queries < tr.end)
                tr.end = (i / tr.queries + 1) * tr.queries;
        while (shown < tr.end && shown < next && tr.probes[shown].done)
            tr_show (shown++);
        while (first < next && tr.probes[first].done)
            first++;
        if (shown >= tr.end)
            break;
        if (tr.fd >= 0) {
            whose[polled] = -1;
            wait[polled++] = (struct pollfd){ tr.fd, POLLIN, 0 };
        }
        for (int i = first; i < next; i++)
            if (tr.probes[i].fd >= 0) {
                whose[polled] = i;
                wait[polled++] = (struct pollfd){ tr.probes[i].fd,
                    tr.method == TR_CONNECT || tr.method == TR_DCCP ? POLLOUT : POLLIN, 0 };
            }
        double left = (wake - tn_now ()) * 1000;
        int n = poll (wait, polled, left <= 0 ? 0 : left >= 3600000 ? 3600000 : (int) left + 1);
        if (n < 0 && errno != EINTR)
            tr_fail ("poll");
        for (int i = 0; n > 0 && i < polled; i++)
            if (wait[i].revents)
                tr_read (wait[i].fd, whose[i] < 0 ? NULL : &tr.probes[whose[i]], wait[i].revents);
    }
    putchar ('\n');
}

/* ---- the options ---- */

struct tr_option {
    int letter;                         /* or a number above 255 for -UL */
    const char *name, *value;
};

enum { TR_LITE = 256, TR_SPORT, TR_FWMARK, TR_MTU, TR_BACK, TR_HELP };

static const struct tr_option tr_options[] = {
    { '4', NULL, NULL }, { '6', NULL, NULL }, { 'd', "debug", NULL }, { 'F', "dont-fragment", NULL },
    { 'f', "first", "first_ttl" }, { 'g', "gateway", "gate,..." }, { 'I', "icmp", NULL }, { 'T', "tcp", NULL },
    { 'i', "interface", "device" }, { 'm', "max-hops", "max_ttl" }, { 'N', "sim-queries", "squeries" },
    { 'n', NULL, NULL }, { 'p', "port", "port" }, { 't', "tos", "tos" }, { 'l', "flowlabel", "flow_label" },
    { 'w', "wait", "MAX,HERE,NEAR" }, { 'q', "queries", "nqueries" }, { 'r', NULL, NULL },
    { 's', "source", "src_addr" }, { 'z', "sendwait", "sendwait" }, { 'e', "extensions", NULL },
    { 'A', "as-path-lookups", NULL }, { 'M', "module", "name" }, { 'O', "options", "OPTS,..." },
    { TR_SPORT, "sport", "num" }, { TR_FWMARK, "fwmark", "num" }, { 'U', "udp", NULL }, { TR_LITE, NULL, NULL },
    { 'D', "dccp", NULL }, { 'P', "protocol", "prot" }, { TR_MTU, "mtu", NULL }, { TR_BACK, "back", NULL },
    { 'V', "version", NULL }, { TR_HELP, "help", NULL }, { 0, NULL, NULL }
};

static const char *tr_wrong_module;
static const char *tr_own_options;      /* the argument of -O */
static int tr_own_place;

/* A whole number, or an answer that this is none. */
static int
tr_number (const char *text, int *to)
{
    char *end;
    errno = 0;
    unsigned long n = strtoul (text, &end, 0);
    if (end == text || *end || errno)
        return 0;
    *to = n;
    return 1;
}

static int
tr_decimal (const char **text, double *to)
{
    char *end;
    double n = strtod (*text, &end);
    if (end == *text)
        return 0;
    *to = n;
    *text = end;
    return 1;
}

/* Find HOST; a message and 0 when that fails. */
static int
tr_resolve (const char *host, union tn_address *to)
{
    struct addrinfo want = { .ai_family = tr.family, .ai_socktype = SOCK_DGRAM }, *all, *a;
    int error = getaddrinfo (host, NULL, &want, &all);
    if (error) {
        fflush (stdout);
        fprintf (stderr, "%s: %s\n", host, bos_gai_text (error));
        return 0;
    }
    for (a = all; a && a->ai_family != AF_INET && a->ai_family != AF_INET6; a = a->ai_next)
        ;
    if (!a)
        return 0;
    memset (to, 0, sizeof *to);
    memcpy (to, a->ai_addr, a->ai_addrlen);
    freeaddrinfo (all);
    return 1;
}

static int
tr_protocol (const char *text, int *to)
{
    if (tr_number (text, to))
        return *to >= 0 && *to < 256;
    struct protoent *p = getprotobyname (text);
    if (p)
        *to = p->p_proto;
    return p != NULL;
}

static void tr_help (void) __attribute__ ((noreturn));

static void
tr_help (void)
{
    if (!bos_gnu_help ("traceroute"))
        builtin_help ();
    exit (EXECUTION_SUCCESS);
}

static int
tr_port (const char *text, int *port)
{
    if (!tr.tcp_wrapper)
        return tr_number (text, port);
    char *end;
    *port = strtol (text, &end, 0);
    if (end != text)
        return 1;
    struct servent *service = getservbyname (text, "tcp");
    if (!service)
        return 0;
    *port = ntohs (service->s_port);
    return 1;
}

/* Act on an option; 0 when VALUE is wrong. */
static int
tr_option (int letter, const char *value)
{
    switch (letter) {
    case '4': tr.family = AF_INET; break;
    case '6': tr.family = AF_INET6; break;
    case 'd': tr.debug = 1; break;
    case 'F': tr.whole = 1; break;
    case 'f': return tr_number (value, &tr.first);
    case 'I': tr.method = TR_ICMP; break;
    case 'T': tr.method = TR_TCP; break;
    case 'U': tr.method = TR_UDP; break;
    case TR_LITE: tr.method = TR_UDPLITE; break;
    case 'D': tr.method = TR_DCCP; break;
    case 'P':
        tr.method = TR_RAW;
        if (!tr_protocol (value, &tr.protocol))
            tr_misuse ("Cannot handle `protocol' keyword with arg `%s' (argc 1)", value);
        break;
    case 'i': tr.device = value; break;
    case 'm': return tr_number (value, &tr.hops);
    case 'N': return tr_number (value, &tr.together);
    case 'n': tr.numeric = 1; break;
    case 'p': return tr_port (value, &tr.port);
    case 't': tr.has_tos = 1; return tr_number (value, &tr.tos);
    case 'l': tr.has_label = 1; return tr_number (value, &tr.label);
    case 'q': return tr_number (value, &tr.queries);
    case 'r': tr.direct = 1; break;
    case 's': tr.source = 1; return tr_resolve (value, &tr.from);
    case 'z': return tr_decimal (&value, &tr.pause) && !*value;
    case 'e': tr.extensions = 1; break;
    case 'A': tr.registry = 1; break;
    case TR_SPORT: return tr_port (value, &tr.source_port);
    case TR_FWMARK: tr.has_mark = 1; return tr_number (value, &tr.mark);
    case TR_MTU: tr.mtu = 1; break;
    case TR_BACK: tr.back = 1; break;
    case TR_HELP: tr_help ();
    case 'V':
        puts ("traceroute (bash-os)");
        exit (EXECUTION_SUCCESS);
    case 'w':
        tr.here = tr.near = 0;
        if (!tr_decimal (&value, &tr.longest))
            return 0;
        if (*value == ',' && (value++, !tr_decimal (&value, &tr.here)))
            return 0;
        if (*value == ',' && (value++, !tr_decimal (&value, &tr.near)))
            return 0;
        return !*value;
    case 'g': {
        char *all = savestring (value), *rest, *one;
        for (one = strtok_r (all, ",", &rest); one; one = strtok_r (NULL, ",", &rest)) {
            if (tr.gates == TR_GATES)
                tr_misuse ("Too many gateways specified.");
            if (!tr_resolve (one, &tr.gate[tr.gates]))
                tr_misuse ("%s", "");
            tr.family = tr.gate[tr.gates++].sa.sa_family;
        }
        free (all);
        break;
    }
    case 'M': {
        int i;
        for (i = 0; i < TR_METHODS && strcmp (value, tr_names[i]); i++)
            ;
        if (i == TR_METHODS) {
            tr_wrong_module = value;    /* but a missing host comes first */
            break;
        }
        tr.method = i;
        break;
    }
    }
    return 1;
}

/* The options of -O for the method. */
static void
tr_own (char *all)
{
    static const struct { const char *name; int method; int *to; int value; const char *takes; } known[] = {
        { "syn", TR_TCP, &tr.flags, TR_SYN, NULL }, { "ack", TR_TCP, &tr.flags, TR_ACK, NULL },
        { "fin", TR_TCP, &tr.flags, TR_FIN, NULL }, { "rst", TR_TCP, &tr.flags, TR_RST, NULL },
        { "psh", TR_TCP, &tr.flags, TR_PSH, NULL }, { "urg", TR_TCP, &tr.flags, TR_URG, NULL },
        { "ece", TR_TCP, &tr.flags, TR_ECE, NULL }, { "cwr", TR_TCP, &tr.flags, TR_CWR, NULL },
        { "flags", TR_TCP, &tr.flags, 0, "NUM" }, { "ecn", TR_TCP, &tr.flags, TR_SYN | TR_ECE | TR_CWR, NULL },
        { "sack", TR_TCP, &tr.sack, 1, NULL }, { "timestamps", TR_TCP, &tr.stamps, 1, NULL },
        { "window_scaling", TR_TCP, &tr.scaling, 1, NULL }, { "sysctl", TR_TCP, &tr.system, 1, NULL },
        { "fastopen", TR_TCP, &tr.fastopen, 1, NULL }, { "reuse", TR_TCP, &tr.reuse, 1, NULL },
        { "mss", TR_TCP, &tr.show_mss, 1, "NUM" }, { "info", TR_TCP, &tr.info, 1, NULL },
        { "raw", TR_ICMP, &tr.only_raw, 1, NULL }, { "dgram", TR_ICMP, &tr.only_dgram, 1, NULL },
        { "coverage", TR_UDPLITE, &tr.coverage, 0, "NUM" }, { "protocol", TR_RAW, &tr.protocol, 0, "PROT" },
        { "service", TR_DCCP, (int *) &tr.service, 0, "NUM" }
    };
    static const char *const helps[TR_METHODS] = {
        [TR_UDPLITE] = "  coverage=NUM      how many bytes the checksum covers (8)\n",
        [TR_ICMP] = "  raw               only with raw sockets, which need privileges\n"
            "  dgram             only with the sockets for everybody\n"
            "Without them raw sockets are tried first. Only one of the two can be given.\n",
        [TR_TCP] = "  syn ack fin rst psh urg ece cwr\n"
            "                    set these flags; syn alone if there are none\n"
            "  flags=NUM         set exactly the flags of this number\n"
            "  ecn               syn with ece and cwr\n"
            "  sack timestamps window_scaling\n"
            "                    send these options with syn\n"
            "  sysctl            take the options and ecn from /proc/sys/net; the default with syn\n"
            "  fastopen          ask for a cookie of TCP Fast Open\n"
            "  reuse             allow local ports that are still in use\n"
            "  mss[=NUM]         the largest segment, and show where on the way it is made smaller\n"
            "  info              show the flags and options of the host's answer\n",
        [TR_DCCP] = "  service=NUM       the code of the service (1885957735)\n",
        [TR_RAW] = "  protocol=PROT     the number or name of the protocol (253)\n",
    };
    char *rest;
    for (char *one = strtok_r (all, ",", &rest); one; one = strtok_r (NULL, ",", &rest)) {
        char *value = strchr (one, '=');
        size_t i, n = value ? (size_t) (value - one) : strlen (one);
        if (!strcmp (one, "help")) {
            if (helps[tr.method])
                fputs (helps[tr.method], stdout);
            else
                printf ("No options for module `%s'\n", tr_names[tr.method]);
            exit (EXECUTION_SUCCESS);
        }
        if (tr.method == TR_PORTS || tr.method == TR_UDP || tr.method == TR_CONNECT)
            continue;
        for (i = 0; i < sizeof known / sizeof *known; i++)
            if (known[i].method == (int) tr.method && strlen (known[i].name) == n && !strncmp (one, known[i].name, n))
                break;
        if (i == sizeof known / sizeof *known || (value && !known[i].takes))
            tr_misuse ("`%s' (argc %d): arguments are not allowed", one, tr_own_place);
        if (!value) {
            if (known[i].takes && known[i].to != &tr.show_mss)
                tr_misuse ("Keyword `%s' (argc %d) requires an argument: `%s=%s'", one, tr_own_place, one,
                           known[i].takes);
            *known[i].to |= known[i].value;
            continue;
        }
        value++;
        int good = known[i].to == &tr.show_mss ? tr_number (value, &tr.mss)
            : known[i].to == &tr.protocol ? tr_protocol (value, &tr.protocol) : tr_number (value, known[i].to);
        if (known[i].to == &tr.show_mss)
            tr.show_mss = 1;
        if (!good)
            tr_misuse ("Cannot handle `%.*s' keyword with arg `%s' (argc %d)", (int) n, one, value, tr_own_place);
    }
}

static void
tr_module_option (char *value)
{
    tr_own_place = 1;
    /* The TCP wrapper supplies several -O options for the same method. */
    if (tr.tcp_wrapper)
        tr_own (value);
    else
        tr_own_options = value;
}

static void
tr_parse (int argc, char **argv)
{
    int place = 0, only_operands = 0, packet = -1, bad_length = 0;
    if (argc == 1)
        tr_help ();
    for (int i = 1; i < argc; i++) {
        char *word = argv[i];
        if (only_operands || *word != '-' || !word[1]) {
            if (++place == 1) {
                tr.host = word;
                if (!tr_resolve (word, &tr.to))
                    tr_misuse ("Cannot handle \"host\" cmdline arg `%s' on position 1 (argc %d)", word, i);
            } else if (place > 2)
                tr_misuse ("Extra arg `%s' (position %d, argc %d)", word, place, i);
            else if (!tr_number (word, &packet)) {
                if (tr.tcp_wrapper) {
                    bad_length = i;
                    continue;
                }
                tr_misuse ("Cannot handle \"packetlen\" cmdline arg `%s' on position 2 (argc %d)", word, i);
            }
            continue;
        }
        if (!strcmp (word, "--")) {
            only_operands = 1;
            continue;
        }
        const struct tr_option *o = tr_options;
        if (word[1] == '-') {
            char *value = strchr (word, '=');
            size_t n = value ? (size_t) (value - word) - 2 : strlen (word) - 2;
            while (o->letter && !(o->name && strlen (o->name) == n && !strncmp (o->name, word + 2, n)))
                o++;
            if (!o->letter)
                tr_misuse ("Bad option `%s' (argc %d)", word, i);
            if (value && !o->value)
                tr_misuse ("Bad option `%s' (with arg `%s') (argc %d)", word, value + 1, i);
            if (!value && o->value)
                tr_misuse ("Option `%s' (argc %d) requires an argument: `--%s=%s'", word, i, o->name, o->value);
            if (value)
                value++;
            int good = tr_option (o->letter, value);
            if (!good)
                tr_misuse ("Cannot handle `--%s' option with arg `%s' (argc %d)", o->name, value, i);
            if (o->letter == 'O')
                tr_module_option (value);
            continue;
        }
        if (!strcmp (word, "-UL")) {
            tr_option (TR_LITE, NULL);
            continue;
        }
        for (char *c = word + 1; *c; c++) {
            char *value = NULL;
            for (o = tr_options; o->letter && o->letter != *c; o++)
                ;
            if (!o->letter)
                tr_misuse ("Bad option `-%c' (argc %d)", *c, i);
            int at = i;
            if (o->value) {
                if (c[1] && c == word + 1)
                    value = c + 1;
                else if (!c[1] && i + 1 < argc) {
                    value = argv[++i];
                    at = i;
                } else
                    tr_misuse ("Option `-%c' (argc %d) requires an argument: `-%c %s'", *c, i, *c, o->value);
            }
            int good = tr_option (o->letter, value);
            if (!good)
                tr_misuse ("Cannot handle `-%c' option with arg `%s' (argc %d)", *c, value, at);
            if (o->letter == 'O')
                tr_module_option (value);
            if (value)
                break;
        }
    }
    if (bad_length)
        tr_misuse ("Cannot handle \"packetlen\" cmdline arg `%s' on position 2 (argc %d)", argv[bad_length], bad_length);
    if (!place)
        tr_misuse ("Specify \"host\" missing argument.");
    tr.size = packet < 0 ? (size_t) -1 : (size_t) packet;
    if (tr_wrong_module)
        tr_misuse ("Unknown traceroute module %s", tr_wrong_module);
}

static void
tr_main (int argc, char **argv)
{
    char digits[INET6_ADDRSTRLEN + 20];
    bos_pipe_as_given ();
    tr.first = 1;
    tr.hops = 30;
    tr.queries = 3;
    tr.together = 16;
    tr.port = -1;
    tr.longest = 5;
    tr.here = 3;
    tr.near = 10;
    tr.protocol = 253;
    tr.coverage = 8;
    tr.service = 1885957735;
    if (!strcmp (this_command_name, "traceroute6"))
        tr.family = AF_INET6;
    tr_parse (argc, argv);
    if (tr.hops > 255 || tr.hops < 0)
        tr_misuse ("max hops cannot be more than 255");
    if (tr.first < 1 || tr.first > tr.hops)
        tr_misuse ("first hop out of range");
    if (tr.queries < 1 || tr.queries > 10)
        tr_misuse ("no more than 10 probes per hop");
    if (tr.longest < 0 || tr.here < 0 || tr.near < 0)
        tr_misuse ("bad wait specifications `%g,%g,%g' used", tr.longest, tr.here, tr.near);
    if (tr.pause < 0)
        tr_misuse ("bad sendtime `%g' specified", tr.pause);
    if (tr.pause >= 10)
        tr.pause /= 1000;
    if (tr.together < 1)
        tr.together = 1;
    tr.family = tr.to.sa.sa_family;
    if ((tr.source && tr.from.sa.sa_family != tr.family) || (tr.gates && tr.gate[0].sa.sa_family != tr.family))
        tr_misuse ("IP version mismatch in addresses specified");
    if (tr.family == AF_INET && tr.gates > 8)
        tr_misuse ("Too many gateways specified.");
    if (tr_own_options) {
        char *all = savestring (tr_own_options);
        tr_own (all);
        free (all);
    }
    if (tr.method == TR_TCP) {
        int explicit_flags = tr.flags;
        if (!tr.flags)
            tr.flags = TR_SYN;
        if (!(tr.tcp_wrapper && explicit_flags) && tr.flags == TR_SYN && !tr.sack && !tr.stamps && !tr.scaling)
            tr.system = 1;
        if (tr.system) {
            tr.sack = tr_setting ("sack");
            tr.stamps = tr_setting ("timestamps");
            tr.scaling = tr_setting ("window_scaling");
            if (tr_setting ("ecn") == 1)
                tr.flags |= TR_ECE | TR_CWR;
        }
    }
    tr.header = tr.family == AF_INET6 ? 40 + (tr.gates ? 8 + 16 * tr.gates : 0) : 20 + (tr.gates ? 8 + 4 * tr.gates : 0);
    if (tr.size == (size_t) -1)
        tr.size = tr.header + 40;
    if (tr.mtu) {
        tr.whole = 1;
        tr.together = 1;
        tr.size = TR_MOST;
    }
    if (tr.size > TR_MOST)
        tr_misuse ("too big packetlen %zu specified", tr.size);
    if (tr.source_port || tr.method == TR_RAW)
        tr.together = 1;
    tr_set_size (tr.size);
    if (tr.port < 0)
        tr.port = tr.method == TR_PORTS || tr.method == TR_DCCP ? 33434 : tr.method == TR_ICMP ? 1
            : tr.method == TR_TCP || tr.method == TR_CONNECT ? 80 : 53;
    tr.next_port = tr.port;
    tr_open ();
    printf ("traceroute to %s (%s), %d hops max, %zu byte packets", tr.host, tn_text (&tr.to, digits, sizeof digits),
            tr.hops, tr.size);
    fflush (stdout);
    tr.count = tr.hops * tr.queries;
    tr.probes = xmalloc (tr.count * sizeof *tr.probes);
    memset (tr.probes, 0, tr.count * sizeof *tr.probes);
    for (int i = 0; i < tr.count; i++)
        tr.probes[i].fd = tr.probes[i].holder = tr.probes[i].ttl = -1;
    tr_trace ();
    exit (EXECUTION_SUCCESS);
}

/* Already in the isolated process started by tcptraceroute. */
void
traceroute_tcp_main (int argc, char **argv)
{
    tr.tcp_wrapper = 1;
    tr_main (argc, argv);
}

int
traceroute_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, tr_main);
}

char *traceroute_doc[] = {
    "Show the routers on the way to HOST. Packets with a small limit of hops are",
    "sent, and each router that has to drop one tells about it. SIZE is that of",
    "the whole packets.",
    "",
    "What to send:",
    "  (default)              UDP, to a new port for each probe, from 33434 on",
    "  -I, --icmp             ICMP echo requests",
    "  -T, --tcp              TCP SYN, to port 80",
    "  -U, --udp              UDP to one port only, 53",
    "  -UL                    UDPLITE to port 53",
    "  -D, --dccp             DCCP requests to port 33434",
    "  -P, --protocol=PROT    packets of this protocol",
    "  -M, --module=NAME      one of default, udp, udplite, icmp, tcp, tcpconn, dccp, raw",
    "  -O, --options=OPTS     options of the method; `-O help' lists them",
    "  -p, --port=PORT        the port, the first port, or the first number for -I",
    "",
    "How to send:",
    "  -4, -6                 IPv4 or IPv6 only",
    "  -f, --first=HOP        begin with this hop",
    "  -m, --max-hops=HOPS    go no further (30)",
    "  -q, --queries=N        this many probes for each hop (3)",
    "  -N, --sim-queries=N    this many probes at the same time (16)",
    "  -w, --wait=MAX,HERE,NEAR",
    "                         wait at most MAX seconds (5), HERE times (3) as long as",
    "                         for another answer of the hop, or NEAR times (10) as long",
    "                         as for one of a later hop",
    "  -z, --sendwait=TIME    the pause between two probes, in seconds up to 10, else",
    "                         in milliseconds",
    "  -F, --dont-fragment    the packets must stay in one piece",
    "      --mtu              find the largest packet for the way; implies -F -N 1",
    "  -g, --gateway=GATE,... by these gateways",
    "  -i, --interface=NAME   by this interface",
    "  -s, --source=ADDRESS   from this address",
    "      --sport=PORT       from this port; implies -N 1",
    "  -r                     only on the networks this host is on",
    "  -t, --tos=NUM          the type of service or the traffic class",
    "  -l, --flowlabel=NUM    the flow label of IPv6",
    "      --fwmark=NUM       the mark for the firewall",
    "  -d, --debug            set SO_DEBUG for the sockets",
    "",
    "What to show:",
    "  -n                     only addresses, no names",
    "  -A, --as-path-lookups  the networks (AS), from a registry of routes",
    "  -e, --extensions       extensions of ICMP, such as MPLS labels",
    "      --back             how many hops the way back seems to have, if it differs",
    "  -V, --version          show the version",
    "      --help             show this help",
    "",
    "After a time, !H, !N and !P mean that the host, network or protocol cannot be",
    "reached, !X that it is forbidden, !F-N that packets of at most N bytes pass,",
    "!S that the way by gateways failed, and !<N> any other code of ICMP.",
    "",
    "Exit Status:",
    "0, or 1 when nothing can be sent, or 2 for wrong usage.",
    (char *) NULL
};

struct builtin traceroute_struct = {
    "traceroute", traceroute_builtin, BUILTIN_ENABLED, traceroute_doc,
    "traceroute [-46dFITnreAUDV] [OPTION]... HOST [SIZE]", 0
};
