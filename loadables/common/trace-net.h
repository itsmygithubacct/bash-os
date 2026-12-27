/* SPDX-License-Identifier: MIT */
/* What traceroute and tracepath share: names, addresses, and the errors that
   the kernel keeps for a socket (ip(7), IP_RECVERR). */
#ifndef BASHOS_TRACE_NET_H
#define BASHOS_TRACE_NET_H

#include <errno.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/errqueue.h>
#include "gai-text.h"

union tn_address {
    struct sockaddr sa;
    struct sockaddr_in in;
    struct sockaddr_in6 in6;
    struct sockaddr_storage any;
};

static inline socklen_t
tn_size (const union tn_address *a)
{
    return a->sa.sa_family == AF_INET6 ? sizeof a->in6 : sizeof a->in;
}

static inline void
tn_set_port (union tn_address *a, unsigned port)
{
    if (a->sa.sa_family == AF_INET6)
        a->in6.sin6_port = htons (port);
    else
        a->in.sin_port = htons (port);
}

static inline unsigned
tn_port (const union tn_address *a)
{
    return ntohs (a->sa.sa_family == AF_INET6 ? a->in6.sin6_port : a->in.sin_port);
}

static inline int
tn_same_host (const union tn_address *a, const union tn_address *b)
{
    if (a->sa.sa_family != b->sa.sa_family)
        return 0;
    if (a->sa.sa_family == AF_INET6)
        return !memcmp (&a->in6.sin6_addr, &b->in6.sin6_addr, sizeof a->in6.sin6_addr);
    return a->in.sin_addr.s_addr == b->in.sin_addr.s_addr;
}

/* The digits of an address. */
static inline const char *
tn_text (const union tn_address *a, char *to, size_t size)
{
    if (getnameinfo (&a->sa, tn_size (a), to, size, NULL, 0, NI_NUMERICHOST))
        snprintf (to, size, "?");
    return to;
}

/* The name of an address; 0 when it has none. */
static inline int
tn_name (const union tn_address *a, char *to, size_t size)
{
    return !getnameinfo (&a->sa, tn_size (a), to, size, NULL, 0, NI_NAMEREQD);
}

static inline double
tn_now (void)
{
    struct timeval now;
    gettimeofday (&now, NULL);
    return now.tv_sec + now.tv_usec / 1e6;
}

/* Something that a socket has received: data, or an error for what it sent. */
struct tn_message {
    union tn_address peer;              /* the sender; for an error, where the packet went */
    union tn_address from;              /* who reported the error; family 0 when nobody did */
    int error, origin, type, code;      /* sock_extended_err */
    unsigned info;                      /* the new MTU */
    int ttl;                            /* of the message, or -1 */
    double when;
    ssize_t size;
    unsigned char data[2048];
};

/* Take a message, or with ERRORS one of the errors; -1 when there is none. */
static inline ssize_t
tn_receive (int fd, int errors, struct tn_message *m)
{
    char control[1024];
    struct iovec part = { m->data, sizeof m->data };
    struct msghdr h = { .msg_name = &m->peer, .msg_namelen = sizeof m->peer, .msg_iov = &part, .msg_iovlen = 1,
                        .msg_control = control, .msg_controllen = sizeof control };
    memset (&m->peer, 0, sizeof m->peer);
    memset (&m->from, 0, sizeof m->from);
    m->error = m->origin = m->type = m->code = 0;
    m->info = 0;
    m->ttl = -1;
    do
        m->size = recvmsg (fd, &h, MSG_DONTWAIT | (errors ? MSG_ERRQUEUE : 0));
    while (m->size < 0 && errno == EINTR);
    if (m->size < 0)
        return -1;
    m->when = tn_now ();
    for (struct cmsghdr *c = CMSG_FIRSTHDR (&h); c; c = CMSG_NXTHDR (&h, c)) {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMP) {
            struct timeval at;
            memcpy (&at, CMSG_DATA (c), sizeof at);
            m->when = at.tv_sec + at.tv_usec / 1e6;
        } else if ((c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL)
                   || (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_HOPLIMIT))
            memcpy (&m->ttl, CMSG_DATA (c), sizeof m->ttl);
        else if ((c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVERR)
                 || (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVERR)) {
            struct sock_extended_err e;
            size_t rest = c->cmsg_len - CMSG_LEN (0);
            memcpy (&e, CMSG_DATA (c), sizeof e);
            m->error = e.ee_errno;
            m->origin = e.ee_origin;
            m->type = e.ee_type;
            m->code = e.ee_code;
            m->info = e.ee_info;
            if (e.ee_origin == SO_EE_ORIGIN_ICMP || e.ee_origin == SO_EE_ORIGIN_ICMP6) {
                rest -= sizeof e;
                memcpy (&m->from, CMSG_DATA (c) + sizeof e, rest < sizeof m->from ? rest : sizeof m->from);
            }
        }
    }
    return m->size;
}

static inline int
tn_is_icmp (const struct tn_message *m)
{
    return m->origin == SO_EE_ORIGIN_ICMP || m->origin == SO_EE_ORIGIN_ICMP6;
}

/* Ask for the errors, the TTL and the time of what comes in. */
static inline void
tn_want_details (int fd, int family)
{
    int on = 1;
    setsockopt (fd, SOL_SOCKET, SO_TIMESTAMP, &on, sizeof on);
    if (family == AF_INET6) {
        setsockopt (fd, IPPROTO_IPV6, IPV6_RECVERR, &on, sizeof on);
        setsockopt (fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof on);
    } else {
        setsockopt (fd, IPPROTO_IP, IP_RECVERR, &on, sizeof on);
        setsockopt (fd, IPPROTO_IP, IP_RECVTTL, &on, sizeof on);
    }
}

static inline int
tn_set_ttl (int fd, int family, int ttl)
{
    return family == AF_INET6 ? setsockopt (fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &ttl, sizeof ttl)
        : setsockopt (fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl);
}

/* How many hops an answer has come that has this TTL left. */
static inline int
tn_hops_back (int ttl)
{
    return (ttl <= 64 ? 65 : ttl <= 128 ? 129 : 256) - ttl;
}

#endif
