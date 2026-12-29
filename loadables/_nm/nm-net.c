/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "nm-net.h"
#include <arpa/inet.h>
#include <errno.h>
#include <linux/fib_rules.h>
#include <linux/genetlink.h>
#include <linux/if_bridge.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#ifndef IFF_LOWER_UP
#define IFF_LOWER_UP 0x10000                    /* net/if.h does not have it */
#endif
#define NN_GROUPS (RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE)

/* Attributes of one message by number; the last of a number counts. */
static void
nn_attrs (const struct rtattr **to, int max, const void *at, int left)
{
    memset (to, 0, (max + 1) * sizeof *to);
    for (const struct rtattr *a = at; RTA_OK (a, left); a = RTA_NEXT (a, left))
        if ((a->rta_type & NLA_TYPE_MASK) <= max) to[a->rta_type & NLA_TYPE_MASK] = a;
}

static uint32_t
nn_u32 (const struct rtattr *a, uint32_t other)
{
    uint32_t v = other;
    if (a && RTA_PAYLOAD (a) >= 4) memcpy (&v, RTA_DATA (a), 4);
    return v;
}

static int
nn_bytes (const struct rtattr *a, unsigned char *to, int max)
{
    int n = a ? (int) RTA_PAYLOAD (a) : 0;
    if (n > max) n = max;
    if (n) memcpy (to, RTA_DATA (a), n);
    return n;
}

static void
nn_string (const struct rtattr *a, char *to, size_t max)
{
    if (a) snprintf (to, max, "%.*s", (int) RTA_PAYLOAD (a), (const char *) RTA_DATA (a));
}

static void *
nn_grow (void *list, size_t n, size_t size)
{
    if (n & (n - 1) || !(list = realloc (list, (n ? 2 * n : 1) * size))) { if (!list) abort (); }
    return list;
}

struct nn_link *
nn_find (struct nn *t, int index)
{
    for (size_t i = 0; i < t->links; i++) if (t->link[i].index == index) return &t->link[i];
    return NULL;
}

static void
nn_forget (struct nn *t, int index)
{
    size_t k = 0;
    for (size_t i = 0; i < t->addrs; i++) if (t->addr[i].index != index) t->addr[k++] = t->addr[i];
    t->addrs = k;
    k = 0;
    for (size_t i = 0; i < t->routes; i++) if (t->route[i].index != index) t->route[k++] = t->route[i];
    t->routes = k;
}

static void
nn_on_link (struct nn *t, const struct nlmsghdr *h)
{
    const struct ifinfomsg *m = NLMSG_DATA (h);
    const struct rtattr *a[IFLA_MAX + 1], *in[IFLA_INFO_MAX + 1], *v[IFLA_VLAN_MAX + 1];
    struct nn_link l = { .index = m->ifi_index, .arp = m->ifi_type, .flags = m->ifi_flags }, *old = nn_find (t, l.index);

    if (m->ifi_family != AF_UNSPEC) return;        /* the bridge speaks of its ports here */
    if (h->nlmsg_type == RTM_DELLINK) {
        if (old) { size_t i = old - t->link; memmove (old, old + 1, (--t->links - i) * sizeof *old); }
        nn_forget (t, l.index);
        return;
    }
    nn_attrs (a, IFLA_MAX, IFLA_RTA (m), IFLA_PAYLOAD (h));
    if (a[IFLA_WIRELESS]) return;                  /* only an event of a radio, the rest is not in it */
    nn_string (a[IFLA_IFNAME], l.name, sizeof l.name);
    l.mtu = nn_u32 (a[IFLA_MTU], 0);
    l.controller = nn_u32 (a[IFLA_MASTER], 0);
    l.parent = nn_u32 (a[IFLA_LINK], 0);
    l.mac_len = nn_bytes (a[IFLA_ADDRESS], l.mac, sizeof l.mac);
    l.permanent_len = nn_bytes (a[IFLA_PERM_ADDRESS], l.permanent, sizeof l.permanent);
    l.carrier = (l.flags & IFF_LOWER_UP) != 0;
    if (a[IFLA_STATS64] && RTA_PAYLOAD (a[IFLA_STATS64]) >= 32) {
        uint64_t s[4];
        memcpy (s, RTA_DATA (a[IFLA_STATS64]), sizeof s);
        l.rx = s[2]; l.tx = s[3];
    }
    if (a[IFLA_LINKINFO]) {
        nn_attrs (in, IFLA_INFO_MAX, RTA_DATA (a[IFLA_LINKINFO]), RTA_PAYLOAD (a[IFLA_LINKINFO]));
        nn_string (in[IFLA_INFO_KIND], l.kind, sizeof l.kind);
        nn_string (in[IFLA_INFO_SLAVE_KIND], l.port_kind, sizeof l.port_kind);
        l.infos = nn_bytes (in[IFLA_INFO_DATA], l.info, sizeof l.info);
        if (!strcmp (l.kind, "vlan") && in[IFLA_INFO_DATA]) {
            uint16_t id = 0;
            nn_attrs (v, IFLA_VLAN_MAX, RTA_DATA (in[IFLA_INFO_DATA]), RTA_PAYLOAD (in[IFLA_INFO_DATA]));
            nn_bytes (v[IFLA_VLAN_ID], (unsigned char *) &id, 2);
            l.vlan = id;
        }
    }
    if (old) { *old = l; return; }
    t->link = nn_grow (t->link, t->links, sizeof l);
    t->link[t->links++] = l;
}

static void
nn_on_addr (struct nn *t, const struct nlmsghdr *h)
{
    const struct ifaddrmsg *m = NLMSG_DATA (h);
    const struct rtattr *a[IFA_MAX + 1];
    struct nn_addr n = { .index = m->ifa_index, .family = m->ifa_family, .prefix = m->ifa_prefixlen, .scope = m->ifa_scope };
    size_t i = 0;

    nn_attrs (a, IFA_MAX, IFA_RTA (m), IFA_PAYLOAD (h));
    n.flags = nn_u32 (a[IFA_FLAGS], m->ifa_flags);
    n.valid = n.preferred = UINT32_MAX;
    if (a[IFA_CACHEINFO] && RTA_PAYLOAD (a[IFA_CACHEINFO]) >= sizeof (struct ifa_cacheinfo)) {
        struct ifa_cacheinfo c;
        memcpy (&c, RTA_DATA (a[IFA_CACHEINFO]), sizeof c);
        n.valid = c.ifa_valid; n.preferred = c.ifa_prefered;
    }
    nn_bytes (a[IFA_ADDRESS], n.a, 16);            /* the other end for a point-to-point address */
    nn_bytes (a[IFA_LOCAL] ? a[IFA_LOCAL] : a[IFA_ADDRESS], n.own, 16);
    while (i < t->addrs && (t->addr[i].index != n.index || t->addr[i].family != n.family || t->addr[i].prefix != n.prefix
                            || memcmp (t->addr[i].own, n.own, 16) || memcmp (t->addr[i].a, n.a, 16))) i++;
    if (h->nlmsg_type == RTM_DELADDR) {
        if (i < t->addrs) { memmove (t->addr + i, t->addr + i + 1, (t->addrs - i - 1) * sizeof n); t->addrs--; }
        return;
    }
    if (i == t->addrs) {
        t->addr = nn_grow (t->addr, t->addrs, sizeof n);
        t->addrs++;
        /* The kernel's list has the newest one first. */
        if (!t->listing) { memmove (t->addr + 1, t->addr, i * sizeof n); i = 0; }
    }
    t->addr[i] = n;
}

static void
nn_on_route (struct nn *t, const struct nlmsghdr *h)
{
    const struct rtmsg *m = NLMSG_DATA (h);
    const struct rtattr *a[RTA_MAX + 1];
    struct nn_route n = { .family = m->rtm_family, .prefix = m->rtm_dst_len, .type = m->rtm_type, .protocol = m->rtm_protocol };
    size_t i = 0;

    if ((n.family != AF_INET && n.family != AF_INET6) || m->rtm_flags & RTM_F_CLONED) return;
    nn_attrs (a, RTA_MAX, RTM_RTA (m), RTM_PAYLOAD (h));
    n.table = nn_u32 (a[RTA_TABLE], m->rtm_table);
    n.index = nn_u32 (a[RTA_OIF], 0);
    n.metric = nn_u32 (a[RTA_PRIORITY], 0);
    nn_bytes (a[RTA_DST], n.to, 16);
    nn_bytes (a[RTA_GATEWAY], n.via, 16);
    nn_bytes (a[RTA_PREFSRC], n.from, 16);
    while (i < t->routes && memcmp (&t->route[i], &n, sizeof n)) i++;
    if (h->nlmsg_type == RTM_DELROUTE) {
        if (i < t->routes) { memmove (t->route + i, t->route + i + 1, (t->routes - i - 1) * sizeof n); t->routes--; }
        return;
    }
    if (h->nlmsg_flags & NLM_F_REPLACE)
        for (size_t k = 0; k < t->routes; k++)
            if (t->route[k].family == n.family && t->route[k].prefix == n.prefix && t->route[k].table == n.table && t->route[k].metric == n.metric && !memcmp (t->route[k].to, n.to, 16)) {
                i = k;
                break;
            }
    if (i == t->routes) { t->route = nn_grow (t->route, t->routes, sizeof n); t->routes++; }
    t->route[i] = n;
}

/* 1: the end of a list has come. 0: nothing is left. -1: failed. */
static int
nn_take (struct nn *t, uint32_t seq)
{
    static _Alignas (struct nlmsghdr) char d[262144];
    for (;;) {
        struct sockaddr_nl from = { 0 };
        socklen_t k = sizeof from;
        int done = 0, n = recvfrom (t->fd, d, sizeof d, MSG_DONTWAIT, (struct sockaddr *) &from, &k);
        if (n < 0) return errno == EAGAIN ? 0 : errno == EINTR ? (int) nn_take (t, seq) : -1;
        if (from.nl_pid) continue;                 /* only the kernel is believed */
        for (struct nlmsghdr *h = (void *) d; NLMSG_OK (h, (unsigned) n); h = NLMSG_NEXT (h, n)) {
            int size = h->nlmsg_len - NLMSG_HDRLEN;
            if (h->nlmsg_type == NLMSG_DONE && h->nlmsg_seq == seq) done = 1;
            else if (h->nlmsg_type == NLMSG_ERROR && h->nlmsg_seq == seq) { errno = -((struct nlmsgerr *) NLMSG_DATA (h))->error; if (errno) return -1; done = 1; }
            else if ((h->nlmsg_type == RTM_NEWLINK || h->nlmsg_type == RTM_DELLINK) && size >= (int) sizeof (struct ifinfomsg)) nn_on_link (t, h);
            else if ((h->nlmsg_type == RTM_NEWADDR || h->nlmsg_type == RTM_DELADDR) && size >= (int) sizeof (struct ifaddrmsg)) nn_on_addr (t, h);
            else if ((h->nlmsg_type == RTM_NEWROUTE || h->nlmsg_type == RTM_DELROUTE) && size >= (int) sizeof (struct rtmsg)) nn_on_route (t, h);
            else continue;
            t->changed = 1;
        }
        if (done) return 1;
    }
}

static int
nn_list (struct nn *t)
{
    static const int what[] = { RTM_GETLINK, RTM_GETADDR, RTM_GETROUTE };
    t->links = t->addrs = t->routes = 0;
    t->listing = 1;
    for (int i = 0; i < 3; i++) {
        struct { struct nlmsghdr h; struct rtmsg m; char room[16]; } q = { .h = { NLMSG_LENGTH (sizeof (struct ifinfomsg)), what[i], NLM_F_REQUEST | NLM_F_DUMP, ++t->seq, 0 } };
        int r;
        if (send (t->fd, &q, q.h.nlmsg_len, 0) < 0) return -1;
        while (!(r = nn_take (t, t->seq))) {
            struct pollfd p = { t->fd, POLLIN, 0 };
            if (poll (&p, 1, 5000) == 0) { errno = ETIMEDOUT; return -1; }
        }
        if (r < 0) return -1;
    }
    t->listing = 0;
    /* Those the kernel made by itself come first. */
    for (size_t i = 0, k = 0; i < t->routes; i++) {
        struct nn_route own = t->route[i];
        if (own.protocol != RTPROT_KERNEL) continue;
        memmove (t->route + k + 1, t->route + k, (i - k) * sizeof own);
        t->route[k++] = own;
    }
    return 0;
}

int
nn_read (struct nn *t)
{
    int r = nn_take (t, 0);
    /* Messages were lost: read all of it again. */
    if (r < 0 && errno == ENOBUFS) { t->changed = 1; return nn_list (t); }
    return r < 0 ? -1 : 0;
}

int
nn_open (struct nn *t)
{
    struct sockaddr_nl a = { .nl_family = AF_NETLINK, .nl_groups = NN_GROUPS };
    int big = 4 << 20;
    memset (t, 0, sizeof *t);
    if ((t->fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)) < 0) return -1;
    setsockopt (t->fd, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big);
    if (bind (t->fd, (struct sockaddr *) &a, sizeof a) || nn_list (t)) { int e = errno; nn_close (t); errno = e; return -1; }
    return 0;
}

void
nn_close (struct nn *t)
{
    if (t->fd >= 0) close (t->fd);
    free (t->link); free (t->addr); free (t->route);
    memset (t, 0, sizeof *t);
    t->fd = -1;
}

void
nn_mac (const unsigned char *a, int n, char out[97])
{
    *out = 0;
    for (int i = 0; i < n && i < 32; i++) sprintf (out + (i ? 3 * i - 1 : 0), i ? ":%02X" : "%02X", a[i]);
}

const unsigned char *
nn_next (const unsigned char **at, int *left, int *type, int *size)
{
    struct nlattr a;
    const unsigned char *d = *at;
    int step;
    if (*left < (int) sizeof a) return NULL;
    memcpy (&a, d, sizeof a);
    if (a.nla_len < sizeof a || a.nla_len > *left) return NULL;
    *type = a.nla_type & NLA_TYPE_MASK;
    *size = a.nla_len - sizeof a;
    step = NLA_ALIGN (a.nla_len);
    if (step > *left) step = *left;
    *at += step; *left -= step;
    return d + sizeof a;
}

int
nn_info_bytes (const struct nn_link *l, int type, void *to, int max)
{
    const unsigned char *at = l->info, *d;
    int left = l->infos, t, size;
    while ((d = nn_next (&at, &left, &t, &size))) if (t == type) { memcpy (to, d, size < max ? size : max); return size; }
    return 0;
}

uint32_t
nn_info (const struct nn_link *l, int type, uint32_t other)
{
    unsigned char d[8];
    uint32_t w;
    uint16_t h;
    switch (nn_info_bytes (l, type, d, sizeof d)) {
    case 1: return *d;
    case 2: memcpy (&h, d, 2); return h;
    case 4: case 8: memcpy (&w, d, 4); return w;
    default: return other;
    }
}

/* One request on a socket of its own; ON gets the payload of each answer. */
static int
nn_request (int protocol, struct nlmsghdr *h, void (*on) (void *, const unsigned char *, int), void *data)
{
    static _Alignas (struct nlmsghdr) char d[65536];
    struct timeval wait = { 5, 0 };
    int fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol), rc = -1, n, e;

    if (fd < 0) return -1;
    setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait);
    h->nlmsg_seq = 1;
    h->nlmsg_flags |= NLM_F_REQUEST | ((h->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP ? 0 : NLM_F_ACK);      /* NLM_F_REPLACE is one of its bits */
    if (send (fd, h, h->nlmsg_len, 0) < 0) goto out;
    for (;;) {
        if ((n = recv (fd, d, sizeof d, 0)) < 0) { if (errno == EINTR) continue; goto out; }
        for (struct nlmsghdr *m = (void *) d; NLMSG_OK (m, (unsigned) n); m = NLMSG_NEXT (m, n)) {
            if (m->nlmsg_type == NLMSG_DONE) { rc = 0; goto out; }
            if (m->nlmsg_type == NLMSG_ERROR) { errno = -((struct nlmsgerr *) NLMSG_DATA (m))->error; rc = errno ? -1 : 0; goto out; }
            if (on) on (data, NLMSG_DATA (m), m->nlmsg_len - NLMSG_HDRLEN);
        }
    }
out:
    e = errno;
    close (fd);
    errno = e;
    return rc;
}

int
nn_set_up (int index, int up)
{
    struct { struct nlmsghdr h; struct ifinfomsg m; } q = { { NLMSG_LENGTH (sizeof q.m), RTM_NEWLINK, 0, 0, 0 }, { .ifi_index = index, .ifi_flags = up ? IFF_UP : 0, .ifi_change = IFF_UP } };
    return nn_request (NETLINK_ROUTE, &q.h, NULL, NULL);
}

int
nn_set_mac (int index, const unsigned char mac[6])
{
    struct { struct nlmsghdr h; struct ifinfomsg m; struct rtattr r; unsigned char mac[8]; } q = { { NLMSG_LENGTH (sizeof q.m) + RTA_LENGTH (6), RTM_NEWLINK, 0, 0, 0 }, { .ifi_index = index }, { RTA_LENGTH (6), IFLA_ADDRESS }, { 0 } };
    memcpy (q.mac, mac, 6);
    return nn_request (NETLINK_ROUTE, &q.h, NULL, NULL);
}

int
nn_delete (int index)
{
    struct { struct nlmsghdr h; struct ifinfomsg m; } q = { { NLMSG_LENGTH (sizeof q.m), RTM_DELLINK, 0, 0, 0 }, { .ifi_index = index } };
    return nn_request (NETLINK_ROUTE, &q.h, NULL, NULL);
}

int
nn_flush (const struct nn *t, int index)
{
    int rc = 0;
    for (size_t i = 0; i < t->addrs; i++) {
        const struct nn_addr *a = &t->addr[i];
        int size = a->family == AF_INET ? 4 : 16;
        struct { struct nlmsghdr h; struct ifaddrmsg m; struct rtattr r; unsigned char own[16]; } q = { { 0, RTM_DELADDR, 0, 0, 0 }, { .ifa_family = a->family, .ifa_prefixlen = a->prefix, .ifa_index = index }, { RTA_LENGTH (size), IFA_LOCAL }, { 0 } };
        if (a->index != index) continue;
        q.h.nlmsg_len = NLMSG_LENGTH (sizeof q.m) + RTA_LENGTH (size);
        memcpy (q.own, a->own, size);
        /* with the first address of a network the kernel takes the others too */
        if (nn_request (NETLINK_ROUTE, &q.h, NULL, NULL) && errno != EADDRNOTAVAIL) rc = -1;
    }
    return rc;
}

/* A request that is being written. */
struct nn_out { _Alignas (struct nlmsghdr) unsigned char d[1024]; };
#define NN_HEAD(q) ((struct nlmsghdr *) (void *) (q)->d)

static void *
nn_begin (struct nn_out *q, int type, int flags, size_t size)
{
    memset (q, 0, sizeof *q);
    *NN_HEAD (q) = (struct nlmsghdr) { NLMSG_LENGTH (size), type, flags, 0, 0 };
    return NLMSG_DATA (NN_HEAD (q));
}

static void
nn_attr (struct nn_out *q, int type, const void *d, size_t n)
{
    size_t at = NLMSG_ALIGN (NN_HEAD (q)->nlmsg_len);
    struct rtattr a = { RTA_LENGTH (n), type };
    if (at + RTA_SPACE (n) > sizeof q->d) abort ();           /* what is written here is much smaller */
    memcpy (q->d + at, &a, sizeof a);
    memcpy (q->d + at + RTA_LENGTH (0), d, n);
    NN_HEAD (q)->nlmsg_len = at + RTA_LENGTH (n);
}

static void nn_attr32 (struct nn_out *q, int type, uint32_t v) { nn_attr (q, type, &v, 4); }
static int nn_zero (const unsigned char *a) { static const unsigned char none[16]; return !memcmp (a, none, 16); }

int
nn_set_mtu (int index, uint32_t mtu)
{
    struct nn_out q;
    struct ifinfomsg *m = nn_begin (&q, RTM_NEWLINK, 0, sizeof *m);
    m->ifi_index = index;
    nn_attr32 (&q, IFLA_MTU, mtu);
    return nn_request (NETLINK_ROUTE, NN_HEAD (&q), NULL, NULL);
}

int
nn_put_addr (const struct nn_addr *a, int add)
{
    struct nn_out q;
    struct ifaddrmsg *m = nn_begin (&q, add ? RTM_NEWADDR : RTM_DELADDR, add ? NLM_F_CREATE | NLM_F_REPLACE : 0, sizeof *m);
    int size = a->family == AF_INET ? 4 : 16;
    m->ifa_family = a->family; m->ifa_prefixlen = a->prefix; m->ifa_index = a->index; m->ifa_scope = a->scope;
    nn_attr (&q, IFA_LOCAL, a->own, size);
    nn_attr (&q, IFA_ADDRESS, a->a, size);
    if (!add) return nn_request (NETLINK_ROUTE, NN_HEAD (&q), NULL, NULL);
    if (size == 4 && a->prefix < 31 && !memcmp (a->own, a->a, 4)) {
        uint32_t all;
        memcpy (&all, a->own, 4);
        all |= htonl (a->prefix ? UINT32_MAX >> a->prefix : UINT32_MAX);
        nn_attr32 (&q, IFA_BROADCAST, all);
    }
    nn_attr32 (&q, IFA_FLAGS, a->flags | IFA_F_NOPREFIXROUTE);
    if (a->valid != UINT32_MAX || a->preferred != UINT32_MAX) {
        struct ifa_cacheinfo c = { .ifa_valid = a->valid, .ifa_prefered = a->preferred };
        nn_attr (&q, IFA_CACHEINFO, &c, sizeof c);
    }
    return nn_request (NETLINK_ROUTE, NN_HEAD (&q), NULL, NULL);
}

int
nn_put_way (const struct nn_way *w, int add)
{
    struct nn_out q;
    const struct nn_route *r = &w->r;
    struct rtmsg *m = nn_begin (&q, add ? RTM_NEWROUTE : RTM_DELROUTE, add ? NLM_F_CREATE | NLM_F_REPLACE : 0, sizeof *m);
    int size = r->family == AF_INET ? 4 : 16, thrown = r->type >= RTN_BLACKHOLE && r->type <= RTN_THROW, via = !nn_zero (r->via);
    m->rtm_family = r->family; m->rtm_dst_len = r->prefix; m->rtm_type = r->type; m->rtm_protocol = r->protocol;
    m->rtm_tos = w->tos; m->rtm_src_len = w->from6;
    m->rtm_scope = r->family == AF_INET6 ? 0 : w->scope >= 0 ? w->scope : r->type == RTN_LOCAL ? 254 : via ? 0 : 253;          /* the host, everywhere, the link */
    m->rtm_flags = w->onlink ? RTNH_F_ONLINK : 0;
    m->rtm_table = r->table < 256 ? r->table : 0;
    nn_attr32 (&q, RTA_TABLE, r->table);
    nn_attr (&q, RTA_DST, r->to, size);
    nn_attr32 (&q, RTA_PRIORITY, r->metric);
    if (w->from6) nn_attr (&q, RTA_SRC, w->source, size);
    if (!thrown) nn_attr32 (&q, RTA_OIF, r->index);
    if (via && !thrown) nn_attr (&q, RTA_GATEWAY, r->via, size);
    if (!nn_zero (r->from)) nn_attr (&q, RTA_PREFSRC, r->from, size);
    if (w->pref) { unsigned char pref = w->pref > 0 ? 1 : 3; nn_attr (&q, RTA_PREF, &pref, 1); }      /* RFC 4191 */
    if (w->has | w->lock) {
        unsigned char d[256];
        size_t n = 0;
        for (int i = 0; i < 20; i++) if (w->has >> i & 1 || (i == RTAX_LOCK && w->lock)) {
            struct rtattr a = { RTA_LENGTH (4), i };
            memcpy (d + n, &a, sizeof a);
            memcpy (d + n + RTA_LENGTH (0), i == RTAX_LOCK ? &w->lock : &w->metric[i], 4);
            n += RTA_SPACE (4);
        }
        nn_attr (&q, RTA_METRICS, d, n);
    }
    return nn_request (NETLINK_ROUTE, NN_HEAD (&q), NULL, NULL);
}

int
nn_put_rule (const struct nn_rule *r, int add)
{
    struct nn_out q;
    struct fib_rule_hdr *m = nn_begin (&q, add ? RTM_NEWRULE : RTM_DELRULE, add ? NLM_F_CREATE | NLM_F_EXCL : 0, sizeof *m);
    int size = r->family == AF_INET ? 4 : 16;
    unsigned char mine = RTPROT_STATIC, protocol = r->protocol;
    m->family = r->family; m->dst_len = r->to_len; m->src_len = r->from_len; m->tos = r->tos; m->action = r->type;
    m->flags = r->not ? FIB_RULE_INVERT : 0;
    m->table = r->table < 256 ? r->table : 0;
    nn_attr32 (&q, FRA_PRIORITY, r->priority);
    nn_attr (&q, FRA_PROTOCOL, &mine, 1);
    if (r->table) nn_attr32 (&q, FRA_TABLE, r->table);
    if (r->to_len) nn_attr (&q, FRA_DST, r->to, size);
    if (r->from_len) nn_attr (&q, FRA_SRC, r->from, size);
    if (r->mark || r->mask) { nn_attr32 (&q, FRA_FWMARK, r->mark); nn_attr32 (&q, FRA_FWMASK, r->mask); }
    if (r->protocol) nn_attr (&q, FRA_IP_PROTO, &protocol, 1);
    if (r->sport[0]) nn_attr (&q, FRA_SPORT_RANGE, r->sport, 4);
    if (r->dport[0]) nn_attr (&q, FRA_DPORT_RANGE, r->dport, 4);
    if (*r->in) nn_attr (&q, FRA_IIFNAME, r->in, strlen (r->in) + 1);
    if (*r->out) nn_attr (&q, FRA_OIFNAME, r->out, strlen (r->out) + 1);
    if (r->users) nn_attr (&q, FRA_UID_RANGE, r->user, 8);
    if (r->suppress >= 0) nn_attr32 (&q, FRA_SUPPRESS_PREFIXLEN, r->suppress);
    return nn_request (NETLINK_ROUTE, NN_HEAD (&q), NULL, NULL);
}

struct nn_family { int id; };
static void
nn_on_family (void *data, const unsigned char *d, int n)
{
    int type, size;
    const unsigned char *a;
    d += GENL_HDRLEN; n -= GENL_HDRLEN;
    while ((a = nn_next (&d, &n, &type, &size))) if (type == CTRL_ATTR_FAMILY_ID && size >= 2) { uint16_t id; memcpy (&id, a, 2); ((struct nn_family *) data)->id = id; }
}

int
nn_ask (const char *family, int cmd, int version, int attr, uint32_t value, int extra, void (*on) (void *, const unsigned char *, int), void *data)
{
    struct { struct nlmsghdr h; struct genlmsghdr g; struct nlattr a; char d[32]; } q = { { 0, GENL_ID_CTRL, 0, 0, 0 }, { CTRL_CMD_GETFAMILY, 1, 0 }, { 0, CTRL_ATTR_FAMILY_NAME }, { 0 } };
    struct nn_family f = { 0 };
    int size = strlen (family) + 1;

    memcpy (q.d, family, size);
    q.a.nla_len = NLA_HDRLEN + size;
    q.h.nlmsg_len = NLMSG_LENGTH (GENL_HDRLEN) + NLA_ALIGN (q.a.nla_len);
    if (nn_request (NETLINK_GENERIC, &q.h, nn_on_family, &f) || !f.id) return -1;
    q.h = (struct nlmsghdr) { NLMSG_LENGTH (GENL_HDRLEN) + NLA_HDRLEN + 4, f.id, NLM_F_DUMP, 0, 0 };
    q.g = (struct genlmsghdr) { cmd, version, 0 };
    q.a = (struct nlattr) { NLA_HDRLEN + 4, attr };
    memcpy (q.d, &value, 4);
    if (extra) {                                   /* a flag */
        struct nlattr flag = { NLA_HDRLEN, extra };
        memcpy (q.d + 4, &flag, sizeof flag);
        q.h.nlmsg_len += NLA_HDRLEN;
    }
    return nn_request (NETLINK_GENERIC, &q.h, on, data);
}

/* --- making links -------------------------------------------------------- */

void
nn_add (struct nn_info *i, int type, const void *d, size_t n)
{
    struct rtattr a = { RTA_LENGTH (n), type };
    if (i->n + RTA_SPACE (n) > sizeof i->d) { i->full = 1; return; }
    memset (i->d + i->n, 0, RTA_SPACE (n));
    memcpy (i->d + i->n, &a, sizeof a);
    if (n) memcpy (i->d + i->n + RTA_LENGTH (0), d, n);
    i->n += RTA_SPACE (n);
}

void nn_add8 (struct nn_info *i, int type, uint8_t v) { nn_add (i, type, &v, 1); }
void nn_add16 (struct nn_info *i, int type, uint16_t v) { nn_add (i, type, &v, 2); }
void nn_add32 (struct nn_info *i, int type, uint32_t v) { nn_add (i, type, &v, 4); }
size_t nn_into (struct nn_info *i, int type) { size_t at = i->n; nn_add (i, type | NLA_F_NESTED, NULL, 0); return at; }

void
nn_out_of (struct nn_info *i, size_t at)
{
    uint16_t n = i->n - at;
    if (!i->full) memcpy (i->d + at, &n, 2);
}

/* A request with HEAD and all that is in I. */
static int
nn_send (int protocol, int type, int flags, const void *head, size_t size, const struct nn_info *i)
{
    static _Alignas (struct nlmsghdr) unsigned char q[sizeof i->d + 256];
    size_t at = NLMSG_SPACE (size);
    if (i->full) { errno = E2BIG; return -1; }
    memset (q, 0, at);
    *(struct nlmsghdr *) (void *) q = (struct nlmsghdr) { at + i->n, type, flags, 0, 0 };
    memcpy (q + NLMSG_HDRLEN, head, size);
    memcpy (q + at, i->d, i->n);
    return nn_request (protocol, (void *) q, NULL, NULL);
}

int
nn_make (int index, const char *name, const char *kind, int parent, const struct nn_info *info)
{
    struct nn_info *i = calloc (1, sizeof *i);
    struct ifinfomsg m = { .ifi_index = index };
    size_t at, in;
    int rc, e;
    if (!i) return -1;
    if (name) nn_add (i, IFLA_IFNAME, name, strlen (name) + 1);
    if (parent) nn_add32 (i, IFLA_LINK, parent);
    at = nn_into (i, IFLA_LINKINFO);
    nn_add (i, IFLA_INFO_KIND, kind, strlen (kind));
    if (info && info->n) {
        in = nn_into (i, IFLA_INFO_DATA);
        if (info->full || i->n + info->n > sizeof i->d) i->full = 1;
        else { memcpy (i->d + i->n, info->d, info->n); i->n += info->n; }
        nn_out_of (i, in);
    }
    nn_out_of (i, at);
    rc = nn_send (NETLINK_ROUTE, RTM_NEWLINK, index ? 0 : NLM_F_CREATE | NLM_F_EXCL, &m, sizeof m, i);
    e = errno; free (i); errno = e;
    return rc;
}

int
nn_set_controller (int index, int controller)
{
    struct nn_out q;
    struct ifinfomsg *m = nn_begin (&q, RTM_NEWLINK, 0, sizeof *m);
    m->ifi_index = index;
    nn_attr32 (&q, IFLA_MASTER, controller);
    return nn_request (NETLINK_ROUTE, NN_HEAD (&q), NULL, NULL);
}

int
nn_set_port (int index, const char *kind, const struct nn_info *info)
{
    struct nn_info *i = calloc (1, sizeof *i);
    struct ifinfomsg m = { .ifi_index = index };
    size_t at, in;
    int rc, e;
    if (!i) return -1;
    at = nn_into (i, IFLA_LINKINFO);
    nn_add (i, IFLA_INFO_SLAVE_KIND, kind, strlen (kind));
    in = nn_into (i, IFLA_INFO_SLAVE_DATA);
    if (info->full || i->n + info->n > sizeof i->d) i->full = 1;
    else { memcpy (i->d + i->n, info->d, info->n); i->n += info->n; }
    nn_out_of (i, in);
    nn_out_of (i, at);
    rc = nn_send (NETLINK_ROUTE, RTM_NEWLINK, 0, &m, sizeof m, i);
    e = errno; free (i); errno = e;
    return rc;
}

/* FLAGS: of linux/if_bridge.h. OWN: of the bridge itself, not of a port. */
int
nn_bridge_vlan (int index, int own, int add, int first, int last, int flags)
{
    struct nn_out q;
    struct ifinfomsg *m = nn_begin (&q, add ? RTM_SETLINK : RTM_DELLINK, 0, sizeof *m);
    struct { struct rtattr r; struct bridge_vlan_info v; } in[2];
    unsigned char spec[64];
    size_t n = 0;
    uint16_t to = own ? BRIDGE_FLAGS_SELF : BRIDGE_FLAGS_MASTER;
    struct rtattr f = { RTA_LENGTH (2), IFLA_BRIDGE_FLAGS };
    m->ifi_family = AF_BRIDGE;
    m->ifi_index = index;
    memset (spec, 0, sizeof spec);
    if (own) { memcpy (spec, &f, sizeof f); memcpy (spec + RTA_LENGTH (0), &to, 2); n = RTA_SPACE (2); }
    for (int i = 0; i < 1 + (last > first); i++) {
        in[i].r = (struct rtattr) { RTA_LENGTH (sizeof in[i].v), IFLA_BRIDGE_VLAN_INFO };
        in[i].v = (struct bridge_vlan_info) { flags | (last > first ? i ? BRIDGE_VLAN_INFO_RANGE_END : BRIDGE_VLAN_INFO_RANGE_BEGIN : 0), i ? last : first };
        memcpy (spec + n, &in[i], sizeof in[i]);
        n += sizeof in[i];
    }
    nn_attr (&q, IFLA_AF_SPEC | NLA_F_NESTED, spec, n);
    return nn_request (NETLINK_ROUTE, NN_HEAD (&q), NULL, NULL);
}

int
nn_tell (const char *family, int cmd, int version, const struct nn_info *info)
{
    struct { struct nlmsghdr h; struct genlmsghdr g; struct nlattr a; char d[32]; } q = { { 0, GENL_ID_CTRL, 0, 0, 0 }, { CTRL_CMD_GETFAMILY, 1, 0 }, { 0, CTRL_ATTR_FAMILY_NAME }, { 0 } };
    struct genlmsghdr g = { cmd, version, 0 };
    struct nn_family f = { 0 };
    int size = strlen (family) + 1;
    if (size > (int) sizeof q.d) { errno = EINVAL; return -1; }
    memcpy (q.d, family, size);
    q.a.nla_len = NLA_HDRLEN + size;
    q.h.nlmsg_len = NLMSG_LENGTH (GENL_HDRLEN) + NLA_ALIGN (q.a.nla_len);
    if (nn_request (NETLINK_GENERIC, &q.h, nn_on_family, &f)) return -1;
    if (!f.id) { errno = ENOENT; return -1; }
    return nn_send (NETLINK_GENERIC, f.id, 0, &g, sizeof g, info);
}
