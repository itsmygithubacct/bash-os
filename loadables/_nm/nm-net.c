/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "nm-net.h"
#include <errno.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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
    if (i == t->addrs) { t->addr = nn_grow (t->addr, t->addrs, sizeof n); t->addrs++; }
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
