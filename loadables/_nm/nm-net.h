/* SPDX-License-Identifier: MIT */
/* What the kernel has: links, addresses and routes, kept up to date over rtnetlink. */
#ifndef NM_NET_H
#define NM_NET_H
#include <stdint.h>
#include <stddef.h>

struct nn_link {
    int index, arp, controller, parent, mtu, vlan, seen;
    unsigned flags;
    char name[16], kind[24], port_kind[24];
    unsigned char mac[32], permanent[32];
    int mac_len, permanent_len, carrier;
    uint64_t rx, tx;
};
struct nn_addr { int index, family, prefix, scope; unsigned flags; unsigned char a[16], own[16]; uint32_t valid, preferred; };
struct nn_route { int index, family, prefix, table, type, protocol; unsigned flags; unsigned char to[16], via[16], from[16]; uint32_t metric; };
struct nn {
    int fd, changed;
    uint32_t seq;
    struct nn_link *link; size_t links;
    struct nn_addr *addr; size_t addrs;
    struct nn_route *route; size_t routes;
};
int nn_open (struct nn *);                         /* reads everything; -1 and errno */
int nn_read (struct nn *);                         /* takes what has arrived; sets CHANGED */
void nn_close (struct nn *);
struct nn_link *nn_find (struct nn *, int index);
void nn_mac (const unsigned char *, int, char out[97]);
#endif
