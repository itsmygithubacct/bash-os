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
    int infos;                                     /* what this kind of link has: attributes */
    unsigned char info[768];
};
struct nn_addr { int index, family, prefix, scope; unsigned flags; unsigned char a[16], own[16]; uint32_t valid, preferred; };
struct nn_route { int index, family, prefix, table, type, protocol; unsigned flags; unsigned char to[16], via[16], from[16]; uint32_t metric; };
struct nn {
    int fd, changed;
    uint32_t seq;
    struct nn_link *link; size_t links;
    struct nn_addr *addr; size_t addrs;
    struct nn_route *route; size_t routes;
    int listing;                                   /* the first look, not news */
};
int nn_open (struct nn *);                         /* reads everything; -1 and errno */
int nn_read (struct nn *);                         /* takes what has arrived; sets CHANGED */
void nn_close (struct nn *);
struct nn_link *nn_find (struct nn *, int index);
/* The attribute TYPE of the kind of link L is: a number, or bytes and their count. */
uint32_t nn_info (const struct nn_link *l, int type, uint32_t other);
int nn_info_bytes (const struct nn_link *l, int type, void *to, int max);
/* Changes; 0, or -1 and errno. */
int nn_set_up (int index, int up);
int nn_set_mac (int index, const unsigned char mac[6]);
int nn_delete (int index);
int nn_flush (const struct nn *, int index);       /* takes away the addresses */

int nn_set_mtu (int index, uint32_t mtu);
/* A route with all that can be said about it. SCOPE: -1 what is usual. HAS and LOCK: bits of RTAX_*. */
struct nn_way { struct nn_route r; int scope, tos, onlink, from6, pref; uint32_t metric[20], has, lock; unsigned char source[16]; };
struct nn_rule {
    int family, type, not, tos, protocol, to_len, from_len, suppress, users;
    unsigned char to[16], from[16];
    uint32_t priority, table, mark, mask, user[2];
    uint16_t sport[2], dport[2];
    char in[16], out[16];
};
/* Adds or takes away. An address comes without a route to its network. */
int nn_put_addr (const struct nn_addr *, int add);
int nn_put_way (const struct nn_way *, int add);
int nn_put_rule (const struct nn_rule *, int add);

/* Attributes, one inside another where needed. */
struct nn_info { unsigned char d[8192]; size_t n; int full; };
void nn_add (struct nn_info *, int type, const void *, size_t);
void nn_add8 (struct nn_info *, int type, uint8_t);
void nn_add16 (struct nn_info *, int type, uint16_t);
void nn_add32 (struct nn_info *, int type, uint32_t);
size_t nn_into (struct nn_info *, int type);       /* what follows is inside it */
void nn_out_of (struct nn_info *, size_t);
/* Makes a link of the kind KIND, on top of PARENT unless that is 0, or changes INDEX. INFO: what this kind of link has. */
int nn_make (int index, const char *name, const char *kind, int parent, const struct nn_info *);
int nn_set_controller (int index, int controller);
int nn_set_port (int index, const char *kind, const struct nn_info *);     /* what the port has there */
int nn_bridge_vlan (int index, int own, int add, int first, int last, int flags);
int nn_tell (const char *family, int cmd, int version, const struct nn_info *);

/* Generic netlink: sends CMD with the attribute ATTR (a number) to FAMILY and calls ON with
   the attributes of every message that comes back. */
int nn_ask (const char *family, int cmd, int version, int attr, uint32_t value, int extra, void (*on) (void *, const unsigned char *, int), void *data);
/* Goes through attributes: gives the payload and moves on, NULL at the end. */
const unsigned char *nn_next (const unsigned char **at, int *left, int *type, int *size);
void nn_mac (const unsigned char *, int, char out[97]);
#endif
