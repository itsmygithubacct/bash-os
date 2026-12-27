/* SPDX-License-Identifier: MIT */
/* What DHCP servers and routers say: RFC 2131, 2132, 3397, 3442, 4702 (DHCP), 8415, 3646, 4704 (DHCPv6), 4861, 4191, 8106 (routers). Bytes only, no sockets. */
#ifndef NM_LEASE_H
#define NM_LEASE_H
#include "nm-conn.h"

#define NL_EVER UINT32_MAX
/* The names and values that others see, in the order of the names. */
struct nl_said { struct { char *name, *value; } *p; size_t n; };
void nl_say (struct nl_said *, const char *name, const char *value);
void nl_said_free (struct nl_said *);

enum { N4_DISCOVER = 1, N4_OFFER, N4_REQUEST, N4_DECLINE, N4_ACK, N4_NAK, N4_RELEASE };
struct nl_way { unsigned char to[16], via[16]; int prefix; };
struct nl_lease4 {
    int type, prefix, router_n, dns_n, way_n, mtu;
    uint32_t life, renew, rebind;
    unsigned char a[4], server[4], router[8][4], dns[8][4];
    struct nl_way way[64];                         /* of option 121, or of 33 */
    int classless, out;                            /* WAY is of 121, or of 249; a way to everywhere is among them: the routers do not count */
    struct nm_value domain, search, wins;
    struct nl_said said;
};
/* What the client says of itself. WANTED, SERVER: NULL when there is nothing to say. NAME: option 12; FULL: option 81, with NAME_FLAGS. */
struct nl_ask4 {
    int type; uint32_t xid; unsigned secs; const unsigned char *mac, *id; size_t id_len;
    const unsigned char *here, *wanted, *server; const char *name, *full, *vendor; int name_flags, size;
};
size_t nl_write4 (const struct nl_ask4 *, unsigned char *to, size_t max);          /* 0: does not fit */
int nl_read4 (const unsigned char *, size_t n, uint32_t xid, const unsigned char mac[6], struct nl_lease4 *);      /* 0: an answer for us; free it in any case */
void nl_free4 (struct nl_lease4 *);
void nl_said4 (struct nl_lease4 *, uint32_t now);  /* adds what is said about the lease as a whole */

enum { N6_SOLICIT = 1, N6_ADVERTISE, N6_REQUEST, N6_CONFIRM, N6_RENEW, N6_REBIND, N6_REPLY, N6_RELEASE, N6_DECLINE, N6_INFORM = 11 };
struct nl_lease6 {
    int type, status, has, rapid, dns_n, server_len, id_len;                     /* HAS: an address */
    uint32_t life, preferred, renew, rebind, refresh;
    unsigned char a[16], dns[8][16], server[130], id[130];
    struct nm_value search;
    struct nl_said said;
};
struct nl_ask6 { int type; uint32_t xid, iaid; unsigned long hundredths; const unsigned char *id, *server, *a; size_t id_len, server_len; const char *name; int name_flags; };
size_t nl_write6 (const struct nl_ask6 *, unsigned char *to, size_t max);
int nl_read6 (const unsigned char *, size_t n, uint32_t xid, uint32_t iaid, struct nl_lease6 *);
void nl_free6 (struct nl_lease6 *);

/* A router's announcement. PREF: -1, 0, 1. */
struct nl_router {
    int managed, other, hops, mtu, pref;
    unsigned life;
    struct { unsigned char a[16]; int prefix, link, self; uint32_t life, preferred; } net[16]; int nets;
    struct { unsigned char a[16]; int prefix, pref; uint32_t life; } way[16]; int ways;
    struct { unsigned char a[16]; uint32_t life; } dns[16]; int dns_n;
    struct { char name[256]; uint32_t life; } search[16]; int searches;
};
int nl_read_router (const unsigned char *, size_t n, struct nl_router *);          /* from the ICMPv6 header on */
#endif
