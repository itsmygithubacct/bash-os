/* SPDX-License-Identifier: MIT */
/* What the DHCP clients and servers have in common: the numbers and options of
   DHCPv6 messages (RFC 8415), addresses as text, and ports from the environment. */
#ifndef BASHOS_DHCP_H
#define BASHOS_DHCP_H

#include "runtime.h"
#include "byte-order.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BOS_DHCP_MAGIC 0x63825363U      /* before the options of DHCPv4 */

/* DHCPv6: kinds of message */
#define D6_SOLICIT 1
#define D6_ADVERTISE 2
#define D6_REQUEST 3
#define D6_CONFIRM 4
#define D6_RENEW 5
#define D6_REBIND 6
#define D6_REPLY 7
#define D6_RELEASE 8
#define D6_DECLINE 9
#define D6_RECONFIGURE 10
#define D6_INFOREQ 11
#define D6_RELAY_FORW 12
#define D6_RELAY_REPL 13
#define D6_LEASEQUERY 14
#define D6_LEASEQUERY_REPLY 15
/* and options */
#define D6O_CLIENTID 1
#define D6O_SERVERID 2
#define D6O_IA_NA 3
#define D6O_IAADDR 5
#define D6O_ORO 6
#define D6O_ELAPSED_TIME 8
#define D6O_RELAY_MSG 9
#define D6O_AUTH 11
#define D6O_STATUS_CODE 13
#define D6O_RAPID_COMMIT 14
#define D6O_INTERFACE_ID 18
#define D6O_RECONF_MSG 19
#define D6O_DNS_SERVERS 23
#define D6O_DOMAIN_LIST 24
#define D6O_IA_PD 25
#define D6O_IAPREFIX 26
#define D6O_LQ_QUERY 44
#define D6O_CLIENT_DATA 45
#define D6O_CLT_TIME 46

#define D6_MAX 1500                     /* the longest message */

/* The options of a DHCPv6 message, one after the other:
       struct bos_dhcp6_option o = { .rest = data, .left = size };
       while (bos_dhcp6_next (&o)) ... o.code, o.data, o.size
   It ends before an option that is longer than what is left, with CUT set. */
struct bos_dhcp6_option {
    unsigned code, size;
    const unsigned char *data, *rest;
    size_t left;
    int cut;
};

static inline int
bos_dhcp6_next (struct bos_dhcp6_option *o)
{
    if (o->left < 4) return 0;
    o->code = bos_be16 (o->rest);
    o->size = bos_be16 (o->rest + 2);
    if (o->size > o->left - 4) { o->cut = 1; return 0; }
    o->data = o->rest + 4;
    o->rest = o->data + o->size;
    o->left -= 4 + o->size;
    return 1;
}

/* Copies the value of O, as much as fits into ROOM bytes. Returns how much. */
static inline int
bos_dhcp6_copy (const struct bos_dhcp6_option *o, unsigned char *to, size_t room)
{
    size_t n = o->size < room ? o->size : room;
    memcpy (to, o->data, n);
    return (int) n;
}

/* Writes an option at offset AT of MESSAGE. Returns the offset behind it, or 0
   if it does not fit into ROOM bytes. */
static inline size_t
bos_dhcp6_put (unsigned char *message, size_t at, size_t room, unsigned code, const void *data, size_t size)
{
    if (at + 4 + size > room) return 0;
    bos_put_be16 (message + at, code);
    bos_put_be16 (message + at + 2, (unsigned) size);
    if (size && data) memcpy (message + at + 4, data, size);
    return at + 4 + size;
}

/* An IPv4 address. IP stays as it is if TEXT is none, for which it returns -1. */
static inline int
bos_ip4_parse (const char *text, unsigned char ip[4])
{
    struct in_addr a;
    if (!text || inet_pton (AF_INET, text, &a) != 1) return -1;
    memcpy (ip, &a, 4);
    return 0;
}

static inline void
bos_ip4_text (const unsigned char ip[4], char *out, size_t room)
{
    snprintf (out, room, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

static inline void
bos_mac_text (const unsigned char mac[6], char *out, size_t room)
{
    snprintf (out, room, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* A MAC address; -1 if TEXT does not begin with one. */
BOS_SHARED int bos_mac_parse (const char *text, unsigned char mac[6]);
/* The MAC address of a network interface; -1 if there is none of that name. */
BOS_SHARED int bos_interface_mac (const char *name, unsigned char mac[6]);
/* The port in the variable NAME, or OTHERWISE. */
BOS_SHARED unsigned short bos_dhcp_port (const char *name, unsigned short otherwise);

#ifdef BOS_BODIES
BOS_SHARED int
bos_mac_parse (const char *text, unsigned char mac[6])
{
    unsigned x[6];
    if (!text || sscanf (text, "%x:%x:%x:%x:%x:%x", &x[0], &x[1], &x[2], &x[3], &x[4], &x[5]) != 6)
        return -1;
    for (int i = 0; i < 6; i++) {
        if (x[i] > 0xff) return -1;
        mac[i] = (unsigned char) x[i];
    }
    return 0;
}

BOS_SHARED int
bos_interface_mac (const char *name, unsigned char mac[6])
{
    char path[256], line[64];
    snprintf (path, sizeof path, "/sys/class/net/%s/address", name);
    FILE *f = fopen (path, "re");
    if (!f) return -1;
    int bad = !fgets (line, sizeof line, f) || bos_mac_parse (line, mac);
    fclose (f);
    return bad ? -1 : 0;
}

BOS_SHARED unsigned short
bos_dhcp_port (const char *name, unsigned short otherwise)
{
    const char *s = getenv (name);
    if (!s || !*s) return otherwise;
    char *end;
    unsigned long v = strtoul (s, &end, 10);
    if (!*end && v >= 1 && v <= 65535) return (unsigned short) v;
    builtin_warning ("%s=%s invalid; using %u", name, s, otherwise);
    return otherwise;
}
#endif

#endif
