/* SPDX-License-Identifier: MIT */
/* Addresses that others give or that are tried out: DHCP, DHCPv6, routers, link-local addresses, and whether somebody has an address already. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include "nm-lease.h"
#include "_mbedtls_sha256.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_addr.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NU_NEVER INT64_MAX
#define NU_STATE "/var/lib/NetworkManager"
enum { NU_OFF, NU_WAIT, NU_READY, NU_FAILED };                                   /* a family */
enum { N4S_OFF, N4S_AGAIN, N4S_SELECT, N4S_REQUEST, N4S_CHECK, N4S_BOUND, N4S_RENEW, N4S_REBIND };
enum { N6S_OFF, N6S_SOLICIT, N6S_REQUEST, N6S_BOUND, N6S_RENEW, N6S_REBIND, N6S_INFORM, N6S_INFORMED };
enum { NU_RAW, NU_UDP, NU_ARP, NU_ICMP, NU_UDP6, NU_CHILD, NU_FDS };                    /* CHILD: dnsmasq */
/* An address that is being looked for in the network. STATE: 0 asking, 1 free, -1 somebody has it. */
struct nu_probe { unsigned char a[4]; int state, sent; int64_t next, began; };
/* What routers have said, with the time at which it ends. */
struct nu_router { unsigned char a[16]; int pref; int64_t end; };
struct nu_net { unsigned char a[16]; int prefix, link, self; int64_t end, preferred; };
struct nu_way { unsigned char a[16], via[16]; int prefix, pref; int64_t end; };
struct nu_dns { unsigned char a[16]; int64_t end; };
struct nu_name { char name[256]; int64_t end; };
struct nu_live {
    int state[2], begun, dirty;
    int fd[NU_FDS];
    int64_t start, limit[2];                       /* until when an answer has to be there */
    char name[16], host[256];
    unsigned char mac[6];
    int ethernet;                                  /* there is ARP */
    /* DHCP */
    int four, tries;
    uint32_t xid;
    int64_t since, next, got;
    int have, keep;                                /* LEASE is there; the addresses may be used */
    struct nl_lease4 lease;
    unsigned char want[4], id[300];
    size_t id_len;
    struct nu_probe *probe; size_t probes;
    int shares, pid, broken;                       /* the method is shared */
    unsigned char share[4];
    int own;                                       /* the number of the link-local address that is tried */
    /* IPv6 */
    int asks, heard, managed, other, bump, routes;                       /* ROUTES: we are the router */
    int64_t ask;
    struct nu_router *router; size_t routers;
    struct nu_net *net; size_t nets;
    struct nu_way *way; size_t ways;
    struct nu_dns *dns; size_t dns_n;
    struct nu_name *search; size_t searches;
    int six, tries6;
    uint32_t xid6, iaid;
    int64_t since6, next6, got6;
    int have6;
    struct nl_lease6 lease6;
    unsigned char duid[130];
    size_t duid_len;
    struct nm_value show[2][4];                    /* name servers, search, domains: all together, for others to see */
};

static int64_t
nu_now (void)
{
    struct timespec t;
    clock_gettime (CLOCK_BOOTTIME, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

static uint32_t nu_random (void) { uint32_t r; if (getentropy (&r, sizeof r)) r = nu_now () * 2654435761u; return r; }
static int64_t nu_after (int64_t now, uint32_t seconds) { return seconds == NL_EVER ? NU_NEVER : now + seconds * 1000LL; }
static uint32_t nu_left (int64_t end, int64_t now) { return end == NU_NEVER ? UINT32_MAX : end <= now ? 0 : (end - now + 999) / 1000; }
/* MS, a little more or less. */
static int64_t nu_about (int64_t ms) { return ms * 9 / 10 + nu_random () % (ms / 5 + 1); }

/* The option of a section that may say yes, no or nothing. */
static int
nu_yes (const struct nm_conn *c, const char *section, const char *prop, int other)
{
    int64_t n = nm_number (c, section, prop);
    return !nm_text (c, section, prop) || n < 0 ? other : n != 0;
}

static int64_t
nu_timeout (const struct nm_conn *c, int six)
{
    int64_t n = nm_number (c, six ? "ipv6" : "ipv4", "dhcp-timeout");
    return n <= 0 ? 45000 : n >= INT32_MAX ? NU_NEVER / 4 : n * 1000;
}

/* Sockets */

static void
nu_shut (struct nu_live *u, int which)
{
    if (u->fd[which] >= 0) close (u->fd[which]);
    u->fd[which] = -1;
}

/* Everything on this link that goes to UDP port 68, or all ARP. */
static int
nu_packet (int index, int arp)
{
    static struct sock_filter only[] = {
        BPF_STMT (BPF_LD | BPF_B | BPF_ABS, 9), BPF_JUMP (BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP, 0, 6),
        BPF_STMT (BPF_LD | BPF_H | BPF_ABS, 6), BPF_JUMP (BPF_JMP | BPF_JSET | BPF_K, 0x1fff, 4, 0),
        BPF_STMT (BPF_LDX | BPF_B | BPF_MSH, 0), BPF_STMT (BPF_LD | BPF_H | BPF_IND, 2),
        BPF_JUMP (BPF_JMP | BPF_JEQ | BPF_K, 68, 0, 1), BPF_STMT (BPF_RET | BPF_K, 0xffff), BPF_STMT (BPF_RET | BPF_K, 0) };
    struct sock_fprog filter = { sizeof only / sizeof *only, only };
    struct sockaddr_ll a = { .sll_family = AF_PACKET, .sll_protocol = htons (arp ? ETH_P_ARP : ETH_P_IP), .sll_ifindex = index };
    int fd = socket (AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);          /* no protocol: nothing comes before the filter is there */
    if (fd < 0) return -1;
    if ((!arp && setsockopt (fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof filter)) || bind (fd, (void *) &a, sizeof a)) { close (fd); return -1; }
    return fd;
}

static int
nu_udp (int family, const char *name, int port)
{
    struct sockaddr_in four = { .sin_family = AF_INET, .sin_port = htons (port) };
    struct sockaddr_in6 six = { .sin6_family = AF_INET6, .sin6_port = htons (port) };
    int fd = socket (family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0), one = 1;
    if (fd < 0) return -1;
    setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (family == AF_INET) setsockopt (fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof one); else setsockopt (fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    if (setsockopt (fd, SOL_SOCKET, SO_BINDTODEVICE, name, strlen (name) + 1) || (family == AF_INET ? bind (fd, (void *) &four, sizeof four) : bind (fd, (void *) &six, sizeof six))) { close (fd); return -1; }
    return fd;
}

static int
nu_icmp (const char *name, int type)
{
    struct icmp6_filter only;
    int fd = socket (AF_INET6, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_ICMPV6), hops = 255, one = 1;
    if (fd < 0) return -1;
    ICMP6_FILTER_SETBLOCKALL (&only);
    ICMP6_FILTER_SETPASS (type, &only);
    if (setsockopt (fd, IPPROTO_ICMPV6, ICMP6_FILTER, &only, sizeof only) || setsockopt (fd, SOL_SOCKET, SO_BINDTODEVICE, name, strlen (name) + 1)
        || setsockopt (fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof hops) || setsockopt (fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &one, sizeof one)) { close (fd); return -1; }
    return fd;
}

/* ARP: is there somebody with this address, and: here is somebody with this address. */

static void
nu_arp (struct nu_live *u, int index, const unsigned char a[4], int mine)
{
    struct sockaddr_ll to = { .sll_family = AF_PACKET, .sll_protocol = htons (ETH_P_ARP), .sll_ifindex = index, .sll_halen = 6, .sll_addr = { 255, 255, 255, 255, 255, 255 } };
    unsigned char p[28] = { 0, 1, 8, 0, 6, 4, 0, 1 };
    memcpy (p + 8, u->mac, 6);
    if (mine) memcpy (p + 14, a, 4);
    memcpy (p + 24, a, 4);
    if (sendto (u->fd[NU_ARP], p, sizeof p, 0, (void *) &to, sizeof to) < 0) { /* the next one may get through */ }
}

static struct nu_probe *
nu_probe (struct nu_live *u, const unsigned char a[4])
{
    for (size_t i = 0; i < u->probes; i++) if (!memcmp (u->probe[i].a, a, 4)) return &u->probe[i];
    return NULL;
}

static int
nu_dad (const struct nm_conn *c)
{
    int64_t n = nm_number (c, "ipv4", "dad-timeout");
    return n < 0 ? 200 : n;
}

/* May the address be used? 1 yes, 0 not known yet, -1 no. */
static int
nu_free (struct nd_dev *v, const unsigned char a[4])
{
    struct nu_live *u = v->live;
    struct nu_probe *p = nu_probe (u, a);
    if (p) return p->state;
    if (!u->ethernet || !nu_dad (v->applied) || (u->fd[NU_ARP] < 0 && (u->fd[NU_ARP] = nu_packet (v->index, 1)) < 0)) return 1;
    if (!(u->probe = realloc (u->probe, (u->probes + 1) * sizeof *p))) abort ();
    p = &u->probe[u->probes++];
    *p = (struct nu_probe) { .began = nu_now () };
    memcpy (p->a, a, 4);
    return 0;
}

static void
nu_probe_drop (struct nu_live *u, const unsigned char a[4])
{
    struct nu_probe *p = nu_probe (u, a);
    if (p) *p = u->probe[--u->probes];
}

/* DHCP */

static void
nu_bytes (const char *text, unsigned char *to, size_t max, size_t *n)
{
    int k = nm_parse_mac (text, to, max);          /* bytes with colons between them */
    if (k > 0) { *n = k; return; }
    to[0] = 0;                                     /* or any text */
    *n = strnlen (text, max - 1);
    memcpy (to + 1, text, *n);
    ++*n;
}

static void
nu_hash (const char *what, const void *d, size_t n, unsigned char out[32])
{
    mbedtls_sha256_context h;
    mbedtls_sha256_init (&h);
    mbedtls_sha256_starts (&h, 0);
    mbedtls_sha256_update (&h, (const unsigned char *) what, strlen (what) + 1);
    mbedtls_sha256_update (&h, d, n);
    mbedtls_sha256_finish (&h, out);
    mbedtls_sha256_free (&h);
}

static uint32_t
nu_iaid (const struct nu_live *u, const char *text)
{
    unsigned char h[32];
    int64_t n;
    if (text && !nm_parse_dec (text, UINT32_MAX, &n)) return n;
    if (text && nm_word_in ("mac,perm-mac", text)) return (uint32_t) u->mac[2] << 24 | u->mac[3] << 16 | u->mac[4] << 8 | u->mac[5];
    nu_hash ("iaid", u->name, strlen (u->name), h);
    return (uint32_t) h[0] << 24 | h[1] << 16 | h[2] << 8 | h[3];
}

/* This machine, the same for all its links and never the number in /etc/machine-id itself. */
static void
nu_machine (const char *what, unsigned char out[32])
{
    char id[64] = "";
    int fd = open ("/etc/machine-id", O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read (fd, id, sizeof id - 1);
    if (fd >= 0) close (fd);
    if (n < 32) { na_secret_hash (what, out); return; }
    nu_hash (what, id, 32, out);
}

void nd_machine_hash (const char *what, unsigned char out[32]) { nu_machine (what, out); }

static void
nu_who (struct nd_dev *v)
{
    struct nu_live *u = v->live;
    const char *id = nm_text (v->applied, "ipv4", "dhcp-client-id"), *duid = nm_text (v->applied, "ipv6", "dhcp-duid");
    unsigned char h[32];

    u->iaid = nu_iaid (u, nm_text (v->applied, "ipv6", "dhcp-iaid"));
    nu_machine ("duid", h);
    h[6] = (h[6] & 0x0f) | 0x40; h[8] = (h[8] & 0x3f) | 0x80;
    u->duid[0] = 0; u->duid[1] = 4; memcpy (u->duid + 2, h, 16); u->duid_len = 18;
    if (duid && nm_word_in ("ll,stable-ll", duid)) {
        if (*duid == 's') { na_stable (v->applied, u->name, "duid", h); h[0] = (h[0] & 0xfc) | 2; }
        memcpy (u->duid, "\0\3\0\1", 4); memcpy (u->duid + 4, *duid == 's' ? h : u->mac, 6); u->duid_len = 10;
    } else if (duid && !strcmp (duid, "stable-uuid")) { na_stable (v->applied, u->name, "duid", h); h[6] = (h[6] & 0x0f) | 0x40; h[8] = (h[8] & 0x3f) | 0x80; memcpy (u->duid + 2, h, 16); }
    else if (duid && strchr (duid, ':')) nu_bytes (duid, u->duid, 130, &u->duid_len);

    u->id[0] = 1; memcpy (u->id + 1, u->mac, 6); u->id_len = 7;
    if (!id || !*id || nm_word_in ("mac,perm-mac", id)) return;
    if (!strcmp (id, "none")) u->id_len = 0;
    else if (nm_word_in ("duid,ipv6-duid", id)) {
        uint32_t iaid = nu_iaid (u, nm_text (v->applied, "ipv4", "dhcp-iaid"));
        for (int i = 0; i < 4; i++) u->id[1 + i] = iaid >> (24 - 8 * i);
        u->id[0] = 255;
        if (*id == 'i') { memcpy (u->id + 5, u->duid, u->duid_len); u->id_len = 5 + u->duid_len; }
        else { nu_machine ("dhcp4", h); memcpy (u->id + 5, "\0\2\0\0\xab\x11", 6); memcpy (u->id + 11, h, 8); u->id_len = 19; }
    } else if (!strcmp (id, "stable")) { na_stable (v->applied, u->name, "dhcp4", h); u->id[0] = 0; memcpy (u->id + 1, h, 16); u->id_len = 17; }
    else nu_bytes (id, u->id, 255, &u->id_len);
}

static void
nu_host (struct nu_live *u)
{
    if (gethostname (u->host, sizeof u->host - 1)) *u->host = 0;
    u->host[strcspn (u->host, ".")] = 0;
    if (!strcmp (u->host, "localhost") || !strcmp (u->host, "(none)") || strlen (u->host) > 63) *u->host = 0;
}

static int
nu_name_flags (const struct nm_conn *c, const char *section, int six)
{
    int64_t n = nm_number (c, section, "dhcp-hostname-flags");
    if (six) return n & 8 ? 0 : n & 4 ? 4 : 1;
    return n & 8 ? 0 : n & 7 ? (n & 1) | (n & 2 ? 4 : 0) | (n & 4 ? 8 : 0) : 5;
}

static uint16_t
nu_sum (const unsigned char *d, size_t n)
{
    uint32_t s = 0;
    for (size_t i = 0; i + 1 < n; i += 2) s += d[i] << 8 | d[i + 1];
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return ~s;
}

static void
nu_send4 (struct nd_dev *v, int type)
{
    struct nu_live *u = v->live;
    const struct nm_conn *c = v->applied;
    unsigned char p[28 + 1200];
    int bound = u->four == N4S_RENEW || u->four == N4S_REBIND || type == N4_RELEASE;
    int named = nu_yes (c, "ipv4", "dhcp-send-hostname", 1);
    const char *host = nm_text (c, "ipv4", "dhcp-hostname"), *full = nm_text (c, "ipv4", "dhcp-fqdn");
    int64_t spent = (nu_now () - u->since) / 1000;
    const char *class = nm_text (c, "ipv4", "dhcp-dscp");
    int tos = class && class[0] == 'C' ? (class[2] - '0') << 5 : 0;
    struct nl_ask4 q = { .type = type, .xid = u->xid, .secs = spent < 1 ? 1 : spent > 65535 ? 65535 : spent, .mac = u->mac, .id = u->id, .id_len = u->id_len,
        .here = bound ? u->lease.a : NULL, .vendor = nm_text (c, "ipv4", "dhcp-vendor-class-identifier"), .name_flags = nu_name_flags (c, "ipv4", 0), .size = bound ? 65535 : 576 };
    static const unsigned char none[4];
    size_t n;

    if (named) { if (full && *full) q.full = full; else if (host && *host && nm_number (c, "ipv4", "dhcp-hostname-flags")) q.full = host; else q.name = host && *host ? host : *u->host ? u->host : NULL; }
    if (type == N4_DECLINE || (!bound && memcmp (u->want, none, 4))) q.wanted = u->want;
    if (u->four == N4S_REQUEST || type == N4_DECLINE || type == N4_RELEASE) q.server = u->lease.server;
    if (!(n = nl_write4 (&q, p + 28, sizeof p - 28))) return;
    if (bound) {
        struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons (67), .sin_addr.s_addr = INADDR_BROADCAST };
        if (u->four != N4S_REBIND) memcpy (&to.sin_addr, u->lease.server, 4);
        setsockopt (u->fd[NU_UDP], IPPROTO_IP, IP_TOS, &tos, sizeof tos);
        if (sendto (u->fd[NU_UDP], p + 28, n, 0, (void *) &to, sizeof to) < 0) { /* there will be another try */ }
        return;
    }
    {   /* From an address nobody has yet, so the header is ours to write. */
        struct sockaddr_ll to = { .sll_family = AF_PACKET, .sll_protocol = htons (ETH_P_IP), .sll_ifindex = v->index, .sll_halen = 6, .sll_addr = { 255, 255, 255, 255, 255, 255 } };
        unsigned char sum[12 + 1208] = { 0 };
        uint16_t k;
        memset (p, 0, 28);
        p[0] = 0x45; p[2] = (n + 28) >> 8; p[3] = n + 28; p[6] = 0x40; p[8] = 64; p[9] = IPPROTO_UDP;
        p[1] = tos;
        memset (p + 16, 255, 4);
        k = nu_sum (p, 20); p[10] = k >> 8; p[11] = k;
        p[21] = 68; p[23] = 67; p[24] = (n + 8) >> 8; p[25] = n + 8;
        memcpy (sum, p + 12, 8); sum[9] = IPPROTO_UDP; sum[10] = p[24]; sum[11] = p[25];
        memcpy (sum + 12, p + 20, n + 8);
        k = nu_sum (sum, (12 + n + 8 + 1) & ~(size_t) 1);
        if (!k) k = 0xffff;
        p[26] = k >> 8; p[27] = k;
        if (sendto (u->fd[NU_RAW], p, n + 28, 0, (void *) &to, sizeof to) < 0) { /* the same */ }
    }
}

static void
nu_lease_file (const struct nd_dev *v, char path[256])
{
    snprintf (path, 256, NU_STATE "/internal-%s-%s.lease", nm_text (v->applied, "connection", "uuid"), v->live->name);
}

/* From the beginning; FRESH: the address there was before may only be wished for. */
static void
nu_begin4 (struct nd_dev *v, int fresh)
{
    struct nu_live *u = v->live;
    char path[256], line[64];
    FILE *f;

    memset (u->want, 0, 4);
    if (u->have) memcpy (u->want, u->lease.a, 4);
    nu_lease_file (v, path);
    if (!u->have && (f = fopen (path, "re"))) {
        while (fgets (line, sizeof line, f)) if (!strncmp (line, "ADDRESS=", 8)) { line[strcspn (line, "\n")] = 0; if (inet_pton (AF_INET, line + 8, u->want) != 1) memset (u->want, 0, 4); }
        fclose (f);
    }
    nu_shut (u, NU_UDP);
    if (u->fd[NU_RAW] < 0) u->fd[NU_RAW] = nu_packet (v->index, 0);
    u->four = !fresh && memcmp (u->want, "\0\0\0", 4) ? N4S_AGAIN : N4S_SELECT;
    u->tries = 0;
    u->xid = nu_random ();
    u->since = u->next = nu_now ();
}

static void
nu_lost4 (struct nd_dev *v)
{
    struct nu_live *u = v->live;
    if (u->have) { nu_probe_drop (u, u->lease.a); nl_free4 (&u->lease); }
    u->have = u->keep = 0;
    u->dirty = 1;
}

static int
nu_refused (const struct nm_conn *c, const unsigned char server[4])
{
    const struct nm_value *v = nm_value_get (c, "ipv4", "dhcp-reject-servers");
    for (size_t i = 0; v && i < v->n; i++) {
        char text[64], *slash;
        unsigned char a[4];
        uint32_t x, y;
        int bits = 32;
        snprintf (text, sizeof text, "%s", v->item[i]);
        if ((slash = strchr (text, '/'))) { *slash = 0; bits = atoi (slash + 1); }
        if (inet_pton (AF_INET, text, a) != 1) continue;
        memcpy (&x, a, 4); memcpy (&y, server, 4);
        if (bits <= 0 || !((ntohl (x) ^ ntohl (y)) >> (32 - bits))) return 1;
    }
    return 0;
}

static void
nu_bound (struct nd *d, struct nd_dev *v)
{
    struct nu_live *u = v->live;
    char path[256], line[96], text[16];
    int fd, n;
    u->four = N4S_BOUND;
    u->keep = u->dirty = 1;
    u->tries = 0;
    u->next = nu_after (u->got, u->lease.renew);
    nu_shut (u, NU_RAW);
    if (u->fd[NU_UDP] < 0) u->fd[NU_UDP] = nu_udp (AF_INET, u->name, 68);
    nu_lease_file (v, path);
    mkdir (NU_STATE, 0700);
    n = snprintf (line, sizeof line, "# This is private data. Do not parse.\nADDRESS=%s\n", inet_ntop (AF_INET, u->lease.a, text, sizeof text));
    if ((fd = open (path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644)) >= 0) { if (write (fd, line, n) != n) unlink (path); close (fd); }
    nd_dhcp_show (d, v, 0, &u->lease.said);
}

static void
nu_on4 (struct nd *d, struct nd_dev *v, const unsigned char *p, size_t n)
{
    struct nu_live *u = v->live;
    struct nl_lease4 l;
    int waits = u->four == N4S_AGAIN || u->four == N4S_REQUEST || u->four == N4S_RENEW || u->four == N4S_REBIND, r;

    if (nl_read4 (p, n, u->xid, u->mac, &l) || (l.type == N4_OFFER ? u->four != N4S_SELECT : !waits) || nu_refused (v->applied, l.server)) { nl_free4 (&l); return; }
    if (l.type == N4_NAK) {
        nl_free4 (&l);
        { char path[256]; nu_lease_file (v, path); unlink (path); }
        nu_begin4 (v, 1);
        nu_lost4 (v);
        nd_dhcp_show (d, v, 0, NULL);
        if (u->state[0] == NU_READY) { u->state[0] = NU_WAIT; u->limit[0] = nu_now () + nu_timeout (v->applied, 0); }
        return;
    }
    if (l.type == N4_OFFER) {
        nl_free4 (&u->lease);
        u->lease = l;
        memcpy (u->want, l.a, 4);
        u->four = N4S_REQUEST;
        u->tries = 0;
        u->next = nu_now ();
        return;
    }
    r = u->have && !memcmp (u->lease.a, l.a, 4) && u->keep;
    if (u->have && !r) nu_probe_drop (u, u->lease.a);
    nl_free4 (&u->lease);
    u->lease = l;
    u->have = 1;
    u->got = nu_now ();
    nl_said4 (&u->lease, time (NULL));
    {   struct nm_buf b = { 0 };
        for (size_t i = 0; i < u->id_len; i++) nm_buf_printf (&b, "%s%02x", i ? ":" : "", u->id[i]);
        if (b.n) nl_say (&u->lease.said, "dhcp_client_identifier", b.s);
        free (b.s);
    }
    if (r) { nu_bound (d, v); return; }
    u->keep = 0;
    u->four = N4S_CHECK;
    nu_probe_drop (u, l.a);
    u->next = nu_free (v, u->lease.a) > 0 ? 0 : NU_NEVER;
    if (!u->next) nu_bound (d, v);
}

/* The time has come. */
static void
nu_tick4 (struct nd *d, struct nd_dev *v, int64_t now)
{
    struct nu_live *u = v->live;
    int64_t end;
    switch (u->four) {
    case N4S_AGAIN: case N4S_REQUEST:
        if (u->tries >= (u->four == N4S_AGAIN ? 1 : 4)) { u->four = N4S_SELECT; u->tries = 0; u->xid = nu_random (); u->since = now; }
        __attribute__ ((fallthrough));
    case N4S_SELECT:
        if (!u->tries) nu_shut (u, NU_UDP);
        if (u->fd[NU_RAW] < 0) u->fd[NU_RAW] = nu_packet (v->index, 0);
        nu_send4 (v, u->four == N4S_SELECT ? N4_DISCOVER : N4_REQUEST);
        u->next = u->four == N4S_AGAIN ? now + 2000 : now + (2000LL << (u->tries < 5 ? u->tries : 5)) - 1000 + nu_random () % 2001;
        u->tries++;
        break;
    case N4S_BOUND: case N4S_RENEW: case N4S_REBIND:
        end = nu_after (u->got, u->lease.life);
        if (now >= end) {
            nu_lost4 (v);
            nd_dhcp_show (d, v, 0, NULL);
            nu_begin4 (v, 1);
            u->state[0] = NU_WAIT;
            u->limit[0] = now + nu_timeout (v->applied, 0);
            break;
        }
        if (u->four == N4S_BOUND) { u->xid = nu_random (); u->since = now; }
        u->four = now >= nu_after (u->got, u->lease.rebind) ? N4S_REBIND : N4S_RENEW;
        if (u->four == N4S_REBIND) end = nu_after (u->got, u->lease.life); else end = nu_after (u->got, u->lease.rebind);
        if (u->fd[NU_UDP] < 0) u->fd[NU_UDP] = nu_udp (AF_INET, u->name, 68);
        nu_send4 (v, N4_REQUEST);
        u->next = end - now < 120000 ? end - now < 60000 ? end : now + 60000 : now + (end - now) / 2;
        break;
    default: u->next = NU_NEVER;
    }
}

/* DHCPv6 */

static void
nu_send6 (struct nd_dev *v, int type)
{
    struct nu_live *u = v->live;
    const struct nm_conn *c = v->applied;
    unsigned char p[1200];
    struct sockaddr_in6 to = { .sin6_family = AF_INET6, .sin6_port = htons (547), .sin6_scope_id = v->index };
    const char *host = nm_text (c, "ipv6", "dhcp-hostname");
    struct nl_ask6 q = { .type = type, .xid = u->xid6, .iaid = u->iaid, .hundredths = u->tries6 ? (nu_now () - u->since6) / 10 : 0, .id = u->duid, .id_len = u->duid_len, .name_flags = nu_name_flags (c, "ipv6", 1) };
    size_t n;
    if (nu_yes (c, "ipv6", "dhcp-send-hostname", 1)) q.name = host && *host ? host : *u->host ? u->host : NULL;
    if (type == N6_REQUEST || type == N6_RENEW || type == N6_RELEASE || type == N6_DECLINE) { q.server = u->lease6.server; q.server_len = u->lease6.server_len; }
    if (type != N6_SOLICIT && type != N6_INFORM && u->lease6.has) q.a = u->lease6.a;
    if (!(n = nl_write6 (&q, p, sizeof p))) return;
    inet_pton (AF_INET6, "ff02::1:2", &to.sin6_addr);
    if (sendto (u->fd[NU_UDP6], p, n, 0, (void *) &to, sizeof to) < 0) { /* there will be another try */ }
}

static void
nu_begin6 (struct nd_dev *v, int state)
{
    struct nu_live *u = v->live;
    u->six = state;
    u->tries6 = 0;
    u->xid6 = nu_random () & 0xffffff;
    u->since6 = u->next6 = nu_now ();
    if (u->fd[NU_UDP6] < 0) u->fd[NU_UDP6] = nu_udp (AF_INET6, u->name, 546);
}

static void
nu_on6 (struct nd *d, struct nd_dev *v, const unsigned char *p, size_t n)
{
    struct nu_live *u = v->live;
    struct nl_lease6 l;
    if (nl_read6 (p, n, u->xid6, u->iaid, &l) || (size_t) l.id_len != u->duid_len || memcmp (l.id, u->duid, u->duid_len)) goto not;
    switch (u->six) {
    case N6S_SOLICIT:
        if (l.status || !l.has || (l.type == N6_REPLY && !l.rapid)) goto not;
        if (l.type == N6_ADVERTISE) {
            nl_free6 (&u->lease6);
            u->lease6 = l;
            nu_begin6 (v, N6S_REQUEST);
            return;
        }
        break;
    case N6S_REQUEST: case N6S_RENEW: case N6S_REBIND:
        if (l.type != N6_REPLY) goto not;
        if (l.status || !l.has) {                  /* the server knows nothing of it: once more from the beginning */
            nl_free6 (&l);
            if (u->have6) { nl_free6 (&u->lease6); u->have6 = 0; u->dirty = 1; nd_dhcp_show (d, v, 1, NULL); }
            nu_begin6 (v, N6S_SOLICIT);
            u->next6 += 1000;
            return;
        }
        break;
    case N6S_INFORM: if (l.type != N6_REPLY) goto not; break;
    default: goto not;
    }
    nl_free6 (&u->lease6);
    u->lease6 = l;
    u->have6 = 1;
    u->got6 = nu_now ();
    u->dirty = 1;
    u->tries6 = 0;
    if (u->six == N6S_INFORM) {
        u->six = N6S_INFORMED;
        u->next6 = nu_after (u->got6, l.refresh ? l.refresh < 600 ? 600 : l.refresh : 86400);
    } else { u->six = N6S_BOUND; u->next6 = nu_after (u->got6, l.renew); }
    nd_dhcp_show (d, v, 1, &u->lease6.said);
    return;
not:
    nl_free6 (&l);
}

static void
nu_tick6 (struct nd *d, struct nd_dev *v, int64_t now)
{
    /* The first wait and the longest one, in seconds: RFC 8415, 7.6. */
    static const struct { int type, first, most; } how[] = { [N6S_SOLICIT] = { N6_SOLICIT, 1, 3600 }, [N6S_REQUEST] = { N6_REQUEST, 1, 30 }, [N6S_RENEW] = { N6_RENEW, 10, 600 },
        [N6S_REBIND] = { N6_REBIND, 10, 600 }, [N6S_INFORM] = { N6_INFORM, 1, 3600 } };
    struct nu_live *u = v->live;
    int64_t wait;
    if (u->six == N6S_INFORMED) nu_begin6 (v, N6S_INFORM);
    if (u->six == N6S_REQUEST && u->tries6 >= 10) nu_begin6 (v, N6S_SOLICIT);
    if (u->six == N6S_BOUND) nu_begin6 (v, N6S_RENEW);
    if (u->six == N6S_RENEW && now >= nu_after (u->got6, u->lease6.rebind)) nu_begin6 (v, N6S_REBIND);
    if (u->six == N6S_REBIND && now >= nu_after (u->got6, u->lease6.life)) {
        nl_free6 (&u->lease6);
        memset (&u->lease6, 0, sizeof u->lease6);
        u->have6 = 0; u->dirty = 1;
        nd_dhcp_show (d, v, 1, NULL);
        nu_begin6 (v, N6S_SOLICIT);
    }
    if (u->six == N6S_OFF) { u->next6 = NU_NEVER; return; }
    nu_send6 (v, how[u->six].type);
    wait = how[u->six].first * 1000LL << (u->tries6 < 12 ? u->tries6 : 12);
    if (wait > how[u->six].most * 1000LL) wait = how[u->six].most * 1000LL;
    u->next6 = now + nu_about (wait);
    u->tries6++;
    if (u->six == N6S_RENEW && u->next6 > nu_after (u->got6, u->lease6.rebind)) u->next6 = nu_after (u->got6, u->lease6.rebind);
    if (u->six == N6S_REBIND && u->next6 > nu_after (u->got6, u->lease6.life)) u->next6 = nu_after (u->got6, u->lease6.life);
}

/* Routers */

static void *
nu_more (void *list, size_t *n, size_t size)
{
    if (!(list = realloc (list, (*n + 1) * size))) abort ();
    memset ((char *) list + *n * size, 0, size);
    ++*n;
    return list;
}

#define NU_MAX 64                                  /* of each kind, however much is announced */
static void
nu_on_router (struct nd_dev *v, const unsigned char from[16], const unsigned char *p, size_t n)
{
    struct nu_live *u = v->live;
    struct nl_router r;
    int64_t now = nu_now ();
    size_t i;

    if (nl_read_router (p, n, &r)) return;
    u->heard = 1;
    u->ask = NU_NEVER;
    for (i = 0; i < u->routers && memcmp (u->router[i].a, from, 16); i++) ;
    if (i == u->routers && r.life && i < NU_MAX) u->router = nu_more (u->router, &u->routers, sizeof *u->router);
    if (i < u->routers) { memcpy (u->router[i].a, from, 16); u->router[i].pref = r.pref; u->router[i].end = nu_after (now, r.life); }
    for (int k = 0; k < r.nets; k++) {
        int64_t end = nu_after (now, r.net[k].life);
        for (i = 0; i < u->nets && (memcmp (u->net[i].a, r.net[k].a, 16) || u->net[i].prefix != r.net[k].prefix); i++) ;
        if (i == u->nets) { if (!r.net[k].life || i >= NU_MAX) continue; u->net = nu_more (u->net, &u->nets, sizeof *u->net); }
        else if (u->net[i].self && end < now + 7200000 && end < u->net[i].end) end = u->net[i].end < now + 7200000 ? u->net[i].end : now + 7200000;     /* RFC 4862, 5.5.3: nobody may end it all at once */
        memcpy (u->net[i].a, r.net[k].a, 16);
        u->net[i].prefix = r.net[k].prefix; u->net[i].link |= r.net[k].link; u->net[i].self |= r.net[k].self;
        u->net[i].end = end; u->net[i].preferred = nu_after (now, r.net[k].preferred);
    }
    for (int k = 0; k < r.ways; k++) {
        for (i = 0; i < u->ways && (memcmp (u->way[i].a, r.way[k].a, 16) || u->way[i].prefix != r.way[k].prefix || memcmp (u->way[i].via, from, 16)); i++) ;
        if (i == u->ways) { if (!r.way[k].life || i >= NU_MAX) continue; u->way = nu_more (u->way, &u->ways, sizeof *u->way); }
        memcpy (u->way[i].a, r.way[k].a, 16); memcpy (u->way[i].via, from, 16);
        u->way[i].prefix = r.way[k].prefix; u->way[i].pref = r.way[k].pref; u->way[i].end = nu_after (now, r.way[k].life);
    }
    for (int k = 0; k < r.dns_n; k++) {
        for (i = 0; i < u->dns_n && memcmp (u->dns[i].a, r.dns[k].a, 16); i++) ;
        if (i == u->dns_n) { if (!r.dns[k].life || i >= NU_MAX) continue; u->dns = nu_more (u->dns, &u->dns_n, sizeof *u->dns); }
        memcpy (u->dns[i].a, r.dns[k].a, 16); u->dns[i].end = nu_after (now, r.dns[k].life);
    }
    for (int k = 0; k < r.searches; k++) {
        for (i = 0; i < u->searches && strcmp (u->search[i].name, r.search[k].name); i++) ;
        if (i == u->searches) { if (!r.search[k].life || i >= NU_MAX) continue; u->search = nu_more (u->search, &u->searches, sizeof *u->search); }
        strcpy (u->search[i].name, r.search[k].name); u->search[i].end = nu_after (now, r.search[k].life);
    }
    if (r.hops) na_six_number (u->name, "hop_limit", r.hops);
    if (r.mtu) na_six_number (u->name, "mtu", r.mtu);
    if (r.managed && !u->managed) { u->managed = 1; nu_begin6 (v, N6S_SOLICIT); }
    else if (r.other && !u->managed && !u->other) { u->other = 1; nu_begin6 (v, N6S_INFORM); }
    u->dirty = 1;
}

/* Takes out what has ended, and gives the time at which the next one does. */
static int64_t
nu_age (struct nu_live *u, int64_t now)
{
    int64_t next = NU_NEVER;
#define NU_AGE(list, n) for (size_t i = u->n; i--; ) { if (u->list[i].end <= now) { memmove (u->list + i, u->list + i + 1, (--u->n - i) * sizeof *u->list); u->dirty = 1; } else if (u->list[i].end < next) next = u->list[i].end; }
    NU_AGE (router, routers)
    NU_AGE (net, nets)
    NU_AGE (way, ways)
    NU_AGE (dns, dns_n)
    NU_AGE (search, searches)
    return next;
}

/* Together */

static void
nu_own (struct nd_dev *v, unsigned char a[4])
{
    unsigned char h[32];
    char use[32];
    unsigned n;
    snprintf (use, sizeof use, "ipv4ll %d", v->live->own);
    na_stable (v->applied, v->live->name, use, h);
    n = 256 + (h[0] << 8 | h[1]) % 65024;          /* the first and the last 256 are kept free: RFC 3927 */
    a[0] = 169; a[1] = 254; a[2] = n >> 8; a[3] = n;
}

static int
nu_own_wanted (const struct nd_dev *v)
{
    const char *method = nm_text (v->applied, "ipv4", "method");
    int64_t how = nm_number (v->applied, "ipv4", "link-local");
    return method && strcmp (method, "disabled") && (!strcmp (method, "link-local") || how == 3 || (how == 4 && !strcmp (method, "auto") && v->live->state[0] == NU_FAILED));
}

void
nu_start (struct nd *d, struct nd_dev *v, const struct nn_link *l)
{
    const char *four = nm_text (v->applied, "ipv4", "method"), *six = nm_text (v->applied, "ipv6", "method");
    struct nu_live *u = calloc (1, sizeof *u);
    if (!u) abort ();
    v->live = u;
    for (int i = 0; i < NU_FDS; i++) u->fd[i] = -1;
    snprintf (u->name, sizeof u->name, "%s", l->name);
    if (l->mac_len == 6) memcpy (u->mac, l->mac, 6);
    u->ethernet = l->mac_len == 6 && !(l->flags & IFF_NOARP);
    u->start = nu_now ();
    u->next = u->next6 = u->ask = NU_NEVER;
    u->limit[0] = u->limit[1] = NU_NEVER;
    u->state[0] = !four || !strcmp (four, "disabled") ? NU_OFF : NU_WAIT;
    u->state[1] = !six || nm_word_in ("disabled,ignore", six) ? NU_OFF : NU_WAIT;
    u->dirty = 1;
    nu_host (u);
    nu_who (v);
    if (u->state[0] && !strcmp (four, "auto")) nd_dhcp_show (d, v, 0, NULL);
    if (u->state[0] && !strcmp (four, "shared"))
        for (u->shares = 1, u->share[0] = 10, u->share[1] = 42, u->share[3] = 1; u->share[2] < 255; u->share[2]++) {               /* the first network that no link has */
            size_t i = 0;
            while (i < d->net.addrs && !(d->net.addr[i].family == AF_INET && !memcmp (d->net.addr[i].own, u->share, 3))) i++;
            if (i == d->net.addrs) break;
        }
    if (u->state[1] && !strcmp (six, "shared")) nh_six ();
}

/* When the address is there, those behind the link can come. */
void
nu_served (struct nd_dev *v)
{
    struct nu_live *u = v->live;
    if (!u->shares || u->pid || u->broken) return;
    for (size_t i = 0; i < v->conf->addrs; i++) if (v->conf->addr[i].family == AF_INET) {
        if (nh_start (v->applied, u->name, v->conf->addr[i].own, v->conf->addr[i].prefix, &u->fd[NU_CHILD], &u->pid)) u->broken = 1;
        return;
    }
}

void
nu_stop (struct nd_dev *v)
{
    struct nu_live *u = v->live;
    if (!u) return;
    if (u->have && u->keep && nu_yes (v->applied, "ipv4", "dhcp-send-release", 0) && u->fd[NU_UDP] >= 0) { u->xid = nu_random (); nu_send4 (v, N4_RELEASE); }
    if (u->have6 && u->lease6.has && nu_yes (v->applied, "ipv6", "dhcp-send-release", 0) && u->fd[NU_UDP6] >= 0) { u->xid6 = nu_random () & 0xffffff; u->tries6 = 0; nu_send6 (v, N6_RELEASE); }
    for (int i = 0; i < NU_FDS; i++) nu_shut (u, i);
    if (u->shares) nh_stop (u->name, u->pid);
    nl_free4 (&u->lease); nl_free6 (&u->lease6);
    free (u->probe); free (u->router); free (u->net); free (u->way); free (u->dns); free (u->search);
    for (int six = 0; six < 2; six++) for (int i = 0; i < 4; i++) { struct nm_value *x = &u->show[six][i]; while (x->n) nm_value_drop (x, x->n - 1); free (x->item); free (x->key); }
    free (u);
    v->live = NULL;
}

/* The cable was out: it may be another network now. */
void
nu_again (struct nd_dev *v)
{
    struct nu_live *u = v->live;
    if (!u || !u->begun) return;
    if (u->have && u->keep) nu_begin4 (v, 0);
    if (u->ask == NU_NEVER && u->fd[NU_ICMP] >= 0) { u->asks = 0; u->ask = nu_now (); }
}

static struct nn_addr *
nu_kernel (struct nd *d, struct nd_dev *v, const unsigned char a[16])
{
    for (size_t i = 0; i < d->net.addrs; i++) if (d->net.addr[i].index == v->index && d->net.addr[i].family == AF_INET6 && !memcmp (d->net.addr[i].own, a, 16)) return &d->net.addr[i];
    return NULL;
}

/* What is known now goes into F, which has what the connection says. */
void
nu_extend (struct nd_dev *v, struct nd_conf *f, uint32_t metric4, uint32_t table4, uint32_t metric6, uint32_t table6)
{
    struct nu_live *u = v->live;
    const struct nm_conn *c = v->applied;
    int64_t now = nu_now (), privacy = nm_number (c, "ipv6", "ip6-privacy");
    int no_ways[2] = { nu_yes (c, "ipv4", "ignore-auto-routes", 0), nu_yes (c, "ipv6", "ignore-auto-routes", 0) };
    int no_way_out[2] = { nu_yes (c, "ipv4", "never-default", 0), nu_yes (c, "ipv6", "never-default", 0) }, some = 0;
    unsigned char a[16] = { 0 };

    if (u->shares) {
        int given = 0;
        for (size_t i = 0; i < f->addrs; i++) given |= f->addr[i].family == AF_INET;
        memcpy (a, u->share, 4);
        if (!given) na_add_addr (f, v->index, AF_INET, a, 24, 0, UINT32_MAX, UINT32_MAX, RTPROT_KERNEL, metric4, table4);
    }
    if (nu_own_wanted (v)) { nu_own (v, a); na_add_addr (f, v->index, AF_INET, a, 16, 0, UINT32_MAX, UINT32_MAX, RTPROT_KERNEL, metric4, table4); }
    if (u->have && (u->keep || u->four == N4S_CHECK)) {
        const struct nl_lease4 *l = &u->lease;
        uint32_t left = nu_left (nu_after (u->got, l->life), now);
        unsigned char from[16] = { 0 }, to[16] = { 0 };
        memcpy (from, l->a, 4);
        na_add_addr (f, v->index, AF_INET, from, l->prefix, 0, left, left, RTPROT_KERNEL, metric4, table4);
        if (!no_ways[0]) {
            for (int i = 0; i < l->way_n; i++) if (l->way[i].prefix || !no_way_out[0]) na_add_way (f, v->index, AF_INET, l->way[i].to, l->way[i].prefix, l->way[i].via, from, RTPROT_DHCP, metric4, table4, 0);
            if (!l->out && !no_way_out[0]) for (int i = 0; i < l->router_n; i++) { memcpy (to, l->router[i], 4); na_add_way (f, v->index, AF_INET, (unsigned char[16]) { 0 }, 0, to, from, RTPROT_DHCP, metric4 + i, table4, 0); }
        }
        if (l->mtu) f->mtu = l->mtu;
    }
    /* An address goes to the kernel when it is known that nobody has it. */
    for (size_t i = f->addrs; i--; ) {
        if (f->addr[i].family != AF_INET) continue;
        if (nu_free (v, f->addr[i].own) > 0) { some = 1; continue; }
        na_drop_ways (f, f->addr[i].own);
        memmove (f->addr + i, f->addr + i + 1, (--f->addrs - i) * sizeof *f->addr);
    }
    if (!some) na_drop_ways (f, NULL);
    f->temporary = privacy > 0;
    for (size_t i = 0; i < u->nets; i++) {
        const struct nu_net *x = &u->net[i];
        if (x->link && !no_ways[1]) na_add_way (f, v->index, AF_INET6, x->a, x->prefix, NULL, NULL, RTPROT_RA, metric6, table6, 0);
        if (!x->self) continue;
        na_suffix (c, u->name, u->mac, u->ethernet, x->a, u->bump, a);
        na_add_addr (f, v->index, AF_INET6, a, 64, privacy > 0 ? IFA_F_MANAGETEMPADDR : 0, nu_left (x->end, now), nu_left (x->preferred, now), 0, 0, 0);
    }
    if (!no_ways[1]) {
        for (size_t i = 0; i < u->ways; i++) if (u->way[i].prefix || !no_way_out[1]) na_add_way (f, v->index, AF_INET6, u->way[i].a, u->way[i].prefix, u->way[i].via, NULL, RTPROT_RA, metric6, table6, u->way[i].pref);
        for (size_t i = 0; i < u->routers && !no_way_out[1]; i++) na_add_way (f, v->index, AF_INET6, (unsigned char[16]) { 0 }, 0, u->router[i].a, NULL, RTPROT_RA, metric6, table6, u->router[i].pref);
    }
    if (u->have6 && u->lease6.has) {
        int64_t end = nu_after (u->got6, u->lease6.life);
        na_add_addr (f, v->index, AF_INET6, u->lease6.a, 128, 0, nu_left (end, now), nu_left (nu_after (u->got6, u->lease6.preferred), now), RTPROT_KERNEL, metric6, table6);
    }
}

/* The name servers, 0, the domains to search, 1, and the domains, 2, and the WINS servers, 3, that count for this device. */
const struct nm_value *
nu_names (struct nd_dev *v, int six, int which)
{
    static const char *const said[] = { "dns", "dns-search" };
    struct nu_live *u = v->live;
    const char *s = six ? "ipv6" : "ipv4";
    struct nm_value *to = &u->show[six][which];
    const struct nm_value *own = which < 2 ? nm_value_get (v->applied, s, said[which]) : NULL, *more = NULL;
    char text[64];
#define NU_ONCE(x) do { size_t k_ = 0; while (k_ < to->n && strcmp (to->item[k_], x)) k_++; if (k_ == to->n) nm_value_push (to, x, NULL); } while (0)

    while (to->n) nm_value_drop (to, to->n - 1);
    for (size_t i = 0; own && i < own->n; i++) nm_value_push (to, own->item[i], NULL);
    if (nu_yes (v->applied, s, "ignore-auto-dns", 0)) return to;
    if (!six && u->have && u->keep) {
        for (int i = 0; !which && i < u->lease.dns_n; i++) NU_ONCE (inet_ntop (AF_INET, u->lease.dns[i], text, sizeof text));
        more = which == 1 ? &u->lease.search : which == 2 ? &u->lease.domain : which == 3 ? &u->lease.wins : NULL;
    }
    if (six) {
        for (size_t i = 0; !which && i < u->dns_n; i++) NU_ONCE (inet_ntop (AF_INET6, u->dns[i].a, text, sizeof text));
        for (int i = 0; !which && u->have6 && i < u->lease6.dns_n; i++) NU_ONCE (inet_ntop (AF_INET6, u->lease6.dns[i], text, sizeof text));
        for (size_t i = 0; which == 1 && i < u->searches; i++) NU_ONCE (u->search[i].name);
        if (which == 1 && u->have6) more = &u->lease6.search;
    }
    for (size_t i = 0; more && i < more->n; i++) NU_ONCE (more->item[i]);
    return to;
}

/* Begins when the link can carry something, and goes on when the link-local address is there. */
static void
nu_first (struct nd *d, struct nd_dev *v, int64_t now)
{
    struct nu_live *u = v->live;
    const char *six = nm_text (v->applied, "ipv6", "method"), *four = nm_text (v->applied, "ipv4", "method");
    struct nn_link *l = nn_find (&d->net, v->index);
    int64_t n;
    if (!l || !l->carrier) return;
    if (!u->begun) {
        u->begun = 1;
        if (u->state[0] && !strcmp (four, "auto")) { nu_begin4 (v, 0); u->limit[0] = now + nu_timeout (v->applied, 0); }
        if (u->limit[0] > NU_NEVER / 8) u->limit[0] = NU_NEVER;
    }
    if (u->state[1] == NU_READY && !strcmp (six, "shared") && u->fd[NU_ICMP] < 0 && (u->fd[NU_ICMP] = nu_icmp (u->name, 133)) >= 0) { u->routes = 1; u->ask = now + 1000; }
    if (u->state[1] != NU_WAIT || u->limit[1] != NU_NEVER || !nm_word_in ("auto,dhcp", six)) return;
    for (size_t i = 0; i < d->net.addrs; i++) {
        const struct nn_addr *a = &d->net.addr[i];
        if (a->index != v->index || a->family != AF_INET6 || a->own[0] != 0xfe || (a->own[1] & 0xc0) != 0x80 || a->flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED)) continue;
        if (!strcmp (six, "dhcp")) { u->managed = 1; nu_begin6 (v, N6S_SOLICIT); nd_dhcp_show (d, v, 1, NULL); u->limit[1] = now + nu_timeout (v->applied, 1); }
        else {
            u->fd[NU_ICMP] = nu_icmp (u->name, 134);
            u->ask = now;
            n = nm_number (v->applied, "ipv6", "ra-timeout");
            u->limit[1] = now + (n <= 0 ? 30 : n) * 1000LL;
        }
        return;
    }
}

/* Has each family what it needs? */
static void
nu_judge (struct nd *d, struct nd_dev *v, int64_t now)
{
    struct nu_live *u = v->live;
    const char *four = nm_text (v->applied, "ipv4", "method"), *six = nm_text (v->applied, "ipv6", "method");
    int any = 0, pending = 0, refused = 0;

    if (!v->conf || u->dirty) return;              /* what is known has not been looked at yet */
    if (u->state[0]) {
        for (size_t i = 0; v->conf && i < v->conf->addrs; i++) any += v->conf->addr[i].family == AF_INET;
        for (size_t i = 0; i < u->probes; i++) { pending += !u->probe[i].state; refused += u->probe[i].state < 0; }
        if (!strcmp (four, "auto")) {
            if (u->have && u->keep) { u->state[0] = NU_READY; u->limit[0] = NU_NEVER; }
            else if (now >= u->limit[0]) { u->state[0] = NU_FAILED; u->limit[0] = NU_NEVER; u->dirty = 1; }
        } else if (!pending) u->state[0] = (any || !refused) && !u->broken ? NU_READY : NU_FAILED;
    }
    if (u->state[1]) {
        int ours = 0, ready = 0, bad = 0, global = 0, manual = !strcmp (six, "manual");
        for (size_t i = 0; v->conf && i < v->conf->addrs; i++) {
            const struct nn_addr *a = &v->conf->addr[i], *k;
            if (a->family != AF_INET6) continue;
            ours++;
            if (!(k = nu_kernel (d, v, a->own)) || k->flags & IFA_F_DADFAILED) { bad++; continue; }
            if (k->flags & IFA_F_TENTATIVE) continue;
            ready++;
            global += a->scope != RT_SCOPE_LINK;
        }
        if (bad && u->bump < 3 && nm_word_in ("auto,dhcp,link-local", six)) { u->bump++; u->dirty = 1; return; }       /* somebody else has it: another one */
        if (nm_word_in ("auto,dhcp", six)) {
            int answered = *six == 'a' ? u->heard : u->have6, named = 0;
            for (size_t i = 0; i < u->nets; i++) named |= u->net[i].self;
            if (answered && ready == ours && (global || (!named && !u->managed))) { u->state[1] = NU_READY; u->limit[1] = NU_NEVER; }
            else if (now >= u->limit[1]) { if (u->state[1] == NU_WAIT) u->state[1] = NU_FAILED; u->limit[1] = NU_NEVER; }
        } else if (ready + bad == ours) u->state[1] = manual ? global || !bad ? NU_READY : NU_FAILED : ready || !ours ? NU_READY : NU_FAILED;
    }
}

int
nu_ready (const struct nd_dev *v)
{
    const struct nu_live *u = v->live;
    int some = 0, wait = 0, failed = 0;
    if (u->broken) return -1;
    for (int six = 0; six < 2; six++) {
        const char *s = six ? "ipv6" : "ipv4";
        int need = !nu_yes (v->applied, s, "may-fail", 1);
        int64_t patience = nm_number (v->applied, s, "required-timeout");
        if (u->state[six] == NU_READY) some = 1;
        if (u->state[six] == NU_FAILED) { failed = 1; if (need) return -1; }
        if (u->state[six] == NU_WAIT) wait |= need || (patience > 0 && nu_now () < u->start + patience) ? 2 : 1;
    }
    if (wait & 2) return 0;
    if (some) return 1;
    return wait ? 0 : failed ? -1 : 1;
}

int nu_has (const struct nd_dev *v, int six) { return v->live->state[six] == NU_READY || v->live->state[six] == NU_OFF; }
const struct nl_said *
nu_said (const struct nd_dev *v, int six)
{
    const struct nu_live *u = v->live;
    if (!u) return NULL;
    return six ? u->have6 ? &u->lease6.said : NULL : u->have && u->keep ? &u->lease.said : NULL;
}

int nu_turn (const struct nd_dev *v) { return v->live ? v->live->bump : 0; }
int nu_dirty (struct nd_dev *v) { int was = v->live->dirty; v->live->dirty = 0; return was; }
void nu_touch (struct nd_dev *v) { if (v->live) v->live->dirty = 1; }

/* What is due. */
void
nu_tick (struct nd *d, struct nd_dev *v)
{
    struct nu_live *u = v->live;
    int64_t now = nu_now ();
    int gap = nu_dad (v->applied) / 4;

    nu_first (d, v, now);
    for (size_t i = 0; i < u->probes; i++) {
        struct nu_probe *p = &u->probe[i];
        struct nn_link *l;
        if (now < p->next || p->state < 0 || !(l = nn_find (&d->net, v->index))) continue;
        if (!l->carrier && (p->state || now < p->began + (v->type == ND_BRIDGE || v->type == ND_BOND ? 0 : 2000))) { p->next = now + 100; continue; }
        if (!p->state && (p->sent == 3 || !l->carrier)) {      /* without a cable there is nobody to have it */
            p->state = 1; p->sent = 0; u->dirty = 1;
            if (u->four == N4S_CHECK && !memcmp (p->a, u->lease.a, 4)) nu_bound (d, v);
        }
        nu_arp (u, v->index, p->a, p->state);
        p->next = p->state ? ++p->sent < 3 ? now + 2000 : NU_NEVER : now + (++p->sent < 3 ? nu_about (gap ? gap : 1) : gap + 1);
    }
    if (u->four && now >= u->next) nu_tick4 (d, v, now);
    if (now >= u->ask && u->fd[NU_ICMP] >= 0) {
        static const unsigned char ask[16] = { 133 }, tell[16] = { 134, [6] = 900 >> 8, [7] = 900 & 255 };       /* there is a way out; the networks are for others to say */
        struct sockaddr_in6 to = { .sin6_family = AF_INET6, .sin6_scope_id = v->index };
        inet_pton (AF_INET6, u->routes ? "ff02::1" : "ff02::2", &to.sin6_addr);
        if (sendto (u->fd[NU_ICMP], u->routes ? tell : ask, u->routes ? 16 : 8, 0, (void *) &to, sizeof to) < 0) { /* there will be another try */ }
        u->ask = now + (u->routes ? 200000 + nu_random () % 400000 : nu_about (4000LL << (u->asks < 10 ? u->asks : 10)));
        u->asks++;
    }
    if (u->six && now >= u->next6) nu_tick6 (d, v, now);
    if (u->six && !v->dhcp[1]) nd_dhcp_show (d, v, 1, NULL);
    nu_age (u, now);
    nu_judge (d, v, now);
}

/* When is something due next? */
static int64_t
nu_next (struct nd_dev *v)
{
    struct nu_live *u = v->live;
    int64_t t = nu_age (u, nu_now ());
    if (u->four && u->next < t) t = u->next;
    if (u->six && u->next6 < t) t = u->next6;
    if (u->fd[NU_ICMP] >= 0 && u->ask < t) t = u->ask;
    for (int i = 0; i < 2; i++) {
        int64_t patience = nm_number (v->applied, i ? "ipv6" : "ipv4", "required-timeout");
        if (u->limit[i] < t) t = u->limit[i];
        if (u->state[i] == NU_WAIT && patience > 0 && u->start + patience > nu_now () && u->start + patience < t) t = u->start + patience;
    }
    for (size_t i = 0; i < u->probes; i++) if (u->probe[i].state >= 0 && u->probe[i].next < t) t = u->probe[i].next;
    return t;
}

static void
nu_receive (struct nd *d, struct nd_dev *v, int which)
{
    struct nu_live *u = v->live;
    unsigned char p[2048], from6[16];
    ssize_t n;

    if (which == NU_CHILD) { nu_shut (u, which); u->broken = 1; return; }
    for (int k = 0; k < 64 && v->live == u && u->fd[which] >= 0; k++) {
        union { struct cmsghdr h; unsigned char d[CMSG_SPACE (sizeof (int))]; } control;
        struct sockaddr_storage from = { 0 };
        struct iovec at = { p, sizeof p };
        struct msghdr m = { .msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &at, .msg_iovlen = 1, .msg_control = &control, .msg_controllen = sizeof control };
        if ((n = recvmsg (u->fd[which], &m, 0)) < 0) { if (errno != EAGAIN && errno != EINTR) { int e; socklen_t s = sizeof e; getsockopt (u->fd[which], SOL_SOCKET, SO_ERROR, &e, &s); } return; }
        switch (which) {
        case NU_RAW: {
            size_t head = (p[0] & 15) * 4, all = p[2] << 8 | p[3], udp;
            if (n < 28 || p[0] >> 4 != 4 || head < 20 || all > (size_t) n || all < head + 8) break;
            udp = p[head + 4] << 8 | p[head + 5];
            if (p[head] || p[head + 1] != 67 || udp < 8 || head + udp > all) break;
            nu_on4 (d, v, p + head + 8, udp - 8);
            break; }
        case NU_UDP: if (((struct sockaddr_in *) &from)->sin_port == htons (67)) nu_on4 (d, v, p, n); break;
        case NU_UDP6: if (((struct sockaddr_in6 *) &from)->sin6_port == htons (547)) nu_on6 (d, v, p, n); break;
        case NU_ICMP: {
            int hops = 0;
            if (u->routes) { if (u->ask > nu_now () + 3000) u->ask = nu_now () + 100 + nu_random () % 400; break; }        /* somebody asks; not more often than every three seconds */
            for (struct cmsghdr *c = CMSG_FIRSTHDR (&m); c; c = CMSG_NXTHDR (&m, c)) if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_HOPLIMIT) memcpy (&hops, CMSG_DATA (c), sizeof hops);
            memcpy (from6, &((struct sockaddr_in6 *) &from)->sin6_addr, 16);
            if (hops != 255 || from6[0] != 0xfe || (from6[1] & 0xc0) != 0x80) break;       /* only from this very link */
            nu_on_router (v, from6, p, n);
            break; }
        case NU_ARP:
            if (n < 28 || memcmp (p, "\0\1\10\0\6\4", 6) || !memcmp (p + 8, u->mac, 6)) break;
            for (size_t i = 0; i < u->probes; i++) {
                struct nu_probe *x = &u->probe[i];
                unsigned char a[4];
                int asks = !memcmp (p + 14, "\0\0\0", 4) && !memcmp (p + 24, x->a, 4) && p[7] == 1;
                if (x->state || (memcmp (p + 14, x->a, 4) && !asks)) continue;
                x->state = -1;
                u->dirty = 1;
                nu_own (v, a);
                if (u->four == N4S_CHECK && !memcmp (x->a, u->lease.a, 4)) {
                    memcpy (u->want, u->lease.a, 4);
                    nu_send4 (v, N4_DECLINE);
                    nu_lost4 (v);
                    nu_begin4 (v, 1);
                    memset (u->want, 0, 4);
                    u->next += 10000;
                    break;
                }
                if (nu_own_wanted (v) && !memcmp (x->a, a, 4) && u->own < 50) { nu_probe_drop (u, a); u->own++; break; }
            }
        }
    }
}

int
nu_fds (struct nd *d, struct pollfd **p, int n)
{
    int count = n;
    for (size_t i = 0; i < d->devs; i++) for (int k = 0; d->dev[i]->live && k < NU_FDS; k++) if (d->dev[i]->live->fd[k] >= 0) {
        if (!(*p = realloc (*p, (count + 1) * sizeof **p))) abort ();
        (*p)[count++] = (struct pollfd) { d->dev[i]->live->fd[k], POLLIN, 0 };
    }
    return count;
}

int
nu_wait (struct nd *d)
{
    int64_t t = NU_NEVER, now = nu_now ();
    for (size_t i = 0; i < d->devs; i++) {
        struct nd_dev *v = d->dev[i];
        if (v->live) { int64_t x = v->live->dirty ? now : nu_next (v); if (x < t) t = x; }
        if (v->since && v->since + 2000 > now && v->since + 2000 < t) t = v->since + 2000;
        if (v->unplugged && v->unplugged + ND_PATIENCE < t) t = v->unplugged + ND_PATIENCE;
    }
    for (size_t i = 0; i < d->conns; i++) if (d->conn[i]->again && d->conn[i]->again < t) t = d->conn[i]->again;
    if (np_wait (d) && np_wait (d) < t) t = np_wait (d);
    if (nw_wait (d) && nw_wait (d) < t) t = nw_wait (d);
    if (ng_wait (d) && ng_wait (d) < t) t = ng_wait (d);
    return t == NU_NEVER ? -1 : t <= now ? 0 : t - now > 3600000 ? 3600000 : t - now;
}

void
nu_poll (struct nd *d, const struct pollfd *p, int n)
{
    for (int i = 0; i < n; i++) if (p[i].revents)
        for (size_t k = 0; k < d->devs; k++) for (int j = 0; d->dev[k]->live && j < NU_FDS; j++) if (d->dev[k]->live->fd[j] == p[i].fd) { nu_receive (d, d->dev[k], j); break; }
}

int64_t nd_now (void) { return nu_now (); }
