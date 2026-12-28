/* SPDX-License-Identifier: MIT */
/* Makes the links that connections ask for, and gives them what only their kind has: rtnetlink attributes, the bonding
   driver's files, /dev/net/tun, the netlink family of WireGuard. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_bridge.h>
#include <linux/if_link.h>
#include <linux/if_tun.h>
#include <linux/if_tunnel.h>
#include <linux/ip6_tunnel.h>
#include <linux/veth.h>
#include <linux/wireguard.h>
#include <linux/rtnetlink.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static const struct { const char *type; int dev; const char *kind, *driver; } nk_kinds[] = {
    { "dummy", ND_DUMMY, "dummy", "" }, { "veth", ND_VETH, "veth", "" }, { "vlan", ND_VLAN, "vlan", "8021q" }, { "macvlan", ND_MACVLAN, "macvlan", "" },
    { "vxlan", ND_VXLAN, "vxlan", "" }, { "tun", ND_TUN, "tun", "" }, { "ip-tunnel", ND_IPTUNNEL, NULL, "" }, { "vrf", ND_VRF, "vrf", "" },
    { "wireguard", ND_WIREGUARD, "wireguard", "" }, { "bridge", ND_BRIDGE, "bridge", "bridge" }, { "bond", ND_BOND, "bond", "bonding" } };

int
nk_type (const char *type, const char **driver)
{
    for (size_t i = 0; type && i < sizeof nk_kinds / sizeof *nk_kinds; i++) if (!strcmp (nk_kinds[i].type, type)) {
        if (driver) *driver = nk_kinds[i].driver;
        return nk_kinds[i].dev;
    }
    return -1;
}

int
nk_makes (int dev)
{
    for (size_t i = 0; i < sizeof nk_kinds / sizeof *nk_kinds; i++) if (nk_kinds[i].dev == dev) return 1;
    return 0;
}

static int64_t nk_n (const struct nm_conn *c, const char *s, const char *p) { return nm_number (c, s, p); }

/* An address; the number of its bytes, 0 if there is none. */
static int
nk_ip (const struct nm_conn *c, const char *s, const char *p, unsigned char to[16])
{
    const char *t = nm_text (c, s, p);
    if (!t || !*t) return 0;
    return inet_pton (AF_INET, t, to) == 1 ? 4 : inet_pton (AF_INET6, t, to) == 1 ? 16 : 0;
}

/* The link below this one. 0: none is wanted; -1: it is not there. OTHER: a device that has to be made first. */
int
nk_parent (struct nd *d, const struct nm_conn *c, struct nd_dev **other)
{
    const char *type = nm_text (c, "connection", "type"), *want;
    const struct nm_section *s = nm_section_named (type);
    *other = NULL;
    if (!s || !nm_prop_named (s, "parent") || !(want = nm_text (c, type, "parent")) || !*want) return 0;
    if (nm_is_uuid (want)) {
        struct nd_conn *p = nd_conn_find (d, want);
        for (size_t i = 0; p && i < d->devs; i++) if (d->dev[i]->conn == p && d->dev[i]->index > 0) return d->dev[i]->index;
        if (p && (want = nm_text (p->c, "connection", "interface-name")) && *want)
            for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->index < 0 && !strcmp (d->dev[i]->plan, want) && d->dev[i]->type == nk_type (nm_text (p->c, "connection", "type"), NULL)) *other = d->dev[i];
        return -1;
    }
    for (size_t i = 0; i < d->net.links; i++) if (!strcmp (d->net.link[i].name, want)) return d->net.link[i].index;
    for (size_t i = 0; i < d->devs; i++) if (d->dev[i]->index < 0 && !strcmp (d->dev[i]->plan, want)) *other = d->dev[i];
    return -1;
}

static void
nk_maps (struct nn_info *i, int type, const struct nm_value *v)
{
    size_t at;
    if (!v || !v->n) return;
    at = nn_into (i, type);
    for (size_t k = 0; k < v->n; k++) {
        struct ifla_vlan_qos_mapping m;
        char *end;
        m.from = strtoul (v->item[k], &end, 10);
        m.to = *end == ':' ? strtoul (end + 1, NULL, 10) : 0;
        nn_add (i, IFLA_VLAN_QOS_MAPPING, &m, sizeof m);
    }
    nn_out_of (i, at);
}

/* What kind of tunnel, and its attributes. NULL: not one the kernel can have. */
static const char *
nk_tunnel (struct nn_info *i, const struct nm_conn *c, int parent)
{
    static const char s[] = "ip-tunnel", *const kinds[] = { NULL, "ipip", "gre", "sit", "sit", "vti", "ip6tnl", "ip6tnl", "ip6gre", "vti6", "gretap", "ip6gretap" };
    int mode = nk_n (c, s, "mode"), six = (mode >= 6 && mode <= 9) || mode == 11, gre = mode == 2 || mode == 8 || mode == 10 || mode == 11, n;
    unsigned char a[16];
    uint32_t key[2] = { 0, 0 }, mark = nk_n (c, s, "fwmark");
    int keys = 0;

    if (mode < 1 || mode > 11) return NULL;
    for (int k = 0; k < 2; k++) {
        const char *t = nm_text (c, s, k ? "output-key" : "input-key");
        if (t && *t) { key[k] = htonl (strtoul (t, NULL, 0)); keys |= 1 << k; }
    }
#define NK(iptun, gretun, vtitun) (gre ? gretun : mode == 5 || mode == 9 ? vtitun : iptun)
    if (parent) nn_add32 (i, NK (IFLA_IPTUN_LINK, IFLA_GRE_LINK, IFLA_VTI_LINK), parent);
    if ((n = nk_ip (c, s, "local", a)) == (six ? 16 : 4)) nn_add (i, NK (IFLA_IPTUN_LOCAL, IFLA_GRE_LOCAL, IFLA_VTI_LOCAL), a, n);
    if ((n = nk_ip (c, s, "remote", a)) == (six ? 16 : 4)) nn_add (i, NK (IFLA_IPTUN_REMOTE, IFLA_GRE_REMOTE, IFLA_VTI_REMOTE), a, n);
    if (mark) nn_add32 (i, NK (IFLA_IPTUN_FWMARK, IFLA_GRE_FWMARK, IFLA_VTI_FWMARK), mark);
    if (mode == 5 || mode == 9) {
        if (keys & 1) nn_add32 (i, IFLA_VTI_IKEY, key[0]);
        if (keys & 2) nn_add32 (i, IFLA_VTI_OKEY, key[1]);
        return kinds[mode];
    }
    nn_add8 (i, gre ? IFLA_GRE_TTL : IFLA_IPTUN_TTL, nk_n (c, s, "ttl"));
    if (gre) {
        if (keys & 1) { nn_add32 (i, IFLA_GRE_IKEY, key[0]); nn_add16 (i, IFLA_GRE_IFLAGS, GRE_KEY); }
        if (keys & 2) { nn_add32 (i, IFLA_GRE_OKEY, key[1]); nn_add16 (i, IFLA_GRE_OFLAGS, GRE_KEY); }
    }
    if (six) {
        unsigned flags = nk_n (c, s, "flags");
        nn_add8 (i, gre ? IFLA_GRE_ENCAP_LIMIT : IFLA_IPTUN_ENCAP_LIMIT, nk_n (c, s, "encapsulation-limit"));
        nn_add32 (i, gre ? IFLA_GRE_FLOWINFO : IFLA_IPTUN_FLOWINFO, htonl ((uint32_t) nk_n (c, s, "tos") << 20 | (uint32_t) nk_n (c, s, "flow-label")));
        if (flags) nn_add32 (i, gre ? IFLA_GRE_FLAGS : IFLA_IPTUN_FLAGS, flags);
        if (!gre) nn_add8 (i, IFLA_IPTUN_PROTO, mode == 7 ? IPPROTO_IPIP : IPPROTO_IPV6);
    } else {
        nn_add8 (i, gre ? IFLA_GRE_TOS : IFLA_IPTUN_TOS, nk_n (c, s, "tos"));
        nn_add8 (i, gre ? IFLA_GRE_PMTUDISC : IFLA_IPTUN_PMTUDISC, nk_n (c, s, "path-mtu-discovery"));
        if (mode == 4) nn_add16 (i, IFLA_IPTUN_FLAGS, SIT_ISATAP);
    }
    return kinds[mode];
}

static void
nk_vxlan (struct nn_info *i, const struct nm_conn *c, int parent)
{
    static const char s[] = "vxlan";
    static const struct { const char *name; int type, size; } plain[] = {
        { "id", IFLA_VXLAN_ID, 4 }, { "ageing", IFLA_VXLAN_AGEING, 4 }, { "limit", IFLA_VXLAN_LIMIT, 4 }, { "tos", IFLA_VXLAN_TOS, 1 }, { "ttl", IFLA_VXLAN_TTL, 1 },
        { "learning", IFLA_VXLAN_LEARNING, 1 }, { "proxy", IFLA_VXLAN_PROXY, 1 }, { "rsc", IFLA_VXLAN_RSC, 1 }, { "l2-miss", IFLA_VXLAN_L2MISS, 1 }, { "l3-miss", IFLA_VXLAN_L3MISS, 1 } };
    struct ifla_vxlan_port_range ports = { htons (nk_n (c, s, "source-port-min")), htons (nk_n (c, s, "source-port-max")) };
    unsigned char a[16];
    int n;
    for (size_t k = 0; k < sizeof plain / sizeof *plain; k++) {
        uint32_t v = nk_n (c, s, plain[k].name);
        if (plain[k].size == 4) nn_add32 (i, plain[k].type, v); else nn_add8 (i, plain[k].type, v);
    }
    if (parent) nn_add32 (i, IFLA_VXLAN_LINK, parent);
    if ((n = nk_ip (c, s, "local", a))) nn_add (i, n == 4 ? IFLA_VXLAN_LOCAL : IFLA_VXLAN_LOCAL6, a, n);
    if ((n = nk_ip (c, s, "remote", a))) nn_add (i, n == 4 ? IFLA_VXLAN_GROUP : IFLA_VXLAN_GROUP6, a, n);
    nn_add16 (i, IFLA_VXLAN_PORT, htons (nk_n (c, s, "destination-port")));
    if (ports.low || ports.high) nn_add (i, IFLA_VXLAN_PORT_RANGE, &ports, sizeof ports);
}

/* A number that is not what the kernel has by itself. */
static int
nk_other (const struct nm_conn *c, const char *s, const char *name, uint64_t *n)
{
    const struct nm_prop *p = nm_prop_named (nm_section_named (s), name);
    const char *t = nm_text (c, s, name);
    if (!t || (p->usual && !strcmp (t, p->usual))) return 0;
    *n = !strcmp (t, "true") ? 1 : strtoull (t, NULL, 10);
    return !p->usual || *n != strtoull (p->usual, NULL, 10);
}

static void
nk_bridge (struct nn_info *i, const struct nm_conn *c)
{
    static const char s[] = "bridge";
    static const struct { const char *name; int type, size, times; } plain[] = {
        { "forward-delay", IFLA_BR_FORWARD_DELAY, 4, 100 }, { "hello-time", IFLA_BR_HELLO_TIME, 4, 100 }, { "max-age", IFLA_BR_MAX_AGE, 4, 100 }, { "ageing-time", IFLA_BR_AGEING_TIME, 4, 100 },
        { "priority", IFLA_BR_PRIORITY, 2, 1 }, { "group-forward-mask", IFLA_BR_GROUP_FWD_MASK, 2, 1 }, { "multicast-snooping", IFLA_BR_MCAST_SNOOPING, 1, 1 },
        { "multicast-querier", IFLA_BR_MCAST_QUERIER, 1, 1 }, { "multicast-query-use-ifaddr", IFLA_BR_MCAST_QUERY_USE_IFADDR, 1, 1 }, { "multicast-hash-max", IFLA_BR_MCAST_HASH_MAX, 4, 1 },
        { "multicast-last-member-count", IFLA_BR_MCAST_LAST_MEMBER_CNT, 4, 1 }, { "multicast-startup-query-count", IFLA_BR_MCAST_STARTUP_QUERY_CNT, 4, 1 },
        { "multicast-last-member-interval", IFLA_BR_MCAST_LAST_MEMBER_INTVL, 8, 1 }, { "multicast-membership-interval", IFLA_BR_MCAST_MEMBERSHIP_INTVL, 8, 1 },
        { "multicast-querier-interval", IFLA_BR_MCAST_QUERIER_INTVL, 8, 1 }, { "multicast-query-interval", IFLA_BR_MCAST_QUERY_INTVL, 8, 1 },
        { "multicast-query-response-interval", IFLA_BR_MCAST_QUERY_RESPONSE_INTVL, 8, 1 }, { "multicast-startup-query-interval", IFLA_BR_MCAST_STARTUP_QUERY_INTVL, 8, 1 },
        { "vlan-stats-enabled", IFLA_BR_VLAN_STATS_ENABLED, 1, 1 }, { "vlan-default-pvid", IFLA_BR_VLAN_DEFAULT_PVID, 2, 1 } };
    const char *t;
    unsigned char group[6];
    uint64_t v;
    int vlans = nk_n (c, s, "vlan-filtering");

    for (size_t k = 0; k < sizeof plain / sizeof *plain; k++) {
        /* The priority always: with it the bridge looks at its ports, and has no carrier without any. */
        if (!strcmp (plain[k].name, "priority")) v = nk_n (c, s, plain[k].name);
        else if (!nk_other (c, s, plain[k].name, &v) || (!vlans && !strncmp (plain[k].name, "vlan-", 5))) continue;
        v *= plain[k].times;
        if (plain[k].size == 8) nn_add (i, plain[k].type, &v, 8);
        else if (plain[k].size == 4) nn_add32 (i, plain[k].type, v);
        else if (plain[k].size == 2) nn_add16 (i, plain[k].type, v);
        else nn_add8 (i, plain[k].type, v);
    }
    if ((t = nm_text (c, s, "group-address")) && nm_parse_mac (t, group, 6) == 6) nn_add (i, IFLA_BR_GROUP_ADDR, group, 6);
    if ((t = nm_text (c, s, "multicast-router")) && *t) nn_add8 (i, IFLA_BR_MCAST_ROUTER, !strcmp (t, "disabled") ? 0 : !strcmp (t, "enabled") ? 2 : 1);
    if (vlans) {
        if ((t = nm_text (c, s, "vlan-protocol")) && *t) nn_add16 (i, IFLA_BR_VLAN_PROTOCOL, htons (!strcasecmp (t, "802.1ad") ? 0x88a8 : 0x8100));
        nn_add8 (i, IFLA_BR_VLAN_FILTERING, 1);
    }
    nn_add32 (i, IFLA_BR_STP_STATE, nk_n (c, s, "stp"));
}

/* "10-12", "20 pvid untagged" for the bridge itself or one of its ports. */
void
nk_vlans (const struct nm_conn *c, const char *section, int index, int own)
{
    const struct nm_value *v = nm_value_get (c, section, "vlans");
    for (size_t i = 0; v && i < v->n; i++) {
        char *end;
        int first = strtol (v->item[i], &end, 10), last = *end == '-' ? strtol (end + 1, &end, 10) : first;
        int flags = (strstr (end, "pvid") ? BRIDGE_VLAN_INFO_PVID : 0) | (strstr (end, "untagged") ? BRIDGE_VLAN_INFO_UNTAGGED : 0);
        if (nn_bridge_vlan (index, own, 1, first, last, flags)) fprintf (stderr, "NetworkManager: VLAN %s: %s\n", v->item[i], strerror (errno));
    }
}

static int
nk_bond_file (const char *name, const char *option, const char *before, const char *value, size_t n)
{
    char path[128], text[300];
    int fd, rc = 0, k = snprintf (text, sizeof text, "%s%.*s\n", before, (int) n, value);
    snprintf (path, sizeof path, "/sys/class/net/%s/bonding/%s", name, option);
    if ((fd = open (path, O_WRONLY | O_CLOEXEC)) < 0) return -1;
    if (k < 0 || k >= (int) sizeof text || write (fd, text, k) != k) rc = -1;
    close (fd);
    return rc;
}

/* The mode first, the others need it. */
static void
nk_bond (const struct nm_conn *c, const char *name)
{
    const struct nm_value *v = nm_value_get (c, "bond", "options");
    static const char *const early[] = { "mode", "miimon", "arp_interval" };
    int watch = 0;
    for (size_t e = 0; e < 3; e++) for (size_t i = 0; v && i < v->n; i++) if (!strcmp (v->key[i], early[e])) {
        if (e && atoi (v->item[i])) watch = 1;
        if (nk_bond_file (name, early[e], "", v->item[i], strlen (v->item[i]))) fprintf (stderr, "NetworkManager: bond option %s: %s\n", early[e], strerror (errno));
    }
    if (!watch) {
        int said = 0;
        for (size_t i = 0; v && i < v->n; i++) said |= !strcmp (v->key[i], "miimon");
        if (!said) nk_bond_file (name, "miimon", "", "100", 3);
    }
    for (size_t i = 0; v && i < v->n; i++) {
        const char *k = v->key[i], *t = v->item[i];
        int bad = 0;
        if (!strcmp (k, "mode") || !strcmp (k, "miimon") || !strcmp (k, "arp_interval") || !strcmp (k, "balance-slb") || !strcmp (k, "active_slave")) continue;
        if (!strcmp (k, "arp_ip_target") || !strcmp (k, "ns_ip6_target")) {
            while (*t) { size_t n = strcspn (t, ", "); if (n) bad |= nk_bond_file (name, k, "+", t, n); t += n; if (*t) t++; }
        } else bad = nk_bond_file (name, k, "", t, strlen (t));
        if (bad) fprintf (stderr, "NetworkManager: bond option %s: %s\n", k, strerror (errno));
    }
}

static int
nk_tun (const struct nm_conn *c, const char *name)
{
    const char *who[2] = { nm_text (c, "tun", "owner"), nm_text (c, "tun", "group") };
    struct ifreq r = { .ifr_flags = IFF_TUN_EXCL };
    int fd = open ("/dev/net/tun", O_RDWR | O_CLOEXEC), bad = 0, e;
    if (fd < 0) return -1;
    r.ifr_flags |= nk_n (c, "tun", "mode") == 2 ? IFF_TAP : IFF_TUN;
    if (!nk_n (c, "tun", "pi")) r.ifr_flags |= IFF_NO_PI;
    if (nk_n (c, "tun", "vnet-hdr")) r.ifr_flags |= IFF_VNET_HDR;
    if (nk_n (c, "tun", "multi-queue")) r.ifr_flags |= IFF_MULTI_QUEUE;
    snprintf (r.ifr_name, sizeof r.ifr_name, "%s", name);
    bad = ioctl (fd, TUNSETIFF, &r);
    if (!bad && who[0] && *who[0]) bad = ioctl (fd, TUNSETOWNER, strtoul (who[0], NULL, 10));
    if (!bad && who[1] && *who[1]) bad = ioctl (fd, TUNSETGROUP, strtoul (who[1], NULL, 10));
    if (!bad) bad = ioctl (fd, TUNSETPERSIST, 1);
    e = errno; close (fd); errno = e;
    return bad;
}

static int
nk_key (const char *text, unsigned char key[32])
{
    static const char all[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint32_t bits = 0;
    int have = 0, n = 0;
    if (!text || strlen (text) != 44 || text[43] != '=') return -1;
    for (int i = 0; i < 43; i++) {
        const char *at = strchr (all, text[i]);
        if (!at) return -1;
        bits = bits << 6 | (at - all);
        if ((have += 6) >= 8) { have -= 8; if (n < 32) key[n++] = bits >> have; }
    }
    return n == 32 ? 0 : -1;
}

/* HOST:PORT with an address, or [ADDRESS]:PORT; the number of its bytes, 0 for a name. */
static int
nk_endpoint (const char *text, struct sockaddr_storage *to)
{
    char host[256];
    const char *colon = strrchr (text, ':');
    struct addrinfo want = { .ai_flags = AI_NUMERICHOST | AI_NUMERICSERV, .ai_socktype = SOCK_DGRAM }, *got;
    size_t n = colon ? (size_t) (colon - text) : 0;
    int size;
    if (!n || n >= sizeof host) return 0;
    memcpy (host, text, n); host[n] = 0;
    if (*host == '[' && host[n - 1] == ']') { memmove (host, host + 1, n); host[n - 2] = 0; }
    if (getaddrinfo (host, colon + 1, &want, &got)) return 0;
    size = got->ai_addrlen;
    memcpy (to, got->ai_addr, size);
    freeaddrinfo (got);
    return size;
}

/* A peer goes in a message of its own: there can be many. */
static int
nk_wireguard (const struct nm_conn *c, int index)
{
    static const char s[] = "wireguard";
    struct nn_info *i = calloc (1, sizeof *i);
    unsigned char key[32];
    int bad;
    if (!i) return -1;
    nn_add32 (i, WGDEVICE_A_IFINDEX, index);
    nn_add32 (i, WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS);
    if (!nk_key (nm_text (c, s, "private-key"), key)) nn_add (i, WGDEVICE_A_PRIVATE_KEY, key, 32);
    nn_add16 (i, WGDEVICE_A_LISTEN_PORT, nk_n (c, s, "listen-port"));
    nn_add32 (i, WGDEVICE_A_FWMARK, nk_n (c, s, "fwmark"));
    bad = nn_tell (WG_GENL_NAME, WG_CMD_SET_DEVICE, WG_GENL_VERSION, i);
    for (size_t k = 0; !bad && k < c->npeers; k++) {
        const struct nm_peer *p = &c->peer[k];
        struct sockaddr_storage at;
        size_t all, one, ips, ip;
        int n;
        explicit_bzero (i, sizeof *i);
        if (nk_key (p->key, key)) continue;
        nn_add32 (i, WGDEVICE_A_IFINDEX, index);
        all = nn_into (i, WGDEVICE_A_PEERS);
        one = nn_into (i, 0);
        nn_add (i, WGPEER_A_PUBLIC_KEY, key, 32);
        nn_add32 (i, WGPEER_A_FLAGS, WGPEER_F_REPLACE_ALLOWEDIPS);
        if (p->psk && !nk_key (p->psk, key)) nn_add (i, WGPEER_A_PRESHARED_KEY, key, 32);
        if (p->keepalive) nn_add16 (i, WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, atoi (p->keepalive));
        if (p->endpoint && *p->endpoint) {
            if ((n = nk_endpoint (p->endpoint, &at))) nn_add (i, WGPEER_A_ENDPOINT, &at, n);
            else fprintf (stderr, "NetworkManager: wireguard: %s is not an address, and names are not looked up yet\n", p->endpoint);
        }
        ips = nn_into (i, WGPEER_A_ALLOWEDIPS);
        for (size_t m = 0; m < p->nallowed; m++) {
            unsigned char a[16];
            char text[64];
            const char *slash = strchr (p->allowed[m], '/');
            int four;
            snprintf (text, sizeof text, "%.*s", (int) strcspn (p->allowed[m], "/"), p->allowed[m]);
            four = inet_pton (AF_INET, text, a) == 1;
            if (!four && inet_pton (AF_INET6, text, a) != 1) continue;
            ip = nn_into (i, 0);
            nn_add16 (i, WGALLOWEDIP_A_FAMILY, four ? AF_INET : AF_INET6);
            nn_add (i, WGALLOWEDIP_A_IPADDR, a, four ? 4 : 16);
            nn_add8 (i, WGALLOWEDIP_A_CIDR_MASK, slash ? atoi (slash + 1) : four ? 32 : 128);
            nn_out_of (i, ip);
        }
        nn_out_of (i, ips);
        nn_out_of (i, one);
        nn_out_of (i, all);
        bad = nn_tell (WG_GENL_NAME, WG_CMD_SET_DEVICE, WG_GENL_VERSION, i);
    }
    explicit_bzero (key, sizeof key);
    explicit_bzero (i, sizeof *i);
    free (i);
    return bad;
}

/* The link NAME for the connection C. 0, or -1 and errno. */
int
nk_make (const struct nm_conn *c, const char *name, int parent)
{
    const char *type = nm_text (c, "connection", "type"), *kind = type, *t;
    struct nn_info *i = calloc (1, sizeof *i);
    struct ifinfomsg none = { 0 };
    size_t at;
    int rc, e, dev = nk_type (type, NULL), own = 0;
    if (!i) return -1;
    switch (dev) {
    case ND_VETH:
        at = i->n;
        nn_add (i, VETH_INFO_PEER, &none, sizeof none);
        if ((t = nm_text (c, type, "peer"))) nn_add (i, IFLA_IFNAME, t, strlen (t) + 1);
        nn_out_of (i, at);
        break;
    case ND_VLAN: {
        struct ifla_vlan_flags f = { nk_n (c, type, "flags"), 0xf };
        nn_add16 (i, IFLA_VLAN_ID, nk_n (c, type, "id"));
        nn_add (i, IFLA_VLAN_FLAGS, &f, sizeof f);
        if ((t = nm_text (c, type, "protocol")) && *t) nn_add16 (i, IFLA_VLAN_PROTOCOL, htons (!strcasecmp (t, "802.1ad") ? 0x88a8 : 0x8100));
        nk_maps (i, IFLA_VLAN_INGRESS_QOS, nm_value_get (c, type, "ingress-priority-map"));
        nk_maps (i, IFLA_VLAN_EGRESS_QOS, nm_value_get (c, type, "egress-priority-map"));
        own = parent;
        break; }
    case ND_MACVLAN: {
        static const int modes[] = { MACVLAN_MODE_VEPA, MACVLAN_MODE_VEPA, MACVLAN_MODE_BRIDGE, MACVLAN_MODE_PRIVATE, MACVLAN_MODE_PASSTHRU, MACVLAN_MODE_SOURCE };
        int mode = nk_n (c, type, "mode");
        nn_add32 (i, IFLA_MACVLAN_MODE, modes[mode > 0 && mode < 6 ? mode : 0]);
        if (mode == 4 && (t = nm_text (c, type, "promiscuous")) && !strcmp (t, "false") && nm_value_get (c, type, "promiscuous")) nn_add16 (i, IFLA_MACVLAN_FLAGS, MACVLAN_FLAG_NOPROMISC);
        if (nk_n (c, type, "tap")) kind = "macvtap";
        own = parent;
        break; }
    case ND_VXLAN: nk_vxlan (i, c, parent); break;
    case ND_VRF: nn_add32 (i, IFLA_VRF_TABLE, nk_n (c, type, "table")); break;
    case ND_IPTUNNEL: kind = nk_tunnel (i, c, parent); break;
    case ND_TUN: free (i); return nk_tun (c, name);
    case ND_DUMMY: case ND_WIREGUARD: case ND_BRIDGE: case ND_BOND: break;
    default: kind = NULL;
    }
    if (!kind) { free (i); errno = EOPNOTSUPP; return -1; }
    rc = nn_make (0, name, kind, own, i);
    e = errno; free (i); errno = e;
    return rc;
}

/* What can be said of a link that is there: before it goes up. */
int
nk_options (const struct nm_conn *c, const struct nn_link *l, int type)
{
    int rc = 0, e;
    if (type == ND_BOND) nk_bond (c, l->name);
    if (type == ND_WIREGUARD) rc = nk_wireguard (c, l->index);
    if (type == ND_BRIDGE) {
        struct nn_info *i = calloc (1, sizeof *i);
        if (!i) return -1;
        nk_bridge (i, c);
        rc = nn_make (l->index, NULL, "bridge", 0, i);
        e = errno; free (i); errno = e;
        if (nk_n (c, "bridge", "vlan-filtering")) nk_vlans (c, "bridge", l->index, 1);
    }
    return rc;
}

/* The MTU, which several kinds have in a section of their own. */
int64_t
nk_mtu (const struct nm_conn *c)
{
    static const char *const where[] = { "802-3-ethernet", "ip-tunnel", "wireguard", "802-11-wireless", "infiniband" };
    for (size_t i = 0; i < sizeof where / sizeof *where; i++) if (nm_setting_get (c, where[i]) && nk_n (c, where[i], "mtu") > 0) return nk_n (c, where[i], "mtu");
    return 0;
}
