/* SPDX-License-Identifier: MIT */
/* Links that somebody else has set up: the connection that says what is there. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include <arpa/inet.h>
#include <linux/genetlink.h>
#include <linux/if_link.h>
#include <linux/if_tun.h>
#include <linux/if_tunnel.h>
#include <linux/wireguard.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

void
nx_sysfs (const char *name, const char *what, char *to, size_t max)
{
    char path[128];
    FILE *f;
    *to = 0;
    snprintf (path, sizeof path, "/sys/class/net/%s/%s", name, what);
    if (!(f = fopen (path, "re"))) return;
    if (!fgets (to, max, f)) *to = 0;
    fclose (f);
    to[strcspn (to, "\n")] = 0;
}

int
nx_address (const struct nn *t, int index, int family, int local)
{
    for (size_t i = 0; i < t->addrs; i++) {
        const struct nn_addr *a = &t->addr[i];
        int is = a->family == AF_INET6 && a->own[0] == 0xfe && (a->own[1] & 0xc0) == 0x80;
        if (a->index == index && (!family || a->family == family) && is == local) return 1;
    }
    return 0;
}

__attribute__ ((format (printf, 4, 5))) static void
nx_put (struct nm_conn *c, const char *setting, const char *name, const char *format, ...)
{
    char text[256];
    va_list a;
    va_start (a, format);
    vsnprintf (text, sizeof text, format, a);
    va_end (a);
    nm_put (c, setting, name, text);
}

static void
nx_name (struct nd *d, struct nm_conn *c, const char *setting, int index)
{
    struct nn_link *l = index ? nn_find (&d->net, index) : NULL;
    if (l) nm_put (c, setting, "parent", l->name);
}

static void
nx_ip (struct nm_conn *c, const char *setting, const char *name, const struct nn_link *l, int type)
{
    unsigned char a[16];
    char text[64];
    int n = nn_info_bytes (l, type, a, sizeof a), any = 0;
    if (n != 4 && n != 16) return;
    for (int i = 0; i < n; i++) any |= a[i];
    if (any && inet_ntop (n == 4 ? AF_INET : AF_INET6, a, text, sizeof text)) nm_put (c, setting, name, text);
}

static void
nx_port (void *data, const unsigned char *d, int n)
{
    int type, size;
    const unsigned char *a;
    d += GENL_HDRLEN; n -= GENL_HDRLEN;
    while ((a = nn_next (&d, &n, &type, &size))) if (type == WGDEVICE_A_LISTEN_PORT && size >= 2) memcpy (data, a, 2);
}

unsigned
nx_wireguard_port (int index)
{
    uint16_t port = 0;
    nn_ask ("wireguard", WG_CMD_GET_DEVICE, 1, WGDEVICE_A_IFINDEX, index, 0, nx_port, &port);
    return port;
}

/* The options of a bond that are not as the kernel sets them. */
static void
nx_bond (struct nm_conn *c, const struct nn_link *l)
{
    static const char *const usual[][2] = {
        { "ad_actor_sys_prio", "65535" }, { "ad_actor_system", "00:00:00:00:00:00" }, { "ad_select", "stable" }, { "ad_user_port_key", "0" }, { "all_slaves_active", "0" },
        { "arp_all_targets", "any" }, { "arp_interval", "0" }, { "arp_ip_target", "" }, { "arp_missed_max", "" }, { "arp_validate", "none" }, { "downdelay", "0" },
        { "fail_over_mac", "none" }, { "lacp_active", "on" }, { "lacp_rate", "slow" }, { "lp_interval", "1" }, { "miimon", "0" }, { "min_links", "0" }, { "mode", "" },
        { "num_grat_arp", "1" }, { "num_unsol_na", "1" }, { "packets_per_slave", "1" }, { "peer_notif_delay", "0" }, { "primary", "" }, { "primary_reselect", "always" },
        { "resend_igmp", "1" }, { "tlb_dynamic_lb", "1" }, { "updelay", "0" }, { "use_carrier", "1" }, { "xmit_hash_policy", "layer2" } };
    const struct nm_section *section = nm_section_named ("bond");
    struct nm_value *v = nm_value_make (nm_setting_add (c, section), nm_prop_named (section, "options"));

    for (size_t i = 0; i < sizeof usual / sizeof *usual; i++) {
        char what[64], value[256];
        snprintf (what, sizeof what, "bonding/%s", usual[i][0]);
        nx_sysfs (l->name, what, value, sizeof value);
        if (strcmp (usual[i][0], "arp_ip_target")) value[strcspn (value, " ")] = 0;      /* "802.3ad 4": the word is enough */
        else for (char *p = value; (p = strchr (p, ' ')); ) *p = ',';
        if (*value && strcmp (value, usual[i][1])) nm_value_push (v, value, usual[i][0]);
    }
}

static void
nx_bridge (struct nm_conn *c, const struct nn_link *l)
{
    static const struct { const char *name; int attr; unsigned usual, scale; } list[] = {
        { "ageing-time", IFLA_BR_AGEING_TIME, 300, 100 }, { "forward-delay", IFLA_BR_FORWARD_DELAY, 15, 100 }, { "hello-time", IFLA_BR_HELLO_TIME, 2, 100 },
        { "max-age", IFLA_BR_MAX_AGE, 20, 100 }, { "priority", IFLA_BR_PRIORITY, 32768, 1 }, { "group-forward-mask", IFLA_BR_GROUP_FWD_MASK, 0, 1 },
        { "multicast-startup-query-interval", IFLA_BR_MCAST_STARTUP_QUERY_INTVL, 3125, 1 } };
    for (size_t i = 0; i < sizeof list / sizeof *list; i++) {
        uint32_t v = nn_info (l, list[i].attr, list[i].usual * list[i].scale) / list[i].scale;
        if (i && i < 5 && !nn_info (l, IFLA_BR_STP_STATE, 0)) continue;            /* these are for the spanning tree */
        if (v != list[i].usual) nx_put (c, "bridge", list[i].name, "%u", v);
    }
    if (!nn_info (l, IFLA_BR_STP_STATE, 0)) nm_put (c, "bridge", "stp", "false");
    if (!nn_info (l, IFLA_BR_MCAST_SNOOPING, 1)) nm_put (c, "bridge", "multicast-snooping", "false");
}

/* The settings that belong to the kind of link. */
static void
nx_kind (struct nd *d, struct nm_conn *c, const struct nd_dev *v, const struct nn_link *l)
{
    static const struct { int type; const char *name; } types[] = {
        { ND_LOOPBACK, "loopback" }, { ND_DUMMY, "dummy" }, { ND_BRIDGE, "bridge" }, { ND_BOND, "bond" }, { ND_VLAN, "vlan" }, { ND_WIREGUARD, "wireguard" }, { ND_TUN, "tun" },
        { ND_MACVLAN, "macvlan" }, { ND_VXLAN, "vxlan" }, { ND_IPTUNNEL, "ip-tunnel" }, { ND_VRF, "vrf" }, { ND_ETHERNET, "802-3-ethernet" }, { ND_VETH, "802-3-ethernet" },
        { ND_TEAM, "team" }, { ND_WIFI, "802-11-wireless" } };
    const char *type = "generic";
    char text[97];
    uint32_t n;

    for (size_t i = 0; i < sizeof types / sizeof *types; i++) if (types[i].type == v->type) type = types[i].name;
    nm_put (c, "connection", "type", type);
    nm_setting_add (c, nm_section_named (type));
    switch (v->type) {
    case ND_ETHERNET: case ND_VETH:
        nn_mac (l->permanent_len ? l->permanent : l->mac, l->permanent_len ? l->permanent_len : l->mac_len, text);
        nm_put (c, type, "mac-address", text);
        break;
    case ND_BRIDGE: nm_setting_add (c, nm_section_named ("802-3-ethernet")); nx_bridge (c, l); break;
    case ND_BOND: nx_bond (c, l); break;
    case ND_VLAN: {
        uint32_t flags[2] = { 0, 0 };
        nm_setting_add (c, nm_section_named ("802-3-ethernet"));
        nn_info_bytes (l, IFLA_VLAN_FLAGS, flags, sizeof flags);
        nx_put (c, type, "flags", "%u", flags[0]);
        nx_put (c, type, "id", "%d", l->vlan);
        if (nn_info (l, IFLA_VLAN_PROTOCOL, htons (0x8100)) == htons (0x88a8)) nm_put (c, type, "protocol", "802.1ad");
        nx_name (d, c, type, l->parent);
        break; }
    case ND_WIREGUARD: {
        unsigned port = nx_wireguard_port (l->index);
        if (port) nx_put (c, type, "listen-port", "%u", port);
        break; }
    case ND_TUN:
        if (nn_info (l, IFLA_TUN_TYPE, IFF_TUN) == IFF_TAP) nm_put (c, type, "mode", "2");
        if ((n = nn_info (l, IFLA_TUN_OWNER, UINT32_MAX)) != UINT32_MAX) nx_put (c, type, "owner", "%u", n);
        if ((n = nn_info (l, IFLA_TUN_GROUP, UINT32_MAX)) != UINT32_MAX) nx_put (c, type, "group", "%u", n);
        if (nn_info (l, IFLA_TUN_PI, 0)) nm_put (c, type, "pi", "true");
        if (nn_info (l, IFLA_TUN_VNET_HDR, 0)) nm_put (c, type, "vnet-hdr", "true");
        if (nn_info (l, IFLA_TUN_MULTI_QUEUE, 0)) nm_put (c, type, "multi-queue", "true");
        break;
    case ND_MACVLAN: {
        static const char *const mode[] = { "1", "2", "3", "4", "5" };             /* vepa bridge private passthru source: the kernel has bits */
        static const uint32_t bits[] = { MACVLAN_MODE_VEPA, MACVLAN_MODE_BRIDGE, MACVLAN_MODE_PRIVATE, MACVLAN_MODE_PASSTHRU, MACVLAN_MODE_SOURCE };
        n = nn_info (l, IFLA_MACVLAN_MODE, 0);
        for (int i = 0; i < 5; i++) if (n == bits[i]) nm_put (c, type, "mode", mode[i]);
        if (!strcmp (l->kind, "macvtap")) nm_put (c, type, "tap", "true");
        if (nn_info (l, IFLA_MACVLAN_FLAGS, 0) & MACVLAN_FLAG_NOPROMISC) nm_put (c, type, "promiscuous", "false");
        nx_name (d, c, type, l->parent);
        break; }
    case ND_VXLAN: {
        static const struct { const char *name; int attr; unsigned usual; int flag; } list[] = {
            { "ageing", IFLA_VXLAN_AGEING, 300, 0 }, { "limit", IFLA_VXLAN_LIMIT, 0, 0 }, { "tos", IFLA_VXLAN_TOS, 0, 0 }, { "ttl", IFLA_VXLAN_TTL, 0, 0 }, { "learning", IFLA_VXLAN_LEARNING, 1, 1 },
            { "proxy", IFLA_VXLAN_PROXY, 0, 1 }, { "rsc", IFLA_VXLAN_RSC, 0, 1 }, { "l2-miss", IFLA_VXLAN_L2MISS, 0, 1 }, { "l3-miss", IFLA_VXLAN_L3MISS, 0, 1 } };
        unsigned char ports[4] = { 0 };
        for (size_t i = 0; i < sizeof list / sizeof *list; i++) {
            n = nn_info (l, list[i].attr, list[i].usual);
            if (n != list[i].usual) { if (list[i].flag) nm_put (c, type, list[i].name, n ? "true" : "false"); else nx_put (c, type, list[i].name, "%u", n); }
        }
        nx_put (c, type, "destination-port", "%u", ntohs (nn_info (l, IFLA_VXLAN_PORT, 0)));
        nn_info_bytes (l, IFLA_VXLAN_PORT_RANGE, ports, 4);
        if (ports[0] | ports[1]) nx_put (c, type, "source-port-min", "%u", ports[0] << 8 | ports[1]);
        if (ports[2] | ports[3]) nx_put (c, type, "source-port-max", "%u", ports[2] << 8 | ports[3]);
        nx_put (c, type, "id", "%u", nn_info (l, IFLA_VXLAN_ID, 0));
        nx_ip (c, type, "local", l, IFLA_VXLAN_LOCAL); nx_ip (c, type, "local", l, IFLA_VXLAN_LOCAL6);
        nx_ip (c, type, "remote", l, IFLA_VXLAN_GROUP); nx_ip (c, type, "remote", l, IFLA_VXLAN_GROUP6);
        nx_name (d, c, type, nn_info (l, IFLA_VXLAN_LINK, 0));
        break; }
    case ND_IPTUNNEL:
        nx_put (c, type, "mode", "%d", !strcmp (l->kind, "ipip") ? 1 : !strcmp (l->kind, "gre") ? 2 : !strcmp (l->kind, "sit") ? 3 : !strcmp (l->kind, "vti") ? 5 : !strcmp (l->kind, "ip6tnl") ? 6
                : !strcmp (l->kind, "ip6gre") ? 8 : !strcmp (l->kind, "vti6") ? 9 : !strcmp (l->kind, "gretap") ? 10 : !strcmp (l->kind, "ip6gretap") ? 11 : 0);
        if (strstr (l->kind, "gre")) {
            nx_ip (c, type, "local", l, IFLA_GRE_LOCAL); nx_ip (c, type, "remote", l, IFLA_GRE_REMOTE); nx_name (d, c, type, nn_info (l, IFLA_GRE_LINK, 0));
            if ((n = nn_info (l, IFLA_GRE_TTL, 0))) nx_put (c, type, "ttl", "%u", n);
        } else if (strncmp (l->kind, "vti", 3)) {
            nx_ip (c, type, "local", l, IFLA_IPTUN_LOCAL); nx_ip (c, type, "remote", l, IFLA_IPTUN_REMOTE); nx_name (d, c, type, nn_info (l, IFLA_IPTUN_LINK, 0));
            if ((n = nn_info (l, IFLA_IPTUN_TTL, 0))) nx_put (c, type, "ttl", "%u", n);
            if (!nn_info (l, IFLA_IPTUN_PMTUDISC, 1)) nm_put (c, type, "path-mtu-discovery", "false");
        } else { nx_ip (c, type, "local", l, IFLA_VTI_LOCAL); nx_ip (c, type, "remote", l, IFLA_VTI_REMOTE); nx_name (d, c, type, nn_info (l, IFLA_VTI_LINK, 0)); }
        break;
    case ND_VRF: nx_put (c, type, "table", "%u", nn_info (l, IFLA_VRF_TABLE, 0)); break;
    }
}

static void
nx_addresses (struct nd *d, struct nm_conn *c, const struct nn_link *l, int family)
{
    const char *setting = family == AF_INET ? "ipv4" : "ipv6";
    const struct nm_section *section = nm_section_named (setting);
    struct nm_setting *s = nm_setting_add (c, section);
    int any = nx_address (&d->net, l->index, family, 0);
    char text[64];

    nm_put (c, setting, "method", any ? "manual" : family == AF_INET ? "disabled" : nx_address (&d->net, l->index, AF_INET6, 1) ? "link-local" : "ignore");
    if (family == AF_INET6) nm_put (c, setting, "addr-gen-mode", "3");
    if (!any) return;
    for (size_t i = 0; i < d->net.addrs; i++) {
        const struct nn_addr *a = &d->net.addr[i];
        struct nm_value *v;
        char item[80];
        if (a->index != l->index || a->family != family || (family == AF_INET6 && a->own[0] == 0xfe && (a->own[1] & 0xc0) == 0x80)) continue;
        inet_ntop (family, a->own, text, sizeof text);
        snprintf (item, sizeof item, "%s/%d", text, a->prefix);
        if (!(v = nm_value_get (c, setting, "addresses"))) v = nm_value_make (s, nm_prop_named (section, "addresses"));
        nm_value_push (v, item, NULL);
    }
    for (size_t i = 0; i < d->net.routes; i++) {
        static const unsigned char none[16];
        const struct nn_route *r = &d->net.route[i];
        if (r->index != l->index || r->family != family || r->prefix || r->table != 254 || !memcmp (r->via, none, 16)) continue;
        nm_put (c, setting, "gateway", inet_ntop (family, r->via, text, sizeof text));
        break;
    }
}

struct nm_conn *
nx_connection (struct nd *d, const struct nd_dev *v, const struct nn_link *l, const struct nm_conn *controller)
{
    struct nm_conn *c = nm_conn_new ();
    char uuid[37], text[32];

    nm_new_uuid (uuid);
    nm_put (c, "connection", "id", l->name);
    nm_put (c, "connection", "uuid", uuid);
    nx_kind (d, c, v, l);
    nm_put (c, "connection", "autoconnect", "false");
    nm_put (c, "connection", "interface-name", l->name);
    nx_put (c, "connection", "timestamp", "%lld", (long long) time (NULL));
    if (controller) {
        const char *type = nm_text (controller, "connection", "type");
        nm_put (c, "connection", "controller", nm_text (controller, "connection", "uuid"));
        nm_put (c, "connection", "port-type", type);
        if (!strcmp (type, "bond")) nm_setting_add (c, nm_section_named ("bond-port"));
        if (!strcmp (type, "team")) nm_setting_add (c, nm_section_named ("team-port"));
        if (!strcmp (type, "bridge")) {
            nm_setting_add (c, nm_section_named ("bridge-port"));
            nx_sysfs (l->name, "brport/hairpin_mode", text, sizeof text); if (*text == '1') nm_put (c, "bridge-port", "hairpin-mode", "true");
            nx_sysfs (l->name, "brport/path_cost", text, sizeof text); if (*text && strcmp (text, "100")) nm_put (c, "bridge-port", "path-cost", text);
            nx_sysfs (l->name, "brport/priority", text, sizeof text); if (*text && strcmp (text, "32")) nm_put (c, "bridge-port", "priority", text);
        }
        return c;
    }
    nx_addresses (d, c, l, AF_INET);
    nx_addresses (d, c, l, AF_INET6);
    nm_setting_add (c, nm_section_named ("proxy"));
    return c;
}
