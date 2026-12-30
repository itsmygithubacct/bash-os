/* SPDX-License-Identifier: MIT */
/* ip link and ip address. */
#ifndef BASHOS_IP_LINK_H
#define BASHOS_IP_LINK_H

#include <fnmatch.h>
#include <linux/if_arp.h>
#include <sys/ioctl.h>
#include "ip-netns.h"
#include "hex.h"

/* ---- showing ---- */

struct ip_filter {
    int family;
    unsigned index;                     /* one device */
    int up, down, no_master, any;       /* any: something about addresses is asked for */
    unsigned master;
    int have_group;
    unsigned group;
    const char *kind, *label;
    int have_scope;
    unsigned scope;
    unsigned flags, flag_mask;          /* IFA_F_... */
    int dynamic;                        /* 1: only dynamic, -1: only permanent */
    struct ip_prefix to;
    int have_proto;
    unsigned proto;
    int link_only;                      /* ip link */
    int no_queue;                       /* without qlen, as monitor has it */
};

static const struct ip_label il_types[] = {
    { ARPHRD_LOOPBACK, "loopback" }, { ARPHRD_ETHER, "ether" }, { ARPHRD_PPP, "ppp" }, { ARPHRD_SIT, "sit" }, { ARPHRD_TUNNEL, "ipip" },
    { ARPHRD_TUNNEL6, "tunnel6" }, { ARPHRD_IPGRE, "gre" }, { ARPHRD_IP6GRE, "gre6" }, { ARPHRD_INFINIBAND, "infiniband" }, { ARPHRD_NONE, "none" },
    { ARPHRD_VOID, "void" }, { ARPHRD_CAN, "can" }, { ARPHRD_IEEE1394, "ieee1394" }, { ARPHRD_IEEE80211, "ieee802.11" },
    { ARPHRD_IEEE80211_PRISM, "ieee802.11/prism" }, { ARPHRD_IEEE80211_RADIOTAP, "ieee802.11/radiotap" }, { ARPHRD_IEEE802154, "ieee802.15.4" },
    { ARPHRD_SLIP, "slip" }, { ARPHRD_NETLINK, "netlink" }, { ARPHRD_6LOWPAN, "6lowpan" }, { ARPHRD_RAWIP, "rawip" }, { ARPHRD_VSOCKMON, "vsockmon" },
    { ARPHRD_IRDA, "irda" }, { ARPHRD_PIMREG, "pimreg" }, { ARPHRD_X25, "x25" }, { ARPHRD_ATM, "atm" }, { ARPHRD_HIPPI, "hippi" }, { 0, NULL } };

static const struct { unsigned bit; const char *name; } il_flags[] = {
    { IFF_LOOPBACK, "LOOPBACK" }, { IFF_BROADCAST, "BROADCAST" }, { IFF_POINTOPOINT, "POINTOPOINT" }, { IFF_MULTICAST, "MULTICAST" },
    { IFF_NOARP, "NOARP" }, { IFF_ALLMULTI, "ALLMULTI" }, { IFF_PROMISC, "PROMISC" }, { IFF_MASTER, "MASTER" }, { IFF_SLAVE, "SLAVE" },
    { IFF_DEBUG, "DEBUG" }, { IFF_DYNAMIC, "DYNAMIC" }, { IFF_AUTOMEDIA, "AUTOMEDIA" }, { IFF_PORTSEL, "PORTSEL" },
    { IFF_NOTRAILERS, "NOTRAILERS" }, { IFF_UP, "UP" }, { 1 << 16, "LOWER_UP" }, { 1 << 17, "DORMANT" }, { 1 << 18, "ECHO" } };

static void
il_show_flags (unsigned flags, int lower_down)
{
    int any = 0;
    const char *form = "%s";
    ip_open ("flags", '[');
    ip_only ("<");
    if (flags & IFF_UP && !(flags & IFF_RUNNING))
        ip_put ("", form, "NO-CARRIER"), any = 1;
    flags &= ~(unsigned) IFF_RUNNING;
    for (size_t i = 0; i < sizeof il_flags / sizeof *il_flags; i++)
        if (flags & il_flags[i].bit) {
            ip_put ("", any++ ? ",%s" : form, il_flags[i].name);
            flags &= ~il_flags[i].bit;
        }
    if (flags)
        ip_put ("", any++ ? ",%s" : form, ip_text ("%x", flags));
    if (lower_down)
        ip_put ("", any ? ",%s" : form, "M-DOWN");
    ip_only ("> ");
    ip_close ();
}

static const char *
il_count (unsigned long long v)
{
    static const char units[] = "kMGTPE";
    unsigned base = ip.iec ? 1024 : 1000;
    double x = (double) v;
    int i = -1;
    if (!ip.human || v < base)
        return ip_text ("%llu", v);
    while (x >= base && units[i + 1])
        x /= base, i++;
    /* Three digits. */
    return ip_text ("%.*f%c%s", x >= 100 ? 0 : x >= 10 ? 1 : 2, x, units[i], ip.iec ? "i" : "");
}

struct il_row { const char *title; const char *names[7]; unsigned long long v[7]; };

static void
il_show_stats (ip_attrs *tb, int fresh, int carrier)
{
    /* FRESH: the output is at the start of a line already. */
    struct rtnl_link_stats64 s;
    const struct rtattr *a = tb[IFLA_STATS64], *old = tb[IFLA_STATS];
    unsigned long long changes = ip_value (tb[IFLA_CARRIER_CHANGES]);
    memset (&s, 0, sizeof s);
    if (a)
        memcpy (&s, RTA_DATA (a), ip_size (a) < sizeof s ? ip_size (a) : sizeof s);
    else if (old) {
        uint32_t v[24] = { 0 };
        memcpy (v, RTA_DATA (old), ip_size (old) < sizeof v ? ip_size (old) : sizeof v);
        for (int i = 0; i < 24; i++)
            ((__u64 *) &s)[i] = v[i];
    } else
        return;
    if (ip.json) {
        ip_open (a ? "stats64" : "stats", '{');
        ip_open ("rx", '{');
        ip_put_u ("bytes", NULL, s.rx_bytes);
        ip_put_u ("packets", NULL, s.rx_packets);
        ip_put_u ("errors", NULL, s.rx_errors);
        ip_put_u ("dropped", NULL, s.rx_dropped);
        ip_put_u ("over_errors", NULL, s.rx_over_errors);
        ip_put_u ("multicast", NULL, s.multicast);
        if (s.rx_compressed)
            ip_put_u ("compressed", NULL, s.rx_compressed);
        if (ip.stats > 1) {
            ip_put_u ("length_errors", NULL, s.rx_length_errors);
            ip_put_u ("crc_errors", NULL, s.rx_crc_errors);
            ip_put_u ("frame_errors", NULL, s.rx_frame_errors);
            ip_put_u ("fifo_errors", NULL, s.rx_fifo_errors);
            ip_put_u ("missed_errors", NULL, s.rx_missed_errors);
            if (s.rx_nohandler)
                ip_put_u ("nohandler", NULL, s.rx_nohandler);
        }
        ip_close ();
        ip_open ("tx", '{');
        ip_put_u ("bytes", NULL, s.tx_bytes);
        ip_put_u ("packets", NULL, s.tx_packets);
        ip_put_u ("errors", NULL, s.tx_errors);
        ip_put_u ("dropped", NULL, s.tx_dropped);
        ip_put_u ("carrier_errors", NULL, s.tx_carrier_errors);
        ip_put_u ("collisions", NULL, s.collisions);
        if (s.tx_compressed)
            ip_put_u ("compressed", NULL, s.tx_compressed);
        if (ip.stats > 1) {
            ip_put_u ("aborted_errors", NULL, s.tx_aborted_errors);
            ip_put_u ("fifo_errors", NULL, s.tx_fifo_errors);
            ip_put_u ("window_errors", NULL, s.tx_window_errors);
            ip_put_u ("heartbeat_errors", NULL, s.tx_heartbeat_errors);
            if (carrier) ip_put_u ("carrier_changes", NULL, changes);
        }
        ip_close ();
        ip_close ();
        return;
    }
    struct il_row rows[4] = {
        { "RX:", { "bytes", "packets", "errors", "dropped", "missed", "mcast", s.rx_compressed ? "compressed" : "" },
          { s.rx_bytes, s.rx_packets, s.rx_errors, s.rx_dropped, s.rx_missed_errors, s.multicast, s.rx_compressed } },
        { "RX errors:", { "", "length", "crc", "frame", "fifo", "overrun", s.rx_nohandler ? "nohandler" : NULL },
          { 0, s.rx_length_errors, s.rx_crc_errors, s.rx_frame_errors, s.rx_fifo_errors, s.rx_over_errors, s.rx_nohandler } },
        { "TX:", { "bytes", "packets", "errors", "dropped", "carrier", "collsns", s.tx_compressed ? "compressed" : "" },
          { s.tx_bytes, s.tx_packets, s.tx_errors, s.tx_dropped, s.tx_carrier_errors, s.collisions, s.tx_compressed } },
        { "TX errors:", { "", "aborted", "fifo", "window", "heartbt", carrier ? "transns" : "", NULL },
          { 0, s.tx_aborted_errors, s.tx_fifo_errors, s.tx_window_errors, s.tx_heartbeat_errors, changes, 0 } } };
    int width[7] = { 10, 7, 6, 7, 7, 7, 10 };
    for (int i = 0; i < 4; i += ip.stats > 1 ? 1 : 2)
        for (int j = 0; j < 7; j++) {
            int n = (int) strlen (il_count (rows[i].v[j]));
            if (n > width[j])
                width[j] = n;
        }
    for (int i = 0; i < 4; i += ip.stats > 1 ? 1 : 2) {
        if (i || !fresh)
            ip_line ();
        printf ("    %s%*s", rows[i].title, width[0] - (int) strlen (rows[i].title), rows[i].names[0]);
        for (int j = 1; j < 7 && rows[i].names[j]; j++)
            printf (" %*s", width[j], rows[i].names[j]);
        ip_line ();
        fputs ("    ", stdout);
        for (int j = 0; j < 7; j++)
            if (i % 2 && !j)
                printf ("%*s ", width[0], "");
            else if ((j < 6 || rows[i].v[j]) && (carrier || i != 3 || j != 5))
                printf ("%*s ", width[j], il_count (rows[i].v[j]));
    }
}

static const char *const il_states[] = { "UNKNOWN", "NOTPRESENT", "DOWN", "LOWERLAYERDOWN", "TESTING", "DORMANT", "UP" };
static const char *const il_addrgen[] = { "eui64", "none", "stable_secret", "random" };

static void
il_show_state (unsigned long long state)
{
    enum ip_color color = state == 6 ? IP_GREEN : state == 2 ? IP_RED : IP_PLAIN;
    const char *name = state < 7 ? il_states[state] : ip_text ("%#llx", state);
    if (!ip.brief)
        ip_only ("state ");
    ip_put_in (color, "operstate", ip.brief ? "%-14s " : "%s ", name);
}

/* The number, the name and what it lies on. */
static void
il_show_name (const struct ifinfomsg *i, ip_attrs *tb)
{
    const char *name = tb[IFLA_IFNAME] ? ip_string (tb[IFLA_IFNAME]) : ip_text ("if%d", i->ifi_index), *lower = NULL;
    if (!ip.brief)
        ip_put_u ("ifindex", "%llu: ", (unsigned) i->ifi_index);
    if (tb[IFLA_LINK]) {
        unsigned link = (unsigned) ip_value (tb[IFLA_LINK]);
        if (!link)
            ip_put_null ("link", ""), lower = "NONE";
        else if (tb[IFLA_LINK_NETNSID]) {
            ip_put_u ("link_index", NULL, link);
            lower = ip_text ("if%u", link);
        } else
            ip_put ("link", NULL, lower = ip_device (link));
    }
    if (ip.json)
        ip_put ("ifname", NULL, name);
    else if (ip.brief)
        ip_put_in (IP_CYAN, NULL, "%-16s ", lower ? ip_text ("%s@%s", name, lower) : name);
    else
        ip_put_in (IP_CYAN, NULL, "%s: ", lower ? ip_text ("%s@%s", name, lower) : name);
}

/* Whether the link below this one is down. */
static int
il_lower_down (ip_attrs *tb)
{
    int down = 0;
    if (tb[IFLA_LINK] && !tb[IFLA_LINK_NETNSID] && ip_value (tb[IFLA_LINK])) {
        struct ifreq q;
        int fd = socket (AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        memset (&q, 0, sizeof q);
        if (fd >= 0 && if_indextoname ((unsigned) ip_value (tb[IFLA_LINK]), q.ifr_name) && ioctl (fd, SIOCGIFFLAGS, &q) == 0)
            down = !(q.ifr_flags & IFF_UP);
        if (fd >= 0)
            close (fd);
    }
    return down;
}

/* The hardware address A of a link of this TYPE; that of a tunnel is an address of IP. */
static const char *
il_hardware (unsigned type, const struct rtattr *a)
{
    if ((type == ARPHRD_TUNNEL || type == ARPHRD_SIT || type == ARPHRD_IPGRE) && ip_size (a) == 4)
        return ip_address_of (AF_INET, a);
    if (type == ARPHRD_TUNNEL6 && ip_size (a) == 16)
        return ip_address_of (AF_INET6, a);
    return ip_mac (RTA_DATA (a), ip_size (a));
}

static void
il_show_brief (const struct ifinfomsg *i, ip_attrs *tb, int link_only)
{
    il_show_name (i, tb);
    if (tb[IFLA_OPERSTATE])
        il_show_state (ip_value (tb[IFLA_OPERSTATE]));
    if (!link_only)
        return;
    if (tb[IFLA_ADDRESS])
        ip_put_in (IP_YELLOW, "address", "%s ", il_hardware (i->ifi_type, tb[IFLA_ADDRESS]));
    il_show_flags (i->ifi_flags, il_lower_down (tb));
}

static void
il_show_details (const struct ifinfomsg *i, ip_attrs *tb, int link_only)
{
    static const struct { int attr; const char *json, *text; } after[] = {
        { IFLA_NUM_TX_QUEUES, "num_tx_queues", "numtxqueues %llu " }, { IFLA_NUM_RX_QUEUES, "num_rx_queues", "numrxqueues %llu " },
        { IFLA_GSO_MAX_SIZE, "gso_max_size", "gso_max_size %llu " }, { IFLA_GSO_MAX_SEGS, "gso_max_segs", "gso_max_segs %llu " },
        { IFLA_TSO_MAX_SIZE, "tso_max_size", "tso_max_size %llu " }, { IFLA_TSO_MAX_SEGS, "tso_max_segs", "tso_max_segs %llu " },
        { IFLA_GRO_MAX_SIZE, "gro_max_size", "gro_max_size %llu " }, { IFLA_GSO_IPV4_MAX_SIZE, "gso_ipv4_max_size", "gso_ipv4_max_size %llu " },
        { IFLA_GRO_IPV4_MAX_SIZE, "gro_ipv4_max_size", "gro_ipv4_max_size %llu " } };
    ip_attrs in[IFLA_INFO_MAX + 1];
    if (tb[IFLA_PROMISCUITY])
        ip_put_u ("promiscuity", " promiscuity %llu ", ip_value (tb[IFLA_PROMISCUITY]));
    if (tb[IFLA_ALLMULTI])
        ip_put_u ("allmulti", " allmulti %llu " + 1, ip_value (tb[IFLA_ALLMULTI]));
    if (tb[IFLA_MIN_MTU])
        ip_put_u ("min_mtu", "minmtu %llu ", ip_value (tb[IFLA_MIN_MTU]));
    if (tb[IFLA_MAX_MTU])
        ip_put_u ("max_mtu", "maxmtu %llu ", ip_value (tb[IFLA_MAX_MTU]));
    if (tb[IFLA_LINKINFO]) {
        ip_nested (in, IFLA_INFO_MAX, tb[IFLA_LINKINFO]);
        ip_open ("linkinfo", '{');
        for (int slave = 0; slave < 2; slave++) {
            const struct rtattr *a = in[slave ? IFLA_INFO_SLAVE_KIND : IFLA_INFO_KIND];
            if (!a)
                continue;
            const char *kind = ip_string (a);
            ip_line ();
            ip_put (slave ? "info_slave_kind" : "info_kind", slave ? "    %s_slave " : "    %s ", kind);
            ik_show (kind, in[slave ? IFLA_INFO_SLAVE_DATA : IFLA_INFO_DATA], slave);
        }
        ip_close ();
    }
    if (tb[IFLA_AF_SPEC] && link_only) {
        ip_attrs af[AF_INET6 + 1], six[IFLA_INET6_MAX + 1];
        ip_nested (af, AF_INET6, tb[IFLA_AF_SPEC]);
        ip_nested (six, IFLA_INET6_MAX, af[AF_INET6]);
        if (six[IFLA_INET6_ADDR_GEN_MODE]) {
            unsigned long long v = ip_value (six[IFLA_INET6_ADDR_GEN_MODE]);
            ip_put ("inet6_addr_gen_mode", "addrgenmode %s ", v < 4 ? il_addrgen[v] : ip_text ("%#llx", v));
        }
    }
    for (size_t k = 0; k < sizeof after / sizeof *after; k++)
        if (tb[after[k].attr])
            ip_put_u (after[k].json, after[k].text, ip_value (tb[after[k].attr]));
    if (tb[IFLA_PHYS_PORT_NAME])
        ip_put ("phys_port_name", "portname %s ", ip_string (tb[IFLA_PHYS_PORT_NAME]));
    for (int k = 0; k < 2; k++) {
        const struct rtattr *a = tb[k ? IFLA_PHYS_SWITCH_ID : IFLA_PHYS_PORT_ID];
        if (a) {
            char *hex = ip_alloc (2 * ip_size (a) + 1);
            bos_hex_text (RTA_DATA (a), ip_size (a), hex);
            ip_put (k ? "phys_switch_id" : "phys_port_id", k ? "switchid %s " : "portid %s ", hex);
        }
    }
    if (tb[IFLA_PARENT_DEV_BUS_NAME])
        ip_put ("parentbus", "parentbus %s ", ip_string (tb[IFLA_PARENT_DEV_BUS_NAME]));
    if (tb[IFLA_PARENT_DEV_NAME])
        ip_put ("parentdev", "parentdev %s ", ip_string (tb[IFLA_PARENT_DEV_NAME]));
    (void) i;
}

static void
il_show_xdp (const struct rtattr *a, int details)
{
    ip_attrs in[IFLA_XDP_MAX + 1];
    static const char *const names[] = { NULL, "xdp", "xdpgeneric", "xdpoffload", "xdpmulti" };
    ip_nested (in, IFLA_XDP_MAX, a);
    unsigned long long mode = ip_value (in[IFLA_XDP_ATTACHED]);
    if (!mode || mode > 4)
        return;
    if (ip.json) {
        ip_open ("xdp", '{');
        ip_put_u ("mode", NULL, mode);
        ip_open ("prog", '{');
        ip_put_u ("id", NULL, ip_value (in[IFLA_XDP_PROG_ID]));
        ip_close ();
        ip_close ();
    } else if (details) {
        ip_line ();
        printf ("    prog/%s id %llu ", names[mode], ip_value (in[IFLA_XDP_PROG_ID]));
    } else
        printf ("%s ", names[mode]);
}

static void
il_show_altnames (const struct rtattr *list)
{
    int n = (int) ip_size (list), open = 0;
    if (!list)
        return;
    for (const struct rtattr *a = RTA_DATA (list); RTA_OK (a, n); a = RTA_NEXT (a, n))
        if ((a->rta_type & NLA_TYPE_MASK) == IFLA_ALT_IFNAME) {
            if (!open++)
                ip_open ("altnames", '[');
            ip_line ();
            ip_put ("", "    altname %s", ip_string (a));
        }
    if (open)
        ip_close ();
}

/* All about a link, but not the end of its last line. */
static void
il_show_link (const struct ifinfomsg *i, ip_attrs *tb, const struct ip_filter *f)
{
    int link_only = f->link_only;
    il_show_name (i, tb);
    il_show_flags (i->ifi_flags, il_lower_down (tb));
    if (tb[IFLA_MTU])
        ip_put_u ("mtu", "mtu %llu ", ip_value (tb[IFLA_MTU]));
    if (tb[IFLA_XDP] && !ip.json)
        il_show_xdp (tb[IFLA_XDP], 0);
    if (tb[IFLA_QDISC])
        ip_put ("qdisc", "qdisc %s ", ip_string (tb[IFLA_QDISC]));
    if (tb[IFLA_MASTER] && ip_value (tb[IFLA_MASTER]))
        ip_put ("master", "master %s ", ip_device ((unsigned) ip_value (tb[IFLA_MASTER])));
    if (tb[IFLA_OPERSTATE])
        il_show_state (ip_value (tb[IFLA_OPERSTATE]));
    if (link_only && tb[IFLA_LINKMODE]) {
        unsigned long long v = ip_value (tb[IFLA_LINKMODE]);
        ip_put ("linkmode", "mode %s ", v == 0 ? "DEFAULT" : v == 1 ? "DORMANT" : ip_text ("%llu", v));
    }
    if (tb[IFLA_GROUP])
        ip_put ("group", "group %s ", ip_name (IP_OF_GROUPS, (unsigned) ip_value (tb[IFLA_GROUP])));
    if (!f->no_queue && tb[IFLA_TXQLEN] && ip_value (tb[IFLA_TXQLEN]))
        ip_put_u ("txqlen", "qlen %llu", ip_value (tb[IFLA_TXQLEN]));
    if (f->family == AF_UNSPEC || f->family == AF_PACKET || link_only) {
        ip_line ();
        ip_put ("link_type", "    link/%s ", ip.numeric ? ip_text ("[%u]", i->ifi_type) : ip_label_of (il_types, i->ifi_type));
        for (int k = 0; k < 2; k++) {
            const struct rtattr *a = tb[k ? IFLA_BROADCAST : IFLA_ADDRESS];
            if (!a)
                continue;
            const char *text = il_hardware (i->ifi_type, a);
            if (k && i->ifi_flags & IFF_POINTOPOINT)
                ip_put_true ("link_pointtopoint", " peer ", 1);
            else if (k)
                ip_only (" brd ");
            ip_put_in (IP_YELLOW, k ? "broadcast" : "address", "%s", text);
        }
        if (tb[IFLA_PERM_ADDRESS] && (!tb[IFLA_ADDRESS] || ip_size (tb[IFLA_PERM_ADDRESS]) != ip_size (tb[IFLA_ADDRESS]) ||
            memcmp (RTA_DATA (tb[IFLA_PERM_ADDRESS]), RTA_DATA (tb[IFLA_ADDRESS]), ip_size (tb[IFLA_ADDRESS])))) {
            ip_only (" permaddr ");
            ip_put_in (IP_YELLOW, "permaddr", "%s", il_hardware (i->ifi_type, tb[IFLA_PERM_ADDRESS]));
        }
        if (tb[IFLA_LINK_NETNSID]) {
            int id = (int) ip_value (tb[IFLA_LINK_NETNSID]);
            const char *name = ip.json || id < 0 ? NULL : ip_netns_name (id);
            if (name)
                ip_only (" link-netns %s", name);
            else if (id >= 0)
                ip_put_u ("link_netnsid", " link-netnsid %llu", (unsigned) id);
            else
                ip_put ("link_netnsid", " link-netnsid %s", "unknown");
        }
        if (tb[IFLA_PROTO_DOWN] && ip_value (tb[IFLA_PROTO_DOWN]))
            ip_put_true ("proto_down", " protodown on ", 1);
        if (ip.details)
            il_show_details (i, tb, link_only);
    }
    if (tb[IFLA_XDP] && ip.json)
        il_show_xdp (tb[IFLA_XDP], 1);
    if (tb[IFLA_IFALIAS] && (link_only || ip.details)) {
        ip_line ();
        ip_put ("ifalias", "    alias %s", ip_string (tb[IFLA_IFALIAS]));
    }
    if (ip.stats && link_only)
        il_show_stats (tb, 0, 1);
    if (tb[IFLA_XDP] && !ip.json)
        il_show_xdp (tb[IFLA_XDP], 1);
    il_show_altnames (tb[IFLA_PROP_LIST]);
}

/* ---- addresses ---- */

static const struct { unsigned bit; const char *name; } il_address_flags[] = {
    { IFA_F_SECONDARY, "secondary" }, { IFA_F_NODAD, "nodad" }, { IFA_F_OPTIMISTIC, "optimistic" }, { IFA_F_DADFAILED, "dadfailed" },
    { IFA_F_HOMEADDRESS, "home" }, { IFA_F_DEPRECATED, "deprecated" }, { IFA_F_TENTATIVE, "tentative" }, { IFA_F_PERMANENT, "permanent" },
    { IFA_F_MANAGETEMPADDR, "mngtmpaddr" }, { IFA_F_NOPREFIXROUTE, "noprefixroute" }, { IFA_F_MCAUTOJOIN, "autojoin" },
    { IFA_F_STABLE_PRIVACY, "stable-privacy" } };

static unsigned
il_address_flags_of (const struct ifaddrmsg *m, ip_attrs *tb)
{
    return tb[IFA_FLAGS] ? (unsigned) ip_value (tb[IFA_FLAGS]) : m->ifa_flags;
}

static int
il_address_wanted (const struct ifaddrmsg *m, ip_attrs *tb, const struct ip_filter *f)
{
    unsigned flags = il_address_flags_of (m, tb);
    const struct rtattr *local = tb[IFA_LOCAL] ? tb[IFA_LOCAL] : tb[IFA_ADDRESS];
    if ((f->family && m->ifa_family != f->family) || (f->index && m->ifa_index != f->index))
        return 0;
    if ((f->have_scope && m->ifa_scope != f->scope) || (flags ^ f->flags) & f->flag_mask)
        return 0;
    if (f->have_proto && tb[IFA_PROTO] && ip_value (tb[IFA_PROTO]) != f->proto)
        return 0;
    if (f->to.family && (m->ifa_family != f->to.family || !local || !ip_agree (RTA_DATA (local), f->to.b, f->to.bits)))
        return 0;
    if (f->label) {
        const char *label = tb[IFA_LABEL] ? ip_string (tb[IFA_LABEL]) : ip_device (m->ifa_index);
        if (fnmatch (f->label, label, 0))
            return 0;
    }
    return 1;
}

static void
il_show_lifetime (const char *key, const char *format, uint32_t v)
{
    if (ip.json)
        ip_put_u (key, NULL, v);
    else {
        ip_only ("%s ", format);
        if (v == UINT32_MAX)
            fputs ("forever", stdout);
        else
            printf ("%usec", v);
    }
}

static void
il_show_address (const struct ifaddrmsg *m, ip_attrs *tb, int with_name)
{
    int family = m->ifa_family;
    unsigned flags = il_address_flags_of (m, tb);
    const struct rtattr *local = tb[IFA_LOCAL] ? tb[IFA_LOCAL] : tb[IFA_ADDRESS], *peer = tb[IFA_ADDRESS] ? tb[IFA_ADDRESS] : local;
    enum ip_color color = ip_family_color (family);

    ip_open (NULL, '{');
    if (with_name && !ip.brief) {
        ip_put_u ("index", "%llu: ", m->ifa_index);
        ip_put_in (IP_CYAN, "dev", "%s", ip_device (m->ifa_index));
    }
    if (!ip.brief)
        ip_put ("family", "    %s ", ip_family_name (family));
    if (local) {
        ip_put_in (color, "local", "%s", ip_host (family, local));
        if (ip_size (peer) != ip_size (local) || memcmp (RTA_DATA (peer), RTA_DATA (local), ip_size (local))) {
            ip_only (" peer ");
            ip_put_in (color, "address", "%s", ip_host (family, peer));
        }
        ip_put_u ("prefixlen", "/%llu ", m->ifa_prefixlen);
        if (tb[IFA_RT_PRIORITY])
            ip_put_u ("metric", "metric %llu ", ip_value (tb[IFA_RT_PRIORITY]));
    }
    if (ip.brief)
        goto end;
    if (tb[IFA_BROADCAST]) {
        ip_only ("brd ");
        ip_put_in (color, "broadcast", "%s ", ip_host (family, tb[IFA_BROADCAST]));
    }
    if (tb[IFA_ANYCAST]) {
        ip_only ("any ");
        ip_put_in (color, "anycast", "%s ", ip_host (family, tb[IFA_ANYCAST]));
    }
    ip_put ("scope", "scope %s ", ip_name (IP_OF_SCOPES, m->ifa_scope));
    for (size_t i = 0; i < sizeof il_address_flags / sizeof *il_address_flags; i++) {
        unsigned bit = il_address_flags[i].bit;
        const char *name = bit == IFA_F_SECONDARY && family == AF_INET6 ? "temporary" : bit == IFA_F_PERMANENT ? "dynamic" : il_address_flags[i].name;
        if (!(flags & bit) == (bit == IFA_F_PERMANENT))
            ip_put_true (name, ip_text ("%s ", name), 1);
        flags &= ~bit;
    }
    if (flags)
        ip_put ("ifa_flags", "flags %s ", ip_text ("%02x", flags));
    if (tb[IFA_PROTO] && ip_value (tb[IFA_PROTO]))
        ip_put ("protocol", "proto %s ", ip_name (IP_OF_ORIGINS, (unsigned) ip_value (tb[IFA_PROTO])));
    if (tb[IFA_LABEL])
        ip_put ("label", "%s", ip_string (tb[IFA_LABEL]));
    if (ip_size (tb[IFA_CACHEINFO]) >= sizeof (struct ifa_cacheinfo)) {
        struct ifa_cacheinfo c;
        memcpy (&c, RTA_DATA (tb[IFA_CACHEINFO]), sizeof c);
        ip_line ();
        il_show_lifetime ("valid_life_time", "       valid_lft", c.ifa_valid);
        il_show_lifetime ("preferred_life_time", " preferred_lft", c.ifa_prefered);
    }
    ip_only ("\n");
end:
    ip_close ();
}

/* ---- the lists ---- */

static int
il_link_wanted (const struct ifinfomsg *i, ip_attrs *tb, const struct ip_filter *f)
{
    if ((f->index && (unsigned) i->ifi_index != f->index) || (f->up && !(i->ifi_flags & IFF_UP)) || (f->down && i->ifi_flags & IFF_UP))
        return 0;
    if ((f->master && ip_value (tb[IFLA_MASTER]) != f->master) || (f->no_master && ip_value (tb[IFLA_MASTER])))
        return 0;
    if (f->have_group && ip_value (tb[IFLA_GROUP]) != f->group)
        return 0;
    if (f->kind) {
        ip_attrs in[IFLA_INFO_MAX + 1];
        ip_nested (in, IFLA_INFO_MAX, tb[IFLA_LINKINFO]);
        size_t n = strlen (f->kind);
        int slave = n > 6 && !strcmp (f->kind + n - 6, "_slave");
        const struct rtattr *a = in[slave ? IFLA_INFO_SLAVE_KIND : IFLA_INFO_KIND];
        if (!a || strcmp (slave ? ip_text ("%s_slave", ip_string (a)) : ip_string (a), f->kind))
            return 0;
    }
    return 1;
}

static int
il_get_links (struct ip_answer *links, const struct ip_filter *f)
{
    struct ip_request r;
    struct ifinfomsg *i = ip_request_of (&r, RTM_GETLINK, f->index ? 0 : NLM_F_DUMP, sizeof *i);
    i->ifi_index = (int) f->index;
    ip_add_u32 (&r, IFLA_EXT_MASK, RTEXT_FILTER_VF | (ip.stats ? 0 : RTEXT_FILTER_SKIP_STATS));
    if (f->master && !f->index)
        ip_add_u32 (&r, IFLA_MASTER, f->master);
    return ip_ask (&r, links, 0);
}

static int
il_get_addresses (struct ip_answer *addresses, const struct ip_filter *f)
{
    struct ip_request r;
    struct ifaddrmsg *m = ip_request_of (&r, RTM_GETADDR, NLM_F_DUMP, sizeof *m);
    m->ifa_family = (uint8_t) f->family;
    m->ifa_index = f->index;
    return ip_ask (&r, addresses, 0);
}

static int
il_show_all (struct ip_filter *f)
{
    struct ip_answer links = { 0 }, addresses = { 0 };
    int named = !f->link_only && ip.oneline && !ip.brief, only_addresses = named || (!f->link_only && f->label);

    if (il_get_links (&links, f) < 0)
        return 1;
    if (!f->link_only && f->family != AF_PACKET && il_get_addresses (&addresses, f) < 0)
        return 1;
    ip_begin ();
    for (struct ip_message *l = links.first; l; l = l->next) {
        ip_attrs tb[IFLA_MAX + 1], ta[IFA_MAX + 1];
        struct ifinfomsg *i = l->h.nlmsg_type == RTM_NEWLINK ? ip_message_attrs (&l->h, sizeof *i, tb, IFLA_MAX) : NULL;
        int n = 0, has = 0;
        if (!i || !il_link_wanted (i, tb, f))
            continue;
        for (struct ip_message *a = addresses.first; a; a = a->next) {
            struct ifaddrmsg *m = a->h.nlmsg_type == RTM_NEWADDR ? ip_message_attrs (&a->h, sizeof *m, ta, IFA_MAX) : NULL;
            if (!m || m->ifa_index != (unsigned) i->ifi_index)
                continue;
            has = 1;
            if (il_address_wanted (m, ta, f))
                n++;
            else
                a->h.nlmsg_type = NLMSG_NOOP;
        }
        if (f->link_only && f->label)
            continue;                   /* a link itself has no label */
        /* A link without any address is shown unless a family is asked for. */
        if (!f->link_only && !n && f->family != AF_PACKET && (has || f->family))
            continue;
        ip_open (NULL, '{');
        if (!only_addresses) {
            if (ip.brief)
                il_show_brief (i, tb, f->link_only || f->family == AF_PACKET);
            else
                il_show_link (i, tb, f);
            if (!ip.brief || f->link_only)
                ip_only ("\n");
        }
        if (!f->link_only) {
            ip_open ("addr_info", '[');
            for (struct ip_message *a = addresses.first; a; a = a->next) {
                struct ifaddrmsg *m = a->h.nlmsg_type == RTM_NEWADDR ? ip_message_attrs (&a->h, sizeof *m, ta, IFA_MAX) : NULL;
                if (m && m->ifa_index == (unsigned) i->ifi_index)
                    il_show_address (m, ta, named);
                else if (ip.json && a->h.nlmsg_type == NLMSG_NOOP
                         && ((struct ifaddrmsg *) NLMSG_DATA (&a->h))->ifa_index == (unsigned) i->ifi_index) {
                    /* JSON has an empty entry for an address that is left out. */
                    ip_open (NULL, '{');
                    ip_close ();
                }
            }
            ip_close ();
            if (ip.brief)
                ip_only ("\n");
            else if (ip.stats && !only_addresses) {
                il_show_stats (tb, 1, 1);
                ip_only ("\n");
            }
        }
        ip_close ();
    }
    ip_end ();
    return 0;
}

static unsigned
il_find_vrf (const char *name)
{
    unsigned index = ip_index (name);
    if (index) {
        struct ip_answer links;
        struct ip_filter f = { .index = index, .kind = "vrf" };
        ip_attrs tb[IFLA_MAX + 1];
        if (il_get_links (&links, &f) == 0 && links.first) {
            struct ifinfomsg *i = ip_message_attrs (&links.first->h, sizeof *i, tb, IFLA_MAX);
            if (i && il_link_wanted (i, tb, &f))
                return index;
        }
    }
    return 0;
}

static unsigned
il_vrf (const char *name)
{
    unsigned index = il_find_vrf (name);
    if (!index)
        ip_bad2 (name, "Not a valid VRF name");
    return index;
}

/* The words that pick links or addresses. */
static void
il_read_filter (struct ip_filter *f, int flush)
{
    const char *device = NULL;
    while (ip.w) {
        const char *word = ip_need ();
        int minus = *word == '-';
        const char *plain = word + minus;
        size_t k = 0;
        while (k < sizeof il_address_flags / sizeof *il_address_flags && strcmp (plain, il_address_flags[k].name))
            k++;
        if (ip_same (word, "to")) {
            const char *value = ip_need ();
            f->to = ip_need_prefix (value, f->family);
            if (f->link_only && f->to.family)
                ip_fail (1, "Error: \"%s\" may be %s prefix, but it is not allowed in this context.", value, ip_family_name (f->to.family));
            f->any = 1;
            if (!f->family)
                f->family = f->to.family;
        } else if (ip_same (word, "scope")) {
            const char *value = ip_need ();
            unsigned v;
            f->any = 1;
            if (ip_same (value, "all"))
                f->have_scope = 0;
            else if (ip_name_number (IP_OF_SCOPES, value, 255, &v) < 0)
                ip_bad2 (value, "invalid \"scope\"");
            else
                f->have_scope = 1, f->scope = v;
        } else if (ip_same (word, "up"))
            f->up = 1;
        else if (ip_same (word, "down"))
            f->down = 1;
        else if (ip_same (word, "dynamic") || ip_same (word, "permanent")) {
            f->flags = (f->flags & ~(unsigned) IFA_F_PERMANENT) | (*word == 'p' ? IFA_F_PERMANENT : 0);
            f->flag_mask |= IFA_F_PERMANENT;
            f->any = 1;
        } else if (ip_same (word, "primary")) {
            f->flags &= ~(unsigned) IFA_F_SECONDARY;
            f->flag_mask |= IFA_F_SECONDARY;
            f->any = 1;
        } else if (k < sizeof il_address_flags / sizeof *il_address_flags || ip_same (plain, "temporary")) {
            unsigned bit = ip_same (plain, "temporary") ? IFA_F_SECONDARY : il_address_flags[k].bit;
            f->flags = (f->flags & ~bit) | (minus ? 0 : bit);
            f->flag_mask |= bit;
            f->any = 1;
        } else if (ip_same (word, "label")) {
            f->label = ip_need ();
            f->any = 1;
        } else if (ip_same (word, "group")) {
            const char *value = ip_need ();
            if (ip_name_number (IP_OF_GROUPS, value, INT_MAX, &f->group) < 0)
                ip_bad2 (value, "Invalid \"group\" value");
            f->have_group = 1;
        } else if (ip_same (word, "master")) {
            const char *value = ip_need ();
            if (!(f->master = ip_index (value)))
                ip_bad2 (value, "Device does not exist");
        } else if (ip_same (word, "vrf"))
            f->master = il_vrf (ip_need ());
        else if (ip_same (word, "nomaster"))
            f->no_master = 1;
        else if (ip_same (word, "novf"))
            ;
        else if (ip_same (word, "type"))
            f->kind = ip_need ();
        else if (ip_same (word, "proto")) {
            const char *value = ip_need ();
            unsigned long long v;
            if (ip_number (value, 255, &v) < 0)
                ip_bad2 (value, "\"proto\" value is invalid");
            f->proto = (unsigned) v;
            f->have_proto = 1;
            f->any = 1;
        } else {
            if (ip_same (word, "dev"))
                word = ip_need ();
            else if (ip_is (word, "help"))
                ip_die (-2);
            if (device)
                ip_twice ("dev", word);
            device = word;
        }
    }
    (void) flush;
    if (device) {
        f->index = ip_index (device);
        if (!f->index)
            ip_fail (1, "Device \"%s\" does not exist.", device);
    }
}

/* ---- changing links ---- */

struct il_change { const char *name, *kind; unsigned index, group; int have_group, moved; };

/* The number of the device NAME in the namespace with the number ID. */
static unsigned
il_index_in (int id, const char *name)
{
    struct ip_request r;
    struct ip_answer a;
    struct ifinfomsg *i = ip_request_of (&r, RTM_GETLINK, 0, sizeof *i);
    ip_add_u32 (&r, IFLA_TARGET_NETNSID, (uint32_t) id);
    ip_add_text (&r, strlen (name) < IFNAMSIZ ? IFLA_IFNAME : IFLA_ALT_IFNAME, name);
    if (ip_ask (&r, &a, 0) < 0 || !a.first || a.first->h.nlmsg_len < NLMSG_LENGTH (sizeof *i))
        return 0;
    return (unsigned) ((struct ifinfomsg *) NLMSG_DATA (&a.first->h))->ifi_index;
}

/* The words of link add and link set, up to "type", go into R. */
static void
il_read_link (struct ip_request *r, struct ifinfomsg *i, struct il_change *c, int add)
{
    static const struct { const char *name; unsigned bit; int turned; } switches[] = {
        { "multicast", IFF_MULTICAST, 0 }, { "allmulticast", IFF_ALLMULTI, 0 }, { "promisc", IFF_PROMISC, 0 },
        { "trailers", IFF_NOTRAILERS, 1 }, { "arp", IFF_NOARP, 1 }, { "dynamic", IFF_DYNAMIC, 0 } };
    static const struct { const char *name; int attr; } numbers[] = {
        { "numtxqueues", IFLA_NUM_TX_QUEUES }, { "numrxqueues", IFLA_NUM_RX_QUEUES }, { "gso_max_size", IFLA_GSO_MAX_SIZE },
        { "gso_max_segs", IFLA_GSO_MAX_SEGS }, { "gso_ipv4_max_size", IFLA_GSO_IPV4_MAX_SIZE }, { "gro_max_size", IFLA_GRO_MAX_SIZE },
        { "gro_ipv4_max_size", IFLA_GRO_IPV4_MAX_SIZE } };
    const char *device = NULL, *of = NULL;     /* the device, and the one that it stands on */
    const char *of_name = NULL;
    int of_netns = -1;                  /* where OF is */
    unsigned long long netns_pid = 0;
    int have_mtu = 0, have_queue = 0, have_netns = 0, have_queues[2] = { 0, 0 };

    while (ip.w) {
        const char *word = ip_full (ip_need (), "=up =down =name =index link address broadcast =brd txqueuelen =qlen txqlen =mtu =netns nomaster =multicast =allmulticast =promisc =trailers =arp =carrier =vf master =vrf dynamic type alias =group =mode =state numtxqueues numrxqueues addrgenmode =link-netns =link-netnsid link-netns link-netnsid"), *value;
        size_t s = 0, n = 0;
        unsigned v;
        while (s < 6 && !ip_same (word, switches[s].name))
            s++;
        while (n < 7 && !ip_same (word, numbers[n].name))
            n++;
        if (ip_same (word, "up") || ip_same (word, "down")) {
            i->ifi_change |= IFF_UP;
            i->ifi_flags = (i->ifi_flags & ~(unsigned) IFF_UP) | (*word == 'u' ? IFF_UP : 0);
        } else if (ip_same (word, "name")) {
            value = ip_need ();
            if (c->name)
                ip_second ("name", value);
            if (!*value || strlen (value) >= IFNAMSIZ || strpbrk (value, "/ \t\n"))
                ip_bad (value, "\"name\" not a valid ifname");
            c->name = value;
        } else if (ip_same (word, "index")) {
            unsigned long long x;
            value = ip_need ();
            if (i->ifi_index)
                ip_second ("index", value);
            if (ip_number (value, INT_MAX, &x) < 0 || !x)
                ip_bad (value, "Invalid \"index\" value");
            i->ifi_index = (int) x;
        } else if (ip_is (word, "link")) {
            of = ip_need ();
        } else if (ip_is (word, "address") || ip_is (word, "broadcast") || ip_same (word, "brd")) {
            uint8_t b[32] = { 0 };
            size_t length = ip_read_mac (ip_need (), b, sizeof b);
            int type = -1;
            struct ifreq q;
            const char *known = device ? device : add ? NULL : c->name;
            int fd = known && strlen (known) < IFNAMSIZ ? socket (AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) : -1;
            if (fd >= 0) {
                memset (&q, 0, sizeof q);
                strcpy (q.ifr_name, known);
                if (ioctl (fd, SIOCGIFHWADDR, &q) == 0)
                    type = q.ifr_hwaddr.sa_family;
                close (fd);
            }
            if ((type == ARPHRD_ETHER || type == ARPHRD_LOOPBACK) && *word == 'a' && length != 6)
                ip_fail (1, "Invalid address length %zu - must be 6 bytes", length);
            ip_add (r, *word == 'a' ? IFLA_ADDRESS : IFLA_BROADCAST, b, length);
        } else if (ip_is (word, "txqueuelen") || ip_same (word, "qlen") || ip_same (word, "txqlen")) {
            if (have_queue++ && ip.w)
                ip_second ("txqueuelen", ip_need ());
            ip_add_u32 (r, IFLA_TXQLEN, ip_need_number ("Invalid \"txqueuelen\" value", UINT32_MAX, 1));
        }
        else if (ip_same (word, "mtu")) {
            if (have_mtu && ip.w)
                ip_second ("mtu", ip_need ());
            have_mtu = 1;
            ip_add_u32 (r, IFLA_MTU, ip_need_number ("Invalid \"mtu\" value", UINT32_MAX, 1));
        }
        else if (ip_same (word, "netns")) {
            unsigned long long pid;
            value = ip_need ();
            if (have_netns++)
                ip_second ("netns", value);
            int fd = open (strchr (value, '/') ? value : ip_text ("/run/netns/%s", value), O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                ip_add_u32 (r, IFLA_NET_NS_FD, (uint32_t) fd);     /* open until the end of the shell's command */
                ip.netns_fd = fd;
            } else if (ip_number (value, INT_MAX, &pid) == 0 && (fd = open (ip_text ("/proc/%s/ns/net", value), O_RDONLY | O_CLOEXEC)) >= 0) {
                close (fd);
                ip_add_u32 (r, IFLA_NET_NS_PID, (uint32_t) pid);
                netns_pid = pid;
            } else
                ip_bad2 (value, "Invalid \"netns\" value");
        } else if (s < 6) {
            int on = ip_on_off (switches[s].name) != switches[s].turned;
            i->ifi_change |= switches[s].bit;
            i->ifi_flags = (i->ifi_flags & ~switches[s].bit) | (on ? switches[s].bit : 0);
        } else if (ip_same (word, "carrier"))
            ip_add_u8 (r, IFLA_CARRIER, (uint8_t) ip_off_on ("carrier", 22));
        else if (n < 2 && have_queues[n]++ && ip.w)
            ip_second (word, ip_need ());
        else if (n < 7)
            ip_add_u32 (r, numbers[n].attr, ip_need_number (ip_text ("Invalid \"%s\" value", word), UINT32_MAX, 1));
        else if (ip_same (word, "master") || ip_same (word, "vrf")) {
            value = ip_need ();
            v = *word == 'v' ? il_vrf (value) : ip_index (value);
            if (!v)
                ip_bad2 (value, "Device does not exist");
            ip_add_u32 (r, IFLA_MASTER, v);
        } else if (ip_same (word, "nomaster"))
            ip_add_u32 (r, IFLA_MASTER, 0);
        else if (ip_is (word, "alias")) {
            value = ip_need ();
            ip_add (r, IFLA_IFALIAS, value, strlen (value));
        } else if (ip_same (word, "group")) {
            value = ip_need ();
            if (c->have_group)
                ip_second ("group", value);
            if (ip_name_number (IP_OF_GROUPS, value, INT_MAX, &v) < 0)
                ip_bad2 (value, "Invalid \"group\" value");
            c->group = v;
            c->have_group = 1;
        } else if (ip_same (word, "mode") || ip_same (word, "state")) {
            value = ip_need ();
            if (*word == 'm') {
                if (strcasecmp (value, "default") && strcasecmp (value, "dormant"))
                    ip_bad2 (value, "Invalid link mode");
                ip_add_u8 (r, IFLA_LINKMODE, !strcasecmp (value, "dormant"));
            } else {
                uint8_t state = 0;
                while (state < 7 && strcasecmp (value, il_states[state]))
                    state++;
                if (state == 7)
                    ip_bad2 (value, "Invalid operstate");
                ip_add_u8 (r, IFLA_OPERSTATE, state);
            }
        } else if (ip_same (word, "addrgenmode")) {
            uint8_t mode = 0;
            value = ip_need ();
            while (mode < 4 && strcasecmp (value, il_addrgen[mode]))
                mode++;
            if (mode == 4)
                ip_bad2 (value, "Invalid address generation mode");
            struct rtattr *af = ip_nest (r, IFLA_AF_SPEC), *six = ip_nest (r, AF_INET6);
            ip_add_u8 (r, IFLA_INET6_ADDR_GEN_MODE, mode);
            ip_nest_end (r, six);
            ip_nest_end (r, af);
        } else if (ip_same (word, "protodown"))
            ip_add_u8 (r, IFLA_PROTO_DOWN, (uint8_t) ip_off_on ("protodown", 22));
        else if (ip_same (word, "link-netnsid") || ip_same (word, "link-netns")) {
            unsigned long long x;
            value = ip_need ();
            if (of_netns >= 0)
                ip_second ("link-netns/link-netnsid", value);
            if (word[10])
                of_netns = ip_number (value, INT_MAX, &x) < 0 ? -1 : (int) x;
            else
                of_netns = in_need_id (value), of_name = value;
            if (of_netns < 0)
                ip_bad2 (value, ip_text ("Invalid \"%s\" value", word));
        }
        else if (ip_is (word, "type")) {
            c->kind = ip_need ();
            break;
        } else if (ip_same (word, "vf") || !strncmp (word, "xdp", 3) || ip_same (word, "parentdev") || ip_same (word, "protodown_reason"))
            ip_fail (1, "ip link: %s is not supported here.", word);
        else {
            if (ip_is (word, "help"))
                ip_die (-2);
            if (ip_same (word, "dev"))
                word = ip_need ();
            if (device)
                ip_twice ("dev", word);
            if ((!add && strlen (word) >= ALTIFNAMSIZ) || !*word || strpbrk (word, "/ \t\n"))
                ip_bad (word, "\"dev\" not a valid ifname");
            device = word;
        }
    }
    c->moved = have_netns;
    if (of_netns >= 0) {
        /* The kernel takes this number as one of the namespace that the device
           is made in, which may have another for the same. */
        int id = !of_name || !have_netns ? of_netns
                 : in_id_there (netns_pid ? ip_text ("/proc/%llu/ns/net", netns_pid) : ip_text ("/proc/self/fd/%d", ip.netns_fd), of_name);
        if (id < 0)
            ip_bad2 (of_name, "Invalid \"link-netns\" value");
        ip_add_u32 (r, IFLA_LINK_NETNSID, (uint32_t) id);
    }
    if (of && add) {
        unsigned index = of_netns < 0 ? ip_index (of) : il_index_in (of_netns, of);
        if (!index)
            ip_no_device (of);
        ip_add_u32 (r, IFLA_LINK, index);
    }
    if (!device)
        return;
    if (add) {
        if (!c->name)
            c->name = device;
    } else if (!(c->index = ip_index (device)))
        ip_no_device (device);
}

static void
il_read_kind (struct ip_request *r, struct il_change *c)
{
    size_t n = strlen (c->kind);
    int slave = n > 6 && !strcmp (c->kind + n - 6, "_slave");
    struct rtattr *info = ip_nest (r, IFLA_LINKINFO);
    if (slave) {
        char *kind = ip_copy (c->kind);
        kind[n - 6] = '\0';
        ip_add (r, IFLA_INFO_SLAVE_KIND, kind, n - 6);
    } else
        ip_add (r, IFLA_INFO_KIND, c->kind, n);
    if (ip.w) {
        struct rtattr *data = ip_nest (r, slave ? IFLA_INFO_SLAVE_DATA : IFLA_INFO_DATA);
        if (!strcmp (c->kind, "veth") && ip_is (ip_word (), "peer")) {
            struct ifinfomsg other;
            struct il_change peer = { 0 };
            ip_need ();
            memset (&other, 0, sizeof other);
            struct rtattr *nest = ip_add (r, VETH_INFO_PEER, &other, sizeof other);
            il_read_link (r, &other, &peer, 1);
            if (peer.kind)
                ip_fail (1, "veth: type of a peer cannot be given");
            memcpy (RTA_DATA (nest), &other, sizeof other);
            if (peer.name)
                ip_add_text (r, IFLA_IFNAME, peer.name);
            if (peer.have_group)
                ip_add_u32 (r, IFLA_GROUP, peer.group);
            ip_nest_end (r, nest);
        } else if (!strcmp (c->kind, "veth"))
            ik_unknown ("veth", ip_need ());
        else if (!ik_read (c->kind, r)) {
            if (ip_same (ip_word (), "help"))
                ip_die (1);
            ip_fail (1, "Garbage instead of arguments \"%s ...\". Try \"ip link help\".", ip_word ());
        }
        ip_nest_end (r, data);
    }
    ip_nest_end (r, info);
}

/* CMD is add, set, replace or delete. */
static int
il_change_link (int type, int flags)
{
    struct ip_request r;
    struct il_change c = { 0 };
    int add = !!(flags & NLM_F_CREATE);
    struct ifinfomsg *i = ip_request_of (&r, type, flags, sizeof *i);

    il_read_link (&r, i, &c, add);
    if (type == RTM_DELLINK && !c.kind && ip.w)
        ip_twice ("dev", ip_word ());
    if (c.have_group && !add && !c.index) {
        /* All links of a group. */
        if (type == RTM_NEWLINK && c.name)
            ip_fail (255, "group cannot be used when renaming an interface.");
        ip_add_u32 (&r, IFLA_GROUP, c.group);
        if (c.kind)
            il_read_kind (&r, &c);
        return ip_ask (&r, NULL, 0) < 0 ? 2 : 0;
    }
    if (c.have_group && add && !c.name)
        ip_fail (255, "group cannot be used when creating devices.");
    if (!add && !c.index)
        ip_fail (255, "Not enough information: \"dev\" argument is required.");
    if (add && !c.kind)
        ip_fail (1, "Not enough information: \"type\" argument is required");
    if (c.index) {
        if (i->ifi_index && !(type == RTM_NEWLINK && c.moved))
            ip_fail (255, "index can be used only when creating devices or when moving device to another netns.");
        if (i->ifi_index)
            ip_add_u32 (&r, IFLA_NEW_IFINDEX, (uint32_t) i->ifi_index);
        i->ifi_index = (int) c.index;
    }
    if (c.name)
        ip_add_text (&r, IFLA_IFNAME, c.name);
    if (c.have_group)
        ip_add_u32 (&r, IFLA_GROUP, c.group);
    if (c.kind)
        il_read_kind (&r, &c);
    return ip_ask (&r, NULL, 0) < 0 ? 2 : 0;
}

static int
il_property (void)
{
    if (!ip.w)
        return -2;
    const char *what = ip_need ();
    int del = ip_is (what, "delete");
    if (!del && !ip_is (what, "add"))
        ip_fail (255, "Operator required");
    struct ip_request r;
    struct ifinfomsg *i = ip_request_of (&r, del ? RTM_DELLINKPROP : RTM_NEWLINKPROP, del ? 0 : NLM_F_EXCL | NLM_F_CREATE | NLM_F_APPEND, sizeof *i);
    struct rtattr *list = ip_nest (&r, IFLA_PROP_LIST | NLA_F_NESTED);
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "dev"))
            i->ifi_index = (int) ip_need_device (ip_need ());
        else if (ip_same (word, "altname")) {
            const char *name = ip_need ();
            if (!*name || strlen (name) >= ALTIFNAMSIZ || strpbrk (name, "/ \t\n"))
                ip_bad (name, "\"altname\" not a valid ifname");
            ip_add_text (&r, IFLA_ALT_IFNAME, name);
        } else if (ip_is (word, "help"))
            ip_die (-2);
        else
            i->ifi_index = (int) ip_need_device (word);
    }
    ip_nest_end (&r, list);
    if (!i->ifi_index)
        ip_fail (255, "Not enough of information: \"dev\" argument is required.");
    return ip_ask (&r, NULL, 0) < 0 ? 2 : 0;
}

static const char il_link_usage[] =
    "Usage: ip link add [ link DEV ] [ name ] NAME [ LINK-SETTINGS ] type TYPE [ ARGS ]\n"
    "       ip link delete { DEVICE | dev DEVICE | group DEVGROUP } [ type TYPE [ ARGS ] ]\n"
    "       ip link { set | change } { DEVICE | dev DEVICE | group DEVGROUP } [ LINK-SETTINGS ]\n"
    "                                [ type TYPE ARGS ]\n"
    "       ip link show [ DEVICE | group GROUP ] [ { up | down } ] [ master DEV ] [ vrf NAME ]\n"
    "                    [ type TYPE ] [ nomaster ]\n"
    "       ip link property { add | del } dev DEVICE [ altname NAME ... ]\n"
    "       ip link help [ TYPE ]\n"
    "LINK-SETTINGS := [ { up | down } ] [ address LLADDR ] [ broadcast LLADDR ] [ mtu MTU ]\n"
    "       [ txqueuelen PACKETS ] [ name NEWNAME ] [ alias NAME ] [ group GROUP ] [ index IDX ]\n"
    "       [ master DEVICE ] [ vrf NAME ] [ nomaster ] [ netns { PID | NAME | FILE } ]\n"
    "       [ arp { on | off } ] [ multicast { on | off } ] [ allmulticast { on | off } ]\n"
    "       [ promisc { on | off } ] [ trailers { on | off } ] [ dynamic { on | off } ]\n"
    "       [ carrier { on | off } ] [ protodown { on | off } ] [ { link-netns NETNS | link-netnsid ID } ]\n"
    "       [ addrgenmode { eui64 | none | stable_secret | random } ]\n"
    "       [ numtxqueues NUMBER ] [ numrxqueues NUMBER ] [ gso_max_size BYTES ]\n"
    "       [ gso_max_segs PACKETS ] [ gso_ipv4_max_size BYTES ] [ gro_max_size BYTES ]\n"
    "       [ gro_ipv4_max_size BYTES ]\n"
    "TYPE := any kind that the kernel has; those with ARGS here are bond, bond_slave, bridge,\n"
    "       bridge_slave, gre, gretap, ipip, ipvlan, ipvtap, macvlan, macvtap, sit, veth, vlan,\n"
    "       vrf and vxlan\n";

static int
il_link (void)
{
    const char *word = ip.w ? ip_need () : "show";
    if (ip_is (word, "add"))
        return il_change_link (RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL);
    if (ip_is (word, "set") || ip_is (word, "change"))
        return il_change_link (RTM_NEWLINK, 0);
    if (ip_is (word, "replace"))
        return il_change_link (RTM_NEWLINK, NLM_F_CREATE | NLM_F_REPLACE);
    if (ip_is (word, "delete"))
        return il_change_link (RTM_DELLINK, 0);
    if (ip_is (word, "show") || ip_is (word, "list") || ip_is (word, "lst")) {
        struct ip_filter f = { .link_only = 1 };
        il_read_filter (&f, 0);
        return il_show_all (&f);
    }
    if (ip_is (word, "property"))
        return il_property ();
    if (ip_is (word, "help")) {
        if (ip.w && ik_help (stdout, ip_word ()))
            return 0;
        return -2;
    }
    if (ip_is (word, "xstats") || ip_is (word, "afstats"))
        ip_fail (1, "ip link: %s is not supported here.", word);
    ip_fail (255, "Command \"%s\" is unknown, try \"ip link help\".", word);
}

/* ---- changing addresses ---- */

static int
il_change_address (int type, int flags)
{
    struct ip_request r;
    struct ip_prefix local = { 0 }, peer = { 0 };
    const char *device = NULL, *text = NULL;
    int have_local = 0, have_peer = 0, have_scope = 0, have_broadcast = 0, have_anycast = 0, automatic = 0;
    unsigned ifa_flags = 0;
    uint32_t valid = 0, preferred = 0;
    int have_valid = 0, have_preferred = 0;
    int family = ip.family;
    struct ifaddrmsg *m = ip_request_of (&r, type, flags, sizeof *m);
    /* The first four are only for IPv6. */
    static const struct { const char *name; unsigned bit; } settable[] = {
        { "nodad", IFA_F_NODAD }, { "optimistic", IFA_F_OPTIMISTIC }, { "home", IFA_F_HOMEADDRESS }, { "mngtmpaddr", IFA_F_MANAGETEMPADDR },
        { "noprefixroute", IFA_F_NOPREFIXROUTE }, { "autojoin", IFA_F_MCAUTOJOIN } };

    while (ip.w) {
        const char *word = ip_full (ip_need (), "=peer =remote broadcast =brd =anycast =scope =dev =label metric priority preference valid_lft preferred_lft"), *value;
        size_t k = 0;
        while (k < 6 && !ip_same (word, settable[k].name))
            k++;
        if (ip_same (word, "peer") || ip_same (word, "remote")) {
            value = ip_need ();
            if (have_peer)
                ip_second ("peer", value);
            peer = ip_need_prefix (value, family);
            have_peer = 1;
            if (!family)
                family = peer.family;
            ip_add (&r, IFA_ADDRESS, peer.b, (size_t) ip_bits (peer.family) / 8);
            m->ifa_prefixlen = (uint8_t) peer.bits;
        } else if (ip_is (word, "broadcast") || ip_same (word, "brd")) {
            value = ip_need ();
            if (have_broadcast)
                ip_second ("broadcast", value);
            have_broadcast = 1;
            if (ip_same (value, "+"))
                automatic = 1;
            else if (ip_same (value, "-"))
                automatic = -1;
            else {
                struct ip_prefix p = ip_need_address (value, family);
                if (!family)
                    family = p.family;
                ip_add (&r, IFA_BROADCAST, p.b, (size_t) ip_bits (p.family) / 8);
            }
        } else if (ip_same (word, "anycast")) {
            value = ip_need ();
            if (have_anycast)
                ip_second ("anycast", value);
            have_anycast = 1;
            struct ip_prefix p = ip_need_address (value, family);
            if (!family)
                family = p.family;
            ip_add (&r, IFA_ANYCAST, p.b, (size_t) ip_bits (p.family) / 8);
        } else if (ip_same (word, "scope")) {
            unsigned v;
            value = ip_need ();
            if (ip_name_number (IP_OF_SCOPES, value, 255, &v) < 0)
                ip_bad (value, "invalid scope value.");
            m->ifa_scope = (uint8_t) v;
            have_scope = 1;
        } else if (ip_same (word, "dev"))
            device = ip_need ();
        else if (ip_same (word, "label"))
            ip_add_text (&r, IFA_LABEL, ip_need ());
        else if (ip_is (word, "metric") || ip_is (word, "priority") || ip_is (word, "preference"))
            ip_add_u32 (&r, IFA_RT_PRIORITY, ip_need_number ("\"metric\" value is invalid", UINT32_MAX, 1));
        else if (ip_same (word, "valid_lft") || ip_same (word, "preferred_lft")) {
            unsigned long long v = UINT32_MAX;
            value = ip_need ();
            if (strcmp (value, "forever") && ip_number (value, UINT32_MAX, &v) < 0)
                ip_bad (value, ip_text ("%s value", word));
            if (*word == 'v')
                valid = (uint32_t) v, have_valid = 1;
            else
                preferred = (uint32_t) v, have_preferred = 1;
        } else if (k < 4 && family != AF_INET6)
            fprintf (stderr, "Warning: %s option can be set only for IPv6 addresses\n", settable[k].name);
        else if (k < 6)
            ifa_flags |= settable[k].bit;
        else if (ip_same (word, "tentative") || ip_same (word, "deprecated") || ip_same (word, "dadfailed") || ip_same (word, "secondary")
                 || ip_same (word, "temporary") || ip_same (word, "permanent") || ip_same (word, "stable-privacy"))
            fprintf (stderr, "Warning: %s option is not mutable from userspace\n", word);
        else if (ip_same (word, "proto")) {
            unsigned v;
            value = ip_need ();
            if (ip_name_number (IP_OF_ORIGINS, value, 255, &v) < 0)
                ip_bad2 (value, "\"proto\" value is invalid");
            ip_add_u8 (&r, IFA_PROTO, (uint8_t) v);
        } else {
            if (ip_same (word, "local"))
                word = ip_need ();
            else if (ip_is (word, "help"))
                ip_die (-2);
            if (have_local)
                ip_twice ("local", word);
            local = ip_need_prefix (word, family);
            text = word;
            have_local = 1;
            if (!family)
                family = local.family;
            ip_add (&r, IFA_LOCAL, local.b, (size_t) ip_bits (local.family) / 8);
        }
    }
    if (ifa_flags) {
        if (ifa_flags <= 0xff)
            m->ifa_flags = (uint8_t) ifa_flags;
        else
            ip_add_u32 (&r, IFA_FLAGS, ifa_flags);
    }
    if (!device)
        ip_fail (1, "Not enough information: \"dev\" argument is required.");
    m->ifa_family = (uint8_t) family;
    if (!have_peer && have_local) {
        if (type == RTM_DELADDR && !local.given) {
            fflush (stdout);
            fprintf (stderr, "Warning: %s has no prefix length, so any address with this number is deleted, as in\n"
                             "         old versions. This may change; %s/%d says what is meant.\n", text, text, ip_bits (local.family));
        } else
            ip_add (&r, IFA_ADDRESS, local.b, (size_t) ip_bits (local.family) / 8);
        m->ifa_prefixlen = (uint8_t) local.bits;
        peer = local;
    }
    if (automatic && type != RTM_DELADDR) {
        if (family != AF_INET)
            ip_fail (1, "Broadcast can be set only for IPv4 addresses");
        if (peer.bits <= 30)
            for (int i = 31; i >= peer.bits; i--) {
                if (automatic > 0)
                    peer.b[i / 8] |= (uint8_t) (0x80 >> i % 8);
                else
                    peer.b[i / 8] &= (uint8_t) ~(0x80 >> i % 8);
            }
        ip_add (&r, IFA_BROADCAST, peer.b, 4);
    }
    if (!have_scope && type != RTM_DELADDR)
        m->ifa_scope = family == AF_INET && local.b[0] == 127 ? RT_SCOPE_HOST : RT_SCOPE_UNIVERSE;
    if (ifa_flags & IFA_F_MCAUTOJOIN && have_local && (family == AF_INET ? (local.b[0] & 0xf0) != 0xe0 : local.b[0] != 0xff))
        ip_fail (1, "autojoin needs multicast address");
    m->ifa_index = ip_need_device (device);
    if (have_valid || have_preferred) {
        struct ifa_cacheinfo c;
        memset (&c, 0, sizeof c);
        c.ifa_valid = have_valid ? valid : UINT32_MAX;
        c.ifa_prefered = have_preferred ? preferred : UINT32_MAX;
        if (!c.ifa_valid)
            ip_fail (1, "valid_lft is zero");
        if (c.ifa_valid < c.ifa_prefered)
            ip_fail (1, "preferred_lft is greater than valid_lft");
        ip_add (&r, IFA_CACHEINFO, &c, sizeof c);
    }
    return ip_ask (&r, NULL, 0) < 0 ? 2 : 0;
}

static void
il_collect_addresses (void *filter)
{
    struct ip_answer links, addresses;
    const struct ip_filter *f = filter;
    if (il_get_links (&links, f) < 0 || il_get_addresses (&addresses, f) < 0)
        ip_die (1);
    for (struct ip_message *l = links.first; l; l = l->next) {
        ip_attrs tb[IFLA_MAX + 1], ta[IFA_MAX + 1];
        struct ifinfomsg *i = ip_message_attrs (&l->h, sizeof *i, tb, IFLA_MAX);
        if (!i || !il_link_wanted (i, tb, f))
            continue;
        for (struct ip_message *a = addresses.first; a; a = a->next) {
            struct ifaddrmsg *m = ip_message_attrs (&a->h, sizeof *m, ta, IFA_MAX);
            if (!m || m->ifa_index != (unsigned) i->ifi_index || !il_address_wanted (m, ta, f))
                continue;
            struct ip_request r;
            struct ifaddrmsg *to = ip_request_of (&r, RTM_DELADDR, 0, sizeof *to);
            *to = *m;
            for (int k = 1; k <= IFA_MAX; k++)
                if (ta[k] && (k == IFA_LOCAL || k == IFA_ADDRESS || k == IFA_LABEL))
                    ip_add (&r, k, RTA_DATA (ta[k]), ip_size (ta[k]));
            ip_doom (&r);
            if (ip.stats > 1)
                il_show_address (m, ta, 1);
        }
    }
}

static const char il_address_usage[] =
    "Usage: ip address { add | change | replace } IFADDR dev IFNAME [ LIFETIME ] [ CONFFLAG ... ]\n"
    "       ip address del IFADDR dev IFNAME [ mngtmpaddr ]\n"
    "       ip address flush [ dev IFNAME ] [ SELECTOR ]\n"
    "       ip address [ show [ dev IFNAME ] [ SELECTOR ] ]\n"
    "SELECTOR := [ scope SCOPE-ID ] [ to PREFIX ] [ label LABEL ] [ { up | down } ] [ master DEVICE ]\n"
    "       [ nomaster ] [ vrf NAME ] [ type TYPE ] [ group GROUP ] [ proto ADDRPROTO ] [ FLAG ... ]\n"
    "IFADDR := PREFIX | ADDR peer PREFIX [ broadcast ADDR ] [ anycast ADDR ] [ label IFNAME ]\n"
    "       [ scope SCOPE-ID ] [ metric METRIC ] [ proto ADDRPROTO ]\n"
    "SCOPE-ID := [ host | link | global | NUMBER ]\n"
    "FLAG := [ permanent | dynamic | secondary | primary | [-]tentative | [-]deprecated |\n"
    "       [-]dadfailed | temporary | CONFFLAG ]\n"
    "CONFFLAG := [ home | nodad | mngtmpaddr | noprefixroute | autojoin ]\n"
    "LIFETIME := [ valid_lft LFT ] [ preferred_lft LFT ]\n"
    "LFT := forever | SECONDS\n";

static int
il_address (void)
{
    const char *word = ip.w ? ip_need () : "show";
    if (ip_is (word, "add"))
        return il_change_address (RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL);
    if (ip_is (word, "change") || ip_same (word, "chg"))
        return il_change_address (RTM_NEWADDR, NLM_F_REPLACE);
    if (ip_is (word, "replace"))
        return il_change_address (RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE);
    if (ip_is (word, "delete"))
        return il_change_address (RTM_DELADDR, 0);
    if (ip_is (word, "show") || ip_is (word, "list") || ip_is (word, "lst")) {
        struct ip_filter f = { .family = ip.family };
        il_read_filter (&f, 0);
        return il_show_all (&f);
    }
    if (ip_is (word, "flush")) {
        struct ip_filter f = { .family = ip.family };
        if (!ip.w)
            ip_fail (1, "Flush requires arguments.");
        il_read_filter (&f, 1);
        ip.json = 0;
        return ip_flush_rounds (il_collect_addresses, &f, "addresses");
    }
    if (ip_is (word, "help"))
        return -2;
    if (ip_is (word, "save") || ip_is (word, "showdump") || ip_is (word, "restore"))
        ip_fail (1, "ip address: %s is not supported here.", word);
    ip_fail (255, "Command \"%s\" is unknown, try \"ip address help\".", word);
}

#endif
