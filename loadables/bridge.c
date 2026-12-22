/* SPDX-License-Identifier: MIT */
/* bridge - show and change the ports of bridges, their tables of addresses
   and groups, VLANs, spanning trees and the VNIs of vxlan devices.

   The words, the output in text and JSON, the messages and the statuses are
   those of the bridge of Debian (iproute2); the code was written from the
   manual page, the headers of the kernel and what that program does. It
   stands on the parts of ip in common/ip-*.h. */

#include <config.h>
#include "loadables.h"
#include "run-apart.h"

/* Only some of what ip has is of use here. */
#pragma GCC diagnostic ignored "-Wunused-function"

#include "ip-core.h"
#include "ip-batch.h"
#include "ip-netns.h"
#include "ip-kinds.h"
#include "ip-link.h"

#include <linux/if_bridge.h>
#include <linux/neighbour.h>

#ifndef NLM_F_BULK
#define NLM_F_BULK 0x200
#endif
#ifndef RTEXT_FILTER_MST
#define RTEXT_FILTER_MST (1 << 7)
#endif

static int br_ranges;                   /* -compressvlans */
static WORD_LIST *br_all_words;

/* A mistake that ends only this command: a batch goes on with -force. */
static void br_fail (const char *, ...) __attribute__ ((noreturn, format (printf, 1, 2)));
static void
br_fail (const char *format, ...)
{
    va_list ap;
    fflush (stdout);
    va_start (ap, format);
    vfprintf (stderr, format, ap);
    va_end (ap);
    fputc ('\n', stderr);
    longjmp (ip.stop, 256);
}

/* The number of the device NAME; WHAT is what the message calls it. */
static unsigned
br_device (const char *name, const char *what)
{
    unsigned index = ip_index (name);
    if (!index)
        br_fail ("Cannot find %sdevice \"%s\"", what, name);
    return index;
}

static int
br_send (struct ip_request *r)
{
    return ip_ask (r, NULL, 0) < 0 ? 255 : 0;
}

/* A number for a vlan and the like: what does not start with digits is 0. */
static int
br_loose (const char *word)
{
    long v = strtol (word, NULL, 10);
    return v < INT_MIN ? INT_MIN : v > INT_MAX ? INT_MAX : (int) v;
}

static unsigned
br_need_number (const char *why, unsigned long long most, int two)
{
    unsigned long long v;
    const char *word = ip_need ();
    if (ip_number (word, most, &v) < 0) {
        if (two)
            ip_bad2 (word, why);
        ip_bad (word, why);
    }
    return (unsigned) v;
}

static unsigned long long
br_need_long (const char *why)
{
    unsigned long long v;
    const char *word = ip_need ();
    if (ip_number (word, ULLONG_MAX, &v) < 0)
        ip_bad (word, why);
    return v;
}

static int
br_need_signed (const char *why)
{
    char *end;
    const char *word = ip_need ();
    errno = 0;
    long v = strtol (word, &end, 0);
    if (!*word || *end || errno || v < INT_MIN || v > INT_MAX)
        ip_bad (word, why);
    return (int) v;
}

enum { BR_NO_STATE = INT_MIN };

/* A state of the spanning tree by name or number, or BR_NO_STATE. */
static int
br_port_state (const char *word)
{
    char *end;
    long v = strtol (word, &end, 10);
    if (*word && !*end)
        return v <= INT_MIN || v > INT_MAX ? INT_MAX : (int) v;
    for (int i = 0; ik_port_states[i]; i++)
        if (ip_same (word, ik_port_states[i]))
            return i;
    return BR_NO_STATE;
}

static void
br_show_port_state (unsigned long long v)
{
    if (v < 5)
        ip_put ("state", "state %s ", ik_port_states[v]);
    else
        ip_put_u ("state", "state (%llu) ", v);
}

/* The filters that show has for most objects; other words count for nothing. */
struct br_filter { unsigned index, master; int vid; };

static struct br_filter
br_read_filter (int with_vid, int with_master)
{
    struct br_filter f = { .vid = 0 };
    const char *device = NULL, *vid = NULL, *master = NULL;
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "dev")) {
            const char *name = ip_need ();
            if (device)
                ip_second ("dev", name);
            device = name;
        } else if (with_vid && ip_same (word, "vid")) {
            const char *number = ip_need ();
            if (vid)
                ip_second ("vid", number);
            vid = number;
        } else if (with_master && ip_same (word, "master")) {
            const char *name = ip_need ();
            if (master)
                ip_second ("master", name);
            master = name;
        }
    }
    if (device)
        f.index = br_device (device, "");
    if (master)
        f.master = br_device (master, "");
    if (vid)
        f.vid = br_loose (vid);
    return f;
}

static int
br_is_show (const char *word)
{
    return ip_is (word, "show") || ip_is (word, "lst") || ip_is (word, "list");
}

static void br_unknown (const char *) __attribute__ ((noreturn));
static void
br_unknown (const char *word)
{
    ip_fail (255, "Command \"%s\" is unknown, try \"bridge %s help\".", word, ip.object);
}

/* ---- link ---- */

static const char br_link_usage[] =
    "Usage: bridge link set dev DEV [ OPTION VALUE ]... [ self ] [ master ]\n"
    "       bridge link [ show ] [ dev DEV ] [ master DEVICE ]\n"
    "OPTION := cost COST | priority PRIO | state STATE | mcast_router MULTICAST_ROUTER |\n"
    "       mcast_max_groups MAX_GROUPS | hwmode { vepa | veb } | backup_nhid NHID |\n"
    "       backup_port DEVICE | nobackup_port\n"
    "with on or off: guard, hairpin, fastleave, root_block, learning, learning_sync,\n"
    "       flood, mcast_flood, bcast_flood, mcast_to_unicast, neigh_suppress,\n"
    "       neigh_vlan_suppress, vlan_tunnel, isolated, locked, mab\n";

/* What a port has, in the order of the output; the names are options too. */
static const struct br_port_item { int type; char kind; const char *name; } br_port_items[] = {
    { IFLA_BRPORT_MODE, 'o', "hairpin" }, { IFLA_BRPORT_GUARD, 'o', "guard" }, { IFLA_BRPORT_PROTECT, 'o', "root_block" },
    { IFLA_BRPORT_FAST_LEAVE, 'o', "fastleave" }, { IFLA_BRPORT_LEARNING, 'o', "learning" },
    { IFLA_BRPORT_LEARNING_SYNC, 'o', "learning_sync" }, { IFLA_BRPORT_UNICAST_FLOOD, 'o', "flood" },
    { IFLA_BRPORT_MCAST_FLOOD, 'o', "mcast_flood" }, { IFLA_BRPORT_BCAST_FLOOD, 'o', "bcast_flood" },
    { IFLA_BRPORT_MULTICAST_ROUTER, 'n', "mcast_router" }, { IFLA_BRPORT_MCAST_TO_UCAST, 'o', "mcast_to_unicast" },
    { IFLA_BRPORT_NEIGH_SUPPRESS, 'o', "neigh_suppress" }, { IFLA_BRPORT_NEIGH_VLAN_SUPPRESS, 'o', "neigh_vlan_suppress" },
    { IFLA_BRPORT_VLAN_TUNNEL, 'o', "vlan_tunnel" }, { IFLA_BRPORT_BACKUP_PORT, 'd', "backup_port" },
    { IFLA_BRPORT_BACKUP_NHID, 'n', "backup_nhid" }, { IFLA_BRPORT_ISOLATED, 'o', "isolated" },
    { IFLA_BRPORT_LOCKED, 'o', "locked" }, { IFLA_BRPORT_MAB, 'o', "mab" },
    { IFLA_BRPORT_MCAST_N_GROUPS, 'n', "mcast_n_groups" }, { IFLA_BRPORT_MCAST_MAX_GROUPS, 'n', "mcast_max_groups" } };

enum { BR_PORT_ITEMS = sizeof br_port_items / sizeof *br_port_items };

static void
br_show_link (const struct ifinfomsg *i, ip_attrs *tb)
{
    ip_attrs port[IFLA_BRPORT_MAX + 1], spec[IFLA_BRIDGE_MAX + 1];
    ip_nested (port, IFLA_BRPORT_MAX, tb[IFLA_PROTINFO]);
    ip_nested (spec, IFLA_BRIDGE_MAX, i->ifi_family == AF_BRIDGE ? tb[IFLA_AF_SPEC] : NULL);
    ip_open (NULL, '{');
    il_show_name (i, tb);
    il_show_flags (i->ifi_flags, il_lower_down (tb));
    if (tb[IFLA_MTU])
        ip_put_u ("mtu", "mtu %llu ", ip_value (tb[IFLA_MTU]));
    if (tb[IFLA_MASTER])
        ip_put ("master", "master %s ", ip_device ((unsigned) ip_value (tb[IFLA_MASTER])));
    if (tb[IFLA_PROTINFO] && !(tb[IFLA_PROTINFO]->rta_type & NLA_F_NESTED)) {
        /* An old kernel gives only the state. */
        br_show_port_state (ip_value (tb[IFLA_PROTINFO]));
    } else if (tb[IFLA_PROTINFO]) {
        if (port[IFLA_BRPORT_STATE])
            br_show_port_state (ip_value (port[IFLA_BRPORT_STATE]));
        if (port[IFLA_BRPORT_PRIORITY])
            ip_put_u ("priority", "priority %llu ", ip_value (port[IFLA_BRPORT_PRIORITY]));
        if (port[IFLA_BRPORT_COST])
            ip_put_u ("cost", "cost %llu ", ip_value (port[IFLA_BRPORT_COST]));
        if (ip.details) {
            ip_line ();
            ip_only ("    ");
            for (int k = 0; k < BR_PORT_ITEMS; k++) {
                const struct br_port_item *item = &br_port_items[k];
                const struct rtattr *a = port[item->type];
                if (!a || (item->type == IFLA_BRPORT_BACKUP_NHID && !ip_value (a)))
                    continue;
                if (item->kind == 'o')
                    ip_put_on (item->name, item->name, !!ip_value (a));
                else {
                    ip_only ("%s ", item->name);
                    if (item->kind == 'd')
                        ip_put (item->name, "%s ", ip_device ((unsigned) ip_value (a)));
                    else
                        ip_put_u (item->name, "%llu ", ip_value (a));
                }
            }
        }
    }
    if (spec[IFLA_BRIDGE_MODE]) {
        unsigned mode = (unsigned) ip_value (spec[IFLA_BRIDGE_MODE]);
        if (mode < 2)
            ip_put ("hwmode", "hwmode %s ", mode ? "VEPA" : "VEB");
        else
            ip_put_x ("hwmode", "hwmode %#llx ", mode);
    }
    /* With -o too. */
    ip_only ("\n");
    ip_close ();
}

static int
br_link_show (void)
{
    struct br_filter f = br_read_filter (0, 1);
    struct ip_request r;
    struct ip_answer all;
    struct ifinfomsg *i = ip_request_of (&r, RTM_GETLINK, NLM_F_DUMP, sizeof *i);
    i->ifi_family = AF_BRIDGE;
    if (ip_ask (&r, &all, 0) < 0)
        br_fail ("Dump terminated");
    ip_begin ();
    for (struct ip_message *a = all.first; a; a = a->next) {
        ip_attrs tb[IFLA_MAX + 1];
        if (a->h.nlmsg_type != RTM_NEWLINK || !(i = ip_message_attrs (&a->h, sizeof *i, tb, IFLA_MAX)))
            continue;
        if ((f.index && (unsigned) i->ifi_index != f.index) || (f.master && ip_value (tb[IFLA_MASTER]) != f.master))
            continue;
        br_show_link (i, tb);
    }
    ip_end ();
    return 0;
}

static int
br_link_set (void)
{
    struct ip_request r;
    struct ifinfomsg *i = ip_request_of (&r, RTM_SETLINK, 0, sizeof *i);
    const char *device = NULL;
    unsigned flags = 0;
    int mode = -1;
    long long value[IFLA_BRPORT_MAX + 1];
    uint8_t size[IFLA_BRPORT_MAX + 1] = { 0 };

#define BR_TAKE(type, bytes, v) (value[type] = (v), size[type] = (bytes))
/* The same for what is not there when it is negative. */
#define BR_TAKE_IF(type, bytes, v) (value[type] = (v), size[type] = value[type] < 0 ? 0 : (bytes))
    while (ip.w) {
        const char *word = ip_need ();
        int k = 0;
        while (k < BR_PORT_ITEMS && (br_port_items[k].kind != 'o' || !ip_same (word, br_port_items[k].name)))
            k++;
        if (k < BR_PORT_ITEMS)
            BR_TAKE (br_port_items[k].type, 1, ip_off_on (word, 234));
        else if (ip_same (word, "dev"))
            device = ip_need ();
        else if (ip_same (word, "cost")) {
            int cost = br_loose (ip_need ());
            /* No number at all changes nothing. */
            BR_TAKE (IFLA_BRPORT_COST, cost ? 4 : 0, cost);
        } else if (ip_same (word, "priority"))
            BR_TAKE_IF (IFLA_BRPORT_PRIORITY, 2, br_loose (ip_need ()));
        else if (ip_same (word, "state")) {
            int state = br_port_state (ip_need ());
            if (state == BR_NO_STATE)
                br_fail ("Error: invalid STP port state");
            BR_TAKE_IF (IFLA_BRPORT_STATE, 1, state);
        } else if (ip_same (word, "mcast_router"))
            BR_TAKE_IF (IFLA_BRPORT_MULTICAST_ROUTER, 1, br_loose (ip_need ()));
        else if (ip_same (word, "mcast_max_groups"))
            BR_TAKE_IF (IFLA_BRPORT_MCAST_MAX_GROUPS, 4, br_need_signed ("invalid mcast_max_groups"));
        else if (ip_same (word, "hwmode")) {
            const char *name = ip_need ();
            mode = ip_same (name, "vepa") ? BRIDGE_MODE_VEPA : ip_same (name, "veb") ? BRIDGE_MODE_VEB : -1;
            if (mode < 0)
                br_fail ("Mode argument must be \"vepa\" or \"veb\".");
            flags |= BRIDGE_FLAGS_SELF;
        } else if (ip_same (word, "backup_port")) {
            const char *name = ip_need ();
            unsigned index = ip_index (name);
            if (!index)
                br_fail ("Error: device %s does not exist", name);
            BR_TAKE (IFLA_BRPORT_BACKUP_PORT, 4, index);
        } else if (ip_same (word, "nobackup_port"))
            BR_TAKE (IFLA_BRPORT_BACKUP_PORT, 4, 0);
        else if (ip_same (word, "backup_nhid"))
            BR_TAKE (IFLA_BRPORT_BACKUP_NHID, 4, br_need_number ("invalid backup_nhid", UINT32_MAX, 0));
        else if (ip_same (word, "self"))
            flags |= BRIDGE_FLAGS_SELF;
        else if (ip_same (word, "master"))
            flags |= BRIDGE_FLAGS_MASTER;
        else
            return -2;
    }
#undef BR_TAKE
#undef BR_TAKE_IF
    if (!device)
        br_fail ("Device is a required argument.");
    i->ifi_family = AF_BRIDGE;
    i->ifi_index = (int) br_device (device, "bridge ");
    struct rtattr *nest = ip_nest (&r, IFLA_PROTINFO | NLA_F_NESTED);
    for (int k = 0; k <= IFLA_BRPORT_MAX; k++)
        if (size[k] == 1)
            ip_add_u8 (&r, k, (uint8_t) value[k]);
        else if (size[k] == 2)
            ip_add_u16 (&r, k, (uint16_t) value[k]);
        else if (size[k])
            ip_add_u32 (&r, k, (uint32_t) value[k]);
    ip_nest_end (&r, nest);
    if (flags || mode >= 0) {
        nest = ip_nest (&r, IFLA_AF_SPEC);
        if (flags)
            ip_add_u16 (&r, IFLA_BRIDGE_FLAGS, (uint16_t) flags);
        if (mode >= 0)
            ip_add_u16 (&r, IFLA_BRIDGE_MODE, (uint16_t) mode);
        ip_nest_end (&r, nest);
    }
    return br_send (&r);
}

static int
br_link (void)
{
    if (!ip.w)
        return br_link_show ();
    const char *word = ip_need ();
    if (ip_is (word, "set") || ip_is (word, "change"))
        return br_link_set ();
    if (br_is_show (word))
        return br_link_show ();
    if (ip_is (word, "help"))
        return -2;
    br_unknown (word);
}

/* ---- fdb ---- */

static const char br_fdb_usage[] =
    "Usage: bridge fdb { add | append | del | replace } ADDR dev DEV [ self ] [ master ]\n"
    "              [ use ] [ router ] [ extern_learn ] [ sticky ] [ local | static | dynamic ]\n"
    "              [ vlan VID ] [ dst IPADDR ] [ port PORT ] [ vni VNI ] [ via DEV ]\n"
    "              [ src_vni VNI ] [ nhid NHID ]\n"
    "       bridge fdb [ show ] [ br BRDEV ] [ brport DEV ] [ vlan VID ] [ state STATE ]\n"
    "              [ dynamic ]\n"
    "       bridge fdb get [ to ] LLADDR [ br BRDEV ] { brport | dev } DEV [ vlan VID ]\n"
    "              [ vni VNI ] [ self ] [ master ] [ dynamic ]\n"
    "       bridge fdb flush dev DEV [ brport DEV ] [ vlan VID ] [ src_vni VNI ] [ nhid NHID ]\n"
    "              [ vni VNI ] [ port PORT ] [ dst IPADDR ] [ self ] [ master ] [ FLAG ]...\n"
    "FLAG := [no]permanent | [no]static | [no]dynamic | [no]added_by_user | [no]extern_learn |\n"
    "       [no]sticky | [no]offloaded | [no]router\n";

struct br_fdb_filter { unsigned index, bridge; int vid, state, dynamic, named; };

static int
br_fdb_wanted (const struct ndmsg *n, ip_attrs *tb, const struct br_fdb_filter *f)
{
    if (n->ndm_family != AF_BRIDGE)
        return 0;
    if (f->index && (unsigned) n->ndm_ifindex != f->index)
        return 0;
    if (f->state && !(n->ndm_state & f->state))
        return 0;
    if (f->vid && (int) ip_value (tb[NDA_VLAN]) != f->vid)
        return 0;
    return !f->dynamic || !(n->ndm_state & NUD_PERMANENT);
}

static void
br_show_fdb (const struct ndmsg *n, ip_attrs *tb, const struct br_fdb_filter *f)
{
    static const struct { unsigned bit; const char *name; } flags[] = {
        { NTF_SELF, "self" }, { NTF_ROUTER, "router" }, { NTF_EXT_LEARNED, "extern_learn" }, { NTF_OFFLOADED, "offload" },
        { NTF_MASTER, "master" }, { NTF_STICKY, "sticky" } };
    unsigned more = (unsigned) ip_value (tb[NDA_FLAGS_EXT]);
    ip_open (NULL, '{');
    if (tb[NDA_LLADDR])
        ip_put_in (IP_YELLOW, "mac", "%s ", ip_mac (RTA_DATA (tb[NDA_LLADDR]), ip_size (tb[NDA_LLADDR])));
    if (!f->named && n->ndm_ifindex) {
        ip_only ("dev ");
        ip_put ("ifname", "%s ", ip_device ((unsigned) n->ndm_ifindex));
    }
    if (tb[NDA_DST]) {
        int family = ip_size (tb[NDA_DST]) == 16 ? AF_INET6 : AF_INET;
        ip_only ("dst ");
        ip_put_in (ip_family_color (family), "dst", "%s ", ip_address_of (family, tb[NDA_DST]));
    }
    if (tb[NDA_VLAN])
        ip_put_u ("vlan", "vlan %llu ", ip_value (tb[NDA_VLAN]));
    if (tb[NDA_PORT])
        ip_put_u ("port", "port %llu ", ntohs ((uint16_t) ip_value (tb[NDA_PORT])));
    if (tb[NDA_VNI])
        ip_put_u ("vni", "vni %llu ", ip_value (tb[NDA_VNI]));
    if (tb[NDA_SRC_VNI])
        ip_put_u ("src_vni", "src_vni %llu ", ip_value (tb[NDA_SRC_VNI]));
    if (tb[NDA_IFINDEX]) {
        unsigned index = (unsigned) ip_value (tb[NDA_IFINDEX]);
        if (tb[NDA_LINK_NETNSID])
            ip_put_u ("viaIfIndex", "via ifindex %llu ", index);
        else
            ip_put ("viaIf", "via %s ", ip_device (index));
    }
    if (tb[NDA_NH_ID])
        ip_put_u ("nhid", "nhid %llu ", ip_value (tb[NDA_NH_ID]));
    if (tb[NDA_LINK_NETNSID])
        ip_put_u ("linkNetNsId", "link-netnsid %llu ", ip_value (tb[NDA_LINK_NETNSID]));
    if (ip.stats && ip_size (tb[NDA_CACHEINFO]) >= sizeof (struct nda_cacheinfo)) {
        struct nda_cacheinfo c;
        long ticks = sysconf (_SC_CLK_TCK);
        memcpy (&c, RTA_DATA (tb[NDA_CACHEINFO]), sizeof c);
        unsigned used = c.ndm_used / (unsigned) ticks, updated = c.ndm_updated / (unsigned) ticks;
        ip_put_u ("used", NULL, used);
        ip_put_u ("updated", NULL, updated);
        ip_only ("used %u/%u ", used, updated);
    }
    ip_open ("flags", '[');
    for (size_t i = 0; i < sizeof flags / sizeof *flags; i++)
        if (n->ndm_flags & flags[i].bit)
            ip_put ("", "%s ", flags[i].name);
    if (more & NTF_EXT_LOCKED)
        ip_put ("", "%s ", "locked");
    ip_close ();
    if (tb[NDA_MASTER])
        ip_put ("master", "master %s ", ip_device ((unsigned) ip_value (tb[NDA_MASTER])));
    unsigned state = n->ndm_state;
    ip_put ("state", "%s", state & NUD_PERMANENT ? "permanent" : state & NUD_NOARP ? "static" : state & NUD_STALE ? "stale"
                           : state & NUD_REACHABLE ? "" : ip_text ("state=%#x", state));
    ip_only ("\n");
    ip_close ();
}

static int
br_fdb_show_all (struct ip_request *r, const struct br_fdb_filter *f, int one)
{
    struct ip_answer all;
    struct ndmsg *n;
    if (ip_ask (r, &all, 0) < 0) {
        if (one)
            return 254;
        br_fail ("Dump terminated");
    }
    ip_begin ();
    for (struct ip_message *a = all.first; a; a = a->next) {
        ip_attrs tb[NDA_MAX + 1];
        n = a->h.nlmsg_type == RTM_NEWNEIGH ? ip_message_attrs (&a->h, sizeof *n, tb, NDA_MAX) : NULL;
        if (n && br_fdb_wanted (n, tb, f))
            br_show_fdb (n, tb, f);
    }
    ip_end ();
    return 0;
}

static int
br_fdb_show (void)
{
    struct br_fdb_filter f = { 0 };
    const char *device = NULL, *bridge = NULL;
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "brport") || ip_same (word, "dev"))
            device = ip_need ();
        else if (ip_same (word, "br"))
            bridge = ip_need ();
        else if (ip_same (word, "vlan")) {
            const char *vid = ip_need ();
            if (f.vid)
                ip_second ("vlan", vid);
            f.vid = br_loose (vid);
        } else if (ip_same (word, "state")) {
            const char *name = ip_need ();
            int state = ip_is (name, "permanent") ? NUD_PERMANENT : ip_is (name, "static") || ip_is (name, "temp") ? NUD_NOARP
                        : ip_is (name, "stale") ? NUD_STALE : ip_is (name, "reachable") ? NUD_REACHABLE : 0;
            if (!state && ip_same (name, "all"))
                state = 0xffff;
            if (!state)
                ip_bad (name, "invalid state");
            f.state |= state;
        } else if (ip_same (word, "dynamic"))
            f.dynamic = 1;
        else if (ip_is (word, "help"))
            return -2;
    }
    if (bridge)
        f.bridge = br_device (bridge, "bridge ");
    if (device)
        f.index = br_device (device, ""), f.named = 1;
    struct ip_request r;
    struct ndmsg *n = ip_request_of (&r, RTM_GETNEIGH, NLM_F_DUMP, sizeof *n);
    n->ndm_family = AF_BRIDGE;
    n->ndm_ifindex = (int) f.index;
    if (f.bridge)
        ip_add_u32 (&r, NDA_MASTER, f.bridge);
    return br_fdb_show_all (&r, &f, 0);
}

/* An address of six bytes in hexadecimal. */
static void
br_read_mac (const char *word, uint8_t *b)
{
    unsigned v[6];
    char more;
    if (sscanf (word, "%2x:%2x:%2x:%2x:%2x:%2x%c", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &more) != 6)
        br_fail ("Invalid mac address %s", word);
    for (int i = 0; i < 6; i++)
        b[i] = (uint8_t) v[i];
}

/* An address of IP; "any" and the like have no family and no bytes. */
static struct ip_prefix
br_need_address (const char *word)
{
    struct ip_prefix none = { .family = 0 };
    if (ip_same (word, "any") || ip_same (word, "default") || ip_same (word, "all"))
        return none;
    return ip_need_address (word, 0);
}

static size_t
br_length (const struct ip_prefix *p)
{
    return (size_t) ip_bits (p->family) / 8;
}

/* A port of UDP by number or name, in the order of the network. */
static uint16_t
br_need_port (void)
{
    unsigned long long v;
    const char *word = ip_need ();
    if (ip_number (word, 0xffff, &v) < 0) {
        struct servent *s = getservbyname (word, "udp");
        if (!s)
            ip_bad2 (word, "invalid port");
        return (uint16_t) s->s_port;
    }
    return htons ((uint16_t) v);
}

enum { BR_VNI_MOST = (1 << 24) - 1 };

static int
br_fdb_change (int type, int flags)
{
    struct ip_request r;
    struct ndmsg *n = ip_request_of (&r, type, flags, sizeof *n);
    struct ip_prefix to = { .family = 0 };
    const char *device = NULL, *address = NULL;
    int vid = -1, port = -1, have_to = 0;
    long long vni = -1, source = -1, nexthop = 0;
    unsigned via = 0;
    uint8_t mac[6];

    n->ndm_family = AF_BRIDGE;
    n->ndm_state = NUD_NOARP;
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "dev"))
            device = ip_need ();
        else if (ip_same (word, "dst")) {
            const char *text = ip_need ();
            if (have_to)
                ip_twice ("dst", text);
            to = br_need_address (text);
            have_to = 1;
        } else if (ip_same (word, "nhid"))
            nexthop = br_need_number ("\"id\" value is invalid", UINT32_MAX, 1);
        else if (ip_same (word, "port"))
            port = br_need_port ();
        else if (ip_same (word, "vni"))
            vni = br_need_number ("invalid VNI", BR_VNI_MOST, 1);
        else if (ip_same (word, "src_vni"))
            source = br_need_number ("invalid src VNI", BR_VNI_MOST, 1);
        else if (ip_same (word, "via")) {
            const char *name = ip_need ();
            if (!(via = ip_index (name)))
                ip_fail (255, "Cannot find device \"%s\"", name);
        } else if (ip_same (word, "self"))
            n->ndm_flags |= NTF_SELF;
        else if (ip_is (word, "master"))
            n->ndm_flags |= NTF_MASTER;
        else if (ip_is (word, "router"))
            n->ndm_flags |= NTF_ROUTER;
        else if (ip_is (word, "local") || ip_is (word, "permanent"))
            n->ndm_state |= NUD_PERMANENT;
        else if (ip_is (word, "temp") || ip_is (word, "static"))
            n->ndm_state |= NUD_REACHABLE;
        else if (ip_is (word, "dynamic")) {
            n->ndm_state |= NUD_REACHABLE;
            n->ndm_state &= (uint16_t) ~NUD_NOARP;
        } else if (ip_is (word, "vlan")) {
            if (vid >= 0)
                ip_twice ("vlan", word);
            vid = br_loose (ip_need ());
        } else if (ip_is (word, "use"))
            n->ndm_flags |= NTF_USE;
        else if (ip_is (word, "extern_learn"))
            n->ndm_flags |= NTF_EXT_LEARNED;
        else if (ip_is (word, "sticky"))
            n->ndm_flags |= NTF_STICKY;
        else {
            if (ip_same (word, "to"))
                word = ip_need ();
            if (ip_is (word, "help"))
                return -2;
            if (address)
                ip_twice ("to", word);
            address = word;
        }
    }
    if (!device || !address)
        br_fail ("Device and address are required arguments.");
    if (nexthop && (have_to || port >= 0 || vni >= 0))
        br_fail ("dst, port, vni are mutually exclusive with nhid");
    if (!(n->ndm_flags & (NTF_SELF | NTF_MASTER)))
        n->ndm_flags |= NTF_SELF;
    if (!(n->ndm_state & (NUD_PERMANENT | NUD_REACHABLE)))
        n->ndm_state |= NUD_PERMANENT;
    br_read_mac (address, mac);
    ip_add (&r, NDA_LLADDR, mac, sizeof mac);
    if (have_to)
        ip_add (&r, NDA_DST, to.b, br_length (&to));
    if (vid >= 0)
        ip_add_u16 (&r, NDA_VLAN, (uint16_t) vid);
    if (nexthop)
        ip_add_u32 (&r, NDA_NH_ID, (uint32_t) nexthop);
    if (port > 0)
        ip_add_u16 (&r, NDA_PORT, (uint16_t) port);
    if (vni >= 0)
        ip_add_u32 (&r, NDA_VNI, (uint32_t) vni);
    if (source >= 0)
        ip_add_u32 (&r, NDA_SRC_VNI, (uint32_t) source);
    if (via)
        ip_add_u32 (&r, NDA_IFINDEX, via);
    n->ndm_ifindex = (int) br_device (device, "");
    return br_send (&r);
}

static int
br_fdb_get (void)
{
    struct ip_request r;
    struct ndmsg *n = ip_request_of (&r, RTM_GETNEIGH, 0, sizeof *n);
    struct br_fdb_filter f = { 0 };
    const char *device = NULL, *bridge = NULL, *address = NULL;
    int vid = -1;
    long long vni = -1;
    uint8_t mac[6];

    n->ndm_family = AF_BRIDGE;
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "brport") || ip_same (word, "dev"))
            device = ip_need ();
        else if (ip_same (word, "br"))
            bridge = ip_need ();
        else if (ip_is (word, "vlan")) {
            if (vid >= 0)
                ip_twice ("vlan", word);
            vid = br_loose (ip_need ());
        } else if (ip_same (word, "vni"))
            vni = br_need_number ("invalid VNI", BR_VNI_MOST, 1);
        else if (ip_same (word, "self"))
            n->ndm_flags |= NTF_SELF;
        else if (ip_is (word, "master"))
            n->ndm_flags |= NTF_MASTER;
        else if (ip_is (word, "dynamic"))
            f.dynamic = 1;
        else {
            if (ip_same (word, "to"))
                word = ip_need ();
            if (ip_is (word, "help"))
                return -2;
            if (address)
                ip_twice ("to", word);
            address = word;
        }
    }
    if ((!device && !bridge) || !address)
        br_fail ("Device or master and address are required arguments.");
    br_read_mac (address, mac);
    ip_add (&r, NDA_LLADDR, mac, sizeof mac);
    if (device)
        n->ndm_ifindex = (int) br_device (device, "");
    if (bridge)
        ip_add_u32 (&r, NDA_MASTER, br_device (bridge, "bridge "));
    if (vid >= 0)
        ip_add_u16 (&r, NDA_VLAN, (uint16_t) vid);
    if (vni >= 0)
        ip_add_u32 (&r, NDA_VNI, (uint32_t) vni);
    return br_fdb_show_all (&r, &f, 1);
}

static int
br_fdb_flush (void)
{
    static const struct { const char *name; uint16_t state; uint8_t flag; int turned; } words[] = {
        { "permanent", NUD_PERMANENT, 0, 0 }, { "static", NUD_NOARP | NUD_PERMANENT, 0, 0 }, { "dynamic", NUD_NOARP | NUD_PERMANENT, 0, 1 },
        { "added_by_user", 0, NTF_USE, 0 }, { "extern_learn", 0, NTF_EXT_LEARNED, 0 }, { "sticky", 0, NTF_STICKY, 0 },
        { "offloaded", 0, NTF_OFFLOADED, 0 }, { "router", 0, NTF_ROUTER, 0 } };
    struct ip_request r;
    struct ndmsg *n = ip_request_of (&r, RTM_DELNEIGH, NLM_F_BULK, sizeof *n);
    struct ip_prefix to = { .family = 0 };
    const char *device = NULL, *brport = NULL, *vlan = NULL;
    int port = -1, have_to = 0;
    long long vni = -1, source = -1, nexthop = -1;
    uint16_t state = 0, state_mask = 0;
    uint8_t flags = 0, flag_mask = 0;

    n->ndm_family = AF_BRIDGE;
    while (ip.w) {
        const char *word = ip_need ();
        int no = !strncmp (word, "no", 2);
        size_t k = 0;
        while (k < sizeof words / sizeof *words && !ip_same (word + 2 * no, words[k].name))
            k++;
        if (ip_same (word, "dev"))
            device = ip_need ();
        else if (ip_same (word, "brport")) {
            if (brport)
                ip_twice ("brport", word);
            brport = ip_need ();
        } else if (ip_same (word, "vlan")) {
            if (vlan)
                ip_twice ("vlan", word);
            vlan = ip_need ();
            if ((short) br_loose (vlan) >= 4096)
                br_fail ("Invalid VLAN ID \"%hu\"", (unsigned short) br_loose (vlan));
        } else if (ip_same (word, "src_vni"))
            source = br_need_number ("invalid src VNI", BR_VNI_MOST, 1);
        else if (ip_same (word, "nhid"))
            nexthop = br_need_number ("\"nid\" value is invalid", UINT32_MAX, 1);
        else if (ip_same (word, "vni"))
            vni = br_need_number ("invalid VNI", BR_VNI_MOST, 1);
        else if (ip_same (word, "port"))
            port = br_need_port ();
        else if (ip_same (word, "dst")) {
            const char *text = ip_need ();
            if (have_to)
                ip_twice ("dst", text);
            to = br_need_address (text);
            have_to = 1;
        } else if (ip_same (word, "self"))
            n->ndm_flags |= NTF_SELF;
        else if (ip_same (word, "master"))
            n->ndm_flags |= NTF_MASTER;
        else if (k < sizeof words / sizeof *words) {
            int on = no == words[k].turned;
            state_mask |= words[k].state;
            flag_mask |= words[k].flag;
            state = (uint16_t) (on ? state | words[k].state : state & ~words[k].state);
            flags = (uint8_t) (on ? flags | words[k].flag : flags & ~words[k].flag);
            /* Static ones are not permanent. */
            if (ip_same (words[k].name, "static"))
                state &= (uint16_t) ~NUD_PERMANENT;
        } else if (ip_same (word, "help"))
            ip_need ();
        else {
            fflush (stdout);
            fprintf (stderr, "bridge fdb: unknown command \"%s\"?\n", word);
            return -2;
        }
    }
    if (!device)
        br_fail ("Device is a required argument.");
    n->ndm_ifindex = (int) br_device (device, "bridge ");
    if (brport)
        ip_add_u32 (&r, NDA_IFINDEX, br_device (brport, "bridge port "));
    if (!(n->ndm_flags & (NTF_SELF | NTF_MASTER)))
        n->ndm_flags |= NTF_SELF;
    if (vlan && (short) br_loose (vlan) >= 0)
        ip_add_u16 (&r, NDA_VLAN, (uint16_t) br_loose (vlan));
    if (port >= 0)
        ip_add_u16 (&r, NDA_PORT, (uint16_t) port);
    if (vni >= 0)
        ip_add_u32 (&r, NDA_VNI, (uint32_t) vni);
    if (source >= 0)
        ip_add_u32 (&r, NDA_SRC_VNI, (uint32_t) source);
    if (nexthop >= 0)
        ip_add_u32 (&r, NDA_NH_ID, (uint32_t) nexthop);
    if (have_to)
        ip_add (&r, NDA_DST, to.b, br_length (&to));
    if (flag_mask) {
        n->ndm_flags |= flags;
        ip_add_u8 (&r, NDA_NDM_FLAGS_MASK, flag_mask);
    }
    if (state_mask) {
        n->ndm_state = state;
        ip_add_u16 (&r, NDA_NDM_STATE_MASK, state_mask);
    }
    return br_send (&r);
}

static int
br_fdb (void)
{
    if (!ip.w)
        return br_fdb_show ();
    const char *word = ip_need ();
    if (ip_is (word, "add"))
        return br_fdb_change (RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_EXCL);
    if (ip_is (word, "append"))
        return br_fdb_change (RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_APPEND);
    if (ip_is (word, "replace"))
        return br_fdb_change (RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE);
    if (ip_is (word, "delete"))
        return br_fdb_change (RTM_DELNEIGH, 0);
    if (ip_is (word, "get"))
        return br_fdb_get ();
    if (ip_same (word, "flush"))
        return br_fdb_flush ();
    if (br_is_show (word))
        return br_fdb_show ();
    if (ip_is (word, "help"))
        return -2;
    br_unknown (word);
}

/* ---- mdb ---- */

static const char br_mdb_usage[] =
    "Usage: bridge mdb { add | del | replace } dev DEV port PORT grp GROUP [ src SOURCE ]\n"
    "              [ permanent | temp ] [ vid VID ] [ filter_mode { include | exclude } ]\n"
    "              [ source_list SOURCE_LIST ] [ proto PROTO ] [ dst IPADDR ]\n"
    "              [ dst_port DST_PORT ] [ vni VNI ] [ src_vni SRC_VNI ] [ via DEV ]\n"
    "       bridge mdb [ show ] [ dev DEV ] [ vid VID ]\n"
    "       bridge mdb get dev DEV grp GROUP [ src SOURCE ] [ vid VID ] [ src_vni SRC_VNI ]\n"
    "       bridge mdb flush dev DEV [ port PORT ] [ vid VID ] [ src_vni SRC_VNI ]\n"
    "              [ proto PROTO ] [ [no]permanent ] [ dst IPADDR ] [ dst_port DST_PORT ]\n"
    "              [ vni VNI ]\n";

/* The time in the attribute A, in seconds. */
static const char *
br_timer (const struct rtattr *a, const char *format)
{
    unsigned long v = (unsigned long) ip_value (a);
    return *format ? ip_text ("%4lu.%.2lu", v / 100, v % 100) : ip_text ("%lu.%.2lu", v / 100, v % 100);
}

static int
br_family_of (size_t n)
{
    return n == 4 ? AF_INET : n == 16 ? AF_INET6 : 0;
}

/* The entry in A of the bridge INDEX. */
static void
br_show_group (const struct rtattr *a, unsigned index, int vid, int del)
{
    static const char *const flags[] = { "offload", "fast_leave", "added_by_star_ex", "blocked", "offload_failed" };
    ip_attrs tb[MDBA_MDB_EATTR_MAX + 1];
    struct br_mdb_entry e;
    if (ip_size (a) < sizeof e)
        return;
    memcpy (&e, RTA_DATA (a), sizeof e);
    if (vid && e.vid != vid)
        return;
    ip_attrs_of (tb, MDBA_MDB_EATTR_MAX, (char *) RTA_DATA (a) + RTA_ALIGN (sizeof e), (int) (ip_size (a) - RTA_ALIGN (sizeof e)));
    int family = e.addr.proto == htons (ETH_P_IP) ? AF_INET : e.addr.proto == htons (ETH_P_IPV6) ? AF_INET6 : 0;

    if (del)
        ip_only ("Deleted ");
    ip_open (NULL, '{');
    ip_put_u ("index", NULL, index);
    ip_put_in (IP_CYAN, "dev", "dev %s", ip_device (index));
    ip_put ("port", " port %s", ip_device (e.ifindex));
    ip_put_in (ip_family_color (family), "grp", " grp %s", ip_address (family, &e.addr.u, family == AF_INET ? 4 : family ? 16 : 6));
    if (tb[MDBA_MDB_EATTR_SOURCE]) {
        int kind = br_family_of (ip_size (tb[MDBA_MDB_EATTR_SOURCE]));
        ip_put_in (ip_family_color (kind), "src", " src %s", ip_address_of (kind, tb[MDBA_MDB_EATTR_SOURCE]));
    }
    ip_put ("state", " %s", e.state & MDB_PERMANENT ? "permanent" : "temp");
    if (ip.details && tb[MDBA_MDB_EATTR_GROUP_MODE])
        ip_put ("filter_mode", " filter_mode %s", ip_value (tb[MDBA_MDB_EATTR_GROUP_MODE]) ? "include" : "exclude");
    if (ip.details && tb[MDBA_MDB_EATTR_SRC_LIST]) {
        int n = (int) ip_size (tb[MDBA_MDB_EATTR_SRC_LIST]), any = 0;
        ip_open ("source_list", '[');
        ip_only (" source_list");
        for (struct rtattr *s = RTA_DATA (tb[MDBA_MDB_EATTR_SRC_LIST]); RTA_OK (s, n); s = RTA_NEXT (s, n)) {
            ip_attrs one[MDBA_MDB_SRCATTR_MAX + 1];
            ip_nested (one, MDBA_MDB_SRCATTR_MAX, s);
            if (!one[MDBA_MDB_SRCATTR_ADDRESS])
                continue;
            int kind = br_family_of (ip_size (one[MDBA_MDB_SRCATTR_ADDRESS]));
            ip_open (NULL, '{');
            ip_only ("%s", any++ ? "," : " ");
            ip_put_in (ip_family_color (kind), "address", "%s", ip_address_of (kind, one[MDBA_MDB_SRCATTR_ADDRESS]));
            ip_put ("timer", "/%s", br_timer (one[MDBA_MDB_SRCATTR_TIMER], ""));
            ip_close ();
        }
        ip_close ();
    }
    if (ip.details && tb[MDBA_MDB_EATTR_RTPROT])
        ip_put ("protocol", " proto %s", ip_name (IP_OF_PROTOCOLS, (unsigned) ip_value (tb[MDBA_MDB_EATTR_RTPROT])));
    ip_open ("flags", '[');
    for (int i = 0; i < 5; i++)
        if (e.flags & 1 << i)
            ip_put ("", " %s", flags[i]);
    ip_close ();
    if (e.vid)
        ip_put_u ("vid", " vid %llu", e.vid);
    if (tb[MDBA_MDB_EATTR_DST]) {
        int kind = br_family_of (ip_size (tb[MDBA_MDB_EATTR_DST]));
        ip_put_in (ip_family_color (kind), "dst", " dst %s", ip_address_of (kind, tb[MDBA_MDB_EATTR_DST]));
    }
    if (tb[MDBA_MDB_EATTR_DST_PORT])
        ip_put_u ("dst_port", " dst_port %llu", ip_value (tb[MDBA_MDB_EATTR_DST_PORT]));
    if (tb[MDBA_MDB_EATTR_VNI])
        ip_put_u ("vni", " vni %llu", ip_value (tb[MDBA_MDB_EATTR_VNI]));
    if (tb[MDBA_MDB_EATTR_SRC_VNI])
        ip_put_u ("src_vni", " src_vni %llu", ip_value (tb[MDBA_MDB_EATTR_SRC_VNI]));
    if (tb[MDBA_MDB_EATTR_IFINDEX])
        ip_put ("via", " via %s", ip_device ((unsigned) ip_value (tb[MDBA_MDB_EATTR_IFINDEX])));
    if (ip.stats && tb[MDBA_MDB_EATTR_TIMER])
        ip_put ("timer", " %s", br_timer (tb[MDBA_MDB_EATTR_TIMER], "4"));
    ip_line ();
    ip_close ();
}

/* The entries in the attribute MDB, or the ports with routers in ROUTER. */
static void
br_show_groups (const struct rtattr *mdb, unsigned index, int vid, int del)
{
    int n = (int) ip_size (mdb);
    for (struct rtattr *a = mdb ? RTA_DATA (mdb) : NULL; n && RTA_OK (a, n); a = RTA_NEXT (a, n)) {
        int m = (int) RTA_PAYLOAD (a);
        for (struct rtattr *e = RTA_DATA (a); RTA_OK (e, m); e = RTA_NEXT (e, m))
            br_show_group (e, index, vid, del);
    }
}

/* One port with a router: its name by FORMAT, and with -s the time and the kind. */
static void
br_show_router_port (const struct rtattr *a, const char *format)
{
    static const char *const kinds[] = { "disabled", "temp_query", "permanent", "temp" };
    ip_attrs tb[MDBA_ROUTER_PATTR_MAX + 1];
    uint32_t port;
    if (ip_size (a) < sizeof port)
        return;
    memcpy (&port, RTA_DATA (a), sizeof port);
    ip_attrs_of (tb, MDBA_ROUTER_PATTR_MAX, (char *) RTA_DATA (a) + RTA_ALIGN (sizeof port), (int) (ip_size (a) - sizeof port));
    ip_open (NULL, '{');
    ip_put ("port", format, ip_device (port));
    if (ip.stats) {
        if (tb[MDBA_ROUTER_PATTR_TIMER])
            ip_put ("timer", " %s", br_timer (tb[MDBA_ROUTER_PATTR_TIMER], "4"));
        if (tb[MDBA_ROUTER_PATTR_TYPE]) {
            unsigned kind = (unsigned) ip_value (tb[MDBA_ROUTER_PATTR_TYPE]);
            ip_put ("type", " %s", kind < 4 ? kinds[kind] : ip_text ("%u", kind));
        }
    }
    ip_close ();
}

static void
br_show_routers (const struct rtattr *router, unsigned index)
{
    int n = (int) ip_size (router);
    if (!n)
        return;
    ip_open (ip_device (index), '[');
    if (!ip.stats)
        ip_only ("router ports on %s: ", ip_device (index));
    for (struct rtattr *a = RTA_DATA (router); RTA_OK (a, n); a = RTA_NEXT (a, n)) {
        if (ip.stats)
            ip_only ("router ports on %s: ", ip_device (index));
        br_show_router_port (a, ip.stats ? "%s" : "%s ");
        if (ip.stats)
            ip_line ();
    }
    if (!ip.stats)
        ip_line ();
    ip_close ();
}

static int
br_mdb_show (void)
{
    struct br_filter f = br_read_filter (1, 0);
    struct ip_request r;
    struct ip_answer all;
    struct br_port_msg *p = ip_request_of (&r, RTM_GETMDB, NLM_F_DUMP, sizeof *p);
    p->family = AF_BRIDGE;
    if (ip_ask (&r, &all, 0) < 0)
        br_fail ("Dump terminated");
    ip_begin ();
    ip_open (NULL, '{');
    for (int routers = 0; routers < 2; routers++) {
        ip_open (routers ? "router" : "mdb", routers ? '{' : '[');
        for (struct ip_message *a = all.first; a; a = a->next) {
            ip_attrs tb[MDBA_MAX + 1];
            p = a->h.nlmsg_type == RTM_GETMDB || a->h.nlmsg_type == RTM_NEWMDB ? ip_message_attrs (&a->h, sizeof *p, tb, MDBA_MAX) : NULL;
            if (!p || (f.index && p->ifindex != f.index))
                continue;
            if (!routers)
                br_show_groups (tb[MDBA_MDB], p->ifindex, f.vid, 0);
            else if (ip.details)
                br_show_routers (tb[MDBA_ROUTER], p->ifindex);
        }
        ip_close ();
    }
    ip_close ();
    ip_end ();
    return 0;
}

/* The words of add, del, replace, get and flush; they are read when all are
   there, in the order that the messages have. */
struct br_group {
    const char *device, *port, *group, *source, *mode, *sources, *proto, *to, *to_port, *vni, *source_vni, *via;
    int vid, state, state_given;
};

enum br_verb { BR_CHANGE = 1, BR_GET = 2, BR_FLUSH = 4 };

static int
br_group_words (struct br_group *g, enum br_verb verb)
{
    const struct { const char *name; int verbs; const char **word; } words[] = {
        { "dev", 7, &g->device }, { "grp", BR_CHANGE | BR_GET, &g->group }, { "port", BR_CHANGE | BR_FLUSH, &g->port },
        { "src", BR_CHANGE | BR_GET, &g->source }, { "filter_mode", BR_CHANGE, &g->mode }, { "source_list", BR_CHANGE, &g->sources },
        { "proto", BR_CHANGE | BR_FLUSH, &g->proto }, { "dst", BR_CHANGE | BR_FLUSH, &g->to }, { "dst_port", BR_CHANGE | BR_FLUSH, &g->to_port },
        { "vni", BR_CHANGE | BR_FLUSH, &g->vni }, { "src_vni", 7, &g->source_vni }, { "via", BR_CHANGE, &g->via } };
    memset (g, 0, sizeof *g);
    while (ip.w) {
        const char *word = ip_need ();
        size_t k = 0;
        while (k < sizeof words / sizeof *words && !(words[k].verbs & verb && ip_same (word, words[k].name)))
            k++;
        if (k < sizeof words / sizeof *words)
            *words[k].word = ip_need ();
        else if (ip_same (word, "vid"))
            g->vid = br_loose (ip_need ());
        else if (verb != BR_GET && ip_same (word, "permanent"))
            g->state = MDB_PERMANENT, g->state_given = 1;
        else if (ip_same (word, verb == BR_CHANGE ? "temp" : "nopermanent"))
            g->state = MDB_TEMPORARY, g->state_given = 1;
        else if (ip_is (word, "help"))
            return -2;
    }
    return 0;
}

/* An address of IP in full; its size, or 0. */
static size_t
br_full_address (const char *word, void *b)
{
    return inet_pton (AF_INET, word, b) == 1 ? 4 : inet_pton (AF_INET6, word, b) == 1 ? 16 : 0;
}

/* The address of a group in E: of IP, or of six bytes. */
static void
br_group_address (struct br_mdb_entry *e, const char *word)
{
    uint8_t b[16] = { 0 };
    size_t size = br_full_address (word, b);
    if (size) {
        e->addr.proto = htons (size == 4 ? ETH_P_IP : ETH_P_IPV6);
        memcpy (&e->addr.u, b, size);
        return;
    }
    if (ip_same (word, "any") || ip_same (word, "default") || ip_same (word, "all") || (strchr (word, '.') && !strchr (word, ':')))
        br_fail ("Invalid address \"%s\"", word);
    char *copy = ip_copy (word), *part = copy;
    int n = 0;
    for (; part && n < 6; n++) {
        char *end = strchr (part, ':'), *stop;
        if (end)
            *end++ = '\0';
        unsigned long v = strtoul (part, &stop, 16);
        if (!*part || *stop || v > 255) {
            fflush (stdout);
            fprintf (stderr, "\"%s\" is invalid lladdr.\n", part);
            br_fail ("Invalid address \"%s\"", word);
        }
        b[n] = (uint8_t) v;
        part = end;
    }
    if (n != 6 || part)
        br_fail ("Invalid address \"%s\"", word);
    memcpy (e->addr.u.mac_addr, b, 6);
}

/* Add the number WORD, if there is one, as the attribute TYPE of SIZE bytes. */
static void
br_add_group_number (struct ip_request *r, int type, int size, const char *word, const char *what)
{
    unsigned long long v;
    if (!word)
        return;
    if (ip_number (word, size == 2 ? UINT16_MAX : UINT32_MAX, &v) < 0)
        br_fail ("Invalid %s \"%s\"", what, word);
    if (size == 2)
        ip_add_u16 (r, type, (uint16_t) v);
    else
        ip_add_u32 (r, type, (uint32_t) v);
}

static void
br_add_group_address (struct ip_request *r, int type, const char *word, const char *what)
{
    uint8_t b[16];
    if (!word)
        return;
    size_t size = br_full_address (word, b);
    if (!size)
        br_fail ("Invalid %s \"%s\"%s", what, word, type == MDBE_SRCATTR_ADDRESS && !strcmp (what, "source entry") ? " in source list" : "");
    ip_add (r, type, b, size);
}

/* What G has besides the entry, under the attribute TYPE. */
static void
br_add_group (struct ip_request *r, int type, const struct br_group *g, enum br_verb verb)
{
    unsigned number;
    size_t before = r->h.nlmsg_len;
    struct rtattr *nest = ip_nest (r, type | NLA_F_NESTED);
    size_t empty = r->h.nlmsg_len;
    br_add_group_address (r, MDBE_ATTR_SOURCE, g->source, "source address");
    if (g->mode) {
        if (strcmp (g->mode, "include") && strcmp (g->mode, "exclude"))
            br_fail ("Invalid filter mode \"%s\"", g->mode);
        ip_add_u8 (r, MDBE_ATTR_GROUP_MODE, *g->mode == 'i');
    }
    if (g->sources) {
        struct rtattr *list = ip_nest (r, MDBE_ATTR_SRC_LIST | NLA_F_NESTED);
        for (char *one = ip_copy (g->sources), *next; one; one = next) {
            if ((next = strchr (one, ',')))
                *next++ = '\0';
            struct rtattr *entry = ip_nest (r, MDBE_SRC_LIST_ENTRY | NLA_F_NESTED);
            br_add_group_address (r, MDBE_SRCATTR_ADDRESS, one, "source entry");
            ip_nest_end (r, entry);
        }
        ip_nest_end (r, list);
    }
    if (g->proto) {
        if (ip_name_number (IP_OF_PROTOCOLS, g->proto, UINT8_MAX, &number) < 0)
            br_fail ("Invalid protocol value \"%s\"", g->proto);
        ip_add_u8 (r, MDBE_ATTR_RTPROT, (uint8_t) number);
    }
    br_add_group_address (r, MDBE_ATTR_DST, g->to, "underlay destination address");
    br_add_group_number (r, MDBE_ATTR_DST_PORT, 2, g->to_port, "destination port");
    br_add_group_number (r, MDBE_ATTR_VNI, 4, g->vni, "destination VNI");
    br_add_group_number (r, MDBE_ATTR_SRC_VNI, 4, g->source_vni, "source VNI");
    if (g->via)
        ip_add_u32 (r, MDBE_ATTR_IFINDEX, br_device (g->via, ""));
    if (verb == BR_FLUSH && g->state_given)
        ip_add_u8 (r, MDBE_ATTR_STATE_MASK, MDB_PERMANENT);
    ip_nest_end (r, nest);
    if (r->h.nlmsg_len == empty)
        r->h.nlmsg_len = (uint32_t) before;
}

/* The whole request of VERB; -2 when the words ask for help. */
static int
br_group_request (struct ip_request *r, int type, int flags, enum br_verb verb)
{
    struct br_group g;
    struct br_mdb_entry e = { 0 };
    if (br_group_words (&g, verb) < 0)
        return -2;
    if (!g.device || (verb != BR_FLUSH && !g.group) || (verb == BR_CHANGE && !g.port))
        br_fail (verb == BR_CHANGE ? "Device, group address and port name are required arguments."
                 : verb == BR_GET ? "Device and group address are required arguments." : "Device is a required argument.");
    struct br_port_msg *p = ip_request_of (r, type, flags, sizeof *p);
    p->family = AF_BRIDGE;
    p->ifindex = br_device (g.device, "");
    if (g.port)
        e.ifindex = br_device (g.port, "");
    if (g.group)
        br_group_address (&e, g.group);
    e.vid = (uint16_t) g.vid;
    e.state = (uint8_t) g.state;
    ip_add (r, verb == BR_GET ? MDBA_GET_ENTRY : MDBA_SET_ENTRY, &e, sizeof e);
    br_add_group (r, verb == BR_GET ? MDBA_GET_ENTRY_ATTRS : MDBA_SET_ENTRY_ATTRS, &g, verb);
    return 0;
}

static int
br_mdb_change (int type, int flags, enum br_verb verb)
{
    struct ip_request r;
    return br_group_request (&r, type, flags, verb) < 0 ? -2 : br_send (&r);
}

static int
br_mdb_get (void)
{
    struct ip_request r;
    struct ip_answer got;
    if (br_group_request (&r, RTM_GETMDB, 0, BR_GET) < 0)
        return -2;
    if (ip_ask (&r, &got, 0) < 0)
        return 254;
    ip_begin ();
    for (struct ip_message *a = got.first; a; a = a->next) {
        ip_attrs tb[MDBA_MAX + 1];
        struct br_port_msg *p = ip_message_attrs (&a->h, sizeof *p, tb, MDBA_MAX);
        if (p)
            br_show_groups (tb[MDBA_MDB], p->ifindex, 0, 0);
    }
    ip_end ();
    return 0;
}

static int
br_mdb (void)
{
    if (!ip.w)
        return br_mdb_show ();
    const char *word = ip_need ();
    if (ip_is (word, "add"))
        return br_mdb_change (RTM_NEWMDB, NLM_F_CREATE | NLM_F_EXCL, BR_CHANGE);
    if (ip_same (word, "replace"))
        return br_mdb_change (RTM_NEWMDB, NLM_F_CREATE | NLM_F_REPLACE, BR_CHANGE);
    if (ip_is (word, "delete"))
        return br_mdb_change (RTM_DELMDB, 0, BR_CHANGE);
    if (br_is_show (word))
        return br_mdb_show ();
    if (ip_same (word, "get"))
        return br_mdb_get ();
    if (ip_same (word, "flush"))
        return br_mdb_change (RTM_DELMDB, NLM_F_BULK, BR_FLUSH);
    if (ip_is (word, "help"))
        return -2;
    br_unknown (word);
}

/* ---- tables with the name of the device in the first column ---- */

/* Whether the device of the rows was named; the JSON of its rows is open. */
struct br_rows { unsigned index; int named; const char *list; };

static void
br_row (struct br_rows *t)
{
    if (!t->named) {
        ip_open (NULL, '{');
        ip_put_in (IP_CYAN, "ifname", "%-16s  ", ip_device (t->index));
        ip_open (t->list, '[');
        t->named = 1;
    } else
        ip_only ("%-16s  ", "");
    ip_open (NULL, '{');
}

static void
br_rows_end (struct br_rows *t)
{
    if (!t->named)
        return;
    ip_close ();
    ip_close ();
    t->named = 0;
}

/* "FIRST" or "FIRST-LAST" as text, both as numbers in JSON. */
static const char *
br_range (const char *key, unsigned first, unsigned last)
{
    ip_put_u (key, NULL, first);
    if (last <= first)
        return ip_text ("%u", first);
    ip_put_u (ip_text ("%sEnd", key), NULL, last);
    return ip_text ("%u-%u", first, last);
}

/* ---- vlan ---- */

static const char br_vlan_usage[] =
    "Usage: bridge vlan { add | del } vid VLAN_ID dev DEV [ tunnel_info id TUNNEL_ID ]\n"
    "              [ pvid ] [ untagged ] [ self ] [ master ]\n"
    "       bridge vlan set vid VLAN_ID dev DEV [ state STP_STATE ]\n"
    "              [ mcast_router MULTICAST_ROUTER ] [ mcast_max_groups MAX_GROUPS ]\n"
    "              [ neigh_suppress { on | off } ]\n"
    "       bridge vlan [ show | tunnelshow ] [ dev DEV ] [ vid VLAN_ID ]\n"
    "       bridge vlan global set vid VLAN_ID dev DEV [ OPTION NUMBER ]...\n"
    "       bridge vlan global [ show ] [ dev DEV ] [ vid VLAN_ID ]\n"
    "OPTION := mcast_snooping | mcast_querier | mcast_igmp_version | mcast_mld_version |\n"
    "       mcast_last_member_count | mcast_last_member_interval | mcast_startup_query_count |\n"
    "       mcast_startup_query_interval | mcast_membership_interval | mcast_querier_interval |\n"
    "       mcast_query_interval | mcast_query_response_interval | msti\n";

static void
br_show_vlan_flags (unsigned flags)
{
    if (!flags)
        return;
    ip_open ("flags", '[');
    if (flags & BRIDGE_VLAN_INFO_PVID)
        ip_put ("", " %s", "PVID");
    if (flags & BRIDGE_VLAN_INFO_UNTAGGED)
        ip_put ("", " %s", "Egress Untagged");
    ip_close ();
}

/* The VLANs of the ports as RTM_GETLINK gives them, or their tunnels. */
static int
br_vlan_plain (const struct br_filter *f, int tunnels)
{
    struct ip_request r;
    struct ip_answer all;
    struct ifinfomsg *i = ip_request_of (&r, RTM_GETLINK, NLM_F_DUMP, sizeof *i);
    i->ifi_family = AF_BRIDGE;
    ip_add_u32 (&r, IFLA_EXT_MASK, tunnels || br_ranges ? RTEXT_FILTER_BRVLAN_COMPRESSED : RTEXT_FILTER_BRVLAN);
    if (ip_ask (&r, &all, 0) < 0)
        br_fail ("Dump terminated");
    ip_begin ();
    ip_only (tunnels ? "%-16s  %-9s  tunnel-id\n" : "%-16s  %-9s\n", "port", "vlan-id");
    for (struct ip_message *m = all.first; m; m = m->next) {
        ip_attrs tb[IFLA_MAX + 1];
        i = m->h.nlmsg_type == RTM_NEWLINK ? ip_message_attrs (&m->h, sizeof *i, tb, IFLA_MAX) : NULL;
        if (!i || i->ifi_family != AF_BRIDGE || !tb[IFLA_AF_SPEC] || (f->index && (unsigned) i->ifi_index != f->index))
            continue;
        struct br_rows rows = { .index = (unsigned) i->ifi_index, .list = tunnels ? "tunnels" : "vlans" };
        int n = (int) ip_size (tb[IFLA_AF_SPEC]);
        unsigned first = 0, first_tunnel = 0;
        for (struct rtattr *a = RTA_DATA (tb[IFLA_AF_SPEC]); RTA_OK (a, n); a = RTA_NEXT (a, n)) {
            unsigned vid, flags, tunnel = 0;
            int type = a->rta_type & ~NLA_F_NESTED;
            if (tunnels) {
                ip_attrs t[IFLA_BRIDGE_VLAN_TUNNEL_MAX + 1];
                if (type != IFLA_BRIDGE_VLAN_TUNNEL_INFO)
                    continue;
                ip_nested (t, IFLA_BRIDGE_VLAN_TUNNEL_MAX, a);
                vid = (unsigned) ip_value (t[IFLA_BRIDGE_VLAN_TUNNEL_VID]);
                flags = (unsigned) ip_value (t[IFLA_BRIDGE_VLAN_TUNNEL_FLAGS]);
                tunnel = (unsigned) ip_value (t[IFLA_BRIDGE_VLAN_TUNNEL_ID]);
            } else {
                struct bridge_vlan_info v;
                if (type != IFLA_BRIDGE_VLAN_INFO || ip_size (a) < sizeof v)
                    continue;
                memcpy (&v, RTA_DATA (a), sizeof v);
                vid = v.vid;
                flags = v.flags;
            }
            if (flags & BRIDGE_VLAN_INFO_RANGE_BEGIN) {
                first = vid, first_tunnel = tunnel;
                continue;
            }
            int range = flags & BRIDGE_VLAN_INFO_RANGE_END;
            if (!range)
                first = vid, first_tunnel = tunnel;
            if (f->vid && ((int) vid < f->vid || (int) first > f->vid))
                continue;
            br_row (&rows);
            const char *text = br_range ("vlan", first, vid);
            if (tunnels) {
                ip_only ("%-9s  ", text);
                ip_only ("%s", br_range ("tunid", first_tunnel, tunnel));
            } else {
                ip_only ("%s", text);
                br_show_vlan_flags (flags);
            }
            ip_line ();
            ip_close ();
        }
        br_rows_end (&rows);
    }
    ip_end ();
    return 0;
}

/* The two lines of counters: bytes and packets that came and that went. */
static void
br_show_counters (const unsigned long long *n)
{
    ip_only ("%-16s    RX: ", "");
    ip_put_u ("rx_bytes", "%llu bytes", n[0]);
    ip_put_u ("rx_packets", " %llu packets", n[1]);
    ip_line ();
    ip_only ("%-16s    TX: ", "");
    ip_put_u ("tx_bytes", "%llu bytes", n[2]);
    ip_put_u ("tx_packets", " %llu packets", n[3]);
    ip_only ("\n");
}

/* The counters of the VLANs, of the bridges first and then of their ports. */
static int
br_vlan_counters (const struct br_filter *f)
{
    static const int kinds[] = { IFLA_STATS_LINK_XSTATS, IFLA_STATS_LINK_XSTATS_SLAVE };
    ip_begin ();
    ip_only ("%-16s  vlan-id\n", "port");
    for (int k = 0; k < 2; k++) {
        struct ip_request r;
        struct ip_answer all;
        struct if_stats_msg *i = ip_request_of (&r, RTM_GETSTATS, NLM_F_DUMP, sizeof *i);
        i->family = AF_BRIDGE;
        i->filter_mask = IFLA_STATS_FILTER_BIT (kinds[k]);
        if (ip_ask (&r, &all, 0) < 0)
            br_fail ("Dump terminated");
        for (struct ip_message *m = all.first; m; m = m->next) {
            ip_attrs tb[IFLA_STATS_MAX + 1], type[LINK_XSTATS_TYPE_MAX + 1];
            i = m->h.nlmsg_type == RTM_NEWSTATS ? ip_message_attrs (&m->h, sizeof *i, tb, IFLA_STATS_MAX) : NULL;
            if (!i || (f->index && i->ifindex != f->index))
                continue;
            ip_nested (type, LINK_XSTATS_TYPE_MAX, tb[kinds[k]]);
            const struct rtattr *list = type[LINK_XSTATS_TYPE_BRIDGE];
            struct br_rows rows = { .index = i->ifindex, .list = "vlans" };
            int n = (int) ip_size (list);
            for (struct rtattr *a = n ? RTA_DATA (list) : NULL; n && RTA_OK (a, n); a = RTA_NEXT (a, n)) {
                struct bridge_vlan_xstats v;
                if (a->rta_type != BRIDGE_XSTATS_VLAN || ip_size (a) < sizeof v)
                    continue;
                memcpy (&v, RTA_DATA (a), sizeof v);
                /* What a bridge only keeps for its ports is not its own. */
                if ((v.flags & BRIDGE_VLAN_INFO_MASTER && !(v.flags & BRIDGE_VLAN_INFO_BRENTRY)) || (f->vid && v.vid != f->vid))
                    continue;
                unsigned long long count[4] = { v.rx_bytes, v.rx_packets, v.tx_bytes, v.tx_packets };
                br_row (&rows);
                ip_only ("%u", v.vid);
                ip_put_u ("vid", NULL, v.vid);
                br_show_vlan_flags (v.flags);
                ip_line ();
                br_show_counters (count);
                ip_close ();
            }
            br_rows_end (&rows);
        }
    }
    ip_end ();
    return 0;
}

/* One VLAN or a range with its options, as RTM_GETVLAN has it. */
static void
br_show_vlan (struct br_rows *rows, const struct rtattr *a, int vid)
{
    ip_attrs tb[BRIDGE_VLANDB_ENTRY_MAX + 1], count[BRIDGE_VLANDB_STATS_MAX + 1];
    struct bridge_vlan_info v;
    ip_nested (tb, BRIDGE_VLANDB_ENTRY_MAX, a);
    if (ip_size (tb[BRIDGE_VLANDB_ENTRY_INFO]) < sizeof v)
        return;
    memcpy (&v, RTA_DATA (tb[BRIDGE_VLANDB_ENTRY_INFO]), sizeof v);
    unsigned last = tb[BRIDGE_VLANDB_ENTRY_RANGE] ? (unsigned) ip_value (tb[BRIDGE_VLANDB_ENTRY_RANGE]) : v.vid;
    if (vid && (v.vid > vid || (int) last < vid))
        return;
    br_row (rows);
    ip_only ("%s", br_range ("vlan", v.vid, last));
    br_show_vlan_flags (v.flags);
    ip_line ();
    ip_only ("%-16s    ", "");
    br_show_port_state (ip_value (tb[BRIDGE_VLANDB_ENTRY_STATE]));
    if (tb[BRIDGE_VLANDB_ENTRY_MCAST_ROUTER])
        ip_put_u ("mcast_router", "mcast_router %llu ", ip_value (tb[BRIDGE_VLANDB_ENTRY_MCAST_ROUTER]));
    if (tb[BRIDGE_VLANDB_ENTRY_MCAST_N_GROUPS])
        ip_put_u ("mcast_n_groups", "mcast_n_groups %llu ", ip_value (tb[BRIDGE_VLANDB_ENTRY_MCAST_N_GROUPS]));
    if (tb[BRIDGE_VLANDB_ENTRY_MCAST_MAX_GROUPS])
        ip_put_u ("mcast_max_groups", "mcast_max_groups %llu ", ip_value (tb[BRIDGE_VLANDB_ENTRY_MCAST_MAX_GROUPS]));
    if (tb[BRIDGE_VLANDB_ENTRY_NEIGH_SUPPRESS])
        ip_put_on ("neigh_suppress", "neigh_suppress", !!ip_value (tb[BRIDGE_VLANDB_ENTRY_NEIGH_SUPPRESS]));
    ip_line ();
    if (tb[BRIDGE_VLANDB_ENTRY_STATS]) {
        ip_nested (count, BRIDGE_VLANDB_STATS_MAX, tb[BRIDGE_VLANDB_ENTRY_STATS]);
        unsigned long long n[4] = { ip_value (count[BRIDGE_VLANDB_STATS_RX_BYTES]), ip_value (count[BRIDGE_VLANDB_STATS_RX_PACKETS]),
            ip_value (count[BRIDGE_VLANDB_STATS_TX_BYTES]), ip_value (count[BRIDGE_VLANDB_STATS_TX_PACKETS]) };
        br_show_counters (n);
    }
    ip_close ();
}

/* The options that a VLAN has for all of a bridge. */
static const struct br_global_item { int type, size; const char *name; } br_global_items[] = {
    { BRIDGE_VLANDB_GOPTS_MCAST_SNOOPING, 1, "mcast_snooping" }, { BRIDGE_VLANDB_GOPTS_MCAST_QUERIER, 1, "mcast_querier" },
    { BRIDGE_VLANDB_GOPTS_MCAST_IGMP_VERSION, 1, "mcast_igmp_version" }, { BRIDGE_VLANDB_GOPTS_MCAST_MLD_VERSION, 1, "mcast_mld_version" },
    { BRIDGE_VLANDB_GOPTS_MCAST_LAST_MEMBER_CNT, 4, "mcast_last_member_count" },
    { BRIDGE_VLANDB_GOPTS_MCAST_LAST_MEMBER_INTVL, 8, "mcast_last_member_interval" },
    { BRIDGE_VLANDB_GOPTS_MCAST_STARTUP_QUERY_CNT, 4, "mcast_startup_query_count" },
    { BRIDGE_VLANDB_GOPTS_MCAST_STARTUP_QUERY_INTVL, 8, "mcast_startup_query_interval" },
    { BRIDGE_VLANDB_GOPTS_MCAST_MEMBERSHIP_INTVL, 8, "mcast_membership_interval" },
    { BRIDGE_VLANDB_GOPTS_MCAST_QUERIER_INTVL, 8, "mcast_querier_interval" },
    { BRIDGE_VLANDB_GOPTS_MCAST_QUERY_INTVL, 8, "mcast_query_interval" },
    { BRIDGE_VLANDB_GOPTS_MCAST_QUERY_RESPONSE_INTVL, 8, "mcast_query_response_interval" }, { BRIDGE_VLANDB_GOPTS_MSTI, 2, "msti" } };

enum { BR_GLOBAL_ITEMS = sizeof br_global_items / sizeof *br_global_items };

static void
br_show_global (struct br_rows *rows, const struct rtattr *a, int vid)
{
    ip_attrs tb[BRIDGE_VLANDB_GOPTS_MAX + 1];
    ip_nested (tb, BRIDGE_VLANDB_GOPTS_MAX, a);
    if (!tb[BRIDGE_VLANDB_GOPTS_ID])
        return;
    unsigned first = (unsigned) ip_value (tb[BRIDGE_VLANDB_GOPTS_ID]);
    unsigned last = tb[BRIDGE_VLANDB_GOPTS_RANGE] ? (unsigned) ip_value (tb[BRIDGE_VLANDB_GOPTS_RANGE]) : first;
    if (vid && ((int) first > vid || (int) last < vid))
        return;
    br_row (rows);
    ip_only ("%s", br_range ("vlan", first, last));
    ip_line ();
    ip_only ("%-16s    ", "");
    for (int i = 0; i < BR_GLOBAL_ITEMS; i++)
        if (tb[br_global_items[i].type]) {
            ip_only ("%s ", br_global_items[i].name);
            ip_put_u (br_global_items[i].name, "%llu ", ip_value (tb[br_global_items[i].type]));
        }
    ip_line ();
    if (tb[BRIDGE_VLANDB_GOPTS_MCAST_ROUTER_PORTS]) {
        int n = (int) ip_size (tb[BRIDGE_VLANDB_GOPTS_MCAST_ROUTER_PORTS]);
        ip_only ("%-16s    router ports: ", "");
        ip_open ("router_ports", '[');
        for (struct rtattr *l = RTA_DATA (tb[BRIDGE_VLANDB_GOPTS_MCAST_ROUTER_PORTS]); RTA_OK (l, n); l = RTA_NEXT (l, n)) {
            int m = (int) RTA_PAYLOAD (l);
            for (struct rtattr *p = RTA_DATA (l); RTA_OK (p, m); p = RTA_NEXT (p, m))
                br_show_router_port (p, "%s ");
        }
        ip_close ();
        ip_line ();
    }
    ip_close ();
}

/* All VLANs in the message H. */
static void
br_show_vlans (const struct nlmsghdr *h, const struct br_filter *f)
{
    const struct br_vlan_msg *v = NLMSG_DATA (h);
    if (h->nlmsg_len < NLMSG_LENGTH (sizeof *v) || (f->index && v->ifindex != f->index))
        return;
    struct br_rows rows = { .index = v->ifindex, .list = "vlans" };
    int n = (int) (h->nlmsg_len - NLMSG_LENGTH (sizeof *v));
    for (struct rtattr *a = (struct rtattr *) ((char *) v + NLMSG_ALIGN (sizeof *v)); RTA_OK (a, n); a = RTA_NEXT (a, n))
        if ((a->rta_type & ~NLA_F_NESTED) == BRIDGE_VLANDB_ENTRY)
            br_show_vlan (&rows, a, f->vid);
        else if ((a->rta_type & ~NLA_F_NESTED) == BRIDGE_VLANDB_GLOBAL_OPTIONS)
            br_show_global (&rows, a, f->vid);
    br_rows_end (&rows);
}

static int
br_vlan_show (char what)
{
    struct br_filter f = br_read_filter (1, 0);
    if (what == 't' || (what == 'v' && !ip.details))
        return ip.stats ? br_vlan_counters (&f) : br_vlan_plain (&f, what == 't');

    struct ip_request r;
    struct ip_answer all;
    struct br_vlan_msg *v = ip_request_of (&r, RTM_GETVLAN, NLM_F_DUMP, sizeof *v);
    unsigned flags = what == 'g' ? BRIDGE_VLANDB_DUMPF_GLOBAL : ip.stats ? BRIDGE_VLANDB_DUMPF_STATS : 0;
    v->family = AF_BRIDGE;
    if (flags)
        ip_add_u32 (&r, BRIDGE_VLANDB_DUMP_FLAGS, flags);
    if (ip_ask (&r, &all, 0) < 0)
        br_fail ("Dump terminated");
    ip_begin ();
    ip_only ("%-16s  vlan-id  \n", "port");
    for (struct ip_message *m = all.first; m; m = m->next)
        if (m->h.nlmsg_type == RTM_NEWVLAN)
            br_show_vlans (&m->h, &f);
    ip_end ();
    return 0;
}

/* A VLAN or a range of them. LAST is -1 for one alone. */
struct br_vlans { int first, last; };

static struct br_vlans
br_read_vlans (const char *word)
{
    struct br_vlans v = { .last = -1 };
    const char *dash = strchr (word, '-');
    v.first = (short) br_loose (dash == word ? "" : word);
    if (dash) {
        v.last = (short) br_loose (dash + 1);
        if (v.first >= v.last || v.last >= 4096 || v.first < 0)
            br_fail ("Invalid VLAN range \"%hu-%hu\"", (unsigned short) v.first, (unsigned short) v.last);
    } else if (v.first >= 4096 || v.first < 0)
        br_fail ("Invalid VLAN ID \"%hu\"", (unsigned short) v.first);
    return v;
}

static void
br_add_vlan (struct ip_request *r, unsigned flags, int vid)
{
    struct bridge_vlan_info v = { .flags = (uint16_t) flags, .vid = (uint16_t) vid };
    ip_add (r, IFLA_BRIDGE_VLAN_INFO, &v, sizeof v);
}

static void
br_add_tunnel (struct ip_request *r, unsigned flags, int vid, unsigned tunnel)
{
    struct rtattr *nest = ip_nest (r, IFLA_BRIDGE_VLAN_TUNNEL_INFO | NLA_F_NESTED);
    ip_add_u32 (r, IFLA_BRIDGE_VLAN_TUNNEL_ID, tunnel);
    ip_add_u16 (r, IFLA_BRIDGE_VLAN_TUNNEL_VID, (uint16_t) vid);
    ip_add_u16 (r, IFLA_BRIDGE_VLAN_TUNNEL_FLAGS, (uint16_t) flags);
    ip_nest_end (r, nest);
}

static int
br_vlan_change (int type)
{
    const char *device = NULL, *vid = NULL;
    unsigned flags = 0, side = 0;
    unsigned long long tunnel = 0, last_tunnel = 0;
    int tunnels = 0;
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "dev"))
            device = ip_need ();
        else if (ip_same (word, "vid"))
            vid = ip_need ();
        else if (ip_same (word, "self"))
            side |= BRIDGE_FLAGS_SELF;
        else if (ip_same (word, "master"))
            side |= BRIDGE_FLAGS_MASTER;
        else if (ip_same (word, "pvid"))
            flags |= BRIDGE_VLAN_INFO_PVID;
        else if (ip_same (word, "untagged"))
            flags |= BRIDGE_VLAN_INFO_UNTAGGED;
        else if (ip_same (word, "tunnel_info")) {
            const char *next = ip_need ();
            if (!ip_same (next, "id"))
                ip_bad (next, "tunnel id expected");
            char *id = ip_copy (ip_need ()), *dash = strchr (id, '-');
            if (dash)
                *dash++ = '\0';
            if (ip_number (id, BR_VNI_MOST, &tunnel) < 0 || (dash && ip_number (dash, BR_VNI_MOST, &last_tunnel) < 0))
                ip_bad (id, "invalid tun id");
            if (!dash)
                last_tunnel = tunnel;
            tunnels = 1;
        } else if (ip_is (word, "help"))
            ip_need ();
    }
    if (!device || !vid)
        br_fail ("Device and VLAN ID are required arguments.");

    struct ip_request r;
    struct ifinfomsg *i = ip_request_of (&r, type, 0, sizeof *i);
    i->ifi_family = AF_BRIDGE;
    i->ifi_index = (int) br_device (device, "bridge ");
    struct br_vlans v = br_read_vlans (vid);
    if (v.last >= 0 && flags & BRIDGE_VLAN_INFO_PVID)
        br_fail ("pvid cannot be configured for a vlan range");
    struct rtattr *nest = ip_nest (&r, IFLA_AF_SPEC);
    if (side)
        ip_add_u16 (&r, IFLA_BRIDGE_FLAGS, (uint16_t) side);
    if (v.last < 0) {
        if (tunnels)
            br_add_tunnel (&r, 0, v.first, (unsigned) tunnel);
        else
            br_add_vlan (&r, flags, v.first);
    } else {
        if (tunnels) {
            br_add_tunnel (&r, BRIDGE_VLAN_INFO_RANGE_BEGIN, v.first, (unsigned) tunnel);
            br_add_tunnel (&r, BRIDGE_VLAN_INFO_RANGE_END, v.last, (unsigned) last_tunnel);
        } else {
            br_add_vlan (&r, flags | BRIDGE_VLAN_INFO_RANGE_BEGIN, v.first);
            br_add_vlan (&r, flags | BRIDGE_VLAN_INFO_RANGE_END, v.last);
        }
    }
    ip_nest_end (&r, nest);
    return br_send (&r);
}

static int
br_vlan_set (int global)
{
    struct ip_request r, more;
    const char *device = NULL;
    struct br_vlans v = { .first = -1, .last = -1 };
    struct br_vlan_msg *m = ip_request_of (&r, RTM_NEWVLAN, 0, sizeof *m);
    m->family = AF_BRIDGE;
    /* The options are put together apart, as they come after the VLAN. */
    ip_request_of (&more, 0, 0, 0);
    while (ip.w) {
        const char *word = ip_need ();
        int k = global ? 0 : BR_GLOBAL_ITEMS;
        while (k < BR_GLOBAL_ITEMS && !ip_same (word, br_global_items[k].name))
            k++;
        if (ip_same (word, "dev")) {
            device = ip_need ();
            m->ifindex = ip_index (device);
            if (!m->ifindex)
                br_fail ("Cannot find network device \"%s\"", device);
        } else if (ip_same (word, "vid"))
            v = br_read_vlans (ip_need ());
        else if (k < BR_GLOBAL_ITEMS) {
            const struct br_global_item *item = &br_global_items[k];
            const char *why = ip_text ("invalid %s", item->name);
            if (item->size == 8) {
                unsigned long long value = br_need_long (why);
                ip_add (&more, item->type, &value, sizeof value);
            } else if (item->size == 4)
                ip_add_u32 (&more, item->type, br_need_number (why, UINT32_MAX, 0));
            else if (item->size == 2)
                ip_add_u16 (&more, item->type, (uint16_t) br_need_number (why, UINT16_MAX, 0));
            else
                ip_add_u8 (&more, item->type, (uint8_t) br_need_number (why, UINT8_MAX, 0));
        } else if (!global && ip_same (word, "state")) {
            int state = br_port_state (ip_need ());
            if (state < 0)
                br_fail ("Error: invalid STP state");
            ip_add_u8 (&more, BRIDGE_VLANDB_ENTRY_STATE, (uint8_t) state);
        } else if (!global && ip_same (word, "mcast_router"))
            ip_add_u8 (&more, BRIDGE_VLANDB_ENTRY_MCAST_ROUTER, (uint8_t) br_need_number ("invalid mcast_router", UINT8_MAX, 0));
        else if (!global && ip_same (word, "mcast_max_groups"))
            ip_add_u32 (&more, BRIDGE_VLANDB_ENTRY_MCAST_MAX_GROUPS, br_need_number ("invalid mcast_max_groups", UINT32_MAX, 0));
        else if (!global && ip_same (word, "neigh_suppress"))
            ip_add_u8 (&more, BRIDGE_VLANDB_ENTRY_NEIGH_SUPPRESS, (uint8_t) ip_off_on (word, 234));
        else if (ip_is (word, "help"))
            ip_need ();
    }
    if (!device || v.first < 0)
        br_fail ("Device and VLAN ID are required arguments.");
    struct rtattr *nest = ip_nest (&r, (global ? BRIDGE_VLANDB_GLOBAL_OPTIONS : BRIDGE_VLANDB_ENTRY) | NLA_F_NESTED);
    if (global) {
        ip_add_u16 (&r, BRIDGE_VLANDB_GOPTS_ID, (uint16_t) v.first);
        if (v.last >= 0)
            ip_add_u16 (&r, BRIDGE_VLANDB_GOPTS_RANGE, (uint16_t) v.last);
    } else {
        struct bridge_vlan_info info = { .flags = BRIDGE_VLAN_INFO_ONLY_OPTS, .vid = (uint16_t) v.first };
        ip_add (&r, BRIDGE_VLANDB_ENTRY_INFO, &info, sizeof info);
        if (v.last >= 0)
            ip_add_u16 (&r, BRIDGE_VLANDB_ENTRY_RANGE, (uint16_t) v.last);
    }
    int n = (int) (more.h.nlmsg_len - NLMSG_LENGTH (0));
    for (struct rtattr *a = (struct rtattr *) NLMSG_DATA (&more.h); RTA_OK (a, n); a = RTA_NEXT (a, n))
        ip_add (&r, a->rta_type, RTA_DATA (a), RTA_PAYLOAD (a));
    ip_nest_end (&r, nest);
    return br_send (&r);
}

static int
br_vlan (void)
{
    if (!ip.w)
        return br_vlan_show ('v');
    const char *word = ip_need ();
    if (ip_is (word, "add"))
        return br_vlan_change (RTM_SETLINK);
    if (ip_is (word, "delete"))
        return br_vlan_change (RTM_DELLINK);
    if (br_is_show (word))
        return br_vlan_show ('v');
    if (ip_is (word, "tunnelshow"))
        return br_vlan_show ('t');
    if (ip_is (word, "set"))
        return br_vlan_set (0);
    if (ip_same (word, "global")) {
        if (!ip.w)
            return br_vlan_show ('g');
        word = ip_need ();
        if (ip_same (word, "show") || ip_same (word, "lst") || ip_same (word, "list"))
            return br_vlan_show ('g');
        if (ip_same (word, "set"))
            return br_vlan_set (1);
        return -2;
    }
    if (ip_is (word, "help"))
        return -2;
    br_unknown (word);
}

/* ---- vni ---- */

static const char br_vni_usage[] =
    "Usage: bridge vni { add | del } vni VNI [ { group | remote } IP_ADDRESS ] dev DEV\n"
    "       bridge vni [ show ] [ dev DEV ]\n"
    "VNI := a number, or two with a dash for a range\n";

static void
br_show_vni (struct br_rows *rows, const struct rtattr *a)
{
    static const struct { const char *label, *text; } counts[] = { { "RX", "bytes" }, { 0, "pkts" }, { 0, "drops" }, { 0, "errors" },
        { "TX", "bytes" }, { 0, "pkts" }, { 0, "drops" }, { 0, "errors" } };
    ip_attrs tb[VXLAN_VNIFILTER_ENTRY_MAX + 1], count[VNIFILTER_ENTRY_STATS_MAX + 1];
    ip_nested (tb, VXLAN_VNIFILTER_ENTRY_MAX, a);
    if (!tb[VXLAN_VNIFILTER_ENTRY_START])
        return;
    unsigned first = (unsigned) ip_value (tb[VXLAN_VNIFILTER_ENTRY_START]);
    unsigned last = tb[VXLAN_VNIFILTER_ENTRY_END] ? (unsigned) ip_value (tb[VXLAN_VNIFILTER_ENTRY_END]) : first;
    br_row (rows);
    ip_only ("%-19s", br_range ("vni", first, last));
    const struct rtattr *to = tb[VXLAN_VNIFILTER_ENTRY_GROUP] ? tb[VXLAN_VNIFILTER_ENTRY_GROUP] : tb[VXLAN_VNIFILTER_ENTRY_GROUP6];
    int family = br_family_of (ip_size (to));
    if (family) {
        uint8_t zero[16] = { 0 };
        const uint8_t *b = RTA_DATA (to);
        if (memcmp (b, zero, ip_size (to)))
            ip_put ((family == AF_INET ? (b[0] & 0xf0) == 0xe0 : b[0] == 0xff) ? "group" : "remote", "%s", ip_address_of (family, to));
    }
    ip_line ();
    if (tb[VXLAN_VNIFILTER_ENTRY_STATS]) {
        static const int types[] = { VNIFILTER_ENTRY_STATS_RX_BYTES, VNIFILTER_ENTRY_STATS_RX_PKTS, VNIFILTER_ENTRY_STATS_RX_DROPS,
            VNIFILTER_ENTRY_STATS_RX_ERRORS, VNIFILTER_ENTRY_STATS_TX_BYTES, VNIFILTER_ENTRY_STATS_TX_PKTS, VNIFILTER_ENTRY_STATS_TX_DROPS,
            VNIFILTER_ENTRY_STATS_TX_ERRORS };
        ip_nested (count, VNIFILTER_ENTRY_STATS_MAX, tb[VXLAN_VNIFILTER_ENTRY_STATS]);
        ip_open ("stats", '{');
        for (int i = 0; i < 8; i++) {
            if (counts[i].label)
                ip_only ("%-16s    %s: ", "", counts[i].label);
            ip_only ("%s ", counts[i].text);
            ip_put_u (ip_text ("%s_%s", i < 4 ? "rx" : "tx", counts[i].text), "%llu ", ip_value (count[types[i]]));
            if (i % 4 == 3)
                ip_line ();
        }
        ip_close ();
    }
    ip_close ();
}

static void
br_show_vnis (const struct nlmsghdr *h, unsigned index)
{
    const struct tunnel_msg *t = NLMSG_DATA (h);
    if (h->nlmsg_len < NLMSG_LENGTH (sizeof *t) || (index && t->ifindex != index))
        return;
    struct br_rows rows = { .index = t->ifindex, .list = "vnis" };
    int n = (int) (h->nlmsg_len - NLMSG_LENGTH (sizeof *t));
    for (struct rtattr *a = (struct rtattr *) ((char *) t + NLMSG_ALIGN (sizeof *t)); RTA_OK (a, n); a = RTA_NEXT (a, n))
        if ((a->rta_type & ~NLA_F_NESTED) == VXLAN_VNIFILTER_ENTRY)
            br_show_vni (&rows, a);
    br_rows_end (&rows);
}

static int
br_vni_show (void)
{
    struct br_filter f = br_read_filter (0, 0);
    struct ip_request r;
    struct ip_answer all;
    struct tunnel_msg *t = ip_request_of (&r, RTM_GETTUNNEL, NLM_F_DUMP, sizeof *t);
    t->family = AF_BRIDGE;
    t->ifindex = f.index;
    if (ip.stats)
        t->flags = TUNNEL_MSG_FLAG_STATS;
    ip_begin ();
    ip_only ("%-16s  %-15s    group/remote\n", "dev", "vni");
    if (ip_ask (&r, &all, 0) < 0)
        ip_fail ((ip.hard = 1), "Dump ternminated");
    for (struct ip_message *m = all.first; m; m = m->next)
        if (m->h.nlmsg_type == RTM_NEWTUNNEL)
            br_show_vnis (&m->h, f.index);
    ip_end ();
    return 0;
}

static int
br_vni_change (int type, int flags)
{
    const char *device = NULL, *vni = NULL;
    struct ip_prefix to = { .family = 0 };
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "dev"))
            device = ip_need ();
        else if (ip_same (word, "vni")) {
            const char *text = ip_need ();
            if (vni)
                ip_second ("vni", text);
            vni = text;
        } else if (ip_same (word, "group") || ip_same (word, "remote")) {
            const char *text = ip_need ();
            if (to.family)
                ip_second ("destination", text);
            to = ip_need_address (text, 0);
            if (ip_same (word, "group") && (to.family == AF_INET ? (to.b[0] & 0xf0) != 0xe0 : to.b[0] != 0xff))
                ip_bad (text, "invalid group address");
        } else if (ip_same (word, "help"))
            return -2;
    }
    if (!device || !vni)
        br_fail ("Device and VNI ID are required arguments.");
    struct ip_request r;
    struct tunnel_msg *t = ip_request_of (&r, type, flags, sizeof *t);
    t->family = AF_BRIDGE;
    t->ifindex = br_device (device, "vxlan ");
    const char *dash = strchr (vni, '-');
    unsigned first = (unsigned) br_loose (dash == vni ? "" : vni), last = dash ? (unsigned) br_loose (dash + 1) : 0;
    /* The kernel goes through a range one by one and has no limit of its own. */
    if (first > 1 << 24 || last > 1 << 24)
        ip_bad (vni, "invalid VNI");
    struct rtattr *nest = ip_nest (&r, VXLAN_VNIFILTER_ENTRY | NLA_F_NESTED);
    if (first)
        ip_add_u32 (&r, VXLAN_VNIFILTER_ENTRY_START, first);
    if (last)
        ip_add_u32 (&r, VXLAN_VNIFILTER_ENTRY_END, last);
    if (to.family)
        ip_add (&r, to.family == AF_INET ? VXLAN_VNIFILTER_ENTRY_GROUP : VXLAN_VNIFILTER_ENTRY_GROUP6, to.b, br_length (&to));
    ip_nest_end (&r, nest);
    return br_send (&r);
}

static int
br_vni (void)
{
    if (!ip.w)
        return br_vni_show ();
    const char *word = ip_need ();
    if (ip_same (word, "add"))
        return br_vni_change (RTM_NEWTUNNEL, NLM_F_CREATE | NLM_F_EXCL);
    if (ip_same (word, "del") || ip_same (word, "delete"))
        return br_vni_change (RTM_DELTUNNEL, 0);
    if (ip_same (word, "show") || ip_same (word, "lst") || ip_same (word, "list"))
        return br_vni_show ();
    if (ip_same (word, "help"))
        return -2;
    br_unknown (word);
}

/* ---- mst ---- */

static const char br_mst_usage[] =
    "Usage: bridge mst set dev DEV msti MSTI state STATE\n"
    "       bridge mst [ show ] [ dev DEV ]\n";

static int
br_mst_show (void)
{
    struct br_filter f = br_read_filter (0, 0);
    struct ip_request r;
    struct ip_answer all;
    int shown = 0, without = 0;
    struct ifinfomsg *i = ip_request_of (&r, RTM_GETLINK, NLM_F_DUMP, sizeof *i);
    i->ifi_family = AF_BRIDGE;
    ip_add_u32 (&r, IFLA_EXT_MASK, RTEXT_FILTER_MST);
    if (ip_ask (&r, &all, 0) < 0)
        br_fail ("Dump terminated");
    ip_begin ();
    ip_only ("%-16s  %-9s\n", "port", "msti");
    for (struct ip_message *m = all.first; m; m = m->next) {
        ip_attrs tb[IFLA_MAX + 1], spec[IFLA_BRIDGE_MAX + 1];
        i = m->h.nlmsg_type == RTM_NEWLINK ? ip_message_attrs (&m->h, sizeof *i, tb, IFLA_MAX) : NULL;
        if (!i || i->ifi_family != AF_BRIDGE)
            continue;
        without |= !tb[IFLA_AF_SPEC];
        if (f.index && (unsigned) i->ifi_index != f.index)
            continue;
        ip_nested (spec, IFLA_BRIDGE_MAX, tb[IFLA_AF_SPEC]);
        struct br_rows rows = { .index = (unsigned) i->ifi_index, .list = "mst" };
        int n = (int) ip_size (spec[IFLA_BRIDGE_MST]);
        for (struct rtattr *a = n ? RTA_DATA (spec[IFLA_BRIDGE_MST]) : NULL; n && RTA_OK (a, n); a = RTA_NEXT (a, n)) {
            ip_attrs e[IFLA_BRIDGE_MST_ENTRY_MAX + 1];
            ip_nested (e, IFLA_BRIDGE_MST_ENTRY_MAX, a);
            if (!e[IFLA_BRIDGE_MST_ENTRY_MSTI] || !e[IFLA_BRIDGE_MST_ENTRY_STATE])
                continue;
            br_row (&rows);
            ip_put_u ("msti", "%llu", ip_value (e[IFLA_BRIDGE_MST_ENTRY_MSTI]));
            ip_line ();
            ip_only ("%-16s    ", "");
            br_show_port_state (ip_value (e[IFLA_BRIDGE_MST_ENTRY_STATE]));
            ip_line ();
            ip_close ();
            shown = 1;
        }
        br_rows_end (&rows);
    }
    ip_end ();
    /* Debian's bridge gives up at the first port without them. */
    if (!shown && without)
        br_fail ("Dump terminated");
    return 0;
}

static int
br_mst_set (void)
{
    const char *device = NULL, *msti = NULL, *state = NULL;
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "dev"))
            device = ip_need ();
        else if (ip_same (word, "msti"))
            msti = ip_need ();
        else if (ip_same (word, "state"))
            state = ip_need ();
        else if (ip_is (word, "help"))
            return -2;
    }
    if (!device || !msti || !state)
        br_fail ("Device, MSTI and state are required arguments.");
    struct ip_request r;
    struct ifinfomsg *i = ip_request_of (&r, RTM_SETLINK, 0, sizeof *i);
    i->ifi_family = AF_BRIDGE;
    i->ifi_index = (int) br_device (device, "");
    char *end;
    long number = strtol (msti, &end, 10);
    if (!*msti || *end)
        br_fail ("Error: invalid MSTI");
    int to = br_port_state (state);
    if (to == BR_NO_STATE)
        br_fail ("Error: invalid STP port state");
    struct rtattr *spec = ip_nest (&r, IFLA_AF_SPEC), *mst = ip_nest (&r, IFLA_BRIDGE_MST | NLA_F_NESTED);
    struct rtattr *entry = ip_nest (&r, IFLA_BRIDGE_MST_ENTRY | NLA_F_NESTED);
    ip_add_u16 (&r, IFLA_BRIDGE_MST_ENTRY_MSTI, (uint16_t) number);
    ip_add_u8 (&r, IFLA_BRIDGE_MST_ENTRY_STATE, (uint8_t) to);
    ip_nest_end (&r, entry);
    ip_nest_end (&r, mst);
    ip_nest_end (&r, spec);
    return br_send (&r);
}

static int
br_mst (void)
{
    if (!ip.w)
        return br_mst_show ();
    const char *word = ip_need ();
    if (ip_is (word, "set"))
        return br_mst_set ();
    if (br_is_show (word))
        return br_mst_show ();
    if (ip_is (word, "help"))
        return -2;
    br_unknown (word);
}

/* ---- monitor ---- */

static const char br_monitor_usage[] =
    "Usage: bridge monitor [ link | fdb | mdb | vlan | vni | all ]\n";

static void
br_report (const struct nlmsghdr *h, int label)
{
    static const struct br_filter none;
    static const struct br_fdb_filter every;
    ip_attrs tb[256];
    void *m;
    int type = h->nlmsg_type, del = type == RTM_DELLINK || type == RTM_DELNEIGH || type == RTM_DELMDB || type == RTM_DELVLAN || type == RTM_DELTUNNEL;
    const char *name = NULL;
    switch (type) {
    case RTM_NEWLINK:
    case RTM_DELLINK:
        m = ip_message_attrs (h, sizeof (struct ifinfomsg), tb, 255);
        if (m && tb[IFLA_IFNAME])
            ip_see ((unsigned) ((struct ifinfomsg *) m)->ifi_index, ip_string (tb[IFLA_IFNAME]));
        name = "[LINK]";
        break;
    case RTM_NEWNEIGH:
    case RTM_DELNEIGH:
        m = ip_message_attrs (h, sizeof (struct ndmsg), tb, 255);
        if (m && !br_fdb_wanted (m, tb, &every))
            return;
        name = "[NEIGH]";
        break;
    case RTM_NEWMDB:
    case RTM_DELMDB:
        m = ip_message_attrs (h, sizeof (struct br_port_msg), tb, 255);
        name = "[MDB]";
        break;
    case RTM_NEWVLAN:
    case RTM_DELVLAN:
        m = ip_message_attrs (h, sizeof (struct br_vlan_msg), tb, 255);
        name = "[VLAN]";
        break;
    case RTM_NEWTUNNEL:
    case RTM_DELTUNNEL:
        m = ip_message_attrs (h, sizeof (struct tunnel_msg), tb, 255);
        name = "[TUNNEL]";
        break;
    default:
        return;
    }
    if (!m)
        return;
    ip_time ();
    if (label)
        fputs (name, stdout);
    if (del && type != RTM_DELMDB)
        fputs ("Deleted ", stdout);
    if (*name == '[' && name[1] == 'L')
        br_show_link (m, tb);
    else if (name[1] == 'N')
        br_show_fdb (m, tb, &every);
    else if (name[1] == 'M') {
        unsigned index = ((struct br_port_msg *) m)->ifindex;
        br_show_groups (tb[MDBA_MDB], index, 0, del);
        int n = (int) ip_size (tb[MDBA_ROUTER]);
        for (struct rtattr *a = n ? RTA_DATA (tb[MDBA_ROUTER]) : NULL; n && RTA_OK (a, n); a = RTA_NEXT (a, n))
            if (ip_size (a) >= 4)
                printf ("%srouter port dev %s master %s\n", del ? "Deleted " : "", ip_device ((unsigned) ip_value (a)), ip_device (index));
    } else if (name[1] == 'V')
        br_show_vlans (h, &none);
    else
        br_show_vnis (h, 0);
}

static int
br_monitor (void)
{
    static const struct { const char *name; int group; } objects[] = { { "link", RTNLGRP_LINK }, { "fdb", RTNLGRP_NEIGH },
        { "mdb", RTNLGRP_MDB }, { "vlan", RTNLGRP_BRVLAN }, { "vni", RTNLGRP_TUNNEL } };
    static _Alignas (struct nlmsghdr) char buf[256 * 1024];
    unsigned chosen = 0;
    int label = 0, room = 1 << 20;

    while (ip.w) {
        const char *word = ip_need ();
        int i = 0;
        while (i < 5 && !ip_is (word, objects[i].name))
            i++;
        if (ip_same (word, "file"))
            ip_fail (255, "bridge monitor: file is not supported here.");
        else if (i < 5)
            chosen |= 1u << i;
        else if (ip_same (word, "all"))
            chosen = 0x1f, label = 1;
        else if (ip_is (word, "help"))
            return -2;
        else
            ip_fail (255, "Argument \"%s\" is unknown, try \"bridge monitor help\".", word);
    }
    if (!chosen)
        chosen = 7;
    ip.json = 0;
    ip_remember = 1;
    struct if_nameindex *names = if_nameindex ();
    for (struct if_nameindex *n = names; n && n->if_index; n++)
        ip_see (n->if_index, n->if_name);
    if (names)
        if_freenameindex (names);
    struct sockaddr_nl at = { .nl_family = AF_NETLINK };
    int fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0 || bind (fd, (struct sockaddr *) &at, sizeof at) < 0)
        ip_fail (1, "Cannot open netlink socket: %s", strerror (errno));
    setsockopt (fd, SOL_SOCKET, SO_RCVBUF, &room, sizeof room);
    for (int i = 0; i < 5; i++)
        if (chosen & 1u << i)
            setsockopt (fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &objects[i].group, sizeof (int));
    for (;;) {
        struct sockaddr_nl from;
        socklen_t size = sizeof from;
        ssize_t got = recvfrom (fd, buf, sizeof buf, 0, (struct sockaddr *) &from, &size);
        if (got < 0 && (errno == EINTR || errno == ENOBUFS)) {
            if (errno == ENOBUFS)
                fputs ("netlink receive error No buffer space available (105)\n", stderr);
            continue;
        }
        if (got <= 0)
            return 1;
        if (from.nl_pid)
            continue;
        int n = (int) got;
        for (struct nlmsghdr *h = (struct nlmsghdr *) buf; NLMSG_OK (h, n); h = NLMSG_NEXT (h, n)) {
            struct ip_piece *kept = ip.pieces;
            struct ip_seen *seen = ip_seen_list;
            br_report (h, label);
            /* What a report needed goes again, but not what is still used. */
            if (seen == ip_seen_list && ip_names_quiet ())
                ip_free_until (kept);
        }
        if (fflush (stdout) < 0 || ferror (stdout))
            return 1;
    }
}

/* ---- the command ---- */

static const char br_usage[] =
    "Usage: bridge [ OPTIONS ] OBJECT { COMMAND | help }\n"
    "       bridge [ -force ] -batch FILE\n"
    "OBJECT := link | fdb | mdb | mst | vlan | vni | monitor\n"
    "OPTIONS := -s[tatistics]     counters and times\n"
    "       -d[etails]        everything that is known\n"
    "       -com[pressvlans]  ranges of VLANs in one line\n"
    "       -o[neline]        one line each\n"
    "       -j[son], -p[retty]\n"
    "       -c[olor][={ always | auto | never }]\n"
    "       -t[imestamp]      the time, with monitor\n"
    "       -n[etns] NAME     in this network namespace\n"
    "       -b[atch] FILE     commands from a file, or from - for the input\n"
    "       -force            go on after an error in it\n"
    "       -V[ersion]\n";

static int
br_help (void)
{
    return -2;
}

static const struct br_object { const char *name; int (*run) (void); const char *usage; } br_objects[] = {
    { "link", br_link, br_link_usage }, { "fdb", br_fdb, br_fdb_usage }, { "mdb", br_mdb, br_mdb_usage }, { "mst", br_mst, br_mst_usage },
    { "vlan", br_vlan, br_vlan_usage }, { "vni", br_vni, br_vni_usage }, { "monitor", br_monitor, br_monitor_usage },
    { "help", br_help, br_usage }, { NULL, 0, NULL } };

/* One command: an object and what follows. A mistake ends it by a jump. */
static int
ip_command (void)
{
    int status = setjmp (ip.stop);
    const struct br_object *volatile object = NULL;
    if (!status) {
        const char *word = ip_need ();
        const struct br_object *o = br_objects;
        while (o->name && !ip_is (word, o->name))
            o++;
        ip.depth = 0;
        if (!o->name) {
            fflush (stdout);
            fprintf (stderr, "Object \"%s\" is unknown, try \"bridge help\".\n", word);
            return 255;
        }
        object = o;
        ip.object = o->name;
        status = o->run ();
    } else
        status--;
    if (status == -2) {
        fflush (stdout);
        fputs (object ? object->usage : br_usage, stderr);
        ip.hard = 1;
        return 255;
    }
    return status;
}

static int br_run (WORD_LIST *, int);

static void
br_apart_main (int argc, char **argv)
{
    (void) argc;
    (void) argv;
    int status = br_run (br_all_words, 1);
    fflush (stdout);
    fflush (stderr);
    _exit (status);
}

/* All of it. APART: this process is only for that. */
static int
br_run (WORD_LIST *list, int apart)
{
    const char *volatile batch = NULL, *volatile netns = NULL;
    int status;
    ip_reset ();
    br_ranges = 0;
    ip.w = list;
    if ((status = setjmp (ip.stop))) {
        fflush (stdout);
        if (status - 1 == -2)
            fputs (br_usage, stderr);
        return status - 1 == -2 ? 255 : status - 1;
    }
    while (ip.w && *ip_word () == '-') {
        const char *given = ip_need (), *o = given;
        if (ip_same (o, "--"))
            break;
        if (o[1] == '-')
            o++;
        const char *after = strchr (o, '=');
        if (ip_is (o, "-help"))
            ip_die (-2);
        else if (ip_is (o, "-Version")) {
            puts ("bridge utility, 6.15.0");
            return 0;
        } else if (ip_is (o, "-stats") || ip_is (o, "-statistics"))
            ip.stats++;
        else if (ip_is (o, "-details"))
            ip.details++;
        else if (ip_is (o, "-oneline"))
            ip.oneline = 1;
        else if (ip_is (o, "-timestamp"))
            ip.stamp = 1;
        else if (ip_is (o, "-family")) {
            if (!ip.w)
                ip_die (-2);
            const char *word = ip_need ();
            ip.family = ip_same (word, "inet") ? AF_INET : ip_same (word, "inet6") ? AF_INET6 : 0;
            if (!ip.family)
                ip_bad (word, "invalid protocol family");
        } else if (ip_same (o, "-4"))
            ip.family = AF_INET;
        else if (ip_same (o, "-6"))
            ip.family = AF_INET6;
        else if (ip_is (o, "-netns")) {
            netns = ip.w ? ip_need () : NULL;
            if (!netns)
                ip_fail (255, "Cannot open network namespace \"(null)\": %s", strerror (ENOENT));
        } else if (ip_is (o, "-color") || (after && after - o >= 2 && !strncmp (o, "-color", (size_t) (after - o)))) {
            if (!after || !after[1] || ip_same (after, "=always"))
                ip.color = 1;
            else if (ip_same (after, "=auto"))
                ip.color = isatty (1);
            else if (ip_same (after, "=never"))
                ip.color = 0;
            else
                ip_fail (255, "Option \"%s\" is unknown, try \"bridge help\".", o);
        } else if (ip_is (o, "-compressvlans"))
            br_ranges = 1;
        else if (ip_is (o, "-force"))
            ip.force = 1;
        else if (ip_is (o, "-json"))
            ip.json = 1;
        else if (ip_is (o, "-pretty"))
            ip.pretty = 1;
        else if (ip_is (o, "-batch")) {
            if (!ip.w)
                ip_die (-2);
            batch = ip_need ();
        } else
            ip_fail (255, "Option \"%s\" is unknown, try \"bridge help\".", o);
    }
    if (ip.color && ip_dark ())
        ip.color = 2;
    if (ip.json)
        ip.color = 0;

    /* What changes this process, or does not end by itself, gets its own. */
    int own = netns || batch || (ip.w && strlen (ip_word ()) > 1 && ip_is (ip_word (), "monitor"));
    if (own && !apart) {
        br_all_words = list;
        return bos_run_apart (list, br_apart_main);
    }
    if (netns && in_enter (netns) < 0)
        return 255;
    if (batch)
        return ip_batch (batch);
    if (!ip.w)
        ip_die (-2);
    return ip_command ();
}

int
bridge_builtin (WORD_LIST *list)
{
    int status = br_run (list, 0);
    if (fflush (stdout) || ferror (stdout)) {
        clearerr (stdout);
        if (!status)
            status = 1;
    }
    ip_reset ();
    return status;
}

char *bridge_doc[] = {
    "Show and change the ports, addresses, groups and VLANs of bridges.",
    "",
    "Works over rtnetlink with the words, the output and the statuses of the",
    "bridge of Debian. Objects: link, fdb, mdb, mst, vlan, vni and monitor.",
    "`bridge help' lists the options and `bridge OBJECT help' the commands of an",
    "object. `monitor file' is left out.",
    "",
    "Changes need CAP_NET_ADMIN.",
    (char *) NULL
};

struct builtin bridge_struct = {
    "bridge",
    bridge_builtin,
    BUILTIN_ENABLED,
    bridge_doc,
    "bridge [-sdojpt] [-com] [-c] [-n NETNS] [-b FILE] OBJECT { COMMAND | help }",
    0
};
