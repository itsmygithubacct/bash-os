/* SPDX-License-Identifier: MIT */
/* The smaller objects of ip: neigh, rule, maddr, netconf, tuntap, vrf and
   monitor. */
#ifndef BASHOS_IP_MORE_H
#define BASHOS_IP_MORE_H

#include <endian.h>
#include <linux/bpf.h>
#include <grp.h>
#include <linux/fib_rules.h>
#include <linux/neighbour.h>
#include <linux/netconf.h>
#include <pwd.h>
#include <sys/syscall.h>
static int iu_save_rules (void), iu_restore_rules (void);     /* ip-dump.h */
#include <sys/time.h>

static const char *
im_protocol_name (unsigned number)
{
    static const struct ip_label known[] = { { 1, "icmp" }, { 6, "tcp" }, { 17, "udp" }, { 58, "ipv6-icmp" }, { 0, NULL } };
    struct protoent *p = ip.numeric ? NULL : getprotobynumber ((int) number);
    if (ip.numeric)
        return ip_text ("ipproto-%u", number);
    if (p)
        return ip_copy (p->p_name);
    for (const struct ip_label *l = known; l->name; l++)
        if (l->number == number)
            return l->name;
    return ip_text ("ipproto-%u", number);
}

/* ---- neigh ---- */

static const struct ip_label im_states[] = { { NUD_INCOMPLETE, "incomplete" }, { NUD_REACHABLE, "reachable" }, { NUD_STALE, "stale" },
    { NUD_DELAY, "delay" }, { NUD_PROBE, "probe" }, { NUD_FAILED, "failed" }, { NUD_NOARP, "noarp" }, { NUD_PERMANENT, "permanent" }, { 0, NULL } };

struct im_neigh_filter { int family, proxy, unused, no_master, have_proto, any_state; unsigned index, state, master, proto; struct ip_prefix to; };

static int
im_state (const char *word, unsigned *state)
{
    unsigned long long v;
    if (ip_is (word, "none"))
        return *state = NUD_NONE, 0;
    static const char *const order[] = { "permanent", "reachable", "noarp", "stale", "incomplete", "delay", "probe", "failed" };
    for (size_t i = 0; i < sizeof order / sizeof *order; i++)
        if (ip_is (word, order[i]))
            for (const struct ip_label *l = im_states; l->name; l++)
                if (ip_same (order[i], l->name))
                    return *state = l->number, 0;
    if (ip_number (word, 255, &v) < 0 || (v & (v - 1)))
        return -1;
    *state = (unsigned) v;
    return 0;
}

static int
im_neigh_wanted (const struct ndmsg *n, ip_attrs *tb, const struct im_neigh_filter *f)
{
    if ((f->family && n->ndm_family != f->family) || (f->index && (unsigned) n->ndm_ifindex != f->index))
        return 0;
    if (!(n->ndm_state & f->state) && !(n->ndm_flags & NTF_PROXY) && (n->ndm_state || !(f->state & 0x100)))
        return 0;
    if (f->have_proto && ip_value (tb[NDA_PROTOCOL]) != f->proto)
        return 0;
    if ((f->master && ip_value (tb[NDA_MASTER]) != f->master) || (f->no_master && ip_value (tb[NDA_MASTER])))
        return 0;
    if (f->to.family && (n->ndm_family != f->to.family || !tb[NDA_DST] || !ip_agree (RTA_DATA (tb[NDA_DST]), f->to.b, f->to.bits)))
        return 0;
    if (f->unused && ip_size (tb[NDA_CACHEINFO]) >= sizeof (struct nda_cacheinfo)) {
        struct nda_cacheinfo c;
        memcpy (&c, RTA_DATA (tb[NDA_CACHEINFO]), sizeof c);
        if (c.ndm_refcnt)
            return 0;
    }
    return 1;
}

static void
im_show_neigh (const struct ndmsg *n, ip_attrs *tb, const struct im_neigh_filter *f)
{
    static const struct { unsigned bit; const char *name; } flags[] = { { NTF_ROUTER, "router" }, { NTF_PROXY, "proxy" },
        { NTF_EXT_LEARNED, "extern_learn" }, { NTF_OFFLOADED, "offload" } };
    const char *mac = NULL;
    unsigned extra = (unsigned) ip_value (tb[NDA_FLAGS_EXT]);

    if (tb[NDA_LLADDR]) {
        size_t size = ip_size (tb[NDA_LLADDR]);
        mac = ip_mac (RTA_DATA (tb[NDA_LLADDR]), size);
        if (size == 4 && n->ndm_type != ARPHRD_ETHER)
            mac = ip_address_of (AF_INET, tb[NDA_LLADDR]);
    }
    ip_open (NULL, '{');
    if (tb[NDA_DST])
        ip_put_in (ip_family_color (n->ndm_family), "dst", ip.brief ? "%-39s " : "%s ", ip_host (n->ndm_family, tb[NDA_DST]));
    if (!f->index && n->ndm_ifindex) {
        if (!ip.brief)
            ip_only ("dev ");
        ip_put_in (IP_CYAN, "dev", ip.brief ? "%-16s " : "%s ", ip_device ((unsigned) n->ndm_ifindex));
    }
    if (mac) {
        if (!ip.brief)
            ip_only ("lladdr ");
        ip_put_in (IP_YELLOW, "lladdr", ip.brief ? "%s" : "%s ", mac);
    }
    if (ip.brief)
        goto end;
    for (size_t i = 0; i < sizeof flags / sizeof *flags; i++) {
        if (n->ndm_flags & flags[i].bit)
            ip_put_null (flags[i].name, ip_text ("%s ", flags[i].name));
        if (i == 1 && extra & NTF_EXT_MANAGED)
            ip_put_null ("managed", "managed ");
    }
    if (ip.stats && ip_size (tb[NDA_CACHEINFO]) >= sizeof (struct nda_cacheinfo)) {
        struct nda_cacheinfo c;
        unsigned hz = (unsigned) sysconf (_SC_CLK_TCK);
        memcpy (&c, RTA_DATA (tb[NDA_CACHEINFO]), sizeof c);
        if (c.ndm_refcnt)
            ip_put_u ("refcnt", " ref %llu", c.ndm_refcnt);
        ip_put_u ("used", " used %llu", c.ndm_used / hz);
        ip_put_u ("confirmed", "/%llu", c.ndm_confirmed / hz);
        ip_put_u ("updated", "/%llu", c.ndm_updated / hz);
    }
    if (ip.stats && tb[NDA_PROBES])
        ip_put_u ("probes", "probes %llu ", ip_value (tb[NDA_PROBES]));
    if (n->ndm_state) {
        unsigned state = n->ndm_state;
        int any = 0;
        ip_open ("state", '[');
        for (const struct ip_label *l = im_states; l->name; l++)
            if (state & l->number) {
                char *name = ip_copy (l->name);
                for (char *c = name; *c; c++)
                    *c = (char) toupper ((unsigned char) *c);
                ip_put ("", any++ ? ",%s" : "%s", name);
                state &= ~l->number;
            }
        if (state)
            ip_put ("", any ? ",%s" : "%s", ip_text ("%x", state));
        ip_only (" ");
        ip_close ();
    }
    if (tb[NDA_PROTOCOL])
        ip_put ("protocol", "proto %s ", ip_name (IP_OF_PROTOCOLS, (unsigned) ip_value (tb[NDA_PROTOCOL])));
end:
    ip_only ("\n");
    ip_close ();
}

static int
im_get_neighs (struct ip_answer *answer, const struct im_neigh_filter *f)
{
    struct ip_request r;
    struct ndmsg *n = ip_request_of (&r, RTM_GETNEIGH, NLM_F_DUMP, sizeof *n);
    n->ndm_family = (uint8_t) f->family;
    if (f->proxy)
        n->ndm_flags = NTF_PROXY;
    if (f->index)
        ip_add_u32 (&r, NDA_IFINDEX, f->index);
    if (f->master)
        ip_add_u32 (&r, NDA_MASTER, f->master);
    return ip_ask (&r, answer, 0);
}

static void
im_collect_neighs (void *filter)
{
    struct ip_answer neighs;
    const struct im_neigh_filter *f = filter;
    if (im_get_neighs (&neighs, f) < 0)
        ip_die (1);
    for (struct ip_message *a = neighs.first; a; a = a->next) {
        ip_attrs tb[NDA_MAX + 1];
        struct ip_request r;
        struct ndmsg *n = ip_message_attrs (&a->h, sizeof *n, tb, NDA_MAX);
        if (!n || !im_neigh_wanted (n, tb, f) || !tb[NDA_DST])
            continue;
        struct ndmsg *to = ip_request_of (&r, RTM_DELNEIGH, 0, sizeof *to);
        *to = *n;
        ip_add (&r, NDA_DST, RTA_DATA (tb[NDA_DST]), ip_size (tb[NDA_DST]));
        ip_doom (&r);
        if (ip.stats > 1)
            im_show_neigh (n, tb, f);
    }
}

static int
im_list_neighs (int flush)
{
    struct im_neigh_filter f = { .family = ip.family };
    struct ip_answer neighs;
    int have_state = 0;

    if (flush && !ip.w)
        ip_fail (1, "Flush requires arguments.");
    while (ip.w) {
        const char *word = ip_full (ip_need (), "=dev =master =vrf =nomaster =unused =nud =proxy protocol =to help"), *value;
        if (ip_same (word, "dev")) {
            value = ip_need ();
            if (f.index)
                ip_second ("dev", value);
            f.index = ip_need_device (value);
        }
        else if (ip_same (word, "master"))
{
            value = ip_need ();
            if (!(f.master = ip_index (value)))
                ip_bad2 (value, "Device does not exist");
        }
        else if (ip_same (word, "vrf"))
            f.master = il_vrf (ip_need ());
        else if (ip_same (word, "nomaster"))
            f.no_master = 1;
        else if (ip_same (word, "unused"))
            f.unused = 1;
        else if (ip_same (word, "nud")) {
            unsigned state;
            value = ip_need ();
            if (!have_state++)
                f.state = 0;
            if (ip_same (value, "all"))
                state = 0x1ff;
            else if (im_state (value, &state) < 0)
                ip_bad (value, "nud state is bad");
            f.state |= state ? state : 0x100;
        } else if (ip_same (word, "proxy"))
            f.proxy = 1;
        else if (ip_is (word, "protocol")) {
            value = ip_need ();
            if (ip_name_number (IP_OF_PROTOCOLS, value, 255, &f.proto) < 0) {
                if (strcmp (value, "all"))
                    ip_bad2 (value, "invalid \"protocol\"");
            } else
                f.have_proto = 1;
        } else {
            if (ip_same (word, "to"))
                word = ip_need ();
            else if (ip_same (word, "help"))
                ip_die (-2);
            f.to = ip_need_prefix (word, f.family);
            if (!f.family)
                f.family = f.to.family;
        }
    }
    if (!have_state)
        f.state = 0xff & ~(unsigned) (NUD_NOARP | (flush ? NUD_PERMANENT : 0));
    if (flush) {
        ip.json = 0;
        return ip_flush_rounds (im_collect_neighs, &f, "entries");
    }
    if (im_get_neighs (&neighs, &f) < 0)
        return 1;
    ip_begin ();
    for (struct ip_message *a = neighs.first; a; a = a->next) {
        ip_attrs tb[NDA_MAX + 1];
        struct ndmsg *n = a->h.nlmsg_type == RTM_NEWNEIGH ? ip_message_attrs (&a->h, sizeof *n, tb, NDA_MAX) : NULL;
        if (n && im_neigh_wanted (n, tb, &f))
            im_show_neigh (n, tb, &f);
    }
    ip_end ();
    return 0;
}

/* CMD is add, change, replace, delete or get. */
static int
im_one_neigh (int type, int flags)
{
    struct ip_request r;
    struct ip_prefix to = { 0 };
    const char *device = NULL;
    unsigned extra = 0;
    int have_to = 0, have_state = 0;
    struct ndmsg *n = ip_request_of (&r, type, flags, sizeof *n);

    if (type != RTM_GETNEIGH)
        n->ndm_state = NUD_PERMANENT;
    while (ip.w) {
        const char *word = ip_full (ip_need (), type == RTM_GETNEIGH ? "=dev proxy =to help" : "lladdr =nud proxy =router =use =managed extern_learn =dev protocol =to help"), *value;
        unsigned v;
        if (type != RTM_GETNEIGH && ip_same (word, "lladdr")) {
            uint8_t b[32] = { 0 };
            value = ip_need ();
            size_t size = strcmp (value, "null") ? ip_read_mac (value, b, sizeof b) : 0;
            ip_add (&r, NDA_LLADDR, b, size);
        } else if (type != RTM_GETNEIGH && ip_same (word, "nud")) {
            value = ip_need ();
            if (im_state (value, &v) < 0)
                ip_bad (value, "nud state is bad");
            n->ndm_state = (uint16_t) v;
            have_state = 1;
        } else if (type != RTM_GETNEIGH && ip_same (word, "router"))
            n->ndm_flags |= NTF_ROUTER;
        else if (type != RTM_GETNEIGH && ip_same (word, "extern_learn"))
            n->ndm_flags |= NTF_EXT_LEARNED;
        else if (type != RTM_GETNEIGH && ip_same (word, "use"))
            n->ndm_flags |= NTF_USE;
        else if (type != RTM_GETNEIGH && ip_same (word, "managed"))
            extra |= NTF_EXT_MANAGED;
        else if (ip_same (word, "dev"))
            device = ip_need ();
        else if (type != RTM_GETNEIGH && ip_is (word, "protocol")) {
            value = ip_need ();
            if (ip_name_number (IP_OF_PROTOCOLS, value, 255, &v) < 0)
                ip_bad2 (value, "\"protocol\" value is invalid");
            ip_add_u8 (&r, NDA_PROTOCOL, (uint8_t) v);
        } else {
            int proxy = ip_same (word, "proxy");
            if (type == RTM_GETNEIGH && ip_same (word, "help"))
                ip_die (-2);
            if (proxy || ip_same (word, "to") || ip_same (word, "help"))
                word = ip_need ();
            if (proxy && have_to)
                ip_second ("address", word);
            if (have_to)
                ip_twice ("to", word);
            if (proxy)
                n->ndm_flags |= NTF_PROXY;
            to = ip_need_address (word, ip.family);
            have_to = 1;
        }
    }
    if (type == RTM_GETNEIGH && (!have_to || !device))
        ip_fail (1, "Device and address are required arguments.");
    if (!have_to || (!device && !(n->ndm_flags & NTF_PROXY)))
        ip_fail (255, "Device and destination are required arguments.");
    n->ndm_family = (uint8_t) to.family;
    ip_add (&r, NDA_DST, to.b, (size_t) ip_bits (to.family) / 8);
    if (extra)
        ip_add_u32 (&r, NDA_FLAGS_EXT, extra);
    if (!have_state && (extra & NTF_EXT_MANAGED || n->ndm_flags & NTF_USE))
        n->ndm_state = NUD_NONE;
    if (device)
        n->ndm_ifindex = (int) ip_need_device (device);
    if (type != RTM_GETNEIGH)
        return ip_ask (&r, NULL, 0) < 0 ? 2 : 0;

    struct ip_answer answer;
    if (ip_ask (&r, &answer, 0) < 0)
        return 2;
    ip_begin ();
    for (struct ip_message *a = answer.first; a; a = a->next) {
        ip_attrs tb[NDA_MAX + 1];
        struct im_neigh_filter f = { 0 };
        struct ndmsg *got = ip_message_attrs (&a->h, sizeof *got, tb, NDA_MAX);
        if (got)
            im_show_neigh (got, tb, &f);
    }
    ip_end ();
    return 0;
}

static const char im_neigh_usage[] =
    "Usage: ip neigh { add | del | change | replace } { ADDR | proxy ADDR } [ lladdr LLADDR ]\n"
    "                [ nud STATE ] [ dev DEV ] [ router ] [ use ] [ managed ] [ extern_learn ]\n"
    "                [ protocol PROTO ]\n"
    "       ip neigh { show | flush } [ proxy ] [ to PREFIX ] [ dev DEV ] [ nud STATE ]\n"
    "                [ vrf NAME ] [ nomaster ] [ unused ] [ protocol PROTO ]\n"
    "       ip neigh get { ADDR | proxy ADDR } dev DEV\n"
    "STATE := { delay | failed | incomplete | noarp | none | permanent | probe | reachable | stale }\n";

static int
im_neigh (void)
{
    const char *word = ip.w ? ip_need () : "show";
    if (ip_is (word, "add"))
        return im_one_neigh (RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_EXCL);
    if (ip_is (word, "change") || ip_same (word, "chg"))
        return im_one_neigh (RTM_NEWNEIGH, NLM_F_REPLACE);
    if (ip_is (word, "replace"))
        return im_one_neigh (RTM_NEWNEIGH, NLM_F_CREATE | NLM_F_REPLACE);
    if (ip_is (word, "delete"))
        return im_one_neigh (RTM_DELNEIGH, 0);
    if (ip_is (word, "get"))
        return im_one_neigh (RTM_GETNEIGH, 0);
    if (ip_is (word, "show") || ip_is (word, "list") || ip_is (word, "lst"))
        return im_list_neighs (0);
    if (ip_is (word, "flush"))
        return im_list_neighs (1);
    if (ip_is (word, "help"))
        return -2;
    ip_fail (255, "Command \"%s\" is unknown, try \"ip neigh help\".", word);
}

/* ---- rule ---- */

/* Everything that a rule can have, as it is given and as it is asked for. */
struct im_rule {
    struct ip_request r;
    int family, not, have_pref, have_table, have_proto, have_mark, have_tos, l3mdev, have_uid, have_type;
    unsigned pref, table, proto, mark, mask, tos, type;
    const char *iif, *oif;
    struct ip_prefix from, to;
};

/* The parts of a rule stand after a space, without one at the end. */
static void
im_show_range (const char *name, const struct rtattr *a)
{
    struct fib_rule_port_range p;
    if (ip_size (a) < sizeof p)
        return;
    memcpy (&p, RTA_DATA (a), sizeof p);
    ip_only (" %s", name);
    if (p.start == p.end)
        ip_put_u (name, " %llu", p.start);
    else {
        ip_put_u (ip_text ("%s_start", name), " %llu", p.start);
        ip_put_u (ip_text ("%s_end", name), "-%llu", p.end);
    }
}

static void
im_show_rule_address (const char *key, const char *before, int family, const struct rtattr *a, int bits)
{
    ip_only ("%s ", before);
    if (!a && !bits) {
        ip_put (key, "%s", "all");
        return;
    }
    ip_put_in (ip_family_color (family), key, "%s", a ? ip_host (family, a) : "0");
    if (bits != ip_bits (family))
        ip_put_u (ip_text ("%slen", key), "/%llu", (unsigned) bits);
}

static void
im_show_rule (const struct fib_rule_hdr *h, ip_attrs *tb)
{
    int family = h->family;
    unsigned table = tb[FRA_TABLE] ? (unsigned) ip_value (tb[FRA_TABLE]) : h->table;

    ip_open (NULL, '{');
    ip_put_u ("priority", "%llu:\t", ip_value (tb[FRA_PRIORITY]));
    if (h->flags & FIB_RULE_INVERT)
        ip_put_null ("not", "not ");
    im_show_rule_address ("src", "from", family, tb[FRA_SRC], h->src_len);
    if (tb[FRA_DST] || h->dst_len)
        im_show_rule_address ("dst", " to", family, tb[FRA_DST], h->dst_len);
    if (h->tos)
        ip_put ("tos", " tos %s", ip_text ("0x%02x", h->tos));
    if (tb[FRA_FWMARK] || tb[FRA_FWMASK]) {
        unsigned mark = (unsigned) ip_value (tb[FRA_FWMARK]), mask = tb[FRA_FWMASK] ? (unsigned) ip_value (tb[FRA_FWMASK]) : UINT32_MAX;
        if (mark || mask) {
            ip_put ("fwmark", " fwmark %s", mark ? ip_text ("%#x", mark) : "0");
            if (mask != UINT32_MAX)
                ip_put ("fwmask", "/%s", mask ? ip_text ("%#x", mask) : "0");
        }
    }
    if (tb[FRA_IIFNAME]) {
        ip_put ("iif", " iif %s", ip_string (tb[FRA_IIFNAME]));
        if (h->flags & FIB_RULE_IIF_DETACHED)
            ip_put_null ("iif_detached", " [detached]");
    }
    if (tb[FRA_OIFNAME]) {
        ip_put ("oif", " oif %s", ip_string (tb[FRA_OIFNAME]));
        if (h->flags & FIB_RULE_OIF_DETACHED)
            ip_put_null ("oif_detached", " [detached]");
    }
    if (ip_size (tb[FRA_UID_RANGE]) >= sizeof (struct fib_rule_uid_range)) {
        struct fib_rule_uid_range u;
        memcpy (&u, RTA_DATA (tb[FRA_UID_RANGE]), sizeof u);
        ip_put_u ("uid_start", " uidrange %llu", u.start);
        ip_put_u ("uid_end", "-%llu", u.end);
    }
    if (tb[FRA_IP_PROTO] && ip_value (tb[FRA_IP_PROTO]))
        ip_put ("ipproto", " ipproto %s", im_protocol_name ((unsigned) ip_value (tb[FRA_IP_PROTO])));
    im_show_range ("sport", tb[FRA_SPORT_RANGE]);
    im_show_range ("dport", tb[FRA_DPORT_RANGE]);
    if (tb[FRA_TUN_ID])
        ip_put_u ("tun_id", " tun_id %llu", be64toh ((uint64_t) ip_value (tb[FRA_TUN_ID])));
    if (table) {
        ip_put ("table", " lookup %s", ip_name (IP_OF_TABLES, table));
        if (tb[FRA_SUPPRESS_PREFIXLEN] && (int) ip_value (tb[FRA_SUPPRESS_PREFIXLEN]) != -1)
            ip_put_u ("suppress_prefixlen", " suppress_prefixlength %llu", ip_value (tb[FRA_SUPPRESS_PREFIXLEN]));
        if (tb[FRA_SUPPRESS_IFGROUP] && (int) ip_value (tb[FRA_SUPPRESS_IFGROUP]) != -1)
            ip_put ("suppress_ifgroup", " suppress_ifgroup %s", ip_name (IP_OF_GROUPS, (unsigned) ip_value (tb[FRA_SUPPRESS_IFGROUP])));
    }
    if (ip_value (tb[FRA_L3MDEV]))
        ip_put_null ("l3mdev", " lookup [l3mdev-table]");
    if (tb[FRA_FLOW]) {
        unsigned v = (unsigned) ip_value (tb[FRA_FLOW]);
        ip_only (" realms ");
        if (v >> 16)
            ip_put ("flow_from", "%s/", ip_text ("%u", v >> 16));
        ip_put ("flow_to", "%s", ip_text ("%u", v & 0xffff));
    }
    if (h->action == RTN_NAT)
        ip_only (" masquerade");
    else if (h->action == FR_ACT_GOTO) {
        if (tb[FRA_GOTO])
            ip_put_u ("goto", " goto %llu", ip_value (tb[FRA_GOTO]));
        else
            ip_put ("goto", " goto %s", "none");
        if (h->flags & FIB_RULE_UNRESOLVED)
            ip_put_null ("unresolved", " [unresolved]");
    } else if (h->action == FR_ACT_NOP)
        ip_put_null ("nop", " nop");
    else if (h->action == RTN_NAT)
        ip_put_null ("masquerade", " masquerade");
    else if (h->action != FR_ACT_TO_TBL)
        ip_put ("action", " %s", ip.numeric ? ip_text ("%u", h->action) : ip_label_of (ir_types, h->action));
    unsigned proto = (unsigned) ip_value (tb[FRA_PROTOCOL]);
    if ((proto && proto != RTPROT_KERNEL) || ip.details)
        ip_put ("protocol", " proto %s", ip_name (IP_OF_PROTOCOLS, proto));
    if (tb[FRA_DSCP])
        ip_put ("dscp", " dscp %s", ip_text ("%llu", ip_value (tb[FRA_DSCP])));
    ip_only ("\n");
    ip_close ();
}

static int
im_name_ok (const char *name)
{
    return *name && strlen (name) < IFNAMSIZ && !strpbrk (name, "/ \t\n");
}

static void
im_read_ports (struct ip_request *r, int type)
{
    const char *word = ip_need ();
    struct fib_rule_port_range p;
    unsigned a, b;
    char rest;
    int n = sscanf (word, "%u-%u%c", &a, &b, &rest);
    if (n == 1 && !strchr (word, '-') && strspn (word, "0123456789") == strlen (word))
        b = a;
    else if (n != 2)
        ip_bad (word, "invalid port");
    if (a > 65535 || b > 65535)
        ip_bad (word, "invalid port");
    p.start = (uint16_t) a;
    p.end = (uint16_t) b;
    ip_add (r, type, &p, sizeof p);
}

/* The words of a rule. LIST: as a filter, which knows fewer. */
static void
im_read_rule (struct im_rule *u, int list)
{
    struct ip_request *r = &u->r;
    while (ip.w) {
        const char *word = ip_full (ip_need (), list ? "=not from src =to preference order priority =tos =dsfield =fwmark =iif =dev =oif =l3mdev =uidrange "
                                                                  "table lookup tun_id =ipproto =sport =dport =dscp protocol dst"
                                                                : "=not =from =to preference order priority =tos dsfield =fwmark table =lookup "
                                                                  "suppress_prefixlength suppress_ifgroup =iif =dev =oif =l3mdev =uidrange =nat map-to realms "
                                                                  "protocol tun_id =ipproto =sport =dport =dscp =type help"), *value;
        if (!list && ip_same (ip.last, "t"))
            word = "tun_id";
        unsigned v;
        unsigned long long x;
        if (ip_same (word, "not"))
            u->not = 1;
        else if (ip_same (word, "from") || ip_same (word, "src")) {
            u->from = ip_need_prefix (ip_need (), u->family);
        } else if (ip_same (word, "to"))
            u->to = ip_need_prefix (ip_need (), u->family);
        else if (ip_is (word, "preference") || ip_is (word, "order") || ip_is (word, "priority"))
            u->pref = ip_need_number ("preference value is invalid", UINT32_MAX, 1), u->have_pref = 1;
        else if (ip_same (word, "tos") || ip_same (word, "dsfield")) {
            value = ip_need ();
            if (ip_number (value, 255, &x) < 0)
                ip_bad2 (value, "TOS value is invalid");
            u->tos = (unsigned) x, u->have_tos = 1;
        } else if (ip_same (word, "fwmark")) {
            value = ip_need ();
            char *mark = ip_copy (value), *mask = strchr (mark, '/');
            if (mask)
                *mask++ = '\0';
            u->mask = UINT32_MAX;
            if (ip_number (mark, UINT32_MAX, &x) < 0)
                ip_bad2 (value, "fwmark value is invalid");
            u->mark = (unsigned) x;
            if (mask) {
                if (ip_number (mask, UINT32_MAX, &x) < 0)
                    ip_bad2 (value, "fwmask value is invalid");
                u->mask = (unsigned) x;
            }
            u->have_mark = 1;
        } else if (ip_same (word, "iif") || ip_same (word, "dev")) {
            u->iif = ip_need ();
            if (!im_name_ok (u->iif))
                ip_bad (u->iif, "\"iif\"/\"dev\" not a valid ifname");
        } else if (ip_same (word, "oif")) {
            u->oif = ip_need ();
            if (!im_name_ok (u->oif))
                ip_bad (u->oif, "\"oif\" not a valid ifname");
        } else if (ip_same (word, "l3mdev"))
            u->l3mdev = 1;
        else if (ip_same (word, "uidrange")) {
            struct fib_rule_uid_range range;
            char rest;
            value = ip_need ();
            if (sscanf (value, "%u-%u%c", &range.start, &range.end, &rest) != 2)
                ip_bad2 (value, "invalid UID range");
            ip_add (r, FRA_UID_RANGE, &range, sizeof range);
            u->have_uid = 1;
        } else if (ip_same (word, "table") || ip_same (word, "lookup")) {
            value = ip_need ();
            if (list && ip_same (value, "all"))
                continue;
            if (ip_name_number (IP_OF_TABLES, value, UINT32_MAX, &v) < 0)
                ip_bad2 (value, list ? "table id value is invalid" : "invalid table ID");
            u->table = v, u->have_table = 1;
        } else if (ip_same (word, "tun_id")) {
            value = ip_need ();
            if (ip_number (value, UINT64_MAX, &x) < 0)
                ip_bad2 (value, "\"tun_id\" value is invalid");
            uint64_t id = htobe64 (x);
            ip_add (r, FRA_TUN_ID, &id, 8);
        } else if (ip_same (word, "ipproto")) {
            value = ip_need ();
            if (ip_protocol_number (value, &v) < 0)
                ip_bad2 (value, "Invalid \"ipproto\" value");
            ip_add_u8 (r, FRA_IP_PROTO, (uint8_t) v);
        } else if (ip_same (word, "sport"))
            im_read_ports (r, FRA_SPORT_RANGE);
        else if (ip_same (word, "dport"))
            im_read_ports (r, FRA_DPORT_RANGE);
        else if (ip_same (word, "dscp")) {
            value = ip_need ();
            if (ip_number (value, 63, &x) < 0)
                ip_bad2 (value, "invalid dscp");
            ip_add_u8 (r, FRA_DSCP, (uint8_t) x);
        } else if (ip_is (word, "protocol")) {
            value = ip_need ();
            if (list && ip_same (value, "all"))
                continue;
            if (ip_name_number (IP_OF_PROTOCOLS, value, 255, &v) < 0)
                ip_bad2 (value, list ? "invalid \"protocol\"" : "\"protocol\" value is invalid");
            u->proto = v, u->have_proto = 1;
        } else if (!list && (ip_same (word, "suppress_prefixlength") || ip_same (word, "sup_pl")))
            ip_add_u32 (r, FRA_SUPPRESS_PREFIXLEN, ip_need_number ("suppress_prefixlength value is invalid", UINT32_MAX, 1));
        else if (!list && (ip_same (word, "suppress_ifgroup") || ip_same (word, "sup_group"))) {
            value = ip_need ();
            if (ip_name_number (IP_OF_GROUPS, value, INT_MAX, &v) < 0)
                ip_bad2 (value, "Invalid \"suppress_ifgroup\" value");
            ip_add_u32 (r, FRA_SUPPRESS_IFGROUP, v);
        } else if (!list && ip_is (word, "realms"))
            ip_add_u32 (r, FRA_FLOW, ir_read_realms ());
        else if (!list && (ip_same (word, "nat") || ip_same (word, "map-to"))) {
            struct ip_prefix p = ip_need_address (ip_need (), AF_INET);
            fprintf (stderr, "Warning: route NAT is deprecated\n");
            ip_add (r, FRA_UNUSED2, p.b, 4);
            u->have_type = 1;
            u->type = RTN_NAT;
        } else if (list) {
            if (ip_same (word, "dst"))
                word = ip_need ();
            u->to = ip_need_prefix (word, u->family);
        } else {
            if (ip_same (word, "type"))
                word = ip_need ();
            else if (ip_same (word, "help"))
                ip_die (-2);
            u->have_type = 1;
            if (ip_is (word, "goto")) {
                ip_add_u32 (r, FRA_GOTO, ip_need_number ("invalid target", UINT32_MAX, 1));
                u->type = FR_ACT_GOTO;
            } else if (ip_is (word, "nop"))
                u->type = FR_ACT_NOP;
            else if (ir_type (word, &u->type) < 0)
                ip_bad (word, "Failed to parse rule type");
        }
    }
}

static int
im_change_rule (int type)
{
    struct im_rule u;
    memset (&u, 0, sizeof u);
    struct fib_rule_hdr *h = ip_request_of (&u.r, type, type == RTM_NEWRULE ? NLM_F_CREATE | NLM_F_EXCL : 0, sizeof *h);
    if (!ip.w)
        ip_fail (1, "\"ip rule %s\" requires arguments.", type == RTM_NEWRULE ? "add" : "del");
    u.family = ip.family;
    im_read_rule (&u, 0);
    if (!u.family)
        u.family = AF_INET;
    h->family = (uint8_t) u.family;
    h->action = u.have_type ? (uint8_t) u.type : type == RTM_NEWRULE ? FR_ACT_TO_TBL : 0;
    h->flags = u.not ? FIB_RULE_INVERT : 0;
    h->tos = (uint8_t) u.tos;
    for (int i = 0; i < 2; i++) {
        struct ip_prefix *p = i ? &u.to : &u.from;
        if (!p->family || !p->bits)
            continue;
        ip_add (&u.r, i ? FRA_DST : FRA_SRC, p->b, (size_t) ip_bits (p->family) / 8);
        *(i ? &h->dst_len : &h->src_len) = (uint8_t) p->bits;
    }
    if (u.have_pref)
        ip_add_u32 (&u.r, FRA_PRIORITY, u.pref);
    if (u.have_mark) {
        ip_add_u32 (&u.r, FRA_FWMARK, u.mark);
        if (u.mask != UINT32_MAX)
            ip_add_u32 (&u.r, FRA_FWMASK, u.mask);
    }
    if (u.iif)
        ip_add_text (&u.r, FRA_IIFNAME, u.iif);
    if (u.oif)
        ip_add_text (&u.r, FRA_OIFNAME, u.oif);
    if (u.l3mdev) {
        ip_add_u8 (&u.r, FRA_L3MDEV, 1);
        if (u.have_table)
            ip_fail (22, "table can not be specified for l3mdev rules");
    }
    if (u.have_proto || type == RTM_NEWRULE)
        ip_add_u8 (&u.r, FRA_PROTOCOL, (uint8_t) u.proto);
    if (!u.have_table && type == RTM_NEWRULE && !u.l3mdev && (h->action == FR_ACT_TO_TBL || h->action == RTN_NAT))
        u.table = RT_TABLE_MAIN;
    if (u.table < 256)
        h->table = (uint8_t) u.table;
    else
        ip_add_u32 (&u.r, FRA_TABLE, u.table);
    return ip_ask (&u.r, NULL, 0) < 0 ? 2 : 0;
}

static int
im_same_attr (const struct rtattr *a, const struct rtattr *b)
{
    return ip_size (a) == ip_size (b) && a && !memcmp (RTA_DATA (a), RTA_DATA (b), ip_size (a));
}

static int
im_rule_wanted (const struct fib_rule_hdr *h, ip_attrs *tb, struct im_rule *u)
{
    ip_attrs want[FRA_MAX + 1];
    if (h->family != u->family || (u->not && !(h->flags & FIB_RULE_INVERT)))
        return 0;
    if (u->have_pref && ip_value (tb[FRA_PRIORITY]) != u->pref)
        return 0;
    if (u->have_table && (tb[FRA_TABLE] ? ip_value (tb[FRA_TABLE]) : h->table) != u->table)
        return 0;
    if (u->have_proto && ip_value (tb[FRA_PROTOCOL]) != u->proto)
        return 0;
    if (u->have_tos && h->tos != u->tos)
        return 0;
    if (u->have_mark && (ip_value (tb[FRA_FWMARK]) != u->mark || (tb[FRA_FWMASK] ? ip_value (tb[FRA_FWMASK]) : UINT32_MAX) != u->mask))
        return 0;
    if (u->iif && (!tb[FRA_IIFNAME] || strcmp (ip_string (tb[FRA_IIFNAME]), u->iif)))
        return 0;
    if (u->oif && (!tb[FRA_OIFNAME] || strcmp (ip_string (tb[FRA_OIFNAME]), u->oif)))
        return 0;
    if (u->l3mdev && !ip_value (tb[FRA_L3MDEV]))
        return 0;
    for (int i = 0; i < 2; i++) {
        const struct ip_prefix *p = i ? &u->to : &u->from;
        const struct rtattr *a = tb[i ? FRA_DST : FRA_SRC];
        if (p->family && (p->bits != (i ? h->dst_len : h->src_len) || (p->bits && (!a || !ip_agree (RTA_DATA (a), p->b, p->bits)))))
            return 0;
    }
    ip_message_attrs (&u->r.h, sizeof *h, want, FRA_MAX);
    for (int i = 1; i <= FRA_MAX; i++)
        if (want[i] && !im_same_attr (want[i], tb[i]))
            return 0;
    return 1;
}

static int
im_list_rules (int flush)
{
    struct im_rule u;
    struct ip_request r;
    struct ip_answer rules;
    memset (&u, 0, sizeof u);
    ip_request_of (&u.r, RTM_GETRULE, 0, sizeof (struct fib_rule_hdr));
    u.family = ip.family ? ip.family : AF_INET;
    im_read_rule (&u, 1);
    if (!flush)
        u.have_proto = 0;               /* only flush minds who made a rule */
    struct fib_rule_hdr *h = ip_request_of (&r, RTM_GETRULE, NLM_F_DUMP, sizeof *h);
    h->family = (uint8_t) u.family;
    if (ip_ask (&r, &rules, 0) < 0)
        ip_fail (255, "Dump terminated");
    if (!flush)
        ip_begin ();
    int failed = 0;
    for (struct ip_message *a = rules.first; a; a = a->next) {
        ip_attrs tb[FRA_MAX + 1];
        h = a->h.nlmsg_type == RTM_NEWRULE ? ip_message_attrs (&a->h, sizeof *h, tb, FRA_MAX) : NULL;
        if (!h || !im_rule_wanted (h, tb, &u))
            continue;
        if (!flush)
            im_show_rule (h, tb);
        else if (ip_value (tb[FRA_PRIORITY]) && a->h.nlmsg_len <= sizeof r) {
            memcpy (&r, &a->h, a->h.nlmsg_len);
            r.h.nlmsg_type = RTM_DELRULE;
            r.h.nlmsg_flags = NLM_F_REQUEST;
            failed |= ip_ask (&r, NULL, 0) < 0;
        }
    }
    if (!flush)
        ip_end ();
    return failed ? 2 : 0;
}

static const char im_rule_usage[] =
    "Usage: ip rule { add | del } SELECTOR ACTION\n"
    "       ip rule flush [ protocol PROTO ]\n"
    "       ip rule [ list [ SELECTOR ] ]\n"
    "       ip rule save > FILE\n"
    "       ip rule restore < FILE\n"
    "SELECTOR := [ not ] [ from PREFIX ] [ to PREFIX ] [ tos TOS ] [ fwmark FWMARK[/MASK] ]\n"
    "       [ iif DEVICE ] [ oif DEVICE ] [ pref NUMBER ] [ l3mdev ] [ uidrange NUMBER-NUMBER ]\n"
    "       [ ipproto PROTOCOL ] [ sport { NUMBER | NUMBER-NUMBER } ]\n"
    "       [ dport { NUMBER | NUMBER-NUMBER } ] [ dscp DSCP ] [ tun_id NUMBER ]\n"
    "ACTION := [ table TABLE_ID ] [ protocol PROTO ] [ realms [SRCREALM/]DSTREALM ] [ goto NUMBER ]\n"
    "       [ nop ] [ type { blackhole | unreachable | prohibit } ] SUPPRESSOR\n"
    "SUPPRESSOR := [ suppress_prefixlength NUMBER ] [ suppress_ifgroup DEVGROUP ]\n"
    "TABLE_ID := [ local | main | default | NUMBER ]\n";

static int
im_rules (void)
{
    const char *word = ip.w ? ip_need () : "show";
    if (ip_is (word, "list") || ip_is (word, "lst") || ip_is (word, "show"))
        return im_list_rules (0);
    if (ip_is (word, "add"))
        return im_change_rule (RTM_NEWRULE);
    if (ip_is (word, "delete"))
        return im_change_rule (RTM_DELRULE);
    if (ip_is (word, "flush"))
        return im_list_rules (1);
    if (ip_is (word, "help"))
        return -2;
    if (ip_is (word, "save"))
        return iu_save_rules ();
    if (ip_is (word, "restore"))
        return iu_restore_rules ();
    ip_fail (255, "Command \"%s\" is unknown, try \"ip rule help\".", word);
}

/* ---- maddr ---- */

struct im_member { struct im_member *next; int index, family, users, fixed; const char *name, *text; };

static void
im_member (struct im_member **list, struct im_member m, const char *only)
{
    if (only && strcmp (only, m.name))
        return;
    /* By device, then by family, then as they came. */
    while (*list && ((*list)->index < m.index || ((*list)->index == m.index && (*list)->family <= m.family)))
        list = &(*list)->next;
    struct im_member *p = ip_alloc (sizeof *p);
    m.name = ip_copy (m.name);
    m.next = *list;
    *p = m;
    *list = p;
}

static int
im_list_members (void)
{
    static const char *const files[] = { "/proc/net/dev_mcast", "/proc/net/igmp", "/proc/net/igmp6" };
    struct im_member *list = NULL;
    const char *device = NULL;
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "dev"))
            word = ip_need ();
        else if (ip_is (word, "help"))
            ip_die (-2);
        if (device)
            ip_twice ("dev", word);
        device = word;
    }
    for (int k = 0; k < 3; k++) {
        static const int families[] = { AF_PACKET, AF_INET, AF_INET6 };
        char line[512], name[64] = "", hex[128];
        FILE *f = (ip.family && ip.family != families[k]) ? NULL : fopen (files[k], "re");
        struct im_member m = { .family = k };
        while (f && fgets (line, sizeof line, f)) {
            unsigned users;
            int fixed;
            uint8_t b[32];
            size_t n = 0;
            m.fixed = 0;
            if (k == 0) {
                if (sscanf (line, "%d %63s %u %d %127s", &m.index, name, &users, &fixed, hex) != 5)
                    continue;
                m.fixed = fixed;
            } else if (k == 1) {
                if (*line != '\t') {
                    if (sscanf (line, "%d%63s", &m.index, name) != 2)
                        continue;
                    if (name[strlen (name) - 1] == ':')
                        name[strlen (name) - 1] = '\0';
                    continue;
                }
                uint32_t address;
                if (sscanf (line, "%x %u", &address, &users) != 2)
                    continue;
                m.text = ip_address (AF_INET, &address, 4);
            } else if (sscanf (line, "%d %63s %127s %u", &m.index, name, hex, &users) != 4)
                continue;
            if (k != 1) {
                unsigned v;
                for (; n < sizeof b && sscanf (hex + 2 * n, "%2x", &v) == 1 && hex[2 * n]; n++)
                    b[n] = (uint8_t) v;
                m.text = k ? ip_address (AF_INET6, b, n) : ip_mac (b, n);
            }
            m.users = (int) users;
            m.name = name;
            im_member (&list, m, device);
        }
        if (f)
            fclose (f);
    }
    ip_begin ();
    for (struct im_member *m = list, *before = NULL; m; before = m, m = m->next) {
        static const char *const names[] = { "link  ", "inet  ", "inet6 " };
        int first = !before || before->index != m->index;
        if (first) {
            if (before) {
                ip_close ();
                ip_close ();
            }
            ip_open (NULL, '{');
            ip_put_u ("ifindex", NULL, (unsigned) m->index);
            ip_put ("ifname", NULL, m->name);
            ip_open ("maddr", '[');
        }
        if (!ip.json && (first || ip.oneline)) {
            printf ("%d:\t", m->index);
            ip_put_in (IP_CYAN, NULL, "%s", m->name);
            putchar (ip.oneline ? '\\' : '\n');
        }
        ip_open (NULL, '{');
        ip_only ("\t%s", names[m->family]);
        if (m->family)
            ip_put ("family", NULL, m->family == 1 ? "inet" : "inet6");
        ip_put_in (m->family == 0 ? IP_YELLOW : m->family == 1 ? IP_MAGENTA : IP_BLUE, m->family ? "address" : "link", "%s", m->text);
        if (m->users != 1)
            ip_put_u ("users", " users %llu", (unsigned) m->users);
        if (m->fixed)
            ip_put_true ("static", " static", 1);
        ip_only ("\n");
        ip_close ();
    }
    ip_end ();
    return 0;
}

static int
im_change_member (unsigned long request)
{
    struct ifreq q;
    const char *address = NULL, *device = NULL;
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "dev"))
            device = ip_need ();
        else {
            if (ip_is (word, "address"))
                word = ip_need ();
            else if (ip_is (word, "help"))
                ip_die (-2);
            if (address)
                ip_fail (255, "Error: duplicate \"address\": \"%s\" is the second value.", word);
            address = word;
        }
    }
    if (!device)
        ip_fail (255, "Not enough information: \"dev\" is required.");
    memset (&q, 0, sizeof q);
    snprintf (q.ifr_name, sizeof q.ifr_name, "%s", device);
    if (address) {
        uint8_t b[32] = { 0 };
        size_t n = ip_read_mac (address, b, sizeof b);
        if (n != 6)
            ip_fail (1, "Error: Invalid address length %zu - must be 6 bytes", n);
        memcpy (q.ifr_hwaddr.sa_data, b, 6);
    }
    int fd = socket (AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), rc = fd < 0 ? -1 : ioctl (fd, request, &q), e = errno;
    if (fd >= 0)
        close (fd);
    if (rc < 0)
        ip_fail (1, "ioctl: %s", strerror (e));
    return 0;
}

static const char im_maddr_usage[] =
    "Usage: ip maddress [ add | del ] MULTIADDR dev DEVICE\n"
    "       ip maddress show [ dev DEVICE ]\n";

static int
im_maddr (void)
{
    const char *word = ip.w ? ip_need () : "show";
    if (ip_is (word, "add"))
        return im_change_member (SIOCADDMULTI);
    if (ip_is (word, "delete"))
        return im_change_member (SIOCDELMULTI);
    if (ip_is (word, "show") || ip_is (word, "list") || ip_is (word, "lst"))
        return im_list_members ();
    if (ip_is (word, "help"))
        return -2;
    ip_fail (255, "Command \"%s\" is unknown, try \"ip maddr help\".", word);
}

/* ---- netconf ---- */

static void
im_show_netconf (const struct nlmsghdr *h, unsigned index)
{
    static const struct { int attr; const char *key; } flags[] = { { NETCONFA_FORWARDING, "forwarding" }, { NETCONFA_RP_FILTER, "rp_filter" },
        { NETCONFA_MC_FORWARDING, "mc_forwarding" }, { NETCONFA_PROXY_NEIGH, "proxy_neigh" },
        { NETCONFA_IGNORE_ROUTES_WITH_LINKDOWN, "ignore_routes_with_linkdown" }, { NETCONFA_INPUT, "input" } };
    ip_attrs tb[NETCONFA_MAX + 1];
    const struct netconfmsg *m = ip_message_attrs (h, sizeof *m, tb, NETCONFA_MAX);
    if (!m || (index && ip_value (tb[NETCONFA_IFINDEX]) != index))
        return;
    ip_open (NULL, '{');
    ip_put ("family", "%s ", ip_family_name (m->ncm_family));
    if (tb[NETCONFA_IFINDEX]) {
        int i = (int) ip_value (tb[NETCONFA_IFINDEX]);
        ip_put ("interface", "%s ", i == NETCONFA_IFINDEX_ALL ? "all" : i == NETCONFA_IFINDEX_DEFAULT ? "default" : ip_device ((unsigned) i));
    }
    for (size_t i = 0; i < sizeof flags / sizeof *flags; i++) {
        const struct rtattr *a = tb[flags[i].attr];
        if (!a)
            continue;
        unsigned long long v = ip_value (a);
        if (flags[i].attr == NETCONFA_RP_FILTER)
            ip_put ("rp_filter", "rp_filter %s ", v == 0 ? "off" : v == 1 ? "strict" : v == 2 ? "loose" : "unknown mode");
        else
            ip_put_on (flags[i].key, flags[i].key, v != 0);
    }
    ip_only ("\n");
    ip_close ();
}

static const char im_netconf_usage[] = "Usage: ip netconf [ show [ dev DEVICE ] ]\n";

static int
im_netconf (void)
{
    const char *word = ip.w ? ip_need () : "show";
    unsigned index = 0;
    if (ip_is (word, "help"))
        return -2;
    if (!ip_is (word, "show") && !ip_is (word, "list") && !ip_is (word, "lst"))
        ip_fail (255, "Command \"%s\" is unknown, try \"ip netconf help\".", word);
    while (ip.w)
        if (ip_same (ip_need (), "dev")) {
            const char *name = ip_need ();
            if (!(index = ip_index (name)))
                ip_fail (1, "Device \"%s\" does not exist.", name);
        }
    static const int families[] = {AF_INET, AF_INET6, AF_MPLS};
    int multiple = index && !ip.family;
    if (!index || multiple) ip_begin ();
    for (int k = 0; k < (multiple ? 3 : 1); k++) {
        struct ip_request r;
        struct ip_answer answer;
        struct netconfmsg *m = ip_request_of (&r, RTM_GETNETCONF, index ? 0 : NLM_F_DUMP, sizeof *m);
        m->ncm_family = multiple ? families[k] : ip.family;
        if (index)
            ip_add_u32 (&r, NETCONFA_IFINDEX, index);
        if (ip_ask (&r, &answer, multiple) < 0) {
            if (multiple) continue;
            return index ? 2 : 1;
        }
        if (index && !multiple) ip_begin ();
        for (struct ip_message *a = answer.first; a; a = a->next)
            if (a->h.nlmsg_type == RTM_NEWNETCONF)
                im_show_netconf (&a->h, index);
    }
    ip_end ();
    return 0;
}

/* ---- tuntap ---- */

/* TUN descriptors expose the interface name in their fdinfo entry. */
static void
im_tun_processes (const char *name)
{
    ip_line ();
    ip_only ("\tAttached to processes:");
    ip_open ("processes", '[');
    DIR *proc = opendir ("/proc");
    for (struct dirent *p; proc && (p = readdir (proc));) {
        if (!isdigit ((unsigned char) *p->d_name))
            continue;
        char path[320], line[128];
        snprintf (path, sizeof path, "/proc/%s/fdinfo", p->d_name);
        DIR *info = opendir (path);
        for (struct dirent *e; info && (e = readdir (info));) {
            if (!isdigit ((unsigned char) *e->d_name))
                continue;
            int fd = openat (dirfd (info), e->d_name, O_RDONLY | O_CLOEXEC);
            if (fd < 0)
                continue;
            FILE *f = fdopen (fd, "r");
            if (!f) {
                close (fd);
                continue;
            }
            int match = 0;
            while (fgets (line, sizeof line, f)) {
                if (strncmp (line, "iff:\t", 5))
                    continue;
                line[strcspn (line, "\n")] = 0;
                match = !strcmp (name, line + 5);
                break;
            }
            fclose (f);
            if (!match)
                continue;
            snprintf (path, sizeof path, "/proc/%s/comm", p->d_name);
            f = fopen (path, "re");
            if (f) {
                if (fgets (line, sizeof line, f)) {
                    line[strcspn (line, "\n")] = 0;
                    ip_put ("name", "%s", line);
                    ip_put_u ("pid", "(%llu)", strtoul (p->d_name, NULL, 10));
                }
                fclose (f);
            }
        }
        if (info)
            closedir (info);
    }
    if (proc)
        closedir (proc);
    ip_close ();
}

static int
im_list_tuntap (void)
{
    struct ip_filter f = { .kind = "tun" };
    struct ip_answer links;
    if (il_get_links (&links, &f) < 0)
        return 1;
    ip_begin ();
    for (struct ip_message *a = links.first; a; a = a->next) {
        ip_attrs tb[IFLA_MAX + 1], in[IFLA_INFO_MAX + 1], tun[IFLA_TUN_MAX + 1];
        struct ifinfomsg *i = ip_message_attrs (&a->h, sizeof *i, tb, IFLA_MAX);
        if (!i || !il_link_wanted (i, tb, &f))
            continue;
        ip_nested (in, IFLA_INFO_MAX, tb[IFLA_LINKINFO]);
        ip_nested (tun, IFLA_TUN_MAX, in[IFLA_INFO_DATA]);
        int tap = ip_value (tun[IFLA_TUN_TYPE]) == IFF_TAP;
        ip_open (NULL, '{');
        ip_put ("ifname", "%s:", ip_string (tb[IFLA_IFNAME]));
        ip_open ("flags", '[');
        ip_put ("", " %s", tap ? "tap" : "tun");
        if (ip_value (tun[IFLA_TUN_PI]))
            ip_put ("", " %s", "pi");
        if (ip_value (tun[IFLA_TUN_MULTI_QUEUE]))
            ip_put ("", " %s", "multi_queue");
        if (ip_value (tun[IFLA_TUN_VNET_HDR]))
            ip_put ("", " %s", "vnet_hdr");
        if (ip_value (tun[IFLA_TUN_PERSIST]))
            ip_put ("", " %s", "persist");
        if (ip_value (tun[IFLA_TUN_PI]))
            ip_put ("", " %s", "filter");
        ip_close ();
        if (tun[IFLA_TUN_OWNER])
            ip_put_u ("user", " user %llu", ip_value (tun[IFLA_TUN_OWNER]));
        if (tun[IFLA_TUN_GROUP])
            ip_put_u ("group", " group %llu", ip_value (tun[IFLA_TUN_GROUP]));
        if (ip.details)
            im_tun_processes (ip_string (tb[IFLA_IFNAME]));
        ip_only ("\n");
        ip_close ();
    }
    ip_end ();
    return 0;
}

static int
im_change_tuntap (int del)
{
    struct ifreq q;
    unsigned flags = 0;
    long user = -1, group = -1;
    int named = 0;
    memset (&q, 0, sizeof q);
    q.ifr_flags = IFF_NO_PI;
    while (ip.w) {
        const char *word = ip_full (ip_need (), "mode user group pi one_queue vnet_hdr multi_queue dev name help");
        unsigned long long v;
        if (ip_same (word, "mode")) {
            word = ip_need ();
            unsigned mode = ip_is (word, "tun") ? IFF_TUN : ip_is (word, "tap") ? IFF_TAP : 0;
            if (!mode)
                ip_fail (255, "Unknown tunnel mode \"%s\"", word);
            if (flags & (IFF_TUN | IFF_TAP))
                ip_fail (255, "You managed to ask for more than one tunnel mode.");
            flags |= mode;
        } else if (ip_same (word, "user")) {
            word = ip_need ();
            struct passwd *p = ip_number (word, UINT32_MAX - 1, &v) ? getpwnam (word) : NULL;
            if (!p && ip_number (word, UINT32_MAX - 1, &v))
                ip_fail (255, "invalid user \"%s\"", word);
            user = p ? (long) p->pw_uid : (long) v;
        } else if (ip_same (word, "group")) {
            word = ip_need ();
            struct group *g = ip_number (word, UINT32_MAX - 1, &v) ? getgrnam (word) : NULL;
            if (!g && ip_number (word, UINT32_MAX - 1, &v))
                ip_fail (255, "invalid group \"%s\"", word);
            group = g ? (long) g->gr_gid : (long) v;
        } else if (ip_same (word, "pi"))
            q.ifr_flags &= (short) ~IFF_NO_PI;
        else if (ip_same (word, "one_queue"))
            flags |= IFF_ONE_QUEUE;
        else if (ip_same (word, "vnet_hdr"))
            flags |= IFF_VNET_HDR;
        else if (ip_same (word, "multi_queue"))
            flags |= IFF_MULTI_QUEUE;
        else {
            int dev = ip_same (word, "dev");
            if (dev || ip_same (word, "name"))
                word = ip_need ();
            else if (ip_is (word, "help"))
                ip_die (-2);
            if (named++ && !dev)
                ip_twice ("name", word);
            if (!im_name_ok (word))
                ip_bad (word, "\"name\" not a valid ifname");
            snprintf (q.ifr_name, sizeof q.ifr_name, "%s", word);
        }
    }
    if (!(flags & (IFF_TUN | IFF_TAP)))
        ip_fail (1, "You failed to specify a tunnel mode");
    q.ifr_flags = (short) (q.ifr_flags | (int) flags);
    if (!del)
        q.ifr_flags |= (short) IFF_TUN_EXCL;
    int fd = open ("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        ip_fail (1, "open: %s", strerror (errno));
    const char *what = NULL;
    if (ioctl (fd, TUNSETIFF, &q) < 0)
        what = "ioctl(TUNSETIFF)";
    else if (user >= 0 && ioctl (fd, TUNSETOWNER, user) < 0)
        what = "ioctl(TUNSETOWNER)";
    else if (group >= 0 && ioctl (fd, TUNSETGROUP, group) < 0)
        what = "ioctl(TUNSETGROUP)";
    else if (ioctl (fd, TUNSETPERSIST, (long) !del) < 0)
        what = "ioctl(TUNSETPERSIST)";
    int e = errno;
    close (fd);
    if (what)
        ip_fail (1, "%s: %s", what, strerror (e));
    return 0;
}

static const char im_tuntap_usage[] =
    "Usage: ip tuntap { add | del | show | list | help } [ dev DEVICE ] [ mode { tun | tap } ]\n"
    "                 [ user USER ] [ group GROUP ] [ one_queue ] [ pi ] [ vnet_hdr ]\n"
    "                 [ multi_queue ]\n";

static int
im_tuntap (void)
{
    const char *word = ip.w ? ip_need () : "show";
    if (ip_is (word, "add"))
        return im_change_tuntap (0);
    if (ip_is (word, "delete"))
        return im_change_tuntap (1);
    if (ip_is (word, "show") || ip_is (word, "list") || ip_is (word, "lst"))
        return im_list_tuntap ();
    if (ip_is (word, "help"))
        return -2;
    ip_fail (255, "Command \"%s\" is unknown, try \"ip tuntap help\".", word);
}

/* ---- vrf ---- */

static int
im_same_netns (const char *name, void *data)
{
    struct in_search *s = data;
    struct stat st;
    if (stat (in_path (name), &st) < 0 || st.st_dev != s->st.st_dev || st.st_ino != s->st.st_ino)
        return 0;
    s->name = name;
    return 1;
}

/* What stands before the name of a VRF in the control groups of the network
   namespace of the process PID: "/vrf/", or "/NAME-ns/vrf/" in one with a name. */
static const char *
im_vrf_mark (const char *pid)
{
    struct in_search s = { .all = 0 };
    if (stat (ip_text ("/proc/%s/ns/net", pid), &s.st) == 0)
        in_each (im_same_netns, &s);
    return s.name ? ip_text ("/%s-ns/vrf/", s.name) : "/vrf/";
}

/* The VRF that the process PID is in, by the name of its control group. */
static const char *
im_vrf_of (const char *pid)
{
    char line[4096];
    const char *name = NULL, *mark = im_vrf_mark (pid);
    FILE *f = fopen (ip_text ("/proc/%s/cgroup", pid), "re");
    if (!f)
        return NULL;
    while (!name && fgets (line, sizeof line, f)) {
        char *at = strstr (line, "::/") ? strstr (line, mark) : NULL;
        if (at) {
            at[strcspn (at, "\n")] = '\0';
            name = ip_copy (at + strlen (mark));
        }
    }
    fclose (f);
    return name ? name : "";
}

static int
im_list_vrfs (const char *only)
{
    struct ip_filter f = { .kind = "vrf" };
    struct ip_answer links;
    int n = 0;
    if (only && !(f.index = ip_index (only)))
        ip_fail (IP_SOFT, "Invalid VRF");
    if (il_get_links (&links, &f) < 0)
        return 1;
    ip_begin ();
    if (!only)
        ip_only ("%-16s  %5s\n%s\n", "Name", "Table", "-----------------------");
    for (struct ip_message *a = links.first; a; a = a->next) {
        ip_attrs tb[IFLA_MAX + 1], in[IFLA_INFO_MAX + 1], vrf[IFLA_VRF_MAX + 1];
        struct ifinfomsg *i = ip_message_attrs (&a->h, sizeof *i, tb, IFLA_MAX);
        if (!i || !il_link_wanted (i, tb, &f))
            continue;
        ip_nested (in, IFLA_INFO_MAX, tb[IFLA_LINKINFO]);
        ip_nested (vrf, IFLA_VRF_MAX, in[IFLA_INFO_DATA]);
        n++;
        ip_open (NULL, '{');
        ip_put ("name", only ? "%s" : "%-16s", ip_string (tb[IFLA_IFNAME]));
        ip_put_u ("table", only ? " %llu\n" : " %5llu\n", ip_value (vrf[IFLA_VRF_TABLE]));
        ip_close ();
    }
    ip_end ();
    if (!n && only)
        ip_fail (IP_SOFT, "Invalid VRF");
    if (!n)
        ip_only ("No VRF has been configured\n");
    return 0;
}

/* Make PATH and what is missing on the way to it. */
static int
im_make_path (const char *path)
{
    char *copy = ip_copy (path);
    for (char *s = copy + 1; (s = strchr (s, '/')); *s++ = '/') {
        *s = '\0';
        if (mkdir (copy, 0755) < 0 && errno != EEXIST && access (copy, F_OK))
            return -1;
    }
    return mkdir (copy, 0755) < 0 && errno != EEXIST ? -1 : 0;
}

/* Go into the control group of the VRF NAME, whose sockets belong to the
   device INDEX; 0 is the group outside of all. 0, or -1 after a message. */
static int
im_vrf_enter (const char *name, unsigned index)
{
    char line[8192], type[64], at[4097], *mount_at = NULL, *own = NULL;
    FILE *f = fopen ("/proc/mounts", "re");
    while (f && !mount_at && fgets (line, sizeof line, f))
        if (sscanf (line, "%*s %4096s %63s", at, type) == 2 && !strcmp (type, "cgroup2")) {
            char *to = mount_at = ip_copy (at);
            /* Spaces and such stand there as octal numbers. */
            for (const char *s = at; *s; s++)
                if (*s == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] && s[3])
                    *to++ = (char) ((s[1] - '0') << 6 | (s[2] - '0') << 3 | (s[3] - '0')), s += 3;
                else
                    *to++ = *s;
            *to = '\0';
        }
    if (f)
        fclose (f);
    if (!mount_at) {
        mount_at = ip_copy ("/var/run/cgroup2");
        if (im_make_path (mount_at) < 0 || mount ("none", mount_at, "cgroup2", 0, NULL) < 0) {
            fprintf (stderr, "Failed to mount cgroup2: %s\n", strerror (errno));
            return -1;
        }
    }
    f = fopen ("/proc/self/cgroup", "re");
    while (f && !own && fgets (line, sizeof line, f))
        if (!strncmp (line, "0::", 3)) {
            line[strcspn (line, "\n")] = '\0';
            own = ip_copy (line + 3);
        }
    if (f)
        fclose (f);
    if (!own) {
        fputs ("Failed to find the control group of this process\n", stderr);
        return -1;
    }
    /* Beside the group of a VRF that this process may be in already. */
    char *mark = ip_copy (im_vrf_mark ("self")), *cut;
    if ((cut = strstr (own, "/vrf/")))
        *cut = '\0';
    size_t n = strlen (own), m = strlen (mark) - 1;
    mark[m] = '\0';                     /* "/vrf" */
    if (n >= 4 && !strcmp (own + n - 4, "/vrf"))
        own[n -= 4] = '\0';
    if (n >= m - 4 && !strncmp (own + n - (m - 4), mark, m - 4))
        own[n -= m - 4] = '\0';
    if (n && own[n - 1] == '/')
        own[n - 1] = '\0';
    const char *path = ip_text ("%s%s%s%s", mount_at, own, mark, index ? ip_text ("/%s", name) : "");
    if (im_make_path (path) < 0) {
        fprintf (stderr, "Failed to make the control group %s: %s\n", path, strerror (errno));
        return -1;
    }
    if (index) {
        /* A program for every new socket of the group: it writes the number of
           the device into the first member of the socket, and allows it. */
        struct bpf_insn code[] = {
            { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_2, .imm = (int) index },
            { .code = BPF_STX | BPF_MEM | BPF_W, .dst_reg = BPF_REG_1, .src_reg = BPF_REG_2, .off = offsetof (struct bpf_sock, bound_dev_if) },
            { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = 1 },
            { .code = BPF_JMP | BPF_EXIT } };
        union bpf_attr a;
        int group = open (path, O_RDONLY | O_DIRECTORY | O_CLOEXEC), program, rc;
        if (group < 0) {
            fprintf (stderr, "Failed to open cgroup path: '%s'\n", strerror (errno));
            return -1;
        }
        memset (&a, 0, sizeof a);
        a.prog_type = BPF_PROG_TYPE_CGROUP_SOCK;
        a.insns = (uint64_t) (uintptr_t) code;
        a.insn_cnt = sizeof code / sizeof *code;
        a.license = (uint64_t) (uintptr_t) "Dual MIT/GPL";
        a.expected_attach_type = BPF_CGROUP_INET_SOCK_CREATE;
        program = (int) syscall (SYS_bpf, BPF_PROG_LOAD, &a, sizeof a);
        if (program < 0) {
            fprintf (stderr, "Failed to load BPF prog: '%s'\n", strerror (errno));
            close (group);
            return -1;
        }
        memset (&a, 0, sizeof a);
        a.target_fd = (uint32_t) group;
        a.attach_bpf_fd = (uint32_t) program;
        a.attach_type = BPF_CGROUP_INET_SOCK_CREATE;
        rc = (int) syscall (SYS_bpf, BPF_PROG_ATTACH, &a, sizeof a);
        int why = errno;
        close (group);
        close (program);
        if (rc < 0) {
            fprintf (stderr, "Failed to attach prog to cgroup: '%s'\n", strerror (why));
            return -1;
        }
    }
    int fd = open (ip_text ("%s/cgroup.procs", path), O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf (stderr, "Failed to open cgroups.procs file: %s.\n", strerror (errno));
        return -1;
    }
    if (write (fd, "0", 1) != 1) {
        fprintf (stderr, "Failed to join cgroup: %s\n", strerror (errno));
        close (fd);
        return -1;
    }
    close (fd);
    return 0;
}

static const char im_vrf_usage[] =
    "Usage: ip vrf show [ NAME ]\n"
    "       ip vrf exec NAME COMMAND ...\n"
    "       ip vrf identify [ PID ]\n"
    "       ip vrf pids NAME\n";

static int
im_vrf (void)
{
    const char *word = ip.w ? ip_full (ip_need (), "identify pids exec show list lst help") : "show";
    if (ip_is (word, "show") || ip_is (word, "list") || ip_is (word, "lst"))
        return im_list_vrfs (ip.w ? ip_need () : NULL);
    if (ip_same (word, "identify")) {
        unsigned long long v;
        const char *pid = ip.w ? ip_need () : NULL;
        if (ip.w)
            ip_bad2 (ip_word (), "Extra arguments specified");
        if (pid && ip_number (pid, INT_MAX, &v) < 0)
            ip_bad2 (pid, "Invalid pid");
        const char *name = im_vrf_of (pid ? pid : "self");
        if (!name)
            ip_fail (1, "Failed to lookup vrf association: %s", strerror (ENOENT));
        if (*name)
            puts (name);
        return 0;
    }
    if (ip_same (word, "pids")) {
        if (!ip.w || ip.w->next)
            ip_fail (1, "Invalid arguments");
        const char *name = ip_need ();
        struct ip_filter f = { .kind = "vrf", .index = ip_index (name) };
        struct ip_answer links = { 0 };
        ip_attrs tb[IFLA_MAX + 1];
        if (!f.index || il_get_links (&links, &f) < 0 || !links.first || !ip_message_attrs (&links.first->h, sizeof (struct ifinfomsg), tb, IFLA_MAX)
            || !il_link_wanted (NLMSG_DATA (&links.first->h), tb, &f))
            ip_fail (1, "Invalid VRF name");
        DIR *d = opendir ("/proc");
        for (struct dirent *e; d && (e = readdir (d));) {
            const char *in = isdigit ((unsigned char) *e->d_name) ? im_vrf_of (e->d_name) : NULL;
            if (!in || strcmp (in, name))
                continue;
            char comm[64] = "";
            FILE *c = fopen (ip_text ("/proc/%s/comm", e->d_name), "re");
            if (c) {
                if (fgets (comm, sizeof comm, c))
                    comm[strcspn (comm, "\n")] = '\0';
                fclose (c);
            }
            printf ("%5s  %s\n", e->d_name, comm);
        }
        if (d)
            closedir (d);
        return 0;
    }
    if (ip_same (word, "exec")) {
        if (!ip.w)
            ip_fail (1, "No VRF name specified");
        const char *name = ip_need ();
        if (!ip.w)
            ip_fail (1, "No command specified");
        unsigned index = ip_same (name, "default") ? 0 : il_find_vrf (name);
        if (!index && strcmp (name, "default"))
            ip_fail (IP_SOFT, "Invalid VRF name");
        return in_run (im_vrf_enter, name, index);
    }
    if (ip_is (word, "help"))
        return -2;
    ip_fail (255, "Command \"%s\" is unknown, try \"ip vrf help\".", word);
}

/* ---- monitor ---- */

static void
im_report (const struct nlmsghdr *h, unsigned index, int label)
{
    ip_attrs tb[IFLA_MAX + 1];
    int type = h->nlmsg_type, del = type % 4 == 1;
    static const struct { int type; const char *label; } kinds[] = { { RTM_NEWLINK, "[LINK]" }, { RTM_NEWADDR, "[ADDR]" }, { RTM_NEWROUTE, "[ROUTE]" },
        { RTM_NEWNEIGH, "[NEIGH]" }, { RTM_NEWRULE, "[RULE]" }, { RTM_NEWNETCONF, "[NETCONF]" }, { RTM_NEWNSID, "[NSID]" },
        { IH_NEW, "[NEXTHOP]" } };
    size_t k = 0;
    while (k < sizeof kinds / sizeof *kinds && kinds[k].type != type - del)
        k++;
    if (k == sizeof kinds / sizeof *kinds)
        return;
    struct ip_filter lf = { .family = ip.family, .index = index, .no_queue = 1 };
    struct ir_filter rf = { .family = ip.family, .oif = index };
    struct im_neigh_filter nf = { .family = ip.family, .index = index, .state = 0x1ff };
    const char *head = NULL;
    void *m = NULL;
    switch (type - del) {
    case RTM_NEWLINK:
        m = ip_message_attrs (h, sizeof (struct ifinfomsg), tb, IFLA_MAX);
        if (!m || !il_link_wanted (m, tb, &lf))
            return;
        if (tb[IFLA_IFNAME])
            ip_see ((unsigned) ((struct ifinfomsg *) m)->ifi_index, ip_string (tb[IFLA_IFNAME]));
        break;
    case RTM_NEWADDR:
        m = ip_message_attrs (h, sizeof (struct ifaddrmsg), tb, IFA_MAX);
        if (!m || !il_address_wanted (m, tb, &lf))
            return;
        break;
    case RTM_NEWROUTE:
        m = ip_message_attrs (h, sizeof (struct rtmsg), tb, RTA_MAX);
        if (!m || !ir_wanted (m, tb, &rf))
            return;
        break;
    case RTM_NEWNEIGH:
        m = ip_message_attrs (h, sizeof (struct ndmsg), tb, NDA_MAX);
        if (!m || !im_neigh_wanted (m, tb, &nf))
            return;
        break;
    case RTM_NEWRULE:
        m = ip_message_attrs (h, sizeof (struct fib_rule_hdr), tb, FRA_MAX);
        if (!m || (ip.family && ((struct fib_rule_hdr *) m)->family != ip.family))
            return;
        break;
    case RTM_NEWNETCONF:
        m = ip_message_attrs (h, sizeof (struct netconfmsg), tb, NETCONFA_MAX);
        if (!m || (ip.family && ((struct netconfmsg *) m)->ncm_family != ip.family) || (index && ip_value (tb[NETCONFA_IFINDEX]) != index))
            return;
        break;
    case IH_NEW:
        m = ip_message_attrs (h, sizeof (struct ih_head), tb, IH_MOST);
        if (!m)
            return;
        break;
    default:
        m = ip_message_attrs (h, sizeof (struct rtgenmsg), tb, NETNSA_MAX);
        if (!m)
            return;
        head = ip_netns_name ((int) ip_value (tb[NETNSA_NSID]));
    }
    ip_time ();
    if (label)
        fputs (kinds[k].label, stdout);
    if (del)
        fputs ("Deleted ", stdout);
    switch (type - del) {
    case RTM_NEWLINK:
        if (ip.brief)
            il_show_brief (m, tb, 0);
        else {
            il_show_link (m, tb, &lf);
            puts ("");
        }
        break;
    case RTM_NEWADDR: il_show_address (m, tb, 1); break;
    case RTM_NEWROUTE:
        ir_show (m, tb, &rf);
        puts ("");
        break;
    case RTM_NEWNEIGH: im_show_neigh (m, tb, &nf); break;
    case RTM_NEWRULE: im_show_rule (m, tb); break;
    case RTM_NEWNETCONF: im_show_netconf (h, 0); break;
    case IH_NEW:
        ih_show (m, tb);
        puts ("");
        break;
    default:
        printf ("nsid %llu ", ip_value (tb[NETNSA_NSID]));
        if (head)
            printf ("(iproute2 netns name: %s)", head);
        puts ("");
    }
}

static const char im_monitor_usage[] =
    "Usage: ip monitor [ all | OBJECT ... ] [ label ] [ dev DEVICE ]\n"
    "OBJECT := address | link | neigh | netconf | nexthop | nsid | route | rule\n";

static int
im_monitor (void)
{
    static const struct { const char *name; int inet, inet6; } objects[] = {
        { "link", RTNLGRP_LINK, 0 }, { "address", RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV6_IFADDR }, { "route", RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV6_ROUTE },
        { "neigh", RTNLGRP_NEIGH, 0 }, { "rule", RTNLGRP_IPV4_RULE, RTNLGRP_IPV6_RULE }, { "netconf", RTNLGRP_IPV4_NETCONF, RTNLGRP_IPV6_NETCONF },
        { "nsid", RTNLGRP_NSID, 0 }, { "nexthop", IH_GROUP_OF_EVENTS, 0 } };
    enum { OBJECTS = sizeof objects / sizeof *objects };
    static _Alignas (struct nlmsghdr) char buf[256 * 1024];
    unsigned chosen = 0, index = 0;
    int label = 0, room = 1 << 20;
    const char *device = NULL;

    while (ip.w) {
        const char *word = ip_need ();
        size_t i = 0;
        while (i < OBJECTS && !ip_is (word, objects[i].name))
            i++;
        if (ip_same (word, "file") || ip_same (word, "all-nsid"))
            ip_fail (1, "ip monitor: %s is not supported here.", word);
        else if (ip_is (word, "label"))
            label = 1;
        else if (i < OBJECTS)
            chosen |= 1u << i;
        else if (ip_same (word, "all"))
            label = 1, chosen = (1u << OBJECTS) - 1;
        else if (ip_is (word, "help"))
            return -2;
        else if (ip_same (word, "dev"))
            device = ip_need ();
        else if (ip_is (word, "mroute") || ip_is (word, "maddress") || ip_is (word, "acaddress") || ip_is (word, "prefix") || ip_is (word, "stats"))
            ip_fail (1, "ip monitor: %s is not supported here.", word);
        else
            ip_fail (255, "Argument \"%s\" is unknown, try \"ip monitor help\".", word);
    }
    if (device && !(index = ip_index (device)))
        ip_no_device (device);
    ip.json = 0;
    /* The names of the devices, for when they are gone. */
    ip_remember = 1;
    struct ip_filter all = { 0 };
    struct ip_answer links;
    if (il_get_links (&links, &all) == 0)
        for (struct ip_message *a = links.first; a; a = a->next) {
            ip_attrs tb[IFLA_MAX + 1];
            struct ifinfomsg *i = ip_message_attrs (&a->h, sizeof *i, tb, IFLA_MAX);
            if (i && tb[IFLA_IFNAME])
                ip_see ((unsigned) i->ifi_index, ip_string (tb[IFLA_IFNAME]));
        }
    struct sockaddr_nl at = { .nl_family = AF_NETLINK };
    int fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0 || bind (fd, (struct sockaddr *) &at, sizeof at) < 0)
        ip_fail (1, "Cannot open netlink socket: %s", strerror (errno));
    setsockopt (fd, SOL_SOCKET, SO_RCVBUF, &room, sizeof room);
    for (int i = 0; i < OBJECTS; i++) {
        if (chosen && !(chosen & 1u << i))
            continue;
        if (!objects[i].inet6 || ip.family != AF_INET6)
            setsockopt (fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &objects[i].inet, sizeof (int));
        if (objects[i].inet6 && ip.family != AF_INET)
            setsockopt (fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &objects[i].inet6, sizeof (int));
    }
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
            im_report (h, index, label);
            /* What a report needed goes again, but not what is still used. */
            if (seen == ip_seen_list && ip_names_quiet ())
                ip_free_until (kept);
        }
        if (fflush (stdout) < 0 || ferror (stdout))
            return 1;
    }
}

#endif
