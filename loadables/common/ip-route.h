/* SPDX-License-Identifier: MIT */
/* ip route. */
#ifndef BASHOS_IP_ROUTE_H
#define BASHOS_IP_ROUTE_H

static const struct ip_label ir_types[] = {
    { RTN_UNSPEC, "none" }, { RTN_UNICAST, "unicast" }, { RTN_LOCAL, "local" }, { RTN_BROADCAST, "broadcast" }, { RTN_ANYCAST, "anycast" },
    { RTN_MULTICAST, "multicast" }, { RTN_BLACKHOLE, "blackhole" }, { RTN_UNREACHABLE, "unreachable" }, { RTN_PROHIBIT, "prohibit" },
    { RTN_THROW, "throw" }, { RTN_NAT, "nat" }, { RTN_XRESOLVE, "xresolve" }, { 0, NULL } };

static const char *const ir_metrics[] = { NULL, NULL, "mtu", "window", "rtt", "rttvar", "ssthresh", "cwnd", "advmss", "reordering", "hoplimit",
    "initcwnd", "features", "rto_min", "initrwnd", "quickack", "congctl", "fastopen_no_cookie" };

struct ir_filter {
    int family, one_table, cached, get, vrf;
    unsigned table;                     /* with one_table */
    int have_proto, have_scope, have_type, have_tos, have_metric;
    unsigned proto, scope, type, tos, oif, iif, metric;
    struct ip_prefix root, match, via, src, from;
    int have_root, have_match, have_via, have_src, have_from;
};

/* Whether a whole hop is at H, with N bytes left. */
static int
ir_hop_ok (const struct rtnexthop *h, int n)
{
    return n >= (int) sizeof *h && RTNH_OK (h, n);
}

static int
ir_type (const char *word, unsigned *type)
{
    unsigned long long v;
    word = ip_full (word, "=local =nat =throw unreachable unicast broadcast blackhole anycast multicast prohibit");
    for (const struct ip_label *l = ir_types + 1; l->name; l++)
        if (ip_same (word, l->name))
            return *type = l->number, 0;
    if (ip_number (word, 255, &v) < 0)
        return -1;
    *type = (unsigned) v;
    return 0;
}

static unsigned
ir_vrf (const char *name)
{
    unsigned index = il_find_vrf (name);
    if (!index)
        ip_bad2 (name, "Invalid VRF");
    return index;
}

static unsigned
ir_table (const struct rtmsg *m, ip_attrs *tb)
{
    return tb[RTA_TABLE] ? (unsigned) ip_value (tb[RTA_TABLE]) : m->rtm_table;
}

static int
ir_wanted (const struct rtmsg *m, ip_attrs *tb, const struct ir_filter *f)
{
    static const uint8_t none[16];
    const void *dst = tb[RTA_DST] ? RTA_DATA (tb[RTA_DST]) : none;
    if ((f->family && m->rtm_family != f->family) || !(m->rtm_flags & RTM_F_CLONED) != !f->cached)
        return 0;
    if ((f->one_table && ir_table (m, tb) != f->table) || (f->have_proto && m->rtm_protocol != f->proto) || (f->have_type && m->rtm_type != f->type))
        return 0;
    if (f->vrf && !f->have_type && (m->rtm_type == RTN_LOCAL || m->rtm_type == RTN_BROADCAST))
        return 0;
    if ((f->have_scope && m->rtm_scope != f->scope) || (f->have_tos && m->rtm_tos != f->tos))
        return 0;
    if (f->have_metric && ip_value (tb[RTA_PRIORITY]) != f->metric)
        return 0;
    if (f->iif && ip_value (tb[RTA_IIF]) != f->iif)
        return 0;
    if (f->have_root && f->root.family && (m->rtm_family != f->root.family || m->rtm_dst_len < f->root.bits || !ip_agree (dst, f->root.b, f->root.bits)))
        return 0;
    if (f->have_match && f->match.family && (m->rtm_family != f->match.family || m->rtm_dst_len > f->match.bits || !ip_agree (dst, f->match.b, m->rtm_dst_len)))
        return 0;
    if (f->have_match && !f->match.family && m->rtm_dst_len)
        return 0;
    if (f->have_src && (m->rtm_family != f->src.family || !tb[RTA_PREFSRC] || !ip_agree (RTA_DATA (tb[RTA_PREFSRC]), f->src.b, f->src.bits)))
        return 0;
    if (f->have_from && f->from.family
        && (m->rtm_family != f->from.family || !tb[RTA_SRC] || m->rtm_src_len < f->from.bits || !ip_agree (RTA_DATA (tb[RTA_SRC]), f->from.b, f->from.bits)))
        return 0;
    if (f->have_via) {
        const struct rtattr *a = tb[RTA_GATEWAY];
        int family = m->rtm_family;
        const char *b = a ? RTA_DATA (a) : NULL;
        if (!a && ip_size (tb[RTA_VIA]) > sizeof (struct rtvia)) {
            struct rtvia v;
            memcpy (&v, RTA_DATA (tb[RTA_VIA]), sizeof v);
            family = v.rtvia_family;
            b = (char *) RTA_DATA (tb[RTA_VIA]) + sizeof v;
        }
        if (!b || family != f->via.family || !ip_agree (b, f->via.b, f->via.bits))
            return 0;
    }
    if (f->oif) {
        if (tb[RTA_OIF])
            return ip_value (tb[RTA_OIF]) == f->oif;
        int n = (int) ip_size (tb[RTA_MULTIPATH]);
        for (const struct rtnexthop *h = tb[RTA_MULTIPATH] ? RTA_DATA (tb[RTA_MULTIPATH]) : NULL; h && ir_hop_ok (h, n); n -= (int) RTNH_ALIGN (h->rtnh_len), h = RTNH_NEXT (h))
            if (h->rtnh_ifindex == (int) f->oif)
                return 1;
        return 0;
    }
    return 1;
}

static void
ir_show_flags (unsigned flags, unsigned route_flags)
{
    static const struct { unsigned bit; const char *name; } names[] = { { RTNH_F_DEAD, "dead" }, { RTNH_F_ONLINK, "onlink" },
        { RTNH_F_PERVASIVE, "pervasive" }, { RTNH_F_OFFLOAD, "offload" }, { RTNH_F_TRAP, "trap" }, { RTNH_F_LINKDOWN, "linkdown" },
        { RTNH_F_UNRESOLVED, "unresolved" } };
    ip_open ("flags", '[');
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (flags & names[i].bit)
            ip_put ("", "%s ", names[i].name);
    if (route_flags & RTM_F_NOTIFY)
        ip_put ("", "%s ", "notify");
    if (route_flags & RTM_F_OFFLOAD)
        ip_put ("", "%s ", "rt_offload");
    if (route_flags & RTM_F_TRAP)
        ip_put ("", "%s ", "rt_trap");
    if (route_flags & RTM_F_OFFLOAD_FAILED)
        ip_put ("", "%s ", "rt_offload_failed");
    ip_close ();
}

static void
ir_show_realms (unsigned v)
{
    ip_open ("flow", '{');
    if (v >> 16)
        ip_put ("from", "realms %s/", ip_text ("%u", v >> 16));
    else
        ip_only ("realm ");
    ip_put ("to", "%s ", ip_text ("%u", v & 0xffff));
    ip_close ();
}

static void
ir_show_gateway (int family, ip_attrs *tb, const struct ir_filter *f)
{
    const char *form = "via ";
    if (tb[RTA_GATEWAY] && !(f->have_via && f->via.bits == ip_bits (f->via.family))) {
        ip_only ("%s", form);
        ip_put_in (ip_family_color (family), "gateway", "%s ", ip_host (family, tb[RTA_GATEWAY]));
    }
    if (ip_size (tb[RTA_VIA]) > sizeof (struct rtvia)) {
        struct rtvia v;
        memcpy (&v, RTA_DATA (tb[RTA_VIA]), sizeof v);
        ip_open ("via", '{');
        ip_only ("%s", form);
        ip_put ("family", "%s ", ip_family_name (v.rtvia_family));
        ip_put_in (ip_family_color (v.rtvia_family), "host", "%s ",
                   ip_address (v.rtvia_family, (char *) RTA_DATA (tb[RTA_VIA]) + sizeof v, ip_size (tb[RTA_VIA]) - sizeof v));
        ip_close ();
    }
}

static void ih_show_info (uint32_t);    /* ip-nexthop.h */
static int iu_save_routes (void), iu_restore_routes (void), iu_show_routes (void);     /* ip-dump.h */

static void
ir_show_metrics (const struct rtattr *a)
{
    ip_attrs tb[RTAX_MAX + 1];
    unsigned lock;
    ip_nested (tb, RTAX_MAX, a);
    lock = (unsigned) ip_value (tb[RTAX_LOCK]);
    ip_open ("metrics", '[');
    ip_open (NULL, '{');
    for (int i = 2; i <= RTAX_MAX; i++) {
        const char *name = i < (int) (sizeof ir_metrics / sizeof *ir_metrics) ? ir_metrics[i] : ip_text ("metric%d", i);
        if (!tb[i])
            continue;
        unsigned v = (unsigned) ip_value (tb[i]);
        ip_only ("%s %s", name, lock & 1u << i ? "lock " : "");
        if (i == RTAX_CC_ALGO)
            ip_put ("congestion", "%s ", ip_string (tb[i]));
        else if (i == RTAX_FEATURES) {
            if (v & RTAX_FEATURE_ECN)
                ip_put_null ("ecn", "ecn ");
            if (v & RTAX_FEATURE_TCP_USEC_TS)
                ip_put_null ("tcp_usec_ts", "tcp_usec_ts ");
            v &= ~(unsigned) (RTAX_FEATURE_ECN | RTAX_FEATURE_TCP_USEC_TS);
            if (v)
                ip_put ("features", "%s ", ip_text ("%#x", v));
        } else if (i == RTAX_RTT || i == RTAX_RTTVAR || i == RTAX_RTO_MIN) {
            v /= i == RTAX_RTT ? 8 : i == RTAX_RTTVAR ? 4 : 1;
            if (ip.json || v < 1000)
                ip_put_u (name, "%llums ", v);
            else
                ip_only ("%gs ", v / 1000.0);
        } else if (i == RTAX_HOPLIMIT && v == UINT32_MAX && !ip.json)
            ip_only ("-1 ");
        else
            ip_put_u (name, "%llu ", v);
    }
    ip_close ();
    ip_close ();
}

static void
ir_show_cache (unsigned flags, ip_attrs *tb)
{
    static const struct { unsigned bit; const char *name; } names[] = { { 0x80000000u, "local" }, { 0x04000000u, "reject" }, { 0x20000000u, "mc" },
        { 0x10000000u, "brd" }, { 0x08000000u, "dnat" }, { 0x00800000u, "snat" }, { 0x02000000u, "masq" }, { 0x00020000u, "dst-direct" },
        { 0x01000000u, "redirect" }, { 0x00040000u, "redirected" }, { 0x00200000u, "fastroute" }, { 0x00010000u, "notify" }, { 0x00400000u, "tproxy" } };
    int any = 0;
    (void) tb;
    ip_open ("cache", '[');
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (flags & names[i].bit)
            ip_put ("", any++ ? ",%s" : "<%s", names[i].name);
    ip_only ("%s", any ? "> " : "");
    ip_close ();
}

static void
ir_show_times (int family, const struct rtattr *a)
{
    struct rta_cacheinfo c;
    static int hz;
    if (ip_size (a) < sizeof c)
        return;
    if (!hz)
        hz = (int) sysconf (_SC_CLK_TCK);
    memcpy (&c, RTA_DATA (a), sizeof c);
    if (c.rta_expires) {
        if (ip.json) {
            ip_json_next ("expires");
            printf ("%d", (int) c.rta_expires / hz);
        } else
            printf ("expires %dsec ", (int) c.rta_expires / hz);
    }
    if (c.rta_error) {
        if (family == AF_INET6 || ip.json) {
            if (ip.json) {
                ip_json_next ("error");
                printf ("%d", (int) c.rta_error);
            } else
                printf ("error %d ", (int) c.rta_error);
        } else
            printf ("error %s ", strerror (-(int) c.rta_error));
    }
    if (ip.stats) {
        if (c.rta_clntref)
            ip_put_u ("users", "users %llu ", c.rta_clntref);
        if (c.rta_used)
            ip_put_u ("used", "used %llu ", c.rta_used);
        if (c.rta_lastuse)
            ip_put_u ("age", "age %llusec ", c.rta_lastuse / (unsigned) hz);
    }
}

static void
ir_show_prefix (const char *key, int family, const struct rtattr *a, int bits, const char *from)
{
    const char *text = a ? ip_host (family, a) : bits ? "0" : "default";
    if (from)
        ip_only ("%s", from);
    if (a && bits != (family == AF_MPLS ? 20 : ip_bits (family)))
        text = ip_text ("%s/%d", text, bits);
    else if (!a && bits)
        text = ip_text ("0/%d", bits);
    ip_put_in (a ? ip_family_color (family) : IP_PLAIN, key, "%s ", text);
}

static void
ir_show (const struct rtmsg *m, ip_attrs *tb, const struct ir_filter *f)
{
    int family = m->rtm_family, d = ip.details, cloned = !!(m->rtm_flags & RTM_F_CLONED);
    unsigned table = ir_table (m, tb);

    if (m->rtm_type != RTN_UNICAST || d)
        ip_put ("type", "%s ", ip.numeric ? ip_text ("%u", m->rtm_type) : ip_label_of (ir_types, m->rtm_type));
    ir_show_prefix ("dst", family, tb[RTA_DST], m->rtm_dst_len, NULL);
    if (tb[RTA_SRC])
        ir_show_prefix ("from", family, tb[RTA_SRC], m->rtm_src_len, "from ");
    else if (m->rtm_src_len)
        ip_put ("from", "from %s ", ip_text ("0/%u", m->rtm_src_len));
    if (tb[RTA_NEWDST])
        ip_put ("to", "as to %s ", ip_host (family, tb[RTA_NEWDST]));
    if (tb[RTA_NH_ID])
        ip_put_u ("nhid", "nhid %llu ", ip_value (tb[RTA_NH_ID]));
    ix_show (tb[RTA_ENCAP_TYPE], tb[RTA_ENCAP]);
    if (m->rtm_tos && !f->have_tos)
        ip_put ("tos", "tos %s ", ip_text ("0x%02x", m->rtm_tos));
    ir_show_gateway (family, tb, f);
    if (tb[RTA_OIF] && !f->oif) {
        ip_only ("dev ");
        ip_put_in (IP_CYAN, "dev", "%s ", ip_device ((unsigned) ip_value (tb[RTA_OIF])));
    }
    if (!f->one_table && table && (table != RT_TABLE_MAIN || d))
        ip_put ("table", "table %s ", ip_name (IP_OF_TABLES, table));
    if (!cloned) {
        if ((m->rtm_protocol != RTPROT_BOOT || d) && !f->have_proto)
            ip_put ("protocol", "proto %s ", ip_name (IP_OF_PROTOCOLS, m->rtm_protocol));
        if ((m->rtm_scope != RT_SCOPE_UNIVERSE || d) && !f->have_scope)
            ip_put ("scope", "scope %s ", ip_name (IP_OF_SCOPES, m->rtm_scope));
    }
    if (tb[RTA_PREFSRC] && !(f->have_src && f->src.bits == ip_bits (f->src.family))) {
        ip_only ("src ");
        ip_put_in (ip_family_color (family), "prefsrc", "%s ", ip_host (family, tb[RTA_PREFSRC]));
    }
    if (tb[RTA_PRIORITY] && !f->have_metric)
        ip_put_u ("metric", "metric %llu ", ip_value (tb[RTA_PRIORITY]));
    ir_show_flags (m->rtm_flags, m->rtm_flags);
    if (tb[RTA_MARK]) {
        unsigned long long v = ip_value (tb[RTA_MARK]);
        if (v)
            ip_put ("mark", "mark %s ", v >= 16 ? ip_text ("%#llx", v) : ip_text ("%llu", v));
    }
    if (tb[RTA_FLOW])
        ir_show_realms ((unsigned) ip_value (tb[RTA_FLOW]));
    if (tb[RTA_UID])
        ip_put_u ("uid", "uid %llu ", ip_value (tb[RTA_UID]));
    if (cloned && family == AF_INET) {
        ip_line ();
        ip_only ("    cache ");
        ir_show_cache (m->rtm_flags & ~0xffffu, tb);
        ir_show_times (family, tb[RTA_CACHEINFO]);
    } else if (cloned)
        ir_show_times (family, tb[RTA_CACHEINFO]);
    if (tb[RTA_METRICS])
        ir_show_metrics (tb[RTA_METRICS]);
    if (tb[RTA_IIF] && !f->iif)
        ip_put ("iif", "iif %s ", ip_device ((unsigned) ip_value (tb[RTA_IIF])));
    if (family == AF_INET6 && !cloned)
        ir_show_times (family, tb[RTA_CACHEINFO]);
    if (tb[RTA_PREF]) {
        unsigned long long v = ip_value (tb[RTA_PREF]);
        ip_put ("pref", "pref %s", v == 0 ? "medium" : v == 1 ? "high" : v == 3 ? "low" : ip_text ("%llu", v));
    }
    if (tb[RTA_TTL_PROPAGATE])
        ip_put_true ("ttl-propogate", ip_value (tb[RTA_TTL_PROPAGATE]) ? "ttl-propogate enabled" : NULL, ip_value (tb[RTA_TTL_PROPAGATE]) != 0);
    if (tb[RTA_NH_ID] && d)
        ih_show_info ((uint32_t) ip_value (tb[RTA_NH_ID]));
    if (tb[RTA_MULTIPATH]) {
        int n = (int) ip_size (tb[RTA_MULTIPATH]);
        ip_open ("nexthops", '[');
        for (const struct rtnexthop *h = RTA_DATA (tb[RTA_MULTIPATH]); ir_hop_ok (h, n); n -= (int) RTNH_ALIGN (h->rtnh_len), h = RTNH_NEXT (h)) {
            ip_attrs in[RTA_MAX + 1];
            ip_attrs_of (in, RTA_MAX, RTNH_DATA (h), (int) h->rtnh_len - (int) RTNH_LENGTH (0));
            if (h->rtnh_len < sizeof *h)
                break;
            ip_open (NULL, '{');
            ip_line ();
            ip_only ("\tnexthop ");
            ix_show (in[RTA_ENCAP_TYPE], in[RTA_ENCAP]);
            if (in[RTA_NEWDST]) ip_put ("to", "as to %s ", ip_host (family, in[RTA_NEWDST]));
            ir_show_gateway (family, in, f);
            if (in[RTA_FLOW])
                ir_show_realms ((unsigned) ip_value (in[RTA_FLOW]));
            ip_only ("dev ");
            ip_put_in (IP_CYAN, "dev", "%s ", ip_device ((unsigned) h->rtnh_ifindex));
            if (family != AF_MPLS) ip_put_u ("weight", "weight %llu ", h->rtnh_hops + 1u);
            ir_show_flags (h->rtnh_flags, 0);
            ip_close ();
        }
        ip_close ();
    }
}

static int
ir_dump (struct ip_answer *routes, const struct ir_filter *f, const char *what)
{
    struct ip_request r;
    struct rtmsg *m = ip_request_of (&r, RTM_GETROUTE, NLM_F_DUMP, sizeof *m);
    m->rtm_family = (uint8_t) f->family;
    m->rtm_protocol = f->have_proto ? (uint8_t) f->proto : 0;
    if (f->cached)
        m->rtm_flags |= RTM_F_CLONED;
    /* A new namespace has no table main; to show it is no mistake. */
    if (f->one_table && (f->table != RT_TABLE_MAIN || f->family == AF_INET6 || strcmp (what, "Dump")))
        ip_add_u32 (&r, RTA_TABLE, f->table);
    if (f->oif)
        ip_add_u32 (&r, RTA_OIF, f->oif);
    if (ip_ask (&r, routes, 0) < 0) {
        fflush (stdout);
        fprintf (stderr, "%s terminated\n", what);
        return -1;
    }
    return 0;
}

/* An MPLS destination has 20 significant bits in a four-byte shim. */
static struct ip_prefix
ir_destination (const char *word, int family)
{
    if (family != AF_MPLS || ip_same (word, "default"))
        return ip_need_prefix (word, family);
    struct ip_prefix p = { .family = family, .bits = 20 };
    char *label = ip_copy (word), *slash = strchr (label, '/');
    unsigned long long n;
    if (slash) {
        *slash++ = 0;
        if (ip_number (slash, 20, &n)) ip_not_prefix (word, family, "prefix");
        p.bits = n;
        p.given = 1;
    }
    if (ip_number (label, 0xfffff, &n)) ip_not_prefix (word, family, "prefix");
    uint32_t shim = htonl ((uint32_t) n << 12 | 0x100);
    memcpy (p.b, &shim, sizeof shim);
    return p;
}

/* What the words after show or flush ask for. */
static void
ir_read_filter (struct ir_filter *f)
{
    f->one_table = 1;
    f->table = RT_TABLE_MAIN;
    f->family = ip.family;
    while (ip.w) {
        const char *word = ip_full (ip_need (), "table =vrf cached cloned =tos dsfield protocol scope type =dev =oif =iif =via =src vrf realms from =to root match =exact exact metric priority =preference"), *value;
        unsigned v;
        if (ip_is (word, "table")) {
            value = ip_need ();
            if (ip_same (value, "help"))
                ip_die (-2);
            if (ip_same (value, "cache"))
                f->cached = 1, f->one_table = 0;
            else if (ip_same (value, "all"))
                f->one_table = 0;
            else if (ip_name_number (IP_OF_TABLES, value, UINT32_MAX, &v) < 0)
                ip_bad2 (value, "table id value is invalid");
            else
                f->table = v, f->one_table = v != 0;
        } else if (ip_same (word, "vrf")) {
            struct ip_answer links;
            struct ip_filter l = { .index = ir_vrf (ip_need ()) };
            ip_attrs tb[IFLA_MAX + 1], in[IFLA_INFO_MAX + 1], data[IFLA_VRF_MAX + 1];
            if (il_get_links (&links, &l) == 0 && links.first && ip_message_attrs (&links.first->h, sizeof (struct ifinfomsg), tb, IFLA_MAX)) {
                ip_nested (in, IFLA_INFO_MAX, tb[IFLA_LINKINFO]);
                ip_nested (data, IFLA_VRF_MAX, in[IFLA_INFO_DATA]);
                f->table = (unsigned) ip_value (data[IFLA_VRF_TABLE]), f->vrf = 1;
            }
        } else if (ip_is (word, "cached") || ip_is (word, "cloned"))
            f->cached = 1, f->one_table = 0;
        else if (ip_same (word, "tos") || ip_is (word, "dsfield")) {
            unsigned long long x;
            value = ip_need ();
            if (ip_number (value, 255, &x) < 0)
                ip_bad2 (value, "TOS value is invalid");
            f->tos = (unsigned) x, f->have_tos = 1;
        } else if (ip_is (word, "protocol")) {
            value = ip_need ();
            if (ip_same (value, "all"))
                f->have_proto = 0;
            else if (ip_name_number (IP_OF_PROTOCOLS, value, 255, &f->proto) < 0)
                ip_bad2 (value, "invalid \"protocol\"");
            else
                f->have_proto = 1;
        } else if (ip_is (word, "scope")) {
            value = ip_need ();
            if (ip_same (value, "all"))
                f->have_scope = 0;
            else if (ip_name_number (IP_OF_SCOPES, value, 255, &f->scope) < 0)
                ip_bad2 (value, "invalid \"scope\"");
            else
                f->have_scope = 1;
        } else if (ip_is (word, "type")) {
            value = ip_need ();
            if (ir_type (value, &f->type) < 0)
                ip_bad2 (value, "node type value is invalid");
            f->have_type = 1;
        } else if (ip_same (word, "dev") || ip_same (word, "oif"))
            f->oif = ip_need_device (ip_need ());
        else if (ip_same (word, "iif"))
            f->iif = ip_need_device (ip_need ());
        else if (ip_same (word, "via")) {
            f->via = ip_need_prefix (ip_need (), f->family);
            f->have_via = f->via.family != 0;
        } else if (ip_same (word, "src")) {
            f->src = ip_need_prefix (ip_need (), f->family);
            f->have_src = f->src.family != 0;
        } else if (ip_same (word, "metric") || ip_same (word, "priority") || ip_same (word, "preference"))
            f->metric = ip_need_number ("\"metric\" value is invalid", UINT32_MAX, 1), f->have_metric = 1;
        else if (ip_same (word, "realms"))
            ip_need ();
        else {
            int from = ip_same (word, "from");
            if (from || ip_same (word, "to"))
                word = ip_need ();
            struct ip_prefix p;
            int both = 0, root = ip_same (word, "root"), match = ip_same (word, "match");
            if (root || match || ip_same (word, "exact"))
                word = ip_need ();
            both = !root && !match;
            p = ir_destination (word, f->family);
            if (from)
                f->from = p, f->have_from = 1;
            else {
                if (root || both)
                    f->root = p, f->have_root = 1;
                if (match || both)
                    f->match = p, f->have_match = 1;
            }
            if (!f->family)
                f->family = p.family;
        }
    }
    if (!f->family && f->one_table)
        f->family = AF_INET;
}

static int
ir_list (void)
{
    struct ir_filter f = { 0 };
    struct ip_answer routes;
    ir_read_filter (&f);
    if (ir_dump (&routes, &f, "Dump") < 0)
        return 2;
    ip_begin ();
    for (struct ip_message *a = routes.first; a; a = a->next) {
        ip_attrs tb[RTA_MAX + 1];
        struct rtmsg *m = a->h.nlmsg_type == RTM_NEWROUTE ? ip_message_attrs (&a->h, sizeof *m, tb, RTA_MAX) : NULL;
        if (!m || !ir_wanted (m, tb, &f))
            continue;
        ip_open (NULL, '{');
        ir_show (m, tb, &f);
        ip_only ("\n");
        ip_close ();
    }
    ip_end ();
    return 0;
}

static void
ir_collect (void *filter)
{
    struct ip_answer routes;
    const struct ir_filter *f = filter;
    if (ir_dump (&routes, f, "Flush") < 0)
        ip_die (2);
    for (struct ip_message *a = routes.first; a; a = a->next) {
        ip_attrs tb[RTA_MAX + 1];
        struct ip_request r;
        struct rtmsg *m = ip_message_attrs (&a->h, sizeof *m, tb, RTA_MAX);
        if (!m || !ir_wanted (m, tb, f) || a->h.nlmsg_len > sizeof r)
            continue;
        /* The entry that the kernel makes itself for a device without one. */
        if (m->rtm_family == AF_INET6 && !m->rtm_dst_len && m->rtm_type == RTN_UNREACHABLE && ip_value (tb[RTA_PRIORITY]) == UINT32_MAX)
            continue;
        memcpy (&r, &a->h, a->h.nlmsg_len);
        r.h.nlmsg_type = RTM_DELROUTE;
        r.h.nlmsg_flags = NLM_F_REQUEST;
        ip_doom (&r);
        if (ip.stats > 1) {
            ir_show (m, tb, f);
            puts ("");
        }
    }
}

static int
ir_flush (void)
{
    struct ir_filter f = { 0 };
    if (!ip.w)
        ip_fail (1, "\"ip route flush\" requires arguments.");
    ir_read_filter (&f);
    if (f.cached && f.family != AF_INET6) {
        static const char path[] = "/proc/sys/net/ipv4/route/flush";
        int fd = open (path, O_WRONLY | O_CLOEXEC);
        if (fd < 0)
            ip_fail (1, "Cannot open \"%s\": %s", path, strerror (errno));
        if (write (fd, "-1", 2) < 0) {
            close (fd);
            ip_fail (1, "Cannot flush routing cache: %s", strerror (errno));
        }
        close (fd);
        if (ip.stats)
            puts ("*** IPv4 routing cache is flushed.");
        return 0;
    }
    ip.json = 0;
    return ip_flush_rounds (ir_collect, &f, "entries");
}

/* ---- one route ---- */

static int
ir_get (void)
{
    struct ip_request r;
    struct ir_filter f = { .get = 1 };
    struct ip_answer answer;
    int have_to = 0, have_from = 0, connected = 0;
    unsigned device = 0;
    struct rtmsg *m = ip_request_of (&r, RTM_GETROUTE, 0, sizeof *m);
    m->rtm_family = (uint8_t) ip.family;

    while (ip.w) {
        const char *word = ip_full (ip_need (), "=tos dsfield from iif oif =dev mark uid vrf ipproto sport dport =notify notify connected fibmatch =to help"), *value;
        unsigned long long v;
        unsigned u;
        if (ip_same (word, "tos") || ip_is (word, "dsfield")) {
            value = ip_need ();
            if (ip_number (value, 255, &v) < 0)
                ip_bad2 (value, "TOS value is invalid");
            m->rtm_tos = (uint8_t) v;
        } else if (ip_is (word, "from")) {
            value = ip_need ();
            if (ip_same (value, "help"))
                ip_die (-2);
            struct ip_prefix p = ip_need_prefix (value, m->rtm_family);
            if (p.bits != ip_bits (p.family))
                fprintf (stderr, "Warning: /%d as prefix is invalid, only /%d (or none) is supported.\n", p.bits, ip_bits (p.family));
            if (!m->rtm_family)
                m->rtm_family = (uint8_t) p.family;
            if (p.bits)
                ip_add (&r, RTA_SRC, p.b, (size_t) ip_bits (p.family) / 8);
            m->rtm_src_len = (uint8_t) ip_bits (p.family);
            have_from = 1;
        } else if (ip_same (word, "iif"))
            ip_add_u32 (&r, RTA_IIF, ip_need_device (ip_need ()));
        else if (ip_same (word, "oif") || ip_same (word, "dev"))
            device = ip_need_device (ip_need ());
        else if (ip_is (word, "mark"))
            ip_add_u32 (&r, RTA_MARK, ip_need_number ("invalid mark value", UINT32_MAX, 0));
        else if (ip_same (word, "uid"))
            ip_add_u32 (&r, RTA_UID, ip_need_number ("invalid UID", UINT32_MAX, 1));
        else if (ip_same (word, "vrf"))
            device = ir_vrf (ip_need ());
        else if (ip_same (word, "ipproto")) {
            value = ip_need ();
            if (ip_protocol_number (value, &u) < 0)
                ip_bad (value, "Invalid \"ipproto\" value\n");
            ip_add_u8 (&r, RTA_IP_PROTO, (uint8_t) u);
        } else if (ip_same (word, "sport") || ip_same (word, "dport")) {
            value = ip_need ();
            if (ip_number (value, 65535, &v) < 0)
                ip_bad (value, ip_text ("invalid %s\n", word));
            ip_add_u16 (&r, *word == 's' ? RTA_SPORT : RTA_DPORT, htons ((uint16_t) v));
        } else if (ip_same (word, "flowlabel")) {
            value = ip_need ();
            if (ip_number (value, 0xfffff, &v) < 0)
                ip_bad (value, "invalid flowlabel");
            ip_add_u32 (&r, RTA_FLOWLABEL, htonl ((uint32_t) v));
        } else if (ip_same (word, "notify"))
            m->rtm_flags |= RTM_F_NOTIFY;
        else if (ip_is (word, "connected"))
            connected = 1;
        else if (ip_same (word, "fibmatch"))
            m->rtm_flags |= RTM_F_FIB_MATCH;
        else {
            if (ip_same (word, "to"))
                word = ip_need ();
            else if (ip_same (word, "help"))
                ip_die (-2);
            struct ip_prefix p = ir_destination (word, m->rtm_family);
            if (!p.family)
                p.family = m->rtm_family ? m->rtm_family : AF_INET;
            else if (p.family != AF_MPLS && p.bits != ip_bits (p.family))
                fprintf (stderr, "Warning: /%d as prefix is invalid, only /%d (or none) is supported.\n", p.bits, ip_bits (p.family));
            if (!m->rtm_family)
                m->rtm_family = (uint8_t) p.family;
            if (p.bits)
                ip_add (&r, RTA_DST, p.b, p.family == AF_MPLS ? 4 : (size_t) ip_bits (p.family) / 8);
            m->rtm_dst_len = p.family == AF_MPLS ? p.bits : (uint8_t) ip_bits (p.family);
            have_to = 1;
        }
    }
    if (!have_to)
        ip_fail (1, "need at least a destination address");
    if (device)
        ip_add_u32 (&r, RTA_OIF, device);
    if (!m->rtm_family)
        m->rtm_family = AF_INET;
    if (m->rtm_family == AF_INET)
        m->rtm_flags |= RTM_F_LOOKUP_TABLE;
    if (ip_ask (&r, &answer, 0) < 0)
        return 2;
    /* With connected the route appears once more, from the address that the
       kernel chose; that one is always text. */
    for (int times = connected && !have_from ? 2 : 1; times--; ip.json = 0) {
        ip_begin ();
        for (struct ip_message *a = answer.first; a; a = a->next) {
            ip_attrs tb[RTA_MAX + 1];
            struct rtmsg *got = a->h.nlmsg_type == RTM_NEWROUTE ? ip_message_attrs (&a->h, sizeof *got, tb, RTA_MAX) : NULL;
            if (!got)
                continue;
            ip_open (NULL, '{');
            ir_show (got, tb, &f);
            ip_only ("\n");
            ip_close ();
        }
        ip_end ();
    }
    return 0;
}

/* ---- changing routes ---- */

static void
ir_add_via (struct ip_request *r, int family, const struct ip_prefix *p)
{
    size_t n = (size_t) ip_bits (p->family) / 8;
    if (p->family == family || !family)
        ip_add (r, RTA_GATEWAY, p->b, n);
    else {
        struct { struct rtvia v; uint8_t b[16]; } via;
        memset (&via, 0, sizeof via);
        via.v.rtvia_family = (sa_family_t) p->family;
        memcpy ((char *) &via + sizeof (struct rtvia), p->b, n);
        ip_add (r, RTA_VIA, &via, sizeof (struct rtvia) + n);
    }
}

/* The address after via, with its family if that is given. */
static struct ip_prefix
ir_read_via (int family)
{
    const char *word = ip_need ();
    if (ip_same (word, "inet6") || ip_same (word, "inet")) {
        family = word[4] ? AF_INET6 : AF_INET;
        word = ip_need ();
    }
    return ip_need_address (word, family);
}

static uint32_t
ir_read_realms (void)
{
    const char *word = ip_need (), *slash = strchr (word, '/');
    unsigned long long from = 0, to;
    char *first = ip_copy (word);
    if (slash) {
        first[slash - word] = '\0';
        if (ip_number (first, 65535, &from) < 0)
            ip_bad2 (word, "\"realm\" value is invalid");
        first = ip_copy (slash + 1);
    }
    if (ip_number (first, 65535, &to) < 0)
        ip_bad2 (word, "\"realm\" value is invalid");
    return (uint32_t) (from << 16 | to);
}

/* Milliseconds from "30ms" or "2s"; a plain number stays in the unit of the
   kernel, which has FACTOR to a millisecond. */
static uint32_t
ir_read_time (const char *name, unsigned factor)
{
    const char *word = ip_need ();
    char *end;
    double x = strtod (word, &end);
    int bad = end == word || x < 0;
    if (!strcasecmp (end, "s") || !strcasecmp (end, "sec") || !strcasecmp (end, "secs"))
        x *= 1000 * factor;
    else if (!strcasecmp (end, "ms") || !strcasecmp (end, "msec") || !strcasecmp (end, "msecs"))
        x *= factor;
    else if (*end)
        bad = 1;
    if (bad || x > UINT32_MAX)
        ip_bad2 (word, ip_text ("\"%s\" value is invalid", name));
    return (uint32_t) (x + (x > (double) (uint32_t) x));
}

static int
ir_change (int type, int flags)
{
    struct ip_request r;
    struct ip_prefix to = { 0 }, via = { 0 };
    int have_to = 0, have_via = 0, have_scope = 0, have_table = 0, have_hops = 0, have_id = 0;
    unsigned device = 0, table = RT_TABLE_MAIN, lock = 0;
    uint32_t metrics[RTAX_MAX + 1];
    int have[RTAX_MAX + 1];
    const char *congestion = NULL, *device_name = NULL;
    struct { struct rtnexthop h; int family; struct ip_prefix via; int have_via; uint32_t realms; struct ip_request *encap; } *hops = NULL;
    int n_hops = 0;
    struct rtmsg *m = ip_request_of (&r, type, flags, sizeof *m);

    memset (metrics, 0, sizeof metrics);
    memset (have, 0, sizeof have);
    m->rtm_family = (uint8_t) ip.family;
    m->rtm_scope = RT_SCOPE_NOWHERE;
    if (type != RTM_DELROUTE) {
        m->rtm_protocol = RTPROT_BOOT;
        m->rtm_scope = RT_SCOPE_UNIVERSE;
        m->rtm_type = RTN_UNICAST;
    }
    while (ip.w) {
        const char *word = ip_full (ip_need (), "=src =via =from =tos dsfield metric priority =scope =mtu =hoplimit =advmss reordering =rtt rttvar =rto_min window cwnd initcwnd initrwnd features quickack congctl =rtt ssthresh =realms =onlink =nexthop =nhid protocol table vrf =dev =oif pref =preference =encap =ttl-propagate fastopen_no_cookie =to realms help"), *value;
        unsigned v;
        unsigned long long x;
        int metric = 2;
        while (metric < 18 && (metric == RTAX_CC_ALGO || !ip_same (word, ir_metrics[metric])))
            metric++;
        if (ip_same (word, "src")) {
            struct ip_prefix p = ip_need_address (ip_need (), m->rtm_family);
            if (!m->rtm_family)
                m->rtm_family = (uint8_t) p.family;
            ip_add (&r, RTA_PREFSRC, p.b, (size_t) ip_bits (p.family) / 8);
        } else if (ip_same (word, "via")) {
            if (have_via)
                ip_bad2 (word, "use nexthop syntax to specify multiple via");
            via = ir_read_via (m->rtm_family);
            have_via = 1;
            if (!m->rtm_family)
                m->rtm_family = (uint8_t) via.family;
        } else if (ip_same (word, "from")) {
            struct ip_prefix p = ip_need_prefix (ip_need (), m->rtm_family);
            if (!m->rtm_family)
                m->rtm_family = (uint8_t) p.family;
            if (p.family)
                ip_add (&r, RTA_SRC, p.b, (size_t) ip_bits (p.family) / 8);
            m->rtm_src_len = (uint8_t) p.bits;
        } else if (ip_same (word, "tos") || ip_is (word, "dsfield")) {
            value = ip_need ();
            if (ip_number (value, 255, &x) < 0)
                ip_bad2 (value, "\"tos\" value is invalid");
            m->rtm_tos = (uint8_t) x;
        } else if (ip_same (word, "expires"))
            ip_add_u32 (&r, RTA_EXPIRES, ip_need_number ("\"expires\" value is invalid", UINT32_MAX, 1));
        else if (ip_is (word, "metric") || ip_is (word, "priority") || ip_same (word, "preference"))
            ip_add_u32 (&r, RTA_PRIORITY, ip_need_number ("\"metric\" value is invalid", UINT32_MAX, 1));
        else if (ip_same (word, "scope")) {
            value = ip_need ();
            if (ip_name_number (IP_OF_SCOPES, value, 255, &v) < 0)
                ip_bad2 (value, "invalid \"scope\" value");
            m->rtm_scope = (uint8_t) v;
            have_scope = 1;
        } else if (ip_same (word, "congctl")) {
            if (ip.w && ip_same (ip_word (), "lock"))
                ip_need (), lock |= 1u << RTAX_CC_ALGO;
            congestion = ip_need ();
        } else if (metric < 18) {
            if (ip.w && ip_same (ip_word (), "lock"))
                ip_need (), lock |= 1u << metric;
            have[metric] = 1;
            if (metric == RTAX_RTT || metric == RTAX_RTTVAR)
                metrics[metric] = ir_read_time (word, metric == RTAX_RTT ? 8 : 4);
            else if (metric == RTAX_RTO_MIN)
                metrics[metric] = ir_read_time (word, 1), lock |= 1u << metric;
            else if (metric == RTAX_FEATURES) {
                value = ip_need ();
                if (!ip_is (value, "ecn") && !ip_same (value, "tcp_usec_ts"))
                    ip_bad2 (value, "\"features\" value not valid");
                metrics[metric] |= *value == 'e' ? RTAX_FEATURE_ECN : RTAX_FEATURE_TCP_USEC_TS;
            } else {
                value = ip_need ();
                if (ip_number (value, UINT32_MAX, &x) < 0 || (metric == RTAX_HOPLIMIT && x > 255))
                    ip_bad2 (value, ip_text ("\"%s\" value is invalid", metric == RTAX_ADVMSS ? "mss" : word));
                if ((metric == RTAX_QUICKACK || metric == RTAX_FASTOPEN_NO_COOKIE) && x > 1)
                    ip_bad2 (value, ip_text ("\"%s\" value should be 0 or 1", word));
                metrics[metric] = (uint32_t) x;
            }
        } else if (ip_is (word, "realms"))
            ip_add_u32 (&r, RTA_FLOW, ir_read_realms ());
        else if (ip_same (word, "onlink"))
            m->rtm_flags |= RTNH_F_ONLINK;
        else if (ip_same (word, "nexthop")) {
            if (!have_to)
                return -2;
            have_hops = 1;
            for (;;) {
                if (!ip.w)
                    ip_fail (255, "Error: unexpected end of line after \"nexthop\"");
                void *more = ip_alloc ((size_t) (n_hops + 1) * sizeof *hops);
                if (n_hops)
                    memcpy (more, hops, (size_t) n_hops * sizeof *hops);
                hops = more;
                while (ip.w && strcmp (ip_word (), "nexthop")) {
                    word = ip_need ();
                    if (ip_same (word, "via")) {
                        hops[n_hops].via = ir_read_via (m->rtm_family);
                        hops[n_hops].have_via = 1;
                        if (!m->rtm_family)
                            m->rtm_family = (uint8_t) hops[n_hops].via.family;
                    } else if (ip_same (word, "dev")) {
                        value = ip_need ();
                        if (!(hops[n_hops].h.rtnh_ifindex = (int) ip_index (value))) {
                            fprintf (stderr, "Cannot find device \"%s\"\n", value);
                            ip_fail (255, "Error: cannot parse nexthop");
                        }
                    } else if (ip_same (word, "weight")) {
                        value = ip_need ();
                        if (ip_number (value, 256, &x) < 0 || !x)
                            ip_bad2 (value, "\"weight\" is invalid");
                        hops[n_hops].h.rtnh_hops = (uint8_t) (x - 1);
                    } else if (ip_same (word, "onlink"))
                        hops[n_hops].h.rtnh_flags |= RTNH_F_ONLINK;
                    else if (ip_is (word, "realms"))
                        hops[n_hops].realms = ir_read_realms ();
                    else if (ip_same (word, "encap")) {
                        if (!hops[n_hops].encap)
                            ip_request_of (hops[n_hops].encap = ip_alloc (sizeof (struct ip_request)), 0, 0, 0);
                        ix_read (hops[n_hops].encap, RTA_ENCAP, RTA_ENCAP_TYPE);
                    } else if (ip_same (word, "as") && m->rtm_family == AF_MPLS) {
                        if (!hops[n_hops].encap)
                            ip_request_of (hops[n_hops].encap = ip_alloc (sizeof (struct ip_request)), 0, 0, 0);
                        word = ip_need ();
                        if (ip_same (word, "to")) word = ip_need ();
                        ip_add_labels (hops[n_hops].encap, RTA_NEWDST, word);
                    } else if (ip_same (word, "as"))
                        ip_need (), ip_fail (1, "ip route: %s is not supported here.", word);
                    else
                        ip_fail (255, "Error: \"nexthop\" or end of line is expected instead of \"%s\"", word);
                }
                n_hops++;
                if (!ip.w)
                    break;
                ip_need ();
            }
        } else if (ip_same (word, "nhid"))
            ip_add_u32 (&r, RTA_NH_ID, ip_need_number ("\"id\" value is invalid", UINT32_MAX, 1)), have_id = 1;
        else if (ip_is (word, "protocol")) {
            value = ip_need ();
            if (ip_name_number (IP_OF_PROTOCOLS, value, 255, &v) < 0)
                ip_bad2 (value, "\"protocol\" value is invalid");
            m->rtm_protocol = (uint8_t) v;
        } else if (ip_is (word, "table")) {
            value = ip_need ();
            if (ip_name_number (IP_OF_TABLES, value, UINT32_MAX, &table) < 0)
                ip_bad2 (value, "\"table\" value is invalid");
            have_table = 1;
        } else if (ip_same (word, "vrf")) {
            struct ip_answer links;
            struct ip_filter l = { .index = ir_vrf (ip_need ()) };
            ip_attrs tb[IFLA_MAX + 1], in[IFLA_INFO_MAX + 1], data[IFLA_VRF_MAX + 1];
            if (il_get_links (&links, &l) == 0 && links.first && ip_message_attrs (&links.first->h, sizeof (struct ifinfomsg), tb, IFLA_MAX)) {
                ip_nested (in, IFLA_INFO_MAX, tb[IFLA_LINKINFO]);
                ip_nested (data, IFLA_VRF_MAX, in[IFLA_INFO_DATA]);
                table = (unsigned) ip_value (data[IFLA_VRF_TABLE]);
                have_table = 1;
            }
        } else if (ip_same (word, "dev") || ip_same (word, "oif"))
            device_name = ip_need ();
        else if (ip_same (word, "pref")) {
            value = ip_need ();
            if (strcmp (value, "low") && strcmp (value, "medium") && strcmp (value, "high") && ip_number (value, 255, &x) < 0)
                ip_bad2 (value, "\"pref\" value is invalid");
            else if (!isdigit ((unsigned char) *value))
                x = *value == 'l' ? 3 : *value == 'm' ? 0 : 1;
            ip_add_u8 (&r, RTA_PREF, (uint8_t) x);
        } else if (ip_same (word, "ttl-propagate")) {
            value = ip_need ();
            if (!ip_is (value, "enabled") && !ip_is (value, "disabled"))
                ip_bad2 (value, "\"ttl-propagate\" value is invalid");
            ip_add_u8 (&r, RTA_TTL_PROPAGATE, *value == 'e');
        } else if (ip_same (word, "encap"))
            ix_read (&r, RTA_ENCAP, RTA_ENCAP_TYPE);
        else if (ip_same (word, "as") && m->rtm_family == AF_MPLS) {
            word = ip_need ();
            if (ip_same (word, "to")) word = ip_need ();
            ip_add_labels (&r, RTA_NEWDST, word);
        } else if (ip_same (word, "as"))
            ip_fail (1, "ip route: %s is not supported here.", word);
        else {
            if (ip_same (word, "to"))
                word = ip_need ();
            if (!isdigit ((unsigned char) *word) && ir_type (word, &v) == 0) {
                m->rtm_type = (uint8_t) v;
                word = ip_need ();
            }
            if (ip_same (word, "help"))
                ip_die (-2);
            if (have_to)
                ip_twice ("to", word);
            to = ir_destination (word, m->rtm_family);
            if (!m->rtm_family)
                m->rtm_family = (uint8_t) to.family;
            m->rtm_dst_len = (uint8_t) to.bits;
            have_to = 1;
            if (to.family && to.bits)
                ip_add (&r, RTA_DST, to.b, to.family == AF_MPLS ? 4 : (size_t) ip_bits (to.family) / 8);
        }
    }
    if (!have_to)
        return -2;
    if (device_name)
        device = ip_need_device (device_name);
    if (have_via)
        ir_add_via (&r, m->rtm_family, &via);
    if (device)
        ip_add_u32 (&r, RTA_OIF, device);
    if (n_hops) {
        struct rtattr *nest = ip_nest (&r, RTA_MULTIPATH);
        for (int i = 0; i < n_hops; i++) {
            size_t at = NLMSG_ALIGN (r.h.nlmsg_len);
            if (at + sizeof (struct rtnexthop) > sizeof r)
                ip_fail (1, "The request is too long.");
            memcpy ((char *) &r + at, &hops[i].h, sizeof hops[i].h);
            r.h.nlmsg_len = (uint32_t) (at + sizeof (struct rtnexthop));
            if (hops[i].have_via)
                ir_add_via (&r, m->rtm_family, &hops[i].via);
            if (hops[i].realms)
                ip_add_u32 (&r, RTA_FLOW, hops[i].realms);
            if (hops[i].encap)
                ix_move (&r, hops[i].encap, 0);
            ((struct rtnexthop *) ((char *) &r + at))->rtnh_len = (uint16_t) (r.h.nlmsg_len - at);
        }
        ip_nest_end (&r, nest);
    }
    int any = congestion != NULL || lock;
    for (int i = 2; i <= RTAX_MAX; i++)
        any |= have[i];
    if (any) {
        struct rtattr *nest = ip_nest (&r, RTA_METRICS);
        if (lock)
            ip_add_u32 (&r, RTAX_LOCK, lock);
        for (int i = 2; i <= RTAX_MAX; i++)
            if (have[i])
                ip_add_u32 (&r, i, metrics[i]);
        if (congestion)
            ip_add_text (&r, RTAX_CC_ALGO, congestion);
        ip_nest_end (&r, nest);
    }
    if (!have_table && (m->rtm_type == RTN_LOCAL || m->rtm_type == RTN_BROADCAST || m->rtm_type == RTN_NAT || m->rtm_type == RTN_ANYCAST))
        table = RT_TABLE_LOCAL;
    if (table < 256)
        m->rtm_table = (uint8_t) table;
    else {
        m->rtm_table = RT_TABLE_UNSPEC;
        ip_add_u32 (&r, RTA_TABLE, table);
    }
    if (!m->rtm_family)
        m->rtm_family = AF_INET;
    if (m->rtm_family == AF_MPLS && m->rtm_type == RTN_UNSPEC) m->rtm_type = RTN_UNICAST;
    if (!have_scope) {
        if (m->rtm_family == AF_MPLS || (m->rtm_family == AF_INET6 && type != RTM_DELROUTE))
            m->rtm_scope = RT_SCOPE_UNIVERSE;
        else if (m->rtm_type == RTN_LOCAL || m->rtm_type == RTN_NAT)
            m->rtm_scope = RT_SCOPE_HOST;
        else if (m->rtm_type == RTN_BROADCAST || m->rtm_type == RTN_MULTICAST || m->rtm_type == RTN_ANYCAST)
            m->rtm_scope = RT_SCOPE_LINK;
        else if (m->rtm_type == RTN_UNICAST || m->rtm_type == RTN_UNSPEC) {
            if (type == RTM_DELROUTE)
                m->rtm_scope = RT_SCOPE_NOWHERE;
            else if (!have_via && !have_hops && !have_id)
                m->rtm_scope = RT_SCOPE_LINK;
        }
    }
    return ip_ask (&r, NULL, 0) < 0 ? 2 : 0;
}

static const char ir_usage[] =
    "Usage: ip route { list | flush } SELECTOR\n"
    "       ip route save SELECTOR > FILE\n"
    "       ip route { restore | showdump } < FILE\n"
    "       ip route get [ to ] ADDRESS [ from ADDRESS iif DEV ] [ oif DEV ] [ tos TOS ] [ mark NUMBER ]\n"
    "                    [ vrf NAME ] [ uid NUMBER ] [ ipproto PROTOCOL ] [ sport NUMBER ]\n"
    "                    [ dport NUMBER ] [ flowlabel LABEL ] [ fibmatch ] [ notify ]\n"
    "       ip route { add | del | change | append | prepend | replace | test } ROUTE\n"
    "SELECTOR := [ [ root | match | exact ] PREFIX ] [ table TABLE_ID ] [ vrf NAME ] [ proto RTPROTO ]\n"
    "       [ type TYPE ] [ scope SCOPE ] [ dev DEV ] [ via PREFIX ] [ src PREFIX ] [ metric METRIC ]\n"
    "       [ cached ]\n"
    "ROUTE := [ TYPE ] PREFIX [ tos TOS ] [ table TABLE_ID ] [ vrf NAME ] [ proto RTPROTO ]\n"
    "       [ scope SCOPE ] [ metric METRIC ] [ ttl-propagate { enabled | disabled } ]\n"
    "       { NH | nhid ID } OPTIONS [ nexthop NH ] ...\n"
    "NH := [ as [ to ] LABEL[/LABEL...] ] [ encap ENCAP ] [ via [ inet | inet6 ] ADDRESS ] [ dev DEV ] [ weight NUMBER ] [ onlink ]\n"
    "ENCAP := mpls LABEL[/LABEL]... [ ttl TTL ]\n"
    "       | { ip | ip6 } [ id ID ] [ dst ADDRESS ] [ src ADDRESS ] [ { ttl | hoplimit } NUMBER ]\n"
    "         [ { tos | tc } NUMBER ] [ key ] [ csum ] [ seq ]\n"
    "         [ { geneve_opts | vxlan_opts | erspan_opts } OPTIONS ]\n"
    "       | seg6 mode { encap | encap.red | inline | l2encap | l2encap.red } segs ADDRESS,... [ hmac ID ]\n"
    "       | seg6local action ACTION [ srh segs ADDRESS,... [ hmac ID ] ] [ table TABLE_ID ]\n"
    "         [ vrftable TABLE_ID ] [ nh4 ADDRESS ] [ nh6 ADDRESS ] [ iif DEV ] [ oif DEV ] [ count ]\n"
    "         [ flavors NAME,... [ lblen NUMBER ] [ nflen NUMBER ] ]\n"
    "       | rpl segs ADDRESS,...\n"
    "       | ioam6 [ freq K/N ] [ mode { inline | encap | auto } ] [ tunsrc ADDRESS ] [ tundst ADDRESS ]\n"
    "         trace prealloc type NUMBER ns NUMBER size NUMBER\n"
    "       | ila LOCATOR [ csum-mode MODE ] [ ident-type TYPE ] [ hook-type { output | input } ]\n"
    "       | xfrm if_id ID [ link_dev DEV ]\n"
    "       | bpf [ headroom NUMBER ]\n"
    "OPTIONS := [ mtu NUMBER ] [ advmss NUMBER ] [ rtt TIME ] [ rttvar TIME ] [ reordering NUMBER ]\n"
    "       [ window NUMBER ] [ cwnd NUMBER ] [ initcwnd NUMBER ] [ initrwnd NUMBER ]\n"
    "       [ ssthresh NUMBER ] [ realms REALM ] [ src ADDRESS ] [ rto_min TIME ] [ hoplimit NUMBER ]\n"
    "       [ features ecn ] [ quickack BOOL ] [ congctl NAME ] [ pref PREF ] [ expires TIME ]\n"
    "       [ fastopen_no_cookie BOOL ]\n"
    "TYPE := { unicast | local | broadcast | multicast | throw | unreachable | prohibit | blackhole |\n"
    "       nat }\n"
    "TABLE_ID := [ local | main | default | all | NUMBER ]\n"
    "SCOPE := [ host | link | global | NUMBER ]\n"
    "RTPROTO := [ kernel | boot | static | NUMBER ]\n"
    "PREF := [ low | medium | high ]\n"
    "TIME := NUMBER[s|ms]\n"
    "BOOL := [1|0]\n";

static int
ir_route (void)
{
    const char *word = ip.w ? ip_need () : "list";
    static const struct { const char *name; int type, flags; } changes[] = {
        { "add", RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL }, { "change", RTM_NEWROUTE, NLM_F_REPLACE }, { "chg", RTM_NEWROUTE, NLM_F_REPLACE },
        { "replace", RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE }, { "prepend", RTM_NEWROUTE, NLM_F_CREATE },
        { "append", RTM_NEWROUTE, NLM_F_CREATE | NLM_F_APPEND }, { "test", RTM_NEWROUTE, NLM_F_EXCL }, { "delete", RTM_DELROUTE, 0 } };
    if (ip_is (word, "list") || ip_is (word, "show") || ip_is (word, "lst"))
        return ir_list ();
    if (ip_is (word, "get"))
        return ir_get ();
    for (size_t i = 0; i < sizeof changes / sizeof *changes; i++)
        if (ip_is (word, changes[i].name))
            return ip.w ? ir_change (changes[i].type, changes[i].flags) : -2;
    if (ip_is (word, "flush"))
        return ir_flush ();
    if (ip_is (word, "save"))
        return iu_save_routes ();
    if (ip_is (word, "restore"))
        return iu_restore_routes ();
    if (ip_is (word, "showdump"))
        return iu_show_routes ();
    if (ip_is (word, "help"))
        return -2;
    ip_fail (255, "Command \"%s\" is unknown, try \"ip route help\".", word);
}

#endif
