/* SPDX-License-Identifier: MIT */
#include <linux/if_bonding.h>
#include <linux/mpls.h>

static const char is_usage[] =
    "Usage: ip stats show [ dev DEVICE ] [ group GROUP [ subgroup NAME [ suite NAME ] ] ] ...\n"
    "       ip stats set dev DEVICE l3_stats { on | off }\n"
    "Groups: link, afstats (mpls), offload (l3_stats, hw_stats_info, cpu_hit),\n"
    "        xstats and xstats_slave (bond 802.3ad, bridge stp or mcast)\n";

struct is_suite { const char *names[3]; };
static const struct is_suite is_suites[] = {
    {{"afstats","mpls"}}, {{"link"}}, {{"offload","l3_stats"}}, {{"offload","hw_stats_info"}},
    {{"offload","cpu_hit"}}, {{"xstats_slave","bond","802.3ad"}}, {{"xstats","bond","802.3ad"}},
    {{"xstats_slave","bridge","mcast"}}, {{"xstats_slave","bridge","stp"}},
    {{"xstats","bridge","mcast"}}, {{"xstats","bridge","stp"}}
};
enum { IS_COUNT = sizeof is_suites / sizeof *is_suites };
static const char *const is_level[] = {"group", "subgroup", "suite"};

static void
is_hw (ip_attrs a, int mpls)
{
    struct rtnl_hw_stats64 s;
    if (ip_size (a) < sizeof s) return;
    memcpy (&s, RTA_DATA (a), sizeof s);
    ip_open (mpls ? "mpls_stats" : "stats64", '{');
    for (int tx = 0; tx < 2; tx++) {
        ip_open (tx ? "tx" : "rx", '{');
        it_indent ();
        ip_only ("%s: bytes packets errors dropped%s", tx ? "TX" : "RX", tx ? "" : mpls ? " noroute" : "   mcast");
        ip_line ();
        ip_put_u ("bytes", "    %9llu ", tx ? s.tx_bytes : s.rx_bytes);
        ip_put_u ("packets", "%7llu ", tx ? s.tx_packets : s.rx_packets);
        ip_put_u ("errors", "%6llu ", tx ? s.tx_errors : s.rx_errors);
        ip_put_u ("dropped", "%7llu ", tx ? s.tx_dropped : s.rx_dropped);
        if (!tx) ip_put_u (mpls ? "noroute" : "multicast", "%7llu ", s.multicast);
        ip_close ();
    }
    ip_close ();
}

static void
is_bond (ip_attrs nest)
{
    static const char *const keys[] = { "lacpdu_rx", "lacpdu_tx", "lacpdu_unknown_rx", "lacpdu_illegal_rx",
        "marker_rx", "marker_tx", "marker_response_rx", "marker_response_tx", "marker_unknown_rx" };
    static const char *const names[] = { "LACPDU Rx", "LACPDU Tx", "LACPDU Unknown type Rx", "LACPDU Illegal Rx",
        "Marker Rx", "Marker Tx", "Marker response Rx", "Marker response Tx", "Marker unknown type Rx" };
    ip_attrs t[BOND_XSTATS_MAX+1], stats[BOND_3AD_STAT_MAX+1];
    ip_nested (t, BOND_XSTATS_MAX, nest);
    if (!t[BOND_XSTATS_3AD]) return;
    ip_nested (stats, BOND_3AD_STAT_MAX, t[BOND_XSTATS_3AD]);
    ip_line ();
    ip_open ("802.3ad", '{');
    for (size_t i = 0; i < sizeof keys/sizeof *keys; i++) {
        ip_only ("%20s%s ", "", names[i]);
        ip_put_u (keys[i], "%llu\n", ip_value (stats[i]));
    }
    ip_close ();
}

static void
is_stp (ip_attrs a)
{
    struct bridge_stp_xstats s;
    if (ip_size (a) < sizeof s) return;
    memcpy (&s, RTA_DATA (a), sizeof s);
    ip_line ();
    ip_open ("stp", '{');
    ip_put_u ("rx_bpdu", "                    STP BPDU:  RX: %llu", s.rx_bpdu);
    ip_put_u ("tx_bpdu", " TX: %llu\n", s.tx_bpdu);
    ip_put_u ("rx_tcn", "                    STP TCN:   RX: %llu", s.rx_tcn);
    ip_put_u ("tx_tcn", " TX: %llu\n", s.tx_tcn);
    ip_put_u ("transition_blk", "                    STP Transitions: Blocked: %llu", s.transition_blk);
    ip_put_u ("transition_fwd", " Forwarding: %llu\n", s.transition_fwd);
    ip_close ();
}

static void
is_multicast (ip_attrs a)
{
    struct br_mcast_stats s;
    if (ip_size (a) < offsetof (struct br_mcast_stats, mcast_bytes)) return;
    memcpy (&s, RTA_DATA (a), offsetof (struct br_mcast_stats, mcast_bytes));
    ip_line ();
    ip_open ("multicast", '{');
    for (int v6 = 0; v6 < 2; v6++) {
        const char *name = v6 ? "MLD" : "IGMP", *key = v6 ? "mld" : "igmp";
        for (int report = 0; report < 2; report++) {
            const char *which = report ? "reports" : "queries";
            ip_open (ip_text ("%s_%s", key, which), '{');
            ip_only ("%20s%s %s:\n", "", name, which);
            for (int tx = 0; tx < 2; tx++) {
                const char *dir = tx ? "tx" : "rx";
                ip_only ("%22s%s:", "", tx ? "TX" : "RX");
                ip_put_u (ip_text ("%s_v1", dir), " v1 %llu", v6 ? (report ? s.mld_v1reports : s.mld_v1queries)[tx]
                                                               : (report ? s.igmp_v1reports : s.igmp_v1queries)[tx]);
                ip_put_u (ip_text ("%s_v2", dir), " v2 %llu", v6 ? (report ? s.mld_v2reports : s.mld_v2queries)[tx]
                                                               : (report ? s.igmp_v2reports : s.igmp_v2queries)[tx]);
                if (!v6) ip_put_u (ip_text ("%s_v3", dir), " v3 %llu", (report ? s.igmp_v3reports : s.igmp_v3queries)[tx]);
                ip_only ("\n");
            }
            ip_close ();
        }
        ip_only ("%20s%s leaves:", "", name);
        ip_open (ip_text ("%s_leaves", key), '{');
        ip_put_u ("rx", " RX: %llu", (v6 ? s.mld_leaves : s.igmp_leaves)[0]);
        ip_put_u ("tx", " TX: %llu\n", (v6 ? s.mld_leaves : s.igmp_leaves)[1]);
        ip_close ();
        ip_only ("%20s%s parse errors: ", "", name);
        ip_put_u (ip_text ("%s_parse_errors", key), "%llu\n", v6 ? s.mld_parse_errors : s.igmp_parse_errors);
    }
    ip_close ();
}

static void
is_entry (unsigned dev, int i, ip_attrs *t)
{
    ip_attrs off[IFLA_OFFLOAD_XSTATS_MAX+1];
    ip_nested (off, IFLA_OFFLOAD_XSTATS_MAX, t[IFLA_STATS_LINK_OFFLOAD_XSTATS]);
    ip_open (NULL, '{');
    ip_put_u ("ifindex", "%llu:", dev);
    ip_put_in (IP_CYAN, "ifname", " %s:", ip_device (dev));
    for (int j = 0; j < 3 && is_suites[i].names[j]; j++) {
        ip_only (" %s ", is_level[j]);
        ip_put (is_level[j], "%s", is_suites[i].names[j]);
    }
    if (!i) {
        /* Both layouts hold the same eight counters followed by one RX statistic. */
        ip_attrs af[AF_MPLS+1], mpls[MPLS_STATS_MAX+1];
        ip_nested (af, AF_MPLS, t[IFLA_STATS_AF_SPEC]);
        ip_nested (mpls, MPLS_STATS_MAX, af[AF_MPLS]);
        is_hw (mpls[MPLS_STATS_LINK], 1);
    } else if (i == 1 || i == 4) {
        ip_attrs link[IFLA_MAX+1] = {0};
        link[IFLA_STATS64] = i == 1 ? t[IFLA_STATS_LINK_64] : off[IFLA_OFFLOAD_XSTATS_CPU_HIT];
        ip_line ();
        il_show_stats (link, 1, 0);
    } else if ((i == 2 || i == 3) && off[IFLA_OFFLOAD_XSTATS_HW_S_INFO]) {
        ip_attrs info[IFLA_OFFLOAD_XSTATS_MAX+1], l3[IFLA_OFFLOAD_XSTATS_HW_S_INFO_MAX+1];
        ip_nested (info, IFLA_OFFLOAD_XSTATS_MAX, off[IFLA_OFFLOAD_XSTATS_HW_S_INFO]);
        ip_nested (l3, IFLA_OFFLOAD_XSTATS_HW_S_INFO_MAX, info[IFLA_OFFLOAD_XSTATS_L3_STATS]);
        int request = !!ip_value (l3[IFLA_OFFLOAD_XSTATS_HW_S_INFO_REQUEST]);
        int used = !!ip_value (l3[IFLA_OFFLOAD_XSTATS_HW_S_INFO_USED]);
        ip_open ("info", '{');
        if (i == 3) {
            it_indent ();
            ip_only ("l3_stats");
            ip_open ("l3_stats", '{');
        }
        ip_only (" %s used %s", request ? "on" : "off", used ? "on" : "off");
        ip_put_true ("request", NULL, request);
        ip_put_true ("used", NULL, used);
        if (i == 3) ip_close ();
        ip_close ();
        if (i == 2) is_hw (off[IFLA_OFFLOAD_XSTATS_L3_STATS], 0);
    } else if (i >= 5) {
        int slave = ip_same (is_suites[i].names[0], "xstats_slave");
        ip_attrs x[LINK_XSTATS_TYPE_MAX+1], br[BRIDGE_XSTATS_MAX+1];
        ip_nested (x, LINK_XSTATS_TYPE_MAX, t[slave ? IFLA_STATS_LINK_XSTATS_SLAVE : IFLA_STATS_LINK_XSTATS]);
        ip_nested (br, BRIDGE_XSTATS_MAX, x[LINK_XSTATS_TYPE_BRIDGE]);
        if (i <= 6) is_bond (x[LINK_XSTATS_TYPE_BOND]);
        else if (ip_same (is_suites[i].names[2], "stp")) is_stp (br[BRIDGE_XSTATS_STP]);
        else is_multicast (br[BRIDGE_XSTATS_MCAST]);
    }
    ip_close ();
    ip_line ();
}

static int
is_stats (void)
{
    const char *w = ip.w ? ip_need () : "show";
    int set = ip_same (w, "set"), enable = -1;
    if (ip_same (w, "help")) return fputs (is_usage, stderr), 0;
    if (!set && !ip_same (w, "show")) it_unknown ("stats", w, 1);
    const char *device = NULL;
    unsigned dev = 0, selected = 0, mask[4] = { (1U<<IS_COUNT)-1 };
    int depth = 0;
    const char *path[3] = { "top-level" };
    while (ip.w) {
        w = ip_need ();
        if (ip_same (w, "dev")) {
            if (device) ip_twice ("dev", ip_need ());
            device = ip_need ();
        }
        else if (set && ip_same (w, "l3_stats")) enable = ip_off_on (w, 22);
        else {
            int j = 0;
            while (j < 3 && !ip_same (w, is_level[j])) j++;
            if (j == 3 || set) {
                int help = ip_same (w, "help");
                if (!help) fprintf (stderr, "What is \"%s\"?\n", w);
                fputs (is_usage, stderr);
                return help ? 0 : 22;
            }
            const char *v = ip_need ();
            if (j > depth) ip_fail (22, "Error: %s %s requested without selecting a %s first", w, v, is_level[depth]);
            if (j < depth) selected |= mask[depth];
            unsigned matches = 0;
            int leaf = 1;
            for (int i = 0; i < IS_COUNT; i++)
                if ((mask[j] & (1U<<i)) && is_suites[i].names[j]) {
                    leaf = 0;
                    if (ip_same (v, is_suites[i].names[j])) matches |= 1U<<i;
                }
            if (leaf) ip_fail (22, "Error: %s %s requested inside leaf %s %s", w, v, is_level[j-1], path[j]);
            if (!matches) ip_fail (22, "Error: no %s named %s found inside %s", w, v, path[j]);
            depth = j+1;
            if (depth < 3) path[depth] = v;
            mask[depth] = matches;
        }
    }
    selected |= mask[depth];
    struct ip_request r;
    struct ip_answer a;
    struct if_stats_msg *h = ip_request_of (&r, set ? RTM_SETSTATS : RTM_GETSTATS, set ? 0 : NLM_F_DUMP, sizeof *h);
    if (set) {
        if (!device) ip_fail (255, "Not enough information: \"dev\" argument is required.");
        if (enable < 0) ip_fail (255, "Not enough information: stat type to toggle is required.");
        h->ifindex = ip_need_device (device);
        ip_add_u8 (&r, IFLA_STATS_SET_OFFLOAD_XSTATS_L3_STATS, enable);
        return ip_ask (&r, NULL, 0) ? 2 : 0;
    }
    if (device) dev = ip_need_device (device);
    if (dev) {
        h->ifindex = dev;
        r.h.nlmsg_flags = NLM_F_REQUEST;
    }
    static const int groups[] = {IFLA_STATS_AF_SPEC, IFLA_STATS_LINK_64, IFLA_STATS_LINK_OFFLOAD_XSTATS,
        IFLA_STATS_LINK_OFFLOAD_XSTATS, IFLA_STATS_LINK_OFFLOAD_XSTATS, IFLA_STATS_LINK_XSTATS_SLAVE,
        IFLA_STATS_LINK_XSTATS, IFLA_STATS_LINK_XSTATS_SLAVE, IFLA_STATS_LINK_XSTATS_SLAVE,
        IFLA_STATS_LINK_XSTATS, IFLA_STATS_LINK_XSTATS};
    for (int i = 0; i < IS_COUNT; i++)
        if (selected & (1U<<i)) h->filter_mask |= IFLA_STATS_FILTER_BIT (groups[i]);
    if (ip_ask (&r, &a, 0)) return 1;
    ip.stats += 1 + !!ip.details;
    ip_begin ();
    for (struct ip_message *m = a.first; m; m = m->next) {
        ip_attrs t[IFLA_STATS_MAX+1];
        h = ip_message_attrs (&m->h, sizeof *h, t, IFLA_STATS_MAX);
        if (!h || (dev && h->ifindex != dev)) continue;
        for (int i = 0; i < IS_COUNT; i++)
            if (selected & (1U<<i)) is_entry (h->ifindex, i, t);
        if (!dev) ip_line ();
    }
    ip_end ();
    return 0;
}

static const char is_mroute_usage[] =
    "Usage: ip mroute show [ to PREFIX ] [ from PREFIX ] [ iif DEVICE ] [ table TABLE ]\n";

static int
is_mroute (void)
{
    const char *w = ip.w ? ip_need () : "show";
    if (ip_is (w, "help")) return -2;
    if (!it_list (w)) it_unknown ("mroute", w, 255);
    struct ip_prefix src = {0}, dst = {0};
    unsigned table = RT_TABLE_DEFAULT, iif = 0;
    int af = ip.family;
    while (ip.w) {
        w = ip_need ();
        if (ip_is (w, "help")) return -2;
        if (ip_same (w, "iif")) iif = ip_need_device (ip_need ());
        else if (ip_is (w, "table")) {
            w = ip_need ();
            if (ip_same (w, "all")) table = 0;
            else if (ip_name_number (IP_OF_TABLES, w, UINT32_MAX, &table)) ip_bad2 (w, "table id value is invalid");
        } else {
            int from = ip_is (w, "from");
            if (from || ip_same (w, "to")) w = ip_need ();
            struct ip_prefix *p = from ? &src : &dst;
            *p = ip_need_prefix (w, af);
            af = p->family;
        }
    }
    if (!af) af = AF_INET;
    struct ir_filter f = { .family = af == AF_INET6 ? RTNL_FAMILY_IP6MR : RTNL_FAMILY_IPMR };
    struct ip_answer a;
    if (ir_dump (&a, &f, "Dump")) return 1;
    ip_begin ();
    for (struct ip_message *m = a.first; m; m = m->next) {
        ip_attrs t[RTA_MAX+1];
        struct rtmsg *h = ip_message_attrs (&m->h, sizeof *h, t, RTA_MAX);
        if (!h || (table && table != ir_table (h, t)) || (iif && ip_value (t[RTA_IIF]) != iif)) continue;
        if (src.bits && (ip_size (t[RTA_SRC])*8 < (unsigned) src.bits || !ip_agree (src.b, RTA_DATA (t[RTA_SRC]), src.bits))) continue;
        if (dst.bits && (ip_size (t[RTA_DST])*8 < (unsigned) dst.bits || !ip_agree (dst.b, RTA_DATA (t[RTA_DST]), dst.bits))) continue;
        ip_open (NULL, '{');
        const char *source = t[RTA_SRC] ? ip_address_of (af, t[RTA_SRC]) : "*";
        const char *dest = t[RTA_DST] ? ip_address_of (af, t[RTA_DST]) : "*";
        ip_put ("src", NULL, source);
        ip_put ("dst", NULL, dest);
        ip_only ("%-32s ", ip_text ("(%s,%s)", source, dest));
        ip_put ("iif", "Iif: %-10s", ip_device (ip_value (t[RTA_IIF])));
        if (t[RTA_MULTIPATH]) {
            int n = ip_size (t[RTA_MULTIPATH]);
            struct rtnexthop *nh = RTA_DATA (t[RTA_MULTIPATH]);
            if (n) ip_only (" Oifs:");
            ip_open ("multipath", '[');
            while (RTNH_OK (nh, n)) {
                ip_open (NULL, '{');
                ip_put ("oif", " %s", ip_device (nh->rtnh_ifindex));
                if (nh->rtnh_hops > 1) ip_put_u ("ttl", "(ttl %llu)", nh->rtnh_hops);
                ip_close ();
                n -= RTNH_ALIGN (nh->rtnh_len);
                nh = RTNH_NEXT (nh);
            }
            ip_close ();
        }
        ip_put ("state", "  State: %s", t[RTA_IIF] ? "resolved" : "unresolved");
        struct rta_mfc_stats stats;
        if (ip.stats && ip_size (t[RTA_MFC_STATS]) >= sizeof stats) {
            memcpy (&stats, RTA_DATA (t[RTA_MFC_STATS]), sizeof stats);
            ip_line ();
            ip_put_u ("packets", "  %llu packets", stats.mfcs_packets);
            ip_put_u ("bytes", ", %llu bytes", stats.mfcs_bytes);
            if (stats.mfcs_wrong_if) ip_put_u ("wrong_if", ", %llu wrong if", stats.mfcs_wrong_if);
            if (t[RTA_EXPIRES]) {
                double age = ip_value (t[RTA_EXPIRES]) / 100.0;
                if (ip.json) {
                    ip_json_next ("expires");
                    printf ("%g", age);
                } else printf (", Age %.2f", age);
            }
        }
        ip_close ();
        ip_only ("\n");
    }
    ip_end ();
    return 0;
}

static int
is_mrule (void)
{
    ip.family = ip.family == AF_INET6 ? RTNL_FAMILY_IP6MR : RTNL_FAMILY_IPMR;
    return im_rules ();
}
