/* SPDX-License-Identifier: MIT */
#include <linux/genetlink.h>
#include <linux/tcp_metrics.h>
#include <linux/if_addrlabel.h>
#include <linux/mptcp.h>

static void __attribute__ ((noreturn))
it_unknown (const char *name, const char *word, int status)
{
    ip_fail (status, "Command \"%s\" is unknown, try \"ip %s help\".", word, name);
}

static int
it_list (const char *w)
{
    return ip_is (w, "show") || ip_is (w, "list") || ip_is (w, "lst");
}

static unsigned long long
it_number (unsigned long long max, const char *why)
{
    const char *w = ip_need ();
    unsigned long long v;
    if (ip_number (w, max, &v))
        ip_bad (w, why);
    return v;
}

static int
ig_ask (struct ip_request *r, struct ip_answer *a)
{
    return ip_ask_protocol (NETLINK_GENERIC, r, a, 0);
}

/* For these dumps Debian starts the JSON array before a possible refusal. */
static void
ig_dump (struct ip_request *r, struct ip_answer *a)
{
    ip_begin ();
    if (ig_ask (r, a)) ip_fail (1, "Dump terminated");
}

/* Resolve dynamic family numbers in the current namespace. */
static int ie_monitor (int);

static int
ig_resolve (const char *name, const char *group, int *id)
{
    struct ip_request r;
    struct ip_answer a;
    struct genlmsghdr *g = ip_request_of (&r, GENL_ID_CTRL, 0, GENL_HDRLEN);
    g->cmd = CTRL_CMD_GETFAMILY;
    g->version = 1;
    ip_add_text (&r, CTRL_ATTR_FAMILY_NAME, name);
    ip_attrs t[CTRL_ATTR_MAX + 1];
    if (ig_ask (&r, &a) || !a.first || !ip_message_attrs (&a.first->h, GENL_HDRLEN, t, CTRL_ATTR_MAX)
        || !t[CTRL_ATTR_FAMILY_ID])
        ip_fail (1, "Error talking to the kernel");
    if (group && t[CTRL_ATTR_MCAST_GROUPS]) {
        int n = ip_size (t[CTRL_ATTR_MCAST_GROUPS]);
        for (ip_attrs m = RTA_DATA (t[CTRL_ATTR_MCAST_GROUPS]); RTA_OK (m, n); m = RTA_NEXT (m, n)) {
            ip_attrs attrs[CTRL_ATTR_MCAST_GRP_MAX+1];
            ip_nested (attrs, CTRL_ATTR_MCAST_GRP_MAX, m);
            if (ip_same (group, ip_string (attrs[CTRL_ATTR_MCAST_GRP_NAME])))
                *id = ip_value (attrs[CTRL_ATTR_MCAST_GRP_ID]);
        }
    }
    return ip_value (t[CTRL_ATTR_FAMILY_ID]);
}

static int
ig_family (const char *name)
{
    return ig_resolve (name, NULL, NULL);
}

static void
ig_request (struct ip_request *r, int family, int cmd, int dump)
{
    struct genlmsghdr *g = ip_request_of (r, family, dump ? NLM_F_DUMP : 0, GENL_HDRLEN);
    g->cmd = cmd;
    g->version = 1;
}

static const char it_tcp_usage[] =
    "Usage: ip tcp_metrics { show | flush } [ address PREFIX ] [ source PREFIX ]\n"
    "       ip tcp_metrics delete [ address ] ADDRESS\n";

static void
it_seconds (const char *key, unsigned long long n, unsigned scale)
{
    if (ip.json) {
        ip_json_next (key);
        printf ("%.12g", (double) n / scale);
    } else if (scale == 1000)
        printf (" %s %.3fsec", key, (double) n / scale);
    else
        printf (" %s %lluus", key, n);
}

static void
it_tcp_entry (ip_attrs *t, int af, ip_attrs dst, ip_attrs src)
{
    /* Netlink numbers the seven metrics used below from one. Older headers
       give only the zero-based TCP_METRIC indices. */
    enum { last_metric = 7 };
    ip_attrs m[last_metric + 1];
    ip_nested (m, last_metric, t[TCP_METRICS_ATTR_VALS]);
    ip_open (NULL, '{');
    ip_put_in (ip_family_color (af), "dst", "%s", ip_address_of (af, dst));
    it_seconds ("age", ip_value (t[TCP_METRICS_ATTR_AGE]), 1000);
    if (t[TCP_METRICS_ATTR_TW_TSVAL]) {
        ip_put_u ("tw_ts", " tw_ts %llu", ip_value (t[TCP_METRICS_ATTR_TW_TSVAL]));
        ip_put_u ("tw_ts_stamp", "/%llusec", ip_value (t[TCP_METRICS_ATTR_TW_TS_STAMP]));
    }
    if (m[3]) ip_put_u ("ssthresh", " ssthresh %llu", ip_value (m[3]));
    if (m[4]) ip_put_u ("cwnd", " cwnd %llu", ip_value (m[4]));
    if (m[5]) ip_put_u ("reordering", " reordering %llu", ip_value (m[5]));
    for (int i = 0; i < 2; i++) {
        unsigned long long v = m[6+i] ? ip_value (m[6+i]) : 1000 * ip_value (m[1+i]);
        if (v) it_seconds (i ? "rttvar" : "rtt", v >> (i ? 2 : 3), 1000000);
    }
    if (t[TCP_METRICS_ATTR_FOPEN_MSS])
        ip_put_u ("fo_mss", " fo_mss %llu", ip_value (t[TCP_METRICS_ATTR_FOPEN_MSS]));
    if (src) ip_put ("source", " source %s", ip_address_of (af, src));
    ip_close ();
    ip_only ("\n");
}

static int
it_tcp (void)
{
    const char *w = ip.w ? ip_need () : "show";
    int del = ip_is (w, "delete"), flush = ip_is (w, "flush");
    if (ip_is (w, "help")) return -2;
    if (!del && !flush && !it_list (w)) it_unknown ("tcp_metrics", w, 255);
    struct ip_prefix p[2] = {0};
    int af = ip.family;
    while (ip.w) {
        w = ip_need ();
        if (ip_is (w, "help")) return -2;
        int i = ip_is (w, "source");
        if (i || ip_is (w, "address")) w = ip_need ();
        if (p[i].family) ip_twice (i ? "source" : "address", w);
        p[i] = ip_need_prefix (w, af);
        af = p[i].family;
        /* The reference advances once after consuming the destination. */
        if (!i && ip.w && !del && !flush) ip_need ();
        if (del && p[i].bits != ip_bits (af))
            ip_fail (1, "Error: a specific IP address is expected rather than \"%s\"", w);
    }
    if (del && !p[0].family) ip_fail (255, "Error: argument \"address\" is required");
    int family = ig_family (TCP_METRICS_GENL_NAME);
    int exact = p[0].bits && p[0].bits == ip_bits (af) && (!p[1].bits || p[1].bits == p[0].bits);
    struct ip_request r;
    struct ip_answer a;
    ig_request (&r, family, TCP_METRICS_CMD_GET, !exact);
    if (exact) {
        ip_add (&r, af == AF_INET ? TCP_METRICS_ATTR_ADDR_IPV4 : TCP_METRICS_ATTR_ADDR_IPV6, p[0].b, p[0].bits / 8);
        if (p[1].bits)
            ip_add (&r, af == AF_INET ? TCP_METRICS_ATTR_SADDR_IPV4 : TCP_METRICS_ATTR_SADDR_IPV6, p[1].b, p[1].bits / 8);
    }
    if (del || (flush && (exact || (!af && !p[1].bits)))) {
        ((struct genlmsghdr *) NLMSG_DATA (&r.h))->cmd = TCP_METRICS_CMD_DEL;
        r.h.nlmsg_flags = NLM_F_REQUEST;
        return ig_ask (&r, NULL) ? 2 : 0;
    }
    if (ig_ask (&r, &a)) return 2;
    int deleted = 0;
    if (!flush) ip_begin ();
    for (struct ip_message *msg = a.first; msg; msg = msg->next) {
        ip_attrs t[TCP_METRICS_ATTR_MAX+1];
        if (!ip_message_attrs (&msg->h, GENL_HDRLEN, t, TCP_METRICS_ATTR_MAX)) continue;
        int f = t[TCP_METRICS_ATTR_ADDR_IPV4] ? AF_INET : AF_INET6;
        int d = f == AF_INET ? TCP_METRICS_ATTR_ADDR_IPV4 : TCP_METRICS_ATTR_ADDR_IPV6;
        int s = f == AF_INET ? TCP_METRICS_ATTR_SADDR_IPV4 : TCP_METRICS_ATTR_SADDR_IPV6;
        if ((af && f != af) || ip_size (t[d]) < (size_t) ip_bits (f)/8 ||
            !ip_agree (p[0].b, RTA_DATA (t[d]), p[0].bits) ||
            (p[1].bits && (ip_size (t[s]) < (size_t) ip_bits (f)/8 || !ip_agree (p[1].b, RTA_DATA (t[s]), p[1].bits)))) continue;
        if (!flush) it_tcp_entry (t, f, t[d], t[s]);
        else {
            if (ip.stats > 1) {
                int json = ip.json;
                ip.json = 0;
                printf ("Deleted ");
                it_tcp_entry (t, f, t[d], t[s]);
                ip.json = json;
            }
            ig_request (&r, family, TCP_METRICS_CMD_DEL, 0);
            ip_add (&r, d, RTA_DATA (t[d]), ip_size (t[d]));
            if (t[s]) ip_add (&r, s, RTA_DATA (t[s]), ip_size (t[s]));
            if (ig_ask (&r, NULL)) return 2;
            deleted++;
        }
    }
    if (!flush) ip_end ();
    else if (!deleted) fputs ("Nothing to flush.\n", stderr);
    else if (ip.stats) printf ("\n*** Round 1, deleting %d entries ***\n*** Flush is complete after 1 round ***\n", deleted);
    return 0;
}

static const char it_nt_usage[] =
    "Usage: ip ntable show [ name TABLE ] [ dev DEVICE ]\n"
    "       ip ntable change name TABLE [ dev DEVICE ] PARAMETER VALUE ...\n"
    "Parameters: thresh1 thresh2 thresh3 gc_int base_reachable retrans gc_stale\n"
    "            delay_probe queue app_probes ucast_probes mcast_probes\n"
    "            anycast_delay proxy_delay proxy_queue locktime\n";

static const char *const it_params[] = {
    NULL, "dev", "refcnt", "reachable", "base_reachable", "retrans", "gc_stale", "delay_probe",
    "queue", "app_probes", "ucast_probes", "mcast_probes", "anycast_delay", "proxy_delay", "proxy_queue", "locktime"
};
static const char *const it_threshold[] = { "thresh1", "thresh2", "thresh3", "gc_int" };

static void
it_indent (void)
{
    ip_line ();
    ip_only ("    ");
}

static void
it_nd_config (ip_attrs a)
{
    struct ndt_config c;
    if (ip_size (a) < sizeof c) return;
    memcpy (&c, RTA_DATA (a), sizeof c);
    it_indent ();
    ip_put_u ("key_length", "config key_len %llu ", c.ndtc_key_len);
    ip_put_u ("entry_size", "entry_size %llu ", c.ndtc_entry_size);
    ip_put_u ("entries", "entries %llu ", c.ndtc_entries);
    it_indent ();
    for (int i = 0; i < 2; i++) {
        time_t when = time (NULL) - (i ? c.ndtc_last_rand : c.ndtc_last_flush) / 1000;
        char text[32] = "";
        struct tm tm;
        if (localtime_r (&when, &tm)) strftime (text, sizeof text, "%Y-%m-%d %H:%M:%S", &tm);
        ip_put (i ? "last_rand" : "last_flush", i ? "last_rand %s " : "    last_flush %s ", text);
    }
    it_indent ();
    ip_put_u ("hash_rnd", "    hash_rnd %llu ", c.ndtc_hash_rnd);
    ip_put_x ("hash_mask", "hash_mask %08llx ", c.ndtc_hash_mask);
    ip_put_u ("hash_chain_gc", "hash_chain_gc %llu ", c.ndtc_hash_chain_gc);
    ip_put_u ("proxy_qlen", "proxy_qlen %llu ", c.ndtc_proxy_qlen);
}

static void
it_nd_stats (ip_attrs a)
{
    static const char *const keys[] = { "allocs", "destroys", "hash_grows", "res_failed", "lookups", "hits",
        "rcv_probes_mcast", "rcv_probes_ucast", "periodic_gc_runs", "forced_gc_runs", "table_fulls" };
    for (unsigned i = 0; i < sizeof keys / sizeof *keys && (i+1)*8 <= ip_size (a); i++) {
        uint64_t v;
        memcpy (&v, (char *) RTA_DATA (a) + i*8, 8);
        if (!i || i == 3 || i == 6 || i == 8 || i == 10) it_indent ();
        ip_only ("%s%s ", i ? "" : "stats ", keys[i]);
        ip_put_u (keys[i], "%llu ", v);
    }
}

static int
it_nt (void)
{
    const char *w = ip.w ? ip_need () : "show", *name = NULL;
    int change = ip_is (w, "change"), count = 0;
    unsigned dev = 0;
    if (ip_is (w, "help")) return -2;
    if (!change && !it_list (w)) it_unknown ("ntable", w, 255);
    struct ip_request r, parms;
    struct ip_answer a;
    struct ndtmsg *h = ip_request_of (&r, change ? RTM_SETNEIGHTBL : RTM_GETNEIGHTBL, change ? 0 : NLM_F_DUMP, sizeof *h);
    h->ndtm_family = ip.family;
    ip_request_of (&parms, 0, 0, 0);
    while (ip.w) {
        w = ip_need ();
        if (ip_same (w, "name")) name = ip_need ();
        else if (ip_same (w, "dev")) {
            dev = ip_index (ip_need ());
            if (!dev && change) ip_no_device (ip.last);
            if (!dev) ip_bad (ip.last, "\"DEV\" is invalid");
            ip_add_u32 (&parms, NDTPA_IFINDEX, dev);
        } else {
            int i = 0, j = 4;
            if (!change) ip_bad (w, "unknown");
            while (i < 4 && !ip_same (w, it_threshold[i])) i++;
            while (j <= NDTPA_LOCKTIME && !ip_same (w, it_params[j])) j++;
            if (i == 4 && j > NDTPA_LOCKTIME) ip_bad (w, "unknown");
            int wide = i == 3 || (i == 4 && (j <= 7 || j == 12 || j == 13 || j == 15));
            uint64_t v = it_number (wide ? UINT64_MAX : UINT32_MAX, ip_text ("\"%s\" value is invalid", w));
            int type = i == 4 ? j : i == 3 ? NDTA_GC_INTERVAL : NDTA_THRESH1+i;
            struct ip_request *out = i == 4 ? &parms : &r;
            if (wide) ip_add (out, type, &v, sizeof v);
            else ip_add_u32 (out, type, v);
            count++;
        }
    }
    if (change) {
        if (!name) ip_fail (255, "Error: argument \"NAME\" is required");
        if (!count) ip_fail (255, "Not enough information: changeable attributes required.");
        ip_add_text (&r, NDTA_NAME, name);
        if (NLMSG_PAYLOAD (&parms.h, 0))
            ip_add (&r, NDTA_PARMS, NLMSG_DATA (&parms.h), NLMSG_PAYLOAD (&parms.h, 0));
        return ip_ask (&r, NULL, 0) ? 2 : 0;
    }
    if (ip_ask (&r, &a, 0)) ip_fail (255, "Dump terminated");
    ip_begin ();
    for (struct ip_message *m = a.first; m; m = m->next) {
        ip_attrs t[NDTA_MAX+1], p[NDTPA_MAX+1];
        h = ip_message_attrs (&m->h, sizeof *h, t, NDTA_MAX);
        if (!h || !t[NDTA_NAME] || (name && !ip_same (name, ip_string (t[NDTA_NAME])))) continue;
        ip_nested (p, NDTPA_MAX, t[NDTA_PARMS]);
        if (dev && dev != ip_value (p[NDTPA_IFINDEX])) continue;
        ip_open (NULL, '{');
        ip_put ("family", "%s ", ip_family_name (h->ndtm_family));
        ip_put ("name", "%s ", ip_string (t[NDTA_NAME]));
        if (t[NDTA_THRESH1]) {
            it_indent ();
            for (int i = 0; i < 4; i++) {
                ip_only ("%s ", it_threshold[i]);
                ip_put_u (i == 3 ? "gc_interval" : it_threshold[i], "%llu ", ip_value (t[i == 3 ? NDTA_GC_INTERVAL : NDTA_THRESH1+i]));
            }
        }
        if (ip.stats) it_nd_config (t[NDTA_CONFIG]);
        if (p[NDTPA_IFINDEX]) {
            it_indent ();
            ip_only ("dev ");
            ip_put_in (IP_CYAN, "dev", "%s ", ip_device (ip_value (p[NDTPA_IFINDEX])));
        }
        for (int j = 2; j <= NDTPA_LOCKTIME; j++) {
            if (!p[j]) continue;
            if (j == 2 || j == 6 || j == 9 || j == 12) it_indent ();
            ip_only ("%s ", it_params[j]);
            ip_put_u (it_params[j], "%llu ", ip_value (p[j]));
        }
        if (ip.stats) it_nd_stats (t[NDTA_STATS]);
        ip_close ();
        ip_line ();
        ip_only ("\n");
    }
    ip_end ();
    return 0;
}

static const char it_label_usage[] =
    "Usage: ip addrlabel { add | del } prefix PREFIX [ dev DEVICE ] label NUMBER\n"
    "       ip addrlabel { list | flush }\n";

static int
it_label (void)
{
    const char *w = ip.w ? ip_need () : "show";
    int add = ip_is (w, "add"), flush = ip_is (w, "flush");
    struct ip_request r;
    struct ip_answer a;
    if (ip_is (w, "help")) return -2;
    if (add || ip_is (w, "delete")) {
        struct ifaddrlblmsg *h = ip_request_of (&r, add ? RTM_NEWADDRLABEL : RTM_DELADDRLABEL,
                                                add ? NLM_F_CREATE | NLM_F_EXCL : 0, sizeof *h);
        struct ip_prefix p = {0};
        unsigned label = UINT32_MAX;
        int prefix = 0;
        while (ip.w) {
            w = ip_need ();
            if (ip_same (w, "prefix")) {
                prefix = 1;
                p = ip_need_prefix (ip_need (), ip.family);
            } else if (ip_same (w, "label")) label = it_number (UINT32_MAX-1, "label is invalid\n");
            else if (ip_same (w, "dev")) {
                h->ifal_index = ip_index (ip_need ());
                if (!h->ifal_index) ip_bad2 (ip.last, "dev is invalid");
            }
        }
        if (!prefix || label == UINT32_MAX)
            ip_fail (1, "Not enough information: \"%s\" argument is required.", !prefix ? "prefix" : "label");
        h->ifal_family = ip.family ? ip.family : AF_INET6;
        h->ifal_prefixlen = p.bits;
        ip_add (&r, IFAL_ADDRESS, p.b, ip_bits (p.family)/8);
        ip_add_u32 (&r, IFAL_LABEL, label);
        return ip_ask (&r, NULL, 0) ? 2 : 0;
    }
    if (!flush && !it_list (w)) it_unknown ("addrlabel", w, 255);
    if (ip.w && flush) ip_fail (1, "\"ip addrlabel flush\" does not allow extra arguments");
    if (ip.w) ip_fail (1, "\"ip addrlabel show\" does not take any arguments.");
    struct ifaddrlblmsg *h = ip_request_of (&r, RTM_GETADDRLABEL, NLM_F_DUMP, sizeof *h);
    h->ifal_family = ip.family ? ip.family : AF_INET6;
    if (ip_ask (&r, &a, 0)) {
        if (flush) ip_fail (1, "Flush terminated");
        fputs ("Dump terminated\n", stderr);
        ip_begin ();
        ip_end ();
        return 255;
    }
    if (!flush) ip_begin ();
    for (struct ip_message *m = a.first; m; m = m->next) {
        ip_attrs t[IFAL_MAX+1];
        h = ip_message_attrs (&m->h, sizeof *h, t, IFAL_MAX);
        if (!h || !t[IFAL_ADDRESS]) continue;
        if (flush) {
            if (m->h.nlmsg_len > sizeof r) return 2;
            memcpy (&r, &m->h, m->h.nlmsg_len);
            r.h.nlmsg_type = RTM_DELADDRLABEL;
            r.h.nlmsg_flags = NLM_F_REQUEST;
            if (ip_ask (&r, NULL, 0)) return 2;
            continue;
        }
        ip_open (NULL, '{');
        ip_only ("prefix ");
        ip_put_in (ip_family_color (h->ifal_family), "address", "%s", ip_address_of (h->ifal_family, t[IFAL_ADDRESS]));
        ip_put_u ("prefixlen", "/%llu ", h->ifal_prefixlen);
        if (h->ifal_index) {
            ip_only ("dev ");
            ip_put_in (IP_CYAN, "ifname", "%s ", ip_device (h->ifal_index));
        }
        ip_put_u ("label", "label %llu ", ip_value (t[IFAL_LABEL]));
        ip_close ();
        ip_only ("\n");
    }
    if (!flush) ip_end ();
    return 0;
}

static const char it_mp_usage[] =
    "Usage: ip mptcp endpoint add ADDRESS [ port PORT ] [ id ID ] [ dev DEVICE ] [ FLAGS ]\n"
    "       ip mptcp endpoint delete id ID [ ADDRESS ]\n"
    "       ip mptcp endpoint change [ id ID ] [ ADDRESS ] [ port PORT ] [no]backup | [no]fullmesh\n"
    "       ip mptcp endpoint { show [ id ID ] | flush }\n"
    "       ip mptcp limits { show | set [ subflows N ] [ add_addr_accepted N ] }\n"
    "       ip mptcp monitor\n"
    "FLAGS := signal subflow backup fullmesh\n";

static const char *const it_flags[] = { "signal", "subflow", "backup", "fullmesh", "implicit" };

static void
it_endpoint (ip_attrs addr)
{
    ip_attrs t[MPTCP_PM_ADDR_ATTR_MAX+1];
    ip_nested (t, MPTCP_PM_ADDR_ATTR_MAX, addr);
    int af = ip_value (t[MPTCP_PM_ADDR_ATTR_FAMILY]);
    ip_attrs a = t[af == AF_INET ? MPTCP_PM_ADDR_ATTR_ADDR4 : MPTCP_PM_ADDR_ATTR_ADDR6];
    if (!a) return;
    ip_open (NULL, '{');
    ip_put ("address", "%s ", ip_address_of (af, a));
    if (ip_value (t[MPTCP_PM_ADDR_ATTR_PORT]))
        ip_put_u ("port", "port %llu ", ip_value (t[MPTCP_PM_ADDR_ATTR_PORT]));
    ip_put_u ("id", "id %llu ", ip_value (t[MPTCP_PM_ADDR_ATTR_ID]));
    for (int i = 0; i < 5; i++)
        if (ip_value (t[MPTCP_PM_ADDR_ATTR_FLAGS]) & (1U << i))
            ip_put_true (it_flags[i], ip_text ("%s ", it_flags[i]), 1);
    if (ip_value (t[MPTCP_PM_ADDR_ATTR_IF_IDX]))
        ip_put ("dev", "dev %s ", ip_device (ip_value (t[MPTCP_PM_ADDR_ATTR_IF_IDX])));
    ip_close ();
    ip_only ("\n");
}

static int
it_mp (void)
{
    if (!ip.w) return -2;
    const char *w = ip_need ();
    if (ip_is (w, "monitor")) return ie_monitor (NETLINK_GENERIC);
    int limits = ip_is (w, "limits");
    if (ip_is (w, "help")) return -2;
    if (!limits && !ip_is (w, "endpoint")) it_unknown ("mptcp", w, 255);
    w = ip.w ? ip_need () : "show";
    int show = ip_is (w, "show") && !(limits && ip_is (w, "set")), cmd = 0;
    if (limits) {
        if (show) cmd = MPTCP_PM_CMD_GET_LIMITS;
        else if (ip_is (w, "set")) cmd = MPTCP_PM_CMD_SET_LIMITS;
    } else if (show) cmd = MPTCP_PM_CMD_GET_ADDR;
    else if (ip_is (w, "add")) cmd = MPTCP_PM_CMD_ADD_ADDR;
    else if (ip_is (w, "delete")) cmd = MPTCP_PM_CMD_DEL_ADDR;
    else if (ip_is (w, "change")) cmd = MPTCP_PM_CMD_SET_FLAGS;
    else if (ip_is (w, "flush")) cmd = MPTCP_PM_CMD_FLUSH_ADDRS;
    if (!cmd) it_unknown ("mptcp", w, 255);
    struct ip_request r;
    struct ip_answer a;
    ig_request (&r, ig_family ("mptcp_pm"), cmd, 0);
    if (limits) {
        while (ip.w) {
            w = ip_need ();
            int sub = ip_is (w, "subflows");
            if (!sub && !ip_is (w, "add_addr_accepted")) ip_bad (w, "unknown limit");
            ip_add_u32 (&r, sub ? MPTCP_PM_ATTR_SUBFLOWS : MPTCP_PM_ATTR_RCV_ADD_ADDRS,
                        it_number (UINT32_MAX, sub ? "invalid subflows\n" : "invalid add_addr_accepted\n"));
        }
    } else if (cmd != MPTCP_PM_CMD_FLUSH_ADDRS) {
        struct ip_prefix p = {0};
        int id = -1, flags = 0, port = 0, dev = 0;
        while (ip.w) {
            w = ip_need ();
            if (ip_same (w, "id")) id = it_number (255, "invalid ID\n");
            else if (ip_same (w, "port")) port = it_number (65535, "expected port");
            else if (ip_same (w, "dev")) {
                dev = ip_index (ip_need ());
                if (!dev) ip_bad2 (ip.last, "device does not exist");
            } else if (ip_same (w, "nobackup") || ip_same (w, "nofullmesh")) {
                flags &= ~(ip_same (w, "nobackup") ? 4 : 8);
            } else {
                int i = 0;
                while (i < 4 && !ip_same (w, it_flags[i])) i++;
                if (i < 2 && cmd == MPTCP_PM_CMD_SET_FLAGS) ip_bad (w, "invalid flags, backup and fullmesh only");
                if (i < 4) flags |= 1 << i;
                else p = ip_need_address (w, ip.family);
            }
        }
        if (!id && cmd != MPTCP_PM_CMD_DEL_ADDR) ip_bad2 ("ID", "cannot be 0");
        if (cmd == MPTCP_PM_CMD_ADD_ADDR) {
            if (!p.family) ip_fail (255, "Error: argument \"ADDRESS\" is required");
            if (port && !(flags & 1)) ip_bad ("port", "flags must have signal when using port");
            if ((flags & 9) == 9) ip_bad ("fullmesh", "flags mustn't have both signal and fullmesh");
        }
        if (cmd == MPTCP_PM_CMD_DEL_ADDR) {
            if (id < 0) ip_fail (255, "Error: argument \"ID\" is required");
            if (id && p.family) ip_bad2 ("ADDRESS", "invalid for non-zero id address");
            if (!id && !p.family) ip_bad2 ("ID", "address is needed for deleting id 0 address");
        }
        if (show && id < 0 && !p.family) r.h.nlmsg_flags |= NLM_F_DUMP;
        else {
            struct rtattr *nest = ip_nest (&r, MPTCP_PM_ATTR_ADDR | NLA_F_NESTED);
            if (id >= 0) ip_add_u8 (&r, MPTCP_PM_ADDR_ATTR_ID, id);
            if (p.family) {
                ip_add_u16 (&r, MPTCP_PM_ADDR_ATTR_FAMILY, p.family);
                ip_add (&r, p.family == AF_INET ? MPTCP_PM_ADDR_ATTR_ADDR4 : MPTCP_PM_ADDR_ATTR_ADDR6, p.b, p.bits/8);
            }
            if (dev) ip_add_u32 (&r, MPTCP_PM_ADDR_ATTR_IF_IDX, dev);
            if (port) ip_add_u16 (&r, MPTCP_PM_ADDR_ATTR_PORT, port);
            if (flags || cmd == MPTCP_PM_CMD_SET_FLAGS) ip_add_u32 (&r, MPTCP_PM_ADDR_ATTR_FLAGS, flags);
            ip_nest_end (&r, nest);
        }
    }
    if (ig_ask (&r, show ? &a : NULL)) return 2;
    if (!show) return 0;
    if (!limits) ip_begin ();
    for (struct ip_message *m = a.first; m; m = m->next) {
        ip_attrs t[MPTCP_PM_ATTR_MAX+1];
        if (!ip_message_attrs (&m->h, GENL_HDRLEN, t, MPTCP_PM_ATTR_MAX)) continue;
        if (limits)
            printf ("add_addr_accepted %llu subflows %llu \n", ip_value (t[MPTCP_PM_ATTR_RCV_ADD_ADDRS]), ip_value (t[MPTCP_PM_ATTR_SUBFLOWS]));
        else it_endpoint (t[MPTCP_PM_ATTR_ADDR]);
    }
    if (!limits) ip_end ();
    return 0;
}
