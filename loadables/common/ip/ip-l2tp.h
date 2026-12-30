/* SPDX-License-Identifier: MIT */
#include <linux/l2tp.h>

static const char i2_usage[] =
    "Usage: ip l2tp { show | del } { tunnel | session } [ tunnel_id ID ] [ session_id ID ]\n"
    "       ip l2tp add tunnel tunnel_id ID peer_tunnel_id ID local ADDRESS remote ADDRESS\n"
    "          [ encap { udp | ip } ] [ udp_sport PORT udp_dport PORT ] [ udp_csum on | off ]\n"
    "       ip l2tp add session tunnel_id ID session_id ID peer_session_id ID [ name DEVICE ]\n"
    "          [ cookie HEX ] [ peer_cookie HEX ] [ seq none | send | recv | both ] [ l2spec_type none | default ]\n";

static void
i2_tunnel (ip_attrs *t)
{
    int udp = ip_value (t[L2TP_ATTR_ENCAP_TYPE]) == L2TP_ENCAPTYPE_UDP;
    int six = !!t[L2TP_ATTR_IP6_SADDR];
    ip_put_u ("tunnel_id", "Tunnel %llu", ip_value (t[L2TP_ATTR_CONN_ID]));
    ip_put ("encap", ", encap %s", udp ? "UDP" : "IP");
    ip_line ();
    for (int i = 0; i < 2; i++) {
        ip_attrs a = t[(six ? L2TP_ATTR_IP6_SADDR : L2TP_ATTR_IP_SADDR)+i];
        if (a) ip_put (i ? "peer" : "local", i ? " to %s" : "  From %s", ip_address_of (six ? AF_INET6 : AF_INET, a));
    }
    ip_line ();
    ip_put_u ("peer_tunnel", "  Peer tunnel %llu", ip_value (t[L2TP_ATTR_PEER_CONN_ID]));
    if (udp) {
        ip_line ();
        ip_put_u ("local_port", "  UDP source / dest ports: %llu", ip_value (t[L2TP_ATTR_UDP_SPORT]));
        ip_put_u ("peer_port", "/%llu", ip_value (t[L2TP_ATTR_UDP_DPORT]));
        ip_line ();
        int tx = six ? !t[L2TP_ATTR_UDP_ZERO_CSUM6_TX] : !!ip_value (t[L2TP_ATTR_UDP_CSUM]);
        int rx = six ? !t[L2TP_ATTR_UDP_ZERO_CSUM6_RX] : tx;
        ip_put_true (six ? "checksum_tx" : "checksum", NULL, tx);
        if (six) ip_put_true ("checksum_rx", NULL, rx);
        ip_only ("  UDP checksum: %s", tx ? "enabled" : "disabled");
    }
    if (udp) ip_only ("\n");
    else ip_line ();
}

static void
i2_session (ip_attrs *t)
{
    ip_put_u ("session_id", "Session %llu", ip_value (t[L2TP_ATTR_SESSION_ID]));
    ip_put_u ("tunnel_id", " in tunnel %llu", ip_value (t[L2TP_ATTR_CONN_ID]));
    ip_line ();
    ip_put_u ("peer_session_id", "  Peer session %llu", ip_value (t[L2TP_ATTR_PEER_SESSION_ID]));
    ip_put_u ("peer_tunnel_id", ", tunnel %llu", ip_value (t[L2TP_ATTR_PEER_CONN_ID]));
    if (t[L2TP_ATTR_IFNAME]) {
        ip_line ();
        ip_put ("interface", "  interface name: %s", ip_string (t[L2TP_ATTR_IFNAME]));
    }
    ip_line ();
    ip_only ("  offset 0, peer offset 0\n");
    if (t[L2TP_ATTR_COOKIE]) ip_put ("cookie", "  cookie %s", ic_hex (t[L2TP_ATTR_COOKIE]));
    if (t[L2TP_ATTR_PEER_COOKIE]) ip_put ("peer_cookie", " peer cookie %s", ic_hex (t[L2TP_ATTR_PEER_COOKIE]));
    if (ip_value (t[L2TP_ATTR_SEND_SEQ]) || ip_value (t[L2TP_ATTR_RECV_SEQ])) {
        if (t[L2TP_ATTR_COOKIE] || t[L2TP_ATTR_PEER_COOKIE]) ip_line ();
        ip_only ("  sequence numbering:");
        if (ip_value (t[L2TP_ATTR_SEND_SEQ])) ip_put_null ("send_seq", " send");
        if (ip_value (t[L2TP_ATTR_RECV_SEQ])) ip_put_null ("recv_seq", " recv");
    }
    ip_only ("\n");
}

static int
i2_l2tp (void)
{
    const char *w = ip.w ? ip_need () : "help";
    int show = ip_is (w, "show"), add = ip_is (w, "add");
    if (ip_is (w, "help")) return -2;
    if (!show && !add && !ip_is (w, "delete")) it_unknown ("l2tp", w, 255);
    if (!ip.w) return -2;
    w = ip_need ();
    int session = ip_same (w, "session");
    if (!session && !ip_same (w, "tunnel")) {
        fprintf (stderr, "Unknown command: %s\n", w);
        return -2;
    }
    struct ip_request r;
    struct ip_answer a;
    int cmd = session ? (show ? L2TP_CMD_SESSION_GET : add ? L2TP_CMD_SESSION_CREATE : L2TP_CMD_SESSION_DELETE)
                      : (show ? L2TP_CMD_TUNNEL_GET : add ? L2TP_CMD_TUNNEL_CREATE : L2TP_CMD_TUNNEL_DELETE);
    ig_request (&r, ig_family (L2TP_GENL_NAME), cmd, show);
    static const char *const ids[] = {"tunnel_id","peer_tunnel_id","session_id","peer_session_id"};
    unsigned values[4] = {0}, ports[2] = {0};
    int af = ip.family, have[2] = {0}, encap = 0, spec = 1;
    while (ip.w) {
        w = ip_need ();
        int i = 0;
        while (i < 4 && !ip_is (w, ids[i])) i++;
        if (i < 4) values[i] = it_number (UINT32_MAX, "invalid ID\n");
        else if (ip_same (w, "name")) ip_add_text (&r, L2TP_ATTR_IFNAME, ip_need ());
        else if (ip_same (w, "local") || ip_same (w, "remote")) {
            int d = *w == 'r';
            w = ip_need ();
            struct ip_prefix p = ip_same (w, "any") ? (struct ip_prefix){.family = af ? af : AF_INET} : ip_need_address (w, af);
            af = p.family;
            have[d] = 1;
            ip_add (&r, (af == AF_INET ? L2TP_ATTR_IP_SADDR : L2TP_ATTR_IP6_SADDR)+d, p.b, ip_bits (af)/8);
        } else if (ip_same (w, "encap")) {
            w = ip_need ();
            if (ip_same (w, "ip")) encap = L2TP_ENCAPTYPE_IP;
            else if (ip_same (w, "udp")) encap = L2TP_ENCAPTYPE_UDP;
            else ip_fail (255, "Unknown tunnel encapsulation \"%s\"", w);
        } else if (ip_same (w, "udp_sport") || ip_same (w, "udp_dport"))
            ports[w[4]=='d'] = it_number (65535, "invalid port\n");
        else if (ip_same (w, "udp_csum")) ip_add_u8 (&r, L2TP_ATTR_UDP_CSUM, ip_off_on (w, 255));
        else if (ip_same (w, "udp6_csum_tx") || ip_same (w, "udp6_csum_rx")) {
            if (!ip_off_on (w, 255)) ip_add (&r, w[10]=='t' ? L2TP_ATTR_UDP_ZERO_CSUM6_TX : L2TP_ATTR_UDP_ZERO_CSUM6_RX, NULL, 0);
        } else if (ip_same (w, "cookie") || ip_same (w, "peer_cookie")) {
            const char *v = ip_need ();
            size_t n;
            uint8_t *b = ix_hex (v, &n);
            if (!b || (strlen (v) != 8 && strlen (v) != 16)) ip_bad2 (v, "cookie must be either 8 or 16 hex digits");
            ip_add (&r, *w == 'c' ? L2TP_ATTR_COOKIE : L2TP_ATTR_PEER_COOKIE, b, n);
        } else if (ip_same (w, "seq")) {
            int seq = iz_choice ((const char *const[]){"none","send","recv","both",NULL}, "invalid sequence");
            ip_add_u8 (&r, L2TP_ATTR_SEND_SEQ, seq & 1);
            ip_add_u8 (&r, L2TP_ATTR_RECV_SEQ, !!(seq & 2));
        } else if (ip_same (w, "l2spec_type"))
            spec = iz_choice ((const char *const[]){"none","default",NULL}, "invalid L2SPEC");
        else {
            fprintf (stderr, "Unknown command: %s\n", w);
            return -2;
        }
    }
    if (!show) {
        const char *missing = NULL;
        if (!values[0] && (!session || add)) missing = ids[0];
        else if (add && !values[session ? 3 : 1]) missing = ids[session ? 3 : 1];
        else if (session && !values[2]) missing = ids[2];
        else if (add && !session) {
            if (!have[0]) missing = "local";
            else if (!have[1]) missing = "remote";
            else if (!encap && !ports[0]) missing = "udp_sport";
            else if (!encap && !ports[1]) missing = "udp_dport";
            ip_add_u8 (&r, L2TP_ATTR_PROTO_VERSION, 3);
            ip_add_u16 (&r, L2TP_ATTR_ENCAP_TYPE, encap);
            if (!encap) {
                ip_add_u16 (&r, L2TP_ATTR_UDP_SPORT, ports[0]);
                ip_add_u16 (&r, L2TP_ATTR_UDP_DPORT, ports[1]);
            }
        }
        if (missing) ip_fail (255, "Error: argument \"%s\" is required", missing);
        if (session && add) {
            ip_add_u16 (&r, L2TP_ATTR_PW_TYPE, L2TP_PWTYPE_ETH);
            ip_add_u8 (&r, L2TP_ATTR_L2SPEC_TYPE, spec);
        }
        for (int i = 0; i < 4; i++) if (values[i]) ip_add_u32 (&r, L2TP_ATTR_CONN_ID+i, values[i]);
        return ig_ask (&r, NULL) ? 2 : 0;
    }
    ig_dump (&r, &a);
    for (struct ip_message *m = a.first; m; m = m->next) {
        ip_attrs t[L2TP_ATTR_MAX+1];
        if (!ip_message_attrs (&m->h, GENL_HDRLEN, t, L2TP_ATTR_MAX)) continue;
        ip_open (NULL, '{');
        if (session) i2_session (t);
        else i2_tunnel (t);
        ip_close ();
    }
    ip_end ();
    return 0;
}
