/* SPDX-License-Identifier: MIT */
#include <linux/ioam6_genl.h>
#include <linux/seg6_genl.h>
#include <linux/fou.h>
#include <linux/ila.h>

static const char ig_ioam_usage[] =
    "Usage: ip ioam namespace { show | add ID [ data NUMBER ] [ wide HEX ] | del ID }\n"
    "       ip ioam schema { show | add ID DATA | del ID }\n"
    "       ip ioam monitor\n"
    "       ip ioam namespace set ID schema { ID | none }\n";

static unsigned long long
ig_hexnumber (const char *w, const char *why)
{
    char *end;
    errno = 0;
    unsigned long long v = strtoull (w, &end, 16);
    if (errno || *end || !*w || *w == '-') ip_bad (w, why);
    return v;
}

static int
ig_ioam (void)
{
    const char *w = ip.w ? ip_need () : "help";
    if (ip_same (w, "help")) return -2;
    if (ip_same (w, "monitor")) return ie_monitor (NETLINK_GENERIC);
    int ns = ip_same (w, "namespace");
    if (!ns && !ip_same (w, "schema")) ip_bad (w, "Unknown");
    w = ip_need ();
    int show = ip_same (w, "show"), add = ip_same (w, "add"), set = ns && ip_same (w, "set") && !show;
    if (!show && !add && !set && !ip_same (w, "del")) ip_bad (w, "Unknown");
    struct ip_request r;
    struct ip_answer a;
    int cmd = set ? IOAM6_CMD_NS_SET_SCHEMA :
        ns ? (show ? IOAM6_CMD_DUMP_NAMESPACES : add ? IOAM6_CMD_ADD_NAMESPACE : IOAM6_CMD_DEL_NAMESPACE)
           : (show ? IOAM6_CMD_DUMP_SCHEMAS : add ? IOAM6_CMD_ADD_SCHEMA : IOAM6_CMD_DEL_SCHEMA);
    ig_request (&r, ig_family (IOAM6_GENL_NAME), cmd, show);
    if (!show) {
        if (ns) ip_add_u16 (&r, IOAM6_ATTR_NS_ID, it_number (65535, "Invalid namespace ID"));
        else ip_add_u32 (&r, IOAM6_ATTR_SC_ID, ip_need_number ("Invalid schema ID", UINT32_MAX, 0));
        if (set) {
            w = ip_need ();
            if (!ip_same (w, "schema")) ip_bad (w, "Unknown");
            if (ip.w && ip_same (ip_word (), "none")) {
                ip_need ();
                ip_add (&r, IOAM6_ATTR_SC_NONE, NULL, 0);
            } else ip_add_u32 (&r, IOAM6_ATTR_SC_ID, ip_need_number ("Invalid schema ID", UINT32_MAX, 0));
        } else if (add && !ns) {
            w = ip_need ();
            if (strlen (w) > IOAM6_MAX_SCHEMA_DATA_LEN) ip_bad (w, "Schema data too long");
            ip_add (&r, IOAM6_ATTR_SC_DATA, w, strlen (w));
        } else if (add) {
            while (ip.w) {
                w = ip_need ();
                if (ip_same (w, "data")) ip_add_u32 (&r, IOAM6_ATTR_NS_DATA, ip_need_number ("Invalid data", UINT32_MAX, 0));
                else if (ip_same (w, "wide")) {
                    uint64_t v = ig_hexnumber (ip_need (), "Invalid wide data");
                    ip_add (&r, IOAM6_ATTR_NS_DATA_WIDE, &v, 8);
                } else ip_bad (w, "Unknown");
            }
        }
        if (ip.w) ip_bad (ip_need (), "Unknown");
        return ig_ask (&r, NULL) ? 1 : 0;
    }
    ig_dump (&r, &a);
    for (struct ip_message *m = a.first; m; m = m->next) {
        ip_attrs t[IOAM6_ATTR_MAX+1];
        if (!ip_message_attrs (&m->h, GENL_HDRLEN, t, IOAM6_ATTR_MAX)) continue;
        ip_open (NULL, '{');
        if (ns) {
            ip_put_u ("namespace", "namespace %llu", ip_value (t[IOAM6_ATTR_NS_ID]));
            if (t[IOAM6_ATTR_SC_ID]) ip_put_u ("schema", " [schema %llu]", ip_value (t[IOAM6_ATTR_SC_ID]));
            if (t[IOAM6_ATTR_NS_DATA]) {
                unsigned long long data = ip_value (t[IOAM6_ATTR_NS_DATA]);
                ip_put ("data", NULL, ip_text ("%llx", data));
                ip_only (", data 0x%08llx", data);
            }
            if (t[IOAM6_ATTR_NS_DATA_WIDE]) ip_put_x ("wide", ", wide 0x%016llx", ip_value (t[IOAM6_ATTR_NS_DATA_WIDE]));
        } else {
            ip_put_u ("schema", "schema %llu", ip_value (t[IOAM6_ATTR_SC_ID]));
            if (t[IOAM6_ATTR_NS_ID]) ip_put_u ("namespace", " [namespace %llu]", ip_value (t[IOAM6_ATTR_NS_ID]));
            ip_put_null ("data", ", data:");
            ip_attrs data = t[IOAM6_ATTR_SC_DATA];
            for (size_t i = 0; i < ip_size (data); i++) {
                unsigned byte = ((uint8_t *) RTA_DATA (data))[i];
                if (ip.json) {
                    ip_json_next (NULL);
                    printf ("\"\"%s%u", ip.pretty ? ": " : ":", byte);
                } else printf (" %02x", byte);
            }
        }
        ip_close ();
        ip_line ();
    }
    ip_end ();
    return 0;
}

static const char ig_sr_usage[] =
    "Usage: ip sr tunsrc { show | set ADDRESS }\n"
    "       ip sr hmac { show | set ID { sha1 | sha256 } }\n";

static int
ig_sr (void)
{
    const char *w = ip.w ? ip_need () : "help";
    if (ip_is (w, "help")) return -2;
    int hmac = ip_is (w, "hmac");
    if (!hmac && !ip_is (w, "tunsrc")) ip_bad (w, "unknown");
    w = ip_need ();
    int show = ip_is (w, "show");
    if (!show && !ip_is (w, "set")) ip_bad (w, "unknown");
    struct ip_request r;
    struct ip_answer a;
    int cmd = hmac ? (show ? SEG6_CMD_DUMPHMAC : SEG6_CMD_SETHMAC) : (show ? SEG6_CMD_GET_TUNSRC : SEG6_CMD_SET_TUNSRC);
    ig_request (&r, ig_family (SEG6_GENL_NAME), cmd, show && hmac);
    if (!show) {
        if (hmac) {
            ip_add_u32 (&r, SEG6_ATTR_HMACKEYID, ip_need_number ("hmac KEYID value is invalid", UINT32_MAX, 0));
            ip_add_u8 (&r, SEG6_ATTR_ALGID, 1 + iz_choice ((const char *const[]){"sha1","sha256",NULL}, "hmac ALGO value is invalid"));
            const char *prompt = "Enter secret for HMAC key ID (blank to delete): ";
            char buf[67] = "", *key = buf;
            if (isatty (0)) key = getpass (prompt);
            else {
                fputs (prompt, stderr);
                if (fgets (buf, sizeof buf, stdin)) buf[strcspn (buf, "\n")] = 0;
            }
            if (!key || strlen (key) > 64) ip_fail (1, "Invalid secret");
            size_t n = strlen (key);
            ip_add_u8 (&r, SEG6_ATTR_SECRETLEN, n);
            if (n) ip_add (&r, SEG6_ATTR_SECRET, key, n);
            memset (key, 0, n);
        } else {
            struct ip_prefix p = ip_need_address (ip_need (), AF_INET6);
            ip_add (&r, SEG6_ATTR_DST, p.b, 16);
        }
        return ig_ask (&r, NULL) ? 1 : 0;
    }
    if (hmac) ig_dump (&r, &a);
    else {
        if (ig_ask (&r, &a)) return 2;
        ip_begin ();
    }
    for (struct ip_message *m = a.first; m; m = m->next) {
        ip_attrs t[SEG6_ATTR_MAX+1];
        if (!ip_message_attrs (&m->h, GENL_HDRLEN, t, SEG6_ATTR_MAX)) continue;
        ip_open (NULL, '{');
        if (hmac) {
            ip_put_u ("hmac", "hmac %llu", ip_value (t[SEG6_ATTR_HMACKEYID]));
            ip_put ("algo", " algo %s", ip_value (t[SEG6_ATTR_ALGID]) == 1 ? "sha1" : "sha256");
            ip_attrs secret = t[SEG6_ATTR_SECRET];
            char *s = ip_alloc (ip_size (secret)+1);
            if (secret) memcpy (s, RTA_DATA (secret), ip_size (secret));
            ip_put ("secret", " secret \"%s\"", s);
        } else if (t[SEG6_ATTR_DST]) ip_put ("tunsrc", "tunsrc addr %s", ip_address_of (AF_INET6, t[SEG6_ATTR_DST]));
        ip_close ();
        ip_only ("\n");
    }
    ip_end ();
    return 0;
}

static const char ig_fou_usage[] =
    "Usage: ip fou { add | del } port NUMBER [ gue | ipproto PROTOCOL ]\n"
    "       [ local ADDRESS ] [ peer ADDRESS peer_port NUMBER ] [ dev DEVICE ]\n"
    "       ip fou show\n";

static int
ig_fou (void)
{
    const char *w = ip.w ? ip_need () : "help";
    if (ip_is (w, "help")) return -2;
    int family = ig_family (FOU_GENL_NAME);
    int show = ip_is (w, "show"), add = ip_is (w, "add"), af = ip.family ? ip.family : AF_INET, port = 0, gue = 0;
    int peer = 0, peer_port = 0;
    if (show && ip.w) ip_fail (1, "\"ip fou show\" does not take any arguments.");
    unsigned proto = 0;
    if (!show && !add && !ip_is (w, "delete")) it_unknown ("fou", w, 255);
    struct ip_request r;
    struct ip_answer a;
    ig_request (&r, family, show ? FOU_CMD_GET : add ? FOU_CMD_ADD : FOU_CMD_DEL, show);
    while (ip.w) {
        w = ip_need ();
        if (ip_same (w, "port") || ip_same (w, "peer_port")) {
            const char *why = ip_same (w, "port") ? "invalid port" : "invalid peer port";
            int number = it_number (65535, why);
            if (!number) ip_bad (ip.last, why);
            if (ip_same (w, "port")) port = number;
            else peer_port = number;
        } else if (ip_same (w, "gue")) gue = 1;
        else if (ip_same (w, "ipproto")) {
            if (ip_protocol_number (ip_need (), &proto) || !proto) ip_bad (ip.last, "invalid ipproto");
        } else if (ip_same (w, "dev")) {
            unsigned dev = ip_index (ip_need ());
            if (!dev) ip_fail (1, "fou: unknown device name");
            ip_add_u32 (&r, FOU_ATTR_IFINDEX, dev);
        } else if (ip_same (w, "peer") || ip_same (w, "local")) {
            peer |= *w == 'p';
            struct ip_prefix p = ip_need_address (ip_need (), af);
            af = p.family;
            ip_add (&r, (*w == 'p' ? FOU_ATTR_PEER_V4 : FOU_ATTR_LOCAL_V4)+(af == AF_INET6), p.b, p.bits/8);
        } else {
            fprintf (stderr, "fou: unknown command \"%s\"?\n", w);
            return -2;
        }
    }
    if (!show) {
        const char *why = !port ? "missing port" : add && !gue && !proto ? "must set ipproto or gue" :
            add && gue && proto ? "cannot set ipproto and gue" : peer != !!peer_port ? "both peer and peer port must be set" : NULL;
        if (why) ip_fail (2, "fou: %s\nRTNETLINK answers: %s", why, strerror (EINVAL));
        if (peer_port) ip_add_u16 (&r, FOU_ATTR_PEER_PORT, htons (peer_port));
        ip_add_u16 (&r, FOU_ATTR_PORT, htons (port));
        ip_add_u8 (&r, FOU_ATTR_AF, af ? af : AF_INET);
        if (add) {
            ip_add_u8 (&r, FOU_ATTR_TYPE, gue ? FOU_ENCAP_GUE : FOU_ENCAP_DIRECT);
            if (proto) ip_add_u8 (&r, FOU_ATTR_IPPROTO, proto);
        }
        return ig_ask (&r, NULL) ? 2 : 0;
    }
    if (ig_ask (&r, &a)) return 2;
    ip_begin ();
    for (struct ip_message *m = a.first; m; m = m->next) {
        ip_attrs t[FOU_ATTR_MAX+1];
        if (!ip_message_attrs (&m->h, GENL_HDRLEN, t, FOU_ATTR_MAX)) continue;
        int f = ip_value (t[FOU_ATTR_AF]);
        ip_open (NULL, '{');
        ip_put_u ("port", "port %llu", ntohs (ip_value (t[FOU_ATTR_PORT])));
        if (ip_value (t[FOU_ATTR_TYPE]) == FOU_ENCAP_GUE) ip_put_null ("gue", " gue");
        else ip_put_u ("ipproto", " ipproto %llu", ip_value (t[FOU_ATTR_IPPROTO]));
        ip_put ("family", NULL, ip_family_name (f));
        if (f == AF_INET6) ip_only (" -6");
        for (int i = 0; i < 2; i++) {
            ip_attrs addr = t[(i ? FOU_ATTR_PEER_V4 : FOU_ATTR_LOCAL_V4)+(f == AF_INET6)];
            if (addr && ip_size (addr) <= 16 && memcmp (RTA_DATA (addr), (uint8_t[16]){0}, ip_size (addr))) ip_put (i ? "peer" : "local", i ? " peer %s" : " local %s", ip_address_of (f, addr));
        }
        if (ip_value (t[FOU_ATTR_PEER_PORT])) ip_put_u ("peer_port", " peer_port %llu", ntohs (ip_value (t[FOU_ATTR_PEER_PORT])));
        if (ip_value (t[FOU_ATTR_IFINDEX])) ip_put ("dev", " dev %s", ip_device (ip_value (t[FOU_ATTR_IFINDEX])));
        ip_close ();
        ip_only ("\n");
    }
    ip_end ();
    return 0;
}

static const char ig_ila_usage[] =
    "Usage: ip ila { add | del } loc_match PREFIX [ loc PREFIX ] [ dev DEVICE ]\n"
    "       [ csum-mode adj-transport | neutral-map | neutral-map-auto | no-action ]\n"
    "       [ ident-type luid | use-format ]\n"
    "       ip ila list\n";

static int
ig_ila (void)
{
    const char *w = ip.w ? ip_need () : "help";
    if (ip_is (w, "help")) return -2;
    static const char *const modes[] = {"adj-transport","neutral-map","no-action","neutral-map-auto",NULL};
    int family = ig_family (ILA_GENL_NAME), show = it_list (w), add = ip_is (w, "add");
    if (!show && !add && !ip_is (w, "delete")) it_unknown ("ila", w, 255);
    if (show && ip.w) ip_fail (1, "\"ip ila show\" does not take any arguments.");
    struct ip_request r;
    struct ip_answer a;
    ig_request (&r, family, show ? ILA_CMD_GET : add ? ILA_CMD_ADD : ILA_CMD_DEL, show);
    int seen = 0;
    while (ip.w) {
        w = ip_need ();
        if (ip_same (w, "dev")) ip_add_u32 (&r, ILA_ATTR_IFINDEX, ip_need_device (ip_need ()));
        else if (ip_same (w, "loc") || ip_same (w, "loc_match")) {
            int match = ip_same (w, "loc_match");
            w = ip_need ();
            struct in6_addr addr;
            if (inet_pton (AF_INET6, ip_text ("%s::", w), &addr) != 1) ip_bad (w, "invalid locator");
            ip_add (&r, match ? ILA_ATTR_LOCATOR_MATCH : ILA_ATTR_LOCATOR, &addr, 8);
            seen |= match ? 1 : 2;
        } else if (ip_same (w, "csum-mode"))
            ip_add_u8 (&r, ILA_ATTR_CSUM_MODE, iz_choice (modes, "invalid checksum mode"));
        else if (ip_same (w, "ident-type"))
            ip_add_u8 (&r, ILA_ATTR_IDENT_TYPE, iz_choice ((const char *const[]){"luid","use-format",NULL}, "invalid identifier type") ? ILA_ATYPE_USE_FORMAT : ILA_ATYPE_LUID);
        else ip_bad (w, "unknown");
    }
    if (!show) {
        /* An incomplete add is reported, then sent without attributes. */
        if (add && seen != 3) {
            fprintf (stderr, "ila: missing %s\n", seen & 2 ? "locator0match" : "locator");
            ig_request (&r, family, ILA_CMD_ADD, 0);
        }
        return ig_ask (&r, NULL) ? 2 : 0;
    }
    if (ig_ask (&r, &a)) return 2;
    ip_begin ();
    for (struct ip_message *m = a.first; m; m = m->next) {
        ip_attrs t[ILA_ATTR_MAX+1];
        if (!ip_message_attrs (&m->h, GENL_HDRLEN, t, ILA_ATTR_MAX)) continue;
        ip_open (NULL, '{');
        for (int i = 0; i < 2; i++) {
            ip_attrs loc = t[i ? ILA_ATTR_LOCATOR : ILA_ATTR_LOCATOR_MATCH];
            uint16_t b[4];
            if (ip_size (loc) < 8) continue;
            memcpy (b, RTA_DATA (loc), 8);
            ip_put (i ? "locator" : "locator_match", "%-20s",
                    ip_text ("%x:%x:%x:%x", ntohs (b[0]), ntohs (b[1]), ntohs (b[2]), ntohs (b[3])));
        }
        ip_put_in (IP_CYAN, "interface", "%-16s", ip_device (ip_value (t[ILA_ATTR_IFINDEX])));
        unsigned mode = ip_value (t[ILA_ATTR_CSUM_MODE]);
        ip_put ("csum_mode", "%s", mode < 4 ? modes[mode] : "unknown");
        ip_put ("ident_type", "%s", ip_value (t[ILA_ATTR_IDENT_TYPE]) == ILA_ATYPE_LUID ? "luid" : "use-format");
        ip_close ();
        ip_line ();
    }
    ip_end ();
    return 0;
}
