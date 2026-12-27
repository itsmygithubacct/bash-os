/* SPDX-License-Identifier: MIT */
#include <linux/if_macsec.h>

static const char ic_usage[] =
    "Usage: ip macsec show [ DEVICE ]\n"
    "       ip macsec { add | set | del } DEVICE { tx sa AN | rx sci SCI [ sa AN ] } [ OPTIONS ]\n"
    "       ip macsec offload DEVICE { off | phy | mac }\n"
    "OPTIONS := [ pn NUMBER ] [ on | off ] [ key ID KEY ]\n";

static const char *
ic_hex (ip_attrs a)
{
    char *s = ip_alloc (ip_size (a)*2+1);
    for (size_t i = 0; i < ip_size (a); i++)
        sprintf (s+2*i, "%02x", ((unsigned char *) RTA_DATA (a))[i]);
    return s;
}

static void
ic_stats (ip_attrs a, int group)
{
    static const char *const names[][11] = {
        {"OutPktsUntagged","InPktsUntagged","OutPktsTooLong","InPktsNoTag","InPktsBadTag","InPktsUnknownSCI","InPktsNoSCI","InPktsOverrun"},
        {"OutPktsProtected","OutPktsEncrypted","OutOctetsProtected","OutOctetsEncrypted"},
        {"InOctetsValidated","InOctetsDecrypted","InPktsUnchecked","InPktsDelayed","InPktsOK","InPktsInvalid","InPktsLate","InPktsNotValid","InPktsNotUsingSA","InPktsUnusedSA"},
        {"InPktsOK","InPktsInvalid","InPktsNotValid","InPktsNotUsingSA","InPktsUnusedSA","OutPktsProtected","OutPktsEncrypted"}
    };
    if (!ip.stats || !a) return;
    ip_attrs t[11];
    ip_nested (t, 10, a);
    ip_only ("    stats:");
    for (int i = 0; names[group][i]; i++)
        if (t[i+1]) ip_only (" %s", names[group][i]);
    ip_only ("\n          ");
    for (int i = 0; names[group][i]; i++) {
        if (!t[i+1]) continue;
        if (ip.json) ip_put_u (names[group][i], NULL, ip_value (t[i+1]));
        else printf (" %*llu", (int) strlen (names[group][i]), ip_value (t[i+1]));
    }
    ip_only ("\n");
}

static void
ic_list (ip_attrs list, int sc)
{
    ip_open (sc ? "rx_sc" : "sa_list", '[');
    int n = ip_size (list);
    for (ip_attrs a = list ? RTA_DATA (list) : NULL; RTA_OK (a, n); a = RTA_NEXT (a, n)) {
        ip_attrs t[MACSEC_SA_ATTR_MAX+1];
        ip_nested (t, MACSEC_SA_ATTR_MAX, a);
        ip_open (NULL, '{');
        if (sc) {
            ip_put_x ("sci", "    RXSC: %016llx", be64toh (ip_value (t[MACSEC_RXSC_ATTR_SCI])));
            int active = ip_value (t[MACSEC_RXSC_ATTR_ACTIVE]);
            ip_put_true ("active", NULL, active);
            ip_only (", state %s\n", active ? "on" : "off");
            ic_stats (t[MACSEC_RXSC_ATTR_STATS], 2);
            ic_list (t[MACSEC_RXSC_ATTR_SA_LIST], 0);
        } else {
            ip_put_u ("an", "        %llu:", ip_value (t[MACSEC_SA_ATTR_AN]));
            ip_put_u ("pn", " PN %llu", ip_value (t[MACSEC_SA_ATTR_PN]));
            int active = ip_value (t[MACSEC_SA_ATTR_ACTIVE]);
            ip_put_true ("active", NULL, active);
            ip_only (", state %s", active ? "on" : "off");
            ip_put ("key", ", key %s\n", ic_hex (t[MACSEC_SA_ATTR_KEYID]));
            ic_stats (t[MACSEC_SA_ATTR_STATS], 3);
        }
        ip_close ();
    }
    ip_close ();
}

static void
ic_show (ip_attrs *t, unsigned dev)
{
    ip_attrs s[MACSEC_SECY_ATTR_MAX+1], off[MACSEC_OFFLOAD_ATTR_MAX+1];
    ip_nested (s, MACSEC_SECY_ATTR_MAX, t[MACSEC_ATTR_SECY]);
    ip_nested (off, MACSEC_OFFLOAD_ATTR_MAX, t[MACSEC_ATTR_OFFLOAD]);
    unsigned v = ip_value (s[MACSEC_SECY_ATTR_VALIDATE]);
    unsigned cipher = ip_value (s[MACSEC_SECY_ATTR_CIPHER_SUITE]) - MACSEC_CIPHER_ID_GCM_AES_128;
    ip_open (NULL, '{');
    ip_put_u ("ifindex", "%llu: ", dev);
    ip_put_in (IP_CYAN, "ifname", "%s: ", ip_device (dev));
    ip_put_on ("protect", "protect", ip_value (s[MACSEC_SECY_ATTR_PROTECT]));
    ip_put ("validate", "validate %s ", v < 3 ? ic_validate[v] : "?");
    ip_put_on ("sc", "sc", 0);
    ip_put_on ("sa", "sa", 0);
    ip_put_on ("encrypt", "encrypt", ip_value (s[MACSEC_SECY_ATTR_ENCRYPT]));
    ip_put_on ("send_sci", "send_sci", ip_value (s[MACSEC_SECY_ATTR_INC_SCI]));
    ip_put_on ("end_station", "end_station", ip_value (s[MACSEC_SECY_ATTR_ES]));
    ip_put_on ("scb", "scb", ip_value (s[MACSEC_SECY_ATTR_SCB]));
    ip_put_on ("replay", "replay", ip_value (s[MACSEC_SECY_ATTR_REPLAY]));
    if (s[MACSEC_SECY_ATTR_WINDOW]) ip_put_u ("window", "window %llu ", ip_value (s[MACSEC_SECY_ATTR_WINDOW]));
    ip_line ();
    ip_put ("cipher_suite", "    cipher suite: %s", ic_cipher[cipher < 4 ? cipher : 0]);
    ip_put_u ("icv_length", ", using ICV length %llu\n", ip_value (s[MACSEC_SECY_ATTR_ICV_LEN]));
    ip_put_x ("sci", "    TXSC: %016llx", be64toh (ip_value (s[MACSEC_SECY_ATTR_SCI])));
    ip_put_u ("encoding_sa", " on SA %llu\n", ip_value (s[MACSEC_SECY_ATTR_ENCODING_SA]));
    ic_stats (t[MACSEC_ATTR_SECY_STATS], 0);
    ic_stats (t[MACSEC_ATTR_TXSC_STATS], 1);
    ic_list (t[MACSEC_ATTR_TXSA_LIST], 0);
    ic_list (t[MACSEC_ATTR_RXSC_LIST], 1);
    unsigned kind = ip_value (off[MACSEC_OFFLOAD_ATTR_TYPE]);
    ip_put ("offload", "    offload: %s ", kind < 3 ? ic_offloads[kind] : "?");
    ip_line ();
    ip_close ();
}

static int
ic_macsec (void)
{
    const char *w = ip.w ? ip_need () : "help";
    int show = ip_is (w, "show"), add = ip_is (w, "add"), del = ip_is (w, "delete"), off = ip_is (w, "offload");
    if (ip_is (w, "help")) return -2;
    if (!show && !add && !del && !off && !ip_is (w, "set")) it_unknown ("macsec", w, 255);
    unsigned dev = 0;
    if (ip.w) {
        dev = ip_index (ip_need ());
        if (!dev) ip_fail (1, "Device \"%s\" does not exist.", ip.last);
    } else if (!show) return -2;
    int family = ig_family (MACSEC_GENL_NAME);
    struct ip_request r;
    if (show) {
        struct ip_answer a;
        ig_request (&r, family, MACSEC_CMD_GET_TXSC, 1);
        if (ig_ask (&r, &a)) return 2;
        ip_begin ();
        for (struct ip_message *m = a.first; m; m = m->next) {
            ip_attrs t[MACSEC_ATTR_MAX+1];
            if (!ip_message_attrs (&m->h, GENL_HDRLEN, t, MACSEC_ATTR_MAX)) continue;
            unsigned index = ip_value (t[MACSEC_ATTR_IFINDEX]);
            if (!dev || dev == index) ic_show (t, index);
        }
        ip_end ();
        return 0;
    }
    if (!ip.w) return -2;
    if (off) {
        ig_request (&r, family, MACSEC_CMD_UPD_OFFLOAD, 0);
        ip_add_u32 (&r, MACSEC_ATTR_IFINDEX, dev);
        ip_attrs attr = ip_nest (&r, MACSEC_ATTR_OFFLOAD | NLA_F_NESTED);
        int index = 0;
        w = ip_need ();
        while (ic_offloads[index] && !ip_same (w, ic_offloads[index])) index++;
        if (!ic_offloads[index]) return -2;
        ip_add_u8 (&r, MACSEC_OFFLOAD_ATTR_TYPE, index);
        ip_nest_end (&r, attr);
        return ig_ask (&r, NULL) ? 2 : 0;
    }
    w = ip_need ();
    int rx = ip_same (w, "rx"), active = -1, an = -1;
    uint64_t sci = 0;
    if (rx) {
        if (!ip.w || !ip_same (ip_need (), "sci")) {
            fputs ("expected sci\n", stderr);
            return -2;
        }
        w = ip_need ();
        char *end;
        errno = 0;
        sci = htobe64 (strtoull (w, &end, 16));
        if (errno || !*w || *end) ip_bad (w, "expected sci");
    } else if (!ip_same (w, "tx")) return -2;
    if (ip.w && ip_same (ip_word (), "sa")) {
        ip_need ();
        an = it_number (3, "expected an { 0..3 }");
    } else if (!rx) return -2;
    int cmd = an < 0 ? MACSEC_CMD_ADD_RXSC : rx ? MACSEC_CMD_ADD_RXSA : MACSEC_CMD_ADD_TXSA;
    ig_request (&r, family, cmd + (add ? 0 : del ? 1 : 2), 0);
    ip_add_u32 (&r, MACSEC_ATTR_IFINDEX, dev);
    if (rx) {
        ip_attrs attr = ip_nest (&r, MACSEC_ATTR_RXSC_CONFIG | NLA_F_NESTED);
        ip_add (&r, MACSEC_RXSC_ATTR_SCI, &sci, 8);
        if (an < 0 && ip.w) ip_add_u8 (&r, MACSEC_RXSC_ATTR_ACTIVE, ip_off_on ("rx", 255));
        ip_nest_end (&r, attr);
    }
    if (an >= 0) {
        ip_attrs attr = ip_nest (&r, MACSEC_ATTR_SA_CONFIG | NLA_F_NESTED);
        ip_add_u8 (&r, MACSEC_SA_ATTR_AN, an);
        unsigned pn = 0, key = 0;
        while (ip.w) {
            w = ip_need ();
            if (ip_same (w, "on") || ip_same (w, "off")) active = ip_same (w, "on");
            else if (ip_same (w, "pn")) pn = ip_u32 ("invalid packet number", 0);
            else if (ip_same (w, "key")) {
                size_t n;
                unsigned char id[16] = {0};
                const char *v = ip_need ();
                unsigned char *b = ix_hex (v, &n);
                if (!b || n > 16 || n*2 != strlen (v)) ip_bad (v, "invalid key id");
                memcpy (id, b, n);
                ip_add (&r, MACSEC_SA_ATTR_KEYID, id, 16);
                v = ip_need ();
                b = ix_hex (v, &n);
                if (!b || n > 32 || n*2 != strlen (v)) ip_fail (1, "invalid key");
                ip_add (&r, MACSEC_SA_ATTR_KEY, b, n);
                key = 1;
            } else ip_bad (w, "unknown");
        }
        if (add && !key) ip_fail (1, "cannot create SA without key");
        if (add && !rx && !pn) ip_fail (1, "must specify a packet number != 0");
        if (pn) ip_add_u32 (&r, MACSEC_SA_ATTR_PN, pn);
        if (active >= 0) ip_add_u8 (&r, MACSEC_SA_ATTR_ACTIVE, active);
        ip_nest_end (&r, attr);
    }
    if (ip.w) return -2;
    return ig_ask (&r, NULL) ? 2 : 0;
}
