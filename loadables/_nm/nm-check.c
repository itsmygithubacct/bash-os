/* SPDX-License-Identifier: MIT */
/* What a connection must have, and what follows from the rest of it. See
   nm-conn.h. */
#include <arpa/inet.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include "nm-conn.h"

const char *const nm_s390_options = "bridge_role,broadcast_mode,buffer_count,canonical_macaddr,checksumming,ctcprot,fake_broadcast,inter,inter_jumbo,ipato_add4,ipato_add6,ipato_enable,ipato_invert4,ipato_invert6,isolation,lancmd_timeout,large_send,layer2,portname,portno,priority_queueing,protocol,route4,route6,rxip_add4,rxip_add6,sniffer,total,vipa_add4,vipa_add6";
int nm_wifi_channel (const char *band, int64_t c);
int nm_dns_text (int family, const char *s, struct nm_buf *b);
struct nc { struct nm_conn *c; char *err; size_t size; };

static int __attribute__ ((format (printf, 4, 5)))
nc_no (struct nc *n, const char *section, const char *prop, const char *format, ...)
{
    va_list ap;
    int k = snprintf (n->err, n->size, "%s%s%s: ", section, prop ? "." : "", prop ? prop : "");

    va_start (ap, format);
    if (k >= 0 && (size_t) k < n->size) vsnprintf (n->err + k, n->size - k, format, ap);
    va_end (ap);
    return -1;
}

static const char *nc_text (struct nc *n, const char *s, const char *p) { struct nm_value *v = nm_value_get (n->c, s, p); return v && v->n ? v->item[0] : NULL; }
static int64_t nc_num (struct nc *n, const char *s, const char *p) { return nm_number (n->c, s, p); }
static int nc_has (struct nc *n, const char *s) { return nm_setting_get (n->c, s) != NULL; }
static int nc_ip (const char *s) { char t[64]; return !nm_ip_text (AF_INET, s, t) ? 4 : !nm_ip_text (AF_INET6, s, t) ? 6 : 0; }
static int nc_digits (const char *s) { return *s && s[strspn (s, "0123456789")] == 0; }
static int nc_power2 (int64_t v) { return v > 0 && !(v & (v - 1)); }

/* Rules for one property that is set. The letters: e must not be empty,
   u a UUID or the name of an interface, i the name of an interface */
static const struct { const char *section, *prop; char rule; } nc_simple[] = {
    { "connection", "id", 'e' }, { "connection", "mud-url", 'e' },
    { "802-11-wireless-security", "leap-username", 'e' }, { "802-1x", "identity", 'e' }, { "802-1x", "openssl-ciphers", 'e' },
    { "adsl", "username", 'e' }, { "cdma", "number", 'e' }, { "cdma", "username", 'e' }, { "gsm", "number", 'e' }, { "gsm", "username", 'e' }, { "gsm", "device-id", 'e' }, { "gsm", "sim-id", 'e' },
    { "pppoe", "username", 'e' }, { "pppoe", "service", 'e' }, { "vpn", "user-name", 'e' }, { "vpn", "service-type", 'e' }, { "wimax", "network-name", 'e' },
    { "ipv4", "dhcp-client-id", 'e' }, { "ipv4", "dhcp-hostname", 'e' }, { "ipv4", "dhcp-fqdn", 'e' }, { "ipv4", "dhcp-vendor-class-identifier", 'e' }, { "ipv6", "dhcp-hostname", 'e' },
    { "6lowpan", "parent", 'u' }, { "ip-tunnel", "parent", 'u' }, { "ipvlan", "parent", 'u' }, { "macsec", "parent", 'u' }, { "macvlan", "parent", 'u' }, { "vlan", "parent", 'u' }, { "vxlan", "parent", 'u' },
    { "hsr", "port1", 'i' }, { "hsr", "port2", 'i' }, { "veth", "peer", 'i' }, { "pppoe", "parent", 'i' } };

/* Properties a section cannot be without. */
static const struct { const char *section, *prop; } nc_needed[] = {
    { "adsl", "username" }, { "adsl", "protocol" }, { "bluetooth", "type" }, { "cdma", "number" }, { "6lowpan", "parent" }, { "hsr", "port1" }, { "hsr", "port2" },
    { "infiniband", "transport-mode" }, { "ovs-patch", "peer" }, { "pppoe", "username" }, { "veth", "peer" }, { "vpn", "service-type" },
    { "802-11-olpc-mesh", "ssid" }, { "802-11-wireless", "ssid" }, { "wifi-p2p", "peer" }, { "wimax", "network-name" }, { "802-11-wireless-security", "key-mgmt" }, { "802-1x", "eap" },
    { "ipv4", "method" }, { "ipv6", "method" } };

/* Properties whose words have to be known ones. */
static const char *const nc_words[][3] = {
    { "802-11-wireless", "mode", "infrastructure,adhoc,ap,mesh" }, { "802-11-wireless", "band", "a,bg" },
    { "802-11-wireless-security", "key-mgmt", "none,ieee8021x,wpa-psk,wpa-eap,wpa-eap-suite-b-192,sae,owe" }, { "802-11-wireless-security", "auth-alg", "open,shared,leap" },
    { "802-11-wireless-security", "proto", "wpa,rsn" }, { "802-11-wireless-security", "pairwise", "tkip,ccmp" }, { "802-11-wireless-security", "group", "wep40,wep104,tkip,ccmp" },
    { "802-1x", "eap", "leap,md5,tls,peap,ttls,sim,fast,pwd" }, { "802-1x", "phase1-peapver", "0,1" }, { "802-1x", "phase1-peaplabel", "0,1" }, { "802-1x", "phase1-fast-provisioning", "0,1,2,3" },
    { "802-1x", "phase2-auth", "pap,chap,mschap,mschapv2,gtc,otp,md5,tls" }, { "802-1x", "phase2-autheap", "md5,mschapv2,otp,gtc,tls" },
    { "802-3-ethernet", "port", "tp,aui,bnc,mii" }, { "802-3-ethernet", "duplex", "half,full" }, { "802-3-ethernet", "s390-nettype", "qeth,lcs,ctc" },
    { "adsl", "protocol", "pppoa,pppoe,ipoatm" }, { "adsl", "encapsulation", "vcmux,llc" }, { "bluetooth", "type", "dun,panu,nap" }, { "bridge", "multicast-router", "auto,disabled,enabled" }, { "bridge", "vlan-protocol", "802.1Q,802.1ad" },
    { "vlan", "protocol", "802.1Q,802.1ad" }, { "dcb", "app-fcoe-mode", "fabric,vn2vn" }, { "infiniband", "transport-mode", "datagram,connected" },
    { "ovs-bridge", "fail-mode", "secure,standalone" }, { "ovs-bridge", "datapath-type", "system,netdev" }, { "ovs-interface", "type", "internal,system,patch,dpdk" },
    { "ovs-port", "vlan-mode", "access,native-tagged,native-untagged,trunk,dot1q-tunnel" }, { "ovs-port", "lacp", "active,off,passive" }, { "ovs-port", "bond-mode", "active-backup,balance-slb,balance-tcp" },
    { "ipv4", "method", "auto,link-local,manual,shared,disabled" }, { "ipv6", "method", "ignore,auto,dhcp,link-local,manual,shared,disabled" }, { "ipv4", "dhcp-dscp", "CS0,CS4,CS6" } };

/* Numbers with narrower limits than their type has. */
static const struct { const char *section, *prop; int64_t min, max; } nc_limits[] = {
    { "connection", "multi-connect", 0, 3 }, { "connection", "autoconnect-ports", -1, 1 }, { "connection", "mdns", -1, 2 }, { "connection", "llmnr", -1, 2 }, { "connection", "dns-over-tls", -1, 2 },
    { "802-11-wireless", "mac-address-randomization", 0, 2 }, { "802-11-wireless-security", "pmf", INT32_MIN, 3 }, { "bridge", "forward-delay", 2, 30 }, { "bridge", "hello-time", 1, 10 }, { "bridge", "max-age", 6, 40 },
    { "ip-tunnel", "mode", 1, 11 }, { "ipv4", "link-local", 0, 4 }, { "ipv6", "addr-gen-mode", 0, 3 }, { "macsec", "mode", 0, 1 }, { "macsec", "offload", -1, 2 }, { "tun", "mode", 1, 2 }, { "infiniband", "p-key", -1, 65535 },
    { "ovs-port", "tag", 0, 4094 }, { "vrf", "table", 1, UINT32_MAX }, { "802-11-olpc-mesh", "channel", 1, 13 }, { "vxlan", "id", 0, 16777215 }, { "802-11-wireless-security", "wps-method", 0, 8 }, { "wifi-p2p", "wps-method", 0, 8 } };

static int
nc_generic (struct nc *n)
{
    struct nm_value *v;
    const char *t, *s, *p;

    for (size_t i = 0; i < sizeof nc_simple / sizeof nc_simple[0]; i++) {
        s = nc_simple[i].section; p = nc_simple[i].prop;
        if (!(t = nc_text (n, s, p))) continue;
        if (nc_simple[i].rule == 'e' && !*t) return nc_no (n, s, p, "must not be empty");
        if (nc_simple[i].rule == 'i' && !nm_is_ifname (t) && (strcmp (t, "default") || strcmp (s, "pppoe"))) return nc_no (n, s, p, "'%s' cannot be the name of an interface", t);
        if (nc_simple[i].rule == 'u' && !nm_is_ifname (t) && strcmp (t, "default") && !nm_is_uuid (t)) return nc_no (n, s, p, "'%s' is neither a UUID nor the name of an interface", t);
    }
    for (size_t i = 0; i < sizeof nc_needed / sizeof nc_needed[0]; i++)
        if (nc_has (n, nc_needed[i].section) && !nc_text (n, nc_needed[i].section, nc_needed[i].prop)) return nc_no (n, nc_needed[i].section, nc_needed[i].prop, "has to be set");
    for (size_t i = 0; i < sizeof nc_words / sizeof nc_words[0]; i++)
        if ((v = nm_value_get (n->c, nc_words[i][0], nc_words[i][1])))
            for (size_t k = 0; k < v->n; k++) if (!nm_word_in (nc_words[i][2], v->item[k])) return nc_no (n, nc_words[i][0], nc_words[i][1], "'%s' is none of %s", v->item[k], nc_words[i][2]);
    for (size_t i = 0; i < sizeof nc_limits / sizeof nc_limits[0]; i++) {
        int64_t x;
        if (!nc_has (n, nc_limits[i].section)) continue;
        x = nc_num (n, nc_limits[i].section, nc_limits[i].prop);
        if (x < nc_limits[i].min || x > nc_limits[i].max) return nc_no (n, nc_limits[i].section, nc_limits[i].prop, "%lld is not from %lld to %lld", (long long) x, (long long) nc_limits[i].min, (long long) nc_limits[i].max);
    }
    return 0;
}

static int
nc_connection (struct nc *n)
{
    const char *s = "connection", *t;
    struct nm_value *v;
    int64_t f;

    if ((t = nc_text (n, s, "uuid")) && !nm_is_uuid (t)) return nc_no (n, s, "uuid", "'%s' is not a UUID", t);
    if ((t = nc_text (n, s, "interface-name"))) {
        const char *type = nc_text (n, s, "type");
        int ovs = type && nm_word_in ("ovs-bridge,ovs-port", type);
        if ((!ovs && !nm_is_ifname (t)) || ((ovs || (type && !strcmp (type, "ovs-interface"))) && !nm_is_ovsname (t))) return nc_no (n, s, "interface-name", "'%s' cannot be the name of an interface", t);
    } else
        for (size_t i = 0; i < n->c->n; i++)
            if (nm_word_in ("bond,bridge,team,vrf,dummy,ipvlan,veth,ovs-bridge,ovs-port,ovs-patch,wireguard", n->c->setting[i].section->name)) return nc_no (n, s, "interface-name", "has to be set");
    if (nc_has (n, "loopback") && nc_text (n, s, "controller")) return nc_no (n, s, "port-type", "the loopback interface is nobody's port");
    if (nc_has (n, "vpn") && nc_num (n, s, "multi-connect")) return nc_no (n, s, "multi-connect", "does not go with a VPN");
    if (nc_has (n, "wireguard") && nm_word_in ("3,5,6,7", nc_text (n, "wireguard", "private-key-flags") ? nc_text (n, "wireguard", "private-key-flags") : "0")) return nc_no (n, "wireguard", "private-key-flags", "contradict each other");
    /* who has which controller */
    t = nc_text (n, s, "port-type");
    {
        static const char *const port[][2] = { { "bond-port", "bond" }, { "bridge-port", "bridge" }, { "team-port", "team" }, { "ovs-interface", "ovs-port" }, { "ovs-port", "ovs-bridge" } };
        if (nc_has (n, "ovs-bridge") && nc_text (n, s, "controller")) return nc_no (n, s, "controller", "an ovs-bridge has none");
        for (int i = 3; i < 5; i++) if (nc_has (n, port[i][0]) && !nc_text (n, s, "controller")) return nc_no (n, s, "controller", "an %s needs one", port[i][0]);
        for (int i = 0; t && i < 5; i++) if (nc_has (n, port[i][0]) && strcmp (t, port[i][1])) return nc_no (n, s, "port-type", "the section %s needs '%s'", port[i][0], port[i][1]);
    }
    f = nc_num (n, s, "mptcp-flags");
    if (f) {
        if ((f & 1) && f != 1) return nc_no (n, s, "mptcp-flags", "'disabled' does not go with other flags");
        if (f > 255 || ((f & 1) == 0 && (f & ~0xfe))) return nc_no (n, s, "mptcp-flags", "unknown flags");
        if ((f & 16) && (f & 128)) return nc_no (n, s, "mptcp-flags", "'signal' and 'fullmesh' exclude each other");
    }
    v = nm_value_get (n->c, s, "ip-ping-addresses");
    if (v && v->n && !nc_num (n, s, "ip-ping-timeout")) return nc_no (n, s, "ip-ping-addresses", "needs connection.ip-ping-timeout");
    if (nc_num (n, s, "ip-ping-timeout") && !(v && v->n)) return nc_no (n, s, "ip-ping-timeout", "needs connection.ip-ping-addresses");
    if ((t = nc_text (n, s, "mud-url")) && strcmp (t, "none") && strncmp (t, "https://", 8)) return nc_no (n, s, "mud-url", "is neither 'none' nor an https address");
    if ((t = nc_text (n, s, "controller")) && !nc_text (n, s, "port-type")) return nc_no (n, s, "port-type", "a connection with a controller needs it");
    if ((t = nc_text (n, s, "port-type")) && !nm_word_in ("bond,bridge,team,vrf,ovs-bridge,ovs-port", t)) return nc_no (n, s, "port-type", "'%s' is unknown", t);
    t = nc_text (n, s, "controller");
    if (nc_text (n, s, "port-type") && !(t && *t)) return nc_no (n, s, "controller", "a connection with a port type needs it");
    return 0;
}

static int
nc_mac_mask (struct nc *n, const char *s)
{
    const char *t = nc_text (n, s, "generate-mac-address-mask");
    char *copy, *save = NULL;
    unsigned char mac[6];
    int bad = 0, at = 0;

    if (!t || !*t) return 0;
    if (!(copy = strdup (t))) abort ();
    for (char *w = strtok_r (copy, " \t\n", &save); w && !bad; w = strtok_r (NULL, " \t\n", &save), at++) if (nm_parse_mac (w, mac, 6) != 6) bad = 1;
    free (copy);
    return bad || !at ? nc_no (n, s, "generate-mac-address-mask", "the word %d is no hardware address", at) : 0;
}

static int
nc_mac_list (struct nc *n, const char *s, const char *p)
{
    struct nm_value *v = nm_value_get (n->c, s, p);
    unsigned char mac[6];

    for (size_t i = 0; v && i < v->n; i++) if (nm_parse_mac (v->item[i], mac, 6) != 6) return nc_no (n, s, p, "'%s' is no hardware address", v->item[i]);
    return 0;
}

static int
nc_ethernet (struct nc *n)
{
    const char *s = "802-3-ethernet";
    struct nm_value *v;
    int64_t w;

    if (!nc_has (n, s)) return 0;
    if (nc_mac_mask (n, s) || nc_mac_list (n, s, "mac-address-denylist")) return -1;
    if ((v = nm_value_get (n->c, s, "s390-subchannels")) && v->n != 2 && v->n != 3) return nc_no (n, s, "s390-subchannels", "2 or 3 of them are needed");
    if ((v = nm_value_get (n->c, s, "s390-options")))
        for (size_t i = 0; i < v->n; i++) if (!nm_word_in (nm_s390_options, v->key[i]) || !*v->item[i]) return nc_no (n, s, "s390-options", "unknown or empty option '%s'", v->key[i]);
    w = nc_num (n, s, "wake-on-lan");
    if ((w & (1 | 32768)) && (w & (w - 1))) return nc_no (n, s, "wake-on-lan", "'default' and 'ignore' stand alone");
    if (nc_text (n, s, "wake-on-lan-password") && !(w & 64)) return nc_no (n, s, "wake-on-lan-password", "needs the flag 'magic'");
    /* the speed and the duplex mode count together */
    if (!nc_num (n, s, "speed") != !nc_text (n, s, "duplex")) {
        struct nm_setting *set = nm_setting_get (n->c, s);
        nm_value_clear (set, nm_prop_named (set->section, "speed"));
        nm_value_clear (set, nm_prop_named (set->section, "duplex"));
    }
    return 0;
}

/* Without a BAND in either of the two; "olpc" are those of its mesh. */
int
nm_wifi_channel (const char *band, int64_t c)
{
    if (!band) return nm_wifi_channel ("a", c) || nm_wifi_channel ("bg", c);
    if (!strcmp (band, "olpc")) return c >= 1 && c <= 13;
    if (!strcmp (band, "a"))
        return (c >= 36 && c <= 64 && c % 4 == 0) || (c >= 100 && c <= 144 && c % 4 == 0) || (c >= 149 && c <= 165 && c % 4 == 1)
            || (c >= 7 && c <= 12) || c == 16 || (c >= 34 && c <= 64 && c % 2 == 0) || (c >= 183 && c <= 196) || (c >= 169 && c <= 177 && c % 4 == 1);
    return c >= 1 && c <= 14;
}

static int
nc_wifi (struct nc *n)
{
    const char *s = "802-11-wireless", *mode, *band, *t;
    int64_t w, r;
    size_t len;

    if (nc_has (n, "802-11-olpc-mesh")) {
        len = strlen (nc_text (n, "802-11-olpc-mesh", "ssid"));
        if (!len || len > 64) return nc_no (n, "802-11-olpc-mesh", "ssid", "has to have 1 to 32 bytes");
        t = nc_text (n, "802-11-olpc-mesh", "dhcp-anycast-address");
        unsigned char mac[6];
        if (t && nm_parse_mac (t, mac, 6) != 6) return nc_no (n, "802-11-olpc-mesh", "dhcp-anycast-address", "is no hardware address");
    }
    if (!nc_has (n, s)) return 0;
    mode = nc_text (n, s, "mode"); band = nc_text (n, s, "band");
    len = strlen (nc_text (n, s, "ssid"));
    if (!len || len > 64) return nc_no (n, s, "ssid", "has to have 1 to 32 bytes");
    if (nc_num (n, s, "channel")) {
        if (!band) return nc_no (n, s, "band", "has to be set with a channel");
        if (!nm_wifi_channel (band, nc_num (n, s, "channel"))) return nc_no (n, s, "channel", "%lld is not in the band '%s'", (long long) nc_num (n, s, "channel"), band);
    }
    if (mode && !strcmp (mode, "mesh") && !nc_num (n, s, "channel")) return nc_no (n, s, "mode", "a mesh needs a band and a channel");
    if (nc_mac_mask (n, s) || nc_mac_list (n, s, "mac-address-denylist")) return -1;
    if (!mode || strcmp (mode, "ap")) {
        if (nc_num (n, s, "ap-isolation") != -1) return nc_no (n, s, "ap-isolation", "is for access points");
        if (nc_num (n, s, "channel-width")) return nc_no (n, s, "channel-width", "is for access points");
    }
    if (nc_num (n, s, "channel-width") && !nc_num (n, s, "channel")) return nc_no (n, s, "channel-width", "needs a channel");
    if (nc_num (n, s, "channel-width") == 80 && band && !strcmp (band, "bg")) return nc_no (n, s, "channel-width", "80 MHz needs the band 'a'");
    w = nc_num (n, s, "wake-on-wlan");
    if ((w & (1 | 32768)) && (w & (w - 1))) return nc_no (n, s, "wake-on-wlan", "'default' and 'ignore' stand alone");
    if (w & ~(int64_t) (0x1fe | 1 | 32768)) return nc_no (n, s, "wake-on-wlan", "unknown flags");
    /* the older property and the address "random" or "permanent" follow each other */
    r = nc_num (n, s, "mac-address-randomization");
    t = nc_text (n, s, "cloned-mac-address");
    if (r && !t) nm_put (n->c, s, "cloned-mac-address", r == 2 ? "random" : "permanent");
    else if (!r && t && !strcmp (t, "random")) nm_put (n->c, s, "mac-address-randomization", "2");
    else if (!r && t && !strcmp (t, "permanent")) nm_put (n->c, s, "mac-address-randomization", "1");
    return 0;
}

static int
nc_8021x (struct nc *n)
{
    const char *s = "802-1x";
    struct nm_value *eap = nm_value_get (n->c, s, "eap");
    int64_t f;
    int any_phase2;

    if (!nc_has (n, s)) return 0;
    if (!eap->n) return nc_no (n, s, "eap", "has to be set");
    f = nc_num (n, s, "phase1-auth-flags");
    if (f > 511) return nc_no (n, s, "phase1-auth-flags", "unknown flags");
    if (((f & 1) && (f & 32)) || ((f & 2) && (f & 64)) || ((f & 4) && (f & 128)) || ((f & 16) && (f & 256))) return nc_no (n, s, "phase1-auth-flags", "a version of TLS is both on and off");
    for (size_t i = 0; i < eap->n; i++) {
        const char *e = eap->item[i];
        if (!nm_word_in ("tls,ttls,peap,leap,md5,pwd,fast", e)) continue;
        if (!nc_text (n, s, "identity") && !strcmp (e, "ttls") && nc_text (n, s, "anonymous-identity")) continue;
        if (!nc_text (n, s, "identity")) return nc_no (n, s, "identity", "has to be set");
        if (!strcmp (e, "tls")) {
            if (!nc_text (n, s, "client-cert")) return nc_no (n, s, "client-cert", "has to be set");
            if (!nc_text (n, s, "private-key")) return nc_no (n, s, "private-key", "has to be set");
        }
        if (nm_word_in ("peap,ttls,fast", e)) {
            any_phase2 = (nc_text (n, s, "phase2-auth") != NULL) + (nc_text (n, s, "phase2-autheap") != NULL);
            if (!any_phase2 || (any_phase2 == 2)) return nc_no (n, s, "phase2-auth", "either it or phase2-autheap has to be set");
        }
    }
    return 0;
}

static int
nc_wifi_security (struct nc *n)
{
    const char *s = "802-11-wireless-security", *key, *alg;
    int64_t w;

    if (!nc_has (n, s)) return 0;
    key = nc_text (n, s, "key-mgmt"); alg = nc_text (n, s, "auth-alg");
    if (!strncmp (key, "wpa-eap", 7) || (!strcmp (key, "ieee8021x") && !(alg && !strcmp (alg, "leap"))))
        if (!nc_has (n, "802-1x")) return nc_no (n, "802-1x", NULL, "'%s' needs this section", key);
    if (alg && !strcmp (alg, "leap")) {
        if (strcmp (key, "ieee8021x")) return nc_no (n, s, "auth-alg", "'leap' needs key-mgmt 'ieee8021x'");
        if (!nc_text (n, s, "leap-username")) return nc_no (n, s, "leap-username", "has to be set");
    }
    if (alg && !strcmp (alg, "shared") && strcmp (key, "none")) return nc_no (n, s, "auth-alg", "'shared' needs key-mgmt 'none'");
    w = nc_num (n, s, "wps-method");
    if ((w & 1) && (w & ~1)) return nc_no (n, s, "wps-method", "is both on and off");
    return 0;
}

/* What a kind of route cannot have. */
static int
nc_route (struct nc *n, const char *s, const char *route, const char *options)
{
    static const char *const none[] = { "blackhole", "unreachable", "prohibit", "throw" };
    const char *type = options ? strstr (options, "type=") : NULL, *hop = strchr (route, ','), *scope = options ? strstr (options, "scope=") : NULL;
    int weight;

    if (!type) return 0;
    type += 5;
    weight = strstr (options, "weight=") ? atoi (strstr (options, "weight=") + 7) : 0;
    for (int i = 0; i < 4; i++) {
        if (strncmp (type, none[i], strlen (none[i]))) continue;
        if (hop && strncmp (hop, ",0.0.0.0", 8) && strncmp (hop, ",::,", 4)) return nc_no (n, s, "routes", "a route of the type '%s' has no gateway", none[i]);
        if (weight) return nc_no (n, s, "routes", "a route of the type '%s' has no weight", none[i]);
    }
    if (!strncmp (type, "local", 5) && weight) return nc_no (n, s, "routes", "a local route has no weight");
    if (!strncmp (type, "local", 5) && scope && atoi (scope + 6) < 254) return nc_no (n, s, "routes", "the scope does not go with a local route");
    return 0;
}

static int
nc_ip_section (struct nc *n, const char *s)
{
    int v4 = !strcmp (s, "ipv4"), family = v4 ? AF_INET : AF_INET6;
    const char *method, *t;
    struct nm_value *addr, *route, *v;
    char ip[64];
    int64_t f;

    if (!nc_has (n, s)) return 0;
    if (!(method = nc_text (n, s, "method"))) return nc_no (n, s, "method", "has to be set");
    addr = nm_value_get (n->c, s, "addresses"); route = nm_value_get (n->c, s, "routes");
    if (!strcmp (method, "manual") && !(addr && addr->n) && !(route && route->n)) return nc_no (n, s, "method", "'manual' needs an address or a route");
    if (nc_has (n, "wireguard") && !nm_word_in ("manual,disabled", method) && !(!v4 && nm_word_in ("ignore,link-local", method))) return nc_no (n, s, "method", "'%s' does not go with WireGuard", method);
    if (nc_has (n, "loopback") && !nm_word_in ("auto,manual", method)) return nc_no (n, s, "method", "'%s' does not go with the loopback", method);
    if (v4 && nc_has (n, "loopback") && nm_word_in ("3,4", nc_text (n, s, "link-local") ? nc_text (n, s, "link-local") : "0")) return nc_no (n, s, "link-local", "does not go with the loopback");
    for (size_t i = 0; route && i < route->n; i++) if (nc_route (n, s, route->item[i], route->key[i])) return -1;
    if ((v = nm_value_get (n->c, s, "dns")))
        for (size_t i = 0; i < v->n; i++) {
            struct nm_buf b = { 0 };
            int bad = nm_dns_text (family, v->item[i], &b);
            free (b.s);
            if (bad) return nc_no (n, s, "dns", "'%s' is no server", v->item[i]);
        }
    if (nm_word_in (v4 ? "link-local,shared,disabled,ignore" : "link-local,disabled,ignore", method))
        for (int i = 0; i < 2; i++) {
            const char *p = i ? "dns-search" : "dns";
            if ((v = nm_value_get (n->c, s, p)) && v->n) return nc_no (n, s, p, "does not go with the method '%s'", method);
        }
    if (nm_word_in ("disabled,ignore,link-local", method) && addr && addr->n) return nc_no (n, s, "addresses", "do not go with the method '%s'", method);
    if (nm_word_in ("disabled,ignore", method)) { struct nm_setting *set = nm_setting_get (n->c, s); nm_value_clear (set, nm_prop_named (set->section, "may-fail")); }
    if (v4 && !strcmp (method, "link-local") && nc_num (n, s, "link-local") == 2) return nc_no (n, s, "link-local", "does not go with the method 'link-local'");
    if ((t = nc_text (n, s, "gateway"))) {
        if (nm_ip_text (family, t, ip)) return nc_no (n, s, "gateway", "'%s' is no address", t);
        if (!(addr && addr->n)) return nc_no (n, s, "gateway", "needs an address");
    }
    if (nc_num (n, s, "never-default") > 0 && t) { struct nm_setting *set = nm_setting_get (n->c, s); nm_value_clear (set, nm_prop_named (set->section, "gateway")); }
    if ((t = nc_text (n, s, "dhcp-iaid")) && !nm_word_in ("mac,perm-mac,ifname,stable", t)) {
        int64_t x;
        unsigned a, b, c, d;
        char over;
        if (!(((nc_digits (t) || (!strncmp (t, "0x", 2) && !t[strcspn (t, " ")])) && !nm_parse_int (t, 0, UINT32_MAX, &x))
              || (strlen (t) == 8 && strspn (t, "0123456789abcdefABCDEF") == 8)
              || (!t[strspn (t, "0123456789abcdefABCDEF:")] && sscanf (t, "%2x:%2x:%2x:%2x%c", &a, &b, &c, &d, &over) == 4)))
            return nc_no (n, s, "dhcp-iaid", "'%s' is no IAID", t);
    }
    f = nc_num (n, s, "dhcp-send-hostname");
    if (f < -1 || f > 1) return nc_no (n, s, "dhcp-send-hostname", "%lld is not from -1 to 1", (long long) f);
    if (f >= 0) nm_put (n->c, s, "dhcp-send-hostname-deprecated", f ? "true" : "false");
    if (nc_num (n, s, "dhcp-hostname-flags") && f == 0) return nc_no (n, s, "dhcp-hostname-flags", "no hostname is sent");
    f = nc_num (n, s, "dhcp-hostname-flags");
    if (f) {
        if (f & ~15) return nc_no (n, s, "dhcp-hostname-flags", "unknown flags");
        if ((f & 8) && f != 8) return nc_no (n, s, "dhcp-hostname-flags", "'fqdn-clear-flags' stands alone");
        if ((f & 1) && (f & 4)) return nc_no (n, s, "dhcp-hostname-flags", "'fqdn-serv-update' and 'fqdn-no-update' exclude each other");
        if (!v4 && (f & 2)) return nc_no (n, s, "dhcp-hostname-flags", "'fqdn-encoded' is for IPv4");
        if (v4 && !nc_text (n, s, "dhcp-fqdn")) return nc_no (n, s, "dhcp-hostname-flags", "needs dhcp-fqdn");
    }
    if (v4) {
        if ((t = nc_text (n, s, "dhcp-fqdn")) && !strchr (t, '.')) return nc_no (n, s, "dhcp-fqdn", "'%s' is no full domain name", t);
        if (t && nc_text (n, s, "dhcp-hostname")) return nc_no (n, s, "dhcp-fqdn", "excludes dhcp-hostname");
        f = nc_num (n, s, "shared-dhcp-lease-time");
        if (f && f != INT32_MAX && (f < 120 || f > 31536000)) return nc_no (n, s, "shared-dhcp-lease-time", "is not from 120 to 31536000 seconds");
        if ((t = nc_text (n, s, "shared-dhcp-range")) && *t) {
            const char *comma = strchr (t, ',');
            char first[64];
            uint32_t a, b;
            if (!comma || comma - t > 63) return nc_no (n, s, "shared-dhcp-range", "is not FIRST,LAST");
            memcpy (first, t, comma - t); first[comma - t] = 0;
            if (inet_pton (AF_INET, first, &a) != 1 || inet_pton (AF_INET, comma + 1, &b) != 1 || ntohl (a) > ntohl (b)) return nc_no (n, s, "shared-dhcp-range", "is no range of addresses");
        }
        if ((v = nm_value_get (n->c, s, "dhcp-reject-servers")))
            for (size_t i = 0; i < v->n; i++) {
                char part[64], *slash;
                int64_t prefix = 0;
                snprintf (part, sizeof part, "%s", v->item[i]);
                if ((slash = strchr (part, '/'))) *slash = 0;
                if (nm_ip_text (AF_INET, part, ip) || (slash && nm_parse_dec (slash + 1, 32, &prefix))) return nc_no (n, s, "dhcp-reject-servers", "'%s' is no address or network", v->item[i]);
            }
    } else {
        if ((t = nc_text (n, s, "token"))) {
            unsigned char a[16];
            if (inet_pton (AF_INET6, t, a) != 1 || memcmp (a, (char[8]) { 0 }, 8) || !memcmp (a + 8, (char[8]) { 0 }, 8)) return nc_no (n, s, "token", "is no interface identifier");
            if (!n->c->checked && !nm_value_get (n->c, s, "addr-gen-mode")) nm_put (n->c, s, "addr-gen-mode", "0");
            if (nc_num (n, s, "addr-gen-mode") != 0) return nc_no (n, s, "token", "needs addr-gen-mode 'eui64'");
        }
        if ((t = nc_text (n, s, "dhcp-pd-hint"))) {
            char part[64], *slash;
            int64_t prefix;
            snprintf (part, sizeof part, "%s", t);
            if (!(slash = strchr (part, '/')) || (*slash = 0, nm_ip_text (AF_INET6, part, ip)) || nm_parse_int (slash + 1, 0, 128, &prefix)) return nc_no (n, s, "dhcp-pd-hint", "is no IPv6 network");
        }
        if ((t = nc_text (n, s, "dhcp-duid")) && !nm_word_in ("lease,llt,ll,stable-llt,stable-ll,stable-uuid", t)) {
            unsigned char d[256];
            int k = nm_parse_mac (t, d, sizeof d);
            size_t len = strlen (t);
            if (k < 3 && !(len >= 6 && len % 2 == 0 && strspn (t, "0123456789abcdefABCDEF") == len)) return nc_no (n, s, "dhcp-duid", "is no DUID");
        }
        if (nc_num (n, s, "ip6-privacy") > 2 || nc_num (n, s, "ip6-privacy") < -1) { struct nm_setting *set = nm_setting_get (n->c, s); nm_value_clear (set, nm_prop_named (set->section, "ip6-privacy")); }
    }
    return 0;
}

static int
nc_hex_key (struct nc *n, const char *p, size_t min, size_t max)
{
    const char *t = nc_text (n, "macsec", p);
    size_t k = t ? strlen (t) : 0;

    if (!k || k < min || k > max || k % 2 || strspn (t, "0123456789abcdefABCDEF") != k) return nc_no (n, "macsec", p, "is no key of %zu to %zu hexadecimal digits", min, max);
    return 0;
}

static int
nc_links (struct nc *n)
{
    static const char *const parents[] = { "ipvlan", "macsec", "macvlan", "vlan" };
    const char *s, *t;
    int64_t v, mode;

    for (int i = 0; i < 4; i++)
        if (nc_has (n, parents[i]) && !nc_text (n, parents[i], "parent") && !nc_text (n, "802-3-ethernet", "mac-address")) return nc_no (n, parents[i], "parent", "either it or 802-3-ethernet.mac-address has to be set");
    if (nc_has (n, s = "macvlan")) if (nc_text (n, s, "promiscuous") && !strcmp (nc_text (n, s, "promiscuous"), "false") && nc_num (n, s, "mode") != 4) return nc_no (n, s, "promiscuous", "can be off only in the mode 'passthru'");
    if (nc_has (n, s = "macsec")) {
        if (nc_num (n, s, "mode") == 0) {
            if (nc_text (n, s, "mka-cak") && nc_hex_key (n, "mka-cak", 32, 32)) return -1;
            if (nc_hex_key (n, "mka-ckn", 2, 64)) return -1;
        } else {
            struct nm_setting *set = nm_setting_get (n->c, s);
            if (!nc_has (n, "802-1x")) return nc_no (n, s, NULL, "the mode 'eap' needs the section 802-1x");
            nm_value_clear (set, nm_prop_named (set->section, "mka-cak")); nm_value_clear (set, nm_prop_named (set->section, "mka-ckn"));
        }
        if (nc_num (n, s, "port") < 1) return nc_no (n, s, "port", "has to be from 1");
    }
    if (nc_has (n, s = "ip-tunnel")) {
        int six;
        mode = nc_num (n, s, "mode"); six = mode >= 6 && mode != 10;
        if (!(t = nc_text (n, s, "remote"))) return nc_no (n, s, "remote", "has to be set");
        if (t && nc_ip (t) != (six ? 6 : 4)) return nc_no (n, s, "remote", "'%s' is no IPv%d address", t, six ? 6 : 4);
        if ((t = nc_text (n, s, "local")) && nc_ip (t) != (six ? 6 : 4)) return nc_no (n, s, "local", "'%s' is no IPv%d address", t, six ? 6 : 4);
        for (int i = 0; i < 2; i++) {
            const char *p = i ? "output-key" : "input-key";
            if (!(t = nc_text (n, s, p)) || !*t) continue;
            if (!nm_word_in ("2,5,8,9,10,11", (char[8]) { mode >= 10 ? '1' : '0' + mode, mode >= 10 ? '0' + mode - 10 : 0 })) return nc_no (n, s, p, "is for GRE and VTI tunnels");
            if (!nc_digits (t) || nm_parse_int (t + (t[1] ? strspn (t, "0") : 0), 0, UINT32_MAX, &v)) return nc_no (n, s, p, "'%s' is no key", t);
        }
        v = nc_num (n, s, "flags");
        if (v && (!six || mode == 9 || v & ~63)) return nc_no (n, s, "flags", "do not go with this mode");
        if (nc_num (n, s, "fwmark") && mode != 5 && mode != 9) return nc_no (n, s, "fwmark", "is for VTI tunnels");
        if (six && 0) return -1;
        if (!six && nc_num (n, s, "ttl") && !nc_num (n, s, "path-mtu-discovery") && mode != 0 && 0) return -1;
        if (!six && nc_num (n, s, "encapsulation-limit") && 0) return -1;
    }
    if (nc_has (n, s = "vxlan")) {
        int r = 0, l = 0;
        if ((t = nc_text (n, s, "remote")) && !(r = nc_ip (t))) return nc_no (n, s, "remote", "'%s' is no address", t);
        if ((t = nc_text (n, s, "local")) && !(l = nc_ip (t))) return nc_no (n, s, "local", "'%s' is no address", t);
        if (r && l && r != l) return nc_no (n, s, "local", "is not of the same family as the remote address");
        if ((nc_num (n, s, "source-port-min") || nc_num (n, s, "source-port-max")) && nc_num (n, s, "source-port-min") > nc_num (n, s, "source-port-max")) return nc_no (n, s, "source-port-min", "is above source-port-max");
    }
    if (nc_has (n, s = "tun"))
        for (int i = 0; i < 2; i++) {
            const char *p = i ? "group" : "owner";
            if ((t = nc_text (n, s, p)) && (!isdigit ((unsigned char) *t) || strpbrk (t, "xX") || nm_parse_int (t, 0, INT32_MAX, &v))) return nc_no (n, s, p, "'%s' is no number of a user or group", t);
        }
    if (nc_has (n, s = "wifi-p2p")) {
        unsigned char mac[6];
        if (nm_parse_mac (nc_text (n, s, "peer"), mac, 6) != 6) return nc_no (n, s, "peer", "is no hardware address");
        v = nc_num (n, s, "wps-method");
        if ((v & 1)) return nc_no (n, s, "wps-method", "cannot be off");
    }
    if (nc_has (n, s = "wpan")) {
        unsigned char mac[8];
        if ((t = nc_text (n, s, "mac-address")) && nm_parse_mac (t, mac, 8) != 8) return nc_no (n, s, "mac-address", "is no hardware address of 8 bytes");
        if ((nc_num (n, s, "page") == -1) != (nc_num (n, s, "channel") == -1)) return nc_no (n, s, "page", "the page and the channel go together");
        if (nc_num (n, s, "page") < -1 || nc_num (n, s, "page") > 31 || nc_num (n, s, "channel") < -1 || nc_num (n, s, "channel") > 26) return nc_no (n, s, "channel", "out of range");
    }
    if (nc_has (n, s = "generic") && (t = nc_text (n, s, "device-handler"))) {
        if (!*t) return nc_no (n, s, "device-handler", "must not be empty");
        for (const char *q = t; *q; q++) if (!isalnum ((unsigned char) *q) && !strchr ("-_.", *q)) return nc_no (n, s, "device-handler", "'%s' is no name of a file", t);
        if (!nc_text (n, "connection", "interface-name")) return nc_no (n, "connection", "interface-name", "a device handler needs it");
    }
    if (nc_has (n, s = "ovs-port")) {
        struct nm_value *tr = nm_value_get (n->c, s, "trunks");
        for (size_t i = 0; tr && i < tr->n; i++) { const char *d = strchr (tr->item[i], '-'); if (strtoll (tr->item[i], NULL, 10) > 4095 || (d && strtoll (d + 1, NULL, 10) > 4095)) return nc_no (n, s, "trunks", "a VLAN is above 4095"); }
    }
    if (nc_has (n, s = "ovs-interface")) {
        const char *type = nc_text (n, s, "type"), *ct = nc_text (n, "connection", "type");
        int own = ct && !strcmp (ct, "ovs-interface");
        if (!type) {
            nm_put (n->c, s, "type", own ? nc_has (n, "ovs-patch") ? "patch" : "internal" : "system");
            type = nc_text (n, s, "type");
        }
        if (own ? !strcmp (type, "system") : strcmp (type, "system") != 0) return nc_no (n, s, "type", "'%s' does not go with this type of connection", type);
        if ((strcmp (type, "patch") == 0) != nc_has (n, "ovs-patch")) return nc_no (n, s, "type", "'patch' and the section ovs-patch go together");
        if (nc_has (n, "ovs-dpdk") && strcmp (type, "dpdk")) return nc_no (n, s, "type", "the section ovs-dpdk needs 'dpdk'");
        if (!strcmp (type, "patch")) {
            t = nc_text (n, "ovs-patch", "peer");
            if (!*t) return nc_no (n, "ovs-patch", "peer", "must not be empty");
            for (const char *q = t; *q; q++) if (*q == '/' || *q == '\\' || !isgraph ((unsigned char) *q)) return nc_no (n, "ovs-patch", "peer", "'%s' is no name of an interface", t);
        }
    }
    if (nc_has (n, s = "ovs-dpdk"))
        for (int i = 0; i < 2; i++) { v = nc_num (n, s, i ? "n-txq-desc" : "n-rxq-desc"); if (v && !nc_power2 (v)) return nc_no (n, s, i ? "n-txq-desc" : "n-rxq-desc", "is not a power of two"); }
    return 0;
}

static int
nc_bridge (struct nc *n)
{
    const char *s = "bridge", *t;
    unsigned char mac[6];

    if (!nc_has (n, s)) return 0;
    if ((t = nc_text (n, s, "group-address"))
        && (nm_parse_mac (t, mac, 6) != 6 || memcmp (mac, "\x01\x80\xc2\0\0", 5) || mac[5] > 15 || (mac[5] >= 1 && mac[5] <= 3))) return nc_no (n, s, "group-address", "is no link-local group address");
    if (nc_num (n, s, "group-forward-mask") & 7) return nc_no (n, s, "group-forward-mask", "the bits 0 to 2 cannot be set");
    if (!nc_power2 (nc_num (n, s, "multicast-hash-max"))) return nc_no (n, s, "multicast-hash-max", "is not a power of two");
    if (nc_num (n, s, "stp") && nc_num (n, s, "ageing-time") > 1000000) return nc_no (n, s, "ageing-time", "too long");
    return 0;
}

static int
nc_mobile (struct nc *n)
{
    const char *t;
    int64_t f;
    size_t k;

    if (nc_has (n, "gsm")) {
        for (int i = 0; i < 2; i++) {
            const char *p = i ? "initial-eps-bearer-apn" : "apn";
            if (!(t = nc_text (n, "gsm", p))) continue;
            if (i && !*t) return nc_no (n, "gsm", p, "must not be empty");
            if (strlen (t) > 64) return nc_no (n, "gsm", p, "is longer than 64 characters");
            for (const char *q = t; *q; q++) if (!isalnum ((unsigned char) *q) && !strchr ("._-", *q)) return nc_no (n, "gsm", p, "'%s' has characters an APN cannot have", t);
        }
        for (int i = 0; i < 2; i++) {
            const char *p = i ? "sim-operator-id" : "network-id";
            if (!(t = nc_text (n, "gsm", p))) continue;
            k = strlen (t);
            if ((k != 5 && k != 6) || !nc_digits (t)) return nc_no (n, "gsm", p, "is no number of 5 or 6 digits");
        }
        if (nc_num (n, "gsm", "auto-config") && nc_text (n, "gsm", "apn")) {
            struct nm_setting *g = nm_setting_get (n->c, "gsm");
            nm_value_clear (g, nm_prop_named (g->section, "auto-config"));
        }
    }
    if (nc_has (n, "bluetooth")) {
        t = nc_text (n, "bluetooth", "type");
        if (!strcmp (t, "dun") && !nc_has (n, "gsm") && !nc_has (n, "cdma")) return nc_no (n, "bluetooth", NULL, "'dun' needs the section gsm or cdma");
        if (strcmp (t, "nap") && !nc_text (n, "bluetooth", "bdaddr")) return nc_no (n, "bluetooth", "bdaddr", "has to be set");
        if (!strcmp (t, "nap") && !nc_has (n, "bridge")) return nc_no (n, "bluetooth", "type", "'nap' needs the section bridge");
        if (!strcmp (t, "panu") && (nc_has (n, "gsm") || nc_has (n, "cdma"))) nm_put (n->c, "bluetooth", "type", "dun");
        else if (!strcmp (t, "panu") && nc_has (n, "bridge")) nm_put (n->c, "bluetooth", "type", "nap");
    }
    if (nc_has (n, "ppp")) {
        f = nc_num (n, "ppp", "mru");
        if (f && f < 128) return nc_no (n, "ppp", "mru", "is not from 128 to 16384");
        if (nc_num (n, "ppp", "lcp-echo-failure") && !nc_num (n, "ppp", "lcp-echo-interval")) return nc_no (n, "ppp", "lcp-echo-failure", "needs lcp-echo-interval");
    }
    return 0;
}

/* A list of eight numbers with one that is not 0. */
static int
nc_eight (struct nc *n, const char *p)
{
    struct nm_value *v = nm_value_get (n->c, "dcb", p);
    for (size_t i = 0; v && i < v->n; i++) if (strcmp (v->item[i], "0")) return 1;
    return 0;
}

/* Whether two disciplines or filters have the same place. */
static int
nc_twice (struct nc *n, const char *p)
{
    const struct nm_value *v = nm_value_get (n->c, "tc", p);

    for (size_t i = 0; v && i < v->n; i++)
        for (size_t k = 0; k < i; k++) if (!strcmp (v->key[i], v->key[k])) return 1;
    return 0;
}

static int
nc_rest (struct nc *n)
{
    unsigned char mac[20];
    static const char *const eights[] = { "priority-flow-control", "priority-group-id", "priority-group-bandwidth", "priority-bandwidth", "priority-strict-bandwidth", "priority-traffic-class" };
    static const char *const apps[] = { "fcoe", "iscsi", "fip" };
    struct nm_value *v;
    const char *t;
    char p[40];
    int64_t f;

    if (nc_has (n, "dcb")) {
        for (int i = 0; i < 3; i++) {
            snprintf (p, sizeof p, "app-%s-flags", apps[i]);
            f = nc_num (n, "dcb", p);
            if (f && (!(f & 1) || f > 7)) return nc_no (n, "dcb", p, "the other flags need 'enable'");
            snprintf (p, sizeof p, "app-%s-priority", apps[i]);
            if (!f && nc_num (n, "dcb", p) >= 0) return nc_no (n, "dcb", p, "is not enabled");
        }
        for (int i = 0; i < 6; i++) {
            struct nm_setting *set = nm_setting_get (n->c, "dcb");
            if (!nm_value_get (n->c, "dcb", eights[i])) for (int k = 0; k < 8; k++) nm_value_push (k ? nm_value_get (n->c, "dcb", eights[i]) : nm_value_make (set, nm_prop_named (set->section, eights[i])), "0", NULL);
            if (nc_eight (n, eights[i]) && !(nc_num (n, "dcb", i ? "priority-group-flags" : "priority-flow-control-flags") & 1)) return nc_no (n, "dcb", eights[i], "is not enabled");
        }
        for (int i = 0; i < 2; i++) { t = i ? "priority-group-flags" : "priority-flow-control-flags"; f = nc_num (n, "dcb", t); if (f && (!(f & 1) || f > 7)) return nc_no (n, "dcb", t, "the other flags need 'enable'"); }
        if (nc_num (n, "dcb", "priority-group-flags") & 1) {
            int64_t sum = 0;
            v = nm_value_get (n->c, "dcb", "priority-group-bandwidth");
            for (size_t i = 0; v && i < v->n; i++) sum += strtoll (v->item[i], NULL, 10);
            if (sum != 100) return nc_no (n, "dcb", "priority-group-bandwidth", "the sum is not 100");
        }
    }
    if ((t = nc_text (n, "ethtool", "fec-mode")) && (f = strtoll (t, NULL, 10)) && (!(f & 62) || f & ~63)) return nc_no (n, "ethtool", "fec-mode", "is no combination of auto, off, rs, baser and llrs");
    if (nc_has (n, "infiniband")) {
        t = nc_text (n, "infiniband", "parent");
        if (t && !nm_is_ifname (t) && strcmp (t, "default")) return nc_no (n, "infiniband", "parent", "'%s' cannot be the name of an interface", t);
        if (nc_num (n, "infiniband", "p-key") != -1 && !t) return nc_no (n, "infiniband", "parent", "a partition needs it");
        if (nc_num (n, "infiniband", "mtu") > 65520) nm_put (n->c, "infiniband", "mtu", "65520");
    }
    if ((t = nc_text (n, "wimax", "mac-address")) && nm_parse_mac (t, mac, sizeof mac) != 6) return nc_no (n, "wimax", "mac-address", "'%s' is no hardware address", t);
    if (nc_num (n, "vlan", "id") > 4094) return nc_no (n, "vlan", "id", "is not from 0 to 4094");
    if (nc_has (n, "vlan") && !nc_text (n, "vlan", "flags")) nm_put (n->c, "vlan", "flags", "1");
    if ((t = nc_text (n, "macvlan", "promiscuous")) && !strcmp (t, "true")) { struct nm_setting *set = nm_setting_get (n->c, "macvlan"); nm_value_clear (set, nm_prop_named (set->section, "promiscuous")); }
    if ((v = nm_value_get (n->c, "connection", "permissions")))
        for (size_t i = 0; i < v->n; i++) {
            const char *u = v->item[i];
            size_t k = strlen (u);
            char *full;
            if (strncmp (u, "user:", 5) || k < 6 || (strchr (u + 5, ':') && (strchr (u + 5, ':') != u + k - 1 || k == 6))) return nc_no (n, "connection", "permissions", "'%s' is not user:NAME", u);
            if (u[k - 1] == ':') continue;
            if (asprintf (&full, "%s:", u) < 0) abort ();
            free (v->item[i]); v->item[i] = full;
        }
    if ((v = nm_value_get (n->c, "sriov", "vfs")))
        for (size_t i = 0; i < v->n; i++) {
            if (strtoll (v->key[i], NULL, 10) >= nc_num (n, "sriov", "total-vfs")) return nc_no (n, "sriov", "vfs", "the function %s is not among the %lld", v->key[i], (long long) nc_num (n, "sriov", "total-vfs"));
            {
                const char *low = strstr (v->item[i], "min-tx-rate="), *high = strstr (v->item[i], "max-tx-rate="), *hard = !strncmp (v->item[i], "mac=", 4) ? v->item[i] + 4 : NULL;
                char one[64];
                unsigned char bytes[32];
                snprintf (one, sizeof one, "%.*s", hard ? (int) strcspn (hard, " ") : 0, hard ? hard : "");
                if (hard && nm_parse_mac (one, bytes, sizeof bytes) < 1) return nc_no (n, "sriov", "vfs", "'%s' is no hardware address", one);
                if (low && high && strtoll (low + 12, NULL, 10) > strtoll (high + 12, NULL, 10)) return nc_no (n, "sriov", "vfs", "min-tx-rate is above max-tx-rate");
                if (i && !strcmp (v->key[i], v->key[i - 1])) return nc_no (n, "sriov", "vfs", "the function %s stands twice", v->key[i]);
            }
        }
    if (nc_twice (n, "qdiscs") || nc_twice (n, "tfilters")) return nc_no (n, "tc", NULL, "two of them hang in one place");
    if (nc_num (n, "802-1x", "optional") > 0 && strcmp (nc_text (n, "connection", "type"), "802-3-ethernet")) return nc_no (n, "802-1x", "optional", "is for Ethernet only");
    if (nc_has (n, "802-1x")) {
        static const char *const certs[] = { "ca-cert", "client-cert", "phase2-ca-cert", "phase2-client-cert" };
        for (int i = 0; i < 4; i++) {
            snprintf (p, sizeof p, "%s-password", certs[i]);
            if (nc_text (n, "802-1x", p) && nc_text (n, "802-1x", certs[i]) && strncmp (nc_text (n, "802-1x", certs[i]), "pkcs11:", 7)) return nc_no (n, "802-1x", p, "is for a certificate on a token");
        }
    }
    for (int i = 0; i < 4; i++) {
        static const char *const match[] = { "interface-name", "kernel-command-line", "driver", "path" };
        if ((v = nm_value_get (n->c, "match", match[i])))
            for (size_t k = 0; k < v->n; k++) if (!*v->item[k]) return nc_no (n, "match", match[i], "has an empty item");
    }
    if (nc_num (n, "ethtool", "pause-autoneg") > 0 && (nm_value_get (n->c, "ethtool", "pause-rx") || nm_value_get (n->c, "ethtool", "pause-tx"))) return nc_no (n, "ethtool", "pause-autoneg", "does not go with pause-rx and pause-tx");
    if (nc_has (n, "ethtool"))
        for (int i = 0; i < 2; i++) { t = i ? "coalesce-adaptive-tx" : "coalesce-adaptive-rx"; if (nc_text (n, "ethtool", t) && nc_num (n, "ethtool", t) > 1) return nc_no (n, "ethtool", t, "is 0 or 1"); }
    if (nc_has (n, "proxy")) {
        f = nc_num (n, "proxy", "method");
        if (f == 0) {
            if (nc_text (n, "proxy", "pac-url")) return nc_no (n, "proxy", "pac-url", "does not go with the method 'none'");
            if (nc_text (n, "proxy", "pac-script")) return nc_no (n, "proxy", "pac-script", "does not go with the method 'none'");
        } else if (f != 1) return nc_no (n, "proxy", "method", "is not known");
        if ((t = nc_text (n, "proxy", "pac-script")) && !strstr (t, "FindProxyForURL")) return nc_no (n, "proxy", "pac-script", "is no PAC script");
    }
    if ((f = nc_num (n, "wireguard", "private-key-flags")) & 4 && nc_has (n, "wireguard")) return nc_no (n, "wireguard", "private-key-flags", "a private key is always required");
    if ((v = nm_value_get (n->c, "user", "data")))
        for (size_t i = 0; i < v->n; i++) {
            const char *dot = strchr (v->key[i], '.');
            if (!dot || dot == v->key[i] || !dot[1] || v->key[i][strspn (v->key[i], "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/=.%")] || v->key[i][strlen (v->key[i]) - 1] == '.') return nc_no (n, "user", "data", "the name '%s' needs a dot", v->key[i]);
        }
    return 0;
}

/* VLANs in their order; none may stand twice and one may be the PVID. */
static int
nc_vlans (struct nc *n, const char *s, const char *p)
{
    struct nm_value *v = nm_value_get (n->c, s, p);
    int64_t last = -1;
    int pvid = 0;

    if (!v) return 0;
    for (size_t i = 1; i < v->n; i++)
        for (size_t k = i; k && strtoll (v->item[k - 1], NULL, 10) > strtoll (v->item[k], NULL, 10); k--) { char *t = v->item[k]; v->item[k] = v->item[k - 1]; v->item[k - 1] = t; }
    for (size_t i = 0; i < v->n; i++) {
        const char *dash = strchr (v->item[i], '-');
        if (strtoll (v->item[i], NULL, 10) <= last) return nc_no (n, s, p, "the VLAN %lld stands twice", strtoll (v->item[i], NULL, 10));
        last = strtoll (dash ? dash + 1 : v->item[i], NULL, 10);
        if (strstr (v->item[i], "pvid") && pvid++) return nc_no (n, s, p, "only one VLAN can be the PVID");
    }
    return 0;
}

int nm_bond_check (struct nm_conn *c, char *err, size_t errsize);
int nm_team_check (struct nm_conn *c, char *err, size_t errsize);

/* The sections that are no type of a connection. */
#define NC_PARTS "connection,802-1x,802-11-wireless-security,bond-port,bridge-port,team-port,dcb,ethtool,hostname,ipv4,ipv6,link,match,ovs-dpdk,ovs-patch,ppp,proxy,serial,sriov,tc,user"

int
nm_conn_check (struct nm_conn *c, char *err, size_t errsize)
{
    struct nc n = { c, err, errsize };
    const struct nm_section *section;
    const char *type, *id;
    char uuid[37];
    int port, inferred = 0;

    if (!nm_setting_get (c, "connection")) nm_setting_add (c, nm_section_named ("connection"));
    /* without a type, the only section that can be one decides */
    if (!(type = nc_text (&n, "connection", "type"))) {
        for (size_t i = 0; (section = nm_section_at (i)); i++)
            if (nc_has (&n, section->name) && !nm_word_in (NC_PARTS, section->name) && !nm_word_in ("bluetooth,pppoe", section->name)) { inferred++; type = section->name; }
        /* these two may stand beside another */
        if (!inferred && (nc_has (&n, "bluetooth") || nc_has (&n, "pppoe"))) { inferred = 1; type = nc_has (&n, "bluetooth") ? "bluetooth" : "pppoe"; }
        if (inferred > 1 || nc_has (&n, "ovs-interface")) type = NULL;
        if (type) nm_put (c, "connection", "type", type);
    }
    if (!type) return nc_no (&n, "connection", "type", "has to be set");
    if (!(section = nm_section_named (type)) || nm_word_in (NC_PARTS, section->name))
        return nc_no (&n, "connection", "type", "'%s' is no type of a connection", type);
    nm_put (c, "connection", "type", section->name);
    type = section->name;
    if (!(id = nc_text (&n, "connection", "id")) && c->checked) return nc_no (&n, "connection", "id", "has to be set");
    if (!id) nm_put (c, "connection", "id", section->file);
    if (!nc_text (&n, "connection", "uuid")) { nm_new_uuid (uuid); nm_put (c, "connection", "uuid", uuid); }

    if (!nc_has (&n, type)) {
        nm_setting_add (c, section);
        if (!strcmp (type, "infiniband")) nm_put (c, type, "transport-mode", "datagram");
        if (!strcmp (type, "gsm")) nm_put (c, type, "apn", "internet");
        if (!strcmp (type, "cdma")) nm_put (c, type, "number", "#777");
    }
    {
        /* a port has the section of its kind, and nobody else has it */
        static const char *const own[][2] = { { "bond", "bond-port" }, { "bridge", "bridge-port" }, { "team", "team-port" }, { "ovs-port", "ovs-interface" }, { "ovs-bridge", "ovs-port" } };
        if (nc_text (&n, "connection", "controller") && !nc_text (&n, "connection", "port-type"))
            for (int i = 0; i < 5; i++) if (nc_has (&n, own[i][1])) { nm_put (c, "connection", "port-type", own[i][0]); break; }
        const char *of = nc_text (&n, "connection", "controller") ? nc_text (&n, "connection", "port-type") : NULL;
        for (int i = 0; i < 5; i++) {
            if (of && !strcmp (of, own[i][0])) nm_setting_add (c, nm_section_named (own[i][1]));
            else if (!of && i < 3) nm_setting_remove (c, own[i][1]);
        }
    }
    if (!strcmp (type, "ip-tunnel") && nc_num (&n, type, "mode") != 10 && nc_num (&n, type, "mode") != 11) nm_setting_remove (c, "802-3-ethernet");
    if (nc_has (&n, "bridge") || nc_has (&n, "vlan") || (!strcmp (type, "pppoe") && !inferred)) nm_setting_add (c, nm_section_named ("802-3-ethernet"));
    port = nc_text (&n, "connection", "controller") != NULL && !nm_word_in ("ovs-interface,6lowpan", type) && nc_text (&n, "connection", "port-type") && strcmp (nc_text (&n, "connection", "port-type"), "vrf");
    if (!port) {
        int off = nm_word_in ("wireguard,dummy", type);
        if (!nc_has (&n, "ipv4") && !nm_word_in ("6lowpan,wpan", type)) nm_put (c, "ipv4", "method", off ? "disabled" : "auto");
        if (!nc_has (&n, "ipv6") && strcmp (type, "wpan")) { nm_put (c, "ipv6", "method", off ? "disabled" : "auto"); nm_put (c, "ipv6", "addr-gen-mode", "3"); }
        if (!nc_has (&n, "proxy") && strcmp (type, "wpan")) nm_setting_add (c, nm_section_named ("proxy"));
    }
    /* a hostname property that has yet to follow the other one ends the look at
       a section, and one nobody needs is then gone */
    for (int i = 4; i <= 6; i += 2) {
        const char *s = i == 4 ? "ipv4" : "ipv6", *old = nc_text (&n, s, "dhcp-send-hostname-deprecated");
        int64_t f = nc_num (&n, s, "dhcp-send-hostname");
        if ((port || !strcmp (type, "wpan") || (i == 4 && !strcmp (type, "6lowpan"))) && nc_text (&n, s, "method") && (f == 0 || f == 1) && f != !(old && !strcmp (old, "false"))) nm_setting_remove (c, s);
    }
    if (nc_vlans (&n, "bridge", "vlans") || nc_vlans (&n, "bridge-port", "vlans") || nc_vlans (&n, "ovs-port", "trunks") || nc_connection (&n) || nc_generic (&n) || nc_ethernet (&n) || nc_wifi (&n) || nc_wifi_security (&n) || nc_8021x (&n) || nc_bridge (&n)
        || nc_mobile (&n) || nc_links (&n) || nm_bond_check (c, err, errsize) || nm_team_check (c, err, errsize) || nc_rest (&n) || nc_ip_section (&n, "ipv4") || nc_ip_section (&n, "ipv6")) return -1;
    c->checked = 1;
    if (!strcmp (nm_text (c, "ipv4", "method") ? nm_text (c, "ipv4", "method") : "", "shared")) {
        struct nm_value *v = nm_value_get (c, "ipv4", "addresses");
        while (v && v->n > 1) nm_value_drop (v, v->n - 1);      /* one is shared */
    }
    /* the sections it has no use for, once they are found to be right */
    if (port || !strcmp (type, "wpan") || !strcmp (type, "6lowpan")) nm_setting_remove (c, "ipv4");
    if (port || !strcmp (type, "wpan")) { nm_setting_remove (c, "ipv6"); nm_setting_remove (c, "proxy"); }
    return 0;
}
