/* SPDX-License-Identifier: MIT */
/* The properties of a connection as a list for people, or in short for programs. */
#include <stdlib.h>
#include <string.h>
#include "nm-conn.h"

/* The sections in the order of the list; those not named here come before `proxy`. */
static const char *const nh_first[] = {
    "connection", "match", "802-3-ethernet", "802-1x", "802-11-wireless", "802-11-wireless-security", "veth", "wpan", "ipv4", "ipv6", "serial", "ppp", "pppoe", "gsm", "cdma",
    "802-11-olpc-mesh", "6lowpan", "adsl", "bluetooth", "bond", "bridge", "generic", "infiniband", "ip-tunnel", "macsec", "macvlan", "ovs-bridge", "ovs-interface", "ovs-patch", "ovs-port",
    "team", "tun", "vlan", "vpn", "vrf", "vxlan", "wifi-p2p", "wireguard", "bond-port", "bridge-port", "team-port", "dcb", "link", "proxy", "tc", "sriov", "ethtool", "ovs-dpdk", "hostname", "ipvlan", "hsr" };

const struct nm_section *
nm_show_section (size_t i)
{
    return i < sizeof nh_first / sizeof *nh_first ? nm_section_named (nh_first[i]) : NULL;
}

/* Numbers that have a word beside them: "PROPERTY VALUE=WORD,...". */
static const char *const nh_words[][2] = {
    { "connection.autoconnect-retries", "-1=default,0=forever" }, { "ipv4.route-table", "0=unspec" }, { "ipv6.route-table", "0=unspec" },
    { "ipv4.dhcp-timeout", "0=default,2147483647=infinity" }, { "ipv6.dhcp-timeout", "0=default,2147483647=infinity" }, { "ipv6.ra-timeout", "0=default,2147483647=infinity" },
    { "ipv4.required-timeout", "-1=default" }, { "ipv6.required-timeout", "-1=default" }, { "ipv4.dad-timeout", "-1=default,0=off" },
    { "ipv4.shared-dhcp-lease-time", "0=default,2147483647=infinity" }, { "ipv6.temp-valid-lifetime", "0=default" }, { "ipv6.temp-preferred-lifetime", "0=default" },
    { "link.tx-queue-length", "-1=default" }, { "link.gso-max-size", "-1=default" }, { "link.gso-max-segments", "-1=default" }, { "link.gro-max-size", "-1=default" },
    { "wpan.page", "-1=default" }, { "wpan.channel", "-1=default" }, { "wpan.short-address", "0xffff=unset" }, { "wpan.pan-id", "0xffff=unset" },
    { "dcb.app-fcoe-priority", "-1=unset" }, { "dcb.app-iscsi-priority", "-1=unset" }, { "dcb.app-fip-priority", "-1=unset" },
    { "team.notify-peers-count", "-1=unset,0=disabled" }, { "team.notify-peers-interval", "-1=unset,0=default" }, { "team.mcast-rejoin-count", "-1=unset,0=disabled" },
    { "team.mcast-rejoin-interval", "-1=unset,0=default" }, { "team.runner-tx-balancer-interval", "-1=unset" }, { "team.runner-sys-prio", "-1=unset" }, { "team.runner-min-ports", "-1=unset" },
    { "team-port.queue-id", "-1=unset,0=default" }, { "team-port.prio", "0=unset" }, { "team-port.lacp-prio", "-1=unset,255=default" }, { "team-port.lacp-key", "-1=unset,0=default" },
    { "ipv6.ip6-privacy", "-1=default,0=disabled,1=enabled; prefer public IP,2=enabled; prefer temporary IP" },
    { "connection.autoconnect-slaves", "-1=default,0=no,1=yes" }, { "ipvlan.mode", "0=unknown,1=l2,2=l3,3=l3s" }, { "macvlan.mode", "0=unknown,1=vepa,2=bridge,3=private,4=passthru,5=source" } };

/* Those of which only the word is shown, in both forms; and in the short form. */
static const char nh_word_only[] = "connection.lldp,802-11-wireless.mac-address-randomization,802-11-wireless-security.wep-key-type,ip-tunnel.mode,macsec.mode,macsec.validation,serial.parity,ipv6.addr-gen-mode,proxy.method";
static const char nh_auto[] = "802-3-ethernet.mtu,802-11-wireless.mtu,infiniband.mtu,ipv6.mtu,gsm.mtu,cdma.mtu,ppp.mtu";
static const char nh_hex[] = "ip-tunnel.fwmark,wireguard.fwmark,wpan.short-address,wpan.pan-id";

/* The word for NUMBER in "0=a,1=b" (FIRST: the number stands first) or "a=0,b=1". */
static int
nh_word (const char *list, long long number, int first, struct nm_buf *o)
{
    for (const char *p = list; p && *p; ) {
        size_t n = strcspn (p, ","), name = strcspn (p, "=");
        long long v = strtoll (first ? p : p + name + 1, NULL, 0);
        if (v == number) {
            const char *w = first ? p + name + 1 : p;
            size_t k = first ? n - name - 1 : name;
            for (size_t i = 0; i < k; i++) nm_buf_add (o, w[i] == ';' ? "," : w + i, 1);
            return 1;
        }
        p += n + (p[n] == ',');
    }
    return 0;
}

/* The words for the bits of V, with ", " between them. */
static void
nh_bits (const char *full, const char *list, unsigned long v, struct nm_buf *o)
{
    unsigned long left = v;
    size_t start = o->n;

    if (!v && !strcmp (full, "connection.mptcp-flags")) { nm_buf_puts (o, "default"); return; }
    if (!v || nm_word_in ("802-3-ethernet.wake-on-lan,802-11-wireless.wake-on-wlan", full))
        if (nh_word (list, v, 0, o)) return;
    for (const char *p = list; p && *p; ) {
        size_t n = strcspn (p, ","), name = strcspn (p, "=");
        unsigned long bit = strtoul (p + name + 1, NULL, 10);
        if (bit && !(bit & (bit - 1)) && (left & bit)) {
            left &= ~bit;
            if (o->n > start) nm_buf_puts (o, ", ");
            for (size_t i = 0; i < name; i++) {
                char c = p[i];
                if (strstr (full, "-flags") && !strncmp (p, "not-", 4) && c == '-') c = ' ';
                if (!strcmp (full, "vlan.flags")) c = c == '-' ? '_' : c - 'a' + 'A';
                nm_buf_add (o, &c, 1);
            }
        }
        p += n + (p[n] == ',');
    }
    if (left && strcmp (full, "802-3-ethernet.wake-on-lan")) nm_buf_printf (o, "%s0x%lx", o->n > start ? ", " : "", left);
}

static void
nh_flags (const char *full, const struct nm_prop *p, unsigned long v, int nice, struct nm_buf *o)
{
    int secret = strstr (p->names, "agent-owned=") != NULL, dcb = !strncmp (full, "dcb.", 4);

    if (!strcmp (full, "802-3-ethernet.wake-on-lan") || !strcmp (full, "ethtool.fec-mode") || (!nice && !strcmp (full, "802-1x.phase1-auth-flags"))) { nh_bits (full, p->names, v, o); return; }
    nm_buf_printf (o, secret || dcb || !strcmp (full, "vlan.flags") ? "%lu" : "0x%lx", v);
    if (!nice && !dcb) return;
    nm_buf_puts (o, " (");
    if (dcb) {
        if (!v) nm_buf_puts (o, "disabled");
        else nh_bits (full, "enabled=1,advertise=2,willing=4", v, o);
    } else if (!v && !strcmp (full, "vlan.flags")) nm_buf_puts (o, "NONE");
    else nh_bits (full, p->names, v, o);
    nm_buf_puts (o, ")");
}

/* ADDRESS/PREFIX[,GATEWAY[,METRIC]] with the options KEY, in words or as `modify` takes it. */
static void
nh_route (const char *item, const char *key, int nice, struct nm_buf *o)
{
    size_t n = strcspn (item, ","), via, metric;
    const char *g = item[n] ? item + n + 1 : "", *m;

    via = strcspn (g, ",");
    m = g[via] ? g + via + 1 : "";
    metric = strcspn (m, ",");
    if ((via == 2 && !strncmp (g, "::", 2)) || (via == 7 && !strncmp (g, "0.0.0.0", 7))) via = 0;
    if (nice) nm_buf_puts (o, "{ ip = ");
    nm_buf_add (o, item, n);
    if (via) { nm_buf_puts (o, nice ? ", nh = " : " "); nm_buf_add (o, g, via); }
    if (metric) { nm_buf_puts (o, nice ? ", mt = " : " "); nm_buf_add (o, m, metric); }
    if (key && *key) {
        nm_buf_puts (o, " ");
        for (; *key; key++) nm_buf_add (o, *key == ',' ? " " : key, 1);
    }
    if (nice) nm_buf_puts (o, " }");
}

/* The bytes of an SSID, up to the first zero; those that are not UTF-8 are taken for Latin-1. */
void
nm_show_ssid (const char *hex, struct nm_buf *o)
{
    unsigned char b[256];
    size_t n = 0;
    int good = 1;

    for (; hex[0] && hex[1] && n < sizeof b; hex += 2) { char two[3] = { hex[0], hex[1], 0 }; b[n++] = strtoul (two, NULL, 16); }
    for (size_t i = 0; i < n && good; ) {
        size_t more = b[i] < 0x80 ? 0 : b[i] >= 0xc2 && b[i] < 0xe0 ? 1 : (b[i] & 0xf0) == 0xe0 ? 2 : b[i] >= 0xf0 && b[i] < 0xf5 ? 3 : 9;
        if (!b[i] || more == 9 || i + more >= n) good = 0;
        for (size_t k = 1; good && k <= more; k++) if ((b[i + k] & 0xc0) != 0x80) good = 0;
        if (good && more == 2 && ((b[i] == 0xe0 && b[i + 1] < 0xa0) || (b[i] == 0xed && b[i + 1] >= 0xa0))) good = 0;
        if (good && more == 3 && ((b[i] == 0xf0 && b[i + 1] < 0x90) || (b[i] == 0xf4 && b[i + 1] >= 0x90))) good = 0;
        i += more + 1;
    }
    for (size_t i = 0; i < n && b[i]; i++)
        if (good || b[i] < 0x80) nm_buf_add (o, (char *) b + i, 1);
        else { char two[2] = { (char) (0xc0 | b[i] >> 6), (char) (0x80 | (b[i] & 0x3f)) }; nm_buf_add (o, two, 2); }
}

int nm_team_open (struct nm_conn *c, const char *section);

/* The parts of the JSON text of a team stand in the list on their own as well. */
void
nm_show_open (struct nm_conn *c)
{
    static const char *const team[] = { "team", "team-port" };
    for (int i = 0; i < 2; i++) {
        const char *config = nm_text (c, team[i], "config");
        char *copy;
        if (!config || !(copy = strdup (config))) continue;
        nm_team_open (c, team[i]);
        nm_put (c, team[i], "config", copy);
        free (copy);
    }
}

/* Whether P is left out of the list because it has no value. */
int
nm_show_unset (const struct nm_conn *c, const struct nm_section *s, const struct nm_prop *p)
{
    const struct nm_value *v = nm_value_get (c, s->name, p->name);
    const char *old = p->kind == NM_ALIAS && !strcmp (p->name, "mac-address-blacklist") ? "mac-address-denylist" : NULL;
    int some = v && v->n;

    if (p->flags & NM_HIDDEN) return 1;
    if (old) return !(v = nm_value_get (c, s->name, old)) || !v->n;
    if (!strcmp (s->name, "ethtool")) return !some && strncmp (p->name, "pause-", 6) && strcmp (p->name, "fec-mode");
    if (!strcmp (s->name, "connection")) return !some && !strcmp (p->name, "mud-url");
    if (!strcmp (s->name, "bridge") && nm_word_in ("group-address,multicast-hash-max,multicast-last-member-count,multicast-last-member-interval,multicast-membership-interval,multicast-querier,multicast-querier-interval,multicast-query-interval,multicast-query-response-interval,multicast-query-use-ifaddr,multicast-router,multicast-startup-query-count,multicast-startup-query-interval,vlan-protocol,vlan-stats-enabled", p->name)) return !some;
    return 0;
}

static void
nh_join (const struct nm_value *v, const char *between, struct nm_buf *o)
{
    for (size_t i = 0; v && i < v->n; i++) { if (i) nm_buf_puts (o, between); nm_buf_puts (o, v->item[i]); }
}

/* "name=arp_ping interval=2 ..." in the order of the list. */
static void
nh_watcher (const char *text, struct nm_buf *o)
{
    static const char *const words[] = { "name", "delay-up", "delay-down", "init-wait", "interval", "missed-max", "target-host", "vlanid", "source-host", "validate-active", "validate-inactive", "send-always" };
    size_t start = o->n;
    for (size_t i = 0; i < sizeof words / sizeof *words; i++)
        for (const char *p = text; *p; ) {
            size_t n = strcspn (p, " "), k = strlen (words[i]);
            if (n > k && p[k] == '=' && !strncmp (p, words[i], k)) { if (o->n > start) nm_buf_puts (o, " "); nm_buf_add (o, p, n); }
            p += n + (p[n] == ' ');
        }
}

struct nh_name { const char *key; size_t at; };

static int
nh_compare (const void *a, const void *b)
{
    const struct nh_name *x = a, *y = b;
    int r = strcmp (x->key, y->key);
    return r ? r : x->at < y->at ? -1 : 1;
}

/* Where the names of V are in the order of the alphabet; to be freed. */
size_t *
nm_show_names (const struct nm_value *v)
{
    struct nh_name *name = malloc ((v->n + 1) * sizeof *name);
    size_t *at = malloc ((v->n + 1) * sizeof *at);

    if (!name || !at) abort ();
    for (size_t i = 0; i < v->n; i++) name[i] = (struct nh_name) { v->key[i], i };
    qsort (name, v->n, sizeof *name, nh_compare);
    for (size_t i = 0; i < v->n; i++) at[i] = name[i].at;
    free (name);
    return at;
}

static void
nh_pairs (const char *full, const struct nm_value *v, struct nm_buf *o)
{
    int tc = !strncmp (full, "tc.", 3), vpn = !strncmp (full, "vpn.", 4), bond = !strcmp (full, "bond.options"), vfs = !strcmp (full, "sriov.vfs");

    size_t *name = v && !tc && !vfs ? nm_show_names (v) : NULL, mode = 0;

    if (bond) while (v && mode < v->n && strcmp (v->key[name[mode]], "mode")) mode++;
    for (size_t i = 0; v && i < v->n; i++) {
        size_t nth = !bond || mode >= v->n || i > mode ? i : i ? i - 1 : mode, at = name ? name[nth] : nth;      /* the mode comes first */
        const char *k = v->key[at], *t = v->item[at];
        if (i) nm_buf_puts (o, vpn || tc || vfs ? ", " : ",");
        if (tc) { if (strcmp (k, "root") && strcmp (k, "ingress")) nm_buf_puts (o, "parent "); nm_buf_printf (o, "%s %s", k, t); continue; }
        if (vfs) { nm_buf_printf (o, "%s %s", k, t); continue; }
        nm_buf_printf (o, vpn ? "%s = " : "%s=", k);
        for (; *t; t++) {
            if (bond && *t == ',') nm_buf_puts (o, " ");
            else { if (vpn && (*t == ',' || *t == '\\')) nm_buf_puts (o, "\\"); nm_buf_add (o, t, 1); }
        }
    }
    free (name);
}

/* Writes the value of P: NICE with words for numbers; nothing when there is none.
   Without SECRETS those stay hidden. */
void
nm_show (const struct nm_conn *c, const struct nm_section *s, const struct nm_prop *p, int nice, int secrets, struct nm_buf *o)
{
    const struct nm_value *v = nm_value_get (c, s->name, p->name);
    const char *t = v && v->n ? v->item[0] : p->usual, *words = NULL;
    char full[96];
    long long number;

    snprintf (full, sizeof full, "%s.%s", s->name, p->name);
    if (p->kind == NM_ALIAS) {
        const char *now = !strcmp (p->name, "master") ? "controller" : !strcmp (p->name, "slave-type") ? "port-type" : !strcmp (p->name, "autoconnect-slaves") ? "autoconnect-ports" : "mac-address-denylist";
        v = nm_value_get (c, s->name, now);
        if (*p->name != 'a') { nh_join (v, ",", o); return; }
        t = v && v->n ? v->item[0] : "-1";
    }
    if (!secrets && (p->flags & NM_SECRET || !strcmp (full, "vpn.secrets")) && strcmp (full, "802-3-ethernet.wake-on-lan-password")) { nm_buf_puts (o, "<hidden>"); return; }
    for (size_t i = 0; i < sizeof nh_words / sizeof *nh_words; i++) if (!strcmp (full, nh_words[i][0])) words = nh_words[i][1];
    number = !t ? 0 : !strcmp (t, "true") ? 1 : !strcmp (t, "false") ? 0 : strtoll (t, NULL, 0);
    switch (p->kind) {
    case NM_BOOL: case NM_TBOOL:
        if (!(v && v->n) && nm_word_in ("team.runner-active,macvlan.promiscuous", full)) t = "true";
        nm_buf_puts (o, t && (*t == 't' || *t == '1') ? "yes" : "no");
        return;
    case NM_ONOFF:
        if (v && v->n) nm_buf_puts (o, *t == 't' || *t == '1' || !strcmp (t, "on") ? "on" : "off");
        return;
    case NM_TERN:
        if (!strcmp (p->name, "metered")) { nm_buf_puts (o, !t || number < 0 || (*t != 'f' && (!number || number > 2)) ? "unknown" : *t == 'f' || number == 2 ? "no" : "yes"); return; }
        nm_buf_printf (o, "%lld%s", number, !nice ? "" : number < 0 ? " (default)" : number ? " (true)" : " (false)");
        return;
    case NM_FLAGS:
        if (t && (strcmp (p->name, "fec-mode") || (v && v->n))) nh_flags (full, p, (unsigned long) number, nice, o);
        return;
    case NM_ENUM:
        if (nm_word_in (nh_word_only, full)) { if (!nh_word (p->names, number, 0, o)) nm_buf_printf (o, "%lld", number); return; }
        if (!strcmp (full, "802-11-wireless.powersave")) {
            struct nm_buf w = { 0 };
            if (!nh_word (p->names, number, 0, &w) && number > INT32_MAX) nm_buf_printf (&w, "%d", (int) number);
            if (!w.n) nm_buf_printf (o, "%lld", number);
            else if (nice) nm_buf_printf (o, "%lld (%s)", number, w.s);
            else nm_buf_puts (o, w.s);
            free (w.s);
            return;
        }
        /* fall through */
    case NM_INT: case NM_TINT: case NM_ALIAS:
        if (!t && p->kind == NM_TINT) { t = !strcmp (full, "team-port.prio") ? "0" : "-1"; number = atoi (t); }
        if (!t) return;
        if (nm_word_in (nh_auto, full) && !number) { nm_buf_puts (o, "auto"); return; }
        if (!strcmp (full, "infiniband.p-key")) { if (number < 0) nm_buf_puts (o, "default"); else nm_buf_printf (o, "0x%04llx", number); return; }
        if (nm_word_in (nh_hex, full)) nm_buf_printf (o, "0x%llx", number);
        else if (p->kind == NM_ENUM) nm_buf_printf (o, "%lld", number);
        else nm_buf_puts (o, t);
        if (nice) {
            struct nm_buf w = { 0 };
            if (words ? nh_word (words, number, 1, &w) : p->names && nh_word (p->names, number, 0, &w)) nm_buf_printf (o, " (%s)", w.s);
            free (w.s);
        }
        return;
    case NM_SSID:
        if (t) nm_show_ssid (t, o);
        return;
    case NM_ADDR: nh_join (v, ", ", o); return;
    case NM_ROUTE:
        for (size_t i = 0; v && i < v->n; i++) { if (i) nm_buf_puts (o, nice ? "; " : ", "); nh_route (v->item[i], v->key[i], nice, o); }
        return;
    case NM_BYTES:
        for (; t && *t; t++) { char x = *t >= 'a' ? *t - 'a' + 'A' : *t; nm_buf_add (o, &x, 1); }
        return;
    case NM_WATCH:
        for (size_t i = 0; v && i < v->n; i++) { if (i) nm_buf_puts (o, ", "); nh_watcher (v->item[i], o); }
        return;
    case NM_RULE: case NM_VLANS: case NM_RANGES: nh_join (v, ", ", o); return;
    case NM_NUMS:
        if (v && v->n) nh_join (v, ",", o); else nm_buf_puts (o, "0,0,0,0,0,0,0,0");
        return;
    case NM_PAIRS: nh_pairs (full, v, o); return;
    case NM_LIST: case NM_CHOICES: case NM_TLIST: case NM_DNS:
        if (!strcmp (full, "connection.permissions")) {
            for (size_t i = 0; v && i < v->n; i++) { size_t n = strlen (v->item[i]); if (i) nm_buf_puts (o, ","); nm_buf_add (o, v->item[i], n && v->item[i][n - 1] == ':' ? n - 1 : n); }
            return;
        }
        nh_join (v, strcmp (s->name, "vlan") ? "," : " ", o);
        return;
    default: break;
    }
    if (!t) return;
    if (!strcmp (full, "connection.type") && nm_section_named (t)) t = nm_section_named (t)->name;
    if (nice && !strcmp (full, "gsm.apn")) { nm_buf_printf (o, "\"%s\"", t); return; }
    nm_buf_puts (o, t);
}
