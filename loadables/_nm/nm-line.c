/* SPDX-License-Identifier: MIT */
/* What `nmcli connection add` and `nmcli connection modify` say about a
   connection: SETTING.PROPERTY VALUE pairs, the short words that stand for some
   of them, and how the names can be shortened. Written for bash-os from the
   behaviour of nmcli 1.52. */
#include <ctype.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "nm-conn.h"

/* The types of `type TYPE`, and the settings each may have next to those that
   all have. PORT is set for a type that is short for a port of something. */
static const struct nl_type { const char *name, *also, *port, *with; } nl_types[] = {
    { "6lowpan", NULL, NULL, "" },
    { "802-11-olpc-mesh", "olpc-mesh", NULL, "" },
    { "802-11-wireless", "wifi", NULL, "802-11-wireless-security,802-1x,ethtool" },
    { "802-3-ethernet", "ethernet", NULL, "802-1x,dcb,sriov,ethtool" },
    { "adsl", NULL, NULL, "" },
    { "bluetooth", NULL, NULL, "bridge,gsm,cdma" },
    { "bond", NULL, NULL, "802-3-ethernet,ethtool" },
    { "bridge", NULL, NULL, "802-3-ethernet,ethtool" },
    { "cdma", NULL, NULL, "serial,ppp" },
    { "dummy", NULL, NULL, "802-3-ethernet,ethtool" },
    { "generic", NULL, NULL, "" },
    { "gsm", NULL, NULL, "serial,ppp" },
    { "hsr", NULL, NULL, "" },
    { "infiniband", NULL, NULL, "sriov,ethtool" },
    { "ip-tunnel", NULL, NULL, "802-3-ethernet,ethtool" },
    { "ipvlan", NULL, NULL, "802-3-ethernet,ethtool" },
    { "loopback", NULL, NULL, "" },
    { "macsec", NULL, NULL, "802-3-ethernet,802-1x,ethtool" },
    { "macvlan", NULL, NULL, "802-3-ethernet,ethtool" },
    { "ovs-bridge", NULL, NULL, "802-3-ethernet" },
    { "ovs-interface", NULL, NULL, "ovs-dpdk,ovs-patch,ipv4,ipv6,802-3-ethernet,ethtool" },
    { "ovs-port", NULL, NULL, "" },
    { "pppoe", NULL, NULL, "802-3-ethernet,ppp,802-1x,ethtool" },
    { "team", NULL, NULL, "802-3-ethernet,ethtool" },
    { "tun", NULL, NULL, "802-3-ethernet,ethtool" },
    { "veth", NULL, NULL, "802-3-ethernet,ethtool" },
    { "vlan", NULL, NULL, "802-3-ethernet,ethtool" },
    { "vpn", NULL, NULL, "" },
    { "vrf", NULL, NULL, "" },
    { "vxlan", NULL, NULL, "802-3-ethernet,ethtool" },
    { "wifi-p2p", NULL, NULL, "" },
    { "wimax", NULL, NULL, "" },
    { "wireguard", NULL, NULL, "" },
    { "wpan", NULL, NULL, "" },
    { "802-3-ethernet", "bond-slave", "bond", "" },
    { "802-3-ethernet", "bridge-slave", "bridge", "" },
    { "802-3-ethernet", "team-slave", "team", "" } };
#define NL_TYPES (sizeof nl_types / sizeof nl_types[0])

/* The settings of a port in place of those about addresses. */
static const char *const nl_ports[][2] = {
    { "bond", "bond-port,link,match" }, { "bridge", "bridge-port,link,match" }, { "team", "link,match,team-port" }, { "ovs-port", "link,match,ovs-interface" }, { "ovs-bridge", "ovs-port" } };
#define NL_ALL "match,ipv4,ipv6,hostname,link,tc,proxy"

/* The short words. NEED: `add` does not go without it. OPTION: the name of an
   entry of the property. */
static const struct nl_short { const char *word, *section, *prop; int need; const char *option; } nl_shorts[] = {
    { "type", "connection", "type", 0, NULL }, { "con-name", "connection", "id", 0, NULL }, { "ifname", "connection", "interface-name", 0, NULL },
    { "autoconnect", "connection", "autoconnect", 0, NULL }, { "controller", "connection", "controller", 0, NULL }, { "master", "connection", "controller", 0, NULL },
    { "slave-type", "connection", "port-type", 0, NULL }, { "port-type", "connection", "port-type", 0, NULL },
    { "ip4", "ipv4", "addresses", 0, NULL }, { "gw4", "ipv4", "gateway", 0, NULL }, { "ip6", "ipv6", "addresses", 0, NULL }, { "gw6", "ipv6", "gateway", 0, NULL },
    { "method", "proxy", "method", 0, NULL }, { "browser-only", "proxy", "browser-only", 0, NULL }, { "pac-url", "proxy", "pac-url", 0, NULL }, { "pac-script", "proxy", "pac-script", 0, NULL },
    { "dev", "6lowpan", "parent", 1, NULL },
    { "ssid", "802-11-olpc-mesh", "ssid", 1, NULL }, { "channel", "802-11-olpc-mesh", "channel", 0, NULL }, { "dhcp-anycast", "802-11-olpc-mesh", "dhcp-anycast-address", 0, NULL },
    { "ssid", "802-11-wireless", "ssid", 1, NULL }, { "mode", "802-11-wireless", "mode", 0, NULL }, { "mtu", "802-11-wireless", "mtu", 0, NULL },
    { "mac", "802-11-wireless", "mac-address", 0, NULL }, { "cloned-mac", "802-11-wireless", "cloned-mac-address", 0, NULL },
    { "mtu", "802-3-ethernet", "mtu", 0, NULL }, { "mac", "802-3-ethernet", "mac-address", 0, NULL }, { "cloned-mac", "802-3-ethernet", "cloned-mac-address", 0, NULL },
    { "username", "adsl", "username", 1, NULL }, { "protocol", "adsl", "protocol", 1, NULL }, { "password", "adsl", "password", 0, NULL }, { "encapsulation", "adsl", "encapsulation", 0, NULL },
    { "addr", "bluetooth", "bdaddr", 0, NULL }, { "bt-type", "bluetooth", "type", 0, NULL },
    { "mode", "bond", "options", 0, "mode" }, { "primary", "bond", "options", 0, "primary" }, { "miimon", "bond", "options", 0, "miimon" }, { "downdelay", "bond", "options", 0, "downdelay" },
    { "updelay", "bond", "options", 0, "updelay" }, { "arp-interval", "bond", "options", 0, "arp_interval" }, { "arp-ip-target", "bond", "options", 0, "arp_ip_target" }, { "lacp-rate", "bond", "options", 0, "lacp_rate" },
    { "stp", "bridge", "stp", 0, NULL }, { "priority", "bridge", "priority", 0, NULL }, { "forward-delay", "bridge", "forward-delay", 0, NULL }, { "hello-time", "bridge", "hello-time", 0, NULL },
    { "max-age", "bridge", "max-age", 0, NULL }, { "ageing-time", "bridge", "ageing-time", 0, NULL }, { "group-forward-mask", "bridge", "group-forward-mask", 0, NULL },
    { "multicast-snooping", "bridge", "multicast-snooping", 0, NULL }, { "mac", "bridge", "mac-address", 0, NULL },
    { "priority", "bridge-port", "priority", 0, NULL }, { "path-cost", "bridge-port", "path-cost", 0, NULL }, { "hairpin", "bridge-port", "hairpin-mode", 0, NULL },
    { "user", "cdma", "username", 0, NULL }, { "password", "cdma", "password", 0, NULL },
    { "apn", "gsm", "apn", 0, NULL }, { "user", "gsm", "username", 0, NULL }, { "password", "gsm", "password", 0, NULL },
    { "port1", "hsr", "port1", 1, NULL }, { "port2", "hsr", "port2", 1, NULL }, { "multicast-spec", "hsr", "multicast-spec", 0, NULL },
    { "transport-mode", "infiniband", "transport-mode", 0, NULL }, { "parent", "infiniband", "parent", 0, NULL }, { "p-key", "infiniband", "p-key", 0, NULL },
    { "mtu", "infiniband", "mtu", 0, NULL }, { "mac", "infiniband", "mac-address", 0, NULL },
    { "mode", "ip-tunnel", "mode", 1, NULL }, { "remote", "ip-tunnel", "remote", 1, NULL }, { "local", "ip-tunnel", "local", 0, NULL }, { "dev", "ip-tunnel", "parent", 0, NULL },
    { "dev", "ipvlan", "parent", 1, NULL }, { "mode", "ipvlan", "mode", 1, NULL },
    { "mtu", "loopback", "mtu", 0, NULL },
    { "dev", "macsec", "parent", 1, NULL }, { "mode", "macsec", "mode", 1, NULL }, { "encrypt", "macsec", "encrypt", 0, NULL }, { "cak", "macsec", "mka-cak", 0, NULL }, { "ckn", "macsec", "mka-ckn", 0, NULL }, { "port", "macsec", "port", 0, NULL },
    { "dev", "macvlan", "parent", 1, NULL }, { "mode", "macvlan", "mode", 1, NULL }, { "tap", "macvlan", "tap", 0, NULL },
    { "username", "pppoe", "username", 1, NULL }, { "parent", "pppoe", "parent", 0, NULL }, { "service", "pppoe", "service", 0, NULL }, { "password", "pppoe", "password", 0, NULL },
    { "config", "team", "config", 0, NULL }, { "config", "team-port", "config", 0, NULL },
    { "mode", "tun", "mode", 0, NULL }, { "owner", "tun", "owner", 0, NULL }, { "group", "tun", "group", 0, NULL }, { "pi", "tun", "pi", 0, NULL }, { "vnet-hdr", "tun", "vnet-hdr", 0, NULL }, { "multi-queue", "tun", "multi-queue", 0, NULL },
    { "peer", "veth", "peer", 1, NULL },
    { "dev", "vlan", "parent", 1, NULL }, { "id", "vlan", "id", 1, NULL }, { "flags", "vlan", "flags", 0, NULL }, { "ingress", "vlan", "ingress-priority-map", 0, NULL }, { "egress", "vlan", "egress-priority-map", 0, NULL },
    { "vpn-type", "vpn", "service-type", 1, NULL }, { "user", "vpn", "user-name", 0, NULL },
    { "table", "vrf", "table", 1, NULL },
    { "id", "vxlan", "id", 1, NULL }, { "remote", "vxlan", "remote", 0, NULL }, { "dev", "vxlan", "parent", 0, NULL }, { "local", "vxlan", "local", 0, NULL },
    { "source-port-min", "vxlan", "source-port-min", 0, NULL }, { "source-port-max", "vxlan", "source-port-max", 0, NULL }, { "destination-port", "vxlan", "destination-port", 0, NULL },
    { "peer", "wifi-p2p", "peer", 1, NULL },
    { "nsp", "wimax", "network-name", 1, NULL }, { "mac", "wimax", "mac-address", 0, NULL },
    { "short-addr", "wpan", "short-address", 0, NULL }, { "pan-id", "wpan", "pan-id", 1, NULL }, { "page", "wpan", "page", 0, NULL }, { "channel", "wpan", "channel", 0, NULL }, { "mac", "wpan", "mac-address", 0, NULL } };
#define NL_SHORTS (sizeof nl_shorts / sizeof nl_shorts[0])

struct nl {
    struct nm_conn *c;
    struct nm_known *known;
    struct nm_buf *say;
    char *err;
    size_t errsize;
    int adding, typed, completing;
    char given[NL_SHORTS];      /* the property was named, for those that are needed */
    char asked[NL_TYPES];       /* the types that were named */
    int method[2], address[2];  /* ipv4 and ipv6: the method was named; ip4 or ip6 was */
};

static int __attribute__ ((format (printf, 2, 3)))
nl_no (struct nl *n, const char *format, ...)
{
    va_list ap;

    va_start (ap, format);
    vsnprintf (n->err, n->errsize, format, ap);
    va_end (ap);
    return -1;
}

static const struct nl_type *
nl_type_of (const struct nl *n)
{
    const char *t = nm_text (n->c, "connection", "type");
    const struct nm_section *s = t ? nm_section_named (t) : NULL;

    for (size_t i = 0; s && i < NL_TYPES; i++) if (!strcmp (nl_types[i].name, s->name)) return &nl_types[i];
    return NULL;
}

/* Whether a connection like this may have a setting. */
static int
nl_allows (const struct nl *n, const char *section)
{
    const struct nl_type *t = nl_type_of (n);
    const char *port = nm_text (n->c, "connection", "port-type");

    if (!strcmp (section, "connection") || (t && (!strcmp (section, t->name) || nm_word_in (t->with, section)))) return 1;
    if (port) for (size_t i = 0; i < sizeof nl_ports / sizeof nl_ports[0]; i++) if (!strcmp (port, nl_ports[i][0]))
        return nm_word_in (nl_ports[i][1], section) || (t && !strcmp (t->name, "ovs-interface") && nm_word_in ("ipv4,ipv6", section));
    return nm_word_in (NL_ALL, section);
}

/* 2 for the same word, 1 for the beginning of it. */
static int
nl_begins (const char *name, const char *word)
{
    if (!name || strncasecmp (name, word, strlen (word))) return 0;
    return name[strlen (word)] ? 1 : 2;
}

static const struct nl_type *
nl_find_type (struct nl *n, const char *word)
{
    const struct nl_type *found = NULL;
    int many = 0;

    for (size_t i = 0; *word && i < NL_TYPES; i++) {
        const struct nl_type *t = &nl_types[i];
        int a = t->port ? 0 : nl_begins (t->name, word), b = nl_begins (t->also, word);
        if (a == 2 || b == 2) return t;
        if (a || b) { many += found != NULL; found = t; }
    }
    if (!found) nl_no (n, "'%s' is no type of a connection", word);
    else if (many) nl_no (n, "'%s' is the beginning of more than one type", word);
    return many ? NULL : found;
}

static const struct nm_section *
nl_find_section (struct nl *n, const char *word)
{
    const struct nm_section *s, *found = NULL;
    int many = 0;

    for (size_t i = 0; *word && (s = nm_section_at (i)); i++) {
        int a, b;
        if (!nl_allows (n, s->name)) continue;
        a = nl_begins (s->name, word); b = nl_begins (s->alias, word);
        if (a == 2 || b == 2) return s;
        if (a || b) { many += found != NULL; found = s; }
    }
    if (many) nl_no (n, "'%s' is the beginning of more than one setting", word);
    else if (!found) nl_no (n, "'%s' is no setting of this connection", word);
    return many ? NULL : found;
}

static const struct nm_prop *
nl_find_prop (struct nl *n, const struct nm_section *s, const char *word)
{
    const struct nm_prop *found = NULL;
    int many = 0;

    for (int i = 0; *word && i < s->count; i++) {
        int is = s->prop[i].flags & NM_HIDDEN ? 0 : nl_begins (s->prop[i].name, word);
        if (is == 2) return &s->prop[i];
        if (is) { many += found != NULL; found = &s->prop[i]; }
    }
    if (many) nl_no (n, "'%s' is the beginning of more than one property of %s", word, s->name);
    else if (!found) nl_no (n, "%s has no property '%s'", s->name, word);
    return many ? NULL : found;
}

/* The usual name for a device that has to be made. */
static void
nl_usual_device (struct nl *n)
{
    const char *t = nm_text (n->c, "connection", "type");
    char name[32];

    if (!t || !nm_word_in ("bond,bridge,team", t) || nm_text (n->c, "connection", "interface-name")) return;
    snprintf (name, sizeof name, "nm-%s", t);
    for (int i = 1; n->known && n->known->taken (n->known->data, name, 1); i++) snprintf (name, sizeof name, "nm-%s%d", t, i);
    nm_put (n->c, "connection", "interface-name", name);
}

static void
nl_section (struct nl *n, const char *name)
{
    const struct nm_section *s = nm_section_named (name);
    struct nm_setting *there = nm_setting_get (n->c, name);

    if (!there || !there->n) nm_setting_begin (n->c, s);
    if (!strcmp (name, "bond") && !nm_value_get (n->c, name, "options")) {
        char none[1] = "";
        nm_prop_change (n->c, s, nm_prop_named (s, "options"), '=', "mode=balance-rr", NULL, none, sizeof none);
    }
}

static void
nl_port_section (struct nl *n)
{
    static const char *const own[][2] = { { "bond", "bond-port" }, { "bridge", "bridge-port" }, { "team", "team-port" }, { "ovs-port", "ovs-interface" }, { "ovs-bridge", "ovs-port" } };
    const char *port = nm_text (n->c, "connection", "port-type");

    for (int i = 0; port && i < 5; i++) if (!strcmp (port, own[i][0])) nm_setting_add (n->c, nm_section_named (own[i][1]));
}

static int
nl_set_type (struct nl *n, const char *word)
{
    const struct nl_type *t = nl_find_type (n, word);

    if (!t) return -1;
    if (n->completing) {
        const char *old = nm_text (n->c, "connection", "type");
        if (old && strcmp (old, t->name)) return -1;
        if (!strcmp (t->name, "pppoe")) nm_setting_add (n->c, nm_section_named ("802-3-ethernet"));
    }
    n->typed = 1;
    n->asked[t - nl_types] = 1;
    nm_put (n->c, "connection", "type", t->name);
    nl_section (n, t->name);
    if (t->port) { nm_put (n->c, "connection", "port-type", t->port); nl_port_section (n); }
    if (n->adding) nl_usual_device (n);
    return 0;
}

/* connection.type takes the full names only. */
static int
nl_full_type (struct nl *n, const char *value)
{
    struct nm_setting *wired;
    size_t i;

    for (i = 0; i < NL_TYPES && (nl_types[i].port || strcmp (nl_types[i].name, value)); i++) ;
    if (i < NL_TYPES) return nl_set_type (n, value);
    if (*value && (n->adding || n->completing)) return nl_no (n, "'%s' is no type of a connection", value);
    n->typed = 1;
    /* the setting that came with these does not count when the type is looked for */
    if (!*value && (wired = nm_setting_get (n->c, "802-3-ethernet")) && !wired->n && (nm_setting_get (n->c, "bridge") || nm_setting_get (n->c, "vlan"))) nm_setting_remove (n->c, "802-3-ethernet");
    if (*value) nm_put (n->c, "connection", "type", value);
    else nm_value_clear (nm_setting_get (n->c, "connection"), nm_prop_named (nm_section_named ("connection"), "type"));
    return 0;
}

static int
nl_bluetooth (struct nl *n, const char *value)
{
    int dun = !strncmp (value, "dun", 3);
    const struct nm_section *s = nm_section_named ("bluetooth");

    if (!nm_word_in ("panu,nap,dun,dun-gsm,dun-cdma", value) && *value) return nl_no (n, "'%s' is not panu, nap, dun-gsm (or dun) or dun-cdma", value);
    if (!*value) { nm_value_clear (nm_setting_add (n->c, s), nm_prop_named (s, "type")); return 0; }
    nm_put (n->c, "bluetooth", "type", dun ? "dun" : value);
    if (!strcmp (value, "dun-cdma")) { nm_setting_remove (n->c, "gsm"); nm_setting_add (n->c, nm_section_named ("cdma")); }
    else if (dun) { nm_setting_remove (n->c, "cdma"); nl_section (n, "gsm"); }
    return 0;
}

/* The controller is named by what the profile has: ifname/, id/ or uuid/. */
static int
nl_controller (struct nl *n, char op, const char *value)
{
    static const char *const by[] = { "ifname", "id", "uuid" };
    const struct nm_section *s = nm_section_named ("connection");
    const char *how = NULL, *port = nm_text (n->c, "connection", "port-type");
    char uuid[37], type[32];
    int found = 0;

    for (int i = 0; i < 3 && !how; i++) if (!strncmp (value, by[i], strlen (by[i])) && value[strlen (by[i])] == '/') { how = by[i]; value += strlen (how) + 1; }
    if (!*value && !n->completing) return nl_no (n, "a controller has to be named");
    if (n->known && *value) found = n->known->controller (n->known->data, how, value, port, uuid, type);
    if (!found && n->say) nm_buf_printf (n->say, "Warning: controller='%s' doesn't refer to any existing profile.\n", value);
    if (nm_prop_change (n->c, s, nm_prop_named (s, "controller"), op, found == 2 ? uuid : value, n->say, n->err, n->errsize)) return -1;
    if (!found || port) return 0;
    if (nm_prop_change (n->c, s, nm_prop_named (s, "port-type"), '=', type, n->say, n->err, n->errsize)) return -1;
    if (n->adding || n->completing) nl_port_section (n);
    return 0;
}

/* When completing a line, only the presence of settings and the simple
   values that decide which settings are allowed matter. Do not interpret
   input that can name a file, carry credentials or run a secondary parser. */
static int
nl_apply (struct nl *n, const struct nm_section *s, const struct nm_prop *p, char op, const char *value)
{
    if (n->completing && ((p->flags & NM_SECRET) || p->kind == NM_CERT || nm_word_in ("pac-script,config", p->name))) {
        nm_setting_add (n->c, s);
        return 0;
    }
    return nm_prop_change (n->c, s, p, op, value, n->say, n->err, n->errsize);
}

/* A short word. */
static int
nl_word (struct nl *n, const char *word, char op, const char *value)
{
    const struct nl_short *w = NULL;
    const struct nm_section *s;
    const char *port = nm_text (n->c, "connection", "port-type");
    char option[512];

    for (size_t i = 0; i < NL_SHORTS; i++) {
        if (strcmp (nl_shorts[i].word, word)) continue;
        /* a port also has the words of what it is a port of */
        if (!nl_allows (n, nl_shorts[i].section) && !(port && nm_word_in ("bridge,team", port) && !strcmp (port, nl_shorts[i].section))) continue;
        if (w) return nl_no (n, "'%s' can be %s.%s or %s.%s", word, w->section, w->word, nl_shorts[i].section, word);
        w = &nl_shorts[i];
    }
    if (!w) return nl_no (n, "'%s' is no SETTING.PROPERTY", word);
    n->given[w - nl_shorts] = 1;
    s = nm_section_named (w->section);
    if (!value) return nl_no (n, "'%s' has no value", word);
    if (!strcmp (word, "type")) return nl_set_type (n, value);
    if (!strcmp (word, "bt-type")) return nl_bluetooth (n, value);
    if (!strcmp (w->prop, "controller")) return nl_controller (n, op, value);
    if (!strcmp (word, "ifname") && !strcmp (value, "*")) value = "";
    if (!strcmp (word, "ip4") || !strcmp (word, "ip6")) { n->address[word[2] == '6'] |= *value != 0; if (op == '=') op = '+'; }
    if (w->option) {
        snprintf (option, sizeof option, "%s=%s", w->option, value);
        value = option;
        if (op == '=') op = '+';
    }
    if (nl_apply (n, s, nm_prop_named (s, w->prop), op, value)) return -1;
    if ((n->adding || n->completing) && !strcmp (w->prop, "port-type")) nl_port_section (n);
    return 0;
}

/* The VPNs of connection.secondaries can have their names: puts the UUIDs into TO. */
static int
nl_secondaries (struct nl *n, char op, const char *value, struct nm_buf *to)
{
    for (const char *p = value; *p; ) {
        char name[256], uuid[37];
        size_t k;
        int is;
        p += strspn (p, " \t,");
        if (!(k = strcspn (p, ","))) break;
        snprintf (name, sizeof name, "%.*s", (int) (k < 250 ? k : 250), p);
        p += k;
        for (k = strlen (name); k && (name[k - 1] == ' ' || name[k - 1] == '\t'); ) name[--k] = 0;
        is = n->known->vpn (n->known->data, name, uuid);
        if (op != '-') {
            if (is == 2) return nl_no (n, "'%s' is no VPN", name);
            if (!is && !nm_is_uuid (name)) return nl_no (n, "there is no connection '%s'", name);
            if (!is && n->say) nm_buf_printf (n->say, "Warning: %s is not an UUID of any existing connection profile\n", name);
        }
        if (!is && !nm_is_uuid (name)) continue;
        if (to->s && strstr (to->s, is ? uuid : name)) continue;
        nm_buf_printf (to, "%s%s", to->n ? "," : "", is ? uuid : name);
    }
    return 0;
}

static int
nl_change (struct nl *n, const char *name, const char *value)
{
    const char *dot;
    char op = '=', first[64];
    const struct nm_section *s;
    const struct nm_prop *p;

    if (*name == '+' || *name == '-') op = *name++;
    if (!(dot = strchr (name, '.'))) return nl_word (n, name, op, value);
    snprintf (first, sizeof first, "%.*s", dot - name < 60 ? (int) (dot - name) : 60, name);
    if (!(s = nl_find_section (n, first)) || !(p = nl_find_prop (n, s, dot + 1))) return -1;
    if (!value) return nl_no (n, "'%s' has no value", name);
    for (size_t i = 0; i < NL_SHORTS; i++) if (!strcmp (nl_shorts[i].section, s->name) && !strcmp (nl_shorts[i].prop, p->name)) n->given[i] = 1;
    if (!strcmp (p->name, "method") && (!strcmp (s->name, "ipv4") || !strcmp (s->name, "ipv6"))) n->method[s->name[3] == '6'] = 1;
    if (!strcmp (s->name, "connection") && !strcmp (p->name, "type") && op != '-') return nl_full_type (n, value);
    if (n->known && *value && !strcmp (p->name, "secondaries")) {
        struct nm_buf uuids = { 0 };
        int bad = nl_secondaries (n, op, value, &uuids) || (uuids.n && nm_prop_change (n->c, s, p, op, uuids.s, n->say, n->err, n->errsize));
        free (uuids.s);
        return bad ? -1 : 0;
    }
    if (nl_apply (n, s, p, op, value)) return -1;
    if ((n->adding || n->completing) && !strcmp (s->name, "connection") && nm_word_in ("port-type,slave-type", p->name)) nl_port_section (n);
    return 0;
}

static int
nl_remove (struct nl *n, const char *word)
{
    const struct nm_section *s;
    const struct nl_type *t = nl_type_of (n);
    const char *port = nm_text (n->c, "connection", "port-type");

    if (!word) return nl_no (n, "which setting to remove is not given");
    if (!(s = nl_find_section (n, word))) return -1;
    if (!strcmp (s->name, "connection") || (t && !strcmp (s->name, t->name)) || (t && !strcmp (t->name, "pppoe") && !strcmp (s->name, "802-3-ethernet"))
        || (port && !strncmp (s->name, port, strlen (port)) && !strcmp (s->name + strlen (port), "-port")))
        return nl_no (n, "this connection cannot be without the setting %s", s->name);
    nm_setting_remove (n->c, s->name);
    return 0;
}

/* An address in a short word makes the method of a new section manual. */
static void
nl_methods (struct nl *n)
{
    for (int i = 0; i < 2; i++) if (n->address[i] && !n->method[i] && !n->c->had_ip[i]) nm_put (n->c, i ? "ipv6" : "ipv4", "method", "manual");
}

int
nm_line_modify (struct nm_conn *c, char **word, struct nm_known *known, struct nm_buf *say, char *err, size_t errsize)
{
    struct nl n = { .c = c, .known = known, .say = say, .err = err, .errsize = errsize };

    static const char *const fixed[] = { "type", "uuid" };
    char had[2][64];

    for (int i = 0; i < 2; i++) snprintf (had[i], sizeof had[i], "%s", nm_text (c, "connection", fixed[i]) ? nm_text (c, "connection", fixed[i]) : "");
    while (*word) {
        if (!strcmp (*word, "remove")) {
            if (nl_remove (&n, word[1])) return -1;
        } else if (nl_change (&n, word[0], word[1])) return -1;
        /* a service keeps these as they are */
        for (int i = 0; known && i < 2; i++) {
            const char *now = nm_text (c, "connection", fixed[i]);
            if (strcmp (now ? now : "", had[i])) return nl_no (&n, "the %s of a connection cannot be changed", fixed[i]);
        }
        word += 2;
    }
    nl_methods (&n);
    return 0;
}

#include "nm-add.h"

int
nm_line_add (struct nm_conn *c, char **word, struct nm_known *known, struct nm_buf *say, char *err, size_t errsize)
{
    struct nl n = { .c = c, .known = known, .say = say, .err = err, .errsize = errsize, .adding = 1 };
    const struct nl_type *t;
    const char *id, *device, *port;
    char text[256], base[256];
    int ended = 0, save = 1;

    c->checked = 1;
    while (*word) {
        if (!strcmp (*word, "--") && !ended) { ended = 1; word++; continue; }
        if (!strcmp (*word, "save") && !ended) {
            if (!word[1]) return nl_no (&n, "'save' has no value");
            if (nm_yes_no (word[1], &save)) return nl_no (&n, "save: '%s' is neither yes nor no", word[1]);
        } else if (nl_change (&n, word[0], word[1])) return -1;
        word += 2;
    }
    int typed = n.typed, ask = known && known->question, rc;
    if (ask) {
        if ((rc = nl_ask_required (&n))) return rc;
    } else {
        if (!typed) return nl_no (&n, "what 'type' of connection to add is not given");
        for (size_t i = 0; i < NL_SHORTS; i++)
            for (size_t k = 0; nl_shorts[i].need && !n.given[i] && k < NL_TYPES; k++)
                if (n.asked[k] && !strcmp (nl_types[k].name, nl_shorts[i].section)) return nl_no (&n, "'%s' has to be given for this type", nl_shorts[i].word);
    }
    nl_usual_device (&n);
    nl_methods (&n);
    if ((t = nl_type_of (&n)) && (!(id = nm_text (c, "connection", "id")) || !*id)) {
        device = nm_text (c, "connection", "interface-name");
        if ((port = nm_text (c, "connection", "port-type"))) snprintf (text, sizeof text, "%.*s-slave", (int) (!strncmp (port, "ovs-", 4) ? 3 : strlen (port)), port);
        else snprintf (text, sizeof text, "%s", t->also ? t->also : t->name);
        if (device) { size_t have = strlen (text); snprintf (text + have, sizeof text - have, "-%s", device); }
        snprintf (base, sizeof base, "%s", text);
        for (int i = 1; known && known->taken (known->data, text, 0); i++) snprintf (text, sizeof text, "%.240s-%d", base, i);
        nm_put (c, "connection", "id", text);
    }
    if (known) known->save = save;
    if (!nm_text (c, "connection", "uuid")) { nm_new_uuid (text); nm_put (c, "connection", "uuid", text); }
    int normalized = 0;
    if (ask && (rc = nl_ask_optional (&n, typed, &normalized))) return rc;
    if (known && !nl_normalize (c) && !normalized)
        nm_value_clear (nm_setting_get (c, "connection"), nm_prop_named (nm_section_named ("connection"), "uuid"));
    return 0;
}

/* Completion uses the public spelling of the two DHCP switches. */
const char *
nm_complete_prop (const struct nm_prop *p)
{
    if (p->flags & NM_HIDDEN) return NULL;
    if (!strcmp (p->name, "dhcp-send-hostname-deprecated")) return "dhcp-send-hostname";
    if (!strcmp (p->name, "dhcp-send-hostname")) return "dhcp-send-hostname-v2";
    return p->name;
}

static void
nl_offer (struct nm_buf *out, const char *prefix, const char *name)
{
    if (name && !strncmp (name, prefix, strlen (prefix))) nm_buf_printf (out, "%s\n", name);
}

static void
nl_choices (struct nm_buf *out, const char *prefix, const char *names)
{
    const char *after;
    for (; names && *names; names = after ? after + 1 : NULL) {
        size_t len = strcspn (names, ",=");
        if (len >= strlen (prefix) && !strncmp (names, prefix, strlen (prefix)))
            nm_buf_printf (out, "%.*s\n", (int) len, names);
        after = strchr (names, ',');
    }
}

static int
nl_alphabetical (const void *a, const void *b)
{
    const struct nm_section *const *s = a, *const *t = b;
    return strcmp ((*s)->name, (*t)->name);
}

/* Short words are offered only for settings already in the profile.
   Within one setting their order follows the corresponding properties. */
static void
nl_short_names (const struct nm_conn *c, const char *prefix, struct nm_buf *out)
{
    const struct nm_section **order = calloc (c->n, sizeof *order);
    if (!order) abort ();
    for (size_t i = 0; i < c->n; i++) order[i] = c->setting[i].section;
    qsort (order, c->n, sizeof *order, nl_alphabetical);
    for (size_t i = 0; i < c->n; i++) {
        const struct nm_section *s = order[i];
        if (!strcmp (s->name, "bond-port")) nl_choices (out, prefix, "queue-id,prio");
        for (int j = 0; j < s->count; j++) {
            const char *name = s->prop[j].name;
            for (size_t k = 0; k < NL_SHORTS; k++) {
                const struct nl_short *w = &nl_shorts[k];
                if (strcmp (s->name, w->section) || strcmp (name, w->prop)) continue;
                nl_offer (out, prefix, w->word);
            }
        }
    }
    free (order);
}

static void
nl_keys (struct nm_buf *out, const struct nm_section *s, const char *sign,
         const char *spelling, const char *part)
{
    for (int j = 0; j < s->count; j++) {
        const char *prop = nm_complete_prop (&s->prop[j]);
        if (!prop || strncmp (prop, part, strlen (part))) continue;
        if (!spelling && s->alias) nm_buf_printf (out, "%s%s.%s\n", sign, s->alias, prop);
        nm_buf_printf (out, "%s%s.%s\n", sign, spelling ? spelling : s->name, prop);
    }
}

static void
nl_key_list (struct nm_buf *out, const char *sections, const char *sign, const char *part)
{
    char *list = strdup (sections), *save;
    if (!list) abort ();
    for (char *name = strtok_r (list, ",", &save); name; name = strtok_r (NULL, ",", &save)) {
        const struct nm_section *s = nm_section_named (name);
        if (s && (!strncmp (s->name, part, strlen (part)) || (s->alias && !strncmp (s->alias, part, strlen (part)))))
            nl_keys (out, s, sign, NULL, "");
    }
    free (list);
}

static void
nl_key_names (struct nl *n, const char *word, struct nm_buf *out)
{
    const struct nl_type *t = nl_type_of (n);
    const char *port = nm_text (n->c, "connection", "port-type");
    const char *sign = *word == '+' ? "+" : *word == '-' ? "-" : "";
    const char *prefix = word + strlen (sign), *dot = strchr (prefix, '.');
    char *section = dot ? strndup (prefix, (size_t) (dot - prefix)) : NULL;
    if (dot && !section) abort ();
    if (!n->adding && strcmp (prefix, "remove")) nl_offer (out, prefix, "remove");
    if (dot) {
        const struct nm_section *s = nl_find_section (n, section);
        if (s) nl_keys (out, s, sign, section, dot + 1);
    } else {
        const char *extra = NL_ALL;
        nl_key_list (out, "connection", sign, prefix);
        if (t) {
            nl_key_list (out, t->name, sign, prefix);
            nl_key_list (out, t->with, sign, prefix);
        }
        for (size_t i = 0; port && i < sizeof nl_ports / sizeof *nl_ports; i++)
            if (!strcmp (port, nl_ports[i][0])) extra = nl_ports[i][1];
        nl_key_list (out, extra, sign, prefix);
    }
    if (!*sign) nl_short_names (n->c, section ? section : prefix, out);
    free (section);
}

/* Only public choices, never a value from the profile. Dynamic candidates
   come from the caller, which can see the service, when it is online. */
static enum nm_hint
nl_values (const struct nm_section *s, const struct nm_prop *p, const char *prefix, struct nm_buf *out)
{
    const char *name = p->name, *choices = p->names;
    if (!strcmp (s->name, "connection")) {
        if (!strcmp (name, "type")) {
            for (size_t i = 0; i < NL_TYPES; i++) {
                nl_offer (out, prefix, nl_types[i].also);
                if (!nl_types[i].port) nl_offer (out, prefix, nl_types[i].name);
            }
            return NM_HINT_DONE;
        }
        if (!strcmp (name, "interface-name")) return NM_HINT_DEVICE;
        if (nm_word_in ("master,controller", name)) return NM_HINT_CONTROLLER;
        if (!strcmp (name, "slave-type")) choices = nm_prop_named (s, "port-type")->names;
        if (!strcmp (name, "autoconnect-slaves")) choices = "default,no,yes";
        if (!strcmp (name, "metered")) return NM_HINT_DONE;
    }
    if (!strcmp (name, "parent") && nm_word_in ("ip-tunnel,ipvlan,macvlan,vlan,vxlan", s->name))
        return NM_HINT_DEVICE;
    if (!strcmp (s->name, "vpn") && !strcmp (name, "service-type")) return NM_HINT_VPN;
    if (!strcmp (s->name, "bond") && !strcmp (name, "options")) {
        const char *option;
        for (size_t i = 0; (option = nm_bond_at (i, NULL)); i++) nl_offer (out, prefix, option);
        return NM_HINT_DONE;
    }
    if (!strcmp (name, "s390-options")) choices = nm_s390_options;
    if (p->kind == NM_BOOL || p->kind == NM_TBOOL) choices = *prefix ? "yes,no,true,false,on,off,1,0" : "yes,no";
    if (p->kind == NM_TERN) choices = "true,false,default";
    if (p->kind == NM_ONOFF) choices = !strncmp (name, "feature-", 8) ? "on,off,ignore" : NULL;
    if (p->kind == NM_FLAGS && nm_word_in ("vlan,dcb,ethtool", s->name)) choices = NULL;
    nl_choices (out, prefix, choices);
    if (nm_word_in ("dhcp-send-hostname,ip-ping-addresses-require-all", name)) nl_choices (out, prefix, "no,yes");
    if (nm_word_in ("mptcp-flags,ip6-privacy", name)) nl_offer (out, prefix, "default");
    if (!strcmp (name, "wake-on-lan")) nl_choices (out, prefix, "none,disable,disabled");
    if (!strcmp (name, "wake-on-wlan")) nl_offer (out, prefix, "disabled");
    if (!strcmp (name, "lldp")) nl_offer (out, prefix, "enable");
    if (!strcmp (name, "parity")) nl_choices (out, prefix, "E,e,O,o,N,n");
    return NM_HINT_DONE;
}

static enum nm_hint
nl_value_names (struct nl *n, const char *key, const char *prefix, struct nm_buf *out)
{
    if (*key == '+' || *key == '-') key++;
    const char *dot = strchr (key, '.');
    if (!n->adding && !strcmp (key, "remove")) {
        for (size_t i = 0; i < n->c->n; i++) {
            const struct nm_section *s = n->c->setting[i].section;
            nl_offer (out, "", s->name);
            nl_offer (out, "", s->alias);
        }
    } else if (dot) {
        char *sec = strndup (key, (size_t) (dot - key));
        if (!sec) abort ();
        const struct nm_section *s = nm_section_named (sec);
        int match = s && !strcmp (sec, s->name) && nl_allows (n, sec);
        free (sec);
        if (match) for (int i = 0; i < s->count; i++) {
            const char *prop = nm_complete_prop (&s->prop[i]);
            if (prop && !strcmp (prop, dot + 1)) return nl_values (s, &s->prop[i], prefix, out);
        }
    } else {
        for (size_t i = 0; i < NL_SHORTS; i++) {
            const struct nl_short *w = &nl_shorts[i];
            if (strcmp (w->word, key) || !nl_allows (n, w->section)) continue;
            const struct nm_section *s = nm_section_named (w->section);
            if (w->option && !strcmp (w->word, "mode")) {
                const char *modes;
                if (nm_bond_at (0, &modes)) nl_choices (out, prefix, modes);
                break;
            }
            if (*prefix && !strcmp (w->prop, "controller")) nl_controller (n, '=', prefix);
            return nl_values (s, nm_prop_named (s, w->prop), prefix, out);
        }
    }
    return NM_HINT_DONE;
}

/* Build a private outline of the connection, applying complete pairs only.
   Never alter a cached profile, read a key file or normalize a connection. */
enum nm_hint
nm_line_complete (const struct nm_conn *old, int adding, struct nm_known *known,
                  char **word, char **last, struct nm_buf *out)
{
    struct nm_conn *c = nm_conn_new ();
    char err[160];
    struct nl n = { .c = c, .adding = adding, .completing = 1, .err = err, .errsize = sizeof err,
                    .known = known, .say = out };
    enum nm_hint result = NM_HINT_DONE;
    int ended = 0, save;

    nm_setting_add (c, nm_section_named ("connection"));
    if (old) {
        static const char *const names[] = { "type", "port-type" };
        for (size_t i = 0; i < old->n; i++) nm_setting_add (c, old->setting[i].section);
        for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
            const char *value = nm_text (old, "connection", names[i]);
            if (value) nm_put (c, "connection", names[i], value);
        }
    }
    while (word < last) {
        if (adding && !ended && !strcmp (*word, "--")) { ended = 1; word++; continue; }
        if (word + 1 == last) {
            result = nl_value_names (&n, *word, *last, out);
            goto done;
        }
        if (adding && !ended && !strcmp (*word, "save")) {
            if (nm_yes_no (word[1], &save)) goto done;
        } else if (!adding && !strcmp (*word, "remove")) {
            if (nl_remove (&n, word[1])) goto done;
        } else if (nl_change (&n, word[0], word[1])) goto done;
        word += 2;
    }
    nl_key_names (&n, *last, out);
done:
    nm_conn_free (c);
    return result;
}
