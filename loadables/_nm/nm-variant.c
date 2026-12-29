/* SPDX-License-Identifier: MIT */
/* The typed values that D-Bus has for the text of the properties of a connection. */
#define _GNU_SOURCE
#include "nm-variant.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

int nm_team_open (struct nm_conn *c, const char *section);

/* On D-Bus some properties go by their old names, */
static const char *const nv_names[][2] = {
    { "controller", "master" }, { "port-type", "slave-type" }, { "autoconnect-ports", "autoconnect-slaves" }, { "mac-address-denylist", "mac-address-blacklist" },
    { "dhcp-send-hostname", "dhcp-send-hostname-v2" }, { "dhcp-send-hostname-deprecated", "dhcp-send-hostname" } };
/* The service writes the names and forms that older programs know. A program that talks to it
   writes the new ones, and for these both. */
static int nv_client;
/* and some have another type than their kind has otherwise. */
static const char *const nv_types[][2] = {
    { "ipv4.route-metric", "x" }, { "ipv6.route-metric", "x" }, { "link.", "x" }, { "802-1x.auth-timeout", "i" }, { "macsec.mode", "i" }, { "macsec.port", "i" },
    { "ipv4.shared-dhcp-lease-time", "i" }, { "ipv6.ra-timeout", "i" }, { "ipv6.dhcp-timeout", "i" }, { "ipv4.dhcp-timeout", "i" }, { "ipvlan.mode", "u" }, { "ip-tunnel.mode", "u" },
    { "ipv6.temp-valid-lifetime", "i" }, { "ipv6.temp-preferred-lifetime", "i" },
    { "serial.parity", "y" }, { "802-11-olpc-mesh.dhcp-anycast-address", "ay" }, { "bridge.group-address", "ay" }, { "bridge.mac-address", "ay" },
    { "wpan.mac-address", "s" }, { "infiniband.p-key", "i" } };

/* Our name for a property that D-Bus calls NAME. */
const char *
nv_name_from (const char *name)
{
    for (size_t i = 0; i < sizeof nv_names / sizeof *nv_names; i++) if (!strcmp (name, nv_names[i][1])) return nv_names[i][0];
    return name;
}

uint32_t
nv_ip4 (const char *s)
{
    uint32_t a = 0;
    if (inet_pton (AF_INET, s, &a) != 1) a = 0;
    return a;
}

void
nv_entry (struct nb_out *o, const char *key, const char *type)
{
    nb_align (o, 8);
    nb_text (o, key);
    nb_sig (o, type);
}

static void
nv_ip6 (struct nb_out *o, const char *s)
{
    unsigned char a[16] = { 0 };
    size_t k = nb_array (o, 'y');
    inet_pton (AF_INET6, s, a);
    for (int i = 0; i < 16; i++) nb_u8 (o, a[i]);
    nb_end (o, k);
}

/* TEXT between P and the next of STOPS; gives what follows. */
static const char *
nv_word (const char *p, const char *stops, char *to, size_t max)
{
    size_t n = strcspn (p, stops), k = n < max ? n : max - 1;
    memcpy (to, p, k);
    to[k] = 0;
    p += n;
    return *p ? p + 1 : p;
}

/* ADDRESS/PREFIX[,GATEWAY[,METRIC]]: the parts; the prefix a family has when none is given. */
struct nv_net { char address[64], via[64], metric[24]; unsigned prefix; };
static struct nv_net
nv_net (const char *text, int family)
{
    struct nv_net n;
    char word[80], *slash;
    text = nv_word (text, ",", word, sizeof word);
    slash = strchr (word, '/');
    n.prefix = slash ? atoi (slash + 1) : family == AF_INET ? 32 : 128;
    if (slash) *slash = 0;
    snprintf (n.address, sizeof n.address, "%.63s", word);
    text = nv_word (text, ",", n.via, sizeof n.via);
    nv_word (text, ",", n.metric, sizeof n.metric);
    if (!strcmp (n.via, "::") || !strcmp (n.via, "0.0.0.0")) *n.via = 0;
    return n;
}

static void
nv_addresses (const struct nm_conn *c, const char *setting, struct nb_out *o)
{
    int family = setting[3] == '4' ? AF_INET : AF_INET6;
    const struct nm_value *v = nm_value_get (c, setting, "addresses"), *r = nm_value_get (c, setting, "routes");
    const char *gateway = nm_text (c, setting, "gateway");
    size_t k = 0, e;

    if (!nv_client) { nv_entry (o, "addresses", family == AF_INET ? "aau" : "a(ayuay)"); k = nb_array (o, family == AF_INET ? 'a' : '('); }
    for (size_t i = 0; !nv_client && v && i < v->n; i++) {
        struct nv_net n = nv_net (v->item[i], family);
        if (family == AF_INET) {
            e = nb_array (o, 'u');
            nb_u32 (o, nv_ip4 (n.address)); nb_u32 (o, n.prefix); nb_u32 (o, i || !gateway ? 0 : nv_ip4 (gateway));
            nb_end (o, e);
        } else { nb_align (o, 8); nv_ip6 (o, n.address); nb_u32 (o, n.prefix); nv_ip6 (o, i || !gateway ? "::" : gateway); }
    }
    if (!nv_client) nb_end (o, k);
    nv_entry (o, "address-data", "aa{sv}");
    k = nb_array (o, 'a');
    for (size_t i = 0; v && i < v->n; i++) {
        struct nv_net n = nv_net (v->item[i], family);
        e = nb_array (o, '{');
        nv_entry (o, "address", "s"); nb_text (o, n.address);
        nv_entry (o, "prefix", "u"); nb_u32 (o, n.prefix);
        nb_end (o, e);
    }
    nb_end (o, k);
    if (!nv_client) { nv_entry (o, "routes", family == AF_INET ? "aau" : "a(ayuayu)"); k = nb_array (o, family == AF_INET ? 'a' : '('); }
    for (size_t i = 0; !nv_client && r && i < r->n; i++) {
        struct nv_net n = nv_net (r->item[i], family);
        uint32_t metric = *n.metric ? strtoul (n.metric, NULL, 10) : 0;
        if (family == AF_INET) {
            e = nb_array (o, 'u');
            nb_u32 (o, nv_ip4 (n.address)); nb_u32 (o, n.prefix); nb_u32 (o, nv_ip4 (n.via)); nb_u32 (o, metric);
            nb_end (o, e);
        } else { nb_align (o, 8); nv_ip6 (o, n.address); nb_u32 (o, n.prefix); nv_ip6 (o, *n.via ? n.via : "::"); nb_u32 (o, metric); }
    }
    if (!nv_client) nb_end (o, k);
    nv_entry (o, "route-data", "aa{sv}");
    k = nb_array (o, 'a');
    for (size_t i = 0; r && i < r->n; i++) {
        struct nv_net n = nv_net (r->item[i], family);
        char option[128], *value;
        e = nb_array (o, '{');
        nv_entry (o, "dest", "s"); nb_text (o, n.address);
        nv_entry (o, "prefix", "u"); nb_u32 (o, n.prefix);
        if (*n.via) { nv_entry (o, "next-hop", "s"); nb_text (o, n.via); }
        if (*n.metric) { nv_entry (o, "metric", "u"); nb_u32 (o, strtoul (n.metric, NULL, 10)); }
        for (const char *p = r->key[i]; p && *p; ) {
            p = nv_word (p, ",", option, sizeof option);
            if (!(value = strchr (option, '='))) continue;
            *value++ = 0;
            if (!strcmp (value, "true") || !strcmp (value, "false")) { nv_entry (o, option, "b"); nb_u32 (o, *value == 't'); }
            else if (!strcmp (option, "tos") || !strcmp (option, "scope")) { nv_entry (o, option, "y"); nb_u8 (o, atoi (value)); }
            else if (!strcmp (option, "from") || !strcmp (option, "src") || !strcmp (option, "type")) { nv_entry (o, option, "s"); nb_text (o, value); }
            else { nv_entry (o, option, "u"); nb_u32 (o, strtoul (value, NULL, 0)); }
        }
        nb_end (o, e);
    }
    nb_end (o, k);
}

/* A routing rule, in the words that `ip rule` has. */
static void
nv_rule (struct nb_out *o, const char *text, int family)
{
    static const struct { const char *word, *key, *end, *type; } words[] = {
        { "priority", "priority", NULL, "u" }, { "tos", "tos", NULL, "y" }, { "iif", "iifname", NULL, "s" }, { "oif", "oifname", NULL, "s" }, { "table", "table", NULL, "u" },
        { "ipproto", "ipproto", NULL, "y" }, { "sport", "sport-start", "sport-end", "q" }, { "dport", "dport-start", "dport-end", "q" }, { "fwmark", "fwmark", "fwmask", "u" },
        { "suppress_prefixlength", "suppress-prefixlength", NULL, "i" }, { "uidrange", "uid-range-start", "uid-range-end", "u" }, { "from", "from", "from-len", "s" }, { "to", "to", "to-len", "s" } };
    char word[80], value[96];
    size_t e = nb_array (o, '{');

    nv_entry (o, "family", "i"); nb_u32 (o, family);
    while (*text) {
        text = nv_word (text, " ", word, sizeof word);
        if (!strcmp (word, "blackhole") || !strcmp (word, "unreachable") || !strcmp (word, "prohibit")) { nv_entry (o, "action", "y"); nb_u8 (o, *word == 'b' ? 6 : *word == 'u' ? 7 : 8); continue; }
        if (!strcmp (word, "not")) { nv_entry (o, "invert", "b"); nb_u32 (o, 1); continue; }
        for (size_t i = 0; i < sizeof words / sizeof *words; i++) {
            unsigned long first, last;
            char *end;
            if (strcmp (word, words[i].word)) continue;
            text = nv_word (text, " ", value, sizeof value);
            if (words[i].type[0] == 's') {
                end = words[i].end ? strchr (value, '/') : NULL;
                last = end ? strtoul (end + 1, NULL, 10) : family == AF_INET ? 32 : 128;
                if (end) *end = 0;
                if (words[i].end && !last) break;                              /* everything: nothing to say */
                nv_entry (o, words[i].key, "s"); nb_text (o, value);
                if (words[i].end) { nv_entry (o, words[i].end, "y"); nb_u8 (o, last); }
                break;
            }
            first = strtoul (value, &end, 0);
            last = *end ? strtoul (end + 1, NULL, 0) : words[i].word[0] == 'f' ? 0xffffffff : first;
            for (int k = 0; k < (words[i].end ? 2 : 1); k++) {
                nv_entry (o, k ? words[i].end : words[i].key, words[i].type);
                if (*words[i].type == 'y') nb_u8 (o, first); else if (*words[i].type == 'q') nb_u16 (o, k ? last : first); else nb_u32 (o, k ? last : first);
            }
            break;
        }
    }
    nb_end (o, e);
}

/* "3-5 pvid untagged" and "10-20". */
static void
nv_range (struct nb_out *o, const char *text, int vlan)
{
    char *end;
    unsigned long first = strtoul (text, &end, 10), last = *end == '-' ? strtoul (end + 1, NULL, 10) : first;
    size_t e = nb_array (o, '{');
    if (vlan) {
        nv_entry (o, "vid-start", "q"); nb_u16 (o, first); nv_entry (o, "vid-end", "q"); nb_u16 (o, last);
        nv_entry (o, "pvid", "b"); nb_u32 (o, strstr (text, "pvid") != NULL); nv_entry (o, "untagged", "b"); nb_u32 (o, strstr (text, "untagged") != NULL);
    } else { nv_entry (o, "start", "t"); nb_u64 (o, first); nv_entry (o, "end", "t"); nb_u64 (o, last); }
    nb_end (o, e);
}

/* "name=ethtool delay-up=5": what watches the link of a team. */
static void
nv_watcher (struct nb_out *o, const char *text)
{
    char word[256], *value;
    size_t e = nb_array (o, '{');
    while (*text) {
        text = nv_word (text, " ", word, sizeof word);
        if (!(value = strchr (word, '='))) continue;
        *value++ = 0;
        if (!strcmp (value, "true") || !strcmp (value, "false")) { nv_entry (o, word, "b"); nb_u32 (o, *value == 't'); }
        else if (!strcmp (word, "name") || strstr (word, "host")) { nv_entry (o, word, "s"); nb_text (o, value); }
        else { nv_entry (o, word, "i"); nb_u32 (o, strtol (value, NULL, 10)); }
    }
    nb_end (o, e);
}

static uint32_t
nv_handle (const char *s)
{
    char *end;
    unsigned long major = strtoul (s, &end, 16), minor = *end == ':' ? strtoul (end + 1, NULL, 16) : 0;
    return !strcmp (s, "root") ? 0xffffffff : !strcmp (s, "ingress") || !strcmp (s, "clsact") ? 0xfffffff1 : major << 16 | minor;
}

/* Queueing disciplines and filters: KEY is where, TEXT "handle 1: sfq quantum 5". */
static void
nv_tc (struct nb_out *o, const char *where, const char *text, int filter)
{
    char word[256], value[256];
    uint32_t handle = 0;
    size_t e = nb_array (o, '{'), a;

    text = nv_word (text, " ", word, sizeof word);
    if (!strcmp (word, "handle")) { text = nv_word (text, " ", word, sizeof word); handle = nv_handle (word); text = nv_word (text, " ", word, sizeof word); }
    if (!filter && (!strcmp (word, "ingress") || !strcmp (word, "clsact")) && !handle) handle = 0xffff0000;
    nv_entry (o, "kind", "s"); nb_text (o, word);
    nv_entry (o, "handle", "u"); nb_u32 (o, handle);
    nv_entry (o, "parent", "u"); nb_u32 (o, nv_handle (where));
    while (*text) {
        text = nv_word (text, " ", word, sizeof word);
        if (filter && !strcmp (word, "action")) {
            nv_entry (o, "action", "a{sv}");
            a = nb_array (o, '{');
            text = nv_word (text, " ", word, sizeof word);
            nv_entry (o, "kind", "s"); nb_text (o, word);
            if (!strcmp (word, "simple") && *text) {
                text = nv_word (text, " ", word, sizeof word);
                nv_entry (o, "sdata", "ay");
                { size_t k = nb_array (o, 'y'); for (const char *p = text; *p; p++) nb_u8 (o, *p); nb_u8 (o, 0); nb_end (o, k); }
                text = "";
            } else if (!strcmp (word, "mirred"))
                while (*text) {
                    text = nv_word (text, " ", word, sizeof word);
                    if (!strcmp (word, "dev")) { text = nv_word (text, " ", value, sizeof value); nv_entry (o, "dev", "s"); nb_text (o, value); }
                    else { nv_entry (o, word, "b"); nb_u32 (o, 1); }
                }
            nb_end (o, a);
            break;
        }
        if (!isdigit ((unsigned char) *text)) { nv_entry (o, word, "b"); nb_u32 (o, 1); continue; }
        text = nv_word (text, " ", value, sizeof value);
        nv_entry (o, word, "u"); nb_u32 (o, strtoul (value, NULL, 0));
    }
    nb_end (o, e);
}

/* A virtual function: KEY its number, TEXT "mac=... vlans=1.2.q trust=true". */
static void
nv_function (struct nb_out *o, const char *key, const char *text)
{
    char word[1024], *value;
    size_t e = nb_array (o, '{');
    nv_entry (o, "index", "u"); nb_u32 (o, strtoul (key, NULL, 10));
    while (*text) {
        text = nv_word (text, " ", word, sizeof word);
        if (!(value = strchr (word, '='))) continue;
        *value++ = 0;
        if (!strcmp (word, "vlans")) {
            size_t k;
            nv_entry (o, "vlans", "aa{sv}");
            k = nb_array (o, 'a');
            for (const char *p = value; *p; ) {
                char one[64], *dot, *at;
                size_t x = nb_array (o, '{');
                p = nv_word (p, ";", one, sizeof one);
                nv_entry (o, "id", "u"); nb_u32 (o, strtoul (one, &at, 10));
                nv_entry (o, "qos", "u"); nb_u32 (o, *at == '.' ? strtoul (at + 1, &at, 10) : 0);
                dot = *at == '.' ? at + 1 : NULL;
                nv_entry (o, "protocol", "s"); nb_text (o, dot && !strcmp (dot, "ad") ? "802.1ad" : "802.1Q");
                nb_end (o, x);
            }
            nb_end (o, k);
        } else if (!strcmp (value, "true") || !strcmp (value, "false")) { nv_entry (o, word, "b"); nb_u32 (o, *value == 't'); }
        else if (!strcmp (word, "mac")) { nv_entry (o, word, "s"); nb_text (o, value); }
        else { nv_entry (o, word, "u"); nb_u32 (o, strtoul (value, NULL, 10)); }
    }
    nb_end (o, e);
}

static void
nv_peers (const struct nm_conn *c, int open, int secret, struct nb_out *o)
{
    size_t k, e, w;
    nv_entry (o, "peers", "aa{sv}");
    k = nb_array (o, 'a');
    for (size_t i = 0; i < c->npeers; i++) {
        const struct nm_peer *p = &c->peer[i];
        e = nb_array (o, '{');
        nv_entry (o, "public-key", "s"); nb_text (o, p->key);
        if (open && p->endpoint) { nv_entry (o, "endpoint", "s"); nb_text (o, p->endpoint); }
        if (secret && p->psk) { nv_entry (o, "preshared-key", "s"); nb_text (o, p->psk); }
        if (open && p->psk_flags && strcmp (p->psk_flags, "4")) { nv_entry (o, "preshared-key-flags", "u"); nb_u32 (o, atoi (p->psk_flags)); }
        if (open && p->keepalive) { nv_entry (o, "persistent-keepalive", "u"); nb_u32 (o, strtoul (p->keepalive, NULL, 10)); }
        if (open && p->nallowed) {
            nv_entry (o, "allowed-ips", "as");
            w = nb_array (o, 's');
            for (size_t x = 0; x < p->nallowed; x++) nb_text (o, p->allowed[x]);
            nb_end (o, w);
        }
        nb_end (o, e);
    }
    nb_end (o, k);
}

const char *
nv_type (const char *setting, const struct nm_prop *p)
{
    char full[128];
    snprintf (full, sizeof full, "%s.%s", setting, p->name);
    for (size_t i = 0; i < sizeof nv_types / sizeof *nv_types; i++) {
        size_t n = strlen (nv_types[i][0]);
        if (!strncmp (full, nv_types[i][0], n) && (!full[n] || nv_types[i][0][n - 1] == '.')) return nv_types[i][1];
    }
    switch (p->kind) {
    case NM_BOOL: case NM_ONOFF: case NM_TBOOL: return "b";
    case NM_TERN: case NM_TINT: return "i";
    case NM_FLAGS: return "u";
    case NM_INT: return p->min < 0 ? "i" : p->max > UINT32_MAX ? "t" : "u";
    case NM_ENUM: return p->min < 0 ? "i" : "u";
    case NM_LIST: case NM_CHOICES: case NM_TLIST: return "as";
    case NM_MAC: case NM_SSID: case NM_BYTES: case NM_CERT: return "ay";
    case NM_NUMS: return "au";
    case NM_VLANS: case NM_RANGES: case NM_RULE: case NM_WATCH: return "aa{sv}";
    case NM_PAIRS: return !strcmp (p->name, "vfs") || !strcmp (setting, "tc") ? "aa{sv}" : "a{ss}";
    default: return "s";
    }
}

static void
nv_value (struct nb_out *o, const struct nm_setting *s, const struct nm_value *v, const char *type)
{
    const struct nm_prop *p = v->prop;
    const char *t = v->n ? v->item[0] : "";
    size_t k;

    switch (p->kind) {
    case NM_NUMS:
        k = nb_array (o, 'u');
        for (size_t i = 0; i < v->n; i++) nb_u32 (o, strtoul (v->item[i], NULL, 10));
        nb_end (o, k);
        return;
    case NM_LIST: case NM_CHOICES: case NM_TLIST:
        k = nb_array (o, 's');
        for (size_t i = 0; i < v->n; i++) nb_text (o, v->item[i]);
        nb_end (o, k);
        return;
    case NM_RULE: case NM_VLANS: case NM_RANGES: case NM_WATCH:
        k = nb_array (o, 'a');
        for (size_t i = 0; i < v->n; i++)
            if (p->kind == NM_RULE) nv_rule (o, v->item[i], s->section->name[3] == '4' ? AF_INET : AF_INET6);
            else if (p->kind == NM_WATCH) nv_watcher (o, v->item[i]);
            else nv_range (o, v->item[i], p->kind == NM_VLANS);
        nb_end (o, k);
        return;
    case NM_PAIRS:
        if (type[1] == 'a') {
            k = nb_array (o, 'a');
            for (size_t i = 0; i < v->n; i++) if (*p->name == 'v') nv_function (o, v->key[i], v->item[i]); else nv_tc (o, v->key[i], v->item[i], *p->name == 't');
        } else {
            k = nb_array (o, '{');
            for (size_t i = 0; i < v->n; i++) { nb_align (o, 8); nb_text (o, v->key[i]); nb_text (o, v->item[i]); }
        }
        nb_end (o, k);
        return;
    default: break;
    }
    if (!strcmp (type, "ay")) {
        unsigned char mac[64];
        int n;
        k = nb_array (o, 'y');
        if (p->kind == NM_SSID || p->kind == NM_BYTES)
            for (const char *h = t; *h && h[1]; h += 2) { char two[3] = { h[0], h[1], 0 }; nb_u8 (o, strtoul (two, NULL, 16)); }
        else if (p->kind == NM_CERT) {
            if (!strncmp (t, "data:;base64,", 13)) {
                static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                unsigned bits = 0, have = 0;
                for (const char *b = t + 13, *d; *b && (d = strchr (digits, *b)); b++) { bits = bits << 6 | (d - digits); if ((have += 6) >= 8) nb_u8 (o, bits >> (have -= 8)); }
            } else {
                if (strncmp (t, "file://", 7) && strncmp (t, "pkcs11:", 7)) for (const char *b = "file://"; *b; b++) nb_u8 (o, *b);
                for (const char *b = t; *b; b++) nb_u8 (o, *b);
                nb_u8 (o, 0);
            }
        } else if ((n = nm_parse_mac (t, mac, sizeof mac)) > 0) for (int i = 0; i < n; i++) nb_u8 (o, mac[i]);
        nb_end (o, k);
        return;
    }
    if (!strcmp (s->section->name, "serial") && !strcmp (p->name, "parity")) { nb_u8 (o, *t == '1' ? 'E' : *t == '2' ? 'o' : 'n'); return; }
    switch (*type) {
    case 'b': nb_u32 (o, *t == 't' || *t == '1' || !strcmp (t, "on")); return;
    case 'i': nb_u32 (o, !strcmp (t, "true") ? 1 : !strcmp (t, "false") ? 0 : strtoll (t, NULL, 0)); return;
    case 'u': nb_u32 (o, strtoull (t, NULL, 0)); return;
    case 'x': nb_u64 (o, strtoll (t, NULL, 0)); return;
    case 't': nb_u64 (o, strtoull (t, NULL, 0)); return;
    default: nb_text (o, t);
    }
}

/* What some settings always have, even when it is empty. */
static void
nv_always (const struct nm_conn *c, const struct nm_setting *s, struct nb_out *o)
{
    static const char *const list[][3] = {
        { "connection", "permissions", "as" }, { "802-3-ethernet", "s390-options", "a{ss}" }, { "bridge", "vlans", "aa{sv}" }, { "bridge-port", "vlans", "aa{sv}" },
        { "vlan", "ingress-priority-map", "as" }, { "vlan", "egress-priority-map", "as" }, { "bond", "options", "a{ss}" }, { "vpn", "data", "a{ss}" }, { "user", "data", "a{ss}" },
        { "tc", "qdiscs", "aa{sv}" }, { "tc", "tfilters", "aa{sv}" }, { "sriov", "vfs", "aa{sv}" },
        { "ovs-port", "trunks", "aa{sv}" } };
    const char *name = s->section->name;
    const char *device = nm_text (c, "connection", "interface-name");
    const struct nm_value *secret;

    for (size_t i = 0; i < sizeof list / sizeof *list; i++) {
        const struct nm_value *v;
        if (strcmp (name, list[i][0]) || ((v = nm_value_get (c, name, list[i][1])) && v->n)) continue;
        nv_entry (o, list[i][1], list[i][2]);
        nb_end (o, nb_array (o, list[i][2][1]));
    }
    if (!strcmp (name, "802-3-ethernet") && strcmp (nm_text (c, name, "auto-negotiate") ? nm_text (c, name, "auto-negotiate") : "false", "true")) { nv_entry (o, "auto-negotiate", "b"); nb_u32 (o, 0); }
    if (device && nm_word_in ("bond,bridge,team,vlan", name)) { nv_entry (o, "interface-name", "s"); nb_text (o, device); }
    if (!strcmp (name, "ipv6") && !nm_value_get (c, name, "addr-gen-mode")) { nv_entry (o, "addr-gen-mode", "i"); nb_u32 (o, 2); }
    if (!strncmp (name, "ipv", 3) && strlen (name) == 4) nv_addresses (c, name, o);
    if (!nv_client) return;
    if (!strcmp (name, "connection") && !nm_value_get (c, name, "autoconnect-ports")) { nv_entry (o, "autoconnect-ports", "i"); nb_u32 (o, (uint32_t) -1); }
    if (!strcmp (name, "vpn") && !((secret = nm_value_get (c, name, "secrets")) && secret->n)) { nv_entry (o, "secrets", "a{ss}"); nb_end (o, nb_array (o, '{')); }
    if (nm_word_in ("802-3-ethernet,802-11-wireless", name) && !nm_value_get (c, name, "mac-address-denylist")) { nv_entry (o, "mac-address-denylist", "as"); nb_end (o, nb_array (o, 's')); }
}

const char nv_owned[] = "*", nv_all[] = "+";

/* Whether an agent keeps the secret NAME of S. */
static int
nv_agents (const struct nm_setting *s, const char *name)
{
    char flags[64];
    snprintf (flags, sizeof flags, "%s-flags", strncmp (name, "wep-key", 7) ? name : "wep-key");
    for (size_t i = 0; i < s->n; i++) if (s->value[i].n && !strcmp (s->value[i].prop->name, flags)) return strtoul (s->value[i].item[0], NULL, 0) & 1;
    return 0;
}

/* Whether parts of the text of a team stand on their own. */
static int
nv_parts (const struct nm_setting *s)
{
    for (size_t k = 0; k < s->n; k++) if (s->value[k].prop->kind >= NM_TINT) return 1;
    return 0;
}

static void
nv_values (const struct nm_setting *s, const char *secrets, struct nb_out *o)
{
    const char *setting = s->section->name;
    int parts = nv_parts (s), whole = 0;

    for (size_t k = 0; k < s->n; k++) whole |= !strncmp (setting, "team", 4) && !strcmp (s->value[k].prop->name, "config") && s->value[k].n;
    for (size_t k = 0; k < s->n; k++) {
        const struct nm_value *v = &s->value[k];
        const struct nm_prop *p = v->prop;
        const char *type, *name = p->name, *usual = p->usual;
        int empty_goes = p->kind == NM_LIST && !strcmp (name, "dns-options");
        int secret = p->flags & NM_SECRET || (!strcmp (setting, "vpn") && !strcmp (name, "secrets"));
        if (!secret != !secrets || p->kind == NM_ALIAS || p->kind == NM_ADDR || p->kind == NM_ROUTE) continue;
        if (secrets == nv_owned && !nv_agents (s, name)) continue;
        if (!v->n && !empty_goes) continue;
        /* the text of a team or its parts, not both */
        if (p->kind >= NM_TINT && !nv_client && whole) continue;
        if (nv_client && parts && !strcmp (name, "config")) continue;
        if (usual && p->kind == NM_BOOL) usual = *usual == '1' ? "true" : "false";
        if (!strcmp (name, "addr-gen-mode")) usual = "3";
        if (p->kind == NM_TINT || p->kind == NM_TBOOL || !strcmp (name, "fec-mode")) usual = NULL;
        if (usual && v->n && !strcmp (v->item[0], usual) && strcmp (setting, "vlan") && !(!strcmp (setting, "802-11-wireless") && !strcmp (name, "mode"))) continue;
        if (p->kind == NM_DNS) {
            int four = setting[3] == '4';
            size_t e;
            nv_entry (o, "dns-data", "as");
            e = nb_array (o, 's');
            for (size_t x = 0; x < v->n; x++) nb_text (o, v->item[x]);
            nb_end (o, e);
            if (nv_client) continue;
            nv_entry (o, "dns", four ? "au" : "aay");
            e = nb_array (o, four ? 'u' : 'a');
            for (size_t x = 0; x < v->n; x++) {
                char at[80], *start = strstr (v->item[x], "://");
                unsigned char bin[16];
                if (start && !strncmp (v->item[x], "dns+tls", 7)) continue;     /* the old form cannot say so */
                start = start ? start + 3 : v->item[x];
                if (*start == '[') start++;
                nv_word (start, four ? ":#" : "]#%", at, sizeof at);
                if (inet_pton (four ? AF_INET : AF_INET6, at, bin) != 1) continue;
                if (four) nb_u32 (o, nv_ip4 (at)); else nv_ip6 (o, at);
            }
            nb_end (o, e);
            continue;
        }
        if (!strcmp (name, "cloned-mac-address")) {
            unsigned char mac[64];
            if (nm_parse_mac (v->item[0], mac, sizeof mac) > 0) { nv_entry (o, name, "ay"); nv_value (o, s, v, "ay"); }
            nv_entry (o, "assigned-mac-address", "s"); nb_text (o, v->item[0]);
            continue;
        }
        for (size_t x = 0; x < sizeof nv_names / sizeof *nv_names; x++) if (!strcmp (name, nv_names[x][0])) { name = nv_names[x][1]; break; }
        type = nv_type (setting, p);
        if (nv_client && strcmp (name, p->name) && strncmp (p->name, "dhcp-", 5)) { nv_entry (o, p->name, type); nv_value (o, s, v, type); }
        nv_entry (o, name, type);
        nv_value (o, s, v, type);
    }
}

void
nv_put (const struct nm_conn *c, const char *secrets, struct nb_out *o)
{
    size_t all = nb_array (o, '{');
    int owned = secrets == nv_owned, every = secrets == nv_all;

    if (owned || every) secrets = NULL;
    nv_client = every;
    for (size_t i = 0; i < c->n; i++) {
        const struct nm_setting *s = &c->setting[i];
        const char *setting = s->section->name;
        size_t mark;
        nb_align (o, 8);
        nb_text (o, setting);
        mark = nb_array (o, '{');
        if (secrets && strcmp (setting, secrets)) { nb_end (o, mark); continue; }
        nv_values (s, secrets, o);
        if (owned || every) nv_values (s, owned ? nv_owned : nv_all, o);
        if (!secrets && !strncmp (setting, "team", 4) && nm_text (c, setting, "config") && !(nv_client && nv_parts (s))) {
            /* besides the JSON text there are the properties that stand in it */
            struct nm_conn *t = nm_conn_new ();
            nm_setting_add (t, s->section);
            nm_put (t, setting, "config", nm_text (c, setting, "config"));
            /* A failed parse leaves the original config intact. It was
               already sent above, so only write successfully parsed parts. */
            if (!nm_team_open (t, setting)) nv_values (&t->setting[0], NULL, o);
            nm_conn_free (t);
        }
        if (!secrets) nv_always (c, s, o);
        if (!secrets && !strcmp (setting, "802-11-wireless") && nm_setting_get (c, "802-11-wireless-security")) { nv_entry (o, "security", "s"); nb_text (o, "802-11-wireless-security"); }
        if (!strcmp (setting, "wireguard") && c->npeers) nv_peers (c, !secrets, secrets || every, o);
        nb_end (o, mark);
    }
    nb_end (o, all);
}
