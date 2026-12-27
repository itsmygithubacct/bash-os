/* SPDX-License-Identifier: MIT */
/* Reads a connection from what D-Bus carries: the way back from nm-variant.c. */
#define _GNU_SOURCE
#include "nm-variant.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

/* A dictionary a{sv}, taken apart; AT stands at the value. */
struct nd_item { const char *key, *type; struct nb_in at; };
struct nd_dict { struct nd_item item[64]; size_t n; };
struct nd_read { struct nm_conn *c; const char *kind; char *err; size_t max; };

__attribute__ ((format (printf, 3, 4))) static int
nd_wrong (struct nd_read *r, const char *kind, const char *format, ...)
{
    va_list a;
    va_start (a, format);
    vsnprintf (r->err, r->max, format, a);
    va_end (a);
    r->kind = kind;
    return -1;
}

static int
nd_dict (struct nb_in *in, struct nd_dict *d)
{
    size_t end = nb_get_array (in, '{');
    d->n = 0;
    while (in->at < end && !in->bad) {
        struct nd_item i;
        nb_get_align (in, 8);
        i.key = nb_get_text (in);
        i.type = nb_get_sig (in);
        i.at = *in;
        nb_skip (in, i.type);
        if (in->bad || d->n == sizeof d->item / sizeof *d->item) return -1;
        d->item[d->n++] = i;
    }
    return in->bad ? -1 : 0;
}

/* The text of a single value; NULL when TYPE is none. */
static const char *
nd_scalar (struct nb_in at, const char *type, char out[32])
{
    if (type[1]) return NULL;
    switch (*type) {
    case 's': return nb_get_text (&at);
    case 'b': return nb_get_u32 (&at) ? "true" : "false";
    case 'y': snprintf (out, 32, "%u", nb_get_u8 (&at)); return out;
    case 'q': snprintf (out, 32, "%u", nb_get_u16 (&at)); return out;
    case 'u': snprintf (out, 32, "%u", nb_get_u32 (&at)); return out;
    case 't': snprintf (out, 32, "%llu", (unsigned long long) nb_get_u64 (&at)); return out;
    case 'i': snprintf (out, 32, "%d", (int) nb_get_u32 (&at)); return out;
    case 'x': snprintf (out, 32, "%lld", (long long) nb_get_u64 (&at)); return out;
    default: return NULL;
    }
}

static const struct nd_item *
nd_key (const struct nd_dict *d, const char *key)
{
    for (size_t i = 0; i < d->n; i++) if (!strcmp (d->item[i].key, key)) return &d->item[i];
    return NULL;
}

/* The value of KEY when it has the type TYPE. */
static const char *
nd_text (const struct nd_dict *d, const char *key, const char *type, char out[32])
{
    const struct nd_item *i = nd_key (d, key);
    return i && !strcmp (i->type, type) ? nd_scalar (i->at, type, out) : NULL;
}

/* One word, as it may stand between blanks and commas? */
static int nd_word (const char *s) { return *s && !s[strcspn (s, " ,;\t\n\r\\\"")]; }

static int
nd_add (struct nd_read *r, const struct nm_section *s, const char *prop, const char *text)
{
    struct nm_buf say = { 0 };
    char err[256] = "";
    const struct nm_prop *p = nm_prop_named (s, prop);
    int bad = nm_prop_change (r->c, s, p, '+', text, &say, err, sizeof err);
    free (say.s);
    return bad ? nd_wrong (r, "InvalidProperty", "%s.%s: %s", s->name, prop, *err ? err : "the value is wrong") : 0;
}

static struct nm_value *
nd_begin (struct nd_read *r, const struct nm_section *s, const struct nm_prop *p)
{
    struct nm_setting *x = nm_setting_get (r->c, s->name);
    nm_value_clear (x, p);
    return nm_value_make (x, p);
}

static void
nd_ip6 (struct nb_in *in, char out[64])
{
    unsigned char a[16] = { 0 };
    size_t end = nb_get_array (in, 'y'), n = 0;
    while (in->at < end && !in->bad) { unsigned char b = nb_get_u8 (in); if (n < 16) a[n] = b; n++; }
    if (n != 16) in->bad = 1;
    inet_ntop (AF_INET6, a, out, 64);
}

static void nd_ip4 (struct nb_in *in, char out[64]) { uint32_t a = nb_get_u32 (in); inet_ntop (AF_INET, &a, out, 64); }

/* "aau" and "a(ayu...)": the addresses and routes of old. */
static int
nd_old_nets (struct nd_read *r, const struct nm_section *s, struct nb_in in, int routes)
{
    int four = s->name[3] == '4';
    size_t end = nb_get_array (&in, four ? 'a' : '('), first = 1;
    while (in.at < end && !in.bad) {
        char a[64], via[64], text[256];
        uint32_t prefix, metric = 0;
        if (four) {
            size_t e = nb_get_array (&in, 'u');
            if (e - in.at != (routes ? 16 : 12)) return nd_wrong (r, "InvalidProperty", "%s.%s: an entry has the wrong length", s->name, routes ? "routes" : "addresses");
            nd_ip4 (&in, a); prefix = nb_get_u32 (&in); nd_ip4 (&in, via);
        } else { nb_get_align (&in, 8); nd_ip6 (&in, a); prefix = nb_get_u32 (&in); nd_ip6 (&in, via); }
        if (routes) metric = nb_get_u32 (&in);
        if (in.bad) break;
        if (!strcmp (via, "0.0.0.0") || !strcmp (via, "::")) *via = 0;
        if (routes && metric) snprintf (text, sizeof text, "%s/%u%s%s %u", a, prefix, *via ? " " : "", via, metric);
        else snprintf (text, sizeof text, "%s/%u%s%s", a, prefix, routes && *via ? " " : "", routes ? via : "");
        if (nd_add (r, s, routes ? "routes" : "addresses", text)) return -1;
        if (!routes && first && *via && !nm_text (r->c, s->name, "gateway")) nm_put (r->c, s->name, "gateway", via);
        first = 0;
    }
    return in.bad ? nd_wrong (r, "InvalidProperty", "%s.%s: the value is wrong", s->name, routes ? "routes" : "addresses") : 0;
}

static int
nd_nets (struct nd_read *r, const struct nm_section *s, struct nb_in in, int routes)
{
    const char *name = routes ? "route-data" : "address-data", *at, *prefix, *via, *metric;
    size_t end = nb_get_array (&in, 'a');
    char a[32], b[32];
    while (in.at < end && !in.bad) {
        struct nd_dict d;
        struct nm_buf text = { 0 };
        int bad;
        if (nd_dict (&in, &d)) break;
        at = nd_text (&d, routes ? "dest" : "address", "s", a);
        prefix = nd_text (&d, "prefix", "u", a);
        if (!at || !prefix || !nd_word (at) || strchr (at, '/')) return nd_wrong (r, "InvalidProperty", "%s.%s: an entry has no address and prefix", s->name, name);
        nm_buf_printf (&text, "%s/%s", at, prefix);
        if (routes) {
            via = nd_text (&d, "next-hop", "s", b);
            if (via && !nd_word (via)) { free (text.s); return nd_wrong (r, "InvalidProperty", "%s.%s: the next hop is wrong", s->name, name); }
            if (via) nm_buf_printf (&text, " %s", via);
            if ((metric = nd_text (&d, "metric", "u", b))) nm_buf_printf (&text, " %s", metric);
            for (size_t i = 0; i < d.n; i++) {
                const char *v;
                if (nm_word_in ("dest,prefix,next-hop,metric", d.item[i].key)) continue;
                if (!(v = nd_scalar (d.item[i].at, d.item[i].type, b)) || !nd_word (v) || !nd_word (d.item[i].key) || strchr (d.item[i].key, '=')) {
                    free (text.s);
                    return nd_wrong (r, "InvalidProperty", "%s.%s: a route has an unknown option", s->name, name);
                }
                nm_buf_printf (&text, " %s=%s", d.item[i].key, v);
            }
        }
        bad = nd_add (r, s, routes ? "routes" : "addresses", text.s);
        free (text.s);
        if (bad) return -1;
    }
    return in.bad ? nd_wrong (r, "InvalidProperty", "%s.%s: the value is wrong", s->name, name) : 0;
}

static int
nd_dns (struct nd_read *r, const struct nm_section *s, struct nb_in in)
{
    int four = s->name[3] == '4';
    size_t end = nb_get_array (&in, four ? 'u' : 'a');
    char a[64];
    while (in.at < end && !in.bad) {
        if (four) nd_ip4 (&in, a); else nd_ip6 (&in, a);
        if (!in.bad && nd_add (r, s, "dns", a)) return -1;
    }
    return in.bad ? nd_wrong (r, "InvalidProperty", "%s.dns: the value is wrong", s->name) : 0;
}

static const char *
nd_handle (uint32_t h, char out[32])
{
    if (h == 0xffffffff) return "root";
    if (h == 0xfffffff1) return "ingress";
    if (h & 0xffff) snprintf (out, 32, "%x:%x", h >> 16, h & 0xffff); else snprintf (out, 32, "%x:", h >> 16);
    return out;
}

/* The text that nm-variant.c has read; KEY is where it stands under. */
static int
nd_entry_text (const struct nm_section *s, const struct nm_prop *p, const struct nd_dict *d, struct nm_buf *b, char key[32])
{
    static const char *const rule[][3] = { { "priority", "priority", NULL }, { "tos", "tos", NULL }, { "ipproto", "ipproto", NULL }, { "sport-start", "sport", "sport-end" }, { "dport-start", "dport", "dport-end" },
        { "fwmark", "fwmark", "fwmask" }, { "from", "from", "from-len" }, { "to", "to", "to-len" }, { "iifname", "iif", NULL }, { "oifname", "oif", NULL }, { "uid-range-start", "uidrange", "uid-range-end" },
        { "table", "table", NULL }, { "suppress-prefixlength", "suppress_prefixlength", NULL } };
    char one[32], two[32];
    const char *v, *w;

    *key = 0;
    if (p->kind == NM_VLANS || p->kind == NM_RANGES) {
        int vlan = p->kind == NM_VLANS;
        v = nd_text (d, vlan ? "vid-start" : "start", vlan ? "q" : "t", one);
        w = nd_text (d, vlan ? "vid-end" : "end", vlan ? "q" : "t", two);
        if (!v || !w) return -1;
        nm_buf_puts (b, v);
        if (strcmp (v, w)) nm_buf_printf (b, "-%s", w);
        if ((v = nd_text (d, "pvid", "b", one)) && *v == 't') nm_buf_puts (b, " pvid");
        if ((v = nd_text (d, "untagged", "b", one)) && *v == 't') nm_buf_puts (b, " untagged");
        return 0;
    }
    if (p->kind == NM_RULE) {
        const struct nd_item *family = nd_key (d, "family"), *i;
        struct nb_in at;
        if (family && !strcmp (family->type, "i")) { at = family->at; if (nb_get_u32 (&at) != (uint32_t) (s->name[3] == '4' ? AF_INET : AF_INET6)) return -1; }
        for (size_t k = 0; k < d->n; k++) {
            int known = nm_word_in ("family,invert,action", d->item[k].key);
            for (size_t x = 0; x < sizeof rule / sizeof *rule; x++) known |= !strcmp (rule[x][0], d->item[k].key) || (rule[x][2] && !strcmp (rule[x][2], d->item[k].key));
            if (!known) return -1;
        }
        if ((v = nd_text (d, "invert", "b", one)) && *v == 't') nm_buf_puts (b, "not ");
        for (size_t x = 0; x < sizeof rule / sizeof *rule; x++) {
            if (!(i = nd_key (d, rule[x][0]))) continue;
            if (!(v = nd_scalar (i->at, i->type, one)) || !nd_word (v)) return -1;
            nm_buf_printf (b, "%s%s %s", b->n && b->s[b->n - 1] != ' ' ? " " : "", rule[x][1], v);
            if (!rule[x][2] || !(i = nd_key (d, rule[x][2]))) continue;
            if (!(w = nd_scalar (i->at, i->type, two)) || !nd_word (w)) return -1;
            if (rule[x][1][0] == 'f' && rule[x][1][1] == 'w') nm_buf_printf (b, "/%s", w);
            else if (*rule[x][0] == 'f' || *rule[x][0] == 't') nm_buf_printf (b, "/%s", w);
            else if (strcmp (v, w)) nm_buf_printf (b, "-%s", w);
        }
        if ((v = nd_text (d, "action", "y", one)) && strcmp (v, "1")) {
            const char *word = !strcmp (v, "6") ? "blackhole" : !strcmp (v, "7") ? "unreachable" : !strcmp (v, "8") ? "prohibit" : NULL;
            if (!word) return -1;
            nm_buf_printf (b, " type %s", word);
        }
        return 0;
    }
    if (p->kind == NM_WATCH || *p->name == 'v') {      /* what watches a link, virtual functions */
        if (*p->name == 'v') { if (!(v = nd_text (d, "index", "u", one))) return -1; snprintf (key, 32, "%.31s", v); }
        for (int name = 1; name >= 0; name--)
            for (size_t k = 0; k < d->n; k++) {
                if (!strcmp (d->item[k].key, "index") && *p->name == 'v') continue;
                if ((strcmp (d->item[k].key, "name") == 0) != name) continue;
                if (!nd_word (d->item[k].key)) return -1;
                nm_buf_printf (b, "%s%s=", b->n ? " " : "", d->item[k].key);
                if (!strcmp (d->item[k].key, "vlans") && !strcmp (d->item[k].type, "aa{sv}")) {
                    struct nb_in at = d->item[k].at;
                    size_t end = nb_get_array (&at, 'a'), first = 1;
                    while (at.at < end && !at.bad) {
                        struct nd_dict x;
                        const char *id, *qos, *protocol;
                        char three[32];
                        if (nd_dict (&at, &x) || !(id = nd_text (&x, "id", "u", one))) return -1;
                        qos = nd_text (&x, "qos", "u", two);
                        protocol = nd_text (&x, "protocol", "s", three);
                        nm_buf_printf (b, "%s%s", first ? "" : ";", id);
                        if ((qos && strcmp (qos, "0")) || (protocol && !strcmp (protocol, "802.1ad"))) nm_buf_printf (b, ".%s", qos ? qos : "0");
                        if (protocol && !strcmp (protocol, "802.1ad")) nm_buf_puts (b, ".ad");
                        first = 0;
                    }
                    continue;
                }
                if (!(v = nd_scalar (d->item[k].at, d->item[k].type, one)) || (*v && !nd_word (v))) return -1;
                nm_buf_puts (b, v);
            }
        return 0;
    }
    {                                                  /* tc */
        const char *kind = nd_text (d, "kind", "s", one), *parent = nd_text (d, "parent", "u", two);
        char hex[32];
        uint32_t handle = 0;
        if (!kind || !parent || !nd_word (kind)) return -1;
        snprintf (key, 32, "%.31s", nd_handle (strtoul (parent, NULL, 10), hex));
        if ((v = nd_text (d, "handle", "u", two))) handle = strtoul (v, NULL, 10);
        if (nm_word_in ("ingress,clsact", kind) && handle == 0xffff0000) handle = 0;
        if (handle) nm_buf_printf (b, "handle %s ", nd_handle (handle, hex));
        nm_buf_puts (b, kind);
        for (size_t k = 0; k < d->n; k++) {
            const struct nd_item *i = &d->item[k];
            if (nm_word_in ("kind,parent,handle", i->key)) continue;
            if (!nd_word (i->key)) return -1;
            if (!strcmp (i->key, "action") && !strcmp (i->type, "a{sv}")) {
                struct nb_in at = i->at;
                struct nd_dict a;
                if (nd_dict (&at, &a) || !(v = nd_text (&a, "kind", "s", one)) || !nd_word (v)) return -1;
                nm_buf_printf (b, " action %s", v);
                for (size_t x = 0; x < a.n; x++) {
                    if (!strcmp (a.item[x].key, "kind")) continue;
                    if (!nd_word (a.item[x].key)) return -1;
                    if (!strcmp (a.item[x].type, "ay")) {
                        size_t end;
                        at = a.item[x].at;
                        end = nb_get_array (&at, 'y');
                        nm_buf_printf (b, " %s ", a.item[x].key);
                        while (at.at < end && !at.bad) { char c = nb_get_u8 (&at); if (c) { if ((unsigned char) c < 32) return -1; nm_buf_add (b, &c, 1); } }
                    } else if (!strcmp (a.item[x].type, "b")) { at = a.item[x].at; if (nb_get_u32 (&at)) nm_buf_printf (b, " %s", a.item[x].key); }
                    else if ((v = nd_scalar (a.item[x].at, a.item[x].type, one)) && nd_word (v)) nm_buf_printf (b, " %s %s", a.item[x].key, v);
                    else return -1;
                }
                continue;
            }
            if (!(v = nd_scalar (i->at, i->type, one)) || !nd_word (v)) return -1;
            if (*i->type != 'b') nm_buf_printf (b, " %s %s", i->key, v);
            else if (*v == 't') nm_buf_printf (b, " %s", i->key);
        }
    }
    return 0;
}

static int
nd_entries (struct nd_read *r, const struct nm_section *s, const struct nm_prop *p, struct nb_in in)
{
    struct nm_value *v = nd_begin (r, s, p);
    size_t end = nb_get_array (&in, 'a');
    while (in.at < end && !in.bad) {
        struct nd_dict d;
        struct nm_buf b = { 0 };
        char key[32];
        int bad = nd_dict (&in, &d);
        nm_buf_add (&b, "", 0);
        if (!bad) bad = nd_entry_text (s, p, &d, &b, key);
        if (bad) nd_wrong (r, "InvalidProperty", "%s.%s: an entry is wrong", s->name, p->name);
        else if (p->kind == NM_RULE) bad = nd_add (r, s, p->name, b.s);
        else nm_value_push (v, b.s, *key ? key : NULL);
        free (b.s);
        if (bad) return -1;
    }
    return in.bad ? nd_wrong (r, "InvalidProperty", "%s.%s: the value is wrong", s->name, p->name) : 0;
}

/* The key of a WireGuard peer: 32 bytes in Base64. */
static int
nd_is_key (const char *s)
{
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    return strlen (s) == 44 && strspn (s, digits) == 43 && s[43] == '=';
}

static char *nd_dup (const char *s) { char *d = strdup (s); if (!d) abort (); return d; }

static int
nd_peers (struct nd_read *r, struct nb_in in)
{
    size_t end = nb_get_array (&in, 'a');
    char b[32];
    nm_peers_free (r->c);
    while (in.at < end && !in.bad) {
        struct nd_dict d;
        struct nm_peer *p;
        const struct nd_item *i;
        const char *v;
        if (nd_dict (&in, &d) || !(v = nd_text (&d, "public-key", "s", b)) || !nd_is_key (v)) return nd_wrong (r, "InvalidProperty", "wireguard.peers: a peer has no valid public key");
        if (!(p = realloc (r->c->peer, (r->c->npeers + 1) * sizeof *p))) abort ();
        r->c->peer = p;
        p += r->c->npeers++;
        memset (p, 0, sizeof *p);
        p->key = nd_dup (v);
        if ((v = nd_text (&d, "endpoint", "s", b))) p->endpoint = nd_dup (v);
        if ((v = nd_text (&d, "persistent-keepalive", "u", b)) && strcmp (v, "0")) p->keepalive = nd_dup (v);
        if ((v = nd_text (&d, "preshared-key", "s", b))) {
            if (!nd_is_key (v)) return nd_wrong (r, "InvalidProperty", "wireguard.peers: a preshared key is wrong");
            p->psk = nd_dup (v);
        }
        if ((v = nd_text (&d, "preshared-key-flags", "u", b))) p->psk_flags = nd_dup (v);
        if ((i = nd_key (&d, "allowed-ips")) && !strcmp (i->type, "as")) {
            struct nb_in at = i->at;
            size_t e = nb_get_array (&at, 's');
            while (at.at < e && !at.bad) {
                v = nb_get_text (&at);
                if (!nd_word (v)) return nd_wrong (r, "InvalidProperty", "wireguard.peers: an allowed address is wrong");
                if (!(p->allowed = realloc (p->allowed, (p->nallowed + 1) * sizeof *p->allowed))) abort ();
                p->allowed[p->nallowed++] = nd_dup (v);
            }
        }
    }
    return in.bad ? nd_wrong (r, "InvalidProperty", "wireguard.peers: the value is wrong") : 0;
}

static int
nd_bytes (struct nd_read *r, const struct nm_section *s, const struct nm_prop *p, struct nb_in in)
{
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t end = nb_get_array (&in, 'y'), n;
    const unsigned char *d = in.d + in.at;
    struct nm_buf b = { 0 };
    if (in.bad) return nd_wrong (r, "InvalidProperty", "%s.%s: the value is wrong", s->name, p->name);
    n = end - in.at;
    nm_buf_add (&b, "", 0);
    if (p->kind == NM_CERT) {
        const char *t = (const char *) d;
        if (n > 8 && !d[n - 1] && (!memcmp (t, "file://", 7) || !memcmp (t, "pkcs11:", 7))) {
            if (strlen (t) != n - 1 || !nb_utf8_ok (t, n - 1)) { free (b.s); return nd_wrong (r, "InvalidProperty", "%s.%s: the name is wrong", s->name, p->name); }
            nm_buf_puts (&b, *t == 'f' ? t + 7 : t);
        } else if (n) {
            nm_buf_puts (&b, "data:;base64,");
            for (size_t i = 0; i < n; i += 3) {
                unsigned v = d[i] << 16 | (i + 1 < n ? d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
                char q[4] = { digits[v >> 18], digits[v >> 12 & 63], i + 1 < n ? digits[v >> 6 & 63] : '=', i + 2 < n ? digits[v & 63] : '=' };
                nm_buf_add (&b, q, 4);
            }
        }
    } else for (size_t i = 0; i < n; i++) nm_buf_printf (&b, p->kind == NM_SSID || p->kind == NM_BYTES ? "%02x" : i ? ":%02X" : "%02X", d[i]);
    if (n) nm_value_set (nm_setting_get (r->c, s->name), p, b.s);
    free (b.s);
    return 0;
}

static int
nd_prop (struct nd_read *r, const struct nm_section *s, const struct nd_dict *all, const struct nd_item *i)
{
    const struct nm_prop *p;
    const char *name = nv_name_from (i->key), *type, *v;
    char b[32];
    struct nb_in in = i->at;
    struct nm_value *value;
    size_t end;

    if (!strncmp (s->name, "ipv", 3)) {
        int four = s->name[3] == '4';
        static const char *const nets[][4] = { { "address-data", "aa{sv}", "aa{sv}", "" }, { "route-data", "aa{sv}", "aa{sv}", "" }, { "addresses", "aau", "a(ayuay)", "address-data" },
            { "routes", "aau", "a(ayuayu)", "route-data" }, { "dns", "au", "aay", "dns-data" }, { "dns-data", "as", "as", "" } };
        for (int k = 0; k < 6; k++) {
            if (strcmp (i->key, nets[k][0])) continue;
            if (strcmp (i->type, nets[k][four ? 1 : 2])) return nd_wrong (r, "InvalidProperty", "%s.%s: a value of the type '%s' does not fit", s->name, i->key, i->type);
            if (*nets[k][3] && nd_key (all, nets[k][3])) return 0;        /* the newer one says more */
            if (k < 2) return nd_nets (r, s, in, k);
            if (k < 4) return nd_old_nets (r, s, in, k - 2);
            if (k == 4) return nd_dns (r, s, in);
            name = "dns";
        }
    }
    /* what stands somewhere else, too */
    if (nm_word_in ("bond,bridge,team,vlan,infiniband", s->name) && !strcmp (i->key, "interface-name") && !strcmp (i->type, "s")) return 0;
    if (!strcmp (s->name, "802-11-wireless") && !strcmp (i->key, "security")) return 0;
    if (!strcmp (s->name, "wireguard") && !strcmp (i->key, "peers") && !strcmp (i->type, "aa{sv}")) return nd_peers (r, in);
    if (!strcmp (i->key, "assigned-mac-address") && !strcmp (i->type, "s")) {
        if ((p = nm_prop_named (s, "cloned-mac-address"))) { v = nb_get_text (&in); if (*v) nm_value_set (nm_setting_get (r->c, s->name), p, v); return 0; }
    }
    if (!strcmp (name, "cloned-mac-address") && nd_key (all, "assigned-mac-address")) return 0;
    if (!(p = nm_prop_named (s, name)) || p->kind == NM_ALIAS) return nd_wrong (r, "InvalidProperty", "%s.%s: there is no such property", s->name, i->key);
    if (nm_word_in ("team,team-port", s->name) && strcmp (name, "config") && nd_key (all, "config")) return 0;    /* they stand in the JSON text */
    type = strcmp (i->key, "dns-data") ? nv_type (s->name, p) : "as";
    if (!strcmp (name, "cloned-mac-address")) type = "ay";
    if (strcmp (i->type, type)) return nd_wrong (r, "InvalidProperty", "%s.%s: a value of the type '%s' does not fit, it has to be '%s'", s->name, i->key, i->type, type);
    if (!strcmp (type, "aa{sv}")) return nd_entries (r, s, p, in);
    if (!strcmp (type, "ay")) return nd_bytes (r, s, p, in);
    if (!strcmp (type, "a{ss}")) {
        value = nd_begin (r, s, p);
        end = nb_get_array (&in, '{');
        while (in.at < end && !in.bad) { const char *key; nb_get_align (&in, 8); key = nb_get_text (&in); v = nb_get_text (&in); if (!in.bad) nm_value_push (value, v, key); }
        return 0;
    }
    if (!strcmp (type, "as") || !strcmp (type, "au")) {
        value = nd_begin (r, s, p);
        end = nb_get_array (&in, type[1]);
        while (in.at < end && !in.bad) { char one[2] = { type[1], 0 }; struct nb_in at = in; v = nd_scalar (at, one, b); nb_skip (&in, one); if (!in.bad) nm_value_push (value, v, NULL); }
        return 0;
    }
    v = nd_scalar (in, type, b);
    if (*type == 'y') { uint8_t c = nb_get_u8 (&in); v = c == 'E' ? "1" : c == 'o' ? "2" : c == 'n' ? "0" : NULL; }
    if (p->kind == NM_TERN && *type == 'i') v = !strcmp (v, "1") ? "1" : !strcmp (v, "0") ? "0" : !strcmp (v, "-1") ? "-1" : !strcmp (v, "2") && !strcmp (name, "metered") ? "2" : NULL;
    if (v && (p->kind == NM_INT || p->kind == NM_ENUM || p->kind == NM_FLAGS || p->kind == NM_TINT)) {
        int64_t n;
        if (nm_parse_int (v, p->min, p->max, &n)) v = NULL;
    }
    if (!v) return nd_wrong (r, "InvalidProperty", "%s.%s: the value is out of range", s->name, i->key);
    if (!*v && *type == 's' && !(p->flags & NM_SECRET)) return 0;
    nm_value_set (nm_setting_get (r->c, s->name), p, v);
    return 0;
}

struct nm_conn *
nv_get (struct nb_in *in, int part, const char **kind, char *err, size_t max)
{
    struct nd_read r = { nm_conn_new (), NULL, err, max };
    size_t end = nb_get_array (in, '{');
    const struct nm_section *s;
    const char *type, *link = NULL;
    char b[32];

    while (in->at < end && !in->bad) {
        struct nd_dict d;
        const char *name;
        nb_get_align (in, 8);
        name = nb_get_text (in);
        if (nd_dict (in, &d)) { nd_wrong (&r, "InvalidSetting", "%.80s: too much in it", name); goto bad; }
        if (!(s = nm_section_named (name)) || strcmp (s->name, name)) { nd_wrong (&r, "InvalidSetting", "%.80s: there is no such setting", name); goto bad; }
        nm_setting_remove (r.c, name);
        nm_setting_add (r.c, s);
        for (size_t i = 0; i < d.n; i++) if (nd_prop (&r, s, &d, &d.item[i])) goto bad;
        if (!strcmp (name, "ipv6") && !nd_key (&d, "addr-gen-mode")) nm_put (r.c, name, "addr-gen-mode", "3");
        if (nm_word_in ("bond,bridge,team,vlan,infiniband", name) && (type = nd_text (&d, "interface-name", "s", b))) link = type;
    }
    if (in->bad) { nd_wrong (&r, "InvalidSetting", "the connection cannot be read"); goto bad; }
    if (part) {                                    /* the rest is still to come */
        if (!nm_setting_get (r.c, "connection")) nm_setting_add (r.c, nm_section_named ("connection"));
        goto good;
    }
    if (!nm_setting_get (r.c, "connection")) { nd_wrong (&r, "MissingSetting", "connection: this setting is missing"); goto bad; }
    if (!(type = nm_text (r.c, "connection", "id"))) { type = nm_text (r.c, "connection", "type") ? "id" : "type"; nd_wrong (&r, "MissingProperty", "connection.%s: has to be set", type); goto bad; }
    if (!(type = nm_text (r.c, "connection", "type"))) { nd_wrong (&r, "MissingProperty", "connection.type: has to be set"); goto bad; }
    if (!(s = nm_section_named (type)) || strcmp (s->name, type)) { nd_wrong (&r, "InvalidProperty", "connection.type: '%.80s' is no type of a connection", type); goto bad; }
    if (!nm_setting_get (r.c, type) && strcmp (type, "802-3-ethernet") && !nm_text (r.c, "connection", "interface-name")) { nd_wrong (&r, "MissingSetting", "%s: a connection of this type needs this setting", type); goto bad; }
    if (link && !nm_text (r.c, "connection", "interface-name")) nm_put (r.c, "connection", "interface-name", link);
good:
    r.c->had_ip[0] = nm_setting_get (r.c, "ipv4") != NULL;
    r.c->had_ip[1] = nm_setting_get (r.c, "ipv6") != NULL;
    return r.c;
bad:
    *kind = r.kind;
    nm_conn_free (r.c);
    return NULL;
}
