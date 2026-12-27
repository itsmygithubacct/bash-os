/* SPDX-License-Identifier: MIT */
/* Writes what a DHCP client says and reads what servers and routers answer. Nothing in the answers is trusted. */
#define _GNU_SOURCE
#include "nm-lease.h"
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>

static uint32_t nl_16 (const unsigned char *d) { return d[0] << 8 | d[1]; }
static uint32_t nl_32 (const unsigned char *d) { return (uint32_t) d[0] << 24 | d[1] << 16 | d[2] << 8 | d[3]; }

void
nl_say (struct nl_said *s, const char *name, const char *value)
{
    size_t i = 0;
    int c = 1;
    while (i < s->n && (c = strcmp (s->p[i].name, name)) < 0) i++;
    if (i < s->n && !c) { free (s->p[i].value); if (!(s->p[i].value = strdup (value))) abort (); return; }
    if (!(s->p = realloc (s->p, (s->n + 1) * sizeof *s->p))) abort ();
    memmove (s->p + i + 1, s->p + i, (s->n++ - i) * sizeof *s->p);
    if (!(s->p[i].name = strdup (name)) || !(s->p[i].value = strdup (value))) abort ();
}

void
nl_said_free (struct nl_said *s)
{
    for (size_t i = 0; i < s->n; i++) { free (s->p[i].name); free (s->p[i].value); }
    free (s->p);
    memset (s, 0, sizeof *s);
}

static void
nl_drop (struct nm_value *v)
{
    while (v->n) nm_value_drop (v, v->n - 1);
    free (v->item); free (v->key);
    memset (v, 0, sizeof *v);
}

void nl_free4 (struct nl_lease4 *l) { nl_drop (&l->domain); nl_drop (&l->search); nl_drop (&l->wins); nl_said_free (&l->said); }
void nl_free6 (struct nl_lease6 *l) { nl_drop (&l->search); nl_said_free (&l->said); }

/* Only what may stand in a host name: it goes into resolv.conf. */
static int
nl_name_ok (const char *s)
{
    if (!*s || *s == '.') return 0;
    for (const char *p = s; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' || (*p == '.' && p[1] != '.'))) return 0;
    return 1;
}

/* Text from a server: what cannot be shown becomes an octal number, so it is always UTF-8 and one line. */
static void
nl_text (const unsigned char *d, size_t n, struct nm_buf *b)
{
    while (n && !d[n - 1]) n--;
    for (size_t i = 0; i < n; i++) if (d[i] < ' ' || d[i] > '~' || d[i] == '\\') nm_buf_printf (b, "\\%03o", d[i]); else nm_buf_add (b, (const char *) d + i, 1);
}

/* A name in the form of DNS at AT; 0 or the bytes it takes. A pointer may only go back. */
static size_t
nl_dns_name (const unsigned char *d, size_t n, size_t at, char out[256])
{
    size_t used = 0, k = 0, limit = at;
    int hops = 0;
    while (at < n) {
        unsigned c = d[at];
        if (!c) { if (!hops) used = at + 1; out[k] = 0; return used; }
        if ((c & 0xc0) == 0xc0) {
            size_t to;
            if (at + 1 >= n || (to = (c & 0x3f) << 8 | d[at + 1]) >= limit) return 0;
            if (!hops++) used = at + 2;
            at = limit = to;
            continue;
        }
        if (c & 0xc0 || at + 1 + c > n || k + c + 2 > 255) return 0;
        if (k) out[k++] = '.';
        for (unsigned i = 0; i < c; i++) { if (!d[at + 1 + i] || d[at + 1 + i] == '.') return 0; out[k++] = d[at + 1 + i]; }
        at += 1 + c;
    }
    return 0;
}

static void
nl_names (const unsigned char *d, size_t n, struct nm_value *to)
{
    char name[256];
    for (size_t at = 0, k; at < n && to->n < 64; at += k) { if (!(k = nl_dns_name (d, n, at, name))) return; if (nl_name_ok (name)) nm_value_push (to, name, NULL); }
}

/* NAME in the form of DNS; DOT: with the end, that is, a full name. */
static size_t
nl_put_name (unsigned char *to, const char *name, int dot)
{
    size_t k = 0;
    if (strlen (name) > 250) return 0;
    while (*name) {
        size_t n = strcspn (name, ".");
        if (!n || n > 63) return 0;
        to[k++] = n;
        memcpy (to + k, name, n);
        k += n; name += n;
        if (*name) name++;
    }
    if (dot) to[k++] = 0;
    return k;
}

/* DHCP */

struct nl_out { unsigned char *d; size_t n, max; int bad; };
static void
nl_opt (struct nl_out *o, int code, const void *d, size_t n)
{
    if (n > 255 || o->n + 2 + n + 1 > o->max) { o->bad = 1; return; }
    o->d[o->n++] = code; o->d[o->n++] = n;
    if (n) memcpy (o->d + o->n, d, n);
    o->n += n;
}

size_t
nl_write4 (const struct nl_ask4 *q, unsigned char *to, size_t max)
{
    static const unsigned char want[] = { 1, 2, 6, 12, 15, 26, 28, 121, 3, 33, 40, 41, 42, 119, 249, 252, 17 };
    struct nl_out o = { to, 240, max, 0 };
    unsigned char type = q->type, size[2] = { q->size >> 8, q->size }, full[260];
    int asks = type == N4_DISCOVER || type == N4_REQUEST;
    if (max < 241) return 0;
    memset (to, 0, 240);
    to[0] = 1; to[1] = 1; to[2] = 6;
    for (int i = 0; i < 4; i++) to[4 + i] = q->xid >> (24 - 8 * i);
    to[8] = q->secs >> 8; to[9] = q->secs;
    if (q->here) memcpy (to + 12, q->here, 4);
    memcpy (to + 28, q->mac, 6);
    memcpy (to + 236, "\x63\x82\x53\x63", 4);
    nl_opt (&o, 53, &type, 1);
    if (q->id_len) nl_opt (&o, 61, q->id, q->id_len);
    if (asks) { nl_opt (&o, 55, want, sizeof want); nl_opt (&o, 57, size, 2); }
    if (q->wanted) nl_opt (&o, 50, q->wanted, 4);
    if (q->server) nl_opt (&o, 54, q->server, 4);
    if (asks && q->full) {
        size_t n = strlen (q->full);
        if (q->name_flags & 4) n = nl_put_name (full + 3, q->full, 1); else if (n < 250) memcpy (full + 3, q->full, n); else n = 0;
        full[0] = q->name_flags; full[1] = full[2] = 0;
        if (n) nl_opt (&o, 81, full, n + 3);
    } else if (asks && q->name) nl_opt (&o, 12, q->name, strlen (q->name));
    if (asks && q->vendor && *q->vendor) nl_opt (&o, 60, q->vendor, strlen (q->vendor));
    if (o.bad) return 0;
    to[o.n++] = 255;
    return o.n;
}

/* The names under which each option is known, and how its bytes are read:
   a one address, A several, s text, n a number, S names, D the domain, r R routes, x bytes. The others are not passed on. */
static const struct { unsigned char code; char how; const char *name; } nl_known[] = {
    { 1, 'a', "subnet_mask" }, { 3, 'A', "routers" }, { 6, 'A', "domain_name_servers" }, { 12, 's', "host_name" }, { 15, 'D', "domain_name" }, { 17, 's', "root_path" }, { 26, 'n', "interface_mtu" },
    { 28, 'a', "broadcast_address" }, { 33, 'r', "static_routes" }, { 40, 's', "nis_domain" }, { 41, 'A', "nis_servers" }, { 42, 'A', "ntp_servers" }, { 44, 'A', "netbios_name_servers" }, { 67, 's', "bootfile_name" },
    { 119, 'S', "domain_search" }, { 121, 'R', "rfc3442_classless_static_routes" }, { 249, 'R', "ms_classless_static_routes" }, { 252, 's', "wpad" } };

static int
nl_bits (const unsigned char *mask)
{
    uint32_t m = nl_32 (mask);
    int n = 0;
    while (n < 32 && m >> (31 - n) & 1) n++;
    return n == 32 || !(m << n) ? n : -1;
}

/* Routes: LEN/8 bytes of the network and the router (121), or two addresses (33). */
static void
nl_ways (struct nl_lease4 *l, const unsigned char *d, size_t n, int classless, struct nm_buf *text)
{
    struct nl_way way[64];
    int count = 0;
    char a[16], b[16];
    for (size_t at = 0; at < n && count < 64; count++) {
        struct nl_way *w = &way[count];
        size_t k;
        memset (w, 0, sizeof *w);
        if (classless) {
            w->prefix = d[at++];
            k = (w->prefix + 7) / 8;
            if (w->prefix > 32 || at + k + 4 > n) return;
            memcpy (w->to, d + at, k);
            if (w->prefix % 8) w->to[k - 1] &= 0xff << (8 - w->prefix % 8);
            at += k;
        } else {
            if (at + 8 > n) return;
            memcpy (w->to, d + at, 4);
            at += 4;
            if (!nl_32 (w->to)) return;            /* RFC 2132: not for this */
            w->prefix = w->to[0] < 128 ? 8 : w->to[0] < 192 ? 16 : 24;         /* there is nothing else to go by */
            memset (w->to + w->prefix / 8, 0, 4 - w->prefix / 8);
        }
        memcpy (w->via, d + at, 4);
        at += 4;
        inet_ntop (AF_INET, w->to, a, sizeof a); inet_ntop (AF_INET, w->via, b, sizeof b);
        nm_buf_printf (text, "%s%s/%d %s", text->n ? " " : "", a, w->prefix, b);
    }
    if (l->classless && l->classless <= classless) return;             /* 121, then 249, then 33 */
    if (!classless && l->way_n) return;
    memcpy (l->way, way, sizeof way);
    l->way_n = count; l->classless = classless; l->out = 0;
    for (int i = 0; i < count; i++) l->out |= !way[i].prefix;
}

static void
nl_option (struct nl_lease4 *l, int code, const unsigned char *d, size_t n)
{
    struct nm_buf b = { 0 };
    const char *name = NULL;
    char text[256], how = 'x', number[24];

    for (size_t i = 0; i < sizeof nl_known / sizeof *nl_known; i++) if (nl_known[i].code == code) { name = nl_known[i].name; how = nl_known[i].how; }
    if (!n) return;
    switch (code) {
    case 1: if (n != 4 || (l->prefix = nl_bits (d)) < 0) { l->prefix = -1; return; } break;
    case 3: for (size_t i = 0; i + 4 <= n && l->router_n < 8; i += 4) memcpy (l->router[l->router_n++], d + i, 4); break;
    case 6: for (size_t i = 0; i + 4 <= n && l->dns_n < 8; i += 4) memcpy (l->dns[l->dns_n++], d + i, 4); break;
    case 44: for (size_t i = 0; i + 4 <= n && i < 32; i += 4) nm_value_push (&l->wins, inet_ntop (AF_INET, d + i, text, sizeof text), NULL); break;
    case 26: if (n == 2 && nl_16 (d) >= 68) l->mtu = nl_16 (d); break;
    case 51: if (n == 4) l->life = nl_32 (d); return;
    case 53: if (n == 1) l->type = *d; return;
    case 54: if (n == 4) memcpy (l->server, d, 4); return;
    case 58: if (n == 4) l->renew = nl_32 (d); return;
    case 59: if (n == 4) l->rebind = nl_32 (d); return;
    case 50: case 52: case 55: case 57: case 61: case 81: case 82: return;
    }
    switch (how) {
    case 'a': if (n != 4) return; __attribute__ ((fallthrough));
    case 'A':
        if (n % 4) return;
        for (size_t i = 0; i < n; i += 4) { inet_ntop (AF_INET, d + i, text, sizeof text); nm_buf_printf (&b, "%s%s", i ? " " : "", text); }
        break;
    case 'D':
        nl_text (d, n, &b);
        for (char *p = b.s, *q; p && *p; p = q) {                      /* some servers give several */
            q = p + strcspn (p, " ");
            snprintf (text, sizeof text, "%.*s", (int) (q - p), p);
            if ((size_t) (q - p) < sizeof text && nl_name_ok (text)) nm_value_push (&l->domain, text, NULL);
            q += strspn (q, " ");
        }
        break;
    case 's': nl_text (d, n, &b); if (code == 12 && b.n && !nl_name_ok (b.s)) { free (b.s); return; } break;
    case 'n': if (n != 2) return; nm_buf_printf (&b, "%u", nl_16 (d)); break;
    case 'S':
        nl_names (d, n, &l->search);
        for (size_t i = 0; i < l->search.n; i++) nm_buf_printf (&b, "%s%s", i ? " " : "", l->search.item[i]);
        break;
    case 'r': nl_ways (l, d, n, 0, &b); break;
    case 'R': nl_ways (l, d, n, code == 121 ? 1 : 2, &b); break;
    default:
        if (code < 224 || code > 254) return;
        for (size_t i = 0; i < n; i++) nm_buf_printf (&b, "%s%02x", i ? ":" : "", d[i]);
        snprintf (number, sizeof number, "private_%d", code);
        name = number;
    }
    if (b.n) nl_say (&l->said, name, b.s);
    free (b.s);
}

/* An option that comes several times is one, in parts: RFC 3396. */
static int
nl_options (const unsigned char *d, size_t n, struct nm_buf part[256])
{
    size_t at = 0;
    while (at < n && d[at] != 255) {
        if (!d[at]) { at++; continue; }
        if (at + 2 > n || at + 2 + d[at + 1] > n) return -1;
        nm_buf_add (&part[d[at]], (const char *) d + at + 2, d[at + 1]);
        at += 2 + d[at + 1];
    }
    return 0;
}

int
nl_read4 (const unsigned char *d, size_t n, uint32_t xid, const unsigned char mac[6], struct nl_lease4 *l)
{
    struct nm_buf part[256] = { { 0 } };
    char text[32];
    int bad = 0, more = 0;

    memset (l, 0, sizeof *l);
    l->prefix = -1;
    if (n < 241 || d[0] != 2 || d[1] != 1 || d[2] != 6 || nl_32 (d + 4) != xid || memcmp (d + 28, mac, 6) || nl_32 (d + 236) != 0x63825363) return -1;
    memcpy (l->a, d + 16, 4);
    bad = nl_options (d + 240, n - 240, part);
    if (part[52].n) more = part[52].s[0];          /* the fields for names carry options too */
    if (!bad && more & 1) bad = nl_options (d + 108, 128, part);
    if (!bad && more & 2) bad = nl_options (d + 44, 64, part);
    for (int i = 0; i < 256; i++) { if (!bad) nl_option (l, i, (unsigned char *) part[i].s, part[i].n); free (part[i].s); }
    if (bad || (l->type != N4_OFFER && l->type != N4_ACK && l->type != N4_NAK)) return -1;
    if (l->type == N4_NAK) return 0;
    if (!l->life || !nl_32 (l->a) || l->a[0] >= 224 || l->a[0] == 127) return -1;
    if (l->prefix < 0) l->prefix = l->a[0] < 128 ? 8 : l->a[0] < 192 ? 16 : 24;
    if (nl_32 (d + 20)) nl_say (&l->said, "next_server", inet_ntop (AF_INET, d + 20, text, sizeof text));
    if (!(more & 1) && d[108]) { struct nm_buf b = { 0 }; nl_text (d + 108, strnlen ((const char *) d + 108, 128), &b); if (b.n) nl_say (&l->said, "filename", b.s); free (b.s); }
    if (l->life == NL_EVER) { l->renew = l->rebind = NL_EVER; return 0; }
    if (l->life < 10) l->life = 10;                /* or there would be no time to ask again */
    if (!l->rebind || l->rebind >= l->life) l->rebind = l->life / 8 * 7 + 1;
    if (!l->renew || l->renew >= l->rebind) l->renew = l->life / 2 < l->rebind ? l->life / 2 : l->rebind / 2;
    return 0;
}

void
nl_said4 (struct nl_lease4 *l, uint32_t now)
{
    static const char *const asked[] = { "broadcast_address", "domain_name", "domain_name_servers", "domain_search", "host_name", "interface_mtu", "ms_classless_static_routes", "nis_domain", "nis_servers",
        "ntp_servers", "rfc3442_classless_static_routes", "root_path", "routers", "static_routes", "subnet_mask", "time_offset", "wpad" };
    char text[64];
    for (size_t i = 0; i < sizeof asked / sizeof *asked; i++) { snprintf (text, sizeof text, "requested_%s", asked[i]); nl_say (&l->said, text, "1"); }
    nl_say (&l->said, "ip_address", inet_ntop (AF_INET, l->a, text, sizeof text));
    if (nl_32 (l->server)) nl_say (&l->said, "dhcp_server_identifier", inet_ntop (AF_INET, l->server, text, sizeof text));
    snprintf (text, sizeof text, "%u", l->life);
    nl_say (&l->said, "dhcp_lease_time", text);
    if (l->life == NL_EVER) return;
    snprintf (text, sizeof text, "%llu", (unsigned long long) now + l->life);
    nl_say (&l->said, "expiry", text);
}

/* DHCPv6 */

static void
nl_opt6 (struct nl_out *o, int code, const void *d, size_t n)
{
    if (o->n + 4 + n > o->max) { o->bad = 1; return; }
    o->d[o->n++] = code >> 8; o->d[o->n++] = code; o->d[o->n++] = n >> 8; o->d[o->n++] = n;
    if (n) memcpy (o->d + o->n, d, n);
    o->n += n;
}

size_t
nl_write6 (const struct nl_ask6 *q, unsigned char *to, size_t max)
{
    static const unsigned char want[] = { 0, 23, 0, 24, 0, 31, 0, 56, 0, 82 };
    struct nl_out o = { to, 4, max, 0 };
    unsigned char ia[40] = { q->iaid >> 24, q->iaid >> 16, q->iaid >> 8, q->iaid }, name[260], since[2];
    unsigned long t = q->hundredths > 0xffff ? 0xffff : q->hundredths;
    size_t n = 12;
    if (max < 4) return 0;
    to[0] = q->type; to[1] = q->xid >> 16; to[2] = q->xid >> 8; to[3] = q->xid;
    if (q->type == N6_SOLICIT) nl_opt6 (&o, 14, NULL, 0);
    if (q->a) { ia[13] = 5; ia[15] = 24; memcpy (ia + 16, q->a, 16); n = 40; }
    if (q->type != N6_INFORM) nl_opt6 (&o, 3, ia, n);
    if (q->name && q->type != N6_RELEASE && q->type != N6_DECLINE && q->type != N6_INFORM && (n = nl_put_name (name + 1, q->name, strchr (q->name, '.') != NULL))) {
        name[0] = q->name_flags;
        nl_opt6 (&o, 39, name, n + 1);
    }
    if (q->type != N6_RELEASE && q->type != N6_DECLINE) nl_opt6 (&o, 6, want, sizeof want);
    nl_opt6 (&o, 1, q->id, q->id_len);
    if (q->server_len) nl_opt6 (&o, 2, q->server, q->server_len);
    since[0] = t >> 8; since[1] = t;
    nl_opt6 (&o, 8, since, 2);
    return o.bad ? 0 : o.n;
}

/* The next option at *AT; 0 at the end, -1 when it goes too far. */
static int
nl_next6 (const unsigned char *d, size_t n, size_t *at, int *code, const unsigned char **v, size_t *size)
{
    if (*at + 4 > n) return *at == n ? 0 : -1;
    *code = nl_16 (d + *at); *size = nl_16 (d + *at + 2); *v = d + *at + 4;
    if (*at + 4 + *size > n) return -1;
    *at += 4 + *size;
    return 1;
}

int
nl_read6 (const unsigned char *d, size_t n, uint32_t xid, uint32_t iaid, struct nl_lease6 *l)
{
    const unsigned char *v, *w;
    size_t at = 4, size, k, inner;
    int code, r;
    struct nm_buf b = { 0 };
    char text[256];

    memset (l, 0, sizeof *l);
    if (n < 4 || (d[0] != N6_ADVERTISE && d[0] != N6_REPLY) || (nl_32 (d) & 0xffffff) != (xid & 0xffffff)) return -1;
    l->type = d[0];
    while ((r = nl_next6 (d, n, &at, &code, &v, &size)) > 0)
        switch (code) {
        case 1: case 2:
            if (!size || size > 130) return -1;
            if (code == 1) { memcpy (l->id, v, size); l->id_len = size; } else { memcpy (l->server, v, size); l->server_len = size; }
            break;
        case 3:
            if (size < 12 || nl_32 (v) != iaid || l->has) break;
            l->renew = nl_32 (v + 4); l->rebind = nl_32 (v + 8);
            for (k = 12; nl_next6 (v, size, &k, &code, &w, &inner) > 0; ) {
                if (code == 13 && inner >= 2 && nl_16 (w)) l->status = nl_16 (w);
                if (code != 5 || inner < 24 || l->has || !nl_32 (w + 20) || nl_32 (w + 16) > nl_32 (w + 20) || w[0] == 0xff || (w[0] == 0xfe && (w[1] & 0xc0) == 0x80)) continue;
                memcpy (l->a, w, 16);
                l->preferred = nl_32 (w + 16); l->life = nl_32 (w + 20);
                l->has = 1;
            }
            break;
        case 13: if (size >= 2 && nl_16 (v)) l->status = nl_16 (v); break;
        case 14: l->rapid = 1; break;
        case 23: for (k = 0; k + 16 <= size && l->dns_n < 8; k += 16) memcpy (l->dns[l->dns_n++], v + k, 16); break;
        case 24: nl_names (v, size, &l->search); break;
        case 32: if (size == 4) l->refresh = nl_32 (v); break;
        case 39:
            if (size < 2) break;
            {   unsigned char whole[256];          /* it may end without the last byte, when it is not a full name */
                if (size > 254) break;
                memcpy (whole, v + 1, size - 1);
                whole[size - 1] = 0;
                if (nl_dns_name (whole, size, 0, text) && nl_name_ok (text)) nl_say (&l->said, "fqdn_fqdn", text);
            }
            break;
        }
    if (r < 0 || !l->id_len || !l->server_len) return -1;
    for (size_t i = 0; i < l->search.n; i++) nm_buf_printf (&b, "%s%s", i ? " " : "", l->search.item[i]);
    if (b.n) nl_say (&l->said, "dhcp6_domain_search", b.s);
    b.n = 0;
    for (int i = 0; i < l->dns_n; i++) nm_buf_printf (&b, "%s%s", i ? " " : "", inet_ntop (AF_INET6, l->dns[i], text, sizeof text));
    if (b.n) nl_say (&l->said, "dhcp6_name_servers", b.s);
    b.n = 0;
    for (int i = 0; i < l->id_len; i++) nm_buf_printf (&b, "%s%02x", i ? ":" : "", l->id[i]);
    nl_say (&l->said, "dhcp6_client_id", b.s);
    free (b.s);
    if (!l->has) return 0;
    snprintf (text, sizeof text, "%02x:%02x:%02x:%02x", iaid >> 24, iaid >> 16 & 255, iaid >> 8 & 255, iaid & 255);
    nl_say (&l->said, "iaid", text);
    nl_say (&l->said, "ip6_address", inet_ntop (AF_INET6, l->a, text, sizeof text));
    if (l->life == NL_EVER) { l->renew = l->rebind = NL_EVER; return 0; }
    if (l->life < 10) l->life = 10;
    if (!l->rebind || l->rebind >= l->life) l->rebind = l->life / 5 * 4 + 1;
    if (!l->renew || l->renew >= l->rebind) l->renew = l->life / 2 < l->rebind ? l->life / 2 : l->rebind / 2;
    return 0;
}

/* Routers */

int
nl_read_router (const unsigned char *d, size_t n, struct nl_router *r)
{
    static const int pref[4] = { 0, 1, 0, -1 };
    memset (r, 0, sizeof *r);
    if (n < 16 || d[0] != 134 || d[1]) return -1;
    r->hops = d[4]; r->managed = d[5] >> 7; r->other = d[5] >> 6 & 1; r->pref = pref[d[5] >> 3 & 3];
    r->life = nl_16 (d + 6);
    for (size_t at = 16, size; at < n; at += size) {
        const unsigned char *o = d + at;
        if (at + 8 > n || !(size = 8 * o[1]) || at + size > n) return -1;
        if (o[0] == 3 && size == 32 && r->nets < 16) {
            int k = r->nets;
            if (o[2] > 128 || nl_32 (o + 8) > nl_32 (o + 4) || o[16] == 0xff || (o[16] == 0xfe && (o[17] & 0xc0) == 0x80)) continue;
            memcpy (r->net[k].a, o + 16, 16);
            r->net[k].prefix = o[2]; r->net[k].link = o[3] >> 7; r->net[k].self = (o[3] >> 6 & 1) && o[2] == 64;
            r->net[k].life = nl_32 (o + 4); r->net[k].preferred = nl_32 (o + 8);
            for (int i = 0; i < 16; i++) { int left = o[2] - 8 * i; if (left < 8) r->net[k].a[i] &= left <= 0 ? 0 : 0xff << (8 - left); }
            r->nets++;
        } else if (o[0] == 5 && size == 8) { uint32_t m = nl_32 (o + 4); if (m >= 1280 && m <= 65535) r->mtu = m; }
        else if (o[0] == 24 && size <= 24 && r->ways < 16) {
            int k = r->ways;
            if (o[2] > 128 || (o[2] > 64 && size < 24) || (o[2] && size < 16) || (o[3] >> 3 & 3) == 2) continue;
            memcpy (r->way[k].a, o + 8, size - 8);
            r->way[k].prefix = o[2]; r->way[k].pref = pref[o[3] >> 3 & 3]; r->way[k].life = nl_32 (o + 4);
            for (int i = 0; i < 16; i++) { int left = o[2] - 8 * i; if (left < 8) r->way[k].a[i] &= left <= 0 ? 0 : 0xff << (8 - left); }
            r->ways++;
        } else if (o[0] == 25 && size >= 24) {
            for (size_t k = 8; k + 16 <= size && r->dns_n < 16; k += 16) { memcpy (r->dns[r->dns_n].a, o + k, 16); r->dns[r->dns_n++].life = nl_32 (o + 4); }
        } else if (o[0] == 31 && size >= 16) {
            for (size_t k = 8, used; k < size && o[k] && r->searches < 16; k += used) {
                char name[256];
                if (!(used = nl_dns_name (o + 8, size - 8, k - 8, name))) break;
                if (!nl_name_ok (name)) continue;
                strcpy (r->search[r->searches].name, name);
                r->search[r->searches++].life = nl_32 (o + 4);
            }
        }
    }
    return 0;
}
