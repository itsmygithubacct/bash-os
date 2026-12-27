/* SPDX-License-Identifier: MIT */
/* From a connection to what the kernel is told: addresses, routes, routing rules, and the link itself. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include "_mbedtls_sha256.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_addr.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

static void *
na_more (void *list, size_t n, size_t size)
{
    if (!(list = realloc (list, (n + 1) * size))) abort ();
    memset ((char *) list + n * size, 0, size);
    return list;
}

static struct nn_way *
na_way (struct nd_conf *f, int index, int family, int prefix, uint32_t metric, uint32_t table, int protocol)
{
    struct nn_way *w;
    f->way = na_more (f->way, f->ways, sizeof *w);
    w = &f->way[f->ways++];
    w->r = (struct nn_route) { .index = index, .family = family, .prefix = prefix, .table = table, .type = RTN_UNICAST, .protocol = protocol, .metric = metric };
    w->scope = -1;
    return w;
}

/* Keeps the first PREFIX bits. */
static void
na_mask (unsigned char *a, int prefix)
{
    for (int i = 0; i < 16; i++) { int left = prefix - 8 * i; if (left < 8) a[i] &= left <= 0 ? 0 : 0xff << (8 - left); }
}

static int
na_within (const struct nd_conf *f, int family, const unsigned char *a)
{
    for (size_t i = 0; i < f->addrs; i++) {
        unsigned char x[16], y[16];
        if (f->addr[i].family != family) continue;
        memcpy (x, a, 16); memcpy (y, f->addr[i].a, 16);
        na_mask (x, f->addr[i].prefix); na_mask (y, f->addr[i].prefix);
        if (!memcmp (x, y, 16)) return 1;
    }
    return 0;
}

/* The value of the option NAME in "a=1,b=2", or NULL. */
static const char *
na_option (const char *all, const char *name, char *to, size_t max)
{
    size_t k = strlen (name);
    for (const char *p = all; p && *p; p += strcspn (p, ","), p += *p == ',')
        if (!strncmp (p, name, k) && p[k] == '=') { snprintf (to, max, "%.*s", (int) strcspn (p + k + 1, ","), p + k + 1); return to; }
    return NULL;
}

static void
na_route (struct nd_conf *f, const char *text, const char *options, int index, int family, uint32_t metric, uint32_t table)
{
    static const struct { const char *name; int what; } numbers[] = { { "mtu", RTAX_MTU }, { "window", RTAX_WINDOW }, { "cwnd", RTAX_CWND }, { "advmss", RTAX_ADVMSS },
        { "initcwnd", RTAX_INITCWND }, { "initrwnd", RTAX_INITRWND }, { "rto_min", RTAX_RTO_MIN }, { "quickack", RTAX_QUICKACK } };
    static const struct { const char *name; int type; } types[] = { { "local", RTN_LOCAL }, { "blackhole", RTN_BLACKHOLE }, { "unreachable", RTN_UNREACHABLE }, { "prohibit", RTN_PROHIBIT }, { "throw", RTN_THROW } };
    char part[3][64] = { "" }, value[64], *slash;
    struct nn_way *w;
    int k = 0;

    for (const char *p = text; k < 3; p++) {       /* TO/PREFIX,VIA,METRIC */
        size_t n = strcspn (p, ",");
        snprintf (part[k++], sizeof part[0], "%.*s", (int) n, p);
        p += n;
        if (!*p) break;
    }
    if ((slash = strchr (part[0], '/'))) *slash++ = 0;
    w = na_way (f, index, family, slash ? atoi (slash) : family == AF_INET ? 32 : 128, *part[2] ? strtoul (part[2], NULL, 10) : metric, table, RTPROT_STATIC);
    inet_pton (family, part[0], w->r.to);
    na_mask (w->r.to, w->r.prefix);
    if (*part[1]) inet_pton (family, part[1], w->r.via);
    if (na_option (options, "table", value, sizeof value)) w->r.table = strtoul (value, NULL, 10);
    if (na_option (options, "src", value, sizeof value)) inet_pton (family, value, w->r.from);
    if (na_option (options, "tos", value, sizeof value)) w->tos = strtoul (value, NULL, 0);
    if (na_option (options, "scope", value, sizeof value)) w->scope = strtoul (value, NULL, 0);
    if (na_option (options, "onlink", value, sizeof value)) w->onlink = !strcmp (value, "true");
    if (na_option (options, "from", value, sizeof value)) {
        w->from6 = 128;
        if ((slash = strchr (value, '/'))) { *slash = 0; w->from6 = atoi (slash + 1); }
        inet_pton (family, value, w->source);
    }
    if (na_option (options, "type", value, sizeof value)) for (size_t i = 0; i < sizeof types / sizeof *types; i++) if (!strcmp (types[i].name, value)) w->r.type = types[i].type;
    for (size_t i = 0; i < sizeof numbers / sizeof *numbers; i++) {
        char lock[32];
        if (na_option (options, numbers[i].name, value, sizeof value)) {
            w->has |= 1u << numbers[i].what;
            w->metric[numbers[i].what] = !strcmp (value, "true") ? 1 : strtoul (value, NULL, 10);
        }
        snprintf (lock, sizeof lock, "lock-%s", numbers[i].name);
        if (na_option (options, lock, value, sizeof value) && !strcmp (value, "true")) w->lock |= 1u << numbers[i].what;
    }
    if (!w->r.table) w->r.table = RT_TABLE_MAIN;
}

/* The words are those that nm_rule has written. */
static void
na_rule (struct nd_conf *f, const char *text, int family)
{
    struct nn_rule *r;
    char copy[512], *save = NULL, *slash;
    snprintf (copy, sizeof copy, "%s", text);
    f->rule = na_more (f->rule, f->rules, sizeof *r);
    r = &f->rule[f->rules++];
    r->family = family; r->type = RTN_UNICAST; r->suppress = -1;
    for (char *w = strtok_r (copy, " ", &save), *v; w; w = strtok_r (NULL, " ", &save)) {
        if (!strcmp (w, "not")) { r->not = 1; continue; }
        if (!(v = strtok_r (NULL, " ", &save))) return;
        if (!strcmp (w, "from") || !strcmp (w, "to")) {
            int from = *w == 'f', n = family == AF_INET ? 32 : 128;
            if ((slash = strchr (v, '/'))) { *slash = 0; n = atoi (slash + 1); }
            inet_pton (family, v, from ? r->from : r->to);
            *(from ? &r->from_len : &r->to_len) = n;
        } else if (!strcmp (w, "priority")) r->priority = strtoul (v, NULL, 10);
        else if (!strcmp (w, "tos")) r->tos = strtoul (v, NULL, 0);
        else if (!strcmp (w, "ipproto")) r->protocol = atoi (v);
        else if (!strcmp (w, "table")) r->table = strtoul (v, NULL, 10);
        else if (!strcmp (w, "suppress_prefixlength")) r->suppress = atoi (v);
        else if (!strcmp (w, "iif")) snprintf (r->in, sizeof r->in, "%s", v);
        else if (!strcmp (w, "oif")) snprintf (r->out, sizeof r->out, "%s", v);
        else if (!strcmp (w, "type")) r->type = *v == 'b' ? RTN_BLACKHOLE : *v == 'u' ? RTN_UNREACHABLE : RTN_PROHIBIT;
        else if (!strcmp (w, "fwmark")) { char *end; r->mark = strtoul (v, &end, 0); r->mask = *end ? strtoul (end + 1, NULL, 0) : UINT32_MAX; }
        else if (!strcmp (w, "uidrange")) { char *end; r->users = 1; r->user[0] = strtoul (v, &end, 10); r->user[1] = *end ? strtoul (end + 1, NULL, 10) : r->user[0]; }
        else if (!strcmp (w, "sport") || !strcmp (w, "dport")) {
            uint16_t *p = *w == 's' ? r->sport : r->dport;
            char *end;
            p[0] = strtoul (v, &end, 10); p[1] = *end ? strtoul (end + 1, NULL, 10) : p[0];
        }
    }
}

/* A secret of this machine that never leaves it: addresses made from it stay the same and tell nobody which card it is. */
#define NA_KEY "/var/lib/NetworkManager/secret_key"
static size_t
na_secret (unsigned char *to, size_t max)
{
    ssize_t n = -1;
    int fd = open (NA_KEY, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { n = read (fd, to, max); close (fd); }
    if (n >= 16) return n;
    if (getentropy (to, 32)) return 0;
    mkdir ("/var/lib/NetworkManager", 0700);
    if ((fd = open (NA_KEY, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600)) >= 0) {
        if (write (fd, to, 32) != 32) unlink (NA_KEY);      /* then it is another one next time */
        close (fd);
    }
    return 32;
}

/* Bytes that are always the same for this connection on this link: RFC 7217. */
void
na_stable (const struct nm_conn *c, const char *name, const char *use, unsigned char out[32])
{
    unsigned char key[256];
    const char *id = nm_text (c, "connection", "stable-id"), *part[4];
    mbedtls_sha256_context h;
    size_t n = na_secret (key, sizeof key);
    if (!id || !*id) id = nm_text (c, "connection", "uuid");
    part[0] = use; part[1] = name; part[2] = id; part[3] = "\xfe\x80";
    mbedtls_sha256_init (&h);
    mbedtls_sha256_starts (&h, 0);
    for (int i = 0; i < 4; i++) mbedtls_sha256_update (&h, (const unsigned char *) part[i], strlen (part[i]) + 1);
    mbedtls_sha256_update (&h, key, n);
    mbedtls_sha256_finish (&h, out);
    mbedtls_sha256_free (&h);
    explicit_bzero (key, sizeof key);
}

/* For a machine without a number of its own. */
void
na_secret_hash (const char *use, unsigned char out[32])
{
    unsigned char key[256];
    mbedtls_sha256_context h;
    size_t n = na_secret (key, sizeof key);
    mbedtls_sha256_init (&h);
    mbedtls_sha256_starts (&h, 0);
    mbedtls_sha256_update (&h, (const unsigned char *) use, strlen (use) + 1);
    mbedtls_sha256_update (&h, key, n);
    mbedtls_sha256_finish (&h, out);
    mbedtls_sha256_free (&h);
    explicit_bzero (key, sizeof key);
}

/* The address of this link in the network PREFIX/64. TURN: how many were taken already. */
void
na_suffix (const struct nm_conn *c, const char *name, const unsigned char mac[6], int ethernet, const unsigned char prefix[16], int turn, unsigned char out[16])
{
    unsigned char hash[32], token[16];
    char use[64] = "ipv6";
    size_t n = 4;
    const char *t = nm_text (c, "ipv6", "token");
    memcpy (out, prefix, 8);
    if (t && *t && prefix[0] != 0xfe && inet_pton (AF_INET6, t, token) == 1) { memcpy (out + 8, token + 8, 8); return; }
    if (nm_number (c, "ipv6", "addr-gen-mode") == 0 && ethernet) {
        const unsigned char e[8] = { mac[0] ^ 2, mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5] };
        memcpy (out + 8, e, 8);
        return;
    }
    for (int i = 0; prefix[0] != 0xfe && i < 8; i++) n += snprintf (use + n, sizeof use - n, " %02x", prefix[i]);
    if (turn) snprintf (use + n, sizeof use - n, " %d", turn);
    na_stable (c, name, use, hash);
    memcpy (out + 8, hash, 8);
}

static void
na_link_local (struct nd_conf *f, const struct nm_conn *c, const struct nn_link *l, int turn)
{
    static const unsigned char here[16] = { 0xfe, 0x80 };
    struct nn_addr *a;
    struct nn_way *w;
    f->addr = na_more (f->addr, f->addrs, sizeof *a);
    a = &f->addr[f->addrs++];
    *a = (struct nn_addr) { .index = l->index, .family = AF_INET6, .prefix = 64, .scope = RT_SCOPE_LINK, .valid = UINT32_MAX, .preferred = UINT32_MAX };
    na_suffix (c, l->name, l->mac, l->mac_len == 6, here, turn, a->own);
    memcpy (a->a, a->own, 16);
    w = na_way (f, l->index, AF_INET6, 64, 1024, RT_TABLE_MAIN, RTPROT_KERNEL);
    w->r.to[0] = 0xfe; w->r.to[1] = 0x80;
}

void
na_add_way (struct nd_conf *f, int index, int family, const unsigned char to[16], int prefix, const unsigned char *via, const unsigned char *from, int protocol, uint32_t metric, uint32_t table, int pref)
{
    static const unsigned char zero[16];
    struct nn_way *w;
    if (via && !memcmp (via, zero, 16)) via = NULL;
    for (size_t i = 0; i < f->ways; i++) {         /* what the connection says comes first */
        const struct nn_route *r = &f->way[i].r;
        if (r->family == family && r->prefix == prefix && r->metric == metric && r->table == (int) table && !memcmp (r->to, to, 16) && (family == AF_INET || !memcmp (r->via, via ? via : zero, 16))) return;
    }
    if (via && family == AF_INET && !na_within (f, family, via)) na_add_way (f, index, family, via, 32, NULL, from, protocol, metric, table, 0);
    w = na_way (f, index, family, prefix, metric, table, protocol);
    memcpy (w->r.to, to, 16);
    if (via) memcpy (w->r.via, via, 16);
    if (from) memcpy (w->r.from, from, 16);
    w->pref = pref;
    if (!prefix && via && table == RT_TABLE_MAIN) f->gateway[family == AF_INET6] = 1;
}

void
na_add_addr (struct nd_conf *f, int index, int family, const unsigned char own[16], int prefix, unsigned flags, uint32_t valid, uint32_t preferred, int protocol, uint32_t metric, uint32_t table)
{
    struct nn_addr *a;
    unsigned char net[16];
    for (size_t i = 0; i < f->addrs; i++) if (f->addr[i].family == family && !memcmp (f->addr[i].own, own, 16)) return;
    f->addr = na_more (f->addr, f->addrs, sizeof *a);
    a = &f->addr[f->addrs++];
    *a = (struct nn_addr) { .index = index, .family = family, .prefix = prefix, .flags = flags, .valid = valid, .preferred = preferred };
    memcpy (a->own, own, 16); memcpy (a->a, own, 16);
    if (family == AF_INET && own[0] == 169 && own[1] == 254) a->scope = RT_SCOPE_LINK;
    if (!protocol || (family == AF_INET && prefix == 32)) return;
    memcpy (net, own, 16);
    na_mask (net, prefix);
    na_add_way (f, index, family, net, prefix, NULL, family == AF_INET ? own : NULL, protocol, metric, table, 0);
    if (family == AF_INET && a->scope == RT_SCOPE_LINK && prefix == 16) {                /* names are asked for by multicast there */
        const unsigned char many[16] = { 224 };
        na_add_way (f, index, family, many, 4, NULL, NULL, RTPROT_STATIC, metric, table, 0);
    }
}

void
na_drop_ways (struct nd_conf *f, const unsigned char *a)
{
    for (size_t i = f->ways; i--; )
        if (f->way[i].r.family == AF_INET && (!a || !memcmp (f->way[i].r.from, a, 16))) memmove (f->way + i, f->way + i + 1, (--f->ways - i) * sizeof *f->way);
    if (!a) f->gateway[0] = 0;
}

int
na_known (const struct nm_conn *c)
{
    const char *duid = nm_text (c, "ipv6", "dhcp-duid");
    return !(duid && nm_word_in ("lease,llt,stable-llt", duid));
}

struct nd_conf *
na_conf (struct nd_dev *v, const struct nn_link *l)
{
    const struct nm_conn *c = v->applied;
    uint32_t metrics[2] = { 0, 0 }, tables[2] = { RT_TABLE_MAIN, RT_TABLE_MAIN };
    struct nd_conf *f = calloc (1, sizeof *f);
    if (!f) abort ();
    for (int six = 0; six < 2; six++) {
        const char *s = six ? "ipv6" : "ipv4", *method = nm_text (c, s, "method"), *gateway = nm_text (c, s, "gateway");
        const struct nm_value *x;
        int family = six ? AF_INET6 : AF_INET;
        int64_t metric = nm_number (c, s, "route-metric"), table = nm_number (c, s, "route-table");
        if (method && six) f->ignore = !strcmp (method, "ignore");
        if (!method || !strcmp (method, "disabled") || !strcmp (method, "ignore")) continue;
        if (metric < 0) metric = v->metric;
        if (!metric && six) metric = 1024;
        if (table <= 0) table = v->table ? v->table : RT_TABLE_MAIN;
        metrics[six] = metric; tables[six] = table;
        for (size_t i = 0; (x = nm_value_get (c, s, "addresses")) && i < x->n; i++) {
            char text[64], *slash;
            struct nn_addr *a;
            struct nn_way *w;
            snprintf (text, sizeof text, "%s", x->item[i]);
            f->addr = na_more (f->addr, f->addrs, sizeof *a);
            a = &f->addr[f->addrs++];
            *a = (struct nn_addr) { .index = l->index, .family = family, .prefix = six ? 128 : 32, .valid = UINT32_MAX, .preferred = UINT32_MAX };
            if ((slash = strchr (text, '/'))) { *slash = 0; a->prefix = atoi (slash + 1); }
            if (inet_pton (family, text, a->own) != 1) { f->addrs--; continue; }
            if (six ? a->own[0] == 0xfe && (a->own[1] & 0xc0) == 0x80 : a->own[0] == 169 && a->own[1] == 254) a->scope = RT_SCOPE_LINK;
            memcpy (a->a, a->own, 16);
            if (a->prefix == (six ? 128 : 32)) continue;
            w = na_way (f, l->index, family, a->prefix, metric, table, RTPROT_KERNEL);
            memcpy (w->r.to, a->own, 16);
            na_mask (w->r.to, a->prefix);
            if (!six) memcpy (w->r.from, a->own, 16);
        }
        for (size_t i = 0; (x = nm_value_get (c, s, "routes")) && i < x->n; i++) na_route (f, x->item[i], x->key ? x->key[i] : NULL, l->index, family, metric, table);
        if (gateway && *gateway) {
            unsigned char via[16] = { 0 };
            inet_pton (family, gateway, via);
            if (!na_within (f, family, via)) memcpy (na_way (f, l->index, family, six ? 128 : 32, metric, table, RTPROT_STATIC)->r.to, via, 16);
            memcpy (na_way (f, l->index, family, 0, metric, table, RTPROT_STATIC)->r.via, via, 16);
            f->gateway[six] = table == RT_TABLE_MAIN;
        }
        if (six) na_link_local (f, c, l, nu_turn (v));                  /* the last one comes first in every list */
        for (size_t i = 0; (x = nm_value_get (c, s, "routing-rules")) && i < x->n; i++) na_rule (f, x->item[i], family);
    }
    if (v->live) nu_extend (v, f, metrics[0], tables[0], metrics[1], tables[1]);
    return f;
}

static int
na_same_addr (const struct nn_addr *a, const struct nn_addr *b)
{
    return a->family == b->family && a->prefix == b->prefix && !memcmp (a->own, b->own, 16);
}

static void
na_failed (const char *what, const struct nd_dev *v)
{
    fprintf (stderr, "NetworkManager: %s of link %d: %s\n", what, v->index, strerror (errno));
}

/* Another connection may have asked for the same rule. */
static int
na_rule_used (const struct nd *d, const struct nd_dev *but, const struct nn_rule *r)
{
    for (size_t i = 0; i < d->devs; i++)
        for (size_t k = 0; d->dev[i] != but && d->dev[i]->conf && k < d->dev[i]->conf->rules; k++) if (!memcmp (&d->dev[i]->conf->rule[k], r, sizeof *r)) return 1;
    return 0;
}

void
na_conf_free (struct nd_dev *v)
{
    if (v->conf) { free (v->conf->addr); free (v->conf->way); free (v->conf->rule); free (v->conf); }
    v->conf = NULL;
}

void
na_apply (struct nd *d, struct nd_dev *v, struct nd_conf *new)
{
    static const struct nd_conf none;
    const struct nd_conf *f = new ? new : &none, *old = v->conf ? v->conf : &none;
    struct nn_addr *there = NULL;
    size_t n = 0, k;

    for (size_t i = 0; i < old->rules; i++) {
        for (k = 0; k < f->rules && memcmp (&f->rule[k], &old->rule[i], sizeof *f->rule); k++) ;
        if (k == f->rules && !na_rule_used (d, v, &old->rule[i])) nn_put_rule (&old->rule[i], 0);
    }
    for (size_t i = 0; i < old->ways; i++) {
        for (k = 0; k < f->ways && memcmp (&f->way[k], &old->way[i], sizeof *f->way); k++) ;
        if (k == f->ways) nn_put_way (&old->way[i], 0);
    }
    /* Addresses nobody asked for go, also those that were there before. */
    for (size_t i = 0; i < d->net.addrs; i++) if (d->net.addr[i].index == v->index && !(d->net.addr[i].family == AF_INET6 && (f->ignore || (f->temporary && d->net.addr[i].flags & IFA_F_TEMPORARY)))) { there = na_more (there, n, sizeof *there); there[n++] = d->net.addr[i]; }
    for (size_t i = 0; i < n; i++) {
        if (new && v->resumed && !nu_has (v, there[i].family == AF_INET6)) continue;
        for (k = 0; k < f->addrs && !na_same_addr (&f->addr[k], &there[i]); k++) ;
        if (k == f->addrs && nn_put_addr (&there[i], 0) && errno != EADDRNOTAVAIL && errno != ENODEV) na_failed ("an old address", v);
    }
    free (there);
    for (size_t i = 0; i < f->addrs; i++) if (nn_put_addr (&f->addr[i], 1)) na_failed ("an address", v);
    /* What needs no router first: the others are reached that way. */
    for (int turn = 0; turn < 3; turn++)
        for (size_t i = 0; i < f->ways; i++) {
            static const unsigned char zero[16];
            const struct nn_route *r = &f->way[i].r;
            if ((r->protocol == RTPROT_KERNEL && r->to[0] == 0xfe ? 2 : memcmp (r->via, zero, 16) != 0) == turn && nn_put_way (&f->way[i], 1)) na_failed ("a route", v);
        }
    for (size_t i = 0; i < f->rules; i++) if (nn_put_rule (&f->rule[i], 1) && errno != EEXIST) na_failed ("a rule", v);
    if (f->mtu && !nm_number (v->applied, "802-3-ethernet", "mtu")) {
        const struct nn_link *l = nn_find (&d->net, v->index);
        if (l && l->mtu != f->mtu) { if (!v->mtu) v->mtu = l->mtu; if (nn_set_mtu (v->index, f->mtu)) na_failed ("the MTU", v); }
    }
    na_conf_free (v);
    v->conf = new;
    nn_read (&d->net);
}

void
na_six_number (const char *name, const char *what, int value)
{
    char path[128], text[16];
    int fd, n = snprintf (text, sizeof text, "%d", value);
    snprintf (path, sizeof path, "/proc/sys/net/ipv6/conf/%s/%s", name, what);
    if ((fd = open (path, O_WRONLY | O_CLOEXEC)) < 0) return;
    if (write (fd, text, n) < 0) { /* without IPv6 there is nothing to switch */ }
    close (fd);
}

static int
na_mac (struct nd_dev *v, const struct nn_link *l, const char *text, unsigned char mac[6])
{
    unsigned char hash[32];
    if (!text || !*text || !strcmp (text, "preserve")) return 0;
    if (!strcmp (text, "permanent")) { if (l->permanent_len != 6) return 0; memcpy (mac, l->permanent, 6); return 1; }
    if (!strcmp (text, "random")) { if (getentropy (mac, 6)) return 0; }
    else if (!strcmp (text, "stable") || !strcmp (text, "stable-ssid")) { na_stable (v->applied, l->name, "mac", hash); memcpy (mac, hash, 6); }
    else return nm_parse_mac (text, mac, 6) == 6;
    mac[0] = (mac[0] & 0xfc) | 2;
    return 1;
}

static void
na_set_mac (const struct nn_link *l, const unsigned char mac[6])
{
    if (!nn_set_mac (l->index, mac)) return;
    if (errno == EBUSY) {
        nn_set_up (l->index, 0);                   /* not every driver does it while the link is up */
        if (!nn_set_mac (l->index, mac)) return;
    }
    fprintf (stderr, "NetworkManager: %s: its address cannot be changed: %s\n", l->name, strerror (errno));
}

void
na_link (struct nd *d, struct nd_dev *v, const struct nn_link *l)
{
    const char *six = nm_text (v->applied, "ipv6", "method");
    int64_t mtu = nk_mtu (v->applied), privacy = nm_number (v->applied, "ipv6", "ip6-privacy");
    const char *own = v->type == ND_BRIDGE ? nm_text (v->applied, "bridge", "mac-address") : NULL;
    unsigned char mac[6];
    int ignored = six && !strcmp (six, "ignore");

    if (v->type == ND_WIFI) {                      /* as it is looking for networks it has another one each time */
        const char *want = nm_text (v->applied, "802-11-wireless", "cloned-mac-address");
        if (!want || !*want || !na_mac (v, l, want, mac)) memcpy (mac, l->permanent_len == 6 ? l->permanent : l->mac, 6);
        if (memcmp (mac, l->mac, 6)) { nn_set_up (l->index, 0); na_set_mac (l, mac); }
    }
    else if (nm_setting_get (v->applied, "802-3-ethernet") && na_mac (v, l, nm_text (v->applied, "802-3-ethernet", "cloned-mac-address"), mac) && memcmp (mac, l->mac, 6)) {
        if (!v->mac_set) { memcpy (v->mac, l->mac, 6); v->mac_set = 1; }
        na_set_mac (l, mac);
    }
    else if (own && nm_parse_mac (own, mac, 6) == 6 && memcmp (mac, l->mac, 6)) na_set_mac (l, mac);
    if (mtu > 0 && mtu != l->mtu) { if (!v->mtu) v->mtu = l->mtu; if (nn_set_mtu (l->index, mtu)) na_failed ("the MTU", v); }
    na_six_number (l->name, "accept_ra", 0);
    na_six_number (l->name, "addr_gen_mode", !ignored);
    na_six_number (l->name, "use_tempaddr", privacy > 0 ? privacy : 0);
    if (privacy > 0 && nm_number (v->applied, "ipv6", "temp-valid-lifetime") > 0) na_six_number (l->name, "temp_valid_lft", nm_number (v->applied, "ipv6", "temp-valid-lifetime"));
    if (privacy > 0 && nm_number (v->applied, "ipv6", "temp-preferred-lifetime") > 0) na_six_number (l->name, "temp_prefered_lft", nm_number (v->applied, "ipv6", "temp-preferred-lifetime"));
    if (ignored) na_six_number (l->name, "disable_ipv6", 1);           /* it makes its address when it is switched on */
    na_six_number (l->name, "disable_ipv6", !six || !strcmp (six, "disabled"));
    if (nn_set_up (l->index, 1)) na_failed ("the state", v);
    nn_read (&d->net);
}

void
na_link_back (struct nd *d, struct nd_dev *v)
{
    struct nn_link *l = nn_find (&d->net, v->index);
    if (l && v->mac_set) na_set_mac (l, v->mac);
    if (l && v->mtu) nn_set_mtu (l->index, v->mtu);
    v->mac_set = v->mtu = 0;
    nn_read (&d->net);
}
