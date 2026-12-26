/* SPDX-License-Identifier: MIT */
/* Reading and writing connection files. See nm-conn.h.

   What a file says wrongly is left out and the usual value holds, as with
   NetworkManager; only a line that is no key, group or comment refuses the
   file. */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "nm-conn.h"

int nm_json_object (const char *text);
int nm_bond_goes (const struct nm_conn *c, const char *name);
int nm_vf_text (const char *text, struct nm_buf *out);
int nm_tc_parent (const char *text, int filter, struct nm_buf *out);
int nm_tc_text (const char *text, int filter, struct nm_buf *out);

/* --- the plain key file ------------------------------------------------ */

struct kf_key { char *name, *raw; int times; };
struct kf_group { char *name; struct kf_key *key; size_t n; };
struct kf { struct kf_group *group; size_t n; };

static void *
kf_need (void *p)
{
    if (!p) { fputs ("nmcli: out of memory\n", stderr); abort (); }
    return p;
}
static char *kf_cut (const char *s, size_t n) { return kf_need (strndup (s, n)); }

static void
kf_free (struct kf *f)
{
    for (size_t i = 0; i < f->n; i++) {
        for (size_t k = 0; k < f->group[i].n; k++) { free (f->group[i].key[k].name); free (f->group[i].key[k].raw); }
        free (f->group[i].name); free (f->group[i].key);
    }
    free (f->group);
}

static struct kf_group *
kf_find (const struct kf *f, const char *name)
{
    for (size_t i = 0; i < f->n; i++) if (!strcmp (f->group[i].name, name)) return &f->group[i];
    return NULL;
}

static struct kf_key *
kf_key (const struct kf_group *g, const char *name)
{
    for (size_t i = 0; g && i < g->n; i++) if (!strcmp (g->key[i].name, name)) return &g->key[i];
    return NULL;
}

static int
kf_parse (struct kf *f, const char *data, size_t size, char *err, size_t errsize)
{
    struct kf_group *g = NULL;
    const char *end = data + size, *line, *stop, *next, *eq, *k;
    struct kf_key *old;
    char *name;

    for (line = data; line < end; line = next) {
        stop = memchr (line, '\n', end - line);
        next = stop ? stop + 1 : end;
        if (!stop) stop = end;
        if (stop > line && stop[-1] == '\r') stop--;
        while (line < stop && isspace ((unsigned char) *line)) line++;
        if (line == stop || *line == '#') continue;
        if (memchr (line, 0, stop - line)) goto bad;
        if (*line == '[') {
            for (k = stop; k > line && isspace ((unsigned char) k[-1]); k--) ;
            if (k[-1] != ']' || k - line < 3) goto bad;
            name = kf_cut (line + 1, k - line - 2);
            for (k = name; *k && !iscntrl ((unsigned char) *k) && *k != '[' && *k != ']'; k++) ;
            if (*k) { free (name); goto bad; }
            if (!(g = kf_find (f, name))) {
                f->group = kf_need (realloc (f->group, (f->n + 1) * sizeof *f->group));
                g = &f->group[f->n++];
                *g = (struct kf_group) { name, NULL, 0 };
            } else free (name);
            continue;
        }
        if (!(eq = memchr (line, '=', stop - line)) || eq == line) goto bad;
        if (!g) { snprintf (err, errsize, "the file does not begin with a [group]"); return -2; }
        for (k = eq; k > line && isspace ((unsigned char) k[-1]); k--) ;
        name = kf_cut (line, k - line);
        if (strpbrk (name, "[]") && !(strchr (name, '[') && name[strlen (name) - 1] == ']')) { free (name); goto bad; }
        for (eq++; eq < stop && isspace ((unsigned char) *eq); eq++) ;
        if ((old = kf_key (g, name))) { free (name); free (old->raw); old->raw = kf_cut (eq, stop - eq); old->times++; continue; }
        g->key = kf_need (realloc (g->key, (g->n + 1) * sizeof *g->key));
        g->key[g->n++] = (struct kf_key) { name, kf_cut (eq, stop - eq), 1 };
    }
    return 0;
bad:
    snprintf (err, errsize, "this line is neither a key with a value, a [group] nor a comment: %.*s", (int) (stop - line), line);
    return -1;
}

static int
kf_utf8 (const char *s)
{
    const unsigned char *p = (const unsigned char *) s;
    while (*p) {
        int n = *p < 0x80 ? 0 : *p >= 0xc2 && *p < 0xe0 ? 1 : (*p & 0xf0) == 0xe0 ? 2 : *p >= 0xf0 && *p < 0xf5 ? 3 : -1;
        if (n < 0 || (*p == 0xe0 && p[1] < 0xa0) || (*p == 0xed && p[1] > 0x9f) || (*p == 0xf0 && p[1] < 0x90) || (*p == 0xf4 && p[1] > 0x8f)) return 0;
        for (p++; n; n--, p++) if ((*p & 0xc0) != 0x80) return 0;
    }
    return 1;
}

/* Text without its escapes, up to SEP when that is not 0. NULL when an escape
   is unknown. *NEXT is behind the separator, or NULL at the end. */
static char *
kf_unescape (const char *s, char sep, const char **next)
{
    struct nm_buf b = { 0 };
    static const char from[] = "sntr\\", to[] = " \n\t\r\\";
    const char *at;

    nm_buf_add (&b, "", 0);
    for (; *s && !(sep && *s == sep); s++) {
        if (*s != '\\') { nm_buf_add (&b, s, 1); continue; }
        s++;
        if (sep && *s == sep) nm_buf_add (&b, s, 1);
        else if (*s && (at = strchr (from, *s))) nm_buf_add (&b, &to[at - from], 1);
        else { free (b.s); return NULL; }
    }
    if (next) *next = *s ? s + 1 : NULL;
    return b.s;
}
static char *kf_string (const char *raw) { return kf_utf8 (raw) ? kf_unescape (raw, 0, NULL) : NULL; }

/* --- reading ------------------------------------------------------------ */

/* "170;187;204;" as bytes; -1 when it is something else. */
static int
kf_numbers (const char *s, unsigned char *out, int max)
{
    int n = 0;
    if (!*s) return -1;
    while (s[strspn (s, " \t")]) {
        char *end;
        unsigned long v;
        s += strspn (s, " \t");
        if (!isdigit ((unsigned char) *s)) return -1;
        v = strtoul (s, &end, 10);
        end += strspn (end, " \t");
        if (v > 255 || (*end && *end != ';') || n >= max) return -1;
        if (!*end && !n) return -1;             /* one number alone is text */
        out[n++] = v;
        s = *end ? end + 1 : end;
    }
    return n;
}

static void
kf_put_mac (struct nm_buf *b, const unsigned char *mac, int n)
{
    for (int i = 0; i < n; i++) nm_buf_printf (b, "%s%02X", i ? ":" : "", mac[i]);
}

/* Bytes are kept as a hexadecimal text in memory. */
static char *
kf_hex (const unsigned char *s, size_t n)
{
    struct nm_buf b = { 0 };
    nm_buf_add (&b, "", 0);
    for (size_t i = 0; i < n; i++) nm_buf_printf (&b, "%02x", s[i]);
    return b.s;
}

static char *
kf_read_bytes (const char *raw, int ssid, int strict)
{
    char *s = kf_string (raw), *hex;
    size_t len = s ? strlen (s) : 0, k = 0;
    unsigned char *bytes = kf_need (malloc (len + 1));
    int n;

    if (!s) { free (bytes); return NULL; }
    /* the numbers end with a semicolon */
    for (k = len; k && isspace ((unsigned char) s[k - 1]); k--) ;
    n = !strict && k && s[k - 1] != ';' ? -1 : kf_numbers (s, bytes, len + 1);
    if (n < 0 && strict) {                      /* numbers only, also one alone */
        char *end;
        unsigned long one = strtoul (s, &end, 10);
        while (isspace ((unsigned char) *end)) end++;
        n = isdigit ((unsigned char) *s) && !*end && one < 256;
        bytes[0] = one;
    }
    k = 0;
    if (n < 0) {
        for (size_t i = 0; i < len; i++) {
            if (ssid && s[i] == '\\' && s[i + 1] == ';') i++;
            bytes[k++] = s[i];
        }
        n = k;
    }
    hex = kf_hex (bytes, n);
    free (s); free (bytes);
    return hex;
}

static void
kf_base64 (struct nm_buf *b, const unsigned char *s, size_t n)
{
    static const char d[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = s[i] << 16 | (i + 1 < n ? s[i + 1] << 8 : 0) | (i + 2 < n ? s[i + 2] : 0);
        char o[4] = { d[v >> 18], d[v >> 12 & 63], i + 1 < n ? d[v >> 6 & 63] : '=', i + 2 < n ? d[v & 63] : '=' };
        nm_buf_add (b, o, 4);
    }
}

static int
kf_ends (const char *s, const char *end)
{
    size_t n = strlen (s), k = strlen (end);
    return n > k && !strcasecmp (s + n - k, end);
}

/* A certificate: a scheme, the name of a file, or the data themselves. */
static char *
kf_read_cert (const char *raw, const char *dir)
{
    char *s = kf_string (raw);
    struct nm_buf b = { 0 };
    unsigned char *bytes;
    int n;

    if (!s || !*s) { free (s); return NULL; }
    if (!strncmp (s, "pkcs11:", 7)) return s;
    if (!strncmp (s, "data:;base64,", 13) && s[13]) return s;
    if (!strncmp (s, "file://", 7) && s[7]) { memmove (s, s + 7, strlen (s + 7) + 1); return s; }
    bytes = kf_need (malloc (strlen (s) + 2));
    if ((n = kf_numbers (s, bytes, strlen (s) + 1)) < 0) {
        if (strchr (s, '/') || kf_ends (s, ".pem") || kf_ends (s, ".cert") || kf_ends (s, ".crt") || kf_ends (s, ".cer") || kf_ends (s, ".p12") || kf_ends (s, ".der") || kf_ends (s, ".key")) {
            if (*s == '/') { free (bytes); return s; }
            /* a relative name keeps only its last part when it names folders */
            nm_buf_printf (&b, "%s/%s", dir, strrchr (s, '/') ? strrchr (s, '/') + 1 : s);
            free (s); free (bytes);
            return b.s;
        }
        n = strlen (s) + 1;
        memcpy (bytes, s, n);
    }
    nm_buf_puts (&b, "data:;base64,");
    kf_base64 (&b, bytes, n);
    free (s); free (bytes);
    return b.s;
}

/* Items that a list does not take: options of the resolver with a wrong value or
   given twice, what is no UUID, what is no pair of priorities. */
static int
kf_wanted (const struct nm_prop *p, const struct nm_value *v, const char *item)
{
    size_t n;

    if (!strcmp (p->name, "secondaries")) return nm_is_uuid (item);
    if (strstr (p->name, "gress-priority-map")) {
        n = strspn (item, "0123456789");
        return n && item[n] == ':' && item[n + 1] && !item[n + 1 + strspn (item + n + 1, "0123456789")];
    }
    if (strcmp (p->name, "dns-options")) return 1;
    n = strcspn (item, ":");
    if (!*item) return 0;
    /* NAME or NAME:NUMBER */
    if (item[n]) {
        int64_t number;
        if (!n || nm_parse_dec (item + n + 1, INT32_MAX, &number) < 0) return 0;
    }
    for (size_t i = 0; i < v->n; i++) if (!strncmp (v->item[i], item, n + (item[n] == ':')) && (item[n] == ':' || !v->item[i][n])) return 0;
    return 1;
}

static void
kf_read_list (struct nm_setting *s, const struct nm_prop *p, const char *raw)
{
    struct nm_value *v = NULL;
    const char *next = raw;
    char *item;
    int options = !strcmp (p->name, "dns-options");
    unsigned char mac[6];

    if (!kf_utf8 (raw) || !strcmp (p->name, "seen-bssids")) return;
    if (options || !strcmp (p->name, "s390-subchannels")) v = nm_value_make (s, p);
    while (next && *next) {
        if (!(item = kf_unescape (next, ';', &next))) { nm_value_clear (s, p); return; }
        if (!v) v = nm_value_make (s, p);
        if (!strcmp (p->name, "mac-address-denylist") && nm_parse_mac (item, mac, 6) == 6) {
            char text[18];
            snprintf (text, sizeof text, "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
            nm_value_push (v, text, NULL);
        } else if (kf_wanted (p, v, item)) nm_value_push (v, item, NULL);
        free (item);
    }
}

static int
kf_known (const char *names, const char *word)
{
    size_t n = strlen (word);
    for (const char *s = names; s; s = strchr (s, ',') ? strchr (s, ',') + 1 : NULL)
        if (!strncmp (s, word, n) && (!s[n] || s[n] == ',' || s[n] == '=')) return 1;
    return 0;
}

/* A host with an optional name behind '#'. */
int
nm_dns_text (int family, const char *s, struct nm_buf *b)
{
    char ip[64], text[64];
    const char *scheme = !strncmp (s, "dns+tls://", 10) ? "dns+tls://" : !strncmp (s, "dns+udp://", 10) ? "dns+udp://" : "", *port = "";
    size_t n;

    /* dns+tls://IP[:PORT][#NAME], an IPv6 address in brackets */
    if (*scheme) {
        int64_t number;
        const char *name;
        char *zone;
        s += 10;
        if ((*s == '[') != (family == AF_INET6)) return -1;
        n = strcspn (s, *s == '[' ? "]" : ":#");
        if (*s == '[' && (!s[n] || n < 2)) return -1;
        if (n - (*s == '[') >= sizeof ip) return -1;
        memcpy (ip, s + (*s == '['), n - (*s == '[')); ip[n - (*s == '[')] = 0;
        port = s + n + (*s == '[');
        if ((name = strchr (port, '#')) && (!name[1] || scheme[4] == 'u')) return -1;
        number = -1;
        if (*port == ':') {
            size_t k = strspn (port + 1, "0123456789");
            char digits[8];
            if (!k || k > 6 || (port[k + 1] && port[k + 1] != '#')) return -1;
            memcpy (digits, port + 1, k); digits[k] = 0;
            if (nm_parse_dec (digits, 65535, &number) < 0) return -1;
        } else if (*port && *port != '#') return -1;
        if ((zone = strchr (ip, '%'))) {
            /* only addresses of a link belong to one */
            *zone++ = 0;
            if (*s != '[' || strlen (zone) > 15 || strchr (zone, '/') || strncasecmp (ip, "fe", 2) || !strchr ("89abAB", ip[2])) return -1;
            if (!*zone) zone = NULL;
        }
        if (nm_ip_text (family, ip, text) < 0) return -1;
        b->n = 0;
        if (scheme[4] == 'u' && number < 0 && !zone) { nm_buf_puts (b, text); return 0; }
        nm_buf_printf (b, *s == '[' ? "%s[%s" : "%s%s", scheme, text);
        if (zone) nm_buf_printf (b, scheme[4] == 'u' ? "%%%s" : "%%%%%s", zone);
        if (*s == '[') nm_buf_puts (b, "]");
        if (number >= 0) nm_buf_printf (b, ":%d", (int) number);
        nm_buf_puts (b, name ? name : "");
        return 0;
    }
    n = strcspn (s, "#");

    if (n >= sizeof ip || (s[n] && !s[n + 1])) return -1;
    memcpy (ip, s, n); ip[n] = 0;
    if (nm_ip_text (family, ip, text) < 0) return -1;
    b->n = 0;
    nm_buf_puts (b, text); nm_buf_puts (b, s + n);
    return 0;
}



/* ADDRESS/PREFIX,ADDRESS,NUMBER: any of the three separators may stand at each
   place, a prefix that is too large is the usual one. The network goes to OUT,
   the rest to PART; the number of parts, or -1. */
static int
kf_split (int family, char *s, int usual, char out[80], char **part, int max)
{
    char *first = s, *p = s + strcspn (s, "/,;"), ip[64];
    int64_t prefix = usual;
    int n = 0;

    if (*p) {
        size_t k;
        *p++ = 0;
        k = strcspn (p, "/,;");
        if (k ? strspn (p, "0123456789") == k : *p != 0) {
            char last = p[k];
            p[k] = 0;
            if (nm_parse_dec (p, family == AF_INET ? 32 : 128, &prefix) < 0) prefix = usual;
            p += k + (last != 0);
        }
    }
    if (nm_ip_text (family, first, ip) < 0) return -1;
    snprintf (out, 80, "%s/%d", ip, (int) prefix);
    while (*p) {
        size_t k = strcspn (p, "/,;");
        char last = p[k];
        if (n == max) return -1;
        p[k] = 0;
        if (p[strspn (p, "0123456789abcdefABCDEF.:%")]) return -1;
        part[n++] = p;
        p += k + (last != 0);
    }
    return n;
}

int nm_route_options_file (int family, const char *text, struct nm_buf *out);
int nm_rule (int family, const char *text, struct nm_buf *out, char *err, size_t errsize);

static void
kf_read_address (struct nm_setting *s, int family, const char *raw, char **gateway)
{
    const struct nm_prop *p = nm_prop_named (s->section, "addresses");
    char *text = kf_string (raw), *part[1], net[80], ip[64];
    struct nm_value *v = NULL;
    int n;

    if (!text) return;
    if ((n = kf_split (family, text, family == AF_INET ? 24 : 64, net, part, 1)) >= 0) {
        if (n && !*gateway) *gateway = kf_need (strdup (nm_ip_text (family, part[0], ip) < 0 ? part[0] : ip));
        for (size_t i = 0; i < s->n; i++) if (s->value[i].prop == p) v = &s->value[i];
        if (!v) v = nm_value_make (s, p);
        nm_value_push (v, net, NULL);
    }
    free (text);
}

static void
kf_read_route (struct nm_setting *s, int family, const char *raw, const char *options)
{
    const struct nm_prop *p = nm_prop_named (s->section, "routes");
    char *text = kf_string (raw), *part[2], net[80], ip[64] = "", *opts;
    struct nm_buf o = { 0 }, b = { 0 };
    struct nm_value *v = NULL;
    int64_t metric = -1;
    int n;

    if (!text) return;
    if ((n = kf_split (family, text, family == AF_INET ? 24 : 128, net, part, 2)) < 0) goto out;
    /* an IPv6 route may have its metric at once */
    if (n == 1 && family == AF_INET6 && *part[0] && !nm_parse_dec (part[0], UINT32_MAX, &metric)) n = 0;
    if (n > 0 && *part[0] && nm_ip_text (family, part[0], ip) < 0) goto out;
    if (n > 1 && *part[1] && nm_parse_dec (part[1], UINT32_MAX, &metric) < 0) goto out;
    nm_buf_puts (&b, net);
    if (!strcmp (ip, "0.0.0.0") || !strcmp (ip, "::")) *ip = 0;
    if (*ip || metric >= 0) nm_buf_printf (&b, ",%s", *ip ? ip : family == AF_INET ? "0.0.0.0" : "::");
    if (metric >= 0) nm_buf_printf (&b, ",%lld", (long long) metric);
    if (options && (opts = kf_string (options))) { nm_route_options_file (family, opts, &o); free (opts); }
    for (size_t i = 0; i < s->n; i++) if (s->value[i].prop == p) v = &s->value[i];
    if (!v) v = nm_value_make (s, p);
    nm_value_push (v, b.s, o.n ? o.s : NULL);
out:
    free (o.s); free (b.s); free (text);
}

struct kf_numbered { long at; const char *raw, *options; };
static int
kf_by_number (const void *a, const void *b)
{
    const struct kf_numbered *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}

/* NAME1, NAME2 ... (also NAME and NAMEs1) in the order of their numbers. */
static struct kf_numbered *
kf_collect (const struct kf_group *g, const char *name, size_t *count)
{
    struct kf_numbered *list = NULL;
    size_t n = 0, len = strlen (name);
    char key[96];

    for (size_t i = 0; i < g->n; i++) {
        const char *k = g->key[i].name;
        long at = -1;
        if (strncmp (k, name, len)) continue;
        k += len;
        if (!strcmp (name, "routing-rule") ? 0 : !strncmp (k, "es", 2) && !strcmp (name, "address")) k += 2;
        else if (!strcmp (name, "route") && *k == 's') k++;
        if (*k) {
            char *end;
            if (!isdigit ((unsigned char) *k) || (*k == '0' && k[1])) continue;
            errno = 0; at = strtol (k, &end, 10);
            if (*end || errno || at > INT32_MAX) continue;
        } else if (!strcmp (name, "routing-rule") || (!strcmp (name, "address") && !strcmp (g->key[i].name, "addresses"))) {
            if (strcmp (g->key[i].name, "addresses")) continue;
        }
        list = kf_need (realloc (list, (n + 1) * sizeof *list));
        list[n].at = at; list[n].raw = g->key[i].raw;
        snprintf (key, sizeof key, "%s_options", g->key[i].name);
        list[n].options = kf_key (g, key) ? kf_key (g, key)->raw : NULL;
        n++;
    }
    if (n) qsort (list, n, sizeof *list, kf_by_number);
    *count = n;
    return list;
}

static void
kf_read_ip (struct nm_setting *s, const struct kf_group *g)
{
    int family = !strcmp (s->section->name, "ipv4") ? AF_INET : AF_INET6;
    struct kf_numbered *list;
    struct kf_key *k;
    char *gateway = NULL, *text, *item, ip[64];
    struct nm_buf b = { 0 };
    const struct nm_prop *p;
    size_t n;

    if ((k = kf_key (g, "gateway")) && (text = kf_string (k->raw))) {
        if (nm_ip_text (family, text, ip) < 0) gateway = text;
        else { gateway = kf_need (strdup (ip)); free (text); }
    }
    list = kf_collect (g, "address", &n);
    for (size_t i = 0; i < n; i++) kf_read_address (s, family, list[i].raw, &gateway);
    free (list);
    list = kf_collect (g, "route", &n);
    for (size_t i = 0; i < n; i++) kf_read_route (s, family, list[i].raw, list[i].options);
    free (list);
    list = kf_collect (g, "routing-rule", &n);
    p = nm_prop_named (s->section, "routing-rules");
    for (size_t i = 0; i < n; i++) {
        struct nm_value *v = NULL;
        if (!(text = kf_string (list[i].raw))) continue;
        b.n = 0;
        if (!nm_rule (family, text, &b, NULL, 0)) {
            for (size_t j = 0; j < s->n; j++) if (s->value[j].prop == p) v = &s->value[j];
            nm_value_push (v ? v : nm_value_make (s, p), b.s, NULL);
        }
        free (text);
    }
    free (list);
    if (gateway && !strcmp (gateway, family == AF_INET ? "0.0.0.0" : "::")) { free (gateway); gateway = NULL; }
    if (gateway) { nm_value_set (s, nm_prop_named (s->section, "gateway"), gateway); free (gateway); }
    if ((k = kf_key (g, "dns")) && kf_utf8 (k->raw)) {
        const char *next = k->raw;
        struct nm_value *v = NULL;
        while (next && *next) {
            size_t i;
            if (!(item = kf_unescape (next, ';', &next))) break;
            if (!nm_dns_text (family, item, &b)) {
                if (!v) v = nm_value_make (s, nm_prop_named (s->section, "dns"));
                for (i = 0; i < v->n && strcmp (v->item[i], b.s); i++) ;
                if (i == v->n) nm_value_push (v, b.s, NULL);
            }
            free (item);
        }
    }
    free (b.s);
}

/* One property as it stands in the file. */
static void
kf_read_prop (struct nm_setting *s, const struct nm_prop *p, const char *raw, const char *dir, int old)
{
    char *text = NULL, number[32], *end;
    unsigned char mac[32];
    int64_t v;
    int n;

    switch (p->kind) {
    case NM_BOOL: case NM_ONOFF: case NM_TERN:
        if (p->kind == NM_TERN) {
            int metered = !strcmp (p->name, "metered");
            if (!nm_parse_int (raw, -1, 2, &v) && v >= metered && v <= 1 + metered) { snprintf (number, sizeof number, "%d", (int) v); nm_value_set (s, p, number); }
            return;
        }
        n = strcspn (raw, " \t");
        if (raw[n + strspn (raw + n, " \t")]) return;
        if ((n == 4 && !strncmp (raw, "true", 4)) || (n == 1 && *raw == '1')) nm_value_set (s, p, "true");
        else if ((n == 5 && !strncmp (raw, "false", 5)) || (n == 1 && *raw == '0')) nm_value_set (s, p, "false");
        return;
    case NM_INT: case NM_ENUM: case NM_FLAGS:
        if (!strcmp (s->section->name, "ethtool") && (p->kind == NM_INT || p->kind == NM_FLAGS)) {
            if (raw[strspn (raw, "+-0123456789")] || nm_parse_int (raw, INT64_MIN, INT64_MAX, &v) < 0) return;
            snprintf (number, sizeof number, "%u", (unsigned) v);
            nm_value_set (s, p, number);
            return;
        }
        if (!strcmp (p->name, "dhcp-send-hostname") && strpbrk (raw, "xX")) return;
        if (!strcmp (p->name, "addr-gen-mode") || !strcmp (p->name, "dhcp-send-hostname")) {
            for (const char *w = p->names; w; w = strchr (w, ',') ? strchr (w, ',') + 1 : NULL) {
                size_t len = strcspn (w, "=");
                if (strlen (raw) == len && !strncmp (raw, w, len) && strcmp (raw, "default-or-eui64")) {
                    const char *num = w + len + 1;
                    if (*num == '-') return;
                    text = kf_cut (num, strcspn (num, ","));
                    nm_value_set (s, p, text);
                    free (text);
                    return;
                }
            }
        }
        if (nm_parse_int (raw, p->min, p->max, &v) < 0) return;
        /* values only these take; the others are kept as they are */
        if ((!strcmp (p->name, "wep-key-type") || !strcmp (p->name, "parity")) && v > 2) return;
        if ((!strcmp (p->name, "routed-dns") || (!strcmp (p->name, "autoconnect-ports") && old)) && v > 1) return;
        if ((p->kind == NM_FLAGS && strstr (p->name, "-flags") && strstr (p->names, "agent-owned") && v > 7)) return;
        if ((!strcmp (s->section->name, "dcb") && p->kind == NM_FLAGS && v > 7) || (!strcmp (s->section->name, "vlan") && p->kind == NM_FLAGS && v > 15)) return;
        snprintf (number, sizeof number, p->max > INT64_MAX ? "%llu" : "%lld", (long long) v);
        nm_value_set (s, p, number);
        return;
    case NM_CHOICES: case NM_LIST: kf_read_list (s, p, raw); return;
    case NM_MAC:
        if (!(text = kf_string (raw))) return;
        if ((n = kf_numbers (text, mac, sizeof mac)) > 0 || (n = nm_parse_mac (text, mac, sizeof mac)) > 0) {
            struct nm_buf b = { 0 };
            if (n == (!strcmp (s->section->name, "infiniband") ? 20 : !strcmp (s->section->name, "wpan") ? 8 : 6)) { kf_put_mac (&b, mac, n); nm_value_set (s, p, b.s); }
            else if (!strcmp (s->section->name, "wpan")) nm_value_set (s, p, text);
            free (b.s);
        } else if (!strcmp (p->name, "cloned-mac-address") && kf_known ("preserve,permanent,random,stable,stable-ssid", text)) nm_value_set (s, p, text);
        else if (!strcmp (s->section->name, "wpan")) nm_value_set (s, p, text);
        break;
    case NM_SSID: case NM_BYTES:
        if ((text = kf_read_bytes (raw, p->kind == NM_SSID, strcmp (s->section->name, "802-11-wireless") && strcmp (s->section->name, "802-1x")))
            && (*text || strcmp (p->name, "wfd-ies"))) nm_value_set (s, p, text);
        break;
    case NM_CERT:
        if ((text = kf_read_cert (raw, dir))) nm_value_set (s, p, text);
        break;
    case NM_VLANS: case NM_RANGES: case NM_WATCH: case NM_NUMS: case NM_PAIRS:
    case NM_DNS: case NM_ADDR: case NM_ROUTE: case NM_RULE:
    case NM_ALIAS: case NM_TINT: case NM_TBOOL: case NM_TSTR: case NM_TLIST:
        return;
    default:
        if (!(text = kf_string (raw))) return;
        if (!strcmp (p->name, "config") && !nm_json_object (text)) break;
        if (!*text && !strcmp (s->section->name, "802-1x") && p->kind == NM_TEXT && (strstr (p->name, "-match") || !strcmp (p->name, "anonymous-identity") || !strcmp (p->name, "pac-file"))) break;
        if (!strcmp (p->name, "apn") || !strcmp (p->name, "network-id")) for (n = strlen (text); n && isspace ((unsigned char) text[n - 1]); ) text[--n] = 0;
        nm_value_set (s, p, text);
    }
    (void) end;
    free (text);
}

int nm_vlan_text (const char *text, int ranges_only, struct nm_buf *out);
int nm_vf_text (const char *text, struct nm_buf *out);

static void
kf_read_vlans (struct nm_setting *s, const struct nm_prop *p, const char *raw)
{
    char *text = kf_string (raw), *save = NULL;
    struct nm_value *v = NULL;
    struct nm_buf b = { 0 };

    for (char *w = text ? strtok_r (text, ",", &save) : NULL; w; w = strtok_r (NULL, ",", &save)) {
        b.n = 0;
        if (nm_vlan_text (w, p->kind == NM_RANGES, &b) < 0) continue;
        if (!v) v = nm_value_make (s, p);
        nm_value_push (v, b.s, NULL);
    }
    free (b.s); free (text);
}

static char *kf_get_name (const char *s);

static void
kf_read_pairs (struct nm_setting *s, const char *prop, const struct kf_group *g, const char *prefix, const char *others)
{
    const struct nm_prop *p = nm_prop_named (s->section, prop);
    struct nm_value *v = NULL;
    size_t len = strlen (prefix);
    char *text;

    for (size_t i = 0; i < g->n; i++) {
        const char *name = g->key[i].name;
        if (strncmp (name, prefix, len) || !name[len] || strchr (name, '[') || (others && kf_known (others, name))) continue;
        if (!(text = kf_string (g->key[i].raw))) continue;
        if (!v) v = nm_value_make (s, p);
        char *plain = kf_get_name (name + len);
        nm_value_push (v, text, plain);
        free (plain);
        free (text);
    }
}

/* Disciplines, filters and virtual functions; what makes no sense is left out. */
static void
kf_read_tc (struct nm_setting *s, const char *prop, const struct kf_group *g, const char *prefix)
{
    const struct nm_prop *p = nm_prop_named (s->section, prop);
    struct nm_value *v = NULL;
    size_t len = strlen (prefix);

    for (size_t i = 0; i < g->n; i++) {
        const char *name = g->key[i].name + len;
        struct nm_buf key = { 0 }, item = { 0 };
        char *text;
        int64_t at;
        int rc;

        if (strncmp (g->key[i].name, prefix, len) || !(text = kf_string (g->key[i].raw))) continue;
        nm_buf_add (&key, "", 0); nm_buf_add (&item, "", 0);
        if (*prefix == 'v') {
            if (!(rc = nm_parse_dec (name, UINT32_MAX, &at))) { nm_buf_printf (&key, "%lld", (long long) at); rc = nm_vf_text (text, &item); }
        } else if ((rc = nm_tc_parent (name, *prefix == 't', &key)) == 1) { nm_buf_puts (&item, name); rc = 0; }
        else if (!rc) rc = nm_tc_text (text, *prefix == 't', &item);
        if (!rc) {
            if (!v) v = nm_value_make (s, p);
            for (int t = 0; t < g->key[i].times; t++) nm_value_push (v, item.s, key.s);
            /* the functions stand in the order of their numbers */
            for (size_t k = v->n - 1; *prefix == 'v' && k > 0 && strtoll (v->key[k - 1], NULL, 10) > at; k--) {
                char *t = v->key[k]; v->key[k] = v->key[k - 1]; v->key[k - 1] = t;
                t = v->item[k]; v->item[k] = v->item[k - 1]; v->item[k - 1] = t;
            }
        }
        free (key.s); free (item.s); free (text);
    }
}

static void
kf_read_nums (struct nm_setting *s, const struct nm_prop *p, const char *raw)
{
    struct nm_buf b = { 0 };
    int n = 0;
    int64_t v;
    char *text = kf_string (raw), *save = NULL, number[24];
    struct nm_value *into;

    for (char *w = text ? strtok_r (text, ";", &save) : NULL; w; w = strtok_r (NULL, ";", &save), n++)
        if (nm_parse_int (w, 0, UINT32_MAX, &v) < 0) { n = -100; break; }
    free (text);
    if (n != 8) return;
    into = nm_value_make (s, p);
    text = kf_string (raw); save = NULL;
    for (char *w = strtok_r (text, ";", &save); w; w = strtok_r (NULL, ";", &save)) {
        nm_parse_int (w, 0, UINT32_MAX, &v);
        snprintf (number, sizeof number, "%lld", (long long) v);
        nm_value_push (into, number, NULL);
    }
    free (text); free (b.s);
}

static int
kf_wg_key (const char *s)
{
    size_t n = strspn (s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
    return n == 43 && !strcmp (s + 43, "=") && strchr ("AEIMQUYcgkosw048", s[42]);
}

static int
kf_endpoint (const char *s)
{
    const char *colon = strrchr (s, ':');
    int64_t port;
    char host[256];
    size_t n;

    if (!colon || colon == s || nm_parse_int (colon + 1, 1, 65535, &port) < 0 || !isdigit ((unsigned char) colon[1])) return 0;
    if ((n = colon - s) >= sizeof host) return 0;
    if (*s == '[') { memcpy (host, s + 1, n - 1); host[n - 2] = 0; return s[n - 1] == ']' && n > 2; }
    return 1;
}

static void
kf_read_peer (struct nm_conn *c, const char *key, const struct kf_group *g)
{
    struct nm_peer *p;
    struct kf_key *k;
    char *t, net[80];
    int64_t v;

    if (!kf_wg_key (key)) return;
    /* flags that contradict each other */
    if ((k = kf_key (g, "preshared-key-flags")) && !nm_parse_int (k->raw, 0, 7, &v) && v > 2 && v != 4) return;
    c->peer = kf_need (realloc (c->peer, (c->npeers + 1) * sizeof *c->peer));
    p = &c->peer[c->npeers++];
    memset (p, 0, sizeof *p);
    p->key = kf_need (strdup (key));
    if ((k = kf_key (g, "endpoint")) && (t = kf_string (k->raw))) { if (kf_endpoint (t)) p->endpoint = t; else free (t); }
    if ((k = kf_key (g, "persistent-keepalive")) && !nm_parse_int (k->raw, 0, UINT32_MAX, &v) && (v &= 65535) && asprintf (&p->keepalive, "%d", (int) v) < 0) p->keepalive = NULL;
    if ((k = kf_key (g, "preshared-key")) && (t = kf_string (k->raw))) { if (kf_wg_key (t)) p->psk = t; else free (t); }
    if ((k = kf_key (g, "preshared-key-flags")) && !nm_parse_int (k->raw, 0, 7, &v) && asprintf (&p->psk_flags, "%d", (int) v) < 0) p->psk_flags = NULL;
    if ((k = kf_key (g, "allowed-ips")) && kf_utf8 (k->raw)) {
        const char *next = k->raw;
        while (next && *next) {
            char *slash, ip[64];
            int family;
            int64_t prefix;
            if (!(t = kf_unescape (next, ';', &next))) break;
            if ((slash = strchr (t, '/'))) *slash = 0;
            family = strchr (t, ':') ? AF_INET6 : AF_INET;
            prefix = -1;
            if (!nm_ip_text (family, t, ip) && (!slash || !nm_parse_int (slash + 1, 0, family == AF_INET ? 32 : 128, &prefix))) {
                snprintf (net, sizeof net, prefix >= 0 ? "%s/%d" : "%s", ip, (int) prefix);
                p->allowed = kf_need (realloc (p->allowed, (p->nallowed + 1) * sizeof *p->allowed));
                p->allowed[p->nallowed++] = kf_need (strdup (net));
            }
            free (t);
        }
    }
}

static const struct { const char *section, *old, *new; } kf_old_names[] = {
    { "connection", "master", "controller" }, { "connection", "slave-type", "port-type" },
    { "connection", "autoconnect-slaves", "autoconnect-ports" },
    { "802-3-ethernet", "mac-address-blacklist", "mac-address-denylist" },
    { "802-11-wireless", "mac-address-blacklist", "mac-address-denylist" } };

/* The words some sections keep for their own keys, next to free ones. */
#define KF_VPN "service-type,user-name,persistent,timeout,data,secrets"

static void
kf_read_section (struct nm_conn *c, const struct nm_section *section, const struct kf *f, const struct kf_group *g, const char *dir)
{
    struct nm_setting *s = nm_setting_add (c, section);
    const char *name = section->name;
    struct kf_key *k, *old;
    int64_t v;

    for (int i = 0; i < section->count; i++) {
        const struct nm_prop *p = &section->prop[i];
        const char *raw = (k = kf_key (g, p->name)) ? k->raw : NULL;
        if (!raw)
            for (size_t j = 0; j < sizeof kf_old_names / sizeof kf_old_names[0]; j++)
                if (!strcmp (kf_old_names[j].section, name) && !strcmp (kf_old_names[j].new, p->name) && (k = kf_key (g, kf_old_names[j].old))) raw = k->raw;
        /* the old name of this one goes first when it has a value */
        if (!strcmp (p->name, "autoconnect-ports") && (old = kf_key (g, "autoconnect-slaves")) && !nm_parse_int (old->raw, -1, 1, &v)) { k = old; raw = k->raw; }
        if (!raw || (!strcmp (p->name, "gateway") && !strncmp (name, "ipv", 3))) continue;
        if (p->kind == NM_VLANS || p->kind == NM_RANGES) kf_read_vlans (s, p, raw);
        else if (p->kind == NM_NUMS) kf_read_nums (s, p, raw);
        else kf_read_prop (s, p, raw, dir, k->name != NULL && strcmp (k->name, p->name));
    }
    if (!strcmp (name, "ipv4") || !strcmp (name, "ipv6")) {
        if (!nm_value_get (c, name, "dhcp-send-hostname") && (k = kf_key (g, "dhcp-send-hostname-v2"))) kf_read_prop (s, nm_prop_named (section, "dhcp-send-hostname"), k->raw, dir, 0);
        kf_read_ip (s, g);
    }
    else if (!strcmp (name, "bond")) kf_read_pairs (s, "options", g, "", "interface-name");
    else if (!strcmp (name, "vpn")) {
        struct kf_group *secrets = kf_find (f, "vpn-secrets");
        kf_read_pairs (s, "data", g, "", KF_VPN);
        if (secrets) kf_read_pairs (s, "secrets", secrets, "", NULL);
    } else if (!strcmp (name, "tc")) {
        kf_read_tc (s, "qdiscs", g, "qdisc.");
        kf_read_tc (s, "tfilters", g, "tfilter.");
    } else if (!strcmp (name, "sriov")) kf_read_tc (s, "vfs", g, "vf.");
    else if (!strcmp (name, "802-3-ethernet") && (g = kf_find (f, "ethernet-s390-options"))) kf_read_pairs (s, "s390-options", g, "", NULL);
}

/* Whether a file that cannot be read has at least a [group] before its keys. */
int
nm_file_began (const char *data, size_t size)
{
    struct kf f = { 0 };
    char err[512];
    int rc = kf_parse (&f, data, size, err, sizeof err);

    kf_free (&f);
    return rc != -2;
}

struct nm_conn *
nm_file_read (const char *data, size_t size, const char *dir, char *err, size_t errsize)
{
    struct kf f = { 0 };
    struct nm_conn *c = NULL;
    const struct nm_section *section;

    if (kf_parse (&f, data, size, err, errsize) < 0) goto done;
    c = nm_conn_new ();
    for (size_t i = 0; (section = nm_section_at (i)); i++) {
        const struct kf_group *g = kf_find (&f, section->name);
        if (!g) g = kf_find (&f, section->file);
        if (!g) continue;
        if (!strcmp (section->name, "user")) kf_read_pairs (nm_setting_add (c, section), "data", g, "", NULL);
        else kf_read_section (c, section, &f, g, dir);
    }
    for (size_t i = 0; i < f.n; i++)
        if (!strcmp (f.group[i].name, "wireguard")) nm_peers_free (c);       /* the section begins anew */
        else if (!strncmp (f.group[i].name, "wireguard-peer.", 15)) kf_read_peer (c, f.group[i].name + 15, &f.group[i]);
    c->had_ip[0] = nm_setting_get (c, "ipv4") != NULL;
    c->had_ip[1] = nm_setting_get (c, "ipv6") != NULL;
    if (c->npeers) nm_setting_add (c, nm_section_named ("wireguard"));
    /* an old place for the name of the interface */
    if (nm_setting_get (c, "vpn") && !nm_text (c, "connection", "interface-name")) {
        const struct kf_key *k = kf_key (kf_find (&f, "vpn"), "interface-name");
        char *text = k ? kf_string (k->raw) : NULL;
        if (text && *text) nm_put (c, "connection", "interface-name", text);
        free (text);
    }
done:
    kf_free (&f);
    return c;
}

/* --- writing ------------------------------------------------------------ */

static void
kf_escape (struct nm_buf *b, const char *s, char sep)
{
    int first = 1;
    for (; *s; s++) {
        if (*s == ' ' && first) nm_buf_puts (b, "\\s");
        else if (*s == '\t') nm_buf_puts (b, first ? "\\t" : "\t");
        else if (*s == '\n') nm_buf_puts (b, "\\n");
        else if (*s == '\r') nm_buf_puts (b, "\\r");
        else if (*s == '\\') nm_buf_puts (b, "\\\\");
        else if (sep && *s == sep) { nm_buf_add (b, "\\", 1); nm_buf_add (b, s, 1); }
        else nm_buf_add (b, s, 1);
        if (*s != ' ' && *s != '\t') first = 0;
        if (sep && *s == sep) first = 1;
    }
}

static int
kf_nibble (char c) { return isdigit ((unsigned char) c) ? c - '0' : c - 'a' + 10; }

static void
kf_write_bytes (struct nm_buf *b, const char *hex, int ssid)
{
    int plain = ssid;
    struct nm_buf t = { 0 };
    size_t n = strlen (hex);

    for (size_t i = 0; plain && i < n; i += 2) {
        int c = kf_nibble (hex[i]) << 4 | kf_nibble (hex[i + 1]);
        if (c < 0x20 || c > 0x7e) plain = 0;
    }
    if (plain) {
        for (size_t i = 0; i < n; i += 2) {
            char c = kf_nibble (hex[i]) << 4 | kf_nibble (hex[i + 1]);
            if (c == ';') nm_buf_add (&t, "\\", 1);
            nm_buf_add (&t, &c, 1);
        }
        if (t.s) kf_escape (b, t.s, 0);
        free (t.s);
        return;
    }
    for (size_t i = 0; i < n; i += 2) nm_buf_printf (b, "%d;", kf_nibble (hex[i]) << 4 | kf_nibble (hex[i + 1]));
}

struct kf_line { const char *name; const struct nm_value *v; size_t at; };
static int
kf_by_name (const void *a, const void *b)
{
    const char *x = ((const struct kf_line *) a)->name, *y = ((const struct kf_line *) b)->name;
    /* the newer property took the name of the older one, but not its place */
    if (!strncmp (x, "dhcp-send-hostname", 18) && !strncmp (y, "dhcp-send-hostname", 18)) return strcmp (y, x);
    return strcmp (x, y);
}

/* The data of a VPN stand before its properties. */
static int
kf_vpn (const void *a, const void *b)
{
    const struct kf_line *x = a, *y = b;
    int p = x->v->prop->kind != NM_PAIRS, q = y->v->prop->kind != NM_PAIRS;
    return p != q ? p - q : strcmp (x->name, y->name);
}

static void
kf_write_value (struct nm_buf *b, const struct nm_setting *s, const struct nm_value *v, int always)
{
    const struct nm_prop *p = v->prop;
    const char *t = v->n ? v->item[0] : NULL;

    switch (p->kind) {
    case NM_ALIAS: case NM_TINT: case NM_TBOOL: case NM_TSTR: case NM_TLIST: case NM_WATCH: return;
    case NM_ADDR:
        for (size_t i = 0; i < v->n; i++) nm_buf_printf (b, "address%zu=%s\n", i + 1, v->item[i]);
        return;
    case NM_RULE:
        for (size_t i = 0; i < v->n; i++) nm_buf_printf (b, "routing-rule%zu=%s\n", i + 1, v->item[i]);
        return;
    case NM_ROUTE:
        for (size_t i = 0; i < v->n; i++) {
            nm_buf_printf (b, "route%zu=%s\n", i + 1, v->item[i]);
            if (v->key[i]) nm_buf_printf (b, "route%zu_options=%s\n", i + 1, v->key[i]);
        }
        return;
    case NM_VLANS: case NM_RANGES:
        if (!v->n) return;
        nm_buf_printf (b, "%s=", p->name);
        for (size_t i = 0; i < v->n; i++) nm_buf_printf (b, "%s%s", i ? "," : "", v->item[i]);
        nm_buf_puts (b, "\n");
        return;
    case NM_CHOICES: case NM_LIST: case NM_DNS: case NM_NUMS:
        if (!v->n && strcmp (p->name, "dns-options")) return;
        nm_buf_printf (b, "%s=", p->name);
        for (size_t i = 0; i < v->n; i++) { kf_escape (b, v->item[i], ';'); nm_buf_puts (b, ";"); }
        nm_buf_puts (b, "\n");
        return;
    case NM_ENUM:
        if (!strcmp (p->name, "addr-gen-mode") && t && strcmp (t, "2")) {
            static const char *const mode[] = { "eui64", "stable-privacy", "", "default" };
            nm_buf_printf (b, "addr-gen-mode=%s\n", mode[atoi (t) & 3]);
            return;
        }
        break;
    case NM_SSID: case NM_BYTES:
        if (!t) return;
        nm_buf_printf (b, "%s=", p->name);
        kf_write_bytes (b, t, p->kind == NM_SSID && !strcmp (s->section->name, "802-11-wireless"));
        nm_buf_puts (b, "\n");
        return;
    default: break;
    }
    if (!t || (!always && p->usual && !strcmp (t, p->kind == NM_BOOL ? *p->usual == '1' ? "true" : "false" : p->usual))) return;
    nm_buf_printf (b, "%s=", p->name);
    kf_escape (b, t, 0);
    nm_buf_puts (b, "\n");
}

/* Secrets somebody else keeps are not written. */
static int
kf_not_saved (const struct nm_setting *s, const struct nm_prop *p)
{
    char name[96];
    const struct nm_prop *flags;

    if (!(p->flags & NM_SECRET)) return 0;
    if (!strncmp (p->name, "wep-key", 7)) snprintf (name, sizeof name, "wep-key-flags");
    else snprintf (name, sizeof name, "%s-flags", p->name);
    if (!(flags = nm_prop_named (s->section, name))) return 0;
    for (size_t i = 0; i < s->n; i++) if (s->value[i].prop == flags && s->value[i].n) return atoi (s->value[i].item[0]) != 0;
    return 0;
}

/* The names of pairs: what a key of a file cannot have is a backslash with two
   hexadecimal digits. */
static void
kf_put_name (struct nm_buf *b, const char *s)
{
    for (const unsigned char *u = (const unsigned char *) s, *c = u; *c; c++)
        if (*c < 0x20 || *c >= 0x7f || strchr ("[]=", *c) || (*c == ' ' && (c == u || !c[1])) || (*c == '\\' && isxdigit (c[1]) && isxdigit (c[2]))) nm_buf_printf (b, "\\%02X", *c);
        else nm_buf_add (b, (const char *) c, 1);
}

static char *
kf_get_name (const char *s)
{
    char *name = kf_need (strdup (s)), *to = name, two[3] = "";

    for (; *s; s++) {
        if (*s == '\\' && isxdigit ((unsigned char) s[1]) && isxdigit ((unsigned char) s[2]) && (s[1] != '0' || s[2] != '0')) {
            memcpy (two, s + 1, 2);
            *to++ = strtol (two, NULL, 16);
            s += 2;
        } else *to++ = *s;
    }
    *to = 0;
    return name;
}

static void
kf_write_pairs (struct nm_buf *b, const struct nm_value *v, const char *prefix)
{
    struct kf_line *line = kf_need (calloc (v->n + 1, sizeof *line));

    for (size_t i = 0; i < v->n; i++) line[i] = (struct kf_line) { v->key[i], v, i };
    qsort (line, v->n, sizeof *line, kf_by_name);
    for (size_t i = 0; i < v->n; i++) {
        nm_buf_puts (b, prefix); kf_put_name (b, line[i].name); nm_buf_puts (b, "=");
        kf_escape (b, v->item[line[i].at], 0);
        nm_buf_puts (b, "\n");
    }
    free (line);
}

static void
kf_write_section (struct nm_buf *b, const struct nm_conn *c, const struct nm_setting *s)
{
    static const char *const first[] = { "id", "uuid", "type" };
    const struct nm_value *secrets = NULL, *s390 = NULL;
    struct kf_line *line;
    size_t n = 0, total = 0;
    int before = 0, is_connection = !strcmp (s->section->name, "connection");

    if (!strcmp (s->section->name, "vpn") && (secrets = nm_value_get (c, "vpn", "secrets")) && secrets->n && !nm_value_get (c, "vpn", "data") && !nm_number (c, "vpn", "persistent")) {
        /* the sections begin in the order of the properties */
        nm_buf_printf (b, "%s[vpn-secrets]\n", b->n ? "\n" : ""); kf_write_pairs (b, secrets, "");
        before = 1;
    }
    secrets = s390 = NULL;
    nm_buf_printf (b, "%s[%s]\n", b->n ? "\n" : "", s->section->file);
    for (size_t i = 0; i < s->n; i++) total += s->value[i].n + 1;
    line = kf_need (calloc (total + 1, sizeof *line));
    for (int k = 0; is_connection && k < 3; k++) {
        const char *t = nm_text (c, "connection", first[k]);
        const struct nm_section *type;
        if (!t) continue;
        if (k == 2 && (type = nm_section_named (t))) t = type->file;
        nm_buf_printf (b, "%s=", first[k]); kf_escape (b, t, 0); nm_buf_puts (b, "\n");
    }
    for (size_t i = 0; i < s->n; i++) {
        const struct nm_value *v = &s->value[i];
        const char *name = v->prop->name;
        if (is_connection && (!strcmp (name, "id") || !strcmp (name, "uuid") || !strcmp (name, "type"))) continue;
        if (v->prop->kind == NM_PAIRS && !strcmp (name, "secrets")) { secrets = v; continue; }
        if (v->prop->kind == NM_PAIRS && !strcmp (name, "s390-options")) { s390 = v; continue; }
        if (kf_not_saved (s, v->prop)) continue;
        if (v->prop->kind == NM_PAIRS && (!strcmp (s->section->name, "bond") || !strcmp (s->section->name, "vpn")))
            for (size_t k = 0; k < v->n; k++) { if (*s->section->name != 'b' || nm_bond_goes (c, v->key[k])) line[n++] = (struct kf_line) { v->key[k], v, k }; }
        else line[n++] = (struct kf_line) { name, v, 0 };
    }
    qsort (line, n, sizeof *line, !strcmp (s->section->name, "vpn") ? kf_vpn : kf_by_name);
    for (size_t i = 0; i < n; i++) {
        const struct nm_value *v = line[i].v;
        const char *name = v->prop->name;
        if (v->prop->kind != NM_PAIRS)
            kf_write_value (b, s, v, (!strcmp (name, "mode") && !strcmp (s->section->name, "802-11-wireless")) || !strcmp (name, "fec-mode")
                            || (!strcmp (name, "flags") && !strcmp (s->section->name, "vlan")));
        else if (line[i].name != name) {
            kf_put_name (b, line[i].name); nm_buf_puts (b, "="); kf_escape (b, v->item[line[i].at], 0); nm_buf_puts (b, "\n");
        } else if (!strcmp (name, "vfs"))
            for (size_t k = 0; k < v->n; k++) { nm_buf_printf (b, "vf.%s=", v->key[k]); kf_escape (b, v->item[k], 0); nm_buf_puts (b, "\n"); }
        else if (!strcmp (s->section->name, "tc"))
            for (size_t k = 0; k < v->n; k++) { nm_buf_printf (b, "%s.%s=", *name == 'q' ? "qdisc" : "tfilter", v->key[k]); kf_escape (b, v->item[k], 0); nm_buf_puts (b, "\n"); }
        else kf_write_pairs (b, v, "");
    }
    free (line);
    if (secrets && secrets->n && !before) { nm_buf_puts (b, "\n[vpn-secrets]\n"); kf_write_pairs (b, secrets, ""); }
    if (s390 && s390->n) { nm_buf_puts (b, "\n[ethernet-s390-options]\n"); kf_write_pairs (b, s390, ""); }
    if (!strcmp (s->section->name, "wireguard"))
        for (size_t i = 0; i < c->npeers; i++) {
            const struct nm_peer *p = &c->peer[i];
            nm_buf_printf (b, "\n[wireguard-peer.%s]\n", p->key);
            /* a group without a line would be lost */
            if (!p->endpoint && !p->keepalive && !p->nallowed && (!p->psk_flags || !strcmp (p->psk_flags, "4"))) nm_buf_puts (b, "endpoint=\n");
            if (p->endpoint) nm_buf_printf (b, "endpoint=%s\n", p->endpoint);
            if (p->psk && p->psk_flags && !strcmp (p->psk_flags, "0")) nm_buf_printf (b, "preshared-key=%s\n", p->psk);
            if (p->psk_flags && strcmp (p->psk_flags, "4")) nm_buf_printf (b, "preshared-key-flags=%s\n", p->psk_flags);
            if (p->keepalive) nm_buf_printf (b, "persistent-keepalive=%s\n", p->keepalive);
            if (p->nallowed) {
                nm_buf_puts (b, "allowed-ips=");
                for (size_t k = 0; k < p->nallowed; k++) nm_buf_printf (b, "%s;", p->allowed[k]);
                nm_buf_puts (b, "\n");
            }
        }
}

char *
nm_file_write (const struct nm_conn *c, size_t *size)
{
    struct nm_buf b = { 0 };

    nm_buf_add (&b, "", 0);
    for (size_t i = 0; i < c->n; i++) kf_write_section (&b, c, &c->setting[i]);
    if (size) *size = b.n;
    return b.s;
}
