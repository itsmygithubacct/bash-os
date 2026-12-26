/* SPDX-License-Identifier: MIT */
/* Changes of single properties as they are given on a command line: a value
   replaces the old one, or is added to it, or taken from it. See nm-conn.h. */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include "nm-conn.h"

int nm_wifi_channel (const char *band, int64_t c);
extern const char *const nm_s390_options;

/* The change being made. OP is '+', '-' or '='. */
struct ns { struct nm_conn *c; struct nm_setting *s; const struct nm_prop *p; const char *section; char op; char *err; size_t size; int old; };
struct ns_list { char **word; size_t n; };

static int __attribute__ ((format (printf, 2, 3)))
ns_no (struct ns *n, const char *format, ...)
{
    va_list ap;
    va_start (ap, format);
    vsnprintf (n->err, n->size, format, ap);
    va_end (ap);
    return -1;
}

static int ns_is (const struct ns *n, const char *section, const char *prop) { return !strcmp (n->section, section) && !strcmp (n->p->name, prop); }

static void *
ns_need (void *p)
{
    if (!p) abort ();
    return p;
}

/* A copy without the spaces around it, to be freed. */
static char *
ns_strip (const char *s)
{
    size_t k;
    while (isspace ((unsigned char) *s)) s++;
    for (k = strlen (s); k && isspace ((unsigned char) s[k - 1]); k--) ;
    return ns_need (strndup (s, k));
}

static void
ns_free (struct ns_list *l)
{
    for (size_t i = 0; i < l->n; i++) free (l->word[i]);
    free (l->word);
}

/* The parts of S between the characters of SEPS, without spaces around them
   and without empty ones. With ESCAPES a backslash keeps a separator; it stays
   when it stands before anything else. */
static struct ns_list
ns_split (const char *s, const char *seps, int escapes)
{
    struct ns_list l = { NULL, 0 };
    struct nm_buf b = { 0 };

    for (;; s++) {
        size_t keep = b.n;
        if (escapes && *s == '\\' && s[1] && (s[1] == '\\' || strchr (seps, s[1]) || isspace ((unsigned char) s[1]))) {
            nm_buf_add (&b, ++s, 1);
            continue;
        }
        if (*s && !strchr (seps, *s)) { if (keep || !isspace ((unsigned char) *s)) nm_buf_add (&b, s, 1); continue; }
        while (b.n && isspace ((unsigned char) b.s[b.n - 1]) && !(escapes && b.n > 1 && b.s[b.n - 2] == '\\')) b.n--;
        if (b.n) {
            b.s[b.n] = 0;
            l.word = ns_need (realloc (l.word, (l.n + 1) * sizeof *l.word));
            l.word[l.n++] = ns_need (strdup (b.s));
        }
        b.n = 0;
        if (!*s) break;
    }
    free (b.s);
    return l;
}

/* --- words ------------------------------------------------------------- */

/* The one of NAMES ("a,b" or "a=1,b=2") that WORD begins, in any case: 0 and
   its place, or -1 for none and -2 for several. */
static int
ns_begins (const char *names, const char *word, char out[64])
{
    size_t k = strlen (word), n;
    int found = -1;

    for (const char *s = names; s && k; s = strchr (s, ',') ? strchr (s, ',') + 1 : NULL) {
        n = strcspn (s, "=,");
        if (n < k || n > 63 || strncasecmp (s, word, k)) continue;
        if (n == k || found == -1) snprintf (out, 64, "%.*s", (int) n, s);
        if (n == k) return 0;
        found = found == -1 ? 0 : -2;
    }
    return found;
}

/* The number of WORD in "a=1,b=2". */
static int
ns_named (const char *names, const char *word, int any_case, int64_t *v)
{
    size_t k = strlen (word);

    for (const char *s = names; s; s = strchr (s, ',') ? strchr (s, ',') + 1 : NULL)
        if (!(any_case ? strncasecmp (s, word, k) : strncmp (s, word, k)) && s[k] == '=') { *v = strtoll (s + k + 1, NULL, 10); return 0; }
    return -1;
}

/* 1, 0, with OPEN also -1 for "not known"; -2 is none, -3 the begin of two. */
static int
ns_bool (const char *text, int open)
{
    static const char *const words[] = { "true", "yes", "on", "false", "no", "off", "unknown", "default", "ignore" };
    char *w = ns_strip (text), *end;
    size_t k = strlen (w);
    long v;
    int found = -2;

    errno = 0; v = strtol (w, &end, 10);
    if (k && !*end && !errno) found = v == 0 || v == 1 || (open && v == -1) ? (int) v : -2;
    else for (int i = 0; k && i < (open == 2 ? 9 : open ? 8 : 6); i++)
        if (!strncasecmp (words[i], w, k)) {
            int is = i < 3 ? 1 : i < 6 ? 0 : -1;
            if (found != -2 && found != is) { found = -3; break; }
            found = is;
        }
    free (w);
    return found;
}

/* A number in decimal digits with an optional sign and spaces around it. */
static int
ns_number (const char *text, int64_t min, uint64_t max, char out[32])
{
    char *w = ns_strip (text), *d = w;
    uint64_t v;
    int neg = *d == '-', rc = -1;

    if (neg || *d == '+') d++;
    if (*d && !d[strspn (d, "0123456789")]) {
        errno = 0; v = strtoull (d, NULL, 10);
        if (errno || (neg ? v && (min >= 0 || v > (uint64_t) -(min + 1) + 1) : v > max) || (min > 0 && (neg || v < (uint64_t) min))) rc = -2;
        else { snprintf (out, 32, "%s%llu", neg && v ? "-" : "", (unsigned long long) v); rc = 0; }
    }
    free (w);
    return rc;
}

/* Words that stand for a number of some properties. */
static const struct { const char *props, *words; } ns_words[] = {
    { ",connection.autoconnect-retries,", "default=-1,forever=0" },
    { ",ipv4.required-timeout,ipv6.required-timeout,link.tx-queue-length,link.gro-max-size,link.gso-max-segments,link.gso-max-size,link.gso-ipv4-max-size,link.gro-ipv4-max-size,", "default=-1" },
    { ",ipv6.temp-valid-lifetime,ipv6.temp-preferred-lifetime,ipv4.shared-dhcp-lease-time,", "default=0,infinity=2147483647" },
    { ",team.notify-peers-interval,team.mcast-rejoin-interval,team-port.queue-id,team-port.prio,team-port.lacp-key,", "default=0" },
    { ",team.runner-tx-balancer-interval,", "default=50" }, { ",team.runner-min-ports,", "default=1" }, { ",team.runner-sys-prio,", "default=65535" }, { ",team-port.lacp-prio,", "default=255" },
    { ",ipv4.dhcp-timeout,ipv6.dhcp-timeout,ipv6.ra-timeout,", "default=0,infinity=2147483647" },
    { ",ipv4.dad-timeout,", "default=-1,off=0" },
    { ",dcb.app-fcoe-priority,dcb.app-iscsi-priority,dcb.app-fip-priority,", "unset=-1" },
    { ",wpan.page,wpan.channel,infiniband.p-key,", "default=-1" },
    { ",team.notify-peers-count,team.mcast-rejoin-count,", "disabled=0,unset=-1" } };

static int
ns_int (struct ns *n, const char *value, char out[32])
{
    char full[128];
    int64_t v;
    int rc;

    snprintf (full, sizeof full, ",%s.%s,", n->section, n->p->name);
    if (!strcmp (n->p->name, "fwmark") || !strcmp (n->p->name, "pan-id") || !strcmp (n->p->name, "short-address")) {
        unsigned long long most = *n->p->name == 'f' ? UINT32_MAX : 0xffff;
        char *w = ns_strip (value), *end;
        unsigned long long x;
        errno = 0; x = strtoull (w, &end, 16);
        rc = !*w || *end || *w == '-' ? -1 : errno || x > most ? -2 : 0;
        free (w);
        if (rc) return ns_no (n, rc == -1 ? "'%s' is no hexadecimal number" : "'%s' is too big", value);
        snprintf (out, 32, "%llu", x);
        return 0;
    }
    if (!strcmp (n->p->name, "mtu") && !strcmp (value, "auto")) { strcpy (out, "0"); return 0; }
    for (size_t i = 0; i < sizeof ns_words / sizeof ns_words[0]; i++)
        if (strstr (ns_words[i].props, full) && !ns_named (ns_words[i].words, value, 0, &v)) { snprintf (out, 32, "%lld", (long long) v); return 0; }
    if (ns_is (n, "infiniband", "p-key")) {
        char *w = ns_strip (value);
        rc = !strncmp (w, "0x", 2) ? nm_parse_int (w, 0, 0xffff, &v) : ns_number (w, -1, 0xffff, out);
        if (!rc && !strncmp (w, "0x", 2)) snprintf (out, 32, "%lld", (long long) v);
        free (w);
        return rc ? ns_no (n, "'%s' is no partition key", value) : 0;
    }
    rc = ns_number (value, n->p->min, n->p->max, out);
    if (!strcmp (n->p->name, "channel") && !strncmp (n->section, "802-11", 6) && (rc || !nm_wifi_channel (n->section[7] == 'w' ? NULL : "olpc", strtoll (out, NULL, 10)))) return ns_no (n, "'%s' is no channel", value);
    if (!rc) return 0;
    if (rc == -1) return ns_no (n, "'%s' is no number", value);
    return ns_no (n, n->p->max > INT64_MAX ? "'%s' is not from %lld to %llu" : "'%s' is not from %lld to %lld", value, (long long) n->p->min, (long long) n->p->max);
}

/* A number, or a name of the table. */
static int
ns_enum (struct ns *n, const char *text, int64_t *v)
{
    char *w = ns_strip (text);
    int rc = 0;
    const char *digits = *w == '-' ? w + 1 : w;

    if (ns_named (n->p->names, w, 0, v)) {
        int hex = !strncmp (digits, "0x", 2);
        if (!isdigit ((unsigned char) *digits) || (hex ? nm_parse_int (w, INT32_MIN, UINT32_MAX, v) : digits[strspn (digits, "0123456789")] != 0)) rc = -1;
        else if (!hex) {
            errno = 0; *v = strtoll (w, NULL, 10);
            if (errno) rc = -1;
        }
        if (!rc && n->p->kind == NM_ENUM && (*v < INT32_MIN || *v > INT32_MAX)) rc = -1;
        if (!rc && n->p->kind == NM_FLAGS && (*v < 0 || *v > (int64_t) n->p->max)) rc = -1;
    }
    free (w);
    return rc;
}

static int
ns_flags (struct ns *n, const char *text, int64_t *v)
{
    struct ns_list l = ns_split (text, " ,\t\n", 0);
    int dcb = !strcmp (n->section, "dcb"), rc = 0;
    int64_t one;

    *v = 0;
    for (size_t i = 0; !rc && i < l.n; i++) {
        if (!strcmp (l.word[i], "disabled") && !strncmp (n->p->name, "wake-on", 7)) ;
        else if (!strcmp (l.word[i], "none") && !strcmp (n->p->name, "wake-on-lan")) ;
        else if (!strcmp (l.word[i], "default") && !strcmp (n->p->name, "mptcp-flags")) ;
        else if (dcb && ((!ns_named ("disabled=0,enable=1,advertise=2,willing=4", l.word[i], 1, &one)) || (!nm_parse_int (l.word[i], 0, 7, &one) && isdigit ((unsigned char) *l.word[i])))) *v |= one;
        else if (dcb || ns_enum (n, l.word[i], &one)) rc = ns_no (n, "'%s' is no flag; there are: %s", l.word[i], n->p->names);
        else *v |= one;
    }
    if (!rc && strstr (n->p->names, "agent-owned") && *v > 7) rc = ns_no (n, "'%s' has unknown flags", text);
    ns_free (&l);
    return rc;
}

/* --- single values ------------------------------------------------------ */

static int
ns_mac (struct ns *n, const char *text, size_t size, char out[64])
{
    unsigned char mac[32];
    if (nm_parse_mac (text, mac, sizeof mac) != (int) size) return ns_no (n, "'%s' is no hardware address", text);
    for (size_t i = 0; i < size; i++) sprintf (out + i * 3, "%02X%s", mac[i], i + 1 < size ? ":" : "");
    return 0;
}

static void
ns_hex (struct nm_buf *b, const unsigned char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) nm_buf_printf (b, "%02x", s[i]);
}

/* Bytes in hexadecimal: in one piece, with ':' between them, or with SPACES
   as numbers of one or two digits. */
static int
ns_bytes (const char *text, int spaces, struct nm_buf *b)
{
    char *w = ns_strip (text), *s = w;
    size_t n;
    int rc = 0, apart, count = 0;

    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    apart = s[strcspn (s, spaces ? ": \t\n" : ":")] != 0;
    if (!*s || (*s && isspace ((unsigned char) *s))) rc = -1;
    while (!rc && *s) {
        for (n = 0; isxdigit ((unsigned char) s[n]); n++) s[n] = tolower ((unsigned char) s[n]);
        if (!n || (apart && n > 2 && !spaces)) { rc = -1; break; }
        if (spaces && n % 2 && !strchr (s, ':')) { while (n > 2 && *s == '0') { s++; n--; } if (n > 2) { rc = -1; break; } }
        if (apart && n > 2) { rc = -1; break; }
        if (n % 2) { if (n > 1) { rc = -1; break; } nm_buf_puts (b, "0"); }
        nm_buf_add (b, s, n); count++;
        s += n;
        if (*s == ':') { if (!*++s) rc = -1; }
        else if (*s) { if (!spaces || !isspace ((unsigned char) *s)) rc = -1; s += strspn (s, " \t\n"); }
    }
    free (w);
    return rc || !count ? -1 : 0;
}

static char *
ns_file (const char *path, size_t *size, struct ns *n)
{
    struct nm_buf b = { 0 };
    char part[4096];
    size_t k;
    FILE *f = fopen (path, "re");

    if (!f) { ns_no (n, "cannot open '%s': %s", path, strerror (errno)); return NULL; }
    nm_buf_add (&b, "", 0);
    while ((k = fread (part, 1, sizeof part, f)) > 0 && b.n < 8 << 20) nm_buf_add (&b, part, k);
    if (ferror (f)) { ns_no (n, "cannot read '%s': %s", path, strerror (errno)); free (b.s); b.s = NULL; }
    fclose (f);
    *size = b.n;
    return b.s;
}

/* A certificate or key: "pkcs11:..." or a file that looks like one. */
static int
ns_cert (struct ns *n, const char *value)
{
    char *w = ns_strip (value), *data = NULL, *password = NULL, *path;
    int key = strstr (n->p->name, "private-key") != NULL, rc = -1;
    size_t size;

    path = w;
    if (key) {
        char *save = NULL;
        path = strtok_r (w, " \t", &save);
        password = path ? strtok_r (NULL, " \t", &save) : NULL;
        if (!path) path = w;
        if (password && strtok_r (NULL, " \t", &save)) { ns_no (n, "a file and a password are all it takes"); goto done; }
    }
    if (!strncmp (path, "pkcs11:", 7)) {
        if (!path[7]) { ns_no (n, "the address is empty"); goto done; }
    } else {
        if (!strncmp (path, "file://", 7)) path += 7;
        if (!(data = ns_file (path, &size, n))) goto done;
        const unsigned char *u = (const unsigned char *) data;
        int der = size > 4 && u[0] == 0x30 && u[1] >= 0x80;
        if (key ? !der && !strstr (data, "PRIVATE KEY-----") && !strstr (data, "-----BEGIN TSS2") : !der && !strstr (data, "-----BEGIN CERTIFICATE-----")) {
            ns_no (n, "'%s' holds no %s", path, key ? "private key" : "certificate");
            goto done;
        }
    }
    nm_value_set (n->s, n->p, path);
    if (password) {
        char name[64];
        const struct nm_prop *p;
        snprintf (name, sizeof name, "%s-password", n->p->name);
        if ((p = nm_prop_named (n->s->section, name))) nm_value_set (n->s, p, password);
    }
    rc = 0;
done:
    free (data); free (w);
    return rc;
}

/* The texts that are looked at before the whole connection is. */
static int
ns_text (struct ns *n, const char *value)
{
    char mac[64], ip[64];
    int family = !strcmp (n->section, "ipv4") ? AF_INET : AF_INET6;

    if (ns_is (n, "802-3-ethernet", "port")) return ns_no (n, "this cannot be changed");
    if (!strcmp (n->p->name, "gateway") && !strncmp (n->section, "ipv", 3)) {
        char *w = ns_strip (value);
        int bad = nm_ip_text (family, w, ip);
        free (w);
        if (bad) return ns_no (n, "'%s' is no address", value);
        if (!strcmp (ip, family == AF_INET ? "0.0.0.0" : "::")) nm_value_clear (n->s, n->p);
        else nm_value_set (n->s, n->p, ip);
        return 0;
    }
    if (ns_is (n, "802-11-olpc-mesh", "dhcp-anycast-address") || ns_is (n, "802-3-ethernet", "wake-on-lan-password") || ns_is (n, "bridge", "group-address") || ns_is (n, "wifi-p2p", "peer") || ns_is (n, "wimax", "network-name")) {
        if (ns_mac (n, value, 6, mac)) return -1;
        nm_value_set (n->s, n->p, !strcmp (n->section, "wifi-p2p") || !strcmp (n->section, "wimax") ? value : mac);
        return 0;
    }
    if (ns_is (n, "gsm", "sim-operator-id") && (value[strspn (value, "0123456789")] || (strlen (value) != 5 && strlen (value) != 6))) return ns_no (n, "'%s' has not 5 or 6 digits", value);
    if (ns_is (n, "vpn", "service-type") && nm_word_in ("openvpn,vpnc,pptp,openconnect,openswan,libreswan,strongswan,ssh,l2tp,iodine,fortisslvpn", value)) {
        char name[96];
        snprintf (name, sizeof name, "org.freedesktop.NetworkManager.%s", value);
        nm_value_set (n->s, n->p, name);
        return 0;
    }
    if (ns_is (n, "gsm", "apn")) {
        char *w = ns_strip (value);
        nm_value_set (n->s, n->p, w);
        free (w);
        return 0;
    }
    if (ns_is (n, "proxy", "pac-script")) {
        char *data = NULL, *w = ns_strip (value);
        size_t size;
        const char *path = !strncmp (w, "file://", 7) ? w + 7 : w;
        int rc = 0;
        if (!strncmp (w, "js://", 5)) data = ns_need (strdup (w + 5));
        else if (*path == '/' || path != w) { if (!(data = ns_file (path, &size, n))) rc = -1; }
        else data = ns_need (strdup (w));
        if (!rc && !strstr (data, "FindProxyForURL")) rc = ns_no (n, "this is no script with the function FindProxyForURL");
        if (!rc) nm_value_set (n->s, n->p, data);
        free (data); free (w);
        return rc;
    }
    nm_value_set (n->s, n->p, value);
    return 0;
}

static int
ns_scalar (struct ns *n, const char *value)
{
    const struct nm_prop *p = n->p;
    char text[64];
    int64_t v, old;
    int b;
    struct nm_buf hex = { 0 };

    switch (p->kind) {
    case NM_BOOL: case NM_TBOOL:
        if ((b = ns_bool (value, 0)) < 0) return ns_no (n, b == -3 ? "'%s' may be on or off" : "'%s' is neither yes nor no", value);
        /* the usual one is not written; only the runner is active without a word */
        if (p->kind == NM_TBOOL && b == !strcmp (p->name, "runner-active")) nm_value_clear (n->s, p);
        else nm_value_set (n->s, p, b ? "true" : "false");
        /* what the network tells is not told by hand */
        if (ns_is (n, "gsm", "auto-config") && b) for (int i = 0; i < 3; i++) nm_value_clear (n->s, nm_prop_named (n->s->section, i == 0 ? "apn" : i == 1 ? "username" : "password"));
        return 0;
    case NM_ONOFF:
        if ((b = ns_bool (value, 2)) < -1) return ns_no (n, "'%s' is not 'on', 'off' or 'ignore'", value);
        if (b < 0) nm_value_clear (n->s, p); else nm_value_set (n->s, p, b ? "true" : "false");
        return 0;
    case NM_TERN:
        if ((b = ns_bool (value, 1)) < -1) return ns_no (n, "'%s' is not yes, no or default", value);
        if (!strcmp (p->name, "metered") && b < 0) nm_value_clear (n->s, p);
        else if (!strcmp (p->name, "metered")) nm_value_set (n->s, p, b ? "1" : "2");
        else nm_value_set (n->s, p, b < 0 ? "-1" : b ? "1" : "0");
        return 0;
    case NM_INT: case NM_TINT:
        if (ns_int (n, value, text)) return -1;
        if (p->kind == NM_TINT && !strcmp (text, strcmp (p->name, "prio") ? "-1" : "0")) nm_value_clear (n->s, p);
        else nm_value_set (n->s, p, text);
        return 0;
    case NM_ENUM:
        if ((!strcmp (p->name, "dhcp-send-hostname") || !strcmp (p->name, "ip-ping-addresses-require-all") || n->old) && nm_word_in ("yes,no", value)) { nm_value_set (n->s, p, *value == 'y' ? "1" : "0"); return 0; }
        if (n->old && nm_word_in ("true,false", value)) return ns_no (n, "'%s' is none of: default,no,yes", value);
        if (!strcmp (value, "unknown") && nm_word_in ("ip-tunnel,ipvlan,macvlan,tun", n->section)) { nm_value_set (n->s, p, "0"); return 0; }
        if (!strcmp (value, "default") && !strcmp (p->name, "ip6-privacy")) { nm_value_clear (n->s, p); return 0; }
        if (ns_enum (n, value, &v)) return ns_no (n, "'%s' is none of: %s", value, p->names);
        if (n->old && (v < -1 || v > 1)) return ns_no (n, "'%s' is none of: default,no,yes", value);
        if (!strcmp (p->name, "ip6-privacy") && (v < -1 || v > 2)) return ns_no (n, "'%s' is none of: %s", value, p->names);
        if (v < 0 && (!strcmp (p->name, "powersave") || !strcmp (n->section, "ipvlan") || !strcmp (n->section, "macvlan"))) v += (int64_t) UINT32_MAX + 1;
        if (((!strcmp (p->name, "wep-key-type") || !strcmp (p->name, "parity")) && (v < 0 || v > 2)) || (!strcmp (p->name, "routed-dns") && (v < -1 || v > 1))) return ns_no (n, "'%s' is none of: %s", value, p->names);
        snprintf (text, sizeof text, "%lld", (long long) v);
        nm_value_set (n->s, p, text);
        return 0;
    case NM_FLAGS:
        if (ns_is (n, "vlan", "flags")) {
            const char *t = value + strspn (value, " \t");
            if (ns_number (value, 0, 15, text) || isspace ((unsigned char) t[strlen (t) - 1])) return ns_no (n, "'%s' is no number from 0 to 15", value);
            nm_value_set (n->s, p, text);
            return 0;
        }
        if (ns_flags (n, value, &v)) return -1;
        if (n->op != '=' && strcmp (n->section, "dcb") && strcmp (n->section, "ethtool")) {
            old = nm_number (n->c, n->section, p->name);
            v = n->op == '+' ? old | v : old & ~v;
        }
        snprintf (text, sizeof text, "%lld", (long long) v);
        nm_value_set (n->s, p, text);
        return 0;
    case NM_CHOICE: case NM_TSTR:
        if ((b = ns_begins (p->names, value, text))) return ns_no (n, b == -2 ? "'%s' begins several of: %s" : "'%s' is none of: %s", value, p->names);
        nm_value_set (n->s, p, text);
        return 0;
    case NM_MAC:
        if (!strcmp (n->section, "wimax")) { nm_value_set (n->s, p, value); return 0; }
        if (!strcmp (p->name, "cloned-mac-address") && nm_word_in (!strcmp (n->section, "802-3-ethernet") ? "preserve,permanent,random,stable" : "preserve,permanent,random,stable,stable-ssid", value)) { nm_value_set (n->s, p, value); return 0; }
        if (ns_mac (n, value, !strcmp (n->section, "infiniband") ? 20 : !strcmp (n->section, "wpan") ? 8 : 6, text)) return -1;
        nm_value_set (n->s, p, text);
        return 0;
    case NM_SSID:
        if (strlen (value) > 32) return ns_no (n, "'%s' has more than 32 bytes", value);
        ns_hex (&hex, (const unsigned char *) value, strlen (value));
        nm_value_set (n->s, p, hex.s);
        free (hex.s);
        return 0;
    case NM_BYTES:
        if (ns_bytes (value, !strcmp (n->section, "802-1x"), &hex)) { free (hex.s); return ns_no (n, "'%s' is not hexadecimal", value); }
        nm_value_set (n->s, p, hex.s);
        free (hex.s);
        return 0;
    case NM_CERT: return ns_cert (n, value);
    case NM_NUMS: {
        struct ns_list l = { NULL, 0 };
        int64_t max = strstr (p->name, "bandwidth") && strcmp (p->name, "priority-strict-bandwidth") ? 100 : !strcmp (p->name, "priority-group-id") ? 15 : !strcmp (p->name, "priority-traffic-class") ? 7 : 1, sum = 0;
        int rc = 0;
        for (const char *s = value;; s++) {
            size_t k = strcspn (s, ",");
            char *one = ns_need (strndup (s, k));
            l.word = ns_need (realloc (l.word, (l.n + 1) * sizeof *l.word));
            l.word[l.n++] = ns_strip (one);
            free (one);
            if (!*(s += k)) break;
        }
        if (l.n != 8) rc = ns_no (n, "8 numbers with commas between them are needed");
        for (size_t i = 0; !rc && i < 8; i++) {
            if (ns_number (l.word[i], 0, max, text) || (max == 15 && atoi (text) > 7 && atoi (text) != 15)) rc = ns_no (n, "'%s' cannot stand here", l.word[i]);
            else sum += atoi (text);
        }
        if (!rc && !strcmp (p->name, "priority-group-bandwidth") && sum != 100) rc = ns_no (n, "the shares are not 100 together");
        if (!rc) {
            struct nm_value *to = nm_value_make (n->s, p);
            for (size_t i = 0; i < 8; i++) { ns_number (l.word[i], 0, max, text); nm_value_push (to, text, NULL); }
        }
        ns_free (&l);
        return rc;
    }
    default: return ns_text (n, value);
    }
}

/* --- lists ------------------------------------------------------------- */

int nm_route_options (int family, const char *text, struct nm_buf *out, char *err, size_t errsize);
int nm_rule (int family, const char *text, struct nm_buf *out, char *err, size_t errsize);
int nm_vlan_text (const char *text, int ranges_only, struct nm_buf *out);
int nm_vf_text_strict (const char *text, struct nm_buf *out);
int nm_tc_parent (const char *text, int filter, struct nm_buf *out);
int nm_tc_text (const char *text, int filter, struct nm_buf *out);
int nm_dns_text (int family, const char *s, struct nm_buf *b);
int nm_bond_option (const char *name, const char *value, char out[256], char *err, size_t errsize);
int nm_bond_name (const char *word, char out[32]);
int nm_team_watcher (const char *text, struct nm_buf *out, char *err, size_t errsize);
int nm_team_open (struct nm_conn *c, const char *section);
int nm_json_object (const char *text);

/* ADDRESS[/PREFIX] */
static int
ns_net (struct ns *n, int family, const char *text, struct nm_buf *out)
{
    char host[64], ip[64], number[32];
    const char *slash = strchr (text, '/');
    int max = family == AF_INET ? 32 : 128;

    snprintf (number, sizeof number, "%d", max);
    if (slash && ns_number (slash + 1, 0, max, number)) return ns_no (n, "'%s' is no length of a prefix", slash + 1);
    snprintf (host, sizeof host, "%.*s", slash ? (int) (slash - text) : 63, text);
    if (nm_ip_text (family, host, ip)) return ns_no (n, "'%s' is no address", host);
    nm_buf_printf (out, "%s/%s", ip, number);
    return 0;
}

/* NET [HOP] [METRIC] [NAME=VALUE ...] */
static int
ns_route (struct ns *n, int family, const char *text, struct nm_buf *item, struct nm_buf *options)
{
    struct ns_list l = ns_split (text, " \t", 0);
    char ip[64], hop[64] = "", metric[32] = "";
    struct nm_buf o = { 0 };
    int rc = 0;

    if (!l.n || ns_net (n, family, l.word[0], item)) rc = -1;
    for (size_t i = 1; !rc && i < l.n; i++) {
        if (strchr (l.word[i], '=')) nm_buf_printf (&o, "%s%s", o.n ? " " : "", l.word[i]);
        else if (o.n) rc = ns_no (n, "'%s' has to stand before the options", l.word[i]);
        else if (i == 1 && !nm_ip_text (family, l.word[i], ip)) strcpy (hop, ip);
        else if (ns_number (l.word[i], 0, UINT32_MAX, metric)) rc = ns_no (n, "'%s' is neither a gateway nor a metric", l.word[i]);
    }
    if (!strcmp (hop, "0.0.0.0") || !strcmp (hop, "::")) *hop = 0;
    if (!rc && (*hop || *metric)) nm_buf_printf (item, ",%s", *hop ? hop : family == AF_INET ? "0.0.0.0" : "::");
    if (!rc && *metric) nm_buf_printf (item, ",%s", metric);
    if (!rc && o.n) rc = nm_route_options (family, o.s, options, n->err, n->size);
    free (o.s); ns_free (&l);
    return rc;
}

/* [root | parent HANDLE] [handle HANDLE] KIND [NAME VALUE ...] */
static int
ns_tc (struct ns *n, const char *text, struct nm_buf *item, struct nm_buf *key)
{
    int filter = !strcmp (n->p->name, "tfilters"), placed = 0, rc = 0;
    struct ns_list l = ns_split (text, " \t", 0);
    struct nm_buf t = { 0 }, handle = { 0 };
    size_t i;

    for (i = 0; !rc && i < l.n; i++) {
        if (!strcmp (l.word[i], "root") && !placed) { nm_buf_puts (key, "root"); placed = 1; }
        else if (!strcmp (l.word[i], "parent") && !placed && i + 1 < l.n) {
            if (nm_tc_parent (l.word[++i], 1, key) < 0) rc = ns_no (n, "'%s' is no handle", l.word[i]);
            placed = 1;
        } else if (!strcmp (l.word[i], "handle") && !handle.n && i + 1 < l.n) nm_buf_printf (&handle, "handle %s ", l.word[++i]);
        else break;
    }
    if (!rc && !placed && i < l.n && (!strcmp (l.word[i], "ingress") || !strcmp (l.word[i], "clsact"))) { nm_buf_puts (key, "ffff:fff1"); placed = 1; }
    if (!rc && !placed) rc = ns_no (n, "'%s' says neither root nor parent", text);
    if (!rc && i == l.n) rc = ns_no (n, "'%s' names no kind", text);
    if (handle.n) nm_buf_puts (&t, handle.s);
    for (; !rc && i < l.n; i++) nm_buf_printf (&t, "%s%s", t.n && t.s[t.n - 1] != ' ' ? " " : "", l.word[i]);
    if (!rc && nm_tc_text (t.s, filter, item)) rc = ns_no (n, "'%s' cannot be understood", text);
    free (t.s); free (handle.s); ns_free (&l);
    return rc;
}

/* One entry of a list in its one spelling, with a KEY for those that have one. */
static int
ns_item (struct ns *n, const char *text, struct nm_buf *item, struct nm_buf *key)
{
    const struct nm_prop *p = n->p;
    const char *name = p->name;
    int family = !strcmp (n->section, "ipv4") ? AF_INET : AF_INET6, b;
    char word[256], ip[64], err[256];
    char *copy, *eq;

    nm_buf_add (item, "", 0); nm_buf_add (key, "", 0);
    switch (p->kind) {
    case NM_ADDR: return ns_net (n, family, text, item);
    case NM_ROUTE: return ns_route (n, family, text, item, key);
    case NM_RULE: return nm_rule (family, text, item, n->err, n->size);
    case NM_DNS: if (nm_dns_text (family, text, item)) { item->n = 0; nm_buf_puts (item, text); } return 0;
    case NM_VLANS: case NM_RANGES: return nm_vlan_text (text, p->kind == NM_RANGES ? 3 : 2, item) ? ns_no (n, "'%s' is no VLAN or range of them", text) : 0;
    case NM_CHOICES: case NM_TLIST:
        if ((b = ns_begins (p->names, text, word))) return ns_no (n, b == -2 ? "'%s' begins several of: %s" : "'%s' is none of: %s", text, p->names);
        nm_buf_puts (item, word);
        return 0;
    case NM_WATCH: return nm_team_watcher (text, item, n->err, n->size);
    case NM_PAIRS: break;
    default:
        if (!strcmp (name, "permissions")) {
            const char *who = !strncmp (text, "user:", 5) ? text + 5 : text;
            if (!*who || strchr (who, ':')) return ns_no (n, "'%s' is no user", text);
            nm_buf_printf (item, "user:%s:", who);
        } else if (!strcmp (name, "mac-address-denylist")) {
            if (ns_mac (n, text, 6, ip)) return -1;
            nm_buf_puts (item, ip);
        } else if (!strcmp (name, "secondaries")) {
            if (!nm_is_uuid (text)) return ns_no (n, "'%s' is no UUID", text);
            nm_buf_puts (item, text);
        } else if (!strcmp (name, "dhcp-reject-servers")) {
            const char *slash = strchr (text, '/');
            snprintf (word, sizeof word, "%.*s", slash ? (int) (slash - text) : 255, text);
            if (nm_ip_text (AF_INET, word, ip) || (slash && ns_number (slash + 1, 0, 32, word))) return ns_no (n, "'%s' is no address or network", text);
            nm_buf_puts (item, text);
        } else if (strstr (name, "gress-priority-map")) {
            const char *colon = strchr (text, ':');
            size_t k = strspn (text, "0123456789");
            if (n->op == '-' && k && !text[k]) { nm_buf_printf (item, "%s:", text); return 0; }
            if (!colon || !k || text + k != colon || !colon[1] || colon[1 + strspn (colon + 1, "0123456789")]) return ns_no (n, "'%s' is no pair of priorities", text);
            nm_buf_puts (item, text);
        } else nm_buf_puts (item, text);
        return 0;
    }
    /* pairs */
    if (!strcmp (n->section, "tc")) return ns_tc (n, text, item, key);
    copy = ns_strip (text);
    if (!strcmp (name, "vfs")) {
        size_t k = strcspn (copy, " \t");
        char last = copy[k];
        int64_t at;
        copy[k] = 0;
        if (nm_parse_dec (copy, UINT32_MAX, &at) || nm_vf_text_strict (last ? copy + k + 1 : "", item)) b = ns_no (n, "'%s' is no virtual function", text);
        else { nm_buf_printf (key, "%lld", (long long) at); b = 0; }
        free (copy);
        return b;
    }
    for (eq = copy; *eq && *eq != '='; eq++) if (*eq == '\\' && (eq[1] == '=' || eq[1] == '\\')) memmove (eq, eq + 1, strlen (eq));
    if (*eq) {
        char *k, *v;
        *eq = 0;
        k = ns_strip (copy); v = ns_strip (eq + 1);
        nm_buf_puts (key, k); nm_buf_puts (item, v);
        free (k); free (v);
    } else if (n->op != '-') { b = ns_no (n, "'%s' has no '='", text); free (copy); return b; }
    else nm_buf_puts (key, copy);
    free (copy);
    if (!strcmp (p->name, "s390-options")) {
        if ((b = ns_begins (nm_s390_options, key->s, word)) || (n->op != '-' && !*item->s)) return ns_no (n, "'%s' is no option of these, or empty", key->s);
        key->n = 0; nm_buf_puts (key, word);
    }
    if (!strcmp (n->section, "bond")) {
        if ((b = nm_bond_name (key->s, word))) return ns_no (n, b == -2 ? "'%s' begins several options of a bond" : "a bond has no option '%s'", key->s);
        key->n = 0; nm_buf_puts (key, word);
        if (n->op == '-') return 0;
        if (strstr (key->s, "_target")) for (char *t = item->s; *t; t++) if (*t == ' ') *t = ',';
        if (*item->s && nm_bond_option (key->s, item->s, word, err, sizeof err)) {
            /* a mode may be given in any case */
            char *t = ns_need (strdup (item->s));
            for (char *u = t; *u; u++) *u = tolower ((unsigned char) *u);
            b = strcmp (key->s, "mode") ? -1 : nm_bond_option (key->s, t, word, err, sizeof err);
            if (!b) { item->n = 0; nm_buf_puts (item, t); }
            free (t);
            if (b) return ns_no (n, "%s", err);
        }
    }
    return 0;
}

static int
ns_list (struct ns *n, const char *value)
{
    const struct nm_prop *p = n->p;
    const char *seps = p->kind == NM_ADDR || p->kind == NM_ROUTE || p->kind == NM_RULE || p->kind == NM_VLANS || p->kind == NM_RANGES || p->kind == NM_PAIRS || p->kind == NM_WATCH ? "," : " ,\t\n";
    int escapes = !strcmp (n->section, "match") || p->kind == NM_RULE || p->kind == NM_PAIRS || p->kind == NM_DNS || !strcmp (p->name, "secondaries");
    int counted = !(p->kind == NM_VLANS || p->kind == NM_RANGES || (p->kind == NM_PAIRS && strcmp (n->section, "tc")) || strstr (p->name, "gress-priority-map"));
    int again = !strcmp (n->section, "match") || !strcmp (p->name, "dhcp-reject-servers") || !strcmp (p->name, "ip-ping-addresses") || p->kind == NM_VLANS || p->kind == NM_RANGES;
    int whole = !strcmp (p->name, "s390-subchannels"), rc = 0;
    struct ns_list l;
    struct nm_value *v;
    char number[32];

    if (!strcmp (p->name, "seen-bssids")) return ns_no (n, "this cannot be changed");
    if (whole && n->op == '-') return 0;
    if (n->op == '-' && counted && !ns_number (value, 0, UINT32_MAX, number)) {
        if (!(v = nm_value_get (n->c, n->section, p->name))) return 0;
        nm_value_drop (v, strtoull (number, NULL, 10));
        if (!v->n && strcmp (p->name, "dns-options")) nm_value_clear (n->s, p);
        return 0;
    }
    l = ns_split (value, seps, escapes);
    if (whole && l.n != 2 && l.n != 3) rc = ns_no (n, "2 or 3 of them are needed");
    if (!rc && (n->op == '=' || whole)) nm_value_clear (n->s, p);
    v = nm_value_get (n->c, n->section, p->name);
    for (size_t i = 0; !rc && i < l.n; i++) {
        struct nm_buf item = { 0 }, key = { 0 };
        size_t k, len;
        if (!(rc = ns_item (n, l.word[i], &item, &key))) {
            len = item.n;
            /* only the first part of these tells them apart */
            if (!strcmp (p->name, "dns-options") && strchr (item.s, ':')) len = strchr (item.s, ':') - item.s + 1;
            if (item.n && item.s[item.n - 1] == ':' && strstr (p->name, "gress-priority-map") && n->op == '-') len = item.n - 1;
            if (p->kind == NM_ADDR) len = strchr (item.s, '/') - item.s + 1;
            for (k = 0; v && k < v->n; k++)
                if (p->kind == NM_PAIRS && strcmp (n->section, "tc") ? !strcmp (v->key[k], key.s)
                    : !strncmp (v->item[k], item.s, len) && (len < item.n || !v->item[k][len]) && (p->kind != NM_ROUTE || !strcmp (v->key[k] ? v->key[k] : "", key.s)) && (strcmp (n->section, "tc") || !strcmp (v->key[k], key.s))) break;
            if (n->op == '-') { if (v && k < v->n) nm_value_drop (v, k); }
            else if (!key.n && p->kind == NM_PAIRS) ;       /* no name, no pair */
            else {
                int64_t junk;
                if (!strcmp (p->name, "dns-options") && strchr (item.s, ':') && (*item.s == ':' || nm_parse_dec (strchr (item.s, ':') + 1, INT32_MAX, &junk))) { free (item.s); free (key.s); continue; }
                if (!v) v = nm_value_make (n->s, p);
                if (k < v->n && !again) {
                    if (p->kind == NM_PAIRS && strcmp (n->section, "tc")) { free (v->item[k]); v->item[k] = ns_need (strdup (item.s)); }
                    else if (len < item.n) { nm_value_drop (v, k); nm_value_push (v, item.s, key.n ? key.s : NULL); }
                } else nm_value_push (v, item.s, key.n ? key.s : NULL);
            }
        }
        free (item.s); free (key.s);
    }
    if (!rc && !v && !strcmp (p->name, "dns-options")) nm_value_make (n->s, p);
    else if (v && !v->n && strcmp (p->name, "dns-options") && strcmp (n->section, "bond")) nm_value_clear (n->s, p);
    ns_free (&l);
    return rc;
}

static const char *const ns_new_names[][2] = {
    { "master", "controller" }, { "slave-type", "port-type" }, { "autoconnect-slaves", "autoconnect-ports" }, { "mac-address-blacklist", "mac-address-denylist" } };

/* What a WEP key can be: 1 a key, 2 a passphrase, 3 both, 0 neither. */
static int
ns_wep (const char *s)
{
    size_t n = strlen (s), i;
    int key = 0;

    if (n == 10 || n == 26) key = s[strspn (s, "0123456789abcdefABCDEF")] == 0;
    else if (n == 5 || n == 13) { for (i = 0; i < n && isprint ((unsigned char) s[i]); i++) ; key = i == n; }
    return key | (n && n <= 64 ? 2 : 0);
}

/* A key that is set tells its type and is the one in use. */
static int
ns_wep_key (struct ns *n, const char *value, struct nm_buf *say)
{
    int can = ns_wep (value), index = n->p->name[7] - '0';
    int64_t type = nm_number (n->c, n->section, "wep-key-type");
    char text[2] = { '0' + index, 0 };

    if (!can) return ns_no (n, "'%s' is no WEP key", value);
    if (type > 0 && !(can & type)) return ns_no (n, "'%s' is no %s, which the property wep-key-type asks for", value, type == 1 ? "key" : "passphrase");
    if (type <= 0) {
        type = can & 1 ? 1 : 2;
        if (say) nm_buf_printf (say, "Info: WEP key is guessed to be of %s\n", type == 1 ? "1 (key)" : "2 (passphrase)");
        nm_put (n->c, n->section, "wep-key-type", type == 1 ? "1" : "2");
    }
    nm_value_set (n->s, n->p, value);
    if (nm_number (n->c, n->section, "wep-tx-keyidx") != index) {
        if (say) nm_buf_printf (say, "Info: WEP key index set to '%d'\n", index);
        nm_put (n->c, n->section, "wep-tx-keyidx", text);
    }
    return 0;
}

/* A new section and what it begins with. */
struct nm_setting *
nm_setting_begin (struct nm_conn *c, const struct nm_section *section)
{
    static const char *const first[][3] = {
        { "ipv4", "method", "auto" }, { "ipv6", "method", "auto" }, { "ipv6", "addr-gen-mode", "3" }, { "802-11-wireless", "mode", "infrastructure" }, { "802-11-olpc-mesh", "channel", "1" },
        { "adsl", "protocol", "pppoe" }, { "gsm", "apn", "internet" }, { "cdma", "number", "#777" }, { "infiniband", "transport-mode", "datagram" }, { "vlan", "id", "1" } };
    struct nm_setting *s = nm_setting_add (c, section);

    for (size_t i = 0; i < sizeof first / sizeof first[0]; i++) if (!strcmp (first[i][0], section->name)) nm_put (c, first[i][0], first[i][1], first[i][2]);
    return s;
}

int
nm_yes_no (const char *text, int *value)
{
    int v = ns_bool (text, 0);

    if (v < 0) return -1;
    *value = v;
    return 0;
}

int
nm_prop_change (struct nm_conn *c, const struct nm_section *section, const struct nm_prop *p, char op, const char *value, struct nm_buf *say, char *err, size_t errsize)
{
    struct nm_setting *there = nm_setting_get (c, section->name);
    int fresh = !there || !there->n, bad = 0;
    const char *type;
    struct ns n = { c, nm_setting_add (c, section), p, section->name, op, err, errsize, 0 };

    if (fresh) nm_setting_begin (c, section);

    if (p->kind == NM_ALIAS)
        for (int i = 0; i < 4; i++) if (!strcmp (ns_new_names[i][0], p->name)) { n.p = p = nm_prop_named (section, ns_new_names[i][1]); n.old = 1; break; }
    if ((type = nm_text (c, "connection", "type")) && !nm_section_named (type)) return ns_no (&n, "'%s' is no type of a connection", type);
    if (!strcmp (p->name, "seen-bssids") || ns_is (&n, "802-3-ethernet", "port") || ns_is (&n, "connection", "timestamp")) return ns_no (&n, "this cannot be changed");
    /* the text of a team as a whole, or what stands for parts of it */
    if (!strncmp (n.section, "team", 4) && (!*value || op != '-' || p->kind == NM_TLIST || p->kind == NM_WATCH)) {
        if (!strcmp (p->name, "config")) { while (n.s->n) nm_value_clear (n.s, n.s->value[0].prop); }
        else bad = nm_team_open (c, n.section) != 0;
        if (bad && !*value) nm_value_clear (n.s, nm_prop_named (section, "config"));
    }
    if (!*value) {
        if (op == '+') return 0;
        if (ns_is (&n, "connection", "id")) nm_value_set (n.s, p, "");
        else if (ns_is (&n, "ipv6", "addr-gen-mode")) nm_value_set (n.s, p, "3");
        else nm_value_clear (n.s, p);
        return 0;
    }
    if (!strcmp (n.section, "gsm") && nm_word_in ("apn,username,password", p->name) && op != '-') nm_value_clear (n.s, nm_prop_named (section, "auto-config"));
    switch (p->kind) {
    case NM_CHOICES: case NM_LIST: case NM_TLIST: case NM_DNS: case NM_ADDR: case NM_ROUTE: case NM_RULE: case NM_VLANS: case NM_RANGES: case NM_PAIRS: case NM_WATCH:
        return ns_list (&n, value);
    default:
        if (op == '-' && p->kind != NM_ENUM && (p->kind != NM_FLAGS || !strcmp (n.section, "dcb") || !strcmp (n.section, "ethtool") || !strcmp (n.section, "vlan"))) return 0;
        if (!strncmp (p->name, "wep-key", 7) && isdigit ((unsigned char) p->name[7])) return ns_wep_key (&n, value, say);
        if (ns_scalar (&n, value)) return -1;
    }
    if (bad && !nm_value_get (c, n.section, p->name)) nm_value_clear (n.s, nm_prop_named (section, "config"));
    if (say && ns_is (&n, "802-11-wireless-security", "wep-key-type"))
        for (int i = 0; i < 4; i++) {
            char name[] = "wep-key0";
            const char *key;
            name[7] += i;
            if ((key = nm_text (c, n.section, name)) && nm_number (c, n.section, "wep-key-type") > 0 && !(ns_wep (key) & nm_number (c, n.section, "wep-key-type")))
                nm_buf_printf (say, "Warning: '%s' is not compatible with '%s' type, please change or delete the key.\n", name, nm_number (c, n.section, "wep-key-type") == 1 ? "1 (key)" : "2 (passphrase)");
        }
    if (say && p->kind == NM_NUMS) {
        const char *flags = !strcmp (p->name, "priority-flow-control") ? "priority-flow-control-flags" : "priority-group-flags";
        if (!(nm_number (c, "dcb", flags) & 1)) nm_buf_printf (say, "Warning: changes will have no effect until '%s' includes 1 (enabled)\n", flags);
    }
    return 0;
}
