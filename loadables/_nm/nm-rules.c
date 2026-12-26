/* SPDX-License-Identifier: MIT */
/* Options of routes, routing rules, VLAN ranges and virtual functions: from the
   text a person writes to the one spelling that is kept. See nm-conn.h. */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "nm-conn.h"

int nm_route_options (int family, const char *text, struct nm_buf *out, char *err, size_t errsize);
int nm_route_options_file (int family, const char *text, struct nm_buf *out);
int nm_rule (int family, const char *text, struct nm_buf *out, char *err, size_t errsize);
int nm_vlan_text (const char *text, int ranges_only, struct nm_buf *out);
int nm_vf_text (const char *text, struct nm_buf *out);

static int
nr_bool (const char *s)
{
    static const char *const yes[] = { "true", "yes", "on", "1" }, *const no[] = { "false", "no", "off", "0" };
    for (int i = 0; i < 4; i++) { if (!strcasecmp (s, yes[i])) return 1; if (!strcasecmp (s, no[i])) return 0; }
    return -1;
}

/* Kinds: b yes or no, u 32 bits, 8 a byte, a an address, n a network, t a type */
static const struct { const char *name; char kind; int family; } nr_route[] = {
    { "advmss", 'u', 0 }, { "cwnd", 'u', 0 }, { "from", 'n', AF_INET6 }, { "initcwnd", 'u', 0 }, { "initrwnd", 'u', 0 },
    { "lock-advmss", 'b', 0 }, { "lock-cwnd", 'b', 0 }, { "lock-initcwnd", 'b', 0 }, { "lock-initrwnd", 'b', 0 }, { "lock-mtu", 'b', 0 }, { "lock-window", 'b', 0 },
    { "mtu", 'u', 0 }, { "onlink", 'b', 0 }, { "quickack", 'b', 0 }, { "rto_min", 'u', 0 }, { "scope", '8', AF_INET }, { "src", 'a', 0 }, { "table", 'u', 0 },
    { "tos", '8', AF_INET }, { "type", 't', 0 }, { "weight", 'w', AF_INET }, { "window", 'u', 0 } };
#define NR_ROUTE ((int) (sizeof nr_route / sizeof nr_route[0]))

/* A decimal number, spaces around it do not matter. */
static int
nr_number (const char *text, uint64_t max, int64_t *v)
{
    char digits[24];
    size_t k;

    text += strspn (text, " \t");
    k = strspn (text, "0123456789");
    if (!k || k >= sizeof digits || text[k + strspn (text + k, " \t")]) return -1;
    memcpy (digits, text, k); digits[k] = 0;
    return nm_parse_dec (digits, max, v);
}

static int
nr_route_value (int family, int i, const char *text, int keep, char out[96])
{
    static const char *const types[] = { "unicast", "local", "blackhole", "unreachable", "prohibit", "throw" };
    char ip[64], part[64];
    const char *slash;
    int64_t v;

    switch (nr_route[i].kind) {
    case 'b':
        if ((slash = text + strcspn (text, " \t")) - text >= 8) return -1;
        memcpy (part, text, slash - text); part[slash - text] = 0;
        if (text[strlen (part) + strspn (text + strlen (part), " \t")] || (v = nr_bool (part)) < 0) return -1;
        strcpy (out, v ? "true" : "false");
        return 0;
    case 'u': case '8': case 'w':
        if (nr_number (text, nr_route[i].kind == 'u' ? UINT32_MAX : nr_route[i].kind == 'w' ? 256 : 255, &v) < 0) return -1;
        snprintf (out, 96, "%lld", (long long) v);
        return 0;
    case 't':
        for (size_t k = 0; k < sizeof types / sizeof types[0]; k++) if (!strcmp (types[k], text)) { strcpy (out, text); return 0; }
        return -1;
    case 'n':
        if ((slash = strchr (text, '/')) && slash - text < 64) {
            memcpy (part, text, slash - text); part[slash - text] = 0;
            if (nm_parse_int (slash + 1, 0, family == AF_INET ? 32 : 128, &v) < 0 || nm_ip_text (family, part, ip) < 0) return -1;
            if (keep) snprintf (out, 96, "%s", text); else snprintf (out, 96, "%s/%d", ip, (int) v);
            return 0;
        }
        /* fall through */
    default:
        if (nm_ip_text (family, text, ip) < 0) return -1;
        strcpy (out, keep ? text : ip);
        return 0;
    }
}

/* The options as they stand in a file, parted by commas. One that is unknown
   or stands twice ends them; a number or a yes or no that is none voids them
   all; an address or a type that is none, and what the family has not, is left
   out. */
int
nm_route_options_file (int family, const char *text, struct nm_buf *out)
{
    char value[NR_ROUTE][96], word[128];
    int set[NR_ROUTE] = { 0 }, i, n = 0;

    while (*text) {
        size_t k = 0;
        char *eq;
        for (; *text && *text != ','; text++) {
            if (*text == '\\' && text[1]) text++;
            if (k < sizeof word - 1) word[k++] = *text;
        }
        word[k] = 0;
        if (*text) text++;
        if (!k) continue;
        if ((eq = strchr (word, '='))) *eq++ = 0;
        for (i = 0; i < NR_ROUTE && strcmp (nr_route[i].name, word); i++) ;
        if (i == NR_ROUTE || set[i]) break;
        set[i] = 1;
        if (nr_route[i].kind == 'w') {
            int64_t v;
            if (nr_number (eq ? eq : "", UINT32_MAX, &v) < 0) return 0;
            if (v > 256) set[i] = 2;
        }
        if (set[i] == 1 && nr_route_value (family, i, eq ? eq : "", 1, value[i]) < 0) {
            if (!strchr ("atn", nr_route[i].kind)) return 0;
            set[i] = 2;
        }
        if (nr_route[i].family && nr_route[i].family != family) set[i] = 2;
    }
    for (i = 0; i < NR_ROUTE; i++) if (set[i] == 1) nm_buf_printf (out, "%s%s=%s", n++ ? "," : "", nr_route[i].name, value[i]);
    return 0;
}

/* NAME=VALUE pairs parted by spaces or commas, into "a=1,b=2" sorted by name.
   What is wrong is an error. */
int
nm_route_options (int family, const char *text, struct nm_buf *out, char *err, size_t errsize)
{
    char value[NR_ROUTE][96], *copy = strdup (text), *save = NULL;
    int set[NR_ROUTE] = { 0 }, i, n = 0;

    if (!copy) abort ();
    for (char *w = strtok_r (copy, " ,\t", &save); w; w = strtok_r (NULL, " ,\t", &save)) {
        char *eq = strchr (w, '=');
        if (eq) *eq = 0;
        for (i = 0; i < NR_ROUTE && strcmp (nr_route[i].name, w); i++) ;
        if (!eq || i == NR_ROUTE || (nr_route[i].family && nr_route[i].family != family) || nr_route_value (family, i, eq + 1, 0, value[i]) < 0) {
            snprintf (err, errsize, i == NR_ROUTE ? "unknown option '%s' of a route" : "wrong value of the option '%s' of a route", w);
            free (copy);
            return -1;
        }
        set[i] = 1;
    }
    free (copy);
    for (i = 0; i < NR_ROUTE; i++) if (set[i]) nm_buf_printf (out, "%s%s=%s", n++ ? "," : "", nr_route[i].name, value[i]);
    return 0;
}

static int
nr_network (int family, const char *text, char out[80])
{
    char part[64], ip[64];
    size_t n = strcspn (text, "/");
    int64_t v;

    if (n >= sizeof part) return -1;
    memcpy (part, text, n); part[n] = 0;
    if (nm_ip_text (family, part, ip) < 0) return -1;
    if (!text[n]) { strcpy (out, ip); return 0; }
    if (nm_parse_int (text + n + 1, 0, family == AF_INET ? 32 : 128, &v) < 0) return -1;
    if (v == (family == AF_INET ? 32 : 128)) strcpy (out, ip); else snprintf (out, 80, "%s/%d", ip, (int) v);
    return 0;
}

static int
nr_range (const char *text, uint64_t max, int64_t min, char out[48])
{
    char part[24];
    size_t n = strcspn (text, "-");
    int64_t a, b;

    if (n >= sizeof part || strpbrk (text, "xX")) return -1;
    memcpy (part, text, n); part[n] = 0;
    if (nm_parse_int (part, min, max, &a) < 0) return -1;
    b = a;
    if (text[n] && nm_parse_int (text + n + 1, min, max, &b) < 0) return -1;
    if (a > b) return -1;
    if (a == b) snprintf (out, 48, "%lld", (long long) a); else snprintf (out, 48, "%lld-%lld", (long long) a, (long long) b);
    return 0;
}

/* A rule in the words of "ip rule": priority, not, from, to, tos, ipproto,
   fwmark, sport, dport, iif, oif, uidrange, suppress_prefixlength, table, type */
int
nm_rule (int family, const char *text, struct nm_buf *out, char *err, size_t errsize)
{
    static const char *const types[] = { "blackhole", "unreachable", "prohibit" };
    static const char *const words[] = { "priority", "from", "to", "tos", "ipproto", "fwmark", "sport", "dport", "iif", "oif", "uidrange", "suppress_prefixlength", "table", "type" };
    enum { PRIORITY, FROM, TO, TOS, IPPROTO, FWMARK, SPORT, DPORT, IIF, OIF, UID, SUPPRESS, TABLE, TYPE, WORDS };
    char value[WORDS][80] = { "" }, *copy = strdup (text), *save = NULL, junk[8], *slash;
    int not = 0, rc = -1, i, seen = 0;
    int64_t v, mask;

    if (!copy) abort ();
    if (!err) { err = junk; errsize = sizeof junk; }
    for (char *w = strtok_r (copy, " \t\n", &save); w; w = strtok_r (NULL, " \t\n", &save)) {
        char *arg;
        if (!strcmp (w, "not")) { not = 1; continue; }
        if (!strcmp (w, "pref") || !strcmp (w, "order") || !strcmp (w, "preference")) w = "priority";
        else if (!strcmp (w, "lookup")) w = "table";
        else if (!strcmp (w, "dev")) w = "iif";
        else if (!strcmp (w, "dsfield")) w = "tos";
        else if (!strcmp (w, "sup_pl")) w = "suppress_prefixlength";
        for (i = 0; i < WORDS && strcmp (words[i], w); i++) ;
        if (i == WORDS) { snprintf (err, errsize, "unknown word '%s' in a rule", w); goto done; }
        if (!(arg = strtok_r (NULL, " \t\n", &save))) { snprintf (err, errsize, "'%s' needs a value", w); goto done; }
        if (seen & 1 << i) goto twice;
        seen |= 1 << i;
        switch (i) {
        case PRIORITY: if (nm_parse_int (arg, 0, UINT32_MAX, &v) < 0) goto wrong; goto number;
        case FROM: case TO:
            if (!strcmp (arg, "all")) { strcpy (value[i], "/0"); break; }
            if (nr_network (family, arg, value[i]) < 0) goto wrong;
            if ((slash = strchr (value[i], '/')) && !strcmp (slash, "/0")) {
                if (strcmp (value[i], family == AF_INET ? "0.0.0.0/0" : "::/0")) goto wrong;
                strcpy (value[i], "/0");      /* everything */
            }
            break;
        case TOS: {
            char *end;
            errno = 0; v = strtol (arg, &end, 16);
            if (*end || end == arg || errno || v < 0 || v > 255) goto wrong;
            if (v) snprintf (value[i], sizeof value[i], "0x%02x", (unsigned) v);
            break;
        }
        case IPPROTO: if (strpbrk (arg, "xX") || nm_parse_int (arg, 0, 255, &v) < 0) goto wrong; if (!v) continue; goto number;
        case SUPPRESS: if (nm_parse_int (arg, 0, family == AF_INET ? 32 : 128, &v) < 0) goto wrong; goto number;
        case FWMARK:
            mask = UINT32_MAX;
            if ((slash = strchr (arg, '/'))) *slash = 0;
            if (nm_parse_int (arg, 0, UINT32_MAX, &v) < 0 || (slash && nm_parse_int (slash + 1, 0, UINT32_MAX, &mask) < 0)) goto wrong;
            if (v || mask) snprintf (value[i], sizeof value[i], mask == UINT32_MAX ? "%#x" : "%#x/%#x", (unsigned) v, (unsigned) mask);
            break;
        case SPORT: case DPORT: if (!strcmp (arg, "0") || !strcmp (arg, "0-0")) break; if (nr_range (arg, 65534, 1, value[i]) < 0) goto wrong; break;
        case UID: if (nr_range (arg, UINT32_MAX, 0, value[i]) < 0) goto wrong; if (!strchr (value[i], '-')) { size_t k = strlen (value[i]); value[i][k] = '-'; memcpy (value[i] + k + 1, arg, k); value[i][2 * k + 1] = 0; } break;
        case IIF: case OIF: if (!nm_is_ifname (arg)) goto wrong; strcpy (value[i], arg); break;
        case TABLE:
            if (!strcmp (arg, "main")) v = 254; else if (!strcmp (arg, "local")) v = 255; else if (!strcmp (arg, "default")) v = 253;
            else if (nm_parse_int (arg, 0, UINT32_MAX, &v) < 0) goto wrong;
            goto number;
        case TYPE: {
            size_t k;
            if (!strcmp (arg, "1") || !strcmp (arg, "unicast")) break;
            for (k = 0; k < sizeof types / sizeof types[0] && strcmp (types[k], arg) && (arg[0] != (char) ('6' + k) || arg[1]); k++) ;
            if (k == sizeof types / sizeof types[0]) goto wrong;
            strcpy (value[i], types[k]);
            break;
        }
        }
        continue;
    number:
        snprintf (value[i], sizeof value[i], "%lld", (long long) v);
        continue;
    wrong:
        snprintf (err, errsize, "wrong value for '%s' in a rule: %s", words[i], arg);
        goto done;
    }
    if (!value[PRIORITY][0]) { snprintf (err, errsize, "a rule needs a priority"); goto done; }
    if (!value[TYPE][0] && !value[TABLE][0]) strcpy (value[TABLE], "254");
    if (!strcmp (value[TABLE], "0")) value[TABLE][0] = 0;
    if (!value[TABLE][0] && (!value[TYPE][0] || value[SUPPRESS][0])) { snprintf (err, errsize, "a rule needs a table"); goto done; }
    for (i = FROM; i <= TO; i++) if ((slash = strchr (value[i], '/')) && !strcmp (slash, "/0")) value[i][0] = 0;     /* everything */
    if (!value[FROM][0] && !value[TO][0]) strcpy (value[FROM], family == AF_INET ? "0.0.0.0/0" : "::/0");
    nm_buf_printf (out, "priority %s%s", value[PRIORITY], not ? " not" : "");
    for (i = FROM; i < WORDS; i++) if (value[i][0]) nm_buf_printf (out, " %s %s", words[i], value[i]);
    rc = 0;
    goto done;
twice:
    snprintf (err, errsize, "a word stands twice in a rule");
done:
    free (copy);
    return rc;
}

/* "5", "5-9" and for bridges "5-9 pvid untagged". HOW: 1 only the ranges, 2 as on a
   command line, where 010 is ten. */
int
nm_vlan_text (const char *text, int how, struct nm_buf *out)
{
    int ranges_only = how & 1;
    char *copy = strdup (text), *save = NULL, *w, *dash;
    int pvid = 0, untagged = 0, rc = -1;
    int64_t a, b;

    if (!copy) abort ();
    if (!(w = strtok_r (copy, " \t", &save)) || strpbrk (w, "xX")) goto done;
    if (how & 2) while (*w == '0' && isdigit ((unsigned char) w[1])) w++;
    if ((dash = strchr (w, '-')) && dash != w) *dash = 0; else dash = NULL;
    if (how & 2) while (dash && dash[1] == '0' && isdigit ((unsigned char) dash[2])) dash++;
    if (nm_parse_int (w, ranges_only ? 0 : 1, ranges_only ? INT64_MAX : 4094, &a) < 0) goto done;
    b = a;
    if (dash && nm_parse_int (dash + 1, ranges_only ? 0 : 1, ranges_only ? INT64_MAX : 4094, &b) < 0) goto done;
    if (a > b) goto done;
    while ((w = strtok_r (NULL, " \t", &save))) {
        if (ranges_only) goto done;
        if (!strcmp (w, "pvid")) pvid = 1; else if (!strcmp (w, "untagged")) untagged = 1; else goto done;
    }
    if (pvid && a != b) goto done;
    nm_buf_printf (out, a == b ? "%lld" : "%lld-%lld", (long long) a, (long long) b);
    if (pvid) nm_buf_puts (out, " pvid");
    if (untagged) nm_buf_puts (out, " untagged");
    rc = 0;
done:
    free (copy);
    return rc;
}

/* mac=.. max-tx-rate=.. min-tx-rate=.. spoof-check=.. trust=.. vlans=ID[.QOS[.PROTO]];..
   A word that is unknown or stands twice ends them. */
static int
nr_vf (const char *text, int strict, struct nm_buf *out)
{
    static const char *const words[] = { "mac", "max-tx-rate", "min-tx-rate", "spoof-check", "trust", "vlans" };
    struct { int64_t id, qos; int ad; } vlan[64], swap;
    char *copy = strdup (text), *save = NULL, *value[6] = { NULL };
    int64_t v;
    int rc = -1, i, n = 0, vlans = 0, any = 0;

    if (!copy) abort ();
    for (char *w = strtok_r (copy, " \t", &save); w; w = strtok_r (NULL, " \t", &save)) {
        char *eq = strchr (w, '='), *vs = NULL;
        if (eq) *eq++ = 0;
        for (i = 0; i < 6 && strcmp (words[i], w); i++) ;
        if (i == 6 || value[i]) { if (strict) goto done; break; }
        if (!eq || !*eq) goto done;
        value[i] = eq;
        if (i == 1 || i == 2) { if (nm_parse_dec (eq, UINT32_MAX, &v) < 0) goto done; while (*value[i] == '0' && value[i][1]) value[i]++; }
        else if (i == 3 || i == 4) { if ((v = nr_bool (eq)) < 0) goto done; value[i] = v ? "true" : "false"; }
        else if (i == 5)
            for (char *t = strtok_r (eq, ";", &vs); t; t = strtok_r (NULL, ";", &vs)) {
                char *q = strchr (t, '.'), *pr = q ? strchr (q + 1, '.') : NULL;
                if (q) *q++ = 0;
                if (pr) *pr++ = 0;
                if (vlans == 64) goto done;
                vlan[vlans].qos = 0;
                if (nm_parse_int (t, 0, 4095, &vlan[vlans].id) < 0 || (q && nm_parse_int (q, 0, UINT32_MAX, &vlan[vlans].qos) < 0) || (pr && strcmp (pr, "q") && strcmp (pr, "ad"))) goto done;
                vlan[vlans].ad = pr && *pr == 'a';
                for (i = 0; i < vlans; i++) if (vlan[i].id == vlan[vlans].id) goto done;
                for (i = vlans++; i > 0 && vlan[i - 1].id > vlan[i].id; i--) { swap = vlan[i]; vlan[i] = vlan[i - 1]; vlan[i - 1] = swap; }
            }
    }
    for (i = 0; i < 5; i++) if (value[i]) { nm_buf_printf (out, "%s%s=%s", n++ ? " " : "", words[i], value[i]); any = 1; }
    if (value[5] && !vlans) goto done;
    for (i = 0; i < vlans; i++) {
        nm_buf_printf (out, "%s%d", i ? ";" : " vlans=", (int) vlan[i].id);
        if (vlan[i].qos || vlan[i].ad) nm_buf_printf (out, ".%u", (unsigned) vlan[i].qos);
        if (vlan[i].ad) nm_buf_puts (out, ".ad");
        any = 1;
    }
    if (!any) nm_buf_puts (out, "");
    rc = 0;
done:
    free (copy);
    return rc;
}

int nm_vf_text (const char *text, struct nm_buf *out);
int nm_vf_text_strict (const char *text, struct nm_buf *out);
int nm_vf_text (const char *text, struct nm_buf *out) { return nr_vf (text, 0, out); }
int nm_vf_text_strict (const char *text, struct nm_buf *out) { return nr_vf (text, 1, out); }
