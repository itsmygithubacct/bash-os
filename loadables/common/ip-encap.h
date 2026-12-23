/* SPDX-License-Identifier: MIT */
/* What a route or a nexthop puts around packets: the words after encap, and
   how it is shown. The attributes are those of the headers of the kernel
   (lwtunnel, mpls_iptunnel, seg6_iptunnel, seg6_local, rpl_iptunnel,
   ioam6_iptunnel, ila); their numbers stand here, as older headers lack some. */
#ifndef BASHOS_IP_ENCAP_H
#define BASHOS_IP_ENCAP_H

enum { IX_NONE, IX_MPLS, IX_IP, IX_ILA, IX_IP6, IX_SEG6, IX_BPF, IX_LOCAL, IX_RPL, IX_IOAM, IX_XFRM, IX_KINDS };
static const char *const ix_kinds[IX_KINDS] = { "none", "mpls", "ip", "ila", "ip6", "seg6", "bpf", "seg6local", "rpl", "ioam6", "xfrm" };

enum { IX_CSUM = 0x01, IX_KEY = 0x04, IX_SEQ = 0x08 };
enum { IX_MOST = 16 };                  /* no kind has more attributes */

static const char *const ix_seg_modes[] = { "inline", "encap", "l2encap", "encap.red", "l2encap.red", NULL };
static const char *const ix_actions[] = { "<unknown>", "End", "End.X", "End.T", "End.DX2", "End.DX6", "End.DX4", "End.DT6", "End.DT4", "End.B6",
    "End.B6.Encaps", "End.BM", "End.S", "End.AS", "End.AM", "End.BPF", "End.DT46", NULL };
static const char *const ix_flavors[] = { "", "psp", "usp", "usd", "next-csid", NULL };
static const char *const ix_ioam_modes[] = { "", "inline", "encap", "auto", NULL };
static const char *const ix_ila_csum[] = { "adj-transport", "neutral-map", "no-action", "neutral-map-auto", NULL };
static const char *const ix_ila_ident[] = { "iid", "luid", "virt-v4", "virt-uni-v6", "virt-multi-v6", "nonlocal-addr", NULL };
static const char *const ix_ila_hook[] = { "output", "input", NULL };

/* The place of WORD in LIST, or -1. */
static int
ix_find (const char *const *list, const char *word)
{
    for (int i = 0; list[i]; i++)
        if (*list[i] && *list[i] != '<' && !strcmp (list[i], word))
            return i;
    return -1;
}

static const char *
ix_named (const char *const *list, unsigned long long n, const char *other)
{
    for (unsigned long long i = 0; list[i]; i++)
        if (i == n)
            return *list[i] ? list[i] : other;
    return other;
}

/* ---- showing ---- */

/* The options for one kind of tunnel that stand behind id, src and the rest. */
static void
ix_show_options (const struct rtattr *list)
{
    ip_attrs tb[4], o[5];
    ip_nested (tb, 3, list);
    int kind = tb[1] ? 1 : tb[2] ? 2 : tb[3] ? 3 : 0;
    if (!kind)
        return;
    const char *name = kind == 1 ? "geneve_opts" : kind == 2 ? "vxlan_opts" : "erspan_opts";
    ip_open (name, '[');
    ip_line ();
    ip_only ("\t%s ", name);
    if (kind == 1) {
        /* All options of geneve stand in one attribute, one after another. */
        const struct rtattr *a = RTA_DATA (tb[1]), *part[4] = { NULL };
        int n = (int) RTA_PAYLOAD (tb[1]), shown = 0;
        for (; RTA_OK (a, n); a = RTA_NEXT (a, n)) {
            int type = a->rta_type & ~NLA_F_NESTED;
            if (type < 1 || type > 3)
                continue;
            part[type] = a;
            if (type != 3)
                continue;
            size_t size = ip_size (a);
            char *hex = ip_alloc (2 * size + 1);
            for (size_t i = 0; i < size; i++)
                sprintf (hex + 2 * i, "%02x", ((const uint8_t *) RTA_DATA (a))[i]);
            ip_only ("%s", shown++ ? "," : "");
            ip_open (NULL, '{');
            ip_put_u ("class", "%llu", ntohs ((uint16_t) ip_value (part[1])));
            ip_put_u ("type", ":%llu", ip_value (part[2]));
            ip_put ("data", ":%s", hex);
            ip_close ();
        }
    } else {
        ip_nested (o, 4, tb[kind]);
        ip_open (NULL, '{');
        if (kind == 2)
            ip_put_u ("gbp", "%llu", ip_value (o[1]));
        else {
            ip_put_u ("ver", "%llu", ip_value (o[1]));
            ip_put_u ("index", ":%llu", ntohl ((uint32_t) ip_value (o[2])));
            ip_put_u ("dir", ":%llu", ip_value (o[3]));
            ip_put_u ("hwid", ":%llu", ip_value (o[4]));
        }
        ip_close ();
    }
    ip_only (" ");
    ip_close ();
}

static void
ix_show_ip (ip_attrs *tb, int family)
{
    size_t size = family == AF_INET ? 4 : 16;
    if (tb[1]) {
        uint64_t id = 0;
        uint32_t half[2];
        memcpy (&id, RTA_DATA (tb[1]), ip_size (tb[1]) < 8 ? ip_size (tb[1]) : 8);
        memcpy (half, &id, 8);
        ip_put_u ("id", "id %llu ", (unsigned long long) ntohl (half[0]) << 32 | ntohl (half[1]));
    }
    if (ip_size (tb[3]) >= size)
        ip_put_in (ip_family_color (family), "src", "src %s ", ip_host (family, tb[3]));
    if (ip_size (tb[2]) >= size)
        ip_put_in (ip_family_color (family), "dst", "dst %s ", ip_host (family, tb[2]));
    if (tb[4])
        ip_put_u (family == AF_INET ? "ttl" : "hoplimit", family == AF_INET ? "ttl %llu " : "hoplimit %llu ", ip_value (tb[4]));
    if (tb[5])
        ip_put_u (family == AF_INET ? "tos" : "tc", family == AF_INET ? "tos %llu " : "tc %llu ", ip_value (tb[5]));
    unsigned flags = ntohs ((uint16_t) ip_value (tb[6]));
    if (flags & IX_KEY)
        ip_put_true ("key", "key ", 1);
    if (flags & IX_CSUM)
        ip_put_true ("csum", "csum ", 1);
    if (flags & IX_SEQ)
        ip_put_true ("seq", "seq ", 1);
    if (tb[8])
        ix_show_options (tb[8]);
}

/* A routing header at B with N bytes, the segments from the last to the first. */
static void
ix_show_segments (const uint8_t *b, size_t n, int count)
{
    ip_only ("segs %d [ ", count);
    ip_open ("segs", '[');
    for (int i = count; i-- > 0;)
        if (n >= 8 + 16 * (size_t) (i + 1))
            ip_put_in (IP_BLUE, "", "%s ", ip_address (AF_INET6, b + 8 + 16 * i, 16));
    ip_close ();
    ip_only ("] ");
}

static void
ix_show_srh (const uint8_t *b, size_t n)
{
    if (n < 8)
        return;
    int count = b[4] + 1;
    size_t end = 8 + 16 * (size_t) count;
    ix_show_segments (b, n, count);
    /* Behind the segments, when a flag says so, the number of a key. */
    if (b[5] & 0x08 && n >= end + 8) {
        uint32_t key;
        memcpy (&key, b + end + 4, 4);
        ip_put_x ("hmac", "hmac %llX ", ntohl (key));
    }
}

static void
ix_show_local (ip_attrs *tb)
{
    ip_put ("action", "action %s ", ix_named (ix_actions, ip_value (tb[1]), "<invalid>"));
    if (tb[2]) {
        ip_open ("srh", '{');
        ix_show_srh (RTA_DATA (tb[2]), ip_size (tb[2]));
        ip_close ();
    }
    if (tb[3])
        ip_put ("table", "table %s ", ip_name (IP_OF_TABLES, (unsigned) ip_value (tb[3])));
    if (tb[9])
        ip_put ("vrftable", "vrftable %s ", ip_name (IP_OF_TABLES, (unsigned) ip_value (tb[9])));
    if (ip_size (tb[4]) >= 4)
        ip_put ("nh4", "nh4 %s ", ip_address_of (AF_INET, tb[4]));
    if (ip_size (tb[5]) >= 16)
        ip_put ("nh6", "nh6 %s ", ip_address_of (AF_INET6, tb[5]));
    if (tb[6])
        ip_put ("iif", "iif %s ", ip_device ((unsigned) ip_value (tb[6])));
    if (tb[7])
        ip_put ("oif", "oif %s ", ip_device ((unsigned) ip_value (tb[7])));
    if (tb[8]) {
        ip_attrs in[3];
        ip_nested (in, 2, tb[8]);
        if (in[2])
            ip_put ("endpoint", "endpoint %s ", ip_string (in[2]));
    }
    if (tb[10] && ip.stats) {
        ip_attrs in[5];
        ip_nested (in, 4, tb[10]);
        ip_open ("stats64", '{');
        if (in[2])
            ip_put_u ("packets", "packets %llu ", ip_value (in[2]));
        if (in[3])
            ip_put_u ("bytes", "bytes %llu ", ip_value (in[3]));
        if (in[4])
            ip_put_u ("errors", "errors %llu ", ip_value (in[4]));
        ip_close ();
    }
    if (tb[11]) {
        ip_attrs in[4];
        ip_nested (in, 3, tb[11]);
        unsigned long long bits = ip_value (in[1]);
        ip_only ("flavors ");
        ip_open ("flavors", '[');
        for (int i = 1, shown = 0; ix_flavors[i]; i++)
            if (bits >> i & 1)
                ip_put ("", shown++ ? ",%s" : "%s", ix_flavors[i]);
        ip_close ();
        ip_only (" ");
        if (in[2])
            ip_put_u ("lblen", "lblen %llu ", ip_value (in[2]));
        if (in[3])
            ip_put_u ("nflen", "nflen %llu ", ip_value (in[3]));
    }
}

static void
ix_show_ioam (ip_attrs *tb)
{
    if (ip_size (tb[3]) < 8)
        return;
    const uint8_t *b = RTA_DATA (tb[3]);
    if (tb[4] && tb[5]) {
        ip_put_u ("freqk", "freq %llu", ip_value (tb[4]));
        ip_put_u ("freqn", "/%llu ", ip_value (tb[5]));
    }
    if (tb[1])
        ip_put ("mode", "mode %s ", ix_named (ix_ioam_modes, ip_value (tb[1]), "<unknown>"));
    if (ip_size (tb[6]) >= 16)
        ip_put_in (IP_BLUE, "tunsrc", "tunsrc %s ", ip_address_of (AF_INET6, tb[6]));
    if (ip_size (tb[2]) >= 16)
        ip_put_in (IP_BLUE, "tundst", "tundst %s ", ip_address_of (AF_INET6, tb[2]));
    ip_put_null ("trace", "trace ");
    ip_put_null ("prealloc", "prealloc ");
    unsigned long type = (unsigned long) b[4] << 16 | (unsigned long) b[5] << 8 | b[6];
    ip_put ("type", "type 0x%s ", ip_text (ip.json ? "%lx" : "%06lx", type));
    ip_put_u ("ns", "ns %llu ", (unsigned) b[0] << 8 | b[1]);
    ip_put_u ("size", "size %llu ", 4u * (b[3] & 0x7f));
}

static void
ix_show_ila (ip_attrs *tb)
{
    if (ip_size (tb[1]) >= 8) {
        uint16_t v[4];
        memcpy (v, RTA_DATA (tb[1]), 8);
        ip_put ("locator", " %s ", ip_text ("%x:%x:%x:%x", ntohs (v[0]), ntohs (v[1]), ntohs (v[2]), ntohs (v[3])));
    }
    if (tb[7])
        ip_put ("csum_mode", " csum-mode %s ", ix_named (ix_ila_csum, ip_value (tb[7]), "unknown"));
    if (tb[8])
        ip_put ("ident_type", " ident-type %s ", ip_value (tb[8]) == 32 ? "use-format" : ix_named (ix_ila_ident, ip_value (tb[8]), "unknown"));
    if (tb[9])
        ip_put ("hook_type", " hook-type %s ", ix_named (ix_ila_hook, ip_value (tb[9]), "unknown"));
}

static void
ix_show_bpf (ip_attrs *tb)
{
    static const char *const names[] = { "", "in", "out", "xmit" };
    for (int i = 1; i < 4; i++) {
        ip_attrs in[3];
        if (!tb[i])
            continue;
        ip_nested (in, 2, tb[i]);
        ip_only ("%s ", names[i]);
        ip_put (names[i], in[2] ? "%s " : "", in[2] ? ip_string (in[2]) : "<unknown>");
    }
    if (tb[4])
        ip_put_u ("headroom", " %llu ", ip_value (tb[4]));
}

/* The encapsulation DATA of the kind in KIND. */
static void
ix_show (const struct rtattr *kind, const struct rtattr *data)
{
    ip_attrs tb[IX_MOST + 1];
    unsigned long long k = ip_value (kind);
    if (!kind || !data)
        return;
    ip_open ("encap", '{');
    ip_put ("encap_type", " encap %s ", k && k < IX_KINDS ? ix_kinds[k] : "unknown");
    ip_nested (tb, IX_MOST, data);
    switch (k) {
    case IX_MPLS:
        if (tb[1])
            ip_put ("dst", " %s ", ip_address_of (AF_MPLS, tb[1]));
        if (tb[2])
            ip_put_u ("ttl", "ttl %llu ", ip_value (tb[2]));
        break;
    case IX_IP: ix_show_ip (tb, AF_INET); break;
    case IX_IP6: ix_show_ip (tb, AF_INET6); break;
    case IX_ILA: ix_show_ila (tb); break;
    case IX_SEG6:
        if (ip_size (tb[1]) >= 12) {
            const uint8_t *b = RTA_DATA (tb[1]);
            uint32_t mode;
            memcpy (&mode, b, 4);
            ip_put ("mode", "mode %s ", ix_named (ix_seg_modes, mode, "<unknown>"));
            ix_show_srh (b + 4, ip_size (tb[1]) - 4);
        }
        break;
    case IX_LOCAL: ix_show_local (tb); break;
    case IX_BPF: ix_show_bpf (tb); break;
    case IX_RPL:
        if (ip_size (tb[1]) >= 8) {
            const uint8_t *b = RTA_DATA (tb[1]);
            ix_show_segments (b, ip_size (tb[1]), b[3]);
        }
        break;
    case IX_IOAM: ix_show_ioam (tb); break;
    case IX_XFRM:
        if (tb[1])
            ip_put_u ("if_id", "if_id %llu ", ip_value (tb[1]));
        if (tb[2])
            ip_put ("link_dev", "link_dev %s ", ip_device ((unsigned) ip_value (tb[2])));
    }
    ip_close ();
}

/* ---- reading ---- */

/* A number of at most MOST for the word NAME, which may stand there only once. */
static unsigned long long
ix_number (const char *name, unsigned long long most, int *seen)
{
    unsigned long long v;
    const char *word = ip_need ();
    if (seen && (*seen)++)
        ip_twice (name, word);
    if (ip_number (word, most, &v) < 0)
        ip_bad2 (word, ip_text ("\"%s\" value is invalid", name));
    return v;
}

/* Bytes as hexadecimal digits; a digit without a second one is left out. */
static uint8_t *
ix_hex (const char *text, size_t *n)
{
    size_t digits = strlen (text);
    uint8_t *b = ip_alloc (digits / 2 + 1);
    for (*n = 0; 2 * *n + 1 < digits; ++*n) {
        char two[3] = { text[2 * *n], text[2 * *n + 1], '\0' };
        if (!isxdigit ((unsigned char) two[0]) || !isxdigit ((unsigned char) two[1]))
            return NULL;
        b[*n] = (uint8_t) strtoul (two, NULL, 16);
    }
    return b;
}

/* One option of the kind KIND as fields between colons. An empty field stays
   out. Returns -1 when one of them is wrong. */
static int
ix_read_option (struct ip_request *r, int kind, char *text)
{
    static const unsigned long long most[4][4] = { { 0 }, { 65535, 255, 0 }, { UINT32_MAX }, { 255, UINT32_MAX, 255, 255 } };
    int fields = kind == 1 ? 3 : kind == 2 ? 1 : 4, i = 0;
    struct rtattr *nest = ip_nest (r, kind | NLA_F_NESTED);
    for (char *field; (field = strsep (&text, ":")); i++) {
        unsigned long long v;
        if (i == fields) {
            fflush (stdout);
            fputs ("Unknown \"geneve_opts\" type\n", stderr);
            return -1;
        }
        if (!*field)
            continue;
        if (kind == 1 && i == 2) {
            size_t n;
            uint8_t *b = ix_hex (field, &n);
            if (!b)
                return -1;
            ip_add (r, 3, b, n);
            continue;
        }
        if (ip_number (field, most[kind][i], &v) < 0)
            return -1;
        if (kind == 1 && i == 0)
            ip_add_u16 (r, 1, htons ((uint16_t) v));
        else if (kind == 2)
            ip_add_u32 (r, 1, (uint32_t) v);
        else if (kind == 3 && i == 1)
            ip_add_u32 (r, 2, htonl ((uint32_t) v));
        else
            ip_add_u8 (r, i + 1, (uint8_t) v);
    }
    ip_nest_end (r, nest);
    return 0;
}

static void
ix_read_options (struct ip_request *r, const char *name)
{
    const char *word = ip_need ();
    int kind = *name == 'g' ? 1 : *name == 'v' ? 2 : 3;
    char *all = ip_copy (word), *rest = all;
    struct rtattr *nest = ip_nest (r, 8 | NLA_F_NESTED);
    for (char *one; (one = kind == 1 ? strsep (&rest, ",") : rest); rest = kind == 1 ? rest : NULL)
        if (ix_read_option (r, kind, one) < 0) {
            char *shown = ip_copy (word);
            shown[strcspn (shown, kind == 1 ? ":," : ":")] = '\0';
            ip_bad2 (shown, ip_text ("\"%s\" value is invalid", name));
        }
    ip_nest_end (r, nest);
}

static void
ix_read_ip (struct ip_request *r, int family)
{
    int id = 0, dst = 0, src = 0, ttl = 0, tos = 0, key = 0, csum = 0, seq = 0, options = 0;
    const char *ttl_name = family == AF_INET ? "ttl" : "hoplimit", *tos_name = family == AF_INET ? "tos" : "tc";
    for (const char *word; (word = ip_word ());) {
        int *flag = ip_same (word, "key") ? &key : ip_same (word, "csum") ? &csum : ip_same (word, "seq") ? &seq : NULL;
        int is_options = ip_same (word, "geneve_opts") || ip_same (word, "vxlan_opts") || ip_same (word, "erspan_opts");
        if (flag) {
            if ((*flag)++)
                ip_twice (word, word);
            ip_need ();
        } else if (is_options) {
            if (options++)
                ip_twice ("opts", word);
            ip_need ();
            ix_read_options (r, word);
        } else if (ip_same (word, "id")) {
            ip_need ();
            uint64_t v = ix_number ("id", UINT64_MAX, &id);
            uint32_t half[2] = { htonl ((uint32_t) (v >> 32)), htonl ((uint32_t) v) };
            ip_add (r, 1, half, 8);
        } else if (ip_same (word, "dst") || ip_same (word, "src")) {
            ip_need ();
            const char *value = ip_need ();
            if ((*word == 'd' ? dst++ : src++))
                ip_twice (word, value);
            struct ip_prefix p = ip_need_address (value, family);
            ip_add (r, *word == 'd' ? 2 : 3, p.b, (size_t) ip_bits (family) / 8);
        } else if (ip_same (word, ttl_name)) {
            ip_need ();
            ip_add_u8 (r, 4, (uint8_t) ix_number (ttl_name, 255, &ttl));
        } else if (ip_same (word, tos_name)) {
            ip_need ();
            ip_add_u8 (r, 5, (uint8_t) ix_number (tos_name, 255, &tos));
        } else
            break;
    }
    if (key || csum || seq)
        ip_add_u16 (r, 6, htons ((uint16_t) ((key ? IX_KEY : 0) | (csum ? IX_CSUM : 0) | (seq ? IX_SEQ : 0))));
}

/* The segments in WORD as a routing header of the type TYPE, the first one
   last. SPARE: one more place, for the address of the packet itself. */
static uint8_t *
ix_header (const char *word, int type, int spare, unsigned key, size_t *size)
{
    int n = 1 + spare, i;
    char *all = ip_copy (word), *rest = all, *one;
    for (const char *s = word; (s = strchr (s, ',')); s++)
        n++;
    *size = 8 + 16 * (size_t) n + (key ? 40 : 0);
    if ((*size - 8) / 8 > UINT8_MAX)
        ip_bad (word, "too many segments");
    uint8_t *b = ip_alloc (*size);
    b[1] = (uint8_t) ((*size - 8) / 8);
    b[2] = (uint8_t) type;
    b[3] = (uint8_t) (type == 3 ? n : n - 1);
    if (type == 4)
        b[4] = (uint8_t) (n - 1);
    for (i = n - 1; i >= 0 && (one = strsep (&rest, ","));)
        if (*one) {
            struct ip_prefix p = ip_need_address (one, AF_INET6);
            memcpy (b + 8 + 16 * i--, p.b, 16);
        }
    if (key) {
        uint8_t *t = b + 8 + 16 * n;
        uint32_t v = htonl (key);
        b[5] = 0x08;
        t[0] = 5;
        t[1] = 38;
        memcpy (t + 4, &v, 4);
    }
    return b;
}

/* A key for the segments; 0, or what is no number, is none. */
static unsigned
ix_read_key (int *seen)
{
    unsigned long long v;
    const char *word = ip_need ();
    if ((*seen)++)
        ip_twice ("hmac", word);
    return ip_number (word, UINT32_MAX, &v) < 0 ? 0 : (unsigned) v;
}

static void
ix_read_seg6 (struct ip_request *r)
{
    int mode = -1, segs = 0, hmac = 0;
    unsigned key = 0;
    const char *list = "";
    size_t size;
    for (const char *word; (word = ip_word ());) {
        if (ip_same (word, "mode")) {
            ip_need ();
            const char *value = ip_need ();
            if (mode >= 0)
                ip_twice ("mode", value);
            if ((mode = ix_find (ix_seg_modes, value)) < 0)
                ip_bad2 (value, "\"mode\" value is invalid");
        } else if (ip_same (word, "segs")) {
            ip_need ();
            list = ip_need ();
            if (segs++)
                ip_twice ("segs", list);
            if (mode < 0)
                ip_bad (list, "\"segs\" provided before \"mode\"\n");
        } else if (ip_same (word, "hmac")) {
            ip_need ();
            key = ix_read_key (&hmac);
        } else
            break;
    }
    uint8_t *h = ix_header (list, 4, mode == 0, key, &size), *all = ip_alloc (size + 4);
    memcpy (all, &(int32_t) { mode }, 4);
    memcpy (all + 4, h, size);
    ip_add (r, 1, all, size + 4);
}

static void
ix_read_flavors (struct ip_request *r)
{
    const char *word = ip_need ();
    char *rest = ip_copy (word), *one;
    unsigned bits = 0;
    struct rtattr *nest = ip_nest (r, 11 | NLA_F_NESTED);
    while ((one = strsep (&rest, ","))) {
        if (!*one)
            continue;
        int i = ix_find (ix_flavors, one);
        if (i < 0 || bits >> i & 1)
            ip_bad (word, "invalid \"flavors\" attribute\n");
        bits |= 1u << i;
    }
    ip_add_u32 (r, 1, bits);
    for (int seen[2] = { 0, 0 }; bits >> 4 & 1 && ip.w && (ip_same (ip_word (), "lblen") || ip_same (ip_word (), "nflen"));) {
        int second = *ip_need () == 'n';
        const char *value = ip_need ();
        unsigned long long v;
        if (seen[second]++)
            ip_twice (second ? "nflen" : "lblen", value);
        if (ip_number (value, 255, &v) < 0 || !v)
            ip_bad (value, second ? "\"locator-node function length\" value is invalid\n" : "\"locator-block length\" value is invalid\n");
        ip_add_u8 (r, 2 + second, (uint8_t) v);
    }
    ip_nest_end (r, nest);
}

static void
ix_read_local (struct ip_request *r)
{
    static const struct { const char *name; int attr; } words[] = { { "action", 1 }, { "srh", 2 }, { "table", 3 }, { "nh4", 4 }, { "nh6", 5 },
        { "iif", 6 }, { "oif", 7 }, { "endpoint", 8 }, { "vrftable", 9 }, { "count", 10 }, { "flavors", 11 } };
    int seen[12] = { 0 }, action = 0;
    for (const char *word; (word = ip_word ());) {
        size_t k = 0;
        while (k < 11 && !ip_same (word, words[k].name))
            k++;
        if (k == 11)
            break;
        int attr = words[k].attr, again = seen[attr]++;
        ip_need ();
        if (attr == 10) {
            if (again)
                ip_twice (word, word);
            struct rtattr *nest = ip_nest (r, 10 | NLA_F_NESTED);
            for (int i = 2; i < 5; i++)
                ip_add (r, i, &(uint64_t) { 0 }, 8);
            ip_nest_end (r, nest);
            continue;
        }
        if (!ip.w)
            ip_need ();
        const char *value = ip_word ();
        if (again)
            ip_twice (word, value);
        if (attr == 11) {
            ix_read_flavors (r);
            continue;
        }
        ip_need ();
        if (attr == 1) {
            if ((action = ix_find (ix_actions, value)) < 0)
                ip_bad (value, "\"action\" value is invalid\n");
            ip_add_u32 (r, 1, (uint32_t) action);
        } else if (attr == 3 || attr == 9) {
            unsigned table;
            if (ip_name_number (IP_OF_TABLES, value, UINT32_MAX, &table) < 0)
                ip_bad (value, attr == 3 ? "invalid table id\n" : "invalid vrf table id\n");
            ip_add_u32 (r, attr, table);
        } else if (attr == 4 || attr == 5) {
            int family = attr == 4 ? AF_INET : AF_INET6;
            struct ip_prefix p = ip_need_address (value, family);
            ip_add (r, attr, p.b, (size_t) ip_bits (family) / 8);
        } else if (attr == 6 || attr == 7) {
            unsigned index = ip_index (value);
            if (!index)
                ip_fail (255, "Cannot find device \"%s\"", value);
            ip_add_u32 (r, attr, index);
        } else if (attr == 8)
            ip_fail (1, "ip route: endpoint is not supported here.");
        else {
            unsigned key = 0;
            int hmac = 0;
            size_t size;
            if (strcmp (value, "segs"))
                ip_bad (value, "missing \"segs\" attribute for srh\n");
            const char *list = ip_need ();
            ip_need_address (ip_text ("%.*s", (int) strcspn (list, ","), list), AF_INET6);
            if (ip.w && ip_same (ip_word (), "hmac"))
                ip_need (), key = ix_read_key (&hmac);
            const uint8_t *h = ix_header (list, 4, action == 9, key, &size);
            ip_add (r, 2, h, size);
        }
    }
    if (!action)
        ip_fail (255, "Missing action type");
}

static void
ix_read_rpl (struct ip_request *r)
{
    const char *list = "";
    size_t size;
    for (int segs = 0; ip.w && ip_same (ip_word (), "segs");) {
        ip_need ();
        list = ip_need ();
        if (segs++)
            ip_twice ("segs", list);
    }
    const uint8_t *h = ix_header (list, 3, 0, 0, &size);
    ip_add (r, 1, h, size);
}

/* The word NAME has to come now. */
static void
ix_expect (const char *name)
{
    if (!ip.w || strcmp (ip_word (), name))
        ip_fail (255, "Error: argument \"%s\" is required", name);
    ip_need ();
}

static void
ix_read_ioam (struct ip_request *r)
{
    unsigned long long k = 1, n = 1, type, ns, size;
    int mode = 1;
    struct ip_prefix src = { 0 }, dst = { 0 };
    uint8_t trace[8] = { 0 };
    const char *word;
    if (ip.w && ip_same (ip_word (), "freq")) {
        ip_need ();
        word = ip_need ();
        char *first = ip_copy (word), *second = strchr (first, '/');
        if (second)
            *second++ = '\0';
        if (!second || ip_number (first, UINT32_MAX, &k) < 0 || ip_number (second, UINT32_MAX, &n) < 0)
            ip_bad (word, "Invalid frequency (malformed)");
        if (!k || k > 1000000)
            ip_bad (word, "Out of bound \"k\" frequency");
        if (!n || n > 1000000)
            ip_bad (word, "Out of bound \"n\" frequency");
        if (k > n)
            ip_bad (word, "Frequency with k > n is forbidden");
    }
    if (ip.w && ip_same (ip_word (), "mode")) {
        ip_need ();
        word = ip_need ();
        if ((mode = ix_find (ix_ioam_modes, word)) < 0)
            ip_bad (word, "Invalid mode");
    }
    for (int second = 0; second < 2; second++) {
        const char *name = second ? "tundst" : "tunsrc";
        if (ip.w && ip_same (ip_word (), name)) {
            if (mode == 1)
                ip_bad (name, second ? "Inline mode does not need tundst" : "Inline mode does not need tunsrc");
            ip_need ();
            *(second ? &dst : &src) = ip_need_address (ip_need (), AF_INET6);
        } else if (second && mode != 1)
            ip_fail (255, "Error: argument \"tundst\" is required");
    }
    ix_expect ("trace");
    ix_expect ("prealloc");
    ix_expect ("type");
    word = ip_need ();
    if (ip_number (word, UINT32_MAX, &type) < 0 || !type)
        ip_bad (word, "Invalid trace type");
    ix_expect ("ns");
    word = ip_need ();
    if (ip_number (word, 65535, &ns) < 0)
        ip_bad (word, "Invalid namespace ID");
    ix_expect ("size");
    word = ip_need ();
    if (ip_number (word, UINT32_MAX, &size) < 0 || !size)
        ip_bad (word, "Invalid trace size");
    if (size % 4)
        ip_bad (word, "Trace size must be a 4-octet multiple");
    if (size > 244)
        ip_bad (word, "Trace size is too big");
    trace[0] = (uint8_t) (ns >> 8);
    trace[1] = (uint8_t) ns;
    trace[3] = (uint8_t) (size / 4);
    trace[4] = (uint8_t) (type >> 16);
    trace[5] = (uint8_t) (type >> 8);
    trace[6] = (uint8_t) type;
    ip_add_u32 (r, 4, (uint32_t) k);
    ip_add_u32 (r, 5, (uint32_t) n);
    ip_add_u8 (r, 1, (uint8_t) mode);
    if (src.family)
        ip_add (r, 6, src.b, 16);
    if (dst.family)
        ip_add (r, 2, dst.b, 16);
    ip_add (r, 3, trace, sizeof trace);
}

static void
ix_read_ila (struct ip_request *r)
{
    static const struct { const char *name; int attr; const char *const *list; } words[] = {
        { "csum-mode", 7, ix_ila_csum }, { "ident-type", 8, ix_ila_ident }, { "hook-type", 9, ix_ila_hook } };
    const char *word = ip_need ();
    uint16_t locator[4] = { 0 };
    char *rest = ip_copy (word), *one;
    int n = 0, bad = 0;
    while (!bad && (one = strsep (&rest, ":"))) {
        char *end;
        unsigned long v = strtoul (one, &end, 16);
        bad = n > 3 || end == one || *end || v > 65535 || !isxdigit ((unsigned char) *one);
        if (!bad)
            locator[n++] = htons ((uint16_t) v);
    }
    if (bad)
        ip_fail (1, "Bad locator: %s", word);
    ip_add (r, 1, locator, 8);
    while (ip.w) {
        size_t k = 0;
        while (k < 3 && !ip_same (ip_word (), words[k].name))
            k++;
        if (k == 3)
            break;
        ip_need ();
        const char *value = ip_need ();
        int v = k == 1 && ip_same (value, "use-format") ? 32 : ix_find (words[k].list, value);
        if (v < 0)
            ip_bad2 (value, ip_text ("\"%s\" value is invalid", words[k].name));
        ip_add_u8 (r, words[k].attr, (uint8_t) v);
    }
}

static const char ix_xfrm_usage[] = "Usage: ip route ... encap xfrm if_id IF_ID [ link_dev LINK ]";

static void
ix_read_xfrm (struct ip_request *r)
{
    int id = 0, device = 0;
    while (ip.w && (ip_same (ip_word (), "if_id") || ip_same (ip_word (), "link_dev"))) {
        int is_id = *ip_need () == 'i';
        const char *value = ip_need ();
        unsigned long long v;
        if (is_id ? id++ : device++)
            ip_twice (is_id ? "if_id" : "link_dev", value);
        if (is_id) {
            if (ip_number (value, UINT32_MAX, &v) < 0 || !v)
                ip_bad2 (value, "\"if_id\" value is invalid");
            ip_add_u32 (r, 1, (uint32_t) v);
        } else {
            unsigned index = ip_index (value);
            if (!index)
                ip_fail (255, "Cannot find device \"%s\"", value);
            ip_add_u32 (r, 2, index);
        }
    }
    if (!id)
        ip_fail (255, "%s", ix_xfrm_usage);
}

static void
ix_read_bpf (struct ip_request *r)
{
    int seen = 0;
    while (ip.w) {
        const char *word = ip_word ();
        if (ip_same (word, "in") || ip_same (word, "out") || ip_same (word, "xmit"))
            ip_fail (1, "ip route: programs for encap bpf are not supported here.");
        else if (ip_same (word, "headroom")) {
            unsigned long long v;
            ip_need ();
            word = ip_need ();
            if (ip_number (word, UINT32_MAX, &v) < 0)
                ip_bad2 (word, "headroom is invalid");
            if (!seen++)
                ip_add_u32 (r, 4, (uint32_t) v);
        } else if (ip_same (word, "help"))
            ip_fail (255, "Usage: ip route ... encap bpf [ headroom NUMBER ]");
        else
            break;
    }
}

/* The words after encap. DATA and KIND are the attributes of the route or the
   nexthop for what they say. */
static void
ix_read (struct ip_request *r, int data, int kind)
{
    const char *word = ip_need ();
    int k = 1;
    while (k < IX_KINDS && strcmp (word, ix_kinds[k]))
        k++;
    if (k == IX_KINDS)
        ip_bad2 (word, "\"encap type\" value is invalid");
    if (!ip.w)
        ip_need ();                     /* says that a word is missing */
    if (!ip.w->next)                    /* as in Debian one word is too few */
        ip_fail (255, "Error: argument \"encap type\" is required");
    struct rtattr *nest = ip_nest (r, data | NLA_F_NESTED);
    switch (k) {
    case IX_MPLS:
        ip_add_labels (r, 1, ip_need ());
        if (ip.w && ip_same (ip_word (), "ttl")) {
            ip_need ();
            ip_add_u8 (r, 2, (uint8_t) ix_number ("ttl", 255, NULL));
        }
        break;
    case IX_IP: ix_read_ip (r, AF_INET); break;
    case IX_IP6: ix_read_ip (r, AF_INET6); break;
    case IX_ILA: ix_read_ila (r); break;
    case IX_SEG6: ix_read_seg6 (r); break;
    case IX_LOCAL: ix_read_local (r); break;
    case IX_BPF: ix_read_bpf (r); break;
    case IX_RPL: ix_read_rpl (r); break;
    case IX_IOAM: ix_read_ioam (r); break;
    case IX_XFRM: ix_read_xfrm (r); break;
    }
    ip_nest_end (r, nest);
    ip_add_u16 (r, kind, (uint16_t) k);
}

/* What was read into FROM behind its head of N bytes, once more in R. */
static void
ix_move (struct ip_request *r, const struct ip_request *from, size_t n)
{
    size_t skip = NLMSG_LENGTH (NLMSG_ALIGN (n)), size = from->h.nlmsg_len > skip ? from->h.nlmsg_len - skip : 0;
    size_t at = NLMSG_ALIGN (r->h.nlmsg_len);
    if (at + size > sizeof *r)
        ip_fail (1, "The request is too long.");
    memcpy ((char *) r + at, (const char *) from + skip, size);
    r->h.nlmsg_len = (uint32_t) (at + size);
}

#endif
