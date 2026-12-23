/* SPDX-License-Identifier: MIT */
/* ip tunnel: tunnels over IPv4 (ipip, gre, sit, isatap, vti) and over IPv6
   (ip6ip6, ipip6, ip6gre, vti6) through the older calls of the kernel. */
#ifndef BASHOS_IP_TUNNEL_H
#define BASHOS_IP_TUNNEL_H

#include <linux/ip6_tunnel.h>

struct iw_mode { const char *name; int family, proto; const char *base; unsigned in; };

static const struct iw_mode iw_modes[] = {
    { "ipip", AF_INET, IPPROTO_IPIP, "tunl0", 0 }, { "ip/ip", AF_INET, IPPROTO_IPIP, "tunl0", 0 },
    { "gre", AF_INET, IPPROTO_GRE, "gre0", 0 }, { "gre/ip", AF_INET, IPPROTO_GRE, "gre0", 0 },
    { "sit", AF_INET, IPPROTO_IPV6, "sit0", 0 }, { "ipv6/ip", AF_INET, IPPROTO_IPV6, "sit0", 0 },
    { "isatap", AF_INET, IPPROTO_IPV6, "sit0", SIT_ISATAP }, { "vti", AF_INET, IPPROTO_IPIP, "ip_vti0", VTI_ISVTI },
    { "ip6ip6", AF_INET6, IPPROTO_IPV6, "ip6tnl0", 0 }, { "ipv6/ipv6", AF_INET6, IPPROTO_IPV6, "ip6tnl0", 0 },
    { "ipip6", AF_INET6, IPPROTO_IPIP, "ip6tnl0", 0 }, { "ip4ip6", AF_INET6, IPPROTO_IPIP, "ip6tnl0", 0 },
    { "ip/ipv6", AF_INET6, IPPROTO_IPIP, "ip6tnl0", 0 }, { "ipv4/ipv6", AF_INET6, IPPROTO_IPIP, "ip6tnl0", 0 },
    { "ip6gre", AF_INET6, IPPROTO_GRE, "ip6gre0", 0 }, { "gre/ipv6", AF_INET6, IPPROTO_GRE, "ip6gre0", 0 },
    { "vti6", AF_INET6, IPPROTO_IPV6, "ip6_vti0", 0 }, { "any", AF_INET6, 0, "ip6tnl0", 0 }, { "any/ipv6", AF_INET6, 0, "ip6tnl0", 0 } };

static const struct iw_mode *
iw_mode_of (const char *word, int family)
{
    for (size_t i = 0; i < sizeof iw_modes / sizeof *iw_modes; i++)
        if (iw_modes[i].family == family && ip_same (word, iw_modes[i].name))
            return &iw_modes[i];
    return NULL;
}

/* The settings of one tunnel; which of the two is used says the family. */
struct iw_tunnel {
    int family;
    struct ip_tunnel_parm four;
    struct ip6_tnl_parm2 six;
};

static int
iw_call (int family, unsigned long request, const char *device, void *data)
{
    struct ifreq q;
    int fd = socket (family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        ip_fail (1, "create socket failed: %s", strerror (errno));
    memset (&q, 0, sizeof q);
    snprintf (q.ifr_name, sizeof q.ifr_name, "%s", device);
    q.ifr_data = data;
    int rc = ioctl (fd, request, &q), why = errno;
    close (fd);
    errno = why;
    return rc;
}

/* The tunnel on DEVICE: 0, or -1 after a message unless QUIET. */
static int
iw_get (struct iw_tunnel *t, const char *device, int quiet)
{
    void *data = t->family == AF_INET ? (void *) &t->four : &t->six;
    memset (data, 0, t->family == AF_INET ? sizeof t->four : sizeof t->six);
    if (iw_call (t->family, SIOCGETTUNNEL, device, data) == 0)
        return 0;
    if (!quiet) {
        fflush (stdout);
        fprintf (stderr, "get tunnel \"%s\" failed: %s\n", device, strerror (errno));
    }
    return -1;
}

/* ---- showing ---- */

static void
iw_show_key (unsigned in, unsigned out, uint32_t in_key, uint32_t out_key, int gre)
{
    static const struct { int out; unsigned bit; const char *key, *text; } flags[] = {
        { 0, GRE_SEQ, "rx_drop_ooseq", "Drop packets out of sequence." }, { 0, GRE_CSUM, "rx_csum", "Checksum in received packet is required." },
        { 1, GRE_SEQ, "tx_seq", "Sequence packets on output." }, { 1, GRE_CSUM, "tx_csum", "Checksum output packets." } };
    if (in & out & GRE_KEY && in_key == out_key)
        ip_put_u ("key", " key %llu", ntohl (in_key));
    else {
        if (in & GRE_KEY)
            ip_put_u ("ikey", " ikey %llu", ntohl (in_key));
        if (out & GRE_KEY)
            ip_put_u ("okey", " okey %llu", ntohl (out_key));
    }
    if (!gre)
        return;
    ip_open ("flags", '[');
    for (size_t i = 0; i < 4; i++)
        if ((flags[i].out ? out : in) & flags[i].bit) {
            ip_line ();
            ip_put ("", ip.json ? "" : "  %s", ip.json ? flags[i].key : flags[i].text);
        }
    ip_close ();
}

/* The routers of an ISATAP tunnel. */
static void
iw_show_routers (const char *device)
{
    enum { MOST = 64 };
    struct ip_tunnel_prl list[MOST + 1];
    memset (list, 0, sizeof list);
    list[0].addr = INADDR_ANY;
    list[0].datalen = MOST * sizeof *list;
    if (iw_call (AF_INET, SIOCGETPRL, device, list) < 0)
        return;
    size_t n = list[0].datalen / sizeof *list;
    for (size_t i = 1; i <= n && i <= MOST; i++) {
        int first = !!(list[i].flags & PRL_DEFAULT);
        ip_put_in (IP_MAGENTA, first ? "pdr" : "pr", first ? " pdr %s" : " pr %s", ip_address (AF_INET, &list[i].addr, 4));
    }
}

static void
iw_show_four (const char *name, const struct ip_tunnel_parm *p)
{
    int proto = p->iph.protocol;
    ip_put_in (IP_CYAN, "ifname", "%s: ", name);
    ip_put ("mode", "%s ", proto == IPPROTO_IPIP ? "ip/ip" : proto == IPPROTO_GRE ? "gre/ip" : proto == IPPROTO_IPV6 ? "ipv6/ip" : proto ? "unknown/ip" : "any/ip");
    ip_only ("remote ");
    ip_put_in (IP_MAGENTA, "remote", "%s", p->iph.daddr || ip.json ? ip_address (AF_INET, &p->iph.daddr, 4) : "any");
    ip_only (" local ");
    ip_put_in (IP_MAGENTA, "local", "%s", p->iph.saddr || ip.json ? ip_address (AF_INET, &p->iph.saddr, 4) : "any");
    if (proto == IPPROTO_IPV6 && p->i_flags & SIT_ISATAP)
        iw_show_routers (name);
    if (p->link)
        ip_put_in (IP_CYAN, "dev", " dev %s", ip_device ((unsigned) p->link));
    if (p->iph.ttl)
        ip_put_u ("ttl", " ttl %llu", p->iph.ttl);
    else
        ip_only (" ttl inherit");
    if (p->iph.tos == 1)
        ip_only (" tos inherit");
    else if (p->iph.tos)
        ip_put ("tos", " tos %s", ip.json ? ip_text ("0x%02x", p->iph.tos) : ip_text ("%s0x%02x", p->iph.tos & 1 ? "inherit/" : "", p->iph.tos & ~1u));
    if (!(p->iph.frag_off & htons (0x4000)))
        ip_put_null ("nopmtudisc", " nopmtudisc");
    if (proto == IPPROTO_IPV6) {
        struct ip_tunnel_6rd s;
        memset (&s, 0, sizeof s);
        if (iw_call (AF_INET, SIOCGET6RD, name, &s) == 0 && s.prefixlen) {
            ip_only (" 6rd-prefix ");
            ip_put_in (IP_BLUE, "6rd-prefix", "%s", ip_address (AF_INET6, &s.prefix, 16));
            ip_put_u ("6rd-prefixlen", "/%llu", s.prefixlen);
            if (s.relay_prefix) {
                ip_only (" 6rd-relay_prefix ");
                ip_put_in (IP_MAGENTA, "6rd-relay_prefix", "%s", ip_address (AF_INET, &s.relay_prefix, 4));
                ip_put_u ("6rd-relay_prefixlen", "/%llu", s.relay_prefixlen);
            }
        }
    }
    iw_show_key (p->i_flags, p->o_flags, p->i_key, p->o_key, proto == IPPROTO_GRE);
}

static void
iw_show_six (const char *name, const struct ip6_tnl_parm2 *p)
{
    unsigned flow = ntohl (p->flowinfo);
    int proto = p->proto;
    ip_put_in (IP_CYAN, "ifname", "%s: ", name);
    ip_put ("mode", "%s ", proto == IPPROTO_IPIP ? "ip/ipv6" : proto == IPPROTO_GRE ? "gre/ipv6" : proto == IPPROTO_IPV6 ? "ipv6/ipv6" : proto ? "unknown/ipv6" : "any/ipv6");
    ip_only ("remote ");
    ip_put_in (IP_BLUE, "remote", "%s", ip_address (AF_INET6, &p->raddr, 16));
    ip_only (" local ");
    ip_put_in (IP_BLUE, "local", "%s", ip_address (AF_INET6, &p->laddr, 16));
    if (p->link)
        ip_put_in (IP_CYAN, "link", " dev %s", ip_device ((unsigned) p->link));
    if (p->flags & IP6_TNL_F_IGN_ENCAP_LIMIT)
        ip_put_null ("ip6_tnl_f_ign_encap_limit", " encaplimit none");
    else
        ip_put_u ("encap_limit", " encaplimit %llu", p->encap_limit);
    if (p->hop_limit)
        ip_put_u ("hoplimit", " hoplimit %llu", p->hop_limit);
    else
        ip_only (" hoplimit inherit");
    if (p->flags & IP6_TNL_F_USE_ORIG_TCLASS)
        ip_put_null ("ip6_tnl_f_use_orig_tclass", " tclass inherit");
    else
        ip_put ("tclass", " tclass %s", ip_text ("0x%02x", flow >> 20 & 0xff));
    if (p->flags & IP6_TNL_F_USE_ORIG_FLOWLABEL)
        ip_put_null ("ip6_tnl_f_use_orig_flowlabel", " flowlabel inherit");
    else
        ip_put ("flowlabel", " flowlabel %s", ip_text ("0x%05x", flow & 0xfffff));
    ip_put ("flowinfo", " (flowinfo %s)", ip_text ("0x%08x", flow));
    if (p->flags & IP6_TNL_F_RCV_DSCP_COPY)
        ip_put_null ("ip6_tnl_f_rcv_dscp_copy", " dscp inherit");
    if (p->flags & IP6_TNL_F_ALLOW_LOCAL_REMOTE)
        ip_put_null ("ip6_tnl_f_allow_local_remote", " allow-localremote");
    iw_show_key (p->i_flags, p->o_flags, p->i_key, p->o_key, proto == IPPROTO_GRE);
}

static void
iw_show (const char *name, const struct iw_tunnel *t)
{
    if (t->family == AF_INET)
        iw_show_four (name, &t->four);
    else
        iw_show_six (name, &t->six);
}

static void
iw_show_stats (const struct rtattr *a)
{
    struct rtnl_link_stats64 s;
    memset (&s, 0, sizeof s);
    memcpy (&s, RTA_DATA (a), ip_size (a) < sizeof s ? ip_size (a) : sizeof s);
    printf ("RX: Packets    Bytes        Errors CsumErrs OutOfSeq Mcasts\n    %-10llu %-12llu %-6llu %-8llu %-8llu %-8llu\n",
            (unsigned long long) s.rx_packets, (unsigned long long) s.rx_bytes, (unsigned long long) s.rx_errors,
            (unsigned long long) s.rx_crc_errors, (unsigned long long) s.rx_fifo_errors, (unsigned long long) s.multicast);
    printf ("TX: Packets    Bytes        Errors DeadLoop NoRoute  NoBufs\n    %-10llu %-12llu %-6llu %-8llu %-8llu %-6llu\n",
            (unsigned long long) s.tx_packets, (unsigned long long) s.tx_bytes, (unsigned long long) s.tx_errors,
            (unsigned long long) s.collisions, (unsigned long long) s.tx_carrier_errors, (unsigned long long) s.tx_dropped);
}

/* ---- the words ---- */

struct iw_words {
    struct iw_tunnel t;
    const struct iw_mode *mode;
    const char *name;
    int have_hops;
};

/* An address over IPv4; "any" is none. */
static uint32_t
iw_need_four (void)
{
    struct ip_prefix p;
    uint32_t v;
    const char *word = ip_need ();
    if (ip_same (word, "any") || ip_same (word, "default") || ip_same (word, "all"))
        return 0;
    if (ip_read_address (&p, word, AF_INET) < 0) {
        ip.hard = 1;
        ip_fail (1, "Error: an IP address is expected rather than \"%s\"", word);
    }
    return memcpy (&v, p.b, 4), v;
}

static struct in6_addr
iw_need_six (void)
{
    struct in6_addr a;
    memset (&a, 0, sizeof a);
    const char *word = ip_need ();
    if (strcmp (word, "any") && strcmp (word, "default") && strcmp (word, "all"))
        memcpy (&a, ip_need_address (word, AF_INET6).b, 16);
    return a;
}

/* A key: a number, or four numbers with points. */
static uint32_t
iw_need_key (const char *name)
{
    unsigned long long v;
    const char *word = ip_need ();
    if (strchr (word, '.')) {
        uint32_t key;
        memcpy (&key, ip_need_address (word, AF_INET).b, 4);
        return key;
    }
    if (ip_number (word, UINT32_MAX, &v) < 0)
        ip_fail (255, "invalid value for \"%s\": \"%s\"; it should be an unsigned integer", name, word);
    return htonl ((uint32_t) v);
}

static unsigned
iw_need_number (const char *why, unsigned most, int two)
{
    unsigned long long v;
    const char *word = ip_need ();
    if (ip_number (word, most, &v) < 0) {
        if (two)
            ip_bad2 (word, why);
        ip_bad (word, why);
    }
    return (unsigned) v;
}

/* key, seq and csum with what they do to the flags of both ways. */
static int
iw_read_flag (const char *word, __be16 *in, __be16 *out, __be32 *in_key, __be32 *out_key)
{
    static const struct { const char *name; unsigned bit; } names[] = { { "key", GRE_KEY }, { "seq", GRE_SEQ }, { "csum", GRE_CSUM } };
    int way = *word == 'i' ? 1 : *word == 'o' ? 2 : 3;
    size_t k = 0;
    while (k < 3 && !ip_same (word + (way != 3), names[k].name))
        k++;
    if (k == 3)
        return 0;
    uint32_t key = k ? 0 : iw_need_key (word);
    if (way & 1) {
        *in |= (__be16) names[k].bit;
        if (!k)
            *in_key = key;
    }
    if (way & 2) {
        *out |= (__be16) names[k].bit;
        if (!k)
            *out_key = key;
    }
    return 1;
}

static void
iw_read_four (struct iw_words *u, const char *word)
{
    struct ip_tunnel_parm *p = &u->t.four;
    if (ip_same (word, "nopmtudisc") || ip_same (word, "pmtudisc"))
        p->iph.frag_off = *word == 'n' ? 0 : htons (0x4000);
    else if (ip_same (word, "remote"))
        p->iph.daddr = iw_need_four ();
    else if (ip_same (word, "local"))
        p->iph.saddr = iw_need_four ();
    else if (ip_same (word, "ttl") || ip_same (word, "hoplimit") || ip_same (word, "hlim")) {
        if (ip.w && ip_same (ip_word (), "inherit"))
            ip_need ();                 /* what is set stays */
        else
            p->iph.ttl = (uint8_t) iw_need_number ("invalid TTL", 255, 1);
    } else {
        const char *value = ip_need ();
        unsigned long long v = 0;
        int inherit = ip_same (value, "inherit") || !strncmp (value, "inherit/", 8);
        if ((!inherit || value[7]) && ip_number (inherit ? value + 8 : value, 255, &v) < 0)
            ip_bad (inherit ? "inherit" : value, "bad TOS value");
        p->iph.tos = (uint8_t) (v | (unsigned) inherit);
    }
}

static int
iw_read_six (struct iw_words *u, const char *word)
{
    struct ip6_tnl_parm2 *p = &u->t.six;
    const char *value;
    if (ip_same (word, "remote"))
        p->raddr = iw_need_six ();
    else if (ip_same (word, "local"))
        p->laddr = iw_need_six ();
    else if (ip_same (word, "encaplimit")) {
        if (ip.w && ip_same (ip_word (), "none")) {
            ip_need ();
            p->flags |= IP6_TNL_F_IGN_ENCAP_LIMIT;
        } else {
            p->encap_limit = (uint8_t) iw_need_number ("invalid ELIM", 255, 0);
            p->flags &= ~(uint32_t) IP6_TNL_F_IGN_ENCAP_LIMIT;
        }
    } else if (ip_same (word, "hoplimit") || ip_same (word, "ttl") || ip_same (word, "hlim")) {
        p->hop_limit = (uint8_t) iw_need_number ("invalid TTL", 255, 0);
        u->have_hops = 1;
    } else if (ip_same (word, "tclass") || ip_same (word, "tc") || ip_same (word, "tos") || ip_is (word, "dsfield")) {
        p->flowinfo &= htonl (~0x0ff00000u);
        if (ip.w && ip_same (ip_word (), "inherit"))
            ip_need (), p->flags |= IP6_TNL_F_USE_ORIG_TCLASS;
        else {
            p->flowinfo |= htonl (iw_need_number ("invalid TClass", 255, 0) << 20);
            p->flags &= ~(uint32_t) IP6_TNL_F_USE_ORIG_TCLASS;
        }
    } else if (ip_same (word, "flowlabel") || ip_same (word, "fl")) {
        p->flowinfo &= htonl (~0x000fffffu);
        if (ip.w && ip_same (ip_word (), "inherit"))
            ip_need (), p->flags |= IP6_TNL_F_USE_ORIG_FLOWLABEL;
        else {
            p->flowinfo |= htonl (iw_need_number ("invalid Flowlabel", 0xfffff, 0));
            p->flags &= ~(uint32_t) IP6_TNL_F_USE_ORIG_FLOWLABEL;
        }
    } else if (ip_same (word, "dscp")) {
        value = ip_need ();
        if (strcmp (value, "inherit"))
            ip_bad (value, "not inherit");
        p->flags |= IP6_TNL_F_RCV_DSCP_COPY;
    } else if (ip_same (word, "allow-localremote"))
        p->flags |= IP6_TNL_F_ALLOW_LOCAL_REMOTE;
    else if (ip_same (word, "noallow-localremote"))
        p->flags &= ~(uint32_t) IP6_TNL_F_ALLOW_LOCAL_REMOTE;
    else
        return 0;
    return 1;
}

/* The words behind the command. With CHANGE the tunnel is read from the kernel
   as soon as its name is known, and the other words change it. */
static void
iw_read (struct iw_words *u, int family, int change)
{
    struct ip_tunnel_parm *p = &u->t.four;
    struct ip6_tnl_parm2 *q = &u->t.six;
    unsigned link = 0;
    memset (u, 0, sizeof *u);
    u->t.family = family;
    p->iph.version = 4;
    p->iph.ihl = 5;
    p->iph.frag_off = htons (0x4000);
    q->hop_limit = 64;
    q->encap_limit = IPV6_DEFAULT_TNL_ENCAP_LIMIT;
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "mode")) {
            word = ip_need ();
            if (family == AF_INET && p->iph.protocol)
                ip_fail (255, "You managed to ask for more than one tunnel mode.");
            if (!(u->mode = iw_mode_of (word, family)))
                ip_fail (255, "Unknown tunnel mode \"%s\"", word);
            p->iph.protocol = q->proto = (uint8_t) u->mode->proto;
            p->i_flags |= (__be16) u->mode->in;
        } else if (ip_same (word, "dev")) {
            word = ip_need ();
            if (!(link = ip_index (word)))
                ip_no_device (word);
        } else if (family == AF_INET ? iw_read_flag (word, &p->i_flags, &p->o_flags, &p->i_key, &p->o_key)
                   : iw_read_flag (word, &q->i_flags, &q->o_flags, &q->i_key, &q->o_key))
            ;
        else if (family == AF_INET6 && iw_read_six (u, word))
            ;
        else if (family == AF_INET
                 && (ip_same (word, "nopmtudisc") || ip_same (word, "pmtudisc") || ip_same (word, "remote") || ip_same (word, "local")
                     || ip_same (word, "ttl") || ip_same (word, "hoplimit") || ip_same (word, "hlim") || ip_same (word, "tos")
                     || ip_same (word, "tclass") || ip_same (word, "tc") || ip_is (word, "dsfield")))
            iw_read_four (u, word);
        else {
            if (ip_same (word, "name"))
                word = ip_need ();
            else if (ip_is (word, "help"))
                ip_die (-2);
            if (u->name)
                ip_twice ("name", word);
            if (!*word || strlen (word) >= IFNAMSIZ || strpbrk (word, "/ \t\n"))
                ip_bad (word, "\"name\" not a valid ifname");
            u->name = word;
            if (change) {
                struct iw_tunnel old = { .family = family };
                if (iw_get (&old, word, 0) < 0)
                    ip_die (1);
                u->t = old;
            }
        }
    }
    if (link)
        p->link = q->link = (int) link;
}

/* ---- the commands ---- */

static int
iw_wanted (const struct iw_words *u, const struct iw_tunnel *t)
{
    static const struct in6_addr none;
    const struct ip_tunnel_parm *p = &t->four, *want = &u->t.four;
    const struct ip6_tnl_parm2 *q = &t->six, *need = &u->t.six;
    if (t->family == AF_INET)
        return (!want->link || want->link == p->link) && (!want->iph.daddr || want->iph.daddr == p->iph.daddr)
               && (!want->iph.saddr || want->iph.saddr == p->iph.saddr) && (!want->i_key || want->i_key == p->i_key);
    return (!need->link || need->link == q->link) && (!need->proto || !q->proto || need->proto == q->proto)
           && (!memcmp (&need->raddr, &none, 16) || !memcmp (&need->raddr, &q->raddr, 16))
           && (!memcmp (&need->laddr, &none, 16) || !memcmp (&need->laddr, &q->laddr, 16)) && (!u->have_hops || need->hop_limit == q->hop_limit);
}

static int
iw_list (struct iw_words *u)
{
    struct ip_request r;
    struct ip_answer links;
    int family = u->t.family, n = 0;
    ip_request_of (&r, RTM_GETLINK, NLM_F_DUMP, sizeof (struct ifinfomsg));
    if (ip_ask (&r, &links, 0) < 0)
        return 1;
    ip_begin ();
    for (struct ip_message *a = links.first; a; a = a->next) {
        ip_attrs tb[IFLA_MAX + 1];
        struct iw_tunnel t = { .family = family };
        struct ifinfomsg *i = a->h.nlmsg_type == RTM_NEWLINK ? ip_message_attrs (&a->h, sizeof *i, tb, IFLA_MAX) : NULL;
        if (!i || !tb[IFLA_IFNAME]
            || (family == AF_INET ? i->ifi_type != ARPHRD_TUNNEL && i->ifi_type != ARPHRD_SIT && i->ifi_type != ARPHRD_IPGRE
                : i->ifi_type != ARPHRD_TUNNEL6 && i->ifi_type != ARPHRD_IP6GRE))
            continue;
        const char *name = ip_string (tb[IFLA_IFNAME]);
        if ((u->name && strcmp (u->name, name)) || iw_get (&t, name, 1) < 0 || (!u->name && !iw_wanted (u, &t)))
            continue;
        n++;
        ip_open (NULL, '{');
        iw_show (name, &t);
        ip_close ();
        puts ("");
        if (ip.stats)
            iw_show_stats (tb[IFLA_STATS64]);
    }
    if (ip.pretty && ip.json && n)
        putchar (' ');
    if (ip.json) {
        fputs ("]\n", stdout);
        ip.depth = 0;
    }
    return 0;
}

static int
iw_show_all (int family)
{
    struct iw_words u;
    iw_read (&u, family, 0);
    if (family == AF_INET && !u.mode && (u.t.four.i_flags | u.t.four.o_flags) & GRE_KEY)
        ip_fail (1, "Keys are not allowed with ipip and sit tunnels");
    if (family == AF_INET ? !u.mode || u.name : !u.name || ip.stats)
        return iw_list (&u);
    /* One of them, as text also with -j: the first of its kind, or that with
       the name. */
    const char *name = family == AF_INET ? u.mode->base : u.name;
    struct iw_tunnel t = { .family = family };
    if (iw_get (&t, name, 0) < 0)
        return 1;
    ip.json = 0;
    iw_show (name, &t);
    if (family == AF_INET)
        puts ("");
    return 0;
}

static int
iw_change (int family, int change)
{
    struct iw_words u;
    iw_read (&u, family, change);
    const char *base = u.mode ? u.mode->base : NULL;
    void *data = &u.t.six;
    if (family == AF_INET) {
        struct ip_tunnel_parm *p = &u.t.four;
        int keys = p->iph.protocol == IPPROTO_GRE || p->i_flags & VTI_ISVTI;
        data = p;
        if (!p->iph.protocol)
            ip_fail (1, "cannot determine tunnel mode (ipip, gre, vti or sit)");
        if (!keys && (p->i_flags | p->o_flags) & GRE_KEY)
            ip_fail (1, "Keys are not allowed with ipip and sit tunnels");
        if (IN_MULTICAST (ntohl (p->iph.daddr))) {
            /* The address of the group is the key where none is given. */
            if (keys && !(p->i_flags & GRE_KEY))
                p->i_key = p->iph.daddr, p->i_flags |= GRE_KEY;
            if (keys && !(p->o_flags & GRE_KEY))
                p->o_key = p->iph.daddr, p->o_flags |= GRE_KEY;
            if (!p->iph.saddr)
                ip_fail (1, "A broadcast tunnel requires a source address");
        }
        if (p->iph.ttl && !p->iph.frag_off)
            ip_fail (1, "ttl != 0 and nopmtudisc are incompatible");
        if (u.name)
            snprintf (p->name, sizeof p->name, "%s", u.name);
    } else {
        if (!u.name)
            fprintf (stderr, "Tunnel interface name not specified\n");
        if (!u.mode && !(change && u.name))
            u.t.six.proto = IPPROTO_IPV6;
        if (!base)
            base = "ip6tnl0";
        if (u.name)
            snprintf (u.t.six.name, sizeof u.t.six.name, "%s", u.name);
    }
    const char *device = change && u.name ? u.name : base;
    if (iw_call (family, change ? SIOCCHGTUNNEL : SIOCADDTUNNEL, device, data) < 0)
        ip_fail (1, "add tunnel \"%s\" failed: %s", device, strerror (errno));
    return 0;
}

static int
iw_delete (int family)
{
    struct iw_words u;
    iw_read (&u, family, 0);
    const char *name = u.name ? u.name : u.mode ? u.mode->base : family == AF_INET ? "" : "ip6tnl0";
    if (iw_call (family, SIOCDELTUNNEL, name, family == AF_INET ? (void *) &u.t.four : &u.t.six) < 0)
        ip_fail (1, "delete tunnel \"%s\" failed: %s", name, strerror (errno));
    return 0;
}

/* What prl and 6rd ask of the kernel for the tunnel DEVICE. */
static int
iw_ask (const char *device, unsigned long request, void *data)
{
    if (!device)
        ip_fail (255, "Must specify device");
    if (iw_call (AF_INET, request, device, data) < 0)
        ip_fail (1, "%s: ioctl %lx failed: %s", device, request, strerror (errno));
    return 0;
}

static int
iw_routers (void)
{
    struct ip_tunnel_prl p;
    const char *device = NULL;
    unsigned long request = 0;
    memset (&p, 0, sizeof p);
    while (ip.w) {
        const char *word = ip_need ();
        int first = ip_same (word, "prl-default"), del = ip_same (word, "prl-delete");
        if (ip_same (word, "dev"))
            device = ip_need ();
        else if (first || del || ip_same (word, "prl-nodefault")) {
            if (request)
                ip_fail (255, "One PRL entry at a time");
            request = del ? SIOCDELPRL : SIOCADDPRL;
            p.addr = iw_need_four ();
            p.flags = first ? PRL_DEFAULT : 0;
        } else
            ip_fail (255, "Invalid PRL parameter \"%s\"", word);
    }
    return iw_ask (device, request, &p);
}

static int
iw_6rd (void)
{
    struct ip_tunnel_6rd s;
    const char *device = NULL;
    unsigned long request = 0;
    memset (&s, 0, sizeof s);
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "dev"))
            device = ip_need ();
        else if (ip_same (word, "6rd-prefix")) {
            struct ip_prefix p = ip_need_prefix (ip_need (), AF_INET6);
            memcpy (&s.prefix, p.b, 16);
            s.prefixlen = (uint16_t) p.bits;
            request = SIOCADD6RD;
        } else if (ip_same (word, "6rd-relay_prefix")) {
            struct ip_prefix p = ip_need_prefix (ip_need (), AF_INET);
            memcpy (&s.relay_prefix, p.b, 4);
            s.relay_prefixlen = (uint16_t) p.bits;
            request = SIOCADD6RD;
        } else if (ip_same (word, "6rd-reset"))
            request = SIOCDEL6RD;
        else
            ip_fail (255, "Invalid 6RD parameter \"%s\"", word);
    }
    return iw_ask (device, request, &s);
}

static const char iw_usage[] =
    "Usage: ip tunnel show [ NAME ] [ mode MODE ] [ remote ADDR ] [ local ADDR ] [ dev DEV ]\n"
    "       ip tunnel { add | change | del } [ NAME ] [ mode MODE ] [ remote ADDR ] [ local ADDR ]\n"
    "                 [ dev DEV ] [ [i|o]key KEY ] [ [i|o]seq ] [ [i|o]csum ]\n"
    "                 [ ttl TTL ] [ tos TOS ] [ [no]pmtudisc ]\n"
    "       ip tunnel prl dev DEV [ prl-default ADDR | prl-nodefault ADDR | prl-delete ADDR ]\n"
    "       ip tunnel 6rd dev DEV [ 6rd-prefix PREFIX ] [ 6rd-relay_prefix PREFIX ] [ 6rd-reset ]\n"
    "MODE := { ipip | gre | sit | isatap | vti }\n"
    "ADDR := { ADDRESS | any }\n"
    "TOS := { NUMBER | inherit | inherit/NUMBER }\n"
    "TTL := { 1..255 | inherit }\n"
    "With -6, or with one of these modes, tunnels over IPv6:\n"
    "MODE := { ip6ip6 | ipip6 | ip6gre | vti6 | any }\n"
    "       [ encaplimit { NUMBER | none } ] [ hoplimit NUMBER ] [ tclass { NUMBER | inherit } ]\n"
    "       [ flowlabel { NUMBER | inherit } ] [ dscp inherit ] [ [no]allow-localremote ]\n";

static int
iw_run (void)
{
    int family = ip.family;
    /* A mode over IPv6 says enough. */
    for (WORD_LIST *w = ip.w; w && w->next; w = w->next)
        if (ip_same (w->word->word, "mode") && iw_mode_of (w->next->word->word, AF_INET6))
            family = AF_INET6;
    if (family && family != AF_INET && family != AF_INET6)
        ip_fail (255, "Unsupported protocol family: %d", family);
    if (!family)
        family = AF_INET;
    const char *word = ip.w ? ip_need () : "show";
    if (ip_is (word, "add"))
        return iw_change (family, 0);
    if (ip_is (word, "change"))
        return iw_change (family, 1);
    if (ip_is (word, "delete"))
        return iw_delete (family);
    if (ip_is (word, "show") || ip_is (word, "lst") || ip_is (word, "list"))
        return iw_show_all (family);
    if (family == AF_INET && ip_is (word, "prl"))
        return iw_routers ();
    if (family == AF_INET && ip_is (word, "6rd"))
        return iw_6rd ();
    if (ip_is (word, "help"))
        return -2;
    if (family == AF_INET)
        ip_fail (255, "Command \"%s\" is unknown, try \"ip tunnel help\"", word);
    ip_fail (255, "Command \"%s\" is unknown, try \"ip -f inet6 tunnel help\".", word);
}

#endif
