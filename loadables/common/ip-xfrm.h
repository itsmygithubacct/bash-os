/* SPDX-License-Identifier: MIT */
#include <linux/xfrm.h>

/* The netlink attribute XFRMA_SA_DIR is 33. When building with older
   headers, leave room for it in dumps and notifications alike. */
enum { IZ_SA_DIR = 33, IZ_ATTR_MAX = XFRMA_MAX < IZ_SA_DIR ? IZ_SA_DIR : XFRMA_MAX };

static const char *const iz_encaps[] = {"espinudp-nonike", "espinudp", NULL};

static const char iz_usage[] =
    "Usage: ip xfrm { state | policy } { list | count | add | update | get | delete | flush } ...\n"
    "       ip xfrm state allocspi ID [ min NUMBER max NUMBER ]\n"
    "       ip xfrm { state | policy } deleteall [ FILTER ]\n"
    "       ip xfrm policy { getdefault | setdefault DIR { accept | block } }\n"
    "       ip xfrm monitor [ nokeys ] [ SA | policy | all ]\n"
    "State ID: src ADDRESS dst ADDRESS proto { esp | ah | comp } spi NUMBER\n"
    "State options: mode MODE reqid NUMBER replay-window NUMBER sel SELECTOR\n"
    "               enc ALGORITHM KEY auth ALGORITHM KEY auth-trunc ALGORITHM KEY BITS\n"
    "               aead ALGORITHM KEY BITS encap TYPE SPORT DPORT ADDRESS\n"
    "               mark NUMBER [ mask NUMBER ] if_id NUMBER flag FLAGS limit NAME NUMBER\n"
    "Policy: SELECTOR dir { in | out | fwd } [ action allow | block ] [ priority NUMBER ] [ tmpl ID ]\n"
    "Selector: src PREFIX dst PREFIX [ proto PROTOCOL ] [ sport PORT ] [ dport PORT ]\n";

static const char *const iz_dirs[] = {"in","out","fwd",NULL};
static const char *const iz_modes[] = {"transport","tunnel","ro","in_trigger","beet",NULL};

static int
iz_choice (const char *const *names, const char *why)
{
    const char *w = ip_need ();
    for (int i = 0; names[i]; i++)
        if (ip_same (w, names[i])) return i;
    ip_bad (w, why);
}

static int
iz_count (int policy)
{
    struct ip_request r;
    struct ip_answer a;
    ip_request_of (&r, policy ? XFRM_MSG_GETSPDINFO : XFRM_MSG_GETSADINFO, 0, 4);
    if (ip_ask_protocol (NETLINK_XFRM, &r, &a, 0)) return 2;
    ip_attrs t[XFRMA_SPD_MAX+1];
    if (!a.first || !ip_message_attrs (&a.first->h, 4, t, XFRMA_SPD_MAX)) return 1;
    if (policy) {
        struct xfrmu_spdinfo s;
        if (ip_size (t[XFRMA_SPD_INFO]) < sizeof s) return 1;
        memcpy (&s, RTA_DATA (t[XFRMA_SPD_INFO]), sizeof s);
        printf ("\t SPD IN  %u OUT %u FWD %u", s.incnt, s.outcnt, s.fwdcnt);
        if (ip.stats) printf (" (Sock: IN %u OUT %u FWD %u)", s.inscnt, s.outscnt, s.fwdscnt);
    } else {
        printf ("\t SAD count %llu", ip_value (t[XFRMA_SAD_CNT]));
        struct xfrmu_sadhinfo s;
        if (ip.stats && ip_size (t[XFRMA_SAD_HINFO]) >= sizeof s) {
            memcpy (&s, RTA_DATA (t[XFRMA_SAD_HINFO]), sizeof s);
            printf (" (buckets count %u Max %u)", s.sadhcnt, s.sadhmcnt);
        }
    }
    if (policy && ip.oneline) putchar ('\\');
    puts ("");
    return 0;
}

static const char *
iz_proto (unsigned n)
{
    if (n == IPPROTO_ESP) return "esp";
    if (n == IPPROTO_AH) return "ah";
    if (n == IPPROTO_COMP) return "comp";
    struct protoent *p = getprotobynumber (n);
    return p ? ip_copy (p->p_name) : ip_text ("%u", n);
}

static void
iz_selector (const struct xfrm_selector *s)
{
    int af = s->family == AF_INET6 ? AF_INET6 : AF_INET;
    printf ("src %s/%u dst %s/%u ", ip_address (af, &s->saddr, 16), s->prefixlen_s,
            ip_address (af, &s->daddr, 16), s->prefixlen_d);
    if (s->proto) printf ("proto %s ", iz_proto (s->proto));
    if (s->sport_mask) printf ("sport %u ", ntohs (s->sport));
    if (s->dport_mask) printf ("dport %u ", ntohs (s->dport));
    if (s->ifindex) printf ("dev %s ", ip_device (s->ifindex));
    if (ip.stats) printf ("uid %u", s->user);
    ip_line ();
}

static void
iz_id (int af, const xfrm_address_t *src, const struct xfrm_id *id, unsigned reqid, unsigned mode, int tmpl)
{
    printf ("src %s dst %s", ip_address (af, src, 16), ip_address (af, &id->daddr, 16));
    ip_line ();
    printf ("%sproto %s", tmpl ? "\t\t" : "\t", iz_proto (id->proto));
    if (!tmpl || id->spi || ip.stats) printf (" spi 0x%08x", ntohl (id->spi));
    if (ip.stats) printf ("(%u)", ntohl (id->spi));
    printf (" reqid %u", reqid);
    if (ip.stats) printf ("(0x%08x)", reqid);
    printf (" mode %s", mode < 5 ? iz_modes[mode] : ip_text ("%u", mode));
    ip_line ();
}

static const char *
iz_time (time_t t)
{
    struct tm tm;
    char buf[32];
    return t && localtime_r (&t, &tm) && strftime (buf, sizeof buf, "%Y-%m-%d %H:%M:%S", &tm) ? ip_copy (buf) : "-";
}

static const char *
iz_limit (unsigned long long v)
{
    return v == XFRM_INF ? "(INF)" : ip_text ("%llu", v);
}

static void
iz_lifetime (const struct xfrm_lifetime_cfg *l, const struct xfrm_lifetime_cur *c)
{
    printf ("\tlifetime config:"); ip_line ();
    printf ("\t  limit: soft %s(bytes), hard %s(bytes)", iz_limit (l->soft_byte_limit), iz_limit (l->hard_byte_limit)); ip_line ();
    printf ("\t  limit: soft %s(packets), hard %s(packets)", iz_limit (l->soft_packet_limit), iz_limit (l->hard_packet_limit)); ip_line ();
    printf ("\t  expire add: soft %llu(sec), hard %llu(sec)", l->soft_add_expires_seconds, l->hard_add_expires_seconds); ip_line ();
    printf ("\t  expire use: soft %llu(sec), hard %llu(sec)", l->soft_use_expires_seconds, l->hard_use_expires_seconds); ip_line ();
    printf ("\tlifetime current:"); ip_line ();
    printf ("\t  %llu(bytes), %llu(packets)", c->bytes, c->packets); ip_line ();
    printf ("\t  add %s use %s", iz_time (c->add_time), iz_time (c->use_time)); ip_line ();
}

static int
iz_defaults (int set)
{
    struct ip_request r;
    struct ip_answer a;
    struct xfrm_userpolicy_default *d = ip_request_of (&r, set ? XFRM_MSG_SETDEFAULT : XFRM_MSG_GETDEFAULT, 0, sizeof *d);
    if (set) {
        while (ip.w) {
            const char *dir = ip_need ();
            uint8_t *v = ip_same (dir, "in") ? &d->in : ip_same (dir, "out") ? &d->out : ip_same (dir, "fwd") ? &d->fwd : NULL;
            if (!v) ip_bad (dir, "unknown direction");
            const char *w = ip_need ();
            if (ip_same (w, "accept")) *v = XFRM_USERPOLICY_ACCEPT;
            else if (ip_same (w, "block")) *v = XFRM_USERPOLICY_BLOCK;
            else ip_bad (w, ip_text ("%s policy value is invalid", dir));
        }
        return ip_ask_protocol (NETLINK_XFRM, &r, NULL, 0) ? 2 : 0;
    }
    if (ip_ask_protocol (NETLINK_XFRM, &r, &a, 0)) return 2;
    if (!a.first || a.first->h.nlmsg_len < NLMSG_LENGTH (sizeof *d)) return 1;
    d = NLMSG_DATA (&a.first->h);
    printf ("Default policies:\n in:  %s\n fwd: %s\n out: %s\n",
            d->in == XFRM_USERPOLICY_BLOCK ? "block" : "accept", d->fwd == XFRM_USERPOLICY_BLOCK ? "block" : "accept",
            d->out == XFRM_USERPOLICY_BLOCK ? "block" : "accept");
    return 0;
}

static int
iz_threshold (void)
{
    struct ip_request r;
    ip_request_of (&r, XFRM_MSG_NEWSPDINFO, 0, 4);
    while (ip.w) {
        const char *w = ip_need ();
        int six = ip_same (w, "hthresh6");
        if (!six && !ip_same (w, "hthresh4")) ip_bad (w, "unknown");
        struct xfrmu_spdhthresh h;
        h.lbits = it_number (six ? 128 : 32, "invalid LBITS");
        h.rbits = it_number (six ? 128 : 32, "invalid RBITS");
        ip_add (&r, six ? XFRMA_SPD_IPV6_HTHRESH : XFRMA_SPD_IPV4_HTHRESH, &h, sizeof h);
    }
    return ip_ask_protocol (NETLINK_XFRM, &r, NULL, 0) ? 2 : 0;
}

static const char *const iz_flags[2][8] = {
    {"noecn","decap-dscp","nopmtudisc","wildrecv","icmp","af-unspec","align4","esn"},
    {"localok","icmp"}
};

static void
iz_print_flags (int policy, unsigned flags)
{
    if (!ip.stats && !flags) return;
    printf ("flag ");
    int first = 1;
    for (int i = 0; i < 8; i++) {
        if (!(flags & (1U<<i)) || !iz_flags[policy][i]) continue;
        printf ("%s%s", first ? "" : " ", iz_flags[policy][i]);
        first = 0;
    }
    if (ip.stats) {
        putchar (' ');
        printf ("(0x");
        for (int i = 7; i >= 0; i--) putchar (flags & (1U<<i) ? '1' : '0');
        putchar (')');
    }
}

static void
iz_marks (ip_attrs *t)
{
    struct xfrm_mark mark;
    if (ip_size (t[XFRMA_MARK]) < sizeof mark && !t[XFRMA_SET_MARK]) return;
    putchar ('\t');
    if (ip_size (t[XFRMA_MARK]) >= sizeof mark) {
        memcpy (&mark, RTA_DATA (t[XFRMA_MARK]), sizeof mark);
        printf ("mark 0x%x/0x%x ", mark.v, mark.m);
    }
    if (t[XFRMA_SET_MARK]) printf ("output-mark 0x%llx/0x%llx", ip_value (t[XFRMA_SET_MARK]),
                                   t[XFRMA_SET_MARK_MASK] ? ip_value (t[XFRMA_SET_MARK_MASK]) : (unsigned long long) UINT32_MAX);
    ip_line ();
}

static void
iz_interface (ip_attrs *t)
{
    if (t[XFRMA_IF_ID]) {
        printf ("\tif_id 0x%llx", ip_value (t[XFRMA_IF_ID]));
        ip_line ();
    }
    if (t[IZ_SA_DIR]) {
        printf ("\tdir %s", ip_value (t[IZ_SA_DIR]) == 1 ? "in" : "out");
        ip_line ();
    }
}

static int
iz_remove (int policy, const void *data, ip_attrs *t)
{
    struct ip_request r;
    if (policy) {
        const struct xfrm_userpolicy_info *p = data;
        struct xfrm_userpolicy_id *q = ip_request_of (&r, XFRM_MSG_DELPOLICY, 0, sizeof *q);
        q->dir = p->dir;
        q->sel = p->sel;
        q->index = p->index;
    } else {
        const struct xfrm_usersa_info *s = data;
        struct xfrm_usersa_id *q = ip_request_of (&r, XFRM_MSG_DELSA, 0, sizeof *q);
        q->proto = s->id.proto;
        q->family = s->family;
        q->daddr = s->id.daddr;
        q->spi = s->id.spi;
        ip_add (&r, XFRMA_SRCADDR, &s->saddr, sizeof s->saddr);
    }
    int ids[] = {XFRMA_MARK, XFRMA_IF_ID, XFRMA_POLICY_TYPE};
    for (int i = 0; i < 3; i++)
        if (t[ids[i]]) ip_add (&r, ids[i], RTA_DATA (t[ids[i]]), ip_size (t[ids[i]]));
    return ip_ask_protocol (NETLINK_XFRM, &r, NULL, 0);
}

static void
iz_policy (struct xfrm_userpolicy_info *p, ip_attrs *t)
{
    iz_selector (&p->sel);
    printf ("\tdir %s ", p->dir < 3 ? iz_dirs[p->dir] : "?");
    if (p->action || ip.stats) printf ("action %s ", p->action ? "block" : "allow");
    if (ip.stats) printf ("index %u ", p->index);
    printf ("priority %u ptype %s ", p->priority, ip_value (t[XFRMA_POLICY_TYPE]) & 255 ? "sub" : "main");
    if (ip.stats) printf ("share any ");
    iz_print_flags (1, p->flags);
    ip_line ();
    if (ip.stats) iz_lifetime (&p->lft, &p->curlft);
    iz_marks (t);
    iz_interface (t);
    struct xfrm_user_tmpl u;
    for (size_t off = 0; off + sizeof u <= ip_size (t[XFRMA_TMPL]); off += sizeof u) {
        memcpy (&u, (char *) RTA_DATA (t[XFRMA_TMPL]) + off, sizeof u);
        printf ("\ttmpl ");
        iz_id (u.family, &u.saddr, &u.id, u.reqid, u.mode, 1);
        if (ip.stats || u.optional) {
            printf ("\t\tlevel %s ", u.optional ? "use" : "required");
            if (ip.stats) printf ("share any ");
            ip_line ();
        }
        if (ip.stats) {
            printf ("\t\tenc-mask %08x auth-mask %08x comp-mask %08x", u.ealgos, u.aalgos, u.calgos);
            ip_line ();
        }
    }
}

static const struct { const char *name; int type, extra; } iz_algos[] = {
    {"auth-trunc", XFRMA_ALG_AUTH_TRUNC, 1}, {"auth", XFRMA_ALG_AUTH, 0}, {"enc", XFRMA_ALG_CRYPT, 0},
    {"aead", XFRMA_ALG_AEAD, 1}, {"comp", XFRMA_ALG_COMP, 0}, {NULL, 0, 0}
};

static void
iz_state (struct xfrm_usersa_info *s, ip_attrs *t, int hide)
{
    iz_id (s->family, &s->saddr, &s->id, s->reqid, s->mode, 0);
    printf ("\treplay-window %u ", s->replay_window);
    if (ip.stats) printf ("seq 0x%08x ", s->seq);
    iz_print_flags (0, s->flags);
    ip_line ();
    iz_marks (t);
    for (int i = 0; iz_algos[i].name; i++) {
        ip_attrs a = t[iz_algos[i].type];
        if (!a || (i == 1 && t[XFRMA_ALG_AUTH_TRUNC])) continue;
        struct xfrm_algo x;
        size_t head = sizeof x + 4*iz_algos[i].extra;
        if (ip_size (a) < head) continue;
        memcpy (&x, RTA_DATA (a), sizeof x);
        const unsigned char *bytes = RTA_DATA (a);
        printf ("\t%s %.64s", iz_algos[i].name, x.alg_name);
        if (hide) printf (" <<Keys hidden>>");
        else if (x.alg_key_len) {
            printf (" 0x");
            for (size_t j = 0; j < x.alg_key_len/8 && j+head < ip_size (a); j++) printf ("%02x", bytes[head+j]);
            if (ip.stats) printf (" (%u bits)", x.alg_key_len);
        }
        if (iz_algos[i].extra) {
            unsigned n;
            memcpy (&n, bytes+sizeof x, 4);
            printf (" %u", n);
        }
        ip_line ();
    }
    struct xfrm_encap_tmpl e;
    if (ip_size (t[XFRMA_ENCAP]) >= sizeof e) {
        memcpy (&e, RTA_DATA (t[XFRMA_ENCAP]), sizeof e);
        printf ("\tencap type %s sport %u dport %u addr %s",
                e.encap_type == 1 || e.encap_type == 2 ? iz_encaps[e.encap_type-1] : ip_text ("%u", e.encap_type),
                ntohs (e.encap_sport), ntohs (e.encap_dport), ip_address (s->family, &e.encap_oa, 16));
        ip_line ();
    }
    struct xfrm_replay_state replay;
    if (ip_size (t[XFRMA_REPLAY_VAL]) >= sizeof replay) {
        memcpy (&replay, RTA_DATA (t[XFRMA_REPLAY_VAL]), sizeof replay);
        printf ("\tanti-replay context: seq 0x%x, oseq 0x%x, bitmap 0x%08x", replay.seq, replay.oseq, replay.bitmap);
        ip_line ();
    }
    if (t[XFRMA_TFCPAD]) {
        printf ("\ttfcpad %llu", ip_value (t[XFRMA_TFCPAD]));
        ip_line ();
    }
    iz_interface (t);
    printf ("\tsel ");
    iz_selector (&s->sel);
    if (ip.stats) {
        iz_lifetime (&s->lft, &s->curlft);
        printf ("\tstats:"); ip_line ();
        printf ("\t  replay-window %u replay %u failed %u", s->stats.replay_window, s->stats.replay, s->stats.integrity_failed);
        ip_line ();
    }
}

static void
iz_algorithm (struct ip_request *r, int i)
{
    const char *name = ip_need ();
    const char *key = iz_algos[i].type == XFRMA_ALG_COMP ? "" : ip_need ();
    size_t n = strlen (key), head = sizeof (struct xfrm_algo) + 4*iz_algos[i].extra;
    if (n > 8192 || strlen (name) >= 64) ip_bad (name, "invalid algorithm");
    if (!strncmp (key, "0x", 2)) {
        if ((n & 1) || !(key = (const char *) ix_hex (key+2, &n))) ip_fail (1, "Invalid key");
    }
    struct xfrm_algo *alg = ip_alloc (head+n);
    strcpy (alg->alg_name, name);
    alg->alg_key_len = n*8;
    if (iz_algos[i].extra) {
        unsigned bits = ip_need_number ("invalid length", UINT32_MAX, 0);
        memcpy (alg->alg_key, &bits, 4);
    }
    memcpy ((char *) alg+head, key, n);
    ip_add (r, iz_algos[i].type, alg, head+n);
}

static int
iz_xfrm (void)
{
    const char *w = ip.w ? ip_need () : "help";
    if (ip_is (w, "monitor")) return ie_monitor (NETLINK_XFRM);
    int policy = ip_is (w, "policy");
    if (!policy && !ip_is (w, "state") && !ip_is (w, "sa")) return -2;
    w = ip.w ? ip_need () : "list";
    if (ip_is (w, "help")) return -2;
    if (ip_is (w, "count")) return iz_count (policy);
    if (policy && ip_same (w, "getdefault")) return iz_defaults (0);
    if (policy && ip_same (w, "setdefault")) return iz_defaults (1);
    if (policy && ip_same (w, "set")) return iz_threshold ();
    int remove_all = ip_is (w, "deleteall") && !ip_is (w, "delete");
    int alloc = !policy && ip_is (w, "allocspi") && !ip_is (w, "add");
    int list = it_list (w) || remove_all, get = ip_is (w, "get") || alloc, add = ip_is (w, "add"), update = ip_is (w, "update");
    int flush = ip_is (w, "flush"), del = ip_is (w, "delete");
    if (!list && !get && !add && !update && !del && !flush)
        it_unknown (policy ? "xfrm policy" : "xfrm state", w, 255);
    struct ip_request r;
    struct ip_answer a;
    int type = policy ? (flush ? XFRM_MSG_FLUSHPOLICY : add ? XFRM_MSG_NEWPOLICY : update ? XFRM_MSG_UPDPOLICY :
                         del ? XFRM_MSG_DELPOLICY : XFRM_MSG_GETPOLICY)
                      : (flush ? XFRM_MSG_FLUSHSA : add ? XFRM_MSG_NEWSA : update ? XFRM_MSG_UPDSA :
                         del ? XFRM_MSG_DELSA : XFRM_MSG_GETSA);
    size_t len = policy ? sizeof (struct xfrm_userpolicy_info) : sizeof (struct xfrm_usersa_info);
    size_t head = list ? 0 : flush ? (policy ? 0 : sizeof (struct xfrm_usersa_flush)) :
                  add || update ? len : policy ? sizeof (struct xfrm_userpolicy_id) : sizeof (struct xfrm_usersa_id);
    if (alloc) {
        type = XFRM_MSG_ALLOCSPI;
        head = sizeof (struct xfrm_userspi_info);
    }
    void *body = ip_request_of (&r, type, list ? NLM_F_DUMP : 0, head);
    struct xfrm_userpolicy_info pol = {0};
    struct xfrm_usersa_info sa = {0};
    struct xfrm_replay_state replay = {0};
    struct xfrm_user_tmpl tmpls[8] = {0}, *tmpl = NULL;
    struct xfrm_lifetime_cfg *l = policy ? &pol.lft : &sa.lft;
    l->soft_byte_limit = l->hard_byte_limit = l->soft_packet_limit = l->hard_packet_limit = XFRM_INF;
    int af = ip.family, dir = -1, mode = -1, hide = 0, count = 0, auth = 0, enc = 0;
    int selector = policy, id = 0, ptype = -1, priority = 0, action = 0, nosock = 0;
    int filter_reqid = 0, filter_spi = 0;
    unsigned min = 256, max = 0x0fffffff;
    struct xfrm_selector *sel = policy ? &pol.sel : &sa.sel;
    struct ip_prefix prefixes[2] = {0};
    while (ip.w) {
        w = ip_need ();
        if (ip_is (w, "help")) return -2;
        if (flush && !ip_same (w, policy ? "ptype" : "proto")) ip_bad (w, "unknown");
        if (ip_same (w, "nokeys") && list) hide = 1;
        else if (ip_same (w, "nosock") && list && policy) nosock = 1;
        else if (ip_same (w, "ptype") && policy) {
            ptype = iz_choice ((const char *const[]){"main","sub",NULL}, "PTYPE value is invalid");
            if (!list) {
                struct xfrm_userpolicy_type pt = { .type = ptype };
                ip_add (&r, XFRMA_POLICY_TYPE, &pt, sizeof pt);
            }
        } else if (ip_same (w, "min") && alloc) {
            min = ip_need_number ("invalid SPI", UINT32_MAX, 0);
            if (!ip.w || !ip_same (ip_need (), "max")) ip_fail (1, "\"max\" is missing");
            max = ip_need_number ("invalid SPI", UINT32_MAX, 0);
        } else if (ip_same (w, "flag") && (list || update || add)) {
            do {
                int bit = 0;
                const char *v = ip_word ();
                if (!v) ip_need ();
                while (bit < 8 && iz_flags[policy][bit] && !ip_same (v, iz_flags[policy][bit])) bit++;
                if (bit == 8 || !iz_flags[policy][bit]) ip_bad (v, "unknown");
                ip_need ();
                if (policy) pol.flags |= 1U<<bit;
                else sa.flags |= 1U<<bit;
                if (!ip.w) break;
                for (bit = 0; bit < 8 && iz_flags[policy][bit]; bit++)
                    if (ip_same (ip_word (), iz_flags[policy][bit])) break;
                if (bit == 8 || !iz_flags[policy][bit]) break;
            } while (ip.w);
        } else if (!list && (ip_same (w, "mark") || (!policy && ip_same (w, "output-mark")))) {
            struct xfrm_mark mark = { .v = ip_need_number ("MARK value is invalid", UINT32_MAX, 0), .m = UINT32_MAX };
            if (ip.w && ip_same (ip_word (), "mask")) {
                ip_need ();
                mark.m = ip_need_number ("MASK value is invalid", UINT32_MAX, 0);
            }
            if (*w == 'm') ip_add (&r, XFRMA_MARK, &mark, sizeof mark);
            else {
                ip_add_u32 (&r, XFRMA_SET_MARK, mark.v);
                ip_add_u32 (&r, XFRMA_SET_MARK_MASK, mark.m);
            }
        } else if (ip_same (w, "dir") && !policy && !list)
            ip_add_u8 (&r, IZ_SA_DIR, 1+iz_choice ((const char *const[]){"in","out",NULL}, "DIR value is invalid"));
        else if (ip_same (w, "dir") && policy) dir = iz_choice (iz_dirs, "DIR value is invalid");
        else if (ip_same (w, "index") && policy) pol.index = ip_need_number ("INDEX value is invalid", UINT32_MAX, 0);
        else if (ip_same (w, "priority") && policy) pol.priority = ip_need_number ("PRIORITY value is invalid", UINT32_MAX, 0), priority = 1;
        else if (ip_same (w, "action") && policy) {
            const char *v = ip_need ();
            if (!ip_same (v, "allow") && !ip_same (v, "block")) ip_bad2 (v, "ACTION value is invalid");
            pol.action = ip_same (v, "block");
            action = 1;
        } else if (ip_same (w, "tmpl") && policy && (add || update)) {
            if (count >= 8) ip_bad (w, "too many templates");
            tmpl = &tmpls[count++];
            tmpl->aalgos = tmpl->ealgos = tmpl->calgos = UINT32_MAX;
            selector = 0;
        } else if (ip_same (w, "level") && tmpl)
            tmpl->optional = iz_choice ((const char *const[]){"required","use",NULL}, "LEVEL value is invalid");
        else if (ip_same (w, "sel") && !policy && (add || update)) selector = 1;
        else if (ip_same (w, "src") || ip_same (w, "dst")) {
            int d = *w == 'd';
            struct ip_prefix p = ip_need_prefix (ip_need (), tmpl ? tmpl->family : af);
            if (!tmpl && p.family) af = p.family;
            if (list) prefixes[d] = p;
            if (selector) {
                memcpy (d ? &sel->daddr : &sel->saddr, p.b, 16);
                if (d) sel->prefixlen_d = p.bits;
                else sel->prefixlen_s = p.bits;
            } else if (tmpl) {
                memcpy (d ? &tmpl->id.daddr : &tmpl->saddr, p.b, 16);
                tmpl->family = p.family;
            } else {
                memcpy (d ? &sa.id.daddr : &sa.saddr, p.b, 16);
                id = 1;
            }
        } else if (ip_same (w, "proto")) {
            unsigned n;
            w = ip_need ();
            if (ip_same (w, "comp")) n = IPPROTO_COMP;
            else if (ip_protocol_number (w, &n)) ip_bad (w, selector ? "PROTO value is invalid" : "XFRM-PROTO value is invalid");
            if (selector) sel->proto = n;
            else {
                if (n != IPPROTO_ESP && n != IPPROTO_AH && n != IPPROTO_COMP && n != 43 && n != 60)
                    ip_bad (w, "XFRM-PROTO value is invalid");
                if (tmpl) tmpl->id.proto = n;
                else sa.id.proto = n, id = 1;
            }
        } else if (selector && ip_same (w, "dev")) sel->ifindex = ip_need_device (ip_need ());
        else if (selector && ip_same (w, "sport")) {
            sel->sport = htons (it_number (65535, "SPORT value is invalid"));
            sel->sport_mask = 65535;
        } else if (selector && ip_same (w, "dport")) {
            sel->dport = htons (it_number (65535, "DPORT value is invalid"));
            sel->dport_mask = 65535;
        } else if (!selector && ip_same (w, "spi")) {
            unsigned spi = htonl (ip_need_number ("SPI value is invalid", UINT32_MAX, 0));
            if (tmpl) tmpl->id.spi = spi;
            else sa.id.spi = spi, id = 1, filter_spi = 1;
        } else if (ip_same (w, "mode") && (!policy || tmpl)) {
            mode = iz_choice (iz_modes, "MODE value is invalid");
            if (tmpl) tmpl->mode = mode;
            else sa.mode = mode;
        } else if (ip_same (w, "reqid") && (!policy || tmpl)) {
            unsigned req = ip_need_number ("REQID value is invalid", UINT32_MAX, 0);
            if (tmpl) tmpl->reqid = req;
            else sa.reqid = req, filter_reqid = 1;
        } else if (ip_same (w, "limit") && (add || update)) {
            static const char *const names[] = {"byte-soft","byte-hard","packet-soft","packet-hard",
                "time-soft","time-hard","time-use-soft","time-use-hard",NULL};
            __u64 *values[] = {&l->soft_byte_limit,&l->hard_byte_limit,&l->soft_packet_limit,&l->hard_packet_limit,
                &l->soft_add_expires_seconds,&l->hard_add_expires_seconds,&l->soft_use_expires_seconds,&l->hard_use_expires_seconds};
            int i = iz_choice (names, "LIMIT value is invalid");
            *values[i] = it_number (UINT64_MAX, ip_text ("value after \"%s\" is invalid", names[i]));
        } else if (!policy && (add || update) && ip_same (w, "encap")) {
            struct xfrm_encap_tmpl encap = {0};
            encap.encap_type = 1 + iz_choice (iz_encaps, "ENCAP-TYPE value is invalid");
            encap.encap_sport = htons (it_number (65535, "invalid source port"));
            encap.encap_dport = htons (it_number (65535, "invalid destination port"));
            struct ip_prefix addr = ip_need_address (ip_need (), af);
            memcpy (&encap.encap_oa, addr.b, 16);
            ip_add (&r, XFRMA_ENCAP, &encap, sizeof encap);
        } else if (!policy && (add || update) && ip_same (w, "tfcpad"))
            ip_add_u32 (&r, XFRMA_TFCPAD, ip_need_number ("invalid tfcpad", UINT32_MAX, 0));
        else if (!policy && (add || update || alloc) && ip_same (w, "seq"))
            sa.seq = ip_need_number ("SEQ value is invalid", UINT32_MAX, 0);
        else if (!policy && (add || update) && ip_same (w, "replay-seq"))
            replay.seq = ip_need_number ("invalid replay sequence", UINT32_MAX, 0);
        else if (!policy && (add || update) && ip_same (w, "replay-oseq"))
            replay.oseq = ip_need_number ("invalid replay sequence", UINT32_MAX, 0);
        else if (ip_same (w, "replay-window") && !policy && (add || update))
            sa.replay_window = it_number (255, "REPLAY-WINDOW value is invalid");
        else if (ip_same (w, "if_id") && !list)
            ip_add_u32 (&r, XFRMA_IF_ID, ip_need_number ("IF-ID value is invalid", UINT32_MAX, 0));
        else {
            int i = 0;
            while (iz_algos[i].name && !ip_same (w, iz_algos[i].name)) i++;
            if (!policy && (add || update) && iz_algos[i].name) {
                iz_algorithm (&r, i);
                auth |= i < 2;
                enc |= i == 2 || i == 3;
            } else if ((add || update) && policy) ip_second ("unknown", w);
            else if ((add || update) && !id) ip_fail (255, "Error: argument \"XFRM-PROTO\" is required");
            else ip_bad (w, "unknown");
        }
    }
    if (!list && !flush && policy && dir < 0) ip_fail (1, "Not enough information: DIR is required.");
    pol.dir = dir;
    sel->family = sa.family = af ? af : AF_INET;
    if (flush) {
        if (!policy) ((struct xfrm_usersa_flush *) body)->proto = sa.id.proto;
    } else if (alloc) {
        if (!id) ip_fail (1, "Not enough information: ID is required");
        struct xfrm_userspi_info *q = body;
        q->info = sa;
        q->min = min;
        q->max = max;
    } else if (add || update) {
        if (policy) {
            memcpy (body, &pol, len);
            for (int i = 0; i < count; i++) {
                if (!tmpls[i].family) tmpls[i].family = sel->family;
                if (!tmpls[i].id.proto) ip_fail (255, "Error: argument \"XFRM-PROTO\" is required");
            }
            if (count) ip_add (&r, XFRMA_TMPL, tmpls, count*sizeof *tmpls);
        } else {
            if (!id) ip_fail (1, "Not enough information: ID is required");
            if (!sa.id.proto) ip_fail (255, "Error: argument \"XFRM-PROTO\" is required");
            if (sa.id.proto == IPPROTO_ESP && !enc)
                ip_fail (1, "ALGO-TYPE value \"enc\" or \"aead\" is required with XFRM-PROTO value \"esp\"");
            if (sa.id.proto == IPPROTO_AH && !auth)
                ip_fail (1, "ALGO-TYPE value \"auth\" or \"auth-trunc\" is required with XFRM-PROTO value \"ah\"");
            if (replay.seq || replay.oseq) ip_add (&r, XFRMA_REPLAY_VAL, &replay, sizeof replay);
            memcpy (body, &sa, len);
        }
    } else if (!list && policy) {
        struct xfrm_userpolicy_id *q = body;
        q->sel = pol.sel;
        q->index = pol.index;
        q->dir = dir;
    } else if (!list) {
        struct xfrm_usersa_id *q = body;
        q->family = sa.family;
        q->proto = sa.id.proto;
        q->spi = sa.id.spi;
        q->daddr = sa.id.daddr;
        if (memcmp (&sa.saddr, &(xfrm_address_t){0}, sizeof sa.saddr)) ip_add (&r, XFRMA_SRCADDR, &sa.saddr, sizeof sa.saddr);
    }
    if (ip_ask_protocol (NETLINK_XFRM, &r, list || get ? &a : NULL, 0)) {
        if (list) ip_fail (1, "Dump terminated");
        return 2;
    }
    if (!list && !get) return 0;
    int json = ip.json;
    ip.json = 0;
    for (struct ip_message *m = a.first; m; m = m->next) {
        ip_attrs t[IZ_ATTR_MAX+1];
        void *data = ip_message_attrs (&m->h, len, t, IZ_ATTR_MAX);
        if (!data) continue;
        struct xfrm_userpolicy_info *p = data;
        struct xfrm_usersa_info *s = data;
        if (af && af != (policy ? p->sel.family : s->family)) continue;
        if (!ip_agree (prefixes[0].b, policy ? &p->sel.saddr : &s->saddr, prefixes[0].bits) ||
            !ip_agree (prefixes[1].b, policy ? &p->sel.daddr : &s->id.daddr, prefixes[1].bits)) continue;
        if (policy) {
            if ((dir >= 0 && dir != p->dir) || (pol.index && pol.index != p->index) ||
                (sel->proto && sel->proto != p->sel.proto) || (sel->sport_mask && sel->sport != p->sel.sport) ||
                (sel->dport_mask && sel->dport != p->sel.dport)) continue;
            if ((priority && pol.priority != p->priority) || (action && pol.action != p->action) ||
                (ptype >= 0 && (unsigned) ptype != (ip_value (t[XFRMA_POLICY_TYPE]) & 255)) ||
                (sel->ifindex && sel->ifindex != p->sel.ifindex) || (nosock && p->dir >= 3) ||
                (p->flags & pol.flags) != pol.flags) continue;
            if (!remove_all) iz_policy (p, t);
        } else {
            if ((sa.id.proto && sa.id.proto != s->id.proto) || (filter_spi && sa.id.spi != s->id.spi) ||
                (filter_reqid && sa.reqid != s->reqid) || (s->flags & sa.flags) != sa.flags || (mode >= 0 && mode != s->mode)) continue;
            if (!remove_all) iz_state (s, t, hide);
        }
        if (remove_all) {
            if (iz_remove (policy, data, t)) {
                ip.json = json;
                return 2;
            }
        } else if (ip.oneline) puts ("");
    }
    ip.json = json;
    return 0;
}
