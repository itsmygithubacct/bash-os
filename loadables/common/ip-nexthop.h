/* SPDX-License-Identifier: MIT */
/* ip nexthop: next hops with a number of their own, groups of them, and the
   buckets of resilient groups. */
#ifndef BASHOS_IP_NEXTHOP_H
#define BASHOS_IP_NEXTHOP_H

/* The numbers of linux/nexthop.h, of which older headers lack the last ones. */
enum { IH_ID = 1, IH_GROUP, IH_TYPE, IH_BLACKHOLE, IH_OIF, IH_GATEWAY, IH_ENCAP_TYPE, IH_ENCAP, IH_GROUPS, IH_MASTER, IH_FDB, IH_RESILIENT,
       IH_BUCKET, IH_OPTIONS, IH_STATS, IH_HARDWARE, IH_HARDWARE_USED, IH_MOST = IH_HARDWARE_USED };
enum { IH_NEW = 104, IH_DEL, IH_GET, IH_NEW_BUCKET = 116, IH_GET_BUCKET = 118, IH_GROUP_OF_EVENTS = 32 };

struct ih_head { uint8_t family, scope, protocol, zero; uint32_t flags; };
struct ih_member { uint32_t id; uint8_t weight, more; uint16_t zero; };

struct ih_filter { uint32_t id, device, master, proto, member; int have_id, groups, fdb; };

/* Hundredths of a second as seconds. */
static void
ih_put_time (const char *key, const char *before, unsigned long long v)
{
    ip_only ("%s", before);
    if (ip.json)
        ip_json_next (key);
    printf ("%g%s", (double) v / (double) sysconf (_SC_CLK_TCK), ip.json ? "" : " ");
}

static void
ih_show_group (ip_attrs *tb)
{
    struct ih_member m;
    ip_only ("group ");
    ip_open ("group", '[');
    for (size_t i = 0; (i + 1) * sizeof m <= ip_size (tb[IH_GROUP]); i++) {
        memcpy (&m, (const char *) RTA_DATA (tb[IH_GROUP]) + i * sizeof m, sizeof m);
        unsigned weight = 1u + m.weight + 256u * m.more;
        ip_open (NULL, '{');
        ip_put_u ("id", i ? "/%llu" : "%llu", m.id);
        if (weight > 1)
            ip_put_u ("weight", ",%llu", weight);
        ip_close ();
    }
    ip_close ();
    ip_only (" ");
    if (tb[IH_TYPE] && ip_value (tb[IH_TYPE]) == 1)
        ip_put ("type", "type %s ", "resilient");
    else if (tb[IH_TYPE] && ip_value (tb[IH_TYPE]))
        ip_put ("type", "type %s ", "<unknown type>");
    if (tb[IH_RESILIENT]) {
        ip_attrs in[5];
        ip_nested (in, 4, tb[IH_RESILIENT]);
        ip_open ("resilient_args", '{');
        if (in[1])
            ip_put_u ("buckets", "buckets %llu ", ip_value (in[1]));
        if (in[2])
            ih_put_time ("idle_timer", "idle_timer ", ip_value (in[2]));
        if (in[3])
            ih_put_time ("unbalanced_timer", "unbalanced_timer ", ip_value (in[3]));
        if (in[4])
            ih_put_time ("unbalanced_time", "unbalanced_time ", ip_value (in[4]));
        ip_close ();
    }
}

static void
ih_show_stats (const struct rtattr *list)
{
    int n = (int) ip_size (list);
    ip_open ("group_stats", '[');
    ip_line ();
    ip_only ("  stats:");
    for (const struct rtattr *a = RTA_DATA (list); RTA_OK (a, n); a = RTA_NEXT (a, n)) {
        ip_attrs in[4];
        ip_nested (in, 3, a);
        ip_open (NULL, '{');
        ip_line ();
        ip_put_u ("id", "    id %llu", ip_value (in[1]));
        ip_put_u ("packets", " packets %llu", ip_value (in[2]));
        if (in[3])
            ip_put_u ("packets_hw", " packets_hw %llu", ip_value (in[3]));
        ip_close ();
    }
    ip_close ();
}

/* One next hop, without the end of the line. */
static void
ih_show (const struct ih_head *h, ip_attrs *tb)
{
    static const struct ir_filter none;
    ip_attrs route[RTA_MAX + 1] = { NULL };
    if (tb[IH_ID])
        ip_put_u ("id", "id %llu ", ip_value (tb[IH_ID]));
    if (tb[IH_GROUP])
        ih_show_group (tb);
    ix_show (tb[IH_ENCAP_TYPE], tb[IH_ENCAP]);
    route[RTA_GATEWAY] = tb[IH_GATEWAY];
    ir_show_gateway (h->family, route, &none);
    if (tb[IH_OIF]) {
        ip_only ("dev ");
        ip_put_in (IP_CYAN, "dev", "%s ", ip_device ((unsigned) ip_value (tb[IH_OIF])));
    }
    if (h->scope != RT_SCOPE_UNIVERSE || ip.details)
        ip_put ("scope", "scope %s ", ip_name (IP_OF_SCOPES, h->scope));
    if (tb[IH_BLACKHOLE])
        ip_put_null ("blackhole", "blackhole ");
    if (h->protocol != RTPROT_UNSPEC || ip.details)
        ip_put ("protocol", "proto %s ", ip_name (IP_OF_PROTOCOLS, h->protocol));
    ir_show_flags (h->flags, 0);
    if (tb[IH_FDB])
        ip_put_null ("fdb", "fdb");
    if (tb[IH_HARDWARE] && ip.stats) {
        ip_open ("hw_stats", '{');
        ip_put_on ("enabled", "hw_stats", ip_value (tb[IH_HARDWARE]) != 0);
        ip_put_on ("used", "used", ip_value (tb[IH_HARDWARE_USED]) != 0);
        ip_close ();
    }
    if (tb[IH_STATS] && ip.stats)
        ih_show_stats (tb[IH_STATS]);
}

static struct ih_head *
ih_request (struct ip_request *r, int type, int flags)
{
    return ip_request_of (r, type, flags, sizeof (struct ih_head));
}

/* Ask for the counters too, where they are shown. */
static void
ih_want_stats (struct ip_request *r)
{
    if (ip.stats)
        ip_add_u32 (r, IH_OPTIONS, ip.stats > 1 ? 3 : 1);
}

/* What ip -d route adds for the next hop with the number ID. */
static void
ih_show_info (uint32_t id)
{
    struct ip_request r;
    struct ip_answer a;
    ip_attrs tb[IH_MOST + 1];
    ih_request (&r, IH_GET, 0);
    ip_add_u32 (&r, IH_ID, id);
    ih_want_stats (&r);
    if (ip_ask (&r, &a, 0) < 0 || !a.first || a.first->h.nlmsg_type != IH_NEW)
        return;
    struct ih_head *h = ip_message_attrs (&a.first->h, sizeof *h, tb, IH_MOST);
    if (!h)
        return;
    ip_open ("nh_info", '{');
    ip_only ("\n\tnh_info ");
    ih_show (h, tb);
    ip_close ();
}

static int
ih_show_answer (const struct ip_answer *answer, uint32_t proto)
{
    ip_begin ();
    for (struct ip_message *a = answer->first; a; a = a->next) {
        ip_attrs tb[IH_MOST + 1];
        struct ih_head *h = a->h.nlmsg_type == IH_NEW || a->h.nlmsg_type == IH_NEW_BUCKET ? ip_message_attrs (&a->h, sizeof *h, tb, IH_MOST) : NULL;
        if (!h || (proto && h->protocol != proto))
            continue;
        ip_open (NULL, '{');
        if (a->h.nlmsg_type == IH_NEW)
            ih_show (h, tb);
        else {
            ip_attrs in[4];
            ip_nested (in, 3, tb[IH_BUCKET]);
            if (tb[IH_ID])
                ip_put_u ("id", "id %llu ", ip_value (tb[IH_ID]));
            if (tb[IH_BUCKET]) {
                ip_open ("bucket", '{');
                if (in[1])
                    ip_put_u ("index", "index %llu ", ip_value (in[1]));
                if (in[2])
                    ih_put_time ("idle_time", "idle_time ", ip_value (in[2]));
                if (in[3])
                    ip_put_u ("nhid", "nhid %llu ", ip_value (in[3]));
                ip_close ();
            }
            ir_show_flags (h->flags, 0);
        }
        ip_only ("\n");
        ip_close ();
    }
    ip_end ();
    return 0;
}

static uint32_t
ih_id (void)
{
    return ip_need_number ("invalid id value", UINT32_MAX, 0);
}

static uint32_t
ih_device (void)
{
    const char *name = ip_need ();
    uint32_t index = ip_index (name);
    if (!index)
        ip_bad2 (name, "Device does not exist");
    return index;
}

static void
ih_read_filter (struct ih_filter *f, int buckets)
{
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "dev"))
            f->device = ih_device ();
        else if (!buckets && ip_same (word, "groups"))
            f->groups = 1;
        else if (ip_same (word, "master"))
            f->master = ih_device ();
        else if (ip_is (word, "vrf")) {
            const char *name = ip_need ();
            if (!(f->master = il_find_vrf (name)))
                ip_bad2 (name, "Invalid VRF");
        } else if (ip_same (word, "id"))
            f->id = ih_id (), f->have_id = 1;
        else if (buckets && ip_same (word, "nhid"))
            f->member = ih_id ();
        else if (!buckets && ip_is (word, "protocol"))
            f->proto = ip_need_number ("invalid protocol value", UINT32_MAX, 0);
        else if (!buckets && ip_same (word, "fdb"))
            f->fdb = 1;
        else if (ip_is (word, "help"))
            ip_die (-2);
        else
            ip_bad (word, "");
    }
}

static int
ih_dump (struct ip_answer *answer, const struct ih_filter *f, int type)
{
    struct ip_request r;
    ih_request (&r, type, NLM_F_DUMP)->family = (uint8_t) ip.family;
    if (f->id && type == IH_GET_BUCKET)
        ip_add_u32 (&r, IH_ID, f->id);
    if (f->device)
        ip_add_u32 (&r, IH_OIF, f->device);
    if (f->groups)
        ip_add (&r, IH_GROUPS, NULL, 0);
    if (f->master)
        ip_add_u32 (&r, IH_MASTER, f->master);
    if (f->fdb)
        ip_add (&r, IH_FDB, NULL, 0);
    if (f->member) {
        struct rtattr *nest = ip_nest (&r, IH_BUCKET | NLA_F_NESTED);
        ip_add_u32 (&r, 3, f->member);
        ip_nest_end (&r, nest);
    }
    if (type == IH_GET)
        ih_want_stats (&r);
    if (ip_ask (&r, answer, 0) < 0) {
        fflush (stdout);
        fputs ("Dump terminated\n", stderr);
        return -1;
    }
    return 0;
}

static int
ih_get (uint32_t id)
{
    struct ip_request r;
    struct ip_answer answer;
    ih_request (&r, IH_GET, 0);
    ip_add_u32 (&r, IH_ID, id);
    ih_want_stats (&r);
    return ip_ask (&r, &answer, 0) < 0 ? 2 : ih_show_answer (&answer, 0);
}

static int
ih_list (int buckets)
{
    struct ih_filter f = { 0 };
    struct ip_answer answer;
    ih_read_filter (&f, buckets);
    if (f.have_id && !buckets)
        return ih_get (f.id);
    return ih_dump (&answer, &f, buckets ? IH_GET_BUCKET : IH_GET) < 0 ? 2 : ih_show_answer (&answer, f.proto);
}

static int
ih_delete (uint32_t id)
{
    struct ip_request r;
    ih_request (&r, IH_DEL, 0);
    ip_add_u32 (&r, IH_ID, id);
    return ip_ask (&r, NULL, 0);
}

static int
ih_flush (void)
{
    struct ih_filter f = { 0 };
    int gone = 0, only_groups;
    ih_read_filter (&f, 0);
    if (f.have_id)
        return ih_delete (f.id) < 0;
    only_groups = f.groups;
    /* Groups first: a hop that is in one goes only after it. */
    for (int groups = 1; groups >= only_groups; groups--) {
        struct ip_answer answer;
        f.groups = groups;
        if (ih_dump (&answer, &f, IH_GET) < 0)
            return 1;
        for (struct ip_message *a = answer.first; a; a = a->next) {
            ip_attrs tb[IH_MOST + 1];
            struct ih_head *h = a->h.nlmsg_type == IH_NEW ? ip_message_attrs (&a->h, sizeof *h, tb, IH_MOST) : NULL;
            if (h && tb[IH_ID] && (!f.proto || h->protocol == f.proto) && ih_delete ((uint32_t) ip_value (tb[IH_ID])) == 0)
                gone++;
        }
    }
    if (gone)
        printf ("Flushed %d nexthops\n", gone);
    else
        puts ("Nothing to flush");
    return 0;
}

/* The members of a group, "1,3/2": numbers with weights. */
static void
ih_read_group (struct ip_request *r)
{
    const char *word = ip_need ();
    char *rest = ip_copy (word), *one;
    size_t n = 0;
    struct ih_member *m = ip_alloc ((strlen (word) + 1) * sizeof *m);
    while ((one = strsep (&rest, "/"))) {
        char *weight = strchr (one, ',');
        unsigned long long v;
        if (weight)
            *weight++ = '\0';
        if (ip_number (one, UINT32_MAX, &v) < 0)
            ip_bad2 (ip_text ("%.*s", (int) strcspn (word, ",/"), word), "\"group\" value is invalid");
        m[n].id = (uint32_t) v;
        if (weight) {
            if (ip_number (weight, 65536, &v) < 0 || !v)
                ip_bad2 (weight, "\"weight\" is invalid");
            m[n].weight = (uint8_t) (v - 1);
            m[n].more = (uint8_t) ((v - 1) >> 8);
        }
        n++;
    }
    ip_add (r, IH_GROUP, m, n * sizeof *m);
}

static void
ih_read_type (struct ip_request *r)
{
    static const struct { const char *name, *why; unsigned most; } words[] = { { "buckets", "invalid buckets value", 65535 },
        { "idle_timer", "invalid idle timer value", UINT32_MAX / 100 }, { "unbalanced_timer", "invalid unbalanced timer value", UINT32_MAX / 100 } };
    const char *word = ip_need ();
    int resilient = ip_same (word, "resilient");
    if (!resilient && strcmp (word, "mpath"))
        ip_bad2 (word, "\"type\" value is invalid");
    ip_add_u16 (r, IH_TYPE, (uint16_t) resilient);
    if (!resilient)
        return;
    struct rtattr *nest = ip_nest (r, IH_RESILIENT | NLA_F_NESTED);
    while (ip.w) {
        size_t k = 0;
        unsigned long long v;
        while (k < 3 && !ip_same (ip_word (), words[k].name))
            k++;
        if (k == 3)
            break;
        ip_need ();
        word = ip_need ();
        if (ip_number (word, words[k].most, &v) < 0)
            ip_bad (word, words[k].why);
        if (!k)
            ip_add_u16 (r, 1, (uint16_t) v);
        else
            ip_add_u32 (r, (int) k + 1, (uint32_t) v * 100);
    }
    ip_nest_end (r, nest);
}

static int
ih_change (int type, int flags)
{
    struct ip_request r;
    struct ih_head *h = ih_request (&r, type, flags);
    h->family = (uint8_t) ip.family;
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "id"))
            ip_add_u32 (&r, IH_ID, ih_id ());
        else if (ip_same (word, "dev")) {
            ip_add_u32 (&r, IH_OIF, ih_device ());
            if (!h->family)
                h->family = AF_INET;
        } else if (ip_same (word, "via")) {
            struct ip_prefix p = ir_read_via (h->family);
            h->family = (uint8_t) p.family;
            ip_add (&r, IH_GATEWAY, p.b, (size_t) ip_bits (p.family) / 8);
        } else if (ip_same (word, "encap"))
            ix_read (&r, IH_ENCAP, IH_ENCAP_TYPE);
        else if (ip_same (word, "blackhole")) {
            ip_add (&r, IH_BLACKHOLE, NULL, 0);
            if (!h->family)
                h->family = AF_INET;
        } else if (ip_same (word, "fdb"))
            ip_add (&r, IH_FDB, NULL, 0);
        else if (ip_same (word, "onlink"))
            h->flags |= RTNH_F_ONLINK;
        else if (ip_same (word, "group"))
            ih_read_group (&r);
        else if (ip_same (word, "type"))
            ih_read_type (&r);
        else if (ip_same (word, "hw_stats"))
            ip_add_u32 (&r, IH_HARDWARE, (uint32_t) ip_off_on ("hw_stats", 22));
        else if (ip_is (word, "protocol")) {
            unsigned v;
            const char *value = ip_need ();
            if (ip_name_number (IP_OF_PROTOCOLS, value, 255, &v) < 0)
                ip_bad2 (value, "\"protocol\" value is invalid");
            h->protocol = (uint8_t) v;
        } else if (ip_is (word, "help"))
            return -2;
        else
            ip_bad (word, "");
    }
    return ip_ask (&r, NULL, 0) < 0 ? 2 : 0;
}

/* One next hop, or one bucket of a group, by its number. */
static int
ih_get_one (int bucket)
{
    uint32_t id = 0, index = 0;
    int have_id = 0, have_index = 0;
    while (ip.w) {
        const char *word = ip_need ();
        if (ip_same (word, "id"))
            id = ih_id (), have_id = 1;
        else if (bucket && ip_same (word, "index"))
            index = ip_need_number ("invalid bucket index value", UINT32_MAX, 0), have_index = 1;
        else
            return -2;
    }
    if (!have_id || (bucket && !have_index))
        return -2;
    if (!bucket)
        return ih_get (id);
    struct ip_request r;
    struct ip_answer answer;
    ih_request (&r, IH_GET_BUCKET, 0);
    ip_add_u32 (&r, IH_ID, id);
    struct rtattr *nest = ip_nest (&r, IH_BUCKET | NLA_F_NESTED);
    ip_add_u16 (&r, 1, (uint16_t) index);
    ip_nest_end (&r, nest);
    return ip_ask (&r, &answer, 0) < 0 ? 2 : ih_show_answer (&answer, 0);
}

static const char ih_usage[] =
    "Usage: ip nexthop { list | flush } [ protocol ID ] SELECTOR\n"
    "       ip nexthop { add | replace } id ID NH [ protocol ID ]\n"
    "       ip nexthop { get | del } id ID\n"
    "       ip nexthop bucket list BUCKET_SELECTOR\n"
    "       ip nexthop bucket get id ID index INDEX\n"
    "SELECTOR := [ id ID ] [ dev DEV ] [ vrf NAME ] [ master DEV ] [ groups ] [ fdb ]\n"
    "BUCKET_SELECTOR := [ id ID ] [ dev DEV ] [ vrf NAME ] [ master DEV ] [ nhid ID ]\n"
    "NH := blackhole\n"
    "      | [ via [ inet | inet6 ] ADDRESS ] [ dev DEV ] [ onlink ] [ fdb ] [ encap TYPE HEADER ]\n"
    "      | group ID[,WEIGHT][/ID[,WEIGHT]]... [ fdb ] [ type GROUPTYPE ] [ hw_stats { off | on } ]\n"
    "GROUPTYPE := mpath\n"
    "      | resilient [ buckets NUMBER ] [ idle_timer SECONDS ] [ unbalanced_timer SECONDS ]\n"
    "HEADER: as for ip route\n";

static int
ih_nexthop (void)
{
    const char *word = ip.w ? ip_need () : "list";
    if (ip_is (word, "add"))
        return ih_change (IH_NEW, NLM_F_CREATE | NLM_F_EXCL);
    if (ip_is (word, "replace"))
        return ih_change (IH_NEW, NLM_F_CREATE | NLM_F_REPLACE);
    if (ip_is (word, "delete"))
        return ih_change (IH_DEL, 0);
    if (ip_is (word, "list") || ip_is (word, "show") || ip_is (word, "lst"))
        return ih_list (0);
    if (ip_is (word, "get"))
        return ih_get_one (0);
    if (ip_is (word, "flush"))
        return ih_flush ();
    if (ip_is (word, "help"))
        return -2;
    if (ip_is (word, "bucket")) {
        word = ip.w ? ip_need () : "list";
        if (ip_is (word, "list") || ip_is (word, "show") || ip_is (word, "lst") || ip_same (word, "ls"))
            return ih_list (1);
        if (ip_is (word, "get"))
            return ih_get_one (1);
        if (ip_is (word, "help"))
            return -2;
    }
    ip_fail (255, "Command \"%s\" is unknown, try \"ip nexthop help\".", word);
}

#endif
