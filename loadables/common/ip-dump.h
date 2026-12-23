/* SPDX-License-Identifier: MIT */
/* Routes and rules as files: ip route save, restore and showdump, ip rule save
   and restore. Such a file is a number that says what it is, and behind it the
   messages of the kernel as they came. */
#ifndef BASHOS_IP_DUMP_H
#define BASHOS_IP_DUMP_H

enum { IU_ROUTES = 0x45311224, IU_RULES = 0x71706986 };

/* Begin a file of the kind MAGIC on the output. */
static void
iu_begin (uint32_t magic)
{
    if (isatty (1))
        ip_fail (1, "Not sending a binary stream to stdout");
    fwrite (&magic, sizeof magic, 1, stdout);
}

static void
iu_write (const struct nlmsghdr *h)
{
    static const char zeros[NLMSG_ALIGNTO];
    fwrite (h, 1, h->nlmsg_len, stdout);
    fwrite (zeros, 1, NLMSG_ALIGN (h->nlmsg_len) - h->nlmsg_len, stdout);
}

/* DATA are the messages read so far, or only the last one without KEEP. AT is
   the next one there, BEFORE what was in the file before DATA. */
struct iu_file { char *data; size_t n, room, at, before; int keep, failed; };

/* Read up to WANT bytes more; fewer only at the end. */
static size_t
iu_more (struct iu_file *f, size_t want)
{
    size_t have = 0;
    if (f->room - f->n < want) {
        f->room = 2 * f->room + want + 65536;
        char *more = ip_alloc (f->room);
        if (f->n)
            memcpy (more, f->data, f->n);
        f->data = more;
    }
    while (have < want) {
        ssize_t got = read (0, f->data + f->n, want - have);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
            ip_fail (f->failed, "Cannot read the input: %s", strerror (errno));
        if (!got)
            break;
        f->n += (size_t) got;
        have += (size_t) got;
    }
    return have;
}

/* Begin to read the input. MAGIC is what has to stand first; WHAT is for the
   message and FAILED the status when it does not. */
static void
iu_read (struct iu_file *f, uint32_t magic, const char *what, int failed)
{
    uint32_t first = 0;
    memset (f, 0, sizeof *f);
    f->failed = failed;
    if (isatty (0))
        ip_fail (failed, "Can't restore %s dump from a terminal", what);
    size_t got = iu_more (f, sizeof first);
    memcpy (&first, f->data, got);
    if (got < sizeof first || first != magic)
        ip_fail (failed, "Magic mismatch (%d elems, %x magic)", got == sizeof first, first);
    f->n = 0;
}

/* The next message, or NULL at the end. One that is cut off ends the command. */
static struct nlmsghdr *
iu_next (struct iu_file *f)
{
    struct nlmsghdr h;
    if (f->at == f->n) {
        if (!f->keep) {
            f->before += f->n;
            f->n = f->at = 0;
        }
        size_t got = iu_more (f, sizeof h);
        if (!got)
            return NULL;
        if (got < sizeof h)
            ip_fail (2, "rtnl-from_file: truncated message");
        memcpy (&h, f->data + f->at, sizeof h);
        if (h.nlmsg_len < sizeof h || h.nlmsg_len > sizeof (struct ip_request))
            ip_fail (2, "!!!malformed message: len=%d @%zu", (int) h.nlmsg_len, f->before + f->at);
        size_t rest = NLMSG_ALIGN (h.nlmsg_len) - sizeof h;
        if (iu_more (f, rest) < rest)
            ip_fail (2, "rtnl-from_file: truncated message");
    }
    memcpy (&h, f->data + f->at, sizeof h);
    struct nlmsghdr *m = (struct nlmsghdr *) (f->data + f->at);
    f->at += NLMSG_ALIGN (h.nlmsg_len);
    return m;
}

/* Send a message of the file as a request. An entry that is there already is
   told, but is no mistake. */
static int
iu_send (const struct nlmsghdr *m)
{
    struct ip_request r;
    memset (&r, 0, sizeof r);
    memcpy (&r, m, m->nlmsg_len);
    r.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK;
    r.h.nlmsg_pid = 0;
    return ip_ask (&r, NULL, 0) < 0 && errno != EEXIST ? -1 : 0;
}

static int
iu_save_routes (void)
{
    struct ir_filter f = { 0 };
    struct ip_answer routes;
    iu_begin (IU_ROUTES);
    ir_read_filter (&f);
    if (ir_dump (&routes, &f, "Dump") < 0)
        return 2;
    for (struct ip_message *a = routes.first; a; a = a->next) {
        ip_attrs tb[RTA_MAX + 1];
        struct rtmsg *m = a->h.nlmsg_type == RTM_NEWROUTE ? ip_message_attrs (&a->h, sizeof *m, tb, RTA_MAX) : NULL;
        if (m && ir_wanted (m, tb, &f))
            iu_write (&a->h);
    }
    return 0;
}

/* Addresses of this machine first, then what is on a link, then what is behind
   a gateway: each needs the ones before. So all of it is read first. */
static int
iu_restore_routes (void)
{
    struct iu_file f;
    iu_read (&f, IU_ROUTES, "route", 1);
    f.keep = 1;
    while (iu_next (&f))
        ;
    for (int round = 0; round < 3; round++) {
        f.at = 0;
        for (struct nlmsghdr *h; f.at < f.n && (h = iu_next (&f));) {
            ip_attrs tb[RTA_MAX + 1];
            struct rtmsg *m = h->nlmsg_type == RTM_NEWROUTE ? ip_message_attrs (h, sizeof *m, tb, RTA_MAX) : NULL;
            if (!m)
                continue;
            int turn = m->rtm_scope == RT_SCOPE_HOST ? 0 : m->rtm_scope == RT_SCOPE_LINK || !(tb[RTA_GATEWAY] || tb[RTA_VIA] || tb[RTA_MULTIPATH]) ? 1 : 2;
            if (turn == round && iu_send (h) < 0)
                return 2;
        }
    }
    return 0;
}

static int
iu_show_routes (void)
{
    struct iu_file f;
    struct ir_filter filter = { .family = ip.family };
    iu_read (&f, IU_ROUTES, "route", 1);
    ip.json = 0;
    for (struct nlmsghdr *h; (h = iu_next (&f));) {
        ip_attrs tb[RTA_MAX + 1];
        struct rtmsg *m = h->nlmsg_type == RTM_NEWROUTE ? ip_message_attrs (h, sizeof *m, tb, RTA_MAX) : NULL;
        if (!m || !ir_wanted (m, tb, &filter))
            continue;
        ir_show (m, tb, &filter);
        puts ("");
    }
    return 0;
}

static int
iu_save_rules (void)
{
    struct ip_request r;
    struct ip_answer rules;
    if (ip.w)
        ip_fail (1, "\"ip rule save\" does not take any arguments.");
    iu_begin (IU_RULES);
    struct fib_rule_hdr *h = ip_request_of (&r, RTM_GETRULE, NLM_F_DUMP, sizeof *h);
    h->family = (uint8_t) (ip.family ? ip.family : AF_INET);
    if (ip_ask (&r, &rules, 0) < 0)
        return 1;
    for (struct ip_message *a = rules.first; a; a = a->next)
        if (a->h.nlmsg_type == RTM_NEWRULE)
            iu_write (&a->h);
    return 0;
}

static int
iu_restore_rules (void)
{
    struct iu_file f;
    iu_read (&f, IU_RULES, "rule", 255);
    for (struct nlmsghdr *h; (h = iu_next (&f));)
        if (h->nlmsg_type == RTM_NEWRULE && iu_send (h) < 0)
            return 255;
    return 0;
}

#endif
