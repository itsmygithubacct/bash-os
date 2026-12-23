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

struct iu_file { char *data; size_t n, at; };

/* All of the input. MAGIC is what has to stand first; WHAT is for the message
   and FAILED the status when it does not. */
static void
iu_read (struct iu_file *f, uint32_t magic, const char *what, int failed)
{
    size_t room = 0;
    ssize_t got;
    memset (f, 0, sizeof *f);
    if (isatty (0))
        ip_fail (failed, "Can't restore %s dump from a terminal", what);
    do {
        if (room - f->n < 4096) {
            char *more = ip_alloc (room = room ? 2 * room : 65536);
            if (f->n)
                memcpy (more, f->data, f->n);
            f->data = more;
        }
        got = read (0, f->data + f->n, room - f->n);
        if (got > 0)
            f->n += (size_t) got;
    } while (got > 0 || (got < 0 && errno == EINTR));
    if (got < 0)
        ip_fail (failed, "Cannot read the input: %s", strerror (errno));
    uint32_t first = 0;
    memcpy (&first, f->data, f->n < sizeof first ? f->n : sizeof first);
    if (f->n < sizeof first || first != magic)
        ip_fail (failed, "Magic mismatch (%d elems, %x magic)", f->n >= sizeof first, first);
    f->at = sizeof first;
}

/* The next message, or NULL at the end. One that is cut off ends the command. */
static struct nlmsghdr *
iu_next (struct iu_file *f)
{
    struct nlmsghdr h;
    if (f->at == f->n)
        return NULL;
    if (f->n - f->at < sizeof h)
        ip_fail (2, "rtnl-from_file: truncated message");
    memcpy (&h, f->data + f->at, sizeof h);
    if (h.nlmsg_len < sizeof h || h.nlmsg_len > sizeof (struct ip_request))
        ip_fail (2, "!!!malformed message: len=%d @%zu", (int) h.nlmsg_len, f->at - 4);
    if (f->n - f->at < NLMSG_ALIGN (h.nlmsg_len))
        ip_fail (2, "rtnl-from_file: truncated message");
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
   a gateway: each needs the ones before. */
static int
iu_restore_routes (void)
{
    struct iu_file f;
    iu_read (&f, IU_ROUTES, "route", 1);
    for (int round = 0; round < 3; round++) {
        f.at = 4;
        for (struct nlmsghdr *h; (h = iu_next (&f));) {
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
