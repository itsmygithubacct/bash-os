/* SPDX-License-Identifier: MIT */
/* ss: the socket tables of the kernel as a list of records. A table comes from
   the sock_diag interface (sock_diag(7), <linux/ *_diag.h>), or from /proc/net
   where the kernel does not answer there. Written from the manual pages, the
   kernel's user headers and observed output. */
#ifndef BASHOS_SS_RECORDS_H
#define BASHOS_SS_RECORDS_H

#include <net/if.h>
#include <linux/packet_diag.h>
#include <linux/vm_sockets_diag.h>
#include <linux/xdp_diag.h>

enum {
    SST_NETLINK, SST_PACKET_RAW, SST_PACKET_DGRAM, SST_UNIX_STREAM, SST_UNIX_DGRAM,
    SST_UNIX_SEQPACKET, SST_RAW, SST_UDP, SST_TCP, SST_DCCP, SST_SCTP, SST_VSOCK_STREAM,
    SST_VSOCK_DGRAM, SST_TIPC, SST_XDP, SST_MPTCP, SST_COUNT
};
#define SSB(t) (1u << SST_##t)
#define SSB_PACKET (SSB (PACKET_RAW) | SSB (PACKET_DGRAM))
#define SSB_UNIX (SSB (UNIX_STREAM) | SSB (UNIX_DGRAM) | SSB (UNIX_SEQPACKET))
#define SSB_VSOCK (SSB (VSOCK_STREAM) | SSB (VSOCK_DGRAM))
#define SSB_INET (SSB (RAW) | SSB (UDP) | SSB (TCP) | SSB (DCCP) | SSB (SCTP) | SSB (MPTCP))
#define SSB_ALL ((1u << SST_COUNT) - 1)

/* States, as in the kernel; a state set has the bit of each. */
enum { SSS_ESTABLISHED = 1, SSS_SYN_SENT, SSS_SYN_RECV, SSS_FIN_WAIT1, SSS_FIN_WAIT2,
       SSS_TIME_WAIT, SSS_CLOSE, SSS_CLOSE_WAIT, SSS_LAST_ACK, SSS_LISTEN, SSS_CLOSING,
       SSS_NEW_SYN_RECV, SSS_BOUND, SSS_COUNT };
#define SSS_ALL ((1u << SSS_COUNT) - 1)
#define SSS_CONNECTED (SSS_ALL & ~(1u << SSS_CLOSE | 1u << SSS_LISTEN | 1u << SSS_TIME_WAIT \
                                   | 1u << SSS_SYN_RECV))

#define SSR_ATTRS 32

struct ss_record {
    int table, family, state;
    int number;                         /* the protocol number of a raw socket */
    int rq, wq;
    unsigned char src[16], dst[16];
    /* The port, or what stands in its place: an inode, a netlink port, the
       interface of a packet socket. -1 for "any". */
    long long lport, rport;
    unsigned src_cid, dst_cid;
    int ifindex;
    unsigned ino, uid;
    unsigned long long cookie;
    int timer, retrans;
    unsigned expires;
    char *name;                         /* unix: the path, or "@..." */
    int bound_name;                     /* unix: the name was not made by the kernel */
    unsigned nl_group, nl_groups;
    int connected;
    unsigned long long nl_cb;
    unsigned char *message;             /* what the kernel sent */
    unsigned message_len;
    struct { const unsigned char *data; int len; } attr[SSR_ATTRS];
};

struct ss_records { struct ss_record *v; size_t n, cap; };

struct ss_dump {
    unsigned tables, states;
    int family;                         /* AF_INET or AF_INET6: only this one */
    int tcp_info, memory, extended, tos;
    int autobound;                      /* the kernel says which ports it chose */
    struct ss_records found;
    unsigned long long *chosen;         /* cookies of the sockets with such a port */
    size_t chosen_n;
    int failed;
};

static struct ss_record *
ss_add (struct ss_records *r)
{
    if (r->n == r->cap) {
        r->cap = r->cap ? r->cap * 2 : 64;
        r->v = xrealloc (r->v, r->cap * sizeof *r->v);
    }
    struct ss_record *s = &r->v[r->n++];
    memset (s, 0, sizeof *s);
    return s;
}

static unsigned
ss_u32 (const unsigned char *p)
{
    unsigned v;
    memcpy (&v, p, 4);
    return v;
}

static unsigned long long
ss_u64 (const unsigned char *p)
{
    unsigned long long v;
    memcpy (&v, p, 8);
    return v;
}

/* Word I of an attribute, 0 when the kernel sent a shorter one. */
static unsigned
ss_word (const struct ss_record *s, int attr, int i)
{
    return s->attr[attr].data && s->attr[attr].len >= 4 * (i + 1)
        ? ss_u32 (s->attr[attr].data + 4 * i) : 0;
}

/* Keep the message and find its attributes after FIXED bytes; -1 when it is
   not well formed. */
static int
ss_attributes (struct ss_record *s, const struct nlmsghdr *h, size_t fixed)
{
    s->message_len = h->nlmsg_len;
    s->message = (unsigned char *) xmalloc (h->nlmsg_len + 1);
    memcpy (s->message, h, h->nlmsg_len);
    size_t at = NLMSG_HDRLEN + NLMSG_ALIGN (fixed), end = h->nlmsg_len;
    while (at < end) {
        struct rtattr a;
        if (end - at < sizeof a)
            return -1;
        memcpy (&a, s->message + at, sizeof a);
        if (a.rta_len < sizeof a || a.rta_len > end - at)
            return -1;
        int type = a.rta_type & 0x3fff;
        if (type < SSR_ATTRS) {
            s->attr[type].data = s->message + at + sizeof a;
            s->attr[type].len = a.rta_len - sizeof a;
        }
        at += RTA_ALIGN (a.rta_len);
    }
    return 0;
}

struct ss_reading { struct ss_dump *d; struct ss_records *to; int table, family; };

static unsigned long long
ss_cookie (const __u32 *c)
{
    return (unsigned long long) c[1] << 32 | c[0];
}

static void
ss_set_ends (struct ss_record *s, const struct inet_diag_sockid *id)
{
    memcpy (s->src, id->idiag_src, 16);
    memcpy (s->dst, id->idiag_dst, 16);
    s->lport = ntohs (id->idiag_sport);
    s->rport = ntohs (id->idiag_dport);
    s->ifindex = id->idiag_if;
    s->cookie = ss_cookie (id->idiag_cookie);
}

static int
ss_got_inet (struct nlmsghdr *h, void *ctx)
{
    struct ss_reading *r = ctx;
    struct inet_diag_msg m;
    if (h->nlmsg_len < NLMSG_LENGTH (sizeof m))
        return -1;
    memcpy (&m, NLMSG_DATA (h), sizeof m);
    if (m.idiag_family != AF_INET && m.idiag_family != AF_INET6)
        return -1;
    struct ss_record *s = ss_add (r->to);
    s->table = r->table;
    s->family = m.idiag_family;
    s->state = m.idiag_state;
    s->rq = m.idiag_rqueue;
    s->wq = m.idiag_wqueue;
    s->ino = m.idiag_inode;
    s->uid = m.idiag_uid;
    s->timer = m.idiag_timer;
    s->retrans = m.idiag_retrans;
    s->expires = m.idiag_expires;
    ss_set_ends (s, &m.id);
    if (ss_attributes (s, h, sizeof m) < 0)
        return -1;
    s->number = r->table == SST_RAW ? s->lport : 0;
    return 0;
}

static int
ss_unix_table (int type)
{
    return type == SOCK_STREAM ? SST_UNIX_STREAM
        : type == SOCK_SEQPACKET ? SST_UNIX_SEQPACKET : SST_UNIX_DGRAM;
}

/* A name that the kernel made: "@" and five hex digits. */
static int
ss_name_chosen (const char *name)
{
    return !name || !*name
        || (name[0] == '@' && strlen (name) == 6 && strspn (name + 1, "0123456789abcdef") == 5);
}

static int
ss_got_unix (struct nlmsghdr *h, void *ctx)
{
    struct ss_reading *r = ctx;
    struct unix_diag_msg m;
    if (h->nlmsg_len < NLMSG_LENGTH (sizeof m))
        return -1;
    memcpy (&m, NLMSG_DATA (h), sizeof m);
    if (m.udiag_family != AF_UNIX)
        return -1;
    struct ss_record *s = ss_add (r->to);
    s->family = AF_UNIX;
    s->table = ss_unix_table (m.udiag_type);
    s->state = m.udiag_state;
    s->ino = m.udiag_ino;
    s->lport = m.udiag_ino;
    s->cookie = ss_cookie (m.udiag_cookie);
    if (ss_attributes (s, h, sizeof m) < 0)
        return -1;
    if (s->attr[UNIX_DIAG_RQLEN].data) {
        if (s->attr[UNIX_DIAG_RQLEN].len < 8)
            return -1;
        s->rq = ss_word (s, UNIX_DIAG_RQLEN, 0);
        s->wq = ss_word (s, UNIX_DIAG_RQLEN, 1);
    }
    s->rport = ss_word (s, UNIX_DIAG_PEER, 0);
    int n = s->attr[UNIX_DIAG_NAME].len;
    if (s->attr[UNIX_DIAG_NAME].data && n > 0) {
        s->name = xmalloc (n + 1);
        memcpy (s->name, s->attr[UNIX_DIAG_NAME].data, n);
        s->name[n] = 0;
        if (!s->name[0])
            for (int i = 0; i < n; i++)
                if (!s->name[i])
                    s->name[i] = '@';
    }
    s->uid = ss_word (s, UNIX_DIAG_UID, 0);
    return 0;
}

static int
ss_got_netlink (struct nlmsghdr *h, void *ctx)
{
    struct ss_reading *r = ctx;
    struct netlink_diag_msg m;
    if (h->nlmsg_len < NLMSG_LENGTH (sizeof m))
        return -1;
    memcpy (&m, NLMSG_DATA (h), sizeof m);
    struct ss_record *s = ss_add (r->to);
    s->family = AF_NETLINK;
    s->table = SST_NETLINK;
    s->state = SSS_CLOSE;
    s->number = m.ndiag_protocol;
    s->lport = (int) m.ndiag_portid;
    s->rport = -1;
    s->connected = m.ndiag_state == 1;
    s->nl_group = m.ndiag_dst_group;
    s->src_cid = m.ndiag_dst_portid;
    s->cookie = ss_cookie (m.ndiag_cookie);
    s->ino = m.ndiag_ino;
    if (ss_attributes (s, h, sizeof m) < 0)
        return -1;
    s->rq = ss_word (s, NETLINK_DIAG_MEMINFO, 0);
    s->wq = ss_word (s, NETLINK_DIAG_MEMINFO, 2);
    s->nl_groups = ss_word (s, NETLINK_DIAG_GROUPS, 0);
    return 0;
}

static int
ss_got_packet (struct nlmsghdr *h, void *ctx)
{
    struct ss_reading *r = ctx;
    struct packet_diag_msg m;
    if (h->nlmsg_len < NLMSG_LENGTH (sizeof m))
        return -1;
    memcpy (&m, NLMSG_DATA (h), sizeof m);
    struct ss_record *s = ss_add (r->to);
    s->family = AF_PACKET;
    s->table = m.pdiag_type == SOCK_RAW ? SST_PACKET_RAW : SST_PACKET_DGRAM;
    s->state = SSS_CLOSE;
    s->number = m.pdiag_num;
    s->ino = m.pdiag_ino;
    s->cookie = ss_cookie (m.pdiag_cookie);
    if (ss_attributes (s, h, sizeof m) < 0)
        return -1;
    s->rq = ss_word (s, PACKET_DIAG_MEMINFO, 0);
    s->ifindex = s->lport = ss_word (s, PACKET_DIAG_INFO, 0);
    s->uid = ss_word (s, PACKET_DIAG_UID, 0);
    return 0;
}

static int
ss_got_vsock (struct nlmsghdr *h, void *ctx)
{
    struct ss_reading *r = ctx;
    struct vsock_diag_msg m;
    if (h->nlmsg_len < NLMSG_LENGTH (sizeof m))
        return -1;
    memcpy (&m, NLMSG_DATA (h), sizeof m);
    struct ss_record *s = ss_add (r->to);
    s->family = AF_VSOCK;
    s->table = m.vdiag_type == SOCK_STREAM ? SST_VSOCK_STREAM
        : m.vdiag_type == SOCK_DGRAM ? SST_VSOCK_DGRAM : SST_COUNT;
    s->state = m.vdiag_state;
    s->src_cid = m.vdiag_src_cid;
    s->dst_cid = m.vdiag_dst_cid;
    s->lport = m.vdiag_src_port == ~0u ? -1 : (long long) m.vdiag_src_port;
    s->rport = m.vdiag_dst_port == ~0u ? -1 : (long long) m.vdiag_dst_port;
    s->ino = m.vdiag_ino;
    s->cookie = ss_cookie (m.vdiag_cookie);
    return 0;
}

static int
ss_got_xdp (struct nlmsghdr *h, void *ctx)
{
    struct ss_reading *r = ctx;
    struct xdp_diag_msg m;
    if (h->nlmsg_len < NLMSG_LENGTH (sizeof m))
        return -1;
    memcpy (&m, NLMSG_DATA (h), sizeof m);
    struct ss_record *s = ss_add (r->to);
    s->family = AF_XDP;
    s->table = SST_XDP;
    s->state = SSS_CLOSE;
    s->ino = m.xdiag_ino;
    s->cookie = ss_cookie (m.xdiag_cookie);
    if (ss_attributes (s, h, sizeof m) < 0)
        return -1;
    s->rq = ss_word (s, XDP_DIAG_MEMINFO, 0);
    s->ifindex = ss_word (s, XDP_DIAG_INFO, 0);
    s->lport = ss_word (s, XDP_DIAG_INFO, 1);
    s->uid = ss_word (s, XDP_DIAG_UID, 0);
    return 0;
}

/* Ask for a dump: a request of the family's own form, and for inet at most
   one attribute. */
static int
ss_ask (int fd, unsigned seq, const void *request, size_t n, int attr, const void *data, size_t len)
{
    unsigned char b[160];
    memset (b, 0, sizeof b);
    struct nlmsghdr h = { .nlmsg_type = SOCK_DIAG_BY_FAMILY,
                          .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = seq };
    h.nlmsg_len = NLMSG_LENGTH (n);
    memcpy (b + NLMSG_HDRLEN, request, n);
    if (attr) {
        struct rtattr a = { .rta_type = attr, .rta_len = RTA_LENGTH (len) };
        memcpy (b + NLMSG_ALIGN (h.nlmsg_len), &a, sizeof a);
        memcpy (b + NLMSG_ALIGN (h.nlmsg_len) + RTA_LENGTH (0), data, len);
        h.nlmsg_len = NLMSG_ALIGN (h.nlmsg_len) + RTA_LENGTH (len);
    }
    memcpy (b, &h, sizeof h);
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    ssize_t sent = sendto (fd, b, h.nlmsg_len, 0, (struct sockaddr *) &kernel, sizeof kernel);
    return sent == (ssize_t) h.nlmsg_len ? 0 : -1;
}

static const struct { int table, protocol; const char *name, *proc4, *proc6; } ss_inet_tables[] = {
    { SST_RAW, IPPROTO_RAW, "raw", "/proc/net/raw", "/proc/net/raw6" },
    { SST_UDP, IPPROTO_UDP, "udp", "/proc/net/udp", "/proc/net/udp6" },
    { SST_TCP, IPPROTO_TCP, "tcp", "/proc/net/tcp", "/proc/net/tcp6" },
    { SST_DCCP, 33, "dccp", NULL, NULL },
    { SST_SCTP, IPPROTO_SCTP, "sctp", NULL, NULL },
};

static int
ss_ask_inet (struct ss_dump *d, int fd, unsigned seq, int family, int protocol, int chosen)
{
    struct inet_diag_req_v2 q = { .sdiag_family = family, .sdiag_protocol = protocol & 255,
                                  .idiag_states = d->states };
    if (d->memory)
        q.idiag_ext |= 1 << (INET_DIAG_MEMINFO - 1) | 1 << (INET_DIAG_SKMEMINFO - 1);
    if (d->tcp_info)
        q.idiag_ext |= 1 << (INET_DIAG_INFO - 1) | 1 << (INET_DIAG_VEGASINFO - 1)
            | 1 << (INET_DIAG_CONG - 1);
    if (d->tos)
        q.idiag_ext |= 1 << (INET_DIAG_TOS - 1) | 1 << (INET_DIAG_TCLASS - 1);
    if (chosen) {
        /* One instruction: go on when the port was chosen by the kernel, else
           go past the end, which drops the socket. */
        struct inet_diag_bc_op op = { .code = INET_DIAG_BC_AUTO, .yes = sizeof op,
                                      .no = sizeof op + 4 };
        return ss_ask (fd, seq, &q, sizeof q, INET_DIAG_REQ_BYTECODE, &op, sizeof op);
    }
    __u32 whole = protocol;             /* one that does not fit in the byte */
    return ss_ask (fd, seq, &q, sizeof q, protocol > 255 ? INET_DIAG_REQ_PROTOCOL : 0,
                   &whole, sizeof whole);
}

static int
ss_ask_other (struct ss_dump *d, int fd, unsigned seq, int family)
{
    switch (family) {
    case AF_UNIX: {
        struct unix_diag_req q = { .sdiag_family = family, .udiag_states = d->states,
            .udiag_show = UDIAG_SHOW_NAME | UDIAG_SHOW_PEER | UDIAG_SHOW_RQLEN
                | (d->extended ? UDIAG_SHOW_VFS | UDIAG_SHOW_ICONS : 0)
                | (d->memory ? UDIAG_SHOW_MEMINFO : 0) };
        return ss_ask (fd, seq, &q, sizeof q, 0, NULL, 0);
    }
    case AF_NETLINK: {
        struct netlink_diag_req q = { .sdiag_family = family, .sdiag_protocol = NDIAG_PROTO_ALL,
                                      .ndiag_show = NDIAG_SHOW_MEMINFO | NDIAG_SHOW_GROUPS };
        return ss_ask (fd, seq, &q, sizeof q, 0, NULL, 0);
    }
    case AF_PACKET: {
        struct packet_diag_req q = { .sdiag_family = family,
            .pdiag_show = PACKET_SHOW_INFO | PACKET_SHOW_MEMINFO | PACKET_SHOW_FILTER
                | PACKET_SHOW_RING_CFG | PACKET_SHOW_FANOUT };
        return ss_ask (fd, seq, &q, sizeof q, 0, NULL, 0);
    }
    case AF_VSOCK: {
        struct vsock_diag_req q = { .sdiag_family = family, .vdiag_states = d->states };
        return ss_ask (fd, seq, &q, sizeof q, 0, NULL, 0);
    }
    default: {
        struct xdp_diag_req q = { .sdiag_family = AF_XDP,
            .xdiag_show = XDP_SHOW_INFO | XDP_SHOW_RING_CFG | XDP_SHOW_UMEM | XDP_SHOW_MEMINFO
                | XDP_SHOW_STATS };
        return ss_ask (fd, seq, &q, sizeof q, 0, NULL, 0);
    }
    }
}

/* An address and a port of /proc/net: "0100007F:0016", 32-bit words in the
   order of this machine. */
static int
ss_proc_end (const char *text, int family, unsigned char *address, long long *port)
{
    size_t digits = family == AF_INET ? 8 : 32;
    if (strspn (text, "0123456789abcdefABCDEF") != digits || text[digits] != ':')
        return -1;
    for (size_t i = 0; i < digits / 8; i++) {
        char part[9] = "";
        memcpy (part, text + 8 * i, 8);
        unsigned v = strtoul (part, NULL, 16);
        memcpy (address + 4 * i, &v, 4);
    }
    char *end;
    *port = strtoul (text + digits + 1, &end, 16);
    return *end || end == text + digits + 1 ? -1 : 0;
}

/* Open a table of /proc/net after its heading. 0 with *FP NULL: there is no
   such table. */
static int
ss_proc_open (const char *path, FILE **fp, char **line, size_t *cap)
{
    *fp = fopen (path, "r");
    if (!*fp)
        return errno == ENOENT ? 0 : -1;
    if (getline (line, cap, *fp) < 0) {
        int bad = ferror (*fp) ? -1 : 0, e = errno;
        fclose (*fp);
        *fp = NULL;
        errno = e;
        return bad;
    }
    return 0;
}

static int
ss_proc_inet (struct ss_dump *d, const char *path, int table, int family)
{
    FILE *fp;
    char *line = NULL;
    size_t cap = 0;
    if (ss_proc_open (path, &fp, &line, &cap) < 0)
        return -1;
    while (fp && getline (&line, &cap, fp) > 0) {
        char src[64], dst[64];
        unsigned state, wq, rq, timer, retrans, uid, probes, expires, ino;
        unsigned long long sk = 0;
        if (sscanf (line, "%*s %63s %63s %x %x:%x %x:%x %x %u %u %u %*u %llx", src, dst, &state,
                    &wq, &rq, &timer, &expires, &retrans, &uid, &probes, &ino, &sk) < 11)
            continue;
        if (state >= 32 || !(d->states >> state & 1))
            continue;
        struct ss_record new = { .table = table, .family = family, .state = state, .rq = rq,
            .wq = wq, .ino = ino, .uid = uid, .cookie = sk };
        if (ss_proc_end (src, family, new.src, &new.lport) < 0
            || ss_proc_end (dst, family, new.dst, &new.rport) < 0)
            continue;
        new.number = table == SST_RAW ? new.lport : 0;
        new.timer = timer;
        new.retrans = timer == 1 ? retrans : probes;
        long tick = sysconf (_SC_CLK_TCK);
        new.expires = (expires * 1000ull + tick - 1) / tick;
        *ss_add (&d->found) = new;
    }
    int bad = fp && ferror (fp) ? -1 : 0, e = errno;
    if (fp)
        fclose (fp);
    free (line);
    errno = e;
    return bad;
}

static int
ss_proc_other (struct ss_dump *d, int family)
{
    const char *path = family == AF_UNIX ? "/proc/net/unix"
        : family == AF_NETLINK ? "/proc/net/netlink"
        : family == AF_PACKET ? "/proc/net/packet" : NULL;
    FILE *fp;
    char *line = NULL;
    size_t cap = 0;
    if (!path)
        return 0;
    if (ss_proc_open (path, &fp, &line, &cap) < 0)
        return -1;
    ssize_t n;
    struct ss_records kinds[3] = { 0 };
    while (fp && (n = getline (&line, &cap, fp)) > 0) {
        struct ss_records *to = &d->found;
        struct ss_record new = { .family = family, .state = SSS_CLOSE };
        if (line[n - 1] == '\n')
            line[n - 1] = 0;
        if (family == AF_UNIX) {
            unsigned flags, type, st;
            int at = 0;
            if (sscanf (line, "%*s %*x %*x %x %x %x %u%n", &flags, &type, &st, &new.ino, &at) < 4)
                continue;
            new.table = ss_unix_table (type);
            new.state = flags & 0x10000 ? SSS_LISTEN : st == 3 ? SSS_ESTABLISHED
                : st == 2 ? SSS_SYN_SENT : st == 4 ? SSS_CLOSING : SSS_CLOSE;
            new.lport = new.ino;
            to = &kinds[new.table == SST_UNIX_STREAM ? 0 : new.table == SST_UNIX_DGRAM ? 1 : 2];
            if (line[at] == ' ' && line[at + 1])
                new.name = savestring (line + at + 1);
        } else if (family == AF_NETLINK) {
            int port;
            if (sscanf (line, "%llx %d %d %x %d %d %llx %*d %*d %u", &new.cookie, &new.number,
                        &port, &new.nl_groups, &new.rq, &new.wq, &new.nl_cb, &new.ino) < 6)
                continue;
            new.table = SST_NETLINK;
            new.lport = port;
            new.rport = -1;
        } else {
            unsigned type, number;
            if (sscanf (line, "%llx %*d %u %x %d %*d %d %u %u", &new.cookie, &type, &number,
                        &new.ifindex, &new.rq, &new.uid, &new.ino) < 7)
                continue;
            new.table = type == SOCK_RAW ? SST_PACKET_RAW : SST_PACKET_DGRAM;
            new.number = number;
            new.lport = new.ifindex;
        }
        if (d->states >> new.state & 1)
            *ss_add (to) = new;
    }
    int bad = fp && ferror (fp) ? -1 : 0, e = errno;
    /* Unix sockets come by kind, as in Debian. */
    for (int k = 0; k < 3; k++) {
        for (size_t i = 0; i < kinds[k].n; i++)
            *ss_add (&d->found) = kinds[k].v[i];
        free (kinds[k].v);
    }
    if (fp)
        fclose (fp);
    free (line);
    errno = e;
    return bad;
}

/* One question to the kernel, asked again once when the table changed below
   it. The answers are added to TO only when all of them came. */
static int
ss_question (struct ss_dump *d, struct ss_records *to, int table, int family, int protocol,
             int chosen)
{
    int rc = -1;
    size_t before = to->n;
    bss_cb got = family == AF_UNIX ? ss_got_unix : family == AF_NETLINK ? ss_got_netlink
        : family == AF_PACKET ? ss_got_packet : family == AF_VSOCK ? ss_got_vsock
        : family == AF_XDP ? ss_got_xdp : ss_got_inet;
    for (int attempt = 0; attempt < 2; attempt++) {
        int fd = bos_netlink_open (NETLINK_SOCK_DIAG, 0);
        if (fd < 0)
            return -1;
        unsigned seq = bss_seq ();
        struct ss_reading r = { d, to, table, family };
        rc = got == ss_got_inet ? ss_ask_inet (d, fd, seq, family, protocol, chosen)
            : ss_ask_other (d, fd, seq, family);
        if (rc == 0)
            rc = bss_recv_loop (fd, seq, got, &r);
        int e = errno;
        close (fd);
        errno = e;
        if (rc != 0)
            to->n = before;
        if (rc != BSS_DUMP_INTERRUPTED)
            break;
    }
    return rc;
}

/* Say that a table could not be read; the others are shown all the same. */
static void
ss_table_lost (struct ss_dump *d, int rc, const char *path)
{
    if (rc == BSS_DUMP_INTERRUPTED)
        fprintf (stderr, "ss: socket diagnostic dump interrupted\n");
    else
        fprintf (stderr, "ss: %s: %s\n", path, strerror (errno ? errno : EIO));
    d->failed = 1;
}

static void
ss_read_inet (struct ss_dump *d, int table, int family, int protocol, const char *path)
{
    if (d->family && d->family != family)
        return;
    int rc = ss_question (d, &d->found, table, family, protocol, 0);
    if (rc == BSS_DUMP_INTERRUPTED) {
        ss_table_lost (d, rc, path);
        return;
    }
    errno = 0;
    if (rc != 0 && path && ss_proc_inet (d, path, table, family) < 0)
        ss_table_lost (d, -1, path);
    if (rc != 0 || !d->autobound || protocol > 255)
        return;
    struct ss_records list = { 0 };
    ss_question (d, &list, table, family, protocol, 1);
    d->chosen = xrealloc (d->chosen, (d->chosen_n + list.n + 1) * sizeof *d->chosen);
    for (size_t i = 0; i < list.n; i++)
        d->chosen[d->chosen_n++] = list.v[i].cookie;
}

static void
ss_read_other (struct ss_dump *d, int family)
{
    int rc = ss_question (d, &d->found, 0, family, 0, 0);
    errno = rc == BSS_DUMP_INTERRUPTED ? errno : 0;
    const char *path = family == AF_UNIX ? "/proc/net/unix" : "/proc/net/netlink";
    if (rc == BSS_DUMP_INTERRUPTED || (rc != 0 && ss_proc_other (d, family) < 0))
        ss_table_lost (d, rc, path);
}

/* Read the tables that are asked for, in the order in which ss shows them. */
static void
ss_read_tables (struct ss_dump *d)
{
    int closed = d->states >> SSS_CLOSE & 1;
    if (d->tables & SSB (NETLINK) && closed)
        ss_read_other (d, AF_NETLINK);
    if (d->tables & SSB_PACKET && closed)
        ss_read_other (d, AF_PACKET);
    if (d->tables & SSB_UNIX)
        ss_read_other (d, AF_UNIX);
    for (size_t i = 0; i < sizeof ss_inet_tables / sizeof *ss_inet_tables; i++)
        if (d->tables >> ss_inet_tables[i].table & 1) {
            int table = ss_inet_tables[i].table, protocol = ss_inet_tables[i].protocol;
            ss_read_inet (d, table, AF_INET, protocol, ss_inet_tables[i].proc4);
            ss_read_inet (d, table, AF_INET6, protocol, ss_inet_tables[i].proc6);
        }
    if (d->tables & SSB_VSOCK)
        ss_read_other (d, AF_VSOCK);
    if (d->tables & SSB (XDP) && closed)
        ss_read_other (d, AF_XDP);
    if (d->tables & SSB (MPTCP)) {
        ss_read_inet (d, SST_MPTCP, AF_INET, 262, NULL);
        ss_read_inet (d, SST_MPTCP, AF_INET6, 262, NULL);
    }
}

/* Close a socket through the kernel; 0 when it did. */
static int
ss_destroy (const struct ss_record *s)
{
    int protocol = s->table == SST_TCP ? IPPROTO_TCP : s->table == SST_UDP ? IPPROTO_UDP
        : s->table == SST_RAW ? IPPROTO_RAW : s->table == SST_SCTP ? IPPROTO_SCTP
        : s->table == SST_DCCP ? 33 : s->table == SST_MPTCP ? 262 : 0;
    if (!protocol || !s->message)
        return -1;
    struct { struct nlmsghdr h; struct inet_diag_req_v2 q; struct rtattr a; __u32 whole; } b;
    memset (&b, 0, sizeof b);
    struct inet_diag_msg m;
    memcpy (&m, s->message + NLMSG_HDRLEN, sizeof m);
    b.h.nlmsg_len = sizeof b.h + sizeof b.q;
    b.h.nlmsg_type = SOCK_DESTROY;
    b.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    b.h.nlmsg_seq = bss_seq ();
    b.q.sdiag_family = s->family;
    b.q.sdiag_protocol = protocol & 255;
    b.q.id = m.id;
    /* For a raw socket its protocol is in the byte that is padding elsewhere. */
    b.q.pad = s->table == SST_RAW ? s->number : 0;
    if (protocol > 255) {
        b.a.rta_type = INET_DIAG_REQ_PROTOCOL;
        b.a.rta_len = sizeof b.a + 4;
        b.whole = protocol;
        b.h.nlmsg_len = sizeof b;
    }
    int fd = bos_netlink_open (NETLINK_SOCK_DIAG, 0), rc = -1;
    if (fd < 0)
        return -1;
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    char answer[1024];
    if (sendto (fd, &b, b.h.nlmsg_len, 0, (struct sockaddr *) &kernel, sizeof kernel) > 0) {
        ssize_t n = recv (fd, answer, sizeof answer, 0);
        struct nlmsghdr h;
        int error;
        if (n >= (ssize_t) (sizeof h + sizeof error)) {
            memcpy (&h, answer, sizeof h);
            memcpy (&error, answer + NLMSG_HDRLEN, sizeof error);
            rc = h.nlmsg_type == NLMSG_ERROR && error == 0 ? 0 : -1;
            errno = -error;
        }
    }
    int e = errno;
    close (fd);
    errno = e;
    return rc;
}

/* For -K: whether the record is shown. What the kernel cannot close is not;
   sockets of other kinds are, and stay. */
static int
ss_closed (const struct ss_record *s)
{
    if (s->family != AF_INET && s->family != AF_INET6)
        return 1;
    if (ss_destroy (s) == 0)
        return 1;
    if (errno != EOPNOTSUPP && errno != ENOENT)
        fprintf (stderr, "SOCK_DESTROY answers: %s\n", strerror (errno));
    return 0;
}

#endif
