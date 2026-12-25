/* SPDX-License-Identifier: MIT */
/* bos-nl: see bos-nl.h. */
#define _GNU_SOURCE
#include "bos-nl.h"
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

struct nl_cb {
    int refs;
    nl_recvmsg_msg_cb_t on[BOS_NL_CB_TYPES];
    void *arg[BOS_NL_CB_TYPES];
    nl_recvmsg_err_cb_t err;
    void *err_arg;
};
struct nl_sock { int fd; uint32_t port, next, expected; struct nl_cb *cb; };
struct nl_msg { int refs; size_t room; struct nlmsghdr *h; };
struct genl_family { char name[GENL_NAMSIZ]; uint32_t id, maxattr; };
struct nl_cache { size_t n; struct genl_family *f; };

static int
from_errno (int e)
{
    switch (e) {
    case 0: return 0;
    case EINTR: return -NLE_INTR;
    case EBADF: return -NLE_BAD_SOCK;
    case EAGAIN: return -NLE_AGAIN;
    case ENOMEM: case ENOBUFS: return -NLE_NOMEM;
    case EEXIST: return -NLE_EXIST;
    case EINVAL: return -NLE_INVAL;
    case ERANGE: return -NLE_RANGE;
    case EMSGSIZE: return -NLE_MSGSIZE;
    case EOPNOTSUPP: return -NLE_OPNOTSUPP;
    case EAFNOSUPPORT: return -NLE_AF_NOSUPPORT;
    case ENOENT: case ESRCH: return -NLE_OBJ_NOTFOUND;
    case EPERM: case EACCES: return -NLE_PERM;
    case EBUSY: return -NLE_BUSY;
    case ENODEV: return -NLE_NODEV;
    default: return -NLE_FAILURE;
    }
}

const char *
nl_geterror (int e)
{
    switch (e < 0 ? -e : e) {
    case NLE_SUCCESS: return "no error";
    case NLE_INTR: return "interrupted";
    case NLE_BAD_SOCK: return "the socket is not open";
    case NLE_AGAIN: return "nothing to read yet";
    case NLE_NOMEM: return "out of memory";
    case NLE_EXIST: return "exists already";
    case NLE_INVAL: return "the kernel refused a value";
    case NLE_RANGE: return "a value is out of range";
    case NLE_MSGSIZE: return "the message is too large";
    case NLE_OPNOTSUPP: return "not supported by the kernel";
    case NLE_AF_NOSUPPORT: return "protocol not supported";
    case NLE_OBJ_NOTFOUND: return "not found";
    case NLE_SEQ_MISMATCH: return "an answer to another request";
    case NLE_MSG_TRUNC: return "the message was cut off";
    case NLE_PERM: return "not permitted";
    case NLE_BUSY: return "busy";
    case NLE_NODEV: return "no such device";
    case NLE_DUMP_INTR: return "the list changed while it was read";
    default: return "netlink request failed";
    }
}

/* ---- callbacks ---- */

struct nl_cb *
nl_cb_alloc (enum nl_cb_kind kind)
{
    struct nl_cb *cb = calloc (1, sizeof *cb);
    (void) kind;
    if (cb) cb->refs = 1;
    return cb;
}

struct nl_cb *
nl_cb_clone (struct nl_cb *from)
{
    struct nl_cb *cb = malloc (sizeof *cb);
    if (cb) { *cb = *from; cb->refs = 1; }
    return cb;
}

struct nl_cb *nl_cb_get (struct nl_cb *cb) { cb->refs++; return cb; }
void nl_cb_put (struct nl_cb *cb) { if (cb && --cb->refs == 0) free (cb); }

int
nl_cb_set (struct nl_cb *cb, enum nl_cb_type type, enum nl_cb_kind kind, nl_recvmsg_msg_cb_t fn, void *arg)
{
    if ((unsigned) type >= BOS_NL_CB_TYPES) return -NLE_RANGE;
    cb->on[type] = kind == NL_CB_CUSTOM ? fn : NULL;
    cb->arg[type] = arg;
    return 0;
}

int
nl_cb_err (struct nl_cb *cb, enum nl_cb_kind kind, nl_recvmsg_err_cb_t fn, void *arg)
{
    cb->err = kind == NL_CB_CUSTOM ? fn : NULL;
    cb->err_arg = arg;
    return 0;
}

/* ---- sockets ---- */

struct nl_sock *
nl_socket_alloc_cb (struct nl_cb *cb)
{
    struct nl_sock *s = calloc (1, sizeof *s);
    if (!s) return NULL;
    s->fd = -1;
    s->next = s->expected = (uint32_t) time (NULL);
    s->cb = cb ? nl_cb_get (cb) : nl_cb_alloc (NL_CB_DEFAULT);
    if (!s->cb) { free (s); return NULL; }
    return s;
}

struct nl_sock *nl_socket_alloc (void) { return nl_socket_alloc_cb (NULL); }
void nl_close (struct nl_sock *s) { if (s->fd >= 0) close (s->fd); s->fd = -1; }
void nl_socket_free (struct nl_sock *s) { if (s) { nl_close (s); nl_cb_put (s->cb); free (s); } }
struct nl_cb *nl_socket_get_cb (const struct nl_sock *s) { return nl_cb_get (s->cb); }
void nl_socket_set_cb (struct nl_sock *s, struct nl_cb *cb) { nl_cb_get (cb); nl_cb_put (s->cb); s->cb = cb; }
int nl_socket_get_fd (const struct nl_sock *s) { return s->fd; }
uint32_t nl_socket_get_local_port (const struct nl_sock *s) { return s->port; }

int
nl_socket_set_nonblocking (const struct nl_sock *s)
{
    int f = fcntl (s->fd, F_GETFL);
    return f < 0 || fcntl (s->fd, F_SETFL, f | O_NONBLOCK) < 0 ? from_errno (errno) : 0;
}

int
nl_socket_set_buffer_size (struct nl_sock *s, int rx, int tx)
{
    if (rx <= 0) rx = 32768;
    if (tx <= 0) tx = 32768;
    return setsockopt (s->fd, SOL_SOCKET, SO_SNDBUF, &tx, sizeof tx) < 0 ||
           setsockopt (s->fd, SOL_SOCKET, SO_RCVBUF, &rx, sizeof rx) < 0 ? from_errno (errno) : 0;
}

static int
membership (struct nl_sock *s, int option, int group)
{
    return setsockopt (s->fd, SOL_NETLINK, option, &group, sizeof group) < 0 ? from_errno (errno) : 0;
}
int nl_socket_add_membership (struct nl_sock *s, int g) { return membership (s, NETLINK_ADD_MEMBERSHIP, g); }
int nl_socket_drop_membership (struct nl_sock *s, int g) { return membership (s, NETLINK_DROP_MEMBERSHIP, g); }

int
nl_connect (struct nl_sock *s, int protocol)
{
    struct sockaddr_nl a = { .nl_family = AF_NETLINK };
    socklen_t n = sizeof a;
    int e;
    if (s->fd >= 0) return -NLE_BAD_SOCK;
    s->fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    if (s->fd < 0) return from_errno (errno);
    if (nl_socket_set_buffer_size (s, 0, 0) == 0 && bind (s->fd, (struct sockaddr *) &a, sizeof a) == 0 &&
        getsockname (s->fd, (struct sockaddr *) &a, &n) == 0) {
        s->port = a.nl_pid;
        return 0;
    }
    e = from_errno (errno);
    nl_close (s);
    return e;
}
int genl_connect (struct nl_sock *s) { return nl_connect (s, NETLINK_GENERIC); }

int
nl_send_auto (struct nl_sock *s, struct nl_msg *m)
{
    struct sockaddr_nl a = { .nl_family = AF_NETLINK };
    struct iovec v = { m->h, m->h->nlmsg_len };
    struct msghdr h = { .msg_name = &a, .msg_namelen = sizeof a, .msg_iov = &v, .msg_iovlen = 1 };
    ssize_t n;
    if (s->fd < 0) return -NLE_BAD_SOCK;
    if (!m->h->nlmsg_pid) m->h->nlmsg_pid = s->port;
    if (!m->h->nlmsg_seq) { if (!s->next) s->next = 1; m->h->nlmsg_seq = s->next++; }
    m->h->nlmsg_flags |= NLM_F_REQUEST | NLM_F_ACK;
    while ((n = sendmsg (s->fd, &h, 0)) < 0 && errno == EINTR) ;
    return n < 0 ? from_errno (errno) : (int) n;
}
int nl_send_auto_complete (struct nl_sock *s, struct nl_msg *m) { return nl_send_auto (s, m); }

/* Read one datagram of any size. */
static int
read_datagram (struct nl_sock *s, char **buf, size_t *len, struct sockaddr_nl *from)
{
    struct iovec v = { NULL, 0 };
    struct msghdr h = { .msg_name = from, .msg_namelen = sizeof *from, .msg_iov = &v, .msg_iovlen = 1 };
    ssize_t n;
    *buf = NULL;
    while ((n = recvmsg (s->fd, &h, MSG_PEEK | MSG_TRUNC)) < 0 && errno == EINTR) ;
    if (n < 0) return from_errno (errno);
    if (!(*buf = malloc (n ? n : 1))) return -NLE_NOMEM;
    v.iov_base = *buf;
    v.iov_len = n ? n : 1;
    h.msg_namelen = sizeof *from;
    h.msg_flags = 0;
    while ((n = recvmsg (s->fd, &h, 0)) < 0 && errno == EINTR) ;
    if (n < 0 || (h.msg_flags & MSG_TRUNC)) {
        int e = n < 0 ? from_errno (errno) : -NLE_MSG_TRUNC;
        free (*buf);
        *buf = NULL;
        return e;
    }
    *len = n;
    return 0;
}

static int
call (struct nl_cb *cb, enum nl_cb_type t, struct nl_msg *m, int otherwise)
{
    return cb->on[t] ? cb->on[t] (m, cb->arg[t]) : otherwise;
}

/* Answers until a list is complete. A callback ends it with NL_STOP or an error. */
int
nl_recvmsgs (struct nl_sock *s, struct nl_cb *cb)
{
    int more, changed = 0, r = 0;
    do {
        struct sockaddr_nl from = { 0 };
        char *buf;
        size_t len = 0, at = 0;
        more = 0;
        if (s->fd < 0) return -NLE_BAD_SOCK;
        if ((r = read_datagram (s, &buf, &len, &from)) < 0) return r;
        if (from.nl_pid != 0) { free (buf); more = 1; continue; } /* only the kernel is heard */
        while (len - at >= sizeof (struct nlmsghdr)) {
            struct nlmsghdr *h = (struct nlmsghdr *) (buf + at);
            struct nl_msg m = { 1, h->nlmsg_len, h };
            size_t step = NLMSG_ALIGN ((size_t) h->nlmsg_len);
            if (h->nlmsg_len < sizeof *h || h->nlmsg_len > len - at) { r = call (cb, NL_CB_INVALID, &m, -NLE_MSG_TRUNC); goto out; }
            at = step > len - at ? len : at + step;
            if ((r = call (cb, NL_CB_MSG_IN, &m, NL_OK)) == NL_SKIP) continue;
            if (r != NL_OK) goto out;
            if (cb->on[NL_CB_SEQ_CHECK]) r = call (cb, NL_CB_SEQ_CHECK, &m, NL_OK);
            else r = h->nlmsg_seq == s->expected || h->nlmsg_seq == s->next - 1 ? NL_OK : -NLE_SEQ_MISMATCH;
            if (r == NL_SKIP) continue;
            if (r != NL_OK) goto out;
            if (h->nlmsg_flags & NLM_F_MULTI) more = 1;
            if (h->nlmsg_flags & NLM_F_DUMP_INTR) {
                if (cb->on[NL_CB_DUMP_INTR]) { if ((r = call (cb, NL_CB_DUMP_INTR, &m, NL_OK)) == NL_SKIP) continue; if (r != NL_OK) goto out; }
                else changed = 1;
            }
            if (h->nlmsg_type == NLMSG_DONE) {
                more = 0;
                if ((r = call (cb, NL_CB_FINISH, &m, NL_STOP)) == NL_STOP || r < 0) goto out;
            } else if (h->nlmsg_type == NLMSG_NOOP) {
                if ((r = call (cb, NL_CB_SKIPPED, &m, NL_SKIP)) == NL_STOP || r < 0) goto out;
            } else if (h->nlmsg_type == NLMSG_OVERRUN) {
                if ((r = call (cb, NL_CB_OVERRUN, &m, -NLE_MSG_OVERFLOW)) == NL_STOP || r < 0) goto out;
            } else if (h->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *e = NLMSG_DATA (h);
                if (h->nlmsg_len < NLMSG_LENGTH (sizeof *e)) { r = call (cb, NL_CB_INVALID, &m, -NLE_MSG_TRUNC); goto out; }
                more = 0;
                if (e->error) {
                    r = cb->err ? cb->err (&from, e, cb->err_arg) : from_errno (e->error < 0 ? -e->error : e->error);
                    if (r == NL_STOP || r < 0) goto out;
                } else if ((r = call (cb, NL_CB_ACK, &m, NL_STOP)) == NL_STOP || r < 0) goto out;
            } else if ((r = call (cb, NL_CB_VALID, &m, NL_OK)) == NL_STOP || r < 0) goto out;
        }
        r = 0;
        free (buf);
        continue;
out:
        free (buf);
        if (r > 0) r = 0;
        break;
    } while (more);
    return r < 0 ? r : changed ? -NLE_DUMP_INTR : 0;
}
int nl_recvmsgs_default (struct nl_sock *s) { return nl_recvmsgs (s, s->cb); }

static int stop (struct nl_msg *m, void *arg) { (void) m; *(int *) arg = 1; return NL_STOP; }
static int accept_any (struct nl_msg *m, void *arg) { (void) m; (void) arg; return NL_OK; }

int
nl_wait_for_ack (struct nl_sock *s)
{
    struct nl_cb *cb = nl_cb_clone (s->cb);
    int done = 0, r = 0;
    if (!cb) return -NLE_NOMEM;
    nl_cb_set (cb, NL_CB_ACK, NL_CB_CUSTOM, stop, &done);
    while (!done && (r = nl_recvmsgs (s, cb)) >= 0) ;
    nl_cb_put (cb);
    return r;
}

/* ---- messages ---- */

struct nl_msg *
nlmsg_alloc_size (size_t room)
{
    struct nl_msg *m = calloc (1, sizeof *m);
    if (room < NLMSG_HDRLEN) room = NLMSG_HDRLEN;
    if (!m || !(m->h = calloc (1, room))) { free (m); return NULL; }
    m->refs = 1;
    m->room = room;
    m->h->nlmsg_len = NLMSG_HDRLEN;
    return m;
}
struct nl_msg *nlmsg_alloc (void) { return nlmsg_alloc_size (sysconf (_SC_PAGESIZE)); }

struct nl_msg *
nlmsg_alloc_simple (int type, int flags)
{
    struct nl_msg *m = nlmsg_alloc ();
    if (m) { m->h->nlmsg_type = type; m->h->nlmsg_flags = flags; }
    return m;
}
void nlmsg_get (struct nl_msg *m) { m->refs++; }
void nlmsg_free (struct nl_msg *m) { if (m && --m->refs == 0) { free (m->h); free (m); } }
struct nlmsghdr *nlmsg_hdr (struct nl_msg *m) { return m->h; }
void *nlmsg_data (const struct nlmsghdr *h) { return (char *) h + NLMSG_HDRLEN; }
int nlmsg_datalen (const struct nlmsghdr *h) { return (int) h->nlmsg_len - NLMSG_HDRLEN; }
int nlmsg_total_size (int n) { return NLMSG_ALIGN (NLMSG_HDRLEN + n); }

/* LEN more bytes at the aligned end, zeroed up to the next multiple of 4. */
static void *
extend (struct nl_msg *m, size_t len)
{
    size_t at = NLMSG_ALIGN ((size_t) m->h->nlmsg_len);
    void *p;
    if (at > m->room || len > m->room - at || NLMSG_ALIGN (len) > m->room - at) return NULL;
    p = (char *) m->h + at;
    memset (p, 0, NLMSG_ALIGN (len));
    m->h->nlmsg_len = at + len;
    return p;
}

int
nlmsg_append (struct nl_msg *m, const void *data, size_t len, int pad)
{
    void *p = extend (m, len);
    if (!p) return -NLE_NOMEM;
    if (len) memcpy (p, data, len);
    if (pad) m->h->nlmsg_len = NLMSG_ALIGN (m->h->nlmsg_len);
    return 0;
}

static struct nlattr *
after_header (const struct nlmsghdr *h, int hdrlen, int *len)
{
    *len = (int) h->nlmsg_len - (int) NLMSG_HDRLEN - (int) NLMSG_ALIGN (hdrlen);
    if (*len < 0) *len = 0;
    return (struct nlattr *) ((char *) h + NLMSG_HDRLEN + NLMSG_ALIGN (hdrlen));
}

struct nlattr *
nlmsg_find_attr (struct nlmsghdr *h, int hdrlen, int type)
{
    int len;
    struct nlattr *a = after_header (h, hdrlen, &len);
    return nla_find (a, len, type);
}

int
nlmsg_parse (struct nlmsghdr *h, int hdrlen, struct nlattr **tb, int max, const struct nla_policy *p)
{
    int len;
    struct nlattr *a = after_header (h, hdrlen, &len);
    return nla_parse (tb, max, a, len, p);
}

/* ---- attributes ---- */

int nla_type (const struct nlattr *a) { return a->nla_type & NLA_TYPE_MASK; }
void *nla_data (const struct nlattr *a) { return (char *) a + NLA_HDRLEN; }
int nla_len (const struct nlattr *a) { return (int) a->nla_len - NLA_HDRLEN; }
int nla_attr_size (int n) { return NLA_HDRLEN + n; }
int nla_total_size (int n) { return NLA_ALIGN (NLA_HDRLEN + n); }

int
nla_ok (const struct nlattr *a, int left)
{
    return left >= (int) sizeof *a && a->nla_len >= sizeof *a && a->nla_len <= left;
}

struct nlattr *
nla_next (const struct nlattr *a, int *left)
{
    int n = NLA_ALIGN (a->nla_len);
    *left -= n;
    return (struct nlattr *) ((char *) a + n);
}

static int
fits (const struct nlattr *a, const struct nla_policy *p)
{
    static const uint8_t least[] = { [NLA_U8] = 1, [NLA_U16] = 2, [NLA_U32] = 4, [NLA_U64] = 8, [NLA_MSECS] = 8,
                                     [NLA_S8] = 1, [NLA_S16] = 2, [NLA_S32] = 4, [NLA_S64] = 8 };
    int need = p->minlen ? p->minlen : p->type < sizeof least ? least[p->type] : 0;
    if (nla_len (a) < need || (p->maxlen && nla_len (a) > p->maxlen)) return 0;
    return p->type != NLA_NUL_STRING || (nla_len (a) > 0 && memchr (nla_data (a), 0, nla_len (a)));
}

int
nla_parse (struct nlattr **tb, int max, struct nlattr *head, int len, const struct nla_policy *policy)
{
    struct nlattr *a;
    int left;
    memset (tb, 0, sizeof *tb * (max + 1));
    if (!head) return 0;
    nla_for_each_attr (a, head, len, left) {
        int t = nla_type (a);
        if (t > max) continue;
        if (policy && !fits (a, &policy[t])) return -NLE_RANGE;
        tb[t] = a;
    }
    return 0;
}

int
nla_parse_nested (struct nlattr **tb, int max, struct nlattr *a, const struct nla_policy *p)
{
    return nla_parse (tb, max, nla_data (a), nla_len (a), p);
}

struct nlattr *
nla_find (const struct nlattr *head, int len, int type)
{
    const struct nlattr *a;
    int left;
    nla_for_each_attr (a, head, len, left)
        if (nla_type (a) == type) return (struct nlattr *) a;
    return NULL;
}

struct nlattr *
nla_reserve (struct nl_msg *m, int type, int len)
{
    struct nlattr *a;
    if (len < 0 || len > UINT16_MAX - NLA_HDRLEN || !(a = extend (m, NLA_ALIGN (NLA_HDRLEN + len)))) return NULL;
    a->nla_type = type;
    a->nla_len = NLA_HDRLEN + len;
    return a;
}

int
nla_put (struct nl_msg *m, int type, int len, const void *data)
{
    struct nlattr *a = nla_reserve (m, type, len);
    if (!a) return -NLE_NOMEM;
    if (len) memcpy (nla_data (a), data, len);
    return 0;
}

int nla_put_flag (struct nl_msg *m, int t) { return nla_put (m, t, 0, NULL); }
int nla_put_string (struct nl_msg *m, int t, const char *s) { return nla_put (m, t, strlen (s) + 1, s); }
int nla_put_nested (struct nl_msg *m, int t, const struct nl_msg *in) { return nla_put (m, t, nlmsg_datalen (in->h), nlmsg_data (in->h)); }
char *nla_get_string (const struct nlattr *a) { return nla_data (a); }
int nla_get_flag (const struct nlattr *a) { return a != NULL; }
int nla_strcmp (const struct nlattr *a, const char *s) { size_t n = strlen (s) + 1; int d = nla_len (a) - (int) n; return d ? d : memcmp (nla_data (a), s, n); }

int
nla_memcpy (void *to, const struct nlattr *a, int room)
{
    int n;
    if (!a) return 0;
    n = nla_len (a) < room ? nla_len (a) : room;
    memcpy (to, nla_data (a), n);
    return n;
}

/* The kernel's families know their nested attributes; no flag is needed. */
struct nlattr *nla_nest_start (struct nl_msg *m, int type) { return nla_reserve (m, type, 0); }

int
nla_nest_end (struct nl_msg *m, struct nlattr *a)
{
    size_t n = (char *) m->h + NLMSG_ALIGN (m->h->nlmsg_len) - (char *) a;
    if (n > UINT16_MAX) { nla_nest_cancel (m, a); return -NLE_RANGE; }
    a->nla_len = n;
    return 0;
}
void nla_nest_cancel (struct nl_msg *m, const struct nlattr *a) { m->h->nlmsg_len = (char *) a - (char *) m->h; }

/* ---- generic netlink ---- */

void *
genlmsg_put (struct nl_msg *m, uint32_t port, uint32_t seq, int family, int hdrlen, int flags, uint8_t cmd, uint8_t version)
{
    struct genlmsghdr g = { .cmd = cmd, .version = version };
    char *p = extend (m, GENL_HDRLEN + NLMSG_ALIGN (hdrlen));
    if (!p) return NULL;
    memcpy (p, &g, sizeof g);
    m->h->nlmsg_type = family;
    m->h->nlmsg_flags = flags;
    m->h->nlmsg_pid = port;
    m->h->nlmsg_seq = seq;
    return p + GENL_HDRLEN;
}
struct nlattr *genlmsg_attrdata (const struct genlmsghdr *g, int hdrlen) { return (struct nlattr *) ((char *) g + GENL_HDRLEN + NLMSG_ALIGN (hdrlen)); }

int
genlmsg_attrlen (const struct genlmsghdr *g, int hdrlen)
{
    const struct nlmsghdr *h = (const struct nlmsghdr *) ((const char *) g - NLMSG_HDRLEN);
    int n = nlmsg_datalen (h) - (int) GENL_HDRLEN - (int) NLMSG_ALIGN (hdrlen);
    return n < 0 ? 0 : n;
}

struct lookup { struct nl_cache all; const char *group; int group_id; int failed; };

static int
one_family (struct nl_msg *m, void *arg)
{
    struct lookup *l = arg;
    struct nlattr *tb[CTRL_ATTR_MAX + 1], *g;
    struct genlmsghdr *gh = nlmsg_data (m->h);
    struct genl_family *f;
    int left;
    if (nlmsg_datalen (m->h) < (int) GENL_HDRLEN || nla_parse (tb, CTRL_ATTR_MAX, genlmsg_attrdata (gh, 0), genlmsg_attrlen (gh, 0), NULL) < 0 ||
        !tb[CTRL_ATTR_FAMILY_ID] || !tb[CTRL_ATTR_FAMILY_NAME]) return NL_SKIP;
    if (!(f = realloc (l->all.f, (l->all.n + 1) * sizeof *f))) { l->failed = 1; return NL_STOP; }
    l->all.f = f;
    f += l->all.n++;
    memset (f, 0, sizeof *f);
    f->id = nla_get_u16 (tb[CTRL_ATTR_FAMILY_ID]);
    f->maxattr = nla_get_u32 (tb[CTRL_ATTR_MAXATTR]);
    nla_memcpy (f->name, tb[CTRL_ATTR_FAMILY_NAME], sizeof f->name - 1);
    if (l->group && tb[CTRL_ATTR_MCAST_GROUPS])
        nla_for_each_nested (g, tb[CTRL_ATTR_MCAST_GROUPS], left) {
            struct nlattr *mg[CTRL_ATTR_MCAST_GRP_MAX + 1];
            if (nla_parse_nested (mg, CTRL_ATTR_MCAST_GRP_MAX, g, NULL) == 0 && mg[CTRL_ATTR_MCAST_GRP_NAME] && mg[CTRL_ATTR_MCAST_GRP_ID] &&
                !nla_strcmp (mg[CTRL_ATTR_MCAST_GRP_NAME], l->group)) l->group_id = nla_get_u32 (mg[CTRL_ATTR_MCAST_GRP_ID]);
        }
    return NL_OK;
}

/* Ask the kernel for the family NAME, or for all of them. */
static int
ask_families (struct nl_sock *s, const char *name, struct lookup *l)
{
    struct nl_msg *m = nlmsg_alloc ();
    struct nl_cb *cb = nl_cb_alloc (NL_CB_DEFAULT);
    int done = 0, r = -NLE_NOMEM;
    if (m && cb && genlmsg_put (m, 0, 0, GENL_ID_CTRL, 0, name ? 0 : NLM_F_DUMP, CTRL_CMD_GETFAMILY, 1) &&
        (!name || nla_put_string (m, CTRL_ATTR_FAMILY_NAME, name) == 0)) {
        nl_cb_set (cb, NL_CB_VALID, NL_CB_CUSTOM, one_family, l);
        nl_cb_set (cb, NL_CB_SEQ_CHECK, NL_CB_CUSTOM, accept_any, NULL);
        nl_cb_set (cb, NL_CB_ACK, NL_CB_CUSTOM, stop, &done);
        nl_cb_set (cb, NL_CB_FINISH, NL_CB_CUSTOM, stop, &done);
        r = nl_send_auto (s, m);
        while (r >= 0 && !done && !l->failed) {
            struct pollfd p = { s->fd, POLLIN, 0 };
            if ((r = nl_recvmsgs (s, cb)) == -NLE_AGAIN) r = poll (&p, 1, 5000) > 0 ? 0 : -NLE_AGAIN;
        }
        if (l->failed) r = -NLE_NOMEM;
    }
    nl_cb_put (cb);
    nlmsg_free (m);
    return r < 0 ? r : 0;
}

int
genl_ctrl_resolve (struct nl_sock *s, const char *name)
{
    struct lookup l = { .group_id = -1 };
    int r = ask_families (s, name, &l);
    if (r == 0) r = l.all.n ? (int) l.all.f[0].id : -NLE_OBJ_NOTFOUND;
    free (l.all.f);
    return r;
}

int
genl_ctrl_resolve_grp (struct nl_sock *s, const char *name, const char *group)
{
    struct lookup l = { .group = group, .group_id = -1 };
    int r = ask_families (s, name, &l);
    free (l.all.f);
    return r < 0 ? r : l.group_id < 0 ? -NLE_OBJ_NOTFOUND : l.group_id;
}

int
genl_ctrl_alloc_cache (struct nl_sock *s, struct nl_cache **to)
{
    struct lookup l = { .group_id = -1 };
    int r = ask_families (s, NULL, &l);
    if (r == 0 && !(*to = malloc (sizeof **to))) r = -NLE_NOMEM;
    if (r < 0) { free (l.all.f); return r; }
    **to = l.all;
    return 0;
}

static struct genl_family *
copy (const struct genl_family *f)
{
    struct genl_family *c = malloc (sizeof *c);
    if (c) *c = *f;
    return c;
}
struct genl_family *genl_ctrl_search (struct nl_cache *c, int id) { for (size_t i = 0; i < c->n; i++) if ((int) c->f[i].id == id) return copy (&c->f[i]); return NULL; }
struct genl_family *genl_ctrl_search_by_name (struct nl_cache *c, const char *n) { for (size_t i = 0; i < c->n; i++) if (!strcmp (c->f[i].name, n)) return copy (&c->f[i]); return NULL; }
uint32_t genl_family_get_maxattr (struct genl_family *f) { return f->maxattr; }
unsigned int genl_family_get_id (struct genl_family *f) { return f->id; }
void genl_family_put (struct genl_family *f) { free (f); }
void nl_cache_free (struct nl_cache *c) { if (c) { free (c->f); free (c); } }
