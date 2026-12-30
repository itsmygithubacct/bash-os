/* SPDX-License-Identifier: MIT */
/* netlink-ask.h: build a netlink message, send it and read the answers. */
#ifndef BASHOS_NETLINK_ASK_H
#define BASHOS_NETLINK_ASK_H

#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/uio.h>
#include <time.h>
#include "netlink-open.h"

enum { BOS_NL_HEAD = NLA_ALIGN (sizeof (struct nlattr)), BOS_NL_ROOM = 65536 };

/* A number for the next request, to know its answers by. */
static inline unsigned
bos_nl_number (void)
{
    static unsigned last;
    if (!last) last = 0xb9e60000U ^ (unsigned) time (NULL) ^ ((unsigned) getpid () << 8);
    return ++last;
}

/* Put an attribute behind the *OFF bytes of BUF, which has ROOM. -1 if it does not fit. */
static inline int
bos_nl_put (unsigned char *buf, size_t *off, size_t room, int type, const void *data, size_t n)
{
    struct nlattr head = { .nla_len = (uint16_t) (BOS_NL_HEAD + n), .nla_type = (uint16_t) type };
    size_t whole = BOS_NL_HEAD + NLA_ALIGN (n);
    if (n > UINT16_MAX - BOS_NL_HEAD || whole > room - *off) return -1;
    memset (buf + *off, 0, whole);
    memcpy (buf + *off, &head, sizeof head);
    if (n) memcpy (buf + *off + BOS_NL_HEAD, data, n);
    *off += whole;
    return 0;
}

static inline int
bos_nl_put_text (unsigned char *buf, size_t *off, size_t room, int type, const char *s)
{
    return bos_nl_put (buf, off, room, type, s, strlen (s) + 1);
}

/* Attributes inside of one: begin it, then give its place to the end. */
static inline ssize_t
bos_nl_nest (unsigned char *buf, size_t *off, size_t room, int type)
{
    size_t at = *off;
    return bos_nl_put (buf, off, room, type | NLA_F_NESTED, NULL, 0) < 0 ? -1 : (ssize_t) at;
}

static inline void
bos_nl_nest_end (unsigned char *buf, ssize_t at, size_t off)
{
    ((struct nlattr *) (buf + at))->nla_len = (uint16_t) (off - (size_t) at);
}

static inline size_t
bos_nl_size (const struct nlattr *a)
{
    return a->nla_len < BOS_NL_HEAD ? 0 : (size_t) a->nla_len - BOS_NL_HEAD;
}

static inline void *
bos_nl_data (const struct nlattr *a)
{
    return (void *) ((const unsigned char *) a + BOS_NL_HEAD);
}

/* A number of up to 4 bytes; 0 where bytes are missing. */
static inline uint32_t
bos_nl_u32 (const struct nlattr *a)
{
    uint32_t v = 0;
    size_t n = bos_nl_size (a);
    memcpy (&v, bos_nl_data (a), n < sizeof v ? n : sizeof v);
    return v;
}

/* Its text, or "" when that has no end. */
static inline const char *
bos_nl_text (const struct nlattr *a)
{
    return memchr (bos_nl_data (a), 0, bos_nl_size (a)) ? bos_nl_data (a) : "";
}

/* Take the first attribute of the *N bytes at *AT, or NULL at the end and for a
   damaged one, which leaves *N as it is. */
static inline struct nlattr *
bos_nl_next (const void **at, size_t *n)
{
    struct nlattr *a = (struct nlattr *) *at;
    size_t step;
    if (*n < BOS_NL_HEAD || a->nla_len < BOS_NL_HEAD || a->nla_len > *n) return NULL;
    step = NLA_ALIGN ((size_t) a->nla_len);
    if (step > *n) step = *n;
    *at = (const unsigned char *) *at + step;
    *n -= step;
    return a;
}

/* The attributes of the N bytes at AT by their types up to MOST. -1 if one is damaged. */
static inline int
bos_nl_index (struct nlattr **slots, int most, const void *at, size_t n)
{
    struct nlattr *a;
    memset (slots, 0, (size_t) (most + 1) * sizeof *slots);
    while ((a = bos_nl_next (&at, &n)) != NULL)
        if ((a->nla_type & NLA_TYPE_MASK) <= most) slots[a->nla_type & NLA_TYPE_MASK] = a;
    return n < BOS_NL_HEAD ? 0 : -1;
}

enum { BOS_NL_FAILED = -1, BOS_NL_DONE = 0, BOS_NL_REFUSED = 1, BOS_NL_CHANGED = 2 };

/* Send the N bytes at REQUEST and give each answer to SEE, until it returns
   something else than 0. A dump ends with NLMSG_DONE, a request for an ACK with
   that, and any other with its one answer. BOS_NL_REFUSED is an error of the
   kernel's, in errno; BOS_NL_CHANGED a dump that something changed on the way;
   for BOS_NL_FAILED the message is out. LATE says what did not answer. */
static inline int
bos_nl_ask (int fd, const void *request, size_t n, const char *late,
            int (*see) (struct nlmsghdr *, void *), void *context)
{
    const struct nlmsghdr *sent = request;
    int dump = (sent->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP, ack = sent->nlmsg_flags & NLM_F_ACK;
    struct sockaddr_nl peer = { .nl_family = AF_NETLINK };
    struct iovec part = { (void *) request, n };
    struct msghdr message = { .msg_name = &peer, .msg_namelen = sizeof peer, .msg_iov = &part, .msg_iovlen = 1 };
    unsigned char *room;
    int result = BOS_NL_FAILED, open = 1;

    if (sendmsg (fd, &message, 0) < 0) { builtin_error ("netlink send: %s", strerror (errno)); return BOS_NL_FAILED; }
    if ((room = malloc (BOS_NL_ROOM)) == NULL) { builtin_error ("malloc"); return BOS_NL_FAILED; }
    while (open) {
        struct pollfd watch = { .fd = fd, .events = POLLIN };
        int ready = poll (&watch, 1, 2000);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) { builtin_error ("netlink recv wait: %s", strerror (errno)); break; }
        if (ready == 0) { builtin_error ("netlink recv timeout waiting for %s", late); break; }
        part = (struct iovec) { room, BOS_NL_ROOM };
        message.msg_namelen = sizeof peer;
        ssize_t got = recvmsg (fd, &message, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) { builtin_error ("netlink recv: %s", strerror (errno)); break; }
        if (got == 0) { builtin_error ("netlink: EOF on socket"); break; }
        if (peer.nl_pid) continue;              /* not the kernel */
        if (message.msg_flags & MSG_TRUNC) { errno = EMSGSIZE; result = BOS_NL_REFUSED; break; }
        for (struct nlmsghdr *h = (struct nlmsghdr *) room; open && NLMSG_OK (h, got); h = NLMSG_NEXT (h, got)) {
            int error = 0;
            if (h->nlmsg_seq != sent->nlmsg_seq) continue;
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                if (h->nlmsg_len >= NLMSG_LENGTH (sizeof error)) memcpy (&error, NLMSG_DATA (h), sizeof error);
                else if (h->nlmsg_type == NLMSG_ERROR) error = -EBADMSG;
                if (error < 0) errno = -error;
                result = error < 0 ? BOS_NL_REFUSED : h->nlmsg_flags & NLM_F_DUMP_INTR ? BOS_NL_CHANGED : BOS_NL_DONE;
                open = 0;
            } else if ((see && see (h, context) != 0) || (!ack && !dump && !(h->nlmsg_flags & NLM_F_MULTI))) {
                result = BOS_NL_DONE;
                open = 0;
            }
        }
    }
    free (room);
    return result;
}
#endif
