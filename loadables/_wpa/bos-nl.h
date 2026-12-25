/* SPDX-License-Identifier: MIT */
/* bos-nl: netlink sockets, messages and attributes under the names that
   wpa_supplicant calls. Written from the kernel's public headers and those
   calls; not derived from another netlink library. */
#ifndef BOS_NL_H
#define BOS_NL_H
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>

struct nl_sock;
struct nl_msg;
struct nl_cb;
struct nl_cache;
struct genl_family;

/* What a callback answers */
enum nl_cb_action { NL_OK, NL_SKIP, NL_STOP };
enum nl_cb_kind { NL_CB_DEFAULT, NL_CB_VERBOSE, NL_CB_DEBUG, NL_CB_CUSTOM };
enum nl_cb_type {
    NL_CB_VALID, NL_CB_FINISH, NL_CB_OVERRUN, NL_CB_SKIPPED, NL_CB_ACK, NL_CB_MSG_IN,
    NL_CB_MSG_OUT, NL_CB_INVALID, NL_CB_SEQ_CHECK, NL_CB_SEND_ACK, NL_CB_DUMP_INTR, BOS_NL_CB_TYPES
};
typedef int (*nl_recvmsg_msg_cb_t) (struct nl_msg *, void *);
typedef int (*nl_recvmsg_err_cb_t) (struct sockaddr_nl *, struct nlmsgerr *, void *);

/* Errors are returned as negative numbers of these. */
enum {
    NLE_SUCCESS, NLE_FAILURE, NLE_INTR, NLE_BAD_SOCK, NLE_AGAIN, NLE_NOMEM, NLE_EXIST, NLE_INVAL,
    NLE_RANGE, NLE_MSGSIZE, NLE_OPNOTSUPP, NLE_AF_NOSUPPORT, NLE_OBJ_NOTFOUND, NLE_NOATTR,
    NLE_MISSING_ATTR, NLE_AF_MISMATCH, NLE_SEQ_MISMATCH, NLE_MSG_OVERFLOW, NLE_MSG_TRUNC,
    NLE_PERM = 28, NLE_BUSY = 25, NLE_NODEV = 31, NLE_DUMP_INTR = 33
};

enum { NLA_UNSPEC, NLA_U8, NLA_U16, NLA_U32, NLA_U64, NLA_STRING, NLA_FLAG, NLA_MSECS, NLA_NESTED,
       NLA_NESTED_COMPAT, NLA_NUL_STRING, NLA_BINARY, NLA_S8, NLA_S16, NLA_S32, NLA_S64 };
struct nla_policy { uint16_t type, minlen, maxlen; };

#define NL_AUTO_PORT 0
#define NL_AUTO_PID 0
#define NL_AUTO_SEQ 0

struct nl_cb *nl_cb_alloc (enum nl_cb_kind);
struct nl_cb *nl_cb_clone (struct nl_cb *);
struct nl_cb *nl_cb_get (struct nl_cb *);
void nl_cb_put (struct nl_cb *);
int nl_cb_set (struct nl_cb *, enum nl_cb_type, enum nl_cb_kind, nl_recvmsg_msg_cb_t, void *);
int nl_cb_err (struct nl_cb *, enum nl_cb_kind, nl_recvmsg_err_cb_t, void *);

struct nl_sock *nl_socket_alloc (void);
struct nl_sock *nl_socket_alloc_cb (struct nl_cb *);
void nl_socket_free (struct nl_sock *);
struct nl_cb *nl_socket_get_cb (const struct nl_sock *);
void nl_socket_set_cb (struct nl_sock *, struct nl_cb *);
int nl_socket_get_fd (const struct nl_sock *);
int nl_socket_set_nonblocking (const struct nl_sock *);
int nl_socket_set_buffer_size (struct nl_sock *, int, int);
int nl_socket_add_membership (struct nl_sock *, int);
int nl_socket_drop_membership (struct nl_sock *, int);
uint32_t nl_socket_get_local_port (const struct nl_sock *);
int nl_connect (struct nl_sock *, int);
void nl_close (struct nl_sock *);
int genl_connect (struct nl_sock *);
int nl_send_auto_complete (struct nl_sock *, struct nl_msg *);
int nl_send_auto (struct nl_sock *, struct nl_msg *);
int nl_recvmsgs (struct nl_sock *, struct nl_cb *);
int nl_recvmsgs_default (struct nl_sock *);
int nl_wait_for_ack (struct nl_sock *);
const char *nl_geterror (int);

struct nl_msg *nlmsg_alloc (void);
struct nl_msg *nlmsg_alloc_size (size_t);
struct nl_msg *nlmsg_alloc_simple (int, int);
void nlmsg_get (struct nl_msg *);
void nlmsg_free (struct nl_msg *);
struct nlmsghdr *nlmsg_hdr (struct nl_msg *);
void *nlmsg_data (const struct nlmsghdr *);
int nlmsg_datalen (const struct nlmsghdr *);
int nlmsg_total_size (int);
int nlmsg_append (struct nl_msg *, const void *, size_t, int);
struct nlattr *nlmsg_find_attr (struct nlmsghdr *, int, int);
int nlmsg_parse (struct nlmsghdr *, int, struct nlattr **, int, const struct nla_policy *);

void *genlmsg_put (struct nl_msg *, uint32_t, uint32_t, int, int, int, uint8_t, uint8_t);
struct nlattr *genlmsg_attrdata (const struct genlmsghdr *, int);
int genlmsg_attrlen (const struct genlmsghdr *, int);
int genl_ctrl_resolve (struct nl_sock *, const char *);
int genl_ctrl_resolve_grp (struct nl_sock *, const char *, const char *);
int genl_ctrl_alloc_cache (struct nl_sock *, struct nl_cache **);
struct genl_family *genl_ctrl_search (struct nl_cache *, int);
struct genl_family *genl_ctrl_search_by_name (struct nl_cache *, const char *);
uint32_t genl_family_get_maxattr (struct genl_family *);
unsigned int genl_family_get_id (struct genl_family *);
void genl_family_put (struct genl_family *);
void nl_cache_free (struct nl_cache *);

int nla_type (const struct nlattr *);
void *nla_data (const struct nlattr *);
int nla_len (const struct nlattr *);
int nla_ok (const struct nlattr *, int);
struct nlattr *nla_next (const struct nlattr *, int *);
int nla_attr_size (int);
int nla_total_size (int);
int nla_parse (struct nlattr **, int, struct nlattr *, int, const struct nla_policy *);
int nla_parse_nested (struct nlattr **, int, struct nlattr *, const struct nla_policy *);
struct nlattr *nla_find (const struct nlattr *, int, int);
struct nlattr *nla_reserve (struct nl_msg *, int, int);
int nla_put (struct nl_msg *, int, int, const void *);
int nla_put_nested (struct nl_msg *, int, const struct nl_msg *);
struct nlattr *nla_nest_start (struct nl_msg *, int);
int nla_nest_end (struct nl_msg *, struct nlattr *);
void nla_nest_cancel (struct nl_msg *, const struct nlattr *);
char *nla_get_string (const struct nlattr *);
int nla_get_flag (const struct nlattr *);
int nla_put_flag (struct nl_msg *, int);
int nla_put_string (struct nl_msg *, int, const char *);
int nla_memcpy (void *, const struct nlattr *, int);
int nla_strcmp (const struct nlattr *, const char *);

#define BOS_NLA_NUMBER(name, type) \
    static inline type nla_get_##name (const struct nlattr *a) \
    { type v = 0; if (a && nla_len (a) >= (int) sizeof v) memcpy (&v, nla_data (a), sizeof v); return v; } \
    static inline int nla_put_##name (struct nl_msg *m, int t, type v) { return nla_put (m, t, sizeof v, &v); }
BOS_NLA_NUMBER (u8, uint8_t)
BOS_NLA_NUMBER (u16, uint16_t)
BOS_NLA_NUMBER (u32, uint32_t)
BOS_NLA_NUMBER (u64, uint64_t)
BOS_NLA_NUMBER (s8, int8_t)
BOS_NLA_NUMBER (s16, int16_t)
BOS_NLA_NUMBER (s32, int32_t)
BOS_NLA_NUMBER (s64, int64_t)

#define nla_for_each_attr(pos, head, len, rem) \
    for (rem = len, pos = head; nla_ok (pos, rem); pos = nla_next (pos, &(rem)))
#define nla_for_each_nested(pos, nla, rem) nla_for_each_attr (pos, (struct nlattr *) nla_data (nla), nla_len (nla), rem)

/* These leave through a label of the caller. */
#define NLA_PUT(msg, type, len, data) do { if (nla_put (msg, type, len, data) < 0) goto nla_put_failure; } while (0)
#define NLA_PUT_U8(msg, type, v) do { if (nla_put_u8 (msg, type, v) < 0) goto nla_put_failure; } while (0)
#define NLA_PUT_U16(msg, type, v) do { if (nla_put_u16 (msg, type, v) < 0) goto nla_put_failure; } while (0)
#define NLA_PUT_U32(msg, type, v) do { if (nla_put_u32 (msg, type, v) < 0) goto nla_put_failure; } while (0)
#define NLA_PUT_U64(msg, type, v) do { if (nla_put_u64 (msg, type, v) < 0) goto nla_put_failure; } while (0)
#define NLA_PUT_S32(msg, type, v) do { if (nla_put_s32 (msg, type, v) < 0) goto nla_put_failure; } while (0)
#define NLA_PUT_STRING(msg, type, v) do { if (nla_put_string (msg, type, v) < 0) goto nla_put_failure; } while (0)
#define NLA_PUT_FLAG(msg, type) do { if (nla_put_flag (msg, type) < 0) goto nla_put_failure; } while (0)
#endif
