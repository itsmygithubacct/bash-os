/* SPDX-License-Identifier: MIT */
/* WireGuard control plane via Linux generic netlink. */
#include <config.h>
#include <netdb.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <time.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <linux/netlink.h>
#include <linux/genetlink.h>

#include "loadables.h"
#include "_mbedtls_base64.h"
#include "_mbedtls_x25519.h"

/* ------------------------------------------------------------------- *
 * WireGuard genetlink protocol (uapi/linux/wireguard.h, kernel >= 5.6) *
 * Mirror the kernel header verbatim so we are not coupled to whether   *
 * the build host's headers include it.                                 *
 * ------------------------------------------------------------------- */
#define BW_GENL_NAME    "wireguard"
#define BW_GENL_VERSION 1
#define BW_KEY_LEN      32

enum bw_cmd {
    BW_CMD_GET_DEVICE = 0,
    BW_CMD_SET_DEVICE = 1,
};

enum bw_device_attr {
    BW_DEV_A_UNSPEC = 0,
    BW_DEV_A_IFINDEX,
    BW_DEV_A_IFNAME,
    BW_DEV_A_PRIVATE_KEY,
    BW_DEV_A_PUBLIC_KEY,
    BW_DEV_A_FLAGS,
    BW_DEV_A_LISTEN_PORT,
    BW_DEV_A_FWMARK,
    BW_DEV_A_PEERS,
};

enum bw_peer_attr {
    BW_PEER_A_UNSPEC = 0,
    BW_PEER_A_PUBLIC_KEY,
    BW_PEER_A_PRESHARED_KEY,
    BW_PEER_A_FLAGS,
    BW_PEER_A_ENDPOINT,
    BW_PEER_A_PERSISTENT_KEEPALIVE_INTERVAL,
    BW_PEER_A_LAST_HANDSHAKE_TIME,
    BW_PEER_A_RX_BYTES,
    BW_PEER_A_TX_BYTES,
    BW_PEER_A_ALLOWEDIPS,
    BW_PEER_A_PROTOCOL_VERSION,
};

enum bw_allowedip_attr {
    BW_AIP_A_UNSPEC = 0,
    BW_AIP_A_FAMILY,
    BW_AIP_A_IPADDR,
    BW_AIP_A_CIDR_MASK,
};

#define BW_DEVICE_F_REPLACE_PEERS       (1U << 0)
#define BW_PEER_F_REMOVE_ME              (1U << 0)
#define BW_PEER_F_REPLACE_ALLOWEDIPS     (1U << 1)
#define BW_PEER_F_UPDATE_ONLY            (1U << 2)

#define BW_BUFSZ 65536
#define BW_SEQ_BASE 0xb947e500U

#ifndef NLA_ALIGNTO
#define NLA_ALIGNTO     4
#endif
#define BW_NLA_ALIGN(x) (((x) + NLA_ALIGNTO - 1) & ~(NLA_ALIGNTO - 1))
#define BW_NLA_HDRLEN   BW_NLA_ALIGN(sizeof(struct nlattr))


#include "run-apart.h"
#define BW_NETLINK_RECV_TIMEOUT_SEC 2
#define EQ(a,b) (!strcmp ((a), (b)))
#define IS(a,b) (!strcasecmp ((a), (b)))

static int
bw_random_bytes (unsigned char *buf, size_t n)
{
    int fd = open ("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) { builtin_error ("/dev/urandom: %s", strerror (errno)); return -1; }
    size_t left = n;
    unsigned char *p = buf;
    while (left > 0) {
        ssize_t r = read (fd, p, left);
        if (r < 0) { if (errno == EINTR) continue;
                     close (fd); builtin_error ("read: %s", strerror (errno));
                     return -1; }
        if (r == 0) { close (fd); builtin_error ("/dev/urandom: short"); return -1; }
        p += r; left -= (size_t) r;
    }
    close (fd);
    return 0;
}

/* Encode 32-byte raw key into a 45-char NUL-terminated std-base64
   string (44 chars + trailing `=`).  Caller owns the buffer. */
static int
bw_key_to_base64 (const unsigned char key[BW_KEY_LEN], char out[45])
{
    size_t b64_len = 0;
    int rc = mbedtls_base64_encode ((unsigned char *) out, 45, &b64_len,
                                    key, BW_KEY_LEN);
    if (rc != 0 || b64_len != 44) return -1;
    out[44] = 0;
    return 0;
}

/* Keep the historical dry-run usage status for wire-format tests. */
static int bw_dry_run_enabled (void);

static int
usage (const char *cmd)
{
    const char *tail = "";
    if (EQ (cmd, "show"))
        tail = " { <interface> | all | interfaces } [public-key | private-key | listen-port | fwmark | peers | preshared-keys | endpoints | allowed-ips | latest-handshakes | transfer | persistent-keepalive | dump]";
    else if (EQ (cmd, "set"))
        tail = " <interface> [listen-port <port>] [fwmark <mark>] [private-key <file path>] [peer <base64 public key> [remove] [preshared-key <file path>] [endpoint <ip>:<port>] [persistent-keepalive <interval seconds>] [allowed-ips <ip1>/<cidr1>[,<ip2>/<cidr2>]...] ]...";
    else if (EQ (cmd, "showconf")) tail = " <interface>";
    else if (strstr (cmd, "conf")) tail = " <interface> <configuration filename>";
    fprintf (stderr, "Usage: wg %s%s\n", cmd, tail);
    return 1;
}

static int
decode (const char *s, unsigned char *key)
{
    size_t n;
    char check[45];
    return strlen (s) == 44 && !mbedtls_base64_decode (key, 32, &n,
           (const unsigned char *) s, 44) && n == 32 &&
           !bw_key_to_base64 (key, check) && EQ (check, s);
}

static int
key_value (const char *s, unsigned char *key)
{
    if (decode (s, key)) return 1;
    fprintf (stderr, "Key is not the correct length or format: `%s'\n", s);
    return 0;
}

static int
read_key (FILE *fp, unsigned char *key, int pub)
{
    char s[45] = {0};
    size_t n = fread (s, 1, 44, fp);
    if (!pub && !n && feof (fp)) { memset (key, 0, 32); return 1; }
    if (n != 44) {
        if (pub) fputs ("wg: Key is not the correct length or format\n", stderr);
        else fputs ("Invalid length key in key file\n", stderr);
        return 0;
    }
    int c;
    while ((c = getc (fp)) != EOF)
        if (!isspace (c)) {
            if (pub) fputs ("wg: Trailing characters found after key\n", stderr);
            else fprintf (stderr, "Found trailing character in key file: `%c'\n", c);
            return 0;
        }
    if (!pub) return !ferror (fp) && key_value (s, key);
    if (!decode (s, key)) {
        fputs ("wg: Key is not the correct length or format\n", stderr);
        return 0;
    }
    return !ferror (fp);
}

static int
keys (const char *cmd)
{
    unsigned char key[32], secret[32];
    char out[45];
    if (EQ (cmd, "pubkey")) {
        if (!read_key (stdin, secret, 1)) return bw_dry_run_enabled () ? 2 : 1;
        if (mbedtls_x25519_base (key, secret)) return 1;
    } else {
        struct stat st;
        if (!fstat (1, &st) && S_ISREG (st.st_mode) && (st.st_mode & 0007))
            fputs ("Warning: writing to world accessible file.\nConsider setting the umask to 077 and trying again.\n", stderr);
        if (bw_random_bytes (key, sizeof key)) return 1;
        if (EQ (cmd, "genkey")) {
            key[0] &= 248;
            key[31] = (key[31] & 127) | 64;
        }
    }
    return bw_key_to_base64 (key, out) || puts (out) < 0;
}

static int
bw_nla_put (unsigned char *buf, size_t *off, size_t cap,
            int type, const void *data, int alen)
{
    size_t need = BW_NLA_HDRLEN + BW_NLA_ALIGN ((size_t) alen);
    if (*off + need > cap) return -1;
    struct nlattr *nla = (struct nlattr *) (buf + *off);
    nla->nla_len = (unsigned short) (BW_NLA_HDRLEN + (size_t) alen);
    nla->nla_type = (unsigned short) type;
    if (alen > 0 && data) memcpy (buf + *off + BW_NLA_HDRLEN, data, (size_t) alen);
    /* zero-pad tail to NLA alignment */
    size_t pad = BW_NLA_ALIGN ((size_t) alen) - (size_t) alen;
    if (pad)
        memset (buf + *off + BW_NLA_HDRLEN + alen, 0, pad);
    *off += need;
    return 0;
}

static int
bw_nla_put_u16 (unsigned char *buf, size_t *off, size_t cap, int type, uint16_t v)
{
    return bw_nla_put (buf, off, cap, type, &v, sizeof v);
}

static int
bw_nla_put_u32 (unsigned char *buf, size_t *off, size_t cap, int type, uint32_t v)
{
    return bw_nla_put (buf, off, cap, type, &v, sizeof v);
}

static int
bw_nla_put_u8 (unsigned char *buf, size_t *off, size_t cap, int type, uint8_t v)
{
    return bw_nla_put (buf, off, cap, type, &v, sizeof v);
}

static int
bw_nla_put_str (unsigned char *buf, size_t *off, size_t cap, int type, const char *s)
{
    return bw_nla_put (buf, off, cap, type, s, (int) strlen (s) + 1);
}

/* Start a nested attribute.  Returns the offset of the outer nlattr
   header; caller must fill nla_len later via bw_nla_nest_end.  */
static ssize_t
bw_nla_nest_start (unsigned char *buf, size_t *off, size_t cap, int type)
{
    if (*off + BW_NLA_HDRLEN > cap) return -1;
    size_t at = *off;
    struct nlattr *nla = (struct nlattr *) (buf + at);
    nla->nla_len = 0;
    nla->nla_type = (unsigned short) (type | NLA_F_NESTED);
    *off += BW_NLA_HDRLEN;
    return (ssize_t) at;
}

static void
bw_nla_nest_end (unsigned char *buf, size_t at, size_t end_off)
{
    struct nlattr *nla = (struct nlattr *) (buf + at);
    nla->nla_len = (unsigned short) (end_off - at);
}

/* ------------------------------------------------------------------- *
 * netlink transport                                                     *
 * ------------------------------------------------------------------- */

static int
bw_open (int protocol)
{
    int fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    if (fd < 0) {
        builtin_error ("netlink socket: %s", strerror (errno));
        return -1;
    }
    struct sockaddr_nl sa;
    memset (&sa, 0, sizeof sa);
    sa.nl_family = AF_NETLINK;
    if (bind (fd, (struct sockaddr *) &sa, sizeof sa) < 0) {
        builtin_error ("netlink bind: %s", strerror (errno));
        close (fd);
        return -1;
    }
    return fd;
}

static unsigned
bw_seq (void)
{
    static unsigned s = 0;
    if (s == 0) s = BW_SEQ_BASE ^ (unsigned) time (NULL) ^ ((unsigned) getpid () << 8);
    return ++s;
}

/* Hex-dump raw bytes to stdout for BASHWG_DRY=1 mode. */
static void
bw_hexdump (const unsigned char *buf, size_t n)
{
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        putchar (d[(buf[i] >> 4) & 0xf]);
        putchar (d[buf[i] & 0xf]);
        if ((i & 15) == 15) putchar ('\n');
        else if ((i & 1) == 1) putchar (' ');
    }
    if (n & 15) putchar ('\n');
}

static int
bw_dry_run_enabled (void)
{
    const char *e = getenv ("BASHWG_DRY");
    return e && *e && strcmp (e, "0") != 0;
}

/* Send a request and consume its replies.  Dumps end at NLMSG_DONE,
   ACK requests at NLMSG_ERROR, and ordinary non-multipart requests
   without an ACK end at their single payload reply.  */
typedef int (*bw_cb_t) (struct nlmsghdr *, void *);

static int
bw_talk (int fd, unsigned char *buf, size_t buf_len, bw_cb_t cb, void *ctx)
{
    struct sockaddr_nl kaddr;
    memset (&kaddr, 0, sizeof kaddr);
    kaddr.nl_family = AF_NETLINK;
    struct iovec iov = { buf, buf_len };
    struct msghdr msg;
    memset (&msg, 0, sizeof msg);
    msg.msg_name = &kaddr;
    msg.msg_namelen = sizeof kaddr;
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    if (sendmsg (fd, &msg, 0) < 0) {
        builtin_error ("netlink send: %s", strerror (errno));
        return -1;
    }

    struct nlmsghdr *request = (struct nlmsghdr *) buf;
    unsigned wanted_seq = request->nlmsg_seq;
    int wait_for_ack = (request->nlmsg_flags & NLM_F_ACK) != 0;
    int is_dump = (request->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP;
    unsigned char *rbuf = malloc (BW_BUFSZ);
    if (!rbuf) { builtin_error ("malloc"); return -1; }

    int rc = 0, done = 0;
    while (!done) {
        struct pollfd watch = { fd, POLLIN, 0 };
        int ready = poll (&watch, 1, BW_NETLINK_RECV_TIMEOUT_SEC * 1000);
        if (ready < 0) {
            if (errno == EINTR) continue;
            builtin_error ("netlink recv wait: %s", strerror (errno));
            rc = -1; break;
        }
        if (ready == 0) {
            builtin_error ("netlink recv timeout waiting for WireGuard generic netlink family (kernel WireGuard module unavailable?)");
            rc = -1; break;
        }
        iov.iov_base = rbuf; iov.iov_len = BW_BUFSZ;
        ssize_t s = recvmsg (fd, &msg, 0);
        if (s < 0) {
            if (errno == EINTR) continue;
            builtin_error ("netlink recv: %s", strerror (errno));
            rc = -1; break;
        }
        if (kaddr.nl_pid) continue;
        if (msg.msg_flags & MSG_TRUNC) { errno = EMSGSIZE; rc = -1; break; }
        if (s == 0) { builtin_error ("netlink: EOF on socket"); rc = -1; break; }
        struct nlmsghdr *h = (struct nlmsghdr *) rbuf;
        while (NLMSG_OK (h, (size_t) s)) {
            if (h->nlmsg_seq != wanted_seq) { h = NLMSG_NEXT (h, s); continue; }
            if (h->nlmsg_type == NLMSG_DONE) {
                int error = 0;
                if (h->nlmsg_len >= NLMSG_LENGTH (sizeof error))
                    memcpy (&error, NLMSG_DATA (h), sizeof error);
                if (error < 0 || (h->nlmsg_flags & NLM_F_DUMP_INTR)) {
                    errno = error < 0 ? -error : EINTR;
                    rc = -1;
                }
                done = 1;
                break;
            }
            if (h->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *err = (struct nlmsgerr *) NLMSG_DATA (h);
                if (err->error == 0) { done = 1; break; } /* ACK */
                errno = -err->error;
                rc = -1; done = 1; break;
            }
            if (cb && cb (h, ctx) != 0) { done = 1; break; }
            if (!wait_for_ack && !is_dump && !(h->nlmsg_flags & NLM_F_MULTI)) {
                done = 1; break;
            }
            h = NLMSG_NEXT (h, s);
        }
    }
    free (rbuf);
    return rc;
}

/* ------------------------------------------------------------------- *
 * genetlink family resolution                                           *
 * ------------------------------------------------------------------- */

struct bw_family_lookup { int found; uint16_t fid; };

static int
bw_family_cb (struct nlmsghdr *h, void *ctx)
{
    struct bw_family_lookup *r = (struct bw_family_lookup *) ctx;
    struct genlmsghdr *gh = (struct genlmsghdr *) NLMSG_DATA (h);
    size_t rem = h->nlmsg_len - NLMSG_LENGTH (sizeof *gh);
    struct nlattr *a = (struct nlattr *) ((unsigned char *) gh + sizeof *gh);
    while (rem >= BW_NLA_HDRLEN) {
        if (a->nla_len < BW_NLA_HDRLEN || a->nla_len > rem) break;
        if ((a->nla_type & ~NLA_F_NESTED) == CTRL_ATTR_FAMILY_ID
            && a->nla_len >= BW_NLA_HDRLEN + 2) {
            memcpy (&r->fid, (unsigned char *) a + BW_NLA_HDRLEN, 2);
            r->found = 1;
        }
        size_t step = BW_NLA_ALIGN ((size_t) a->nla_len);
        if (step == 0 || step > rem) break;
        rem -= step;
        a = (struct nlattr *) ((unsigned char *) a + step);
    }
    return 0;
}

static int
bw_resolve_family (int fd, uint16_t *out_fid)
{
    unsigned char buf[256];
    memset (buf, 0, sizeof buf);
    struct nlmsghdr *nh = (struct nlmsghdr *) buf;
    nh->nlmsg_type  = GENL_ID_CTRL;
    nh->nlmsg_flags = NLM_F_REQUEST;
    nh->nlmsg_seq   = bw_seq ();
    nh->nlmsg_pid   = 0;
    struct genlmsghdr *gh = (struct genlmsghdr *) NLMSG_DATA (nh);
    gh->cmd = CTRL_CMD_GETFAMILY;
    gh->version = 1;
    size_t off = NLMSG_LENGTH (sizeof *gh);
    if (bw_nla_put_str (buf, &off, sizeof buf, CTRL_ATTR_FAMILY_NAME, BW_GENL_NAME) < 0) {
        builtin_error ("genetlink: build CTRL_CMD_GETFAMILY failed"); return -1;
    }
    nh->nlmsg_len = off;
    struct bw_family_lookup r = { 0, 0 };
    if (bw_talk (fd, buf, off, bw_family_cb, &r) < 0) return -1;
    if (!r.found) {
        builtin_error ("wg: kernel WireGuard module not available "
                       "(CTRL_CMD_GETFAMILY returned no family ID for \"%s\")", BW_GENL_NAME);
        return -1;
    }
    *out_fid = r.fid;
    return 0;
}

static void
bw_index_attrs (const unsigned char *buf, size_t len,
                struct nlattr **slots, int max)
{
    memset (slots, 0, sizeof (struct nlattr *) * (size_t) (max + 1));
    const unsigned char *p = buf;
    size_t rem = len;
    while (rem >= BW_NLA_HDRLEN) {
        struct nlattr *a = (struct nlattr *) p;
        if (a->nla_len < BW_NLA_HDRLEN || a->nla_len > rem) break;
        int t = a->nla_type & ~NLA_F_NESTED;
        if (t >= 0 && t <= max) slots[t] = a;
        size_t step = BW_NLA_ALIGN ((size_t) a->nla_len);
        if (step == 0 || step > rem) break;
        rem -= step; p += step;
    }
}

struct bw_aip {
    int family;        /* AF_INET / AF_INET6 */
    unsigned char ip[16];
    unsigned char mask;
};

struct bw_peer_spec {
    int has_pubkey;       unsigned char pubkey[BW_KEY_LEN];
    int has_psk;          unsigned char psk[BW_KEY_LEN];
    int has_endpoint;     struct sockaddr_storage ep; socklen_t ep_len;
    int has_keepalive;    unsigned short keepalive;
    int replace_aips;
    int remove_me;
    struct bw_aip *aips;
    int n_aips;
    unsigned long long rx, tx;
    long long handshake, nsec;
};

struct bw_dev_spec {
    const char *iface;
    int has_priv;        unsigned char priv[BW_KEY_LEN];
    int has_port;        unsigned short port;
    int has_fwmark;      unsigned int fwmark;
    int replace_peers;
    struct bw_peer_spec *peers;
    int n_peers;
    unsigned char public_key[32];
};

/* Parse "10.0.0.0/24" or "fd00::/8" or bare host into one bw_aip. */
static int
bw_parse_aip (const char *s, struct bw_aip *out)
{
    char tmp[80];
    if (strlen (s) >= sizeof tmp) return -1;
    strcpy (tmp, s);
    char *slash = strchr (tmp, '/');
    unsigned int p = 0;
    if (slash) {
        *slash = 0;
        const unsigned char *digit = (const unsigned char *) slash + 1;
        if (!*digit) return -1;
        /* A prefix is an unsigned decimal width, not an atoi-style
           partial number.  Bound each step before accepting the family. */
        for (; *digit; digit++) {
            if (*digit < '0' || *digit > '9') return -1;
            p = p * 10 + (*digit - '0');
            if (p > 128) return -1;
        }
    }
    struct in_addr a4; struct in6_addr a6;
    if (inet_pton (AF_INET, tmp, &a4) == 1) {
        if (slash && p > 32) return -1;
        memcpy (out->ip, &a4, 4);
        out->family = AF_INET;
        out->mask = (unsigned char) (slash ? p : 32);
        return 0;
    }
    if (inet_pton (AF_INET6, tmp, &a6) == 1) {
        memcpy (out->ip, &a6, 16);
        out->family = AF_INET6;
        out->mask = (unsigned char) (slash ? p : 128);
        return 0;
    }
    return -1;
}

/* Build a complete WG_CMD_SET_DEVICE message into @buf.  Returns
   bytes-written, or -1 on overflow.  */
static ssize_t
bw_build_set (unsigned char *buf, size_t cap, uint16_t fid, const struct bw_dev_spec *d)
{
    memset (buf, 0, cap);
    struct nlmsghdr *nh = (struct nlmsghdr *) buf;
    nh->nlmsg_type = fid;
    nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nh->nlmsg_seq = bw_seq ();
    nh->nlmsg_pid = 0;
    struct genlmsghdr *gh = (struct genlmsghdr *) NLMSG_DATA (nh);
    gh->cmd = BW_CMD_SET_DEVICE;
    gh->version = BW_GENL_VERSION;
    size_t off = NLMSG_LENGTH (sizeof *gh);

    if (bw_nla_put_str (buf, &off, cap, BW_DEV_A_IFNAME, d->iface) < 0) return -1;
    if (d->replace_peers)
        if (bw_nla_put_u32 (buf, &off, cap, BW_DEV_A_FLAGS, BW_DEVICE_F_REPLACE_PEERS) < 0) return -1;
    if (d->has_priv)
        if (bw_nla_put (buf, &off, cap, BW_DEV_A_PRIVATE_KEY, d->priv, BW_KEY_LEN) < 0) return -1;
    if (d->has_port)
        if (bw_nla_put_u16 (buf, &off, cap, BW_DEV_A_LISTEN_PORT, d->port) < 0) return -1;
    if (d->has_fwmark)
        if (bw_nla_put_u32 (buf, &off, cap, BW_DEV_A_FWMARK, d->fwmark) < 0) return -1;

    if (d->n_peers > 0) {
        ssize_t peers_at = bw_nla_nest_start (buf, &off, cap, BW_DEV_A_PEERS);
        if (peers_at < 0) return -1;
        for (int i = 0; i < d->n_peers; i++) {
            const struct bw_peer_spec *p = &d->peers[i];
            ssize_t peer_at = bw_nla_nest_start (buf, &off, cap, 0);
            if (peer_at < 0) return -1;
            if (p->has_pubkey) {
                if (bw_nla_put (buf, &off, cap, BW_PEER_A_PUBLIC_KEY, p->pubkey, BW_KEY_LEN) < 0) return -1;
            }
            uint32_t pf = 0;
            if (p->remove_me)     pf |= BW_PEER_F_REMOVE_ME;
            if (p->replace_aips)  pf |= BW_PEER_F_REPLACE_ALLOWEDIPS;
            if (pf) if (bw_nla_put_u32 (buf, &off, cap, BW_PEER_A_FLAGS, pf) < 0) return -1;
            if (p->has_psk)
                if (bw_nla_put (buf, &off, cap, BW_PEER_A_PRESHARED_KEY, p->psk, BW_KEY_LEN) < 0) return -1;
            if (p->has_endpoint)
                if (bw_nla_put (buf, &off, cap, BW_PEER_A_ENDPOINT, &p->ep, (int) p->ep_len) < 0) return -1;
            if (p->has_keepalive)
                if (bw_nla_put_u16 (buf, &off, cap, BW_PEER_A_PERSISTENT_KEEPALIVE_INTERVAL, p->keepalive) < 0) return -1;
            if (p->n_aips > 0) {
                ssize_t aips_at = bw_nla_nest_start (buf, &off, cap, BW_PEER_A_ALLOWEDIPS);
                if (aips_at < 0) return -1;
                for (int j = 0; j < p->n_aips; j++) {
                    ssize_t aip_at = bw_nla_nest_start (buf, &off, cap, 0);
                    if (aip_at < 0) return -1;
                    uint16_t fam = (uint16_t) p->aips[j].family;
                    if (bw_nla_put_u16 (buf, &off, cap, BW_AIP_A_FAMILY, fam) < 0) return -1;
                    int iplen = (p->aips[j].family == AF_INET) ? 4 : 16;
                    if (bw_nla_put (buf, &off, cap, BW_AIP_A_IPADDR, p->aips[j].ip, iplen) < 0) return -1;
                    if (bw_nla_put_u8 (buf, &off, cap, BW_AIP_A_CIDR_MASK, p->aips[j].mask) < 0) return -1;
                    bw_nla_nest_end (buf, (size_t) aip_at, off);
                }
                bw_nla_nest_end (buf, (size_t) aips_at, off);
            }
            bw_nla_nest_end (buf, (size_t) peer_at, off);
        }
        bw_nla_nest_end (buf, (size_t) peers_at, off);
    }
    nh->nlmsg_len = off;
    return (ssize_t) off;
}

/* Arrays grow geometrically. A command runs in its own process, so even
   deeply nested parse failures can discard the entire partial snapshot. */
static void *
append_item (void **array, int *n, size_t width)
{
    if (*n >= 1048576) { fputs ("Configuration too large\n", stderr); _exit (1); }
    if (!*n || !(*n & (*n - 1))) {
        void *p = realloc (*array, (*n ? 2 * *n : 1) * width);
        if (!p) { perror ("realloc"); _exit (1); }
        *array = p;
    }
    return memset ((char *) *array + width * (*n)++, 0, width);
}
#define APPEND(d,field) append_item ((void **) &(d)->field, &(d)->n_##field, sizeof *(d)->field)
#define DATA(a) ((unsigned char *)(a) + BW_NLA_HDRLEN)
#define LEN(a) ((a)->nla_len - BW_NLA_HDRLEN)

static int
extract (struct nlattr *a, void *dest, size_t size)
{
    if (!a || LEN (a) < size) return 0;
    memcpy (dest, DATA (a), size);
    return 1;
}
#define GET(a,x) extract ((a), &(x), sizeof (x))

static int
snapshot (struct nlmsghdr *h, void *arg)
{
    struct bw_dev_spec *d = arg;
    struct nlattr *dev[BW_DEV_A_PEERS+1];
    if (h->nlmsg_len < NLMSG_LENGTH (GENL_HDRLEN)) return 0;
    bw_index_attrs ((unsigned char *) NLMSG_DATA (h) + GENL_HDRLEN,
                    NLMSG_PAYLOAD (h, GENL_HDRLEN), dev, BW_DEV_A_PEERS);
    GET (dev[BW_DEV_A_PRIVATE_KEY], d->priv);
    GET (dev[BW_DEV_A_PUBLIC_KEY], d->public_key);
    GET (dev[BW_DEV_A_LISTEN_PORT], d->port);
    GET (dev[BW_DEV_A_FWMARK], d->fwmark);
    struct nlattr *outer = dev[BW_DEV_A_PEERS];
    if (!outer) return 0;
    int rem = LEN (outer);
    for (struct rtattr *r = (void *) DATA (outer); RTA_OK (r, rem); r = RTA_NEXT (r, rem)) {
        struct nlattr *a[BW_PEER_A_PROTOCOL_VERSION+1];
        bw_index_attrs (RTA_DATA (r), RTA_PAYLOAD (r), a, BW_PEER_A_PROTOCOL_VERSION);
        unsigned char key[32];
        if (!GET (a[BW_PEER_A_PUBLIC_KEY], key)) continue;
        /* A large AllowedIPs list continues under the same key. */
        struct bw_peer_spec *p = d->n_peers ? d->peers + d->n_peers - 1 : NULL;
        if (!p || memcmp (key, p->pubkey, 32)) p = APPEND (d, peers);
        memcpy (p->pubkey, key, 32);
        GET (a[BW_PEER_A_PRESHARED_KEY], p->psk);
        GET (a[BW_PEER_A_PERSISTENT_KEEPALIVE_INTERVAL], p->keepalive);
        GET (a[BW_PEER_A_RX_BYTES], p->rx);
        GET (a[BW_PEER_A_TX_BYTES], p->tx);
        long long ts[2];
        if (GET (a[BW_PEER_A_LAST_HANDSHAKE_TIME], ts)) {
            p->handshake = ts[0];
            p->nsec = ts[1];
        }
        struct nlattr *ep = a[BW_PEER_A_ENDPOINT];
        if (ep && LEN (ep) <= sizeof p->ep) {
            p->ep_len = LEN (ep);
            memcpy (&p->ep, DATA (ep), p->ep_len);
        }
        struct nlattr *ips = a[BW_PEER_A_ALLOWEDIPS];
        if (!ips) continue;
        int left = LEN (ips);
        for (struct rtattr *ip = (void *) DATA (ips); RTA_OK (ip, left); ip = RTA_NEXT (ip, left)) {
            struct nlattr *v[BW_AIP_A_CIDR_MASK+1];
            bw_index_attrs (RTA_DATA (ip), RTA_PAYLOAD (ip), v, BW_AIP_A_CIDR_MASK);
            unsigned short family;
            if (!GET (v[BW_AIP_A_FAMILY], family)) continue;
            struct bw_aip *item = APPEND (p, aips);
            item->family = family;
            GET (v[BW_AIP_A_CIDR_MASK], item->mask);
            extract (v[BW_AIP_A_IPADDR], item->ip, family == AF_INET ? 4 : 16);
        }
    }
    return 0;
}

static int
fetch_device (struct bw_dev_spec *d)
{
    unsigned char buf[256] = {0};
    if (strlen (d->iface) >= IF_NAMESIZE) { errno = EINVAL; return -1; }
    int fd = -1;
    uint16_t fid = 0;
    if (!bw_dry_run_enabled ()) {
        fd = bw_open (NETLINK_GENERIC);
        if (fd < 0 || bw_resolve_family (fd, &fid)) {
            if (fd >= 0) close (fd);
            return -1;
        }
    }
    struct nlmsghdr *h = (void *) buf;
    h->nlmsg_type = fid;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    h->nlmsg_seq = bw_seq ();
    struct genlmsghdr *g = NLMSG_DATA (h);
    g->cmd = BW_CMD_GET_DEVICE;
    g->version = BW_GENL_VERSION;
    size_t off = NLMSG_LENGTH (sizeof *g);
    if (bw_nla_put_str (buf, &off, sizeof buf, BW_DEV_A_IFNAME, d->iface)) {
        errno = ENODEV;
        return -1;
    }
    h->nlmsg_len = off;
    if (fd < 0) {
        printf ("BASHWG_DRY: WG_CMD_GET_DEVICE ifname=%s\n", d->iface);
        bw_hexdump (buf, off);
        return 0;
    }
    int rc = bw_talk (fd, buf, off, snapshot, d);
    close (fd);
    return rc;
}

struct links { char (*names)[IF_NAMESIZE]; int n_names; };

static int
collect_link (struct nlmsghdr *h, void *arg)
{
    struct links *links = arg;
    struct ifinfomsg *m = NLMSG_DATA (h);
    struct nlattr *v[IFLA_MAX+1], *info[IFLA_INFO_MAX+1];
    if (h->nlmsg_type != RTM_NEWLINK || h->nlmsg_len < NLMSG_LENGTH (sizeof *m)) return 0;
    bw_index_attrs ((void *) IFLA_RTA (m), IFLA_PAYLOAD (h), v, IFLA_MAX);
    struct nlattr *link = v[IFLA_LINKINFO], *name = v[IFLA_IFNAME];
    if (!link || !name || LEN (name) > IF_NAMESIZE || !memchr (DATA (name), 0, LEN (name))) return 0;
    bw_index_attrs (DATA (link), LEN (link), info, IFLA_INFO_MAX);
    struct nlattr *kind = info[IFLA_INFO_KIND];
    if (kind && LEN (kind) == sizeof BW_GENL_NAME &&
        !memcmp (DATA (kind), BW_GENL_NAME, sizeof BW_GENL_NAME))
        memcpy (APPEND (links, names), DATA (name), LEN (name));
    return 0;
}

static int
list_links (struct links *links)
{
    struct { struct nlmsghdr h; struct ifinfomsg m; } request = {0};
    request.h.nlmsg_len = sizeof request;
    request.h.nlmsg_type = RTM_GETLINK;
    request.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.h.nlmsg_seq = bw_seq ();
    int fd = bw_open (NETLINK_ROUTE);
    if (fd < 0) return -1;
    int rc = bw_talk (fd, (void *) &request, sizeof request, collect_link, links);
    close (fd);
    return rc;
}

static int color, reveal;
#define RESET (color ? "\033[0m" : "")
#define BOLD (color ? "\033[1m" : "")
#define CYAN (color ? "\033[36m" : "")

static void
label (const char *text)
{
    printf ("  %s%s%s: ", BOLD, text, RESET);
}

static void
duration (long long seconds)
{
    static const struct { const char *name; int size; } units[] = {
        {"year", 31536000}, {"day", 86400}, {"hour", 3600}, {"minute", 60}, {"second", 1}
    };
    const char *sep = "";
    for (int i = 0; i < 5; i++) {
        long long count = seconds / units[i].size;
        seconds %= units[i].size;
        if (count) {
            printf ("%s%lld %s%s%s%s", sep, count, CYAN, units[i].name, count == 1 ? "" : "s", RESET);
            sep = ", ";
        }
    }
}

static void
bytes_text (unsigned long long n)
{
    const char *units[] = {"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"};
    double value = n;
    int i = 0;
    while (value >= 1024 && i < 6) { i++; value /= 1024; }
    printf ("%.*f %s%s%s", i ? 2 : 0, value, CYAN, units[i], RESET);
}

static void
ips_text (struct bw_peer_spec *p, const char *sep)
{
    if (!p->n_aips) printf ("(none)");
    for (int i = 0; i < p->n_aips; i++) {
        struct bw_aip *a = p->aips+i;
        char addr[INET6_ADDRSTRLEN] = "?";
        inet_ntop (a->family, a->ip, addr, sizeof addr);
        printf ("%s%s%s/%s%u", i ? sep : "", addr, CYAN, RESET, a->mask);
    }
}

static int
key_text (const unsigned char *key, char *out)
{
    if (memcmp (key, (unsigned char[32]){0}, 32)) return !bw_key_to_base64 (key, out);
    strcpy (out, "(none)");
    return 0;
}

static int
recent_first (const void *a, const void *b)
{
    const struct bw_peer_spec *x = a, *y = b;
    if (x->handshake != y->handshake) return x->handshake > y->handshake ? -1 : 1;
    return (x->nsec < y->nsec) - (x->nsec > y->nsec);
}

static int
display (struct bw_dev_spec *d, int all, int conf, const char *field)
{
    char secret[45], pub[45], mark[16] = "off";
    int priv = key_text (d->priv, secret);
    int known = key_text (d->public_key, pub);
    if (d->fwmark) snprintf (mark, sizeof mark, "0x%x", d->fwmark);
    int pretty = !field && !conf;
    int dump = field && EQ (field, "dump");
    const char *green = color ? "\033[32m" : "", *yellow = color ? "\033[33m" : "";
    if (conf) {
        puts ("[Interface]");
        if (d->port) printf ("ListenPort = %u\n", d->port);
        if (d->fwmark) printf ("FwMark = %s\n", mark);
        if (priv) printf ("PrivateKey = %s\n", secret);
        if (!d->n_peers) putchar ('\n');
    } else if (pretty) {
        printf ("%s%s%sinterface%s: %s%s%s\n", RESET, green, BOLD, RESET, green, d->iface, RESET);
        if (known) { label ("public key"); puts (pub); }
        if (priv) { label ("private key"); puts (reveal ? secret : "(hidden)"); }
        if (d->port) { label ("listening port"); printf ("%u\n", d->port); }
        if (d->fwmark) { label ("fwmark"); puts (mark); }
        if (d->n_peers) qsort (d->peers, d->n_peers, sizeof *d->peers, recent_first);
    } else {
        int endpoints = EQ (field, "endpoints");
        if (dump || endpoints || EQ (field, "public-key") || EQ (field, "private-key") ||
            EQ (field, "listen-port") || EQ (field, "fwmark")) {
            if (all) printf ("%s\t", d->iface);
            if (dump) printf ("%s\t%s\t%u\t%s\n", secret, pub, d->port, mark);
            else if (!endpoints) {
                if (EQ (field, "listen-port")) printf ("%u\n", d->port);
                else puts (EQ (field, "fwmark") ? mark : EQ (field, "public-key") ? pub : secret);
                return 0;
            }
        } else if (!EQ (field, "peers") && !EQ (field, "preshared-keys") &&
                   !EQ (field, "allowed-ips") && !EQ (field, "transfer") &&
                   !EQ (field, "latest-handshakes") && !EQ (field, "persistent-keepalive")) {
            fprintf (stderr, "Invalid parameter: `%s'\n", field);
            return usage ("show");
        }
    }
    for (int i = 0; i < d->n_peers; i++) {
        struct bw_peer_spec *p = d->peers+i;
        char key[45], psk[45], ep[160] = "(none)", ka[12] = "off";
        key_text (p->pubkey, key);
        int shared = key_text (p->psk, psk);
        if (p->keepalive) snprintf (ka, sizeof ka, "%u", p->keepalive);
        char host[128], service[12];
        if (p->ep_len && !getnameinfo ((void *) &p->ep, p->ep_len, host, sizeof host,
                                      service, sizeof service, NI_NUMERICHOST | NI_NUMERICSERV))
            snprintf (ep, sizeof ep, p->ep.ss_family == AF_INET6 ? "[%s]:%s" : "%s:%s", host, service);
        if (conf) {
            printf ("\n[Peer]\nPublicKey = %s\n", key);
            if (shared) printf ("PresharedKey = %s\n", psk);
            if (p->n_aips) { printf ("AllowedIPs = "); ips_text (p, ", "); putchar ('\n'); }
            if (p->ep_len) printf ("Endpoint = %s\n", ep);
            if (p->keepalive) printf ("PersistentKeepalive = %s\n", ka);
        } else if (pretty) {
            printf ("\n%s%speer%s: %s%s%s\n", yellow, BOLD, RESET, yellow, key, RESET);
            if (shared) { label ("preshared key"); puts (reveal ? psk : "(hidden)"); }
            if (p->ep_len) { label ("endpoint"); puts (ep); }
            label ("allowed ips"); ips_text (p, ", "); putchar ('\n');
            if (p->handshake) {
                label ("latest handshake");
                long long age = time (NULL) - p->handshake;
                if (age > 0) { duration (age); puts (" ago"); }
                else puts (age ? "(System clock wound backward)" : "Now");
            }
            if (p->rx || p->tx) {
                label ("transfer"); bytes_text (p->rx); printf (" received, ");
                bytes_text (p->tx); puts (" sent");
            }
            if (p->keepalive) {
                label ("persistent keepalive"); printf ("every "); duration (p->keepalive); putchar ('\n');
            }
        } else {
            /* Debian prefixes endpoints once per device, even for zero peers. */
            if (all && !EQ (field, "endpoints")) printf ("%s\t", d->iface);
            printf ("%s", key);
            if (dump) {
                printf ("\t%s\t%s\t", psk, ep);
                ips_text (p, ",");
                printf ("\t%lld\t%llu\t%llu\t%s", p->handshake, p->rx, p->tx, ka);
            } else if (EQ (field, "allowed-ips")) { putchar ('\t'); ips_text (p, " "); }
            else if (EQ (field, "preshared-keys")) printf ("\t%s", psk);
            else if (EQ (field, "endpoints")) printf ("\t%s", ep);
            else if (EQ (field, "latest-handshakes")) printf ("\t%lld", p->handshake);
            else if (EQ (field, "transfer")) printf ("\t%llu\t%llu", p->rx, p->tx);
            else if (EQ (field, "persistent-keepalive")) printf ("\t%s", ka);
            putchar ('\n');
        }
    }
    return 0;
}

static int
help_arg (const char *arg)
{
    return EQ (arg, "-h") || EQ (arg, "--help") || EQ (arg, "help");
}

static int
show_devices (int n, char **args, int conf)
{
    if (conf && n != 1) return usage ("showconf");
    if (!conf && n == 1 && help_arg (args[0])) { usage ("show"); return 0; }
    const char *name = n ? args[0] : "all", *field = n > 1 ? args[1] : NULL;
    int names = !conf && EQ (name, "interfaces"), all = !conf && EQ (name, "all");
    if (n > 2 || (names && field)) return usage ("show");
    struct links links = {0};
    if (names || all) {
        if (bw_dry_run_enabled ()) { usage ("show"); return 2; }
        if (list_links (&links)) { perror ("Unable to list interfaces"); return 1; }
    }
    const char *mode = getenv ("WG_COLOR_MODE"), *hide = getenv ("WG_HIDE_KEYS");
    color = !conf && !field && (mode && EQ (mode, "always") ? 1 :
                              mode && EQ (mode, "never") ? 0 : isatty (1));
    reveal = hide && EQ (hide, "never");
    int rc = 0, printed = 0;
    for (int i = 0; i < (names || all ? links.n_names : 1); i++) {
        struct bw_dev_spec d = { .iface = names || all ? links.names[i] : name };
        if (names) { printf ("%s%s", i ? " " : "", d.iface); continue; }
        if (fetch_device (&d)) {
            if (all) fprintf (stderr, "Unable to access interface %s: %s\n", d.iface, strerror (errno));
            else perror ("Unable to access interface");
            rc = 1;
            continue;
        }
        if (bw_dry_run_enabled ()) return 0;
        if (!field && printed++) putchar ('\n');
        if (display (&d, all, conf, field)) return 1;
        for (int j = 0; j < d.n_peers; j++) free (d.peers[j].aips);
        free (d.peers);
    }
    if (names && links.n_names) putchar ('\n');
    return rc;
}

static int
resolve_address (const char *value, struct bw_peer_spec *peer, struct bw_dev_spec *d)
{
    char *host = NULL;
    const char *port = value;
    const char *setting = getenv ("WG_ENDPOINT_RESOLUTION_RETRIES");
    long retries = 15;
    if (peer && setting && *setting) {
        if (EQ (setting, "infinity")) retries = -1;
        else {
            char *end;
            errno = 0;
            retries = strtol (setting, &end, 10);
            if (errno || *end || retries < 0 || retries > 2147483647) {
                fprintf (stderr, "Unable to parse WG_ENDPOINT_RESOLUTION_RETRIES: `%s'\n", setting);
                return 0;
            }
        }
    }
    if (!*value) {
        fprintf (stderr, "Unable to parse empty %s\n", peer ? "endpoint" : "port");
        return 0;
    }
    if (peer) {
        const char *end = strrchr (value, ':');
        if (*value == '[') {
            const char *close = strchr (value, ']');
            if (!close) {
                fprintf (stderr, "Unable to find matching brace of endpoint: `%s'\n", value);
                return 0;
            }
            end = close[1] == ':' ? close + 1 : NULL;
        }
        if (!end || !end[1]) {
            fprintf (stderr, "Unable to find port of endpoint: `%s'\n", value);
            return 0;
        }
        port = end + 1;
        int bracket = *value == '[';
        host = strndup (value + bracket, end - value - 2 * bracket);
        if (!host) return 0;
    }
    struct addrinfo hints = { .ai_socktype = SOCK_DGRAM, .ai_family = AF_UNSPEC };
    if (bw_dry_run_enabled ()) hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    struct addrinfo *res;
    double delay = 1;
    int error;
    while ((error = getaddrinfo (host, port, &hints, &res))) {
        fprintf (stderr, "%s: `%s'", gai_strerror (error), value);
        if (!peer || !retries || bw_dry_run_enabled () || error == EAI_NONAME || error == EAI_FAIL) {
            fputc ('\n', stderr);
            free (host);
            return 0;
        }
        fprintf (stderr, ". Trying again in %.2f seconds...\n", delay);
        if (retries > 0) retries--;
        usleep ((unsigned) (delay * 1000000));
        delay *= 1.2;
        if (delay > 20) delay = 20;
    }
    free (host);
    if (peer) {
        if (res->ai_addrlen > sizeof peer->ep) { freeaddrinfo (res); return 0; }
        peer->ep_len = res->ai_addrlen;
        memcpy (&peer->ep, res->ai_addr, peer->ep_len);
        peer->has_endpoint = 1;
    } else {
        d->port = ntohs (((struct sockaddr_in *) res->ai_addr)->sin_port);
        d->has_port = 1;
    }
    freeaddrinfo (res);
    return 1;
}

static int
parse_number (const char *s, struct bw_peer_spec *p, struct bw_dev_spec *d)
{
    char *end;
    int off = IS (s, "off");
    unsigned long v = off ? 0 : strtoul (s, &end, !p && !strncasecmp (s, "0x", 2) ? 16 : 10);
    if (!off && (!isdigit ((unsigned char) *s) || *end || v > (p ? 65535U : 0xffffffffU))) {
        fprintf (stderr, "%s: `%s'\n", p ?
                 "Persistent keepalive interval is neither 0/off nor 1-65535" :
                 "Fwmark is neither 0/off nor 0-0xffffffff", s);
        return 0;
    }
    if (p) { p->keepalive = v; p->has_keepalive = 1; }
    else { d->fwmark = v; d->has_fwmark = 1; }
    return 1;
}

static void
compact (char *s)
{
    char *out = s;
    for (; *s; s++) if (!isspace ((unsigned char) *s)) *out++ = *s;
    *out = 0;
}

static int
allowed (struct bw_peer_spec *p, char *value)
{
    p->replace_aips = 1;
    compact (value);
    if (!*value) return 1;
    char *s;
    while ((s = strsep (&value, ","))) {
        struct bw_aip *a = APPEND (p, aips);
        if (bw_parse_aip (s, a)) {
            char *slash = strchr (s, '/');
            if (slash) *slash = 0;
            if (bw_parse_aip (s, a)) fprintf (stderr, "Unable to parse IP address: `%s'\n", s);
            else fprintf (stderr, "AllowedIP is not in the correct format: `%s/%s'\n", s, slash+1);
            return 0;
        }
        for (int bit = a->mask; bit < (a->family == AF_INET ? 32 : 128); bit++)
            if (a->ip[bit/8] & (128 >> (bit%8))) {
                if (!bw_dry_run_enabled ())
                    fprintf (stderr, "Warning: AllowedIP has nonzero host part: %s\n", s);
                break;
            }
    }
    return 1;
}

static int
parse_option (struct bw_dev_spec *d, struct bw_peer_spec *p, char *k, char *v, int file)
{
#define OPT(cli,ini) (file ? IS (k, ini) : EQ (k, cli))
    if (!p && OPT ("listen-port", "ListenPort")) return resolve_address (v, NULL, d);
    if (!p && OPT ("fwmark", "FwMark")) return parse_number (v, NULL, d);
    if (p && OPT ("endpoint", "Endpoint")) return resolve_address (v, p, d);
    if (p && OPT ("persistent-keepalive", "PersistentKeepalive")) return parse_number (v, p, d);
    if (p && OPT ("allowed-ips", "AllowedIPs")) return allowed (p, v);
    if (p && file && IS (k, "PublicKey")) return (p->has_pubkey = key_value (v, p->pubkey));
    if (p ? OPT ("preshared-key", "PresharedKey") : OPT ("private-key", "PrivateKey")) {
        unsigned char *key = p ? p->psk : d->priv;
        if (p) p->has_psk = 1;
        else d->has_priv = 1;
        if (file) return key_value (v, key);
        FILE *fp = fopen (v, "r");
        if (!fp) { perror ("fopen"); return 0; }
        int ok = read_key (fp, key, 0);
        fclose (fp);
        return ok;
    }
#undef OPT
    return -1;
}

static int
parse_cli (struct bw_dev_spec *d, char **args)
{
    struct bw_peer_spec *p = NULL;
    while (*args) {
        char *k = *args++;
        if (p && EQ (k, "remove")) { p->remove_me = 1; continue; }
        if (bw_dry_run_enabled () && EQ (k, "replace-peers")) { d->replace_peers = 1; continue; }
        if (*args && EQ (k, "peer")) {
            p = APPEND (d, peers);
            if (!(p->has_pubkey = key_value (*args++, p->pubkey))) return 0;
            continue;
        }
        int ok = *args ? parse_option (d, p, k, *args++, 0) : -1;
        if (ok < 0) fprintf (stderr, "Invalid argument: %s\n", k);
        if (ok <= 0) return 0;
    }
    return 1;
}

static int
parse_file (struct bw_dev_spec *d, const char *path)
{
    FILE *fp = fopen (path, "r");
    if (!fp) { perror ("fopen"); return 0; }
    enum { LINE_CAP = 1024 * 1024 };
    char *line = malloc (LINE_CAP);
    if (!line) { perror ("malloc"); return 0; }
    struct bw_peer_spec *p = NULL;
    int section = 0;
    while (fgets (line, LINE_CAP, fp)) {
        if (strlen (line) == LINE_CAP - 1 && !strchr (line, '\n')) {
            fputs ("Configuration line too long\n", stderr);
            return 0;
        }
        line[strcspn (line, "#")] = 0;
        compact (line);
        if (!*line) continue;
        if (IS (line, "[Interface]")) { p = NULL; section = 1; continue; }
        if (IS (line, "[Peer]")) {
            section = 1;
            p = APPEND (d, peers);
            p->replace_aips = 1;
            continue;
        }
        char *eq = strchr (line, '=');
        int ok = -1;
        if (section && eq && eq[1]) {
            *eq = 0;
            ok = parse_option (d, p, line, eq+1, 1);
            *eq = '=';
        }
        if (ok < 0) fprintf (stderr, "Line unrecognized: `%s'\n", line);
        if (ok <= 0) { fputs ("Configuration parsing error\n", stderr); return 0; }
    }
    if (ferror (fp)) { perror ("fgets"); return 0; }
    fclose (fp);
    free (line);
    for (int i = 0; i < d->n_peers; i++)
        if (!d->peers[i].has_pubkey) {
            fputs ("A peer is missing a public key\nInvalid configuration\n", stderr);
            return 0;
        }
    return 1;
}

/* Keep peers present in both snapshots alive. Remove missing keys explicitly. */
static int
sync_peers (struct bw_dev_spec *d)
{
    struct bw_dev_spec old = { .iface = d->iface };
    if (fetch_device (&old)) { perror ("Unable to retrieve current interface configuration"); return 0; }
    d->replace_peers = 0;
    int count = d->n_peers;
    for (int i = 0; i < old.n_peers; i++) {
        int j;
        for (j = 0; j < count; j++)
            if (!memcmp (old.peers[i].pubkey, d->peers[j].pubkey, 32)) break;
        if (j == count) {
            struct bw_peer_spec *p = APPEND (d, peers);
            memcpy (p->pubkey, old.peers[i].pubkey, 32);
            p->has_pubkey = p->remove_me = 1;
        }
    }
    return 1;
}

static int
apply_device (struct bw_dev_spec *d, const char *cmd)
{
    int dry = bw_dry_run_enabled ();
    int fd = -1;
    uint16_t fid = 0;
    if (!dry) {
        fd = bw_open (NETLINK_GENERIC);
        if (fd < 0 || bw_resolve_family (fd, &fid)) goto failed;
    }
    unsigned char buf[65532];
    struct bw_dev_spec batch = *d;
    int i = 0, offset = 0;
    do {
        /* Bound each nested attribute to 16 bits. On continuation only
           the first fragment may replace peers or clear a peer's IPs. */
        int space = sizeof buf - 128;
        batch.n_peers = 0;
        struct bw_peer_spec split;
        if (d->n_peers) {
            batch.peers = d->peers + i;
            while (i < d->n_peers) {
                struct bw_peer_spec *p = d->peers+i;
                int n = p->n_aips - offset;
                if (offset || n > (space - 192) / 40 || space < 192) {
                    if (batch.n_peers) break;
                    split = *p;
                    if (offset) split.replace_aips = split.has_psk = split.has_endpoint = split.has_keepalive = 0;
                    split.aips += offset;
                    split.n_aips = n > 1500 ? 1500 : n;
                    offset += split.n_aips;
                    if (offset == p->n_aips) { i++; offset = 0; }
                    batch.peers = &split;
                    batch.n_peers = 1;
                    break;
                }
                space -= 192 + 40 * n;
                batch.n_peers++;
                i++;
            }
        }
        ssize_t len = bw_build_set (buf, sizeof buf, fid, &batch);
        if (len < 0) { errno = EMSGSIZE; goto failed; }
        if (dry) {
            if (EQ (cmd, "set"))
                printf ("BASHWG_DRY: WG_CMD_SET_DEVICE ifname=%s n_peers=%d msg-len=%zd\n", d->iface, batch.n_peers, len);
            else
                printf ("BASHWG_DRY: WG_CMD_SET_DEVICE (setconf) iface=%s peers=%d msg-len=%zd\n", d->iface, batch.n_peers, len);
            bw_hexdump (buf, len);
        } else if (bw_talk (fd, buf, len, NULL, NULL)) goto failed;
        batch.has_priv = batch.has_port = batch.has_fwmark = batch.replace_peers = 0;
    } while (i < d->n_peers);
    if (fd >= 0) close (fd);
    return 0;
failed:
    perror ("Unable to modify interface");
    return 1;
}

static int
dispatch (int argc, char **argv)
{
    if (argc == 1) return show_devices (0, NULL, 0);
    char *cmd = argv[1];
    int n = argc-2;
    char **args = argv+2;
    if (!n && (EQ (cmd, "version") || EQ (cmd, "--version") || EQ (cmd, "-v"))) {
        puts ("wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/");
        return 0;
    }
    if (EQ (cmd, "genkey") || EQ (cmd, "genpsk") || EQ (cmd, "pubkey"))
        return n ? usage (cmd) : keys (cmd);
    if (EQ (cmd, "show") || EQ (cmd, "showconf"))
        return show_devices (n, args, EQ (cmd, "showconf"));
    int cli = EQ (cmd, "set");
    if (cli || EQ (cmd, "setconf") || EQ (cmd, "addconf") || EQ (cmd, "syncconf")) {
        if (cli ? n < 2 : n != 2) return usage (cmd);
        /* Debian stores the mutation target in an IF_NAMESIZE buffer. */
        char iface[IF_NAMESIZE];
        snprintf (iface, sizeof iface, "%s", args[0]);
        struct bw_dev_spec d = { .iface = iface };
        if (cli) {
            if (!parse_cli (&d, args+1)) return bw_dry_run_enabled () ? 2 : 1;
        } else {
            d.replace_peers = !EQ (cmd, "addconf");
            if (d.replace_peers && !bw_dry_run_enabled ()) d.has_priv = d.has_port = d.has_fwmark = 1;
            if (!parse_file (&d, args[1])) return 1;
            if (EQ (cmd, "syncconf") && d.n_peers && !bw_dry_run_enabled () && !sync_peers (&d)) return 1;
        }
        return apply_device (&d, cmd);
    }
    int invalid = n || !help_arg (cmd);
    if (invalid) fprintf (stderr, "Invalid subcommand: `%s'\n", cmd);
    fputs ("Usage: wg <cmd> [<args>]\n\n"
           "Commands for WireGuard interfaces:\n"
           "  show       Inspect devices, peers and counters (default)\n"
           "  showconf   Write the current settings in configuration syntax\n"
           "  set        Change device or peer options\n"
           "  setconf    Replace settings from a file\n"
           "  addconf    Merge settings from a file\n"
           "  syncconf   Reconcile peers while preserving sessions\n"
           "  genkey     Create a private key\n"
           "  genpsk     Create a preshared key\n"
           "  pubkey     Read a private key and derive its public key\n",
           invalid ? stderr : stdout);
    return invalid;
}

static void
wg_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    int rc = dispatch (argc, argv);
    if (fflush (stdout) && !rc) rc = 1;
    _exit (rc);
}

int
wg_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, wg_main);
}

char *wg_doc[] = {
    "WireGuard control plane via generic netlink.",
    "wg show [IFACE|all|interfaces] [FIELD] or wg showconf IFACE",
    "wg set IFACE OPTIONS... changes device and peer settings.",
    "wg setconf IFACE CONF.conf replaces settings. addconf merges and syncconf reconciles.",
    "wg genkey, genpsk and pubkey generate or derive keys.",
    "BASHWG_DRY=1 prints netlink bytes without sending requests.",
    NULL
};
struct builtin wg_struct = {
    "wg", wg_builtin, BUILTIN_ENABLED, wg_doc, "wg [COMMAND [ARGS...]]", 0
};
