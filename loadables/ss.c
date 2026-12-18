/* SPDX-License-Identifier: MIT */
/* bashss.c — ss(8) subset over NETLINK_SOCK_DIAG with /proc/net fallback.
 *
 * Verbs (ss_doc is the help fence; keep its required phrases):
 *   bashss [-t] [-u] [-x] [-l] [-a] [-n] [-p] [-h | --help] [--version]
 *
 *   -t            TCP
 *   -u            UDP
 *   -x            unix-domain
 *   -l            listening and closed sockets. With no -t/-u/-x, also
 *                 the default tables this subset implements (netlink,
 *                 unix, udp, tcp), netlink first.
 *   -a            all states (default when -l is not set)
 *   -n            numeric netlink port ids. Inet ports stay numeric.
 *   -p            annotate rows with "users:((COMM,pid=N,fd=K))"
 *   -h | --help   usage
 *   --version     surface name + protocol probe summary
 *
 * Sibling surface: bashnetstat (legacy column headers, columns:
 *   Proto Recv-Q Send-Q Local Foreign State).  See bashnetstat.c —
 *   it links against the bss_* helpers exported below.
 *
 * Transport: AF_NETLINK/NETLINK_SOCK_DIAG (preferred) with a
 * /proc/net/{tcp,tcp6,udp,udp6,unix,netlink} fallback when the kernel
 * lacks sock_diag or the request socket fails to open. A missing
 * netlink proc table is an empty snapshot; the other tables stay fatal.
 *
 * Source counterparts read for behaviour (NOT ported byte-for-byte):
 *   research/refs/iproute2/misc/ss.c       (148 KB upstream)
 *   research/refs/busybox/networking/netstat.c
 *
 * Cap requirements: ss show verbs require no privilege; sock_diag
 * itself permits unprivileged dumps. Per-pid annotation walks
 * /proc/<pid>/fd which silently skips uid-mismatch dirs without a
 * fatal error.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <dirent.h>
#include <time.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/types.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>      /* RTA_OK / RTA_DATA / RTA_NEXT / struct rtattr */
#include <limits.h>
#include <sys/ioctl.h>
#include <linux/sock_diag.h>
#include <linux/inet_diag.h>
#include <linux/unix_diag.h>
#include <linux/netlink_diag.h>

#include "loadables.h"

/* TCP_LISTEN comes from <netinet/tcp.h> on glibc / musl, but the enum
 * value is stable across libcs. Hard-code the bitmap rather than
 * relying on the libc header to avoid a transitive dependency on
 * netinet/tcp.h that conflicts with linux/tcp.h's earlier inclusion. */
#define BSS_TCP_ESTABLISHED 1
#define BSS_TCP_LISTEN      10
#define BSS_TCPF_LISTEN     (1U << BSS_TCP_LISTEN)
#define BSS_TCPF_ALL        0xfffU

#define BSS_BUFSZ 32768

static const char *
ss_state_name (unsigned char s)
{
  switch (s)
    {
    case  1: return "ESTAB";
    case  2: return "SYN-SENT";
    case  3: return "SYN-RECV";
    case  4: return "FIN-WAIT-1";
    case  5: return "FIN-WAIT-2";
    case  6: return "TIME-WAIT";
    case  7: return "UNCONN";
    case  8: return "CLOSE-WAIT";
    case  9: return "LAST-ACK";
    case 10: return "LISTEN";
    case 11: return "CLOSING";
    default: return "UNKNOWN";
    }
}

/* net-tools spells TCP states differently from ss.  UDP retains the ss
 * labels used by this interface, including UNCONN and ESTAB. */
static const char *
bss_inet_state_name (const char *netid, unsigned char s, int legacy)
{
  if (!legacy || strncmp (netid, "tcp", 3) != 0)
    return ss_state_name (s);
  switch (s)
    {
    case  1: return "ESTABLISHED";
    case  2: return "SYN_SENT";
    case  3: return "SYN_RECV";
    case  4: return "FIN_WAIT1";
    case  5: return "FIN_WAIT2";
    case  6: return "TIME_WAIT";
    case  7: return "CLOSE";
    case  8: return "CLOSE_WAIT";
    case  9: return "LAST_ACK";
    case 10: return "LISTEN";
    case 11: return "CLOSING";
    default: return "UNKNOWN";
    }
}

/* netstat legacy columns. /proc/net/unix St is socket->state (SS_*):
 * 0 FREE, 1 UNCONNECTED, 2 CONNECTING, 3 CONNECTED, 4 DISCONNECTING.
 * A listener is that row with the acceptcon flag (1<<16), and its label
 * is LISTENING. sock_diag instead reports sk->sk_state with TCP numbers,
 * so the diag path translates the values AF_UNIX stores. */
static const char *
bss_unix_proc_state (unsigned long st, unsigned long flags)
{
  if (flags & 0x10000)
    return "LISTENING";
  switch (st)
    {
    case 0: return "FREE";
    case 1: return "UNCONNECTED";
    case 2: return "CONNECTING";
    case 3: return "CONNECTED";
    case 4: return "DISCONNECTING";
    default: return "UNKNOWN";
    }
}

static const char *
bss_unix_diag_state (unsigned char s)
{
  switch (s)
    {
    case  1: return "CONNECTED";    /* TCP_ESTABLISHED */
    case  7: return "UNCONNECTED";  /* TCP_CLOSE */
    case 10: return "LISTENING";    /* TCP_LISTEN */
    default: return "UNKNOWN";
    }
}

/* ----------------------------------------------------------------- */
/* pid/inode map for -p annotation                                     */
/* ----------------------------------------------------------------- */

struct bss_pidmap_entry
{
  unsigned long inode;
  pid_t         pid;
  int           fd;
  char          comm[32];
};

struct bss_pidmap
{
  struct bss_pidmap_entry *v;
  size_t                   n;
  size_t                   cap;
  int                      loaded;
};

static void
bss_pidmap_init (struct bss_pidmap *m)
{
  m->v = NULL;
  m->n = 0;
  m->cap = 0;
  m->loaded = 0;
}

static void
bss_pidmap_free (struct bss_pidmap *m)
{
  free (m->v);
  m->v = NULL;
  m->n = m->cap = 0;
  m->loaded = 0;
}

static int
bss_pidmap_push (struct bss_pidmap *m, unsigned long inode, pid_t pid,
                 int fd, const char *comm)
{
  if (m->n == m->cap)
    {
      size_t nc = m->cap ? m->cap * 2 : 64;
      struct bss_pidmap_entry *nv = realloc (m->v, nc * sizeof *nv);
      if (!nv)
        return -1;
      m->v = nv;
      m->cap = nc;
    }
  m->v[m->n].inode = inode;
  m->v[m->n].pid = pid;
  m->v[m->n].fd = fd;
  strncpy (m->v[m->n].comm, comm ? comm : "?", sizeof m->v[m->n].comm - 1);
  m->v[m->n].comm[sizeof m->v[m->n].comm - 1] = 0;
  m->n++;
  return 0;
}

static void
bss_read_comm (pid_t pid, char *out, size_t outsz)
{
  char path[64];
  snprintf (path, sizeof path, "/proc/%d/comm", (int) pid);
  out[0] = 0;
  FILE *fp = fopen (path, "r");
  if (!fp)
    return;
  if (fgets (out, (int) outsz, fp))
    {
      size_t L = strlen (out);
      while (L && (out[L - 1] == '\n' || out[L - 1] == '\r'))
        out[--L] = 0;
    }
  fclose (fp);
}

static void
bss_pidmap_load (struct bss_pidmap *m)
{
  if (m->loaded)
    return;
  m->loaded = 1;
  DIR *d = opendir ("/proc");
  if (!d)
    return;
  struct dirent *e;
  while ((e = readdir (d)) != NULL)
    {
      const char *n = e->d_name;
      if (!isdigit ((unsigned char) n[0]))
        continue;
      pid_t pid = (pid_t) atoi (n);
      if (pid <= 0)
        continue;
      char comm[32] = { 0 };
      bss_read_comm (pid, comm, sizeof comm);
      char fdpath[64];
      snprintf (fdpath, sizeof fdpath, "/proc/%d/fd", (int) pid);
      DIR *fd_d = opendir (fdpath);
      if (!fd_d)
        continue;
      struct dirent *fe;
      while ((fe = readdir (fd_d)) != NULL)
        {
          if (!isdigit ((unsigned char) fe->d_name[0]))
            continue;
          int fdnum = atoi (fe->d_name);
          char link[80];
          snprintf (link, sizeof link, "/proc/%d/fd/%s", (int) pid,
                    fe->d_name);
          char target[96];
          ssize_t L = readlink (link, target, sizeof target - 1);
          if (L <= 0)
            continue;
          target[L] = 0;
          if (strncmp (target, "socket:[", 8) != 0)
            continue;
          unsigned long inode = strtoul (target + 8, NULL, 10);
          if (inode == 0)
            continue;
          if (bss_pidmap_push (m, inode, pid, fdnum, comm) < 0)
            { closedir (fd_d); closedir (d); return; }
        }
      closedir (fd_d);
    }
  closedir (d);
}

static int
bss_pidmap_lookup (struct bss_pidmap *m, unsigned long inode,
                   char *out, size_t outsz, int legacy)
{
  if (legacy) {
    for (size_t i = 0; inode && i < m->n; i++)
      if (m->v[i].inode == inode) return snprintf (out, outsz, " %d/%s", (int)m->v[i].pid, m->v[i].comm);
    return snprintf (out, outsz, " -");
  }
  if (inode == 0)
    return 0;
  out[0] = 0;
  size_t off = 0;
  int hits = 0;
  for (size_t i = 0; i < m->n; i++)
    {
      if (m->v[i].inode != inode)
        continue;
      int w = snprintf (out + off, outsz - off, "%s((\"%s\",pid=%d,fd=%d))",
                        hits ? "," : " users:", m->v[i].comm,
                        (int) m->v[i].pid, m->v[i].fd);
      if (w < 0 || (size_t) w >= outsz - off)
        break;
      off += (size_t) w;
      hits++;
    }
  return hits;
}

/* ----------------------------------------------------------------- */
/* NETLINK_SOCK_DIAG transport                                          */
/* ----------------------------------------------------------------- */

static int
bss_open_diag (void)
{
  int fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
  if (fd < 0)
    return -1;
  struct sockaddr_nl sa;
  memset (&sa, 0, sizeof sa);
  sa.nl_family = AF_NETLINK;
  if (bind (fd, (struct sockaddr *) &sa, sizeof sa) < 0)
    {
      close (fd);
      return -1;
    }
  return fd;
}

static unsigned
bss_seq (void)
{
  static unsigned s = 0;
  if (s == 0)
    s = 0xbb550000U ^ (unsigned) time (NULL) ^ ((unsigned) getpid () << 8);
  return ++s;
}

static int
bss_send_inet_req (int fd, int family, int proto, unsigned states,
                   unsigned seq)
{
  struct
  {
    struct nlmsghdr        nlh;
    struct inet_diag_req_v2 req;
  } pkt;
  memset (&pkt, 0, sizeof pkt);
  pkt.nlh.nlmsg_len = NLMSG_LENGTH (sizeof pkt.req);
  pkt.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
  pkt.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  pkt.nlh.nlmsg_seq = seq;
  pkt.req.sdiag_family = (unsigned char) family;
  pkt.req.sdiag_protocol = (unsigned char) proto;
  pkt.req.idiag_states = states ? states : BSS_TCPF_ALL;

  struct sockaddr_nl kaddr;
  memset (&kaddr, 0, sizeof kaddr);
  kaddr.nl_family = AF_NETLINK;
  ssize_t n = sendto (fd, &pkt, pkt.nlh.nlmsg_len, 0,
                      (struct sockaddr *) &kaddr, sizeof kaddr);
  return n == (ssize_t) pkt.nlh.nlmsg_len ? 0 : -1;
}

static int
bss_send_unix_req (int fd, unsigned states, unsigned seq)
{
  struct
  {
    struct nlmsghdr      nlh;
    struct unix_diag_req req;
  } pkt;
  memset (&pkt, 0, sizeof pkt);
  pkt.nlh.nlmsg_len = NLMSG_LENGTH (sizeof pkt.req);
  pkt.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
  pkt.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  pkt.nlh.nlmsg_seq = seq;
  pkt.req.sdiag_family = AF_UNIX;
  pkt.req.udiag_states = states ? states : ~0U;
  pkt.req.udiag_show = UDIAG_SHOW_NAME | UDIAG_SHOW_PEER | UDIAG_SHOW_RQLEN;

  struct sockaddr_nl kaddr;
  memset (&kaddr, 0, sizeof kaddr);
  kaddr.nl_family = AF_NETLINK;
  ssize_t n = sendto (fd, &pkt, pkt.nlh.nlmsg_len, 0,
                      (struct sockaddr *) &kaddr, sizeof kaddr);
  return n == (ssize_t) pkt.nlh.nlmsg_len ? 0 : -1;
}

/* Callback receives one nlmsghdr; returns 0 to continue, non-zero to
 * abort the dump. */
typedef int (*bss_cb) (struct nlmsghdr *, void *);

/* Distinguish an inconsistent snapshot from an unavailable diagnostic
 * transport: silently falling back would hide an interrupted dump. */
#define BSS_DUMP_INTERRUPTED (-2)

static int
bss_recv_loop (int fd, unsigned wanted_seq, bss_cb cb, void *ctx)
{
  char *buf = malloc (BSS_BUFSZ);
  if (!buf)
    return -1;
  int rc = 0;
  for (;;)
    {
      ssize_t s = recv (fd, buf, BSS_BUFSZ, MSG_TRUNC);
      if (s < 0)
        {
          if (errno == EINTR)
            continue;
          rc = -1;
          break;
        }
      if (s == 0 || s > BSS_BUFSZ)
        { rc = -1; break; }
      struct nlmsghdr *h = (struct nlmsghdr *) buf;
      int done = 0;
      /* Alignment can consume more than the final unpadded message.
       * Reject a negative remainder before inspecting another header. */
      while (s >= (ssize_t) sizeof *h && NLMSG_OK (h, s))
        {
          if (h->nlmsg_seq != wanted_seq)
            { h = NLMSG_NEXT (h, s); continue; }
          if (h->nlmsg_flags & NLM_F_DUMP_INTR)
            { rc = BSS_DUMP_INTERRUPTED; done = 1; break; }
          if (h->nlmsg_type == NLMSG_DONE)
            {
              size_t len = h->nlmsg_len - NLMSG_HDRLEN;
              int error = 0;
              if (len && len < sizeof error) rc = -1;
              else if (len) { memcpy (&error, NLMSG_DATA (h), sizeof error); if (error) rc = -1; }
              done = 1; break;
            }
          if (h->nlmsg_type == NLMSG_ERROR)
            {
              if (h->nlmsg_len < NLMSG_LENGTH (sizeof (struct nlmsgerr)))
                { rc = -1; done = 1; break; }
              struct nlmsgerr *err = (struct nlmsgerr *) NLMSG_DATA (h);
              if (err->error == 0)
                { h = NLMSG_NEXT (h, s); continue; }
              errno = -err->error;
              rc = -1;
              done = 1;
              break;
            }
          if (h->nlmsg_type != SOCK_DIAG_BY_FAMILY || (cb && cb (h, ctx) != 0))
            { rc = -1; done = 1; break; }
          h = NLMSG_NEXT (h, s);
        }
      if (done)
        break;
      if (s != 0) { rc = -1; break; }
    }
  free (buf);
  return rc;
}

/* ----------------------------------------------------------------- */
/* render context                                                       */
/* ----------------------------------------------------------------- */

#define BSS_SS_COLS 9

struct bss_ss_row
{
  char *cell[BSS_SS_COLS];
};

struct bss_ss_rows
{
  struct bss_ss_row *v;
  size_t             n;
  size_t             cap;
};

struct bss_render_ctx
{
  const char        *netid;     /* "tcp" / "udp" / "u_str" / etc.  */
  int                show_pid;
  int                legacy_columns; /* netstat-style headers         */
  struct bss_pidmap *pidmap;
  int                rows;
  FILE              *out;
  int                hide_netid; /* one table group: drop the Netid column */
  int                no_header;
  int                nl_names;   /* netlink port ids as kernel or comm/pid */
  struct bss_ss_rows pending;
  struct bss_ss_rows ready;
};

static void
bss_ss_rows_free (struct bss_ss_rows *rows)
{
  for (size_t i = 0; i < rows->n; i++)
    for (int c = 0; c < BSS_SS_COLS; c++)
      free (rows->v[i].cell[c]);
  free (rows->v);
  rows->v = NULL;
  rows->n = rows->cap = 0;
}

/* Copy one ss row onto the pending list. The caller still owns cells[]. */
static int
bss_ss_emit (struct bss_render_ctx *c, const char *const cells[BSS_SS_COLS])
{
  if (c->pending.n == c->pending.cap)
    {
      size_t nc = c->pending.cap ? c->pending.cap * 2 : 32;
      struct bss_ss_row *nv = realloc (c->pending.v, nc * sizeof *nv);
      if (!nv)
        return -1;
      c->pending.v = nv;
      c->pending.cap = nc;
    }
  struct bss_ss_row *row = &c->pending.v[c->pending.n];
  for (int i = 0; i < BSS_SS_COLS; i++)
    {
      row->cell[i] = strdup (cells[i] ? cells[i] : "");
      if (!row->cell[i])
        {
          for (int j = 0; j < i; j++)
            free (row->cell[j]);
          return -1;
        }
    }
  c->pending.n++;
  return 0;
}

/* Move pending rows onto the committed snapshot. Pending is left empty. */
static int
bss_ss_rows_commit (struct bss_render_ctx *c)
{
  if (c->pending.n == 0)
    return 0;
  size_t need = c->ready.n + c->pending.n;
  if (need > c->ready.cap)
    {
      size_t nc = c->ready.cap ? c->ready.cap : 32;
      while (nc < need)
        nc *= 2;
      struct bss_ss_row *nv = realloc (c->ready.v, nc * sizeof *nv);
      if (!nv)
        return -1;
      c->ready.v = nv;
      c->ready.cap = nc;
    }
  memcpy (c->ready.v + c->ready.n, c->pending.v,
          c->pending.n * sizeof (struct bss_ss_row));
  c->ready.n += c->pending.n;
  free (c->pending.v);
  c->pending.v = NULL;
  c->pending.n = c->pending.cap = 0;
  return 0;
}

static void
bss_print_header (struct bss_render_ctx *c)
{
  fprintf (c->out, "Proto Recv-Q Send-Q Local Address               "
          "Foreign Address             State%s\n",
          c->show_pid ? "        PID/Program name" : "");
}

static void
bss_format_inet (int family, const __be32 *raw, __be16 port_be,
                 char *out, size_t outsz, int is_wildcard_ok,
                 int legacy_columns)
{
  char abuf[INET6_ADDRSTRLEN] = { 0 };
  unsigned port = ntohs (port_be);
  if (family == AF_INET)
    {
      struct in_addr a;
      a.s_addr = raw[0];
      inet_ntop (AF_INET, &a, abuf, sizeof abuf);
      if (is_wildcard_ok && a.s_addr == 0)
        strcpy (abuf, "0.0.0.0");
    }
  else
    {
      struct in6_addr a6;
      memcpy (&a6, raw, 16);
      inet_ntop (AF_INET6, &a6, abuf, sizeof abuf);
    }
  if (family == AF_INET6 && !legacy_columns)
    {
      if (port == 0)
        snprintf (out, outsz, "[%s]:*", abuf);
      else
        snprintf (out, outsz, "[%s]:%u", abuf, port);
    }
  else if (port == 0)
    snprintf (out, outsz, "%s:*", abuf);
  else
    snprintf (out, outsz, "%s:%u", abuf, port);
}

/* ss splits the endpoint. The colon stays on the address token so it
 * abuts the port column, matching iproute2 sock_addr_print. */
static void
bss_format_inet_parts (int family, const __be32 *raw, __be16 port_be,
                       char *addr, size_t asz, char *port, size_t psz)
{
  char abuf[INET6_ADDRSTRLEN] = { 0 };
  unsigned pnum = ntohs (port_be);
  if (family == AF_INET)
    {
      struct in_addr a;
      a.s_addr = raw[0];
      inet_ntop (AF_INET, &a, abuf, sizeof abuf);
      if (a.s_addr == 0)
        strcpy (abuf, "0.0.0.0");
      snprintf (addr, asz, "%s:", abuf);
    }
  else
    {
      struct in6_addr a6;
      memcpy (&a6, raw, 16);
      inet_ntop (AF_INET6, &a6, abuf, sizeof abuf);
      snprintf (addr, asz, "[%s]:", abuf);
    }
  if (pnum == 0)
    snprintf (port, psz, "*");
  else
    snprintf (port, psz, "%u", pnum);
}

static int
bss_cb_inet (struct nlmsghdr *h, void *vctx)
{
  struct bss_render_ctx *c = vctx;
  if (h->nlmsg_len < NLMSG_LENGTH (sizeof (struct inet_diag_msg))) return -1;
  struct inet_diag_msg *m = (struct inet_diag_msg *) NLMSG_DATA (h);
  if (m->idiag_family != AF_INET && m->idiag_family != AF_INET6) return -1;
  char la[80], pa[80], proc[128] = { 0 };
  bss_format_inet (m->idiag_family, m->id.idiag_src, m->id.idiag_sport,
                   la, sizeof la, 1, c->legacy_columns);
  bss_format_inet (m->idiag_family, m->id.idiag_dst, m->id.idiag_dport,
                   pa, sizeof pa, 1, c->legacy_columns);
  if (c->show_pid)
    bss_pidmap_lookup (c->pidmap, (unsigned long) m->idiag_inode,
                       proc, sizeof proc, c->legacy_columns);
  /* The base message contains queue lengths, including the backlog for
   * listeners. No INET_DIAG_SKMEMINFO attribute is needed for these columns. */
  if (c->legacy_columns)
    {
      fprintf (c->out, "%-5s %-6u %-6u %-26s %-26s %s%s\n",
              c->netid, m->idiag_rqueue, m->idiag_state == BSS_TCP_LISTEN ? 0 : m->idiag_wqueue, la, pa,
              bss_inet_state_name (c->netid, m->idiag_state, 1), proc);
    }
  else
    {
      char laddr[80], lport[16], paddr[80], pport[16], rqs[32], wqs[32];
      bss_format_inet_parts (m->idiag_family, m->id.idiag_src, m->id.idiag_sport,
                             laddr, sizeof laddr, lport, sizeof lport);
      bss_format_inet_parts (m->idiag_family, m->id.idiag_dst, m->id.idiag_dport,
                             paddr, sizeof paddr, pport, sizeof pport);
      snprintf (rqs, sizeof rqs, "%-6u", (unsigned) m->idiag_rqueue);
      snprintf (wqs, sizeof wqs, "%-6u", (unsigned) m->idiag_wqueue);
      const char *cells[BSS_SS_COLS] = {
        c->netid, ss_state_name (m->idiag_state), rqs, wqs,
        laddr, lport, paddr, pport, proc
      };
      if (bss_ss_emit (c, cells) < 0)
        return -1;
    }
  c->rows++;
  return 0;
}

static int
bss_cb_unix (struct nlmsghdr *h, void *vctx)
{
  struct bss_render_ctx *c = vctx;
  struct unix_diag_msg *m = (struct unix_diag_msg *) NLMSG_DATA (h);
  size_t rta_off = NLMSG_LENGTH (sizeof *m) - NLMSG_HDRLEN;
  size_t total = h->nlmsg_len - NLMSG_HDRLEN;
  if (rta_off > total)
    return -1;
  if (m->udiag_family != AF_UNIX)
    return -1;
  struct rtattr *rta = (struct rtattr *)
    ((char *) NLMSG_DATA (h) + (rta_off - 0));
  /* rta is just past the unix_diag_msg base. Use the standard
   * RTA_OK loop with the remaining attr-stream byte count. */
  int len = (int) (total - rta_off);
  const char *path = "";
  char pathbuf[128] = { 0 };
  struct unix_diag_rqlen queues = { 0, 0 };
  while (RTA_OK (rta, len))
    {
      if (rta->rta_type == UNIX_DIAG_RQLEN)
        {
          if (RTA_PAYLOAD (rta) < sizeof queues)
            return -1;
          memcpy (&queues, RTA_DATA (rta), sizeof queues);
        }
      else if (rta->rta_type == UNIX_DIAG_NAME)
        {
          int dl = (int) (rta->rta_len - sizeof (struct rtattr));
          if (dl > 0)
            {
              if (dl >= (int) sizeof pathbuf)
                dl = (int) sizeof pathbuf - 1;
              memcpy (pathbuf, RTA_DATA (rta), (size_t) dl);
              /* Linux abstract sockets use a leading NUL in the
               * path — render as "@" prefix in ss style. */
              if (pathbuf[0] == 0 && dl > 1)
                {
                  pathbuf[0] = '@';
                }
              pathbuf[dl < (int) sizeof pathbuf ? dl : (int) sizeof pathbuf - 1] = 0;
              path = pathbuf;
            }
        }
      rta = RTA_NEXT (rta, len);
    }
  if (len != 0)
    return -1;
  const char *typestr = m->udiag_type == SOCK_STREAM ? "u_str"
                      : m->udiag_type == SOCK_DGRAM  ? "u_dgr"
                      : m->udiag_type == SOCK_SEQPACKET ? "u_seq"
                      : "u_unk";
  char proc[128] = { 0 };
  if (c->show_pid)
    bss_pidmap_lookup (c->pidmap, (unsigned long) m->udiag_ino,
                       proc, sizeof proc, c->legacy_columns);
  const char *stname = c->legacy_columns
    ? bss_unix_diag_state (m->udiag_state)
    : ss_state_name (m->udiag_state);
  if (c->legacy_columns)
    fprintf (c->out, "%-5s %-6u %-6u %-26s %-26s %s%s\n",
            typestr, queues.udiag_rqueue, queues.udiag_wqueue,
            path[0] ? path : "*", "*",
            stname, proc);
  else
    {
      char rqs[32], wqs[32];
      snprintf (rqs, sizeof rqs, "%-6u", (unsigned) queues.udiag_rqueue);
      snprintf (wqs, sizeof wqs, "%-6u", (unsigned) queues.udiag_wqueue);
      const char *cells[BSS_SS_COLS] = {
        typestr, stname, rqs, wqs,
        path[0] ? path : "*", "", "*", "", proc
      };
      if (bss_ss_emit (c, cells) < 0)
        return -1;
    }
  c->rows++;
  return 0;
}

/* ----------------------------------------------------------------- */
/* /proc/net fallback                                                   */
/* ----------------------------------------------------------------- */

/* Parse a hex addr field "AABBCCDD:PPPP" or "AABB....AABB:PPPP" into a
 * printable "X.X.X.X:N" or "[a:b:c::d]:N" string. */
static int
bss_proc_parse_addr (const char *hex, int family, char *out, size_t outsz,
                     int legacy_columns)
{
  size_t digits = family == AF_INET ? 8 : 32;
  if (strlen (hex) != digits + 5 || hex[digits] != ':') return -1;
  for (size_t i = 0; i < digits + 5; i++)
    if (i != digits && !isxdigit ((unsigned char) hex[i])) return -1;
  uint32_t raw[4] = { 0 };
  for (size_t i = 0; i < digits / 8; i++)
    {
      char word[9];
      memcpy (word, hex + i * 8, 8); word[8] = 0;
      raw[i] = (uint32_t) strtoul (word, NULL, 16);
    }
  unsigned port = (unsigned) strtoul (hex + digits + 1, NULL, 16);
  bss_format_inet (family, raw, htons (port), out, outsz, 1, legacy_columns);
  return 0;
}

static int
bss_proc_addr_parts (const char *hex, int family, char *addr, size_t asz,
                     char *port, size_t psz)
{
  size_t digits = family == AF_INET ? 8 : 32;
  if (strlen (hex) != digits + 5 || hex[digits] != ':') return -1;
  for (size_t i = 0; i < digits + 5; i++)
    if (i != digits && !isxdigit ((unsigned char) hex[i])) return -1;
  uint32_t raw[4] = { 0 };
  for (size_t i = 0; i < digits / 8; i++)
    {
      char word[9];
      memcpy (word, hex + i * 8, 8); word[8] = 0;
      raw[i] = (uint32_t) strtoul (word, NULL, 16);
    }
  unsigned pnum = (unsigned) strtoul (hex + digits + 1, NULL, 16);
  bss_format_inet_parts (family, raw, htons (pnum), addr, asz, port, psz);
  return 0;
}

static int
bss_proc_inet (const char *path, const char *netid, int family,
               struct bss_render_ctx *c, int listen_only)
{
  FILE *fp = fopen (path, "r");
  if (!fp)
    return -1;
  char line[512];
  /* skip header */
  if (!fgets (line, sizeof line, fp))
    { int rc = ferror (fp) ? -1 : 0; int e = errno; fclose (fp); errno = e; return rc; }
  int rows = 0;
  while (fgets (line, sizeof line, fp))
    {
      char local[80], remote[80];
      unsigned st = 0, txq = 0, rxq = 0;
      unsigned long inode = 0;
      /* /proc/net/{tcp,udp} columns:
       *   sl  local_address  rem_address  st  tx_queue:rx_queue  ...  inode
       * We deliberately skip the tr/tm field and uid via %*s. */
      char dummy_sl[16];
      char laddr[64], raddr[64];
      unsigned long u0, u1, u2;
      int parsed = sscanf (line,
                           "%15s %63s %63s %x %x:%x %lx:%lx %lx %*u %*u %lu",
                           dummy_sl, laddr, raddr, &st,
                           &txq, &rxq, &u0, &u1, &u2, &inode);
      if (parsed < 10)
        continue;
      int udp = strncmp (netid, "udp", 3) == 0;
      int listener = st == (udp ? 7U : BSS_TCP_LISTEN);
      /* ss -l is LISTEN|CLOSE for inet. Unix keeps its own filter. */
      if (!c->legacy_columns && listen_only > 0)
        listener = st == 7U || st == BSS_TCP_LISTEN;
      if ((listen_only > 0 && !listener) || (listen_only < 0 && listener))
        continue;
      char proc[128] = { 0 };
      if (c->show_pid)
        bss_pidmap_lookup (c->pidmap, inode, proc, sizeof proc, c->legacy_columns);
      if (c->legacy_columns)
        {
          if (bss_proc_parse_addr (laddr, family, local, sizeof local, 1) < 0
              || bss_proc_parse_addr (raddr, family, remote, sizeof remote, 1) < 0)
            continue;
          fprintf (c->out, "%-5s %-6u %-6u %-26s %-26s %s%s\n",
                  netid, rxq, st == BSS_TCP_LISTEN ? 0 : txq, local, remote,
                  bss_inet_state_name (netid, (unsigned char) st, 1), proc);
        }
      else
        {
          char la[80], lp[16], pa[80], pp[16], rqs[32], wqs[32];
          if (bss_proc_addr_parts (laddr, family, la, sizeof la, lp, sizeof lp) < 0
              || bss_proc_addr_parts (raddr, family, pa, sizeof pa, pp, sizeof pp) < 0)
            continue;
          snprintf (rqs, sizeof rqs, "%-6u", rxq);
          snprintf (wqs, sizeof wqs, "%-6u", txq);
          const char *cells[BSS_SS_COLS] = {
            netid, ss_state_name ((unsigned char) st), rqs, wqs,
            la, lp, pa, pp, proc
          };
          if (bss_ss_emit (c, cells) < 0)
            { fclose (fp); return -1; }
        }
      rows++;
    }
  int rc = ferror (fp) ? -1 : 0;
  int e = errno;
  fclose (fp);
  errno = e;
  c->rows += rows;
  return rc;
}

static int
bss_proc_unix (struct bss_render_ctx *c, int listen_only)
{
  FILE *fp = fopen ("/proc/net/unix", "r");
  if (!fp)
    return -1;
  char line[512];
  /* header */
  if (!fgets (line, sizeof line, fp))
    { int rc = ferror (fp) ? -1 : 0; int e = errno; fclose (fp); errno = e; return rc; }
  int rows = 0;
  while (fgets (line, sizeof line, fp))
    {
      /* columns: Num RefCount Protocol Flags Type St Inode [Path] */
      unsigned long flags = 0, type = 0, st = 0, inode = 0;
      char path[200] = { 0 };
      int parsed = sscanf (line,
                           "%*s %*x %*x %lx %lx %lx %lu %199[^\n]",
                           &flags, &type, &st, &inode, path);
      if (parsed < 4) continue;
      if ((listen_only > 0 && !(flags & 0x10000)) || (listen_only < 0 && (flags & 0x10000))) continue;
      /* Proc St is already an SS_* value. The ss surface remaps it onto
       * TCP abbreviations. netstat legacy columns print the SS_* name. */
      const char *stname;
      if (c->legacy_columns)
        stname = bss_unix_proc_state (st, flags);
      else
        {
          st = flags & 0x10000 ? BSS_TCP_LISTEN : st == 3 ? 1 : st == 2 ? 2 : st == 4 ? 11 : 7;
          stname = ss_state_name ((unsigned char) st);
        }
      const char *typestr = type == SOCK_STREAM ? "u_str"
                          : type == SOCK_DGRAM  ? "u_dgr"
                          : type == SOCK_SEQPACKET ? "u_seq"
                          : "u_unk";
      const char *p = path[0] ? path : "*";
      char proc[128] = { 0 };
      if (c->show_pid)
        bss_pidmap_lookup (c->pidmap, inode, proc, sizeof proc, c->legacy_columns);
      if (c->legacy_columns)
        fprintf (c->out, "%-5s 0      0      %-26s %-26s %s%s\n",
                typestr, p, "*", stname, proc);
      else
        {
          const char *cells[BSS_SS_COLS] = {
            typestr, stname, "0     ", "0     ", p, "", "*", "", proc
          };
          if (bss_ss_emit (c, cells) < 0)
            { fclose (fp); return -1; }
        }
      rows++;
    }
  int rc = ferror (fp) ? -1 : 0;
  int e = errno;
  fclose (fp);
  errno = e;
  c->rows += rows;
  return rc;
}

/* ----------------------------------------------------------------- */
/* shared run helper (exported for bashnetstat.c)                       */
/* ----------------------------------------------------------------- */

struct bss_opts
{
  int show_tcp;
  int show_udp;
  int show_unix;
  int listen_only;
  int all_states;
  int show_pid;
  int numeric;       /* surface for compat; always-numeric path. */
  int legacy_columns;
  int no_header;     /* -H, --no-header */
  int show_netlink;  /* ss only; netstat leaves this 0 */
  int nl_names;      /* ss only; netstat leaves this 0 */
};

/* Unix is three tables (stream, dgram, seqpacket), matching iproute2's
 * filter_db_parse of -x. Netid is hidden only for a single table. */
static int
bss_db_count (const struct bss_opts *o)
{
  int n = 0;
  if (o->show_tcp)
    n += 1;
  if (o->show_udp)
    n += 1;
  if (o->show_unix)
    n += 3;
  if (o->show_netlink)
    n += 1;
  return n;
}

static unsigned
bss_inet_states (const struct bss_opts *o, int proto)
{
  unsigned bit = 1U << (proto == IPPROTO_UDP ? 7 : BSS_TCP_LISTEN);
  if (o->legacy_columns)
    {
      unsigned states = o->listen_only ? bit : BSS_TCPF_ALL;
      if (!o->listen_only && !o->all_states)
        states &= ~bit;
      return states;
    }
  /* ss -l keeps LISTEN and CLOSE. CLOSE is where netlink rows live,
   * and where an unconnected TCP socket is reported. */
  if (o->listen_only)
    return BSS_TCPF_LISTEN | (1U << 7);
  return BSS_TCPF_ALL;
}

static int
bss_do_inet (int fd, int family, int proto, const char *netid,
             struct bss_render_ctx *c, struct bss_opts *o)
{
  unsigned states = bss_inet_states (o, proto);
  unsigned seq = bss_seq ();
  c->netid = netid;
  if (bss_send_inet_req (fd, family, proto, states, seq) < 0)
    return -1;
  return bss_recv_loop (fd, seq, bss_cb_inet, c);
}

static int
bss_do_unix (int fd, struct bss_render_ctx *c, struct bss_opts *o)
{
  unsigned states = o->listen_only ? BSS_TCPF_LISTEN : ~0U;
  if (o->legacy_columns && !o->listen_only && !o->all_states) states &= ~BSS_TCPF_LISTEN;
  unsigned seq = bss_seq ();
  c->netid = "u_str";
  if (bss_send_unix_req (fd, states, seq) < 0)
    return -1;
  return bss_recv_loop (fd, seq, bss_cb_unix, c);
}

/* Built-in names from iproute2 nl_proto_n2a. Unknown ids print as a number.
 * /etc/iproute2/nl_protos is not consulted. */
static const char *
bss_nl_proto (int prot, char *buf, size_t sz)
{
  static const char *const names[] = {
    "rtnl", "unused", "usersock", "fw", "tcpdiag", "nflog", "xfrm",
    "selinux", "iscsi", "audit", "fiblookup", "connector", "nft",
    "ip6fw", "dec-rt", "uevent", "genl", NULL, "scsi-trans",
    "ecryptfs", "rdma", "crypto"
  };
  if (prot >= 0 && (size_t) prot < sizeof names / sizeof names[0] && names[prot])
    return names[prot];
  snprintf (buf, sz, "%d", prot);
  return buf;
}

/* pid -1 is "*", 0 is "kernel", and a live pid is comm/pid. -n prints
 * the port id as a number. A missing stat file falls back to the number. */
static void
bss_nl_port (int pid, int names, char *out, size_t sz)
{
  if (pid == -1)
    {
      snprintf (out, sz, "*");
      return;
    }
  if (names && pid == 0)
    {
      snprintf (out, sz, "kernel");
      return;
    }
  if (names && pid > 0)
    {
      char path[64], comm[64];
      snprintf (path, sizeof path, "/proc/%d/stat", pid);
      FILE *fp = fopen (path, "r");
      if (fp)
        {
          int got = fscanf (fp, "%*d (%63[^)])", comm);
          fclose (fp);
          if (got == 1)
            {
              snprintf (out, sz, "%s/%d", comm, pid);
              return;
            }
        }
    }
  snprintf (out, sz, "%d", pid);
}

static int
bss_emit_netlink (struct bss_render_ctx *c, int prot, int pid, int state,
                  unsigned dst_group, int dst_pid, int rq, int wq)
{
  char pbuf[32], laddr[80], lport[96], paddr[32], pport[32], rqs[32], wqs[32];
  const char *pname = bss_nl_proto (prot, pbuf, sizeof pbuf);
  snprintf (laddr, sizeof laddr, "%s:", pname);
  bss_nl_port (pid, c->nl_names, lport, sizeof lport);
  if (state == NETLINK_CONNECTED)
    {
      snprintf (paddr, sizeof paddr, "%u:", dst_group);
      snprintf (pport, sizeof pport, "%d", dst_pid);
    }
  else
    {
      snprintf (paddr, sizeof paddr, "*");
      pport[0] = 0;
    }
  snprintf (rqs, sizeof rqs, "%-6d", rq);
  snprintf (wqs, sizeof wqs, "%-6d", wq);
  const char *cells[BSS_SS_COLS] = {
    "nl", "UNCONN", rqs, wqs, laddr, lport, paddr, pport, ""
  };
  return bss_ss_emit (c, cells);
}

static int
bss_cb_netlink (struct nlmsghdr *h, void *vctx)
{
  struct bss_render_ctx *c = vctx;
  if (h->nlmsg_len < NLMSG_LENGTH (sizeof (struct netlink_diag_msg)))
    return -1;
  struct netlink_diag_msg *m = (struct netlink_diag_msg *) NLMSG_DATA (h);
  if (m->ndiag_family != AF_NETLINK)
    return -1;
  int rq = 0, wq = 0;
  int alen = (int) h->nlmsg_len - (int) NLMSG_LENGTH (sizeof *m);
  struct rtattr *rta = (struct rtattr *) (m + 1);
  while (RTA_OK (rta, alen))
    {
      if (rta->rta_type == NETLINK_DIAG_MEMINFO)
        {
          if (RTA_PAYLOAD (rta) < (SK_MEMINFO_WMEM_ALLOC + 1) * sizeof (__u32))
            return -1;
          const __u32 *mem = (const __u32 *) RTA_DATA (rta);
          rq = (int) mem[SK_MEMINFO_RMEM_ALLOC];
          wq = (int) mem[SK_MEMINFO_WMEM_ALLOC];
        }
      rta = RTA_NEXT (rta, alen);
    }
  return bss_emit_netlink (c, (int) m->ndiag_protocol, (int) m->ndiag_portid,
                           (int) m->ndiag_state, m->ndiag_dst_group,
                           (int) m->ndiag_dst_portid, rq, wq);
}

static int
bss_send_netlink_req (int fd, unsigned seq)
{
  struct
  {
    struct nlmsghdr nlh;
    struct netlink_diag_req req;
  } pkt;
  memset (&pkt, 0, sizeof pkt);
  pkt.nlh.nlmsg_len = NLMSG_LENGTH (sizeof pkt.req);
  pkt.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
  pkt.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
  pkt.nlh.nlmsg_seq = seq;
  pkt.req.sdiag_family = AF_NETLINK;
  pkt.req.sdiag_protocol = NDIAG_PROTO_ALL;
  pkt.req.ndiag_show = NDIAG_SHOW_GROUPS | NDIAG_SHOW_MEMINFO;

  struct sockaddr_nl kaddr;
  memset (&kaddr, 0, sizeof kaddr);
  kaddr.nl_family = AF_NETLINK;
  ssize_t n = sendto (fd, &pkt, pkt.nlh.nlmsg_len, 0,
                      (struct sockaddr *) &kaddr, sizeof kaddr);
  return n == (ssize_t) pkt.nlh.nlmsg_len ? 0 : -1;
}

static int
bss_do_netlink (int fd, struct bss_render_ctx *c, struct bss_opts *o)
{
  /* Netlink sockets are reported as UNCONN. Skip the dump when that
   * state is not selected. */
  if (!(bss_inet_states (o, IPPROTO_TCP) & (1U << 7)))
    return 0;
  unsigned seq = bss_seq ();
  if (bss_send_netlink_req (fd, seq) < 0)
    return -1;
  return bss_recv_loop (fd, seq, bss_cb_netlink, c);
}

static int
bss_proc_netlink (struct bss_render_ctx *c)
{
  FILE *fp = fopen ("/proc/net/netlink", "r");
  if (!fp)
    return errno == ENOENT ? 0 : -1;
  char line[512];
  if (!fgets (line, sizeof line, fp))
    {
      int rc = ferror (fp) ? -1 : 0;
      int e = errno;
      fclose (fp);
      errno = e;
      return rc;
    }
  while (fgets (line, sizeof line, fp))
    {
      unsigned long long sk = 0, cb = 0;
      unsigned groups = 0;
      int prot = 0, pid = 0, rq = 0, wq = 0, drops = 0;
      int n = sscanf (line, "%llx %d %d %x %d %d %llx %d",
                      &sk, &prot, &pid, &groups, &rq, &wq, &cb, &drops);
      if (n < 6)
        continue;
      (void) sk;
      (void) groups;
      (void) cb;
      (void) drops;
      /* Proc rows are not NETLINK_CONNECTED; the peer is "*". */
      if (bss_emit_netlink (c, prot, pid, 0, 0, 0, rq, wq) < 0)
        {
          fclose (fp);
          return -1;
        }
    }
  int rc = ferror (fp) ? -1 : 0;
  int e = errno;
  fclose (fp);
  errno = e;
  return rc;
}

/* Buffer each family until its dump completes. A failed dump contributes no
 * rows, so fallback cannot duplicate a partially rendered netlink table. */
static int
bss_table (int family, int proto, const char *netid, const char *path,
           struct bss_render_ctx *ctx, struct bss_opts *o)
{
  char *data = NULL;
  size_t size = 0;
  FILE *out = open_memstream (&data, &size);
  if (!out) return -1;
  ctx->out = out;
  int rc = -1;
  int original_rows = ctx->rows;
  for (int attempt = 0; attempt < 2; attempt++)
    {
      int fd = bss_open_diag ();
      if (fd < 0) break;
      rc = family == AF_UNIX ? bss_do_unix (fd, ctx, o)
           : bss_do_inet (fd, family, proto, netid, ctx, o);
      close (fd);
      if (rc != BSS_DUMP_INTERRUPTED || attempt != 0) break;
      /* Discard every row from the interrupted snapshot before retrying. */
      if (fclose (out) != 0) { rc = -1; out = NULL; break; }
      free (data); data = NULL; size = 0;
      ctx->rows = original_rows;
      out = open_memstream (&data, &size);
      if (!out) { rc = -1; break; }
      ctx->out = out;
    }
  if (out && fclose (out) != 0 && rc != BSS_DUMP_INTERRUPTED) rc = -1;
  if (rc == BSS_DUMP_INTERRUPTED)
    {
      free (data);
      ctx->rows = original_rows;
      ctx->out = stdout;
      builtin_error ("socket diagnostic dump interrupted");
      return -1;
    }
  if (rc != 0)
    {
      free (data); data = NULL; size = 0;
      ctx->rows = original_rows;
      out = open_memstream (&data, &size);
      if (!out) return -1;
      ctx->out = out;
      errno = 0;
      int filter = (o->legacy_columns && !o->all_states && !o->listen_only) ? -1 : o->listen_only;
      rc = family == AF_UNIX ? bss_proc_unix (ctx, filter)
           : bss_proc_inet (path, netid, family, ctx, filter);
      int proc_errno = errno;
      if (rc != 0 && o->legacy_columns)
        builtin_error ("%s: %s", family == AF_UNIX ? "/proc/net/unix" : path,
                       strerror (proc_errno ? proc_errno : EIO));
      if (fclose (out) != 0) rc = -1;
    }
  if (rc == 0 && size && fwrite (data, 1, size, stdout) != size) rc = -1;
  free (data);
  ctx->out = stdout;
  return rc;
}

/* ss rows stay pending until the dump succeeds, then join the snapshot
 * that is measured and printed once. An interrupt discards the partial
 * table and does not fall back. */
static int
bss_ss_dump (int fd, int family, int proto, const char *netid,
             struct bss_render_ctx *c, struct bss_opts *o)
{
  if (family == AF_NETLINK)
    return bss_do_netlink (fd, c, o);
  if (family == AF_UNIX)
    return bss_do_unix (fd, c, o);
  return bss_do_inet (fd, family, proto, netid, c, o);
}

static int
bss_ss_proc (int family, const char *netid, const char *path,
             struct bss_render_ctx *c, struct bss_opts *o)
{
  if (family == AF_NETLINK)
    return bss_proc_netlink (c);
  if (family == AF_UNIX)
    return bss_proc_unix (c, o->listen_only);
  return bss_proc_inet (path, netid, family, c, o->listen_only);
}

static int
bss_ss_table (int family, int proto, const char *netid, const char *path,
              struct bss_render_ctx *ctx, struct bss_opts *o)
{
  int rc = -1;
  for (int attempt = 0; attempt < 2; attempt++)
    {
      int fd = bss_open_diag ();
      if (fd < 0)
        break;
      rc = bss_ss_dump (fd, family, proto, netid, ctx, o);
      close (fd);
      if (rc != BSS_DUMP_INTERRUPTED || attempt != 0)
        break;
      bss_ss_rows_free (&ctx->pending);
      rc = -1;
    }
  if (rc == BSS_DUMP_INTERRUPTED)
    {
      bss_ss_rows_free (&ctx->pending);
      builtin_error ("socket diagnostic dump interrupted");
      return -1;
    }
  if (rc != 0)
    {
      bss_ss_rows_free (&ctx->pending);
      errno = 0;
      rc = bss_ss_proc (family, netid, path, ctx, o);
      if (rc != 0)
        bss_ss_rows_free (&ctx->pending);
    }
  if (rc == 0 && bss_ss_rows_commit (ctx) != 0)
    {
      bss_ss_rows_free (&ctx->pending);
      return -1;
    }
  return rc;
}

struct bss_colspec
{
  int align_right;
  const char *header;
  const char *ldelim;
};

static const struct bss_colspec bss_cols[BSS_SS_COLS] = {
  { 0, "Netid", "" },
  { 0, "State", " " },
  { 0, "Recv-Q", " " },
  { 0, "Send-Q", " " },
  { 1, "Local Address:", " " },
  { 0, "Port", "" },
  { 1, "Peer Address:", " " },
  { 0, "Port", "" },
  { 0, "Process", "" },
};

static int
bss_screen_width (void)
{
  int width = -1;
  if (isatty (STDOUT_FILENO))
    {
      struct winsize w;
      if (ioctl (STDOUT_FILENO, TIOCGWINSZ, &w) != -1 && w.ws_col > 0)
        width = (int) w.ws_col;
    }
  if (width < 0)
    {
      const char *p = getenv ("COLUMNS");
      if (p && *p)
        {
          int c = atoi (p);
          if (c > 0)
            width = c;
        }
    }
  return width;
}

static int
bss_print_field (const struct bss_colspec *col, int width, const char *tok,
                 int *started)
{
  int printed = 0;
  int n;
  int len = tok ? (int) strlen (tok) : 0;
  if (!tok)
    tok = "";
  if (*started)
    {
      n = printf ("%s", col->ldelim);
      if (n < 0)
        return -1;
      printed += n;
    }
  *started = 1;
  if (col->align_right)
    {
      int pad = width - len - printed;
      if (pad > 0)
        {
          n = printf ("%*s", pad, "");
          if (n < 0)
            return -1;
          printed += n;
        }
    }
  n = printf ("%s", tok);
  if (n < 0)
    return -1;
  printed += n;
  if (!col->align_right)
    {
      int pad = width - printed;
      if (pad > 0 && printf ("%*s", pad, "") < 0)
        return -1;
    }
  return 0;
}

static void
bss_calc_widths (int *width, const int *max_len, const int *disabled,
                 int screen, int compact)
{
  int first = 1;
  for (int i = 0; i < BSS_SS_COLS; i++)
    {
      width[i] = 0;
      if (disabled[i])
        continue;
      if (!first && max_len[i])
        width[i] = max_len[i] + (int) strlen (bss_cols[i].ldelim);
      else
        width[i] = max_len[i];
      if (width[i] > screen)
        width[i] = screen;
      if (width[i])
        first = 0;
    }
  if (compact)
    return;
  int len = 0, linecols = 0, eol = -1;
  for (int i = 0; i < BSS_SS_COLS; i++)
    {
      int last, col, pad, spacing, rem;
      if (!width[i])
        continue;
      linecols++;
      len += width[i];
      last = 1;
      for (int j = i + 1; j < BSS_SS_COLS; j++)
        if (width[j])
          { last = 0; break; }
      if (!last && len < screen)
        continue;
      col = i;
      if (len == screen)
        goto newline;
      if (len > screen)
        {
          /* The overflowing field starts the next line, as iproute2 does
           * by backing the column pointer up before the loop increment. */
          len -= width[i];
          col = i - 1;
          linecols--;
          i--;
        }
      pad = screen - len;
      spacing = linecols > 0 ? pad / linecols : 0;
      rem = linecols > 0 ? pad % linecols : 0;
      for (int j = col; j > eol; j--)
        {
          if (!width[j])
            continue;
          width[j] += spacing;
          if (rem)
            {
              width[j]++;
              rem--;
            }
        }
newline:
      eol = col;
      len = 0;
      linecols = 0;
    }
}

static int
bss_print_tokens (const int *width, const int *disabled, const char *const *toks)
{
  int started = 0;
  for (int i = 0; i < BSS_SS_COLS; i++)
    {
      if (disabled[i])
        continue;
      if (bss_print_field (&bss_cols[i], width[i], toks[i], &started) < 0)
        return -1;
    }
  if (started && printf ("\n") < 0)
    return -1;
  return 0;
}

static int
bss_render_ss (struct bss_render_ctx *c)
{
  int disabled[BSS_SS_COLS], max_len[BSS_SS_COLS], width[BSS_SS_COLS];
  int screen, compact;
  if (c->no_header && c->ready.n == 0)
    return 0;
  for (int i = 0; i < BSS_SS_COLS; i++)
    {
      disabled[i] = (i == 0 && c->hide_netid) || (i == BSS_SS_COLS - 1 && !c->show_pid);
      max_len[i] = 0;
    }
  if (!c->no_header)
    for (int i = 0; i < BSS_SS_COLS; i++)
      if (!disabled[i] && (int) strlen (bss_cols[i].header) > max_len[i])
        max_len[i] = (int) strlen (bss_cols[i].header);
  for (size_t r = 0; r < c->ready.n; r++)
    for (int i = 0; i < BSS_SS_COLS; i++)
      {
        const char *tok = c->ready.v[r].cell[i];
        int n = tok ? (int) strlen (tok) : 0;
        if (!disabled[i] && n > max_len[i])
          max_len[i] = n;
      }
  screen = bss_screen_width ();
  compact = screen < 0;
  if (compact)
    screen = INT_MAX;
  bss_calc_widths (width, max_len, disabled, screen, compact);
  if (!c->no_header)
    {
      const char *toks[BSS_SS_COLS];
      for (int i = 0; i < BSS_SS_COLS; i++)
        toks[i] = bss_cols[i].header;
      if (bss_print_tokens (width, disabled, toks) < 0)
        return -1;
    }
  for (size_t r = 0; r < c->ready.n; r++)
    {
      const char *toks[BSS_SS_COLS];
      for (int i = 0; i < BSS_SS_COLS; i++)
        toks[i] = c->ready.v[r].cell[i] ? c->ready.v[r].cell[i] : "";
      if (bss_print_tokens (width, disabled, toks) < 0)
        return -1;
    }
  return 0;
}

int
bss_run (struct bss_opts *o)
{
  struct bss_pidmap pm;
  bss_pidmap_init (&pm);
  if (o->show_pid) bss_pidmap_load (&pm);
  struct bss_render_ctx ctx = {
    .netid = "?", .show_pid = o->show_pid,
    .legacy_columns = o->legacy_columns, .pidmap = &pm, .rows = 0,
    .out = stdout
  };
  int rc = 0;
  ctx.no_header = o->no_header;
  ctx.nl_names = o->nl_names;
  ctx.hide_netid = bss_db_count (o) == 1;
  if (o->legacy_columns)
    {
      if (o->show_tcp || o->show_udp)
        printf ("Active Internet connections (%s)\n", o->listen_only ? "only servers" :
                o->all_states ? "servers and established" : "w/o servers");
      /* Unix-only netstat keeps its historical header omission. */
      if (!o->no_header && (o->show_tcp || o->show_udp))
        bss_print_header (&ctx);
      if (o->show_tcp)
        {
          if (bss_table (AF_INET, IPPROTO_TCP, "tcp", "/proc/net/tcp", &ctx, o) < 0) rc = -1;
          if (bss_table (AF_INET6, IPPROTO_TCP, "tcp6", "/proc/net/tcp6", &ctx, o) < 0) rc = -1;
        }
      if (o->show_udp)
        {
          if (bss_table (AF_INET, IPPROTO_UDP, "udp", "/proc/net/udp", &ctx, o) < 0) rc = -1;
          if (bss_table (AF_INET6, IPPROTO_UDP, "udp6", "/proc/net/udp6", &ctx, o) < 0) rc = -1;
        }
      if (o->show_unix && bss_table (AF_UNIX, 0, "u_str", NULL, &ctx, o) < 0) rc = -1;
    }
  else
    {
      /* iproute2 shows netlink, then unix, udp, tcp among the tables
       * this subset implements. */
      if (o->show_netlink && bss_ss_table (AF_NETLINK, 0, "nl", "/proc/net/netlink", &ctx, o) < 0)
        rc = -1;
      if (o->show_unix && bss_ss_table (AF_UNIX, 0, "u_str", NULL, &ctx, o) < 0)
        rc = -1;
      if (o->show_udp)
        {
          if (bss_ss_table (AF_INET, IPPROTO_UDP, "udp", "/proc/net/udp", &ctx, o) < 0) rc = -1;
          if (bss_ss_table (AF_INET6, IPPROTO_UDP, "udp6", "/proc/net/udp6", &ctx, o) < 0) rc = -1;
        }
      if (o->show_tcp)
        {
          if (bss_ss_table (AF_INET, IPPROTO_TCP, "tcp", "/proc/net/tcp", &ctx, o) < 0) rc = -1;
          if (bss_ss_table (AF_INET6, IPPROTO_TCP, "tcp6", "/proc/net/tcp6", &ctx, o) < 0) rc = -1;
        }
      if (bss_render_ss (&ctx) != 0)
        rc = -1;
    }
  bss_ss_rows_free (&ctx.ready);
  bss_ss_rows_free (&ctx.pending);
  bss_pidmap_free (&pm);
  return rc;
}

/* ----------------------------------------------------------------- */
/* builtin                                                              */
/* ----------------------------------------------------------------- */

int
ss_builtin (WORD_LIST *list)
{
  struct bss_opts o;
  memset (&o, 0, sizeof o);
  o.numeric = 1;
  o.nl_names = 1;
  /* stdout and its error indicator outlive this invocation in Bash. */
  clearerr (stdout);

  int explicit_family = 0;
  for (WORD_LIST *p = list; p; p = p->next)
    {
      const char *w = p->word->word;
      if (strcmp (w, "-h") == 0 || strcmp (w, "--help") == 0)
        { builtin_usage (); return EXECUTION_SUCCESS; }
      if (strcmp (w, "--version") == 0)
        {
          int fd = bss_open_diag ();
          printf ("bashss — ss(8) subset (sock_diag=%s)\n",
                  fd >= 0 ? "ok" : "proc-fallback");
          if (fd >= 0) close (fd);
          return fflush (stdout) == 0 && !ferror (stdout)
                 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
        }
      /* Long spellings of the flags below; -H/--no-header leaves out the
         column header (x6-020). */
      static const struct { const char *name; char flag; } longs[] = {
        { "--no-header", 'H' }, { "--tcp", 't' }, { "--udp", 'u' },
        { "--unix", 'x' }, { "--listening", 'l' }, { "--all", 'a' },
        { "--numeric", 'n' }, { "--processes", 'p' }, { NULL, 0 } };
      char longbuf[3] = "-?";
      if (w[0] == '-' && w[1] == '-' && w[2])
        {
          int k;
          for (k = 0; longs[k].name; k++)
            if (strcmp (w, longs[k].name) == 0)
              break;
          if (!longs[k].name)
            {
              builtin_error ("unrecognized option '%s'", w);
              builtin_usage ();
              return EX_USAGE;
            }
          longbuf[1] = longs[k].flag;
          w = longbuf;
        }
      if (w[0] != '-' || w[1] == 0)
        {
          builtin_error ("unknown argument: %s", w);
          builtin_usage ();
          return EX_USAGE;
        }
      for (const char *c = w + 1; *c; c++)
        {
          switch (*c)
            {
            case 't': o.show_tcp = 1; explicit_family = 1; break;
            case 'u': o.show_udp = 1; explicit_family = 1; break;
            case 'x': o.show_unix = 1; explicit_family = 1; break;
            case 'l': o.listen_only = 1; break;
            case 'a': o.all_states = 1; break;
            case 'n': o.numeric = 1; o.nl_names = 0; break;
            case 'p': o.show_pid = 1; break;
            case 'H': o.no_header = 1; break;
            default:
              builtin_error ("unknown flag: -%c", *c);
              builtin_usage ();
              return EX_USAGE;
            }
        }
    }

  /* No family flag is TCP, except -l, which also opens the default
   * tables this subset implements. Netstat never sets show_netlink. */
  if (!explicit_family && o.listen_only)
    {
      o.show_netlink = 1;
      o.show_unix = 1;
      o.show_udp = 1;
      o.show_tcp = 1;
    }
  else if (!explicit_family)
    o.show_tcp = 1;
  if (!o.listen_only && !o.all_states)
    o.all_states = 1;

  int rc = bss_run (&o);
  if (fflush (stdout) == EOF || ferror (stdout))
    rc = -1;
  return rc == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

char *ss_doc[] = {
  "ss(8) subset over NETLINK_SOCK_DIAG.",
  "",
  "    bashss [-t] [-u] [-x] [-l] [-a] [-n] [-p] [-H]",
  "    bashss -h | --help",
  "    bashss --version",
  "",
  "Flags:",
  "    -t    TCP sockets (default if no family flag given)",
  "    -u    UDP sockets",
  "    -x    UNIX-domain sockets",
  "    -l    listening and closed sockets; no family also lists netlink, unix, udp, tcp",
  "    -a    all states (default when -l not given)",
  "    -n    numeric netlink port ids; inet ports stay numeric",
  "    -p    annotate rows with the holding process",
  "    -H    leave out the column header (--no-header)",
  "",
  "Falls back to /proc/net/{tcp,tcp6,udp,udp6,unix,netlink} when sock_diag",
  "is unavailable. Deferred to v2: -i (info), -e (extended), bytecode",
  "filters, JSON output (-j), service-name resolution.",
  (char *) NULL
};

struct builtin bashss_struct = {
  "bashss",
  ss_builtin,
  BUILTIN_ENABLED,
  ss_doc,
  "bashss [-t|-u|-x] [-l|-a] [-n] [-p]",
  0
};
