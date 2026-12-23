/* SPDX-License-Identifier: MIT */
/* ss.c: show sockets, and the tables behind netstat.
 *
 * ss is the last part of this file, with loadables/common/ss-records.h (the
 * tables of the kernel), ss-filter.h (the filter) and ss-show.h (the rows). It
 * runs in a process of its own. Written from ss(8), sock_diag(7), the user
 * headers of the kernel and the output of Debian's ss.
 *
 * bss_run is for netstat.c, which has its own columns.
 *
 * Both ask the kernel through NETLINK_SOCK_DIAG and read /proc/net where it
 * does not answer. Neither needs privileges; -p leaves out processes whose
 * descriptors may not be read.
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
#include <sched.h>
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
bss_inet_state_name (const char *netid, unsigned char s)
{
  if (strncmp (netid, "tcp", 3) != 0)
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
                   char *out, size_t outsz)
{
  for (size_t i = 0; inode && i < m->n; i++)
    if (m->v[i].inode == inode)
      return snprintf (out, outsz, " %d/%s", (int) m->v[i].pid, m->v[i].comm);
  return snprintf (out, outsz, " -");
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

struct bss_render_ctx
{
  const char        *netid;     /* "tcp" / "udp" / "u_str" / etc.  */
  int                show_pid;
  struct bss_pidmap *pidmap;
  int                rows;
  FILE              *out;
};

static void
bss_print_header (struct bss_render_ctx *c)
{
  fprintf (c->out, "Proto Recv-Q Send-Q Local Address               "
          "Foreign Address             State%s\n",
          c->show_pid ? "        PID/Program name" : "");
}

static void
bss_format_inet (int family, const __be32 *raw, __be16 port_be,
                 char *out, size_t outsz)
{
  char abuf[INET6_ADDRSTRLEN] = { 0 };
  unsigned port = ntohs (port_be);
  if (family == AF_INET)
    {
      struct in_addr a;
      a.s_addr = raw[0];
      inet_ntop (AF_INET, &a, abuf, sizeof abuf);
    }
  else
    {
      struct in6_addr a6;
      memcpy (&a6, raw, 16);
      inet_ntop (AF_INET6, &a6, abuf, sizeof abuf);
    }
  if (port == 0)
    snprintf (out, outsz, "%s:*", abuf);
  else
    snprintf (out, outsz, "%s:%u", abuf, port);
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
                   la, sizeof la);
  bss_format_inet (m->idiag_family, m->id.idiag_dst, m->id.idiag_dport,
                   pa, sizeof pa);
  if (c->show_pid)
    bss_pidmap_lookup (c->pidmap, (unsigned long) m->idiag_inode,
                       proc, sizeof proc);
  /* The base message contains queue lengths, including the backlog for
   * listeners. No INET_DIAG_SKMEMINFO attribute is needed for these columns. */
  fprintf (c->out, "%-5s %-6u %-6u %-26s %-26s %s%s\n",
           c->netid, m->idiag_rqueue, m->idiag_state == BSS_TCP_LISTEN ? 0 : m->idiag_wqueue, la, pa,
           bss_inet_state_name (c->netid, m->idiag_state), proc);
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
                       proc, sizeof proc);
  fprintf (c->out, "%-5s %-6u %-6u %-26s %-26s %s%s\n",
           typestr, queues.udiag_rqueue, queues.udiag_wqueue,
           path[0] ? path : "*", "*", bss_unix_diag_state (m->udiag_state), proc);
  c->rows++;
  return 0;
}

/* ----------------------------------------------------------------- */
/* /proc/net fallback                                                   */
/* ----------------------------------------------------------------- */

/* Parse a hex addr field "AABBCCDD:PPPP" or "AABB....AABB:PPPP" into a
 * printable "X.X.X.X:N" or "[a:b:c::d]:N" string. */
static int
bss_proc_parse_addr (const char *hex, int family, char *out, size_t outsz)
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
  bss_format_inet (family, raw, htons (port), out, outsz);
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
      if ((listen_only > 0 && !listener) || (listen_only < 0 && listener))
        continue;
      char proc[128] = { 0 };
      if (c->show_pid)
        bss_pidmap_lookup (c->pidmap, inode, proc, sizeof proc);
      if (bss_proc_parse_addr (laddr, family, local, sizeof local) < 0
          || bss_proc_parse_addr (raddr, family, remote, sizeof remote) < 0)
        continue;
      fprintf (c->out, "%-5s %-6u %-6u %-26s %-26s %s%s\n",
               netid, rxq, st == BSS_TCP_LISTEN ? 0 : txq, local, remote,
               bss_inet_state_name (netid, (unsigned char) st), proc);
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
      /* Proc St is already an SS_* value. */
      const char *stname = bss_unix_proc_state (st, flags);
      const char *typestr = type == SOCK_STREAM ? "u_str"
                          : type == SOCK_DGRAM  ? "u_dgr"
                          : type == SOCK_SEQPACKET ? "u_seq"
                          : "u_unk";
      const char *p = path[0] ? path : "*";
      char proc[128] = { 0 };
      if (c->show_pid)
        bss_pidmap_lookup (c->pidmap, inode, proc, sizeof proc);
      fprintf (c->out, "%-5s 0      0      %-26s %-26s %s%s\n",
               typestr, p, "*", stname, proc);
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
  int no_header;     /* -H, --no-header */
};

static unsigned
bss_inet_states (const struct bss_opts *o, int proto)
{
  unsigned bit = 1U << (proto == IPPROTO_UDP ? 7 : BSS_TCP_LISTEN);
  unsigned states = o->listen_only ? bit : BSS_TCPF_ALL;
  if (!o->listen_only && !o->all_states)
    states &= ~bit;
  return states;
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
  if (!o->listen_only && !o->all_states) states &= ~BSS_TCPF_LISTEN;
  unsigned seq = bss_seq ();
  c->netid = "u_str";
  if (bss_send_unix_req (fd, states, seq) < 0)
    return -1;
  return bss_recv_loop (fd, seq, bss_cb_unix, c);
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
      int filter = (!o->all_states && !o->listen_only) ? -1 : o->listen_only;
      rc = family == AF_UNIX ? bss_proc_unix (ctx, filter)
           : bss_proc_inet (path, netid, family, ctx, filter);
      int proc_errno = errno;
      if (rc != 0)
        builtin_error ("%s: %s", family == AF_UNIX ? "/proc/net/unix" : path,
                       strerror (proc_errno ? proc_errno : EIO));
      if (fclose (out) != 0) rc = -1;
    }
  if (rc == 0 && size && fwrite (data, 1, size, stdout) != size) rc = -1;
  free (data);
  ctx->out = stdout;
  return rc;
}

int
bss_run (struct bss_opts *o)
{
  struct bss_pidmap pm;
  bss_pidmap_init (&pm);
  if (o->show_pid) bss_pidmap_load (&pm);
  struct bss_render_ctx ctx = {
    .netid = "?", .show_pid = o->show_pid,
    .pidmap = &pm, .rows = 0,
    .out = stdout
  };
  int rc = 0;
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
  bss_pidmap_free (&pm);
  return rc;
}

/* ----------------------------------------------------------------- */
/* ss                                                                   */
/* ----------------------------------------------------------------- */

#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "ss-show.h"

struct bss_colspec
{
  int align_right;
  const char *header;
  const char *ldelim;
};

static const struct bss_colspec bss_cols[SSC_COUNT] = {
  { 0, "Netid", "" },
  { 0, "State", " " },
  { 0, "Recv-Q", " " },
  { 0, "Send-Q", " " },
  { 1, "Local Address:", " " },
  { 0, "Port", "" },
  { 1, "Peer Address:", " " },
  { 0, "Port", "" },
  { 0, "Process", "" },
  { 0, "", "" },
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

static void
bss_calc_widths (int *width, const int *max_len, const int *disabled,
                 int screen, int compact)
{
  int first = 1;
  for (int i = 0; i < SSC_COUNT; i++)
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
  for (int i = 0; i < SSC_COUNT; i++)
    {
      int last, col, pad, spacing, rem;
      if (!width[i])
        continue;
      linecols++;
      len += width[i];
      last = 1;
      for (int j = i + 1; j < SSC_COUNT; j++)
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

/* Print the help and end: on standard error after a mistake. */
static void
ss_usage (int status)
{
  fflush (stdout);
  if (status)
    dup2 (STDERR_FILENO, STDOUT_FILENO);
  if (!bos_gnu_help ("ss"))
    builtin_help ();
  fflush (stdout);
  _exit (status);
}

struct ss_rows { char *(*v)[SSC_COUNT]; size_t n, cap; };

struct ss_screen
{
  int disabled[SSC_COUNT];
  int heading;                          /* still to be printed */
  int longest[SSC_COUNT];               /* also of the rows before */
};

/* Print the rows in columns that are as wide as their longest text needs. */
static void
ss_print (struct ss_rows *r, struct ss_screen *to)
{
  static char *heading[SSC_COUNT];
  int width[SSC_COUNT];
  int screen = bss_screen_width (), compact = screen < 0;
  for (int c = 0; c < SSC_COUNT; c++)
    heading[c] = (char *) bss_cols[c].header;
  for (size_t i = to->heading ? 0 : 1; i <= r->n; i++)
    for (int c = 0; c < SSC_COUNT; c++)
      {
        const char *text = i ? r->v[i - 1][c] : heading[c];
        /* What stands last of all need not leave room for anything. */
        int n = c == SSC_EXTRA && i == r->n ? 0 : strlen (text);
        if (!to->disabled[c] && n > to->longest[c])
          to->longest[c] = n;
      }
  bss_calc_widths (width, to->longest, to->disabled, compact ? INT_MAX : screen, compact);
  for (size_t i = to->heading ? 0 : 1; i <= r->n; i++)
    {
      int started = 0;
      for (int c = 0; c < SSC_COUNT; c++)
        {
          char *text = i ? r->v[i - 1][c] : heading[c];
          if (to->disabled[c])
            continue;
          int pad = width[c] - (int) strlen (text);
          if (started++)
            {
              fputs (bss_cols[c].ldelim, stdout);
              pad -= strlen (bss_cols[c].ldelim);
            }
          if (bss_cols[c].align_right && pad > 0)
            printf ("%*s", pad, "");
          fputs (text, stdout);
          if (!bss_cols[c].align_right && pad > 0)
            printf ("%*s", pad, "");
        }
      putchar ('\n');
    }
  to->heading = 0;
  for (size_t i = 0; i < r->n; i++)
    for (int c = 0; c < SSC_COUNT; c++)
      free (r->v[i][c]);
  r->n = 0;
}

static void
ss_add_row (struct ss_rows *r, const struct ss_view *v, const struct ss_record *s, int inner)
{
  if (r->n == r->cap)
    {
      r->cap = r->cap ? r->cap * 2 : 64;
      r->v = xrealloc (r->v, r->cap * sizeof *r->v);
    }
  ss_cells (r->v[r->n++], v, s, inner);
}

/* Show the counters of /proc/net/sockstat and sockstat6. */
static void
ss_summary (void)
{
  static const char *const names[] = { "RAW", "UDP", "TCP", "FRAG" };
  int used = 0, orphans = 0, waiting = 0, allocated = 0, established = 0, in_use[4][2] = { { 0 } };
  for (int six = 0; six < 2; six++)
    {
      const char *path = six ? "/proc/net/sockstat6" : "/proc/net/sockstat";
      FILE *fp = fopen (path, "r");
      char line[256];
      if (!fp && !six)
        {
          fprintf (stderr, "ss: %s: %s\n", path, strerror (errno));
          _exit (1);
        }
      while (fp && fgets (line, sizeof line, fp))
        {
          char name[16];
          int n;
          sscanf (line, "sockets: used %d", &used);
          sscanf (line, "TCP: inuse %*d orphan %d tw %d alloc %d", &orphans, &waiting, &allocated);
          if (sscanf (line, "%15[A-Z] : inuse %d", name, &n) != 2
              && sscanf (line, "%15[A-Z]6: inuse %d", name, &n) != 2)
            continue;
          for (int i = 0; i < 4; i++)
            if (strcmp (name, names[i]) == 0)
              in_use[i][six] = n;
        }
      if (fp)
        fclose (fp);
    }
  /* CurrEstab of the two lines that begin with "Tcp:": names, then numbers. */
  FILE *fp = fopen ("/proc/net/snmp", "r");
  char head[1024], values[1024];
  while (fp && fgets (head, sizeof head, fp) && fgets (values, sizeof values, fp))
    {
      char *a, *b, *h = strtok_r (head, " \n", &a), *w = strtok_r (values, " \n", &b);
      if (!h || strcmp (h, "Tcp:") != 0)
        continue;
      while ((h = strtok_r (NULL, " \n", &a)) && (w = strtok_r (NULL, " \n", &b)))
        if (strcmp (h, "CurrEstab") == 0)
          established = atoi (w);
    }
  if (fp)
    fclose (fp);
  printf ("Total: %d\n", used);
  printf ("TCP:   %d (estab %d, closed %d, orphaned %d, timewait %d)\n\n", allocated + waiting,
          established, allocated + waiting - in_use[2][0] - in_use[2][1], orphans, waiting);
  printf ("Transport Total     IP        IPv6\n");
  int all[2] = { 0 };
  for (int i = 0; i < 4; i++)
    {
      if (i == 3)
        printf ("INET\t  %-9d %-9d %-9d\n", all[0] + all[1], all[0], all[1]);
      printf ("%s\t  %-9d %-9d %-9d\n", names[i], in_use[i][0] + in_use[i][1], in_use[i][0],
              in_use[i][1]);
      all[0] += in_use[i][0];
      all[1] += in_use[i][1];
    }
  putchar ('\n');
}

/* Go to a network namespace of `ip netns'. */
static void
ss_enter_net (const char *name)
{
  char path[PATH_MAX];
  snprintf (path, sizeof path, strchr (name, '/') ? "%s" : "/var/run/netns/%s", name);
  int fd = *name ? open (path, O_RDONLY | O_CLOEXEC) : -1;
  if (fd < 0)
    {
      if (!*name)
        errno = ENOENT;
      fprintf (stderr, "Cannot open network namespace \"%s\": %s\n", name, strerror (errno));
      _exit (1);
    }
  if (setns (fd, CLONE_NEWNET) < 0)
    {
      fprintf (stderr, "setting the network namespace \"%s\" failed: %s\n", name, strerror (errno));
      _exit (1);
    }
  close (fd);
}

/* What the options ask for. A family adds all its tables when no option names
   one of them. */
struct ss_choice
{
  unsigned tables, states, usual;       /* usual: the states when none are named */
  unsigned families;                    /* bits of SSC_FAMILY */
  int prefer;                           /* for addresses of the filter: the last family */
  int inet;                             /* AF_INET or AF_INET6 */
  int queried;
};

static const struct { const char *name; int family; unsigned tables, usual; } ss_families[] = {
  { "inet", AF_INET, SSB_INET, SSS_CONNECTED }, { "inet6", AF_INET6, SSB_INET, SSS_CONNECTED },
  { "link", AF_PACKET, SSB_PACKET, 1 << SSS_CLOSE }, { "unix", AF_UNIX, SSB_UNIX, SSS_CONNECTED },
  { "netlink", AF_NETLINK, SSB (NETLINK), 1 << SSS_CLOSE },
  { "vsock", AF_VSOCK, SSB_VSOCK, SSS_CONNECTED },
  { "tipc", 30, SSB (TIPC), 1 << SSS_ESTABLISHED | 1 << SSS_CLOSE | 1 << SSS_LISTEN },
  { "xdp", AF_XDP, SSB (XDP), 1 << SSS_CLOSE } };
#define SS_FAMILIES ((int) (sizeof ss_families / sizeof *ss_families))

static void
ss_choose_family (struct ss_choice *c, const char *name)
{
  for (int i = 0; i < SS_FAMILIES; i++)
    if (strcmp (ss_families[i].name, name) == 0)
      {
        c->families |= 1u << i;
        c->prefer = ss_families[i].family;
        if (i < 2)
          c->inet = c->prefer;
        return;
      }
  if (strcmp (name, "help") == 0)
    ss_usage (0);
  fprintf (stderr, "ss: \"%s\" is invalid family\n", name);
  ss_usage (255);
}

static void
ss_choose_table (struct ss_choice *c, unsigned table)
{
  c->tables |= table;
  c->usual |= table & (SSB (UDP) | SSB (RAW)) ? 1 << SSS_ESTABLISHED : SSS_CONNECTED;
}

/* -A tcp,udp,!raw */
static void
ss_choose_query (struct ss_choice *c, const char *query)
{
  static const struct { const char *name; unsigned tables; } names[] = {
    { "all", SSB_ALL & ~SSB (TIPC) }, { "inet", SSB_INET }, { "udp", SSB (UDP) },
    { "tcp", SSB (TCP) }, { "raw", SSB (RAW) }, { "dccp", SSB (DCCP) }, { "sctp", SSB (SCTP) },
    { "mptcp", SSB (MPTCP) }, { "unix", SSB_UNIX }, { "unix_stream", SSB (UNIX_STREAM) },
    { "u_str", SSB (UNIX_STREAM) }, { "unix_dgram", SSB (UNIX_DGRAM) },
    { "u_dgr", SSB (UNIX_DGRAM) }, { "unix_seqpacket", SSB (UNIX_SEQPACKET) },
    { "u_seq", SSB (UNIX_SEQPACKET) }, { "packet", SSB_PACKET },
    { "packet_raw", SSB (PACKET_RAW) }, { "p_raw", SSB (PACKET_RAW) },
    { "packet_dgram", SSB (PACKET_DGRAM) }, { "p_dgr", SSB (PACKET_DGRAM) },
    { "netlink", SSB (NETLINK) }, { "vsock", SSB_VSOCK },
    { "vsock_stream", SSB (VSOCK_STREAM) }, { "v_str", SSB (VSOCK_STREAM) },
    { "vsock_dgram", SSB (VSOCK_DGRAM) }, { "v_dgr", SSB (VSOCK_DGRAM) },
    { "tipc", SSB (TIPC) }, { "xdp", SSB (XDP) } };
  if (!c->queried++)
    c->tables = 0;
  if (!c->states)
    c->states = SSS_CONNECTED;
  for (char *copy = savestring (query), *word; (word = strsep (&copy, ",")); )
    {
      const char *name = word + (*word == '!');
      unsigned tables = 0;
      for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (strcmp (names[i].name, name) == 0)
          tables = names[i].tables;
      if (!tables)
        {
          fprintf (stderr, "ss: \"%s\" is illegal socket table id\n", word);
          ss_usage (255);
        }
      c->tables = *word == '!' ? c->tables & ~tables : c->tables | tables;
    }
}

/* Watch sockets as they are closed, for ever. */
static void
ss_events (struct ss_dump *d, const struct ss_view *v, const struct ss_filter *filter,
           struct ss_screen *screen)
{
  static const struct { int group, table, family; } groups[] = {
    { SKNLGRP_INET_TCP_DESTROY, SST_TCP, AF_INET }, { SKNLGRP_INET_UDP_DESTROY, SST_UDP, AF_INET },
    { SKNLGRP_INET6_TCP_DESTROY, SST_TCP, AF_INET6 },
    { SKNLGRP_INET6_UDP_DESTROY, SST_UDP, AF_INET6 } };
  int fd = bss_open_diag ();
  for (int i = 0; fd >= 0 && i < 4; i++)
    if (d->tables >> groups[i].table & 1 && (!d->family || d->family == groups[i].family)
        && setsockopt (fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &groups[i].group, sizeof (int)) < 0)
      {
        close (fd);
        fd = -1;
      }
  if (fd < 0)
    {
      fprintf (stderr, "ss: cannot watch sockets: %s\n", strerror (errno));
      _exit (1);
    }
  static char buffer[BSS_BUFSZ] __attribute__ ((aligned (8)));
  struct ss_rows rows = { 0 };
  while (!ferror (stdout))
    {
      ssize_t n = recv (fd, buffer, sizeof buffer, 0);
      if (n < 0 && errno != EINTR && errno != ENOBUFS)
        _exit (1);
      for (struct nlmsghdr *h = (struct nlmsghdr *) buffer; n >= (ssize_t) sizeof *h && NLMSG_OK (h, n);
           h = NLMSG_NEXT (h, n))
        {
          struct ss_reading r = { d, &d->found, SST_TCP, 0 };
          int protocol = IPPROTO_TCP;
          if (h->nlmsg_type != SOCK_DIAG_BY_FAMILY || ss_got_inet (h, &r) < 0)
            continue;
          struct ss_record *s = &d->found.v[d->found.n - 1];
          if (s->attr[INET_DIAG_PROTOCOL].len > 0)
            protocol = s->attr[INET_DIAG_PROTOCOL].data[0];
          s->table = protocol == IPPROTO_UDP ? SST_UDP : SST_TCP;
          if (ss_passes (filter, d, s))
            {
              ss_add_row (&rows, v, s, 0);
              ss_print (&rows, screen);
              fflush (stdout);
            }
          free (s->message);
          d->found.n = 0;
        }
    }
  _exit (1);
}

/* Write what the kernel says of the TCP sockets to a file, as it came. */
static void
ss_dump_file (struct ss_dump *d, const char *path)
{
  int fd = strcmp (path, "-") == 0 ? STDOUT_FILENO
    : open (path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0)
    {
      fprintf (stderr, "ss: %s: %s\n", path, strerror (errno));
      _exit (255);
    }
  d->tables = SSB (TCP);
  ss_read_tables (d);
  FILE *to = fdopen (fd, "w");
  if (!to)
    _exit (1);
  size_t at = 0;
  for (int six = 0; six < 2; six++)
    {
      /* The kernel ends each family with a message of its own. */
      struct { struct nlmsghdr h; int error; } end = {
        { sizeof end, NLMSG_DONE, NLM_F_MULTI, bss_seq (), getpid () }, 0 };
      for (; at < d->found.n && d->found.v[at].family == (six ? AF_INET6 : AF_INET); at++)
        if (d->found.v[at].message)
          fwrite (d->found.v[at].message, 1, d->found.v[at].message_len, to);
      if (!d->family || d->family == (six ? AF_INET6 : AF_INET))
        fwrite (&end, 1, sizeof end, to);
    }
  if (fflush (to) != 0 || ferror (to))
    {
      fprintf (stderr, "ss: %s: %s\n", path, strerror (errno));
      _exit (1);
    }
  _exit (d->failed);
}

static void
ss_add_word (struct ss_parse *p, char *word)
{
  p->word = xrealloc (p->word, (p->n + 1) * sizeof *p->word);
  p->word[p->n++] = word;
}

/* The words of a filter file are put before those of the command line. */
static void
ss_filter_file (struct ss_parse *p, const char *path)
{
  FILE *fp = strcmp (path, "-") == 0 ? stdin : fopen (path, "r");
  if (!fp)
    {
      fprintf (stderr, "fopen filter file: %s\n", strerror (errno));
      _exit (255);
    }
  char *text = NULL;
  size_t size = 0;
  if (getdelim (&text, &size, 0, fp) < 0 && ferror (fp))
    {
      fprintf (stderr, "ss: %s: %s\n", path, strerror (errno));
      _exit (255);
    }
  for (char *word; text && (word = strsep (&text, " \t\r\n")); )
    if (*word)
      ss_add_word (p, word);
}

enum { SSX_VSOCK = BOS_OPT_FIRST, SSX_XDP, SSX_TIPC, SSX_TIPCINFO, SSX_TOS, SSX_CGROUP,
       SSX_SOCKOPT, SSX_MAPS, SSX_MAP };

static const struct bos_longopt ss_longopts[] = {
  { "numeric", BOS_NO_ARG, 'n' }, { "resolve", BOS_NO_ARG, 'r' }, { "options", BOS_NO_ARG, 'o' },
  { "extended", BOS_NO_ARG, 'e' }, { "memory", BOS_NO_ARG, 'm' }, { "info", BOS_NO_ARG, 'i' },
  { "processes", BOS_NO_ARG, 'p' }, { "threads", BOS_NO_ARG, 'T' }, { "bpf", BOS_NO_ARG, 'b' },
  { "events", BOS_NO_ARG, 'E' }, { "dccp", BOS_NO_ARG, 'd' }, { "tcp", BOS_NO_ARG, 't' },
  { "sctp", BOS_NO_ARG, 'S' }, { "udp", BOS_NO_ARG, 'u' }, { "raw", BOS_NO_ARG, 'w' },
  { "unix", BOS_NO_ARG, 'x' }, { "tipc", BOS_NO_ARG, SSX_TIPC },
  { "vsock", BOS_NO_ARG, SSX_VSOCK }, { "all", BOS_NO_ARG, 'a' },
  { "listening", BOS_NO_ARG, 'l' }, { "bound-inactive", BOS_NO_ARG, 'B' },
  { "ipv4", BOS_NO_ARG, '4' }, { "ipv6", BOS_NO_ARG, '6' }, { "packet", BOS_NO_ARG, '0' },
  { "family", BOS_REQ_ARG, 'f' }, { "socket", BOS_REQ_ARG, 'A' }, { "query", BOS_REQ_ARG, 'A' },
  { "summary", BOS_NO_ARG, 's' }, { "diag", BOS_REQ_ARG, 'D' }, { "filter", BOS_REQ_ARG, 'F' },
  { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { "context", BOS_NO_ARG, 'Z' },
  { "contexts", BOS_NO_ARG, 'z' }, { "net", BOS_REQ_ARG, 'N' },
  { "tipcinfo", BOS_NO_ARG, SSX_TIPCINFO }, { "tos", BOS_NO_ARG, SSX_TOS },
  { "cgroup", BOS_NO_ARG, SSX_CGROUP }, { "kill", BOS_NO_ARG, 'K' },
  { "no-header", BOS_NO_ARG, 'H' }, { "xdp", BOS_NO_ARG, SSX_XDP }, { "mptcp", BOS_NO_ARG, 'M' },
  { "oneline", BOS_NO_ARG, 'O' }, { "inet-sockopt", BOS_NO_ARG, SSX_SOCKOPT },
  { "no-queues", BOS_NO_ARG, 'Q' }, { "bpf-maps", BOS_NO_ARG, SSX_MAPS },
  { "bpf-map-id", BOS_REQ_ARG, SSX_MAP }, { NULL, 0, 0 } };

static WORD_LIST *ss_words;

/* Read "state X" and "exclude X" at the start of the filter. */
static void
ss_state_words (struct ss_parse *p, struct ss_choice *c)
{
  int any = 0;
  unsigned set = 0;
  while (p->n - p->at > 0)
    {
      int state = strcmp (p->word[p->at], "state") == 0;
      if (!state && strcmp (p->word[p->at], "exclude") != 0
          && strcmp (p->word[p->at], "excl") != 0)
        break;
      if (++p->at == p->n)
        {
          fprintf (stderr, "Command line is not complete. Try option \"help\"\n");
          _exit (255);
        }
      unsigned named = ss_state_set (p->word[p->at++]);
      if (!any++)
        set = state ? 0 : SSS_ALL;
      set = state ? set | named : set & ~named;
    }
  if (any)
    c->states = set;
}

static void
ss_main (int argc, char **argv)
{
  struct ss_choice c = { 0 };
  struct ss_view v = { 0 };
  struct ss_dump d = { 0 };
  struct ss_parse p = { 0 };
  const char *dump_file = NULL, *filter_file = NULL;
  int summary = 0, events = 0, destroy = 0, option;
  bos_getopt g;
  (void) argc;
  (void) argv;
  /* A closed standard output must not become a socket: make writing fail. */
  if (fcntl (STDOUT_FILENO, F_GETFD) < 0)
    dup2 (open ("/dev/null", O_RDONLY), STDOUT_FILENO);
  bos_getopt_init (&g, "ss", "dhalBetuwxnro460spTbEf:mMiA:D:F:vVzZN:KHSOQ", ss_longopts, ss_words);
  g.no_hint = 1;
  while ((option = bos_getopt_next (&g)) != -1)
    switch (option)
      {
      case 'n': v.numeric = 1; break;
      case 'r': v.resolve = 1; break;
      case 'o': v.options = 1; break;
      case 'e': v.extended = v.options = 1; break;
      case 'm': v.memory = 1; break;
      case 'i': v.info = 1; break;
      case 'p': v.processes = 1; break;
      case 'T': v.threads = 1; break;
      case 'b': v.bpf = v.options = 1; break;
      case 'E': events = 1; break;
      case 't': ss_choose_table (&c, SSB (TCP)); break;
      case 'u': ss_choose_table (&c, SSB (UDP)); break;
      case 'w': ss_choose_table (&c, SSB (RAW)); break;
      case 'd': ss_choose_table (&c, SSB (DCCP)); break;
      case 'S': ss_choose_table (&c, SSB (SCTP)); break;
      case 'M': ss_choose_table (&c, SSB (MPTCP)); break;
      case 'x': ss_choose_family (&c, "unix"); break;
      case '0': ss_choose_family (&c, "link"); break;
      case '4': ss_choose_family (&c, "inet"); break;
      case '6': ss_choose_family (&c, "inet6"); break;
      case SSX_VSOCK: ss_choose_family (&c, "vsock"); break;
      case SSX_XDP: ss_choose_family (&c, "xdp"); break;
      case SSX_TIPC: ss_choose_family (&c, "tipc"); break;
      case 'f': ss_choose_family (&c, g.optarg); break;
      case 'A': ss_choose_query (&c, g.optarg); break;
      case 'a': c.states = SSS_ALL; break;
      case 'l': c.states = 1 << SSS_CLOSE | 1 << SSS_LISTEN; break;
      case 'B': c.states = 1 << SSS_BOUND; break;
      case 's': summary = 1; break;
      case 'D':
        if (dump_file)
          {
            fprintf (stderr, "ss: cannot use two dump files\n");
            _exit (255);
          }
        dump_file = g.optarg;
        break;
      case 'F':
        if (filter_file)
          {
            fprintf (stderr, "More than one filter file\n");
            _exit (255);
          }
        filter_file = g.optarg;
        break;
      case 'v':
      case 'V':
        puts ("ss utility, iproute2-6.15.0");
        fflush (stdout);
        _exit (ferror (stdout) != 0);
      case 'z':
      case 'Z':
        /* bash-os has no SELinux. */
        fprintf (stderr, "ss: SELinux is not enabled.\n");
        _exit (1);
      case 'N': ss_enter_net (g.optarg); break;
      case SSX_TIPCINFO: break;
      case SSX_TOS: v.tos = 1; break;
      case SSX_CGROUP: v.cgroup = 1; break;
      case 'K': destroy = 1; break;
      case 'H': v.no_header = 1; break;
      case 'O': v.oneline = 1; break;
      case 'Q': v.no_queues = 1; break;
      case SSX_SOCKOPT: v.sockopt = 1; break;
      case SSX_MAPS: fprintf (stderr, "ss: the storage of BPF maps is not shown\n"); break;
      case SSX_MAP:
        if (!all_digits (g.optarg) || !atoi (g.optarg))
          fprintf (stderr, "ss: invalid BPF map ID %s\n", g.optarg);
        else
          fprintf (stderr, "ss: the storage of BPF maps is not shown\n");
        _exit (255);
      case 'h': ss_usage (0); break;
      default: ss_usage (255);
      }
  if (summary)
    {
      ss_summary ();
      fflush (stdout);
      if (!c.tables && !c.families && !g.noperands)
        _exit (ferror (stdout) != 0);
    }
  struct ss_parse words = { .word = g.operands, .n = g.noperands };
  ss_state_words (&words, &c);
  if (filter_file)
    ss_filter_file (&p, filter_file);
  /* An argument may hold several words of the filter, or none. */
  for (int i = words.at; i < words.n; i++)
    for (char *rest = savestring (words.word[i]), *word; (word = strsep (&rest, " \t\n")); )
      if (*word)
        ss_add_word (&p, word);
  for (int i = 0; i < SS_FAMILIES; i++)
    if (c.families >> i & 1)
      {
        if (!(c.tables & ss_families[i].tables))
          c.tables |= ss_families[i].tables;
        c.usual |= ss_families[i].usual;
      }
  if (!c.tables)
    {
      if (c.queried)
        {
          fprintf (stderr, "ss: no socket tables to show with such filter.\n");
          _exit (0);
        }
      c.tables = SSB_ALL & ~SSB (TIPC);
      c.usual = SSS_CONNECTED;
    }
  p.prefer = c.prefer;
  struct ss_filter *filter = ss_parse_filter (&p);
  d.tables = c.tables;
  if (p.narrowed)
    for (int i = 0; i < SS_FAMILIES; i++)
      if (ss_families[i].family == p.prefer)
        d.tables &= ss_families[i].tables;
  d.states = c.states ? c.states : c.usual;
  d.family = p.narrowed && (p.prefer == AF_INET || p.prefer == AF_INET6) ? p.prefer : c.inet;
  d.tcp_info = v.info;
  d.memory = v.memory;
  d.extended = v.extended;
  d.tos = v.tos;
  d.autobound = p.autobound;
  if (dump_file)
    ss_dump_file (&d, dump_file);
  struct ss_screen screen = { .heading = !v.no_header };
  screen.disabled[SSC_NETID] = !(c.tables & (c.tables - 1));
  screen.disabled[SSC_STATE] = !(d.states & (d.states - 1));
  screen.disabled[SSC_PROCESS] = !v.processes;
  screen.disabled[SSC_RQ] = screen.disabled[SSC_WQ] = v.no_queues;
  if (v.processes)
    ss_find_owners (&v);
  if (events)
    ss_events (&d, &v, filter, &screen);
  ss_read_tables (&d);
  struct ss_rows rows = { 0 };
  unsigned last = 0;
  for (size_t i = 0; i < d.found.n; i++)
    {
      struct ss_record *s = &d.found.v[i];
      /* As in Debian, each kind of packet sockets also brings the other. */
      unsigned with = d.tables & SSB_PACKET ? d.tables | SSB_PACKET : d.tables;
      if (s->table < SST_COUNT && !(with >> s->table & 1))
        continue;
      if (!ss_passes (filter, &d, s) || (destroy && !ss_closed (s)))
        continue;
      /* The associations of an SCTP socket follow it, with its inode. */
      int inet = s->family == AF_INET || s->family == AF_INET6;
      int inner = inet && s->ino && s->ino == last
        && (s->table == SST_SCTP || (s->table == SST_RAW && s->number == IPPROTO_SCTP));
      last = inet ? s->ino : 0;
      ss_add_row (&rows, &v, s, inner);
    }
  ss_print (&rows, &screen);
  fflush (stdout);
  _exit (d.failed || ferror (stdout));
}

int
ss_builtin (WORD_LIST *list)
{
  /* stdout and its error indicator outlive this invocation in Bash. */
  clearerr (stdout);
  ss_words = list;
  return bos_run_apart (list, ss_main);
}

char *ss_doc[] = {
  "Show the sockets of the system, or a summary of them.",
  "",
  "Without options: open sockets of every kind that have a peer.",
  "",
  "  -t, --tcp                 TCP;  -u, --udp;  -w, --raw;  -d, --dccp;",
  "                            -S, --sctp;  -M, --mptcp",
  "  -x, --unix                sockets of the file system;  -0, --packet;",
  "                            --vsock;  --xdp;  --tipc",
  "  -4, --ipv4                only IPv4;  -6, --ipv6 only IPv6",
  "  -f, --family=FAMILY       inet, inet6, link, unix, netlink, vsock, tipc, xdp",
  "                            or help",
  "  -A, --query=QUERY, --socket=QUERY",
  "                            tables by name: all, inet, tcp, mptcp, udp, raw,",
  "                            dccp, sctp, unix, unix_stream, unix_dgram,",
  "                            unix_seqpacket, packet, packet_raw, packet_dgram,",
  "                            netlink, vsock_stream, vsock_dgram, xdp, tipc;",
  "                            with commas between, and ! before one to leave out",
  "  -a, --all                 in every state",
  "  -l, --listening           only those that wait for peers",
  "  -B, --bound-inactive      TCP sockets with a port and nothing more",
  "",
  "  -n, --numeric             ports and protocols as numbers",
  "  -r, --resolve             hosts by name",
  "  -p, --processes           who holds the socket;  -T, --threads each thread",
  "  -o, --options             timers",
  "  -e, --extended            owner, inode, cookie, cgroup and timers",
  "  -m, --memory              memory in use",
  "  -i, --info                what TCP, SCTP and MPTCP know of the connection",
  "      --tos                 type of service, traffic class and priority",
  "      --cgroup              the control group",
  "      --inet-sockopt        options that are set on the socket",
  "  -b, --bpf                 the filter program of packet sockets",
  "  -s, --summary             only count the sockets",
  "  -H, --no-header           no line with the names of the columns",
  "  -Q, --no-queues           no columns for the queues",
  "  -O, --oneline             all of a socket on one line",
  "",
  "  -E, --events              go on and show TCP and UDP sockets as they end",
  "  -K, --kill                close the sockets that are shown",
  "  -N, --net=NAME            look into this network namespace",
  "  -D, --diag=FILE           write the kernel's answer on TCP to FILE",
  "  -F, --filter=FILE         read the filter from FILE, or - for the input",
  "      --tipcinfo, --bpf-maps, --bpf-map-id=ID, -Z, --context, -z, --contexts",
  "                            taken, but there is nothing to show for them",
  "  -h, --help                show this;  -V, --version the version",
  "",
  "FILTER is [ state SET | exclude SET ]... [ EXPRESSION ].",
  "SET is all, connected, synchronized, bucket, big, or one state: established,",
  "syn-sent, syn-recv, fin-wait-1, fin-wait-2, time-wait, closed, close-wait,",
  "last-ack, listening, closing, bound-inactive.",
  "EXPRESSION joins these with and, or, not and ( ), each word on its own:",
  "  src HOST[:PORT]   dst HOST[:PORT]    HOST may be a prefix as 10.0.0.0/8",
  "  sport = :PORT     dport >= :PORT     also != < > <= and eq ne lt gt le ge",
  "  dev = NAME        fwmark = N[/MASK]  cgroup = PATH        autobound",
  "HOST may begin with unix:, link:, netlink:, vsock:, inet: or inet6:.",
  "",
  "When the kernel does not answer on its socket interface, the tables of",
  "/proc/net are read, which know less.",
  (char *) NULL
};

struct builtin bashss_struct = {
  "bashss",
  ss_builtin,
  BUILTIN_ENABLED,
  ss_doc,
  "bashss [options] [filter]",
  0
};
