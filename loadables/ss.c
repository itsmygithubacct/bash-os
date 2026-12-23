/* SPDX-License-Identifier: MIT */
/* ss.c: show sockets.
 *
 * ss is the last part of this file, with loadables/common/ss-records.h (the
 * tables of the kernel), ss-filter.h (the filter) and ss-show.h (the rows). It
 * runs in a process of its own. Written from ss(8), sock_diag(7), the user
 * headers of the kernel and the output of Debian's ss.
 *
 * It asks the kernel through NETLINK_SOCK_DIAG and reads /proc/net where that
 * does not answer. It needs no privileges; -p leaves out processes whose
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

#define BSS_BUFSZ 32768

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
