/* SPDX-License-Identifier: MIT */
/* bashnetstat.c — netstat(8) surface (legacy column headers) on top of
 *                  bashss's sock_diag + /proc/net machinery.
 *
 * Sibling of bashss.c.  Provides the legacy netstat column layout
 * (Proto / Recv-Q / Send-Q / Local / Foreign / State / PID-Program).
 * Reuses the bss_opts + bss_run helpers exported from bashss.c so
 * the transport and pid-map logic stay in one place.
 *
 *   bashnetstat [-t] [-u] [-x] [-l] [-a] [-n] [-p] [-h | --help] [--version]
 *
 * Verb semantics match bashss with one delta: legacy_columns=1, so the
 * header line uses "Proto / Recv-Q / Send-Q / Local Address / Foreign
 * Address / State" rather than the ss-style "Netid / State / Recv-Q ..."
 * ordering.
 *
 * Source counterpart: research/refs/busybox/networking/netstat.c.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <arpa/inet.h>
#include <net/if.h>
#include <net/route.h>
#include <sys/ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "loadables.h"

struct bss_opts
{
  int show_tcp;
  int show_udp;
  int show_unix;
  int listen_only;
  int all_states;
  int show_pid;
  int numeric;
  int legacy_columns;
  int no_header;
  int show_netlink;  /* ss only; left 0 */
  int nl_names;      /* ss only; left 0 */
};

extern int bss_run (struct bss_opts *o);

static int
routes (void)
{
  FILE *f = fopen ("/proc/net/route", "r");
  if (!f) return 1;
  char line[512], iface[IFNAMSIZ];
  puts ("Kernel IP routing table");
  puts ("Destination     Gateway         Genmask         Flags   MSS Window  irtt Iface");
  while (fgets (line, sizeof line, f)) {
    unsigned dest, gw, mask, flags, mtu, window, irtt;
    if (sscanf (line, "%15s %x %x %x %*u %*u %*u %x %u %u %u",
                iface, &dest, &gw, &flags, &mask, &mtu, &window, &irtt) != 8) continue;
    char d[INET_ADDRSTRLEN], g[INET_ADDRSTRLEN], m[INET_ADDRSTRLEN], fl[8];
    snprintf (fl, sizeof fl, "%s%s%s%s", flags & RTF_UP ? "U" : "",
              flags & RTF_GATEWAY ? "G" : "", flags & RTF_HOST ? "H" : "",
              flags & RTF_REJECT ? "!" : "");
    printf ("%-15s %-15s %-15s %-6s %4u %-7u %4u %s\n",
            inet_ntop (AF_INET, &dest, d, sizeof d), inet_ntop (AF_INET, &gw, g, sizeof g),
            inet_ntop (AF_INET, &mask, m, sizeof m), fl, mtu, window, irtt, iface);
  }
  return fclose (f) != 0;
}

static int
interfaces (void)
{
  FILE *f = fopen ("/proc/net/dev", "r");
  if (!f) return 1;
  int fd = socket (AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) { fclose (f); return 1; }
  char line[1024];
  puts ("Kernel Interface table");
  puts ("Iface             MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg");
  while (fgets (line, sizeof line, f)) {
    struct ifreq req = {0};
    unsigned long long rp, re, rd, ro, tp, te, td, to;
    if (sscanf (line, " %15[^:]: %*s %llu %llu %llu %llu %*s %*s %*s %*s %llu %llu %llu %llu",
                req.ifr_name, &rp, &re, &rd, &ro, &tp, &te, &td, &to) != 9) continue;
    if (ioctl (fd, SIOCGIFMTU, &req) < 0) continue;
    int mtu = req.ifr_mtu;
    if (ioctl (fd, SIOCGIFFLAGS, &req) < 0) continue;
    unsigned flags = req.ifr_flags;
    printf ("%-13s %7d %8llu %6llu %6llu %6llu %8llu %6llu %6llu %6llu %s%s%s%s%s\n",
            req.ifr_name, mtu, rp, re, rd, ro, tp, te, td, to, flags & IFF_BROADCAST ? "B" : "",
            flags & IFF_LOOPBACK ? "L" : "", flags & IFF_MULTICAST ? "M" : "",
            flags & IFF_RUNNING ? "R" : "", flags & IFF_UP ? "U" : "");
  }
  close (fd);
  return fclose (f) != 0;
}

static int
statistics (const char *path)
{
  FILE *f = fopen (path, "r");
  if (!f) return 1;
  char *names = NULL, *values = NULL;
  size_t nc = 0, vc = 0;
  while (getline (&names, &nc, f) > 0 && getline (&values, &vc, f) > 0) {
    char *n, *v;
    char *group = strtok_r (names, " \n", &n);
    if (!group || !strtok_r (values, " \n", &v)) continue;
    puts (group);
    char *key, *value;
    while ((key = strtok_r (NULL, " \n", &n)) && (value = strtok_r (NULL, " \n", &v)))
      printf ("    %s: %s\n", key, value);
  }
  free (names); free (values);
  return fclose (f) != 0;
}

int
netstat_builtin (WORD_LIST *list)
{
  struct bss_opts o;
  memset (&o, 0, sizeof o);
  o.numeric = 1;
  o.legacy_columns = 1;
  /* stdio belongs to the persistent shell. A previous redirected call can
   * leave its error indicator set even after Bash restores stdout. */
  clearerr (stdout);

  int explicit_family = 0, table = 0;
  for (WORD_LIST *p = list; p; p = p->next)
    {
      const char *w = p->word->word;
      if (strcmp (w, "-h") == 0 || strcmp (w, "--help") == 0)
        { builtin_usage (); return EXECUTION_SUCCESS; }
      if (strcmp (w, "--version") == 0 || strcmp (w, "-V") == 0)
        {
          printf ("netstat (bash-os) 1.0\n");
          return fflush (stdout) == 0 && !ferror (stdout)
                 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
        }
      /* net-tools long-option aliases, so `bashnetstat --tcp --listening`
       * works like the real netstat(8) instead of being mis-parsed as a
       * cluster of short flags. Spellings match net-tools exactly. */
      if (strcmp (w, "--route") == 0)      { table = 'r'; continue; }
      if (strcmp (w, "--interfaces") == 0) { table = 'i'; continue; }
      if (strcmp (w, "--statistics") == 0) { table = 's'; continue; }
      if (strcmp (w, "--tcp") == 0)       { o.show_tcp = 1;  explicit_family = 1; continue; }
      if (strcmp (w, "--udp") == 0)       { o.show_udp = 1;  explicit_family = 1; continue; }
      if (strcmp (w, "--unix") == 0)      { o.show_unix = 1; explicit_family = 1; continue; }
      if (strcmp (w, "--listening") == 0) { o.listen_only = 1; continue; }
      if (strcmp (w, "--all") == 0)       { o.all_states = 1;  continue; }
      if (strcmp (w, "--numeric") == 0)   { o.numeric = 1;     continue; }
      if (strcmp (w, "--programs") == 0)  { o.show_pid = 1;    continue; }
      if (w[0] != '-' || w[1] == 0)
        {
          builtin_error ("unknown argument: %s", w);
          builtin_usage ();
          return EX_USAGE;
        }
      /* Any unmatched long option ('--foo') would otherwise fall into the
         short-flag cluster loop below, where the leading '-' of the '--'
         hits the default case and prints a useless 'unknown flag: --' that
         drops the actual token. Route long-option misses to a real error
         that names what the user typed. */
      if (w[1] == '-')
        {
          builtin_error ("unknown option: %s", w);
          builtin_usage ();
          return EX_USAGE;
        }
      for (const char *c = w + 1; *c; c++)
        {
          switch (*c)
            {
            case 'r': case 'i': case 's': table = *c; break;
            case 't': o.show_tcp = 1; explicit_family = 1; break;
            case 'u': o.show_udp = 1; explicit_family = 1; break;
            case 'x': o.show_unix = 1; explicit_family = 1; break;
            case 'l': o.listen_only = 1; break;
            case 'a': o.all_states = 1; break;
            case 'n': o.numeric = 1; break;
            case 'p': o.show_pid = 1; break;
            default:
              builtin_error ("unknown flag: -%c", *c);
              builtin_usage ();
              return EX_USAGE;
            }
        }
    }

  /* netstat with no -t/-u/-x defaults to showing TCP + UDP + unix,
   * matching the GNU netstat behaviour the busybox port mimics. */
  if (!explicit_family)
    {
      o.show_tcp = 1;
      o.show_udp = 1;
      o.show_unix = 1;
    }


  int rc;
  switch (table) {
    case 'r': rc = routes (); break;
    case 'i': rc = interfaces (); break;
    case 's': rc = statistics ("/proc/net/snmp") || statistics ("/proc/net/netstat"); break;
    default: rc = bss_run (&o); break;
  }
  /* bss_run writes through stdio, so detect both buffered and immediate
   * output failures before Bash restores a caller's redirection. */
  if (fflush (stdout) == EOF || ferror (stdout))
    rc = -1;
  return rc == 0 && fflush (stdout) == 0 && !ferror (stdout) ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

char *netstat_doc[] = {
  "Show network connections and listening sockets, in netstat's legacy columns.",
  "",
  "    netstat [-t] [-u] [-x] [-l] [-a] [-n] [-p]",
  "    netstat -r | -i | -s    show routes, interfaces, or protocol statistics",
  "    netstat -h | --help",
  "    netstat --version",
  "",
  "net-tools long aliases are also accepted: --tcp, --udp, --unix,",
  "--listening, --all, --numeric, --programs.",
  "",
  "The same flags as ss; output uses Proto/Recv-Q/Send-Q/Local/",
  "Foreign/State columns. With no family flag, shows TCP + UDP + unix.",
  (char *) NULL
};

struct builtin bashnetstat_struct = {
  "bashnetstat",
  netstat_builtin,
  BUILTIN_ENABLED,
  netstat_doc,
  "bashnetstat [-t|-u|-x] [-l|-a] [-n] [-p]",
  0
};
