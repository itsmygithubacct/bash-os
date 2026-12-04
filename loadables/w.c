/* SPDX-License-Identifier: MIT */
/* w.c - minimal w(1)-shape builtin for bash-os.
 *
 * Reads utmp USER_PROCESS records and prints:
 *   USER TTY FROM LOGIN@ IDLE JCPU PCPU WHAT
 *
 * IDLE is approximated from the terminal device access time. JCPU/PCPU/WHAT
 * are approximated from /proc: JCPU sums utime+stime for processes on the
 * same tty_nr, and PCPU comes from the foreground process-group leader when
 * found, otherwise the utmp session leader.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <utmp.h>
#include "bos-utmp.h"
#include <dirent.h>
#include <ctype.h>
#include <sys/stat.h>
#include <arpa/inet.h>

#include "loadables.h"
#include "shim-prog-name.h"

#define BW_PATH "/var/run/utmp"
#define BW_DEV_DIR_DEFAULT "/dev"

typedef struct bw_proc {
  int pid;
  long long tty_nr;
  long long tpgid;
  unsigned long long utime;
  unsigned long long stime;
} bw_proc;

static const char *
bw_env (const char *name, const char *fallback)
{
  const char *s = getenv (name);
  return (s && *s) ? s : fallback;
}

static void
bw_copy_field (char *dst, size_t dstsz, const char *src, size_t srcsz)
{
  size_t n = 0;
  if (dstsz == 0)
    return;
  while (n + 1 < dstsz && n < srcsz && src[n] != '\0')
    {
      dst[n] = src[n];
      n++;
    }
  while (n > 0 && isspace ((unsigned char) dst[n - 1]))
    n--;
  dst[n] = '\0';
}

static int
bw_parse_stat_buf (const char *buf, bw_proc *p)
{
  const char *rp = strrchr (buf, ')');
  char *endp;
  long long nums[12];
  int i;

  if (rp == 0 || rp[1] != ' ')
    return -1;

  const char *s = rp + 2;
  if (*s == '\0')
    return -1;
  s++;                         /* state */

  for (i = 0; i < 12; i++)
    {
      errno = 0;
      nums[i] = strtoll (s, &endp, 10);
      if (s == endp || errno == ERANGE)
        return -1;
      s = endp;
    }

  p->tty_nr = nums[3];         /* field 7 */
  p->tpgid = nums[4];          /* field 8 */
  p->utime = (unsigned long long) nums[10]; /* field 14 */
  p->stime = (unsigned long long) nums[11]; /* field 15 */
  return 0;
}

static int
bw_read_stat (int pid, bw_proc *p)
{
  char path[1024];
  char buf[1024];
  int fd;
  ssize_t n;

  if (snprintf (path, sizeof path, "%s/%d/stat",
                bw_env ("BASHW_PROC_DIR", "/proc"), pid) >= sizeof path)
    return -1;
  fd = open (path, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  n = read (fd, buf, sizeof buf - 1);
  close (fd);
  if (n <= 0)
    return -1;
  buf[n] = '\0';

  memset (p, 0, sizeof *p);
  p->pid = pid;
  return bw_parse_stat_buf (buf, p);
}

static void
bw_read_cmdline (int pid, char *out, size_t cap)
{
  char path[1024];
  int fd;
  ssize_t n;

  if (cap == 0)
    return;
  out[0] = '\0';

  if (snprintf (path, sizeof path, "%s/%d/cmdline",
                bw_env ("BASHW_PROC_DIR", "/proc"), pid) >= sizeof path)
    { snprintf (out, cap, "-"); return; }
  fd = open (path, O_RDONLY | O_CLOEXEC);
  if (fd >= 0)
    {
      n = read (fd, out, cap - 1);
      close (fd);
      if (n > 0)
        {
          ssize_t i;
          for (i = 0; i < n; i++)
            if (out[i] == '\0')
              out[i] = ' ';
          while (n > 0 && out[n - 1] == ' ')
            n--;
          out[n] = '\0';
          if (out[0])
            return;
        }
    }

  if (snprintf (path, sizeof path, "%s/%d/comm",
                bw_env ("BASHW_PROC_DIR", "/proc"), pid) >= sizeof path)
    { snprintf (out, cap, "-"); return; }
  fd = open (path, O_RDONLY | O_CLOEXEC);
  if (fd >= 0)
    {
      n = read (fd, out, cap - 1);
      close (fd);
      if (n > 0)
        {
          if (out[n - 1] == '\n')
            n--;
          out[n] = '\0';
          if (out[0])
            return;
        }
    }

  snprintf (out, cap, "-");
}

static int
bw_pid_from_name (const char *name)
{
  char *endp;
  long v;

  if (name == 0 || !isdigit ((unsigned char) name[0]))
    return -1;
  errno = 0;
  v = strtol (name, &endp, 10);
  if (errno || *endp != '\0' || v <= 0 || v > 99999999L)
    return -1;
  return (int) v;
}

static void
bw_resolve_tty (const char *raw, char *out, size_t outsz)
{
  int n;

  if (outsz == 0)
    return;
  if (raw == 0 || *raw == '\0')
    {
      out[0] = '\0';
      return;
    }

  if (raw[0] == '/')
    n = snprintf (out, outsz, "%s", raw);
  else
    n = snprintf (out, outsz, "%s/%s",
                  bw_env ("BASHW_DEV_DIR", BW_DEV_DIR_DEFAULT), raw);
  if (n < 0)
    out[0] = '\0';
}

static void
bw_format_duration (time_t secs, char *out, size_t outsz)
{
  long long s;

  if (outsz == 0)
    return;
  if (secs < 0)
    secs = 0;
  s = (long long) secs;

  if (s < 60)
    snprintf (out, outsz, "%llus", (unsigned long long) s);
  else if (s < 60 * 60)
    snprintf (out, outsz, "%02llu:%02llu",
              (unsigned long long) (s / 60),
              (unsigned long long) (s % 60));
  else if (s < 24 * 60 * 60)
    snprintf (out, outsz, "%02llu:%02llu",
              (unsigned long long) (s / 3600),
              (unsigned long long) ((s / 60) % 60));
  else
    snprintf (out, outsz, "%lludays", (unsigned long long) (s / 86400));
}

static void
bw_idle_for_line (const char *line, char *out, size_t outsz)
{
  char path[512];
  struct stat st;
  time_t now;

  if (outsz == 0)
    return;
  snprintf (out, outsz, "?");
  bw_resolve_tty (line, path, sizeof path);
  if (path[0] == '\0' || stat (path, &st) < 0)
    return;
  now = time (NULL);
  if (now == (time_t) -1)
    return;
  bw_format_duration (now - st.st_atime, out, outsz);
}

static void
bw_proc_totals (const bw_proc *leader, unsigned long long *jcpu_ticks,
                unsigned long long *pcpu_ticks, int *fg_pid)
{
  DIR *d;
  struct dirent *de;

  *jcpu_ticks = 0;
  *pcpu_ticks = leader->utime + leader->stime;
  *fg_pid = leader->pid;

  if (leader->tty_nr <= 0)
    {
      *jcpu_ticks = leader->utime + leader->stime;
      return;
    }

  d = opendir (bw_env ("BASHW_PROC_DIR", "/proc"));
  if (d == 0)
    {
      *jcpu_ticks = leader->utime + leader->stime;
      return;
    }

  while ((de = readdir (d)) != 0)
    {
      int pid = bw_pid_from_name (de->d_name);
      bw_proc p;
      if (pid < 0 || bw_read_stat (pid, &p) < 0)
        continue;
      if (p.tty_nr != leader->tty_nr)
        continue;
      *jcpu_ticks += p.utime + p.stime;
      if (p.tpgid == p.pid)
        {
          *fg_pid = p.pid;
          *pcpu_ticks = p.utime + p.stime;
        }
    }

  closedir (d);
}

/* Assemble records across short reads and retry interrupted reads. */
static ssize_t
bw_read_record (int fd, struct utmp *u)
{
  size_t used = 0;
  while (used < sizeof *u)
    {
      ssize_t n = read (fd, (char *) u + used, sizeof *u - used);
      if (n < 0 && errno == EINTR)
        continue;
      if (n < 0)
        return -1;
      if (n == 0)
        break;
      used += (size_t) n;
    }
  return (ssize_t) used;
}

/* The uptime and load files share the process root used for session data. */
static int
bw_print_header (size_t users)
{
  char path[1024], clockbuf[16];
  double up, load[3];
  long long minutes, days, hours;
  FILE *fp;
  time_t now = time (NULL);
  struct tm tm;

  if (now == (time_t) -1 || !localtime_r (&now, &tm)
      || !strftime (clockbuf, sizeof clockbuf, "%H:%M:%S", &tm))
    return -1;
  if (snprintf (path, sizeof path, "%s/uptime", bw_env ("BASHW_PROC_DIR", "/proc")) >= sizeof path)
    return -1;
  fp = fopen (path, "r");
  if (!fp) return -1;
  if (fscanf (fp, "%lf", &up) != 1 || !(up >= 0 && up < 1e12))
    { fclose (fp); return -1; }
  fclose (fp);
  if (snprintf (path, sizeof path, "%s/loadavg", bw_env ("BASHW_PROC_DIR", "/proc")) >= sizeof path)
    return -1;
  fp = fopen (path, "r");
  if (!fp) return -1;
  if (fscanf (fp, "%lf %lf %lf", &load[0], &load[1], &load[2]) != 3)
    { fclose (fp); return -1; }
  fclose (fp);

  minutes = (long long) ((up + 30) / 60);
  days = minutes / (24 * 60);
  hours = minutes / 60 % 24;
  minutes %= 60;
  printf (" %s up ", clockbuf);
  if (days) printf ("%lld day%s, ", days, days == 1 ? "" : "s");
  if (days || hours) printf ("%2lld:%02lld", hours, minutes);
  else printf ("%lld min", minutes);
  printf (",  %zu user%s,  load average: %.2f, %.2f, %.2f\n",
          users, users == 1 ? "" : "s", load[0], load[1], load[2]);
  return 0;
}

/* procps's usage block for an option error, in our own words (a6-074). */
static void
bw_bad_usage (void)
{
  fputs ("\nUsage:\n"
         " w [options] [user]\n"
         "\nOptions:\n"
         " -h, --no-header     leave out the header\n"
         " -u, --no-current    accepted; ignores the caller's user name\n"
         " -s, --short         leave out LOGIN@, JCPU and PCPU\n"
         " -f, --from          toggle the FROM column\n"
         " -o, --old-style     blank zero times, as old w did\n"
         " -i, --ip-addr       show the IP address in FROM\n"
         " -p, --pids          show the session and process IDs in WHAT\n"
         "\n     --help     show help\n"
         " -V, --version  show the version\n", stderr);
}

/* A CPU time in seconds; old style leaves zero blank. */
static void
bw_print_cpu (unsigned long long s, int old_style)
{
  if (old_style && s == 0)
    printf ("%-6s ", "");
  else
    printf ("%llus  ", s);
}

int
w_builtin (WORD_LIST *list)
{
  int no_header = 0, short_fmt = 0, show_from = 1;
  int old_style = 0, ip_addr = 0, show_pids = 0;
  int explicit_file = 0;
  const char *path = BW_PATH;
  const char *selected_user = NULL;

  while (list && list->word->word[0] == '-' && list->word->word[1])
    {
      const char *w = list->word->word;
      if (!strcmp (w, "--"))
        { list = list->next; break; }
      if (!strcmp (w, "--help"))
        {
          puts ("Usage: w [-h|-H|--no-header] [-s] [-f] [--file FILE] [USER]\n"
                "List logged-in users with w(1)-shape output.\n\n"
                "  -h, -H, --no-header  suppress both header lines\n"
                "  -s, --short          leave out LOGIN@, JCPU and PCPU\n"
                "  -f, --from           toggle the FROM column (shown by default)\n"
                "  -o, --old-style      leave zero JCPU and PCPU blank\n"
                "  -u, --no-current     accepted for procps compatibility\n"
                "  -i, --ip-addr        show the recorded IP address in FROM\n"
                "  -p, --pids           prefix WHAT with SESSION-PID/PROCESS-PID\n"
                "  --file FILE         read an explicit utmp file\n"
                "  USER                show only this user (never a filename)\n"
                "  --help              show this help\n"
                "  -V, --version       show the bash-loadable version\n\n"
                "BASHW_PROC_DIR and BASHW_DEV_DIR select process and tty roots.\n"
                "Defaults: /var/run/utmp, /proc, /dev.");
          return sh_chkwrite (EXECUTION_SUCCESS);
        }
      if (!strcmp (w, "--version") || !strcmp (w, "-V"))
        {
          puts ("w 1.0 (bash-loadable)");
          return sh_chkwrite (EXECUTION_SUCCESS);
        }
      if (!strcmp (w, "--file"))
        {
          list = list->next;
          if (!list || !list->word->word[0])
            { builtin_error ("--file requires a path"); return EXECUTION_FAILURE; }
          explicit_file = 1;
          path = list->word->word;
          list = list->next;
          continue;
        }
      if (!strcmp (w, "--no-header"))
        { no_header = 1; list = list->next; continue; }
      if (!strcmp (w, "--short"))
        { short_fmt = 1; list = list->next; continue; }
      if (!strcmp (w, "--from"))
        { show_from = !show_from; list = list->next; continue; }
      if (!strcmp (w, "--old-style"))
        { old_style = 1; list = list->next; continue; }
      if (!strcmp (w, "--no-current"))
        { list = list->next; continue; }
      if (!strcmp (w, "--ip-addr"))
        { ip_addr = 1; list = list->next; continue; }
      if (!strcmp (w, "--pids"))
        { show_pids = 1; list = list->next; continue; }
      if (w[1] != '-' && strspn (w + 1, "hHsfouip") == strlen (w + 1))
        {
          /* -s drops LOGIN@, JCPU and PCPU; -f toggles FROM. */
          for (const char *c = w + 1; *c; c++)
            if (*c == 's') short_fmt = 1;
            else if (*c == 'f') show_from = !show_from;
            else if (*c == 'o') old_style = 1;
            else if (*c == 'i') ip_addr = 1;
            else if (*c == 'p') show_pids = 1;
            else if (*c == 'u') ;
            else no_header = 1;
          list = list->next;
          continue;
        }
      fflush (stdout);
      if (w[1] == '-')
        fprintf (stderr, "%s: unrecognized option '%s'\n", bos_shim_prog_name ("w"), w);
      else
        fprintf (stderr, "%s: invalid option -- '%c'\n", bos_shim_prog_name ("w"),
                 w[1 + strspn (w + 1, "hHsfouip")]);
      bw_bad_usage ();
      return EXECUTION_FAILURE;
    }

  if (list)
    {
      selected_user = list->word->word;
      if (list->next)
        {
          builtin_error ("too many operands");
          return EXECUTION_FAILURE;
        }
    }

  int fd = open (path, O_RDONLY | O_CLOEXEC);
  if (fd < 0 && (explicit_file || errno != ENOENT))
    {
      builtin_error ("%s: %s", path, strerror (errno));
      return EXECUTION_FAILURE;
    }

  struct utmp *records = NULL, u;
  size_t count = 0, capacity = 0, users = 0, index = 0;
  ssize_t n = 0;
  while (fd >= 0 && (n = bw_read_record (fd, &u)) == (ssize_t) sizeof u)
    {
      if (count == capacity)
        {
          size_t next = capacity ? capacity * 2 : 32;
          struct utmp *tmp;
          if (next < capacity || next > (size_t) -1 / sizeof *records
              || !(tmp = realloc (records, next * sizeof *records)))
            { builtin_error ("out of memory"); free (records); close (fd); return EXECUTION_FAILURE; }
          records = tmp;
          capacity = next;
        }
      records[count++] = u;
      if (u.ut_type == USER_PROCESS) users++;
    }
  if (n != 0)
    {
      builtin_error ("%s: %s", path, n < 0 ? strerror (errno) : "incomplete utmp record");
      free (records); close (fd); return EXECUTION_FAILURE;
    }
  if (fd >= 0) close (fd);

  if (!no_header)
    {
      /* A process root without uptime or loadavg (a private BASHW_PROC_DIR
         tree, say) still lists sessions: only the summary line is omitted. */
      bw_print_header (users);
      printf ("%-8s %-8s ", "USER", "TTY");
      if (show_from) printf ("%-16s ", "FROM");
      if (!short_fmt) printf ("%-7s ", "LOGIN@");
      printf ("%-5s ", "IDLE");
      if (!short_fmt) printf ("%-6s %-6s ", "JCPU", "PCPU");
      printf ("%s\n", "WHAT");
    }

  long clk_tck = sysconf (_SC_CLK_TCK);
  if (clk_tck <= 0)
    clk_tck = 100;

  while (index < count)
    {
      u = records[index++];
      char user[UT_NAMESIZE + 1];
      char line[UT_LINESIZE + 1];
      char host[UT_HOSTSIZE + 1];
      char login_at[16] = "?";
      char idle[16] = "?";
      char cmd[256];
      bw_proc leader;
      unsigned long long jcpu_ticks = 0, pcpu_ticks = 0;
      unsigned long long jcpu_sec = 0, pcpu_sec = 0;
      int fg_pid;
      time_t t;
      struct tm tm;

      if (u.ut_type != USER_PROCESS)
        continue;

      bw_copy_field (user, sizeof user, u.ut_user, UT_NAMESIZE);
      if (selected_user && strcmp (selected_user, user))
        continue;
      bw_copy_field (line, sizeof line, u.ut_line, UT_LINESIZE);
      bw_copy_field (host, sizeof host, u.ut_host, UT_HOSTSIZE);
      if (ip_addr && (u.ut_addr_v6[0] || u.ut_addr_v6[1] || u.ut_addr_v6[2] || u.ut_addr_v6[3]))
        {
          /* -i shows the recorded address instead of the host name. */
          if (u.ut_addr_v6[1] || u.ut_addr_v6[2] || u.ut_addr_v6[3])
            inet_ntop (AF_INET6, u.ut_addr_v6, host, sizeof host);
          else
            inet_ntop (AF_INET, u.ut_addr_v6, host, sizeof host);
        }
      if (host[0] == '\0')
        strcpy (host, "(none)");
      bw_idle_for_line (line, idle, sizeof idle);

      t = (time_t) u.ut_tv.tv_sec;
      if (localtime_r (&t, &tm) != 0)
        strftime (login_at, sizeof login_at, "%H:%M", &tm);

      if (bw_read_stat (u.ut_pid, &leader) == 0)
        {
          bw_proc_totals (&leader, &jcpu_ticks, &pcpu_ticks, &fg_pid);
          jcpu_sec = jcpu_ticks / (unsigned long) clk_tck;
          pcpu_sec = pcpu_ticks / (unsigned long) clk_tck;
          bw_read_cmdline (fg_pid, cmd, sizeof cmd);
        }
      else
        {
          fg_pid = -1;
          strcpy (cmd, "-");
        }

      printf ("%-8.8s %-8.8s ", user, line);
      if (show_from) printf ("%-16.16s ", host);
      if (!short_fmt) printf ("%-7s ", login_at);
      printf ("%-5s ", idle);
      if (!short_fmt)
        {
          bw_print_cpu (jcpu_sec, old_style);
          bw_print_cpu (pcpu_sec, old_style);
        }
      if (show_pids && fg_pid >= 0)
        printf ("%d/%d ", (int) u.ut_pid, fg_pid);
      printf ("%.60s\n", cmd);
    }

  free (records);
  return sh_chkwrite (EXECUTION_SUCCESS);
}

char *w_doc[] = {
  "List logged-in users with w(1)-shape output.",
  "",
  "    w [-h|-H|--no-header] [--file FILE] [USER]",
  "",
  "    -h, -H, --no-header  suppress both header lines",
  "    --file FILE         alternate utmp path (default /var/run/utmp)",
  "",
  "    USER                exact user selector; never interpreted as a path",
  "    --help, --version   show help or implementation version on stdout",
  "",
  "Private fixtures must use --file FILE; legacy positional FILE is retired.",
  "BASHW_PROC_DIR and BASHW_DEV_DIR override /proc and /dev respectively.",
  "",
  "Columns: USER TTY FROM LOGIN@ IDLE JCPU PCPU WHAT. IDLE is approximated",
  "from the terminal device access time; JCPU/PCPU/WHAT are approximated",
  "from /proc when the utmp session leader is still present.",
  (char *)NULL
};

struct builtin w_struct = {
  "w",
  w_builtin,
  BUILTIN_ENABLED,
  w_doc,
  "w [-h|-H|--no-header] [--file FILE] [USER]",
  0
};
