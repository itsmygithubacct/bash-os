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
 * Column widths and the time-field shapes follow procps-ng 4.0.4 w as
 * shipped by Debian 13: USER and TTY are 9 wide, FROM 16, LOGIN@ 8, then
 * three 7-wide interval fields and a space before WHAT, which is cut to the
 * terminal width (COLUMNS, else 512) less the fixed columns.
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
#include <sys/ioctl.h>
#include <stdint.h>
#include <arpa/inet.h>

#include "loadables.h"
#include "shim-prog-name.h"

#define BW_PATH "/var/run/utmp"
#define BW_DEV_DIR_DEFAULT "/dev"
#define BW_USERLEN 8
#define BW_FROMLEN 16
#define BW_CMD_MIN 7
#define BW_CMD_MAX 512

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

/* A 7-column interval: seconds with hundredths under a minute, then
   minutes:seconds, then hours:minutes with an "m" suffix, then whole days
   from 48 hours on.  Old style blanks a minute or less and swaps which of
   the two colon forms carries the suffix. */
static void
bw_print_ival7 (long long t, unsigned centi, int old_style)
{
  if (t < 0)
    fputs ("   ?   ", stdout);
  else if (t >= 48LL * 60 * 60)
    printf (" %2lludays", (unsigned long long) (t / (24 * 60 * 60)));
  else if (t >= 60 * 60)
    printf (old_style ? " %2llu:%02u " : " %2llu:%02um",
            (unsigned long long) (t / 3600), (unsigned) ((t / 60) % 60));
  else if (t > 60)
    printf (old_style ? " %2llu:%02um" : " %2llu:%02u ",
            (unsigned long long) (t / 60), (unsigned) (t % 60));
  else if (old_style)
    fputs ("       ", stdout);
  else
    printf (" %2llu.%02us", (unsigned long long) t, centi % 100);
}

/* A CPU total in clock ticks as a 7-column interval. */
static void
bw_print_ticks (unsigned long long ticks, long hz, int old_style)
{
  bw_print_ival7 ((long long) (ticks / (unsigned long long) hz),
                  (unsigned) ((ticks % (unsigned long long) hz) * 100 / (unsigned long long) hz),
                  old_style);
}

/* Seconds since the terminal was last read; 0 when it cannot be stat'ed. */
static long long
bw_idle_seconds (const char *line)
{
  char path[512];
  struct stat st;
  time_t now;

  bw_resolve_tty (line, path, sizeof path);
  if (path[0] == '\0' || stat (path, &st) < 0)
    return 0;
  now = time (NULL);
  if (now == (time_t) -1)
    return 0;
  return (long long) (now - st.st_atime);
}

/* An 8-column login time: HH:MM within the last 12 hours or the same day,
   weekday and hour within six days, otherwise day, month and year. */
static void
bw_print_login (time_t logt)
{
  char buf[16];
  struct tm lt, nt;
  time_t now = time (NULL);

  if (!localtime_r (&logt, &lt) || !localtime_r (&now, &nt))
    { fputs ("   ?    ", stdout); return; }
  if (now - logt > 12 * 60 * 60 && lt.tm_yday != nt.tm_yday)
    {
      if (now - logt > 6 * 24 * 60 * 60)
        {
          if (!strftime (buf, sizeof buf, "%b", &lt)) strcpy (buf, "???");
          printf (" %02d%3s%02d", lt.tm_mday, buf, lt.tm_year % 100);
        }
      else
        {
          if (!strftime (buf, sizeof buf, "%a", &lt)) strcpy (buf, "???");
          printf (" %3s%02d  ", buf, lt.tm_hour);
        }
    }
  else
    printf (" %02d:%02d  ", lt.tm_hour, lt.tm_min);
}

/* A FROM field of exactly WIDTH columns: printable non-blank characters up
   to the first other one, which shows as '-'; an empty name shows as '-'. */
static void
bw_print_from (const char *host, size_t len, int width)
{
  int n = 0;
  size_t i;

  for (i = 0; i < len && n < width && host[i]; i++)
    {
      unsigned char c = (unsigned char) host[i];
      if (isprint (c) && c != ' ')
        { putchar (c); n++; }
      else
        { putchar ('-'); n++; break; }
    }
  if (n == 0)
    { putchar ('-'); n++; }
  while (n++ < width)
    putchar (' ');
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

  minutes = (long long) (up / 60);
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
         " -t, --terminal      accepted: terminals are what is shown\n"
         " -f, --from          toggle the FROM column\n"
         " -o, --old-style     old-style times: a minute or less is blank\n"
         " -i, --ip-addr       show the IP address in FROM\n"
         " -p, --pids          show the session and process IDs in WHAT\n"
         "\n     --help     show help\n"
         " -V, --version  show the version\n", stderr);
}

/* Room left for WHAT: the terminal width when stdout is one, else COLUMNS,
   else the maximum, less the fixed columns; never under 7 or over 512. */
static int
bw_cmd_width (int show_from, int long_fmt)
{
  struct winsize ws;
  const char *cols;
  long w;

  if (ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) != -1 && ws.ws_col > 0)
    w = ws.ws_col;
  else if ((cols = getenv ("COLUMNS")) != NULL)
    w = atol (cols);
  else
    w = BW_CMD_MAX;
  if (w < BW_CMD_MIN) w = BW_CMD_MIN;
  if (w > BW_CMD_MAX) w = BW_CMD_MAX;
  w -= 21 + BW_USERLEN + (show_from ? BW_FROMLEN : 0) + (long_fmt ? 20 : 0);
  if (w < BW_CMD_MIN) w = BW_CMD_MIN;
  return (int) w;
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
                "  -o, --old-style      old-style times: a minute or less is blank\n"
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
      if (!strcmp (w, "--no-current") || !strcmp (w, "--terminal"))
        { list = list->next; continue; }
      if (!strcmp (w, "--ip-addr"))
        { ip_addr = 1; list = list->next; continue; }
      if (!strcmp (w, "--pids"))
        { show_pids = 1; list = list->next; continue; }
      if (w[1] != '-' && strspn (w + 1, "hHsfouipt") == strlen (w + 1))
        {
          /* -s drops LOGIN@, JCPU and PCPU; -f toggles FROM. */
          for (const char *c = w + 1; *c; c++)
            if (*c == 's') short_fmt = 1;
            else if (*c == 'f') show_from = !show_from;
            else if (*c == 'o') old_style = 1;
            else if (*c == 'i') ip_addr = 1;
            else if (*c == 'p') show_pids = 1;
            else if (*c == 'u' || *c == 't') ;
            else no_header = 1;
          list = list->next;
          continue;
        }
      fflush (stdout);
      if (w[1] == '-')
        fprintf (stderr, "%s: unrecognized option '%s'\n", bos_shim_prog_name ("w"), w);
      else
        fprintf (stderr, "%s: invalid option -- '%c'\n", bos_shim_prog_name ("w"),
                 w[1 + strspn (w + 1, "hHsfouipt")]);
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
      printf ("%-*s TTY      ", BW_USERLEN, "USER");
      if (show_from) printf ("%-*s", BW_FROMLEN, "FROM");
      fputs (short_fmt ? "   IDLE WHAT\n"
                       : " LOGIN@   IDLE   JCPU   PCPU  WHAT\n", stdout);
    }

  long clk_tck = sysconf (_SC_CLK_TCK);
  if (clk_tck <= 0)
    clk_tck = 100;
  int cmd_width = bw_cmd_width (show_from, !short_fmt);

  while (index < count)
    {
      u = records[index++];
      char user[UT_NAMESIZE + 1];
      char line[UT_LINESIZE + 1];
      char host[UT_HOSTSIZE + 1];
      char cmd[BW_CMD_MAX + 1];
      bw_proc leader;
      unsigned long long jcpu_ticks = 0, pcpu_ticks = 0;
      int fg_pid, width;
      size_t k;

      if (u.ut_type != USER_PROCESS)
        continue;

      bw_copy_field (user, sizeof user, u.ut_user, UT_NAMESIZE);
      if (selected_user && strcmp (selected_user, user))
        continue;
      /* The terminal name stops at the first byte that is neither
         alphanumeric nor '/', as procps cleans a garbled ut_line. */
      bw_copy_field (line, sizeof line, u.ut_line, UT_LINESIZE);
      for (k = 0; line[k]; k++)
        if (!isalnum ((unsigned char) line[k]) && line[k] != '/')
          { line[k] = '\0'; break; }
      bw_copy_field (host, sizeof host, u.ut_host, UT_HOSTSIZE);
      if (ip_addr)
        {
          /* -i shows the recorded address instead of the host name; an
             IPv4-mapped IPv6 address prints as plain IPv4. */
          uint32_t a6[4];
          char abuf[INET6_ADDRSTRLEN];
          memcpy (a6, u.ut_addr_v6, sizeof a6);
          if (a6[0] == 0 && a6[1] == 0 && a6[2] == htonl (0xffff))
            { a6[0] = a6[3]; a6[2] = a6[3] = 0; }
          abuf[0] = '\0';
          if (a6[1] || a6[2] || a6[3])
            { if (!inet_ntop (AF_INET6, a6, abuf, sizeof abuf)) abuf[0] = '\0'; }
          else if (a6[0])
            { if (!inet_ntop (AF_INET, a6, abuf, sizeof abuf)) abuf[0] = '\0'; }
          if (abuf[0])
            snprintf (host, sizeof host, "%s", abuf);
        }

      if (bw_read_stat (u.ut_pid, &leader) == 0)
        {
          bw_proc_totals (&leader, &jcpu_ticks, &pcpu_ticks, &fg_pid);
          bw_read_cmdline (fg_pid, cmd, sizeof cmd);
        }
      else
        {
          fg_pid = -1;
          strcpy (cmd, "-");
        }

      printf ("%-*.*s%-9.8s", BW_USERLEN + 1, BW_USERLEN, user, line);
      if (show_from)
        bw_print_from (host, strlen (host), BW_FROMLEN);
      if (!short_fmt)
        bw_print_login ((time_t) u.ut_tv.tv_sec);
      if (u.ut_line[0] == ':')
        fputs (" ?xdm? ", stdout);   /* no terminal to measure idle time */
      else
        bw_print_ival7 (bw_idle_seconds (line), 0, old_style);
      if (!short_fmt)
        {
          bw_print_ticks (jcpu_ticks, clk_tck, old_style);
          if (pcpu_ticks > 0)
            bw_print_ticks (pcpu_ticks, clk_tck, old_style);
          else
            fputs ("   ?   ", stdout);
        }
      width = cmd_width;
      if (show_pids)
        {
          int len = printf (" %d/%d", (int) u.ut_pid, fg_pid);
          if (len > width)
            width = 0;
          else if (len > 0)
            width -= len;
        }
      printf (" %.*s\n", width, cmd);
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
