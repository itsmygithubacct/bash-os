/* SPDX-License-Identifier: MIT */
/* Linux process/accounting snapshots. Written from the documented proc ABI:
   https://docs.kernel.org/filesystems/proc.html
   https://docs.kernel.org/admin-guide/iostats.html
   The upstream command/help surface supplies the verbs; its implementation
   is not incorporated here. Counters are snapshots, without interval sampling. */
#include <config.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <dirent.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include "loadables.h"
#include "free-list.h"
#include "env.h"
#include "gnu-longopt.h"

static const char *proc_root (void)
{
  return bos_env ("BASHOS_PROC_ROOT", "/proc");
}
static FILE *proc_open (const char *pid, const char *leaf, int quiet)
{
  const char *root = proc_root ();
  size_t n = strlen (root) + (pid ? strlen (pid) : 0) + strlen (leaf) + 3;
  char *path = xmalloc (n);
  snprintf (path, n, "%s/%s%s%s", root, pid ? pid : "", pid ? "/" : "", leaf);
  FILE *fp = fopen (path, "r");
  if (!fp && !quiet) builtin_error ("%s: %s", path, strerror (errno));
  free (path);
  return fp;
}
static int proc_pid (const char *s)
{
  if (!s || !*s) return 0;
  unsigned long n = 0;
  for (; *s; s++) {
    if (!isdigit ((unsigned char) *s) || n > (INT_MAX - (unsigned) (*s - '0')) / 10UL) return 0;
    n = n * 10 + (unsigned) (*s - '0');
  }
  return n > 0;
}
static int proc_end (FILE *fp)
{
  int failed = ferror (fp);
  if (fclose (fp) != 0) failed = 1;
  if (failed) builtin_error ("read failed");
  return failed;
}
static double proc_uptime (void)
{
  FILE *fp = proc_open (NULL, "uptime", 0);
  if (!fp) return -1;
  double value = 0;
  int valid = fscanf (fp, "%lf", &value) == 1 && value > 0;
  if (proc_end (fp) || !valid) return -1;
  return value;
}
static int proc_cpu (int all)
{
  FILE *fp = proc_open (NULL, "stat", 0);
  if (!fp) return 1;
  char *line = NULL; size_t cap = 0; int count = 0;
  puts ("CPU %usr %nice %sys %iowait %irq %soft %steal %guest %gnice %idle");
  while (getline (&line, &cap, fp) >= 0) {
    char label[32] = {0}; uint64_t v[10] = {0};
    int fields = sscanf (line, "%31s %"SCNu64" %"SCNu64" %"SCNu64" %"SCNu64
                         " %"SCNu64" %"SCNu64" %"SCNu64" %"SCNu64" %"SCNu64" %"SCNu64,
                         label, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9]);
    if (strncmp (label, "cpu", 3) || (label[3] && !isdigit ((unsigned char) label[3]))) continue;
    if (fields < 5) { free (line); proc_end (fp); builtin_error ("malformed CPU counters"); return 1; }
    if (!all && label[3]) continue;
    long double total = 0; for (int i = 0; i < 8; i++) total += v[i];
    long double scale = total > 0 ? 100 / total : 0;
    uint64_t user = v[0] >= v[8] ? v[0] - v[8] : 0;
    uint64_t nice = v[1] >= v[9] ? v[1] - v[9] : 0;
    printf ("%s %.2Lf %.2Lf %.2Lf %.2Lf %.2Lf %.2Lf %.2Lf %.2Lf %.2Lf %.2Lf\n",
            label[3] ? label + 3 : "all", user*scale, nice*scale, v[2]*scale,
            v[4]*scale, v[5]*scale, v[6]*scale, v[7]*scale, v[8]*scale, v[9]*scale, v[3]*scale);
    count++;
  }
  free (line);
  return proc_end (fp) || count == 0;
}
/* sysstat iostat's report, with counters averaged since boot: the banner,
   then avg-cpu (-c), the device table (-d) or the extended device table
   (-x), each in sysstat 12's columns. Devices are the whole disks in
   /sys/block (all of them for an alternate proc tree) that have done any
   I/O, sorted by name as sysstat lists them. A missing /proc/diskstats
   leaves the device table empty. */
enum { IOS_CPU = 1, IOS_DEV = 2, IOS_EXT = 4 };

static void
proc_iostat_banner (void)
{
  struct utsname u;
  char date[64] = "";
  time_t now = time (NULL);
  struct tm tm;
  const char *fmt = getenv ("S_TIME_FORMAT");
  int iso = fmt && !strcmp (fmt, "ISO");   /* before localtime_r reads TZ */
  if (uname (&u) != 0) memset (&u, 0, sizeof u);
  if (localtime_r (&now, &tm))
    strftime (date, sizeof date, iso ? "%Y-%m-%d" : "%x", &tm);
  int cpus = 0;
  FILE *fp = proc_open (NULL, "stat", 1);
  if (fp) {
    char *line = NULL; size_t cap = 0;
    while (getline (&line, &cap, fp) >= 0)
      if (!strncmp (line, "cpu", 3) && isdigit ((unsigned char) line[3])) cpus++;
    free (line); fclose (fp);
  }
  printf ("%s %s (%s) \t%s \t_%s_\t(%d CPU)\n\n", u.sysname, u.release, u.nodename, date, u.machine, cpus);
}
static int
proc_iostat_cpu (void)
{
  FILE *fp = proc_open (NULL, "stat", 0);
  if (!fp) return 1;
  char *line = NULL; size_t cap = 0; int found = 0;
  uint64_t v[10] = {0};
  while (getline (&line, &cap, fp) >= 0) {
    char label[32] = {0};
    int fields = sscanf (line, "%31s %"SCNu64" %"SCNu64" %"SCNu64" %"SCNu64
                         " %"SCNu64" %"SCNu64" %"SCNu64" %"SCNu64" %"SCNu64" %"SCNu64,
                         label, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9]);
    if (strcmp (label, "cpu")) continue;
    if (fields < 5) { free (line); proc_end (fp); builtin_error ("malformed CPU counters"); return 1; }
    found = 1;
    break;
  }
  free (line);
  if (proc_end (fp)) return 1;
  if (!found) { builtin_error ("no CPU counters"); return 1; }
  /* sysstat: guest time is part of user time; the total leaves it out. */
  long double total = 0; for (int i = 0; i < 8; i++) total += v[i];
  long double scale = total > 0 ? 100 / total : 0;
  puts ("avg-cpu:  %user   %nice %system %iowait  %steal   %idle");
  printf ("       %8.2Lf%8.2Lf%8.2Lf%8.2Lf%8.2Lf%8.2Lf\n\n", v[0]*scale, v[1]*scale,
          (v[2]+v[5]+v[6])*scale, v[4]*scale, v[7]*scale, v[3]*scale);
  return 0;
}
/* Is NAME a whole disk (sysstat leaves partitions out without -p)? */
static int
proc_iostat_whole_disk (const char *name)
{
  /* Bash's getenv returns temporary-environment values in one buffer that
     the next call frees, so test BASHOS_PROC_ROOT before keeping sys. */
  const char *proc = getenv ("BASHOS_PROC_ROOT");
  int alternate = proc && *proc;
  const char *env = getenv ("BASHOS_SYS_ROOT");
  if (!(env && *env) && alternate) return 1;   /* an alternate proc tree */
  char sys[2048], path[4096];
  snprintf (sys, sizeof sys, "%s", env && *env ? env : "/sys");
  snprintf (path, sizeof path, "%s/block", sys);
  struct stat st;
  if (stat (path, &st) != 0 || !S_ISDIR (st.st_mode)) return 1;
  snprintf (path, sizeof path, "%s/block/%s", sys, name);
  return access (path, F_OK) == 0;
}
typedef struct { char *name; char *row; } proc_iostat_row;
static int proc_iostat_row_cmp (const void *a, const void *b)
{
  return strcmp (((const proc_iostat_row *) a)->name, ((const proc_iostat_row *) b)->name);
}
/* printf into a new string. */
static char *proc_iostat_fmt (const char *fmt, ...) __attribute__ ((format (printf, 1, 2)));
static char *proc_iostat_fmt (const char *fmt, ...)
{
  va_list ap;
  va_start (ap, fmt);
  int n = vsnprintf (NULL, 0, fmt, ap);
  va_end (ap);
  char *s = xmalloc ((size_t) (n > 0 ? n : 0) + 1);
  va_start (ap, fmt);
  vsnprintf (s, (size_t) (n > 0 ? n : 0) + 1, fmt, ap);
  va_end (ap);
  return s;
}
static int
proc_iostat_devices (int extended, double uptime)
{
  if (extended)
    puts ("Device            r/s     rkB/s   rrqm/s  %rrqm r_await rareq-sz     w/s     wkB/s   wrqm/s  %wrqm w_await wareq-sz"
          "     d/s     dkB/s   drqm/s  %drqm d_await dareq-sz     f/s f_await  aqu-sz  %util");
  else
    puts ("Device             tps    kB_read/s    kB_wrtn/s    kB_dscd/s    kB_read    kB_wrtn    kB_dscd");
  FILE *fp = proc_open (NULL, "diskstats", 1);
  if (!fp) { puts (""); return 0; }
  char *line = NULL; size_t cap = 0; int result = 0;
  proc_iostat_row *rows = NULL; size_t nrows = 0;
  while (getline (&line, &cap, fp) >= 0) {
    unsigned major, minor; char name[128]; int pos = 0;
    if (sscanf (line, "%u %u %127s %n", &major, &minor, name, &pos) != 3 || !pos) {
      builtin_error ("malformed disk counters"); result = 1; break;
    }
    /* Fields 4-20 of iostats.rst: reads, merges, sectors, ms; the same for
       writes; in flight, io ms, weighted ms; discards; flushes. */
    uint64_t f[17] = {0}; int n = 0; char *p = line + pos;
    while (n < 17) {
      char *end; errno = 0;
      unsigned long long x = strtoull (p, &end, 10);
      if (end == p || errno) break;
      f[n++] = x; p = end;
    }
    if (n < 11) { builtin_error ("malformed disk counters"); result = 1; break; }
    if (!(f[0] || f[4] || f[11] || f[15]) || !proc_iostat_whole_disk (name)) continue;
    double t = uptime;
    char *row;
    if (!extended) {
      row = proc_iostat_fmt ("%-13s %8.2f %12.2f %12.2f %12.2f %10"PRIu64" %10"PRIu64" %10"PRIu64, name,
                             (double) (f[0] + f[4] + f[11]) / t, f[2] / 2.0 / t, f[6] / 2.0 / t, f[13] / 2.0 / t,
                             f[2] / 2, f[6] / 2, f[13] / 2);
    } else {
      /* r w d: ios merges sectors ms at 0 4 11; flush ios ms at 15 16. */
      char *part[3];
      for (int k = 0; k < 3; k++) {
        int b = k == 0 ? 0 : k == 1 ? 4 : 11;
        double ios = f[b], merges = f[b + 1], kb = f[b + 2] / 2.0, ms = f[b + 3];
        part[k] = proc_iostat_fmt (" %7.2f %9.2f %8.2f %6.2f %7.2f %8.2f", ios / t, kb / t, merges / t,
                                   merges + ios > 0 ? merges * 100 / (merges + ios) : 0.0,
                                   ios > 0 ? ms / ios : 0.0, ios > 0 ? kb / ios : 0.0);
      }
      double util = f[9] / t / 10;
      row = proc_iostat_fmt ("%-13s%s%s%s %7.2f %7.2f %7.2f %6.2f", name, part[0], part[1], part[2],
                             f[15] / t, f[15] > 0 ? (double) f[16] / f[15] : 0.0,
                             f[10] / 1000.0 / t, util > 100 ? 100.0 : util);
      for (int k = 0; k < 3; k++) free (part[k]);
    }
    rows = xreallocarray (rows, nrows + 1, sizeof *rows);
    rows[nrows].name = proc_iostat_fmt ("%s", name);
    rows[nrows++].row = row;
  }
  free (line);
  if (proc_end (fp)) result = 1;
  if (nrows) qsort (rows, nrows, sizeof *rows, proc_iostat_row_cmp);
  for (size_t i = 0; i < nrows; i++) {
    if (!result) puts (rows[i].row);
    free (rows[i].name); free (rows[i].row);
  }
  free (rows);
  puts ("");
  return result;
}
static int
proc_iostat (WORD_LIST *args)
{
  int show = 0;
  for (; args; args = args->next) {
    const char *w = args->word->word;
    if (w[0] != '-' || !w[1]) return EX_USAGE;
    for (const char *p = w + 1; *p; p++) {
      if (*p == 'c') show |= IOS_CPU;
      else if (*p == 'd') show |= IOS_DEV;
      else if (*p == 'x') show |= IOS_EXT;
      else if (*p == 'k' || *p == 'y' || *p == 'z') ;   /* kB is the unit; one since-boot report */
      else return EX_USAGE;
    }
  }
  /* Neither -c nor -d: both reports, as sysstat; -x asks for devices. */
  int cpu = (show & IOS_CPU) || !(show & IOS_DEV);
  int dev = (show & (IOS_DEV | IOS_EXT)) || !(show & IOS_CPU);
  double uptime = 0;
  if (dev && (uptime = proc_uptime ()) <= 0) return 1;
  proc_iostat_banner ();
  if (cpu && proc_iostat_cpu ()) return 1;
  int result = dev ? proc_iostat_devices ((show & IOS_EXT) != 0, uptime) : 0;
  if (!dev) puts ("");   /* sysstat ends a CPU-only report with one more */
  puts ("");
  return result;
}

/* stat's command is parenthesized and can contain spaces, new lines and ')' characters.
   Only fields needed by these reports are parsed; the final ')' delimits it. */
static int proc_task (const char *pid, int raw, int terse, double uptime, int quiet)
{
  FILE *fp = proc_open (pid, "stat", quiet);
  if (!fp) return quiet ? 0 : 1;
  char *line = NULL; size_t cap = 0, length = 0;
  do {
    line = xrealloc (line, cap += 4096);
    length += fread (line + length, 1, cap - length - 1, fp);
  } while (length == cap - 1);
  int failed = proc_end (fp);
  if (!length || failed) { free (line); return 1; }
  line[length] = 0;
  /* The name can hold new lines: the record goes up to the one after its last ')'. */
  char *start = strchr (line, '('), *end = strrchr (line, ')'), *from = end ? end : line;
  char *stop = memchr (from, '\n', length - (size_t) (from - line));
  if (stop) { length = (size_t) (stop + 1 - line); line[length] = 0; }
  if (raw) { fwrite (line, 1, length, stdout); free (line); return 0; }
  uint64_t values[52] = {0}; char state = 0;
  int valid = start && end && end > start && end[1] == ' ' && end[2] && end[3] == ' ';
  if (valid) {
    state = end[2]; *end = 0;
    char *cursor = end + 4, *save = NULL;
    for (int field = 4; field <= 24; field++) {
      char *token = strtok_r (field == 4 ? cursor : NULL, " \t\n", &save);
      if (!token) { valid = 0; break; }
      /* Signed fields (tty, child times, priority) are skipped. */
      if (field != 4 && field != 14 && field != 15 && field != 20 && field != 22 && field != 23 && field != 24) continue;
      errno = 0; char *tail; values[field] = strtoull (token, &tail, 10);
      if (token[0] == '-' || errno || tail == token || *tail) { valid = 0; break; }
    }
  }
  if (!valid) { free (line); if (!quiet) builtin_error ("%s: malformed process stat", pid); return quiet ? 0 : 1; }
  long ticks = sysconf (_SC_CLK_TCK), pagesize = sysconf (_SC_PAGESIZE);
  if (ticks <= 0 || pagesize <= 0) { free (line); return 1; }
  if (terse) {
    double elapsed = uptime - (double) values[22]/ticks;
    double factor = elapsed > 0 ? 100.0 / ticks / elapsed : 0;
    printf ("%s %.2f %.2f %.2f %.0Lf %s\n", pid,
            values[14]*factor, values[15]*factor, ((double) values[14]+values[15])*factor,
            (long double) values[24]*pagesize/1024, start+1);
  } else {
    printf ("Process: %s (%s)\nState: %c\nParent: %"PRIu64"\nThreads: %"PRIu64
            "\nUser seconds: %.2f\nSystem seconds: %.2f\nVirtual bytes: %"PRIu64
            "\nResident KiB: %.0Lf\n", pid, start+1, state, values[4], values[20],
            (double) values[14]/ticks, (double) values[15]/ticks, values[23],
            (long double) values[24]*pagesize/1024);
  }
  free (line); return 0;
}
static int proc_dir_filter (const struct dirent *entry) { return proc_pid (entry->d_name); }
static int proc_pidstat (const char *pid)
{
  double uptime = proc_uptime ();
  if (uptime <= 0) return 1;
  puts ("PID %usr %system %CPU RSS_KiB Command");
  if (pid) return proc_task (pid, 0, 1, uptime, 0);
  struct dirent **entries;
  int n = scandir (proc_root (), &entries, proc_dir_filter, versionsort);
  if (n < 0) { builtin_error ("%s: %s", proc_root (), strerror (errno)); return 1; }
  int result = 0;
  for (int i = 0; i < n; i++) {
    result |= proc_task (entries[i]->d_name, 0, 1, uptime, 1);
    free (entries[i]);
  }
  free (entries); return result;
}
/* procps pmap's header: "PID:   COMMAND ARGS" from cmdline, "[comm]" for
   a process without one (a kernel thread), or "PID:" when neither reads. */
static void proc_maps_header (const char *pid)
{
  printf ("%s:", pid);
  FILE *fp = proc_open (pid, "cmdline", 1);
  char *buf = xmalloc (131072); size_t n = 0;
  if (fp) { n = fread (buf, 1, 131071, fp); fclose (fp); }
  while (n && buf[n - 1] == 0) n--;
  if (n) {
    /* Newlines are spaces. What cannot be printed is a dot in the C locale,
       where all bytes above ASCII are question marks, else a question mark. */
    int wide = MB_CUR_MAX > 1;
    mbstate_t state;
    memset (&state, 0, sizeof state);
    fputs ("   ", stdout);
    for (size_t i = 0; i < n; ) {
      unsigned char c = (unsigned char) buf[i];
      wchar_t w;
      size_t len;
      if (!c || c == '\n') putchar (' '), i++;
      else if (c < 0x20 || c == 0x7f) putchar (wide ? '?' : '.'), i++;
      else if (c < 0x80) putchar (c), i++;
      else if (wide && (len = mbrtowc (&w, buf + i, n - i, &state)) != (size_t) -1 && len != (size_t) -2
               && len && iswprint (w)) fwrite (buf + i, 1, len, stdout), i += len;
      else { putchar ('?'); i++; memset (&state, 0, sizeof state); }
    }
    putchar ('\n');
    free (buf);
    return;
  }
  fp = proc_open (pid, "comm", 1);
  if (fp && fgets (buf, 256, fp)) {
    buf[strcspn (buf, "\n")] = 0;
    printf ("   [%s]", buf);
  }
  if (fp) fclose (fp);
  free (buf);
  putchar ('\n');
}
/* pldd: the mapped shared objects, each once, under "PID:". */
static int proc_maps (const char *pid)
{
  FILE *fp = proc_open (pid, "maps", 0);
  if (!fp) return 1;
  char *line = NULL; size_t cap = 0;
  char **seen = NULL; size_t count = 0;
  printf ("%s:\n", pid);
  int result = 0;
  while (getline (&line, &cap, fp) >= 0) {
    uint64_t start, end, offset, inode; unsigned major, minor; char mode[5]; int position = 0;
    if (sscanf (line, "%"SCNx64"-%"SCNx64" %4s %"SCNx64" %x:%x %"SCNu64" %n",
                &start, &end, mode, &offset, &major, &minor, &inode, &position) != 7 || end < start || !position) {
      builtin_error ("%s: malformed mapping", pid); result = 1; break;
    }
    char *name = line + position;
    name[strcspn (name, "\n")] = 0;
    if (*name != '/' || !strstr (name, ".so")) continue;
    size_t i; for (i = 0; i < count; i++) if (!strcmp (seen[i], name)) break;
    if (i < count) continue;
    seen = xreallocarray (seen, count + 1, sizeof *seen);
    size_t len = strlen (name) + 1; seen[count] = xmalloc (len); memcpy (seen[count++], name, len);
    puts (name);
  }
  bos_free_list (seen, count);
  free (line); return proc_end (fp) || result;
}
/* pmap in procps-ng 4.0.4's report shapes, from its manual, --help and
   observed output: the default (size and mode), -x (RSS and Dirty from
   smaps), -d (offset and device), -X and -XX (smaps columns), -q without
   the column header and footer, -p with full paths and -A LOW[,HIGH]
   keeping the mappings that overlap the range. A missing PID is skipped
   (status 42), an unreadable one leaves only its header line (status 1);
   both together give 43. Diagnostics name pmap, as procps does. */
enum { PMAP_PLAIN, PMAP_X, PMAP_D, PMAP_XX };
struct pmap_opts { int mode, level, quiet, path; uint64_t lo, hi; int chosen; char **fields; size_t nfields; };
struct pmap_map {
  uint64_t start, end, offset, inode; unsigned major, minor;
  char perms[5], dev[16]; char *name, *flags; uint64_t *v;
};

static void pmap_usage (FILE *fp)
{
  fputs ("\nUsage:\n pmap [options] PID [PID ...]\n\nOptions:\n"
         " -x, --extended              add RSS and dirty-page columns\n"
         " -X                          add the main /proc/PID/smaps fields\n"
         "            (the columns follow what smaps provides)\n"
         " -XX                         add every smaps field there is\n"
         " -c, --read-rc               show the fields that ~/.pmaprc names\n"
         " -C, --read-rc-from=<file>   show the fields that this file names\n"
         " -n, --create-rc             write a default ~/.pmaprc\n"
         " -N, --create-rc-to=<file>   write a default configuration to file\n"
         "            (no PID operands with -n or -N)\n"
         " -d, --device                add offset and device columns\n"
         " -q, --quiet                 leave out the header and total lines\n"
         " -p, --show-path             name mapped files by full path\n"
         " -A, --range=<low>[,<high>]  only mappings within these addresses\n\n"
         " -h, --help     show this help and exit\n"
         " -V, --version  show version information and exit\n\n"
         "The pmap(1) manual has more.\n", fp);
}
static int pmap_hex (const char *s, size_t n, uint64_t *out)
{
  if (n > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2, n -= 2;
  if (!n || n > 16) return -1;
  uint64_t v = 0;
  for (size_t i = 0; i < n; i++) {
    int c = (unsigned char) s[i], d = isdigit (c) ? c - '0' : isxdigit (c) ? tolower (c) - 'a' + 10 : -1;
    if (d < 0) return -1;
    v = v << 4 | (unsigned) d;
  }
  *out = v; return 0;
}
static int pmap_range (const char *arg, struct pmap_opts *o)
{
  const char *comma = strchr (arg, ',');
  size_t n = comma ? (size_t) (comma - arg) : strlen (arg);
  o->lo = 0; o->hi = UINT64_MAX;
  if ((n && pmap_hex (arg, n, &o->lo)) || (comma && (strchr (comma + 1, ',')
      || (comma[1] && pmap_hex (comma + 1, strlen (comma + 1), &o->hi))))) {
    fprintf (stderr, "pmap: failed to parse argument: '%s'\n", arg);
    return -1;
  }
  /* A lone LOW names one address. */
  if (!comma) o->hi = o->lo;
  return 0;
}
/* The mapping column: the base name (-p: the path), else [ stack ] or
   [ anon ] for the classic reports, the bracketed name or nothing for -X. */
static const char *pmap_name (const char *name, int path, int smaps)
{
  const char *slash = strrchr (name, '/');
  if (slash) return path ? name : slash[1] ? slash + 1 : slash;
  if (smaps) return name;
  return !strcmp (name, "[stack]") ? "  [ stack ]" : "  [ anon ]";
}
/* Whether to print a column: all of them, or those that an rc file names. */
static int pmap_wants (const struct pmap_opts *o, const char *field)
{
  if (!o->chosen) return 1;
  for (size_t i = 0; i < o->nfields; i++) if (!strcmp (o->fields[i], field)) return 1;
  return 0;
}
/* pmap -c / -C FILE: the fields to show, one on a line. */
static int pmap_read_rc (const char *path, struct pmap_opts *o)
{
  enum { NONE, OTHER, FIELDS, MAPPING } section = NONE;
  FILE *fp = fopen (path, "r");
  if (!fp) return -1;
  char *line = NULL; size_t cap = 0;
  for (unsigned long number = 1; getline (&line, &cap, fp) >= 0; number++) {
    line[strcspn (line, "#\n")] = 0;
    char *w = line + strspn (line, " \t"), *end;
    if (!*w) continue;
    if (*w == '[') {
      end = strchr (w, ']');
      if (!end) { fprintf (stderr, "pmap: syntax error found in the config - line %lu\n", number); section = NONE; continue; }
      *end++ = 0;
      section = !strcmp (w + 1, "Fields Display") ? FIELDS : !strcmp (w + 1, "Mapping") ? MAPPING : OTHER;
      if (section == OTHER) fprintf (stderr, "pmap: unsupported section found in the config - line %lu\n", number);
      if (end[strspn (end, " \t")]) fprintf (stderr, "pmap: syntax error found in the config - line %lu\n", number);
      continue;
    }
    end = w + strcspn (w, " \t");
    if (*end) *end++ = 0;
    if (section == NONE || end[strspn (end, " \t")])
      fprintf (stderr, "pmap: syntax error found in the config - line %lu\n", number);
    if (section == FIELDS) {
      o->fields = xreallocarray (o->fields, o->nfields + 1, sizeof *o->fields);
      o->fields[o->nfields++] = savestring (w);
    } else if (section == MAPPING && !strcmp (w, "ShowPath"))
      o->path = 1;
  }
  free (line);
  fclose (fp);
  o->mode = PMAP_XX;
  o->level = 2;
  o->chosen = 1;
  return 0;
}
static int pmap_digits (uint64_t v) { int n = 1; while (v >= 10) v /= 10, n++; return n; }
static int pmap_one (const char *pid, const struct pmap_opts *o)
{
  int smaps = o->mode == PMAP_X || o->mode == PMAP_XX;
  FILE *fp = proc_open (pid, smaps ? "smaps" : "maps", 1);
  proc_maps_header (pid);
  if (!fp) return 1;
  char *line = NULL; size_t cap = 0; int result = 0;
  struct pmap_map *maps = NULL; size_t count = 0;
  char **keys = NULL; size_t nkeys = 0; int has_flags = 0;
  while (getline (&line, &cap, fp) >= 0) {
    struct pmap_map m = { 0 }; int position = 0;
    char dev[16];
    if (sscanf (line, "%"SCNx64"-%"SCNx64" %4s %"SCNx64" %15s %"SCNu64" %n",
                &m.start, &m.end, m.perms, &m.offset, dev, &m.inode, &position) == 6 && position
        && sscanf (dev, "%x:%x", &m.major, &m.minor) == 2 && m.end >= m.start) {
      char *name = line + position;
      name[strcspn (name, "\n")] = 0;
      snprintf (m.dev, sizeof m.dev, "%s", dev);
      size_t len = strlen (name) + 1;
      m.name = xmalloc (len); memcpy (m.name, name, len);
      maps = xreallocarray (maps, count + 1, sizeof *maps);
      maps[count++] = m;
      continue;
    }
    char *colon = strchr (line, ':');
    if (!smaps || !count || !colon || colon == line) {
      fprintf (stderr, "pmap: %s: malformed mapping\n", pid); result = 1; break;
    }
    struct pmap_map *cur = &maps[count - 1];
    *colon = 0;
    char *value = colon + 1;
    value[strcspn (value, "\n")] = 0;
    while (*value == ' ' || *value == '\t') value++;
    if (!strcmp (line, "VmFlags")) {
      size_t len = strlen (value);
      while (len && value[len - 1] == ' ') value[--len] = 0;
      free (cur->flags); cur->flags = xmalloc (len + 1); memcpy (cur->flags, value, len + 1);
      has_flags = 1;
      continue;
    }
    size_t k;
    for (k = 0; k < nkeys && strcmp (keys[k], line); k++)
      ;
    if (k == nkeys) {
      keys = xreallocarray (keys, nkeys + 1, sizeof *keys);
      size_t len = strlen (line) + 1;
      keys[nkeys] = xmalloc (len); memcpy (keys[nkeys++], line, len);
      for (size_t i = 0; i < count; i++)
        if (!maps[i].v) { maps[i].v = xmalloc (nkeys * sizeof *maps[i].v); memset (maps[i].v, 0, nkeys * sizeof *maps[i].v); }
        else { maps[i].v = xreallocarray (maps[i].v, nkeys, sizeof *maps[i].v); maps[i].v[k] = 0; }
    }
    if (!cur->v) { cur->v = xmalloc (nkeys * sizeof *cur->v); memset (cur->v, 0, nkeys * sizeof *cur->v); }
    cur->v[k] = strtoull (value, NULL, 10);
  }
  free (line);
  if (ferror (fp) || result) { fclose (fp); result = 1; goto done; }
  fclose (fp);
  /* Every mapping has a value for every key, in key order. */
  for (size_t i = 0; i < count; i++)
    if (smaps && !maps[i].v) { maps[i].v = xmalloc ((nkeys ? nkeys : 1) * sizeof *maps[i].v); memset (maps[i].v, 0, (nkeys ? nkeys : 1) * sizeof *maps[i].v); }
  size_t rss = nkeys, sd = nkeys, pd = nkeys;
  for (size_t k = 0; k < nkeys; k++) {
    if (!strcmp (keys[k], "Rss")) rss = k;
    if (!strcmp (keys[k], "Shared_Dirty")) sd = k;
    if (!strcmp (keys[k], "Private_Dirty")) pd = k;
  }
  uint64_t total = 0, total_rss = 0, total_dirty = 0, writable = 0, shared = 0;
  char *keep = xmalloc (count + 1);
  /* -A keeps the mappings that overlap LOW..HIGH; -X and -XX ignore it,
     and -x's RSS and Dirty totals count every mapping below HIGH, as
     procps 4.0.4 does. */
  for (size_t i = 0; i < count; i++)
    keep[i] = o->mode == PMAP_XX || (maps[i].end > o->lo && maps[i].start <= o->hi);
  if (o->mode == PMAP_XX) {
    /* -X leaves out the page sizes, the clean/dirty split and THP;
       -XX shows every smaps field and VmFlags. */
    static const char *const brief[] = { "KernelPageSize", "MMUPageSize", "Shared_Clean",
      "Shared_Dirty", "Private_Clean", "Private_Dirty", "AnonHugePages", NULL };
    char *show = xmalloc (nkeys + 1);
    for (size_t k = 0; k < nkeys; k++) {
      show[k] = 1;
      for (int b = 0; o->level < 2 && brief[b]; b++) if (!strcmp (keys[k], brief[b])) show[k] = 0;
      if (!pmap_wants (o, keys[k])) show[k] = 0;
    }
    uint64_t *sum = xmalloc ((nkeys + 1) * sizeof *sum); memset (sum, 0, (nkeys + 1) * sizeof *sum);
    int *wk = xmalloc ((nkeys + 1) * sizeof *wk);
    int wa = o->quiet ? 0 : 7, wo = o->quiet ? 0 : 6, wd = o->quiet ? 0 : 6, wi = o->quiet ? 0 : 5;
    int wf = o->quiet ? 0 : 7;
    char buf[32];
    for (size_t i = 0; i < count; i++) {
      if (!keep[i]) continue;
      int n = snprintf (buf, sizeof buf, "%08"PRIx64, maps[i].start); if (n > wa) wa = n;
      n = snprintf (buf, sizeof buf, "%08"PRIx64, maps[i].offset); if (n > wo) wo = n;
      n = (int) strlen (maps[i].dev); if (n > wd) wd = n;
      n = pmap_digits (maps[i].inode); if (n > wi) wi = n;
      n = maps[i].flags ? (int) strlen (maps[i].flags) : 0; if (n > wf) wf = n;
      for (size_t k = 0; k < nkeys; k++) sum[k] += maps[i].v[k];
    }
    for (size_t k = 0; k < nkeys; k++) {
      wk[k] = o->quiet ? 0 : (int) strlen (keys[k]);
      if (!o->quiet && pmap_digits (sum[k]) > wk[k]) wk[k] = pmap_digits (sum[k]);
      for (size_t i = 0; i < count; i++)
        if (keep[i] && pmap_digits (maps[i].v[k]) > wk[k]) wk[k] = pmap_digits (maps[i].v[k]);
    }
    int flags_col = o->level >= 2 && has_flags && pmap_wants (o, "VmFlags");
    int perm_col = pmap_wants (o, "Perm"), off_col = pmap_wants (o, "Offset"), dev_col = pmap_wants (o, "Device");
    int ino_col = pmap_wants (o, "Inode"), map_col = pmap_wants (o, "Mapping");
    if (!o->quiet) {
      printf ("%*s", wa, "Address");
      if (perm_col) printf (" %4s", "Perm");
      if (off_col) printf (" %*s", wo, "Offset");
      if (dev_col) printf (" %*s", wd, "Device");
      if (ino_col) printf (" %*s", wi, "Inode");
      for (size_t k = 0; k < nkeys; k++) if (show[k]) printf (" %*s", wk[k], keys[k]);
      if (flags_col) printf (" %*s", wf, "VmFlags");
      puts (map_col ? " Mapping" : " ");
    }
    for (size_t i = 0; i < count; i++) {
      if (!keep[i]) continue;
      snprintf (buf, sizeof buf, "%08"PRIx64, maps[i].start);
      printf ("%*s", wa, buf);
      if (perm_col) printf (" %4s", maps[i].perms);
      snprintf (buf, sizeof buf, "%08"PRIx64, maps[i].offset);
      if (off_col) printf (" %*s", wo, buf);
      if (dev_col) printf (" %*s", wd, maps[i].dev);
      if (ino_col) printf (" %*"PRIu64, wi, maps[i].inode);
      for (size_t k = 0; k < nkeys; k++) if (show[k]) printf (" %*"PRIu64, wk[k], maps[i].v[k]);
      if (flags_col) printf (" %*s", wf, maps[i].flags ? maps[i].flags : "");
      if (map_col) printf (" %s", pmap_name (maps[i].name, o->path, 1));
      putchar ('\n');
    }
    int sums = 0;
    for (size_t k = 0; k < nkeys; k++) sums |= show[k];
    if (!o->quiet && sums) {
      int lead = wa + 1 + (perm_col ? 5 : 0) + (off_col ? wo + 1 : 0) + (dev_col ? wd + 1 : 0) + (ino_col ? wi + 1 : 0);
      printf ("%*s", lead, "");
      for (size_t k = 0; k < nkeys; k++) if (show[k]) {
        for (int c = 0; c < wk[k]; c++) putchar ('=');
        putchar (' ');
      }
      printf ("\n%*s", lead, "");
      for (size_t k = 0; k < nkeys; k++) if (show[k]) printf ("%*"PRIu64" ", wk[k], sum[k]);
      puts ("KB ");
    }
    free (show); free (sum); free (wk);
  } else {
    if (!o->quiet && o->mode == PMAP_X) puts ("Address           Kbytes     RSS   Dirty Mode  Mapping");
    if (!o->quiet && o->mode == PMAP_D) puts ("Address           Kbytes Mode  Offset           Device    Mapping");
    for (size_t i = 0; i < count; i++) {
      struct pmap_map *m = &maps[i];
      if (o->mode == PMAP_X && !keep[i] && m->start <= o->hi) {
        total_rss += rss < nkeys ? m->v[rss] : 0;
        total_dirty += (sd < nkeys ? m->v[sd] : 0) + (pd < nkeys ? m->v[pd] : 0);
      }
      if (!keep[i]) continue;
      uint64_t kib = (m->end - m->start) / 1024;
      /* rwx, s for a shared mapping, then - (no MAP_NORESERVE). */
      char mode[6] = { m->perms[0], m->perms[1], m->perms[2], m->perms[3] == 's' ? 's' : '-', '-', 0 };
      const char *shown = pmap_name (m->name, o->path, 0);
      total += kib;
      if (m->perms[3] == 's') shared += kib;
      else if (m->perms[1] == 'w') writable += kib;
      if (o->mode == PMAP_X) {
        uint64_t r = rss < nkeys ? m->v[rss] : 0;
        uint64_t d = (sd < nkeys ? m->v[sd] : 0) + (pd < nkeys ? m->v[pd] : 0);
        total_rss += r; total_dirty += d;
        printf ("%016"PRIx64" %7"PRIu64" %7"PRIu64" %7"PRIu64" %s %s\n", m->start, kib, r, d, mode, shown);
      } else if (o->mode == PMAP_D)
        printf ("%016"PRIx64" %7"PRIu64" %s %016"PRIx64" %03x:%05x %s\n", m->start, kib, mode, m->offset, m->major, m->minor, shown);
      else
        printf ("%016"PRIx64" %6"PRIu64"K %s %s\n", m->start, kib, mode, shown);
    }
    if (!o->quiet) {
      if (o->mode == PMAP_X)
        printf ("---------------- ------- ------- ------- \ntotal kB %15"PRIu64" %7"PRIu64" %7"PRIu64"\n", total, total_rss, total_dirty);
      else if (o->mode == PMAP_D)
        printf ("mapped: %"PRIu64"K    writeable/private: %"PRIu64"K    shared: %"PRIu64"K\n", total, writable, shared);
      else
        printf (" total %16"PRIu64"K\n", total);
    }
  }
  free (keep);
done:
  for (size_t i = 0; i < count; i++) { free (maps[i].name); free (maps[i].flags); free (maps[i].v); }
  free (maps);
  bos_free_list (keys, nkeys);
  return result;
}
/* pmap -n / -N FILE: write the default configuration file (procps's
   layout: every field commented out), refusing to replace one. */
static int
pmap_create_rc (const char *path, int home)
{
  static const char rc[] =
    "# pmap's Config File\n\n# All the entries are case sensitive.\n# Unsupported entries are ignored!\n\n"
    "[Fields Display]\n\n# To enable a field uncomment its entry\n\n"
    "#Perm\n#Offset\n#Device\n#Inode\n#Size\n#Rss\n#Pss\n#Shared_Clean\n#Shared_Dirty\n"
    "#Private_Clean\n#Private_Dirty\n#Referenced\n#Anonymous\n#AnonHugePages\n#Swap\n"
    "#KernelPageSize\n#MMUPageSize\n#Locked\n#VmFlags\n#Mapping\n\n\n"
    "[Mapping]\n\n# to show paths in the mapping column uncomment the following line\n#ShowPath\n\n";
  struct stat st;
  if (stat (path, &st) == 0) {
    fputs ("pmap: the file already exists - delete or rename it first\n", stderr);
    fprintf (stderr, "pmap: couldn't create %s\n", home ? "~/.pmaprc" : "the rc file");
    return 1;
  }
  FILE *f = fopen (path, "w");
  if (!f || fputs (rc, f) == EOF || fclose (f) == EOF) {
    fprintf (stderr, "pmap: couldn't create %s\n", home ? "~/.pmaprc" : "the rc file");
    return 1;
  }
  fprintf (stderr, "pmap: %s file successfully created, feel free to edit the content\n",
           home ? "~/.pmaprc" : "rc");
  return 0;
}

/* A home directory's .pmaprc. */
static int pmap_home (char *path, size_t room)
{
  const char *home = get_string_value ("HOME");
  return home && snprintf (path, room, "%s/.pmaprc", home) < (int) room ? 0 : -1;
}
static int pmap_run (bos_getopt *g, struct pmap_opts *o, int any, int sun, int mixed,
                     const char *create_rc, const char *read_rc)
{
  char path[PATH_MAX];
  if (mixed) { fprintf (stderr, "pmap: options -c, -C, -d, -n, -N, -x, -X are mutually exclusive\n"); return 1; }
  if (create_rc) {
    if (g->noperands) { fputs ("pmap: too many arguments\n", stderr); return 1; }
    if (strcmp (create_rc, "~")) return pmap_create_rc (create_rc, 0);
    if (pmap_home (path, sizeof path) < 0) { fputs ("pmap: couldn't create ~/.pmaprc\n", stderr); return 1; }
    return pmap_create_rc (path, 1);
  }
  if (!g->noperands) {
    if (!any) pmap_usage (stderr);
    else fputs ("pmap: argument missing\n", stderr);
    return 1;
  }
  if (sun) fputs ("pmap: option -r is ignored as SunOS compatibility\n", stderr);
  if (read_rc) {
    int home = !strcmp (read_rc, "~");
    if ((home && pmap_home (path, sizeof path) < 0) || pmap_read_rc (home ? path : read_rc, o) < 0) {
      fprintf (stderr, "pmap: couldn't read %s\n", home ? "~/.pmaprc" : "the rc file");
      return 1;
    }
  }
  for (int i = 0; i < g->noperands; i++) {
    const char *pid = g->operands[i];
    if (!strncmp (pid, "/proc/", 6)) pid += 6;
    if (!proc_pid (pid)) { pmap_usage (stderr); return 1; }
  }
  int missing = 0, failed = 0;
  for (int i = 0; i < g->noperands; i++) {
    const char *pid = g->operands[i];
    if (!strncmp (pid, "/proc/", 6)) pid += 6;
    struct stat st;
    snprintf (path, sizeof path, "%s/%s", proc_root (), pid);
    if (stat (path, &st) != 0) { missing = 1; continue; }
    fflush (stderr);
    failed |= pmap_one (pid, o);
  }
  return (missing ? 42 : 0) + failed;
}
/* What is wrong with the option that was read last. */
static void pmap_option_error (const bos_getopt *g)
{
  if (g->word[1] != '-') {
    if (strchr ("CNA", g->optopt)) fprintf (stderr, "pmap: option requires an argument -- '%c'\n", g->optopt);
    else fprintf (stderr, "pmap: invalid option -- '%c'\n", g->optopt);
  } else if (!g->longname) fprintf (stderr, "pmap: unrecognized option '%s'\n", g->word);
  else fprintf (stderr, strchr (g->word, '=') ? "pmap: option '--%s' doesn't allow an argument\n"
                : "pmap: option '--%s' requires an argument\n", g->longname);
}
static int pmap_main (WORD_LIST *args)
{
  static const struct bos_longopt longs[] = {
    { "extended", BOS_NO_ARG, 'x' }, { "rc", BOS_NO_ARG, 'c' }, { "read-rc", BOS_NO_ARG, 'c' },
    { "rc-file", BOS_REQ_ARG, 'C' }, { "read-rc-from", BOS_REQ_ARG, 'C' },
    { "create-rc", BOS_NO_ARG, 'n' }, { "create-rc-to", BOS_REQ_ARG, 'N' },
    { "device", BOS_NO_ARG, 'd' }, { "quiet", BOS_NO_ARG, 'q' }, { "show-path", BOS_NO_ARG, 'p' },
    { "range", BOS_REQ_ARG, 'A' }, { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' },
    { NULL, 0, 0 }
  };
  const char *create_rc = NULL;   /* -n: "~", -N FILE: FILE */
  const char *read_rc = NULL;     /* -c: "~", -C FILE: FILE */
  struct pmap_opts o = { PMAP_PLAIN, 0, 0, 0, 0, UINT64_MAX, 0, NULL, 0 };
  int c, sun = 0, first = 0, mixed = 0;
  bos_getopt g;
  bos_getopt_init (&g, "pmap", "rxXcC:nN:dqpA:hV", longs, args);
  g.silent = 1;
  while ((c = bos_getopt_next (&g)) != -1) {
    if (strchr ("xXcCnNd", c)) {
      if (first && first != c) mixed = 1;
      first = c;
    }
    switch (c) {
    case 'r': sun = 1; break;
    case 'x': o.mode = PMAP_X; break;
    case 'd': o.mode = PMAP_D; break;
    case 'X': o.mode = PMAP_XX; o.level++; break;
    case 'q': o.quiet = 1; break;
    case 'p': o.path = 1; break;
    case 'c': read_rc = "~"; break;
    case 'C': read_rc = g.optarg; break;
    case 'n': create_rc = "~"; break;
    case 'N': create_rc = g.optarg; break;
    case 'A':
      if (pmap_range (g.optarg, &o)) { bos_getopt_free (&g); return 1; }
      break;
    case 'h': pmap_usage (stdout); bos_getopt_free (&g); return 0;
    case 'V': puts ("pmap from procps-ng 4.0.4"); bos_getopt_free (&g); return 0;
    default: pmap_option_error (&g); pmap_usage (stderr); bos_getopt_free (&g); return 1;
    }
  }
  int status = pmap_run (&g, &o, args != NULL, sun, mixed, create_rc, read_rc);
  bos_free_list (o.fields, o.nfields);
  bos_getopt_free (&g);
  return status;
}
/* pmap by its own name (pmap.c). */
int bashos_pmap (WORD_LIST *list)
{
  clearerr (stdout);
  int status = pmap_main (list);
  if (fflush (stdout) == EOF || ferror (stdout)) status = status ? status : 1;
  return status;
}
static void proc_help (void)
{
  puts ("procstat iostat [-cdx] | mpstat [-P ALL] | sar [-u] | pidstat [-p PID]\n"
        "procstat prtstat [-r] PID... | pldd PID\n"
        "procstat pmap [-x|-X|-XX|-d] [-qp] [-A LOW[,HIGH]] PID...\n"
        "Linux snapshots. CPU/disk averages are since boot; process CPU averages\n"
        "are since process start. iostat prints sysstat's avg-cpu (-c), device\n"
        "(-d) and extended device (-x) reports. pmap prints procps's reports\n"
        "(-x RSS/Dirty, -X/-XX smaps, -d devices); pldd lists mapped .so paths.\n"
        "BASHOS_PROC_ROOT selects an alternate proc tree.");
}
int procstat_builtin (WORD_LIST *list)
{
  clearerr (stdout);
  if (!list) { proc_help (); return EX_USAGE; }
  const char *verb = list->word->word; WORD_LIST *args = list->next;
  if (!strcmp (verb, "pmap")) {
    return bashos_pmap (args);
  }
  if (!strcmp (verb, "--help") || (args && (!strcmp (args->word->word, "--help") || !strcmp (args->word->word, "-h")))) {
    proc_help (); return sh_chkwrite (EXECUTION_SUCCESS);
  }
  int result = EX_USAGE;
  if (!strcmp (verb, "iostat")) {
    result = proc_iostat (args);
  } else if (!strcmp (verb, "mpstat") || !strcmp (verb, "sar")) {
    if (!args) result = proc_cpu (0);
    else if (!strcmp (verb, "sar") && !args->next && !strcmp (args->word->word, "-u")) result = proc_cpu (0);
    else if (!strcmp (verb, "mpstat") && args->next && !args->next->next && !strcmp (args->word->word, "-P") && !strcmp (args->next->word->word, "ALL")) result = proc_cpu (1);
  } else if (!strcmp (verb, "pidstat")) {
    if (!args) result = proc_pidstat (NULL);
    else if (!strcmp (args->word->word, "-p") && args->next && !args->next->next && proc_pid (args->next->word->word)) result = proc_pidstat (args->next->word->word);
  } else if (!strcmp (verb, "prtstat") || !strcmp (verb, "pldd")) {
    int raw = 0, libraries = !strcmp (verb, "pldd");
    if (args && !strcmp (verb, "prtstat") && !strcmp (args->word->word, "-r")) { raw = 1; args = args->next; }
    int valid = args != NULL && (!libraries || !args->next);
    for (WORD_LIST *p = args; p; p = p->next) if (!proc_pid (p->word->word)) valid = 0;
    if (valid) {
      result = 0;
      for (WORD_LIST *p = args; p; p = p->next)
        result |= !strcmp (verb, "prtstat") ? proc_task (p->word->word, raw, 0, 0, 0) : proc_maps (p->word->word);
    }
  }
  if (result == EX_USAGE) builtin_usage ();
  if (fflush (stdout) == EOF || ferror (stdout)) result = 1;
  return result;
}
char *procstat_doc[] = {
  "Linux CPU, disk, process, and mapping snapshots (procstat --help for options).",
  "CPU/disk counters are averaged since boot; process CPU usage since start.",
  "iostat -c/-d/-x print sysstat's reports; pmap prints procps's report.",
  "prtstat -r emits raw stat; pmap -x/-X/-XX/-d/-q/-p/-A as procps; pldd: .so paths.",
  "BASHOS_PROC_ROOT selects the proc tree. No interval or history collection.",
  (char *) NULL
};
struct builtin procstat_struct = {
  "procstat", procstat_builtin, BUILTIN_ENABLED, procstat_doc,
  "procstat iostat|mpstat|sar|pidstat|prtstat|pmap|pldd [OPTIONS]", 0
};
