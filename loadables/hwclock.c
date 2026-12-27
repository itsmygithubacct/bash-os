/* SPDX-License-Identifier: MIT */
/* hwclock.c — hwclock(8) subset over /dev/rtc0.
 *
 *   hwclock [--show] [--utc|--localtime] [--rtc PATH|--rtc=PATH]
 *   hwclock --hctosys [--utc|--localtime] [--rtc PATH|--rtc=PATH]
 *   hwclock --systohc [--utc|--localtime] [--rtc PATH|--rtc=PATH]
 *   hwclock --adjust [--adjfile PATH] [--rtc PATH|--rtc=PATH]
 *   hwclock --help | --version
 *
 * Default mode treats the RTC as UTC unless /etc/adjtime says LOCAL.
 *
 * Source counterparts:
 *   research/refs/util-linux/sys-utils/hwclock-rtc.c
 *   research/refs/busybox/util-linux/hwclock.c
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
#include <ctype.h>
#include <math.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <linux/rtc.h>

#include "loadables.h"
#include "date-parse.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

#ifdef SYS_settimeofday
#define BHC_SYS_SETTIMEOFDAY SYS_settimeofday
#else                           /* musl on a 32-bit machine */
#define BHC_SYS_SETTIMEOFDAY SYS_settimeofday_time32
#endif
#define BHC_RTC_PATH "/dev/rtc0"
#define BHC_ADJTIME_PATH "/etc/adjtime"
#define BHC_SECONDS_PER_DAY 86400.0

enum bhc_time_mode
{
  BHC_UTC,
  BHC_LOCALTIME
};

struct bhc_adjtime
{
  double drift_factor;
  long long last_adjust;
  double not_adjusted;
  long long last_calib;
  enum bhc_time_mode mode;
};

static int bhc_verbose, bhc_test;

static int
bhc_is_leap (long long y)
{
  return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

/* Linux RTC calendars have no leap-second encoding. Bound the year too,
   before indexing months or converting driver data to time_t. */
static int
bhc_valid_rtc (const struct rtc_time *r)
{
  static const int days[] = {31,28,31,30,31,30,31,31,30,31,30,31};
  if (r->tm_year < 0 || r->tm_year > 8099
      || r->tm_mon < 0 || r->tm_mon > 11
      || r->tm_hour < 0 || r->tm_hour > 23
      || r->tm_min < 0 || r->tm_min > 59
      || r->tm_sec < 0 || r->tm_sec > 59
      || r->tm_mday < 1
      || r->tm_mday > days[r->tm_mon]
          + (r->tm_mon == 1 && bhc_is_leap (r->tm_year + 1900)))
    {
      builtin_error ("invalid RTC calendar (supported years: 1900..9999)");
      return -1;
    }
  return 0;
}

static long long
bhc_days_before_year (long long y)
{
  long long yy = y - 1;
  return yy * 365 + yy / 4 - yy / 100 + yy / 400;
}

static long long
bhc_timegm_rtc (const struct rtc_time *r)
{
  static const int mdays_norm[12] =
    { 31,28,31,30,31,30,31,31,30,31,30,31 };
  long long year = (long long) r->tm_year + 1900;
  long long days = bhc_days_before_year (year) - bhc_days_before_year (1970);
  for (int m = 0; m < r->tm_mon; m++)
    {
      days += mdays_norm[m];
      if (m == 1 && bhc_is_leap (year))
        days++;
    }
  days += r->tm_mday - 1;
  return (days * 86400LL + r->tm_hour * 3600
                   + r->tm_min * 60 + r->tm_sec);
}

static int
bhc_rtc_to_time (const struct rtc_time *rt, enum bhc_time_mode mode,
                 time_t *out)
{
  if (bhc_valid_rtc (rt) < 0)
    return -1;
  if (mode == BHC_LOCALTIME)
    {
      struct tm tmv;
      memset (&tmv, 0, sizeof tmv);
      tmv.tm_sec = rt->tm_sec;
      tmv.tm_min = rt->tm_min;
      tmv.tm_hour = rt->tm_hour;
      tmv.tm_mday = rt->tm_mday;
      tmv.tm_mon = rt->tm_mon;
      tmv.tm_year = rt->tm_year;
      tmv.tm_wday = rt->tm_wday;
      tmv.tm_yday = rt->tm_yday;
      tmv.tm_isdst = -1;
      *out = mktime (&tmv);
      /* -1 is a valid epoch. Successful timezone loading may still leave
         errno set, so verify the resulting wall calendar instead. This also
         rejects overflow and mktime's normalization across a DST gap. */
      struct tm check;
      if (localtime_r (out, &check) == NULL)
        {
          builtin_error ("localtime_r: %s", strerror (errno));
          return -1;
        }
      if (check.tm_year != rt->tm_year || check.tm_mon != rt->tm_mon
          || check.tm_mday != rt->tm_mday || check.tm_hour != rt->tm_hour
          || check.tm_min != rt->tm_min || check.tm_sec != rt->tm_sec)
        {
          builtin_error ("nonexistent or out-of-range local RTC time");
          return -1;
        }
      return 0;
    }

  long long seconds = bhc_timegm_rtc (rt);
  *out = (time_t) seconds;
  if ((long long) *out != seconds)
    {
      builtin_error ("RTC time is outside time_t range");
      return -1;
    }
  return 0;
}

static int
bhc_time_to_rtc (time_t t, enum bhc_time_mode mode, struct rtc_time *rt)
{
  struct tm tmv;
  if ((mode == BHC_LOCALTIME ? localtime_r (&t, &tmv)
                             : gmtime_r (&t, &tmv)) == NULL)
    {
      builtin_error ("%s: %s",
                     mode == BHC_LOCALTIME ? "localtime_r" : "gmtime_r",
                     strerror (errno));
      return -1;
    }
  memset (rt, 0, sizeof *rt);
  rt->tm_sec = tmv.tm_sec;
  rt->tm_min = tmv.tm_min;
  rt->tm_hour = tmv.tm_hour;
  rt->tm_mday = tmv.tm_mday;
  rt->tm_mon = tmv.tm_mon;
  rt->tm_year = tmv.tm_year;
  rt->tm_wday = tmv.tm_wday;
  rt->tm_yday = tmv.tm_yday;
  rt->tm_isdst = 0;
  return bhc_valid_rtc (rt);
}

static int
bhc_read_line (FILE *fp, char *buf, size_t len, const char *path)
{
  size_t n = 0;
  int c;
  while ((c = fgetc (fp)) != EOF && c != '\n')
    {
      if (c == 0 || n + 1 >= len)
        goto invalid;
      buf[n++] = c;
    }
  if (ferror (fp) || (c == EOF && n == 0))
    goto invalid;
  if (n && buf[n-1] == '\r') n--;
  buf[n] = '\0';
  return 0;
invalid:
  builtin_error ("%s: invalid adjtime file", path);
  return -1;
}

static char *
bhc_skip_space (char *p)
{
  while (isspace ((unsigned char) *p)) p++;
  return p;
}

/* Parse each field separately: scanf accepts overflowing integers and trailing
   garbage, and nonfinite floats would make later time_t casts undefined. */
static int
bhc_adj_double (char **p, double *v)
{
  char *end;
  *p = bhc_skip_space (*p);
  errno = 0;
  *v = strtod (*p, &end);
  if (errno || end == *p || !isfinite (*v)
      || (*end && !isspace ((unsigned char) *end))) return -1;
  *p = end;
  return 0;
}

static int
bhc_adj_integer (char **p, long long *v)
{
  char *end;
  *p = bhc_skip_space (*p);
  errno = 0;
  *v = strtoll (*p, &end, 10);
  if (errno || end == *p
      || (*end && !isspace ((unsigned char) *end))) return -1;
  *p = end;
  return 0;
}

static int
bhc_parse_adjtime (const char *path, struct bhc_adjtime *adj)
{
  char line1[128], line2[128], line3[128];
  char *cursor;
  FILE *fp;

  adj->drift_factor = 0.0;
  adj->last_adjust = 0;
  adj->not_adjusted = 0.0;
  adj->last_calib = 0;
  adj->mode = BHC_UTC;

  fp = fopen (path, "r");
  if (fp == NULL)
    {
      if (errno == ENOENT)
        return 0;
      builtin_error ("%s: %s", path, strerror (errno));
      return -1;
    }

  if (bhc_read_line (fp, line1, sizeof line1, path) < 0
      || bhc_read_line (fp, line2, sizeof line2, path) < 0
      || bhc_read_line (fp, line3, sizeof line3, path) < 0)
    {
      fclose (fp);
      return -1;
    }
  int c, extra = 0;
  while ((c = fgetc (fp)) != EOF)
    if (!isspace ((unsigned char) c)) extra = 1;
  if (ferror (fp)) extra = 1;
  if (fclose (fp) != 0) extra = 1;
  if (extra)
    {
      builtin_error ("%s: invalid adjtime trailing data", path);
      return -1;
    }

  cursor = line1;
  if (bhc_adj_double (&cursor, &adj->drift_factor) < 0
      || bhc_adj_integer (&cursor, &adj->last_adjust) < 0
      || bhc_adj_double (&cursor, &adj->not_adjusted) < 0
      || *bhc_skip_space (cursor))
    {
      builtin_error ("%s: invalid adjtime drift line", path);
      return -1;
    }

  cursor = line2;
  if (bhc_adj_integer (&cursor, &adj->last_calib) < 0
      || *bhc_skip_space (cursor))
    {
      builtin_error ("%s: invalid adjtime calibration line", path);
      return -1;
    }

  cursor = bhc_skip_space (line3);
  char *end = cursor + strlen (cursor);
  while (end > cursor && isspace ((unsigned char) end[-1]))
    end--;
  *end = '\0';
  if (strcmp (cursor, "LOCAL") == 0)
    adj->mode = BHC_LOCALTIME;
  else if (strcmp (cursor, "UTC") == 0)
    adj->mode = BHC_UTC;
  else
    {
      builtin_error ("%s: invalid adjtime mode line", path);
      return -1;
    }

  return 0;
}

static int
bhc_write_adjtime (const char *path, const struct bhc_adjtime *adj)
{
  /* Replace only after a complete write. A failed write/close/rename must
     leave the existing calibration intact and remove the private temporary. */
  struct stat st;
  char *target = realpath (path, NULL);
  if (target == NULL)
    {
      /* A new adjfile is allowed; a broken symlink is not replaced. */
      if (errno != ENOENT || lstat (path, &st) == 0)
        { builtin_error ("%s: cannot resolve adjtime path", path); return -1; }
      target = strdup (path);
      if (target == NULL) { builtin_error ("out of memory"); return -1; }
    }
  size_t len = strlen (target);
  char *temp = malloc (len + sizeof ".XXXXXX");
  if (temp == NULL)
    { builtin_error ("out of memory"); free (target); return -1; }
  sprintf (temp, "%s.XXXXXX", target);
  int fd = mkstemp (temp);
  if (fd < 0)
    { builtin_error ("%s: %s", path, strerror (errno)); free (temp); free (target); return -1; }
  int failed = 0;
  if (stat (target, &st) == 0)
    {
      if (fchown (fd, st.st_uid, st.st_gid) < 0
          || fchmod (fd, st.st_mode & 0777) < 0) failed = 1;
    }
  else if (errno != ENOENT) failed = 1;
  FILE *fp = fdopen (fd, "w");
  if (fp == NULL)
    { failed = 1; close (fd); }
  else
    {
      if (fprintf (fp, "%.6f %lld %.6f\n%lld\n%s\n",
                   adj->drift_factor, adj->last_adjust, adj->not_adjusted,
                   adj->last_calib,
                   adj->mode == BHC_LOCALTIME ? "LOCAL" : "UTC") < 0)
        failed = 1;
      if (fclose (fp) != 0) failed = 1;
    }
  if (!failed && rename (temp, target) < 0) failed = 1;
  int saved_errno = errno;
  if (failed) unlink (temp);
  free (temp);
  free (target);
  if (failed)
    { builtin_error ("%s: %s", path, strerror (saved_errno)); return -1; }
  return 0;
}

/* The drift since the last adjustment: what an RTC that is slow by the
   factor, in seconds a day, has lost and has to get back. */
static int
bhc_correct_time (const struct bhc_adjtime *adj, time_t rtc_time,
                  struct timespec *corrected, long double *correction)
{
  *correction = 0;
  if (adj->last_adjust != 0)
    *correction = (((long double) rtc_time - adj->last_adjust)
                   * adj->drift_factor / BHC_SECONDS_PER_DAY) + adj->not_adjusted;
  long double whole = floorl (*correction);
  long double value = (long double) rtc_time + whole;
  long double limit = ldexpl (1.0L, sizeof (time_t) * CHAR_BIT - 1);
  if (!isfinite (value) || value < -limit || value >= limit)
    {
      builtin_error ("adjtime correction is outside time_t range");
      return -1;
    }
  corrected->tv_sec = (time_t) value;
  corrected->tv_nsec = (long) ((*correction - whole) * 1e9L);
  return 0;
}

static int
bhc_open_rtc (const char *path, int write_mode)
{
  int fd = open (path, (write_mode ? O_WRONLY : O_RDONLY) | O_CLOEXEC);
  if (fd < 0 && bhc_verbose)
    {
      printf ("Trying to open %s: %s\nNo usable clock interface found.\n", path, strerror (errno));
      builtin_error ("Cannot access the Hardware Clock via any known method.");
    }
  else if (fd < 0)
    {
      builtin_error ("Cannot access the Hardware Clock via any known method.");
      builtin_error ("Use the --verbose option to see the details of our search for an access method.");
    }
  return fd;
}

static int
bhc_read_rtc (const char *path, struct rtc_time *rt)
{
  int fd = bhc_open_rtc (path, 0);
  if (fd < 0)
    return -1;
  if (ioctl (fd, RTC_RD_TIME, rt) < 0)
    {
      builtin_error ("ioctl(RTC_RD_TIME) to %s to read the time failed: %s", path, strerror (errno));
      close (fd);
      return -1;
    }
  if (close (fd) < 0)
    { builtin_error ("close RTC: %s", strerror (errno)); return -1; }
  return 0;
}

static int
bhc_write_rtc (const char *path, const struct rtc_time *rt)
{
  if (bhc_verbose)
    printf ("Setting Hardware Clock to %02d:%02d:%02d\n", rt->tm_hour, rt->tm_min, rt->tm_sec);
  if (bhc_test)
    return 0;
  int fd = bhc_open_rtc (path, 1);
  if (fd < 0)
    return -1;
  if (ioctl (fd, RTC_SET_TIME, rt) < 0)
    {
      builtin_error ("RTC_SET_TIME: %s", strerror (errno));
      close (fd);
      return -1;
    }
  if (close (fd) < 0)
    { builtin_error ("close RTC: %s", strerror (errno)); return -1; }
  return 0;
}

static int
bhc_output_status (void)
{
  if (fflush (stdout) == EOF || ferror (stdout))
    { builtin_error ("write error: %s", strerror (errno)); return EXECUTION_FAILURE; }
  return EXECUTION_SUCCESS;
}

static int
bhc_print_time (const struct timespec *ts)
{
  char date[64], zone[16];
  struct tm tm;

  if (localtime_r (&ts->tv_sec, &tm) == NULL
      || strftime (date, sizeof date, "%Y-%m-%d %H:%M:%S", &tm) == 0
      || strftime (zone, sizeof zone, "%z", &tm) == 0)
    {
      builtin_error ("%s", strerror (errno));
      return EXECUTION_FAILURE;
    }
  printf ("%s.%06ld%.3s:%s\n", date, ts->tv_nsec / 1000, zone, zone + 3);
  return bhc_output_status ();
}

/* The RTC's time, with the drift in CORRECTION and in CORRECTED. */
static int
bhc_clock (const char *rtc_path, enum bhc_time_mode mode, const struct bhc_adjtime *adj,
           time_t *rtc_time, struct timespec *corrected, long double *correction)
{
  struct rtc_time rt;

  memset (&rt, 0, sizeof rt);
  if (bhc_read_rtc (rtc_path, &rt) < 0 || bhc_rtc_to_time (&rt, mode, rtc_time) < 0)
    return -1;
  if (bhc_verbose)
    printf ("Hw clock time : %04d/%02d/%02d %02d:%02d:%02d = %lld seconds since 1969\n",
            rt.tm_year + 1900, rt.tm_mon + 1, rt.tm_mday, rt.tm_hour, rt.tm_min, rt.tm_sec,
            (long long) *rtc_time);
  if (bhc_correct_time (adj, *rtc_time, corrected, correction) < 0)
    return -1;
  if (bhc_verbose)
    printf ("Calculated Hardware Clock drift is %Lf seconds\n", *correction);
  return 0;
}

static int
bhc_show (const char *rtc_path, enum bhc_time_mode mode, const struct bhc_adjtime *adj, int corrected)
{
  struct timespec ts, raw = { 0, 0 };
  long double correction;

  if (bhc_clock (rtc_path, mode, adj, &raw.tv_sec, &ts, &correction) < 0)
    return EXECUTION_FAILURE;
  return bhc_print_time (corrected ? &ts : &raw);
}

static int
bhc_hctosys (const char *rtc_path, enum bhc_time_mode mode, const struct bhc_adjtime *adj)
{
  struct timespec ts;
  time_t rtc_time;
  long double correction;

  if (bhc_clock (rtc_path, mode, adj, &rtc_time, &ts, &correction) < 0)
    return EXECUTION_FAILURE;
  if (bhc_verbose)
    printf ("Setting the system time to %lld.%06ld\n", (long long) ts.tv_sec, ts.tv_nsec / 1000);
  if (!bhc_test && clock_settime (CLOCK_REALTIME, &ts) < 0)
    {
      builtin_error ("clock_settime: %s", strerror (errno));
      return EXECUTION_FAILURE;
    }
  return bhc_output_status ();
}

/* Set the RTC to the system's time, or to *WANTED. */
static int
bhc_systohc (const char *rtc_path, enum bhc_time_mode mode, const char *adj_path,
             struct bhc_adjtime *adj, const struct timespec *wanted, int update_drift)
{
  struct timespec ts, corrected;
  struct rtc_time rt;
  time_t before;
  long double correction;

  if (wanted)
    ts = *wanted;
  else if (clock_gettime (CLOCK_REALTIME, &ts) < 0)
    {
      builtin_error ("clock_gettime: %s", strerror (errno));
      return EXECUTION_FAILURE;
    }
  /* The drift factor follows from what the RTC is off by now. Less than
     four hours after the last calibration it would be a guess. */
  if (update_drift)
    {
      if (bhc_clock (rtc_path, mode, adj, &before, &corrected, &correction) < 0)
        return EXECUTION_FAILURE;
      long double days = ((long double) before - adj->last_calib) / BHC_SECONDS_PER_DAY;
      long double off = (long double) ts.tv_sec - corrected.tv_sec
                        + (ts.tv_nsec - corrected.tv_nsec) / 1e9L;
      if (adj->last_calib == 0)
        {
          if (bhc_verbose)
            puts ("Not adjusting drift factor because last calibration time is zero.");
        }
      else if (days * 24 < 4)
        {
          if (bhc_verbose)
            puts ("Not adjusting drift factor because it has been less than four hours since the last calibration.");
        }
      else if (fabsl (adj->drift_factor + off / days) <= 2145)
        adj->drift_factor += (double) (off / days);
      else
        adj->drift_factor = 0;
    }
  if (bhc_time_to_rtc (ts.tv_sec, mode, &rt) < 0 || bhc_write_rtc (rtc_path, &rt) < 0)
    return EXECUTION_FAILURE;
  adj->last_adjust = adj->last_calib = (long long) ts.tv_sec;
  adj->not_adjusted = 0;
  adj->mode = mode;
  if (adj_path && !bhc_test && bhc_write_adjtime (adj_path, adj) < 0)
    return EXECUTION_FAILURE;
  return bhc_output_status ();
}

static int
bhc_adjust (const char *rtc_path, const char *adj_path,
            enum bhc_time_mode mode, struct bhc_adjtime *adj)
{
  struct rtc_time rt;
  struct timespec ts;
  time_t rtc_time;
  long double correction;

  if (bhc_clock (rtc_path, mode, adj, &rtc_time, &ts, &correction) < 0)
    return EXECUTION_FAILURE;
  if (adj->last_adjust == 0)
    {
      if (bhc_verbose)
        puts ("Not setting clock because last adjustment time is zero, so history is bad.");
      return bhc_output_status ();
    }
  if (correction >= -1 && correction < 1)
    {
      puts ("Needed adjustment is less than one second, so not setting clock.");
      return bhc_output_status ();
    }
  if (bhc_time_to_rtc (ts.tv_sec, mode, &rt) < 0 || bhc_write_rtc (rtc_path, &rt) < 0)
    return EXECUTION_FAILURE;
  adj->last_adjust = (long long) ts.tv_sec;
  adj->not_adjusted = 0;
  adj->mode = mode;
  if (!bhc_test && bhc_write_adjtime (adj_path, adj) < 0)
    return EXECUTION_FAILURE;
  return bhc_output_status ();
}

/* What an RTC left alone will show at a time. */
static int
bhc_predict (const struct bhc_adjtime *adj, const struct timespec *date)
{
  struct timespec ts;
  long double correction, value;

  if (bhc_correct_time (adj, date->tv_sec, &ts, &correction) < 0)
    return EXECUTION_FAILURE;
  value = date->tv_sec - correction;
  ts.tv_sec = (time_t) floorl (value);
  ts.tv_nsec = (long) ((value - floorl (value)) * 1e9L);
  if (bhc_verbose)
    printf ("Calculated Hardware Clock drift is %Lf seconds\nTarget date:   %lld\nPredicted RTC: %lld\n",
            correction, (long long) date->tv_sec, (long long) ts.tv_sec);
  return bhc_print_time (&ts);
}

/* Tell the kernel how the RTC is kept. The first call after a boot also
   moves the system's time by the zone, unless the zone given is UTC. */
static int
bhc_systz (enum bhc_time_mode mode)
{
  struct timezone tz = { 0, 0 };
  time_t now = time (NULL);
  struct tm tm;
  int step;

  if (bhc_verbose)
    puts (mode == BHC_UTC ? "Calling settimeofday(NULL, 0) to lock the warp_clock function."
                          : "Calling settimeofday(NULL, 0) to warp System time, set PCIL and the kernel tz.");
  if (bhc_test)
    return EXECUTION_SUCCESS;
  for (step = mode == BHC_UTC ? 0 : 1; step < 2; step++)
    {
      if (step && localtime_r (&now, &tm))
        tz.tz_minuteswest = (int) (-tm.tm_gmtoff / 60);
      if (step && mode == BHC_UTC && tz.tz_minuteswest == 0)
        break;
      /* musl's settimeofday does not pass the zone on. */
      if (syscall (BHC_SYS_SETTIMEOFDAY, NULL, &tz) < 0)
        {
          builtin_error ("settimeofday() failed: %s", strerror (errno));
          return EXECUTION_FAILURE;
        }
    }
  return EXECUTION_SUCCESS;
}

static int
bhc_help (void)
{
  static const char *const text[] = {
    "Usage:",
    " hwclock [function] [option...]",
    "",
    "Show or set the clock of the hardware (the RTC).",
    "",
    "Functions:",
    " -r, --show            show its time (what happens without a function)",
    "     --get             the same with the drift corrected",
    " -s, --hctosys         set the system's time from it",
    " -w, --systohc         set it from the system's time",
    "     --set             set it to the time of --date",
    " -a, --adjust          correct its drift since the last time it was set",
    "     --predict         show what it will say at the time of --date",
    "     --systz           tell the kernel the zone it is kept in",
    "",
    "Options:",
    " -u, --utc             it is kept in UTC",
    " -l, --localtime       it is kept in local time",
    " -f, --rtc FILE        the device, not /dev/rtc0",
    "     --date TIME       a time as date -d takes it",
    "     --update-drift    with --set or --systohc: learn the drift",
    "     --noadjfile       leave /etc/adjtime alone; needs -u or -l",
    "     --adjfile FILE    use FILE instead of /etc/adjtime",
    "     --test            say what would be done, change nothing",
    " -v, --verbose         say more",
    " -h, --help            show this text",
    " -V, --version         show the version",
    "",
    "Without -u or -l the third line of /etc/adjtime decides, else it is UTC.",
    "Setting a clock needs CAP_SYS_TIME.",
    NULL };

  for (const char *const *line = text; *line; line++)
    puts (*line);
  return bhc_output_status ();
}

int
hwclock_builtin (WORD_LIST *list)
{
  enum { O_ADJFILE = BOS_OPT_FIRST, O_NOADJFILE, O_DATE, O_GET, O_SET, O_PREDICT, O_SYSTZ,
         O_TEST, O_DRIFT, O_DELAY };
  static const struct bos_longopt longopts[] = {
    { "adjfile", BOS_REQ_ARG, O_ADJFILE }, { "adjust", BOS_NO_ARG, 'a' },
    { "date", BOS_REQ_ARG, O_DATE }, { "delay", BOS_REQ_ARG, O_DELAY },
    { "get", BOS_NO_ARG, O_GET }, { "hctosys", BOS_NO_ARG, 's' },
    { "help", BOS_NO_ARG, 'h' }, { "localtime", BOS_NO_ARG, 'l' },
    { "noadjfile", BOS_NO_ARG, O_NOADJFILE }, { "predict", BOS_NO_ARG, O_PREDICT },
    { "rtc", BOS_REQ_ARG, 'f' }, { "set", BOS_NO_ARG, O_SET },
    { "show", BOS_NO_ARG, 'r' }, { "systohc", BOS_NO_ARG, 'w' },
    { "systz", BOS_NO_ARG, O_SYSTZ }, { "test", BOS_NO_ARG, O_TEST },
    { "update-drift", BOS_NO_ARG, O_DRIFT }, { "utc", BOS_NO_ARG, 'u' },
    { "verbose", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
  };
  const char *rtc_path = BHC_RTC_PATH, *adj_path = BHC_ADJTIME_PATH, *date = NULL;
  int action = 0, time_mode = 0, adjfile = 0, update_drift = 0, c, rc = EXECUTION_FAILURE;
  struct bhc_adjtime adj;
  struct timespec now, when = { 0, 0 };
  enum bhc_time_mode mode;
  bos_getopt g;

  clearerr (stdout);
  bhc_verbose = bhc_test = 0;
  bos_getopt_init (&g, "hwclock", "hVulf:rswavD", longopts, list);
  while ((c = bos_getopt_next (&g)) != -1)
    switch (c)
      {
      case 'h':
        rc = bhc_help ();
        goto done;
      case 'V':
        puts ("hwclock 0.5");
        rc = bhc_output_status ();
        goto done;
      case 'r': case 's': case 'w': case 'a':
      case O_GET: case O_SET: case O_PREDICT: case O_SYSTZ:
        if (action && action != c)
          {
            builtin_error ("mutually exclusive arguments: --adjust --show --hctosys --systohc"
                           " --get --predict --set --systz");
            goto done;
          }
        action = c;
        break;
      case 'u': case 'l':
        if (time_mode && time_mode != c)
          {
            builtin_error ("mutually exclusive arguments: --localtime --utc");
            goto done;
          }
        time_mode = c;
        break;
      case O_ADJFILE: case O_NOADJFILE:
        if (adjfile && adjfile != c)
          {
            builtin_error ("mutually exclusive arguments: --adjfile --noadjfile");
            goto done;
          }
        adjfile = c;
        adj_path = c == O_ADJFILE ? g.optarg : NULL;    /* "" is a missing file */
        break;
      case 'f': rtc_path = g.optarg; break;
      case 'D':
        builtin_error ("use --verbose, --debug has been deprecated.");
        break;
      case 'v': bhc_verbose = 1; break;
      case O_TEST: bhc_test = bhc_verbose = 1; break;
      case O_DRIFT: update_drift = 1; break;
      case O_DATE: date = g.optarg; break;
      case O_DELAY:
        {
          char *end;
          (void) strtod (g.optarg, &end);
          if (end == g.optarg || *end)
            {
              builtin_error ("invalid --delay argument: '%s'", g.optarg);
              goto done;
            }
          break;
        }
      default:
        goto done;
      }

  /* util-linux 2.41's checks after option parsing, in its order, each
     status 1. The clock is chosen before adjtime is read: an empty --rtc
     path names no device, so no clock interface is usable. */
  if (g.noperands)
    {
      fflush (stdout);
      builtin_error ("too many arguments");
      bos_shim_try_help ("hwclock");
      goto done;
    }
  if (update_drift && action != O_SET && action != 'w')
    {
      builtin_error ("--update-drift requires --set or --systohc");
      goto done;
    }
  if (adj_path == NULL && time_mode == 0)
    {
      builtin_error ("With --noadjfile, you must specify either --utc or --localtime");
      goto done;
    }
  if (action == O_SET || action == O_PREDICT)
    {
      if (date == NULL)
        {
          builtin_error ("--date is required for --set or --predict");
          goto done;
        }
      clock_gettime (CLOCK_REALTIME, &now);
      if (bd_parse_date (date, &now, &when.tv_sec, &when.tv_nsec, 0) < 0)
        {
          builtin_error ("invalid date '%s'", date);
          goto done;
        }
    }
  if (bhc_verbose)
    puts ("hwclock from util-linux 2.41.5");
  if (*rtc_path == '\0')
    {
      builtin_error ("Cannot access the Hardware Clock via any known method.");
      if (!bhc_verbose)
        builtin_error ("Use the --verbose option to see the details of our search for an access method.");
      goto done;
    }

  memset (&adj, 0, sizeof adj);
  if (adj_path && bhc_parse_adjtime (adj_path, &adj) < 0)
    goto done;
  if (time_mode)
    adj.mode = time_mode == 'u' ? BHC_UTC : BHC_LOCALTIME;
  mode = adj.mode;
  if (bhc_verbose)
    printf ("Assuming hardware clock is kept in %s time.\n", mode == BHC_UTC ? "UTC" : "local");
  if (action == 'a' && adj_path == NULL)
    {
      builtin_error ("--adjust requires an adjtime file");
      goto done;
    }

  switch (action)
    {
    case 's': rc = bhc_hctosys (rtc_path, mode, &adj); break;
    case 'w': rc = bhc_systohc (rtc_path, mode, adj_path, &adj, NULL, update_drift); break;
    case O_SET: rc = bhc_systohc (rtc_path, mode, adj_path, &adj, &when, update_drift); break;
    case 'a': rc = bhc_adjust (rtc_path, adj_path, mode, &adj); break;
    case O_PREDICT: rc = bhc_predict (&adj, &when); break;
    case O_SYSTZ: rc = bhc_systz (mode); break;
    default: rc = bhc_show (rtc_path, mode, &adj, action == O_GET); break;
    }
  if (bhc_test && rc == EXECUTION_SUCCESS)
    puts ("Test mode: nothing was changed.");
done:
  bos_getopt_free (&g);
  return rc;
}

char *hwclock_doc[] = {
  "Show or set the clock of the hardware (the RTC).",
  "",
  "Functions: --show, --get, --hctosys, --systohc, --set, --adjust, --predict",
  "and --systz. --adjfile PATH selects another /etc/adjtime, --noadjfile",
  "none. hwclock --help lists every option.",
  (char *)0
};

struct builtin hwclock_struct = {
  "hwclock",
  hwclock_builtin,
  BUILTIN_ENABLED,
  hwclock_doc,
  "hwclock [function] [option...]",
  0
};
