/* SPDX-License-Identifier: MIT */
/* rtcwake.c: show the alarm of the clock device and work out wake times, as a
 * bash builtin.
 *
 * It reads only: --list-modes, --mode show and --dry-run are complete, but it
 * neither sets an alarm nor puts the machine to sleep. Written for bash-os
 * from rtcwake(8), rtc(4), hwclock(8)'s description of adjtime and the
 * observed behaviour of util-linux 2.41.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <linux/rtc.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "timestamp.h"

#define RW_STATES "/sys/power/state"

enum { RW_SLEEP, RW_OFF, RW_NO, RW_ON, RW_DISABLE, RW_SHOW };
static const char *const rw_own[] = { "off", "no", "on", "disable", "show" };

struct rw {
    const char *device, *adjfile, *mode;
    int kind, dry, verbose;
    int clock;                          /* 'a', 'l' or 'u' */
    time_t alarm;                       /* 0: not given */
    long long seconds;
    time_t sys, rtc, delta;
};

/* The states that the kernel knows, in one line. */
static void
rw_states (char *out, size_t room)
{
    int fd = open (RW_STATES, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? 0 : read (fd, out, room - 1);

    if (fd >= 0)
        close (fd);
    out[n > 0 ? n : 0] = '\0';
    out[strcspn (out, "\n")] = '\0';
}

static int
rw_mode (struct rw *rw, const char *name)
{
    char states[256];
    size_t n = strlen (name);

    for (size_t i = 0; i < sizeof rw_own / sizeof *rw_own; i++)
        if (!strcmp (name, rw_own[i])) {
            rw->kind = RW_OFF + (int) i;
            rw->mode = name;
            return 0;
        }
    rw_states (states, sizeof states);
    for (char *s = states; n && *s;) {
        size_t len = strcspn (s, " ");
        if (len == n && !strncmp (s, name, n)) {
            rw->kind = RW_SLEEP;
            rw->mode = name;
            return 0;
        }
        s += len + strspn (s + len, " ");
    }
    builtin_error ("unrecognized suspend state '%s'", name);
    return -1;
}

static void
rw_list (void)
{
    char states[256];

    rw_states (states, sizeof states);
    for (char *s = states; *s;) {
        size_t len = strcspn (s, " ");
        if (len)
            printf ("%.*s ", (int) len, s);
        s += len + strspn (s + len, " ");
    }
    for (size_t i = 0; i < sizeof rw_own / sizeof *rw_own; i++)
        printf ("%s ", rw_own[i]);
    putchar ('\n');
}

/* A whole number for option WHAT. */
static int
rw_number (const char *s, const char *what, long long *out)
{
    char *end;

    errno = 0;
    *out = strtoll (s, &end, 10);
    if (*s && !*end && !errno)
        return 0;
    if (*s && !*end && errno == ERANGE)
        builtin_error ("invalid %s argument: '%s': %s", what, s, strerror (errno));
    else
        builtin_error ("invalid %s argument: '%s'", what, s);
    return -1;
}

/* Whether the clock runs in UTC: the third line of the adjust file says. */
static void
rw_read_adjfile (struct rw *rw)
{
    FILE *in = fopen (rw->adjfile, "re");
    char line[128], third[8] = "";
    int c;

    if (in) {
        for (int i = 0; i < 2 && fgets (line, sizeof line, in); i++)
            while (!strchr (line, '\n') && (c = getc (in)) != EOF && c != '\n')
                ;
        if (!fgets (third, sizeof third, in))
            *third = '\0';
        fclose (in);
    }
    if (!*third) {
        printf ("%s: assuming RTC uses UTC ...\n", "rtcwake");
        rw->clock = 'u';
    } else if (!strncmp (third, "UTC", 3))
        rw->clock = 'u';
    else {
        rw->clock = 'l';
        if (strncmp (third, "LOCAL", 5) && rw->verbose)
            builtin_error ("unexpected third line in: %s: %s", rw->adjfile, third);
    }
}

/* The time that T, which the device gives, stands for. */
static time_t
rw_time (const struct rw *rw, const struct rtc_time *t)
{
    struct tm tm = {
        .tm_sec = t->tm_sec, .tm_min = t->tm_min, .tm_hour = t->tm_hour, .tm_mday = t->tm_mday,
        .tm_mon = t->tm_mon, .tm_year = t->tm_year, .tm_isdst = -1
    };

    return rw->clock == 'u' ? timegm (&tm) : mktime (&tm);
}

/* T as ctime writes it, in the zone of the clock. */
static const char *
rw_date (const struct rw *rw, time_t t, int utc, char *buf, size_t room)
{
    struct tm tm;

    if (!(utc || rw->clock == 'u' ? gmtime_r (&t, &tm) : localtime_r (&t, &tm)))
        return "(null)";
    /* always the English names */
    static const char days[] = "SunMonTueWedThuFriSat", months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    snprintf (buf, room, "%.3s %.3s %2d %02d:%02d:%02d %lld", days + 3 * tm.tm_wday, months + 3 * tm.tm_mon,
              tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, (long long) tm.tm_year + 1900);
    return buf;
}

static int
rw_base_times (struct rw *rw, int fd)
{
    struct rtc_time now;
    char buf[64];

    memset (&now, 0, sizeof now);
    rw->sys = time (NULL);
    if (ioctl (fd, RTC_RD_TIME, &now) < 0) {
        builtin_error ("read rtc time failed: %s", strerror (errno));
        return -1;
    }
    rw->rtc = rw_time (rw, &now);
    rw->delta = rw->sys - rw->rtc;
    if (rw->verbose) {
        int utc = rw->clock == 'u';
        tzset ();
        printf ("\tdelta   = %lld\n", (long long) rw->delta);
        printf ("\ttzone   = %ld\n", utc ? 0L : timezone);
        printf ("\ttzname  = %s\n", utc ? "UTC" : tzname[daylight]);
        printf ("\tsystime = %lld, (UTC) %s\n", (long long) rw->sys, rw_date (rw, rw->sys, 1, buf, sizeof buf));
        printf ("\trtctime = %lld, (UTC) %s\n", (long long) rw->rtc, rw_date (rw, rw->rtc, 1, buf, sizeof buf));
    }
    return 0;
}

/* Whether the device may wake the machine. */
static int
rw_wakes (const char *device)
{
    const char *name = !strncmp (device, "/dev/", 5) ? device + 5 : device;
    char path[PATH_MAX], word[16] = "";

    snprintf (path, sizeof path, "/sys/class/rtc/%s/device/power/wakeup", name);
    FILE *in = fopen (path, "re");
    if (!in) {
        builtin_error ("cannot open %s: %s", path, strerror (errno));
        return 0;
    }
    if (!fgets (word, sizeof word, in))
        *word = '\0';
    fclose (in);
    return !strcmp (word, "enabled\n") || !strcmp (word, "enabled");
}

static int
rw_show_alarm (const struct rw *rw, int fd)
{
    struct rtc_wkalrm wake;
    char buf[64];

    memset (&wake, 0, sizeof wake);
    if (ioctl (fd, RTC_WKALM_RD, &wake) < 0) {
        builtin_error ("read rtc alarm failed: %s", strerror (errno));
        return -1;
    }
    time_t t = wake.enabled ? rw_time (rw, &wake.time) : 0;
    if (!wake.enabled)
        puts ("alarm: off");
    else if (t == (time_t) -1) {
        builtin_error ("convert time failed");
        return -1;
    } else
        printf ("alarm: on  %s\n", rw_date (rw, t + rw->delta, 0, buf, sizeof buf));
    return 0;
}

static int
rw_do (struct rw *rw)
{
    char path[PATH_MAX], buf[64];
    int fd, rc = EXECUTION_FAILURE;

    snprintf (path, sizeof path, "%s%s", !strncmp (rw->device, "/dev/", 5) ? "" : "/dev/", rw->device);
    fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        builtin_error ("%s: unable to find device: %s", path, strerror (errno));
        return rc;
    }
    if (!rw_wakes (rw->device)) {
        builtin_error ("%s not enabled for wakeup events", rw->device);
        goto done;
    }
    if (rw_base_times (rw, fd) < 0)
        goto done;
    if (rw->verbose)
        printf ("alarm %lld, sys_time %lld, rtc_time %lld, seconds %u\n", (long long) rw->alarm,
                (long long) rw->sys, (long long) rw->rtc, (unsigned) rw->seconds);

    if (rw->kind != RW_SHOW && rw->kind != RW_DISABLE) {
        if (rw->alarm) {
            if (rw->alarm < rw->sys) {
                builtin_error ("time doesn't go backward to %s\n", rw_date (rw, rw->alarm, 0, buf, sizeof buf));
                goto done;
            }
            rw->alarm -= rw->delta;
        } else
            rw->alarm = rw->rtc + 1 + (time_t) rw->seconds;
        const char *date = rw_date (rw, rw->alarm, 0, buf, sizeof buf);
        if (rw->kind == RW_NO || rw->kind == RW_ON)
            printf ("%s: wakeup using %s at %s\n", "rtcwake", rw->device, date);
        else
            printf ("%s: wakeup from \"%s\" using %s at %s\n", "rtcwake", rw->mode, rw->device, date);
    }
    if (rw->verbose) {
        static const char *const what[] = {
            [RW_SLEEP] = "suspending system", [RW_OFF] = "executing /sbin/shutdown", [RW_NO] = "leaving",
            [RW_ON] = "reading rtc", [RW_DISABLE] = "disabling alarm", [RW_SHOW] = "printing alarm info"
        };
        printf ("suspend mode: %s; %s\n", rw->mode, what[rw->kind]);
    }
    rc = EXECUTION_SUCCESS;
    if (rw->kind == RW_SHOW)
        rc = rw_show_alarm (rw, fd) < 0 ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
    else if (rw->kind == RW_SLEEP && access (RW_STATES, W_OK) != 0)
        builtin_error ("cannot open %s: %s", RW_STATES, strerror (errno));
done:
    close (fd);
    return rc;
}

/* Whether option C and an earlier one exclude each other. */
static int
rw_excluded (int c, int *clock, int *when)
{
    int *seen = strchr ("alu", c) ? clock : when;

    if (*seen && *seen != c) {
        builtin_error ("mutually exclusive arguments: %s",
                       seen == clock ? "--auto --local --utc" : "--seconds --time --date");
        return 1;
    }
    *seen = c;
    return 0;
}

int
rtcwake_builtin (WORD_LIST *list)
{
    enum { O_DATE = BOS_OPT_FIRST, O_LIST };
    static const struct bos_longopt longopts[] = {
        { "auto", BOS_NO_ARG, 'a' }, { "dry-run", BOS_NO_ARG, 'n' }, { "local", BOS_NO_ARG, 'l' },
        { "utc", BOS_NO_ARG, 'u' }, { "verbose", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' }, { "mode", BOS_REQ_ARG, 'm' }, { "device", BOS_REQ_ARG, 'd' },
        { "seconds", BOS_REQ_ARG, 's' }, { "time", BOS_REQ_ARG, 't' }, { "date", BOS_REQ_ARG, O_DATE },
        { "list-modes", BOS_NO_ARG, O_LIST }, { "adjfile", BOS_REQ_ARG, 'A' }, { NULL, 0, 0 }
    };
    struct rw rw = { .device = "/dev/rtc0", .adjfile = "/etc/adjtime", .mode = "suspend", .clock = 'a' };
    int c, clock = 0, when = 0, rc = EXECUTION_FAILURE;
    long long value;
    bos_getopt g;

    bos_getopt_init (&g, "rtcwake", "ahm:s:t:d:A:lnuvV", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1) {
        if ((c == O_DATE || (c < 0x80 && strchr ("alust", c))) && rw_excluded (c, &clock, &when))
            goto done;
        switch (c) {
        case 'a': case 'l': case 'u': rw.clock = c; break;
        case 'A': rw.adjfile = g.optarg; break;
        case 'd': rw.device = g.optarg; break;
        case 'm':
            if (rw_mode (&rw, g.optarg) < 0)
                goto done;
            break;
        case 'n': rw.dry = 1; break;
        case 's':
            if (rw_number (g.optarg, "seconds", &rw.seconds) < 0)
                goto done;
            break;
        case 't':
            if (rw_number (g.optarg, "time", &value) < 0)
                goto done;
            rw.alarm = (time_t) value;
            break;
        case O_DATE:
            if (ts_parse (g.optarg, &value) < 0) {
                builtin_error ("invalid time value \"%s\"", g.optarg);
                goto done;
            }
            rw.alarm = (time_t) (value / 1000000);
            break;
        case 'v': rw.verbose = 1; break;
        case O_LIST: rw_list (); rc = EXECUTION_SUCCESS; goto done;
        case 'h': bos_gnu_help ("rtcwake"); rc = EXECUTION_SUCCESS; goto done;
        case 'V': puts ("rtcwake from util-linux 2.41.5"); rc = EXECUTION_SUCCESS; goto done;
        default: goto done;
        }
    }
    /* what goes into the device or the kernel is not here */
    if (rw.kind != RW_SHOW && rw.kind != RW_DISABLE && !rw.alarm && !rw.seconds)
        builtin_error ("must provide wake time (see --seconds, --time and --date options)");
    else if (!rw.dry && rw.kind != RW_SHOW)
        builtin_error ("setting an alarm and sleeping are not supported; use --dry-run, --mode show or --list-modes");
    else {
        if (rw.clock == 'a')
            rw_read_adjfile (&rw);
        if (rw.verbose)
            printf ("Using %s time.\n", rw.clock == 'u' ? "UTC" : "local");
        rc = rw_do (&rw);
    }
done:
    bos_getopt_free (&g);
    return rc ? rc : sh_chkwrite (EXECUTION_SUCCESS);
}

char *rtcwake_doc[] = {
    "Show the alarm of the clock device, or work out when it would wake.",
    "",
    "Options:",
    "  -m, --mode show          show the alarm that is set",
    "  -n, --dry-run            say when the machine would wake, and do nothing",
    "      --list-modes         the modes that --mode takes on this machine",
    "  -m, --mode MODE          with --dry-run: which mode it would wake from",
    "  -s, --seconds SECONDS    so many seconds from now",
    "  -t, --time SECONDS       at a time in seconds since 1970",
    "      --date TIME          at a time such as 2026-01-31 10:00 or +5min",
    "  -d, --device DEVICE      a device other than rtc0",
    "  -a, --auto               UTC or local time as the adjust file says (default)",
    "  -A, --adjfile FILE       the adjust file (/etc/adjtime)",
    "  -l, --local              the clock has local time",
    "  -u, --utc                the clock has UTC",
    "  -v, --verbose            show the times that go into it",
    "  -h, --help               show this help",
    "  -V, --version            show the version",
    "",
    "It neither sets an alarm nor puts the machine to sleep.",
    (char *) NULL
};

struct builtin rtcwake_struct = {
    "rtcwake",
    rtcwake_builtin,
    BUILTIN_ENABLED,
    rtcwake_doc,
    "rtcwake [-n] [-m MODE] [-s SECONDS | -t TIME | --date TIME] | --list-modes",
    0
};
