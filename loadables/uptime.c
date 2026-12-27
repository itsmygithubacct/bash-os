/* SPDX-License-Identifier: MIT */
/* uptime.c — uptime(1) via /proc/uptime.
 *
 *   uptime [-p] [-s] [-h|--help|-V|--version]
 *
 *   -p   pretty: "up 1 week, 2 days, 3 hours, 4 minutes"
 *   -s   since: print boot time as YYYY-MM-DD HH:MM:SS
 *   -h   help
 *   -V   version
 *
 * Default output mirrors uptime(1):
 *   HH:MM:SS up DAYS days, HH:MM,  N users,  load average: A, B, C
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

#include "loadables.h"
#include "bos-gnu-help.h"

static const char *
bu_proc_path (const char *name, char *buf, size_t bufsz)
{
    const char *root = getenv ("BASHOS_PROC_ROOT");

    if (root && *root) {
        snprintf (buf, bufsz, "%s/%s", root, name);
        return buf;
    }
    snprintf (buf, bufsz, "/proc/%s", name);
    return buf;
}

static int
bu_read_uptime (double *up_secs, double *idle)
{
    char path[512];
    int fd = open (bu_proc_path ("uptime", path, sizeof path), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[256];
    ssize_t n = read (fd, buf, sizeof buf - 1);
    close (fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    return sscanf (buf, "%lf %lf", up_secs, idle) == 2 ? 0 : -1;
}

/* Boot time (epoch seconds) from /proc/stat's "btime" line, used only when
   CLOCK_REALTIME is unavailable (procps-ng computes uptime -s as now less
   /proc/uptime).
   Scans line-by-line so the long "intr" line never truncates the search. */
static int
bu_read_btime (time_t *out)
{
    char path[512];
    FILE *fp = fopen (bu_proc_path ("stat", path, sizeof path), "re");
    if (!fp) return -1;
    char *line = NULL;
    size_t cap = 0;
    int rc = -1;
    while (getline (&line, &cap, fp) != -1) {
        if (strncmp (line, "btime ", 6) == 0) {
            long long v;
            if (sscanf (line + 6, "%lld", &v) == 1) { *out = (time_t) v; rc = 0; }
            break;
        }
    }
    free (line);
    fclose (fp);
    return rc;
}

static int
bu_read_loadavg (double l[3])
{
    char path[512];
    int fd = open (bu_proc_path ("loadavg", path, sizeof path), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[256];
    ssize_t n = read (fd, buf, sizeof buf - 1);
    close (fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    return sscanf (buf, "%lf %lf %lf", &l[0], &l[1], &l[2]) == 3 ? 0 : -1;
}

static int
bu_count_users (void)
{
    int fd = open ("/var/run/utmp", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    int n = 0;
    struct utmp u;
    while (read (fd, &u, sizeof u) == sizeof u)
        if (u.ut_type == USER_PROCESS && u.ut_user[0]) n++;
    close (fd);
    return n;
}

/* procps uptime's usage text, which it prints on standard error after a
   usage error (status 1). */
static void
bu_usage (FILE *out)
{
    fputs ("\n"
"Usage:\n"
" uptime [options]\n"
"\n"
"Options:\n"
" -p, --pretty   say how long the system has been up, in words\n"
" -h, --help     show this help and exit\n"
" -s, --since    print the time the system came up\n"
" -V, --version  show version information and exit\n"
"\n"
"The uptime(1) manual has more.\n", out);
}

int
uptime_builtin (WORD_LIST *list)
{
    /* --help first: the shell's GNU help (bos-gnu-help.h), also when run by
       timeout or env. */
    if (list && list->word && strcmp (list->word->word, "--help") == 0
        && bos_gnu_help ("uptime"))
        return EXECUTION_SUCCESS;
    int pretty = 0, since = 0;
    /* procps options: short ones cluster ("-ps"); long ones may be
       abbreviated to any prefix (their first letters differ). */
    while (list && list->word->word[0] == '-' && list->word->word[1]) {
        const char *w = list->word->word;
        int bad = 0;
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (w[1] == '-') {
            const char *n = w + 2;
            size_t len = strcspn (n, "=");
            if (n[len]) {
                static const char *const opts[] = { "help", "version", "pretty", "since" };
                for (size_t i = 0; len && i < sizeof opts / sizeof *opts; i++)
                    if (!strncmp (n, opts[i], len)) {
                        builtin_error ("option '--%s' doesn't allow an argument", opts[i]);
                        bu_usage (stderr);
                        return EXECUTION_FAILURE;
                    }
                bad = '-';
            }
            if (len && !strncmp (n, "help", len)) { builtin_help (); return EXECUTION_SUCCESS; }
            else if (len && !strncmp (n, "version", len)) { puts ("uptime 1.0 (bash-loadable)"); return EXECUTION_SUCCESS; }
            else if (len && !strncmp (n, "pretty", len)) pretty = 1;
            else if (len && !strncmp (n, "since", len)) since = 1;
            else bad = '-';
        } else
            for (const char *c = w + 1; *c && !bad; c++)
                switch (*c) {
                case 'h': builtin_help (); return EXECUTION_SUCCESS;
                case 'V': puts ("uptime 1.0 (bash-loadable)"); return EXECUTION_SUCCESS;
                case 'p': pretty = 1; break;
                case 's': since = 1; break;
                default: bad = (unsigned char) *c; break;
                }
        if (bad) {
            if (bad == '-')
                builtin_error ("unrecognized option '%s'", w);
            else
                builtin_error ("invalid option -- '%c'", bad);
            bu_usage (stderr);
            return EXECUTION_FAILURE;
        }
        list = list->next;
    }
    if (list != NULL) {
        bu_usage (stderr);
        return EXECUTION_FAILURE;
    }
    double up_secs, idle;
    if (bu_read_uptime (&up_secs, &idle) < 0) {
        builtin_error ("read /proc/uptime: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    long u = (long) up_secs;
    long days = u / 86400;
    long hh = (u % 86400) / 3600;
    long mm = (u % 3600) / 60;

    if (since) {
        /* procps-ng 4.0.4 uptime -s: the real time, with its fraction, less
           the /proc/uptime seconds, truncated (not /proc/stat btime, which
           can differ by a second). */
        struct timespec now;
        time_t boot;
        if (clock_gettime (CLOCK_REALTIME, &now) == 0)
            boot = (time_t) ((double) now.tv_sec + now.tv_nsec * 1e-9 - up_secs);
        else if (bu_read_btime (&boot) < 0)
            boot = time (NULL) - (time_t) up_secs;
        struct tm tm;
        localtime_r (&boot, &tm);
        char buf[32];
        strftime (buf, sizeof buf, "%Y-%m-%d %H:%M:%S", &tm);
        puts (buf);
        return EXECUTION_SUCCESS;
    }
    if (pretty) {
        /* A unit is counted only when the seconds still left are longer
           than that unit, and those seconds are then removed. A count of
           zero is left out. Less than 60 seconds left, with no minute
           counted, is "0 minutes". Exactly 60 seconds left is not a
           minute, so 60 seconds alone is "up ". */
        static const double unit[] = {
            60.0 * 60 * 24 * 365 * 10,
            60.0 * 60 * 24 * 365,
            60.0 * 60 * 24 * 7,
            60.0 * 60 * 24,
            60.0 * 60,
            60.0
        };
        static const char *one[] = {
            "decade", "year", "week", "day", "hour", "minute"
        };
        static const char *many[] = {
            "decades", "years", "weeks", "days", "hours", "minutes"
        };
        double left = up_secs;
        long count[6];
        int i, any = 0;

        for (i = 0; i < 6; i++) {
            count[i] = 0;
            if (left > unit[i]) {
                count[i] = (long) (left / unit[i]);
                left -= (double) count[i] * unit[i];
            }
        }
        fputs ("up ", stdout);
        for (i = 0; i < 6; i++) {
            int show = count[i] > 0 || (i == 5 && left < 60.0);
            if (!show)
                continue;
            printf ("%s%ld %s", any ? ", " : "", count[i],
                    count[i] == 1 ? one[i] : many[i]);
            any = 1;
        }
        putchar ('\n');
        return EXECUTION_SUCCESS;
    }

    /* Default uptime(1) format. */
    time_t now = time (NULL);
    struct tm tm;
    localtime_r (&now, &tm);
    char timebuf[16];
    strftime (timebuf, sizeof timebuf, "%H:%M:%S", &tm);

    int users = bu_count_users ();
    double load[3] = { 0, 0, 0 };
    bu_read_loadavg (load);

    printf (" %s up ", timebuf);
    if (days > 0)
        printf ("%ld day%s, ", days, days == 1 ? "" : "s");
    if (hh > 0)
        printf ("%2ld:%02ld", hh, mm);
    else
        printf ("%ld min", mm);
    printf (", %2d user%s,  load average: %.2f, %.2f, %.2f\n",
            users, users == 1 ? "" : "s", load[0], load[1], load[2]);
    return EXECUTION_SUCCESS;
}

char *uptime_doc[] = {
    "Show system uptime + load (reads /proc/uptime + /proc/loadavg).",
    "",
    "    uptime [-p] [-s] [-h|--help|-V|--version]",
    "",
    "    -p   pretty: \"up X hours, Y minutes\"",
    "    -s   since: print boot timestamp (YYYY-MM-DD HH:MM:SS)",
    "    -h   show this help",
    "    -V   show version",
    "",
    "Default mirrors classic uptime(1) format with current time, days/HH:MM",
    "uptime, user count (from /var/run/utmp), and 1/5/15-min load avgs.",
    (char *)NULL
};

struct builtin uptime_struct = {
    "uptime",
    uptime_builtin,
    BUILTIN_ENABLED,
    uptime_doc,
    "uptime [-p] [-s] [-h|--help|-V|--version]",
    0
};
