/* SPDX-License-Identifier: MIT */
/* ts without one of its verbs: put the time before every line of the input.
   Written for bash-os from ts(1) and the observed behaviour of moreutils 0.69. */
#ifndef BASHOS_TS_LINES_H
#define BASHOS_TS_LINES_H

#include "moreutils.h"
#include "gnu-longopt.h"
#include <ctype.h>
#include <time.h>

static struct { const char *format; int since_start, since_last, steady; double start, last, wall; } tl;

static double
tl_clock (clockid_t clock)
{
    struct timespec now;
    clock_gettime (clock, &now);
    return now.tv_sec + now.tv_nsec / 1e9;
}

/* Write TIME as FORMAT has it. "%.S", "%.s" and "%.T" have microseconds. */
static void
tl_stamp (const char *format, double time, int utc)
{
    static char text[1 << 12], shown[1 << 12];
    static time_t at = -1;
    static const char *last;
    static int fine;
    time_t whole = (time_t) time - (time < (time_t) time);
    if (fine || whole != at || format != last) {
        size_t n = 0;
        fine = 0;
        for (const char *c = format; *c && n < sizeof text - 24; c++) {
            if (*c != '%') text[n++] = *c;
            else if (c[1] == '.' && c[2] && strchr ("SsT", c[2])) {
                n += sprintf (text + n, "%%%c.%06d", c[2], (int) ((time - whole) * 1e6));
                c += 2, fine = 1;
            } else {
                text[n++] = *c;
                if (c[1]) text[n++] = *++c;
            }
        }
        text[n] = 0;
        struct tm tm;
        if (utc) gmtime_r (&whole, &tm);
        else localtime_r (&whole, &tm);
        /* A 0 may also stand for an empty text. */
        if (!strftime (shown, sizeof shown, text, &tm)) *shown = 0;
        at = whole, last = format;
    }
    fputs (shown, stdout);
}

/* N digits at S, as a number; -1 when they are not there. */
static int
tl_digits (const char *s, const char *end, int n)
{
    int value = 0;
    if (end - s < n) return -1;
    for (; n; n--, s++) {
        if (!isdigit ((unsigned char) *s)) return -1;
        value = value * 10 + *s - '0';
    }
    return value;
}

static int
tl_name (const char *s, const char *end, const char *names)
{
    if (end - s < 3) return -1;
    for (int i = 0; names[i * 3]; i++)
        if (!strncasecmp (s, names + i * 3, 3)) return i;
    return -1;
}

static const char tl_months[] = "JanFebMarAprMayJunJulAugSepOctNovDec", tl_days[] = "SunMonTueWedThuFriSat";

/* A day of one or two digits after the blanks at *S. */
static int
tl_day (const char **s, const char *end)
{
    const char *c = *s;
    int day;
    while (c < end && isspace ((unsigned char) *c)) c++;
    if ((day = tl_digits (c, end, 2)) >= 0) c += 2;
    else if ((day = tl_digits (c, end, 1)) >= 0) c++;
    else return -1;
    *s = c;
    return day;
}

/* HH:MM, with the seconds when they are there; 0 when it is no time. */
static int
tl_time (const char **s, const char *end, struct tm *tm, int seconds)
{
    const char *c = *s;
    if ((tm->tm_hour = tl_digits (c, end, 2)) < 0 || c + 2 >= end || c[2] != ':' || (tm->tm_min = tl_digits (c + 3, end, 2)) < 0) return 0;
    c += 5;
    tm->tm_sec = 0;
    int n = c < end && *c == ':' ? tl_digits (c + 1, end, 2) : -1;
    if (n >= 0) tm->tm_sec = n, c += 3;
    else if (seconds) return 0;
    *s = c;
    return 1;
}

/* " +0100", " GMT", or with COLON "+01:00" and "Z"; the seconds are in *ZONE. */
static int
tl_zone (const char **s, const char *end, int colon, long *zone)
{
    const char *c = *s;
    if (!colon)
        while (c < end && *c == ' ') c++;
    if (colon ? c < end && *c == 'Z' : c > *s && end - c >= 3 && (!strncmp (c, "GMT", 3) || !strncmp (c, "UTC", 3))) {
        *s = c + (colon ? 1 : 3), *zone = 0;
        return 1;
    }
    if (c >= end || (*c != '+' && *c != '-') || (!colon && c == *s)) return 0;
    int hours = tl_digits (c + 1, end, 2), minutes;
    const char *next = c + 3;
    if (hours < 0) return 0;
    if (colon && next < end && *next == ':') next++;
    if ((minutes = tl_digits (next, end, 2)) >= 0) next += 2;
    else if (!colon) return 0;
    else minutes = 0, next = c + 3;
    *zone = (hours * 60 + minutes) * 60L * (*c == '-' ? -1 : 1);
    *s = next;
    return 1;
}

/* A date and time at S: the end of it, and what it is in *TIME. The kinds are
   2026-12-25T19:10:20.5Z, 25 Dec 26 19:10:20, 25/Dec/2026:19:10:20 +0000,
   Fri, 25 Dec 2026 19:10:20 +0000, Fri Dec 25 19:10, Dec 25 19:10:20. */
static const char *
tl_date (const char *s, const char *end, double *time_at)
{
    struct tm tm = { .tm_isdst = -1 };
    const char *c = s;
    long zone = 0;
    int zoned = 0, year = -1, n;
    double part = 0;
    time_t now = (time_t) tl.wall;
    if ((year = tl_digits (c, end, 4)) >= 0) {
        if (end - c < 19 || c[4] != '-' || c[7] != '-' || c[10] != 'T') return NULL;
        tm.tm_mon = tl_digits (c + 5, end, 2) - 1, tm.tm_mday = tl_digits (c + 8, end, 2);
        c += 11;
        if (!tl_time (&c, end, &tm, 1)) return NULL;
        int fraction = c + 1 < end && *c == '.' && isdigit ((unsigned char) c[1]);
        if (fraction) {
            double unit = 0.1;
            for (c++; c < end && isdigit ((unsigned char) *c); c++, unit /= 10) part += (*c - '0') * unit;
        }
        /* As in Debian, a time without either is left as it is. */
        int letter = c < end && *c == 'Z';
        zoned = tl_zone (&c, end, 1, &zone);
        if (!fraction && (!zoned || letter)) return NULL;
    } else {
        int weekday = tl_name (c, end, tl_days) >= 0 && end - c > 4;
        if (weekday) {
            c += 3;
            if (*c == ',') c++;
            if (*c != ' ') return NULL;
            while (c < end && *c == ' ') c++;
        }
        if ((tm.tm_mon = tl_name (c, end, tl_months)) >= 0) {
            c += 3;
            const char *gap = c;
            if ((tm.tm_mday = tl_day (&c, end)) < 0 || gap >= end || !isspace ((unsigned char) *gap)) return NULL;
            gap = c;
            while (c < end && isspace ((unsigned char) *c)) c++;
            if (c == gap || !tl_time (&c, end, &tm, !weekday)) return NULL;
            if (weekday) {
                /* What date(1) shows has the zone and the year after it. */
                const char *more = c;
                if (tl_zone (&more, end, 0, &zone)) zoned = 1;
                if (more < end && *more == ' ' && (n = tl_digits (more + 1, end, 4)) >= 0) year = n, c = more + 5;
                else zoned = 0;
            }
        } else {
            if ((tm.tm_mday = tl_day (&c, end)) < 0 || c >= end) return NULL;
            char gap = *c++;
            if ((!isspace ((unsigned char) gap) && gap != '/' && gap != '-') || (tm.tm_mon = tl_name (c, end, tl_months)) < 0) return NULL;
            c += 3;
            if (gap == '/' && c < end && *c == '/') {
                if ((n = tl_digits (c + 1, end, 4)) >= 0) c += 5;
                else if ((n = tl_digits (c + 1, end, 2)) >= 0) c += 3;
                else return NULL;
                year = n;
            }
            if (c >= end || (!isspace ((unsigned char) *c) && *c != ':')) return NULL;
            const char *next = ++c;
            if (!tl_time (&next, end, &tm, 0)) {
                if ((n = tl_digits (c, end, 4)) >= 0) c += 4;
                else if ((n = tl_digits (c, end, 2)) >= 0) c += 2;
                else return NULL;
                if (c >= end || !isspace ((unsigned char) *c)) return NULL;
                c++;
                year = n;
                if (!tl_time (&c, end, &tm, 1)) return NULL;
            } else c = next;
            zoned = tl_zone (&c, end, 0, &zone);
        }
    }
    if (c < end && (isalnum ((unsigned char) *c) || *c == '_')) return NULL;
    if (tm.tm_mon < 0 || tm.tm_mon > 11 || tm.tm_mday < 1 || tm.tm_mday > 31 || tm.tm_hour > 23 || tm.tm_min > 59 || tm.tm_sec > 60) return NULL;
    if (year < 0) {
        /* The last one: December, read in January, is of the year before. */
        struct tm today;
        localtime_r (&now, &today);
        year = today.tm_year + 1900 - (tm.tm_mon > today.tm_mon);
    } else if (year < 100) year += year < 69 ? 2000 : 1900;
    tm.tm_year = year - 1900;
    *time_at = (zoned ? timegm (&tm) - zone : mktime (&tm)) + part;
    return c;
}

/* How long ago that was, in the two largest units. */
static void
tl_ago (double seconds)
{
    static const int sizes[] = { 0, 365, 24, 60, 60 };
    long long left = (long long) (seconds < 0 ? -seconds : seconds), n[5];
    n[4] = left % 60, left /= 60;
    n[3] = left % 60, left /= 60;
    n[2] = left % 24, left /= 24;
    n[1] = left % 365, n[0] = left / 365;
    for (;;) {
        int used = 0, last = 0;
        for (int i = 0; i < 5; i++)
            if (n[i]) used++, last = i;
        if (!used) {
            fputs ("right now", stdout);
            return;
        }
        if (used <= 2) break;
        /* Round the smallest one, and carry. */
        if (n[last] * 2 >= sizes[last]) n[last - 1]++;
        n[last] = 0;
        for (int i = 4; i; i--)
            if (n[i] >= sizes[i]) n[i] -= sizes[i], n[i - 1]++;
    }
    for (int i = 0; i < 5; i++)
        if (n[i]) printf ("%lld%c", n[i], "ydhms"[i]);
    fputs (seconds < 0 ? " from now" : " ago", stdout);
}

/* The line, with every date in it made relative or put in the format. */
static void
tl_relative (const char *line, const char *end)
{
    tl.wall = tl_clock (CLOCK_REALTIME);
    for (const char *c = line; c < end;) {
        double when;
        const char *stop = isalnum ((unsigned char) *c) ? tl_date (c, end, &when) : NULL;
        if (stop) {
            if (tl.format) tl_stamp (tl.format, when, 0);
            else tl_ago ((double) (long long) tl.wall - (long long) when);
            c = stop;
        } else {
            /* To the next word. */
            const char *next = c + 1;
            if (isalnum ((unsigned char) *c) || *c == '_')
                while (next < end && (isalnum ((unsigned char) *next) || *next == '_')) next++;
            fwrite (c, 1, next - c, stdout);
            c = next;
        }
    }
}

static void
tl_line (const char *line, const char *end, double now, int relative)
{
    if (relative) {
        tl_relative (line, end);
        return;
    }
    if (tl.since_start || tl.since_last) {
        tl_stamp (tl.format, now - (tl.since_last ? tl.last : tl.start), 1);
        tl.last = now;
    } else tl_stamp (tl.format, tl.steady ? tl.wall + now - tl.start : now, 0);
    putchar (' ');
    fwrite (line, 1, end - line, stdout);
}

static void
tl_file (int fd, int relative)
{
    struct mu_text text = { 0 };
    clockid_t clock = tl.steady ? CLOCK_MONOTONIC : CLOCK_REALTIME;
    for (;;) {
        if (text.room - text.size < 1 << 15) text.at = xrealloc (text.at, text.room = text.room * 2 + (1 << 16));
        ssize_t n = mu_read (fd, text.at + text.size, text.room - text.size);
        if (n <= 0) break;
        double now = tl_clock (clock);
        char *from = text.at, *look = text.at + text.size, *end = look + n, *stop;
        for (; (stop = memchr (look, '\n', end - look)); from = look = stop + 1) tl_line (from, stop + 1, now, relative);
        text.size = end - from;
        memmove (text.at, from, text.size);
        fflush (stdout);
        if (ferror (stdout)) break;
    }
    if (text.size) tl_line (text.at, text.at + text.size, tl_clock (clock), relative);
    free (text.at);
}

static void
tl_main (int argc __attribute__ ((unused)), char **argv __attribute__ ((unused)))
{
    static const struct bos_longopt longs[] = {
        { "r", BOS_NO_ARG, 'r' }, { "i", BOS_NO_ARG, 'i' }, { "s", BOS_NO_ARG, 's' }, { "m", BOS_NO_ARG, 'm' }, { NULL, 0, 0 }
    };
    int relative = 0;
    bos_getopt g;
    bos_getopt_init (&g, "ts", "", longs, mu_list);
    g.long_only = g.silent = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;)
        switch (c) {
        case 'r': relative = 1; break;
        case 'i': tl.since_last = 1; break;
        case 's': tl.since_start = 1; break;
        case 'm': tl.steady = 1; break;
        default: mu_die (255, "Unknown option: %s\nusage: ts [-r] [-i | -s] [-m] [format]", g.word + strspn (g.word, "-"));
        }
    tl.format = g.noperands ? g.operands[0] : relative ? NULL : tl.since_last || tl.since_start ? "%H:%M:%S" : "%b %d %H:%M:%S";
    tl.wall = tl_clock (CLOCK_REALTIME);
    tl.start = tl.last = tl_clock (tl.steady ? CLOCK_MONOTONIC : CLOCK_REALTIME);
    if (g.noperands < 2) tl_file (STDIN_FILENO, relative);
    for (int i = 1; i < g.noperands; i++) {
        int fd = strcmp (g.operands[i], "-") ? open (g.operands[i], O_RDONLY | O_CLOEXEC) : dup (STDIN_FILENO);
        if (fd < 0) {
            fflush (stdout);
            fprintf (stderr, "ts: %s: %s\n", g.operands[i], strerror (errno));
            continue;
        }
        tl_file (fd, relative);
        close (fd);
    }
}

static int
tl_run (WORD_LIST *list)
{
    return mu_start (list, tl_main);
}
#endif
