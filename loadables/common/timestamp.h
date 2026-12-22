/* SPDX-License-Identifier: MIT */
/* timestamp.h: points in time as options of the util-linux commands take
   them (dmesg --since, rtcwake --date): "2026-01-31 10:00:00", "10:00",
   "today", "+1h 30min", "5 minutes ago", "@SECONDS". Written for bash-os
   from the manual pages and observed behaviour. */
#ifndef BASHOS_TIMESTAMP_H
#define BASHOS_TIMESTAMP_H

#include <ctype.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* "1h 30min" in microseconds, or -1. */
static long long
ts_parse_span (const char *s)
{
    static const struct { const char *name; double seconds; } units[] = {
        { "usec", 1e-6 }, { "us", 1e-6 }, { "msec", 1e-3 }, { "ms", 1e-3 },
        { "seconds", 1 }, { "second", 1 }, { "sec", 1 }, { "s", 1 },
        { "minutes", 60 }, { "minute", 60 }, { "min", 60 },
        { "months", 2629800 }, { "month", 2629800 }, { "m", 60 },
        { "hours", 3600 }, { "hour", 3600 }, { "hr", 3600 }, { "h", 3600 },
        { "days", 86400 }, { "day", 86400 }, { "d", 86400 },
        { "weeks", 604800 }, { "week", 604800 }, { "w", 604800 },
        { "years", 31557600 }, { "year", 31557600 }, { "y", 31557600 },
    };
    double total = 0;
    int parts = 0;

    for (;; parts++) {
        char *end;
        size_t i, len;
        double v;

        s += strspn (s, " \t");
        if (!*s) break;
        if (!isdigit ((unsigned char) *s)) return -1;
        v = strtod (s, &end);
        s = end + strspn (end, " \t");
        len = strspn (s, "abcdefghijklmnopqrstuvwxyz");
        for (i = 0; i < sizeof units / sizeof *units; i++)
            if (strlen (units[i].name) == len && !strncmp (s, units[i].name, len))
                break;
        if (i == sizeof units / sizeof *units) return -1;
        total += v * units[i].seconds;
        s += len;
    }
    return parts && total < 1e12 ? (long long) (total * 1e6) : -1;
}

/* A point in time in microseconds since the epoch. -1: S is none. */
static int
ts_parse (const char *s, long long *out)
{
    static const char *const days[] = { "sunday", "monday", "tuesday", "wednesday",
                                        "thursday", "friday", "saturday" };
    static const char *const layouts[] = {
        "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M",
        "%y-%m-%d %H:%M", "%Y-%m-%d", "%y-%m-%d", "%H:%M:%S", "%H:%M", "%Y%m%d%H%M%S", NULL };
    struct timespec now;
    long long span, usec = 0;
    size_t len = strlen (s);
    struct tm today, tm;
    time_t t;

    clock_gettime (CLOCK_REALTIME, &now);
    *out = (long long) now.tv_sec * 1000000 + now.tv_nsec / 1000;
    if (!strcmp (s, "now")) return 0;
    localtime_r (&now.tv_sec, &today);
    today.tm_isdst = -1;
    if (!strcmp (s, "today") || !strcmp (s, "yesterday") || !strcmp (s, "tomorrow")) {
        today.tm_hour = today.tm_min = today.tm_sec = 0;
        today.tm_mday += *s == 'y' ? -1 : s[2] == 'm' ? 1 : 0;
        *out = (long long) mktime (&today) * 1000000;
        return 0;
    }
    if (*s == '@') {
        char *end;
        double v = strtod (s + 1, &end);
        if (end == s + 1 || *end || fabs (v) > 1e12) return -1;
        *out = (long long) (v * 1e6);
        return 0;
    }
    if (*s == '+' || *s == '-') {
        if ((span = ts_parse_span (s + 1)) < 0) return -1;
        *out += *s == '+' ? span : -span;
        return 0;
    }
    if (len > 4 && !strcmp (s + len - 4, " ago")) {
        char *copy = strndup (s, len - 4);
        span = copy ? ts_parse_span (copy) : -1;
        free (copy);
        *out -= span;
        return span < 0 ? -1 : 0;
    }
    int weekday = -1;
    for (int i = 0; i < 7; i++) {
        size_t n = strcspn (s, " ");
        if (s[n] && (n == 3 || n == strlen (days[i])) && !strncasecmp (s, days[i], n)) {
            weekday = i;
            s += n + 1;
            break;
        }
    }
    for (int i = 0; layouts[i]; i++) {
        tm = today;
        tm.tm_sec = 0;
        if (!strstr (layouts[i], "%H")) tm.tm_hour = tm.tm_min = 0;
        if (!strcmp (layouts[i], "%Y%m%d%H%M%S") && len != 14) continue;
        const char *end = strptime (s, layouts[i], &tm);
        if (!end) continue;
        if ((*end == '.' || *end == ',') && strstr (layouts[i], "%S") && isdigit ((unsigned char) end[1])) {
            int scale = 100000;
            for (end++; isdigit ((unsigned char) *end); end++, scale /= 10)
                usec += (*end - '0') * scale;
        }
        if (*end) { usec = 0; continue; }
        tm.tm_isdst = -1;
        t = mktime (&tm);
        if (weekday >= 0 && tm.tm_wday != weekday) return -1;
        *out = (long long) t * 1000000 + usec;
        return 0;
    }
    return -1;
}

#endif
