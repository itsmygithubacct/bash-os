/* SPDX-License-Identifier: MIT */
/* GNU-style date strings for date -d/-s/-f, touch -d and find -newermt:
   ISO 8601, @SECONDS, RFC 5322, calendar dates with month names or
   MM/DD/YYYY, times of day with fractional seconds, am/pm and zones (with
   an offset: "UTC+3", "UTC-0500", "EST+1"), the GNU relative items and a
   leading TZ="ZONE", applied to a base time (now, or touch -r's REF). */
#ifndef BASHOS_DATE_PARSE_H
#define BASHOS_DATE_PARSE_H

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include "runtime.h"

/* The words and numbers of a date, also for date-debug.h. */
BOS_SHARED const char *bd_skip_space (const char *p);
BOS_SHARED int bd_is_alpha (char c);
BOS_SHARED size_t bd_read_word (const char **pp, char *word, size_t size);
BOS_SHARED int bd_read_num (const char **pp, long long *value, int *digits);
BOS_SHARED int bd_month_word (const char *word);
BOS_SHARED int bd_weekday_word (const char *word);
BOS_SHARED int bd_ordinal_word (const char *w, long *n);
BOS_SHARED int bd_zone_word (const char *word, long *seconds);

BOS_SHARED int bd_convert_tm (struct tm *t, int utc, time_t *out);
BOS_SHARED int bd_parse_d (const char *s, const struct timespec *now, time_t *out, long *nsec, int utc);
BOS_SHARED int bd_parse_date_in_zone (const char *zone, const char *rest, const struct timespec *now, time_t *out, long *nsec);
BOS_SHARED int bd_parse_date (const char *s, const struct timespec *now, time_t *out, long *nsec, int utc);
/* The same without comments in parentheses. */
BOS_SHARED int bd_parse_date_nc (const char *s, const struct timespec *now, time_t *out, long *nsec, int utc);

#ifdef BOS_BODIES
#include "civil-time.h"

static int
bd_parse_tz_offset (const char *s, long *offset)
{
    int sign, hh, mm;

    if (s[0] != '+' && s[0] != '-')
        return -1;
    sign = s[0] == '+' ? 1 : -1;

    if (s[1] < '0' || s[1] > '9' || s[2] < '0' || s[2] > '9')
        return -1;

    hh = (s[1] - '0') * 10 + (s[2] - '0');
    if (s[3] == ':') {
        if (s[4] < '0' || s[4] > '9' || s[5] < '0' || s[5] > '9' || s[6] != '\0')
            return -1;
        mm = (s[4] - '0') * 10 + (s[5] - '0');
    } else {
        if (s[3] < '0' || s[3] > '9' || s[4] < '0' || s[4] > '9' || s[5] != '\0')
            return -1;
        mm = (s[3] - '0') * 10 + (s[4] - '0');
    }

    if (hh * 60 + mm > 24 * 60)
        return -1;
    *offset = sign * (long) (hh * 3600 + mm * 60);
    return 0;
}

static int
bd_ci3_eq (const char *s, const char *lit)
{
    for (int i = 0; i < 3; i++) {
        char a = s[i];
        char b = lit[i];
        if (a >= 'A' && a <= 'Z')
            a = (char) (a + 32);
        if (b >= 'A' && b <= 'Z')
            b = (char) (b + 32);
        if (a != b)
            return 0;
    }
    return 1;
}

BOS_SHARED const char *
bd_skip_space (const char *p)
{
    while (*p == ' ' || *p == '\t')
        p++;
    return p;
}

static int
bd_parse_uint_width (const char **pp, int min_digits, int max_digits, int *out)
{
    const char *p = *pp;
    int n = 0;
    int v = 0;
    while (n < max_digits && *p >= '0' && *p <= '9') {
        v = v * 10 + (*p - '0');
        p++;
        n++;
    }
    if (n < min_digits)
        return -1;
    *pp = p;
    *out = v;
    return 0;
}

static int
bd_month_index (const char *p)
{
    static const char *months[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    for (int i = 0; i < 12; i++)
        if (bd_ci3_eq (p, months[i]))
            return i;
    return -1;
}

static int
bd_weekday_index (const char *p)
{
    static const char *days[] = {
        "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"
    };
    for (int i = 0; i < 7; i++)
        if (bd_ci3_eq (p, days[i]))
            return i;
    return -1;
}

BOS_SHARED int
bd_convert_tm (struct tm *t, int utc, time_t *out)
{
    int year = t->tm_year;
    int mon = t->tm_mon;
    int mday = t->tm_mday;
    int hour = t->tm_hour;
    int min = t->tm_min;
    int sec = t->tm_sec;
    time_t tt = utc ? timegm (t) : mktime (t);
    if (tt == (time_t) -1) {
        /* Bash's fallback mktime can reject a DST gap without setting
           errno or updating *t. Check the wall time of epoch second -1. */
        if (!(utc ? gmtime_r (&tt, t) : localtime_r (&tt, t)))
            return -1;
    }
    if (t->tm_year != year || t->tm_mon != mon ||
        t->tm_mday != mday || t->tm_hour != hour ||
        t->tm_min != min || t->tm_sec != sec)
        return -1;
    *out = tt;
    return 0;
}

static int
bd_parse_rfc_lenient (const char *s, time_t *out)
{
    const char *p = s;
    struct tm t;
    int day, month, year, hour, minute, second;
    long offset = 0;

    if (bd_weekday_index (p) >= 0) {
        p += 3;
        if (*p == ',')
            p++;
        if (*p != ' ' && *p != '\t')
            return -1;
        p = bd_skip_space (p);
    }

    if (bd_parse_uint_width (&p, 1, 2, &day) < 0)
        return -1;
    if (*p != ' ' && *p != '\t')
        return -1;
    p = bd_skip_space (p);

    month = bd_month_index (p);
    if (month < 0)
        return -1;
    p += 3;
    if (*p != ' ' && *p != '\t')
        return -1;
    p = bd_skip_space (p);

    if (bd_parse_uint_width (&p, 4, 4, &year) < 0)
        return -1;
    if (*p != ' ' && *p != '\t')
        return -1;
    p = bd_skip_space (p);

    if (bd_parse_uint_width (&p, 2, 2, &hour) < 0 || *p++ != ':' ||
        bd_parse_uint_width (&p, 2, 2, &minute) < 0 || *p++ != ':' ||
        bd_parse_uint_width (&p, 2, 2, &second) < 0)
        return -1;
    if (*p != ' ' && *p != '\t')
        return -1;
    p = bd_skip_space (p);

    if (!strcmp (p, "UTC") || !strcmp (p, "utc") ||
        !strcmp (p, "GMT") || !strcmp (p, "gmt")) {
        offset = 0;
    } else if (bd_parse_tz_offset (p, &offset) == 0) {
        ;
    } else {
        return -1;
    }

    memset (&t, 0, sizeof t);
    t.tm_year = year - 1900;
    t.tm_mon = month;
    t.tm_mday = day;
    t.tm_hour = hour;
    t.tm_min = minute;
    t.tm_sec = second;
    t.tm_isdst = -1;
    if (bd_convert_tm (&t, 1, out) < 0)
        return -1;
    *out -= (time_t) offset;
    return 0;
}

/* GNU's ordinal multipliers for a relative item: "last" -1, "this" 0,
   "next" and "first" 1, "third" 3 ... "twelfth" 12. "second" is not
   one: it is the time unit. Sets *N and returns 1 for such a word in
   lower case, else returns 0. */
BOS_SHARED int
bd_ordinal_word (const char *w, long *n)
{
    static const char *const names[] = {
        "last", "this", "next", "first", "third", "fourth", "fifth", "sixth",
        "seventh", "eighth", "ninth", "tenth", "eleventh", "twelfth", NULL
    };
    static const long values[] = { -1, 0, 1, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    for (int i = 0; names[i]; i++)
        if (!strcmp (w, names[i])) { *n = values[i]; return 1; }
    return 0;
}

/* HH:MM[:SS[.frac]] starting at the colon. P points at that colon.
   Returns 0 and advances *pp, or -1. */
static int
bd_read_hms (const char **pp, int hour, int *hh, int *mm, int *ss, long *frac)
{
    const char *p = *pp;
    int m = 0, md = 0, s = 0, sd = 0;
    long nsec = 0;

    if (hour < 0 || hour > 23 || *p != ':')
        return -1;
    p++;
    while (*p >= '0' && *p <= '9') {
        if (md >= 2)
            return -1;
        m = m * 10 + (*p++ - '0');
        md++;
    }
    if (!md || m > 59)
        return -1;
    if (*p == ':') {
        p++;
        while (*p >= '0' && *p <= '9') {
            if (sd >= 2)
                return -1;
            s = s * 10 + (*p++ - '0');
            sd++;
        }
        if (!sd || s > 59)
            return -1;
        if (*p == '.') {
            long scale = 100000000L;
            p++;
            if (*p < '0' || *p > '9')
                return -1;
            while (*p >= '0' && *p <= '9') {
                if (scale) {
                    nsec += (long) (*p - '0') * scale;
                    scale /= 10;
                }
                p++;
            }
        }
    }
    *pp = p;
    *hh = hour;
    *mm = m;
    *ss = s;
    *frac = nsec;
    return 0;
}

/* "-1.25": a signed decimal is a count of seconds, never a zone. */
static int
bd_signed_decimal (const char *p)
{
    if (*p != '+' && *p != '-')
        return 0;
    p = bd_skip_space (p + 1);
    size_t n = strspn (p, "0123456789");
    p += n;
    return n && (*p == '.' || *p == ',') && p[1] >= '0' && p[1] <= '9';
}

/* GNU relative items: "yesterday", "tomorrow", "today", "now",
   "[+-]N UNIT[s] [ago]" (N may have a fraction when UNIT is seconds),
   "ORDINAL UNIT" (next, last, this, first,
   third ... twelfth), and a day of the week with an optional ordinal.
   They apply, in GNU's order, to the current time or to an absolute
   date written before them: day of week first, then years, months and
   days on the calendar, then hours, minutes and seconds as elapsed
   time.  A day of week without a date resets the time of day to
   midnight, as GNU does.  A clock time after those items
   ("2026-12-10 +1 day 12:00:00") sets that time.  A signed number
   after a clock is a zone and is left to the caller.  Returns 0 and
   sets *out/*nsec, or -1 when any word is not a relative item. */
static int
bd_parse_relative (const char *s, time_t base, long base_nsec, int utc,
                   int dated, time_t *out, long *nsec)
{
    static const struct { const char *name; int field; long mult; } units[] = {
        { "year", 0, 1 }, { "month", 1, 1 }, { "fortnight", 2, 14 },
        { "week", 2, 7 }, { "day", 2, 1 }, { "hour", 3, 3600 },
        { "minute", 3, 60 }, { "min", 3, 60 }, { "second", 3, 1 },
        { "sec", 3, 1 }
    };
    static const char *days[] = {
        "sunday", "monday", "tuesday", "wednesday", "thursday", "friday",
        "saturday"
    };
    long long rel[4] = { 0, 0, 0, 0 };   /* years, months, days, seconds */
    int day_number = -1, seen = 0;
    long long day_ordinal = 0;
    int last_field = -1;
    long long last_amount = 0;
    long long rel_nsec = 0, last_nsec = 0;
    int have_clock = 0, clock_h = 0, clock_m = 0, clock_s = 0;
    long clock_nsec = 0;
    const char *p = s;

    for (;;) {
        char word[16];
        size_t n = 0;
        long long amount = 1;
        int have_amount = 0, sign = 0, decimal = 0;
        long fraction = 0;

        p = bd_skip_space (p);
        if (!*p) break;
        if (*p == '+' || *p == '-' || (*p >= '0' && *p <= '9')) {
            int neg = *p == '-';
            sign = *p == '+' || *p == '-';
            if (*p == '+' || *p == '-') p = bd_skip_space (p + 1);
            if (*p < '0' || *p > '9') return -1;
            amount = 0;
            while (*p >= '0' && *p <= '9') {
                if (amount > 1000000000000LL) return -1;
                amount = amount * 10 + (*p++ - '0');
            }
            if (neg) amount = -amount;
            have_amount = 1;
            /* "DATE +1 day 12:00:00": the clock is part of the relative
               suffix. "12:00 +1 day" is a zone, and a relative phrase with
               no absolute date keeps the old item parse, so both return -1. */
            if (*p == ':') {
                const char *q;
                if (!dated || sign || have_clock || amount > 23)
                    return -1;
                if (bd_read_hms (&p, (int) amount, &clock_h, &clock_m, &clock_s, &clock_nsec) < 0)
                    return -1;
                q = bd_skip_space (p);
                if ((*q == '+' || *q == '-') && !bd_signed_decimal (q) &&
                    (q[1] == ' ' || q[1] == '\t' || (q[1] >= '0' && q[1] <= '9')))
                    return -1;
                have_clock = 1;
                seen = 1;
                continue;
            }
            /* "1.5 seconds". Like GNU, digits past the ninth round toward
               minus infinity. */
            if ((*p == '.' || *p == ',') && p[1] >= '0' && p[1] <= '9') {
                int digits = 0, excess = 0;
                decimal = 1;
                for (p++; *p >= '0' && *p <= '9'; p++) {
                    if (digits < 9) {
                        fraction = fraction * 10 + (*p - '0');
                        digits++;
                    } else if (*p != '0')
                        excess = 1;
                }
                while (digits++ < 9) fraction *= 10;
                if (neg) fraction = -(fraction + excess);
            }
            p = bd_skip_space (p);
        }
        while ((*p | 0x20) >= 'a' && (*p | 0x20) <= 'z') {
            if (n + 1 >= sizeof word) return -1;
            word[n++] = (char) (*p++ | 0x20);
        }
        word[n] = '\0';
        if (!n) return -1;

        if (!have_amount) {
            if (!strcmp (word, "now") || !strcmp (word, "today")) { seen = 1; continue; }
            if (!strcmp (word, "yesterday")) { rel[2] -= 1; seen = 1; continue; }
            if (!strcmp (word, "tomorrow")) { rel[2] += 1; seen = 1; continue; }
            if (!strcmp (word, "ago") || !strcmp (word, "hence")) {
                if (last_field < 0) return -1;
                if (!strcmp (word, "ago")) {
                    rel[last_field] -= 2 * last_amount;
                    rel_nsec -= 2 * last_nsec;
                }
                last_field = -1;
                continue;
            }
            long ord;
            if (bd_ordinal_word (word, &ord)) {
                amount = ord;
                have_amount = 2;
                p = bd_skip_space (p);
                n = 0;
                while ((*p | 0x20) >= 'a' && (*p | 0x20) <= 'z') {
                    if (n + 1 >= sizeof word) return -1;
                    word[n++] = (char) (*p++ | 0x20);
                }
                word[n] = '\0';
                if (!n) return -1;
            }
        }

        /* Day of the week: the full name, its first three letters, or
           GNU's "tues", "wednes", "thur" and "thurs". */
        int wd = -1;
        for (int i = 0; i < 7 && wd < 0; i++)
            if (!strcmp (word, days[i]) || (n == 3 && !strncmp (word, days[i], 3)))
                wd = i;
        if (!strcmp (word, "tues")) wd = 2;
        if (!strcmp (word, "wednes")) wd = 3;
        if (!strcmp (word, "thur") || !strcmp (word, "thurs")) wd = 4;
        if (wd >= 0) {
            /* An unsigned number is the day's ordinal, as a word is:
               "3 friday" is "third friday" (GNU's tUNUMBER tDAY). */
            if ((have_amount == 1 && sign) || decimal || day_number >= 0) return -1;
            day_number = wd;
            day_ordinal = have_amount ? amount : 0;
            seen = 1;
            if (*p == ',') p++;
            continue;
        }

        int u = -1;
        for (size_t i = 0; i < sizeof units / sizeof units[0]; i++) {
            size_t len = strlen (units[i].name);
            if (!strcmp (word, units[i].name) ||
                (n == len + 1 && !strncmp (word, units[i].name, len) && word[len] == 's')) {
                u = (int) i;
                break;
            }
        }
        if (u < 0) return -1;
        /* Only seconds take a fraction. */
        if (decimal && (units[u].field != 3 || units[u].mult != 1)) return -1;
        long long add = amount * units[u].mult;
        rel[units[u].field] += add;
        rel_nsec += fraction;
        last_field = units[u].field;
        last_amount = add;
        last_nsec = fraction;
        seen = 1;
    }
    if (!seen) return -1;

    struct tm tm;
    time_t t = base;
    if (!(utc ? gmtime_r (&t, &tm) : localtime_r (&t, &tm))) return -1;
    /* GNU ignores a day of the week when a calendar date is also given
       (DATED 1). After a time of day alone (DATED 2) it moves the day and
       keeps that time ("9am next monday"). */
    if (day_number >= 0 && dated != 1) {
        /* The ordinal is at most 13 digits, so this fits a long long; the
           day of the month must still fit an int, or GNU's "invalid date"
           (r99-a1-001: "400000000 friday"). */
        long long mday = (long long) tm.tm_mday + (day_number - tm.tm_wday + 7) % 7
            + 7 * (day_ordinal - (0 < day_ordinal && tm.tm_wday != day_number));
        if (mday > INT_MAX || mday < INT_MIN) return -1;
        tm.tm_mday = (int) mday;
        if (!dated) {
            tm.tm_hour = tm.tm_min = tm.tm_sec = 0;
            base_nsec = 0;
        }
    }
    if (rel[0] > INT_MAX / 2 || rel[0] < -(INT_MAX / 2) ||
        rel[1] > INT_MAX / 2 || rel[1] < -(INT_MAX / 2) ||
        rel[2] > INT_MAX / 2 || rel[2] < -(INT_MAX / 2))
        return -1;
    if ((rel[0] > 0 ? tm.tm_year > INT_MAX - rel[0] : tm.tm_year < INT_MIN - rel[0]) ||
        (rel[2] > 0 ? tm.tm_mday > INT_MAX - rel[2] : tm.tm_mday < INT_MIN - rel[2]))
        return -1;
    tm.tm_year += (int) rel[0];
    tm.tm_mon += (int) rel[1];
    tm.tm_mday += (int) rel[2];
    /* The clock is applied after a weekday's midnight reset. */
    if (have_clock) {
        tm.tm_hour = clock_h;
        tm.tm_min = clock_m;
        tm.tm_sec = clock_s;
        base_nsec = clock_nsec;
    }
    /* For purely relative input GNU carries the reference clock's DST flag
       through the calendar adjustment. An explicit clock or weekday uses
       the rules at its destination. */
    if (dated || day_number >= 0 || have_clock) tm.tm_isdst = -1;
    /* A date followed by an explicit clock can reach this fallback after
       the absolute parser rejected a nonexistent time. Only calendar
       adjustments may normalize the wall clock through a DST gap. */
    if (dated == 1 && have_clock && !rel[0] && !rel[1] && !rel[2]) {
        if (bd_convert_tm (&tm, utc, &t) < 0)
            return -1;
    } else {
        /* A relative day can land in a spring-forward gap. glibc mktime
           moves that clock forward; bash's mktime returns -1 and leaves
           errno unset, which must not be printed as the epoch. */
        struct tm requested = tm;
        errno = 0;
        t = utc ? timegm (&tm) : mktime (&tm);
        if (t == (time_t) -1) {
            if (utc || bd_dst_gap_forward (&requested, &t) < 0)
                return -1;
        }
    }
    rel_nsec += base_nsec;
    rel[3] += rel_nsec / 1000000000;
    rel_nsec %= 1000000000;
    if (rel_nsec < 0) {
        rel_nsec += 1000000000;
        rel[3]--;
    }
    *out = t + (time_t) rel[3];
    *nsec = (long) rel_nsec;
    return 0;
}

/* An absolute date followed by relative items ("2024-01-31 +1 month").
   Like GNU, the shortest absolute prefix wins, so "2024-01-01 3 hours ago"
   is three hours before midnight; and a signed number right after a time
   of day is its zone ("12:00 -2 days" is 12:00 at UTC-2, then +1 day). */

/* A time-of-day word: "23:00", "10:00:30.5", "11pm", "11:30a.m." (G193). */
static int
bd_word_is_time (const char *w)
{
    size_t n = strspn (w, "0123456789");
    if (!n) return 0;
    const char *r = w + n;
    int colon = 0;
    while (*r == ':' || *r == '.' || *r == ',') {
        if (*r == ':') colon = 1;
        if (!(r[1] >= '0' && r[1] <= '9')) break;
        r++;
        r += strspn (r, "0123456789");
    }
    if (!*r) return colon;
    return !strcasecmp (r, "am") || !strcasecmp (r, "pm") ||
           !strcasecmp (r, "a.m.") || !strcasecmp (r, "p.m.");
}

/* A signed zone accepts loose minute widths and leading zeros. Without
   a colon, more than two digits denote hours followed by two minutes. */
static int
bd_signed_zone (const char **pp, long *offset)
{
    int sign = **pp == '-' ? -1 : 1, digits;
    const char *p = bd_skip_space (*pp + 1);
    long long h, m = 0;
    if (bd_read_num (&p, &h, &digits) < 0) return -1;
    if (*p == ':') {
        p++;
        if (bd_read_num (&p, &m, &digits) < 0) return -1;
    } else if (digits > 2) {
        m = h % 100;
        h /= 100;
    }
    if (h * 60 + m > 24 * 60) return -1;
    *offset = (long) (sign * (h * 60 + m) * 60);
    *pp = p;
    return 0;
}

/* Interpret a wall clock with no local offset, taking missing calendar
   fields from the same civil date as the original parse. */
static int
bd_parse_wall (const char *s, const struct timespec *now, time_t *out, long *nsec, int utc)
{
    struct timespec ref = *now;
    if (!utc) {
        struct tm local;
        if (!localtime_r (&now->tv_sec, &local)) return -1;
        ref.tv_sec = timegm (&local);
    }
    return bd_parse_d (s, &ref, out, nsec, 1);
}

static int bd_parse_items (const char *, const struct timespec *, time_t *, long *, int);

/* Does the absolute text S, which parses, already hold a time of day?
   bd_parse_items takes one at most, so it then refuses another. */
static int
bd_has_clock (const char *s, const struct timespec *now)
{
    size_t n = strlen (s);
    time_t t;
    long nsec;
    if (!strcmp (s, "now")) return 0;
    char *probe = malloc (n + sizeof " 0:00");
    if (!probe) return 1;
    memcpy (probe, s, n);
    memcpy (probe + n, " 0:00", sizeof " 0:00");
    int rc = bd_parse_items (probe, now, &t, &nsec, 1);
    free (probe);
    return rc != 0;
}

/* MIN_CUT is 0, or the length of an absolute part that must be read
   whole: bd_parse_reordered joins "ABSOLUTE RELATIVE", and a number at the
   end of ABSOLUTE that is now next to a moved day name is not that day's
   ordinal ("friday 3" is 03:00 on Friday, not "3 friday"). */
static int
bd_parse_with_relative_at (const char *s, const struct timespec *now,
                           time_t *out, long *nsec, int utc, size_t min_cut)
{
    if (!min_cut && bd_parse_relative (s, now->tv_sec, now->tv_nsec, utc, 0, out, nsec) == 0)
        return 0;
    size_t len = strlen (s);
    if (s[0] == '@') return -1;   /* GNU takes nothing after @SECONDS */
    char *copy = malloc (len + 1);
    if (!copy) return -1;
    for (size_t cut = min_cut ? min_cut : 1; cut < len; cut++) {
        if (s[cut] != ' ' && s[cut] != '\t') continue;
        if (s[cut - 1] == ' ' || s[cut - 1] == '\t') continue;
        memcpy (copy, s, cut);
        copy[cut] = '\0';
        time_t base;
        long base_nsec;
        if (bd_parse_d (copy, now, &base, &base_nsec, utc) != 0) continue;
        /* Does the prefix name a calendar date, or only a time of day?
           Parsed against a NOW three days later, a time-only prefix moves
           with it. Both probes are in UTC, so a DST change in those days
           (or a zone abbreviation it makes invalid) does not matter. */
        int dated = 1;
        {
            struct timespec later = *now;
            time_t b1, b2;
            long n2;
            later.tv_sec += 3 * 86400;
            if (bd_parse_d (copy, now, &b1, &n2, 1) == 0 &&
                bd_parse_d (copy, &later, &b2, &n2, 1) == 0 && b2 - b1 == 3 * 86400)
                dated = 2;
        }
        const char *rest = bd_skip_space (s + cut);
        /* The prefix must end in the time of day itself ("12:00"), not in
           a zone ("12:00 UTC +1 day" is a day later at 12:00 UTC). */
        const char *last = strrchr (copy, ' ');
        last = last ? last + 1 : copy;
        int ends_in_time = *last >= '0' && *last <= '9' && strchr (last, ':') && strspn (last, "0123456789:.,-Tt") == strlen (last);
        /* "CET DST" is one zone: start at its name. */
        if (last != copy && !strcasecmp (last, "dst")) {
            while (last > copy && last[-1] == ' ') last--;
            while (last > copy && last[-1] != ' ') last--;
        }
        if (ends_in_time && (*rest == '+' || *rest == '-') && !bd_signed_decimal (rest)) {
            /* GNU allows whitespace between the sign and numeric zone. */
            const char *z = bd_skip_space (rest + 1);
            if (*z < '0' || *z > '9') continue;
            const char *after = rest;
            long offset;
            if (bd_signed_zone (&after, &offset) < 0) {
                free (copy);
                return -1;
            }
            if (*after && *after != ' ' && *after != '\t') continue;
            time_t wall;
            long wall_nsec;
            if (bd_parse_wall (copy, now, &wall, &wall_nsec, utc) != 0) continue;
            base = wall - (time_t) offset;
            base_nsec = wall_nsec;
            rest = after;
            if (!*bd_skip_space (rest)) {
                free (copy);
                *out = base;
                *nsec = base_nsec;
                return 0;
            }
            /* The relative items (a day of the week first) act on the wall
               time in that zone; the correction then applies to the whole
               date and time, so it can move the day (G187). */
            if (!strchr (rest, ':') &&
                bd_parse_relative (rest, wall, wall_nsec, 1, dated, out, nsec) == 0) {
                free (copy);
                *out -= (time_t) offset;
                return 0;
            }
            continue;
        }
        /* A colon here is a clock among the relative items, and GNU takes
           one time of day: "03:04 04:05" is invalid. */
        if (strchr (rest, ':') && bd_has_clock (copy, now)) continue;
        /* A named zone after the time of day ("23:00 EST", "UTC-2"): the
           relative items act on the wall time in that zone, as for a numeric
           correction, and the zone's offset applies last (G189). */
        if (!ends_in_time && last != copy && *rest) {
            char *head = strndup (copy, (size_t) (last - copy));
            if (head) {
                size_t hl = strlen (head);
                while (hl && (head[hl - 1] == ' ' || head[hl - 1] == '\t')) head[--hl] = '\0';
                const char *hw = strrchr (head, ' ');
                hw = hw ? hw + 1 : head;
                /* "11 pm", "11:00 PM": the meridian as its own word (G197). */
                char joined[64];
                if (hw != head && (!strcasecmp (hw, "am") || !strcasecmp (hw, "pm") ||
                                   !strcasecmp (hw, "a.m.") || !strcasecmp (hw, "p.m."))) {
                    const char *pe = hw - 1;
                    while (pe > head && pe[-1] == ' ') pe--;
                    const char *pw = pe;
                    while (pw > head && pw[-1] != ' ') pw--;
                    if ((size_t) (pe - pw) + strlen (hw) < sizeof joined) {
                        memcpy (joined, pw, (size_t) (pe - pw));
                        strcpy (joined + (pe - pw), hw);
                        hw = joined;
                    }
                }
                time_t wall;
                long wall_nsec;
                size_t digits = strspn (hw, "0123456789");
                const char *zp = last;
                char zw[16];
                long ignored;
                int bare_zoned = digits && digits <= 4 && !hw[digits] &&
                    (*last == '+' || *last == '-' ||
                     (bd_read_word (&zp, zw, sizeof zw) && bd_zone_word (zw, &ignored) == 0));
                if (hl && (bd_word_is_time (hw) || bare_zoned) &&
                    bd_parse_wall (head, now, &wall, &wall_nsec, utc) == 0) {
                    long offset = (long) (wall - base);
                    free (head);
                    if (bd_parse_relative (rest, wall, wall_nsec, 1, dated, out, nsec) == 0) {
                        free (copy);
                        *out -= (time_t) offset;
                        return 0;
                    }
                    continue;
                }
                free (head);
            }
        }
        if (bd_parse_relative (rest, base, base_nsec, utc, dated, out, nsec) == 0) {
            free (copy);
            return 0;
        }
    }
    free (copy);
    return -1;
}

static int
bd_parse_with_relative (const char *s, const struct timespec *now,
                        time_t *out, long *nsec, int utc)
{
    return bd_parse_with_relative_at (s, now, out, nsec, utc, 0);
}

BOS_SHARED int
bd_is_alpha (char c)
{
    return (c | 0x20) >= 'a' && (c | 0x20) <= 'z';
}

BOS_SHARED int
bd_read_num (const char **pp, long long *value, int *digits)
{
    const char *p = *pp;
    long long v = 0;
    int n = 0;
    while (*p >= '0' && *p <= '9') {
        if (n >= 12)
            return -1;
        v = v * 10 + (*p++ - '0');
        n++;
    }
    if (!n)
        return -1;
    *pp = p;
    *value = v;
    *digits = n;
    return 0;
}

/* Read a run of letters (dots dropped, so "a.m." is "am") into WORD in
   lower case.  Returns its length, or 0 when it does not fit. */
BOS_SHARED size_t
bd_read_word (const char **pp, char *word, size_t size)
{
    const char *p = *pp;
    size_t n = 0;
    while (bd_is_alpha (*p) || (n && *p == '.')) {
        if (n + 1 >= size)
            return 0;
        if (*p != '.')
            word[n++] = (char) (*p | 0x20);
        p++;
    }
    word[n] = '\0';
    *pp = p;
    return n;
}

/* Month 0-11 for a full English month name, its first three letters or
   "sept"; -1 otherwise.  WORD is lower case. */
BOS_SHARED int
bd_month_word (const char *word)
{
    static const char *names[] = {
        "january", "february", "march", "april", "may", "june", "july",
        "august", "september", "october", "november", "december"
    };
    size_t n = strlen (word);
    for (int i = 0; i < 12; i++)
        if (!strcmp (word, names[i]) || (n == 3 && !strncmp (word, names[i], 3)))
            return i;
    return strcmp (word, "sept") ? -1 : 8;
}

BOS_SHARED int
bd_weekday_word (const char *word)
{
    static const char *names[] = {
        "sunday", "monday", "tuesday", "wednesday", "thursday", "friday",
        "saturday"
    };
    size_t n = strlen (word);
    for (int i = 0; i < 7; i++)
        if (!strcmp (word, names[i]) || (n == 3 && !strncmp (word, names[i], 3)))
            return i;
    if (!strcmp (word, "tues")) return 2;
    if (!strcmp (word, "wednes")) return 3;
    if (!strcmp (word, "thur") || !strcmp (word, "thurs")) return 4;
    return -1;
}

/* The zone abbreviations GNU's parse-datetime knows, in minutes east of
   UTC.  Returns 0 and sets *seconds, or -1. */
BOS_SHARED int
bd_zone_word (const char *word, long *seconds)
{
    if (word[0] && !word[1] && word[0] >= 'a' && word[0] <= 'y' && word[0] != 'j') {
        int h = word[0] <= 'm' ? word[0] - 'a' + 1 - (word[0] > 'j') : 'm' - word[0];
        *seconds = h * 3600L;
        return 0;
    }
    static const struct { const char *name; int minutes; } zones[] = {
        { "utc", 0 }, { "gmt", 0 }, { "ut", 0 }, { "z", 0 }, { "wet", 0 },
        { "west", 60 }, { "bst", 60 }, { "art", -180 }, { "brt", -180 },
        { "brst", -120 }, { "nst", -210 }, { "ndt", -150 }, { "ast", -240 },
        { "adt", -180 }, { "clt", -240 }, { "clst", -180 }, { "est", -300 },
        { "edt", -240 }, { "cst", -360 }, { "cdt", -300 }, { "mst", -420 },
        { "mdt", -360 }, { "pst", -480 }, { "pdt", -420 }, { "akst", -540 },
        { "akdt", -480 }, { "hst", -600 }, { "hast", -600 }, { "hadt", -540 },
        { "sst", -720 }, { "wat", 60 }, { "cet", 60 }, { "cest", 120 },
        { "met", 60 }, { "mez", 60 }, { "mest", 120 }, { "mesz", 120 },
        { "eet", 120 }, { "eest", 180 }, { "cat", 120 }, { "sast", 120 },
        { "eat", 180 }, { "msk", 180 }, { "msd", 240 }, { "ist", 330 },
        { "sgt", 480 }, { "kst", 540 }, { "jst", 540 }, { "gst", 600 },
        { "nzst", 720 }, { "nzdt", 780 }
    };
    for (size_t i = 0; i < sizeof zones / sizeof zones[0]; i++)
        if (!strcmp (word, zones[i].name)) {
            *seconds = zones[i].minutes * 60L;
            return 0;
        }
    return -1;
}

/* May "DST" follow zone WORD ("CET DST" is an hour east of CET)? Not when
   the abbreviation already names daylight time. */
static int
bd_zone_takes_dst (const char *word)
{
    static const char *const daylight[] = {
        "west", "bst", "brst", "ndt", "adt", "clst", "edt", "cdt", "mdt",
        "pdt", "akdt", "hadt", "cest", "mest", "mesz", "eest", "msd", "nzdt",
        NULL
    };
    for (int i = 0; daylight[i]; i++)
        if (!strcmp (word, daylight[i])) return 0;
    return 1;
}

/* GNU looks a zone word up among the local zone's own abbreviations (those
   in use at NOW and over the next three quarters) before its table, and
   such a word also states whether daylight time is in force. Returns that
   state, 0 or 1, or -1 when WORD is not a local abbreviation, is one of
   the universal names, or names both states. */
static int
bd_local_zone_dst (const char *word, time_t now, int utc)
{
    int first = 0, found = -1;
    if (utc || !strcmp (word, "utc") || !strcmp (word, "gmt") || !strcmp (word, "ut"))
        return -1;
    for (int quarter = 0; quarter <= 3; quarter++) {
        time_t t = now + (time_t) quarter * 90 * 86400;
        struct tm tm;
        char name[32];
        if (!localtime_r (&t, &tm)) break;
        int dst = tm.tm_isdst > 0;
        if (!quarter) first = dst;
        else if (dst == first) continue;
        if (strftime (name, sizeof name, "%Z", &tm) && !strcasecmp (name, word)) {
            if (found >= 0) return -1;
            found = dst;
        }
        if (quarter) break;
    }
    return found;
}

/* Is daylight time in force (DST 1) or not (DST 0) at T, as a local
   abbreviation said? "EST" on a July date in New York is invalid in GNU. */
static int
bd_local_dst_is (time_t t, int dst)
{
    struct tm tm;
    return localtime_r (&t, &tm) && (tm.tm_isdst > 0) == dst;
}

/* A year written after a calendar date: "Mar 5, 2024" or "5 Mar 24".
   Takes the number only when it is not the hour of a time of day. */
static int
bd_take_year (const char **pp, long long *year, int *digits)
{
    const char *q = bd_skip_space (*pp);
    long long v;
    int d;
    if (bd_read_num (&q, &v, &d) < 0 || *q == ':' || *q == '.')
        return 0;
    *pp = q;
    *year = v;
    *digits = d;
    return 1;
}

/* GNU calendar-date, time-of-day, zone and day-of-week items in any order:
   "Mar 5 2024", "5 March 2024", "March 5, 2024", "03/05/2024", "5-Mar-2024",
   "Tue Mar  5 07:08:09 UTC 2024", "2024-03-05 07:08:09.5", "7:30 pm",
   "20240305 1230".  A missing date is NOW's, a missing time is midnight
   and a two-digit year is 1969-2068.  Relative items (and a day of the
   week without a date) are bd_parse_with_relative's. */
static int
bd_parse_items (const char *s, const struct timespec *now,
                time_t *out, long *nsec, int utc)
{
    long long year = -1, v;
    int year_digits = 0, mon = 0, day = 1, d;
    int hour = 0, min = 0, sec = 0, merid = 0;
    long frac = 0, zone = 0;
    int dates = 0, times = 0, zones = 0, wdays = 0, last_time = 0;
    int local_dst = -1;   /* the DST state a local zone abbreviation states */
    const char *p = s;
    char word[16];

    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == ',')
            p++;
        if (!*p)
            break;
        int after_time = last_time;
        last_time = 0;

        if (bd_is_alpha (*p)) {
            if (!bd_read_word (&p, word, sizeof word))
                return -1;
            int m = bd_month_word (word);
            if (m >= 0) {
                /* Month D[, YEAR] or Month-D[-YEAR]; a month needs its day. */
                if (dates++)
                    return -1;
                mon = m;
                if (*p == '-' && p[1] >= '0' && p[1] <= '9') {
                    p++;
                    if (bd_read_num (&p, &v, &d) < 0) return -1;
                    day = (int) v;
                    if (*p == '-' && p[1] >= '0' && p[1] <= '9') {
                        p++;
                        if (bd_read_num (&p, &year, &year_digits) < 0) return -1;
                    }
                    continue;
                }
                p = bd_skip_space (p);
                if (bd_read_num (&p, &v, &d) < 0 || *p == ':' || d > 2)
                    return -1;
                day = (int) v;
                const char *q = bd_skip_space (p);
                if (*q == ',') {
                    q++;
                    if (bd_take_year (&q, &year, &year_digits))
                        p = q;
                }
                continue;
            }
            if (bd_weekday_word (word) >= 0) {
                wdays++;
                continue;
            }
            if (!strcmp (word, "am") || !strcmp (word, "pm")) {
                if (!after_time || merid)
                    return -1;
                merid = word[0] == 'a' ? 1 : 2;
                continue;
            }
            long z;
            if (bd_zone_word (word, &z) == 0) {
                if (zones++)
                    return -1;
                zone = z;
                local_dst = bd_local_zone_dst (word, now->tv_sec, utc);
                char next[16];
                const char *after = bd_skip_space (p);
                if (bd_read_word (&after, next, sizeof next) && !strcmp (next, "dst") &&
                    bd_zone_takes_dst (word)) {
                    zone += 3600;
                    if (local_dst >= 0) local_dst = 1;
                    p = after;
                    continue;
                }
                /* GNU's "zone: tZONE tSNUMBER o_colon_minutes": UTC+3,
                   UTC -0500, UTC+05:30, EST+1 (the offset is added to the
                   zone). One or two digits are hours, more are HHMM; a
                   signed number followed by a word is a relative item. */
                const char *q = bd_skip_space (p);
                if (*q == '+' || *q == '-') {
                    const char *r = q;
                    long adjustment;
                    if (bd_signed_zone (&r, &adjustment) == 0 && !bd_is_alpha (*bd_skip_space (r))) {
                        zone += adjustment;
                        local_dst = -1;
                        p = r;
                    }
                }
                continue;
            }
            return -1;
        }

        if (*p == '+' || *p == '-') {
            if (!after_time || zones++ || bd_signed_zone (&p, &zone) < 0)
                return -1;
            continue;
        }

        if (*p < '0' || *p > '9')
            return -1;
        if (bd_read_num (&p, &v, &d) < 0)
            return -1;

        if (*p == ':') {                        /* HH:MM[:SS[.frac]] */
            long long m2, s2;
            int d2;
            if (times++)
                return -1;
            p++;
            if (d > 2 || bd_read_num (&p, &m2, &d2) < 0 || d2 > 2)
                return -1;
            hour = (int) v;
            min = (int) m2;
            sec = 0;
            frac = 0;
            if (*p == ':') {
                p++;
                if (bd_read_num (&p, &s2, &d2) < 0 || d2 > 2)
                    return -1;
                sec = (int) s2;
                if ((*p == '.' || *p == ',') && p[1] >= '0' && p[1] <= '9') {
                    int fd = 0;
                    for (p++; *p >= '0' && *p <= '9'; p++)
                        if (fd < 9) {
                            frac = frac * 10 + (*p - '0');
                            fd++;
                        }
                    while (fd++ < 9)
                        frac *= 10;
                }
            }
            last_time = 1;
            continue;
        }

        if (*p == '/') {                        /* M/D[/Y] or Y/M/D */
            long long b, c;
            int db, dc;
            if (dates++)
                return -1;
            p++;
            if (bd_read_num (&p, &b, &db) < 0)
                return -1;
            if (d >= 3) {
                if (*p != '/') return -1;
                p++;
                if (bd_read_num (&p, &c, &dc) < 0) return -1;
                year = v;
                year_digits = d;
                mon = (int) b - 1;
                day = (int) c;
            } else {
                mon = (int) v - 1;
                day = (int) b;
                if (*p == '/') {
                    p++;
                    if (bd_read_num (&p, &year, &year_digits) < 0) return -1;
                }
            }
            continue;
        }

        if (*p == '-' && p[1] >= '0' && p[1] <= '9') {   /* YYYY-MM-DD */
            long long b, c;
            int db, dc;
            if (dates++)
                return -1;
            p++;
            if (bd_read_num (&p, &b, &db) < 0 || *p != '-')
                return -1;
            p++;
            if (bd_read_num (&p, &c, &dc) < 0)
                return -1;
            year = v;
            year_digits = d;
            mon = (int) b - 1;
            day = (int) c;
            /* T starts HH:MM[:SS], or an hour with a numeric zone. It is not
               the letter zone here, and a bare hour is not enough. */
            if ((*p == 'T' || *p == 't') && !bd_is_alpha (p[1])) {
                p = bd_skip_space (p + 1);
                const char *q = p;
                if (bd_read_num (&q, &v, &d) < 0)
                    return -1;
                if (*q != ':') {
                    q = bd_skip_space (q);
                    if (*q != '+' && *q != '-')
                        return -1;
                }
            }
            continue;
        }

        if (*p == '-' && bd_is_alpha (p[1])) {          /* D-Mon[-YEAR] */
            p++;
            if (!bd_read_word (&p, word, sizeof word))
                return -1;
            int m = bd_month_word (word);
            if (m < 0 || dates++)
                return -1;
            mon = m;
            day = (int) v;
            if (*p == '-' && p[1] >= '0' && p[1] <= '9') {
                p++;
                if (bd_read_num (&p, &year, &year_digits) < 0) return -1;
            }
            continue;
        }

        {                                               /* D Month [YEAR] */
            const char *q = bd_skip_space (p);
            if (bd_is_alpha (*q)) {
                const char *w = q;
                int m = bd_read_word (&w, word, sizeof word) ? bd_month_word (word) : -1;
                if (m >= 0) {
                    if (dates++ || d > 2)
                        return -1;
                    mon = m;
                    day = (int) v;
                    p = w;
                    bd_take_year (&p, &year, &year_digits);
                    continue;
                }
            }
        }

        /* A bare number, as GNU reads it: the year after a date, a
           YYYYMMDD date, or an hour (H, HH) or HHMM time of day. */
        if (dates && year < 0 && (times || d > 2)) {
            year = v;
            year_digits = d;
            continue;
        }
        /* A comma separates words, a weekday or a written-out day from what
           follows; after a day or a time in bare digits it is an error. */
        if (*bd_skip_space (p) == ',')
            return -1;
        if (d > 4) {
            if (dates++)
                return -1;
            day = (int) (v % 100);
            mon = (int) ((v / 100) % 100) - 1;
            year = v / 10000;
            year_digits = d - 4;
            continue;
        }
        if (times++)
            return -1;
        /* Without a colon, an explicit numeric zone attaches to an hour
           (003 +0100 is 03:00). An unzoned 003 is the HHMM time 00:03. */
        const char *next = bd_skip_space (p);
        int hour_only = d <= 2 || *next == '+' || *next == '-';
        hour = (int) (hour_only ? v : v / 100);
        min = (int) (hour_only ? 0 : v % 100);
        sec = 0;
        frac = 0;
        last_time = 1;
    }

    if (wdays > 1 || (wdays && !dates))
        return -1;
    if (merid) {
        if (hour < 1 || hour > 12)
            return -1;
        hour = merid == 1 ? hour % 12 : hour % 12 + 12;
    }

    /* Missing calendar fields come from today in the parsing TZ. A zone
       item interprets the resulting clock, including when today differs
       from the UTC date. */
    struct tm base;
    time_t nt = now->tv_sec;
    if (!(utc ? gmtime_r (&nt, &base) : localtime_r (&nt, &base)))
        return -1;
    if (!dates) {
        year = base.tm_year + 1900L;
        mon = base.tm_mon;
        day = base.tm_mday;
    } else if (year < 0) {
        year = base.tm_year + 1900L;
    } else if (year_digits == 2) {              /* "5" is the year 5 */
        year += year < 69 ? 2000 : 1900;
    }
    if (year > 100000000LL)
        return -1;

    struct tm t;
    memset (&t, 0, sizeof t);
    t.tm_year = (int) (year - 1900);
    t.tm_mon = mon;
    t.tm_mday = day;
    t.tm_hour = hour;
    t.tm_min = min;
    t.tm_sec = sec;
    t.tm_isdst = -1;
    if (bd_convert_tm (&t, utc || zones, out) < 0)
        return -1;
    *out -= (time_t) zone;
    if (local_dst >= 0 && !bd_local_dst_is (*out, local_dst))
        return -1;
    *nsec = frac;
    return 0;
}

BOS_SHARED int
bd_parse_d (const char *s, const struct timespec *now,
            time_t *out, long *nsec, int utc)
{
    *nsec = 0;
    if (!strcmp (s, "now")) {
        *out = now->tv_sec;
        *nsec = now->tv_nsec;
        return 0;
    }
    if (s[0] == '@') {
        char *end;
        errno = 0;
        long long ll = strtoll (s + 1, &end, 10);
        if (errno == ERANGE || end == s + 1) return -1;
        /* Store a floor second plus nonnegative nanoseconds. Negative
           fractions need a borrow, including -0 and sub-nanosecond input. */
        if (*end == '.') {
            const char *q = end + 1;
            int digits = 0, remainder = 0;
            if (*q < '0' || *q > '9') return -1;
            while (*q >= '0' && *q <= '9') {
                if (digits < 9) {
                    *nsec = *nsec * 10 + (*q - '0');
                    digits++;
                } else if (*q != '0') remainder = 1;
                q++;
            }
            if (*q != '\0') return -1;
            while (digits++ < 9) *nsec *= 10;
            const char *sign = s + 1;
            while (*sign == ' ' || *sign == '\t') sign++;
            if (*sign == '-' && (*nsec || remainder)) {
                if (ll == LLONG_MIN) return -1;
                ll--;
                *nsec = 1000000000L - *nsec - remainder;
            }
        } else if (*end != '\0') {
            return -1;
        }
        *out = (time_t) ll;
        if ((long long) *out != ll) return -1;
        return 0;
    }
    if (bd_parse_rfc_lenient (s, out) == 0)
        return 0;
    struct tm t;
    memset (&t, 0, sizeof t);
    t.tm_isdst = -1;
    const char *fmts[] = {
        "%a, %d %b %Y %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%MZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H",
        "%Y-%m-%d %H",
        "%Y%m%d",
        "%Y-%m-%d",
        NULL
    };
    /* Slash dates (Y/M/D and GNU's M/D/Y) are bd_parse_items'. */
    const int fmt_zulu[] = { 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0 };
    const int fmt_terminal_ok[] = { 0, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1 };
    /* strptime reads "26-3-1" as year 26. A blank in its format also matches
       nothing, so "2026-03-210" would be day 21 at hour 0. Its numbers may
       be short and have blanks before them, so "%Y%m%d" would take "123456",
       "1 2 3" and "991231" for days of the years 1234, 1 and 9912. All these
       go to bd_parse_items, which sees whole numbers. */
    struct tm probe;
    memset (&probe, 0, sizeof probe);
    const char *day_end = strptime (s, "%Y-%m-%d", &probe);
    const char *number = bd_skip_space (s);
    size_t digits = strspn (number, "0123456789");
    int whole_numbers = (digits == 2 && number[2] == '-') ||
                        (day_end && *day_end >= '0' && *day_end <= '9') ||
                        (digits && digits != 8 && number[digits] != '-');
    for (int i = 0; !whole_numbers && fmts[i]; i++) {
        char *e = strptime (s, fmts[i], &t);
        if (e && fmt_terminal_ok[i] && (*e == '\0' || (*e == 'Z' && e[1] == '\0')
            || strcmp (e, " UTC") == 0)) {
            int zulu = (*e == 'Z') || strcmp (e, " UTC") == 0 || fmt_zulu[i];
            return bd_convert_tm (&t, zulu || utc, out);
        }
        if (e && i < 9) {
            while (*e == ' ' || *e == '\t') e++;
        }
        if (e && i < 9 && (*e == '+' || *e == '-')) {
            long offset;
            if (bd_parse_tz_offset (e, &offset) == 0) {
                if (bd_convert_tm (&t, 1, out) < 0) return -1;
                *out -= (time_t) offset;
                return 0;
            }
        }
        memset (&t, 0, sizeof t);
        t.tm_isdst = -1;
    }
    return bd_parse_items (s, now, out, nsec, utc);
}

/* Is WORD (lower case) a relative-item word: a unit, "ago", "now",
   "today", "yesterday", "tomorrow" or a day of the week? 1 unit, 2 other. */
static int
bd_rel_word (const char *w)
{
    static const char *units[] = { "year", "month", "fortnight", "week", "day",
        "hour", "minute", "min", "second", "sec", NULL };
    static const char *other[] = { "ago", "hence", "now", "today", "yesterday", "tomorrow", NULL };
    size_t n = strlen (w);
    for (int i = 0; units[i]; i++) {
        size_t len = strlen (units[i]);
        if (!strcmp (w, units[i]) || (n == len + 1 && !strncmp (w, units[i], len) && w[len] == 's'))
            return 1;
    }
    for (int i = 0; other[i]; i++)
        if (!strcmp (w, other[i])) return 2;
    if (bd_weekday_word (w) >= 0) return 2;
    return 0;
}

/* GNU takes date items in any order ("tomorrow 10:00", "next monday 9am",
   "3 days ago 10:00"). Move the relative items after the absolute ones
   and parse "ABSOLUTE RELATIVE" (G173). */
static int
bd_parse_reordered (const char *s, const struct timespec *now,
                    time_t *out, long *nsec, int utc)
{
    size_t len = strlen (s);
    char *abs = malloc (len + 2), *rel = malloc (len + 2), *copy = strdup (s);
    int rc = -1, moved = 0;
    if (!abs || !rel || !copy) goto done;
    abs[0] = rel[0] = '\0';
    char *tok[64];
    int nt = 0;
    for (char *t = strtok (copy, " \t"); t && nt < 64; t = strtok (NULL, " \t"))
        tok[nt++] = t;
    for (int i = 0; i < nt; i++) {
        char lw[32];
        size_t k = 0;
        for (const char *c = tok[i]; *c && k + 1 < sizeof lw; c++)
            lw[k++] = (char) ((*c >= 'A' && *c <= 'Z') ? *c | 0x20 : *c);
        lw[k] = '\0';
        if (k && lw[k - 1] == ',') lw[--k] = '\0';
        int take = 0;
        long ord;
        /* "1.5" or "-1.25", the count of a seconds item. */
        const char *num = lw + (lw[0] == '+' || lw[0] == '-');
        size_t whole = strspn (num, "0123456789");
        int decimal = whole && (num[whole] == '.' || num[whole] == ',') && num[whole + 1] &&
            !num[whole + 1 + strspn (num + whole + 1, "0123456789")];
        if (!strcmp (lw, "ago") || !strcmp (lw, "hence")) {
            /* "ago" belongs to the unit right before it; it must not move
               to one that a number stood between ("week 3 ago" is invalid
               in GNU, not "week ago" at 03:00). */
            char pw[32];
            size_t m = 0;
            for (const char *c = i > 0 ? tok[i - 1] : ""; *c && m + 1 < sizeof pw; c++)
                pw[m++] = (char) ((*c >= 'A' && *c <= 'Z') ? *c | 0x20 : *c);
            pw[m] = '\0';
            if (bd_rel_word (pw) != 1)
                goto done;
        }
        if (bd_rel_word (lw))
            take = 1;
        else if (bd_ordinal_word (lw, &ord) && i + 1 < nt)
            take = 2;
        else if (!decimal && (lw[0] == '+' || lw[0] == '-') && i > 0 && strchr (tok[i - 1], ':') &&
                 lw[1] >= '0' && lw[1] <= '9')
            take = 0;   /* "10:00 +1": a zone correction on the time (G178) */
        else if (i + 1 < nt && (decimal || (whole && !num[whole]))) {
            char nw[32];
            size_t m = 0;
            for (const char *c = tok[i + 1]; *c && m + 1 < sizeof nw; c++)
                nw[m++] = (char) ((*c >= 'A' && *c <= 'Z') ? *c | 0x20 : *c);
            nw[m] = '\0';
            if (bd_rel_word (nw) == 1) take = 2;
            /* "3 friday": an unsigned ordinal with its day (r99-a1-001). */
            if (lw[0] != '+' && lw[0] != '-' && bd_weekday_word (nw) >= 0 &&
                !(i > 0 && bd_month_index (tok[i - 1]) >= 0 && strlen (tok[i - 1]) >= 3))
                take = 2;
        }
        for (int j = 0; j < (take ? take : 1); j++) {
            char *dst = take ? rel : abs;
            if (*dst) strcat (dst, " ");
            strcat (dst, tok[i + j]);
        }
        /* A relative item before an absolute one is what moves. */
        if (take && *abs == '\0') moved = 1;
        else if (!take && *rel) moved = 1;
        if (take) i += take - 1;
    }
    if (!moved || !*abs || !*rel) goto done;
    /* The moved items start with a day name or a unit and ABSOLUTE ends in
       a number or an ordinal word: joined they would read as "3 friday",
       the third Friday, or "3 week", three weeks. GNU reads "friday 3" as
       03:00 on Friday and "week 3" as a week on at 03:00 ("DAY N" and
       "UNIT N" are a time of day), and "friday third" as nothing, so
       ABSOLUTE is read whole. */
    size_t min_cut = 0;
    {
        char first[32], lastw[32];
        size_t k = 0;
        for (const char *c = rel; *c && *c != ' ' && k + 1 < sizeof first; c++)
            first[k++] = (char) ((*c >= 'A' && *c <= 'Z') ? *c | 0x20 : *c);
        first[k] = '\0';
        if (k && first[k - 1] == ',') first[--k] = '\0';
        const char *lt = strrchr (abs, ' ');
        lt = lt ? lt + 1 : abs;
        k = 0;
        for (const char *c = lt; *c && k + 1 < sizeof lastw; c++)
            lastw[k++] = (char) ((*c >= 'A' && *c <= 'Z') ? *c | 0x20 : *c);
        lastw[k] = '\0';
        if (k && lastw[k - 1] == ',') lastw[--k] = '\0';
        long ordv;
        /* A signed absolute token cannot become the count of a moved unit.
           It must already parse as part of the absolute time (its zone). */
        if ((*lt == '+' || *lt == '-') && lt[1] >= '0' && lt[1] <= '9')
            min_cut = strlen (abs);
        else if ((bd_weekday_word (first) >= 0 || bd_rel_word (first) == 1) && k &&
            (strspn (lastw, "0123456789") == k || bd_ordinal_word (lastw, &ordv)))
            min_cut = strlen (abs);
    }
    char *joined = malloc (len + 3);
    if (!joined) goto done;
    snprintf (joined, len + 3, "%s %s", abs, rel);
    rc = bd_parse_with_relative_at (joined, now, out, nsec, utc, min_cut);
    free (joined);
done:
    free (abs);
    free (rel);
    free (copy);
    return rc;
}

/* Is the word W of length WL all digits? */
static int
bd_is_digit_word (const char *w, size_t wl)
{
    return wl && strspn (w, "0123456789") >= wl;
}

/* Day-of-week items as GNU reads them (G207): "sun." is "sun", "1 sunday"
   and "first sunday" are "next sunday" and "0 sunday" is "this sunday".
   A larger number or ordinal word ("3 friday", "third friday") stays: it
   is the day item's ordinal, which bd_parse_relative applies, and which
   GNU ignores with the rest of the day item when a calendar date is also
   given (r99-a1-001). A number right after a month name is that month's
   day and stays. Returns a new string, or NULL when nothing changed.
   Sets *NUM_DAY when a number stays before a day name, since the whole
   string must then not be read as a date and an hour ("2026-12-08
   3 friday" is not 03:00). */
static char *
bd_normalize_day_items (const char *s, int *num_day)
{
    static const char *const ord[] = {
        "first", "next", "third", "fourth", "fifth", "sixth", "seventh",
        "eighth", "ninth", "tenth", "eleventh", "twelfth", NULL
    };
    static const int ordn[] = { 1, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    size_t n = strlen (s);
    char *outp = malloc (4 * n + 64);
    if (!outp) return NULL;
    size_t o = 0;
    int changed = 0;
    const char *p = s, *prev_word = NULL;
    size_t prev_len = 0;
    while (*p) {
        if (*p == ' ' || *p == '\t') { outp[o++] = *p++; continue; }
        const char *w = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        size_t wl = (size_t) (p - w);
        /* The next word, if any. */
        const char *nw = p;
        while (*nw == ' ' || *nw == '\t') nw++;
        const char *ne = nw;
        while (*ne && *ne != ' ' && *ne != '\t' && *ne != ',') ne++;
        size_t nl = (size_t) (ne - nw);
        /* Match the whole weekday name so "months" is not taken as "Mon". */
        char day[16];
        const char *dp = nw;
        size_t letters = bd_read_word (&dp, day, sizeof day);
        int next_is_day = letters && dp == ne && bd_weekday_word (day) >= 0 &&
            (letters == nl || (letters + 1 == nl && nw[nl - 1] == '.'));
        long count = -1;
        if (next_is_day) {
            if (wl <= 3 && strspn (w, "0123456789") == wl) {
                int after_month = prev_word && prev_len >= 3 && bd_month_index (prev_word) >= 0;
                if (!after_month) count = strtol (w, NULL, 10);
            } else {
                for (int k = 0; ord[k]; k++)
                    if (wl == strlen (ord[k]) && !strncasecmp (w, ord[k], wl)) { count = ordn[k]; break; }
                if (count == 1 && wl == 4) count = -1;   /* "next" stays as it is */
            }
        }
        if (count > 1) {
            if (bd_is_digit_word (w, wl))
                *num_day = 1;
            count = -1;   /* the ordinal stays for bd_parse_relative */
        }
        if (count >= 0) {
            if (count == 0) o += (size_t) sprintf (outp + o, "this");
            else o += (size_t) sprintf (outp + o, "next");
            changed = 1;
        } else if (wl >= 4 && w[wl - 1] == '.' && bd_weekday_index (w) >= 0) {
            int letters = 1;
            for (size_t k = 0; k + 1 < wl; k++) if (!bd_is_alpha (w[k])) letters = 0;
            if (letters) { memcpy (outp + o, w, wl - 1); o += wl - 1; changed = 1; }
            else { memcpy (outp + o, w, wl); o += wl; }
        } else {
            memcpy (outp + o, w, wl); o += wl;
        }
        prev_word = w; prev_len = wl;
    }
    outp[o] = '\0';
    if (!changed) { free (outp); return NULL; }
    return outp;
}

static int bd_parse_date_rest (const char *, const struct timespec *, time_t *, long *, int);

/* Is the local abbreviation whose offset is OFF and DST state is DST in
   season for REST, the text without it? GNU checks the starting time,
   before any relative item moves it: the absolute part of REST (its longest
   run of words that parses), or NOW when it has none. */
static int
bd_edge_zone_in_season (const char *rest, const struct timespec *now, long off, int dst)
{
    time_t wall, t;
    long nsec;
    size_t best = 0, len = strlen (rest);
    char *run = malloc (len + 1);
    if (!run) return 0;
    if (bd_parse_wall ("now", now, &wall, &nsec, 0) != 0) {
        free (run);
        return 0;
    }
    for (size_t a = 0; a < len; a++) {
        if (a && rest[a - 1] != ' ') continue;
        for (size_t b = len; b > a + best; b--) {
            if (rest[b] && rest[b] != ' ') continue;
            memcpy (run, rest + a, b - a);
            run[b - a] = '\0';
            if (bd_parse_wall (run, now, &t, &nsec, 0) == 0) {
                wall = t;
                best = b - a;
                break;
            }
        }
    }
    free (run);
    return bd_local_dst_is (wall - (time_t) off, dst);
}

/* One zone word at either end ("now UTC", "EST now", "friday UTC") is the
   zone of the civil time the other words produce. A zone between words
   ("3 UTC day") is not peeled. Two zone words are not peeled. */
static int
bd_edge_zone (const char *s, const struct timespec *now,
              time_t *out, long *nsec, int utc)
{
    const char *wptr[64];
    size_t wlen[64];
    int n = 0, zone_at = -1, zones = 0, span = 1, local_dst = -1;
    const char *p = s;
    long off = 0;

    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        if (n == 64) return -1;
        wptr[n] = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        wlen[n] = (size_t) (p - wptr[n]);
        n++;
    }
    if (n < 2) return -1;
    for (int i = 0; i < n; i++) {
        char word[16];
        long sec;
        int pure = 1;
        if (wlen[i] == 0 || wlen[i] >= sizeof word) continue;
        for (size_t k = 0; k < wlen[i]; k++) {
            if (!bd_is_alpha (wptr[i][k])) { pure = 0; break; }
            word[k] = (char) (wptr[i][k] | 0x20);
        }
        if (!pure) continue;
        word[wlen[i]] = '\0';
        if (bd_zone_word (word, &sec) == 0) {
            zones++;
            zone_at = i;
            off = sec;
            local_dst = bd_local_zone_dst (word, now->tv_sec, utc);
            if (i + 1 < n && wlen[i + 1] == 3 && !strncasecmp (wptr[i + 1], "dst", 3) &&
                bd_zone_takes_dst (word)) {
                off += 3600;
                if (local_dst >= 0) local_dst = 1;
                span = 2;
            }
        }
    }
    if (zones != 1 || (zone_at != 0 && zone_at + span != n)) return -1;
    {
        char *rest = malloc (strlen (s) + 1);
        size_t o = 0;
        struct tm tm;
        time_t as_utc;
        if (!rest) return -1;
        for (int i = 0; i < n; i++) {
            if (i >= zone_at && i < zone_at + span) continue;
            if (o) rest[o++] = ' ';
            memcpy (rest + o, wptr[i], wlen[i]);
            o += wlen[i];
        }
        rest[o] = '\0';
        if (!o || (local_dst >= 0 && !bd_edge_zone_in_season (rest, now, off, local_dst)) ||
            bd_parse_date_rest (rest, now, out, nsec, utc) != 0) {
            free (rest);
            return -1;
        }
        free (rest);
        if (!(utc ? gmtime_r (out, &tm) : localtime_r (out, &tm))) return -1;
        tm.tm_isdst = 0;
        errno = 0;
        as_utc = timegm (&tm);
        if (as_utc == (time_t) -1 && errno != 0) return -1;
        *out = as_utc - (time_t) off;
    }
    return 0;
}

/* A named, nonlocal zone can take a signed integer plus a unit as part
   of the zone item itself. That production does not take ago or hence. */
static int
bd_bad_zone_modifier (const char *s, const struct timespec *now, int utc)
{
    for (const char *p = s; *p; ) {
        if (!bd_is_alpha (*p)) { p++; continue; }
        const char *start = p;
        while (bd_is_alpha (*p) || *p == '.') p++;
        const char *q = bd_skip_space (p);
        if (*q != '+' && *q != '-') continue;
        q = bd_skip_space (q + 1);
        size_t digits = strspn (q, "0123456789");
        if (!digits) continue;
        q = bd_skip_space (q + digits);
        char zone[16], unit[16], modifier[16];
        const char *z = start;
        long offset;
        if (!bd_read_word (&z, zone, sizeof zone) || bd_zone_word (zone, &offset) != 0 ||
            !bd_read_word (&q, unit, sizeof unit) || bd_rel_word (unit) != 1)
            continue;
        q = bd_skip_space (q);
        if (bd_read_word (&q, modifier, sizeof modifier) &&
            (!strcmp (modifier, "ago") || !strcmp (modifier, "hence")) &&
            bd_local_zone_dst (zone, now->tv_sec, utc) < 0)
            return 1;
    }
    return 0;
}

static int
bd_parse_date_rest (const char *s, const struct timespec *now,
                    time_t *out, long *nsec, int utc)
{
    /* The lexer treats all ASCII whitespace as a separator. Keep the
       original string for callers' diagnostics and TZ prefix handling. */
    if (strpbrk (s, "\r\n\v\f")) {
        char *copy = strdup (s);
        if (!copy) return -1;
        for (char *p = copy; *p; p++)
            if (*p == '\r' || *p == '\n' || *p == '\v' || *p == '\f')
                *p = ' ';
        size_t len = strlen (copy);
        while (len && (copy[len - 1] == ' ' || copy[len - 1] == '\t'))
            copy[--len] = '\0';
        int rc = bd_parse_date_rest (bd_skip_space (copy), now, out, nsec, utc);
        free (copy);
        return rc;
    }
    if (bd_bad_zone_modifier (s, now, utc)) return -1;
    int num_day = 0;
    char *norm = bd_normalize_day_items (s, &num_day);
    if (norm) {
        int nrc = bd_parse_date_rest (norm, now, out, nsec, utc);
        free (norm);
        return nrc;
    }
    if (!num_day && bd_parse_d (s, now, out, nsec, utc) == 0)
        return 0;
    if (bd_edge_zone (s, now, out, nsec, utc) == 0)
        return 0;
    if (bd_parse_with_relative (s, now, out, nsec, utc) == 0)
        return 0;
    if (bd_parse_reordered (s, now, out, nsec, utc) == 0)
        return 0;
    /* "sunday,23:00": a day name may be followed by a comma with no space
       after it (G203). Retry with a space there. */
    size_t n = strlen (s);
    char *sp = malloc (2 * n + 1);
    if (!sp) return -1;
    size_t o = 0;
    int changed = 0;
    for (size_t i = 0; i < n; i++) {
        sp[o++] = s[i];
        if (s[i] == ',' && i + 1 < n && s[i + 1] != ' ' && s[i + 1] != '\t') {
            size_t w = i;
            while (w > 0 && bd_is_alpha (s[w - 1])) w--;
            if (i - w >= 3 && bd_weekday_index (s + w) >= 0) { sp[o++] = ' '; changed = 1; }
        }
    }
    sp[o] = '\0';
    int rc = -1;
    if (changed)
        rc = (!num_day && bd_parse_d (sp, now, out, nsec, utc) == 0)
             || bd_parse_with_relative (sp, now, out, nsec, utc) == 0
             || bd_parse_reordered (sp, now, out, nsec, utc) == 0 ? 0 : -1;
    free (sp);
    return rc;
}

/* Parse REST in time zone ZONE. The TZ variable the shell would use
   (global, local or a TZ=... assignment in front of this command) gets
   ZONE as its value and is exported, so the C library's tzset sees it as
   it sees an assignment to TZ; afterwards its value and attributes are put
   back. Without a TZ variable one is made for the parse and removed. */
BOS_SHARED int
bd_parse_date_in_zone (const char *zone, const char *rest, const struct timespec *now,
                       time_t *out, long *nsec)
{
    SHELL_VAR *v = find_variable ("TZ");
    if (v && (readonly_p (v) || array_p (v) || assoc_p (v) || function_p (v)))
        return -1;
    char *value = strdup (zone);
    if (!value)
        return -1;
    char *saved = NULL;
    int attributes = 0, made = !v;
    if (made) {
        v = bind_variable ("TZ", zone, 0);
        free (value);
        if (!v)
            return -1;
    } else {
        saved = value_cell (v);
        attributes = v->attributes;
        var_setvalue (v, value);
        VUNSETATTR (v, att_invisible);
        INVALIDATE_EXPORTSTR (v);   /* the cached "TZ=..." of the old value */
    }
    VSETATTR (v, att_exported);
    array_needs_making = 1;
    sv_tz ("TZ");
    int rc = bd_parse_date_rest (rest, now, out, nsec, 0);
    if (made)
        unbind_variable ("TZ");
    else {
        free (value_cell (v));
        var_setvalue (v, saved);
        v->attributes = attributes;
        INVALIDATE_EXPORTSTR (v);
    }
    array_needs_making = 1;
    sv_tz ("TZ");
    return rc;
}

/* The whole -d grammar: an optional TZ="ZONE" (GNU's rule for the time
   zone of the rest of the string; \\ and \" are escapes in ZONE), then an
   absolute date, relative items alone, or an absolute date followed by
   relative items, all against base time NOW. */
/* Is there a sign at S[I] that belongs to no number? GNU date passes over it.
   In 5-Jan it joins two words. */
static int
bd_lone_sign (const char *s, size_t i)
{
    if (s[i] != '+' && s[i] != '-') return 0;
    const char *next = bd_skip_space (s + i + 1);
    int joins = i && (bd_is_alpha (s[i - 1]) || (s[i - 1] >= '0' && s[i - 1] <= '9'));
    return !(*next >= '0' && *next <= '9') && (!joins || !*next || next > s + i + 1);
}

BOS_SHARED int
bd_parse_date (const char *s, const struct timespec *now,
               time_t *out, long *nsec, int utc)
{
    int special = strchr (s, '(') || strchr (s, ')');
    for (size_t i = 0; s[i] && !special; i++) special = bd_lone_sign (s, i);
    /* GNU date ignores comments in parentheses, which may nest; an
       stray ')' makes the date invalid (x1-110). */
    if (special) {
        size_t n = strlen (s);
        char *c = malloc (n + 1);
        if (!c)
            return -1;
        int depth = 0, inq = 0;
        size_t o = 0;
        for (size_t i = 0; i < n; i++) {
            char ch = s[i];
            if (inq) {
                if (ch == '\\' && s[i + 1]) { c[o++] = ch; ch = s[++i]; }
                else if (ch == '"') inq = 0;
                c[o++] = ch;
            } else if (ch == '(') {
                if (!depth) c[o++] = ' ';
                depth++;
            } else if (ch == ')') {
                if (!depth) { free (c); return -1; }
                depth--;
            } else if (depth) {
                continue;
            } else {
                if (ch == '"') inq = 1;
                c[o++] = bd_lone_sign (s, i) ? ' ' : ch;
            }
        }
        c[o] = '\0';
        /* GNU ends an unclosed comment at the end of the string. */
        int rc = bd_parse_date_nc (c, now, out, nsec, utc);
        free (c);
        return rc;
    }
    return bd_parse_date_nc (s, now, out, nsec, utc);
}

BOS_SHARED int
bd_parse_date_nc (const char *s, const struct timespec *now,
                  time_t *out, long *nsec, int utc)
{
    const char *p = s;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\v' || *p == '\f' || *p == '\r')
        p++;
    if (!strncmp (p, "TZ=\"", 4)) {
        const char *q = p + 4;
        size_t n = 0;
        int closed = 0;
        for (; *q; q++) {
            if (*q == '\\') {
                if (q[1] != '\\' && q[1] != '"')
                    break;
                q++;
            } else if (*q == '"') {
                closed = 1;
                break;
            }
            n++;
        }
        if (closed) {
            char *zone = malloc (n + 1);
            if (!zone)
                return -1;
            size_t k = 0;
            for (const char *z = p + 4; z < q; z++) {
                if (*z == '\\')
                    z++;
                zone[k++] = *z;
            }
            zone[k] = '\0';
            const char *rest = q + 1;
            while (*rest == ' ' || *rest == '\t' || *rest == '\n' || *rest == '\v' || *rest == '\f' || *rest == '\r')
                rest++;
            int rc = bd_parse_date_in_zone (zone, rest, now, out, nsec);
            free (zone);
            return rc;
        }
    }
    return bd_parse_date_rest (s, now, out, nsec, utc);
}
#endif

#endif
