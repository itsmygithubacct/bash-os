/* SPDX-License-Identifier: MIT */
/* Convert a calendar prefix to seconds, keeping each candidate independent. */
#ifndef _GNU_SOURCE
# define _GNU_SOURCE 1
#endif
#include <config.h>

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "loadables.h"
#include "next-word.h"
#include "write-all.h"

struct stp_match {
    struct tm civil;
    const char *end;
    int zoned;
    int offset;                 /* seconds east of UTC, including zero */
};

static const char *
stp_space (const char *s)
{
    while (isspace ((unsigned char) *s))
        s++;
    return s;
}

static int
stp_digit (char c)
{
    return c >= '0' && c <= '9';
}

static int
stp_pair (const char *s)
{
    if (!stp_digit (s[0]) || !stp_digit (s[1]))
        return -1;
    return 10 * (s[0] - '0') + (s[1] - '0');
}

/* Handle %z ourselves. In particular a successful zero offset must be
   distinct from a format without an offset, even on libc without tm_gmtoff. */
static const char *
stp_zone (const char *s, struct stp_match *m)
{
    s = stp_space (s);
    int offset = 0;
    if (*s == 'Z')
        s++;
    else {
        if (*s != '+' && *s != '-')
            return NULL;
        int sign = *s++ == '-' ? -1 : 1;
        int hours = stp_pair (s);
        if (hours < 0 || hours > 23)
            return NULL;
        s += 2;
        int minutes = 0;
        if (*s == ':' || stp_digit (*s)) {
            if (*s == ':')
                s++;
            minutes = stp_pair (s);
            if (minutes < 0 || minutes > 59)
                return NULL;
            s += 2;
        }
        offset = sign * (3600 * hours + 60 * minutes);
    }
    m->zoned = 1;
    m->offset = offset;
    return s;
}

/* ISO week fields may accompany a real date. Consume the week information
   on libraries lacking these directives, without inferring a new date. */
static const char *
stp_iso (const char *s, char code, struct tm *civil)
{
    char spec[] = { '%', code, 0 };
    struct tm copy = *civil;
    const char *end = strptime (s, spec, &copy);
    if (end) {
        if (code == 'u')
            civil->tm_wday = copy.tm_wday;
        return end;
    }
    s = stp_space (s);
    int limit = code == 'G' ? 4 : code == 'u' ? 1 : 2;
    if (!stp_digit (*s))
        return NULL;
    int v = 0;
    while (limit-- > 0 && stp_digit (*s))
        v = 10 * v + (*s++ - '0');
    if (code == 'V' && (v < 1 || v > 53))
        return NULL;
    if (code == 'u') {
        if (v < 1 || v > 7)
            return NULL;
        civil->tm_wday = v % 7;
    }
    return s;
}

static int
stp_month_days (int year, int month)
{
    static const int lengths[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    intmax_t y = (intmax_t) year + 1900;
    int leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    return lengths[month] + (month == 1 && leap);
}

/* Some libraries leave %j only in tm_yday. Resolve it after the year has
   been read, regardless of which of those two fields came first. */
static int
stp_ordinal (struct tm *civil, int day)
{
    for (int i = 0; i < 12; i++) {
        int days = stp_month_days (civil->tm_year, i);
        if (day < days) {
            civil->tm_mon = i;
            civil->tm_mday = day + 1;
            return 0;
        }
        day -= days;
    }
    return -1;
}

static const char *
stp_epoch_field (const char *s, struct tm *civil)
{
    char *end;
    errno = 0;
    intmax_t n = strtoimax (s, &end, 10);
    time_t stamp = (time_t) n;
    if (end == s || errno == ERANGE || (intmax_t) stamp != n ||
        !localtime_r (&stamp, civil))
        return NULL;
    return end;
}

/* Pass ordinary runs intact to libc so related directives (such as %I
   and %p) can share its parser state. Split only at real conversions,
   skipping %% pairs. The caller owns this writable format copy. */
static const char *
stp_explicit (const char *s, char *fmt, struct stp_match *m)
{
    char *run = fmt;
    int ordinal = -1;
    int ends_numeric = 0;
    int iso_week = 0;
    for (char *p = fmt; *p; ) {
        if (*p != '%') {
            p++;
            continue;
        }
        char code = p[1];
        if (!code)
            return NULL;
        ends_numeric = !p[2] && strchr ("deFjHmIMS", code) != NULL;
        if (code == 'G' || code == 'g' || code == 'V')
            iso_week = 1;
        /* In a normal %W or %U date keep %u in the same libc call. */
        if (!strchr ("zsjGgV", code) && !(iso_week && code == 'u')) {
            p += 2;
            continue;
        }
        if (run != p) {
            *p = 0;
            s = strptime (s, run, &m->civil);
            *p = '%';
            if (!s)
                return NULL;
        }
        if (code == 'z')
            s = stp_zone (s, m);
        else if (code == 's')
            s = stp_epoch_field (s, &m->civil);
        else if (code == 'j') {
            struct tm tmp = { 0 };
            s = strptime (s, "%j", &tmp);
            if (tmp.tm_yday < 0)
                return NULL;
            ordinal = tmp.tm_yday;
        } else
            s = stp_iso (s, code, &m->civil);
        if (!s)
            return NULL;
        p += 2;
        run = p;
    }
    if (*run)
        s = strptime (s, run, &m->civil);
    if (!s || (ordinal >= 0 && stp_ordinal (&m->civil, ordinal) < 0))
        return NULL;
    /* A range-limited field can stop partway through an impossible day
       on some libraries. Do not accept "32" as day 3 plus a suffix. */
    if (ends_numeric && stp_digit (*s))
        return NULL;
    return s;
}

static void
stp_consider (struct stp_match *best, const struct stp_match *trial)
{
    if (!best->end || trial->end > best->end ||
        (trial->end == best->end && trial->zoned && !best->zoned))
        *best = *trial;
}

static void
stp_clock (const char *s, const struct stp_match *date,
           struct stp_match *best, int mail)
{
    static const char *const clocks[] = {
        "%I:%M:%S %p", "%I:%M %p", "%H:%M:%S", "%H:%M", NULL
    };
    for (int i = 0; clocks[i]; i++) {
        struct stp_match trial = *date;
        trial.end = strptime (s, clocks[i], &trial.civil);
        if (!trial.end || stp_digit (*trial.end))
            continue;
        stp_consider (best, &trial);
        const char *suffix = stp_space (trial.end);
        const char *zone = stp_zone (suffix, &trial);
        if (!zone && mail && isalpha ((unsigned char) *suffix))
            zone = strptime (suffix, "%Z", &trial.civil);
        if (zone) {
            trial.end = zone;
            stp_consider (best, &trial);
        }
    }
}

/* A date is itself a candidate. Every clock starts from that same date,
   even after a longer conversion has assigned some fields and failed. */
static void
stp_common (const char *input, struct stp_match *best)
{
    enum { STP_PLAIN, STP_ISO, STP_MAIL, STP_LOG };
    const struct stp_match base = *best;
    /* On a tie, prefer a short year at the end over treating the first
       one or two digits as an ancient year. A remaining digit disqualifies
       a short match, so a four-digit year is always read in full. */
    static const struct { const char *fmt; int kind; } dates[] = {
        { "%m/%d/%y", STP_PLAIN },  { "%m/%d/%Y", STP_PLAIN },
        { "%d-%m-%y", STP_PLAIN },  { "%d-%m-%Y", STP_PLAIN },
        { "%Y-%m-%d", STP_ISO },    { "%Y/%m/%d", STP_PLAIN },
        { "%d-%b-%y", STP_PLAIN },  { "%d-%b-%Y", STP_PLAIN },
        { "%d-%B-%Y", STP_PLAIN },  { "%d/%b/%Y", STP_LOG },
        { "%d %b %y", STP_MAIL },   { "%d %b %Y", STP_MAIL },
        { "%a, %d %b %y", STP_MAIL }, { "%a, %d %b %Y", STP_MAIL },
        { "%d %B %Y", STP_PLAIN },  { "%B %d, %Y", STP_PLAIN },
        { "%b %d, %Y", STP_PLAIN }, { "%b %d %Y", STP_PLAIN },
        { "%B %d %Y", STP_PLAIN },  { NULL, STP_PLAIN }
    };
    for (int i = 0; dates[i].fmt; i++) {
        struct stp_match date = base;
        const char *end = strptime (input, dates[i].fmt, &date.civil);
        if (!end || stp_digit (*end))
            continue;
        date.end = end;
        stp_consider (best, &date);
        if ((dates[i].kind == STP_ISO && *end == 'T') ||
            (dates[i].kind == STP_LOG && *end == ':'))
            stp_clock (end + 1, &date, best, 0);
        else if (isspace ((unsigned char) *end))
            stp_clock (stp_space (end), &date, best, dates[i].kind == STP_MAIL);
        if (best->end && !*best->end)
            return;
    }
    stp_clock (input, &base, best, 0);
    struct stp_match text = base;
    text.end = strptime (input, "%a %b %e %H:%M:%S %Y", &text.civil);
    if (text.end)
        stp_consider (best, &text);
}

/* Validate before either converter can normalize impossible dates. Apply
   the offset inside timegm so that an intermediate local clock reading
   just outside a 32-bit time_t range can still give a valid timestamp. */
static int
stp_seconds (const struct stp_match *m, intmax_t *result)
{
    const struct tm *want = &m->civil;
    if (want->tm_mon < 0 || want->tm_mon > 11 || want->tm_mday < 1 ||
        want->tm_mday > stp_month_days (want->tm_year, want->tm_mon) ||
        want->tm_hour < 0 || want->tm_hour > 23 || want->tm_min < 0 ||
        want->tm_min > 59 || want->tm_sec < 0 || want->tm_sec > 59)
        return -1;
    struct tm copy = *want;
    copy.tm_sec -= m->offset;
    errno = 0;
    time_t t = m->zoned ? timegm (&copy) : mktime (&copy);
    if (t == (time_t) -1 && errno == EOVERFLOW)
        return -1;
    /* Reject a skipped local hour. A return value of -1 alone is valid. */
    if (!m->zoned &&
        (copy.tm_year != want->tm_year || copy.tm_mon != want->tm_mon ||
         copy.tm_mday != want->tm_mday || copy.tm_hour != want->tm_hour ||
         copy.tm_min != want->tm_min || copy.tm_sec != want->tm_sec))
        return -1;
    *result = (intmax_t) t;
    return 0;
}

static int
stp_print (intmax_t seconds)
{
    char line[64];
    int len = snprintf (line, sizeof line, "%" PRIdMAX "\n", seconds);
    if (len < 0 || (size_t) len >= sizeof line || bos_stopped ())
        return EXECUTION_FAILURE;
    if (fflush (stdout) == 0 &&
        bos_write_all (STDOUT_FILENO, line, (size_t) len) == 0)
        return EXECUTION_SUCCESS;
    int error = errno;
    clearerr (stdout);
    if (!bos_stopped ())
        builtin_error ("write error: %s", strerror (error));
    return EXECUTION_FAILURE;
}

int
strptime_builtin (WORD_LIST *list)
{
    const char *fmt = NULL, *input;
    while ((input = bos_next_word (&list)) != NULL) {
        if (input[0] != '-' || !input[1])
            break;
        if (!strcmp (input, "--")) {
            input = bos_next_word (&list);
            break;
        }
        if (!strcmp (input, "--help")) {
            builtin_help ();
            if (fflush (stdout) == 0 && !ferror (stdout))
                return EXECUTION_SUCCESS;
            clearerr (stdout);
            return EXECUTION_FAILURE;
        }
        if (input[1] != 'f') {
            builtin_error ("%s: invalid option", input);
            builtin_usage ();
            return EX_USAGE;
        }
        fmt = input[2] ? input + 2 : bos_next_word (&list);
        if (!fmt) {
            builtin_error ("-f requires a format");
            builtin_usage ();
            return EX_USAGE;
        }
    }
    if (!input || list) {
        builtin_usage ();
        return EX_USAGE;
    }
    if (!*input)
        return EXECUTION_SUCCESS;

    tzset ();
    /* A clock without a date means today. Use one snapshot for every
       parsing attempt, including attempts on either side of midnight. */
    struct stp_match match = { 0 };
    struct tm today;
    time_t now = time (NULL);
    if (now == (time_t) -1 || !localtime_r (&now, &today)) {
        builtin_error ("cannot read the local date");
        return EXECUTION_FAILURE;
    }
    match.civil.tm_year = today.tm_year;
    match.civil.tm_mon = today.tm_mon;
    match.civil.tm_mday = today.tm_mday;
    match.civil.tm_isdst = -1;
    if (fmt) {
        char *copy = strdup (fmt);
        if (!copy) {
            builtin_error ("out of memory");
            return EXECUTION_FAILURE;
        }
        match.end = stp_explicit (input, copy, &match);
        free (copy);
    } else
        stp_common (input, &match);
    intmax_t seconds;
    if (!match.end || match.end == input || stp_seconds (&match, &seconds) < 0) {
        builtin_error ("%s: invalid date or time", input);
        return EXECUTION_FAILURE;
    }
    if (*match.end)
        builtin_error ("warning: did not consume all input: %s", match.end);
    return stp_print (seconds);
}

char *strptime_doc[] = {
    "Parse a date and time and print seconds since the epoch.",
    "",
    "Use -f FORMAT for a strptime format. Without -f, the longest matching",
    "prefix among common dates, clocks, mail and log timestamps is used.",
    "Omitted date fields come from today. Omitted clock fields are zero.",
    "A numeric %z offset or Z specifies the timezone. Times without an",
    "offset use local time. Unconsumed text produces a warning.",
    "Empty input succeeds without output.",
    NULL
};

struct builtin strptime_struct = {
    "strptime", strptime_builtin, BUILTIN_ENABLED, strptime_doc,
    "strptime [-f format] date-time", 0
};
