/* SPDX-License-Identifier: MIT */
/* git-approxidate.h - a moment, as people write one.
 *
 * "2 days ago", "yesterday noon", "last.friday", "dec 1 10:00", "2026-12-01"
 * and the forms of commits, mail and ISO 8601. What a text says of a moment is
 * taken piece by piece; what it does not say comes from the present one, and
 * words without a meaning are passed over. */

#ifndef BASH_OS_GIT_APPROXIDATE_H
#define BASH_OS_GIT_APPROXIDATE_H

#include <ctype.h>
#include <string.h>
#include <strings.h>
#include <time.h>

struct git_date_reader {
    struct tm tm;               /* year, month and day are -1 until known */
    struct tm now;              /* the present moment, broken down */
    long long number;           /* one read that has found no use yet */
    int known;                  /* something in the text had a meaning */
    long long moment;           /* the present as a number */
};

static const char *const git_date_months[] = {
    "january", "february", "march", "april", "may", "june", "july", "august",
    "september", "october", "november", "december"
};
static const char *const git_date_weekdays[] = {
    "sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"
};

/* The one of N names that the LEN letters at WORD begin, or -1. */
static int
git_date_name (const char *const *names, int n, const char *word, size_t len)
{
    for (int i = 0; len >= 3 && i < n; i++)
        if (len <= strlen (names[i]) && !strncasecmp (names[i], word, len)) return i;
    return -1;
}

static int
git_date_is (const char *word, size_t len, const char *name)
{
    return strlen (name) == len && !strncasecmp (word, name, len);
}

/* A year as one writes it: in full, or its last two digits. -1 for none. */
static int
git_date_year (long long n)
{
    if (n > 1969 && n < 2100) return (int) n - 1900;
    if (n > 69 && n < 100) return (int) n;
    if (n > 0 && n < 38) return (int) n + 100;
    return -1;
}

/* Take what is not known yet of the day from the present, go SECONDS back
   and fill in all of TM. */
static time_t
git_date_settle (struct git_date_reader *in, long long seconds)
{
    if (in->tm.tm_mday < 0) in->tm.tm_mday = in->now.tm_mday;
    if (in->tm.tm_mon < 0) in->tm.tm_mon = in->now.tm_mon;
    if (in->tm.tm_year < 0) {
        in->tm.tm_year = in->now.tm_year;
        if (in->tm.tm_mon > in->now.tm_mon) in->tm.tm_year--;
    }
    /* Summer time stays as it is at present, as in git. */
    time_t at = mktime (&in->tm) - (time_t) seconds;
    localtime_r (&at, &in->tm);
    return at;
}

/* A number that nothing has claimed: a day, a month or a year, by its size
   and by what is still open. */
static void
git_date_place (struct git_date_reader *in)
{
    long long n = in->number;
    in->number = 0;
    if (n > 0 && n < 32 && in->tm.tm_mday < 0) in->tm.tm_mday = (int) n;
    else if (n > 0 && n < 13 && in->tm.tm_mon < 0) in->tm.tm_mon = (int) n - 1;
    else if (in->tm.tm_year < 0) in->tm.tm_year = git_date_year (n);
}

/* Set the day to YEAR-MONTH-DAY when that can be one; YEAR -1 is not told.
   Where the order of the three is a guess, a day that lies more than ten ahead
   is no good one. */
static int
git_date_day (struct git_date_reader *in, long long year, long long month, long long day,
              int guess)
{
    struct tm tm = in->tm;
    if (month < 1 || month > 12 || day < 1 || day > 31) return 0;
    tm.tm_mon = (int) month - 1;
    tm.tm_mday = (int) day;
    if (year != -1 && (tm.tm_year = git_date_year (year)) < 0) {
        /* The day stays noted where only the year is out of reach. */
        tm.tm_year = in->tm.tm_year;
        if (!guess) in->tm = tm;
        return 0;
    }
    if (guess) {
        struct tm probe = tm;
        if (year == -1) probe.tm_year = in->now.tm_year;
        if ((long long) timegm (&probe) > in->moment + 10 * 86400) return 0;
    }
    in->tm = tm;
    return 1;
}

/* Digits, and those tied to them by ':', '-', '/' or '.'. Returns what is
   behind the part that has been read. */
static const char *
git_date_digits (struct git_date_reader *in, const char *text)
{
    char *end, *next;
    long long n = strtoll (text, &end, 10), second, third = -1;
    if (strchr (":-/.", *end) && *end && isdigit ((unsigned char) end[1])) {
        char mark = *end;
        second = strtoll (end + 1, &next, 10);
        if (*next == mark && isdigit ((unsigned char) next[1])) third = strtoll (next + 1, &next, 10);
        if (mark == ':') {
            if (n < 25 && second < 60 && third <= 60) {
                git_date_place (in);
                in->tm.tm_hour = (int) n;
                in->tm.tm_min = (int) second;
                in->tm.tm_sec = third < 0 ? 0 : (int) third;
                return next;
            }
        } else if ((n > 69 && third >= 0 && (git_date_day (in, n, second, third, 0) ||
                                             git_date_day (in, n, third, second, 0))) ||
                   (n <= 69 && mark != '.' && git_date_day (in, third, n, second, 1)) ||
                   (n <= 69 && git_date_day (in, third, second, n, 1)) ||
                   (n <= 69 && mark == '.' && git_date_day (in, third, n, second, 1))) {
            in->number = 0;
            return next;
        }
    }
    git_date_place (in);
    in->number = end - text < 3 || end - text == 4 || n > 99 ? n : 0;
    return end;
}

/* Go back to HOUR sharp, on the day before when it is still to come. */
static void
git_date_hour (struct git_date_reader *in, int hour)
{
    git_date_place (in);
    if (in->tm.tm_hour < hour) git_date_settle (in, 86400);
    in->tm.tm_hour = hour;
    in->tm.tm_min = in->tm.tm_sec = 0;
}

/* What a word means; 0 when it is none that is known. */
static int
git_date_word (struct git_date_reader *in, const char *word, size_t len)
{
    static const char *const counts[] = { "zero", "one", "two", "three", "four", "five", "six",
                                          "seven", "eight", "nine", "ten" };
    static const struct { const char *name; long seconds; } units[] = {
        { "seconds", 1 }, { "minutes", 60 }, { "hours", 3600 }, { "days", 86400 },
        { "weeks", 7 * 86400 }
    };
    int which = git_date_name (git_date_months, 12, word, len);
    if (which >= 0) { in->tm.tm_mon = which; return 1; }
    if (git_date_is (word, len, "yesterday")) {
        in->number = 0;
        git_date_settle (in, 86400);
        return 1;
    }
    if (git_date_is (word, len, "now")) {
        in->number = 0;
        git_date_settle (in, 0);
        return 1;
    }
    if (git_date_is (word, len, "midnight")) { git_date_hour (in, 0); return 1; }
    if (git_date_is (word, len, "noon")) { git_date_hour (in, 12); return 1; }
    if (git_date_is (word, len, "tea")) { git_date_hour (in, 17); return 1; }
    if (git_date_is (word, len, "never")) {
        time_t start = 0;
        localtime_r (&start, &in->tm);
        in->number = 0;
        return 1;
    }
    int after = git_date_is (word, len, "pm");
    if (after || git_date_is (word, len, "am")) {
        /* The hour is the number in front, or that of the time told before. */
        if (in->number) {
            in->tm.tm_hour = (int) (in->number % 12);
            in->tm.tm_min = in->tm.tm_sec = 0;
            in->number = 0;
        }
        in->tm.tm_hour = in->tm.tm_hour % 12 + (after ? 12 : 0);
        return 1;
    }
    for (int i = 1; i < 11; i++)
        if (git_date_is (word, len, counts[i])) {
            if (!in->number) in->number = i;
            return 1;
        }
    if (git_date_is (word, len, "last")) {
        if (!in->number) in->number = 1;
        return 1;
    }
    long long n = in->number;
    for (size_t i = 0; i < sizeof units / sizeof *units; i++) {
        size_t whole = strlen (units[i].name);
        if ((len != whole && len != whole - 1) || strncasecmp (word, units[i].name, len)) continue;
        if (n) git_date_settle (in, n * units[i].seconds);
        in->number = 0;
        return n != 0;
    }
    if ((which = git_date_name (git_date_weekdays, 7, word, len)) >= 0 ||
        (len > 6 && tolower ((unsigned char) word[len - 1]) == 's' &&
         (which = git_date_name (git_date_weekdays, 7, word, len - 1)) >= 0)) {
        if (!n) return 0;
        int back = in->tm.tm_wday - which;
        in->number = 0;
        if (back <= 0) back += 7;
        git_date_settle (in, (back + 7 * (n - 1)) * 86400);
        return 1;
    }
    int years = !strncasecmp (word, "years", len) && len >= 4;
    if (n && (years || (!strncasecmp (word, "months", len) && len >= 5))) {
        git_date_settle (in, 0);
        if (years) in->tm.tm_year -= (int) n;
        else {
            long long month = in->tm.tm_mon - n, back = month < 0 ? (11 - month) / 12 : 0;
            in->tm.tm_mon = (int) (month + back * 12);
            in->tm.tm_year -= (int) back;
        }
        in->number = 0;
        return 1;
    }
    return 0;
}

/* The hours that the name of a zone stands for, or 99. */
static int
git_date_zone (const char *word, size_t len)
{
    static const struct { char name[5]; signed char hours; } zones[] = {
        { "IDLW", -12 }, { "NT", -11 }, { "CAT", -10 }, { "HST", -10 }, { "HDT", -9 },
        { "YST", -9 }, { "YDT", -8 }, { "PST", -8 }, { "PDT", -7 }, { "MST", -7 },
        { "MDT", -6 }, { "CST", -6 }, { "CDT", -5 }, { "EST", -5 }, { "EDT", -4 },
        { "AST", -3 }, { "ADT", -2 }, { "WAT", -1 }, { "GMT", 0 }, { "UTC", 0 }, { "Z", 0 },
        { "WET", 0 }, { "BST", 1 }, { "CET", 1 }, { "MET", 1 }, { "MEWT", 1 }, { "FWT", 1 },
        { "MEST", 2 }, { "CEST", 2 }, { "MESZ", 2 }, { "FST", 2 }, { "EET", 2 }, { "EEST", 3 },
        { "WAST", 7 }, { "WADT", 8 }, { "CCT", 8 }, { "JST", 9 }, { "EAST", 10 }, { "GST", 10 },
        { "EADT", 11 }, { "NZT", 12 }, { "NZST", 12 }, { "IDLE", 12 }, { "NZDT", 13 }
    };
    for (size_t i = 0; i < sizeof zones / sizeof *zones; i++)
        if (git_date_is (word, len, zones[i].name)) return zones[i].hours;
    return 99;
}

/* "+0100", "+01:00" and "+01": seconds east of Greenwich. What is behind it,
   or NULL when it is none. */
static const char *
git_date_offset (const char *text, long *east)
{
    size_t digits = strspn (text + 1, "0123456789");
    int hours, minutes = 0;
    const char *end = text + 1 + digits;
    if (digits != 2 && digits != 4) return NULL;
    hours = (text[1] - '0') * 10 + text[2] - '0';
    if (digits == 4) minutes = (text[3] - '0') * 10 + text[4] - '0';
    else if (*end == ':' && strspn (end + 1, "0123456789") == 2) {
        minutes = (end[1] - '0') * 10 + end[2] - '0';
        end += 3;
    }
    if (hours > 23 || minutes > 59) return NULL;
    *east = (hours * 3600L + minutes * 60) * (*text == '-' ? -1 : 1);
    return end;
}

/* TEXT as a whole date with a time, as commits, mail and ISO 8601 write it, or
   as seconds since 1970. Returns 0 when it is not one. */
static int
git_date_strict (const char *text, long long now, long long *out)
{
    struct git_date_reader in;
    time_t moment = (time_t) now;
    long east = 0;
    int zoned = 0, timed = 0;
    if (*text == '@') {
        size_t n = strspn (text + 1, "0123456789");
        const char *sign = text + 1 + n + 1;
        if (n && n < 19 && text[1 + n] == ' ' && (*sign == '+' || *sign == '-') &&
            strspn (sign + 1, "0123456789") == 4 && !sign[5]) {
            *out = strtoll (text + 1, NULL, 10);
            return 1;
        }
    }
    memset (&in, 0, sizeof in);
    gmtime_r (&moment, &in.now);
    in.tm.tm_year = in.tm.tm_mon = in.tm.tm_mday = -1;
    while (*text) {
        size_t len = 0;
        const char *behind;
        if (isdigit ((unsigned char) *text)) {
            char *end;
            long long n = strtoll (text, &end, 10);
            len = (size_t) (end - text);
            if (n >= 100000000 && !timed && in.tm.tm_year < 0 && n < 4102444800LL) {
                *out = n;
                return 1;
            }
            if (strchr (":-/.", *end) && *end && isdigit ((unsigned char) end[1])) {
                int hour = in.tm.tm_hour;
                in.tm.tm_hour = -1;
                /* No day is too far ahead, unless the time stood before it. */
                in.moment = timed ? now : 1LL << 60;
                behind = git_date_digits (&in, text);
                if (in.tm.tm_hour >= 0) {
                    timed = 1;
                    /* Parts of a second count for nothing. */
                    if (*behind == '.') behind += 1 + strspn (behind + 1, "0123456789");
                }
                else in.tm.tm_hour = hour;
                in.number = 0;
                if (behind > end) { text = behind; continue; }
            } else if (len == 8 && git_date_day (&in, n / 10000, n / 100 % 100, n % 100, 0)) ;
            else if (len == 6 && in.tm.tm_year >= 0 && !timed && n / 10000 < 25 &&
                     n / 100 % 100 < 60 && n % 100 <= 60) {
                in.tm.tm_hour = (int) (n / 10000);
                in.tm.tm_min = (int) (n / 100 % 100);
                in.tm.tm_sec = (int) (n % 100);
                timed = 1;
            } else if (len == 4 && in.tm.tm_year < 0) in.tm.tm_year = git_date_year (n);
            else if (len < 3 && n > 0 && n < 32 && in.tm.tm_mday < 0) in.tm.tm_mday = (int) n;
            else if (len == 2 && in.tm.tm_year < 0) in.tm.tm_year = git_date_year (n);
            text = end;
            continue;
        }
        if ((*text == '+' || *text == '-') && timed && (behind = git_date_offset (text, &east))) {
            zoned = 1;
            text = behind;
            continue;
        }
        if ((*text == '+' || *text == '-') && timed && isdigit ((unsigned char) text[1])) {
            text += 1 + strspn (text + 1, "0123456789:");
            continue;
        }
        while (isalpha ((unsigned char) text[len])) len++;
        if (len) {
            int month = git_date_name (git_date_months, 12, text, len), hours = 99;
            int after = git_date_is (text, len, "pm");
            size_t digits = strspn (text + len, "0123456789");
            if (month >= 0) in.tm.tm_mon = month;
            else if (after || git_date_is (text, len, "am"))
                in.tm.tm_hour = in.tm.tm_hour % 12 + (after ? 12 : 0);
            else if (git_date_is (text, len, "t") && !timed && (digits == 2 || digits == 4 || digits == 6) &&
                     text[1 + digits] != ':') {
                long n = strtol (text + 1, NULL, 10);
                for (size_t i = digits; i < 6; i += 2) n *= 100;
                if (n / 10000 < 25 && n / 100 % 100 < 60 && n % 100 <= 60) {
                    in.tm.tm_hour = (int) (n / 10000);
                    in.tm.tm_min = (int) (n / 100 % 100);
                    in.tm.tm_sec = (int) (n % 100);
                    timed = 1;
                }
                len += digits;
            } else if (!digits && (hours = git_date_zone (text, len)) != 99) {
                east = hours * 3600L;
                zoned = 1;
            }
        }
        text += len ? len : 1;
    }
    if (!timed || in.tm.tm_year < 0 || in.tm.tm_mon < 0 || in.tm.tm_mday < 0) return 0;
    in.tm.tm_isdst = -1;
    long long at = zoned ? (long long) timegm (&in.tm) - east : (long long) mktime (&in.tm);
    if (at < 0) return 0;
    *out = at;
    return 1;
}

/* The moment TEXT speaks of, NOW being the present. *KNOWN: it says anything
   at all; without that the answer is NOW. */
static long long
git_approxidate_at (const char *text, long long now, int *known)
{
    struct git_date_reader in;
    time_t moment = (time_t) now;
    long long whole;
    tzset ();
    if (known) *known = 1;
    if (git_date_strict (text, now, &whole)) return whole;
    memset (&in, 0, sizeof in);
    in.moment = now;
    localtime_r (&moment, &in.now);
    in.tm = in.now;
    in.tm.tm_year = in.tm.tm_mon = in.tm.tm_mday = -1;
    while (*text) {
        if (isdigit ((unsigned char) *text)) {
            text = git_date_digits (&in, text);
            in.known = 1;
            continue;
        }
        size_t len = 0;
        while (isalpha ((unsigned char) text[len])) len++;
        if (len && !isdigit ((unsigned char) text[len])) in.known |= git_date_word (&in, text, len);
        text += len ? len : 1;
    }
    if (known) *known = in.known;
    git_date_place (&in);
    return (long long) git_date_settle (&in, 0);
}

#endif /* BASH_OS_GIT_APPROXIDATE_H */
