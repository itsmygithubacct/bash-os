/* SPDX-License-Identifier: MIT */
/* at.c - small at(1)-shaped scheduler loadable for bash-os.
 *
 *   at TIME          read a script from stdin and schedule it
 *   at -l [JOB...]   list queued jobs
 *   at -r JOB...     remove queued jobs
 *   at -c JOB...     print queued jobs
 *
 * Jobs live under ${BASHCRON_SPOOL_DIR:-/var/spool/cron}/atjobs.
 * bat_parse_time describes TIME.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <pwd.h>

#include "loadables.h"
#include "cron-access.h"

#include "at_job.h"

extern char *this_command_name;

/* TIME, read as Debian's at reads it (r134-a6-004). The words are joined and
   split into tokens, the longest that fits first, so "now+1day", "noon UTC"
   and "9.30am" need no particular spacing. Then one of
       now [INCREMENT]
       TIME [UTC] [DATE] [INCREMENT]
       DATE [INCREMENT]
   @SECONDS, a time since 1970, is this system's own addition. */
enum bat_kind {
    BAT_END, BAT_CHAR, BAT_NOW, BAT_CLOCK, BAT_HALF, BAT_UTC, BAT_TODAY, BAT_TOMORROW, BAT_NEXT,
    BAT_PERIOD, BAT_MONTH, BAT_WEEKDAY, BAT_INT, BAT_FOUR, BAT_DIGITS, BAT_HOURMIN, BAT_YMD, BAT_DMY
};

struct bat_parse {
    const char *p;              /* what follows the token */
    enum bat_kind kind;
    int value;                  /* of a word, see bat_words */
    const char *tok;            /* the token, or the last one at the end */
    int len;
    struct tm now, tm;
    int utc;
    int now_word, time_only;    /* "now"; a time of day with no date */
    int year_given;
    int by_clock;               /* the increment is in minutes or hours */
};

/* PERIOD values: minutes, or -months. */
static const struct { const char *name; enum bat_kind kind; int value; } bat_words[] = {
    { "now", BAT_NOW, 0 }, { "noon", BAT_CLOCK, 12 }, { "midnight", BAT_CLOCK, 0 },
    { "teatime", BAT_CLOCK, 16 }, { "am", BAT_HALF, 0 }, { "pm", BAT_HALF, 12 }, { "utc", BAT_UTC, 0 },
    { "today", BAT_TODAY, 0 }, { "tomorrow", BAT_TOMORROW, 0 }, { "next", BAT_NEXT, 0 },
    { "min", BAT_PERIOD, 1 }, { "minute", BAT_PERIOD, 1 }, { "minutes", BAT_PERIOD, 1 },
    { "hour", BAT_PERIOD, 60 }, { "hours", BAT_PERIOD, 60 }, { "day", BAT_PERIOD, 1440 },
    { "days", BAT_PERIOD, 1440 }, { "week", BAT_PERIOD, 10080 }, { "weeks", BAT_PERIOD, 10080 },
    { "month", BAT_PERIOD, -1 }, { "months", BAT_PERIOD, -1 }, { "year", BAT_PERIOD, -12 },
    { "years", BAT_PERIOD, -12 },
    { "jan", BAT_MONTH, 0 }, { "january", BAT_MONTH, 0 }, { "feb", BAT_MONTH, 1 }, { "february", BAT_MONTH, 1 },
    { "mar", BAT_MONTH, 2 }, { "march", BAT_MONTH, 2 }, { "apr", BAT_MONTH, 3 }, { "april", BAT_MONTH, 3 },
    { "may", BAT_MONTH, 4 }, { "jun", BAT_MONTH, 5 }, { "june", BAT_MONTH, 5 }, { "jul", BAT_MONTH, 6 },
    { "july", BAT_MONTH, 6 }, { "aug", BAT_MONTH, 7 }, { "august", BAT_MONTH, 7 }, { "sep", BAT_MONTH, 8 },
    { "september", BAT_MONTH, 8 }, { "oct", BAT_MONTH, 9 }, { "october", BAT_MONTH, 9 },
    { "nov", BAT_MONTH, 10 }, { "november", BAT_MONTH, 10 }, { "dec", BAT_MONTH, 11 },
    { "december", BAT_MONTH, 11 },
    { "sun", BAT_WEEKDAY, 0 }, { "sunday", BAT_WEEKDAY, 0 }, { "mon", BAT_WEEKDAY, 1 },
    { "monday", BAT_WEEKDAY, 1 }, { "tue", BAT_WEEKDAY, 2 }, { "tuesday", BAT_WEEKDAY, 2 },
    { "wed", BAT_WEEKDAY, 3 }, { "wednesday", BAT_WEEKDAY, 3 }, { "thu", BAT_WEEKDAY, 4 },
    { "thursday", BAT_WEEKDAY, 4 }, { "fri", BAT_WEEKDAY, 5 }, { "friday", BAT_WEEKDAY, 5 },
    { "sat", BAT_WEEKDAY, 6 }, { "saturday", BAT_WEEKDAY, 6 }
};

static int
bat_digits (const char *s)
{
    int n = 0;
    while (isdigit ((unsigned char) s[n])) n++;
    return n;
}

/* The length of A SEP B SEP C at S, where A has up to A_MAX digits (or just
   two or four when YEAR_FIRST) and the year has two or four. 0 if none. */
static int
bat_dated (const char *s, char sep, int year_first)
{
    int a = bat_digits (s);
    if (year_first ? a != 2 && a != 4 : a < 1 || a > 2) return 0;
    if (s[a] != sep) return 0;
    const char *m = s + a + 1;
    int b = bat_digits (m);
    if (b < 1 || b > 2 || m[b] != sep) return 0;
    const char *t = m + b + 1;
    int c = bat_digits (t);
    if (year_first) c = c > 2 ? 2 : c;
    else c = c >= 4 ? 4 : c >= 2 ? 2 : 0;
    return c ? (int) (t + c - s) : 0;
}

static void
bat_next (struct bat_parse *b)
{
    const char *s = b->p + strspn (b->p, " \t\n");
    if (!*s) {                  /* an error here names the token before */
        b->kind = BAT_END;
        return;
    }
    b->tok = s;
    b->kind = BAT_CHAR;
    b->len = 1;
    b->value = 0;
    int n = bat_digits (s);
    if (n) {
        b->len = n;
        b->kind = n <= 2 ? BAT_INT : n == 4 ? BAT_FOUR : BAT_DIGITS;
        int l;
        if (n <= 2 && s[n] && strchr (":'.,hH", s[n]) && bat_digits (s + n + 1) >= 2) {
            b->len = n + 3;
            b->kind = BAT_HOURMIN;
        }
        if ((l = bat_dated (s, '.', 0)) > b->len) {
            b->len = l;
            b->kind = BAT_DMY;
        }
        if ((l = bat_dated (s, '-', 1)) > b->len) {
            b->len = l;
            b->kind = BAT_YMD;
        }
        if (b->kind == BAT_INT || b->kind == BAT_FOUR) b->value = atoi (s);
    } else
        for (size_t i = 0; i < sizeof bat_words / sizeof *bat_words; i++) {
            int l = (int) strlen (bat_words[i].name);
            if (l > b->len && !strncasecmp (s, bat_words[i].name, (size_t) l)) {
                b->len = l;
                b->kind = bat_words[i].kind;
                b->value = bat_words[i].value;
            }
        }
    b->p = s + b->len;
}

static int
bat_bad (const struct bat_parse *b, const char *what)
{
    if (b->tok) fprintf (stderr, "%s. Last token seen: %.*s\n", what, b->len, b->tok);
    return -1;
}

static int bat_syntax (const struct bat_parse *b) { return bat_bad (b, "syntax error"); }

static int
bat_set_clock (struct bat_parse *b, int hour, int min)
{
    if (hour > 24) return bat_bad (b, "Problem in hours specification");
    if (min > 60) return bat_bad (b, "Problem in minutes specification");
    b->tm.tm_hour = hour;
    b->tm.tm_min = min;
    return 0;
}

static int
bat_set_year (struct bat_parse *b, int year, int digits)
{
    if (digits <= 2) year += year < 70 ? 2000 : 1900;
    b->tm.tm_year = year - 1900;
    b->year_given = 1;
    return 0;
}

/* Day and month of a date written in one token, checked against the month. */
static int
bat_set_whole (struct bat_parse *b, int year, int year_digits, int mon, int day)
{
    static const int days[] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (mon < 1 || mon > 12) return bat_bad (b, "Error in month number");
    bat_set_year (b, year, year_digits);
    year = b->tm.tm_year + 1900;
    int leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    if (day < 1 || day > days[mon - 1] || (mon == 2 && day == 29 && !leap))
        return bat_bad (b, "Error in day of month");
    b->tm.tm_mon = mon - 1;
    b->tm.tm_mday = day;
    return 0;
}

static int
bat_set_day (struct bat_parse *b, int day)
{
    if (day < 1 || day > 31) return bat_bad (b, "Error in day of month");
    b->tm.tm_mday = day;
    return 0;
}

static int
bat_is_year (const struct bat_parse *b)
{
    return b->kind == BAT_FOUR || (b->kind == BAT_INT && b->len == 2);
}

static void
bat_add (struct bat_parse *b, int count, int period)
{
    if (period < 0) b->tm.tm_mon += count * -period;
    else if (period >= 1440) b->tm.tm_mday += count * (period / 1440);
    else if (period == 60) b->tm.tm_hour += count;
    else b->tm.tm_min += count;
}

/* MONTH/DAY/YEAR and DAY MONTH [YEAR], after their first number. */
static int
bat_from_int (struct bat_parse *b, int first)
{
    if (b->kind == BAT_CHAR && *b->tok == '/') {
        if (first < 1 || first > 12) return bat_bad (b, "Error in month number");
        b->tm.tm_mon = first - 1;
        bat_next (b);
        if (b->kind != BAT_INT) return bat_syntax (b);
        if (bat_set_day (b, b->value) < 0) return -1;
        bat_next (b);
        if (b->kind != BAT_CHAR || *b->tok != '/') return bat_syntax (b);
        bat_next (b);
        if (!bat_is_year (b)) return bat_syntax (b);
        bat_set_year (b, b->value, b->len);
        bat_next (b);
        return 0;
    }
    if (bat_set_day (b, first) < 0) return -1;
    if (b->kind != BAT_MONTH) return bat_syntax (b);
    b->tm.tm_mon = b->value;
    bat_next (b);
    if (bat_is_year (b)) {
        bat_set_year (b, b->value, b->len);
        bat_next (b);
    }
    return 0;
}

static int
bat_date (struct bat_parse *b)
{
    const char *s = b->tok;
    int first, day, n;
    switch (b->kind) {
    case BAT_TODAY:
        break;
    case BAT_TOMORROW:
        b->tm.tm_mday++;
        break;
    case BAT_NEXT:
        bat_next (b);
        if (b->kind == BAT_PERIOD) {
            bat_add (b, 1, b->value);
            break;
        }
        if (b->kind != BAT_WEEKDAY) return bat_syntax (b);
        /* fall through */
    case BAT_WEEKDAY:           /* the next one, never today */
        b->tm.tm_mday += (b->value - b->now.tm_wday + 6) % 7 + 1;
        break;
    case BAT_YMD:
        first = atoi (s);
        n = bat_digits (s);
        s += n + 1;
        day = atoi (s + bat_digits (s) + 1);
        /* The token may stop within a longer run of digits. */
        if (bat_digits (s + bat_digits (s) + 1) > 2) day = (b->tok[b->len - 2] - '0') * 10 + b->tok[b->len - 1] - '0';
        if (bat_set_whole (b, first, n, atoi (s), day) < 0) return -1;
        break;
    case BAT_DMY:
        day = atoi (s);
        s += bat_digits (s) + 1;
        first = atoi (s);
        s += bat_digits (s) + 1;
        n = (int) (b->tok + b->len - s);
        char year[5];
        snprintf (year, sizeof year, "%.*s", n, s);
        if (bat_set_whole (b, atoi (year), n, first, day) < 0) return -1;
        break;
    case BAT_DIGITS:            /* [M]MDDYY or [M]MDDYYYY */
        if (b->len < 5 || b->len > 8) return bat_syntax (b);
        char date[9];
        snprintf (date, sizeof date, "%.*s", (int) b->len, s);
        n = atoi (date);
        first = b->len <= 6 ? 100 : 10000;
        day = n / first % 100;
        if (n / first / 100 < 1 || n / first / 100 > 12) return bat_bad (b, "Error in month number");
        if (bat_set_day (b, day) < 0) return -1;
        b->tm.tm_mon = n / first / 100 - 1;
        bat_set_year (b, n % first, b->len <= 6 ? 2 : 4);
        break;
    case BAT_MONTH:
        b->tm.tm_mon = b->value;
        bat_next (b);
        if (b->kind != BAT_INT) return bat_syntax (b);
        if (bat_set_day (b, b->value) < 0) return -1;
        bat_next (b);
        if (b->kind == BAT_CHAR && *b->tok == ',') {
            bat_next (b);
            if (!bat_is_year (b)) return bat_syntax (b);
        }
        if (!bat_is_year (b)) return 0;
        bat_set_year (b, b->value, b->len);
        break;
    case BAT_INT:
        first = b->value;
        bat_next (b);
        return bat_from_int (b, first);
    default:
        return bat_syntax (b);
    }
    bat_next (b);
    return 0;
}

static int
bat_half_day (struct bat_parse *b)
{
    if (b->kind != BAT_HALF) return 0;
    if (b->tm.tm_hour > 12)
        return bat_bad (b, b->value ? "Hour too large for PM" : "Hour too large for AM");
    b->tm.tm_hour = b->tm.tm_hour % 12 + b->value;
    bat_next (b);
    return 0;
}

/* The whole of it, up to the increment. */
static int
bat_moment (struct bat_parse *b)
{
    const char *s = b->tok;
    int n;
    switch (b->kind) {
    case BAT_NOW:
        b->now_word = 1;
        bat_next (b);
        return 0;
    case BAT_CLOCK:
        b->tm.tm_hour = b->value;
        b->tm.tm_min = 0;
        bat_next (b);
        break;
    case BAT_HOURMIN:
        n = bat_digits (s);
        if (bat_set_clock (b, atoi (s), (s[n + 1] - '0') * 10 + s[n + 2] - '0') < 0) return -1;
        bat_next (b);
        if (bat_half_day (b) < 0) return -1;
        break;
    case BAT_FOUR:
        if (bat_set_clock (b, b->value / 100, b->value % 100) < 0) return -1;
        bat_next (b);
        break;
    case BAT_INT:
        n = b->value;
        bat_next (b);
        if (b->kind != BAT_HALF) return bat_from_int (b, n);
        b->tm.tm_hour = n;
        b->tm.tm_min = 0;
        if (bat_half_day (b) < 0) return -1;
        break;
    default:
        return bat_date (b);
    }
    if (b->kind == BAT_UTC) bat_next (b);
    if (b->kind == BAT_END || (b->kind == BAT_CHAR && strchr ("+-", *b->tok))) {
        b->time_only = 1;
        return 0;
    }
    return bat_date (b);
}

static time_t
bat_mktime (const struct bat_parse *b, struct tm *tm)
{
    tm->tm_isdst = b->utc ? 0 : -1;
    return b->utc ? timegm (tm) : mktime (tm);
}

/* Returns 0, -1 for a time that cannot be read (reported, all but at's last
   line), or -2 for one that has passed. */
static int
bat_parse_time (const char *given, time_t *out)
{
    time_t now = time (NULL);
    if (*given == '@') {
        char *end;
        errno = 0;
        long long v = strtoll (given + 1, &end, 10);
        if (isdigit ((unsigned char) given[1]) && !*end && !errno && (long long) (time_t) v == v) {
            *out = (time_t) v;
            return 0;
        }
    }
    struct bat_parse b;
    /* The zone comes after the time it belongs to, so look for it first. */
    for (int utc = 0; ; utc = 1) {
        memset (&b, 0, sizeof b);
        b.p = given;
        b.utc = utc;
        if (!(utc ? gmtime_r (&now, &b.now) : localtime_r (&now, &b.now))) return -1;
        if (utc) break;
        do bat_next (&b); while (b.kind != BAT_END && b.kind != BAT_UTC);
        if (b.kind != BAT_UTC) {
            b.p = given;
            b.tok = NULL;
            break;
        }
    }
    b.tm = b.now;
    b.tm.tm_sec = 0;
    bat_next (&b);
    if (bat_moment (&b) < 0) return -1;
    if (b.kind == BAT_CHAR && strchr ("+-", *b.tok)) {
        int sign = *b.tok == '-' ? -1 : 1;
        bat_next (&b);
        if (b.kind != BAT_INT && b.kind != BAT_FOUR && b.kind != BAT_DIGITS) return bat_syntax (&b);
        long count = strtol (b.tok, NULL, 10);
        bat_next (&b);
        if (b.kind != BAT_PERIOD) return bat_syntax (&b);
        if (count > INT_MAX / 16) return bat_bad (&b, "Number too large");
        bat_add (&b, sign * (int) count, b.value);
        b.by_clock = b.value > 0 && b.value <= 60;
        bat_next (&b);
    }
    if (b.kind != BAT_END) return bat_syntax (&b);

    time_t t = bat_mktime (&b, &b.tm);
    if (!b.now_word && b.tm.tm_year == b.now.tm_year) {
        int days = b.tm.tm_yday - b.now.tm_yday;
        if (days < 0 && !b.year_given && !(b.time_only && b.by_clock))
            b.tm.tm_year++;             /* a date without a year is the next such */
        else if (days == 0 && b.time_only && t < now)
            b.tm.tm_mday++;             /* a time alone is the next such */
        t = bat_mktime (&b, &b.tm);
    }
    if (t < now - now % 60) return -2;
    *out = t;
    return 0;
}

/* -t [[CC]YY]MMDDhhmm[.ss] (x6-040). */
static int
bat_parse_stamp (const char *s, time_t *out)
{
    size_t len = strlen (s), digits = strcspn (s, ".");
    int sec = 0;
    if (digits < len) {
        if (len - digits != 3 || !isdigit ((unsigned char) s[digits + 1]) ||
            !isdigit ((unsigned char) s[digits + 2]))
            return -1;
        sec = (s[digits + 1] - '0') * 10 + (s[digits + 2] - '0');
    }
    if (digits != 8 && digits != 10 && digits != 12)
        return -1;
    int v[6] = { 0 };
    for (size_t k = 0; k < digits; k++)
        if (!isdigit ((unsigned char) s[k])) return -1;
    const char *p = s;
    struct tm tm;
    time_t now = time (NULL);
    localtime_r (&now, &tm);
    int year = tm.tm_year + 1900;
    if (digits == 12) {
        year = 0;
        for (int k = 0; k < 4; k++) year = year * 10 + (*p++ - '0');
    } else if (digits == 10) {
        int yy = (p[0] - '0') * 10 + (p[1] - '0');
        p += 2;
        year = yy < 69 ? 2000 + yy : 1900 + yy;
    }
    for (int k = 0; k < 4; k++, p += 2)
        v[k] = (p[0] - '0') * 10 + (p[1] - '0');
    if (v[0] < 1 || v[0] > 12 || v[1] < 1 || v[1] > 31 || v[2] > 23 || v[3] > 59 || sec > 59)
        return -1;
    memset (&tm, 0, sizeof tm);
    tm.tm_year = year - 1900;
    tm.tm_mon = v[0] - 1;
    tm.tm_mday = v[1];
    tm.tm_hour = v[2];
    tm.tm_min = v[3];
    tm.tm_sec = sec;
    tm.tm_isdst = -1;
    time_t t = mktime (&tm);
    if (tm.tm_mday != v[1])     /* no such day in the month */
        return -1;
    *out = t;
    return 0;
}

static int
bat_job_path (const char *jobid, char *buf, size_t buflen)
{
    if (!jobid || !*jobid || strchr (jobid, '/') || strstr (jobid, ".."))
        return -1;
    char dir[PATH_MAX];
    if (bat_at_dir (dir, sizeof dir) < 0)
        return -1;
    return snprintf (buf, buflen, "%s/%s.job", dir, jobid) < (int) buflen ? 0 : -1;
}

static int
bat_output_status (int bad)
{
    if (fflush (stdout) == EOF || ferror (stdout)) bad = 1;
    if (bad) clearerr (stdout);
    return bad ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

static int
bat_name_cmp (const void *a, const void *b)
{
    const char *x = *(const char *const *) a, *y = *(const char *const *) b;
    char *ex, *ey;
    unsigned long long nx = strtoull (x, &ex, 10), ny = strtoull (y, &ey, 10);
    if (nx != ny) return nx < ny ? -1 : 1;
    return strcmp (x, y);
}

/* What at -l is to show: a queue or 0, jobs or NULL, and the time format. */
struct bat_select { char queue; WORD_LIST *jobs; const char *format; };

static int
bat_print_entry (const struct bat_select *want, const char *id, int idlen, long long run_at, char q, const char *user)
{
    time_t t = (time_t) run_at;
    struct tm tm;
    char when[1024] = "";
    int named = !want->jobs;
    for (WORD_LIST *l = want->jobs; l && !named; l = l->next)
        named = !strncmp (l->word->word, id, (size_t) idlen) && !l->word->word[idlen];
    if (!named || (want->queue && q != want->queue)) return 0;
    if (localtime_r (&t, &tm) && strftime (when, sizeof when, want->format, &tm) == 0) when[0] = '\0';
    return printf ("%.*s\t%s %c %s\n", idlen, id, when, q, user) < 0;
}

/* Through the helper: one "ID RUN_AT QUEUE USER" line per job the caller
   owns, already in job order. */
static int
bat_list_helper (const char *helper, const struct bat_select *want)
{
    char q[2] = { want->queue, 0 }, *out = NULL;
    char *argv[] = { (char *) "at-spool", (char *) "list", isalpha ((unsigned char) q[0]) ? q : NULL, NULL };
    int rc = bat_run_helper (helper, argv, NULL, 0, &out);
    int bad = rc != 0 || !out;
    for (char *line = out, *nl; line && *line; line = nl ? nl + 1 : line + strlen (line)) {
        nl = strchr (line, '\n');
        if (nl) *nl = 0;
        char id[64], user[256], qq;
        long long run_at;
        if (sscanf (line, "%63s %lld %c %255s", id, &run_at, &qq, user) == 4)
            bad |= bat_print_entry (want, id, (int) strlen (id), run_at, qq, user);
        if (!nl) break;
    }
    free (out);
    return bat_output_status (bad);
}

/* atq's listing: job number, scheduled time, queue and owner, for the
   jobs WANT selects (x6-019, x6-041). The owner is the
   job file's owner, which is who the job runs as. */
static int
bat_list (const struct bat_select *want)
{
    const char *helper = bat_helper ();
    if (helper)
        return bat_list_helper (helper, want);
    char dir[PATH_MAX];
    if (bat_at_dir (dir, sizeof dir) < 0)
        return EXECUTION_FAILURE;

    DIR *d = opendir (dir);
    if (!d) {
        builtin_error ("open atjobs: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    char **names = NULL;
    size_t n = 0, cap = 0;
    struct dirent *de;
    while ((de = readdir (d)) != NULL) {
        const char *name = de->d_name;
        size_t len = strlen (name);
        if (name[0] == '.' || len <= 4 || strcmp (name + len - 4, ".job") != 0)
            continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            char **g = realloc (names, cap * sizeof *names);
            if (!g) break;
            names = g;
        }
        names[n++] = savestring (name);
    }
    int bad = closedir (d) < 0;
    if (n > 1) qsort (names, n, sizeof *names, bat_name_cmp);
    for (size_t i = 0; i < n; i++) {
        char path[PATH_MAX], line[512];
        long long run_at = 0;
        char q = 'a', user[256] = "";
        size_t len = strlen (names[i]);
        /* batch(1) names its jobs SECONDS.PID.SEQ: queue b. */
        if (strchr (names[i], '.') != names[i] + len - 4) q = 'b';
        if (snprintf (path, sizeof path, "%s/%s", dir, names[i]) < (int) sizeof path) {
            struct stat st;
            struct passwd *pw;
            if (stat (path, &st) == 0 && st.st_uid != geteuid ()
                && (pw = getpwuid (st.st_uid)) && pw->pw_name)
                snprintf (user, sizeof user, "%s", pw->pw_name);
            FILE *f = fopen (path, "r");
            if (f) {
                for (int k = 0; k < 3 && fgets (line, sizeof line, f); k++) {
                    (void) sscanf (line, "# run_at=%lld", &run_at);
                    (void) sscanf (line, "# queue=%c", &q);
                    if (!*user) (void) sscanf (line, "# user=%255s", user);
                }
                fclose (f);
            }
        }
        bad |= bat_print_entry (want, names[i], (int) (len - 4), run_at, q, *user ? user : bat_user ());
        free (names[i]);
    }
    free (names);
    return bat_output_status (bad);
}
/* Report a job that is not there: at tells a wrong number from a wrong word. */
static int
bat_no_job (const char *jobid)
{
    if (*jobid && strspn (jobid, "0123456789.") == strlen (jobid)) fprintf (stderr, "Cannot find jobid %s\n", jobid);
    else fprintf (stderr, "at: unknown jobid: %s\n", jobid);
    return EXECUTION_FAILURE;
}

static int
bat_cat (const char *jobid)
{
    const char *helper = bat_helper ();
    if (helper) {
        if (strspn (jobid, "0123456789.") != strlen (jobid)) return bat_no_job (jobid);
        char *argv[] = { (char *) "at-spool", (char *) "cat", (char *) jobid, NULL };
        return bat_run_helper (helper, argv, NULL, 0, NULL) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
    }
    char path[PATH_MAX];
    if (bat_job_path (jobid, path, sizeof path) < 0) {
        return bat_no_job (jobid);
    }
    FILE *f = fopen (path, "r");
    if (!f) {
        if (errno == ENOENT) return bat_no_job (jobid);
        builtin_error ("open job: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    /* The spool's own lines come first: run_at, queue and user. */
    char line[4096];
    static const char *const own[] = { "# run_at=", "# queue=", "# user=" };
    for (int k = 0; k < 3; k++) {
        long at = ftell (f);
        if (fgets (line, sizeof line, f) == NULL) {
            fclose (f);
            return EXECUTION_FAILURE;
        }
        if (strncmp (line, own[k], strlen (own[k]))) {
            fseek (f, at, SEEK_SET);
            break;
        }
    }
    size_t n;
    int bad = 0;
    while ((n = fread (line, 1, sizeof line, f)) > 0)
        if (fwrite (line, 1, n, stdout) != n) { bad = 1; break; }
    if (ferror (f)) bad = 1;
    if (fclose (f) != 0) bad = 1;
    return bat_output_status (bad);
}

static int
bat_remove (WORD_LIST *ids)
{
    int rc = EXECUTION_SUCCESS;
    const char *helper = bat_helper ();
    if (helper) {
        int n = 0;
        for (WORD_LIST *l = ids; l; l = l->next) n++;
        char **argv = calloc ((size_t) n + 3, sizeof *argv);
        if (!argv) return EXECUTION_FAILURE;
        argv[0] = (char *) "at-spool";
        argv[1] = (char *) "remove";
        n = 2;
        for (WORD_LIST *l = ids; l; l = l->next) argv[n++] = l->word->word;
        rc = bat_run_helper (helper, argv, NULL, 0, NULL) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
        free (argv);
        return rc;
    }
    for (; ids; ids = ids->next) {
        char path[PATH_MAX];
        const char *id = ids->word->word;
        if (bat_job_path (id, path, sizeof path) < 0 || unlink (path) < 0) {
            rc = bat_no_job (id);
        }
    }
    return rc;
}

static const char *const bat_usage_text[] = {
    "Usage: at [-V] [-q queue] [-f file] [-u user] [-mMlbv] time",
    "       at [-V] [-q queue] [-f file] [-u user] [-mMlbv] -t [[CC]YY]MMDDhhmm[.ss]",
    "       at -c job...",
    "       at -l [-q queue] [-o format] [job...]",
    "       at -r job... (or -d)",
    "       atq [-V] [-q queue] [-o format] [job...]",
    "       atrm [-V] job...",
    "       batch",
    NULL
};

static int
bat_usage (void)
{
    for (int i = 0; bat_usage_text[i]; i++) fprintf (stderr, "%s\n", bat_usage_text[i]);
    return EXECUTION_FAILURE;
}

/* What the options ask for. */
struct bat_options {
    char mode;                  /* l, r or c, or 0 to queue a job */
    char queue;
    int batch, verbose, mail, has_stamp;
    time_t stamp;
    const char *file, *format, *mail_to;
};

static int at_run (const struct bat_options *o, WORD_LIST *list);

/* The command under one of its names. MODE is what the name stands for, 0, l
   or r; ACCEPTED holds the options that this name takes. */
static int
bat_command (WORD_LIST *list, char mode, const char *accepted)
{
    struct bat_options o;
    memset (&o, 0, sizeof o);
    o.mode = mode;
    /* Options: -q QUEUE, -f FILE, -t STAMP (x6-037, x6-040), -u USER, -m,
       -M, -v; -l lists, with -o FORMAT as atq has it, -r and -d remove, -c
       prints, -b is batch (a1-135). Options may follow the time words, as
       with glibc getopt; only -- ends them (a1-125). */
    WORD_LIST *ops = NULL, **tail = &ops;
    int rc = -1, ended = 0;
    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (!ended && !strcmp (w, "--")) { ended = 1; continue; }
        if (ended || w[0] != '-' || !w[1]) {
            WORD_LIST *n = (WORD_LIST *) xmalloc (sizeof *n);
            n->word = list->word; n->next = NULL;
            *tail = n; tail = &n->next;
            continue;
        }
        for (const char *c = w + 1; *c; c++) {
            switch (strchr (accepted, *c) ? *c : 0) {
            case 'm': o.mail = 1; break;
            case 'M': o.mail = -1; break;
            case 'v': o.verbose = 1; break;
            case 'V': fputs ("at version 0.1.5 (bash-os)\n", stderr); rc = EXECUTION_SUCCESS; goto out;
            case 'l': o.mode = 'l'; break;
            case 'r': case 'd': o.mode = 'r'; break;
            case 'c': o.mode = 'c'; break;
            case 'b': o.batch = 1; break;
            case 'h': rc = bat_usage (); goto out;
            case 'q': case 'f': case 't': case 'u': case 'o': {
                const char *val = c[1] ? c + 1 : (list->next ? list->next->word->word : NULL);
                if (!val) {
                    builtin_error ("option requires an argument -- '%c'", *c);
                    rc = bat_usage (); goto out;
                }
                if (!c[1]) list = list->next;
                if (*c == 'q') {
                    /* = is the queue of running jobs, which lists as empty */
                    if ((!isalpha ((unsigned char) val[0]) && val[0] != '=') || val[1]) { rc = bat_usage (); goto out; }
                    o.queue = val[0];
                } else if (*c == 'f') o.file = val;
                else if (*c == 'u') o.mail_to = val;
                else if (*c == 'o') o.format = val;
                else {
                    if (bat_parse_stamp (val, &o.stamp) < 0) {
                        fprintf (stderr, "invalid date format: %s\n", val);
                        rc = EXECUTION_FAILURE;
                        goto out;
                    }
                    o.has_stamp = 1;
                }
                goto next_word;  /* the value ends this word */
            }
            default:
                builtin_error ("invalid option -- '%c'", *c);
                rc = bat_usage (); goto out;
            }
        }
    next_word: ;
    }
    if (o.format && o.mode != 'l') {    /* atq's option */
        builtin_error ("invalid option -- 'o'");
        rc = bat_usage ();
    } else rc = at_run (&o, ops);
out:
    while (ops) { WORD_LIST *n = ops->next; free (ops); ops = n; }
    return rc;
}

int
at_builtin (WORD_LIST *list)
{
    return bat_command (list, 0, "mMvVlrdcbhqftuo");
}

/* For the builtins atq and atrm, see atq.c and atrm.c. */
int
bashos_atq (WORD_LIST *list)
{
    return bat_command (list, 'l', "hqVo");
}

int
bashos_atrm (WORD_LIST *list)
{
    return bat_command (list, 'r', "hV");
}

/* When the job is to run. Returns 0, or -1 having said what is wrong. */
static int
bat_when (const struct bat_options *o, WORD_LIST *list, time_t *run_at)
{
    if (o->has_stamp) {
        *run_at = o->stamp;
        if (list) fputs ("Cannot give time twice.\n", stderr);
        return list ? -1 : 0;
    }
    if (o->batch && !list) {
        *run_at = time (NULL);
        *run_at -= *run_at % 60;
        return 0;
    }
    char spec[512] = "";
    for (WORD_LIST *l = list; l; l = l->next) {
        size_t sl = strlen (spec);
        if (snprintf (spec + sl, sizeof spec - sl, "%s%s", sl ? " " : "", l->word->word) >= (int) (sizeof spec - sl)) {
            builtin_error ("time specification too long");
            return -1;
        }
    }
    int rc = list ? bat_parse_time (spec, run_at) : -1;
    if (rc == -2) fputs ("at: refusing to create job destined in the past\n", stderr);
    else if (rc < 0) fputs ("Garbled time\n", stderr);
    return rc < 0 ? -1 : 0;
}

static int
at_run (const struct bat_options *o, WORD_LIST *list)
{
    /* Diagnose options first, then require permission for every operation
       before looking up a recipient, opening input or reading the queue. */
    if (!cron_at_caller (this_command_name))
        return EXECUTION_FAILURE;
    if (o->mode == 'l') {
        struct bat_select want = { o->queue, list, o->format ? o->format : "%a %b %e %H:%M:%S %Y" };
        for (WORD_LIST *l = list; l; l = l->next)
            if (!isdigit ((unsigned char) *l->word->word)) {
                builtin_error ("invalid job number");
                return EXECUTION_FAILURE;
            }
        return bat_list (&want);
    }
    if (o->mode) {
        if (!list) return bat_usage ();
        if (o->mode == 'r')
            return bat_remove (list);
        int rc = EXECUTION_SUCCESS;
        for (; list; list = list->next)
            if (bat_cat (list->word->word) != EXECUTION_SUCCESS) rc = EXECUTION_FAILURE;
        return rc;
    }
    time_t run_at;
    if (o->queue == '=') return bat_usage ();
    if (bat_when (o, list, &run_at) < 0) return EXECUTION_FAILURE;
    if (o->verbose) {
        char when[64];
        struct tm tm;
        if (localtime_r (&run_at, &tm) && strftime (when, sizeof when, "%a %b %e %H:%M:%S %Y", &tm))
            fprintf (stderr, "%s\n\n", when);
    }
    bat_warn_shell ();
    char *script = NULL;
    size_t len = 0;
    int infd = STDIN_FILENO, saved = -1;
    if (o->file) {
        infd = open (o->file, O_RDONLY | O_CLOEXEC);
        if (infd < 0) {
            fprintf (stderr, "Cannot open input file %s: %s\n", o->file, strerror (errno));
            return EXECUTION_FAILURE;
        }
        saved = dup (STDIN_FILENO);
        dup2 (infd, STDIN_FILENO);
        close (infd);
    }
    int rd = bat_read_job (run_at, &script, &len);
    if (o->file) {
        if (saved >= 0) {
            dup2 (saved, STDIN_FILENO);
            close (saved);
        } else close (STDIN_FILENO);
    }
    if (rd < 0)
        return EXECUTION_FAILURE;
    if (o->mail_to && !getpwnam (o->mail_to)) {
        fprintf (stderr, "at: Cannot find username %s\n", o->mail_to);
        free (script);
        return EXECUTION_FAILURE;
    }
    int rc = bat_schedule (run_at, script, len, o->queue ? o->queue : o->batch ? 'b' : 'a', o->mail, o->mail_to);
    free (script);
    return rc;
}

char *at_doc[] = {
    "Schedule one-shot jobs.",
    "",
    "    at TIME          read commands from stdin and queue them",
    "    at -l [JOB...]   list queued jobs: number, time, queue and owner",
    "    at -r JOB...     remove queued jobs; -d is the same",
    "    at -c JOB...     print queued jobs",
    "",
    "TIME is now, a time of day, a date, or a time of day then a date, and may",
    "end in an increment:",
    "",
    "    time of day   17:00, 1700, 5pm, 5:30 pm, noon, midnight or teatime",
    "                  (16:00), with UTC after it for that zone",
    "    date          today, tomorrow, friday, next friday, next week,",
    "                  jan 5, 5 january 2030, 1/5/30, 5.1.30 or 2030-01-05",
    "    increment     + or - N minutes, hours, days, weeks, months or years",
    "",
    "A time of day that has passed means tomorrow, and a date that has passed",
    "means next year. @SECONDS is a time in seconds since 1970.",
    "",
    "    -t STAMP   the time as [[CC]YY]MMDDhhmm[.ss]",
    "    -f FILE    read the commands from FILE",
    "    -q Q       queue Q, a letter: the later, the lower the priority",
    "    -b         queue for when the system is quiet, as batch does",
    "    -m, -M     mail when the job ends even without output; never mail",
    "    -u USER    mail USER",
    "    -v         print the time first",
    "    -o FORMAT  with -l, show times as strftime(3) does",
    "",
    "The job runs in the current directory with the current umask and exported",
    "variables. Options may also follow the time.",
    (char *)NULL
};

struct builtin at_struct = {
    "at",
    at_builtin,
    BUILTIN_ENABLED,
    at_doc,
    "at [-bmMv] [-q Q] [-f FILE] [-t STAMP | TIME] | at -l [JOB...] | at -r JOB... | at -c JOB...",
    0
};
