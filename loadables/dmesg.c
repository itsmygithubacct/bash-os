/* SPDX-License-Identifier: MIT */
/* dmesg.c — dmesg(1): read the kernel ring buffer via
 *               /dev/kmsg (record-level, RFC-shaped) instead of the
 *               legacy klogctl(SYSLOG_ACTION_READ_ALL) path.
 *
 * Modeled after Documentation/ABI/testing/dev-kmsg + util-linux
 * sys-utils/dmesg.c + toybox toys/lsb/dmesg.c. Mode flags follow the
 * dmesg(1) UX:
 *
 * The options, their combinations and the output formats are those of
 * util-linux 2.41, as seen in runs of it. --since and --until also take a
 * plain number: seconds since boot.
 *
 * /dev/kmsg record format (each read returns exactly one record,
 * Linux >= 3.5):
 *
 *   <priority>,<seqnum>,<timestamp_us>,<flag>[,subsys=val,...];<text>\n
 *   ...optional continuation lines beginning with ' ' (extra metadata)
 *
 * priority = facility * 8 + level. Kernel facility is 0; level is the
 * low three bits.
 *
 * Test hook: $BASHDMESG_DEV_KMSG_FILE overrides the device path so a
 * fixture file with mock records can be parsed without CAP_SYSLOG or
 * an actual kernel ring buffer. $BASHDMESG_BOOT_EPOCH overrides the
 * boot time used by -T so the rendered wall-clock string is
 * deterministic across hosts.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c. When statically linked
 * into GNU bash the resulting binary is governed by GPL-3+; MIT is
 * GPL-3+-compatible so the binary's licence is unchanged.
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
#include <ctype.h>
#include <time.h>
#include <sys/time.h>
#include <sys/syscall.h>
#include <poll.h>
#include <limits.h>
#include <math.h>
#include <limits.h>
#include <stdint.h>
#include <wchar.h>
#include <wctype.h>

/* Userspace declarations of klogctl(3). musl ships <sys/klog.h>; we
   prefer the syscall wrapper to keep the header surface portable. */
#ifndef SYSLOG_ACTION_CLEAR
#  define SYSLOG_ACTION_CLEAR 5
#endif
#ifndef SYSLOG_ACTION_CONSOLE_LEVEL
#  define SYSLOG_ACTION_CONSOLE_LEVEL 8
#endif
#define BD_READ_ALL    3
#define BD_CONSOLE_OFF 6
#define BD_CONSOLE_ON  7
#define BD_BUFFER_SIZE 10
#ifndef SEEK_DATA
#  define SEEK_DATA 3
#endif

#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

/* Linux ABI: priority byte = (facility << 3) | level. */
#define BD_LEVEL(p)    ((p) & 0x07)
#define BD_FACILITY(p) ((p) >> 3)
/* Reserve for the complete record on the first read: on Linux, an EINVAL
   for a short buffer may already advance the reader's sequence cursor. */
#define BD_RECORD_CAP (64U * 1024U)

static const char * const bd_level_names[8] = {
    "emerg", "alert", "crit", "err",
    "warn",  "notice","info", "debug"
};

#define BD_FACILITY_COUNT 24
static const char * const bd_facility_names[BD_FACILITY_COUNT] = {
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
    "uucp", "cron", "authpriv", "ftp", "res0", "res1", "res2", "res3",
    "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"
};

extern int bt_compiled_lookup (const char *, const char *, int *, int32_t *, char **, int *)
    __attribute__ ((weak));

#define BD_JSON_START "{\n   \"dmesg\": ["

enum { BD_RAWTIME, BD_CTIME, BD_RELTIME, BD_ISO, BD_DELTA, BD_NFORMATS };
static const char *const bd_formats[BD_NFORMATS] = { "raw", "ctime", "reltime", "iso", "delta" };

typedef struct {
    unsigned facilities, levels;        /* masks; 0 is no filter */
    int have_since, have_until;
    long long since, until;             /* microseconds since the epoch */
    int formats[BD_NFORMATS], nformats; /* what to print, in order */
    int notime, raw, decode, json, color, prefix_lines, noescape;
    long long boot;                     /* microseconds since the epoch */
    /* what the last record printed left behind */
    long long last_us;
    struct tm last_tm;
    int have_tm, json_records;
} bd_view;

typedef struct {
    int pri;                            /* -1: the record has none */
    long long us;
    int have_time;
    const char *caller, *text;
    int caller_len;
    size_t len;
} bd_record;

/* NAME or a number among NAMES (COUNT of them, in any case), or -1. */
static int
bd_name_index (const char *name, size_t len, const char *const *names, int count)
{
    if (len && strspn (name, "0123456789") >= len) {
        long v = len < 4 ? strtol (name, NULL, 10) : count;
        return v < count ? (int) v : -1;
    }
    for (int i = 0; i < count; i++)
        if (strlen (names[i]) == len && strncasecmp (name, names[i], len) == 0)
            return i;
    return -1;
}

/* A list of NAMES as a mask. Of the levels, NAME+ is that one and the more
   severe, +NAME that one and the less severe. 0: not such a list. */
static unsigned
bd_parse_mask (const char *list, const char *const *names, int count)
{
    unsigned mask = 0;

    while (*list == ',') list++;
    for (;;) {
        size_t len = strcspn (list, ",");
        int below = count == 8 && len && *list == '+';
        int above = count == 8 && len > 1 && list[len - 1] == '+';
        int i = bd_name_index (list + below, len - (size_t) below - (size_t) above, names, count);

        if (i < 0) return 0;
        mask |= below ? ~0U << i & 0xff : above ? (2U << i) - 1 : 1U << i;
        if (!list[len]) return mask;
        list += len + 1;
    }
}

static int
bd_parse_seconds_us (const char *spec, unsigned long long *out)
{
    char *end = NULL;
    double v;
    if (!spec || !*spec) return -1;
    errno = 0;
    v = strtod (spec, &end);
    if (errno || end == spec || *end != '\0' || v < 0 || !isfinite (v))
        return -1;
    double us = v * 1000000.0;
    /* ULLONG_MAX rounds upward to 2^64 as a double on Linux. Reject that
       boundary before a floating-to-integer conversion can overflow. */
    if (!isfinite (us) || us >= (double) ULLONG_MAX) return -1;
    *out = (unsigned long long) us;
    return 0;
}

/* "1h 30min" in microseconds, or -1. */
static long long
bd_parse_span (const char *s)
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

/* A time since boot as a time of day, LLONG_MAX when that is out of range. */
static long long
bd_wall (long long boot, long long us)
{
    long long wall;
    return __builtin_add_overflow (boot, us, &wall) ? LLONG_MAX : wall;
}

/* A point in time as --since takes it, in microseconds since the epoch. */
static int
bd_parse_time (const char *s, long long boot, long long *out)
{
    static const char *const days[] = { "sunday", "monday", "tuesday", "wednesday",
                                        "thursday", "friday", "saturday" };
    static const char *const layouts[] = {
        "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M",
        "%y-%m-%d %H:%M", "%Y-%m-%d", "%y-%m-%d", "%H:%M:%S", "%H:%M", "%Y%m%d%H%M%S", NULL };
    struct timespec now;
    unsigned long long since_boot;
    long long span, usec = 0;
    size_t len = strlen (s);
    struct tm today, tm;
    time_t t;

    if (bd_parse_seconds_us (s, &since_boot) == 0 && strspn (s, "0123456789.eE") == len && len != 14) {
        *out = bd_wall (boot, since_boot > LLONG_MAX ? LLONG_MAX : (long long) since_boot);
        return 0;
    }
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
        if ((span = bd_parse_span (s + 1)) < 0) return -1;
        *out += *s == '+' ? span : -span;
        return 0;
    }
    if (len > 4 && !strcmp (s + len - 4, " ago")) {
        char *copy = strndup (s, len - 4);
        span = copy ? bd_parse_span (copy) : -1;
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

/* Boot wall-clock offset for -T, in microseconds since the epoch. The
   record's timestamp is microseconds since boot. As util-linux: the boot
   time is now less CLOCK_BOOTTIME, to the microsecond, and record times
   also count the time spent suspended (CLOCK_BOOTTIME less
   CLOCK_MONOTONIC). $BASHDMESG_BOOT_EPOCH (seconds) overrides it so tests
   can render deterministic dates. */
static time_t
bd_boot_epoch (void)
{
    const char *env = getenv ("BASHDMESG_BOOT_EPOCH");
    if (env && *env) {
        time_t us;
        /* A boot time that cannot be held in microseconds makes every record
           fall back to its seconds since boot. */
        if (__builtin_mul_overflow (strtoll (env, NULL, 10), 1000000LL, &us)) return (time_t) LLONG_MAX;
        return us;
    }
    struct timespec mono, boot;
    struct timeval now;
    if (clock_gettime (CLOCK_BOOTTIME, &boot) == 0 && gettimeofday (&now, NULL) == 0) {
        long long up_us = (long long) boot.tv_sec * 1000000LL + boot.tv_nsec / 1000;
        long long epoch = (long long) now.tv_sec * 1000000LL + now.tv_usec - up_us;
        if (clock_gettime (CLOCK_MONOTONIC, &mono) == 0) {
            long long suspended = up_us - ((long long) mono.tv_sec * 1000000LL + mono.tv_nsec / 1000);
            if (suspended > 0) epoch += suspended;
        }
        return (time_t) epoch;
    }
    if (clock_gettime (CLOCK_MONOTONIC, &mono) == 0)
        return (time (NULL) - (time_t) mono.tv_sec) * 1000000;
    return 0;
}

static const char *
bd_kmsg_path (void)
{
    const char *e = getenv ("BASHDMESG_DEV_KMSG_FILE");
    /* Presence of the hook also suppresses clearing and selects fixture
       parsing.  An empty value must not silently select the live device. */
    return e ? e : "/dev/kmsg";
}

/* One character of TEXT, with a \x escape when it cannot be shown. */
static size_t
bd_put_char (const char *text, size_t len, int noescape)
{
    unsigned char c = (unsigned char) *text;
    wchar_t wc;
    mbstate_t state;
    size_t n;

    if (noescape || c == '\n' || c == '\t' || (c < 0x80 && isprint (c))) {
        putchar (c);
        return 1;
    }
    memset (&state, 0, sizeof state);
    n = mbrtowc (&wc, text, len, &state);
    if (n == 0 || n > len || !iswprint ((wint_t) wc)) {
        printf ("\\x%02x", c);
        return 1;
    }
    fwrite (text, 1, n, stdout);
    return n;
}

static void
bd_put_text (const char *text, size_t len, int indent, int noescape)
{
    for (size_t i = 0; i < len; ) {
        char c = text[i];
        i += bd_put_char (text + i, len - i, noescape);
        if (c == '\n') printf ("%*s", indent, "");
    }
}

static void
bd_put_json (const char *text, size_t len)
{
    putchar ('"');
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char) text[i];
        const char *at = c ? strchr ("\"\"\\\\\nn\tt\rr\bb\ff", c) : NULL;
        if (at && c != 'n' && c != 't' && c != 'r' && c != 'b' && c != 'f')
            printf ("\\%c", at[1]);
        else if (c < 0x20 || c == 0x7f)
            printf ("\\u%04x", c);
        else
            putchar (c);
    }
    putchar ('"');
}

/* The times before a message, each as its format has it. The width of the
   last one is what later lines of the message are moved in by. */
static int
bd_put_times (bd_view *v, const bd_record *r)
{
    long long delta = v->last_us ? r->us - v->last_us : 0;
    long long wall = bd_wall (v->boot, r->us);
    time_t when = (time_t) (wall / 1000000);
    struct tm tm;
    int width = 0, with_delta = 0, any_break = 0, have_tm = wall != LLONG_MAX && localtime_r (&when, &tm) != NULL;
    char buf[128], change[32], all[BD_NFORMATS * 128] = "";

    for (int i = 0; i < v->nformats; i++)
        if (v->formats[i] == BD_DELTA) with_delta = 1;
    snprintf (change, sizeof change, "<%12.6f>", (double) delta / 1e6);
    for (int i = 0; i < v->nformats; i++) {
        int format = v->formats[i], breaks = 0;
        size_t n = 0;

        if (format == BD_CTIME && !have_tm) format = BD_RAWTIME;
        switch (format) {
        case BD_RAWTIME:
            n = (size_t) snprintf (buf, sizeof buf, "[%5lld.%06lld", r->us / 1000000, r->us % 1000000);
            break;
        case BD_CTIME:
            n = strftime (buf, sizeof buf, "[%a %b %e %H:%M:%S %Y", &tm);
            break;
        case BD_RELTIME:
            breaks = have_tm && (!v->have_tm || tm.tm_min != v->last_tm.tm_min || tm.tm_hour != v->last_tm.tm_hour
                                 || tm.tm_yday != v->last_tm.tm_yday || tm.tm_year != v->last_tm.tm_year);
            if (breaks) strftime (buf, sizeof buf, "[%b%e %H:%M] ", &tm);
            else snprintf (buf, sizeof buf, "[%+11.6f] ", (double) delta / 1e6);
            break;
        case BD_ISO:
            {
                char zone[16] = "";
                n = have_tm ? strftime (buf, sizeof buf, "%Y-%m-%dT%H:%M:%S", &tm) : 0;
                if (have_tm) strftime (zone, sizeof zone, "%z", &tm);
                snprintf (buf + n, sizeof buf - n, ",%06lld%.3s:%s ", wall % 1000000, zone,
                          strlen (zone) > 3 ? zone + 3 : "");
                break;
            }
        default:
            if (with_delta == 2) continue;      /* printed with the time before */
            snprintf (buf, sizeof buf, "[%s] ", change);
        }
        if (format == BD_RAWTIME || format == BD_CTIME) {
            if (with_delta == 1) with_delta = 2;
            else change[0] = '\0';
            snprintf (buf + n, sizeof buf - n, "%s%s] ", *change ? " " : "", change);
        }
        width = (int) strlen (buf);
        strcat (all, buf);
        any_break |= breaks;
    }
    if (v->color) printf ("\033[32m%s%s\033[0m", any_break ? "\033[1m" : "", all);
    else fputs (all, stdout);
    v->last_us = r->us;
    if (have_tm) { v->last_tm = tm; v->have_tm = 1; }
    return width;
}

/* One line, or a whole message when its lines are not printed one by one. */
static void
bd_put_message (bd_view *v, const bd_record *r, const char *text, size_t len)
{
    static const char *const colors[8] = { "", "\033[7m\033[31m", "\033[1m\033[31m", "\033[31m", "\033[1m", "", "", "" };
    const char *color = "";
    int indent = 0;

    if (v->raw)
        indent += printf ("<%d>", r->pri < 0 ? 0 : r->pri);
    else if (v->decode && r->pri >= 0 && BD_FACILITY (r->pri) < BD_FACILITY_COUNT)
        indent += printf ("%-6s:%-6s: ", bd_facility_names[BD_FACILITY (r->pri)],
                          bd_level_names[BD_LEVEL (r->pri)]);
    if (!v->notime) indent += bd_put_times (v, r);
    if (r->caller_len) indent += printf ("[%8.*s] ", r->caller_len, r->caller);
    if (v->color) {
        /* "usb 1-1: " and the like, when something follows it */
        const char *end = text, *stop = text + len;
        while (end + 2 < stop && *end != '\n' && !(end[0] == ':' && end[1] == ' ')) end++;
        if (end + 2 < stop && *end == ':') {
            fputs ("\033[33m", stdout);
            bd_put_text (text, (size_t) (end + 2 - text), 0, v->noescape);
            fputs ("\033[0m", stdout);
            len -= (size_t) (end + 2 - text);
            text = end + 2;
        }
        if (r->pri >= 0) color = colors[BD_LEVEL (r->pri)];
        if (!*color)
            for (size_t i = 0; i + 11 <= len; i++)
                if (!memcmp (text + i, "segfault at", 11)) { color = "\033[2m\033[31m"; break; }
    }
    fputs (color, stdout);
    bd_put_text (text, len, indent, v->noescape);
    if (*color) fputs ("\033[0m", stdout);
    putchar ('\n');
}

static int
bd_selected (const bd_view *v, const bd_record *r)
{
    if ((v->facilities || v->levels) && r->pri < 0) return 0;
    if (v->facilities && (BD_FACILITY (r->pri) >= BD_FACILITY_COUNT
                          || !(v->facilities >> BD_FACILITY (r->pri) & 1))) return 0;
    if (v->levels && !(v->levels >> BD_LEVEL (r->pri) & 1)) return 0;
    if (v->have_since && bd_wall (v->boot, r->us) < v->since) return 0;
    if (v->have_until && bd_wall (v->boot, r->us) > v->until) return 0;
    return 1;
}

/* Print R if it is wanted; 1 when it was. */
static int
bd_emit (bd_view *v, const bd_record *r)
{
    if (!bd_selected (v, r)) return 0;
    if (v->json && !r->len) return 0;
    if (v->json) {
        fputs (v->json_records++ ? ",{\n" : BD_JSON_START "\n      {\n", stdout);
        if (r->pri >= 0 && v->decode && BD_FACILITY (r->pri) < BD_FACILITY_COUNT)
            printf ("         \"fac\": \"%s\",\n         \"pri\": \"%s\",\n",
                    bd_facility_names[BD_FACILITY (r->pri)], bd_level_names[BD_LEVEL (r->pri)]);
        else if (r->pri >= 0)
            printf ("         \"pri\": %d,\n", r->pri);
        printf ("         \"time\": %5lld.%06lld,\n", r->us / 1000000, r->us % 1000000);
        if (r->caller_len) {
            fputs ("         \"caller\": ", stdout);
            bd_put_json (r->caller, (size_t) r->caller_len);
            fputs (",\n", stdout);
        }
        fputs ("         \"msg\": ", stdout);
        bd_put_json (r->text, r->len);
        fputs ("\n      }", stdout);
    } else if (!r->len)
        putchar ('\n');
    else if (!v->prefix_lines)
        bd_put_message (v, r, r->text, r->len);
    else
        for (size_t at = 0; at < r->len; ) {
            const char *nl = memchr (r->text + at, '\n', r->len - at);
            size_t n = nl ? (size_t) (nl - r->text) - at : r->len - at;
            if (n) bd_put_message (v, r, r->text + at, n);
            at += n + 1;
        }
    return 1;
}

/* The records of a text as syslog(2) returns it, LEN bytes: each starts with
   "<PRIORITY>[SECONDS.MICROSECONDS] "; lines without go with the last one. */
static void
bd_emit_syslog (bd_view *v, const char *buf, size_t len)
{
    const char *end = buf + len;

    while (buf < end) {
        bd_record r = { .pri = -1 };
        const char *stop = buf, *at = buf;
        while ((stop = memchr (stop, '\n', (size_t) (end - stop))) && stop + 1 < end && stop[1] != '<')
            stop++;
        if (!stop) stop = end;
        if (v->raw && !v->json) {
            bd_put_text (buf, (size_t) (stop - buf), 0, v->noescape);
            putchar ('\n');
            buf = stop + 1;
            continue;
        }
        if (*at == '<') {
            int n = 0, pri = 0;
            while (at + 1 + n < stop && n < 4 && isdigit ((unsigned char) at[1 + n]))
                pri = pri * 10 + (at[1 + n++] - '0');
            if (n && at + 1 + n < stop && at[1 + n] == '>' && BD_FACILITY (pri) < BD_FACILITY_COUNT)
                r.pri = pri;
            const char *close = memchr (at, '>', (size_t) (stop - at));
            if (close) at = close + 1;
        }
        if (at < stop && *at == '[') {
            char head[48];
            long long sec, usec;
            int used = 0;
            snprintf (head, sizeof head, "%.*s", (int) (stop - at < 47 ? stop - at : 47), at);
            if (sscanf (head, "[%lld.%lld]%n", &sec, &usec, &used) == 2 && used
                && sec >= 0 && sec < 1000000000000LL && usec >= 0 && usec < 1000000) {
                r.us = sec * 1000000 + usec;
                at += used;
                if (at < stop && *at == ' ') at++;
            }
        }
        r.text = at;
        r.len = (size_t) (stop - at);
        bd_emit (v, &r);
        buf = stop + 1;
    }
}

/* The \xHH escapes of a /dev/kmsg text, undone in place; the new length. */
static size_t
bd_unescape (char *s, size_t len)
{
    size_t to = 0;

    for (size_t i = 0; i < len; i++) {
        if (s[i] == '\\' && i + 3 < len && s[i + 1] == 'x'
            && isxdigit ((unsigned char) s[i + 2]) && isxdigit ((unsigned char) s[i + 3])) {
            char hex[3] = { s[i + 2], s[i + 3], 0 };
            s[to++] = (char) strtoul (hex, NULL, 16);
            i += 3;
        } else
            s[to++] = s[i];
    }
    return to;
}

/* One /dev/kmsg record, which is changed. Printed: 1. Malformed or not
   wanted: 0. */
static int
bd_process_record (bd_view *v, char *line)
{
    bd_record r = { .pri = -1 };
    char *semi = strchr (line, ';'), *cursor = line;
    unsigned long long fields[3];

    if (!semi) return 0;
    for (int i = 0; i < 3; i++) {
        char *end;
        if (!isdigit ((unsigned char) *cursor)) return 0;
        errno = 0;
        fields[i] = strtoull (cursor, &end, 10);
        if (errno || end > semi) return 0;
        if (i < 2 && *end != ',') return 0;
        if (i == 2 && *end != ',' && end != semi) return 0;
        cursor = end + 1;
    }
    /* The ABI reserves three priority bits and eight facility bits. */
    if (fields[0] > 2047 || fields[2] > LLONG_MAX / 4) return 0;
    r.pri = (int) fields[0];
    r.us = (long long) fields[2];
    *semi = '\0';
    char *caller = cursor < semi ? strstr (cursor, "caller=") : NULL;
    if (caller) {
        r.caller = caller + 7;
        r.caller_len = (int) strcspn (r.caller, ",");
    }
    r.text = semi + 1;
    r.len = bd_unescape (semi + 1, strcspn (semi + 1, "\n"));
    return bd_emit (v, &r);
}

/* Read records until there is no more, or the end of a file. */
static int
bd_drain (bd_view *v, int fd, const char *path, int fixture_file, unsigned long long *emitted)
{
    char *buf = malloc (BD_RECORD_CAP + 1);
    char *pending = NULL;
    size_t pending_len = 0;

    if (!buf) { builtin_error ("out of memory reading %s", path); return EXECUTION_FAILURE; }
    for (;;) {
        ssize_t n = read (fd, buf, BD_RECORD_CAP);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            /* EPIPE: the record was overwritten while it was read. */
            if (errno == EPIPE) continue;
            if (errno == EINTR) { QUIT; continue; }
            builtin_error ("read %s: %s", path, strerror (errno));
            free (pending);
            free (buf);
            return EXECUTION_FAILURE;
        }
        if (n == 0) {
            if (pending_len) *emitted += bd_process_record (v, pending);
            break;
        }
        buf[n] = '\0';
        if (!fixture_file) {
            *emitted += bd_process_record (v, buf);
            continue;
        }
        char *grown = realloc (pending, pending_len + (size_t) n + 1);
        if (!grown) {
            builtin_error ("out of memory reading %s", path);
            free (pending);
            free (buf);
            return EXECUTION_FAILURE;
        }
        pending = grown;
        memcpy (pending + pending_len, buf, (size_t) n + 1);
        pending_len += (size_t) n;
        char *line = pending, *nl;
        while ((nl = memchr (line, '\n', pending_len - (size_t) (line - pending)))) {
            *nl = '\0';
            /* a saved record may start after the NUL that ended the last one */
            while (line < nl && !*line)
                line++;
            *emitted += bd_process_record (v, line);
            line = nl + 1;
        }
        pending_len -= (size_t) (line - pending);
        memmove (pending, line, pending_len + 1);
    }
    free (pending);
    free (buf);
    return EXECUTION_SUCCESS;
}

static unsigned long long
bd_follow_max_records (void)
{
    const char *e = getenv ("BASHDMESG_FOLLOW_MAX_RECORDS");
    char *end = NULL;
    unsigned long long v;

    if (!getenv ("BASHDMESG_DEV_KMSG_FILE") || !e || !*e)
        return 0;
    errno = 0;
    v = strtoull (e, &end, 10);
    if (errno || !end || *end != '\0')
        return 0;
    return v;
}

static int
bd_wait_for_more (int fd, int fixture_file)
{
    if (fixture_file) {
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 100000000L;
        while (nanosleep (&ts, &ts) < 0) {
            if (errno == EINTR) { QUIT; continue; }
            return EXECUTION_FAILURE;
        }
        return EXECUTION_SUCCESS;
    }

    for (;;) {
        struct pollfd pfd;
        int prc;

        pfd.fd = fd;
        pfd.events = POLLIN | POLLERR | POLLHUP;
        pfd.revents = 0;
        prc = poll (&pfd, 1, -1);
        if (prc > 0) return EXECUTION_SUCCESS;
        if (prc < 0 && errno == EINTR) { QUIT; continue; }
        if (prc < 0) {
            builtin_error ("poll %s: %s", bd_kmsg_path (), strerror (errno));
            return EXECUTION_FAILURE;
        }
    }
}

/* Whether the terminal shows colors: $TERM, $NO_COLOR and stdout decide. */
static int
bd_auto_color (void)
{
    const char *term;
    int32_t colors = 0;

    if (!isatty (STDOUT_FILENO) && !getenv ("BASHDMESG_PAGED")) return 0;
    if (getenv ("NO_COLOR")) return 0;
    term = getenv ("TERM");
    if (!term || !*term) return 0;
    if (bt_compiled_lookup && bt_compiled_lookup (term, "colors", NULL, &colors, NULL, NULL) >= 0)
        return colors > 1;
    return !strncmp (term, "xterm", 5) || !strncmp (term, "screen", 6) || !strncmp (term, "tmux", 4)
           || !strncmp (term, "linux", 5) || strstr (term, "color") != NULL;
}

static void
bd_usage (void)
{
    static const char *const text[] = {
        "Usage:", " dmesg [options]", "", "Show the messages of the kernel, or control their buffer.", "",
        "What to read:",
        " -F, --file FILE             a file of messages instead of the buffer",
        " -K, --kmsg-file FILE        the same, in the format of /dev/kmsg",
        " -S, --syslog                read with syslog(2) instead of /dev/kmsg",
        " -s, --buffer-size SIZE      how much to read that way",
        " -w, --follow                then wait for new messages",
        " -W, --follow-new            only wait for new messages",
        "Which messages:",
        " -f, --facility LIST         of these facilities",
        " -l, --level LIST            of these levels; err+ adds the more severe",
        "                               ones, +err the less severe ones",
        " -k, --kernel                from the kernel",
        " -u, --userspace             from programs",
        "     --since TIME            from this time on, such as 10:30, \"1 hour ago\" or",
        "                               yesterday; a number is seconds since boot",
        "     --until TIME            up to this time",
        "How to show them:",
        " -d, --show-delta            also the time since the message before",
        " -e, --reltime               local time, then the time that passed",
        " -T, --ctime                 date and time; wrong after a suspend",
        " -t, --notime                no time",
        "     --time-format FORMAT    delta, reltime, ctime, notime, iso or raw",
        " -x, --decode                facility and level by name",
        " -H, --human                 -e, with colors and a pager on a terminal",
        " -P, --nopager               no pager",
        " -p, --force-prefix          the time before every line of a message",
        " -L, --color[=WHEN]          colors: auto, always or never",
        " -J, --json                  JSON",
        " -r, --raw                   as the buffer has them",
        "     --noescape              unprintable characters as they are",
        "Control:",
        " -C, --clear                 clear the buffer",
        " -c, --read-clear            show it, then clear it",
        " -D, --console-off           no messages on the console",
        " -E, --console-on            messages on the console again",
        " -n, --console-level LEVEL   which ones appear there",
        "",
        " -h, --help                  show this text",
        " -V, --version               show the version",
        "",
        "Facilities: kern user mail daemon auth syslog lpr news uucp cron authpriv ftp",
        "            local0 to local7",
        "Levels:     emerg alert crit err warn notice info debug", NULL };

    for (const char *const *l = text; *l; l++) puts (*l);
}

static int
bd_klogctl (int action, int value)
{
    if (syscall (SYS_syslog, action, (char *) NULL, value) == 0) return EXECUTION_SUCCESS;
    builtin_error (action == SYSLOG_ACTION_CLEAR ? "clear kernel buffer failed: %s" : "klogctl failed: %s",
                   strerror (errno));
    return EXECUTION_FAILURE;
}

static int
bd_show_file (bd_view *v, const char *path)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    char *buf = NULL;
    size_t len = 0, cap = 0;
    ssize_t n = 1;

    if (fd < 0) { builtin_error ("cannot open %s: %s", path, strerror (errno)); return EXECUTION_FAILURE; }
    while (n > 0) {
        if (cap - len < 4096) {
            char *grown = realloc (buf, cap = cap ? cap * 2 : 65536);
            if (!grown) { n = -1; break; }
            buf = grown;
        }
        n = read (fd, buf + len, cap - len);
        if (n > 0) len += (size_t) n;
    }
    if (n < 0) builtin_error ("%s: %s", path, strerror (errno));
    close (fd);
    if (n == 0) bd_emit_syslog (v, buf, len);
    free (buf);
    return n < 0 ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

static int
bd_show_syslog (bd_view *v, int size)
{
    long n;
    char *buf;

    if (!size) size = (int) syscall (SYS_syslog, BD_BUFFER_SIZE, (char *) NULL, 0);
    if (size <= 0) size = 1 << 20;
    if (!(buf = malloc ((size_t) size))) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
    if ((n = syscall (SYS_syslog, BD_READ_ALL, buf, size)) < 0)
        builtin_error ("read kernel buffer failed: %s", strerror (errno));
    else
        bd_emit_syslog (v, buf, (size_t) n);
    free (buf);
    return n < 0 ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

/* The records of PATH in /dev/kmsg's format. 2: it cannot be opened. */
static int
bd_show_kmsg (bd_view *v, const char *path, int fixture_file, int follow)
{
    unsigned long long emitted = 0, most = bd_follow_max_records ();
    int rc, fd = open (path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);

    if (fd < 0) return 2;
    /* SEEK_DATA starts after the last clear; SEEK_SET would show what the
       buffer still has from before it. */
    if (!fixture_file)
        (void) lseek (fd, 0, follow == 'W' ? SEEK_END : SEEK_DATA);
    for (;;) {
        rc = bd_drain (v, fd, path, fixture_file, &emitted);
        if (rc != EXECUTION_SUCCESS) break;
        fflush (stdout);
        if (!follow || ferror (stdout) || (most && emitted >= most)) break;
        rc = bd_wait_for_more (fd, fixture_file);
        if (rc != EXECUTION_SUCCESS) break;
    }
    close (fd);
    return rc;
}

int
dmesg_builtin (WORD_LIST *list)
{
    enum { O_NOESCAPE = BOS_OPT_FIRST, O_SINCE, O_UNTIL, O_FORMAT };
    static const struct bos_longopt longopts[] = {
        { "buffer-size", BOS_REQ_ARG, 's' }, { "clear", BOS_NO_ARG, 'C' },
        { "color", BOS_OPT_ARG, 'L' }, { "console-level", BOS_REQ_ARG, 'n' },
        { "console-off", BOS_NO_ARG, 'D' }, { "console-on", BOS_NO_ARG, 'E' },
        { "decode", BOS_NO_ARG, 'x' }, { "facility", BOS_REQ_ARG, 'f' },
        { "file", BOS_REQ_ARG, 'F' }, { "follow", BOS_NO_ARG, 'w' },
        { "follow-new", BOS_NO_ARG, 'W' }, { "force-prefix", BOS_NO_ARG, 'p' },
        { "help", BOS_NO_ARG, 'h' }, { "human", BOS_NO_ARG, 'H' },
        { "json", BOS_NO_ARG, 'J' }, { "kernel", BOS_NO_ARG, 'k' },
        { "kmsg-file", BOS_REQ_ARG, 'K' }, { "level", BOS_REQ_ARG, 'l' },
        { "noescape", BOS_NO_ARG, O_NOESCAPE }, { "nopager", BOS_NO_ARG, 'P' },
        { "notime", BOS_NO_ARG, 't' }, { "raw", BOS_NO_ARG, 'r' },
        { "read-clear", BOS_NO_ARG, 'c' }, { "reltime", BOS_NO_ARG, 'e' },
        { "show-delta", BOS_NO_ARG, 'd' }, { "ctime", BOS_NO_ARG, 'T' },
        { "since", BOS_REQ_ARG, O_SINCE }, { "syslog", BOS_NO_ARG, 'S' },
        { "time-format", BOS_REQ_ARG, O_FORMAT }, { "until", BOS_REQ_ARG, O_UNTIL },
        { "userspace", BOS_NO_ARG, 'u' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    /* Options that exclude each other: a letter of one side with one of the
       other, or any two where there is one side only. */
    static const struct { const char *a, *b, *names; } exclusive[] = {
        { "CDEcnr", NULL, "--clear --console-off --console-on --read-clear --console-level --raw" },
        { "L", "r", "--color --raw" }, { "T", "r", "--ctime --raw" }, { "r", "x", "--raw --decode" },
        { "d", "r", "--show-delta --raw" }, { "e", "r", "--reltime --raw" },
        { "H", "r", "--human --raw" }, { "r", "t", "--raw --notime" },
        { "F", "K", "--file --kmsg-file" },
    };
    const char *since = NULL, *until = NULL, *file = NULL;
    const char *fixture = getenv ("BASHDMESG_DEV_KMSG_FILE");
    int from = 0, color = 2, level = 0, size = 0, rc = EXECUTION_FAILURE, c, plain_filter = 0;
    unsigned char seen[128] = "";
    bd_view v;
    bos_getopt g;

    memset (&v, 0, sizeof v);
    bos_getopt_init (&g, "dmesg", "CcDdEeF:f:HhJK:kL::l:n:iPprSs:TtuVWwx", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1) {
        int format = -1;
        if (c < 128) {
            if (c != '?') seen[c] = 1;
            for (size_t i = 0; i < sizeof exclusive / sizeof *exclusive; i++) {
                int a = 0, b = 0;
                for (const char *p = exclusive[i].a; *p; p++) a += seen[(int) *p];
                for (const char *p = exclusive[i].b; p && *p; p++) b += seen[(int) *p];
                if (exclusive[i].b ? a && b : a > 1) {
                    builtin_error ("mutually exclusive arguments: %s", exclusive[i].names);
                    goto done;
                }
            }
        }
        switch (c) {
        case 'C': case 'c': case 'D': case 'E': case 'P': case 'W': case 'w': break;
        case 'S': case 'F': case 'K': from = c; file = c == 'S' ? NULL : g.optarg; break;   /* the last counts */
        case 'H': format = BD_RELTIME; color = 2; break;
        case 'J': v.json = 1; break;
        case 'p': v.prefix_lines = 1; break;
        case 'r': v.raw = 1; break;
        case 'x': v.decode = 1; break;
        case 't': v.notime = 1; break;
        case 'T': format = BD_CTIME; break;
        case 'e': format = BD_RELTIME; break;
        case 'd': format = BD_DELTA; break;
        case 'k': v.facilities |= 1; plain_filter = 1; break;
        case 'u': v.facilities |= ((1U << BD_FACILITY_COUNT) - 1) & ~1U; plain_filter = 1; break;
        case O_NOESCAPE: v.noescape = 1; break;
        case O_SINCE: since = g.optarg; break;
        case O_UNTIL: until = g.optarg; break;
        case O_FORMAT:
            if (!strcmp (g.optarg, "notime")) { v.notime = 1; break; }
            for (int i = 0; i < BD_NFORMATS; i++)
                if (!strcmp (g.optarg, bd_formats[i])) format = i;
            if (format < 0) { builtin_error ("unknown time format: %s", g.optarg); goto done; }
            break;
        case 'f': case 'l':
            {
                unsigned mask = c == 'f' ? bd_parse_mask (g.optarg, bd_facility_names, BD_FACILITY_COUNT)
                                         : bd_parse_mask (g.optarg, bd_level_names, 8);
                if (!mask) {
                    builtin_error ("unknown %s '%s'", c == 'f' ? "facility" : "level", g.optarg);
                    goto done;
                }
                *(c == 'f' ? &v.facilities : &v.levels) |= mask;
                plain_filter = 1;
                break;
            }
        case 'L':
            {
                const char *when = g.optarg && *g.optarg == '=' ? g.optarg + 1 : g.optarg;
                color = !when || !strcmp (when, "auto") ? 2 : !strcmp (when, "always") ? 1
                        : !strcmp (when, "never") ? 0 : -1;
                if (color < 0) { builtin_error ("unsupported color mode: '%s'", when); goto done; }
                break;
            }
        case 'n':
            /* A number is the console's own level, 1 to 8; a name the last
               level that appears there. */
            level = g.optarg[0] >= '0' && g.optarg[0] <= '8' && !g.optarg[1] ? g.optarg[0] - '0'
                    : bd_name_index (g.optarg, strlen (g.optarg), bd_level_names, 8) + 1;
            if (!level && strcmp (g.optarg, "0")) { builtin_error ("unknown level '%s'", g.optarg); goto done; }
            break;
        case 's':
            {
                char *end;
                errno = 0;
                long n = strtol (g.optarg, &end, 10);
                int wide = errno == ERANGE || n < 0 || n > INT_MAX;
                if (end == g.optarg || *end || wide) {
                    builtin_error ("invalid buffer size argument: '%s'%s", g.optarg,
                                   end != g.optarg && !*end ? ": Numerical result out of range" : "");
                    goto done;
                }
                size = n && n < 4096 ? 4096 : (int) n;
                break;
            }
        case 'h': bd_usage (); rc = EXECUTION_SUCCESS; goto done;
        case 'V': puts ("dmesg from util-linux 2.41.5"); rc = EXECUTION_SUCCESS; goto done;
        default: goto done;
        }
        if (format >= 0) {
            int i = 0;
            while (i < v.nformats && v.formats[i] != format) i++;
            if (i == v.nformats) v.formats[v.nformats++] = format;
        }
    }
    if (g.noperands) {
        builtin_error ("bad usage");
        bos_try_help ("dmesg");
        goto done;
    }
    if (from == 'F' && v.raw && plain_filter) {
        builtin_error ("--raw can be used together with --level or --facility only when"
                       " reading messages from /dev/kmsg");
        goto done;
    }
    if (v.prefix_lines && (from == 'F' || from == 'S')) {
        builtin_error ("only kmsg supports multi-line messages");
        goto done;
    }
    /* The delta comes last. -d adds it to the time since boot, unless another
       time was asked for; --time-format delta is the delta alone. */
    {
        int n = 0, delta = 0;
        for (int i = 0; i < v.nformats; i++)
            if (v.formats[i] == BD_DELTA) delta = 1;
            else v.formats[n++] = v.formats[i];
        if (!n && (!delta || seen['d'])) v.formats[n++] = BD_RAWTIME;
        if (delta) v.formats[n++] = BD_DELTA;
        v.nformats = n;
    }
    if (v.raw) { v.formats[0] = BD_RAWTIME; v.nformats = 1; v.notime = v.json ? v.notime : 0; }
    v.boot = bd_boot_epoch ();
    if ((since && bd_parse_time (since, v.boot, &v.since) < 0)
        || (until && bd_parse_time (until, v.boot, &v.until) < 0)) {
        builtin_error ("invalid time value \"%s\"", since && bd_parse_time (since, v.boot, &v.since) < 0 ? since : until);
        goto done;
    }
    v.have_since = since != NULL;
    v.have_until = until != NULL;
    v.color = v.raw || v.json ? 0 : color == 2 ? bd_auto_color () : color;

    if (seen['C']) rc = fixture ? EXECUTION_SUCCESS : bd_klogctl (SYSLOG_ACTION_CLEAR, 0);
    else if (seen['D']) rc = bd_klogctl (BD_CONSOLE_OFF, 0);
    else if (seen['E']) rc = bd_klogctl (BD_CONSOLE_ON, 0);
    else if (seen['n']) rc = bd_klogctl (SYSLOG_ACTION_CONSOLE_LEVEL, level);
    else {
        struct stat st;
        if (from == 'F' && stat (file, &st) == 0 && S_ISREG (st.st_mode) && !st.st_size) {
            builtin_error ("cannot mmap: %s: %s", file, strerror (EINVAL));
            goto done;
        }
        if (from == 'F')
            rc = bd_show_file (&v, file);
        else if (from == 'K') {
            rc = bd_show_kmsg (&v, file, 1, 0);
            if (rc == 2) { builtin_error ("cannot open %s: %s", file, strerror (errno)); rc = EXECUTION_FAILURE; }
        } else if (from == 'S')
            rc = bd_show_syslog (&v, size);
        else {
            rc = bd_show_kmsg (&v, bd_kmsg_path (), fixture != NULL, seen['W'] ? 'W' : seen['w'] ? 'w' : 0);
            if (rc == 2 && fixture) {
                builtin_error ("read kernel buffer failed: %s", strerror (errno));
                rc = EXECUTION_FAILURE;
            } else if (rc == 2)
                rc = bd_show_syslog (&v, size);
        }
        if (v.json_records) puts ("\n   ]\n}");
        if (seen['c'] && !fixture && rc == EXECUTION_SUCCESS && bd_klogctl (SYSLOG_ACTION_CLEAR, 0) != EXECUTION_SUCCESS)
            rc = EXECUTION_FAILURE;
    }
    if (rc == EXECUTION_SUCCESS) rc = sh_chkwrite (rc);
done:
    bos_getopt_free (&g);
    return rc;
}

char *dmesg_doc[] = {
    "Read / control the kernel ring buffer via /dev/kmsg.",
    "",
    "The options are those of util-linux; dmesg --help lists them. --since S",
    "and --until S also take a number of seconds since boot.",
    "",
    "$BASHDMESG_DEV_KMSG_FILE names a file in the format of /dev/kmsg to read",
    "instead, and BASHDMESG_BOOT_EPOCH the time of the boot, for tests without",
    "root. The real buffer is then never cleared.",
    (char *)NULL
};

struct builtin dmesg_struct = {
    "dmesg",
    dmesg_builtin,
    BUILTIN_ENABLED,
    dmesg_doc,
    "dmesg [options]",
    0
};
