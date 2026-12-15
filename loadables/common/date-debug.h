/* SPDX-License-Identifier: MIT */
/* date --debug: the parse notes coreutils 9.7 prints on standard error
   (r99-a1-002). A scanner reads the date string item by item, as GNU's
   parser reports them ("parsed date part", "parsed time part", ...); the
   start values, adjustments and final lines then follow from those items
   and from the time the real parser (date-parse.h) returned, so the final
   lines always describe the printed time. The item notes cover GNU's
   common forms; a form only bash-os reads is passed over silently.
   Include after date-parse.h. */
#ifndef BASHOS_DATE_DEBUG_H
#define BASHOS_DATE_DEBUG_H

#include <stdarg.h>
#include "gnu-quote.h"

struct bdd_items {
    int dates, times, zones, days, rels, epoch;
    long long year;
    int year_given, month, mday;       /* month 1-12 */
    int hour, min, sec, am, pm;        /* hour as written, and its meridian */
    long ns;
    long zone;                         /* seconds east of UTC */
    long long day_ordinal;
    int day_number, ordinal_given;
    long long rel_y, rel_mo, rel_d, rel_h, rel_mi, rel_s;
    char unknown[32];                  /* the first word not understood */
    char rest[64];                     /* and the text after it */
};

static void
bdd_say (const char *fmt, ...)
{
    va_list ap;
    fputs ("date: ", stderr);
    va_start (ap, fmt);
    vfprintf (stderr, fmt, ap);
    va_end (ap);
    fputc ('\n', stderr);
}

/* GNU's zone text: +HH, then :MM and :SS when not zero. */
static const char *
bdd_zone_str (long off, char *buf, size_t size)
{
    long a = off < 0 ? -off : off;
    int n = snprintf (buf, size, "%c%02ld", off < 0 ? '-' : '+', a / 3600);
    if (a % 3600 && n > 0 && (size_t) n < size)
        n += snprintf (buf + n, size - (size_t) n, ":%02ld", a % 3600 / 60);
    if (a % 60 && n > 0 && (size_t) n < size)
        snprintf (buf + n, size - (size_t) n, ":%02ld", a % 60);
    return buf;
}

static const char *
bdd_wall_str (const struct tm *tm, char *buf, size_t size)
{
    snprintf (buf, size, "(Y-M-D) %04lld-%02d-%02d %02d:%02d:%02d",
              (long long) tm->tm_year + 1900, tm->tm_mon + 1, tm->tm_mday,
              tm->tm_hour, tm->tm_min, tm->tm_sec);
    return buf;
}

/* "third Fri", "next/first Fri", "Fri": GNU's names (with its "eight"). */
static const char *
bdd_day_str (const struct bdd_items *it, char *buf, size_t size)
{
    static const char *const ord[] = {
        "last", "this", "next/first", "(SECOND)", "third", "fourth", "fifth",
        "sixth", "seventh", "eight", "ninth", "tenth", "eleventh", "twelfth"
    };
    static const char *const day[] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    const char *d = it->day_number >= 0 && it->day_number <= 6 ? day[it->day_number] : "";
    if (!it->ordinal_given)
        snprintf (buf, size, "%s", d);
    else if (it->day_ordinal >= -1 && it->day_ordinal <= 12)
        snprintf (buf, size, "%s %s", ord[it->day_ordinal + 1], d);
    else
        snprintf (buf, size, "%lld %s", it->day_ordinal, d);
    return buf;
}

static void
bdd_print_rel (const struct bdd_items *it)
{
    const long long v[] = { it->rel_y, it->rel_mo, it->rel_d, it->rel_h, it->rel_mi, it->rel_s };
    static const char *const name[] = {
        "year(s)", "month(s)", "day(s)", "hour(s)", "minutes", "seconds"
    };
    int any = 0;
    fputs ("date: parsed relative part: ", stderr);
    for (int i = 0; i < 6; i++)
        if (v[i]) {
            fprintf (stderr, "%s%+lld %s", any ? " " : "", v[i], name[i]);
            any = 1;
        }
    fputs (any ? "\n" : "today/this/now\n", stderr);
}

/* A relative unit word: its field (0 years ... 5 seconds) and multiplier,
   or -1. */
static int
bdd_unit (const char *w, long *mult)
{
    static const struct { const char *name; int field; long mult; } units[] = {
        { "year", 0, 1 }, { "month", 1, 1 }, { "fortnight", 2, 14 },
        { "week", 2, 7 }, { "day", 2, 1 }, { "hour", 3, 1 },
        { "minute", 4, 1 }, { "min", 4, 1 }, { "second", 5, 1 }, { "sec", 5, 1 }
    };
    size_t n = strlen (w);
    for (size_t i = 0; i < sizeof units / sizeof units[0]; i++) {
        size_t len = strlen (units[i].name);
        if (!strcmp (w, units[i].name) ||
            (n == len + 1 && !strncmp (w, units[i].name, len) && w[len] == 's')) {
            *mult = units[i].mult;
            return units[i].field;
        }
    }
    return -1;
}

static void
bdd_add_rel (struct bdd_items *it, int field, long long amount)
{
    long long *f[] = { &it->rel_y, &it->rel_mo, &it->rel_d, &it->rel_h, &it->rel_mi, &it->rel_s };
    if (__builtin_add_overflow (*f[field], amount, f[field]))
        *f[field] = amount < 0 ? LLONG_MIN : LLONG_MAX;
    it->rels = 1;
}

/* The next word without moving P, lower case, dots dropped. */
static size_t
bdd_peek_word (const char *p, char *w, size_t size)
{
    p = bd_skip_space (p);
    return bd_read_word (&p, w, size);
}

/* After a relative amount: UNIT [ago]. Returns 1 and moves *PP past them. */
static int
bdd_rel_item (struct bdd_items *it, const char **pp, long long amount)
{
    char w[16];
    const char *p = bd_skip_space (*pp);
    long mult;
    int field;
    if (!bd_read_word (&p, w, sizeof w) || (field = bdd_unit (w, &mult)) < 0)
        return 0;
    amount *= mult;
    const char *q = bd_skip_space (p);
    char a[8];
    if (bd_read_word (&q, a, sizeof a) && !strcmp (a, "ago")) {
        amount = -amount;
        p = q;
    }
    bdd_add_rel (it, field, amount);
    bdd_print_rel (it);
    *pp = p;
    return 1;
}

static void
bdd_print_day (struct bdd_items *it)
{
    char buf[48];
    it->days = 1;
    bdd_say ("parsed day part: %s (day ordinal=%lld number=%d)",
             bdd_day_str (it, buf, sizeof buf), it->day_ordinal, it->day_number);
}

static void
bdd_print_date (const char *what, const struct bdd_items *it)
{
    bdd_say ("parsed %s part: (Y-M-D) %04lld-%02d-%02d", what, it->year, it->month, it->mday);
}

/* A numeric zone after a time: +H, +HH, +HHMM or +HH:MM. */
static int
bdd_num_zone (const char **pp, long *off)
{
    const char *p = *pp;
    if ((*p != '+' && *p != '-') || p[1] < '0' || p[1] > '9')
        return 0;
    int neg = *p == '-';
    long long v;
    int d;
    p++;
    if (bd_read_num (&p, &v, &d) < 0 || d > 4)
        return 0;
    long h = d <= 2 ? (long) v : (long) v / 100, m = d <= 2 ? 0 : (long) v % 100;
    if (d <= 2 && *p == ':' && p[1] >= '0' && p[1] <= '9') {
        const char *q = p + 1;
        if (bd_read_num (&q, &v, &d) < 0 || d != 2)
            return 0;
        m = (long) v;
        p = q;
    }
    *off = (neg ? -1 : 1) * (h * 3600 + m * 60);
    *pp = p;
    return 1;
}

/* HH:MM[:SS[.FRAC]] after the hour H was read; *PP is at the ':'. */
static void
bdd_read_clock (struct bdd_items *it, const char **pp, long long h)
{
    const char *p = *pp + 1;
    long long v;
    int d;
    it->hour = (int) h;
    it->min = it->sec = 0;
    it->ns = 0;
    if (bd_read_num (&p, &v, &d) == 0) it->min = (int) v;
    if (*p == ':' && p[1] >= '0' && p[1] <= '9') {
        p++;
        if (bd_read_num (&p, &v, &d) == 0) it->sec = (int) v;
        if ((*p == '.' || *p == ',') && p[1] >= '0' && p[1] <= '9') {
            long ns = 0;
            int k = 0;
            for (p++; *p >= '0' && *p <= '9'; p++, k++)
                if (k < 9) ns = ns * 10 + (*p - '0');
            for (; k < 9; k++) ns *= 10;
            it->ns = ns;
        }
    }
    *pp = p;
}

static void
bdd_print_time (const char *what, const struct bdd_items *it, int with_zone)
{
    char frac[16] = "", zone[24] = "";
    if (it->ns)
        snprintf (frac, sizeof frac, ".%09ld", it->ns);
    if (with_zone) {
        char z[16];
        snprintf (zone, sizeof zone, " UTC%s", bdd_zone_str (it->zone, z, sizeof z));
    }
    bdd_say ("parsed %s part: %02d:%02d:%02d%s%s%s", what, it->hour, it->min, it->sec,
             frac, it->pm ? "pm" : "", zone);
}

/* An optional meridian after a time of day. */
static void
bdd_meridian (struct bdd_items *it, const char **pp)
{
    const char *p = bd_skip_space (*pp);
    char w[8];
    size_t n = bd_read_word (&p, w, sizeof w);
    if (n && (!strcmp (w, "am") || !strcmp (w, "pm"))) {
        it->pm = w[0] == 'p';
        it->am = w[0] == 'a';
        *pp = p;
    }
}

/* Two-digit years as GNU: 69-99 are 19YY, 00-68 20YY. */
static long long
bdd_year (long long y, int digits)
{
    if (digits <= 2)
        return y + (y < 69 ? 2000 : 1900);
    return y;
}

/* Note the first item not understood, from START to P, and the text
   after it. */
static void
bdd_unknown (struct bdd_items *it, const char *start, const char *p)
{
    if (it->unknown[0])
        return;
    size_t k = 0;
    for (const char *c = start; c < p && k + 1 < sizeof it->unknown; c++)
        it->unknown[k++] = (char) ((*c >= 'a' && *c <= 'z') ? *c - 32 : *c);
    it->unknown[k] = '\0';
    snprintf (it->rest, sizeof it->rest, "%s", p);
}

/* Scan S, print GNU's item notes and fill IT. CUR_YEAR fills a date
   without a year. */
static void
bdd_scan (const char *s, struct bdd_items *it, long long cur_year)
{
    memset (it, 0, sizeof *it);
    it->day_number = -1;
    const char *p = s;
    if (!*bd_skip_space (p)) {
        /* GNU reads an empty string as the number 0: midnight today. */
        it->times = 1;
        bdd_say ("parsed number part: 00:00:00");
        return;
    }
    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\v' ||
               *p == '\f' || *p == ',')
            p++;
        if (!*p)
            break;
        if (*p == '@') {
            const char *q = p + 1;
            int neg = *q == '-';
            if (*q == '-' || *q == '+') q++;
            long long v = 0;
            int d, frac = 0;
            if (bd_read_num (&q, &v, &d) < 0)
                v = 0;
            if (*q == '.' || *q == ',')
                for (q++; *q >= '0' && *q <= '9'; q++)
                    if (*q != '0') frac = 1;
            it->epoch = 1;
            bdd_say ("parsed number of seconds part: number of seconds: %lld",
                     neg ? -v - frac : v);
            return;
        }
        int sign = 0;
        if ((*p == '+' || *p == '-') && *bd_skip_space (p + 1) >= '0' && *bd_skip_space (p + 1) <= '9') {
            sign = *p == '-' ? -1 : 1;
            p = bd_skip_space (p + 1);
        }
        if (*p >= '0' && *p <= '9') {
            long long n1 = 0, n2 = 0, n3 = 0;
            int d1 = 0, d2 = 0, d3 = 0;
            if (bd_read_num (&p, &n1, &d1) < 0) {
                /* Too many digits for any item: note it and move on. */
                const char *start = p;
                p += strspn (p, "0123456789");
                bdd_unknown (it, start, p);
                continue;
            }
            if (!sign && *p == '-' && p[1] >= '0' && p[1] <= '9') {
                /* YYYY-MM-DD, maybe with T and a time. */
                const char *q = p + 1;
                const char *q3 = NULL;
                if (bd_read_num (&q, &n2, &d2) == 0 && *q == '-' &&
                    (q3 = q + 1, bd_read_num (&q3, &n3, &d3) == 0)) {
                    q = q3;
                    it->dates = it->year_given = 1;
                    it->year = bdd_year (n1, d1);
                    it->month = (int) n2;
                    it->mday = (int) n3;
                    p = q;
                    if ((*p == 'T' || *p == 't') && p[1] >= '0' && p[1] <= '9') {
                        const char *r = p + 1;
                        long long h = 0;
                        int dh = 0;
                        if (bd_read_num (&r, &h, &dh) == 0 && *r == ':') {
                            bdd_read_clock (it, &r, h);
                            it->times = 1;
                            long off;
                            int zoned = bdd_num_zone (&r, &off);
                            if (zoned) { it->zone = off; it->zones = 1; }
                            char frac[16] = "", z[16], zone[24] = "";
                            if (it->ns) snprintf (frac, sizeof frac, ".%09ld", it->ns);
                            if (zoned) snprintf (zone, sizeof zone, " UTC%s", bdd_zone_str (off, z, sizeof z));
                            bdd_say ("parsed datetime part: (Y-M-D) %04lld-%02d-%02d %02d:%02d:%02d%s%s",
                                     it->year, it->month, it->mday, it->hour, it->min, it->sec, frac, zone);
                            p = r;
                            continue;
                        }
                    }
                    bdd_print_date ("date", it);
                    continue;
                }
            }
            if (!sign && *p == '-' && bd_is_alpha (p[1])) {
                /* D-Mon-YYYY */
                const char *q = p + 1;
                char w[16];
                int m;
                if (bd_read_word (&q, w, sizeof w) && (m = bd_month_word (w)) >= 0) {
                    it->dates = 1;
                    it->month = m + 1;
                    it->mday = (int) n1;
                    it->year = cur_year;
                    const char *q3 = q + 1;
                    if (*q == '-' && bd_read_num (&q3, &n3, &d3) == 0) {
                        q = q3;
                        it->year = bdd_year (n3, d3);
                        it->year_given = 1;
                    }
                    p = q;
                    bdd_print_date ("date", it);
                    continue;
                }
            }
            if (!sign && *p == '/' && p[1] >= '0' && p[1] <= '9') {
                const char *q = p + 1;
                if (bd_read_num (&q, &n2, &d2) < 0) {
                    const char *start = p;
                    p = q + strspn (q, "0123456789");
                    bdd_unknown (it, start, p);
                    continue;
                }
                it->dates = 1;
                if (*q == '/' && q[1] >= '0' && q[1] <= '9') {
                    q++;
                    if (bd_read_num (&q, &n3, &d3) < 0) {
                        const char *start = p;
                        p = q + strspn (q, "0123456789");
                        bdd_unknown (it, start, p);
                        continue;
                    }
                    it->year_given = 1;
                    if (d1 >= 4) {
                        it->year = n1; it->month = (int) n2; it->mday = (int) n3;
                    } else {
                        bdd_say ("warning: value %lld has less than 4 digits. Assuming MM/DD/YY[YY]", n1);
                        it->month = (int) n1; it->mday = (int) n2; it->year = bdd_year (n3, d3);
                    }
                } else {
                    it->month = (int) n1; it->mday = (int) n2; it->year = cur_year;
                }
                p = q;
                bdd_print_date ("date", it);
                continue;
            }
            if (!sign && *p == ':') {
                bdd_read_clock (it, &p, n1);
                it->times = 1;
                bdd_meridian (it, &p);
                const char *q = bd_skip_space (p);
                long off;
                int zoned = 0;
                if (bdd_num_zone (&q, &off)) {
                    it->zone = off;
                    it->zones = zoned = 1;
                    p = q;
                }
                bdd_print_time ("time", it, zoned);
                continue;
            }
            /* A bare number: a meridian makes it an hour; before a day
               name it is the day's ordinal; before a unit, an amount. */
            char w[16];
            const char *q = p;
            size_t wl = bdd_peek_word (q, w, sizeof w);
            if (!sign && wl && (!strcmp (w, "am") || !strcmp (w, "pm"))) {
                it->hour = (int) n1;
                it->min = it->sec = 0;
                it->ns = 0;
                bdd_meridian (it, &p);
                it->times = 1;
                bdd_print_time ("time", it, 0);
                continue;
            }
            if (!sign && wl && bd_month_word (w) >= 0) {
                /* D Mon [YYYY] */
                q = bd_skip_space (q);
                bd_read_word (&q, w, sizeof w);
                it->dates = 1;
                it->month = bd_month_word (w) + 1;
                it->mday = (int) n1;
                it->year = cur_year;
                const char *r = bd_skip_space (q);
                long long y;
                int dy;
                if (bd_read_num (&r, &y, &dy) == 0 && *r != ':') {
                    it->year = bdd_year (y, dy);
                    it->year_given = 1;
                    q = r;
                }
                bdd_print_date ("date", it);
                p = q;
                continue;
            }
            if (!sign && wl && bd_weekday_word (w) >= 0) {
                q = bd_skip_space (q);
                bd_read_word (&q, w, sizeof w);
                if (*q == '.') q++;
                it->day_ordinal = n1;
                it->day_number = bd_weekday_word (w);
                it->ordinal_given = 1;
                bdd_print_day (it);
                p = q;
                continue;
            }
            if (bdd_rel_item (it, &p, sign < 0 ? -n1 : n1))
                continue;
            if (sign) {
                /* A signed number alone: a zone offset of a time read
                   before (GNU's "10:00 +2"), not reported here. */
                continue;
            }
            if (it->dates && !it->year_given && !it->rels && (it->times || d1 > 2)) {
                it->year = n1;
                it->year_given = 1;
                bdd_say ("parsed number part: year: %lld", n1);
            } else if (d1 > 4) {
                it->dates = it->year_given = 1;
                it->year = n1 / 10000;
                it->month = (int) (n1 / 100 % 100);
                it->mday = (int) (n1 % 100);
                bdd_print_date ("number", it);
            } else {
                it->times = 1;
                it->hour = (int) (d1 <= 2 ? n1 : n1 / 100);
                it->min = (int) (d1 <= 2 ? 0 : n1 % 100);
                it->sec = 0;
                it->ns = 0;
                /* A signed offset following a bare hour is part of the
                   time. A signed count followed by a unit stays relative. */
                const char *z = bd_skip_space (p);
                long off, mult;
                if (bdd_num_zone (&z, &off) &&
                    (!bdd_peek_word (z, w, sizeof w) || bdd_unit (w, &mult) < 0)) {
                    it->hour = (int) n1;
                    it->min = 0;
                    it->zones = 1;
                    it->zone = off;
                    p = z;
                    bdd_print_time ("time", it, 1);
                } else
                    bdd_print_time ("number", it, 0);
            }
            continue;
        }
        if (sign) {
            p++;
            continue;
        }
        if (!bd_is_alpha (*p)) {
            p++;
            continue;
        }
        const char *start = p;
        char w[32];
        size_t wl = bd_read_word (&p, w, sizeof w);
        if (!wl) {
            while (bd_is_alpha (*p) || *p == '.') p++;
            continue;
        }
        long ord, zoff;
        int m, wd;
        if ((m = bd_month_word (w)) >= 0) {
            long long n;
            int d;
            const char *q = bd_skip_space (p);
            it->dates = 1;
            it->month = m + 1;
            it->year = cur_year;
            if (bd_read_num (&q, &n, &d) == 0 && *q != ':') {
                it->mday = (int) n;
                p = q;
                const char *r = p;
                int comma = 0;
                while (*r == ' ' || *r == '\t' || *r == ',') { if (*r == ',') comma = 1; r++; }
                long long y;
                int dy;
                const char *s2 = r;
                if (bd_read_num (&s2, &y, &dy) == 0 && *s2 != ':') {
                    it->year = bdd_year (y, dy);
                    it->year_given = 1;
                    bdd_print_date ("date", it);
                    if (!comma)
                        bdd_say ("parsed number part: year: %lld", y);
                    p = s2;
                } else {
                    bdd_print_date ("date", it);
                }
            } else {
                it->mday = 1;
                bdd_print_date ("date", it);
            }
            continue;
        }
        if ((wd = bd_weekday_word (w)) >= 0) {
            it->day_number = wd;
            it->day_ordinal = 0;
            it->ordinal_given = 0;
            bdd_print_day (it);
            continue;
        }
        if (bd_ordinal_word (w, &ord)) {
            char w2[16];
            const char *q = bd_skip_space (p);
            if (bd_read_word (&q, w2, sizeof w2) && (wd = bd_weekday_word (w2)) >= 0) {
                it->day_number = wd;
                it->day_ordinal = ord;
                it->ordinal_given = 1;
                bdd_print_day (it);
                p = q;
                continue;
            }
            if (bdd_rel_item (it, &p, ord))
                continue;
        } else {
            long mult;
            int field = bdd_unit (w, &mult);
            if (field >= 0) {
                p = start;
                bdd_rel_item (it, &p, 1);
                continue;
            }
            if (!strcmp (w, "tomorrow") || !strcmp (w, "yesterday") ||
                !strcmp (w, "today") || !strcmp (w, "now")) {
                if (w[0] == 't' && w[2] == 'm') bdd_add_rel (it, 2, 1);
                else if (w[0] == 'y') bdd_add_rel (it, 2, -1);
                it->rels = 1;
                bdd_print_rel (it);
                continue;
            }
            if (bd_zone_word (w, &zoff) == 0) {
                long extra;
                const char *q = p;
                if (bdd_num_zone (&q, &extra)) {
                    zoff += extra;
                    p = q;
                }
                char z[16];
                it->zone = zoff;
                it->zones = 1;
                bdd_say ("parsed zone part: UTC%s", bdd_zone_str (zoff, z, sizeof z));
                continue;
            }
        }
        bdd_unknown (it, start, p);
    }
}

/* The string the parser reads: comments in parentheses dropped, and a
   leading TZ="ZONE" taken off into *ZONE (allocated). */
static char *
bdd_prepare (const char *s, char **zone)
{
    size_t n = strlen (s);
    char *c = malloc (n + 1);
    *zone = NULL;
    if (!c)
        return NULL;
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
            if (depth) depth--;
        } else if (!depth) {
            if (ch == '"') inq = 1;
            c[o++] = ch;
        }
    }
    c[o] = '\0';
    const char *p = bd_skip_space (c);
    if (!strncmp (p, "TZ=\"", 4)) {
        const char *q = p + 4;
        char *z = malloc (strlen (q) + 1);
        size_t k = 0;
        if (!z)
            return c;
        for (; *q && *q != '"'; q++) {
            if (*q == '\\' && (q[1] == '\\' || q[1] == '"'))
                q++;
            z[k++] = *q;
        }
        z[k] = '\0';
        if (*q == '"') {
            *zone = z;
            memmove (c, q + 1, strlen (q + 1) + 1);
        } else
            free (z);
    }
    return c;
}

/* Swap the shell's TZ for ZONE while the notes render times in it, as
   bd_parse_date_in_zone does for the parse. */
struct bdd_tz { SHELL_VAR *v; char *saved; int attributes, made, active; };

static void
bdd_tz_push (struct bdd_tz *st, const char *zone)
{
    memset (st, 0, sizeof *st);
    if (!zone)
        return;
    SHELL_VAR *v = find_variable ("TZ");
    if (v && (readonly_p (v) || array_p (v) || assoc_p (v) || function_p (v)))
        return;
    if (!v) {
        v = bind_variable ("TZ", (char *) zone, 0);
        if (!v)
            return;
        st->made = 1;
    } else {
        char *value = strdup (zone);
        if (!value)
            return;
        st->saved = value_cell (v);
        st->attributes = v->attributes;
        var_setvalue (v, value);
        VUNSETATTR (v, att_invisible);
        INVALIDATE_EXPORTSTR (v);
    }
    VSETATTR (v, att_exported);
    array_needs_making = 1;
    sv_tz ("TZ");
    st->v = v;
    st->active = 1;
}

static void
bdd_tz_pop (struct bdd_tz *st)
{
    if (!st->active)
        return;
    if (st->made)
        unbind_variable ("TZ");
    else {
        SHELL_VAR *v = st->v;
        free (value_cell (v));
        var_setvalue (v, st->saved);
        v->attributes = st->attributes;
        INVALIDATE_EXPORTSTR (v);
    }
    array_needs_making = 1;
    sv_tz ("TZ");
    st->active = 0;
}

/* Normalize a wall-clock TM by calendar arithmetic. */
static void
bdd_normalize (struct tm *tm)
{
    struct tm c = *tm;
    c.tm_isdst = 0;
    time_t x = timegm (&c);
    if (x != (time_t) -1 || c.tm_year)
        *tm = c;
}

/* The TZ value the C library uses, for GNU's "TZ=... environment value". */
static const char *
bdd_env_tz (void)
{
    SHELL_VAR *v = find_variable ("TZ");
    if (v && exported_p (v) && !invisible_p (v) && !array_p (v) && !assoc_p (v))
        return value_cell (v) ? value_cell (v) : "";
    return NULL;
}

/* The notes for date string S. OK says whether the parse succeeded, with
   the result T and NSEC; NOW is the parse's base time. */
static void
bdd_trace (const char *s, const struct timespec *now, int ok, time_t t, long nsec, int utc)
{
    char *zone_name = NULL;
    char *str = bdd_prepare (s, &zone_name);
    struct bdd_items it;
    struct bdd_tz tzs;
    struct tm wall, w2;
    char a[64], b[64], z[16];

    if (!str)
        return;
    bdd_tz_push (&tzs, zone_name);
    long long cur_year = 1970;
    {
        struct tm nt;
        time_t ns = now->tv_sec;
        if (utc ? gmtime_r (&ns, &nt) : localtime_r (&ns, &nt))
            cur_year = (long long) nt.tm_year + 1900;
    }
    bdd_scan (str, &it, cur_year);
    if (!ok) {
        if (it.unknown[0])
            bdd_say ("error: unknown word '%s'", it.unknown);
        if (it.unknown[0] && *it.rest)
            bdd_say ("error: parsing failed, stopped at '%s'", it.rest);
        else
            bdd_say ("error: parsing failed");
        goto done;
    }

    const char *env = bdd_env_tz ();
    int universal = utc || (env && strcmp (env, "UTC0") == 0);
    if (it.epoch)
        bdd_say ("input timezone: '@timespec' - always UTC");
    else if (it.zones)
        bdd_say ("input timezone: parsed date/time string (%s)", bdd_zone_str (it.zone, z, sizeof z));
    else if (zone_name)
        bdd_say ("input timezone: TZ=\"%s\" in date string", zone_name);
    else if (universal)
        bdd_say ("input timezone: TZ=\"UTC0\" environment value or -u");
    else if (env)
        bdd_say ("input timezone: TZ=\"%s\" environment value", env);
    else
        bdd_say ("input timezone: system default");

    if (!it.epoch && (utc ? gmtime_r (&now->tv_sec, &wall) : localtime_r (&now->tv_sec, &wall))) {
        char tzs_txt[24] = "";
        if (it.zones)
            snprintf (tzs_txt, sizeof tzs_txt, " TZ=%s", bdd_zone_str (it.zone, z, sizeof z));
        if (it.times) {
            wall.tm_hour = it.pm || it.am ? it.hour % 12 + (it.pm ? 12 : 0) : it.hour;
            wall.tm_min = it.min;
            wall.tm_sec = it.sec;
            bdd_say ("using specified time as starting value: '%02d:%02d:%02d'",
                     wall.tm_hour, wall.tm_min, wall.tm_sec);
        } else if (it.dates || it.days || (it.zones && !it.rels)) {
            wall.tm_hour = wall.tm_min = wall.tm_sec = 0;
            bdd_say ("warning: using midnight as starting time: 00:00:00");
        } else
            bdd_say ("using current time as starting value: '%02d:%02d:%02d'",
                     wall.tm_hour, wall.tm_min, wall.tm_sec);
        if (it.dates) {
            wall.tm_year = (int) (it.year - 1900);
            wall.tm_mon = it.month - 1;
            wall.tm_mday = it.mday;
        } else if (!it.days) {
            snprintf (a, sizeof a, "(Y-M-D) %04lld-%02d-%02d", (long long) wall.tm_year + 1900,
                      wall.tm_mon + 1, wall.tm_mday);
            bdd_say ("using current date as starting value: '%s'", a);
        }
        if (it.days && it.dates)
            bdd_say ("warning: day (%s) ignored when explicit dates are given",
                     bdd_day_str (&it, a, sizeof a));
        else if (it.days) {
            bdd_normalize (&wall);
            long long ord = it.day_ordinal;
            long long mday = (long long) wall.tm_mday + (it.day_number - wall.tm_wday + 7) % 7
                + 7 * (ord - (0 < ord && wall.tm_wday != it.day_number));
            /* The parser refused a day past an int; this is only a note. */
            if (mday >= INT_MIN && mday <= INT_MAX)
                wall.tm_mday = (int) mday;
            bdd_normalize (&wall);
            bdd_say ("new start date: '%s' is '%s%s'", bdd_day_str (&it, a, sizeof a),
                     bdd_wall_str (&wall, b, sizeof b), tzs_txt);
        }
        bdd_normalize (&wall);
        bdd_say ("starting date/time: '%s%s'", bdd_wall_str (&wall, a, sizeof a), tzs_txt);
        w2 = wall;
        if (it.rel_y || it.rel_mo || it.rel_d) {
            if ((it.rel_y || it.rel_mo) && wall.tm_mday != 15)
                bdd_say ("warning: when adding relative months/years, it is recommended to specify the 15th of the months");
            if (it.rel_d && wall.tm_hour != 12)
                bdd_say ("warning: when adding relative days, it is recommended to specify noon");
            /* Only a note: the parser refused amounts past these. */
            if (it.rel_y > -INT_MAX / 2 && it.rel_y < INT_MAX / 2 &&
                it.rel_mo > -INT_MAX / 2 && it.rel_mo < INT_MAX / 2 &&
                it.rel_d > -INT_MAX / 2 && it.rel_d < INT_MAX / 2) {
                long long y = w2.tm_year + it.rel_y, mo = w2.tm_mon + it.rel_mo,
                    d = w2.tm_mday + it.rel_d;
                if (y >= INT_MIN && y <= INT_MAX && mo >= INT_MIN && mo <= INT_MAX &&
                    d >= INT_MIN && d <= INT_MAX) {
                    w2.tm_year = (int) y;
                    w2.tm_mon = (int) mo;
                    w2.tm_mday = (int) d;
                }
            }
            bdd_normalize (&w2);
            bdd_say ("after date adjustment (%+lld years, %+lld months, %+lld days),",
                     it.rel_y, it.rel_mo, it.rel_d);
            bdd_say ("    new date/time = '%s%s'", bdd_wall_str (&w2, a, sizeof a), tzs_txt);
        }
        long long relsec, hs, ms;
        if (__builtin_mul_overflow (it.rel_h, 3600LL, &hs) ||
            __builtin_mul_overflow (it.rel_mi, 60LL, &ms) ||
            __builtin_add_overflow (hs, ms, &relsec) ||
            __builtin_add_overflow (relsec, it.rel_s, &relsec))
            relsec = 0;   /* the parser refused such a sum anyway */
        bdd_say ("'%s%s' = %lld epoch-seconds", bdd_wall_str (&w2, a, sizeof a), tzs_txt,
                 (long long) t - relsec);
        if (relsec) {
            bdd_say ("after time adjustment (%+lld hours, %+lld minutes, %+lld seconds, %+d ns),",
                     it.rel_h, it.rel_mi, it.rel_s, 0);
            bdd_say ("    new time = %lld epoch-seconds", (long long) t);
        }
    }

    if (universal)
        bdd_say ("timezone: Universal Time");
    else if ((env = bdd_env_tz ()))
        bdd_say ("timezone: TZ=\"%s\" environment value", env);
    else
        bdd_say ("timezone: system default");
    bdd_say ("final: %lld.%09ld (epoch-seconds)", (long long) t, nsec);
    if (gmtime_r (&t, &wall))
        bdd_say ("final: %s (UTC)", bdd_wall_str (&wall, a, sizeof a));
    if (utc ? gmtime_r (&t, &wall) : localtime_r (&t, &wall)) {
        struct tm c = wall;
        long off = (long) (timegm (&c) - t);
        bdd_say ("final: %s (UTC%s)", bdd_wall_str (&wall, a, sizeof a),
                 bdd_zone_str (off, z, sizeof z));
    }
done:
    bdd_tz_pop (&tzs);
    free (zone_name);
    free (str);
}

/* GNU's note before each output: the format in the locale's quotes. */
static void
bdd_output_format (const char *fmt)
{
    char *q = bos_quote (fmt);
    bdd_say ("output format: %s", q ? q : fmt);
    free (q);
}

#endif
