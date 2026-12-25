/* SPDX-License-Identifier: MIT */
/* Time zones read here and not by the C library: files as RFC 9636 has them,
   and the TZ strings of POSIX. */
#ifndef BASHOS_ZONE_RULES_H
#define BASHOS_ZONE_RULES_H

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZR_DAY 86400

struct zr_kind { long offset; int dst; char name[32]; };
struct zr_change { char how; int month, week, day; long at; };  /* how: M, J or 0 */
struct zr_rule { struct zr_kind usual, summer; struct zr_change from, to; int two;
    /* The year that was looked at last: its bounds and changes. */
    int64_t start, end, summer_from, summer_to; };
struct zr_zone {
    int64_t *when;
    unsigned char *which;
    struct zr_kind *kinds;
    size_t changes, nkinds;
    struct zr_rule rule;
    int ruled;
};

/* Days from 1970-01-01 to the first of the MONTH, from 1, of YEAR. */
static int64_t
zr_days (int64_t year, int month)
{
    static const int before[] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
    /* The leap days until then, counted from year 0 of 400 years, so that
       years before it need no care. */
    int64_t y = year - (month < 3), era = y / 400 - (y % 400 < 0), rest = y - era * 400;
    return year * 365 + era * 97 + rest / 4 - rest / 100 + before[month - 1] - 719527;
}

static int
zr_leap (int64_t year)
{
    return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
}

/* The year that the second T is in. */
static int64_t
zr_year (int64_t t)
{
    /* 400 years have 146097 days; that is right but for a year. */
    int64_t day = t / ZR_DAY - (t % ZR_DAY < 0), year = 1970 + day * 400 / 146097;
    while (zr_days (year, 1) > day) year--;
    while (zr_days (year + 1, 1) <= day) year++;
    return year;
}

static const char *
zr_parse_name (const char *p, char *to, size_t size)
{
    int angled = *p == '<';
    const char *start = p += angled;
    while (angled ? *p && *p != '>' : isalpha ((unsigned char) *p)) p++;
    size_t n = p - start;
    if (n < 3 || n >= size || (angled && *p != '>')) return NULL;
    memcpy (to, start, n);
    to[n] = 0;
    return p + angled;
}

static const char *
zr_parse_time (const char *p, long *seconds)
{
    int sign = 1, unit = 3600;
    if (*p == '-' || *p == '+') sign = *p++ == '-' ? -1 : 1;
    if (!isdigit ((unsigned char) *p)) return NULL;
    for (*seconds = 0; unit; unit /= 60) {
        long n = 0;
        while (isdigit ((unsigned char) *p) && n < 1000) n = n * 10 + *p++ - '0';
        *seconds += n * unit;
        if (*p != ':' || !isdigit ((unsigned char) p[1])) break;
        p++;
    }
    *seconds *= sign;
    return p;
}

static const char *
zr_parse_change (const char *p, struct zr_change *c)
{
    int used = 0;
    c->how = *p == 'M' || *p == 'J' ? *p : 0;
    c->at = 7200;
    if (c->how == 'M') {
        if (sscanf (p, "M%2d.%1d.%1d%n", &c->month, &c->week, &c->day, &used) != 3 || c->month < 1 || c->month > 12
            || c->week < 1 || c->week > 5 || c->day > 6 || c->day < 0) return NULL;
    } else if (sscanf (p + (c->how == 'J'), "%3d%n", &c->day, &used) != 1 || c->day < 0 || c->day > 365) return NULL;
    else used += c->how == 'J';
    p += used;
    return *p == '/' ? zr_parse_time (p + 1, &c->at) : p;
}

/* Read a TZ string such as CET-1CEST,M3.5.0,M10.5.0/3. */
static int
zr_parse_rule (const char *p, struct zr_rule *r)
{
    long west;
    memset (r, 0, sizeof *r);
    if (!(p = zr_parse_name (p, r->usual.name, sizeof r->usual.name)) || !(p = zr_parse_time (p, &west))) return 0;
    r->usual.offset = -west;
    if (!*p) return 1;
    if (!(p = zr_parse_name (p, r->summer.name, sizeof r->summer.name))) return 0;
    r->summer.offset = r->usual.offset + 3600;
    r->summer.dst = r->two = 1;
    if (*p && *p != ',') {
        if (!(p = zr_parse_time (p, &west))) return 0;
        r->summer.offset = -west;
    }
    if (!*p) p = ",M3.2.0,M11.1.0";
    if (*p != ',' || !(p = zr_parse_change (p + 1, &r->from))) return 0;
    if (!*p) p = ",M11.1.0";
    return *p == ',' && (p = zr_parse_change (p + 1, &r->to)) && !*p;
}

/* When the change comes in YEAR, as seconds of local time from 1970. */
static int64_t
zr_change_in (const struct zr_change *c, int64_t year)
{
    static const int length[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int64_t day;
    if (c->how == 'M') {
        day = zr_days (year, c->month);
        int weekday = (int) (((day + 4) % 7 + 7) % 7), month = length[c->month - 1] + (c->month == 2 && zr_leap (year));
        int at = (c->day - weekday + 7) % 7 + 7 * (c->week - 1);
        while (at >= month) at -= 7;
        day += at;
    } else {
        day = zr_days (year, 1) + c->day;
        if (c->how == 'J') day += (zr_leap (year) && c->day >= 60) - 1;
    }
    return day * ZR_DAY + c->at;
}

static const struct zr_kind *
zr_by_rule (struct zr_rule *r, int64_t t)
{
    if (!r->two) return &r->usual;
    if (t < r->start || t >= r->end) {
        int64_t year = zr_year (t + r->usual.offset);
        r->start = zr_days (year, 1) * ZR_DAY - r->usual.offset;
        r->end = zr_days (year + 1, 1) * ZR_DAY - r->usual.offset;
        r->summer_from = zr_change_in (&r->from, year) - r->usual.offset;
        r->summer_to = zr_change_in (&r->to, year) - r->summer.offset;
    }
    int64_t from = r->summer_from, to = r->summer_to;
    int summer = from < to ? t >= from && t < to : t >= from || t < to;
    return summer ? &r->summer : &r->usual;
}

/* What holds at T. */
static const struct zr_kind *
zr_at (struct zr_zone *z, int64_t t)
{
    if (!z->nkinds || (z->ruled && (!z->changes || t >= z->when[z->changes - 1]))) return zr_by_rule (&z->rule, t);
    if (!z->changes || t < z->when[0]) return &z->kinds[0];
    size_t lo = 0, hi = z->changes;
    while (hi - lo > 1) {
        size_t mid = lo + (hi - lo) / 2;
        if (z->when[mid] <= t) lo = mid;
        else hi = mid;
    }
    return &z->kinds[z->which[lo]];
}

static void
zr_free (struct zr_zone *z)
{
    free (z->when);
    free (z->which);
    free (z->kinds);
    memset (z, 0, sizeof *z);
}

static int64_t
zr_number (const unsigned char *p, int bytes)
{
    uint64_t n = *p & 0x80 ? ~0ULL : 0;
    while (bytes--) n = n << 8 | *p++;
    return (int64_t) n;
}

/* Take the zone out of the N bytes at P. */
static int
zr_parse_file (const unsigned char *p, size_t n, struct zr_zone *z)
{
    const unsigned char *end = p + n;
    for (int wide = 0;; wide = 1) {
        if (end - p < 44 || memcmp (p, "TZif", 4)) return 0;
        uint32_t of[6];                 /* isut isstd leap time type char */
        int version = p[4], size = wide ? 8 : 4;
        for (int i = 0; i < 6; i++) {
            of[i] = (uint32_t) zr_number (p + 20 + 4 * i, 4);
            if (of[i] > 1000000) return 0;
        }
        p += 44;
        size_t body = (size_t) of[3] * size + of[3] + (size_t) of[4] * 6 + of[5] + (size_t) of[2] * (size + 4) + of[1] + of[0];
        if ((size_t) (end - p) < body || !of[4]) return 0;
        if (!wide && version) {         /* the same follows with wide numbers */
            p += body;
            continue;
        }
        const unsigned char *which = p + (size_t) of[3] * size, *kind = which + of[3], *names = kind + (size_t) of[4] * 6;
        z->changes = of[3];
        z->nkinds = of[4];
        z->when = calloc (of[3] + 1, sizeof *z->when);
        z->which = calloc (of[3] + 1, 1);
        z->kinds = calloc (of[4], sizeof *z->kinds);
        if (!z->when || !z->which || !z->kinds) return 0;
        for (uint32_t i = 0; i < of[3]; i++) {
            z->when[i] = zr_number (p + (size_t) i * size, size);
            z->which[i] = which[i];
            if (which[i] >= of[4]) return 0;
        }
        for (uint32_t i = 0; i < of[4]; i++, kind += 6) {
            z->kinds[i].offset = (long) zr_number (kind, 4);
            z->kinds[i].dst = kind[4];
            if (kind[5] >= of[5]) return 0;
            snprintf (z->kinds[i].name, sizeof z->kinds[i].name, "%.*s", (int) (of[5] - kind[5]), (const char *) names + kind[5]);
        }
        p += body;
        if (wide && end - p > 2 && *p == '\n') {
            const unsigned char *stop = memchr (p + 1, '\n', end - p - 1);
            char rule[256];
            if (stop && stop - p - 1 > 0 && (size_t) (stop - p - 1) < sizeof rule) {
                memcpy (rule, p + 1, stop - p - 1);
                rule[stop - p - 1] = 0;
                z->ruled = zr_parse_rule (rule, &z->rule);
            }
        }
        return 1;
    }
}

/* The zone that TZ=NAME means: a file, a rule, or UTC under that name if it could be one. */
static void
zr_load (const char *name, const char *folder, struct zr_zone *z)
{
    char path[4096];
    memset (z, 0, sizeof *z);
    if (*name == ':') name++;
    if (!*name) name = "Universal";
    int n = snprintf (path, sizeof path, "%s%s%s", *name == '/' ? "" : folder && *folder ? folder : "/usr/share/zoneinfo",
                      *name == '/' ? "" : "/", name);
    FILE *in = n > 0 && (size_t) n < sizeof path ? fopen (path, "r") : NULL;
    if (in) {
        unsigned char *data = malloc (1 << 20);
        size_t got = data ? fread (data, 1, 1 << 20, in) : 0;
        fclose (in);
        int good = zr_parse_file (data, got, z);
        free (data);
        if (good) return;
        zr_free (z);
    }
    if (zr_parse_rule (name, &z->rule)) return;
    memset (&z->rule, 0, sizeof z->rule);
    if (!zr_parse_name (name, z->rule.usual.name, sizeof z->rule.usual.name)) *z->rule.usual.name = 0;
}

#endif
