/* SPDX-License-Identifier: MIT */
/* zdump: the time in zones and the changes of their clocks. Written for
   bash-os from zdump(8) and the observed behaviour of glibc 2.41. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <inttypes.h>
#include <time.h>
#include "gnu-longopt.h"
#include "zone-rules.h"

/* The seconds whose year a struct tm can have. */
#define ZD_FIRST (-67768040609740800LL)
#define ZD_LAST 67768036191676799LL

struct zd { struct zr_zone zone; const char *name; int width, brief; };

static int
zd_known (int64_t t)
{
    return t >= ZD_FIRST && t <= ZD_LAST;
}

static int
zd_local (struct zd *z, int64_t t, struct zr_kind *k)
{
    *k = *zr_at (&z->zone, t);
    /* So that the sum cannot run over. */
    return t > ZD_FIRST - 10 * ZR_DAY && t < ZD_LAST + 10 * ZR_DAY && zd_known (t + k->offset)
           /* With a TZ string the C library goes by the date in UTC. */
           && (z->zone.nkinds || zd_known (t));
}

struct zd_date { int64_t year; int month, day, weekday, hour, minute, second; };

static struct zd_date
zd_split (int64_t t)
{
    struct zd_date d;
    int64_t day = t / ZR_DAY - (t % ZR_DAY < 0);
    long rest = (long) (t - day * ZR_DAY);
    d.year = zr_year (t);
    for (d.month = 12; zr_days (d.year, d.month) > day; d.month--)
        ;
    d.day = (int) (day - zr_days (d.year, d.month)) + 1;
    d.weekday = (int) (((day + 4) % 7 + 7) % 7);
    d.hour = (int) (rest / 3600);
    d.minute = (int) (rest / 60 % 60);
    d.second = (int) (rest % 60);
    return d;
}

static void
zd_time (int64_t t)
{
    struct zd_date d = zd_split (t);
    printf ("%.3s %.3s %2d %02d:%02d:%02d %" PRId64, "SunMonTueWedThuFriSat" + 3 * d.weekday,
            "JanFebMarAprMayJunJulAugSepOctNovDec" + 3 * (d.month - 1), d.day, d.hour, d.minute, d.second, d.year);
}

static void
zd_line (struct zd *z, int64_t t)
{
    struct zr_kind k;
    printf ("%-*s  ", z->width, z->name);
    if (zd_known (t)) {
        zd_time (t);
        fputs (" UT = ", stdout);
    } else printf ("%" PRId64 " (gmtime failed) = ", t);
    if (zd_local (z, t, &k)) {
        zd_time (t + k.offset);
        printf ("%s%s isdst=%d gmtoff=%ld\n", *k.name ? " " : "", k.name, k.dst, k.offset);
    } else printf ("%" PRId64 " (localtime failed)\n", t);
}

/* An offset as +HH, with minutes and seconds when there are any. */
static void
zd_offset (char *to, size_t size, const struct zr_kind *k)
{
    long n = k->offset < 0 ? -k->offset : k->offset;
    int minus = k->offset < 0 || (!n && !strcmp (k->name, "-00"));
    int used = snprintf (to, size, "%c%02ld", minus ? '-' : '+', n / 3600);
    if (n % 3600) used += snprintf (to + used, size - used, "%02ld", n / 60 % 60);
    if (n % 60) snprintf (to + used, size - used, "%02ld", n % 60);
}

static void
zd_quoted (const char *p)
{
    putchar ('"');
    for (; *p; p++)
        switch (*p) {
            case '"': case '\\': printf ("\\%c", *p); break;
            case ' ': fputs ("\\s", stdout); break;
            case '\f': fputs ("\\f", stdout); break;
            case '\n': fputs ("\\n", stdout); break;
            case '\r': fputs ("\\r", stdout); break;
            case '\t': fputs ("\\t", stdout); break;
            case '\v': fputs ("\\v", stdout); break;
            default: putchar (*p);
        }
    putchar ('"');
}

static void
zd_brief (const struct zr_kind *k)
{
    char offset[32];
    zd_offset (offset, sizeof offset, k);
    printf ("\t%s", offset);
    int named = strcmp (offset, k->name) != 0;
    if (named || k->dst) putchar ('\t');
    if (named) {
        const char *p = k->name;
        while (isalpha ((unsigned char) *p)) p++;
        if (*p || p == k->name) zd_quoted (k->name);
        else fputs (k->name, stdout);
    }
    if (k->dst) printf ("\t%d", k->dst);
    putchar ('\n');
}

static int
zd_same (const struct zr_kind *a, const struct zr_kind *b)
{
    return a->offset == b->offset && a->dst == b->dst && !strcmp (a->name, b->name);
}

/* Where between LO and HI, which differ, the change is. */
static int64_t
zd_hunt (struct zd *z, int64_t lo, int64_t hi)
{
    struct zr_kind before, k;
    int known = zd_local (z, lo, &before);
    while (hi - lo > 1) {
        int64_t mid = lo + (hi - lo) / 2;
        if (zd_local (z, mid, &k) == known && (!known || zd_same (&before, &k))) lo = mid;
        else hi = mid;
    }
    return hi;
}

/* The lines about where dates begin and end: DOWN at the end of time. */
static void
zd_edge (struct zd *z, int down)
{
    struct zr_kind k;
    int64_t of = down ? ZD_LAST + 1 : ZD_FIRST, own, lo = of - 5 * ZR_DAY, hi = of + 5 * ZR_DAY;
    while (hi - lo > 1) {
        int64_t mid = lo + (hi - lo) / 2;
        if (zd_local (z, mid, &k) == down) lo = mid;
        else hi = mid;
    }
    own = hi;
    int64_t at[4] = { of - 1, of, own - 1, own };
    if (own < of) at[0] = own - 1, at[1] = own, at[2] = of - 1, at[3] = of;
    int n = own == of ? 2 : 4;
    for (int i = 0; i < n; i++) zd_line (z, at[i]);
}

static void
zd_zone (struct zd *z, int64_t from, int64_t to, int verbose)
{
    struct zr_kind now, next;
    int known = zd_local (z, from, &now);
    if (z->brief) {
        fputs ("\nTZ=", stdout);
        zd_quoted (z->name);
        fputs ("\n-\t-", stdout);
        zd_brief (&now);
    }
    if (verbose) {
        zd_line (z, INT64_MIN);
        zd_edge (z, 0);
    }
    for (int64_t t = from, at; t < to; t = at) {
        QUIT;
        at = to - t > ZR_DAY / 2 ? t + ZR_DAY / 2 : to;
        int good = zd_local (z, at, &next);
        if (good != known || (good && !zd_same (&now, &next))) {
            at = zd_hunt (z, t, at);
            good = zd_local (z, at, &next);
            if (z->brief) {
                struct zd_date d = zd_split (at + next.offset);
                printf ("%" PRId64 "-%02d-%02d\t%02d", d.year, d.month, d.day, d.hour);
                if (d.minute || d.second) printf (":%02d", d.minute);
                if (d.second) printf (":%02d", d.second);
                zd_brief (&next);
            } else {
                zd_line (z, at - 1);
                zd_line (z, at);
            }
        }
        now = next;
        known = good;
    }
    if (verbose) {
        zd_edge (z, 1);
        zd_line (z, INT64_MAX);
    }
}

/* Read [LO,]HI. */
static int
zd_range (const char *text, int64_t *lo, int64_t *hi)
{
    char *end;
    errno = 0;
    int64_t a = strtoimax (text, &end, 10);
    if (errno || end == text) return 0;
    if (!*end) {
        *hi = a;
        return 1;
    }
    if (*end != ',') return 0;
    text = end + 1;
    int64_t b = strtoimax (text, &end, 10);
    if (errno || end == text || *end) return 0;
    *lo = a;
    *hi = b;
    return 1;
}

static int64_t
zd_start (int64_t year)
{
    return year > 2147485547 ? INT64_MAX : year < -2147481748 ? INT64_MIN : zr_days (year, 1) * ZR_DAY;
}

static void
zd_usage (FILE *to)
{
    fputs ("zdump: usage: zdump OPTIONS TIMEZONE ...\nOptions include:\n"
           "  -c [L,]U   from the start of year L (-500) to that of year U (2500)\n"
           "  -t [L,]U   from second L to second U, counted from 1970\n"
           "  -i         list the changes, a short line for each\n"
           "  -v         list the changes, and where dates begin and end\n"
           "  -V         list the changes only\n"
           "  --help     show this\n"
           "  --version  show the version\n", to);
}

int
zdump_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'w' }, { NULL, 0, 0 } };
    int c, verbose = 0, changes = 0, brief = 0, status = -1;
    int64_t years[2] = { -500, 2500 }, span[2] = { INT64_MIN, INT64_MAX };
    bos_getopt g;
    /* These two only come first and alone. */
    if (list && !strcmp (list->word->word, "--version")) {
        puts ("zdump (bash-os)");
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    if (list && !strcmp (list->word->word, "--help")) {
        zd_usage (stdout);
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    bos_getopt_init (&g, "zdump", "c:it:vV", longs + 2, list);
    g.no_hint = 1;
    while (status < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'c':
            case 't':
                if (!zd_range (g.optarg, c == 'c' ? &years[0] : &span[0], c == 'c' ? &years[1] : &span[1])) {
                    fprintf (stderr, "zdump: wild -%c argument %s\n", c, g.optarg);
                    status = EXECUTION_FAILURE;
                }
                break;
            case 'i': brief = 1; break;
            case 'v': verbose = 1; break;
            case 'V': changes = 1; break;
            default: zd_usage (stderr); status = EXECUTION_FAILURE; break;
        }
    if (status < 0) {
        int64_t from = zd_start (years[0]), to = zd_start (years[1]), now = time (NULL);
        if (from < span[0]) from = span[0];
        if (to > span[1]) to = span[1];
        /* A change at the first second counts, one at the last does not. */
        if (from > INT64_MIN) from--;
        if (to > INT64_MIN && to < INT64_MAX) to--;
        struct zd z = { .brief = brief };
        for (int i = 0; i < g.noperands; i++)
            if ((int) strlen (g.operands[i]) > z.width) z.width = strlen (g.operands[i]);
        const char *folder = get_string_value ("TZDIR");
        for (int i = 0; i < g.noperands && !interrupt_state; i++) {
            z.name = g.operands[i];
            zr_load (z.name, folder, &z.zone);
            if (verbose || changes || brief) zd_zone (&z, from, to, verbose && !changes && !brief);
            else {
                struct zr_kind k = *zr_at (&z.zone, now);
                printf ("%-*s  ", z.width, z.name);
                zd_time (now + k.offset);
                printf ("%s%s\n", *k.name ? " " : "", k.name);
            }
            zr_free (&z.zone);
        }
        status = EXECUTION_SUCCESS;
    }
    bos_getopt_free (&g);
    return sh_chkwrite (status);
}

char *zdump_doc[] = {
    "Show the time in zones, or when their clocks change.",
    "",
    "  -i         the changes, a short line for each: the date and time, the",
    "             offset, the name when it is another, and 1 for summer time",
    "  -V         the changes, a line for the second before and the one at each",
    "  -v         also where dates begin and end",
    "  -c [L,]U   from the start of year L (-500) to that of year U (2500)",
    "  -t [L,]U   from second L to second U, counted from 1970",
    "",
    "A TIMEZONE is anything that TZ may hold. Files are taken from TZDIR or",
    "/usr/share/zoneinfo.",
    "",
    "Exit status: 0, or 1 for wrong use.",
    (char *) NULL
};

struct builtin zdump_struct = {
    "zdump", zdump_builtin, BUILTIN_ENABLED, zdump_doc, "zdump [-iVv] [-c [L,]U] [-t [L,]U] TIMEZONE...", 0
};
