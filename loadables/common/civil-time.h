/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_CIVIL_TIME_H
#define BASHOS_CIVIL_TIME_H
#include <errno.h>
#include <time.h>

/* Move the civil clock by DELTA seconds, ignoring the zone. timegm of the
   epoch second -1 is a real instant, so a failure is only an unset result. */
static int
bd_civil_add (struct tm *t, long delta)
{
    struct tm tmp = *t;
    time_t u;

    tmp.tm_isdst = 0;
    errno = 0;
    u = timegm (&tmp);
    if (u == (time_t) -1 && errno != 0)
        return -1;
    u += (time_t) delta;
    return gmtime_r (&u, t) ? 0 : -1;
}

/* 0 when WANT is a real local civil time. Bash's mktime returns -1, with
   errno left alone and *t unchanged, for a time that falls in a DST gap. */
static int
bd_local_exact (struct tm want, time_t *out)
{
    struct tm t = want;
    time_t tt;

    t.tm_isdst = -1;
    errno = 0;
    tt = mktime (&t);
    if (tt == (time_t) -1)
        return -1;
    if (t.tm_year != want.tm_year || t.tm_mon != want.tm_mon ||
        t.tm_mday != want.tm_mday || t.tm_hour != want.tm_hour ||
        t.tm_min != want.tm_min || t.tm_sec != want.tm_sec)
        return -1;
    *out = tt;
    return 0;
}

/* WANT is a civil time mktime rejected. A spring-forward gap has one run of
   missing seconds; GNU date adds that run's length to the clock (02:30
   across a one-hour gap becomes 03:30). Returns 0 and sets *out, or -1. */
static int
bd_dst_gap_forward (struct tm *want, time_t *out)
{
    const int limit = 4 * 3600;
    int lo, hi, at;
    struct tm edge, before, after, norm;
    time_t epoch_before, epoch_after, epoch_norm, civil_before, civil_after;
    long long gap;

    lo = 1;
    hi = limit;
    at = 0;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        struct tm c = *want;
        time_t tt;
        if (bd_civil_add (&c, mid) < 0)
            return -1;
        if (bd_local_exact (c, &tt) == 0) {
            at = mid;
            after = c;
            epoch_after = tt;
            hi = mid - 1;
        } else {
            lo = mid + 1;
        }
    }
    if (!at)
        return -1;

    lo = 1;
    hi = limit;
    at = 0;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        struct tm c = *want;
        time_t tt;
        if (bd_civil_add (&c, -mid) < 0)
            return -1;
        if (bd_local_exact (c, &tt) == 0) {
            at = mid;
            before = c;
            epoch_before = tt;
            hi = mid - 1;
        } else {
            lo = mid + 1;
        }
    }
    if (!at)
        return -1;

    edge = before;
    edge.tm_isdst = 0;
    errno = 0;
    civil_before = timegm (&edge);
    if (civil_before == (time_t) -1 && errno != 0)
        return -1;
    edge = after;
    edge.tm_isdst = 0;
    errno = 0;
    civil_after = timegm (&edge);
    if (civil_after == (time_t) -1 && errno != 0)
        return -1;
    gap = (long long) (civil_after - civil_before) - (long long) (epoch_after - epoch_before);
    if (gap <= 0 || gap > limit)
        return -1;
    norm = *want;
    if (bd_civil_add (&norm, (long) gap) < 0)
        return -1;
    if (bd_local_exact (norm, &epoch_norm) < 0)
        return -1;
    *want = norm;
    *out = epoch_norm;
    return 0;
}

#endif
