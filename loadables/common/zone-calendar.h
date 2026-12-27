/* SPDX-License-Identifier: MIT */
#ifndef BOS_ZONE_CALENDAR_H
#define BOS_ZONE_CALENDAR_H
#include <stdint.h>
#define ZR_DAY 86400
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

static inline int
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

#endif
