/* SPDX-License-Identifier: MIT */
/* r87-a1-009: relative items that land in a DST gap move forward.
   Linked with bash's mktime, which returns -1 for a missing civil time
   and leaves errno unset. An absolute time in the gap stays invalid. */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "loadables.h"
#include "date-parse.h"

SHELL_VAR *find_variable (const char *n) { (void) n; return 0; }
SHELL_VAR *bind_variable (const char *n, const char *v, int f)
{
    (void) n; (void) v; (void) f; return 0;
}
int unbind_variable (const char *n) { (void) n; return 0; }
void sv_tz (const char *n) { (void) n; }
int array_needs_making;

static int one (const char *tz, const char *s, int want_ok, const char *want)
{
    struct timespec now;
    time_t out = 0;
    long nsec = 0;
    char full[80];
    struct tm tm;
    int rc;

    memset (&now, 0, sizeof now);
    now.tv_sec = 1700000000;
    setenv ("TZ", tz, 1);
    tzset ();
    rc = bd_parse_date (s, &now, &out, &nsec, 0);
    if (!want_ok) {
        if (rc != 0) {
            printf ("OK invalid %s\n", s);
            return 0;
        }
        printf ("FAIL expected invalid %s -> %lld\n", s, (long long) out);
        return 1;
    }
    if (rc != 0) {
        printf ("FAIL parse %s | %s\n", tz, s);
        return 1;
    }
    if (!localtime_r (&out, &tm)) {
        printf ("FAIL localtime %s\n", s);
        return 1;
    }
    strftime (full, sizeof full, "%Y-%m-%d %H:%M:%S %Z", &tm);
    {
        char line[96];
        snprintf (line, sizeof line, "%s %lld", full, (long long) out);
        if (strcmp (line, want) != 0) {
            printf ("FAIL %s | %s\n  got  %s\n  want %s\n", tz, s, line, want);
            return 1;
        }
    }
    printf ("OK %s\n", want);
    return 0;
}

int main (void)
{
    int f = 0;

    f += one ("America/New_York", "2026-03-07 12:00 tomorrow", 1,
              "2026-03-08 12:00:00 EDT 1772985600");
    f += one ("America/New_York", "2026-03-07 02:30 tomorrow", 1,
              "2026-03-08 03:30:00 EDT 1772955000");
    f += one ("America/New_York", "2026-03-07 02:30 1 day", 1,
              "2026-03-08 03:30:00 EDT 1772955000");
    f += one ("America/New_York", "2026-03-07 02:30 next day", 1,
              "2026-03-08 03:30:00 EDT 1772955000");
    f += one ("Europe/Berlin", "2026-03-28 02:30 1 day", 1,
              "2026-03-29 03:30:00 CEST 1774747800");
    f += one ("America/New_York", "2026-03-08 02:30", 0, "");
    f += one ("America/New_York", "2025-03-08 02:30 1 year", 1,
              "2026-03-08 03:30:00 EDT 1772955000");
    f += one ("America/New_York", "2026-02-08 02:30 1 month", 1,
              "2026-03-08 03:30:00 EDT 1772955000");
    f += one ("America/New_York", "2026-10-31 01:30 1 day", 1,
              "2026-11-01 01:30:00 EDT 1793511000");
    f += one ("America/New_York", "2026-03-07 02:00:00 1 day", 1,
              "2026-03-08 03:00:00 EDT 1772953200");
    f += one ("America/New_York", "2026-03-07 02:59:59 1 day", 1,
              "2026-03-08 03:59:59 EDT 1772956799");
    f += one ("America/New_York", "2026-03-07 01:59:59 1 day", 1,
              "2026-03-08 01:59:59 EST 1772953199");
    f += one ("Australia/Lord_Howe", "2026-10-03 02:00 1 day", 1,
              "2026-10-04 02:30:00 +11 1791041400");
    f += one ("Australia/Lord_Howe", "2026-10-03 02:15 1 day", 1,
              "2026-10-04 02:45:00 +11 1791042300");
    f += one ("Pacific/Chatham", "2026-09-26 02:45 1 day", 1,
              "2026-09-27 03:45:00 +1345 1790431200");
    f += one ("Pacific/Chatham", "2026-09-26 03:00 1 day", 1,
              "2026-09-27 04:00:00 +1345 1790432100");
    printf ("fails=%d\n", f);
    return f ? 1 : 0;
}
