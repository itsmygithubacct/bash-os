/* SPDX-License-Identifier: MIT */
/* r91-a3-002: the ordinal words first, third ... twelfth multiply a
   relative item as GNU's "Relative items in date strings" describes;
   "second" stays a time unit. Expected values are GNU coreutils 9.7. */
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

static int pass, fail;

/* WANT NULL: the string must be rejected. */
static void one (const char *s, const char *want)
{
    struct timespec now;
    time_t out = 0;
    long nsec = 0;
    char got[64];
    struct tm tm;
    int rc;

    memset (&now, 0, sizeof now);
    now.tv_sec = 1700000000;   /* 2023-11-14 22:13:20 UTC */
    rc = bd_parse_date (s, &now, &out, &nsec, 0);
    if (!want) {
        if (rc != 0) { printf ("  PASS  invalid '%s'\n", s); pass++; }
        else { printf ("  FAIL  '%s' accepted, expected invalid\n", s); fail++; }
        return;
    }
    if (rc != 0 || !gmtime_r (&out, &tm)) {
        printf ("  FAIL  '%s' rejected, expected %s\n", s, want);
        fail++;
        return;
    }
    strftime (got, sizeof got, "%Y-%m-%d %H:%M:%S", &tm);
    if (strcmp (got, want)) {
        printf ("  FAIL  '%s' -> %s, expected %s\n", s, got, want);
        fail++;
    } else {
        printf ("  PASS  '%s' -> %s\n", s, got);
        pass++;
    }
}

int main (void)
{
    setenv ("TZ", "UTC0", 1);
    tzset ();
    /* controls */
    one ("2024-01-10 12:00:00 next day", "2024-01-11 12:00:00");
    one ("2024-01-10 12:00:00 3 days", "2024-01-13 12:00:00");
    one ("2024-01-10 12:00:00 last week", "2024-01-03 12:00:00");
    one ("2024-01-10 12:00:00 this month", "2024-01-10 12:00:00");
    /* the finding */
    one ("2024-01-10 12:00:00 first day", "2024-01-11 12:00:00");
    one ("2024-01-10 12:00:00 third day", "2024-01-13 12:00:00");
    one ("2024-01-10 12:00:00 third week", "2024-01-31 12:00:00");
    one ("2024-01-10 12:00:00 fifth month", "2024-06-10 12:00:00");
    one ("2024-01-10 12:00:00 eleventh minute", "2024-01-10 12:11:00");
    one ("2024-01-10 12:00:00 twelfth hour", "2024-01-11 00:00:00");
    /* every other ordinal, plural units, ago, case */
    one ("2024-01-10 12:00:00 fourth year", "2028-01-10 12:00:00");
    one ("2024-01-10 12:00:00 sixth fortnight", "2024-04-03 12:00:00");
    one ("2024-01-10 12:00:00 seventh sec", "2024-01-10 12:00:07");
    one ("2024-01-10 12:00:00 eighth mins", "2024-01-10 12:08:00");
    one ("2024-01-10 12:00:00 ninth days", "2024-01-19 12:00:00");
    one ("2024-01-10 12:00:00 tenth hours ago", "2024-01-10 02:00:00");
    one ("2024-01-10 12:00:00 third day ago", "2024-01-07 12:00:00");
    one ("2024-01-10 12:00:00 Third Day", "2024-01-13 12:00:00");
    /* "second" is the unit: one second, then one day */
    one ("2024-01-10 12:00:00 second day", "2024-01-11 12:00:01");
    /* relative item before the absolute ones */
    one ("third day 2024-01-10 12:00:00", "2024-01-13 12:00:00");
    one ("2024-01-10 third day 12:00:00", "2024-01-13 12:00:00");
    /* not ordinals, or no unit */
    one ("2024-01-10 12:00:00 third", NULL);
    one ("2024-01-10 12:00:00 thirteenth day", NULL);
    one ("2024-01-10 12:00:00 first first day", NULL);
    one ("2024-01-10 12:00:00 first 3 days", NULL);
    printf ("r91-a3-002: %d passed, %d failed\n", pass, fail);
    return fail ? 1 : 0;
}
