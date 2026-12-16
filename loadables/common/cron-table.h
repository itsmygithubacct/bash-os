/* SPDX-License-Identifier: MIT */
/* cron-table.h - one reader for crontab lines, shared by crontab(1), which
 * checks a table, and cron(8), which runs it, so a line means the same to
 * both. It accepts what Debian 13's cron accepts (r134-a6). */
#ifndef BOS_CRON_TABLE_H
#define BOS_CRON_TABLE_H
#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* Debian refuses a command this long or longer. */
#define CT_MAX_COMMAND 999

enum { CT_REBOOT = 1, CT_MIN_STAR = 2, CT_HOUR_STAR = 4, CT_DOM_STAR = 8, CT_DOW_STAR = 16 };

struct ct_times {
    uint64_t field[5];          /* minute, hour, day of month, month, weekday: bit N is value N */
    unsigned flags;
    unsigned char nth[8];       /* per weekday, which weeks of the month: bit N is the Nth */
};

static const int ct_lo[] = { 0, 0, 1, 1, 0 }, ct_hi[] = { 59, 23, 31, 12, 7 };
static const unsigned ct_star[] = { CT_MIN_STAR, CT_HOUR_STAR, CT_DOM_STAR, 0, CT_DOW_STAR };
static const char *const ct_what[] = { "minute", "hour", "day-of-month", "month", "day-of-week" };
static const char *const ct_months[] = { "jan","feb","mar","apr","may","jun","jul","aug","sep","oct","nov","dec", NULL };
static const char *const ct_days[] = { "sun","mon","tue","wed","thu","fri","sat", NULL };

/* Read one number or symbolic name the way Debian's cron does: the whole
   alphanumeric run is one token. Digits are a number. A token with a letter
   matches a name only when the whole token is that name, so "monday" is not
   "mon" and "7mon" is not 7. *pp stops on the first character that is not
   part of the token. */
static int
ct_number (const char **pp, int lo, const char *const *names, int *out)
{
    const char *p = *pp, *start = p;
    if (!isalnum ((unsigned char) *p))
        return -1;
    int digits = 1;
    long v = 0;
    for (; isalnum ((unsigned char) *p); p++) {
        if (!isdigit ((unsigned char) *p))
            digits = 0;
        else if (v <= INT_MAX)
            v = v * 10 + (*p - '0');
    }
    *pp = p;
    if (!digits) {
        size_t n = (size_t) (p - start);
        for (int i = 0; names && names[i]; i++)
            if (strlen (names[i]) == n && !strncasecmp (start, names[i], n)) {
                *out = i + lo;
                return 0;
            }
        return -1;
    }
    if (v > INT_MAX)
        return -1;
    *out = (int) v;
    return 0;
}

/* One list element: '*', N, or N-M, the first and last optionally with
   /STEP. A step of 0 is an error; a step wider than the range only warns,
   on WARN when it is set. A range that runs backwards matches nothing.
   *pp is left on the character after the element, or on the error. */
static int
ct_element (const char **pp, int lo, int hi, const char *const *names, uint64_t *bits, FILE *warn)
{
    const char *p = *pp;
    int first = lo, last = hi, step = 1, ranged = 1, ok = 0;

    if (*p == '*')
        p++;
    else {
        if (ct_number (&p, lo, names, &first) < 0)
            goto out;
        last = first;
        if (*p == '-') {
            p++;
            if (ct_number (&p, lo, names, &last) < 0)
                goto out;
        } else
            ranged = 0;
    }
    if (*p == '/') {
        if (!ranged)
            goto out;
        p++;
        if (ct_number (&p, 0, NULL, &step) < 0 || step <= 0)
            goto out;
    }
    if (first < lo || first > hi || last < lo || last > hi)
        goto out;
    if (warn && step > 1 && step > last - first)
        fprintf (warn, "Warning: Step size %i higher than possible maximum of %i\n",
                 step, last > first ? last - first : 1);
    for (long i = first; i <= last; i += step)
        *bits |= (uint64_t) 1 << i;
    ok = 1;
out:
    *pp = p;
    return ok ? 0 : -1;
}

/* The five time fields at *PP. Text glued on after a field's list is ignored
   through the next blank, as Debian's cron does, except that a weekday may
   have "#N" for the Nth of the month ("5#2"), which Debian ignores. Returns NULL, or
   the name of the bad field with *pp on the error. */
static const char *
ct_fields (const char **pp, struct ct_times *t, FILE *warn)
{
    const char *p = *pp, *bad = NULL;
    memset (t, 0, sizeof *t);
    for (int i = 0; i < 5 && !bad; i++) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '*') t->flags |= ct_star[i];
        for (;;) {
            uint64_t bits = 0;
            if (ct_element (&p, ct_lo[i], ct_hi[i], i == 3 ? ct_months : i == 4 ? ct_days : NULL,
                            &bits, warn) < 0) {
                bad = ct_what[i];
                break;
            }
            t->field[i] |= bits;
            if (i == 4) {
                unsigned char weeks = 0xff;
                if (*p == '#' && p[1] >= '1' && p[1] <= '5' && !isalnum ((unsigned char) p[2])) {
                    weeks = (unsigned char) (1u << (p[1] - '0'));
                    p += 2;
                }
                for (int d = 0; d < 8; d++)
                    if (bits >> d & 1) t->nth[d % 7] |= weeks;
            }
            if (*p != ',') break;
            p++;
        }
        if (!bad)
            while (*p && *p != '\n' && *p != ' ' && *p != '\t') p++;
    }
    /* Sunday is both 0 and 7. */
    if (t->field[4] & (1u << 0 | 1u << 7))
        t->field[4] |= 1u << 0 | 1u << 7;
    *pp = p;
    return bad;
}

/* An @nickname of N characters, with its '@'. Returns 0 if it is known. */
static int
ct_nickname (const char *s, size_t n, struct ct_times *t)
{
    static const struct { const char *name, *fields; } known[] = {
        { "@reboot", NULL }, { "@yearly", "0 0 1 1 *" }, { "@annually", "0 0 1 1 *" },
        { "@monthly", "0 0 1 * *" }, { "@weekly", "0 0 * * 0" }, { "@daily", "0 0 * * *" },
        { "@midnight", "0 0 * * *" }, { "@hourly", "0 * * * *" } };
    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        if (strlen (known[i].name) == n && !strncmp (s, known[i].name, n)) {
            const char *f = known[i].fields;
            memset (t, 0, sizeof *t);
            if (f) (void) ct_fields (&f, t, NULL);
            else t->flags = CT_REBOOT;
            return 0;
        }
    return -1;
}

/* The schedule at *PP: a nickname or five fields. *pp moves past it. */
static const char *
ct_schedule (const char **pp, struct ct_times *t, FILE *warn)
{
    if (**pp != '@')
        return ct_fields (pp, t, warn);
    size_t n = strcspn (*pp, " \t\n");
    const char *s = *pp;
    *pp += n;
    return ct_nickname (s, n, t) < 0 ? "time specifier" : NULL;
}

/* Whether the times match. Debian runs a line when both day fields match if
   either begins with '*', and when either matches if neither does. */
static inline int
ct_match (const struct ct_times *t, int minute, int hour, int mday, int month, int wday)
{
    if (t->flags & CT_REBOOT) return 0;
#define CT_HAS(i, v) (t->field[i] >> (v) & 1)
    if (!CT_HAS (0, minute) || !CT_HAS (1, hour) || !CT_HAS (3, month)) return 0;
    int dom = (int) CT_HAS (2, mday), dow = CT_HAS (4, wday) && (t->nth[wday] >> ((mday - 1) / 7 + 1) & 1);
#undef CT_HAS
    return t->flags & (CT_DOM_STAR | CT_DOW_STAR) ? dom && dow : dom || dow;
}

/* NAME = VALUE, each side bare or in matching quotes. A quoted value ends
   the line; a bare one keeps inner blanks and loses trailing ones. Returns
   1 and the two spans, or 0 when LINE is not an assignment. */
static int
ct_assignment (const char *line, const char **name, size_t *name_len, const char **value, size_t *value_len)
{
    const char *p = line, *end;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '"' || *p == '\'') {
        end = strchr (p + 1, *p);
        if (!end) return 0;
        *name = p + 1;
        *name_len = (size_t) (end - p - 1);
        p = end + 1;
    } else {
        *name = p;
        while (*p && *p != '=' && !isspace ((unsigned char) *p)) p++;
        *name_len = (size_t) (p - *name);
    }
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '=') return 0;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '"' || *p == '\'') {
        end = strchr (p + 1, *p);
        if (!end || end[1 + strspn (end + 1, " \t\r\n")]) return 0;
        *value = p + 1;
        *value_len = (size_t) (end - p - 1);
        return 1;
    }
    *value = p;
    end = p + strlen (p);
    while (end > p && isspace ((unsigned char) end[-1])) end--;
    *value_len = (size_t) (end - p);
    return 1;
}

#endif
