/* SPDX-License-Identifier: MIT AND ISC */
/* Assignment parsing and bounded input adapted from OpenBSD cron V5.0
   env.c 1.34 and misc.c 1.72. */
/* Copyright 1988,1990,1993,1994 by Paul Vixie
 * Copyright (c) 2004 by Internet Systems Consortium, Inc. ("ISC")
 * Copyright (c) 1997,2000 by Internet Software Consortium, Inc.
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND ISC DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS.  IN NO EVENT SHALL ISC BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
 * OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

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

#define CT_MAX_LINES 10000
#define CT_LINE_SIZE 65536

/* Read one physical line. Keep comments and indentation out of the buffer,
   even when a file contains megabytes of them. Stop at the first binary
   record rather than silently scheduling a prefix of a damaged command. */
enum ct_result { CT_END, CT_LINE, CT_CUT, CT_LONG, CT_BINARY, CT_IO };

static enum ct_result
ct_read (FILE *in, char *line)
{
    int ch;
    size_t len = 0;
    do ch = getc_unlocked (in); while (ch == ' ' || ch == '\t');
    if (ch == '#')
        do ch = getc_unlocked (in); while (ch != EOF && ch != '\n');
    while (ch != EOF && ch != '\n') {
        if (!ch) return CT_BINARY;
        if (len == CT_LINE_SIZE - 2) return CT_LONG;
        line[len++] = (char) ch;
        ch = getc_unlocked (in);
    }
    if (ch == EOF)
        return ferror (in) ? CT_IO : len ? CT_CUT : CT_END;
    line[len] = '\n';
    line[len + 1] = '\0';
    return CT_LINE;
}

/* Debian reports debug flags in a fixed order, even for a repeated name. */
static int
ct_debug (const char *arg)
{
    static const char *const names[] = { "ext", "sch", "proc", "pars", "load", "misc", "test", "bit" };
    unsigned mask = 0;
    for (const char *p = arg; *p;) {
        size_t n = strcspn (p, ",");
        size_t i = 0;
        while (i < sizeof names / sizeof *names &&
               (strlen (names[i]) != n || memcmp (names[i], p, n)))
            i++;
        if (i == sizeof names / sizeof *names) {
            fprintf (stderr, "unrecognized debug flag <%s> <%s>\n", arg, p);
            return -1;
        }
        mask |= 1u << i;
        p += n;
        if (*p) p++;
    }
    if (mask) {
        fputs ("debug flags enabled:", stderr);
        for (size_t i = 0; i < sizeof names / sizeof *names; i++)
            if (mask & (1u << i)) fprintf (stderr, " %s", names[i]);
        fputc ('\n', stderr);
    }
    return (int) mask;
}

enum { CT_REBOOT = 1, CT_MIN_STAR = 2, CT_HOUR_STAR = 4, CT_DOM_STAR = 8, CT_DOW_STAR = 16 };

struct ct_times {
    uint64_t field[5];          /* minute, hour, day of month, month, weekday: bit N is value N */
    unsigned flags;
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
    int64_t v = 0;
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
    for (int64_t i = first; i <= last; i += step)
        *bits |= (uint64_t) 1 << i;
    ok = 1;
out:
    *pp = p;
    return ok ? 0 : -1;
}

/* The five time fields at *PP. Text glued on after a field's list is ignored
   through the next blank, including "#N" and "~N" suffixes. Returns NULL, or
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
    int dom = (int) CT_HAS (2, mday), dow = CT_HAS (4, wday);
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
        if (!end || memchr (p + 1, '=', (size_t) (end - p - 1))) return 0;
        *name = p + 1;
        *name_len = (size_t) (end - p - 1);
        p = end + 1;
    } else {
        *name = p;
        while (*p && *p != '=' && !isspace ((unsigned char) *p)) p++;
        *name_len = (size_t) (p - *name);
    }
    while (isspace ((unsigned char) *p)) p++;
    if (*p != '=') return 0;
    p++;
    while (isspace ((unsigned char) *p)) p++;
    if (*p == '"' || *p == '\'') {
        end = strchr (p + 1, *p);
        if (!end) return 0;
        const char *tail = end + 1;
        while (isspace ((unsigned char) *tail)) tail++;
        if (*tail) return 0;
        p++;
    } else
        end = p + strlen (p);
    *value = p;
    while (end > p && isspace ((unsigned char) end[-1])) end--;
    *value_len = (size_t) (end - p);
    return 1;
}

#endif
