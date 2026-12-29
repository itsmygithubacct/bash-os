/* SPDX-License-Identifier: MIT AND BSD-2-Clause */
/* Month suffixes and week calculation adapted from Debian ncal 12.1.8,
 * ncal.c (parsemonth) and calendar.c (week, firstweek).
 *
 * Copyright (c) 1997 Wolfgang Helbig
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* cal.c — cal and ncal calendars. Loadable for bash.
 *
 * Debian's cal and ncal are one program; here ncal.c is the entry point of
 * the second name. Months, years, spans, week numbers, national changes of
 * calendar, Easter, the messages and status 64 follow Debian's.
 *
 * cal -w (and --week) is an addition with util-linux's layout: each week row
 * starts with its number, a month is 23 columns wide (30 with -j) and has six
 * week rows. Weeks from Sunday are numbered as in the US (week 1 holds
 * 1 January), weeks from Monday as in ISO 8601.
 *
 * --- LICENSE ---
 * MIT License
 *
 * Copyright (c) 2026 bash_linux contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <errno.h>
#include <limits.h>
#include <strings.h>

#include "loadables.h"
#include "gnu-longopt.h"

#define BC_EX_USAGE 64

static const int bc_days_in_month[] = {
    0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
};

static const char *bc_month_names[] = {
    "", "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December"
};

/* ---- dates ----------------------------------------------------------- */

/* The last day of the Julian calendar, as year, month, day and day number.
   The calendar prints Julian dates up to it and Gregorian ones after. */
struct bc_switch { int y, m, d; long jdn; };
static struct bc_switch bc_reform;

static int
bc_leap (int y, int julian)
{
    return julian ? y % 4 == 0 : (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
}

static int
bc_month_len (int m, int y, int julian)
{
    return m == 2 && bc_leap (y, julian) ? 29 : bc_days_in_month[m];
}

/* Day number of D/M/Y; day numbers are consecutive and 0 is a Monday. */
static long
bc_jdn (int d, int m, int y, int julian)
{
    int a = (14 - m) / 12;
    int yy = y + 4800 - a;
    int mm = m + 12 * a - 3;
    long n = d + (153 * mm + 2) / 5 + 365L * yy + yy / 4;

    return julian ? n - 32083 : n - yy / 100 + yy / 400 - 32045;
}

static void
bc_set_reform (int y, int m, int d)
{
    bc_reform.y = y; bc_reform.m = m; bc_reform.d = d;
    bc_reform.jdn = bc_jdn (d, m, y, 1);
}

static int
bc_old_style (int d, int m, int y)
{
    if (y != bc_reform.y) return y < bc_reform.y;
    if (m != bc_reform.m) return m < bc_reform.m;
    return d <= bc_reform.d;
}

/* Day number of a date as the calendar prints it, or -1 for a date the
   change of calendar left out. */
static long
bc_civil_jdn (int d, int m, int y)
{
    int old = bc_old_style (d, m, y);
    long n;

    if (d > bc_month_len (m, y, old))
        return -1;
    n = bc_jdn (d, m, y, old);
    return !old && n <= bc_reform.jdn ? -1 : n;
}

/* 0 = Sunday. */
static int
bc_wday (long jdn)
{
    return (int) ((jdn + 1) % 7);
}

/* An operand number as util-linux reads it: optional leading blanks and
   sign, decimal digits, nothing after. Returns 0 and sets *OUT, 1 when the
   text is not a number, 2 when it does not fit an int. */
static int
bc_operand_number (const char *s, long *out)
{
    char *end = NULL;
    long v;
    errno = 0;
    v = strtol (s, &end, 10);
    if (end == s || *end != '\0')
        return 1;
    if (errno == ERANGE || v > INT_MAX || v < INT_MIN)
        return 2;
    *out = v;
    return 0;
}

/* The full English name of a month or its first three letters, in any case.
   Returns 1..12, or 0. */
static int
bc_month_name (const char *s)
{
    for (int m = 1; m <= 12; m++) {
        if (!strcasecmp (s, bc_month_names[m]))
            return m;
        if (!strncasecmp (s, bc_month_names[m], 3))
            return m;
    }
    return 0;
}

/* A month is 1..12 or a name; `f' after a number means the next such month
   and `p' the one before, counted from month FROM. *SHIFT is the change of
   year that makes. */
static int
bc_parse_month (const char *s, int from, int *out, int *shift)
{
    char *end = NULL;
    long v = strtol (s, &end, 10);

    *shift = 0;
    if (end != s && v >= 1 && v <= 12) {
        if (from < 0) from = (int) v;  /* positional month is its own reference */
        if (*end == 'f' || *end == 'F')
            *shift = v <= from;
        else if (*end == 'p' || *end == 'P')
            *shift = -(v >= from);
        else if (*end)
            v = 0;
    } else
        v = bc_month_name (s);
    if (v < 1 || v > 12) {
        builtin_error ("%s is neither a month number (1..12) nor a name", s);
        return -1;
    }
    *out = (int) v;
    return 0;
}

static int
bc_parse_year (const char *s, int *out)
{
    char *end = NULL;
    long v = strtol (s, &end, 10);

    if (*end) {
        builtin_error ("not a valid year %s", s);
        return -1;
    }
    if (v < 1 || v > 9999) {
        builtin_error ("year `%s' not in range 1..9999", s);
        return -1;
    }
    *out = (int) v;
    return 0;
}

static void
bc_pad (int n)
{
    for (int i = 0; i < n; i++) putchar (' ');
}

static void
bc_blank_line (char *line, int width)
{
    memset (line, ' ', (size_t) width);
    line[width] = '\0';
}

static void
bc_put_centered (char *line, int line_width, int title_width, const char *text)
{
    int tl = (int) strlen (text);
    int pad = (title_width - tl) / 2;
    if (pad < 0) pad = 0;
    if (pad + tl > line_width) tl = line_width - pad;
    memcpy (line + pad, text, (size_t) tl);
}

static void
bc_month_lines (int m, int y, int julian, int monday, int include_year,
                char lines[8][32])
{
    char title[64];
    int field = julian ? 4 : 3;
    int title_width = field * 7 - 1;
    int width = title_width + 2;

    if (include_year)
        snprintf (title, sizeof title, "%s %d", bc_month_names[m], y);
    else
        snprintf (title, sizeof title, "%s", bc_month_names[m]);

    for (int i = 0; i < 8; i++)
        bc_blank_line (lines[i], width);

    bc_put_centered (lines[0], width, title_width, title);

    if (julian)
        memcpy (lines[1], monday ? " Mo  Tu  We  Th  Fr  Sa  Su  "
                                : " Su  Mo  Tu  We  Th  Fr  Sa  ",
                (size_t) width);
    else
        memcpy (lines[1], monday ? "Mo Tu We Th Fr Sa Su  "
                                : "Su Mo Tu We Th Fr Sa  ",
                (size_t) width);

    int row = 2, filled = 0;
    long jan1 = bc_civil_jdn (1, 1, y);

    for (int d = 1; d <= 31; d++) {
        char cell[8];
        long jdn = bc_civil_jdn (d, m, y);

        if (jdn < 0)
            continue;
        int col = (bc_wday (jdn) + (monday ? 6 : 0)) % 7;
        if (filled && col == 0)
            row++;
        filled = 1;
        int n = snprintf (cell, sizeof cell, julian ? "%3d" : "%2d",
                          julian ? (int) (jdn - jan1 + 1) : d);
        memcpy (lines[row] + col * field, cell, (size_t) n);
    }
}

/* ---- layouts --------------------------------------------------------- */

/* What to print beside the dates. DOWN is ncal's layout, with the weekdays
   down the side; WEEKS numbers the weeks from the first one with at least
   MIN_DAYS days in the year. */
struct bc_look {
    int julian, monday, down, weeks, min_days;
    long today;                 /* day number to mark, or -1 */
    int reverse;                /* mark in reverse video, else by overstriking */
};

/* One month as text; the marked day is LEN characters at ROW, COL. */
struct bc_block {
    char line[9][40];
    int rows, row, col, len;
};

/* Number of the week that starts on day number START, for a day of year Y.
   Week years use the October 1582 switch, independent of the local reform. */
static int
bc_week_of (long start, int y, const struct bc_look *k)
{
    for (int yy = y + 1; ; yy--) {
        long jan1 = bc_jdn (1, 1, yy, yy <= 1582);
        int before = (bc_wday (jan1) + (k->monday ? 6 : 0)) % 7;
        long first = jan1 - before + (7 - before < k->min_days ? 7 : 0);
        if (start >= first)
            return (int) ((start - first) / 7) + 1;
    }
}

/* The month with the weekdays down the side, or across it with the number
   of each week in front. */
static void
bc_ncal_block (int m, int y, int include_year, const struct bc_look *k, struct bc_block *b)
{
    static const char *names = "SuMoTuWeThFrSa";
    int field = k->julian ? 4 : 3;
    int width = k->down ? 6 * field : 7 * field + (k->julian ? 5 : 6);
    int seen = 0, week = 0;
    long jan1 = bc_civil_jdn (1, 1, y);
    char text[40];

    memset (b, 0, sizeof *b);
    b->rows = k->down ? (k->weeks ? 9 : 8) : 8;
    for (int i = 0; i < b->rows; i++)
        bc_blank_line (b->line[i], width);
    if (include_year)
        snprintf (text, sizeof text, "%s %d", bc_month_names[m], y);
    else
        snprintf (text, sizeof text, "%s", bc_month_names[m]);
    if (k->down)
        memcpy (b->line[0], text, strlen (text));
    else {
        bc_put_centered (b->line[0], width, 7 * field + 4, text);
        memcpy (b->line[1], " w|", 3);
        for (int i = 0; i < 7; i++)
            memcpy (b->line[1] + 4 + i * field + field - 3,
                    names + (i + k->monday) % 7 * 2, 2);
        for (int i = 2; i < 8; i++)
            if (!k->julian) b->line[i][2] = ' ';
    }
    for (int d = 1; d <= 31; d++) {
        long jdn = bc_civil_jdn (d, m, y);
        if (jdn < 0)
            continue;
        int wd = (bc_wday (jdn) + (k->monday ? 6 : 0)) % 7;
        int newweek = !seen || wd == 0;
        if (seen && wd == 0) week++;
        seen = 1;
        int row = k->down ? wd + 1 : week + 2;
        int col = k->down ? week * field : 3 + wd * field;
        int n = snprintf (text, sizeof text, "%*d", field - 1,
                          k->julian ? (int) (jdn - jan1 + 1) : d);
        memcpy (b->line[row] + col + 1, text, (size_t) n);
        if (jdn == k->today) {
            b->row = row; b->col = col + 1; b->len = n;
        }
        if (!k->weeks || (k->down && (!newweek || jdn - wd <= bc_reform.jdn)))
            continue;
        n = snprintf (text, sizeof text, "%2d", bc_week_of (jdn - wd, y, k));
        memcpy (k->down ? b->line[8] + col + field - 2 : b->line[row], text, (size_t) n);
    }
    if (!k->down)
        for (int i = 2; i <= week + 2; i++)
            b->line[i][2] = '|';
}

static void
bc_cal_block (int m, int y, int include_year, const struct bc_look *k, struct bc_block *b)
{
    char lines[8][32];
    int field = k->julian ? 4 : 3;

    bc_month_lines (m, y, k->julian, k->monday, include_year, lines);
    memset (b, 0, sizeof *b);
    b->rows = 8;
    for (int i = 0; i < 8; i++)
        strcpy (b->line[i], lines[i]);
    for (int d = 1, row = 2, seen = 0; k->today >= 0 && d <= 31; d++) {
        long jdn = bc_civil_jdn (d, m, y);
        if (jdn < 0)
            continue;
        int col = (bc_wday (jdn) + (k->monday ? 6 : 0)) % 7;
        if (seen && col == 0) row++;
        seen = 1;
        if (jdn == k->today) {
            b->row = row; b->col = col * field; b->len = field - 1;
        }
    }
}

static void
bc_put_line (const struct bc_block *b, int row, int reverse)
{
    const char *s = b->line[row];

    if (!b->len || row != b->row) {
        fputs (s, stdout);
        return;
    }
    printf ("%.*s", b->col, s);
    if (reverse)
        printf ("\033[7m%.*s\033[27m", b->len, s + b->col);
    else
        for (int i = 0; i < b->len; i++)
            printf ("_\b%c", s[b->col + i]);
    fputs (s + b->col + b->len, stdout);
}

static void
bc_month_from_index (int idx, int *m, int *y)
{
    *y = idx / 12;
    *m = idx % 12 + 1;
}

static int
bc_month_index (int m, int y)
{
    return y * 12 + (m - 1);
}

/* COUNT months from month index START. When the first row is full and starts
   on a row of the year, the year stands over its months; otherwise each
   month is titled "Month YYYY". */
static void
bc_print_span (int start, int count, const struct bc_look *k)
{
    int cols = (k->down ? 4 : 3) - (k->julian ? 1 : 0);
    int month_width = k->down ? (k->julian ? 24 : 18)
                      : k->weeks ? (k->julian ? 32 : 25) : (k->julian ? 27 : 20);
    int by_year = start % 12 % cols == 0 && count >= cols;
    int shown = -1;

    for (int done = 0; done < count; done += cols) {
        struct bc_block block[4];
        int n = count - done < cols ? count - done : cols;
        int m, y;

        if (done)
            putchar ('\n');
        for (int i = 0; i < n; i++) {
            bc_month_from_index (start + done + i, &m, &y);
            if (by_year && i == 0 && y != shown) {
                char text[16];
                int len = snprintf (text, sizeof text, "%d", y);
                bc_pad ((cols * month_width - len) / 2);
                puts (text);
                shown = y;
            }
            (k->down || k->weeks ? bc_ncal_block : bc_cal_block) (m, y, !by_year, k, &block[i]);
        }
        for (int row = 0; row < block[0].rows; row++) {
            if (k->down)
                printf ("%-*.2s", row ? 2 : 4,
                        row == 0 || row == 8 ? "" : "SuMoTuWeThFrSa" + (row - 1 + k->monday) % 7 * 2);
            for (int i = 0; i < n; i++)
                bc_put_line (&block[i], row, k->reverse);
            putchar ('\n');
        }
    }
}

/* ---- util-linux week-number layout (-w) ----------------------------- */

#define BC_REFORM_YDAY 258      /* day of year of 14 September 1752 */

static int
bc_civil_dow (int d, int m, int y)
{
    return bc_wday (bc_jdn (d, m, y, bc_old_style (d, m, y)));
}

/* util-linux leap rule: Julian through the reform year. */
static int
bc_ul_leap (int y)
{
    return y <= 1752 ? y % 4 == 0 : bc_leap (y, 0);
}

static int
bc_ul_doy (int d, int m, int y)
{
    for (int i = 1; i < m; i++)
        d += (i == 2 && bc_ul_leap (y)) ? 29 : bc_days_in_month[i];
    return d;
}

/* Week of the year holding day D (which may be the -1 blank, or a Julian
   day number) of M/Y. US weeks (Sunday first): week 1 holds January 1. ISO
   weeks (Monday first): week 1 holds the first Thursday, and the last days
   of December can be week 1 of the next year. */
static int
bc_week_number (int d, int m, int y, int iso)
{
    int wday = bc_civil_dow (1, 1, y);
    int fday = iso ? wday + (wday >= 5 ? -2 : 5) : wday + 6;

    if (d > 31)
        m = 1;
    int yday = bc_ul_doy (d, m, y);
    if (y == 1752 && yday >= BC_REFORM_YDAY)
        fday -= 11;
    if (yday + fday < 7)
        return bc_week_number (31, 12, y - 1, iso);
    if (iso && yday >= 363) {
        int dw = bc_civil_dow (d, m, y), last = bc_civil_dow (31, 12, y);
        if (dw >= 1 && dw <= 3 && last >= 1 && last <= 3)
            return bc_week_number (1, 1, y + 1, iso);
    }
    return (yday + fday) / 7;
}

/* Fill the 6x7 day grid (-1 blank) and the six row numbers (-1 blank). */
static void
bc_week_grid (int m, int y, int julian, int monday, int days[42], int weeks[6])
{
    int first = bc_civil_dow (1, m, y);
    if (monday) first = (first + 6) % 7;
    int j = julian ? bc_ul_doy (1, m, y) : 1;
    int end = j + ((m == 2 && bc_ul_leap (y)) ? 29 : bc_days_in_month[m]);
    int trailing = 0;

    for (int i = 0; i < 42; i++) {
        if (first > 0) { days[i] = -1; first--; continue; }
        if (j < end) {
            if (y == 1752 && m == 9 && (j == 3 || j == 247))
                j += 11;
            days[i] = j++;
            continue;
        }
        days[i] = -1;
        trailing++;
    }
    int lines = 6 - trailing / 7;
    int week = bc_week_number (1, m, y, monday);
    for (int i = 0; i < 6; i++) {
        if (i < lines) {
            if (week > 52)
                week = bc_week_number (days[i * 7], m, y, monday);
            weeks[i] = week++;
        } else
            weeks[i] = -1;
    }
}

/* util-linux center: the odd space goes on the left. */
static void
bc_center (const char *text, int width)
{
    int len = (int) strlen (text), spaces = width > len ? width - len : 0;
    bc_pad (spaces / 2 + spaces % 2);
    fputs (text, stdout);
    bc_pad (spaces / 2);
}

/* COUNT months from START_M/START_Y, three to a row. A year view prints
   the year over the rows and month names without the year. */
static void
bc_print_weeks (int start_m, int start_y, int count, int julian, int monday,
                int year_view)
{
    static const char *sun2 = "Su Mo Tu We Th Fr Sa", *mon2 = "Mo Tu We Th Fr Sa Su";
    static const char *sun3 = "Sun Mon Tue Wed Thu Fri Sat",
                      *mon3 = "Mon Tue Wed Thu Fri Sat Sun";
    int day_width = julian ? 4 : 3;
    int width = day_width * 7 + 2;
    int per_row = count > 1 ? 3 : 1;
    int gutter = year_view ? 3 : 2;
    int idx = bc_month_index (start_m, start_y);

    if (year_view) {
        char yt[16];
        snprintf (yt, sizeof yt, "%04d", start_y);
        bc_center (yt, per_row * width + (per_row - 1) * gutter);
        fputs ("\n\n", stdout);
    }
    for (int done = 0; done < count; done += per_row) {
        int n = count - done < per_row ? count - done : per_row;
        int months[3], years[3], days[3][42], weeks[3][6];

        for (int k = 0; k < n; k++) {
            bc_month_from_index (idx + done + k, &months[k], &years[k]);
            bc_week_grid (months[k], years[k], julian, monday, days[k], weeks[k]);
        }
        for (int k = 0; k < n; k++) {
            char title[64];
            if (year_view)
                snprintf (title, sizeof title, "%s", bc_month_names[months[k]]);
            else
                snprintf (title, sizeof title, "%s %04d", bc_month_names[months[k]], years[k]);
            bc_center (title, width);
            if (k + 1 < n) bc_pad (gutter);
        }
        putchar ('\n');
        for (int k = 0; k < n; k++) {
            bc_pad (3);
            fputs (julian ? (monday ? mon3 : sun3) : (monday ? mon2 : sun2), stdout);
            if (k + 1 < n) bc_pad (gutter);
        }
        putchar ('\n');
        for (int row = 0; row < 6; row++) {
            for (int k = 0; k < n; k++) {
                if (weeks[k][row] > 0)
                    printf ("%2d", weeks[k][row]);
                else
                    bc_pad (2);
                for (int c = 0; c < 7; c++) {
                    int v = days[k][row * 7 + c];
                    if (v > 0)
                        printf ("%*d", day_width, v);
                    else
                        bc_pad (day_width);
                }
                if (k + 1 < n) bc_pad (gutter);
            }
            putchar ('\n');
        }
    }
}

/* ---- Easter ---------------------------------------------------------- */

/* Day number of Easter Sunday: the Gregorian rule, or the Julian one the
   Orthodox churches use. */
static long
bc_easter (int y, int julian)
{
    int golden = y % 19, century = y / 100;
    int epact, month, day;
    long full;

    if (julian)
        epact = (19 * golden + 15) % 30;
    else {
        epact = (19 * golden + century - century / 4
                 - (century - (century + 8) / 25 + 1) / 3 + 15) % 30;
        if (epact == 29 || (epact == 28 && golden > 10))
            epact--;
    }
    /* The full moon on or after 21 March; Easter is the next Sunday. */
    day = 21 + epact;
    month = 3;
    if (day > 31) { day -= 31; month = 4; }
    full = bc_jdn (day, month, y, julian);
    return full + 7 - bc_wday (full);
}

static void
bc_print_date (long jdn, int julian)
{
    struct tm tm;
    char text[64];
    int y = (int) (jdn / 366) - 4713, m = 1, d = 1;

    while (bc_jdn (1, 1, y + 1, julian) <= jdn) y++;
    while (m < 12 && bc_jdn (1, m + 1, y, julian) <= jdn) m++;
    d += (int) (jdn - bc_jdn (1, m, y, julian));
    memset (&tm, 0, sizeof tm);
    tm.tm_year = y - 1900; tm.tm_mon = m - 1; tm.tm_mday = d;
    strftime (text, sizeof text, "%x", &tm);
    puts (text);
}

/* ---- countries ------------------------------------------------------- */

/* The last day each country counted in the Julian calendar. */
static const struct { char code[3]; const char *name; short y; signed char m, d; } bc_countries[] = {
    { "AL", "Albania", 1912, 11, 30 },       { "AT", "Austria", 1583, 10, 5 },
    { "AU", "Australia", 1752, 9, 2 },       { "BE", "Belgium", 1582, 12, 14 },
    { "BG", "Bulgaria", 1916, 3, 31 },       { "CA", "Canada", 1752, 9, 2 },
    { "CH", "Switzerland", 1655, 2, 28 },    { "CN", "China", 1911, 12, 18 },
    { "CZ", "Czech Republic", 1584, 1, 6 },  { "DE", "Germany", 1700, 2, 18 },
    { "DK", "Denmark", 1700, 2, 18 },        { "ES", "Spain", 1582, 10, 4 },
    { "FI", "Finland", 1753, 2, 17 },        { "FR", "France", 1582, 12, 9 },
    { "GB", "United Kingdom", 1752, 9, 2 },  { "GR", "Greece", 1924, 3, 9 },
    { "HU", "Hungary", 1587, 10, 21 },       { "IS", "Iceland", 1700, 11, 16 },
    { "IT", "Italy", 1582, 10, 4 },          { "JP", "Japan", 1918, 12, 18 },
    { "LI", "Lithuania", 1918, 2, 1 },       { "LU", "Luxembourg", 1582, 12, 14 },
    { "LV", "Latvia", 1918, 2, 1 },          { "NL", "Netherlands", 1582, 12, 14 },
    { "NO", "Norway", 1700, 2, 18 },         { "PL", "Poland", 1582, 10, 4 },
    { "PT", "Portugal", 1582, 10, 4 },       { "RO", "Romania", 1919, 3, 31 },
    { "RU", "Russia", 1918, 1, 31 },         { "SI", "Slovenia", 1919, 3, 4 },
    { "SE", "Sweden", 1753, 2, 17 },         { "TR", "Turkey", 1926, 12, 18 },
    { "US", "United States", 1752, 9, 2 },   { "YU", "Yugoslavia", 1919, 3, 4 },
};
#define BC_NCOUNTRIES ((int) (sizeof bc_countries / sizeof bc_countries[0]))

static void
bc_list_countries (const char *current)
{
    for (int i = 0; i < BC_NCOUNTRIES / 2; i++)
        for (int k = i; k < BC_NCOUNTRIES; k += BC_NCOUNTRIES / 2)
            printf (k == i ? "%c%s %-15s%04d-%02d-%02d     " : "%c%s %-15s%04d-%02d-%02d\n",
                    strcmp (bc_countries[k].code, current) ? ' ' : '*',
                    bc_countries[k].code, bc_countries[k].name,
                    bc_countries[k].y, bc_countries[k].m, bc_countries[k].d);
}

/* ---- command --------------------------------------------------------- */

/* Single letters are Debian's; -M, -S, -s and -w of cal, and the long
   options, are additions. */
static const struct bos_longopt cal_longopts[] = {
    { "after", BOS_REQ_ARG, 'A' },
    { "before", BOS_REQ_ARG, 'B' },
    { "julian", BOS_NO_ARG, 'j' },
    { "monday", BOS_NO_ARG, 'M' },
    { "one", BOS_NO_ARG, '1' },
    { "sunday", BOS_NO_ARG, 'S' },
    { "three", BOS_NO_ARG, '3' },
    { "week", BOS_OPT_ARG, 'w' },
    { "year", BOS_NO_ARG, 'y' },
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

static const struct bos_longopt ncal_longopts[] = {
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

static void
bc_usage (FILE *out)
{
    fputs ("Usage: cal [general options] [-jy] [[month] year]\n"
           "       cal [general options] [-j] [-m month] [year]\n"
           "       ncal -C [general options] [-jy] [[month] year]\n"
           "       ncal -C [general options] [-j] [-m month] [year]\n"
           "       ncal [general options] [-bhJjpwySM] [-H yyyy-mm-dd] [-s country_code] [-W number of days] [[month] year]\n"
           "       ncal [general options] [-Jeo] [year]\n"
           "General options: [-31] [-A months] [-B months] [-d yyyy-mm]\n", out);
}

static void
bc_help (int ncal)
{
    bc_usage (stdout);
    puts (ncal ? "Print a calendar with the days of the week down the side."
               : "Print a calendar of a month, several months or a year.");
    puts ("  -1           one month (the default)");
    puts ("  -3           the month with the one before and the one after");
    puts ("  -A MONTHS    also this many months after");
    puts ("  -B MONTHS    also this many months before");
    puts ("  -d YYYY-MM   use this month as the current one");
    puts ("  -m MONTH     this month; 2f is the next February, 2p the last one");
    puts ("  -y           the whole year");
    puts ("  -j           number the days from 1 January");
    if (!ncal) {
        puts ("  -M, --monday     weeks start on Monday");
        puts ("  -S, --sunday     weeks start on Sunday (the default)");
        puts ("  -w, --week[=N]   number the weeks; from Monday as ISO 8601 does");
    } else {
        puts ("  -b           the days of the week across the top");
        puts ("  -C           behave as cal");
        puts ("  -M, -S       weeks start on Monday, or on Sunday (the default)");
        puts ("  -w           number the weeks");
        puts ("  -W DAYS      the first week has at least this many days (4)");
        puts ("  -J           Julian calendar throughout");
        puts ("  -s CODE      change of calendar as in this country");
        puts ("  -p           list the countries and their last Julian day");
        puts ("  -e, -o       date of Easter: western, or Orthodox");
        puts ("  -h           do not mark today");
        puts ("  -H DATE      mark this day as today");
    }
    puts ("      --help       this help");
    puts ("      --version    version");
    puts ("A month is 1-12, an English name or its first three letters.");
}

static int
bc_count (const char *s)
{
    long v = strtol (s, NULL, 10);
    return v < -120000 ? -120000 : v > 120000 ? 120000 : (int) v;
}

int
bc_dispatch (WORD_LIST *list, int ncal)
{
    struct bc_look look = { 0, 0, ncal, 0, 4, -1, 0 };
    int as_cal = !ncal, across = 0, mark = 1, year_view = 0, three = 0, one = 0;
    int before = 0, after = 0, julian_only = 0, countries = 0, easter = 0;
    int month = 0, year = 0, shift = 0, rc = EXECUTION_SUCCESS;
    int own_month = 0, down_only = 0;
    int date_month = 0, date_year = 0, have_date = 0;
    const char *month_arg = NULL, *country = "US", *today = NULL, *date = NULL;
    bos_getopt g;
    int c;

    bos_getopt_init (&g, ncal ? "ncal" : "cal",
                     ncal ? "13A:B:CH:JMSW:bd:ehjm:ops:wy" : "13A:B:CHJMSWbd:ehjm:opswy",
                     ncal ? ncal_longopts : cal_longopts, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case '1': one = 1; three = year_view = 0; break;
        case '3': three = 1; one = year_view = 0; break;
        case 'y': year_view = 1; one = three = 0; break;
        case 'A': after = bc_count (g.optarg); break;
        case 'B': before = bc_count (g.optarg); break;
        case 'd': date = g.optarg; break;
        case 'm': month_arg = g.optarg; break;
        case 'j': look.julian = 1; break;
        case 'C': as_cal = 1; break;
        case 'M': look.monday = 1; down_only = 1; break;
        case 'S': look.monday = 0; down_only = 1; break;
        case 'w': {
            /* --week=N names a week to colour on a terminal. */
            long v;
            if (g.optarg && (bc_operand_number (g.optarg, &v) || v < 1 || v > 54)) {
                builtin_error ("invalid week number '%s'", g.optarg);
                goto bad;
            }
            look.weeks = 1; down_only = 1;
            break;
        }
        case 's':
            if (!ncal) { look.monday = 0; break; }
            country = g.optarg;
            down_only = 1;
            break;
        case BOS_OPT_HELP: bc_help (ncal); goto out;
        case BOS_OPT_VERSION: printf ("%s (bash-os) 0.1.8\n", ncal ? "ncal" : "cal"); goto out;
        default:
            if (!ncal) goto usage;      /* the others are ncal's */
            down_only = 1;
            switch (c) {
            case 'b': across = 1; break;
            case 'J': julian_only = 1; break;
            case 'W': look.min_days = atoi (g.optarg); break;
            case 'p': countries = 1; goto parsed;
            case 'e': case 'o': if (easter != 'o') easter = c; break;
            case 'H': today = g.optarg; break;
            case 'h': mark = 0; break;
            default: goto usage;
            }
        }

parsed:
    if (ncal && as_cal && down_only)
        goto usage;
    if (ncal) {
        int i = 0;
        while (i < BC_NCOUNTRIES && strcmp (bc_countries[i].code, country)) i++;
        if (i == BC_NCOUNTRIES) {
            builtin_error ("%s: invalid country code", country);
            goto bad;
        }
        bc_set_reform (bc_countries[i].y, bc_countries[i].m, bc_countries[i].d);
        if (countries) { bc_list_countries ("US"); goto out; }
    } else
        bc_set_reform (1752, 9, 2);
    if (across)
        bc_set_reform (1752, 9, 2);     /* the horizontal grid always uses Britain's reform */
    else if (julian_only)
        bc_set_reform (99999, 1, 1);

    /* The day the rest is counted from. */
    time_t now = time (NULL);
    struct tm *lt = localtime (&now);
    if (!lt) {
        builtin_error ("cannot read the local time");
        goto bad;
    }
    int this_year = lt->tm_year + 1900, this_month = lt->tm_mon + 1;
    long this_day = bc_jdn (lt->tm_mday, this_month, this_year, 0);
    if (today) {
        int y, m, d, end = 0;
        if (sscanf (today, "%4d-%2d-%2d%n", &y, &m, &d, &end) == 3 && !today[end]
            && m >= 1 && m <= 12 && d >= 1 && y > 0)
            this_day = bc_civil_jdn (d, m, y);
        else
            this_day = -1;
    }
    if (date && !g.noperands) {
        long y = strtol (date, NULL, 10);
        long m = strlen (date) > 5 ? strtol (date + 5, NULL, 10) : 0;
        if (y < 1 || y > 9999) {
            builtin_error ("year `%ld' not in range 1..9999", y);
            goto bad;
        }
        if (m < -120000 || m > 120000) m = 0;
        long idx = y * 12 + m - 1;
        date_year = (int) (idx / 12); date_month = (int) (idx % 12) + 1;
        have_date = 1;
        if (idx < 12 || idx >= 120000) {
            builtin_error ("year `%d' not in range 1..9999", date_year);
            goto bad;
        }
    }

    /* Operands: [[MONTH] YEAR]. */
    char **op = g.operands;
    int npos = g.noperands;
    if (npos > 2 || (easter && npos > 1))
        goto usage;
    year = have_date ? date_year : this_year;
    month = have_date ? date_month : this_month;
    own_month = npos == 0;
    if (npos && bc_parse_year (op[npos - 1], &year) < 0)
        goto bad;
    if (npos == 2) {
        /* A positional month supplies its own reference month. */
        if (bc_parse_month (op[0], -1, &month, &shift) < 0)
            goto bad;
        year += shift;
        own_month = 1;
    }
    if (month_arg && npos < 2) {
        int from = npos == 1 ? 0 : month;
        if (bc_parse_month (month_arg, from, &month, &shift) < 0)
            goto bad;
        year += shift;
        own_month = 1;
    }
    if ((one || three) && !own_month) {
        builtin_error ("-%d together with a given year but no given month is not supported.", three ? 3 : 1);
        goto bad;
    }

    if (easter) {
        if (easter == 'e')
            bc_print_date (bc_easter (year, year <= 1582), year <= 1582);
        else
            bc_print_date (bc_easter (year, 1), julian_only || year <= 1582);
        goto out;
    }

    int count = 1;
    if (year_view || !own_month) { month = 1; count = 12; }
    if (three) { before++; after++; }
    if (count + before + after < 1)
        before = after = 0;
    int start = bc_month_index (month, year) - before;
    count += before + after;
    if (start < 0 || start + count > 240000) {
        builtin_error ("too many months");
        goto bad;
    }

    look.down = !as_cal && !across;
    if (ncal && !as_cal && mark) {
        const char *term = getenv ("TERM");
        int tty = isatty (1);
        if (tty || across) look.today = this_day;
        look.reverse = tty && term && *term && strcmp (term, "dumb");
    }
    if (!ncal && look.weeks) {
        bc_month_from_index (start, &month, &year);
        bc_print_weeks (month, year, count, look.julian, look.monday, month == 1 && count == 12);
    } else
        bc_print_span (start, count, &look);
    goto out;

usage:
    bc_usage (stderr);
bad:
    rc = BC_EX_USAGE;
out:
    memset (&bc_reform, 0, sizeof bc_reform);
    bos_getopt_free (&g);
    return sh_chkwrite (rc);
}

int
cal_builtin (WORD_LIST *list)
{
    return bc_dispatch (list, 0);
}

char *cal_doc[] = {
    "Print a calendar of a month, several months or a year.",
    "",
    "    cal                   # this month",
    "    cal YEAR | cal -y     # a whole year",
    "    cal MONTH YEAR        # one month: 1-12, a name or three letters",
    "    cal -m MONTH [YEAR]   # the same; -m 2f is the next February, 2p the last",
    "    cal -d YYYY-MM        # take this month as the current one",
    "    cal -3 | -A N | -B N  # also the months around it",
    "    cal -j                # number the days from 1 January",
    "    cal -M                # weeks start on Monday (an addition)",
    "    cal -w                # week numbers: US, or ISO 8601 with -M (an addition)",
    "    cal --help | --version",
    "",
    "The years run from 1 to 9999. Britain's change from the Julian calendar",
    "leaves out 3 to 13 September 1752. Usage and operand errors exit 64.",
    (char *) NULL
};

struct builtin cal_struct = {
    "cal",
    cal_builtin,
    BUILTIN_ENABLED,
    cal_doc,
    "cal [-13jMwy] [-A months] [-B months] [-d yyyy-mm] [-m month] [[month] year]",
    0
};
