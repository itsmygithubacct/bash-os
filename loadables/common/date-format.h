/* SPDX-License-Identifier: MIT */
/* date-format.h: the output formats of date and of the commands that take a
   date format, as GNU date prints them.

   A conversion is %[FLAGS][WIDTH][E or O]LETTER. The last of the flags '-',
   '_', '0' and '+' says how the field is filled: not at all, with spaces,
   with zeros, or with zeros and a '+' before a year that needs more than its
   usual width. '^' makes letters capital, '#' swaps their case. What is not a
   conversion is printed as it stands, filled to WIDTH.

   Written for bash-os from the date manual and observed coreutils 9.7; the
   C library supplies only the names and the locale's own layouts.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BOS_DATE_FORMAT_H
#define BOS_DATE_FORMAT_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    const struct tm *tm;
    time_t when;
    long nsec;
    long offset;                /* seconds east of UTC */
    const char *zone;           /* the name %Z prints */
    char *text;
    size_t used, room;
    int failed;                 /* out of memory, or an absurd width */
} bos_date_out;

typedef struct {
    int pad;                    /* '-', '_', '0', '+', or 0: not given */
    int width;                  /* -1: not given */
    int upper, lower;           /* what happens to the letters of names */
} bos_date_field;

static inline void
bos_date_add (bos_date_out *o, const char *s, size_t n)
{
    if (o->failed)
        return;
    if (o->room - o->used <= n) {
        size_t room = (o->room + n) * 2 + 64;
        char *text = realloc (o->text, room);
        if (!text) {
            o->failed = 1;
            return;
        }
        o->text = text;
        o->room = room;
    }
    memcpy (o->text + o->used, s, n);
    o->used += n;
    o->text[o->used] = '\0';
}

static inline void
bos_date_fill (bos_date_out *o, char c, long n)
{
    char run[64];

    if (n > 1L << 24) {         /* no date is that wide */
        o->failed = 1;
        return;
    }
    memset (run, c, sizeof run);
    for (; n > 0 && !o->failed; n -= (long) sizeof run)
        bos_date_add (o, run, n < (long) sizeof run ? (size_t) n : sizeof run);
}

/* The N bytes at S, filled on the left. */
static inline void
bos_date_text (bos_date_out *o, const bos_date_field *f, const char *s, size_t n)
{
    if (f->pad != '-' && f->width > 0 && (size_t) f->width > n)
        bos_date_fill (o, f->pad == '0' || f->pad == '+' ? '0' : ' ', f->width - (long) n);
    size_t at = o->used;
    bos_date_add (o, s, n);
    if (o->failed)
        return;
    for (; at < o->used; at++) {
        char *c = o->text + at;
        if (f->upper && *c >= 'a' && *c <= 'z') *c -= 'a' - 'A';
        else if (f->lower && *c >= 'A' && *c <= 'Z') *c += 'a' - 'A';
    }
}

/* DIGITS, already written out, after SIGN (0: none) in a field WIDTH wide. */
static inline void
bos_date_digits (bos_date_out *o, int pad, int sign, const char *digits, long width)
{
    long fill = pad == '-' ? 0 : width - (sign != 0) - (long) strlen (digits);
    char c = (char) sign;

    if (pad == '_') {
        bos_date_fill (o, ' ', fill);
        fill = 0;
    }
    if (sign)
        bos_date_add (o, &c, 1);
    bos_date_fill (o, '0', fill);
    bos_date_add (o, digits, strlen (digits));
}

/* VALUE in at least WIDTH digits, filled with FILL when no flag says how. */
static inline void
bos_date_number (bos_date_out *o, const bos_date_field *f, long long value, int width, int fill)
{
    char digits[32];

    snprintf (digits, sizeof digits, "%0*llu", f->pad || fill == '_' ? 1 : 0,
              value < 0 ? 0ULL - (unsigned long long) value : (unsigned long long) value);
    bos_date_digits (o, f->pad ? f->pad : fill, value < 0 ? '-' : 0, digits,
                     f->width < 0 ? width : f->width);
}

/* A year or a part of one: '+' signs it when it, or the field asked for, has
   more than the usual DIGITS. NEGATIVE also holds for a century of zero. */
static inline void
bos_date_year (bos_date_out *o, const bos_date_field *f, int negative, long long magnitude,
               int digits)
{
    char text[32];
    int width = f->width < 0 ? digits : f->width;
    int plus = f->pad == '+' && !negative
               && (width > digits || magnitude > (digits == 2 ? 99 : 9999));

    snprintf (text, sizeof text, "%lld", magnitude);
    bos_date_digits (o, f->pad ? f->pad : '0', negative ? '-' : plus ? '+' : 0, text, width);
}

/* The last two digits of YEAR; before the year 0 they count back from it. */
static inline int
bos_date_short_year (long long year)
{
    return (int) (year < 0 ? -(year % 100) : year % 100);
}

/* %z with COLONS colons; three drop the parts that are zero. */
static inline void
bos_date_offset (bos_date_out *o, const bos_date_field *f, int colons)
{
    long east = o->offset < 0 ? -o->offset : o->offset;
    long h = east / 3600, m = east / 60 % 60, s = east % 60;
    char text[48], *digits = text;
    int width;

    if (colons == 3)
        colons = s ? 2 : m ? 1 : -1;
    if (colons == 2)
        width = 1 + snprintf (text, sizeof text, "%02ld:%02ld:%02ld", h, m, s);
    else if (colons >= 0)
        width = 1 + snprintf (text, sizeof text, "%02ld%s%02ld", h, colons ? ":" : "", m);
    else
        width = 1 + snprintf (text, sizeof text, "%02ld", h);
    /* Zeros at the front belong to the filling, up to the first colon. */
    while (digits[0] == '0' && digits[1] >= '0' && digits[1] <= '9')
        digits++;
    bos_date_digits (o, f->pad ? f->pad : '0', o->offset < 0 ? '-' : '+', digits,
                     f->width > width || f->width >= 0 ? f->width : width);
}

/* The nanoseconds, or as many of their digits as WIDTH says; '-' and '_'
   drop the zeros at the end. */
static inline void
bos_date_fraction (bos_date_out *o, const bos_date_field *f)
{
    char text[16];
    int width = f->width > 0 ? f->width : 9, n = width < 9 ? width : 9;

    snprintf (text, sizeof text, "%09ld", o->nsec < 0 ? 0 : o->nsec);
    if (f->pad == '-' || f->pad == '_')
        while (n > 1 && text[n - 1] == '0')
            n--;
    bos_date_add (o, text, (size_t) n);
    if (f->pad != '-')
        bos_date_fill (o, f->pad == '_' ? ' ' : '0', width - n);
}

static inline void bos_date_expand (bos_date_out *o, const char *fmt, int upper, int pad, int width);

/* FMT as one field. YEARS is the field its %Y gets. */
static inline void
bos_date_layout (bos_date_out *o, const bos_date_field *f, const char *fmt, int pad, int width)
{
    bos_date_out part = *o;

    part.text = NULL;
    part.used = part.room = 0;
    bos_date_expand (&part, fmt, f->upper, pad, width);
    if (part.failed)
        o->failed = 1;
    else {
        bos_date_field plain = *f;
        plain.upper = plain.lower = 0;
        bos_date_text (o, &plain, part.text ? part.text : "", part.used);
    }
    free (part.text);
}

/* What the C library prints for LETTER, as one field. */
static inline void
bos_date_library (bos_date_out *o, const bos_date_field *f, char letter)
{
    char text[256], fmt[3] = { '%', letter, '\0' };
    size_t n = strftime (text, sizeof text, fmt, o->tm);

    bos_date_text (o, f, text, n);
}

static inline int bos_date_one (bos_date_out *o, bos_date_field f, int swap, int modifier,
                                char letter, int year_pad, int year_width);

/* The number or offset LETTER as PLAIN, put into the field F as text. */
static inline void
bos_date_other (bos_date_out *o, const bos_date_field *f, char letter, bos_date_field plain)
{
    bos_date_out part = *o;

    part.text = NULL;
    part.used = part.room = 0;
    if (letter == 'z')
        bos_date_offset (&part, &plain, 0);
    else
        bos_date_one (&part, plain, 0, 0, letter, 0, -1);
    if (part.failed)
        o->failed = 1;
    else
        bos_date_text (o, f, part.text ? part.text : "", part.used);
    free (part.text);
}

/* Print one conversion. Returns 0 when there is no such conversion. */
static inline int
bos_date_one (bos_date_out *o, bos_date_field f, int swap, int modifier, char letter,
              int year_pad, int year_width)
{
    const struct tm *tm = o->tm;
    long long year = (long long) tm->tm_year + 1900;

    /* E goes with the locale's own layouts and years, O with numbers and
       with the names of months. */
    if (modifier == 'E' && !strchr ("cCxXyYPprqsntuRTZ", letter))
        return 0;
    if (modifier == 'O' && strchr ("acxAXYDF%", letter))
        return 0;
    if (modifier == 'O' && letter == 'q') {     /* what coreutils 9.7 makes of it */
        bos_date_text (o, &f, "%Oq", 3);
        return 1;
    }
    /* Numbers with O, and years with E, are filled as names are. */
    if (modifier == 'E' && strchr ("CyY", letter) && year >= 0 && f.width > 0) {
        bos_date_field plain = { 0, -1, 0, 0 };
        bos_date_other (o, &f, letter, plain);
        return 1;
    }
    if (modifier == 'O' && strchr ("CdegGHIjklmMqSuUVwWy", letter)
        && !(letter == 'C' || letter == 'G' ? year < 0 : 0)) {
        bos_date_field plain = { 0, -1, 0, 0 };
        bos_date_other (o, &f, letter, plain);
        return 1;
    }
    switch (letter) {
    case '%': bos_date_text (o, &f, "%", 1); break;
    case 'n': bos_date_text (o, &f, "\n", 1); break;
    case 't': bos_date_text (o, &f, "\t", 1); break;
    case 'a': case 'A': case 'b': case 'B': case 'h':
        f.upper |= swap;
        bos_date_library (o, &f, letter);
        break;
    case 'p':
        if (swap) {
            f.upper = 0;
            f.lower = 1;
        }
        bos_date_library (o, &f, 'p');
        break;
    case 'P':
        f.upper = 0;
        f.lower = 1;
        bos_date_library (o, &f, 'p');
        break;
    case 'Z':
        if (swap) {
            f.upper = 0;
            f.lower = 1;
        }
        bos_date_text (o, &f, o->zone, strlen (o->zone));
        break;
    case 'c': case 'x': case 'X': bos_date_library (o, &f, letter); break;
    case 'r': bos_date_layout (o, &f, "%I:%M:%S %p", 0, -1); break;
    case 'D': bos_date_layout (o, &f, f.pad == '-' ? "%m/%d/%-y" : "%m/%d/%y", 0, -1); break;
    case 'R': bos_date_layout (o, &f, "%H:%M", 0, -1); break;
    case 'T': bos_date_layout (o, &f, "%H:%M:%S", 0, -1); break;
    case 'F':
        /* The width is the year's, less the month and the day. */
        if (!f.pad && f.width < 0)
            bos_date_layout (o, &f, "%Y-%m-%d", '+', 4);
        else
            bos_date_layout (o, &f, "%Y-%m-%d", f.pad, f.width > 6 ? f.width - 6 : 0);
        break;
    case 'd': bos_date_number (o, &f, tm->tm_mday, 2, '0'); break;
    case 'e': bos_date_number (o, &f, tm->tm_mday, 2, '_'); break;
    case 'H': bos_date_number (o, &f, tm->tm_hour, 2, '0'); break;
    case 'k': bos_date_number (o, &f, tm->tm_hour, 2, '_'); break;
    case 'I': bos_date_number (o, &f, (tm->tm_hour + 11) % 12 + 1, 2, '0'); break;
    case 'l': bos_date_number (o, &f, (tm->tm_hour + 11) % 12 + 1, 2, '_'); break;
    case 'j': bos_date_number (o, &f, tm->tm_yday + 1, 3, '0'); break;
    case 'm': bos_date_number (o, &f, tm->tm_mon + 1, 2, '0'); break;
    case 'M': bos_date_number (o, &f, tm->tm_min, 2, '0'); break;
    case 'S': bos_date_number (o, &f, tm->tm_sec, 2, '0'); break;
    case 'q': bos_date_number (o, &f, tm->tm_mon / 3 + 1, 1, '0'); break;
    case 's': bos_date_number (o, &f, (long long) o->when, 1, '0'); break;
    case 'u': bos_date_number (o, &f, (tm->tm_wday + 6) % 7 + 1, 1, '0'); break;
    case 'w': bos_date_number (o, &f, tm->tm_wday, 1, '0'); break;
    case 'U': bos_date_number (o, &f, (tm->tm_yday - tm->tm_wday + 7) / 7, 2, '0'); break;
    case 'W': bos_date_number (o, &f, (tm->tm_yday - (tm->tm_wday + 6) % 7 + 7) / 7, 2, '0'); break;
    case 'N': bos_date_fraction (o, &f); break;
    case 'C': {
        /* The century counts down from the year 0. */
        int negative = year < 0;
        bos_date_year (o, &f, negative, negative ? -(year / 100) : year / 100, 2);
        break;
    }
    case 'y': bos_date_year (o, &f, 0, bos_date_short_year (year), 2); break;
    case 'Y':
        if (!f.pad)
            f.pad = year_pad;
        if (f.width < 0)
            f.width = year_width;
        bos_date_year (o, &f, year < 0, year < 0 ? -year : year, 4);
        break;
    case 'V': case 'G': case 'g': {
        char text[16];
        long week, iso = 0;
        if (!strftime (text, sizeof text, "%V", tm))
            return 0;
        week = strtol (text, NULL, 10);
        if (week > 51 && tm->tm_mon == 0) iso = -1;
        else if (week == 1 && tm->tm_mon == 11) iso = 1;
        year += iso;
        if (letter == 'V')
            bos_date_number (o, &f, week, 2, '0');
        else if (letter == 'g')
            bos_date_year (o, &f, 0, bos_date_short_year (year), 2);
        else
            bos_date_year (o, &f, year < 0, year < 0 ? -year : year, 4);
        break;
    }
    default:
        return 0;
    }
    return 1;
}

static inline void
bos_date_expand (bos_date_out *o, const char *fmt, int upper, int year_pad, int year_width)
{
    while (*fmt && !o->failed) {
        const char *start = fmt;
        size_t plain = strcspn (fmt, "%");
        if (plain) {
            bos_date_add (o, fmt, plain);
            fmt += plain;
            continue;
        }
        bos_date_field f = { 0, -1, upper, 0 };
        int swap = 0, modifier = 0, colons = 0;
        for (fmt++; *fmt && strchr ("-_0+^#", *fmt); fmt++)
            if (*fmt == '^') f.upper = 1;
            else if (*fmt == '#') swap = 1;
            else f.pad = *fmt;
        if (*fmt >= '0' && *fmt <= '9') {
            long width = 0;
            for (; *fmt >= '0' && *fmt <= '9'; fmt++)
                if (width < 1L << 25)
                    width = width * 10 + (*fmt - '0');
            f.width = (int) width;
        }
        if (*fmt == 'E' || *fmt == 'O')
            modifier = *fmt++;
        while (fmt[colons] == ':')
            colons++;
        if (fmt[colons] == 'z' && colons <= 3) {
            fmt += colons + 1;
            if (modifier != 'O' || o->offset < 0)
                bos_date_offset (o, &f, colons);
            else if (colons)    /* what coreutils 9.7 makes of it */
                bos_date_text (o, &f, "%O:", 3);
            else {
                bos_date_field plain = { 0, -1, 0, 0 };
                bos_date_other (o, &f, 'z', plain);
            }
            continue;
        }
        if (fmt == start + 2 && start[1] == '-' && *fmt == 'N')
            f.pad = 0;          /* date keeps all nine digits of a plain %-N */
        if (*fmt && (*fmt != '%' || fmt == start + 1)
            && bos_date_one (o, f, swap, modifier, *fmt, year_pad, year_width)) {
            fmt++;
            continue;
        }
        /* As it stands; a '%' at the end does not count for the width. */
        if (colons > 3 && fmt[colons] == 'z')
            fmt += colons + 1;
        else if (*fmt && *fmt++ == '%' && f.width > 0)
            f.width++;
        bos_date_text (o, &f, start, (size_t) (fmt - start));
    }
}

/* WHEN (which is TM in the zone ZONE, OFFSET seconds east of UTC) and NSEC in
   FMT, in memory to be freed; NULL when there is not enough. */
static inline char *
bos_date_format (const char *fmt, const struct tm *tm, time_t when, long nsec,
                 long offset, const char *zone)
{
    bos_date_out o = { .tm = tm, .when = when, .nsec = nsec, .offset = offset,
                       .zone = zone };

    bos_date_add (&o, "", 0);
    bos_date_expand (&o, fmt, 0, 0, -1);
    if (o.failed) {
        free (o.text);
        return NULL;
    }
    return o.text;
}

#endif
