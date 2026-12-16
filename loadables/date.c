/* bashdate.c — POSIX date(1) as a bash builtin.
 *
 *   bashdate [-u] [-d STRING|-f FILE|-r FILE] [-I[FMT]|--iso-8601[=FMT]]
 *            [--rfc-3339=FMT] [+FORMAT]
 *   bashdate [-u] -s STRING|--set=STRING [+FORMAT]
 *   bashdate [-u] MMDDhhmm[[CC]YY][.ss]
 *
 *   -u           use UTC (gmtime instead of localtime)
 *   -s STRING    set the system clock to STRING (same shapes as -d), then
 *   --set=STRING print that time; a refused request is diagnosed, the time
 *                is still printed and the status is 1
 *   MMDDhhmm[[CC]YY][.ss]
 *                POSIX form of the same request; a two-digit year 00-68 is
 *                20YY and 69-99 is 19YY
 *   -d STRING    parse STRING (the GNU date-string items below) instead
 *   --date=STRING
 *                of the current time
 *   -f FILE, --file=FILE
 *                like -d once per line of FILE ("-" is standard input)
 *   -I[FMT], --iso-8601[=FMT]
 *                GNU ISO-8601 output forms: date, hours, minutes, seconds, ns.
 *   --rfc-3339=FMT
 *                GNU RFC 3339 output forms: date, seconds, ns.
 *   +FORMAT      strftime(3) format plus GNU %N, %q and %:z/%::z/%:::z forms.
 *                Default: %a %b %e %T %Z %Y
 *
 * Closes the POSIX-2024 medium-impact gap (POSIX-CONFORMANCE-RESEARCH
 * §4.1: bashclock has time underpinnings but no date(1) shape).
 *
 * The -d parser (common/date-parse.h, shared with touch -d) accepts:
 *   YYYY-MM-DDTHH:MM[:SS[.FRAC]][Z|+HH:MM|-HHMM]
 *                              (ISO 8601 with optional zone; THH alone
 *                               needs a numeric zone, as in GNU)
 *   YYYY-MM-DD HH[:MM[:SS[.FRAC]]]   (separator space variant)
 *   [DAY[,]] D Mon YYYY HH:MM:SS UTC|GMT|+HHMM|-HH:MM
 *                              (RFC/email timestamp)
 *   Mon D[, YYYY], D Mon [YYYY], D-Mon-YYYY, MM/DD[/YY[YY]], YYYY/MM/DD,
 *   YYYYMMDD                  (calendar dates; no year = this year)
 *   H[H][:MM[:SS[.FRAC]]] [am|pm] [UTC|GMT|EST|...|+HHMM]
 *                              (time of day, in any order with the date;
 *                               no time = 00:00:00, no date = today)
 *   ZONE[+-]HH[[:]MM]         (a zone plus an offset: UTC+3, UTC-0500)
 *   TZ="ZONE" STRING          (STRING read in time zone ZONE)
 *   @SECONDS[.FRAC]           (epoch seconds — useful for scripts)
 *   now, today, yesterday, tomorrow, [+-]N UNIT [ago], next/last UNIT,
 *   a day of the week         (GNU relative items, alone or after a date)
 * Unsupported formats return failure.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <time.h>
#include <sys/stat.h>

#include "loadables.h"
#include "shim-prog-name.h"

#include "date-parse.h"
#include "zone-display.h"
#include "date-debug.h"
#include "gnu-quote.h"

static void
bdate_name_error (const char *name, int error)
{
    char *q = bos_quotef (name);
    fprintf (stderr, "date: %s: %s\n", q ? q : name, strerror (error));
    free (q);
}

static void
date_invalid (const char *value)
{
    char *quoted = bos_quote (value);
    fprintf (stderr, "date: invalid date %s\n", quoted ? quoted : value);
    free (quoted);
}


static long
bd_tm_offset (const struct tm *tm, time_t t, int utc)
{
    struct tm copy;

    if (utc)
        return 0;
    copy = *tm;
    return (long) (timegm (&copy) - t);
}

static void
bd_format_offset (long offset, int colons, char *out, size_t outsz)
{
    char sign = '+';
    long hh, mm, ss;

    if (offset < 0) {
        sign = '-';
        offset = -offset;
    }
    hh = offset / 3600;
    mm = (offset / 60) % 60;
    ss = offset % 60;

    if (!colons)
        snprintf (out, outsz, "%c%02ld%02ld", sign, hh, mm);
    else if (colons == 1)
        snprintf (out, outsz, "%c%02ld:%02ld", sign, hh, mm);
    else if (colons == 2)
        snprintf (out, outsz, "%c%02ld:%02ld:%02ld", sign, hh, mm, ss);
    else if (ss != 0)
        snprintf (out, outsz, "%c%02ld:%02ld:%02ld", sign, hh, mm, ss);
    else if (mm != 0)
        snprintf (out, outsz, "%c%02ld:%02ld", sign, hh, mm);
    else
        snprintf (out, outsz, "%c%02ld", sign, hh);
}

/* Append `n` bytes of `src` to a growable buffer (*out, *cap, *j). Returns
   0 on success, -1 on OOM (caller frees *out). Always leaves room for a
   trailing NUL. */
static int
bd_buf_append (char **out, size_t *cap, size_t *j, const char *src, size_t n)
{
    if (*j + n + 1 > *cap) {
        size_t ncap = *cap * 2 + n + 16;
        char *nb = realloc (*out, ncap);
        if (!nb)
            return -1;
        *out = nb;
        *cap = ncap;
    }
    memcpy (*out + *j, src, n);
    *j += n;
    return 0;
}

/* Append `src` with any '%' doubled to '%%' so a later strftime pass treats
   it as literal text. Rendered date text never contains '%' but we stay
   defensive. */
static int
bd_buf_append_literal (char **out, size_t *cap, size_t *j, const char *src)
{
    for (const char *p = src; *p; p++) {
        char c = *p;
        if (bd_buf_append (out, cap, j, &c, 1) < 0)
            return -1;
        if (c == '%' && bd_buf_append (out, cap, j, &c, 1) < 0)
            return -1;
    }
    return 0;
}

/* Render a single bare "%<spec>" (spec is one strftime conversion char) for
   the given tm into `dst`. */
static void
bd_strftime_one (char spec, const struct tm *tm, char *dst, size_t dstsz)
{
    char one_fmt[3] = { '%', spec, '\0' };
    if (strftime (dst, dstsz, one_fmt, tm) == 0)
        dst[0] = '\0';
}

/* GNU '+' on a year field: zero-pad, and when the width is wider than the
   field's default (4 for %Y/%G, 2 for %C/%y/%g) put '+' in front of a
   positive value. A negative year keeps '-'. The sign uses one column. */
static int
bd_emit_plus_number (char *dst, size_t dstsz, long long mag, int neg, int req_w, int defw)
{
    char num[32];
    int digits, width, body, sign;
    size_t i;

    if (mag < 0)
        mag = -mag;
    snprintf (num, sizeof num, "%lld", mag);
    digits = (int) strlen (num);
    width = req_w > 0 ? req_w : defw;
    if (width < digits)
        width = digits;
    sign = neg ? '-' : (width >= defw + 1 ? '+' : 0);
    body = width - (sign ? 1 : 0);
    if (body < digits)
        body = digits;
    if ((size_t) body + (sign ? 1 : 0) + 1 > dstsz)
        return -1;
    i = 0;
    if (sign)
        dst[i++] = (char) sign;
    while (body > digits) {
        dst[i++] = '0';
        body--;
    }
    memcpy (dst + i, num, (size_t) digits + 1);
    return 0;
}

static int
bd_format_plus_year (char spec, const struct tm *tm, int req_w, char *dst, size_t dstsz)
{
    long long year = (long long) tm->tm_year + 1900;
    long long mag;
    int neg = 0, defw;

    if (spec == 'G' || spec == 'g') {
        char b[32];
        char *end = NULL;
        bd_strftime_one ('G', tm, b, sizeof b);
        if (!b[0])
            return -1;
        errno = 0;
        year = strtoll (b, &end, 10);
        if (end == b || errno == ERANGE)
            return -1;
    }
    if (spec == 'y' || spec == 'g') {
        mag = year < 0 ? -year : year;
        mag %= 100;
        defw = 2;
    } else if (spec == 'C') {
        long long century = year / 100;
        neg = year < 0;
        mag = century < 0 ? -century : century;
        defw = 2;
    } else {
        neg = year < 0;
        mag = neg ? -year : year;
        defw = 4;
    }
    return bd_emit_plus_number (dst, dstsz, mag, neg, req_w, defw);
}

/* %F with a padding flag or a width. GNU pads only the year, to the width
   less the six columns of "-MM-DD"; a flag without a width leaves the year
   unpadded. PAD is '-', '_', '0', '+' or 0 (zeros), WIDTH below 1024. */
static void
bd_format_full_date (const struct tm *tm, int pad, int width, char *dst, size_t dstsz)
{
    long long year = (long long) tm->tm_year + 1900;
    long long mag = year < 0 ? -year : year;
    int year_w = width > 6 ? width - 6 : 0;
    const char *sign = year < 0 ? "-"
                     : pad == '+' && (mag > 9999 || year_w > 4) ? "+" : "";
    int digits = snprintf (NULL, 0, "%lld", mag);
    int fill = pad == '-' ? 0 : year_w - digits - (int) strlen (sign);

    if (fill < 0)
        fill = 0;
    if (pad == '_')
        snprintf (dst, dstsz, "%*s%s%lld-%02d-%02d", fill, "", sign, mag,
                  tm->tm_mon + 1, tm->tm_mday);
    else
        snprintf (dst, dstsz, "%s%0*lld-%02d-%02d", sign, digits + fill, mag,
                  tm->tm_mon + 1, tm->tm_mday);
}

static char *
bd_expand_gnu_tz_formats (const char *fmt, const struct tm *tm, time_t t, long nsec, int utc)
{
    size_t len = strlen (fmt);
    size_t cap = len * 3 + 32;
    char *out = malloc (cap);
    size_t i, j = 0;
    long offset = bd_tm_offset (tm, t, utc);

    if (!out)
        return NULL;

    for (i = 0; i < len; i++) {
        if (fmt[i] != '%') {
            if (bd_buf_append (&out, &cap, &j, &fmt[i], 1) < 0) {
                free (out);
                return NULL;
            }
            continue;
        }

        /* General GNU shape: %[flags][width]<spec>. Scan the optional flag
           run ('-' '_' '0' '+' '^' '#') and the optional decimal width. We
           remember the first case-fold flag seen, whether a '0' or '-' flag
           was present, and the last padding flag. '+' zero-pads and, on a
           year field, signs values that need more than the default width. */
        size_t k = i + 1;
        int casefold = 0;       /* 0 none, '^' upper, '#' swapcase */
        int zero_flag = 0;
        int minus_flag = 0;     /* '-' => suppress padding */
        int last_pad = 0;       /* last of '-', '_', '0', '+' */
        while (k < len &&
               (fmt[k] == '-' || fmt[k] == '_' || fmt[k] == '0' ||
                fmt[k] == '+' || fmt[k] == '^' || fmt[k] == '#')) {
            if (fmt[k] == '^' || fmt[k] == '#') {
                if (!casefold) casefold = fmt[k];
            } else if (fmt[k] == '0') {
                zero_flag = 1;
                last_pad = '0';
            } else if (fmt[k] == '-') {
                minus_flag = 1;
                last_pad = '-';
            } else if (fmt[k] == '_' || fmt[k] == '+') {
                last_pad = fmt[k];
            }
            k++;
        }
        size_t width_start = k;
        while (k < len && fmt[k] >= '0' && fmt[k] <= '9')
            k++;
        size_t width = (width_start < k)
            ? (size_t) strtoul (fmt + width_start, NULL, 10) : 0;
        char spec = (k < len) ? fmt[k] : '\0';
        int have_flags = (k > i + 1);   /* anything between '%' and spec */

        /* A zone can have a modifier before its colon run. */
        size_t z = k + (spec == 'E' || spec == 'O');
        int colons = 0;
        while (z < len && fmt[z] == ':' && colons < 3) {
            z++;
            colons++;
        }
        if (z < len && fmt[z] == 'z') {
            char zone[32], padded[1056];
            bd_format_offset (offset, colons, zone, sizeof zone);
            int w = width <= 1024 ? (int) width : 0;
            if (last_pad == '-') w = 0;
            if (spec == 'O' && offset >= 0) {
                /* GNU pads the alternative representation as a string,
                   including the sign. The colon form renders as %O:. */
                const char *alt = colons ? "%O:" : zone;
                int pad = w - (int) strlen (alt);
                if (pad < 0) pad = 0;
                memset (padded, last_pad == '0' || last_pad == '+' ? '0' : ' ', pad);
                strcpy (padded + pad, alt);
            } else {
                const char *digits = zone + 1;
                if (last_pad != '-' && !w)
                    w = (int) strlen (zone);
                while (digits[0] == '0' && isdigit ((unsigned char) digits[1]))
                    digits++;
                int pad = w - 1 - (int) strlen (digits);
                if (pad < 0) pad = 0;
                if (last_pad == '_')
                    snprintf (padded, sizeof padded, "%*s%c%s", pad, "", zone[0], digits);
                else {
                    padded[0] = zone[0];
                    memset (padded + 1, '0', pad);
                    strcpy (padded + 1 + pad, digits);
                }
            }
            if (bd_buf_append_literal (&out, &cap, &j, padded) < 0) {
                free (out);
                return NULL;
            }
            i = z;
            continue;
        }

        /* '%+6Y' and '%+C': the sign rule is not libc strftime's (glibc
           prints the directive literally). Do it here when '+' is the
           padding flag that wins. */
        if (last_pad == '+' && spec && strchr ("CGgyY", spec)) {
            char pbuf[1280];
            int req = (width_start < k && width > 0 && width < 1024) ? (int) width : 0;
            if (bd_format_plus_year (spec, tm, req, pbuf, sizeof pbuf) == 0) {
                if (bd_buf_append_literal (&out, &cap, &j, pbuf) < 0) {
                    free (out);
                    return NULL;
                }
                i = k;
                continue;
            }
        }

        if (spec == 'Y' && width_start == k && last_pad != '-' && last_pad != '+') {
            char year[32];
            snprintf (year, sizeof year, last_pad == '_' ? "%4lld" : "%04lld",
                      (long long) tm->tm_year + 1900);
            if (bd_buf_append_literal (&out, &cap, &j, year) < 0) {
                free (out);
                return NULL;
            }
            i = k;
            continue;
        }

        if (spec == 'F' && width < 1024) {
            char fbuf[1280];
            int plain = !last_pad && width_start == k;
            bd_format_full_date (tm, plain ? '+' : last_pad, plain ? 10 : (int) width,
                                 fbuf, sizeof fbuf);
            if (bd_buf_append_literal (&out, &cap, &j, fbuf) < 0) {
                free (out);
                return NULL;
            }
            i = k;
            continue;
        }

        /* Sub-second precision. The field is a prefix of the 9-digit
           nanosecond value, or the whole field when the width is absent
           or greater than 9. A wider field pads on the right with zeros.
           The last of '-' and '_' drops trailing zeros (a bare zero stays
           "0"): '-' does not pad, '_' pads with spaces on the right. */
        if (spec == 'N') {
            int pad_kind = 0;
            for (size_t f = i + 1; f < width_start; f++)
                if (fmt[f] == '-' || fmt[f] == '_' || fmt[f] == '0' || fmt[f] == '+')
                    pad_kind = fmt[f];
            char prefix[16];
            snprintf (prefix, sizeof prefix, "%09ld", nsec < 0 ? 0 : nsec);
            size_t keep = 9;
            if (width_start < k && width > 0 && width < 9)
                keep = width;
            prefix[keep] = '\0';
            if ((pad_kind == '-' || pad_kind == '_') && width > 0) {
                while (keep > 1 && prefix[keep - 1] == '0')
                    prefix[--keep] = '\0';
            }
            size_t pad = 0;
            char fill = '0';
            if (pad_kind != '-' && width > keep) {
                pad = width - keep;
                if (pad > 4096)
                    pad = 4096;
                if (pad_kind == '_')
                    fill = ' ';
            }
            char *nbuf = malloc (keep + pad + 1);
            if (!nbuf) {
                free (out);
                return NULL;
            }
            memcpy (nbuf, prefix, keep);
            memset (nbuf + keep, fill, pad);
            nbuf[keep + pad] = '\0';
            if (bd_buf_append_literal (&out, &cap, &j, nbuf) < 0) {
                free (nbuf);
                free (out);
                return NULL;
            }
            free (nbuf);
            i = k;
            continue;
        }

        /* GNU %q: the quarter of the year, 1-4, a number padded with '0'
           to an explicit width ('_' pads with spaces, '-' not at all). */
        if (spec == 'q') {
            char qbuf[32];
            int q = tm->tm_mon / 3 + 1;
            int w = (width_start < k && width > 0) ? (int) width : 1;
            int space_flag = 0;
            for (size_t f = i + 1; f < width_start; f++)
                if (fmt[f] == '_') space_flag = 1;
            if (minus_flag)
                snprintf (qbuf, sizeof qbuf, "%d", q);
            else if (space_flag && !zero_flag)
                snprintf (qbuf, sizeof qbuf, "%*d", w, q);
            else
                snprintf (qbuf, sizeof qbuf, "%0*d", w, q);
            if (bd_buf_append_literal (&out, &cap, &j, qbuf) < 0) {
                free (out);
                return NULL;
            }
            i = k;
            continue;
        }

        /* A field width on a single conversion (%5d, %_5m, %10A, %^10b):
           musl's strftime drops widths, so pad here as GNU does. Numbers
           pad with '0' (%e with spaces) unless '_' asks for spaces or '-'
           for none; names, %T and %Z pad with spaces ('0' gives zeros). %+e has no
           width but still zero-pads, unlike %e. */
        int plus_bare_e = (spec == 'e' && last_pad == '+' &&
                           !(width_start < k && width > 0));
        if (plus_bare_e)
            width = 2;
        if (((width_start < k && width > 0) || plus_bare_e) && width < 1024 && spec
            && strchr ("aAbBCdegGhHIjmMpSTuUVwWyYZ", spec)) {
            char tbuf[256], pbuf[1280];
            int pad_flag = 0;
            int numeric = strchr ("CdegGHIjmMSuUVwWyY", spec) != NULL;
            for (size_t f = i + 1; f < width_start; f++)
                if (fmt[f] == '-' || fmt[f] == '_' || fmt[f] == '0' || fmt[f] == '+')
                    pad_flag = fmt[f];
            /* '+' on a non-year field is zero-padding, the same as '0'. */
            if (pad_flag == '+')
                pad_flag = '0';
            bd_strftime_one (spec, tm, tbuf, sizeof tbuf);
            if (spec == 'Z') {
                char zbuf[256];
                const char *label = bd_zone_display (tm, utc, zbuf, sizeof zbuf);
                if (label)
                    snprintf (tbuf, sizeof tbuf, "%s", label);
            }
            char *v = tbuf;
            if (numeric) {
                while (*v == ' ') v++;
                while (v[0] == '0' && v[1]) v++;
            }
            if (casefold) {
                int mode = casefold == '^' || strchr ("aAbBh", spec) ? 'U'
                         : spec == 'p' || spec == 'Z' ? 'L' : 0;
                for (char *q = v; *q; q++) {
                    if (mode == 'U' && *q >= 'a' && *q <= 'z') *q = (char) (*q - 32);
                    else if (mode == 'L' && *q >= 'A' && *q <= 'Z') *q = (char) (*q + 32);
                }
            }
            char fill = pad_flag == '_' ? ' ' : pad_flag == '0' ? '0'
                      : numeric && spec != 'e' ? '0' : ' ';
            size_t vl = strlen (v), pl = 0;
            if (pad_flag != '-')
                while (pl + vl < width) pbuf[pl++] = fill;
            memcpy (pbuf + pl, v, vl + 1);
            if (bd_buf_append_literal (&out, &cap, &j, pbuf) < 0) {
                free (out);
                return NULL;
            }
            i = k;
            continue;
        }

        /* (a2) Epoch seconds %s: GNU date emits the actual time_t, NOT
           strftime's %s — glibc/musl derive %s from the broken-down tm via
           mktime(), which is wrong for a UTC-filled tm under -u (it adds the
           local UTC offset). Emit t directly. The final padding flag
           overrides the default zero fill. */
        if (spec == 's') {
            char sbuf[1025];
            int w = last_pad != '-' && width <= 1024 ? (int) width : 0;
            snprintf (sbuf, sizeof sbuf, last_pad == '_' ? "%*lld" : "%0*lld",
                      w, (long long) t);
            if (bd_buf_append_literal (&out, &cap, &j, sbuf) < 0) {
                free (out);
                return NULL;
            }
            i = k;
            continue;
        }

        char zone_text[256];
        const char *zone_label = spec == 'Z' ? bd_zone_display (tm, utc, zone_text, sizeof zone_text) : NULL;
        if (zone_label && !have_flags) {
            if (bd_buf_append_literal (&out, &cap, &j, zone_label) < 0) {
                free (out);
                return NULL;
            }
            i = k;
            continue;
        }

        /* (b) Case-fold flags %^X / %#X on textual specs: musl strftime
           ignores '^'/'#', so render the bare spec then transform here.
           '^' is uppercase. '#' is GNU's "opposite case": uppercase for
           the names %a %A %b %B %h, lowercase for %p and %Z ("pm",
           "utc"), no change elsewhere; %P stays lowercase under either.
           %Z under -u is "UTC" as in (a3). */
        if (casefold && spec) {
            char tbuf[256];
            if (zone_label)
                snprintf (tbuf, sizeof tbuf, "%s", zone_label);
            else
                bd_strftime_one (spec == 'P' ? 'p' : spec, tm, tbuf, sizeof tbuf);   /* musl lacks %P */
            int mode = spec == 'P' ? 'L'          /* GNU: %^P and %#P are "pm" */
                     : casefold == '^' ? 'U'
                     : strchr ("aAbBh", spec) ? 'U'
                     : strchr ("pPZ", spec) ? 'L' : 0;
            for (char *p = tbuf; *p; p++) {
                unsigned char c = (unsigned char) *p;
                if (mode == 'U' && c >= 'a' && c <= 'z') *p = (char) (c - 32);
                else if (mode == 'L' && c >= 'A' && c <= 'Z') *p = (char) (c + 32);
            }
            if (bd_buf_append_literal (&out, &cap, &j, tbuf) < 0) {
                free (out);
                return NULL;
            }
            i = k;
            continue;
        }

        /* (b2) Lowercase meridian %P: musl strftime does not implement it
           (returns empty). Render %p (uppercase AM/PM, which musl supports)
           and lowercase the result. */
        if (spec == 'P' && !casefold) {
            char pbuf[16];
            bd_strftime_one ('p', tm, pbuf, sizeof pbuf);
            for (char *p = pbuf; *p; p++)
                if (*p >= 'A' && *p <= 'Z') *p = (char) (*p + 32);
            if (bd_buf_append_literal (&out, &cap, &j, pbuf) < 0) {
                free (out);
                return NULL;
            }
            i = k;
            continue;
        }

        /* (c) Hour specs %k (24h) and %l (12h): musl strftime does NOT
           implement them at all (it returns an empty string), so compute
           the value from tm here. GNU defaults to field width 2, space
           padded; the '0' flag zero-pads, the '-' flag suppresses padding,
           and an explicit width overrides the default 2. */
        if (spec == 'k' || spec == 'l') {
            int h = tm->tm_hour;
            int zpad = zero_flag;
            int nopad = minus_flag;
            if (spec == 'l') { h %= 12; if (h == 0) h = 12; }
            int w = (width_start < k && width > 0) ? (int) width : 2;
            char hbuf[32];
            /* '+' is zero-padding when it is the last padding flag. */
            if (last_pad == '+') {
                zpad = 1;
                nopad = 0;
            }
            if (nopad)
                snprintf (hbuf, sizeof hbuf, "%d", h);
            else if (zpad)
                snprintf (hbuf, sizeof hbuf, "%0*d", w, h);
            else
                snprintf (hbuf, sizeof hbuf, "%*d", w, h);
            if (bd_buf_append_literal (&out, &cap, &j, hbuf) < 0) {
                free (out);
                return NULL;
            }
            i = k;
            continue;
        }

        /* %E and %O are modifiers only when the next character is a
           conversion they apply to (%EY, %Od). Copy that through, flags
           and width included, for strftime. A bare %E or %OY is literal. */
        if ((spec == 'E' || spec == 'O') && k + 1 < len) {
            char next = fmt[k + 1];
            const char *ok = (spec == 'E') ? "cCxXyY" : "deHIjmMSuUVwWy";
            if (strchr (ok, next)) {
                size_t runlen = (k + 1) - i + 1;
                if (bd_buf_append (&out, &cap, &j, fmt + i, runlen) < 0) {
                    free (out);
                    return NULL;
                }
                i = k + 1;
                continue;
            }
        }

        /* A conversion strftime implements, copied so flags such as %-d
           still reach it. '+' is not a libc flag (glibc prints it
           literally); drop it, since a year field was already rendered
           and any other field has already been zero-padded. */
        if (spec && strchr ("aAbBcCdDeFgGhHIjmMnprRStTuUVwWxXyYzZ%", spec)) {
            size_t runlen = k - i + 1;
            char *run = malloc (runlen + 1);
            size_t n = 0;
            if (!run) {
                free (out);
                return NULL;
            }
            for (size_t p = i; p <= k; p++) {
                if (fmt[p] == '+')
                    continue;
                run[n++] = fmt[p];
            }
            run[n] = '\0';
            if (bd_buf_append (&out, &cap, &j, run, n) < 0) {
                free (run);
                free (out);
                return NULL;
            }
            free (run);
            i = k;
            continue;
        }

        /* Unknown conversion, or a trailing '%': copy the conversion text
           and pad on the left to an explicit width. The last of '-', '_'
           and '0' wins (no pad, spaces, zeros); with none of them, spaces.
           Each '%' is doubled so strftime prints it and cannot reject the
           rest of the format. */
        (void) have_flags;
        {
            int pad_kind = 0;
            size_t text_end = spec ? k + 1 : k;
            size_t text_len = text_end - i;
            size_t pad = 0;
            char fill = ' ';
            char *lit;
            for (size_t f = i + 1; f < width_start; f++)
                if (fmt[f] == '-' || fmt[f] == '_' || fmt[f] == '0')
                    pad_kind = fmt[f];
            if (pad_kind == '0')
                fill = '0';
            if (pad_kind != '-' && width > text_len) {
                pad = width - text_len;
                if (pad > 4096)
                    pad = 4096;
            }
            lit = malloc (pad + text_len + 1);
            if (!lit) {
                free (out);
                return NULL;
            }
            memset (lit, fill, pad);
            memcpy (lit + pad, fmt + i, text_len);
            lit[pad + text_len] = '\0';
            if (bd_buf_append_literal (&out, &cap, &j, lit) < 0) {
                free (lit);
                free (out);
                return NULL;
            }
            free (lit);
            i = spec ? k : (k ? k - 1 : 0);
        }
    }
    out[j] = '\0';
    return out;
}

/* GNU argmatch: WORD is one of NAMES or an unambiguous prefix of one.
   Returns the index or -1. */
static int
bd_argmatch (const char *word, const char *const *names)
{
    size_t n = strlen (word);
    int found = -1;
    if (!n)
        return -1;
    for (int i = 0; names[i]; i++) {
        if (!strcmp (word, names[i]))
            return i;
        if (!strncmp (word, names[i], n)) {
            if (found >= 0)
                return -1;
            found = i;
        }
    }
    return found;
}

static const char *
bd_iso8601_format (const char *level)
{
    static const char *const names[] = {
        "date", "hours", "minutes", "seconds", "ns", NULL
    };
    static const char *const fmts[] = {
        "%Y-%m-%d", "%Y-%m-%dT%H%:z", "%Y-%m-%dT%H:%M%:z",
        "%Y-%m-%dT%H:%M:%S%:z", "%Y-%m-%dT%H:%M:%S,%N%:z"
    };
    if (level == NULL || *level == '\0')
        return fmts[0];
    int i = bd_argmatch (level, names);
    return i < 0 ? NULL : fmts[i];
}

static const char *
bd_rfc3339_format (const char *level)
{
    static const char *const names[] = { "date", "seconds", "ns", NULL };
    static const char *const fmts[] = {
        "%Y-%m-%d", "%Y-%m-%d %H:%M:%S%:z", "%Y-%m-%d %H:%M:%S.%N%:z"
    };
    int i = bd_argmatch (level, names);
    return i < 0 ? NULL : fmts[i];
}

/* The POSIX clock-setting operand MMDDhhmm[[CC]YY][.ss]. A missing year is
   the current one; 00-68 means 2000-2068 and 69-99 means 1969-1999. Fields
   that do not name a real instant are rejected; seconds 60 is the second
   after :59, as POSIX requires. */
static int
bd_parse_posix_set (const char *s, int utc, time_t *out)
{
    const char *dot = strchr (s, '.');
    size_t digits = dot ? (size_t) (dot - s) : strlen (s);
    int pair[6], sec = 0, leap = 0;
    struct tm t;

    if (digits != 8 && digits != 10 && digits != 12)
        return -1;
    for (size_t i = 0; i < digits; i++)
        if (s[i] < '0' || s[i] > '9')
            return -1;
    for (size_t i = 0; i < digits / 2; i++)
        pair[i] = (s[2 * i] - '0') * 10 + (s[2 * i + 1] - '0');
    if (dot) {
        if (dot[1] < '0' || dot[1] > '9' || dot[2] < '0' || dot[2] > '9' || dot[3] != '\0')
            return -1;
        sec = (dot[1] - '0') * 10 + (dot[2] - '0');
        if (sec == 60) {
            sec = 59;
            leap = 1;
        }
    }

    memset (&t, 0, sizeof t);
    if (digits == 8) {
        time_t now = time (NULL);
        struct tm cur;
        if (!(utc ? gmtime_r (&now, &cur) : localtime_r (&now, &cur)))
            return -1;
        t.tm_year = cur.tm_year;
    } else if (digits == 10)
        t.tm_year = pair[4] <= 68 ? pair[4] + 100 : pair[4];
    else
        t.tm_year = pair[4] * 100 + pair[5] - 1900;
    t.tm_mon = pair[0] - 1;
    t.tm_mday = pair[1];
    t.tm_hour = pair[2];
    t.tm_min = pair[3];
    t.tm_sec = sec;
    t.tm_isdst = -1;
    if (bd_convert_tm (&t, utc, out) < 0)
        return -1;
    *out += leap;
    return 0;
}

/* Print T (+NSEC) in FMT on one line.  Returns -1 after a diagnostic. */
static int
bd_print (time_t t, long nsec, const char *fmt, int utc)
{
    struct tm tm;
    if (!(utc ? gmtime_r (&t, &tm) : localtime_r (&t, &tm))) {
        builtin_error ("date out of range");
        return -1;
    }

    char *expanded_fmt = bd_expand_gnu_tz_formats (fmt, &tm, t, nsec, utc);
    if (!expanded_fmt) {
        builtin_error ("out of memory");
        return -1;
    }
    /* Expanded offsets are already literal text. Reserve their full
       length even when a list of formats exceeds the usual short buffer. */
    size_t capacity = strlen (expanded_fmt) + 256;
    char *buf = malloc (capacity);
    if (!buf) {
        free (expanded_fmt);
        builtin_error ("out of memory");
        return -1;
    }
    if (strftime (buf, capacity, expanded_fmt, &tm) == 0)
        buf[0] = '\0';
    free (expanded_fmt);
    puts (buf);
    free (buf);
    return 0;
}

/* GNU date -f FILE: parse each line as -d would and print it; a line that
   does not parse is diagnosed, the rest still print, and the status is 1. */
static int
bd_batch (const char *path, const char *fmt, int utc, int debug)
{
    int is_stdin = !strcmp (path, "-");
    FILE *fp;
    if (is_stdin) {
        int fd = dup (0);
        fp = fd < 0 ? NULL : fdopen (fd, "r");
        if (!fp && fd >= 0)
            close (fd);
    } else {
        fp = fopen (path, "r");
    }
    if (!fp) {
        bdate_name_error (path, errno);
        return EXECUTION_FAILURE;
    }
    int rc = EXECUTION_SUCCESS;
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    while ((len = getline (&line, &cap, fp)) >= 0) {
        if (len > 0 && line[len - 1] == '\n')
            line[--len] = '\0';
        struct timespec now = { 0, 0 };
        time_t t = 0;
        long nsec = 0;
        int ok = clock_gettime (CLOCK_REALTIME, &now) == 0 &&
                 bd_parse_date (line, &now, &t, &nsec, utc) == 0;
        if (debug)
            bdd_trace (line, &now, ok, t, nsec, utc);
        if (!ok) {
            fflush (stdout);
            date_invalid (line);
            rc = EXECUTION_FAILURE;
            continue;
        }
        if (debug)
            bdd_output_format (fmt);
        if (bd_print (t, nsec, fmt, utc) < 0)
            rc = EXECUTION_FAILURE;
    }
    if (ferror (fp)) {
        bdate_name_error (path, errno);
        rc = EXECUTION_FAILURE;
    }
    free (line);
    fclose (fp);
    return rc;
}

/* Take F as the output format of an option (-R, -I, --rfc-3339). GNU
   date allows one output format: a second, even the same one, is an
   error at once (r99-a1-003). */
static int
bd_set_output_format (const char **slot, const char *f)
{
    if (*slot) {
        fprintf (stderr, "date: multiple output formats specified\n");
        return -1;
    }
    *slot = f;
    return 0;
}

static int
date_main (WORD_LIST *list)
{
    int utc = 0, debug = 0;
    int set_clock = 0, set_failed = 0;
    const char *set_str = NULL;
    const char *posix_str = NULL;
    const char *date_str = NULL;
    const char *ref_file = NULL;
    const char *batch_file = NULL;
    const char *fmt = NULL;       /* the +FORMAT operand */
    const char *opt_fmt = NULL;   /* -R, -I[FMT], --iso-8601[=FMT], --rfc-3339=FMT */

    while (list) {
        const char *w = list->word->word;
        /* Clustered short options, as GNU getopt (x1-006): the flags
           -u and -R may lead a group such as -ur FILE or -ud STRING. */
        while (w[0] == '-' && (w[1] == 'u' || w[1] == 'R') && w[2] && w[2] != '-') {
            static char *slot[6];
            static size_t slotlen[6];
            static int next_slot;
            size_t n = strlen (w + 2) + 2;
            int k = next_slot++ % 6;
            if (w[1] == 'u')
                utc = 1;
            else if (bd_set_output_format (&opt_fmt, "%a, %d %b %Y %H:%M:%S %z") < 0)
                return EXECUTION_FAILURE;
            if (slotlen[k] < n) {
                slot[k] = xrealloc (slot[k], n);
                slotlen[k] = n;
            }
            slot[k][0] = '-';
            memcpy (slot[k] + 1, w + 2, n - 1);
            w = slot[k];
        }
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (!strcmp (w, "--help")) {
            builtin_help ();
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "--version")) {
            puts ("date (bash-os) 1.0");
            return EXECUTION_SUCCESS;
        }
        /* coreutils 9.5+ (guest pass 65, G277): --resolution prints the
           clock's timestamp resolution. --debug writes GNU's parse notes
           to stderr (r99-a1-002, date-debug.h). */
        if (!strcmp (w, "--resolution")) {
            puts ("0.000000001");
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "--debug")) {
            debug = 1;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-u") || !strcmp (w, "--utc") || !strcmp (w, "--universal")) {
            utc = 1;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-R") || !strcmp (w, "--rfc-email")) {
            /* RFC 5322 date, C-locale equivalent of
               "+%a, %d %b %Y %H:%M:%S %z". */
            if (bd_set_output_format (&opt_fmt, "%a, %d %b %Y %H:%M:%S %z") < 0)
                return EXECUTION_FAILURE;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-I") || !strcmp (w, "--iso-8601")) {
            if (bd_set_output_format (&opt_fmt, bd_iso8601_format ("date")) < 0)
                return EXECUTION_FAILURE;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-I", 2) && w[2]) {
            const char *f = bd_iso8601_format (w + 2);
            if (!f) {
                builtin_error ("invalid ISO-8601 timespec: %s", w + 2);
                builtin_usage ();
                return EXECUTION_FAILURE;
            }
            if (bd_set_output_format (&opt_fmt, f) < 0)
                return EXECUTION_FAILURE;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--iso-8601=", 11)) {
            const char *f = bd_iso8601_format (w + 11);
            if (!f) {
                builtin_error ("invalid ISO-8601 timespec: %s", w + 11);
                builtin_usage ();
                return EXECUTION_FAILURE;
            }
            if (bd_set_output_format (&opt_fmt, f) < 0)
                return EXECUTION_FAILURE;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "--rfc-3339")) {
            builtin_error ("--rfc-3339 needs TIMESPEC");
            builtin_usage ();
            return EXECUTION_FAILURE;
        }
        if (!strncmp (w, "--rfc-3339=", 11)) {
            const char *f = bd_rfc3339_format (w + 11);
            if (!f) {
                builtin_error ("invalid RFC 3339 timespec: %s", w + 11);
                builtin_usage ();
                return EXECUTION_FAILURE;
            }
            if (bd_set_output_format (&opt_fmt, f) < 0)
                return EXECUTION_FAILURE;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-d") || !strcmp (w, "--date")) {
            if (!list->next) {
                bos_shim_missing_arg (w, w[1], "date");
                return EXECUTION_FAILURE;
            }
            list = list->next;
            date_str = list->word->word;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--date=", 7)) {
            if (w[7] == '\0') {
                builtin_error ("--date needs STRING");
                builtin_usage ();
                return EXECUTION_FAILURE;
            }
            date_str = w + 7;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-d", 2) && w[2]) {
            date_str = w + 2;
            list = list->next;
            continue;
        }
        /* -r FILE: the modification time of FILE (GNU). */
        if (!strcmp (w, "-r") || !strcmp (w, "--reference")) {
            if (!list->next) {
                fprintf (stderr, "date: option requires an argument -- 'r'\n");
                return EXECUTION_FAILURE;
            }
            list = list->next;
            ref_file = list->word->word;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--reference=", 12)) {
            ref_file = w + 12;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-r", 2) && w[2]) {
            ref_file = w + 2;
            list = list->next;
            continue;
        }
        /* -f FILE: like -d once per line of FILE ("-" is stdin). */
        if (!strcmp (w, "-f") || !strcmp (w, "--file")) {
            if (!list->next) {
                fprintf (stderr, "date: option requires an argument -- 'f'\n");
                return EXECUTION_FAILURE;
            }
            list = list->next;
            batch_file = list->word->word;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--file=", 7)) {
            batch_file = w + 7;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-f", 2) && w[2]) {
            batch_file = w + 2;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-s") || !strcmp (w, "--set")) {
            if (!list->next) {
                bos_shim_missing_arg (w, w[1], "date");
                return EXECUTION_FAILURE;
            }
            list = list->next;
            set_str = list->word->word;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--set=", 6)) {
            set_str = w + 6;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-s", 2) && w[2]) {
            set_str = w + 2;
            list = list->next;
            continue;
        }
        /* One operand at most, as GNU: +FORMAT or the POSIX set form. */
        if (w[0] != '-' && (fmt || posix_str)) {
            fprintf (stderr, "date: extra operand '%s'\nTry 'date --help' for more information.\n", w);
            return EXECUTION_FAILURE;
        }
        if (w[0] == '+') {
            fmt = w + 1;
            list = list->next;
            continue;
        }
        if (w[0] != '-') {
            posix_str = w;
            list = list->next;
            continue;
        }
        bos_shim_bad_option (w, w[1], "date");
        return EXECUTION_FAILURE;
    }
    /* Words after "--" are operands: a format or the POSIX set form. */
    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (fmt || posix_str) {
            fprintf (stderr, "date: extra operand '%s'\nTry 'date --help' for more information.\n", w);
            return EXECUTION_FAILURE;
        }
        if (w[0] == '+')
            fmt = w + 1;
        else
            posix_str = w;
    }
    if ((ref_file != NULL) + (date_str != NULL) + (batch_file != NULL) > 1) {
        fprintf (stderr, "date: the options to specify dates for printing are mutually exclusive\n");
        return EXECUTION_FAILURE;
    }
    if (set_str && (date_str || ref_file || batch_file)) {
        fprintf (stderr, "date: the options to print and set the time may not be used together\n");
        return EXECUTION_FAILURE;
    }
    if (posix_str && (set_str || date_str || ref_file || batch_file)) {
        fprintf (stderr, "date: the argument '%s' lacks a leading '+';\n"
                 "when using an option to specify date(s), any non-option\n"
                 "argument must be a format string beginning with '+'\n", posix_str);
        return EXECUTION_FAILURE;
    }

    /* GNU checks this after the operand count: "-R +%s +%F" is an extra
       operand, "-R +%s" two formats (r99-a1-003). */
    if (fmt && opt_fmt) {
        fprintf (stderr, "date: multiple output formats specified\n");
        return EXECUTION_FAILURE;
    }
    /* GNU's spelling of the default, as --debug shows it. */
    const char *use_fmt = fmt ? fmt : (opt_fmt ? opt_fmt : "%a %b %e %H:%M:%S %Z %Y");
    struct timespec now;
    if (clock_gettime (CLOCK_REALTIME, &now) < 0) {
        builtin_error ("clock_gettime: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    if (batch_file)
        return bd_batch (batch_file, use_fmt, utc, debug);

    time_t t = 0;
    long nsec = 0;
    if (set_str) {
        int ok = bd_parse_date (set_str, &now, &t, &nsec, utc) == 0;
        if (debug)
            bdd_trace (set_str, &now, ok, t, nsec, utc);
        if (!ok) {
            date_invalid (set_str);
            return EXECUTION_FAILURE;
        }
        set_clock = 1;
    } else if (posix_str) {
        if (bd_parse_posix_set (posix_str, utc, &t) < 0) {
            date_invalid (posix_str);
            return EXECUTION_FAILURE;
        }
        nsec = 0;
        set_clock = 1;
    } else if (ref_file) {
        struct stat st;
        if (stat (ref_file, &st) < 0) {
            bdate_name_error (ref_file, errno);
            return EXECUTION_FAILURE;
        }
        t = st.st_mtim.tv_sec;
        nsec = st.st_mtim.tv_nsec;
    } else if (date_str) {
        int ok = bd_parse_date (date_str, &now, &t, &nsec, utc) == 0;
        if (debug)
            bdd_trace (date_str, &now, ok, t, nsec, utc);
        if (!ok) {
            date_invalid (date_str);
            return EXECUTION_FAILURE;
        }
    } else {
        t = now.tv_sec;
        nsec = now.tv_nsec;
    }

    /* Like GNU date: request the change, then print the requested time
       whether or not the kernel accepted it. */
    if (set_clock) {
        struct timespec when;
        when.tv_sec = t;
        when.tv_nsec = nsec;
        if (clock_settime (CLOCK_REALTIME, &when) != 0) {
            fprintf (stderr, "date: cannot set date: %s\n", strerror (errno));
            set_failed = 1;
        }
    }

    if (debug)
        bdd_output_format (use_fmt);
    if (bd_print (t, nsec, use_fmt, utc) < 0)
        return EXECUTION_FAILURE;
    return set_failed ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

/* TZ=Area/Name is looked up under $TZDIR when that variable is set, as
   glibc's tzset does (tzset(3)). musl ignores TZDIR, so the relative name
   is turned into an absolute path for the run of this builtin and put
   back afterwards (a2-086). Nothing changes when TZDIR is unset or has no
   such file. */
int
date_builtin (WORD_LIST *list)
{
    SHELL_VAR *v = find_variable ("TZ");
    char *dir = get_string_value ("TZDIR");
    const char *name = v && !invisible_p (v) && !array_p (v) && !assoc_p (v)
                       && !readonly_p (v) ? value_cell (v) : NULL;
    if (name && *name == ':')
        name++;
    if (!name || !*name || *name == '/' || !dir || !*dir || strstr (name, ".."))
        return date_main (list);
    size_t n = strlen (dir) + strlen (name) + 2;
    char *path = xmalloc (n);
    struct stat st;
    snprintf (path, n, "%s/%s", dir, name);
    if (stat (path, &st) != 0 || !S_ISREG (st.st_mode)) {
        free (path);
        return date_main (list);
    }
    char *saved = value_cell (v);
    int attributes = v->attributes;
    var_setvalue (v, path);
    VSETATTR (v, att_exported);
    INVALIDATE_EXPORTSTR (v);
    array_needs_making = 1;
    sv_tz ("TZ");
    int rc = date_main (list);
    v = find_variable ("TZ");
    if (v && value_cell (v) == path) {
        free (path);
        var_setvalue (v, saved);
        v->attributes = attributes;
        INVALIDATE_EXPORTSTR (v);
    } else
        free (saved);
    array_needs_making = 1;
    sv_tz ("TZ");
    return rc;
}

char *date_doc[] = {
    "Print the date or convert a timestamp (POSIX date).",
    "",
    "    bashdate [-u] [-d STRING|-f FILE|-r FILE] [-I[FMT]|--iso-8601[=FMT]] [--rfc-3339=FMT] [+FORMAT]",
    "    bashdate [-u] -s STRING|--set=STRING [+FORMAT]",
    "    bashdate [-u] MMDDhhmm[[CC]YY][.ss]",
    "    bashdate --help | --version",
    "",
    "    -u           UTC instead of local time",
    "    -s STRING, --set=STRING",
    "                 set the system clock to STRING (the -d shapes), then",
    "                 print that time; a refused request is diagnosed, the",
    "                 time is still printed and the status is 1",
    "    MMDDhhmm[[CC]YY][.ss]",
    "                 POSIX form of the same request; YY 00-68 is 20YY,",
    "                 69-99 is 19YY, no year is the current year",
    "    -R, --rfc-email",
    "                 RFC 5322 date (%a, %d %b %Y %H:%M:%S %z in C locale)",
    "    -r FILE, --reference=FILE",
    "                 print the last modification time of FILE",
    "    -d STRING, --date=STRING",
    "                 parse STRING; accepted shapes:",
    "                   YYYY-MM-DD[THH:MM[:SS[.FRAC]]][Z|+HH:MM|-HHMM]",
    "                   YYYY-MM-DD HH[:MM[:SS[.FRAC]]]",
    "                   [DAY[,]] D Mon YYYY HH:MM:SS UTC|GMT|+HHMM|-HH:MM",
    "                   Mon D[, YYYY]  D Mon [YYYY]  D-Mon-YYYY  MM/DD[/YYYY]",
    "                   H[H][:MM[:SS[.FRAC]]] [am|pm] [ZONE], with or without a date",
    "                   @SECONDS[.FRAC]          (epoch)",
    "                   now, yesterday, [+-]N UNIT [ago], next/last DAY or UNIT,",
    "                   alone or after a date (\"2024-03-05 +1 month\")",
    "                   a zone with an offset: UTC+3, UTC-0500, UTC+05:30",
    "                   TZ=\"ZONE\" first: the rest is read in time zone ZONE",
    "    -f FILE, --file=FILE",
    "                 like -d for each line of FILE (- is standard input)",
    "    -I[FMT], --iso-8601[=FMT]",
    "                 print GNU ISO-8601 form; FMT is date, hours, minutes, seconds, ns",
    "    --rfc-3339=FMT",
    "                 print GNU RFC 3339 form; FMT is date, seconds, ns",
    "    +FORMAT      strftime(3) format plus GNU %N with an optional width, %q, %:z/%::z/%:::z,",
    "                 case-fold %^X/%#X, the + year flag (%+4Y, %+6Y), and zero-padded %0k/%0l forms",
    "                 Default: %a %b %e %T %Z %Y",
    "                 One output format: -R, -I, --rfc-3339 and +FORMAT exclude each other.",
    "    --debug      note on stderr how a date string was read, as GNU date does",
    (char *)NULL
};

struct builtin bashdate_struct = {
    "bashdate",
    date_builtin,
    BUILTIN_ENABLED,
    date_doc,
    "bashdate [-u] [-d STRING|-f FILE|-r FILE] [-I[FMT]|--iso-8601[=FMT]] [--rfc-3339=FMT] [+FORMAT]",
    0
};
