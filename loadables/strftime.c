/* SPDX-License-Identifier: MIT */
/* Format one local time, with a signed decimal epoch as the optional input. */
#ifndef _GNU_SOURCE
# define _GNU_SOURCE 1
#endif
#include <config.h>

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "loadables.h"
#include "next-word.h"
#include "write-all.h"

enum { STF_LIMIT = 16 * 1024 * 1024 };

struct stf_line {
    char *data;
    size_t len, capacity;
};

/* Stage the whole result so a bad field or an excessive width cannot
   leave a partially formatted line on stdout. */
static int
stf_append (struct stf_line *line, const char *s, size_t n, size_t width, int pad)
{
    size_t count = n > width ? n : width;
    if (count > STF_LIMIT - line->len) {
        errno = EOVERFLOW;
        return -1;
    }
    if (line->len + count > line->capacity) {
        size_t cap = line->capacity ? line->capacity : 256;
        while (cap < line->len + count)
            cap *= 2;
        char *p = realloc (line->data, cap);
        if (!p)
            return -1;
        line->data = p;
        line->capacity = cap;
    }
    if (count > n) {
        memset (line->data + line->len, pad, count - n);
        line->len += count - n;
    }
    if (n) {
        memcpy (line->data + line->len, s, n);
        line->len += n;
    }
    return 0;
}

/* Keep locale conversions in libc. Apply padding here so the same flags
   work on implementations with different strftime flag support. */
static int
stf_render (struct stf_line *line, const char *fmt, const struct tm *local,
            time_t seconds)
{
    const char *p = fmt;
    while (*p) {
        if (bos_stopped ()) {
            errno = EINTR;
            return -1;
        }
        const char *start = p;
        if (*p != '%') {
            p += strcspn (p, "%");
            if (stf_append (line, start, (size_t) (p - start), 0, 0) < 0)
                return -1;
            continue;
        }
        p++;
        int pad = 0, casing = 0;
        while (*p && strchr ("-_0^#", *p)) {
            if (*p == '^' || *p == '#')
                casing = *p;
            else
                pad = *p;
            p++;
        }
        size_t width = 0;
        while (*p >= '0' && *p <= '9') {
            width = 10 * width + (size_t) (*p++ - '0');
            if (width > STF_LIMIT) {
                errno = EOVERFLOW;
                return -1;
            }
        }
        char modifier = 0;
        if (*p == 'E' || *p == 'O')
            modifier = *p++;
        if (!*p)
            return stf_append (line, start, (size_t) (p - start), 0, 0);
        char code = *p++;
        char field[1024];
        char *value = field;
        size_t n;
        if (!modifier && code == 's') {
            /* Do not round-trip through mktime, even for a repeated hour. */
            int len = snprintf (field, sizeof field, "%" PRIdMAX, (intmax_t) seconds);
            if (len < 0 || (size_t) len >= sizeof field)
                return -1;
            n = (size_t) len;
        } else {
            char conversion = code;
            if (!modifier) {
                if (code == 'k') conversion = 'H';
                if (code == 'l') conversion = 'I';
                if (code == 'P') conversion = 'p';
            }
            /* A literal prefix makes an empty locale field distinguishable
               from failure. Some libcs reject unknown conversions outright. */
            char spec[5] = { 'x', '%', conversion, 0, 0 };
            if (modifier) {
                spec[2] = modifier;
                spec[3] = conversion;
            }
            n = strftime (field, sizeof field, spec, local);
            if (n && code != '%' && !strcmp (field, spec)) {
                /* libc echoed a conversion it does not implement. Keep
                   the original spelling, including flags and width. */
                if (stf_append (line, start, (size_t) (p - start), width,
                                pad == '0' ? '0' : ' ') < 0)
                    return -1;
                continue;
            }
            if (!n) {
                /* A recognized locale field can also exceed the buffer.
                   Never silently print the directive in its place. */
                if (!modifier && strchr ("aAbBchpPrxXZ", code)) {
                    errno = EOVERFLOW;
                    return -1;
                }
                if (stf_append (line, start, (size_t) (p - start), 0, 0) < 0)
                    return -1;
                continue;
            }
            value++;
            n--;
        }

        int numeric = !modifier && strchr ("CdeGgHIjklmMSuUVwWyY", code) != NULL;
        int spaces = code == 'e' || code == 'k' || code == 'l';
        if (numeric && (pad || spaces || width)) {
            if (!width && pad != '-')
                width = n;
            while (n > 1 && (*value == '0' || *value == ' ')) {
                value++;
                n--;
            }
        }
        if (pad == '-')
            width = 0;
        if (casing || code == 'P') {
            int lower = casing == '#' ? (code == 'p' || code == 'Z')
                                      : !casing && code == 'P';
            for (size_t i = 0; i < n; i++) {
                unsigned char ch = (unsigned char) value[i];
                value[i] = (char) (lower ? tolower (ch) : toupper (ch));
            }
        }
        int fill = pad == '0' || (!pad && numeric && !spaces) ? '0' : ' ';
        if (stf_append (line, value, n, width, fill) < 0)
            return -1;
    }
    return 0;
}

static int
stf_time (const char *arg, time_t *seconds)
{
    if (!arg) {
        struct timespec now;
        if (clock_gettime (CLOCK_REALTIME, &now) < 0) {
            builtin_error ("clock_gettime: %s", strerror (errno));
            return -1;
        }
        *seconds = now.tv_sec;
        return 0;
    }
    char *end;
    errno = 0;
    intmax_t v = strtoimax (arg, &end, 10);
    if (errno == ERANGE || end == arg || *end || (intmax_t) (time_t) v != v) {
        builtin_error ("%s: invalid number of seconds", arg);
        return -1;
    }
    *seconds = (time_t) v;
    return 0;
}

int
strftime_builtin (WORD_LIST *list)
{
    const char *fmt = bos_next_word (&list);
    if (fmt && !strcmp (fmt, "--help")) {
        builtin_help ();
        if (fflush (stdout) == 0 && !ferror (stdout))
            return EXECUTION_SUCCESS;
        clearerr (stdout);
        return EXECUTION_FAILURE;
    }
    if (fmt && !strcmp (fmt, "--"))
        fmt = bos_next_word (&list);
    else if (fmt && fmt[0] == '-' && fmt[1]) {
        builtin_error ("%s: invalid option", fmt);
        builtin_usage ();
        return EX_USAGE;
    }
    const char *arg = bos_next_word (&list);
    if (!fmt || list) {
        builtin_usage ();
        return EX_USAGE;
    }

    time_t seconds;
    struct tm local;
    if (stf_time (arg, &seconds) < 0)
        return EXECUTION_FAILURE;
    tzset ();
    if (!localtime_r (&seconds, &local)) {
        builtin_error ("time out of range");
        return EXECUTION_FAILURE;
    }
    struct stf_line line = { 0 };
    int rc = EXECUTION_FAILURE;
    if (stf_render (&line, fmt, &local, seconds) < 0 ||
        stf_append (&line, "\n", 1, 0, 0) < 0) {
        if (!bos_stopped ())
            builtin_error ("cannot format time: %s", strerror (errno));
    } else if (!bos_stopped ()) {
        if (fflush (stdout) == 0 &&
            bos_write_all (STDOUT_FILENO, line.data, line.len) == 0)
            rc = EXECUTION_SUCCESS;
        else {
            int error = errno;
            clearerr (stdout);
            if (!bos_stopped ())
                builtin_error ("write error: %s", strerror (error));
        }
    }
    free (line.data);
    return rc;
}

char *strftime_doc[] = {
    "Display formatted time.",
    "",
    "FORMAT specifies local calendar fields using strftime conversions.",
    "SECONDS is the signed number of seconds since the epoch.",
    "If SECONDS is omitted, the current time is used.",
    "Use -- before a format beginning with a dash.",
    NULL
};

struct builtin strftime_struct = {
    "strftime", strftime_builtin, BUILTIN_ENABLED, strftime_doc,
    "strftime format [seconds]", 0
};
