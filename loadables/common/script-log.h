/* SPDX-License-Identifier: MIT */
/* The files that script keeps of a session, for scriptreplay and scriptlive:
   the timing file, in its classic and its advanced form, and the logs.

   The classic timing file has lines "SECONDS.MICROSECONDS BYTES". In the
   advanced one a letter comes first: O and I for output and input, S for a
   signal and H for facts about the session. */
#ifndef BASHOS_SCRIPT_LOG_H
#define BASHOS_SCRIPT_LOG_H

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { SR_OUT = 1, SR_IN = 2, SR_SIGNAL = 4, SR_INFO = 8 };

struct sr_log
{
    const char *path;
    FILE *fp;
};

struct sr_entry
{
    int kind;                   /* one of SR_*, 0 for one to pass over */
    double delay;
    unsigned long long size;    /* of output and input */
    const char *name, *text;    /* of signals and facts, with their lengths */
    int name_length, text_length;
};

struct sr_times
{
    char *text, *next, *end;    /* the timing file */
    const char *path;
    int advanced, line;
};

/* ---- the timing file ---- */

static inline char *
sr_skip_space (const struct sr_times *s, char *p)
{
    while (p < s->end && isspace ((unsigned char) *p))
        p++;
    return p;
}

/* "SECONDS.MICROSECONDS": the number of digits after the point does not
   count, so "0.1" is one microsecond. NULL when it is not there. */
static inline char *
sr_delay (const struct sr_times *s, char *p, double *delay)
{
    double whole = 0, part = 0;
    int n;

    for (n = 0; p < s->end && isdigit ((unsigned char) *p); p++, n++)
        whole = whole * 10 + (*p - '0');
    if (!n || p == s->end || *p++ != '.')
        return NULL;
    for (n = 0; n < 6 && p < s->end && isdigit ((unsigned char) *p); p++, n++)
        part = part * 10 + (*p - '0');
    if (!n)
        return NULL;
    *delay = whole + part / 1e6;
    return p;
}

/* The next entry: 1, 0 at the end, or -1 when it cannot be read. A last
   line without its newline is still being written, and is the end. */
static inline int
sr_next_entry (struct sr_times *s, struct sr_entry *e)
{
    char *p = sr_skip_space (s, s->next), *line_end, *after;
    char kind = 'O';

    if (p == s->end || !(line_end = memchr (p, '\n', (size_t) (s->end - p))))
        return 0;
    s->line++;
    *e = (struct sr_entry) { 0 };
    if (s->advanced)
        kind = *p++;
    if (kind == 'O' || kind == 'I') {
        e->kind = kind == 'O' ? SR_OUT : SR_IN;
        p = sr_delay (s, sr_skip_space (s, p), &e->delay);
        if (!p || !isspace ((unsigned char) *p))
            return -1;
        p = sr_skip_space (s, p);
        if (p == s->end || (!isdigit ((unsigned char) *p) && *p != '-' && *p != '+'))
            return -1;
        /* The file ends in a zero byte. */
        e->size = strtoull (p, &after, 10);
        if (after == p || *after != '\n')
            return -1;
        s->next = after + 1;
    } else if (kind == 'S' || kind == 'H') {
        p = sr_delay (s, sr_skip_space (s, p), &e->delay);
        if (!p)
            return 0;
        p = sr_skip_space (s, p);
        e->kind = kind == 'S' ? SR_SIGNAL : SR_INFO;
        e->name = p;
        while (p < s->end && !isspace ((unsigned char) *p))
            p++;
        e->name_length = (int) (p - e->name);
        line_end = memchr (p, '\n', (size_t) (s->end - p));
        if (!e->name_length || !line_end)
            return 0;
        e->text = p;
        e->text_length = (int) (line_end - p);
        s->next = line_end + 1;
    } else
        s->next = line_end + 1;
    return 1;
}

static inline int
sr_read_times (struct sr_times *s)
{
    FILE *fp = fopen (s->path, "re");
    size_t have = 0, room = 0, n;
    int failed = fp == NULL;

    while (!failed) {
        if (room - have < 4096) {
            char *more = realloc (s->text, room = room ? room * 2 : 16384);
            if (!more) {
                errno = ENOMEM;
                failed = 1;
                break;
            }
            s->text = more;
        }
        n = fread (s->text + have, 1, room - have - 1, fp);
        have += n;
        if (!n) {
            failed = ferror (fp);
            break;
        }
    }
    if (failed)
        builtin_error ("cannot open %s: %s", s->path, strerror (errno));
    if (fp)
        fclose (fp);
    if (failed)
        return -1;
    s->text[have] = 0;
    s->next = s->text;
    s->end = s->text + have;
    s->advanced = have && !isdigit ((unsigned char) *s->text);
    return 0;
}

/* ---- the logs ---- */

/* Open a log and pass its first line, "Script started on ...". */
static inline int
sr_open_log (struct sr_log *log)
{
    int c;

    log->fp = fopen (log->path, "re");
    if (log->fp) {
        while ((c = getc (log->fp)) != EOF && c != '\n')
            ;
        if (!ferror (log->fp))
            return 0;
    }
    builtin_error ("cannot open %s: %s", log->path, strerror (errno));
    return -1;
}

/* The number in TEXT that divides the delays. */
static inline int
sr_divisor (const char *text, double *value)
{
    char *end;

    errno = 0;
    *value = strtod (text, &end);
    if (errno == ERANGE && end != text && !*end)
        builtin_error ("failed to parse number: '%s': %s", text, strerror (ERANGE));
    else if (end == text || *end)
        builtin_error ("failed to parse number: '%s'", text);
    else if (isnan (*value))
        builtin_error ("failed to parse number: %s: %s", text, strerror (EINVAL));
    else
        return 0;
    return -1;
}

#endif
