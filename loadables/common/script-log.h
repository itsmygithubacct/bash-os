/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* Adapted the seek-or-read method of consume() from
 * freebsd-script/script.c (supplied snapshot, SHA-256 prefix 3d4b03a3c150ed73).
 *
 * Copyright (c) 2010, 2012  David E. O'Brien
 * Copyright (c) 1980, 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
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
#include <limits.h>
#include <sys/stat.h>
#include <stdint.h>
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
    FILE *fp;
    char *text, *end;           /* a single timing record */
    size_t room;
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
    char *p, *after;
    char kind = 'O';
    int c;
    do
        c = getc_unlocked (s->fp);
    while (c != EOF && isspace ((unsigned char) c));
    if (c == EOF)
        return ferror (s->fp) ? -1 : 0;
    if (s->line == INT_MAX)
        return -1;
    s->line++;
    size_t n = 0;
    while (c != '\n') {
        if (c == EOF)
            return ferror (s->fp) ? -1 : 0;
        if (n + 1 >= s->room) {
            if (s->room >= 1024 * 1024)
                return -1;
            size_t room = s->room ? 2 * s->room : 1024;
            char *more = realloc (s->text, room);
            if (!more)
                return -1;
            s->text = more;
            s->room = room;
        }
        s->text[n++] = (char) c;
        c = getc_unlocked (s->fp);
    }
    p = s->text;
    s->end = p + n;
    *s->end = 0;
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
        e->size = strtoull (p, &after, 10);
        if (after == p)
            return -1;
        if (after != s->end) {
            /* An incomplete final count is not played. */
            if (after + 1 == s->end && getc (s->fp) == EOF && !ferror (s->fp))
                return 0;
            return -1;
        }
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
        if (!e->name_length)
            return 0;
        e->text = p;
        e->text_length = (int) (s->end - p);
    }
    return 1;
}

static inline int
sr_open_times (struct sr_times *s)
{
    s->fp = fopen (s->path, "re");
    if (s->fp) {
        int c = getc (s->fp);
        if (c != EOF)
            ungetc (c, s->fp);
        if (!ferror (s->fp)) {
            s->advanced = c != EOF && !isdigit ((unsigned char) c);
            return 0;
        }
    }
    builtin_error ("cannot open %s: %s", s->path, strerror (errno));
    return -1;
}

/* A filtered regular file can skip a large record in one seek. Pipes
   and counts too large for an offset still use bounded reads. */
static inline int
sr_skip_log (struct sr_log *log, unsigned long long left)
{
    struct stat st;
    char buf[8192];
    if (left >= sizeof buf && left <= INT64_MAX && !fstat (fileno (log->fp), &st)
        && S_ISREG (st.st_mode) && !fseeko (log->fp, (off_t) left, SEEK_CUR))
        return 0;
    while (left) {
        size_t n = fread (buf, 1, left < sizeof buf ? (size_t) left : sizeof buf, log->fp);
        if (!n)
            break;
        left -= n;
    }
    return ferror (log->fp) ? -1 : 0;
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
