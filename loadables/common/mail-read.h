/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* Empty message selection adapted from bsd-mailx list.c (OpenBSD 1.20).
 *
 * Copyright (c) 1980, 1993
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
/* mail-read.h — the reading side of Debian's mail command (bsd-mailx):
   mailboxes, message lists and the commands at the "&" prompt. A part of
   mail-send.h, whose settings, letters and settings files it uses. Written
   from the manual page and from what the program does.

   A mailbox is read into memory and closed. It is written again only at the
   end, under a lock, after a look whether another program has changed it:
   what came in since then stays, and a file that is not the old one any more
   is not touched.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_MAIL_READ_H
#define BASHOS_MAIL_READ_H

#include <sys/ioctl.h>
#include <wchar.h>

enum { M_NEW = 1, M_READ = 2, M_DELETED = 4, M_SAVED = 8, M_HOLD = 16,
       M_MBOX = 32, M_TOUCHED = 64, M_CHANGED = 128 };

typedef struct {
    const char *text;           /* not ended by a NUL */
    size_t len, lines;
    unsigned flags;
} mr_message;

static struct {
    char *path, *shown;         /* the file, and the name for messages */
    int system;                 /* a mailbox of the system, not a file */
    mr_message *m;
    size_t n, dot;              /* the messages count from 1 */
    int seen;                   /* a command was given for this mailbox */
    int fixed;                  /* the file cannot be written */
    int nothing;                /* the last list named no message, "3-2" */
    char *orig;                 /* the file as it was read */
    size_t orig_len;
    const char *junk;           /* what stands before the first message */
    size_t junk_len;
    char *before, *search;      /* the file and the text of the last time */
} mr;

/* ---- files ---- */

typedef struct { int fd; char *dot; } mr_lock_t;

static void
mr_unlock (mr_lock_t *l)
{
    if (l->dot)
        unlink (l->dot);
    if (l->fd >= 0)
        close (l->fd);
}

/* Lock the open file FD, and a mailbox of the system also with NAME.lock,
   as programs do that deliver mail. */
static int
mr_lock (mr_lock_t *l, int fd, const char *path, int system, int write)
{
    struct flock whole = { .l_type = write ? F_WRLCK : F_RDLCK, .l_whence = SEEK_SET };
    l->fd = fd;
    l->dot = NULL;
    for (int tries = 0; fcntl (fd, F_SETLK, &whole) < 0; tries++) {
        if (errno != EACCES && errno != EAGAIN && errno != EINTR)
            break;              /* a file system without locks */
        if (tries >= 100)
            goto busy;
        usleep (100000);
    }
    if (!system)
        return 0;
    char *name = ms_join (path, ".lock", "");
    for (int tries = 0;; tries++) {
        int k = open (name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
        if (k >= 0) {
            dprintf (k, "%ld\n", (long) getpid ());
            close (k);
            l->dot = name;
            return 0;
        }
        if (errno != EEXIST)
            return 0;           /* the folder is not ours to write in */
        struct stat st;
        char text[32] = "";
        k = open (name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (k >= 0) {
            ssize_t got = read (k, text, sizeof text - 1);
            int old = !fstat (k, &st) && st.st_mtime + 300 < time (NULL);
            close (k);
            long pid = got > 0 ? strtol (text, NULL, 10) : 0;
            /* Left behind by a program that has ended. */
            if (old && (pid <= 0 || (kill (pid, 0) < 0 && errno == ESRCH)))
                unlink (name);
        }
        if (tries >= 100)
            goto busy;
        usleep (100000);
    }
busy:
    fflush (stdout);
    fprintf (stderr, "%s: %s: another program keeps the mailbox locked\n", ms_name, path);
    close (fd);
    l->fd = -1;
    return -1;
}

/* All of an open file. NULL after an error. */
static char *
mr_contents (int fd, size_t *len)
{
    struct stat st;
    if (fstat (fd, &st) < 0)
        return NULL;
    if (!S_ISREG (st.st_mode)) {
        errno = S_ISDIR (st.st_mode) ? EISDIR : EINVAL;
        return NULL;
    }
    size_t cap = (size_t) st.st_size + 1, n = 0;
    char *s = malloc (cap);
    while (s) {
        ssize_t r = pread (fd, s + n, cap - n, n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0) {
            int e = errno;
            free (s);
            errno = e;
            return NULL;
        }
        if (!r)
            break;
        n += r;
        if (n == cap) {
            char *more = realloc (s, cap *= 2);
            if (!more)
                free (s);
            s = more;
        }
    }
    *len = n;
    return s;
}

static int
mr_put_at (int fd, const char *s, size_t n, off_t at)
{
    while (n) {
        ssize_t w = pwrite (fd, s, n, at);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return -1;
        s += w;
        n -= w;
        at += w;
    }
    return 0;
}

/* Put S in the place of the OLD contents of an open file, or leave these.
   The file keeps its owner, mode and links. */
static int
mr_replace (int fd, const char *old, size_t old_len, const char *s, size_t n)
{
    if (n > old_len) {
        /* Get the room first: after that a write cannot fail for want of it. */
        int e = posix_fallocate (fd, old_len, n - old_len);
        if (e && e != EOPNOTSUPP && e != EINVAL) {
            if (ftruncate (fd, old_len) < 0)
                e = errno;
            errno = e;
            return -1;
        }
    }
    if (!mr_put_at (fd, s, n, 0) && !ftruncate (fd, n) && !fsync (fd))
        return 0;
    int e = errno;
    if (mr_put_at (fd, old, old_len, 0) || ftruncate (fd, old_len))
        fprintf (stderr, "%s: the old contents could not be written back\n", ms_name);
    errno = e;
    return -1;
}

/* ---- the messages of a mailbox ---- */

static const char *
mr_eol (const char *p, const char *end)
{
    const char *nl = memchr (p, '\n', end - p);
    return nl ? nl + 1 : end;
}

/* Where the date starts in a line "From NAME DATE", or NULL. A line without
   a date is text. */
static const char *
mr_date (const char *p, const char *end)
{
    static const char days[] = "SunMonTueWedThuFriSat",
                      months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    if (end - p < 5 || memcmp (p, "From ", 5))
        return NULL;
    for (p += 5; p < end && *p == ' '; p++)
        ;
    while (p < end && *p != ' ' && *p != '\t')
        p++;
    for (; p + 4 < end; p++) {
        if ((p[-1] != ' ' && p[-1] != '\t') || !isupper ((unsigned char) *p))
            continue;
        int found = 0;
        for (int i = 0; i < 21 && !found; i += 3)
            found = !memcmp (p, days + i, 3);
        for (int i = 0; i < 36 && !found; i += 3)
            found = !memcmp (p, months + i, 3);
        if (!found)
            continue;
        for (const char *t = p; t + 2 < end; t++)
            if (*t == ':' && isdigit ((unsigned char) t[-1]) && isdigit ((unsigned char) t[1]))
                return p;
    }
    return NULL;
}

/* The end of the headers: the first line that is none. */
static const char *
mr_body (const mr_message *m)
{
    const char *end = m->text + m->len, *p = mr_eol (m->text, end);
    int first = 1;
    while (p < end && *p != '\n') {
        if (*p == ' ' || *p == '\t') {
            if (first)
                break;
        } else {
            const char *s = p;
            while (s < end && *s > ' ' && *s != ':' && *s != 127)
                s++;
            if (s == p || s == end || *s != ':')
                break;
        }
        first = 0;
        p = mr_eol (p, end);
    }
    return p;
}

/* The end of the header field at P, with the lines that continue it. */
static const char *
mr_field_end (const char *p, const char *body)
{
    do
        p = mr_eol (p, body);
    while (p < body && (*p == ' ' || *p == '\t'));
    return p;
}

static int
mr_is_field (const char *p, const char *body, const char *name)
{
    size_t n = strlen (name);
    return (size_t) (body - p) > n && !strncasecmp (p, name, n) && p[n] == ':';
}

/* The value of a header field as one line, or NULL. A CR counts as a blank:
   what is taken from a letter must not make a line of its own in another.
   With ONE only the first line that has something. */
static char *
mr_field_text (const mr_message *m, const char *name, int one)
{
    const char *body = mr_body (m), *p = mr_eol (m->text, body);
    for (; p < body; p = mr_field_end (p, body)) {
        if (!mr_is_field (p, body, name))
            continue;
        const char *end = mr_field_end (p, body);
        char *s = xmalloc (end - p + 1), *o = s;
        for (p += strlen (name) + 1; p < end; p++) {
            if (*p == '\n' && one && o > s)
                break;
            if (*p == '\n')     /* where a line continues, one blank is left */
                while (p + 1 < end && (p[1] == ' ' || p[1] == '\t' || p[1] == '\n'))
                    p++;
            char c = *p == '\n' || *p == '\t' || *p == '\r' || !*p ? ' ' : *p;
            if (c != ' ' || o > s)
                *o++ = c;
        }
        while (o > s && o[-1] == ' ')
            o--;
        *o = '\0';
        return s;
    }
    return NULL;
}

static char *
mr_field (const mr_message *m, const char *name)
{
    return mr_field_text (m, name, 0);
}

/* The rest of a letter came in. It is one that was not read yet. */
static void
mr_grow (mr_message *m, const char *s, size_t n)
{
    char *t = xmalloc (m->len + n);
    memcpy (t, m->text, m->len);
    memcpy (t + m->len, s, n);
    m->text = t;
    m->len += n;
    m->lines = 0;
    for (size_t i = 0; i < m->len; i++)
        m->lines += t[i] == '\n';
    m->lines += t[m->len - 1] != '\n';
    m->flags = (m->flags | M_CHANGED) & ~(M_DELETED | M_SAVED | M_MBOX | M_READ | M_TOUCHED);
}

/* Find the messages of a text and add them to the list. What stands before
   the first one is "junk". For something that was added to the file
   (not FIRST), BLANK tells whether it begins after an empty line; the text
   before its first message is the rest of the last letter, which was still on
   its way when the file was read. */
static void
mr_split (char *s, size_t len, int first, int blank)
{
    /* Lines end without a CR here. */
    if (memchr (s, '\r', len)) {
        char *t = xmalloc (len + 1);
        size_t o = 0;
        for (size_t i = 0; i < len; i++)
            if (s[i] != '\r' || i + 1 == len || s[i + 1] != '\n')
                t[o++] = s[i];
        s = t;
        len = o;
    }
    const char *end = s + len, *p = s;
    size_t old = mr.n;
    mr_message *m = NULL;
    while (p < end) {
        const char *next = mr_eol (p, end);
        if (blank && mr_date (p, next)) {
            if (m)
                m->len = p - m->text;
            else if (first) {
                mr.junk = s;
                mr.junk_len = p - s;
            } else if (p > s && old)
                mr_grow (&mr.m[old - 1], s, p - s);
            else if (p > s) {
                char *t = xmalloc (mr.junk_len + (p - s));
                memcpy (t, mr.junk ? mr.junk : "", mr.junk_len);
                memcpy (t + mr.junk_len, s, p - s);
                mr.junk = t;
                mr.junk_len += p - s;
            }
            if (!(mr.n & (mr.n - 1)) || !mr.m)
                mr.m = xrealloc (mr.m, (mr.n ? 2 * mr.n : 1) * sizeof *mr.m);
            m = &mr.m[mr.n++];
            *m = (mr_message) { .text = p };
        }
        if (m)
            m->lines++;
        blank = *p == '\n';
        p = next;
    }
    if (m)
        m->len = end - m->text;
    else if (first) {
        mr.junk = s;
        mr.junk_len = len;
    }
}

static void
mr_first_flags (size_t from)
{
    for (size_t i = from; i < mr.n; i++) {
        char *s = mr_field (&mr.m[i], "status");
        mr.m[i].flags = s && strchr (s, 'O') ? 0 : M_NEW;
        if (s && strchr (s, 'R'))
            mr.m[i].flags |= M_READ;
        free (s);
    }
}

/* What the Status field has to say now. */
static const char *
mr_status (const mr_message *m)
{
    return m->flags & M_READ ? m->flags & M_NEW ? "R" : "RO"
                             : m->flags & M_NEW ? "" : "O";
}

/* ---- a message as text ---- */

static int
mr_listed (const ms_names *l, const char *p, const char *body)
{
    for (size_t i = 0; i < l->n; i++)
        if (mr_is_field (p, body, l->v[i]))
            return 1;
    return 0;
}

static int
mr_wanted (const ms_names *ignore, const ms_names *retain, const char *p, const char *body)
{
    if (retain && retain->n)
        return mr_listed (retain, p, body);
    return !ignore || !mr_listed (ignore, p, body);
}

enum { P_QUOTE = 1, P_BODY = 2, P_STOP = 4 };

typedef struct {
    FILE *f;
    const char *prefix;
    long left;                  /* lines still wanted, or -1 */
} mr_out;

static void
mr_line (mr_out *o, const char *p, size_t n)
{
    if (!o->left)
        return;
    if (o->left > 0)
        o->left--;
    if (o->prefix) {
        size_t k = strlen (o->prefix);
        if (n == 1 && *p == '\n')
            while (k && (o->prefix[k - 1] == ' ' || o->prefix[k - 1] == '\t'))
                k--;
        fwrite (o->prefix, 1, k, o->f);
    }
    fwrite (p, 1, n, o->f);
}

/* Write a message to F. The Status field is made from the flags: in the
   place of the old one, or as the last field. Only with P_STOP, for showing
   it, does ^C end that: whatever is kept or handed on has to be complete. */
static void
mr_put (FILE *f, const mr_message *m, const ms_names *ignore, const ms_names *retain,
        const char *prefix, long lines, int how)
{
    const char *end = m->text + m->len, *body = mr_body (m), *p = m->text;
    const char *next = mr_eol (p, end), *now = mr_status (m);
    mr_out o = { f, prefix, lines };
    char status[16];
    /* Without a text, and with a last line that has no end, there is no place. */
    int have = !*now || (body == end && end[-1] != '\n');
    snprintf (status, sizeof status, "Status: %s\n", now);
    if (!(how & P_BODY)) {
        mr_line (&o, p, next - p);
        for (p = next; p < body && !((how & P_STOP) && ms_intr); p = next) {
            next = mr_field_end (p, body);
            int is_status = mr_is_field (p, body, "status");
            if (!mr_wanted (ignore, retain, p, body)) {
                have |= is_status;
                continue;
            }
            if (is_status) {
                if (!have)
                    mr_line (&o, status, strlen (status));
                have = 1;
                continue;
            }
            for (const char *q = p, *e; q < next; q = e)
                mr_line (&o, q, (e = mr_eol (q, next)) - q);
        }
        if (!have && mr_wanted (ignore, retain, status, status + strlen (status)))
            mr_line (&o, status, strlen (status));
        /* A text without its empty line would become a part of the headers. */
        if (body < end && *body != '\n')
            mr_line (&o, "\n", 1);
    } else if (body < end && *body == '\n') {
        body++;
        if (end - body > 0 && end[-1] == '\n' && (end - body == 1 || end[-2] == '\n'))
            end--;
    }
    for (p = body; p < end && o.left && !((how & P_STOP) && ms_intr); p = next) {
        next = mr_eol (p, end);
        if ((how & P_QUOTE) && next - p > 5 && !memcmp (p, "From ", 5))
            putc ('>', f);
        mr_line (&o, p, next - p);
    }
}

/* How long the message is when mr_put writes all of it, counted another way. */
static size_t
mr_put_length (const mr_message *m)
{
    const char *end = m->text + m->len, *body = mr_body (m), *now = mr_status (m);
    int cut = body == end && end[-1] != '\n';
    size_t n = m->len;
    for (const char *p = mr_eol (m->text, body), *next; p < body; p = next) {
        next = mr_field_end (p, body);
        if (mr_is_field (p, body, "status"))
            n -= next - p;
    }
    if (*now && !cut)
        n += strlen ("Status: \n") + strlen (now);
    return n + (body < end && *body != '\n');
}

/* The same as an entry of a folder, which ends with an empty line. */
static void
mr_put_entry (FILE *f, const mr_message *m)
{
    mr_put (f, m, &ms.saveignore, &ms.saveretain, NULL, -1, P_QUOTE);
    if (m->text[m->len - 1] != '\n')
        putc ('\n', f);
    if (m->len < 2 || m->text[m->len - 1] != '\n' || m->text[m->len - 2] != '\n')
        putc ('\n', f);
}

/* ---- the list of headers ---- */

/* S cut to WIDTH columns, without characters that steer a terminal. */
static char *
mr_clip (const char *s, int width)
{
    char *out = xmalloc (strlen (s) + 1), *o = out;
    mbstate_t st;
    memset (&st, 0, sizeof st);
    while (*s) {
        wchar_t c;
        size_t n = mbrtowc (&c, s, MB_CUR_MAX, &st);
        int w = 1, plain = 1;
        if (n == (size_t) -1 || n == (size_t) -2 || !n) {
            memset (&st, 0, sizeof st);
            n = 1;
            plain = (unsigned char) *s >= 0xA0;
        } else if ((w = wcwidth (c)) < 0) {
            w = 1;
            plain = 0;
        }
        if (w > width)
            break;
        width -= w;
        if (plain) {
            memcpy (o, s, n);
            o += n;
        } else
            *o++ = '?';
        s += n;
    }
    *o = '\0';
    return out;
}

static int
mr_columns (const char *s)
{
    wchar_t w[256];
    size_t n = mbstowcs (w, s, 256);
    int k = n == (size_t) -1 ? -1 : wcswidth (w, n);
    return k < 0 ? (int) strlen (s) : k;
}

static char *
mr_sender (const mr_message *m)
{
    char *from = mr_field (m, "from"), *name = from ? ms_address (from) : NULL;
    if (name && *name)
        return name;
    const char *end = mr_eol (m->text, m->text + m->len), *p = m->text + 5, *q;
    while (p < end && *p == ' ')
        p++;
    for (q = p; q < end && *q != ' ' && *q != '\t' && *q != '\n'; q++)
        ;
    char *s = xmalloc (q - p + 1);
    memcpy (s, p, q - p);
    s[q - p] = '\0';
    return s;
}

static int
mr_width (void)
{
    struct winsize ws;
    return ioctl (1, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 ? ws.ws_col : 80;
}

static int
mr_height (void)
{
    struct winsize ws;
    return ioctl (1, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 ? ws.ws_row : 24;
}

static void
mr_headline (size_t i)
{
    const mr_message *m = &mr.m[i - 1];
    const char *end = mr_eol (m->text, m->text + m->len), *d = mr_date (m->text, end);
    char date[17], mark = ' ';
    size_t n = d ? strnlen (d, end - d) : 0;
    if (n && d[n - 1] == '\n')
        n--;
    snprintf (date, sizeof date, "%.*s", (int) (n > 16 ? 16 : n), d ? d : "");
    for (char *p = date; *p; p++)
        if (!isprint ((unsigned char) *p))
            *p = '?';
    if (!(m->flags & M_READ))
        mark = m->flags & M_NEW ? 'N' : 'U';
    if (m->flags & M_SAVED)
        mark = '*';
    if (m->flags & M_HOLD)
        mark = 'P';
    if (m->flags & M_MBOX)
        mark = 'M';
    char *who = mr_clip (mr_sender (m), 17), *subject = mr_field (m, "subject");
    int left = printf ("%c%c%3zu %s%*s  %-16s %4zu/%-5zu ", i == mr.dot ? '>' : ' ', mark, i,
                       who, 17 - mr_columns (who), "", date, m->lines, m->len);
    left = mr_width () - (left - (int) strlen (who) + mr_columns (who));
    puts (subject ? mr_clip (subject, left > 10 ? left : 10) : "");
}

static size_t
mr_window (void)
{
    const char *set = ms_value ("screen");
    int n = set ? atoi (set) : 0;
    if (n <= 0)
        n = mr_height () - 4;
    return n > 0 ? n : 1;
}

/* The headers around DOT. With MOVE the first of them becomes the current
   message. */
static int
mr_headers (int move)
{
    size_t size = mr_window (), at = mr.dot ? (mr.dot - 1) / size * size : 0;
    int any = 0;
    for (size_t i = at + 1; i <= mr.n && i <= at + size && !ms_intr; i++) {
        if (mr.m[i - 1].flags & M_DELETED)
            continue;
        if (move && !any)
            mr.dot = i;
        any = 1;
        mr_headline (i);
    }
    if (!any)
        puts ("No applicable messages");
    return !any;
}

static void
mr_announce (void)
{
    size_t new = 0, unread = 0, deleted = 0, saved = 0;
    for (size_t i = 0; i < mr.n; i++) {
        new += !!(mr.m[i].flags & M_NEW);
        unread += !(mr.m[i].flags & M_READ);
        deleted += !!(mr.m[i].flags & M_DELETED);
        saved += !!(mr.m[i].flags & M_SAVED);
    }
    printf ("\"%s\": %zu message%s", mr.shown, mr.n, mr.n == 1 ? "" : "s");
    if (new)
        printf (" %zu new", new);
    if (unread > new)
        printf (" %zu unread", unread);
    if (deleted)
        printf (" %zu deleted", deleted);
    if (saved)
        printf (" %zu saved", saved);
    if (mr.fixed)
        printf (" [Read only]");
    putchar ('\n');
}

/* ---- opening ---- */

static char *
mr_spool (const char *user, int own)
{
    const char *mail = own ? bos_exported ("MAIL") : NULL;
    return mail ? savestring (mail) : ms_join ("/var/mail/", user, "");
}

/* Open a mailbox. FOR_USER is its owner's name when it is a mailbox of the
   system. An error leaves the one that is open now. Returns 0, -1 after an
   error, or 1 when there is nothing to open. */
static int
mr_get (const char *path, const char *for_user, char **s, size_t *len)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    struct stat st;
    if (fd < 0 && for_user && errno == ENOENT)
        return 1;
    if (fd < 0 || fstat (fd, &st) < 0 || !S_ISREG (st.st_mode)) {
        if (fd >= 0 && S_ISDIR (st.st_mode))
            errno = EISDIR;
        else if (fd >= 0)
            errno = EINVAL;
        ms_warn (path);
        if (fd >= 0)
            close (fd);
        return -1;
    }
    if (for_user && !st.st_size) {
        close (fd);
        return 1;
    }
    mr_lock_t l;
    if (mr_lock (&l, fd, path, for_user != NULL, 0) < 0)
        return -1;
    *s = mr_contents (fd, len);
    int e = errno;
    mr_unlock (&l);
    if (!*s) {
        errno = e;
        ms_warn (path);
        return -1;
    }
    return 0;
}

static void
mr_use (char *path, const char *shown, int system, char *s, size_t len)
{
    if (mr.path)
        mr.before = mr.path;
    mr.path = path;
    mr.shown = savestring (shown);
    mr.system = system;
    mr.n = mr.dot = 0;
    mr.seen = 0;
    mr.fixed = access (path, W_OK) < 0 && errno != ENOENT;
    mr.orig = s;
    mr.orig_len = len;
    mr.junk = NULL;
    mr.junk_len = 0;
    mr_split (s, len, 1, 1);
    mr_first_flags (0);
    /* Begin at the first new message, or at the first that was not read. */
    for (size_t i = mr.n; i-- > 0;)
        if (mr.m[i].flags & M_NEW)
            mr.dot = i + 1;
    for (size_t i = mr.n; !mr.dot && i-- > 0;)
        if (!(mr.m[i].flags & M_READ)) {
            size_t k = 0;
            while (mr.m[k].flags & M_READ)
                k++;
            mr.dot = k + 1;
        }
    if (!mr.dot && mr.n)
        mr.dot = 1;
}

/* Take up what was added to the mailbox. Returns the number of messages. */
static size_t
mr_more (void)
{
    struct stat st;
    char *s;
    size_t len, was = mr.n;
    if (stat (mr.path, &st) < 0 || (size_t) st.st_size <= mr.orig_len)
        return 0;
    if (mr_get (mr.path, mr.system ? "" : NULL, &s, &len))
        return 0;
    if (len <= mr.orig_len || memcmp (s, mr.orig, mr.orig_len)) {
        free (s);
        return 0;
    }
    char *tail = xmalloc (len - mr.orig_len);
    memcpy (tail, s + mr.orig_len, len - mr.orig_len);
    /* Lines may end with CR LF in the file. */
    size_t at = mr.orig_len;
    int blank = !at;
    if (at && s[at - 1] == '\n') {
        at -= at > 1 && s[at - 2] == '\r' ? 2 : 1;
        blank = !at || s[at - 1] == '\n';
    }
    mr_split (tail, len - mr.orig_len, 0, blank);
    if (mr.n == was) {
        free (s);
        free (tail);
        return 0;
    }
    mr_first_flags (was);
    mr.orig = s;
    mr.orig_len = len;
    return mr.n - was;
}

/* ---- writing back ---- */

typedef struct { char *s; size_t n; FILE *f; } mr_text;

static void
mr_text_open (mr_text *t)
{
    t->f = open_memstream (&t->s, &t->n);
    if (!t->f) {
        ms_warn ("memory");
        _exit (1);
    }
}

/* Put TEXT in the place of the mailbox. NEWS is set when mail came in since
   it was read; this stays at the end. Without TEXT only look whether that
   could be done. */
static int
mr_write_back (const char *text, size_t n, int *news)
{
    mr_lock_t l;
    size_t have;
    int bad = -1, fd = open (mr.path, O_RDWR | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        ms_warn (mr.path);
        return -1;
    }
    if (mr_lock (&l, fd, mr.path, mr.system, 1) < 0)
        return -1;
    char *old = mr_contents (fd, &have);
    if (!old)
        ms_warn (mr.path);
    else if (have < mr.orig_len || memcmp (old, mr.orig, mr.orig_len)) {
        fflush (stdout);
        fprintf (stderr, "%s: %s: changed by another program, left as it is\n", ms_name, mr.path);
    } else if (!text)
        bad = 0;
    else {
        size_t tail = have - mr.orig_len;
        char *all = xmalloc (n + tail + 1);
        memcpy (all, text, n);
        memcpy (all + n, old + mr.orig_len, tail);
        *news = tail > 0;
        bad = mr_replace (fd, old, have, all, n + tail);
        if (bad)
            ms_warn (mr.path);
        free (all);
    }
    free (old);
    mr_unlock (&l);
    return bad;
}

/* Open FILE to add messages, with an empty line after what it ends with.
   EXISTED tells whether it was there. */
static FILE *
mr_append_to (const char *name, int entries, int mode, int *existed)
{
    int fd = open (name, O_RDWR | O_APPEND | O_CREAT | O_EXCL | O_CLOEXEC | O_NOCTTY, mode);
    *existed = fd < 0 && errno == EEXIST;
    if (*existed) {
        fd = open (name, O_RDWR | O_APPEND | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
        if (fd < 0 && (errno == EACCES || errno == ENXIO))
            fd = open (name, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
        if (fd < 0 && errno == ENOENT)  /* a link to a file that is not there */
            fd = open (name, O_RDWR | O_APPEND | O_CREAT | O_CLOEXEC | O_NOCTTY, mode), *existed = 0;
        if (fd >= 0)
            fcntl (fd, F_SETFL, fcntl (fd, F_GETFL) & ~O_NONBLOCK);
    }
    if (fd < 0)
        return NULL;
    struct flock whole = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    for (int tries = 0; tries < 100 && fcntl (fd, F_SETLK, &whole) < 0
                        && (errno == EACCES || errno == EAGAIN); tries++)
        usleep (100000);
    FILE *f = fdopen (fd, "a");
    struct stat st;
    char last[2] = "\n\n";
    if (f && entries && !fstat (fd, &st) && S_ISREG (st.st_mode) && st.st_size
        && pread (fd, last + (st.st_size == 1), st.st_size == 1 ? 1 : 2,
                  st.st_size == 1 ? 0 : st.st_size - 2) > 0) {
        if (last[1] != '\n')
            fputs ("\n\n", f);
        else if (last[0] != '\n' && st.st_size > 1)
            putc ('\n', f);
    }
    return f;
}

/* What was private in the mailbox stays private in mbox. */
static void
mr_private (int fd)
{
    struct stat st;
    if (!fstat (fd, &st) && S_ISREG (st.st_mode) && (st.st_mode & 0777) != 0600 && fchmod (fd, 0600) < 0)
        ms_warn ("mbox");
}

/* Add the messages with TAKE set to the mbox file, or put them before what
   it has. */
static int
mr_to_mbox (const char *name, const char *take)
{
    int existed, bad;
    struct stat st;
    int there = !stat (name, &st);
    if (there && !S_ISREG (st.st_mode) && !S_ISCHR (st.st_mode)) {
        errno = S_ISDIR (st.st_mode) ? EISDIR : EINVAL;  /* a FIFO keeps nothing */
        ms_warn (name);
        return -1;
    }
    if (ms_value ("append") || !there || S_ISCHR (st.st_mode)) {
        FILE *f = mr_append_to (name, 1, 0600, &existed);
        if (!f) {
            ms_warn (name);
            return -1;
        }
        mr_private (fileno (f));
        for (size_t i = 0; i < mr.n; i++)
            if (take[i])
                mr_put_entry (f, &mr.m[i]);
        bad = fflush (f) == EOF || ferror (f) || (fsync (fileno (f)) < 0 && errno != EINVAL);
        if (fclose (f) == EOF || bad) {
            ms_warn (name);
            return -1;
        }
        return 0;
    }
    int fd = open (name, O_RDWR | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
    mr_lock_t l;
    size_t have;
    if (fd < 0) {
        ms_warn (name);
        return -1;
    }
    if (mr_lock (&l, fd, name, 0, 1) < 0)
        return -1;
    mr_private (fd);
    char *old = mr_contents (fd, &have);
    mr_text t;
    mr_text_open (&t);
    for (size_t i = 0; i < mr.n; i++)
        if (take[i])
            mr_put_entry (t.f, &mr.m[i]);
    if (old)
        fwrite (old, 1, have, t.f);
    bad = fclose (t.f) == EOF || !old || mr_replace (fd, old, have, t.s, t.n) < 0;
    if (bad)
        ms_warn (name);
    mr_unlock (&l);
    return bad ? -1 : 0;
}

/* Write everything back at the end. -1 when that failed: nothing is lost
   then, and nothing was taken out of the mailbox. No signal ends or stops
   this half way, and no ^C from before counts. */
static int
mr_leave (void)
{
    if (!mr.n || mr.fixed)
        return 0;
    char *mbox = xmalloc (mr.n), *gone = xmalloc (mr.n);
    size_t saved = 0, held = 0;
    int changed = 0, news = 0, r = 0;
    sigset_t block, was;
    fflush (stdout);
    sigemptyset (&block);
    sigaddset (&block, SIGINT);
    sigaddset (&block, SIGQUIT);
    sigaddset (&block, SIGHUP);
    sigaddset (&block, SIGTERM);
    sigaddset (&block, SIGTSTP);
    sigprocmask (SIG_BLOCK, &block, &was);
    for (size_t i = 0; i < mr.n; i++) {
        mr_message *m = &mr.m[i];
        m->flags &= ~M_NEW;
        mbox[i] = gone[i] = 0;
        if (m->flags & M_DELETED)
            gone[i] = 1;
        else if (mr.system && !(m->flags & M_HOLD)) {
            if (m->flags & M_MBOX)
                mbox[i] = 1;
            else if ((m->flags & M_SAVED) && (m->flags & M_TOUCHED) && !ms_value ("keepsave"))
                gone[i] = 1;
            else if ((m->flags & M_TOUCHED) && !ms_value ("hold"))
                mbox[i] = 1;
        }
        saved += mbox[i];
        held += !gone[i] && !mbox[i];
        char *old = mr_field (m, "status");
        changed |= gone[i] || mbox[i] || (m->flags & M_CHANGED)
                   || strcmp (old ? old : "", mr_status (m));
        free (old);
    }
    char *name = saved ? ms_file_name ("&") : NULL;
    mr_text t = { NULL, 0, NULL };
    if (changed) {
        mr_text_open (&t);
        size_t want = mr.junk_len;
        fwrite (mr.junk, 1, mr.junk_len, t.f);
        for (size_t i = 0; i < mr.n; i++)
            if (!gone[i] && !mbox[i]) {
                mr_put (t.f, &mr.m[i], NULL, NULL, NULL, -1, 0);
                want += mr_put_length (&mr.m[i]);
                /* each has to begin where the ones before it end */
                fflush (t.f);
                if (t.n != want)
                    r = -1;
            }
        if (fclose (t.f) == EOF) {
            ms_warn ("memory");
            r = -1;
        } else if (r || t.n != want) {
            fprintf (stderr, "%s: %s: the new text is not complete, nothing was written\n", ms_name, mr.path);
            r = -1;
        }
        /* Before anything goes to mbox: can this mailbox be written, and is it
           still the one that was read? */
        if (!r)
            r = mr_write_back (NULL, 0, &news);
    }
    if (!r && saved && mr_to_mbox (name, mbox) < 0)
        r = -1;
    else if (!r && changed) {
        r = mr_write_back (t.s, t.n, &news);
        if (r && saved)
            fprintf (stderr, "%s: %s has a copy of the messages that were read\n", ms_name, name);
    }
    free (t.s);
    sigprocmask (SIG_SETMASK, &was, NULL);
    if (r)
        return -1;
    if (news)
        puts ("New mail has arrived.");
    if (saved)
        printf ("Saved %zu message%s in %s\n", saved, saved == 1 ? "" : "s", name);
    if (mr.system && held)
        printf ("Held %zu message%s in %s\n", held, held == 1 ? "" : "s", mr.shown);
    if (!mr.system && changed)
        printf ("\"%s\" %s\n", mr.shown, held ? "complete" : "truncated");
    return 0;
}

/* ---- lists of messages ---- */

typedef struct { size_t *v, n; } mr_list;

static int
mr_contains (const char *s, const char *part)
{
    return s && strcasestr (s, part) != NULL;
}

static int
mr_matches (const mr_message *m, const char *name)
{
    if (*name != '/')
        return mr_contains (mr_sender (m), name);
    const char *colon = strchr (++name, ':');
    if (!ms_value ("searchheaders") || !colon)
        return mr_contains (mr_field (m, "subject"), name);
    char *field = savestring (name);
    field[colon - name] = '\0';
    if (!strcmp (field, "to"))
        return mr_contains (mr_field (m, "to"), colon + 1)
               || mr_contains (mr_field (m, "cc"), colon + 1)
               || mr_contains (mr_field (m, "bcc"), colon + 1);
    return mr_contains (mr_field (m, *field ? field : "subject"), colon + 1);
}

/* The next message from AT on that is (not) deleted, or 0. */
static size_t
mr_from (size_t at, int step, int deleted)
{
    for (; at >= 1 && at <= mr.n; at += step)
        if (!(mr.m[at - 1].flags & M_DELETED) == !deleted)
            return at;
    return 0;
}

/* Read a list of messages into L. Without a list it is the current message,
   or the next one that fits. DELETED: for undelete. Returns -1 after an
   error, which was told. */
static int
mr_parse (const char *p, mr_list *l, int deleted)
{
    /* With no messages there is no list to parse, even for a range. */
    if (!mr.n) {
        puts ("No applicable messages");
        return -1;
    }
    char *mark = xmalloc (mr.n + 1);
    ms_names names = { NULL, 0 };
    char colons[64];
    size_t ncolons = 0, last = 0;
    int star = 0, numbers = 0, range = 0;
    memset (mark, 0, mr.n + 1);
    l->v = NULL;
    l->n = 0;
    for (;;) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        size_t one = 0;
        if (isdigit ((unsigned char) *p)) {
            for (; isdigit ((unsigned char) *p); p++)
                if (one < 100000000)
                    one = one * 10 + (*p - '0');
            if (one < 1 || one > mr.n) {
                printf ("%zu: Invalid message number\n", one);
                return -1;
            }
        } else if (*p == '$' || *p == '^') {
            one = *p == '^' ? mr_from (1, 1, deleted) : mr_from (mr.n, -1, deleted);
            p++;
            if (!one) {
                puts ("No applicable messages");
                return -1;
            }
        } else if (*p == '.') {
            one = mr.dot;
            p++;
            if (!one) {         /* an empty mailbox */
                puts ("No applicable messages");
                return -1;
            }
        } else if (*p == '+' || (*p == '-' && !range && !last)) {
            int up = *p++ == '+';
            one = mr_from (up ? mr.dot + 1 : mr.dot - 1, up ? 1 : -1, deleted);
            if (!one) {
                puts (up ? "Referencing beyond EOF" : "Referencing before 1");
                return -1;
            }
            mark[one] = numbers = 1;
            continue;
        } else if (*p == '-') {
            /* the second end of a range follows */
            range = 1;
            p++;
            continue;
        } else if (*p == '*') {
            if (numbers || last) {
                puts ("Can't mix \"*\" with anything");
                return -1;
            }
            star = 1;
            p++;
            continue;
        } else if (*p == '(' || *p == ')') {
            p++;
            continue;
        } else if (*p == ':') {
            char c = p[1];
            if (!c || !strchr ("dnoru", c)) {
                size_t n = strcspn (p, " \t");
                printf ("Unknown colon modifier \"%.*s\"\n", (int) n, p);
                return -1;
            }
            if (ncolons < sizeof colons)
                colons[ncolons++] = c;
            p += strcspn (p, " \t");
            continue;
        } else {
            char *s;
            if (*p == '"' || *p == '\'') {
                const char *end = strchr (p + 1, *p);
                if (!end) {
                    printf ("Missing %c\n", *p);
                    return -1;
                }
                s = savestring (p + 1);
                s[end - p - 1] = '\0';
                p = end + 1;
            } else {
                size_t n = strcspn (p, " \t");
                s = savestring (p);
                s[n] = '\0';
                p += n;
            }
            ms_add (&names, s);
            continue;
        }
        /* a number, or a sign for one */
        if (star) {
            puts ("No numbers mixed with *");
            return -1;
        }
        numbers = 1;
        if (!deleted && (mr.m[one - 1].flags & M_DELETED)) {
            printf ("%zu: Inappropriate message\n", one);
            return -1;
        }
        if (range) {
            for (size_t i = last; i <= one; i++)
                if (!(mr.m[i - 1].flags & M_DELETED) == !deleted)
                    mark[i] = 1;
            range = last = 0;
            continue;
        }
        const char *q = p;
        while (*q == ' ' || *q == '\t')
            q++;
        last = 0;
        if (*q == '-') {
            last = one;
            continue;
        }
        mark[one] = 1;
    }
    if (star || names.n || (ncolons && !numbers))
        for (size_t i = 1; i <= mr.n; i++) {
            mark[i] = !(mr.m[i - 1].flags & M_DELETED) == !deleted;
            if (!names.n || !mark[i])
                continue;
            mark[i] = 0;
            for (size_t k = 0; k < names.n && !mark[i]; k++) {
                const char *s = names.v[k];
                if (*s == '/') {
                    /* "/" alone looks for the last text again */
                    if (s[1])
                        mr.search = savestring (s);
                    else if (mr.search)
                        s = mr.search;
                }
                mark[i] = mr_matches (&mr.m[i - 1], s);
            }
        }
    size_t n = 0;
    for (size_t i = 1; i <= mr.n; i++)
        n += mark[i];
    if (names.n && !n) {
        printf ("No applicable messages from {");
        for (size_t k = 0; k < names.n; k++)
            printf ("%s%s", k ? ", " : "", names.v[k]);
        puts ("}");
        return -1;
    }
    if (ncolons) {
        n = 0;
        for (size_t i = 1; i <= mr.n; i++) {
            unsigned f = mr.m[i - 1].flags;
            for (size_t k = 0; k < ncolons; k++)
                mark[i] &= colons[k] == 'd' ? !!(f & M_DELETED)
                           : colons[k] == 'n' ? !!(f & M_NEW) : colons[k] == 'o' ? !(f & M_NEW)
                           : colons[k] == 'r' ? !!(f & M_READ) : !(f & M_READ);
            n += mark[i];
        }
        if (!n) {
            printf ("No messages satisfy");
            for (size_t k = 0; k < ncolons; k++)
                printf (" :%c", colons[k]);
            putchar ('\n');
            return -1;
        }
    }
    if (!n && star) {
        puts ("No applicable messages");
        return -1;
    }
    mr.nothing = !n && numbers;
    if (!n) {
        size_t i = mr_from (mr.dot, 1, deleted);
        if (!i && mr.dot)
            i = mr_from (mr.dot - 1, -1, deleted);
        if (!i) {
            puts ("No applicable messages");
            return -1;
        }
        mark[i] = n = 1;
    }
    l->v = xmalloc (n * sizeof *l->v);
    for (size_t i = 1; i <= mr.n; i++)
        if (mark[i])
            l->v[l->n++] = i;
    return 0;
}

/* ---- showing ---- */

/* Show messages, with a pager where that is wanted. ALL: with the ignored
   fields. */
static void
mr_show (const mr_list *l, int all, int pager)
{
    size_t lines = 0;
    const char *crt = ms_value ("crt");
    for (size_t i = 0; i < l->n; i++)
        lines += mr.m[l->v[i] - 1].lines;
    if (!ms.interactive || !isatty (1))
        pager = 0;
    else if (!pager && crt)
        pager = lines >= (size_t) (*crt && atoi (crt) > 0 ? atoi (crt) : mr_height ());
    FILE *f = pager ? ms_temp () : stdout;
    ms_intr = 0;
    for (size_t i = 0; i < l->n && !ms_intr; i++) {
        mr_message *m = &mr.m[l->v[i] - 1];
        mr.dot = l->v[i];
        m->flags |= M_READ | M_TOUCHED;
        fprintf (f, "Message %zu:\n", l->v[i]);
        mr_put (f, m, all ? NULL : &ms.ignore, all ? NULL : &ms.retain, NULL, -1, P_STOP);
        fflush (f);
    }
    if (!pager)
        return;
    const char *set = ms_value_env ("PAGER");
    lseek (fileno (f), 0, SEEK_SET);
    ms_shell (set && *set ? set : "more", fileno (f), -1);
    fclose (f);
    ms_intr = 0;
}

static void
mr_show_one (size_t i)
{
    mr_list l = { &i, 1 };
    mr_show (&l, 0, 0);
}

static void
mr_top (const mr_list *l)
{
    const char *set = ms_value ("toplines");
    long n = set ? atol (set) : 5;
    /* The lines as they are in the file, also the old Status. */
    for (size_t i = 0; i < l->n && !ms_intr; i++) {
        mr_message *m = &mr.m[l->v[i] - 1];
        const char *p = m->text, *end = p + m->len;
        mr.dot = l->v[i];
        printf ("Message %zu:\n", l->v[i]);
        for (long k = 0; p < end && (!k || k <= n); k++) {
            const char *next = mr_eol (p, end);
            fwrite (p, 1, next - p, stdout);
            p = next;
        }
    }
}

/* The next message, or the next one of a list. */
static int
mr_next (const char *args)
{
    if (!mr.n && !mr.seen)
        return 0;
    size_t at = 0;
    if (*args) {
        mr_list l;
        if (mr_parse (args, &l, 0) < 0)
            return 1;
        for (size_t i = 0; i < l.n && !at; i++)
            if (l.v[i] > mr.dot)
                at = l.v[i];
        if (!at)
            at = l.v[0];
    } else
        at = mr_from (mr.seen ? mr.dot + 1 : mr.dot, 1, 0);
    if (!at) {
        puts ("At EOF");
        return 1;
    }
    mr_show_one (at);
    return 0;
}

static int
mr_back (const char *args)
{
    long n = *args ? atol (args) : 1;
    size_t at = mr.dot, to = 0;
    for (; n > 0 && at > 1; n--) {
        at = mr_from (at - 1, -1, 0);
        if (!at)
            break;
        to = at;
    }
    if (!to) {
        puts ("Referencing before 1");
        return 1;
    }
    mr_show_one (to);
    return 0;
}

/* ---- changing ---- */

static int
mr_delete (const mr_list *l, int show)
{
    for (size_t i = 0; i < l->n; i++) {
        mr_message *m = &mr.m[l->v[i] - 1];
        m->flags = (m->flags | M_DELETED | M_READ | M_TOUCHED) & ~(M_HOLD | M_SAVED | M_MBOX);
    }
    size_t last = l->v[l->n - 1], at = mr_from (last, 1, 0);
    int forward = at != 0;
    if (!at)
        at = mr_from (last, -1, 0);
    mr.dot = at ? at : 1;
    if (!show)
        return 0;
    if (!at)
        puts ("No more messages");
    else if (!forward)
        puts ("At EOF");
    else
        mr_show_one (at);
    return 0;
}

static void
mr_flag (const mr_list *l, unsigned set, unsigned clear)
{
    for (size_t i = 0; i < l->n; i++) {
        mr_message *m = &mr.m[l->v[i] - 1];
        m->flags = (m->flags & ~clear) | set;
        mr.dot = l->v[i];
    }
}

/* save, copy and write: the last word is the file. */
static int
mr_save (char *args, int body, unsigned mark)
{
    size_t n = strlen (args);
    while (n && (args[n - 1] == ' ' || args[n - 1] == '\t'))
        args[--n] = '\0';
    if (!n) {
        puts ("No file specified.");
        return 1;
    }
    size_t at = n;
    while (at && args[at - 1] != ' ' && args[at - 1] != '\t')
        at--;
    char *word = args + at, *list = savestring (args);
    list[at] = '\0';
    mr_list l = { 0 };
    if ((mr.n || !at) && mr_parse (list, &l, 0) < 0)
        return 1;
    if (strpbrk (word, "\"'`")) {
        printf ("\"%s\": Syntax error.\n", word);
        return 1;
    }
    if (mr.nothing)             /* "3-2" is no message, not the current one */
        l.n = 0;
    char *name = ms_file_name (word);
    if (!*name)
        return 1;
    int existed;
    printf ("\"%s\" ", name);
    fflush (stdout);
    FILE *f = mr_append_to (name, !body, 0666, &existed);
    if (!f) {
        ms_warn ("fopen");
        return 1;
    }
    ms_intr = 0;
    for (size_t i = 0; i < l.n; i++) {
        mr_message *m = &mr.m[l.v[i] - 1];
        m->flags |= M_READ | M_TOUCHED;
        if (body)
            mr_put (f, m, NULL, NULL, NULL, -1, P_BODY | P_QUOTE);
        else
            mr_put (f, m, &ms.saveignore, &ms.saveretain, NULL, -1, P_QUOTE);
    }
    /* A message counts as saved only when all of it is in the file. */
    int bad = fflush (f) == EOF || ferror (f);
    if (fclose (f) == EOF || bad) {
        ms_warn (name);
        return 1;
    }
    for (size_t i = 0; i < l.n; i++)
        mr.m[l.v[i] - 1].flags |= mark;
    puts (existed ? "[Appended]" : "[New file]");
    return 0;
}

/* pipe: numbers and ranges first, then the command. */
static int
mr_pipe (char *args)
{
    char *p = args, *command = args;
    for (;;) {
        size_t n = strcspn (p, " \t");
        if (!n || strspn (p, "0123456789-$^") < n || !strpbrk (p, "0123456789$^")
            || strcspn (p, "0123456789$^") >= n)
            break;
        p += n;
        p += strspn (p, " \t");
        command = p;
    }
    char *list = savestring (args);
    list[command - args] = '\0';
    mr_list l;
    if (mr_parse (list, &l, 0) < 0)
        return 1;
    if (!*command) {
        puts ("No command specified.");
        return 1;
    }
    FILE *f = ms_temp ();
    for (size_t i = 0; i < l.n; i++) {
        mr_message *m = &mr.m[l.v[i] - 1];
        m->flags |= M_READ | M_TOUCHED;
        mr.dot = l.v[i];
        mr_put (f, m, NULL, NULL, NULL, -1, 0);
    }
    fflush (f);
    lseek (fileno (f), 0, SEEK_SET);
    ms_shell (command, fileno (f), -1);
    fclose (f);
    ms_intr = 0;
    return 0;
}

static void
mr_edit (const mr_list *l, int visual)
{
    for (size_t i = 0; i < l->n; i++) {
        mr_message *m = &mr.m[l->v[i] - 1];
        mr_text was, now;
        FILE *letter = ms.body;
        mr.dot = l->v[i];
        m->flags |= M_READ | M_TOUCHED;
        ms.body = ms_temp ();
        mr_put (ms.body, m, NULL, NULL, NULL, -1, 0);
        mr_text_open (&was);
        ms_copy (ms.body, was.f);
        fclose (was.f);
        ms_edit_with (visual);
        mr_text_open (&now);
        ms_copy (ms.body, now.f);
        fclose (now.f);
        fclose (ms.body);
        ms.body = letter;
        ms_intr = 0;
        if (now.n == was.n && !memcmp (now.s, was.s, now.n))
            continue;
        /* It has to be one message still, or the mailbox would fall apart. */
        const char *end = now.s + now.n;
        int parts = 0, blank = 1;
        for (const char *p = now.s, *next; p < end; p = next) {
            next = mr_eol (p, end);
            parts += blank && mr_date (p, next);
            blank = *p == '\n';
        }
        if (parts != 1 || !mr_date (now.s, mr_eol (now.s, end))) {
            printf ("%zu: not one message any more, the old text stays\n", l->v[i]);
            continue;
        }
        if (now.n < 2 || now.s[now.n - 1] != '\n' || now.s[now.n - 2] != '\n') {
            now.s = xrealloc (now.s, now.n + 2);
            if (now.s[now.n - 1] != '\n')
                now.s[now.n++] = '\n';
            now.s[now.n++] = '\n';
        }
        m->text = now.s;
        m->len = now.n;
        m->flags |= M_CHANGED;
        m->lines = 0;
        for (size_t k = 0; k < now.n; k++)
            m->lines += now.s[k] == '\n';
    }
}

/* ---- letters ---- */

static int
mr_is_me (const char *address)
{
    char host[256] = "";
    gethostname (host, sizeof host - 1);
    if (!strcasecmp (address, ms.user)
        || !strcasecmp (address, ms_join (ms.user, "@", host)))
        return 1;
    for (size_t i = 0; i < ms.alternates.n; i++)
        if (!strcasecmp (address, ms.alternates.v[i]))
            return 1;
    return 0;
}

static void
mr_addresses (ms_names *to, const char *field, int me)
{
    ms_names l = { NULL, 0 };
    if (!field)
        return;
    ms_split (&l, field);
    for (size_t i = 0; i < l.n; i++) {
        char *a = ms_address (l.v[i]);
        if (*a && (me || !mr_is_me (a))) {
            ms_add (to, a);
            ms_add (&ms.foreign, a);
        }
    }
}

static int
mr_reply (const char *args, int all)
{
    mr_list l;
    if (mr_parse (args, &l, 0) < 0)
        return 1;
    if (l.n > 1) {
        puts ("Sorry, can't reply to multiple messages at once");
        return 1;
    }
    mr_message *m = &mr.m[l.v[0] - 1];
    mr.dot = l.v[0];
    m->flags |= M_READ | M_TOUCHED;
    ms_new_letter ();
    int me = ms_value ("metoo") != NULL;
    char *to = mr_field (m, "reply-to"), *subject = mr_field (m, "subject"), *id;
    if (to && *to)
        mr_addresses (&ms.to, to, 1);
    else {
        if (all) {
            mr_addresses (&ms.to, mr_field (m, "to"), me);
            mr_addresses (&ms.cc, mr_field (m, "cc"), me);
        }
        char *sender = mr_sender (m);
        ms_add (&ms.to, sender);
        ms_add (&ms.foreign, sender);
    }
    if (subject && *subject)
        ms.subject = strncasecmp (subject, "re:", 3) ? ms_join ("Re: ", subject, "") : subject;
    if ((id = mr_field_text (m, "message-id", 1)) && *id)
        ms.answers = id;
    ms_recipients ();
    /* They come from a letter: nothing in them may steer the terminal. */
    mr_text shown;
    mr_text_open (&shown);
    ms_headers (shown.f, " ", 0);
    fclose (shown.f);
    for (char *p = shown.s, *nl; *p; p = nl + 1) {
        if ((nl = strchr (p, '\n')))
            *nl = '\0';
        puts (mr_clip (p, INT_MAX));
        if (!nl)
            break;
    }
    free (shown.s);
    ms_letter ();
    return 0;
}

/* ~f, ~m: put messages into the letter. */
static void
mr_insert (const char *args, int c)
{
    mr_list l;
    if (mr_parse (args, &l, 0) < 0)
        return;
    const char *set = ms_value ("indentprefix");
    int all = c == 'F' || c == 'M';
    printf ("Interpolating:");
    for (size_t i = 0; i < l.n; i++) {
        mr_message *m = &mr.m[l.v[i] - 1];
        m->flags |= M_READ | M_TOUCHED;
        printf (" %zu", l.v[i]);
        mr_put (ms.body, m, all ? NULL : &ms.ignore, all ? NULL : &ms.retain,
                c == 'm' || c == 'M' ? set ? set : "\t" : NULL, -1, 0);
    }
    putchar ('\n');
}

/* ---- folders ---- */

static int
mr_folder (const char *arg)
{
    const char *user = NULL;
    char *path, *s;
    size_t len;
    if (*arg == '%') {
        user = arg[1] ? arg + 1 : ms.user;
        path = mr_spool (user, !arg[1] && !ms.other);
    } else
        path = ms_file_name (arg);
    if (!*path)
        return 1;
    int r = mr_get (path, user, &s, &len);
    if (r > 0)
        fprintf (stderr, "No mail for %s\n", user);
    if (r)
        return 1;
    if (mr_leave () < 0)
        return 1;
    /* What was written just now may be the file that comes next. */
    free (s);
    if (mr_get (path, user, &s, &len)) {
        /* It was this very mailbox, and nothing is left in it. */
        s = savestring ("");
        len = 0;
    }
    /* A name from the current folder of the shell stays valid after cd. */
    char *whole = realpath (path, NULL);
    mr_use (whole ? whole : path, *arg == '+' ? arg : path, user != NULL, s, len);
    mr_announce ();
    if (mr.n && !ms_value ("noheader"))
        mr_headers (0);
    return 0;
}

static void
mr_folders (void)
{
    const char *folder = ms_value ("folder"), *lister = ms_value_env ("LISTER");
    if (!folder || !*folder)
        return;
    char *dir = *folder == '/' ? savestring (folder) : ms_join (ms.home, "/", folder);
    int here = open (".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (chdir (dir) < 0) {
        ms_warn (dir);
        if (here >= 0)
            close (here);
        return;
    }
    ms_shell (lister && *lister ? lister : "ls", -1, -1);
    if (here >= 0) {
        if (fchdir (here) < 0)
            ms_warn (".");
        close (here);
    }
}

/* % is the mailbox of the system, %USER that of somebody else, # the file
   before this one. */
static const char *
mr_file_sign (const char *in)
{
    if (*in == '%')
        return mr_spool (in[1] ? in + 1 : ms.user, !in[1] && !ms.other);
    if (mr.before)
        return mr.before;
    puts ("No previous file");
    return "";
}

/* ---- the commands ---- */

static const char mr_help[] =
    "LIST stands for messages: 3, 2-5, * (all), $ (last), ^ (first), + and -,\n"
    ":n (new), :o (old), :r (read), :u (unread), :d (deleted), /TEXT (in the\n"
    "subject) or a part of the sender's address. Without LIST it is the current\n"
    "message.\n"
    "\n"
    "Return, n [LIST]     show the next message\n"
    "- [N]                show the message before\n"
    "p, t [LIST]          show messages (P, T: with all header fields)\n"
    "mo [LIST]            show messages with the pager\n"
    "top, size [LIST]     the first lines, or the lines and bytes\n"
    "f [LIST]             the header lines of these messages\n"
    "h, z, z-             the list of headers, the next part, the part before\n"
    "=                    the number of the current message\n"
    "d, u [LIST]          delete, and take that back\n"
    "dp, dt               delete and show the next message\n"
    "s, c, w [LIST] FILE  save, copy, write the text only\n"
    "ho, mb, tou [LIST]   keep in the mailbox, or move to mbox at the end\n"
    "U, unr [LIST]        mark as not read\n"
    "r, R [LIST]          reply to all, or to the sender only\n"
    "m ADDRESS...         write a letter\n"
    "e, v [LIST]          edit messages with EDITOR or VISUAL\n"
    "| , pi [LIST] CMD    send messages to a shell command\n"
    "!CMD, sh             run a shell command, or a shell\n"
    "fi [FILE]            another mailbox: % (own), %USER, # (the last), &\n"
    "                     (mbox), +NAME (in the folder)\n"
    "folders, inc         list the folder, take in new mail\n"
    "cd, echo, source, set, unset, alias, ignore, retain, alternates, version\n"
    "l                    the names of all commands\n"
    "q                    end: messages that were read go to mbox\n"
    "x                    end and change nothing\n";

/* Run a command for messages. Returns as ms_command does, and 3 for quit. */
static int
mr_command (int id, char *args)
{
    mr_list l;
    while (*args == ' ' || *args == '\t')
        args++;
    int seen = mr.seen;
    if (id != R_NEXT)
        mr.seen = 1;
    const char *no = id == R_DELETE ? "delete" : id == R_DELETE_SHOW ? "dp" : id == R_HOLD ? "hold"
                     : id == R_MBOX ? "mbox" : id == R_TOUCH ? "touch" : NULL;
    if (mr.fixed && no) {
        printf ("May not execute \"%s\" -- message file is read only\n", no);
        return 1;
    }
    switch (id) {
    case R_NEXT:
        seen = mr_next (args);
        mr.seen = 1;
        return seen;
    case R_BACK:
        return mr_back (args);
    case R_DOT:
        printf ("%zu\n", mr.n ? mr.dot : (size_t) 1);
        return 0;
    case R_SAVE:
        return mr_save (args, 0, M_SAVED);
    case R_COPY:
        return mr_save (args, 0, 0);
    case R_WRITE:
        return mr_save (args, 1, M_SAVED);
    case R_PIPE:
        return mr_pipe (args);
    case R_REPLY:
        return mr_reply (args, !ms_value ("Replyall"));
    case R_SENDER:
        return mr_reply (args, ms_value ("Replyall") != NULL);
    case R_QUIT:
        return 3;
    case R_WRITE_LETTER:
        ms_new_letter ();
        ms_split (&ms.to, args);
        ms_letter ();
        return 0;
    case R_FOLDER:
        if (*args)
            return mr_folder (ms_words (args).v[0]);
        mr_announce ();
        /* What was announced is no longer new. */
        for (size_t i = 0; i < mr.n; i++)
            mr.m[i].flags &= ~M_NEW;
        return 0;
    case R_FOLDERS:
        mr_folders ();
        return 0;
    case R_INC: {
        size_t had = mr.n;
        if (!mr_more ()) {
            puts ("No new mail.");
            return 0;
        }
        mr.dot = had + 1;
        mr_announce ();
        return 0;
    }
    case R_SHELL: {
        const char *sh = ms_value_env ("SHELL");
        ms_shell (sh && *sh ? sh : "/bin/sh", -1, -1);
        ms_intr = 0;
        putchar ('\n');
        return 0;
    }
    case R_ALTERNATES: {
        ms_names a = ms_words (args);
        for (size_t i = 0; i < a.n; i++)
            ms_add (&ms.alternates, a.v[i]);
        for (size_t i = 0; !a.n && i < ms.alternates.n; i++)
            printf ("%s ", ms.alternates.v[i]);
        if (!a.n && ms.alternates.n)
            putchar ('\n');
        return 0;
    }
    case R_WINDOW: {
        size_t size = mr_window (), at = mr.dot ? (mr.dot - 1) / size : 0;
        if (*args && strcmp (args, "+") && strcmp (args, "-")) {
            printf ("Unrecognized scrolling command \"%s\"\n", args);
            return 1;
        }
        if (*args == '-' ? !at : (at + 1) * size >= mr.n) {
            puts (*args == '-' ? "On first screenful of messages"
                               : "On last screenful of messages");
            return 0;
        }
        mr.dot = (*args == '-' ? at - 1 : at + 1) * size + 1;
        return mr_headers (1);
    }
    }
    if (mr_parse (args, &l, id == R_UNDELETE) < 0)
        return 1;
    switch (id) {
    case R_HEADERS:
        if (*args)
            mr.dot = l.v[0];
        return mr_headers (*args != '\0');
    case R_FROM:
        for (size_t i = 0; i < l.n && !ms_intr; i++)
            mr_headline (l.v[i]);
        mr.dot = l.v[l.n - 1];
        break;
    case R_PRINT:
        mr_show (&l, 0, 0);
        break;
    case R_PRINT_ALL:
        mr_show (&l, 1, 0);
        break;
    case R_MORE:
        mr_show (&l, 0, 1);
        break;
    case R_MORE_ALL:
        mr_show (&l, 1, 1);
        break;
    case R_TOP:
        mr_top (&l);
        break;
    case R_SIZE:
        for (size_t i = 0; i < l.n; i++)
            printf ("%zu: %zu/%zu\n", l.v[i], mr.m[l.v[i] - 1].lines, mr.m[l.v[i] - 1].len);
        break;
    case R_DELETE:
        return mr_delete (&l, ms_value ("autoprint") != NULL);
    case R_DELETE_SHOW:
        return mr_delete (&l, 1);
    case R_UNDELETE:
        mr_flag (&l, 0, M_DELETED);
        break;
    case R_HOLD:
        if (!mr.system) {
            puts ("Cannot \"preserve\" in edit mode");
            return 1;
        }
        mr_flag (&l, M_HOLD, M_MBOX);
        break;
    case R_MBOX:
        mr_flag (&l, M_MBOX | M_TOUCHED, M_HOLD);
        break;
    case R_TOUCH:
        mr_flag (&l, M_TOUCHED, 0);
        break;
    case R_UNREAD:
        mr_flag (&l, 0, M_READ | M_TOUCHED | M_SAVED);
        break;
    case R_EDIT:
    case R_VISUAL:
        mr_edit (&l, id == R_VISUAL);
        break;
    }
    return 0;
}

/* Open the first mailbox and follow the commands. Does not return. */
static void
mr_main (const char *file, const char *user)
{
    char *path = file ? ms_file_name (file) : mr_spool (ms.user, !user), *s;
    size_t len;
    int r = mr_get (path, file ? NULL : ms.user, &s, &len), eofs = 0;
    if (r > 0)
        fprintf (stderr, "No mail for %s\n", ms.user);
    if (r)
        _exit (1);
    char *whole = realpath (path, NULL);
    mr_use (whole ? whole : path, path, !file, s, len);
    if (!ms_value ("quiet"))
        puts ("Mail version " MS_VERSION ".  Type ? for help.");
    mr_announce ();
    if (mr.n && !ms_value ("noheader"))
        mr_headers (0);
    for (;;) {
        char *line;
        ms.reading = 0;
        if (ms_value ("autoinc") && mr_more ())
            puts ("New mail has arrived.");
        if (ms.interactive)
            fputs ("& ", stdout);
        fflush (stdout);
        r = ms_line (&line);
        if (r < 0 && ms_hup)
            _exit (1);
        if (r < 0) {
            ms_intr = 0;
            puts ("Interrupt");
            continue;
        }
        if (!r && ms.tty && ms_value ("ignoreeof") && ++eofs < 25) {
            puts ("Use \"quit\" to quit.");
            continue;
        }
        /* LINE is used again when a letter is read. */
        int end = !r;
        r = r ? ms_command (savestring (line)) : 3;
        ms_intr = 0;
        if (r == 2 || (r == 3 && mr_leave () == 0)) {
            r = fflush (stdout) == EOF;
            _exit (r);
        }
        /* Without somebody who could do something about it, that is the end. */
        if (r == 3 && (!ms.tty || end))
            _exit (1);
    }
}

#endif
