/* SPDX-License-Identifier: MIT AND BSD-2-Clause */
/* dos2unix, unix2dos, mac2unix, unix2mac: change the line ends of text files.
   File-mode transitions and selection of the information columns adapted
   from common.c in dos2unix 7.5.2.

 *   Copyright (C) 2009-2024 Erwin Waterlander
 *   All rights reserved.
 *
 *   Redistribution and use in source and binary forms, with or without
 *   modification, are permitted provided that the following conditions
 *   are met:
 *   1. Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *   2. Redistributions in binary form must reproduce the above copyright
 *      notice in the documentation and/or other materials provided with
 *      the distribution.
 *
 *   THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY
 *   EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 *   IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 *   PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE
 *   FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 *   CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 *   OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 *   BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 *   WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
 *   OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
 *   IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
#include <config.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wchar.h>
#include "loadables.h"
#include "temp-files.h"

enum d2_encoding { D2_BYTES, D2_UTF8, D2_LE, D2_BE };
enum d2_text { D2_ASCII, D2_SEVEN, D2_ISO };
enum d2_link { D2_SKIP, D2_FOLLOW, D2_REPLACE };

/* What the options ask for. */
struct d2_plan {
    const char *name;
    int to_unix, mac;           /* the direction, and CR in the place of CR LF */
    enum d2_text text;
    enum d2_link link;
    int page, force, quiet, verbose, extra, end_line, keep_date, chown_free;
    int bom_add, bom_keep, wide_keep, to_stdout, pairs, info;
    enum d2_encoding assume;
    int show[6], zero, header, headed, base_only, only_changed;     /* -i */
    int status;
};

/* The flags of -i that are columns, in their order. */
static const char d2_columns[] = "dumbte";

/* A file that is read, with one unit looked at before it is taken. */
struct d2_source {
    int fd, error, ended;
    size_t at, have;
    enum d2_encoding form, bom;
    unsigned char buf[65536];
};

struct d2_target {
    FILE *to;
    int utf8, error;            /* 1: cannot be written, 2: no such character */
    enum d2_encoding form;
    unsigned lead;              /* the first half of a pair */
    const char *why;
};

static void __attribute__ ((format (printf, 2, 3)))
d2_say (const struct d2_plan *p, const char *text, ...)
{
    va_list args;
    if (p->quiet) return;
    fprintf (stderr, "%s: ", p->name);
    va_start (args, text);
    vfprintf (stderr, text, args);
    va_end (args);
    fputc ('\n', stderr);
}

/* Have NEED bytes in the buffer; 0 at the end of the file. */
static int
d2_fill (struct d2_source *s, size_t need)
{
    while (s->have - s->at < need && !s->ended) {
        memmove (s->buf, s->buf + s->at, s->have - s->at);
        s->have -= s->at;
        s->at = 0;
        ssize_t n = read (s->fd, s->buf + s->have, sizeof s->buf - s->have);
        if (n < 0 && errno == EINTR && !interrupt_state) continue;
        if (n < 0) s->error = errno;
        if (n <= 0) s->ended = 1;
        else s->have += (size_t) n;
    }
    return s->have - s->at >= need;
}

/* The next unit, a byte or 16 bits, without taking it. */
static int
d2_peek (struct d2_source *s)
{
    size_t width = s->form >= D2_LE ? 2 : 1;
    if (!d2_fill (s, width)) return -1;
    const unsigned char *b = s->buf + s->at;
    return s->form == D2_LE ? b[0] | b[1] << 8 : s->form == D2_BE ? b[0] << 8 | b[1] : b[0];
}

static int
d2_next (struct d2_source *s)
{
    int c = d2_peek (s);
    if (c >= 0) s->at += s->form >= D2_LE ? 2 : 1;
    return c;
}

/* Begin to read: a mark at the start tells the encoding. */
static void
d2_begin (struct d2_source *s, int fd, enum d2_encoding assume)
{
    s->fd = fd;
    s->error = s->ended = 0;
    s->at = s->have = 0;
    s->form = assume;
    s->bom = D2_BYTES;
    if (d2_fill (s, 2)) {
        if (s->buf[0] == 0xff && s->buf[1] == 0xfe) s->bom = D2_LE;
        else if (s->buf[0] == 0xfe && s->buf[1] == 0xff) s->bom = D2_BE;
        else if (d2_fill (s, 3) && !memcmp (s->buf, "\xef\xbb\xbf", 3)) s->bom = D2_UTF8;
    }
    if (s->bom) {
        s->at = s->bom == D2_UTF8 ? 3 : 2;
        s->form = s->bom;
    }
}

static void
d2_byte (struct d2_target *t, int c)
{
    if (putc (c, t->to) == EOF && !t->error) t->error = 1;
}

static void
d2_put (struct d2_target *t, unsigned c)
{
    char out[MB_LEN_MAX];
    mbstate_t state;
    if (t->error) return;
    if (t->form == D2_LE) { d2_byte (t, c & 255); d2_byte (t, c >> 8); return; }
    if (t->form == D2_BE) { d2_byte (t, c >> 8); d2_byte (t, c & 255); return; }
    if (t->form == D2_BYTES) { d2_byte (t, c); return; }
    if (t->lead) {
        if (c < 0xdc00 || c > 0xdfff) {
            t->error = 2;
            t->why = "error: Invalid surrogate pair. Missing low surrogate.";
            return;
        }
        c = 0x10000 + ((t->lead - 0xd800) << 10) + (c - 0xdc00);
        t->lead = 0;
    } else if (c >= 0xd800 && c <= 0xdbff) {
        t->lead = c;
        return;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
        t->error = 2;
        t->why = "error: Invalid surrogate pair. Missing high surrogate.";
        return;
    }
    if (c < 0x80) { d2_byte (t, c); return; }
    memset (&state, 0, sizeof state);
    size_t n = t->utf8 ? wcrtomb (out, (wchar_t) c, &state) : (size_t) -1;
    if (n == (size_t) -1) {
        t->error = 2;
        t->why = "Invalid or incomplete multibyte or wide character";
        return;
    }
    for (size_t i = 0; i < n; i++) d2_byte (t, (unsigned char) out[i]);
}

/* The upper halves of the code pages in ISO 8859-1; "." has no equal. Those of
   DOS differ in their first 48 characters only. */
#define D2_DOTS "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
static const char d2_dos_end[] = D2_DOTS D2_DOTS D2_DOTS
    "\0\xdf\0\0\0\0\xb5\0\0\0\0\0\0\0\0\0" "\0\xb1\0\0\0\0\xf7\0\xb0\0\xb7\0\0\xb2\0\xa0";
static const struct { int page; const char *start, *end; } d2_pages[] = {
    { 437, "\xc7\xfc\xe9\xe2\xe4\xe0\xe5\xe7\xea\xeb\xe8\xef\xee\xec\xc4\xc5"
           "\xc9\xe6\xc6\xf4\xf6\xf2\xfb\xf9\xff\xd6\xdc\xa2\xa3\xa5\0\0"
           "\xe1\xed\xf3\xfa\xf1\xd1\xaa\xba\xbf\0\xac\xbd\xbc\xa1\xab\xbb", d2_dos_end },
    { 850, "\xc7\xfc\xe9\xe2\xe4\xe0\xe5\xe7\xea\xeb\xe8\xef\xee\xec\xc4\xc5"
           "\xc9\xe6\xc6\xf4\xf6\xf2\xfb\xf9\xff\xd6\xdc\xf8\xa3\xd8\xd7\0"
           "\xe1\xed\xf3\xfa\xf1\xd1\xaa\xba\xbf\xae\xac\xbd\xbc\xa1\xab\xbb",
           "\0\0\0\0\0\xc1\xc2\xc0\xa9\0\0\0\0\xa2\xa5\0" "\0\0\0\0\0\0\xe3\xc3\0\0\0\0\0\0\0\xa4"
           "\xf0\xd0\xca\xcb\xc8\0\xcd\xce\xcf\0\0\0\0\xa6\xcc\0"
           "\xd3\xdf\xd4\xd2\xf5\xd5\xb5\xfe\xde\xda\xdb\xd9\xfd\xdd\xaf\xb4"
           "\xad\xb1\0\xbe\xb6\xa7\xf7\xb8\xb0\xa8\xb7\xb9\xb3\xb2\0\xa0" },
    { 860, "\xc7\xfc\xe9\xe2\xe3\xe0\xc1\xe7\xea\xca\xe8\xcd\xd4\xec\xc3\xc2"
           "\xc9\xc0\xc8\xf4\xf5\xf2\xda\xf9\xcc\xd5\xdc\xa2\xa3\xd9\0\xd3"
           "\xe1\xed\xf3\xfa\xf1\xd1\xaa\xba\xbf\xd2\xac\xbd\xbc\xa1\xab\xbb", d2_dos_end },
    { 863, "\xc7\xfc\xe9\xe2\xc2\xe0\xb6\xe7\xea\xeb\xe8\xef\xee\0\xc0\xa7"
           "\xc9\xc8\xca\xf4\xcb\xcf\xfb\xf9\xa4\xd4\xdc\xa2\xa3\xd9\xdb\0"
           "\xa6\xb4\xf3\xfa\xa8\xb8\xb3\xaf\xce\0\xac\xbd\xbc\xbe\xab\xbb", d2_dos_end },
    { 865, "\xc7\xfc\xe9\xe2\xe4\xe0\xe5\xe7\xea\xeb\xe8\xef\xee\xec\xc4\xc5"
           "\xc9\xe6\xc6\xf4\xf6\xf2\xfb\xf9\xff\xd6\xdc\xf8\xa3\xd8\0\0"
           "\xe1\xed\xf3\xfa\xf1\xd1\xaa\xba\xbf\0\xac\xbd\xbc\xa1\xab\xa4", d2_dos_end },
};
/* To code page 863 dos2unix also writes the places that these characters of
   Latin-1 have in code page 437. */
static const char d2_863_more[] = "\xa1\xa5\xaa\xba\xbf\xc4\xc5\xc6\xd1\xd6\xe1\xe4\xe5\xe6\xec\xed\xf1\xf2\xf6\xff";

static int
d2_page_known (int page)
{
    return page == 437 || page == 850 || page == 860 || page == 863 || page == 865 || page == 1252;
}

/* The table of the characters from 128 on, to Latin-1 or from it. */
static void
d2_table (int page, int to_latin, unsigned char *table)
{
    unsigned char up[128];
    for (int i = 0; i < 128; i++) up[i] = i < 32 ? 0 : i + 128;
    for (size_t k = 0; k < sizeof d2_pages / sizeof *d2_pages; k++)
        if (d2_pages[k].page == page) {
            memcpy (up, d2_pages[k].start, 48);
            memcpy (up + 48, d2_pages[k].end, 80);
        }
    memset (table, '.', 128);
    for (int i = 0; i < 128; i++)
        if (up[i] && to_latin) table[i] = up[i];
        else if (up[i]) table[up[i] - 128] = i + 128;
    if (page == 863 && !to_latin) {
        unsigned char usual[128];
        d2_table (437, 0, usual);
        for (const char *c = d2_863_more; *c; c++) {
            int i = (unsigned char) *c - 128;
            if (table[i] == '.') table[i] = usual[i];
        }
    }
}

static int
d2_is_binary (int c)
{
    return c >= 0 && c < 32 && c != '\n' && c != '\r' && c != '\t' && c != '\f';
}

/* Change one text. 0, or -1 when NAME was skipped for a binary symbol, or 1. */
static int
d2_convert (const struct d2_plan *p, struct d2_source *s, struct d2_target *t, const char *name)
{
    static const char *const marks[] = { "", "UTF-8", "UTF-16LE", "UTF-16BE" };
    unsigned line = 1, ends = 0, changed = 0;
    int wide = s->form >= D2_LE, c, last = -1, after_cr = 0;     /* 2: after two CR that belong together */
    int to_mac = p->mac && !p->to_unix;
    unsigned char table[128];

    t->error = 0;
    t->lead = 0;
    t->utf8 = MB_CUR_MAX > 1;
    t->form = !wide ? D2_BYTES : p->wide_keep ? s->form : D2_UTF8;
    if (p->verbose && s->bom) d2_say (p, "Input file %s has %s BOM.", name, marks[s->bom]);
    if (p->bom_add || ((s->bom || wide) && p->bom_keep)) {
        if (t->form >= D2_LE) d2_put (t, 0xfeff);
        else if (!wide || t->utf8) for (const char *b = "\xef\xbb\xbf"; *b; b++) d2_byte (t, (unsigned char) *b);
        if (p->verbose && (t->form >= D2_LE || !wide || t->utf8))
            d2_say (p, "Writing %s BOM.", marks[t->form >= D2_LE ? t->form : D2_UTF8]);
    }
    if (p->text == D2_ISO && !wide) {
        d2_say (p, "using code page %d.", p->page ? p->page : 437);
        d2_table (p->page ? p->page : 437, p->to_unix, table);
    }
    while (!t->error && !interrupt_state && (c = d2_next (s)) >= 0) {
        /* Copy a run of printable bytes directly. Stop at every control
           character so the binary and line-ending rules still see it. */
        if (!wide && c >= 32 && (p->text == D2_ASCII || s->bom)) {
            size_t start = s->at - 1;
            while (s->at < s->have && s->buf[s->at] >= 32) s->at++;
            size_t len = s->at - start;
            if (fwrite (s->buf + start, 1, len, t->to) != len) t->error = 1;
            last = c;
            after_cr = 0;
            continue;
        }
        if (d2_is_binary (c) && !p->force) {
            d2_say (p, wide ? "Binary symbol 0x%04X found at line %u" : "Binary symbol 0x%02X found at line %u", c, line);
            return -1;
        }
        if (c == '\r' && p->to_unix) {
            int pair = d2_peek (s) == '\n';
            if (pair && !p->mac) {
                changed++;
                if (p->extra) d2_put (t, '\n');
            } else if (!pair && p->mac) {
                changed++; line++; ends++;
                d2_put (t, '\n');
                if (p->extra) d2_put (t, '\n');
                c = '\n';
            } else d2_put (t, '\r');
        } else if (c == '\n' && !p->to_unix && after_cr != 1) {
            changed++;
            line += p->mac;
            for (int i = 0; i <= (p->extra && !after_cr); i++) {
                d2_put (t, '\r');
                if (!p->mac) d2_put (t, '\n');
            }
            if (!t->error) { line += !p->mac; ends++; }
            if (p->mac) c = '\r';
            after_cr = 0;
            last = c;
            continue;
        } else {
            int end = c == (to_mac ? '\r' : '\n');
            line += end;
            ends += end;
            if (c >= 128 && !wide && !s->bom) c = p->text == D2_SEVEN ? ' ' : p->text == D2_ISO ? table[c - 128] : c;
            d2_put (t, (unsigned) c);
        }
        after_cr = c != '\r' ? 0 : after_cr == 1 && !p->mac ? 2 : 1;
        last = c;
    }
    /* Never commit a file with a truncated final UTF-16 character. */
    if (wide && !t->error && !interrupt_state && !s->error && (t->lead || s->at != s->have)) {
        t->error = 2;
        t->why = t->lead ? "error: Invalid surrogate pair. Missing low surrogate."
                         : "error: Incomplete UTF-16 code unit.";
    }
    if (p->end_line && !t->error && !interrupt_state && last >= 0 && last != '\n' && !(last == '\r' && to_mac)) {
        if (p->verbose) d2_say (p, "Added line break to last line.");
        if (!p->to_unix) d2_put (t, '\r');
        if (p->to_unix || !p->mac) d2_put (t, '\n');
    }
    if (t->error == 2) {
        fprintf (stderr, "%s: %s\n", p->name, t->why);
        d2_say (p, "Skipping UTF-16 file %s, an UTF-16 conversion error occurred on line %u.", name, line);
        return 2;
    }
    if (t->error) { d2_say (p, "can not write to output file: %s", strerror (errno)); return 1; }
    if (s->error) { d2_say (p, "can not read from input file %s: %s", name, strerror (s->error)); return 1; }
    if (p->verbose) d2_say (p, "Converted %u out of %u line breaks.", changed, ends);
    return 0;
}

static void
d2_failed (struct d2_plan *p, int status)
{
    if (!p->quiet) p->status = status;
}

/* Whether NAME is, behind any link, a regular file; or say that it is not. */
static int
d2_regular (struct d2_plan *p, const char *name, struct stat *st)
{
    struct stat self;
    if (stat (name, st) == 0) {
        if (S_ISREG (st->st_mode)) return 1;
    } else {
        int err = errno;
        d2_say (p, "%s: %s", name, strerror (err));
        d2_failed (p, err);
    }
    if (lstat (name, &self) == 0 && S_ISLNK (self.st_mode))
        d2_say (p, "Skipping symbolic link %s, target is not a regular file.", name);
    else d2_say (p, "Skipping %s, not a regular file.", name);
    return 0;
}

static int
d2_is_link (const char *name)
{
    struct stat st;
    return lstat (name, &st) == 0 && S_ISLNK (st.st_mode);
}

static void
d2_report (const struct d2_plan *p, const struct d2_source *s, const char *in, const char *out)
{
    const char *system = p->to_unix ? "Unix" : p->mac ? "Mac" : "DOS";
    char from[32] = "", to[32] = "";
    if (s->form >= D2_LE) {
        const char *form = s->form == D2_LE ? "UTF-16LE" : "UTF-16BE";
        snprintf (from, sizeof from, "%s ", form);
        snprintf (to, sizeof to, "%s ", p->wide_keep ? form : MB_CUR_MAX > 1 ? "UTF-8" : "ANSI_X3.4-1968");
    }
    if (out) d2_say (p, "converting %sfile %s to %sfile %s in %s format...", from, in, to, out, system);
    else d2_say (p, "converting %sfile %s to %s%s format...", from, in, to, system);
}

/* Give the new file FD what the one it stands for has. */
static int
d2_dress (struct d2_plan *p, int fd, const char *temp, const struct stat *st, const char *in)
{
    mode_t mode = st->st_mode & 07777;
    if (p->pairs) {
        mode_t mask = umask (0);
        umask (mask);
        mode &= ~mask;
    } else {
        struct stat now;
        if (fstat (fd, &now) == 0 && (now.st_uid != st->st_uid || now.st_gid != st->st_gid)
            && fchown (fd, st->st_uid, st->st_gid) < 0) {
            int err = errno;
            if (!p->chown_free) {
                d2_say (p, "Failed to change the owner and group of temporary output file %s: %s", temp, strerror (err));
                return err;
            }
            if (p->verbose) d2_say (p, "The user and/or group ownership of file %s is not preserved.", in);
        }
    }
    if (fchmod (fd, mode) < 0) {
        int err = errno;
        d2_say (p, "Failed to change the permissions of temporary output file %s: %s", temp, strerror (err));
        return err;
    }
    return 0;
}

/* Change IN into OUT through a temporary file beside it. An errno, -1 for a
   file that is left as it is, or -2 after a text that cannot be written so. */
static int
d2_replace (struct d2_plan *p, struct d2_source *s, const struct stat *st, const char *in, const char *out)
{
    struct d2_target t = { 0 };
    char *real = NULL, *copy, *temp = NULL;
    int err = 0;

    if (p->link == D2_FOLLOW && d2_is_link (out)) {
        if (!(real = realpath (out, NULL))) {
            err = errno;
            d2_say (p, "problems resolving symbolic link '%s'", out);
            return err;
        }
    }
    copy = savestring (real ? real : out);
    if (asprintf (&temp, "%s/d2utmpXXXXXX", dirname (copy)) < 0) temp = NULL;
    free (copy);
    int fd = temp ? bos_temp_open (temp) : -1;
    if (fd < 0) {
        err = errno;
        d2_say (p, "Failed to open temporary output file: %s", strerror (err));
        free (temp);
        free (real);
        return err;
    }
    if (!(err = d2_dress (p, fd, temp, st, in))) {
        t.to = fdopen (fd, "w");
        if (!t.to) err = errno;
        else {
            errno = 0;
            int how = d2_convert (p, s, &t, in);
            err = how == 1 ? (errno ? errno : EIO) : how == 2 ? -2 : how;
            if (interrupt_state) err = EINTR;
        }
    }
    if (p->keep_date && !err) {
        struct timespec when[2] = { st->st_atim, st->st_mtim };
        if (fflush (t.to) || futimens (fd, when)) {
            err = errno ? errno : EIO;
            d2_say (p, "Failed to finish temporary output file %s: %s", temp, strerror (err));
        }
    }
    if (t.to ? fclose (t.to) : close (fd)) {
        if (!err) {
            err = errno;
            d2_say (p, "Failed to write to temporary output file %s: %s", temp, strerror (err));
        }
    }
    int stays = 0;
    if (!err && rename (temp, real ? real : out) < 0) {
        err = errno;
        stays = 1;
        d2_say (p, "problems renaming '%s' to '%s': %s", temp, real ? real : out, strerror (err));
        if (!p->quiet) {
            if (real) fprintf (stderr, "          which is the target of symbolic link '%s'\n", out);
            fprintf (stderr, "          output file remains in '%s'\n", temp);
        }
    }
    if (err && !stays) unlink (temp);
    bos_temp_done (temp);
    free (temp);
    free (real);
    return err;
}

static void
d2_header (struct d2_plan *p, int named, int eol, int columns)
{
    if (!p->header || p->headed) return;
    p->headed = 1;
    if (columns) {
        static const char *const titles[] = { "     DOS", "    UNIX", "     MAC", "  BOM     ", "  TXTBIN", " LASTLN" };
        for (int i = 0; i < 6; i++) if (i == 5 ? eol : p->show[i]) fputs (titles[i], stdout);
        if (named) fputs ("  ", stdout);
    }
    if (named) fputs ("FILE", stdout);
    putchar (p->zero ? 0 : '\n');
}

/* -i: what is in the text. */
static void
d2_inform (struct d2_plan *p, struct d2_source *s, const char *name)
{
    static const char *const marks[] = { "no_bom", "UTF-8", "UTF-16LE", "UTF-16BE" };
    unsigned long count[3] = { 0, 0, 0 };
    int c, last = -1, binary = 0, columns;
    const char *end = "noeol";

    while (!interrupt_state && (c = d2_next (s)) >= 0) {
        if (d2_is_binary (c)) {
            binary = 1;
            end = "noeol";
        } else if (c == '\n' && last == '\r') { count[2]--; count[0]++; end = "dos"; }
        else if (c == '\n') { count[1]++; end = "unix"; }
        else if (c == '\r') { count[2]++; end = "mac"; }
        else end = "noeol";
        last = c;
    }
    if (s->error) {
        d2_say (p, "can not read from input file %s: %s", name ? name : "stdin", strerror (s->error));
        d2_failed (p, s->error);
        return;
    }
    int eol = p->show[5] || (p->end_line && !p->only_changed);
    columns = eol;
    for (int i = 0; i < 5; i++) columns += p->show[i];
    if (p->only_changed) {
        unsigned long n = count[p->to_unix ? p->mac ? 2 : 0 : 1];
        const char *wanted = p->to_unix ? "unix" : p->mac ? "mac" : "dos";
        if ((binary && !p->force) || (!n && (!p->end_line || !strcmp (end, wanted)))) return;
    }
    d2_header (p, name != NULL, eol, columns);
    for (int i = 0; i < 3; i++) if (p->show[i]) printf ("  %6lu", count[i]);
    if (p->show[3]) printf ("  %-8s", marks[s->bom]);
    if (p->show[4]) printf ("  %-6s", binary ? "binary" : "text");
    if (eol) printf (" %-6s", end);
    if (name) {
        const char *slash = p->base_only ? strrchr (name, '/') : NULL;
        if (p->base_only && !slash) slash = strrchr (name, '\\');
        printf ("%s%s", columns ? "  " : "", slash ? slash + 1 : name);
    }
    putchar (p->zero ? 0 : '\n');
}

static void
d2_assumed (const struct d2_plan *p)
{
    if (p->verbose && p->assume)
        d2_say (p, "Assuming UTF-16%s encoding.", p->assume == D2_LE ? "LE" : "BE");
}

/* One file, or with NULL standard input. OUT is the name after -n. */
static void
d2_file (struct d2_plan *p, struct d2_source *s, const char *in, const char *out)
{
    struct stat st;
    struct d2_target t = { .to = stdout };
    int fd = 0, how;

    if (in) {
        const char *to = out ? out : in;
        if ((!p->info || out) && !p->to_stdout && p->link == D2_SKIP && d2_is_link (to)) {
            if (out) d2_say (p, "Skipping %s, output file %s is a symbolic link.", in, out);
            else d2_say (p, "Skipping symbolic link %s.", in);
            return;
        }
        if (!d2_regular (p, in, &st)) return;
        if (!p->to_stdout && out && p->link == D2_FOLLOW && d2_is_link (out)) {
            struct stat there;
            int err = stat (out, &there) < 0 ? errno : 0;
            if (err || !S_ISREG (there.st_mode)) {
                if (err) d2_say (p, "%s: %s", out, strerror (err));
                d2_say (p, "Skipping %s, target of symbolic link %s is not a regular file.", in, out);
                p->status = p->quiet || !err ? 1 : err;
                return;
            }
        }
        fd = open (in, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            how = errno;
            d2_say (p, "%s: %s", in, strerror (how));
            if (p->info) { d2_failed (p, how); return; }
        } else {
            d2_assumed (p);
            d2_begin (s, fd, p->assume);
            if (p->info && !out) { d2_inform (p, s, in); close (fd); return; }
            if (p->to_stdout) {
                how = d2_convert (p, s, &t, in);
                if (how == 1) how = EIO;
                else if (how == 2) how = -2;
            } else how = d2_replace (p, s, &st, in, to);
            close (fd);
        }
        if (!how) d2_report (p, s, in, p->to_stdout ? NULL : out);
        else if (how == -1) d2_say (p, "Skipping binary file %s", in);
        else if (how == -2) p->status = 1;
        else {
            if (out && !p->to_stdout) d2_say (p, "problems converting file %s to file %s", in, out);
            else d2_say (p, "problems converting file %s", in);
            d2_failed (p, how);
        }
        return;
    }
    d2_assumed (p);
    d2_begin (s, 0, p->assume);
    if (p->info) { d2_inform (p, s, NULL); return; }
    how = d2_convert (p, s, &t, "stdin");
    if (how == -1) d2_say (p, "Skipping binary file %s", "stdin");
    if (how == 2) p->status = 1;
    else if (how) d2_failed (p, 1);
}

static void
d2_usage (const char *name)
{
    printf ("Usage: %s [options] [file ...] [-n infile outfile ...]\n", name);
    fputs ("Without a file, standard input is changed and written to standard output.\n\n"
           " -c, --convmode MODE    ascii (the default), 7bit, iso or mac\n"
           " -ascii, -7, -iso       the same as -c ascii, -c 7bit and -c iso\n"
           " -437 -850 -860 -863 -865 -1252\n"
           "                        -iso with this code page on the side of DOS (437)\n"
           " -l, --newline          write each line break that is changed twice\n"
           " -e, --add-eol          end the last line too; --no-add-eol: do not\n"
           " -f, --force            change binary files as well; -s, --safe: skip them\n\n"
           " -o, --oldfile          change the files themselves (the default)\n"
           " -n, --newfile          take pairs: a file to read and one to write\n"
           " -O, --to-stdout        write to standard output\n"
           " -k, --keepdate         the new file has the date of the old one\n"
           " --allow-chown          go on when owner and group cannot be kept\n"
           " --no-allow-chown       leave such a file as it is (the default)\n", stdout);
    fputs (" -S, --skip-symlink     leave symbolic links alone (the default)\n"
           " -F, --follow-symlink   change the file behind a link\n"
           " -R, --replace-symlink  put the changed file in the place of the link\n\n"
           " -b, --keep-bom         keep a byte order mark; -r, --remove-bom: drop it\n"
           " -m, --add-bom          write a byte order mark\n"
           " -u, --keep-utf16       leave UTF-16 as it is, not to UTF-8\n"
           " -ul, --assume-utf16le  a file without a mark is UTF-16, little end first\n"
           " -ub, --assume-utf16be  the same, big end first\n\n"
           " -i, --info[=FLAGS]     only tell the line breaks, mark and kind of each file.\n"
           "                        FLAGS: d DOS, u Unix, m Mac, b mark, t text or binary,\n"
           "                        e end of the last line, c only files to be changed,\n"
           "                        h header, p names without folder, 0 zero bytes as ends\n"
           " -q, --quiet            suppress warnings\n"
           " -v, --verbose          count the line breaks\n"
           " -h, --help             show this help\n"
           " -L, --license          show the licence\n"
           " -V, --version          show the version\n", stdout);
}

/* The flags of -i; 0 for one that is not known. */
static int
d2_info_flags (struct d2_plan *p, const char *flags)
{
    int any = 0;
    p->info = 1;
    for (; *flags; flags++) {
        const char *at = strchr (d2_columns, *flags);
        if (at) {
            any = 1;
            p->show[at - d2_columns] = 1;
        } else if (*flags == '0') p->zero = 1;
        else if (*flags == 'h') p->header = 1;
        else if (*flags == 'p') p->base_only = 1;
        else if (*flags == 'c') any = p->only_changed = 1;
        else {
            fprintf (stderr, "%s: wrong flag '%c' for option -i or --info\n", p->name, *flags);
            return 0;
        }
    }
    if (!any)
        for (int i = 0; i < 5; i++) p->show[i] = 1;
    return 1;
}

/* ASCII, 7 bits, ISO and UTF-16 without a mark: the last one asked for. */
static void
d2_text_mode (struct d2_plan *p, enum d2_text text)
{
    p->text = text;
    p->assume = D2_BYTES;
}

static void
d2_wide (struct d2_plan *p, enum d2_encoding form)
{
    p->text = D2_ASCII;
    p->assume = form;
}

static void
d2_iso (struct d2_plan *p)
{
    d2_text_mode (p, D2_ISO);
    p->page = 0;
    d2_say (p, "active code page: 0");
}

static void
d2_plain (struct d2_plan *p)
{
    d2_text_mode (p, D2_ASCII);
    p->wide_keep = 0;
}

int
bos_dos2unix_run (WORD_LIST *list, const char *name, int to_unix, int mac)
{
    static const char *const same[][2] = {
        { "--allow-chown", "A" }, { "--no-allow-chown", "a" }, { "--keep-bom", "-b" }, { "--convmode", "-c" },
        { "--add-eol", "-e" }, { "--no-add-eol", "E" }, { "--force", "-f" }, { "--help", "-h" },
        { "--keepdate", "-k" }, { "--license", "-L" }, { "--newline", "-l" }, { "--add-bom", "-m" },
        { "--newfile", "-n" }, { "--to-stdout", "-O" }, { "--oldfile", "-o" }, { "--quiet", "-q" },
        { "--remove-bom", "-r" }, { "--safe", "-s" }, { "--keep-utf16", "-u" }, { "--verbose", "-v" },
        { "--follow-symlink", "-F" }, { "--replace-symlink", "-R" }, { "--skip-symlink", "-S" },
        { "--version", "-V" }, { "-ul", "l" }, { "--assume-utf16le", "l" }, { "-ub", "B" }, { "--assume-utf16be", "B" },
        { "-ascii", "x" }, { "-iso", "I" } };
    struct d2_plan p = { .name = name, .to_unix = to_unix, .mac = mac, .bom_keep = !to_unix };
    struct d2_source *s = xmalloc (sizeof *s);
    const char *waiting = NULL;
    int files = 0, plain = 0;

    for (; list && !interrupt_state; list = list->next) {
        const char *word = list->word->word;
        if (plain || *word != '-') {
            files = 1;
            if (!p.pairs) d2_file (&p, s, word, NULL);
            else if (!waiting) waiting = word;
            else { d2_file (&p, s, waiting, word); waiting = NULL; }
            continue;
        }
        if (!strcmp (word, "--")) { plain = 1; continue; }
        if (!strncmp (word, "-i", 2) && strcmp (word, "-iso")) {
            if (d2_info_flags (&p, word + 2)) continue;
            goto wrong;
        }
        if (!strcmp (word, "--info") || !strncmp (word, "--info=", 7)) {
            if (d2_info_flags (&p, word[6] ? word + 7 : "")) continue;
            goto wrong;
        }
        if (word[1] >= '0' && word[1] <= '9' && word[2]) {
            char *end;
            long page = strtol (word + 1, &end, 10);
            if (*end || word[1] == '0' || page > INT_MAX || !d2_page_known (page)) goto usage;
            d2_text_mode (&p, D2_ISO);
            p.page = (int) page;
            continue;
        }
        const char *key = word;
        for (size_t i = 0; i < sizeof same / sizeof *same; i++)
            if (!strcmp (word, same[i][0])) key = same[i][1];
        if (*key == '-' && (!key[1] || key[2])) goto usage;
        switch (*key == '-' ? key[1] : *key == 'l' ? '1' : *key == 'B' ? '2' : *key == 'x' ? '3' : *key == 'I' ? '4'
                : *key == 'E' ? '5' : *key == 'A' ? '6' : '8') {
            case '1': if (*key == '-') goto usage; d2_wide (&p, D2_LE); break;
            case '2': if (*key == '-') goto usage; d2_wide (&p, D2_BE); break;
            case '3': if (*key == '-') goto usage; d2_plain (&p); break;
            case '4': if (*key == '-') goto usage; d2_iso (&p); break;
            case '5': if (*key == '-') goto usage; p.end_line = 0; break;
            case '6': if (*key == '-') goto usage; p.chown_free = 1; break;
            case '8': if (*key == '-') goto usage; p.chown_free = 0; break;
            case '7': d2_text_mode (&p, D2_SEVEN); break;
            case 'b': p.bom_keep = 1; break;
            case 'c':
                if (!list->next) {
                    fprintf (stderr, "%s: option '%s' requires an argument\n", name, word);
                    goto wrong;
                }
                list = list->next;
                word = list->word->word;
                if (!strcasecmp (word, "ascii")) d2_plain (&p);
                else if (!strcasecmp (word, "7bit")) d2_text_mode (&p, D2_SEVEN);
                else if (!strcasecmp (word, "iso")) d2_iso (&p);
                else if (!strcasecmp (word, "mac")) p.mac = 1;
                else {
                    fprintf (stderr, "%s: invalid %s conversion mode specified\n", name, word);
                    goto wrong;
                }
                break;
            case 'e': p.end_line = 1; break;
            case 'f': p.force = 1; break;
            case 's': p.force = 0; break;
            case 'h': d2_usage (name); goto done;
            case 'k': p.keep_date = 1; break;
            case 'L':
                puts ("This command is part of bash-os (MIT). File modes and information flags\n"
                      "are adapted from dos2unix 7.5.2 by Erwin Waterlander (FreeBSD licence).");
                goto done;
            case 'l': p.extra = 1; break;
            case 'm': p.bom_add = 1; break;
            case 'n': case 'o': case 'O': {
                if (waiting) {
                    fprintf (stderr, "%s: target of file %s not specified in new-file mode\n", name, waiting);
                    goto wrong;
                }
                p.pairs = key[1] == 'n';
                p.to_stdout = key[1] == 'O';
                if (!p.to_stdout) {
                    p.info = p.zero = p.header = p.base_only = p.only_changed = 0;
                    memset (p.show, 0, sizeof p.show);
                }
                break;
            }
            case 'q': p.quiet = 1; p.verbose = 0; break;
            case 'r': p.bom_keep = p.bom_add = 0; break;
            case 'u': p.wide_keep = 1; break;
            case 'v': p.verbose = 1; p.quiet = 0; break;
            case 'F': p.link = D2_FOLLOW; break;
            case 'R': p.link = D2_REPLACE; break;
            case 'S': p.link = D2_SKIP; break;
            case 'V':
                printf ("%s 7.5.2 (bash-os)\nWith Unicode UTF-16 support.\n"
                        "With support to preserve the user and group ownership of files.\n", name);
                goto done;
            default: goto usage;
        }
    }
    if (!files && !interrupt_state) d2_file (&p, s, NULL, NULL);
done:
    free (s);
    QUIT;
    return sh_chkwrite (p.status);
usage:
    d2_usage (name);
wrong:
    free (s);
    return sh_chkwrite (EXECUTION_FAILURE);
}

int
dos2unix_builtin (WORD_LIST *list)
{
    return bos_dos2unix_run (list, "dos2unix", 1, 0);
}

char *dos2unix_doc[] = {
    "Change the line ends of text files from DOS (CR LF) to Unix (LF).",
    "",
    "Each FILE is changed in place, and without one standard input is written to",
    "standard output. UTF-16 becomes UTF-8. Binary files, links and what is no",
    "regular file are left alone.",
    "",
    "  -n              take pairs: a file to read and one to write",
    "  -O              write to standard output",
    "  -c MODE         ascii, 7bit, iso or mac (CR alone is the end of a line)",
    "  -e              end the last line too",
    "  -l              write each changed line break twice",
    "  -f              change binary files as well",
    "  -k              keep the date",
    "  -F, -R          change the file behind a link, or replace the link",
    "  -b, -r, -m      keep, remove or add a byte order mark",
    "  -u, -ul, -ub    keep UTF-16; take files without a mark for UTF-16",
    "  -i[FLAGS]       only tell what is in the files; -ic names those to change",
    "  -q, -v          say nothing, or more",
    "",
    "All options are in the output of `dos2unix --help'.",
    "",
    "Exit status: 0, 1 for a wrong option or text, or the number of the system's",
    "error for a file that could not be read or written.",
    (char *) NULL
};

struct builtin dos2unix_struct = {
    "dos2unix", dos2unix_builtin, BUILTIN_ENABLED, dos2unix_doc,
    "dos2unix [OPTION]... [FILE]... [-n IN OUT]...", 0
};
