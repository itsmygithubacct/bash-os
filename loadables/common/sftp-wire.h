/* SPDX-License-Identifier: MIT */
/* The messages of SFTP version 3 (draft-ietf-secsh-filexfer-02), for both of
   its sides: sftp-client.h and sftp-server.h. */
#ifndef BASHOS_SFTP_WIRE_H
#define BASHOS_SFTP_WIRE_H

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>

enum { SF_INIT = 1, SF_VERSION, SF_OPEN, SF_CLOSE, SF_READ, SF_WRITE, SF_LSTAT, SF_FSTAT, SF_SETSTAT, SF_FSETSTAT, SF_OPENDIR, SF_READDIR,
       SF_REMOVE, SF_MKDIR, SF_RMDIR, SF_REALPATH, SF_STAT, SF_RENAME, SF_READLINK, SF_SYMLINK, SF_STATUS = 101, SF_HANDLE, SF_DATA, SF_NAME,
       SF_ATTRS, SF_EXTENDED = 200, SF_EXTENDED_REPLY };
enum { SF_OK, SF_EOF, SF_NO_FILE, SF_DENIED, SF_FAILURE, SF_BAD_MESSAGE, SF_NO_CONNECTION, SF_LOST, SF_UNSUPPORTED };
enum { SF_HAS_SIZE = 1, SF_HAS_OWNER = 2, SF_HAS_MODE = 4, SF_HAS_TIMES = 8 };
enum { SF_FOR_READ = 1, SF_FOR_WRITE = 2, SF_APPEND = 4, SF_CREATE = 8, SF_TRUNCATE = 16, SF_EXCLUSIVE = 32 };
enum { SF_MOST = 256 * 1024 };

struct sf_attr { unsigned flags, uid, gid, mode, atime, mtime; uint64_t size; };

static char *
sf_fmt (const char *format, ...)
{
    char *text = NULL;
    va_list args;
    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        _exit (255);
    va_end (args);
    return text;
}

/* A text from the other side may have control characters. LOG is for errors:
   ASCII alone and a backslash twice; else the locale says what can be shown. */
static char *
sf_safe (const char *text, int log)
{
    char *out = xmalloc (4 * strlen (text) + 1), *to = out;
    mbstate_t state = { 0 };
    while (*text) {
        unsigned char ch = *text;
        wchar_t wide;
        size_t n = 1;
        if (!log && ch >= 0x80 && MB_CUR_MAX > 1) {
            n = mbrtowc (&wide, text, strlen (text), &state);
            if (n == (size_t) -1 || n == (size_t) -2 || !iswprint (wide)) {
                memset (&state, 0, sizeof state);
                n = 0;
            }
        } else if ((ch < 32 && !strchr ("\t\n\r", ch) && !(log && strchr ("\a\b", ch))) || ch >= 127)
            n = 0;
        if (!n) {
            to += sprintf (to, "\\%03o", ch);
            text++;
            continue;
        }
        if (log && ch == '\\')
            *to++ = '\\';
        memcpy (to, text, n);
        to += n;
        text += n;
    }
    *to = 0;
    return out;
}

/* The message ended too early, or has a wrong text in it. Ends the process. */
static void sf_cut (int wrong) __attribute__ ((noreturn));

/* ---- the bytes of a message ---- */

struct sf_buf { unsigned char *p; size_t n, cap, at; };

static void
sf_put (struct sf_buf *b, const void *data, size_t n)
{
    if (b->cap - b->n < n)
        b->p = xrealloc (b->p, b->cap = (b->cap + n) * 2);
    if (n)
        memcpy (b->p + b->n, data, n);
    b->n += n;
}

static void
sf_put_number (struct sf_buf *b, uint64_t v, int width)
{
    unsigned char d[8];
    for (int i = 0; i < width; i++)
        d[i] = v >> 8 * (width - 1 - i);
    sf_put (b, d, width);
}

static void
sf_put_data (struct sf_buf *b, const void *data, size_t n)
{
    sf_put_number (b, n, 4);
    sf_put (b, data, n);
}

static void
sf_put_text (struct sf_buf *b, const char *text)
{
    sf_put_data (b, text, strlen (text));
}

static uint64_t
sf_get_number (struct sf_buf *b, int width)
{
    uint64_t v = 0;
    if (b->n - b->at < (size_t) width)
        sf_cut (0);
    while (width--)
        v = v << 8 | b->p[b->at++];
    return v;
}

static const unsigned char *
sf_get_data (struct sf_buf *b, size_t *n)
{
    *n = sf_get_number (b, 4);
    if (b->n - b->at < *n)
        sf_cut (0);
    b->at += *n;
    return b->p + b->at - *n;
}

/* A text; what follows a NUL in it is lost, so no name can hide one. */
static char *
sf_get_text (struct sf_buf *b)
{
    size_t n;
    const unsigned char *p = sf_get_data (b, &n);
    char *text = xmalloc (n + 1);
    memcpy (text, p, n);
    text[n] = 0;
    return text;
}

static void
sf_put_attr (struct sf_buf *b, const struct sf_attr *a)
{
    sf_put_number (b, a->flags, 4);
    if (a->flags & SF_HAS_SIZE)
        sf_put_number (b, a->size, 8);
    if (a->flags & SF_HAS_OWNER) {
        sf_put_number (b, a->uid, 4);
        sf_put_number (b, a->gid, 4);
    }
    if (a->flags & SF_HAS_MODE)
        sf_put_number (b, a->mode, 4);
    if (a->flags & SF_HAS_TIMES) {
        sf_put_number (b, a->atime, 4);
        sf_put_number (b, a->mtime, 4);
    }
}

static struct sf_attr
sf_get_attr (struct sf_buf *b)
{
    struct sf_attr a = { 0 };
    unsigned flags = sf_get_number (b, 4);
    a.flags = flags & 15;
    if (flags & SF_HAS_SIZE)
        a.size = sf_get_number (b, 8);
    if (flags & SF_HAS_OWNER) {
        a.uid = sf_get_number (b, 4);
        a.gid = sf_get_number (b, 4);
    }
    if (flags & SF_HAS_MODE)
        a.mode = sf_get_number (b, 4);
    if (flags & SF_HAS_TIMES) {
        a.atime = sf_get_number (b, 4);
        a.mtime = sf_get_number (b, 4);
    }
    if (flags & 0x80000000u)
        for (unsigned n = sf_get_number (b, 4); n; n--) {
            free (sf_get_text (b));
            free (sf_get_text (b));
        }
    return a;
}

static struct sf_attr
sf_attr_of (const struct stat *st)
{
    return (struct sf_attr) { SF_HAS_SIZE | SF_HAS_OWNER | SF_HAS_MODE | SF_HAS_TIMES, st->st_uid, st->st_gid, st->st_mode,
                              st->st_atime, st->st_mtime, st->st_size };
}

#endif
