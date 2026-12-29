/* SPDX-License-Identifier: MIT */
/* Zip archives that are written: the list of the entries of an archive, copies of its entries into a new one, and the
   new one's directory. For zip, zipnote, zipsplit and zipcloak. Written for bash-os from PKWARE's APPNOTE.TXT and the
   observed behaviour of Zip 3.0 as in Debian 13. For code inside bos_run_apart. */
#ifndef BASHOS_ZIP_WRITE_H
#define BASHOS_ZIP_WRITE_H

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "zip-read.h"

/* The exit statuses, as zip(1) has them. */
enum {
    ZW_EOF = 2, ZW_FORMAT = 3, ZW_TOO_BIG = 6, ZW_NOTE = 7, ZW_TEST = 8, ZW_STOPPED = 9, ZW_TEMP = 10, ZW_READ = 11, ZW_NOTHING = 12,
    ZW_MISSING = 13, ZW_WRITE = 14, ZW_CREATE = 15, ZW_USAGE = 16, ZW_OPEN = 18
};

static struct {
    const char *program;
    FILE *messages, *errors, *log;
    int quiet, log_all, started;        /* STARTED: a line of the messages is not at its end */
    char *temp;                         /* removed when the command stops */
} zw;

static char *
zw_copy (const char *s)
{
    size_t n = strlen (s) + 1;
    return memcpy (xmalloc (n), s, n);
}

static char * __attribute__ ((format (printf, 1, 2)))
zw_text (const char *format, ...)
{
    va_list args, again;
    va_start (args, format);
    va_copy (again, args);
    int n = vsnprintf (NULL, 0, format, args);
    va_end (args);
    char *s = xmalloc ((size_t) n + 1);
    vsnprintf (s, (size_t) n + 1, format, again);
    va_end (again);
    return s;
}

/* A piece of the messages about the work; -q leaves them out. */
static void __attribute__ ((format (printf, 1, 2)))
zw_say (const char *format, ...)
{
    va_list args, again;
    size_t n = strlen (format);
    va_start (args, format);
    va_copy (again, args);
    if (!zw.quiet) {
        vfprintf (zw.messages, format, args);
        zw.started = n && format[n - 1] != '\n';
    }
    if (zw.log && zw.log_all) vfprintf (zw.log, format, again);
    va_end (again);
    va_end (args);
}

static void
zw_new_line (void)
{
    if (zw.started) fputc ('\n', zw.messages);
    zw.started = 0;
}

static void __attribute__ ((format (printf, 1, 2)))
zw_warn (const char *format, ...)
{
    char *text;
    va_list args, again;
    va_start (args, format);
    va_copy (again, args);
    int n = vsnprintf (NULL, 0, format, args);
    text = xmalloc ((size_t) n + 1);
    vsnprintf (text, (size_t) n + 1, format, again);
    va_end (again);
    va_end (args);
    if (!zw.quiet) {
        zw_new_line ();
        if (!strcmp (zw.program, "zip")) fprintf (zw.messages, "\t%s warning: %s\n", zw.program, text);
        else fprintf (zw.errors, "%s warning: %s\n", zw.program, text);
    }
    if (zw.log) fprintf (zw.log, "\t%s warning: %s\n", zw.program, text);
    free (text);
}

static void __attribute__ ((noreturn))
zw_leave (int rc)
{
    if (zw.temp) unlink (zw.temp);
    if (zw.log) fclose (zw.log);
    _exit (bos_finish_output (rc));
}

static const char *
zw_reason (int rc)
{
    switch (rc) {
        case ZW_EOF: return "Unexpected end of zip file";
        case ZW_FORMAT: return "Zip file structure invalid";
        case ZW_TOO_BIG: return "Entry too big to split, read, or write";
        case ZW_NOTE: return "Invalid comment format";
        case ZW_TEST: return "Zip file invalid, could not spawn unzip, or wrong unzip";
        case ZW_STOPPED: return "Interrupted";
        case ZW_TEMP: return "Temporary file failure";
        case ZW_READ: return "Input file read failure";
        case ZW_NOTHING: return "Nothing to do!";
        case ZW_MISSING: return "Missing or empty zip file";
        case ZW_WRITE: return "Output file write failure";
        case ZW_CREATE: return "Could not create output file";
        case ZW_USAGE: return "Invalid command arguments";
        default: return "File not found or no read permission";
    }
}

/* The last words of the command. ERROR is that of the system, or 0. */
static void __attribute__ ((noreturn, format (printf, 3, 4)))
zw_die (int rc, int error, const char *format, ...)
{
    va_list args;
    char *text;
    va_start (args, format);
    va_list again;
    va_copy (again, args);
    int n = vsnprintf (NULL, 0, format, args);
    text = xmalloc ((size_t) n + 1);
    vsnprintf (text, (size_t) n + 1, format, again);
    va_end (again);
    va_end (args);
    if (zw.errors != zw.messages) fflush (zw.messages);
    zw_new_line ();
    int tool = strcmp (zw.program, "zip");
    if (tool && error) fprintf (stderr, "%s error: %s\n", zw.program, strerror (error));
    for (int i = 0; i < 2; i++) {
        FILE *to = i ? zw.log : zw.errors;
        if (!to) continue;
        if (error && !tool) fprintf (to, "%s I/O error: %s", zw.program, strerror (error));
        /* The other three begin their only line without an empty one. */
        if (!tool) fputc ('\n', to);
        fprintf (to, "%s error: %s (%s)\n", zw.program, zw_reason (rc), text);
    }
    zw_leave (rc);
}

static void
zw_stopped (int sig)
{
    (void) sig;
    if (zw.temp) unlink (zw.temp);
    static const char text[] = " error: Interrupted (aborting)\n";
    if (write (STDERR_FILENO, "\n", 1) < 0 || write (STDERR_FILENO, zw.program, strlen (zw.program)) < 0 ||
        write (STDERR_FILENO, text, sizeof text - 1) < 0)
        _exit (ZW_STOPPED);
    _exit (ZW_STOPPED);
}

static void
zw_start (const char *program, FILE *errors)
{
    zw.program = program;
    zw.messages = stdout;
    zw.errors = errors;
    signal (SIGINT, zw_stopped);
    signal (SIGTERM, zw_stopped);
    signal (SIGHUP, zw_stopped);
}

static void
zw_not_an_archive (const char *path)
{
    zw_warn ("missing end signature--probably not a zip file (did you");
    zw_warn ("remember to use binary mode when you transferred it?)");
    zw_warn ("(if you are trying to read a damaged archive try -F)");
    zw_die (ZW_FORMAT, 0, "%s", path);
}

/* The archive that is read. */
struct zw_member {
    struct zip_entry e;
    uint64_t at;                /* its local header, counted from the start of the (first) file */
    int marked, action;         /* for the command */
    void *with;
};

struct zw_archive {
    char *path;
    int there;                  /* 0: no such file */
    struct stat st;
    struct zip_file file;
    struct zip_end end;
    struct zw_member *members;
    size_t n;
    uint64_t front;             /* bytes before the first entry, such as a program that unpacks */
    uint64_t directory;         /* where the central directory was found */
};

/* Open the other files of a split archive. Positions then count from the start of the first one. */
static void
zw_open_parts (struct zw_archive *a)
{
    unsigned n = a->end.disk + 1;
    size_t stem = strlen (a->path);
    uint64_t at = 0;
    struct stat st;
    if (stem < 4 || a->path[stem - 4] != '.' || n > 65536) zw_die (ZW_FORMAT, 0, "%s", a->path);
    a->file.parts = xmalloc (n * sizeof *a->file.parts);
    for (unsigned i = 0; i < n; i++) {
        struct zip_part *p = &a->file.parts[i];
        char *name = i + 1 < n ? zw_text ("%.*sz%02u", (int) stem - 3, a->path, i + 1) : zw_copy (a->path);
        p->fd = i + 1 < n ? open (name, O_RDONLY | O_CLOEXEC) : a->file.fd;
        if (p->fd < 0 || fstat (p->fd, &st) < 0) zw_die (ZW_OPEN, errno, "%s", name);
        p->start = at;
        p->size = (uint64_t) st.st_size;
        at += p->size;
        free (name);
    }
    a->file.n_parts = n;
    a->file.held = 0;
    a->file.size = at;
    if (a->end.start_disk >= n) zw_die (ZW_FORMAT, 0, "%s", a->path);
}

static uint64_t
zw_from_disk (const struct zw_archive *a, unsigned disk, uint64_t offset)
{
    if (!a->file.n_parts) return offset;
    return disk < a->file.n_parts ? a->file.parts[disk].start + offset : UINT64_MAX;
}

/* Open the archive PATH and read its end. 0, or -1 when there is no file. */
static int
zw_open (struct zw_archive *a, const char *path)
{
    memset (a, 0, sizeof *a);
    a->path = zw_copy (path);
    a->file.fd = open (path, O_RDONLY | O_CLOEXEC);
    if (a->file.fd < 0 && errno == ENOENT) return -1;
    if (a->file.fd < 0 || fstat (a->file.fd, &a->st) < 0) zw_die (ZW_OPEN, errno, "%s", path);
    if (!S_ISREG (a->st.st_mode)) zw_not_an_archive (path);
    a->there = 1;
    a->file.size = (uint64_t) a->st.st_size;
    return 0;
}

/* Where the next record of a zip archive is, from AT on; UINT64_MAX: nowhere. */
static uint64_t
zw_next_record (struct zip_file *f, uint64_t at, uint32_t *kind)
{
    unsigned char piece[4096];
    size_t n;
    while ((n = zip_read (f, at, piece, sizeof piece)) >= 4) {
        for (size_t i = 0; i + 4 <= n; i++) {
            if (piece[i] != 'P' || piece[i + 1] != 'K') continue;
            uint32_t k = zip_32 (piece + i);
            if (k == ZIP_LOCAL || k == ZIP_CENTRAL || k == ZIP_END || k == ZIP_END64 || k == ZIP_WHERE64 || k == 0x08074b50) {
                *kind = k;
                return at + i;
            }
        }
        at += n - 3;
    }
    return UINT64_MAX;
}

/* Read the central directory. SHIFT is added to every offset. */
static void
zw_read_directory (struct zw_archive *a, int64_t shift)
{
    uint64_t at = zw_from_disk (a, a->end.start_disk, a->end.offset) + (uint64_t) shift;
    size_t room = 0;
    uint32_t kind = 0;
    uint64_t found = zw_next_record (&a->file, at, &kind);
    if (a->end.entries && kind != ZIP_CENTRAL) {
        zw_warn ("unexpected signature on disk %u at %llu\n", a->end.start_disk, (unsigned long long) found);
        zw_warn ("archive not in correct format: %s", a->path);
        zw_warn ("(try -F to attempt recovery)");
        zw_die (ZW_FORMAT, 0, "%s", a->path);
    }
    at = found;
    a->directory = at;
    a->front = UINT64_MAX;
    for (a->n = 0; a->end.entries; a->n++) {
        if (a->n == room) a->members = xrealloc (a->members, (room = room ? 2 * room : 64) * sizeof *a->members);
        struct zw_member *m = &a->members[a->n];
        memset (m, 0, sizeof *m);
        if (zip_next_entry (&a->file, &at, &m->e)) break;
        m->at = zw_from_disk (a, m->e.disk, m->e.offset) + (uint64_t) shift;
        if (m->at < a->front) a->front = m->at;
    }
    if (a->n != a->end.entries) {
        zw_warn ("expected %llu entries but found %zu", (unsigned long long) a->end.entries, a->n);
        zw_die (ZW_FORMAT, 0, "%s", a->path);
    }
    if (a->front == UINT64_MAX) a->front = a->directory;
    /* The mark of a split archive is not something in front. */
    if (a->file.n_parts) a->front = 0;
}

/* zip_find_end needs a complete fixed header. Recognize an end signature
   in the last few bytes too, without interpreting the partial fields. */
static int
zw_short_end (struct zip_file *file)
{
    unsigned char tail[ZIP_END_SIZE - 1];
    size_t n = file->size < sizeof tail ? (size_t) file->size : sizeof tail;
    if (zip_read (file, file->size - n, tail, n) == n)
        for (size_t i = 4; i <= n; i++)
            if (zip_32 (tail + n - i) == ZIP_END) return (int) i - 4;
    return -1;
}

/* Open an archive that is there, find its end and read it. */
static void
zw_load (struct zw_archive *a, const char *path)
{
    if (zw_open (a, path) < 0) return;
    if (zip_find_end (&a->file, &a->end)) {
        if (zw_short_end (&a->file) >= 0) zw_die (ZW_EOF, 0, "%s", path);
        zw_not_an_archive (path);
    }
    if (a->end.disk) zw_open_parts (a);
    zw_read_directory (a, 0);
}

/* The archive that is written. */
struct zw_out {
    int fd, stream;             /* STREAM: what is written cannot be changed */
    const char *name;
    off_t base;                 /* where the archive starts in the file */
    uint64_t at, sent;          /* the size so far, and what of it is not in SPACE any more */
    unsigned char space[1 << 16];
    unsigned char *directory;
    size_t size, room;          /* of the directory */
    uint64_t entries, last_entries;
    int big;                    /* write the 64-bit end */
    int private_mode;           /* keep the temporary file private on publication */
    int hide_offset;            /* and leave the offset to it */
    uint64_t split;             /* the size of each part, or 0 */
    uint64_t *starts;           /* of the parts */
    unsigned parts;
    void (*closed) (unsigned part);
};

static void
zw_send (struct zw_out *o)
{
    size_t n = (size_t) (o->at - o->sent), done = 0;
    while (done < n) {
        ssize_t put = write (o->fd, o->space + done, n - done);
        if (put < 0 && errno == EINTR && !bos_stopped ()) continue;
        if (put <= 0) zw_die (ZW_WRITE, errno, "write error on zip file");
        done += (size_t) put;
    }
    o->sent = o->at;
}

static void
zw_new_part (struct zw_out *o)
{
    if (o->closed && o->parts) o->closed (o->parts);
    o->starts = xrealloc (o->starts, (o->parts + 1) * sizeof *o->starts);
    o->starts[o->parts++] = o->at;
}

/* The next N bytes belong together: start another part when they do not fit in this one. */
static void
zw_together (struct zw_out *o, size_t n)
{
    if (o->split && o->at - o->starts[o->parts - 1] + n > o->split) zw_new_part (o);
}

static void
zw_put (struct zw_out *o, const void *data, size_t n)
{
    const unsigned char *p = data;
    while (n) {
        size_t held = (size_t) (o->at - o->sent), here = n;
        if (held == sizeof o->space) {
            zw_send (o);
            held = 0;
        }
        if (here > sizeof o->space - held) here = sizeof o->space - held;
        if (o->split) {
            uint64_t left = o->starts[o->parts - 1] + o->split - o->at;
            if (!left) {
                zw_new_part (o);
                left = o->split;
            }
            if (here > left) here = (size_t) left;
        }
        memcpy (o->space + held, p, here);
        o->at += here;
        p += here;
        n -= here;
    }
}

/* Write again what is at AT. */
static void
zw_change (struct zw_out *o, uint64_t at, const void *data, size_t n)
{
    if (at < o->sent) {
        zw_send (o);
        const char *p = data;
        while (n) {
            ssize_t put = pwrite (o->fd, p, n, o->base + (off_t) at);
            if (put < 0 && errno == EINTR && !bos_stopped ()) continue;
            if (put <= 0) zw_die (ZW_WRITE, errno, "write error on zip file");
            p += put;
            at += (uint64_t) put;
            n -= (size_t) put;
        }
    } else
        memcpy (o->space + (at - o->sent), data, n);
}

static void
zw_disk (const struct zw_out *o, uint64_t at, unsigned *disk, uint64_t *offset)
{
    unsigned i = o->parts ? o->parts - 1 : 0;
    while (i && o->starts[i] > at) i--;
    *disk = i;
    *offset = o->parts ? at - o->starts[i] : at;
}

static unsigned char *
zw_put_16 (unsigned char *p, unsigned n)
{
    p[0] = n & 255;
    p[1] = n >> 8 & 255;
    return p + 2;
}

static unsigned char *
zw_put_32 (unsigned char *p, uint64_t n)
{
    zw_put_16 (p, (unsigned) (n & 0xffff));
    return zw_put_16 (p + 2, (unsigned) (n >> 16 & 0xffff));
}

static unsigned char *
zw_put_64 (unsigned char *p, uint64_t n)
{
    return zw_put_32 (zw_put_32 (p, n), n >> 32);
}

/* MORE without the field with the 64-bit numbers. */
static void
zw_drop_64 (unsigned char *more, size_t *size)
{
    size_t at = 0, to = 0;
    while (*size - at >= 4) {
        size_t here = 4 + (size_t) zip_16 (more + at + 2);
        if (here > *size - at) break;
        if (zip_16 (more + at) != 1) {
            memmove (more + to, more + at, here);
            to += here;
        }
        at += here;
    }
    memmove (more + to, more + at, *size - at);
    *size = to + (*size - at);
}

/* Keep the central record of the entry E, whose local one is at AT. SHOWN: the size goes to the 64-bit field anyway. */
static void
zw_list (struct zw_out *o, struct zip_entry *e, uint64_t at, int shown)
{
    unsigned char h[ZIP_CENTRAL_SIZE], big[4 + 24], *p, *b = big + 4;
    unsigned disk;
    uint64_t offset, size = e->size, packed = e->packed;
    size_t name = strlen (e->name), n_big;
    if (name < e->name_size) name = e->name_size;
    zw_disk (o, at, &disk, &offset);
    zw_drop_64 (e->more, &e->more_size);
    if (size >= 0xffffffff || shown) {
        b = zw_put_64 (b, size);
        size = 0xffffffff;
    }
    if (packed >= 0xffffffff) {
        b = zw_put_64 (b, packed);
        packed = 0xffffffff;
    }
    if (offset >= 0xffffffff) {
        b = zw_put_64 (b, offset);
        offset = 0xffffffff;
    }
    n_big = b > big + 4 ? (size_t) (b - big) : 0;
    if (n_big) {
        zw_put_16 (zw_put_16 (big, 1), (unsigned) n_big - 4);
        if (e->need_version < 45) e->need_version = 45;
    }
    if (e->more_size + n_big > 65535) e->more_size = 0;
    p = zw_put_32 (h, ZIP_CENTRAL);
    *p++ = (unsigned char) e->made_version;
    *p++ = (unsigned char) e->made_host;
    *p++ = (unsigned char) e->need_version;
    *p++ = (unsigned char) e->need_host;
    p = zw_put_16 (p, e->flags);
    p = zw_put_16 (p, e->method);
    p = zw_put_16 (p, e->time);
    p = zw_put_16 (p, e->date);
    p = zw_put_32 (p, e->crc);
    p = zw_put_32 (p, packed);
    p = zw_put_32 (p, size);
    p = zw_put_16 (p, (unsigned) name);
    p = zw_put_16 (p, (unsigned) (e->more_size + n_big));
    p = zw_put_16 (p, (unsigned) e->comment_size);
    p = zw_put_16 (p, disk);
    p = zw_put_16 (p, e->inside);
    p = zw_put_32 (p, e->attributes);
    zw_put_32 (p, offset);
    size_t all = sizeof h + name + e->more_size + n_big + e->comment_size;
    if (o->room - o->size < all + 4) o->directory = xrealloc (o->directory, o->room = 2 * o->room + all + 4096);
    /* The size of the record in front of it, as a part must not end inside one. */
    p = zw_put_32 (o->directory + o->size, all);
    p = mempcpy (p, h, sizeof h);
    p = mempcpy (p, e->name, name);
    p = mempcpy (p, e->more, e->more_size);
    p = mempcpy (p, big, n_big);
    if (e->comment_size) memcpy (p, e->comment, e->comment_size);
    o->size += all + 4;
    o->entries++;
}

/* The central directory and the end. */
static void
zw_finish (struct zw_out *o, const unsigned char *comment, size_t comment_size)
{
    unsigned char h[56], *p;
    unsigned disk = 0, last;
    uint64_t offset = o->at, size, big_at, on_last = 0;
    for (size_t i = 0; i < o->size;) {
        size_t n = zip_32 (o->directory + i);
        unsigned before = o->parts;
        zw_together (o, n);
        if (o->parts != before) on_last = 0;
        if (!i) offset = o->at;
        zw_put (o, o->directory + i + 4, n);
        i += n + 4;
        on_last++;
    }
    size = o->at - offset;
    zw_disk (o, offset, &disk, &offset);
    int big = o->big || o->entries >= 0xffff || size >= 0xffffffff || offset >= 0xffffffff;
    unsigned before = o->parts;
    zw_together (o, (big ? 76u : 0u) + ZIP_END_SIZE + comment_size);
    if (o->parts != before) on_last = 0;
    last = o->parts ? o->parts - 1 : 0;
    if (!o->split) on_last = o->entries;
    if (big) {
        zw_disk (o, o->at, &last, &big_at);
        p = zw_put_32 (h, ZIP_END64);
        p = zw_put_64 (p, 44);
        *p++ = 30;
        *p++ = 3;
        p = zw_put_16 (p, 45);
        p = zw_put_32 (p, last);
        p = zw_put_32 (p, disk);
        p = zw_put_64 (p, on_last);
        p = zw_put_64 (p, o->entries);
        p = zw_put_64 (p, size);
        zw_put_64 (p, offset);
        zw_put (o, h, 56);
        p = zw_put_32 (h, ZIP_WHERE64);
        p = zw_put_32 (p, last);
        p = zw_put_64 (p, big_at);
        zw_put_32 (p, last + 1);
        zw_put (o, h, 20);
    }
    p = zw_put_32 (h, ZIP_END);
    p = zw_put_16 (p, last);
    p = zw_put_16 (p, disk);
    p = zw_put_16 (p, on_last >= 0xffff ? 0xffff : (unsigned) on_last);
    p = zw_put_16 (p, o->entries >= 0xffff ? 0xffff : (unsigned) o->entries);
    p = zw_put_32 (p, size >= 0xffffffff ? 0xffffffff : size);
    p = zw_put_32 (p, offset >= 0xffffffff || o->hide_offset ? 0xffffffff : offset);
    zw_put_16 (p, (unsigned) comment_size);
    zw_put (o, h, ZIP_END_SIZE);
    zw_put (o, comment, comment_size);
    zw_send (o);
}

/* Bytes FROM the old archive as they are. -1: it ends before. */
static int
zw_copy_bytes (struct zw_out *o, struct zip_file *f, uint64_t from, uint64_t n)
{
    static unsigned char piece[1 << 16];
    while (n) {
        size_t here = n < sizeof piece ? (size_t) n : sizeof piece;
        if (zip_read (f, from, piece, here) != here) return -1;
        zw_put (o, piece, here);
        from += here;
        n -= here;
    }
    return 0;
}

/* The local header of an entry that is there: where its data starts, 0 when it is not one. *MORE is its extra field. */
static uint64_t
zw_local (struct zip_file *f, uint64_t at, struct zip_entry *local)
{
    unsigned char h[ZIP_LOCAL_SIZE];
    memset (local, 0, sizeof *local);
    if (zip_read (f, at, h, sizeof h) != sizeof h || zip_32 (h) != ZIP_LOCAL) return 0;
    local->need_version = h[4];
    local->need_host = h[5];
    local->flags = zip_16 (h + 6);
    local->method = zip_16 (h + 8);
    local->time = zip_16 (h + 10);
    local->date = zip_16 (h + 12);
    local->crc = zip_32 (h + 14);
    local->packed = zip_32 (h + 18);
    local->size = zip_32 (h + 22);
    local->name_size = zip_16 (h + 26);
    local->more_size = zip_16 (h + 28);
    local->name = xmalloc (local->name_size + 1);
    local->more = xmalloc (local->more_size + 1);
    if (zip_read (f, at + sizeof h, local->name, local->name_size) != local->name_size ||
        zip_read (f, at + sizeof h + local->name_size, local->more, local->more_size) != local->more_size) {
        zip_entry_free (local);
        return 0;
    }
    local->name[local->name_size] = 0;
    return at + sizeof h + local->name_size + local->more_size;
}

/* The local header of E; the sizes also in a field of their own when BIG. Where it is, is given back. */
static uint64_t
zw_put_local (struct zw_out *o, const struct zip_entry *e, const unsigned char *more, size_t more_size, int big, int change, uint64_t at)
{
    if (e->name_size > 65535 || more_size > (big ? 65515u : 65535u)) zw_die (ZW_TOO_BIG, 0, "%s", e->name);
    size_t name = e->name_size, all = ZIP_LOCAL_SIZE + name + more_size + (big ? 20 : 0);
    unsigned char *h = xmalloc (all), *p = zw_put_32 (h, ZIP_LOCAL);
    *p++ = (unsigned char) e->need_version;
    *p++ = (unsigned char) e->need_host;
    p = zw_put_16 (p, e->flags);
    p = zw_put_16 (p, e->method);
    p = zw_put_16 (p, e->time);
    p = zw_put_16 (p, e->date);
    p = zw_put_32 (p, e->crc);
    p = zw_put_32 (p, big ? 0xffffffff : e->packed);
    p = zw_put_32 (p, big ? 0xffffffff : e->size);
    p = zw_put_16 (p, (unsigned) name);
    p = zw_put_16 (p, (unsigned) more_size + (big ? 20 : 0));
    p = mempcpy (p, e->name, name);
    if (more_size) p = mempcpy (p, more, more_size);
    if (big) zw_put_64 (zw_put_64 (zw_put_16 (zw_put_16 (p, 1), 16), e->size), e->packed);
    if (change)
        zw_change (o, at, h, all);
    else {
        zw_together (o, all);
        at = o->at;
        zw_put (o, h, all);
    }
    free (h);
    return at;
}

/* The sizes behind the data, where the local header could not have them. */
static void
zw_put_later (struct zw_out *o, const struct zip_entry *e, int big)
{
    unsigned char h[24], *p = zw_put_32 (zw_put_32 (h, 0x08074b50), e->crc);
    p = big ? zw_put_64 (zw_put_64 (p, e->packed), e->size) : zw_put_32 (zw_put_32 (p, e->packed), e->size);
    zw_together (o, (size_t) (p - h));
    zw_put (o, h, (size_t) (p - h));
}

/* Copy the entry M, under the name that it has now. -1: it is not there. */
static int
zw_copy_member (struct zw_out *o, struct zw_archive *a, struct zw_member *m)
{
    struct zip_entry local, new = m->e;
    uint64_t data = zw_local (&a->file, m->at, &local), at;
    size_t n;
    if (!data || m->e.packed > a->file.size - data) {
        if (data) zip_entry_free (&local);
        return -1;
    }
    int big = zip_field (local.more, local.more_size, 1, &n) != NULL || m->e.size >= 0xffffffff || m->e.packed >= 0xffffffff;
    zw_drop_64 (local.more, &local.more_size);
    /* The sizes are known now. The check of a password hangs on the flag, though. */
    if (!(new.flags & ZIP_FLAG_SECRET)) new.flags &= ~(unsigned) ZIP_FLAG_LATER;
    m->e.flags = new.flags;
    new.need_version = local.need_version;
    new.need_host = local.need_host;
    at = zw_put_local (o, &new, local.more, local.more_size, big, 0, 0);
    zip_entry_free (&local);
    if (zw_copy_bytes (o, &a->file, data, m->e.packed)) return -1;
    if (new.flags & ZIP_FLAG_LATER) zw_put_later (o, &new, big);
    zw_list (o, &m->e, at, 0);
    return 0;
}

/* Where the archive NAME is written until it is whole: beside it, or in the folder TEMP. */
static void
zw_create (struct zw_out *o, const char *name, const char *temp)
{
    const char *slash = strrchr (name, '/');
    memset (o, 0, sizeof *o);
    o->name = name;
    if (temp)
        zw.temp = zw_text ("%s%sziXXXXXX", temp, *temp && temp[strlen (temp) - 1] == '/' ? "" : "/");
    else
        zw.temp = zw_text ("%.*sziXXXXXX", slash ? (int) (slash + 1 - name) : 0, name);
    o->fd = mkstemp (zw.temp);
    if (o->fd < 0) {
        char *path = zw.temp;
        zw.temp = NULL;
        if (temp) zw_die (ZW_TEMP, errno, "%s", path);
        zw_die (ZW_CREATE, errno, "%s", name);
    }
}

static void
zw_copy_file (int from, off_t at, uint64_t n, int to, const char *name)
{
    static char piece[1 << 16];
    while (n) {
        ssize_t got = pread (from, piece, n < sizeof piece ? (size_t) n : sizeof piece, at);
        if (got < 0 && errno == EINTR && !bos_stopped ()) continue;
        if (got <= 0) zw_die (ZW_READ, got ? errno : EIO, "%s", name);
        for (ssize_t done = 0, put; done < got; done += put)
            if ((put = write (to, piece + done, (size_t) (got - done))) < 0) {
                if (errno != EINTR || bos_stopped ()) zw_die (ZW_WRITE, errno, "%s", name);
                put = 0;
            }
        at += got;
        n -= (uint64_t) got;
    }
}

/* Give the archive its name. OLD is what was there before, or NULL. */
static void
zw_place (struct zw_out *o, const struct stat *old)
{
    mode_t mask = umask (0);
    umask (mask);
    /* The parts of a split one are cut from the whole. */
    for (unsigned i = 0; o->split && i + 1 < o->parts; i++) {
        size_t stem = strlen (o->name);
        char *name = zw_text ("%.*sz%02u", (int) stem - 3, o->name, i + 1);
        int fd = open (name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
        if (fd < 0) zw_die (ZW_CREATE, errno, "%s", name);
        zw_copy_file (o->fd, (off_t) o->starts[i], o->starts[i + 1] - o->starts[i], fd, name);
        if (close (fd) < 0) zw_die (ZW_WRITE, errno, "%s", name);
        free (name);
    }
    uint64_t from = o->split && o->parts ? o->starts[o->parts - 1] : 0;
    struct stat st;
    /* A name that leads to the archive, or is one of several, stays what it is. */
    int whole = !from && (lstat (o->name, &st) < 0 || (S_ISREG (st.st_mode) && st.st_nlink == 1));
    if (whole) {
        if (old && fchown (o->fd, old->st_uid, old->st_gid) < 0 && errno != EPERM) zw_die (ZW_CREATE, errno, "%s", o->name);
        fchmod (o->fd, old ? old->st_mode & 07777 : (o->private_mode ? 0600 : 0666) & ~mask);
        if (!rename (zw.temp, o->name)) {
            zw.temp = NULL;
            return;
        }
        if (errno != EXDEV) zw_die (ZW_CREATE, errno, "%s", o->name);
    }
    int fd = open (o->name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    if (fd < 0) zw_die (ZW_CREATE, errno, "%s", o->name);
    zw_copy_file (o->fd, (off_t) from, o->at - from, fd, o->name);
    if (close (fd) < 0) zw_die (ZW_WRITE, errno, "%s", o->name);
    unlink (zw.temp);
    zw.temp = NULL;
}
#endif
