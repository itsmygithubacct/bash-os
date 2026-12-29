/* SPDX-License-Identifier: MIT */
/* The parts of a zip archive: its end record, the central directory and the data of its files. Written for bash-os from
   PKWARE's APPNOTE.TXT (the format) and the notes of Info-ZIP on extra fields. For code inside bos_run_apart. */
#ifndef BASHOS_ZIP_READ_H
#define BASHOS_ZIP_READ_H

#include <stddef.h>
#include "utility-signal.h"
#include <bzlib.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

enum { ZIP_LOCAL = 0x04034b50, ZIP_CENTRAL = 0x02014b50, ZIP_END = 0x06054b50, ZIP_END64 = 0x06064b50, ZIP_WHERE64 = 0x07064b50 };
enum { ZIP_CENTRAL_SIZE = 46, ZIP_LOCAL_SIZE = 30, ZIP_END_SIZE = 22 };
enum { ZIP_FLAG_SECRET = 1, ZIP_FLAG_LATER = 8, ZIP_FLAG_UTF8 = 0x800 };

/* One file of an archive that is split over several. */
struct zip_part { int fd; uint64_t start, size; };

/* A file that is read here and there, with a buffer. */
struct zip_file {
    int fd, stream;             /* STREAM: can only be read from its start to its end */
    struct zip_part *parts;     /* when there are several files; positions then count over all of them */
    unsigned n_parts;
    uint64_t size;
    uint64_t at;                /* where the buffer starts */
    size_t held;
    unsigned char space[1 << 16];
};

struct zip_end {
    uint64_t at;                /* of the end record; of the 64-bit one where there is one */
    uint64_t entries, size, offset;
    unsigned disk, start_disk;
    int64_t extra;              /* bytes before the archive proper; negative when some are missing */
    unsigned char *comment;
    size_t comment_size, declared_comment;
    int is64, lost64;           /* LOST64: the 64-bit record is not where it should be */
};

struct zip_entry {
    unsigned made_version, made_host, need_version, need_host, flags, method, time, date;
    uint32_t crc, attributes;
    uint64_t packed, size, offset;
    unsigned inside, disk, backslashes;
    char *name, *comment, *stored;  /* STORED: the name as it is in the archive */
    size_t name_size, comment_size;
    unsigned char *more;        /* the extra field */
    size_t more_size;
    int bad_utf8_sum;
};

static inline unsigned zip_16 (const unsigned char *p) { return p[0] | p[1] << 8; }
static inline uint32_t zip_32 (const unsigned char *p) { return zip_16 (p) | (uint32_t) zip_16 (p + 2) << 16; }
static inline uint64_t zip_64 (const unsigned char *p) { return zip_32 (p) | (uint64_t) zip_32 (p + 4) << 32; }

/* Fill the buffer from AT. */
static ssize_t
zip_read_piece (struct zip_file *f, uint64_t at)
{
    int fd = f->fd;
    if (f->stream) return read (fd, f->space, sizeof f->space);
    for (unsigned i = 0; i < f->n_parts; i++)
        if (at >= f->parts[i].start && at - f->parts[i].start < f->parts[i].size) {
            fd = f->parts[i].fd;
            at -= f->parts[i].start;
            break;
        }
    return pread (fd, f->space, sizeof f->space, (off_t) at);
}

/* Up to N bytes from AT into TO; how many there were. */
static size_t
zip_read (struct zip_file *f, uint64_t at, void *to, size_t n)
{
    size_t done = 0;
    while (done < n) {
        if (at < f->at || at >= f->at + f->held) {
            ssize_t got;
            if (at > INT64_MAX) break;
            do got = zip_read_piece (f, at);
            while (got < 0 && errno == EINTR && !bos_stopped ());
            if (got <= 0) break;
            f->at = at;
            f->held = (size_t) got;
        }
        size_t here = (size_t) (f->at + f->held - at);
        if (here > n - done) here = n - done;
        memcpy ((char *) to + done, f->space + (at - f->at), here);
        done += here;
        at += here;
    }
    return done;
}

/* Find the end record. 0, or -1 when there is none. */
static int
zip_find_end (struct zip_file *f, struct zip_end *end)
{
    size_t most = 65535 + ZIP_END_SIZE + 1000, n = f->size < most ? (size_t) f->size : most;
    unsigned char *tail = xmalloc (n + 1);
    uint64_t start = f->size - n;
    memset (end, 0, sizeof *end);
    n = zip_read (f, start, tail, n);
    for (size_t i = n < ZIP_END_SIZE ? 0 : n - ZIP_END_SIZE + 1; i--;) {
        if (zip_32 (tail + i) != ZIP_END) continue;
        unsigned char *p = tail + i, where[20], big[56];
        end->at = start + i;
        end->disk = zip_16 (p + 4);
        end->start_disk = zip_16 (p + 6);
        end->entries = zip_16 (p + 10);
        end->size = zip_32 (p + 12);
        end->offset = zip_32 (p + 16);
        end->declared_comment = end->comment_size = zip_16 (p + 20);
        if (end->comment_size > n - i - ZIP_END_SIZE) end->comment_size = n - i - ZIP_END_SIZE;
        end->comment = xmalloc (end->comment_size + 1);
        memcpy (end->comment, p + ZIP_END_SIZE, end->comment_size);
        end->comment[end->comment_size] = 0;
        if (end->at >= 20 && zip_read (f, end->at - 20, where, 20) == 20 && zip_32 (where) == ZIP_WHERE64) {
            uint64_t at = zip_64 (where + 8);
            /* The record can also be just before its pointer, when something was put in front. */
            if (zip_read (f, at, big, 56) != 56 || zip_32 (big) != ZIP_END64) {
                at = end->at >= 76 ? end->at - 76 : 0;
                end->lost64 = 1;
            }
            if (zip_read (f, at, big, 56) == 56 && zip_32 (big) == ZIP_END64) {
                end->is64 = 1;
                end->at = at;
                if (end->entries == 0xffff) end->entries = zip_64 (big + 32);
                if (end->size == 0xffffffff) end->size = zip_64 (big + 40);
                if (end->offset == 0xffffffff) end->offset = zip_64 (big + 48);
            }
        }
        end->extra = (int64_t) (end->at - (end->offset + end->size));
        free (tail);
        return 0;
    }
    free (tail);
    return -1;
}

/* The field ID in an extra field, and its size. */
static const unsigned char *
zip_field (const unsigned char *p, size_t n, unsigned id, size_t *size)
{
    while (n >= 4) {
        size_t here = zip_16 (p + 2);
        if (here > n - 4) return NULL;
        if (zip_16 (p) == id) {
            *size = here;
            return p + 4;
        }
        p += 4 + here;
        n -= 4 + here;
    }
    return NULL;
}

static void
zip_entry_free (struct zip_entry *e)
{
    free (e->name);
    free (e->stored);
    free (e->comment);
    free (e->more);
    memset (e, 0, sizeof *e);
}

/* Read the entry at *AT and move *AT behind it. 0; 1: no entry there; 2: the archive ends inside it. */
static int
zip_next_entry (struct zip_file *f, uint64_t *at, struct zip_entry *e)
{
    unsigned char h[ZIP_CENTRAL_SIZE];
    size_t n;
    const unsigned char *p;
    memset (e, 0, sizeof *e);
    n = zip_read (f, *at, h, sizeof h);
    if (n < 4 || zip_32 (h) != ZIP_CENTRAL) return 1;
    if (n < sizeof h) return 2;
    e->made_version = h[4];
    e->made_host = h[5];
    e->need_version = h[6];
    e->need_host = h[7];
    e->flags = zip_16 (h + 8);
    e->method = zip_16 (h + 10);
    e->time = zip_16 (h + 12);
    e->date = zip_16 (h + 14);
    e->crc = zip_32 (h + 16);
    e->packed = zip_32 (h + 20);
    e->size = zip_32 (h + 24);
    e->name_size = zip_16 (h + 28);
    e->more_size = zip_16 (h + 30);
    e->comment_size = zip_16 (h + 32);
    e->disk = zip_16 (h + 34);
    e->inside = zip_16 (h + 36);
    e->attributes = zip_32 (h + 38);
    e->offset = zip_32 (h + 42);
    e->name = xmalloc (e->name_size + 1);
    e->more = xmalloc (e->more_size + 1);
    e->comment = xmalloc (e->comment_size + 1);
    *at += sizeof h;
    if (zip_read (f, *at, e->name, e->name_size) != e->name_size ||
        zip_read (f, *at + e->name_size, e->more, e->more_size) != e->more_size ||
        zip_read (f, *at + e->name_size + e->more_size, e->comment, e->comment_size) != e->comment_size) {
        zip_entry_free (e);
        return 2;
    }
    e->name[e->name_size] = 0;
    e->comment[e->comment_size] = 0;
    *at += e->name_size + e->more_size + e->comment_size;
    /* The 64-bit numbers are there only for those that do not fit. */
    if ((p = zip_field (e->more, e->more_size, 1, &n))) {
        uint64_t *to[] = { &e->size, &e->packed, &e->offset };
        for (int i = 0; i < 3; i++)
            if (*to[i] == 0xffffffff && n >= 8) {
                *to[i] = zip_64 (p);
                p += 8;
                n -= 8;
            }
    }
    return 0;
}

/* The three keys of the old cipher. */
struct zip_keys { uint32_t k[3]; };

static inline uint32_t
zip_crc_step (uint32_t crc, unsigned char c)
{
    return (uint32_t) get_crc_table ()[(crc ^ c) & 255] ^ crc >> 8;
}

static void
zip_keys_add (struct zip_keys *s, unsigned char c)
{
    s->k[0] = zip_crc_step (s->k[0], c);
    s->k[1] = (s->k[1] + (s->k[0] & 255)) * 134775813u + 1;
    s->k[2] = zip_crc_step (s->k[2], s->k[1] >> 24);
}

static void
zip_keys_start (struct zip_keys *s, const char *password)
{
    s->k[0] = 0x12345678;
    s->k[1] = 0x23456789;
    s->k[2] = 0x34567890;
    while (*password) zip_keys_add (s, (unsigned char) *password++);
}

static inline unsigned char
zip_keys_byte (const struct zip_keys *s)
{
    uint32_t t = (s->k[2] | 2) & 0xffff;
    return (unsigned char) (t * (t ^ 1) >> 8);
}

/* Does PASSWORD open an entry whose data has the 12 bytes HEAD first? The last of them is a check. */
static int
zip_password_fits (const struct zip_entry *e, const unsigned char head[12], const char *password, struct zip_keys *keys)
{
    unsigned char last = 0;
    zip_keys_start (keys, password);
    for (int i = 0; i < 12; i++) {
        last = head[i] ^ zip_keys_byte (keys);
        zip_keys_add (keys, last);
    }
    return last == (e->flags & ZIP_FLAG_LATER ? e->time >> 8 : e->crc >> 24);
}

/* The packed data of an entry, byte by byte or in pieces. */
struct zip_source {
    struct zip_file *file;
    uint64_t at, left;
    size_t piece;               /* read no more at once, when it is not known where the data ends */
    struct zip_keys *keys;
    unsigned char *next;
    size_t held;
    int bits_held, dry;
    uint32_t bits;
    unsigned char space[1 << 15], window[1 << 16];
};

/* Only the bytes produced by this member can be read from either buffer.
   Clearing 96 KiB for each small file costs more than unpacking it. */
static inline void
zip_source_start (struct zip_source *s, struct zip_file *file, uint64_t at, uint64_t length)
{
    memset (s, 0, offsetof (struct zip_source, space));
    s->file = file;
    s->at = at;
    s->left = length;
}

typedef int zip_sink (void *arg, const unsigned char *data, size_t n);

enum { ZIP_FINE, ZIP_WRONG, ZIP_ENDED, ZIP_NO_ROOM, ZIP_STOPPED };

static size_t
zip_fill (struct zip_source *s)
{
    size_t want = s->piece ? s->piece : sizeof s->space;
    if (want > s->left) want = (size_t) s->left;
    s->held = want ? zip_read (s->file, s->at, s->space, want) : 0;
    s->next = s->space;
    s->at += s->held;
    s->left -= s->held;
    if (s->keys)
        for (size_t i = 0; i < s->held; i++) zip_keys_add (s->keys, s->space[i] ^= zip_keys_byte (s->keys));
    return s->held;
}

#include "zip-old.h"

/* Give the data of an entry to SINK; e->method must be one that zip_method_known has. */
static int
zip_unpack (struct zip_source *s, const struct zip_entry *e, zip_sink *sink, void *arg)
{
    int status = ZIP_FINE;
    if (e->method == 0) {
        while (zip_fill (s))
            if (sink (arg, s->space, s->held)) return ZIP_STOPPED;
        s->held = 0;
        return s->left ? ZIP_ENDED : ZIP_FINE;
    }
    if (e->method == 8) {
        z_stream z = { 0 };
        int rc;
        if (inflateInit2 (&z, -15) != Z_OK) return ZIP_NO_ROOM;
        for (;;) {
            if (!z.avail_in) {
                z.next_in = s->space;
                z.avail_in = (uInt) zip_fill (s);
            }
            z.next_out = s->window;
            z.avail_out = sizeof s->window;
            rc = inflate (&z, Z_NO_FLUSH);
            size_t n = sizeof s->window - z.avail_out;
            if (n && sink (arg, s->window, n)) { status = ZIP_STOPPED; break; }
            if (rc == Z_STREAM_END) break;
            if (rc == Z_BUF_ERROR) { status = ZIP_ENDED; break; }
            if (rc != Z_OK) { status = rc == Z_MEM_ERROR ? ZIP_NO_ROOM : ZIP_WRONG; break; }
        }
        s->next = z.next_in;
        s->held = z.avail_in;
        inflateEnd (&z);
        return status;
    }
    if (e->method == 12) {
        bz_stream z = { 0 };
        int rc;
        if (BZ2_bzDecompressInit (&z, 0, 0) != BZ_OK) return ZIP_NO_ROOM;
        for (;;) {
            if (!z.avail_in) {
                z.next_in = (char *) s->space;
                z.avail_in = (unsigned) zip_fill (s);
            }
            int dry = !z.avail_in;
            z.next_out = (char *) s->window;
            z.avail_out = sizeof s->window;
            rc = BZ2_bzDecompress (&z);
            size_t n = sizeof s->window - z.avail_out;
            if (n && sink (arg, s->window, n)) { status = ZIP_STOPPED; break; }
            if (rc == BZ_STREAM_END) break;
            if (rc != BZ_OK) { status = rc == BZ_MEM_ERROR ? ZIP_NO_ROOM : ZIP_WRONG; break; }
            if (dry && !n) { status = ZIP_ENDED; break; }
        }
        s->held = z.avail_in;
        BZ2_bzDecompressEnd (&z);
        return status;
    }
    return zip_unpack_old (s, e, sink, arg);
}

static int
zip_method_known (unsigned method)
{
    return method == 0 || method == 1 || method == 6 || method == 8 || method == 9 || method == 12;
}
#endif
