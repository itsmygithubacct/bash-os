/* SPDX-License-Identifier: MIT AND Zlib */
/* pigz, unpigz: gzip with several threads. Block alignment, rsyncable
   boundaries, stream checks and listing rules adapted and changed from
   pigz.c in pigz 2.8 by Mark Adler.

   Copyright (C) 2007-2023 Mark Adler

  This software is provided 'as-is', without any express or implied
  warranty. In no event will the author be held liable for any damages
  arising from the use of this software.

  Permission is granted to anyone to use this software for any purpose,
  including commercial applications, and to alter it and redistribute it
  freely, subject to the following restrictions:

  1. The origin of this software must not be misrepresented; you must not
     claim that you wrote the original software. If you use this software
     in a product, an acknowledgment in the product documentation would be
     appreciated but is not required.
  2. Altered source versions must be plainly marked as such, and must not be
     misrepresented as being the original software.
  3. This notice may not be removed or altered from any source distribution.

*/
#include <config.h>
#include <sys/stat.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <time.h>
#include "loadables.h"
#include <zlib.h>
#include "gzip-lzw.h"
#include "rename-noreplace.h"
#include "temp-files.h"
#include "run-apart.h"

#define PZ_WINDOW 32768

enum { PZ_GZIP, PZ_ZLIB, PZ_ZIP };
enum { PZ_COMPRESS, PZ_EXPAND, PZ_TEST };

static const char *pz_name = "pigz";
static int pz_status, pz_mode, pz_format, pz_level = 6, pz_strategy = Z_DEFAULT_STRATEGY;
static int pz_stdout, pz_keep, pz_force, pz_list, pz_recursive, pz_alone, pz_rsync, pz_sync;
static int pz_save = 3;                 /* 1: the name, 2: the time */
static int pz_restore;
static int pz_verbose = 1, pz_threads, pz_titles;
static size_t pz_block = 131072;
static const char *pz_suffix = ".gz", *pz_alias = "-", *pz_comment;
static const char *pz_input;            /* for messages */
static char *pz_output;
static int pz_in = -1, pz_out = -1;
static char *pz_unfinished;             /* the output file until it is complete */

/* ---- messages ---- */

static void __attribute__ ((noreturn, format (printf, 2, 3)))
pz_abort (int status, const char *format, ...)
{
    va_list args;

    fflush (stdout);
    if (pz_unfinished)
        unlink (pz_unfinished);
    if (pz_verbose > 0) {
        fprintf (stderr, "%s: abort: ", pz_name);
        va_start (args, format);
        vfprintf (stderr, format, args);
        va_end (args);
        putc ('\n', stderr);
    }
    _exit (status);
}

/* Say why a file is left alone. */
static void __attribute__ ((format (printf, 2, 3)))
pz_warn (const char *kind, const char *format, ...)
{
    va_list args;

    pz_status = 1;
    if (pz_verbose <= 0)
        return;
    fflush (stdout);
    fprintf (stderr, "%s: %s", pz_name, kind);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
}

#define PZ_SKIP(...) pz_warn ("skipping: ", __VA_ARGS__)

/* ---- input and output ---- */

static unsigned char pz_buffer[65536 + 1];
static unsigned char *pz_next;
static size_t pz_have;
static uint64_t pz_read_bytes;

static size_t
pz_read (void *to, size_t size)
{
    size_t got = 0;

    while (got < size) {
        ssize_t n = read (pz_in, (char *) to + got, size - got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            pz_abort (errno, "read error on %s (%s)", pz_input, strerror (errno));
        if (!n)
            break;
        got += (size_t) n;
    }
    pz_read_bytes += got;
    return got;
}

static int
pz_fill (void)
{
    ssize_t n;

    while ((n = read (pz_in, pz_buffer, sizeof pz_buffer - 1)) < 0 && errno == EINTR)
        ;
    if (n < 0)
        pz_abort (errno, "read error on %s (%s)", pz_input, strerror (errno));
    pz_next = pz_buffer;
    pz_have = (size_t) n;
    pz_read_bytes += pz_have;
    return n > 0;
}

/* The next byte of the input, or -1. */
static unsigned long pz_hcrc;
static int pz_check_header;

static int
pz_get (void)
{
    if (!pz_have && !pz_fill ())
        return -1;
    pz_have--;
    if (pz_check_header)
        pz_hcrc = crc32 (pz_hcrc, pz_next, 1);
    return *pz_next++;
}

/* A number of N bytes, the least first. */
static uint64_t
pz_number (int n, int *missing)
{
    uint64_t value = 0;

    for (int i = 0; i < n; i++) {
        int c = pz_get ();
        if (c < 0) {
            *missing = 1;
            return 0;
        }
        value |= (uint64_t) c << 8 * i;
    }
    return value;
}

static void
pz_write (const void *data, size_t size)
{
    for (const char *p = data; size;) {
        ssize_t n = write (pz_out, p, size);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            pz_abort (errno, "write error on %s (%s)", pz_output, strerror (errno));
        p += n;
        size -= (size_t) n;
    }
}

/* ---- threads that compress ---- */

struct pz_job {
    unsigned char *in, *out;
    unsigned char dictionary[PZ_WINDOW];
    size_t size, known, made, room;
    unsigned long check;
    int last, ready;
    unsigned hash;
};

static struct pz_job *pz_jobs;
static size_t pz_njobs, pz_given, pz_taken;
static pthread_mutex_t pz_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pz_work = PTHREAD_COND_INITIALIZER, pz_done = PTHREAD_COND_INITIALIZER;

/* A hash hit starts the next span with that same hash. A block with
   no hits must carry its final hash across the worker boundary. */
#define PZ_HIT 0x7ff
static size_t
pz_span (const unsigned char *data, size_t size, unsigned *hash)
{
    unsigned h = *hash;
    size_t i = 0;

    while (i < size) {
        h = (h << 1 ^ data[i++]) & 0xfff;
        if (h == PZ_HIT)
            break;
    }
    *hash = h;
    return i;
}

static void
pz_deflate (z_stream *z, struct pz_job *j, int flush)
{
    int state;

    do {
        if (j->made == j->room) {
            size_t room = j->room ? j->room + j->room / 2 :
                          j->size + (j->size >> 4) + PZ_WINDOW;
            unsigned char *out = realloc (j->out, room);
            if (!out)
                pz_abort (ENOMEM, "not enough memory");
            j->out = out;
            j->room = room;
        }
        size_t space = j->room - j->made;
        if (pz_threads == 1 && space > pz_block)
            space = pz_block;
        z->next_out = j->out + j->made;
        z->avail_out = (uInt) space;
        state = deflate (z, flush);
        if (state != Z_OK && state != Z_STREAM_END && !(state == Z_BUF_ERROR && !z->avail_in && flush != Z_FINISH))
            pz_abort (EINVAL, "internal error");
        j->made += space - z->avail_out;
    } while (state != Z_STREAM_END && (z->avail_out == 0 || flush == Z_FINISH));
}

/* Empty fixed blocks add ten bits each. Only odd offsets require a
   stored block. Independent spans have two recognizable sync markers. */
static void
pz_align (z_stream *z, struct pz_job *j)
{
    int bits;

    pz_deflate (z, j, Z_BLOCK);
    deflatePending (z, NULL, &bits);
    if (pz_alone || (bits & 1))
        pz_deflate (z, j, Z_SYNC_FLUSH);
    else if (bits) {
        do {
            if (deflatePrime (z, 10, 2) != Z_OK)
                pz_abort (EINVAL, "internal error");
            deflatePending (z, NULL, &bits);
        } while (bits);
        pz_deflate (z, j, Z_BLOCK);
    }
    if (pz_alone)
        pz_deflate (z, j, Z_FULL_FLUSH);
}

static void
pz_compress_job (struct pz_job *j, z_stream *z)
{
    size_t at = 0;
    unsigned hash = j->hash;

    if (pz_threads != 1 || pz_alone || !j->known) {
        deflateReset (z);
        if (j->known && !pz_alone)
            deflateSetDictionary (z, j->dictionary, (uInt) j->known);
    }
    j->made = 0;
    do {
        size_t n = j->size - at;
        if (pz_rsync)
            n = pz_span (j->in + at, n, &hash);
        z->next_in = j->in + at;
        z->avail_in = (uInt) n;
        at += n;
        if (at == j->size && j->last)
            pz_deflate (z, j, Z_FINISH);
        else
            pz_align (z, j);
    } while (at < j->size);
    j->check = pz_format == PZ_ZLIB ? adler32 (1, j->in, (uInt) j->size) : crc32 (0, j->in, (uInt) j->size);
}

static void
pz_start_deflate (z_stream *z)
{
    memset (z, 0, sizeof *z);
    if (deflateInit2 (z, pz_level, Z_DEFLATED, -15, 8, pz_strategy) != Z_OK)
        pz_abort (ENOMEM, "not enough memory");
}

static void *
pz_thread (void *unused)
{
    z_stream z;

    (void) unused;
    pz_start_deflate (&z);
    pthread_mutex_lock (&pz_lock);
    for (;;) {
        while (pz_taken == pz_given)
            pthread_cond_wait (&pz_work, &pz_lock);
        struct pz_job *j = pz_jobs + pz_taken++ % pz_njobs;
        pthread_mutex_unlock (&pz_lock);
        pz_compress_job (j, &z);
        pthread_mutex_lock (&pz_lock);
        j->ready = 1;
        pthread_cond_broadcast (&pz_done);
    }
    return NULL;
}

/* Compress the input as raw deflate data. *TOTAL: its size, *CHECK: its sum. */
static uint64_t
pz_deflate_all (uint64_t *total, unsigned long *check)
{
    static int started;
    static z_stream own;
    uint64_t made = 0;
    size_t first = 0, next = 0;
    unsigned hash = PZ_HIT;
    int end = 0;

    *total = 0;
    *check = pz_format == PZ_ZLIB ? 1 : 0;
    if (!pz_jobs) {
        pz_njobs = pz_threads > 1 ? (size_t) pz_threads * 2 : 1;
        /* Bound the number of live buffers even with enormous -p or -b. */
        size_t limit = (128U << 20) / (pz_block + PZ_WINDOW) + 1;
        if (pz_njobs > limit)
            pz_njobs = limit;
        pz_jobs = xmalloc (pz_njobs * sizeof *pz_jobs);
        for (size_t i = 0; i < pz_njobs; i++) {
            pz_jobs[i].in = NULL;
            pz_jobs[i].out = NULL;
            pz_jobs[i].room = 0;
        }
        pz_start_deflate (&own);
    }
    next = first = pz_given;
    unsigned char *ahead = xmalloc (pz_block);
    size_t n_ahead = pz_read (ahead, pz_block);
    unsigned char window[PZ_WINDOW];
    size_t known = 0;
    while (!end || first != next) {
        if (!end && next - first < pz_njobs) {
            struct pz_job *j = pz_jobs + next % pz_njobs;
            unsigned char *spare = j->in ? j->in : xmalloc (pz_block);
            j->in = ahead;
            j->size = n_ahead;
            ahead = spare;
            /* The last read can include the tail of the preceding input
               block. A hit in a job spanning two reads still ends a job. */
            size_t offset = pz_rsync ? (pz_read_bytes - j->size) % pz_block : 0;
            n_ahead = pz_read (ahead, pz_rsync ? 1 : pz_block);
            j->hash = hash;
            if (pz_rsync && (n_ahead || j->size > pz_block - offset)) {
                size_t at = 0, hit = 0;
                while (at < j->size) {
                    at += pz_span (j->in + at, j->size - at, &hash);
                    if (hash == PZ_HIT)
                        hit = at;
                }
                if (hit && hit < j->size) {
                    size_t over = j->size - hit;
                    if (n_ahead)
                        ahead[over] = ahead[0];
                    memcpy (ahead, j->in + hit, over);
                    n_ahead += over;
                    j->size = hit;
                    hash = PZ_HIT;
                }
                n_ahead += pz_read (ahead + n_ahead, pz_block - n_ahead);
            }
            end = j->last = n_ahead == 0;
            if (!pz_alone && pz_threads != 1)
                memcpy (j->dictionary, window, known);
            j->known = known;
            if (pz_alone || pz_threads == 1)
                known = 1;              /* only need to distinguish the first job */
            else if (j->size >= PZ_WINDOW) {
                known = PZ_WINDOW;
                memcpy (window, j->in + j->size - known, known);
            } else {
                size_t old = known + j->size > PZ_WINDOW ? PZ_WINDOW - j->size : known;
                memmove (window, window + known - old, old);
                memcpy (window + old, j->in, j->size);
                known = old + j->size;
            }
            j->ready = 0;
            next++;
            /* One thread for each block that waits, as many as are allowed. */
            while (pz_threads > 1 && started < pz_threads && (size_t) started < next - first && (!end || next - first > 1)) {
                pthread_attr_t small;
                pthread_t id;
                pthread_attr_init (&small);
                pthread_attr_setstacksize (&small, 262144);
                pthread_attr_setdetachstate (&small, PTHREAD_CREATE_DETACHED);
                int error = pthread_create (&id, &small, pz_thread, NULL);
                pthread_attr_destroy (&small);
                if (error)
                    pz_abort (error, "cannot create thread (%s)", strerror (error));
                started++;
            }
            if (started) {
                pthread_mutex_lock (&pz_lock);
                pz_given = next;
                pthread_cond_signal (&pz_work);
                pthread_mutex_unlock (&pz_lock);
            } else {
                pz_given = pz_taken = next;
                pz_compress_job (j, &own);
                j->ready = 1;
            }
        }
        struct pz_job *j = pz_jobs + first % pz_njobs;
        if (started) {
            pthread_mutex_lock (&pz_lock);
            while (!j->ready && (end || next - first == pz_njobs))
                pthread_cond_wait (&pz_done, &pz_lock);
            int ready = j->ready;
            pthread_mutex_unlock (&pz_lock);
            if (!ready)
                continue;
        }
        pz_write (j->out, j->made);
        made += j->made;
        *total += j->size;
        *check = pz_format == PZ_ZLIB ? adler32_combine (*check, j->check, (z_off_t) j->size)
                                      : crc32_combine (*check, j->check, (z_off_t) j->size);
        first++;
    }
    free (ahead);
    return made;
}

/* ---- the formats ---- */

static unsigned char pz_text[131072 + 128];
static size_t pz_ntext;

static void
pz_put (uint64_t value, int size)
{
    while (size--) {
        pz_text[pz_ntext++] = value & 0xff;
        value >>= 8;
    }
}

static void
pz_puts (const char *text, size_t size)
{
    if (size > 65535)
        size = 65535;
    memcpy (pz_text + pz_ntext, text, size);
    pz_ntext += size;
}

static void
pz_send (void)
{
    pz_write (pz_text, pz_ntext);
    pz_ntext = 0;
}

static uint32_t
pz_dos_time (time_t when)
{
    struct tm *t = localtime (&when);

    if (!t || t->tm_year < 80 || t->tm_year > 207)
        return 0;
    return (uint32_t) (t->tm_year - 80) << 25 | (uint32_t) (t->tm_mon + 1) << 21 | (uint32_t) t->tm_mday << 16
           | (uint32_t) t->tm_hour << 11 | (uint32_t) t->tm_min << 5 | (uint32_t) (t->tm_sec + 1) >> 1;
}

/* Compress the input; its file is NAME, or NULL, from WHEN. */
static void
pz_compress (const char *name, time_t when)
{
    uint64_t total;
    unsigned long check;
    int effort = pz_level >= 9 ? 2 : pz_level == 1 ? 1 : 0;
    size_t n_comment = pz_comment ? strlen (pz_comment) : 0;

    if (!(pz_save & 1))
        name = NULL;
    if (!(pz_save & 2))
        when = 0;
    if (pz_format == PZ_ZLIB) {
        if (pz_comment)
            pz_warn ("", "can't store comment in zlib format -- ignoring");
        pz_put (0x78, 1);
        pz_put (pz_level >= 9 ? 0xda : pz_level >= 6 ? 0x5e : pz_level == 1 ? 0x01 : 0x9c, 1);
        pz_send ();
        pz_deflate_all (&total, &check);
        for (int i = 24; i >= 0; i -= 8)
            pz_put (check >> i, 1);
        pz_send ();
        return;
    }
    if (pz_format == PZ_GZIP) {
        pz_put (0x88b1f, 3);
        pz_put ((name ? 8 : 0) | (pz_comment ? 16 : 0), 1);
        pz_put ((uint32_t) when, 4);
        pz_put (effort == 2 ? 2 : effort ? 4 : 0, 1);
        pz_put (3, 1);
        if (name)
            pz_puts (name, strlen (name) + 1);
        pz_send ();
        if (pz_comment)
            pz_write (pz_comment, n_comment + 1);
        pz_deflate_all (&total, &check);
        pz_put (check, 4);
        pz_put (total, 4);
        pz_send ();
        return;
    }
    /* zip: one entry, whose sizes come after it */
    uint64_t head, made;
    if (!name)
        name = pz_alias;
    size_t n = strlen (name) > 65535 ? 65535 : strlen (name);
    uint32_t dos = pz_dos_time (when ? when : time (NULL));
    pz_put (0x04034b50, 4);
    pz_put (45, 2);
    pz_put (8, 2);
    pz_put (8, 2);
    pz_put (dos, 4);
    pz_put (0, 4);
    pz_put (0xffffffff, 4);
    pz_put (0xffffffff, 4);
    pz_put (n, 2);
    pz_put (29, 2);
    pz_puts (name, n);
    pz_put (1, 2);                      /* there are long sizes */
    pz_put (16, 2);
    pz_put (0, 8);
    pz_put (0, 8);
    pz_put (0x5455, 2);
    pz_put (5, 2);
    pz_put (1, 1);
    pz_put ((uint32_t) when, 4);
    head = pz_ntext;
    pz_send ();
    made = pz_deflate_all (&total, &check);
    pz_put (0x08074b50, 4);
    pz_put (check, 4);
    pz_put (made, 8);
    pz_put (total, 8);
    int large = made >= 0xffffffff || total >= 0xffffffff;
    uint64_t start = head + made + 24;
    pz_put (0x02014b50, 4);
    pz_put (45, 1);
    pz_put (255, 1);
    pz_put (45, 2);
    pz_put (8, 2);
    pz_put (8, 2);
    pz_put (dos, 4);
    pz_put (check, 4);
    pz_put (large ? 0xffffffff : made, 4);
    pz_put (large ? 0xffffffff : total, 4);
    pz_put (n, 2);
    pz_put (large ? 29 : 9, 2);
    pz_put (n_comment > 65535 ? 65535 : n_comment, 2);
    pz_put (0, 8);
    pz_put (0, 4);
    pz_puts (name, n);
    if (large) {
        pz_put (1, 2);
        pz_put (16, 2);
        pz_put (total, 8);
        pz_put (made, 8);
    }
    pz_put (0x5455, 2);
    pz_put (5, 2);
    pz_put (1, 1);
    pz_put ((uint32_t) when, 4);
    if (n_comment)
        pz_puts (pz_comment, n_comment);
    pz_send ();
    uint64_t size = 46 + n + (large ? 29 : 9) + (n_comment > 65535 ? 65535 : n_comment);
    if (start >= 0xffffffff) {
        pz_put (0x06064b50, 4);
        pz_put (44, 8);
        pz_put (45, 2);
        pz_put (45, 2);
        pz_put (0, 8);
        pz_put (1, 8);
        pz_put (1, 8);
        pz_put (size, 8);
        pz_put (start, 8);
        pz_put (0x07064b50, 4);
        pz_put (0, 4);
        pz_put (start + size, 8);
        pz_put (1, 4);
        start = 0xffffffff;
    }
    pz_put (0x06054b50, 4);
    pz_put (0, 4);
    pz_put (start == 0xffffffff ? 0xffff : 1, 2);
    pz_put (start == 0xffffffff ? 0xffff : 1, 2);
    pz_put (start == 0xffffffff ? 0xffffffff : size, 4);
    pz_put (start, 4);
    pz_put (0, 2);
    pz_send ();
}

/* What a header tells. */
static struct {
    int kind;                           /* a PZ_ format, or 3 for that of compress */
    int later;                          /* zip: the sizes come after the data */
    int large;                          /* ... and have eight bytes */
    char *name, *comment;
    int method;
    time_t when;
    unsigned long check;
    uint64_t size, packed;
} pz_head;

enum { PZ_OK, PZ_EMPTY, PZ_UNKNOWN, PZ_METHOD, PZ_BAD_CRC, PZ_PLAIN };

static char *
pz_get_name (size_t size, int *missing)
{
    size_t n = 0, room = 0;
    char *name = NULL;

    int terminated = size == SIZE_MAX;
    for (int c = 1; size-- && (!terminated || c);) {
        c = pz_get ();
        if (c < 0) {
            *missing = 1;
            break;
        }
        if (n == 65535)
            continue;
        if (n + 1 >= room)
            name = xrealloc (name, room = room * 2 + 64);
        name[n++] = (char) c;
        name[n] = '\0';
    }
    return name;
}

static time_t
pz_from_dos (uint32_t dos)
{
    struct tm t = { .tm_year = (int) (dos >> 25) + 80, .tm_mon = (int) (dos >> 21 & 15) - 1, .tm_mday = (int) (dos >> 16 & 31),
                    .tm_hour = (int) (dos >> 11 & 31), .tm_min = (int) (dos >> 5 & 63), .tm_sec = (int) (dos & 31) * 2,
                    .tm_isdst = -1 };

    return mktime (&t);
}

/* Save both bytes even if the magic spans two reads. */
static unsigned char pz_magic[2];
static size_t pz_nmagic;

static void
pz_copy (void)
{
    pz_write (pz_magic, pz_nmagic);
    do
        pz_write (pz_next, pz_have);
    while (pz_fill ());
}

/* Read the header of the input. */
static int
pz_get_head (void)
{
    int missing = 0, a = pz_get (), b, flags;

    free (pz_head.name);
    free (pz_head.comment);
    memset (&pz_head, 0, sizeof pz_head);
    pz_head.method = 8;
    if (a < 0)
        return PZ_EMPTY;
    b = pz_get ();
    pz_magic[0] = (unsigned char) a;
    pz_magic[1] = (unsigned char) b;
    pz_nmagic = b < 0 ? 1 : 2;
    if (b < 0)
        return PZ_PLAIN;
    if (a == 0x1f && b == 0x9d) {
        pz_head.kind = 3;
        return PZ_OK;
    }
    if (a == 'P' && b == 'K') {
        if (pz_number (2, &missing) != 0x0403 || missing)
            return PZ_UNKNOWN;
        pz_head.kind = PZ_ZIP;
        pz_number (2, &missing);
        flags = (int) pz_number (2, &missing);
        int method = (int) pz_number (2, &missing);
        if (flags & 0xf7f0)
            return PZ_UNKNOWN;
        pz_head.method = flags & 1 || method > 255 ? 256 : method;
        pz_head.when = pz_from_dos ((uint32_t) pz_number (4, &missing));
        pz_head.check = (unsigned long) pz_number (4, &missing);
        pz_head.packed = pz_number (4, &missing);
        pz_head.size = pz_number (4, &missing);
        size_t n = (size_t) pz_number (2, &missing), extra = (size_t) pz_number (2, &missing);
        pz_head.name = pz_get_name (n, &missing);
        while (extra >= 4) {
            unsigned id = (unsigned) pz_number (2, &missing);
            size_t size = (size_t) pz_number (2, &missing);
            extra -= 4;
            if (size > extra)
                size = extra;
            extra -= size;
            if (id == 1) {
                pz_head.large = 1;
                if (pz_head.size == 0xffffffff && size >= 8) {
                    pz_head.size = pz_number (8, &missing);
                    size -= 8;
                }
                if (pz_head.packed == 0xffffffff && size >= 8) {
                    pz_head.packed = pz_number (8, &missing);
                    size -= 8;
                }
            } else if (id == 0x5455 && size >= 5) {
                if (pz_number (1, &missing) & 1)
                    pz_head.when = (time_t) (int32_t) pz_number (4, &missing);
                else
                    pz_number (4, &missing);
                size -= 5;
            }
            while (size--)
                pz_number (1, &missing);
        }
        while (extra--)
            pz_number (1, &missing);
        pz_head.later = (flags & 8) != 0;
        return missing ? PZ_UNKNOWN : flags & 1 || method != 8 ? PZ_METHOD : PZ_OK;
    }
    if (a != 0x1f || b != 0x8b) {
        if ((a << 8 | b) % 31 || (a & 15) != 8 || a >> 4 > 7 || (b & 32))
            return PZ_PLAIN;
        pz_head.kind = PZ_ZLIB;
        return PZ_OK;
    }
    pz_head.kind = PZ_GZIP;
    int method = pz_get ();
    flags = pz_get ();
    if (method < 0 || flags < 0)
        return PZ_UNKNOWN;
    if (flags & 0xe0)
        return PZ_UNKNOWN;
    pz_head.method = method;
    if (flags & 2) {
        unsigned char prefix[] = { 31, 139, (unsigned char) method, (unsigned char) flags };
        pz_hcrc = crc32 (0, prefix, sizeof prefix);
        pz_check_header = 1;
    }
    pz_head.when = (time_t) (int32_t) pz_number (4, &missing);
    pz_number (2, &missing);
    if (flags & 4)
        for (size_t n = (size_t) pz_number (2, &missing); n-- && !missing;)
            missing = pz_get () < 0;
    if (flags & 8)
        pz_head.name = pz_get_name (SIZE_MAX, &missing);
    if (flags & 16)
        pz_head.comment = pz_get_name (SIZE_MAX, &missing);
    pz_check_header = 0;
    if (missing)
        return PZ_UNKNOWN;
    if ((flags & 2) && pz_number (2, &missing) != (pz_hcrc & 0xffff))
        return PZ_BAD_CRC;
    return missing ? PZ_UNKNOWN : method != 8 ? PZ_METHOD : PZ_OK;
}

struct pz_result {
    unsigned long check;
    uint64_t size;
};

static unsigned
pz_supply (void *unused, unsigned char **data)
{
    (void) unused;
    pz_fill ();
    *data = pz_next;
    return (unsigned) pz_have;
}

static int
pz_receive (void *result, unsigned char *data, unsigned size)
{
    struct pz_result *r = result;
    r->check = pz_head.kind == PZ_ZLIB ? adler32 (r->check, data, size) : crc32 (r->check, data, size);
    r->size += size;
    if (pz_mode == PZ_EXPAND)
        pz_write (data, size);
    return 0;
}

/* inflateBack delivers whole windows, plus the final partial window even
   on malformed input. Leave any read-ahead for the member trailer. */
static const char *
pz_inflate (uint64_t *packed, uint64_t *total, unsigned long *check)
{
    static unsigned char window[PZ_WINDOW];
    static char why[200];
    z_stream z = { 0 };
    struct pz_result r = { pz_head.kind == PZ_ZLIB, 0 };
    uint64_t start = pz_read_bytes - pz_have;

    if (inflateBackInit (&z, 15, window) != Z_OK)
        pz_abort (ENOMEM, "not enough memory");
    z.next_in = pz_next;
    z.avail_in = (uInt) pz_have;
    int state = inflateBack (&z, pz_supply, NULL, pz_receive, &r);
    if (state == Z_DATA_ERROR)
        snprintf (why, sizeof why, "invalid deflate data (%s)", z.msg ? z.msg : "invalid data");
    inflateBackEnd (&z);
    pz_next = z.next_in;
    pz_have = z.avail_in;
    *packed = pz_read_bytes - pz_have - start;
    *total = r.size;
    *check = r.check;
    return state == Z_STREAM_END ? NULL : state == Z_DATA_ERROR ? why : "incomplete deflate data";
}

/* ---- lists ---- */

static void
pz_when (time_t when)
{
    char text[40] = "------ -----";
    time_t now = time (NULL);

    struct tm date, current;
    if (when && localtime_r (&when, &date) && localtime_r (&now, &current))
        strftime (text, sizeof text, date.tm_year != current.tm_year ? "%b %e  %Y" : "%b %e %H:%M", &date);
    printf ("%s  ", text);
}

static void
pz_show (int kind, unsigned long check, time_t when, uint64_t packed, uint64_t total, int guess, const char *name)
{
    static const char *const kinds[] = { "gzip", "zlib", "zip" };
    char tag[49];
    size_t max = pz_verbose > 1 ? 16 : 48;
    if (strlen (name) > max) {
        snprintf (tag, sizeof tag, "%.*s...", (int) max - 3, name);
        name = tag;
    }

    if (pz_verbose < 1)
        return;
    if (!pz_titles++)
        printf ("%scompressed   original reduced  name\n", pz_verbose > 1 ? "method    check    timestamp    " : "");
    if (pz_verbose > 1) {
        if (kind < 0)
            printf ("        %08lx%16s", check, "");
        else {
            if (kind == 3)
                printf ("lzw     --------  ");
            else {
                printf ("%s%*d  ", kinds[kind], kind == PZ_ZIP ? 3 : 2, pz_head.method);
                if (kind == PZ_ZIP && guess && pz_head.later)
                    printf ("--------  ");
                else
                    printf ("%08lx  ", check);
            }
            pz_when (when);
        }
    }
    printf ("%10llu ", (unsigned long long) packed);
    /* Deflate data of that size does not come from so little. */
    if ((kind == PZ_ZIP && guess && pz_head.later) ||
        (kind == 3 ? packed > total + total / 2 + 3 : kind >= 0 && pz_head.method == 8 && packed > total + total / 1024 + 12))
        printf ("%10llu?  unk    %s\n", (unsigned long long) total, name);
    else
        printf ("%10llu %6.1f%%  %s\n", (unsigned long long) total,
                100.0 * ((double) total - (double) packed) / (double) total, name);
    if (kind >= 0 && pz_verbose > 1 && pz_head.comment)
        puts (pz_head.comment);
}

/* List the input by its first header and its last bytes. */
static void
pz_show_quickly (const char *name)
{
    unsigned char tail[8] = { 0 };
    uint64_t head = pz_read_bytes - pz_have, size;
    struct stat st;
    off_t at = lseek (pz_in, 0, SEEK_CUR);

    if (pz_head.kind == PZ_ZIP) {
        pz_show (PZ_ZIP, pz_head.check, pz_head.when, pz_head.later ? 0 : pz_head.packed, pz_head.later ? 0 : pz_head.size, 1, name);
        return;
    }
    if (at >= 0 && !fstat (pz_in, &st) && S_ISREG (st.st_mode) && (uint64_t) at >= pz_read_bytes) {
        size = (uint64_t) (st.st_size - at) + pz_read_bytes;
        size_t n = size < 8 ? (size_t) size : 8;
        if (pread (pz_in, tail + 8 - n, n, st.st_size - (off_t) n) < 0)
            memset (tail, 0, 8);
    } else {
        do {
            size_t n = pz_have < 8 ? pz_have : 8;
            memmove (tail, tail + n, 8 - n);
            memcpy (tail + 8 - n, pz_next + pz_have - n, n);
        } while (pz_fill ());
        size = pz_read_bytes;
    }
    size_t trailer = pz_head.kind == PZ_GZIP ? 8 : pz_head.kind == PZ_ZLIB ? 4 : 0;
    uint64_t packed = size > head + trailer ? size - head - trailer : 0, total = 0;
    unsigned long check = 0;
    if (pz_head.kind == PZ_GZIP && packed < 2) {
        PZ_SKIP ("%s not a valid gzip file", pz_input);
        return;
    }
    if (pz_head.kind == 3 && packed)
        packed--;
    if (pz_head.kind == PZ_GZIP) {
        for (int i = 3; i >= 0; i--) {
            check = check << 8 | tail[i];
            total = total << 8 | tail[4 + i];
        }
    } else if (pz_head.kind == PZ_ZLIB)
        for (int i = 4; i < 8; i++)
            check = check << 8 | tail[i];
    pz_show (pz_head.kind, check, pz_head.when, packed, total, 1, name);
}

/* ---- files ---- */

static const char *const suffixes[] = { ".z", "-z", "_z", ".Z", ".gz", "-gz", ".zz", "-zz", ".zip", ".ZIP", ".tgz" };

/* The part of NAME before the suffix of a compressed file, or 0. */
static size_t
pz_stem (const char *name)
{
    size_t n = strlen (name);

    for (size_t i = 0; i < sizeof suffixes / sizeof *suffixes; i++) {
        size_t m = strlen (suffixes[i]);
        if (n > m && name[n - m - 1] != '/' && !strcmp (name + n - m, suffixes[i]))
            return n - m;
    }
    return 0;
}

static const char *
pz_base (const char *name)
{
    const char *slash = strrchr (name, '/');

    return slash ? slash + 1 : name;
}

static int
pz_lzw_get (void *unused)
{
    (void) unused;
    return pz_get ();
}

static int
pz_lzw_put (int out, const unsigned char *data, size_t size)
{
    if (out >= 0)
        pz_write (data, size);
    return 0;
}

static int
pz_unlzw (const char *shown)
{
    int flags = pz_get ();
    const char *why = NULL;
    uint64_t size;

    if (flags < 0)
        why = "lzw premature end";
    else if (flags & 0x60)
        why = "unknown lzw flags set";
    else if ((flags & 31) < 9 || (flags & 31) > 16)
        why = "lzw bits out of range";
    else {
        int rc = gzip_lzw ((unsigned) flags, 1, pz_lzw_get, NULL, pz_lzw_put,
                           pz_mode == PZ_EXPAND ? pz_out : -1, &size);
        if (rc == LZW_MEMORY)
            pz_abort (ENOMEM, "not enough memory");
        if (rc)
            why = rc == LZW_SHORT ? "lzw premature end" : "invalid lzw code";
        else if (pz_list)
            pz_show (3, 0, 0, pz_read_bytes - 3, size, 0, shown);
    }
    if (why)
        PZ_SKIP ("%s: %s", pz_input, why);
    return why != NULL;
}

/* Only a verified ZIP listing knows the first entry's CRC. Match it
   and the zero local offset before trusting a central directory comment. */
static void
pz_zip_comment (unsigned long check, uint32_t signature)
{
    int missing = 0;
    while (!missing) {
        while (signature != 0x02014b50) {
            int byte = pz_get ();
            if (byte < 0)
                return;
            signature = (signature >> 8) | ((uint32_t) byte << 24);
        }
        unsigned char h[42];
        for (size_t i = 0; i < sizeof h; i++) {
            int byte = pz_get ();
            if (byte < 0)
                return;
            h[i] = (unsigned char) byte;
        }
        uint32_t crc = h[12] | (uint32_t) h[13] << 8 | (uint32_t) h[14] << 16 | (uint32_t) h[15] << 24;
        if (crc != check || h[38] || h[39] || h[40] || h[41]) {
            signature = 0;
            continue;
        }
        unsigned skip = (h[24] | h[25] << 8) + (h[26] | h[27] << 8);
        while (skip--)
            if (pz_get () < 0)
                return;
        size_t len = h[28] | h[29] << 8;
        char *comment = pz_get_name (len, &missing);
        if (missing || !len) {
            free (comment);
            return;
        }
        for (size_t i = 0; i < len; i++)
            if (!comment[i])
                comment[i] = ' ';
        free (pz_head.comment);
        pz_head.comment = comment;
        return;
    }
}

/* Expand, test or list the input, whose header is read. 0 if all is well. */
static int
pz_expand (const char *shown)
{
    uint64_t packed, total, all_packed = 0, all = 0;
    unsigned long check, all_check = 0;
    int parts = 0;

    if (pz_head.kind == 3)
        return pz_unlzw (shown);
    for (;;) {
        int kind = pz_head.kind, missing = 0;
        const char *why = pz_inflate (&packed, &total, &check);
        if (why) {
            PZ_SKIP ("%s: corrupted -- %s", pz_input, why);
            return 1;
        }
        unsigned long want;
        uint64_t size = total, compressed = packed;
        if (kind == PZ_ZLIB) {
            want = 0;
            for (int i = 0; i < 4; i++)
                want = want << 8 | (unsigned long) pz_number (1, &missing);
        } else if (kind == PZ_ZIP) {
            want = pz_head.check;
            size = pz_head.size;
            compressed = pz_head.packed;
            if (pz_head.later) {
                want = (unsigned long) pz_number (4, &missing);
                if (want == 0x08074b50)
                    want = (unsigned long) pz_number (4, &missing);
                compressed = pz_number (pz_head.large ? 8 : 4, &missing);
                size = pz_number (pz_head.large ? 8 : 4, &missing);
            }
        } else {
            want = (unsigned long) pz_number (4, &missing);
            size = total >> 32 << 32 | pz_number (4, &missing);
        }
        if (missing || want != check || size != total || compressed != packed) {
            PZ_SKIP ("%s: corrupted%s -- %s", pz_input, kind == PZ_ZIP ? " entry" : "",
                     missing ? "missing trailer" : want != check ? kind == PZ_ZLIB ? "adler32 mismatch" : "crc32 mismatch"
                                                                 : "length mismatch");
            return 1;
        }
        if (kind == PZ_ZIP) {
            uint32_t sig = (uint32_t) pz_number (4, &missing);
            if (pz_list && pz_verbose > 1)
                pz_zip_comment (check, sig);
            if (sig == 0x04034b50) {
                pz_warn ("warning: ", "%s: entries after the first were ignored", pz_input);
                pz_keep = 1;
            }
        }
        if (pz_list)
            pz_show (kind, check, parts ? 0 : pz_head.when, packed, total, 0, parts ? "<...>" : shown);
        if (!parts)
            all_check = check;
        else if (kind == PZ_ZLIB)
            all_check = adler32_combine (all_check, check, (z_off_t) total);
        else
            all_check = crc32_combine (all_check, check, (z_off_t) total);
        all_packed += packed;
        all += total;
        parts++;
        if (kind == PZ_ZIP || (!pz_have && !pz_fill ()))
            break;
        char *comment = pz_head.comment;
        pz_head.comment = NULL;
        int next = kind == PZ_GZIP ? pz_get_head () : PZ_UNKNOWN;
        free (pz_head.comment);
        pz_head.comment = comment;
        if (next == PZ_OK && pz_head.kind != 3)
            continue;
        if (next == PZ_PLAIN && pz_force && pz_stdout && pz_mode == PZ_EXPAND)
            pz_copy ();
        else if (pz_verbose > 1 || kind == PZ_ZLIB)
            pz_warn ("warning: ", "%s: trailing junk was ignored", pz_input);
        break;
    }
    if (pz_list && parts > 1)
        pz_show (-1, all_check, 0, all_packed, all, 0, "(total)");
    return 0;
}

/* May the file PATH, which exists, be written? */
static int
pz_overwrite (const char *path)
{
    int c, answer;

    if (pz_force)
        return 1;
    if (pz_verbose && isatty (0)) {
        fprintf (stderr, "%s exists -- overwrite (y/n)? ", path);
        fflush (stderr);
        while ((answer = c = getchar ()) == ' ' || c == '\t')
            ;
        while (c != '\n' && c != EOF)
            c = getchar ();
        if (answer == 'y' || answer == 'Y')
            return 1;
    }
    PZ_SKIP ("%s exists", path);
    return 0;
}

static void pz_process (const char *path);

static void
pz_folder (const char *path)
{
    DIR *dir = opendir (path);
    char **names = NULL;
    size_t n = 0;

    if (!dir) {
        PZ_SKIP ("%s: %s", path, strerror (errno));
        return;
    }
    for (struct dirent *e; (e = readdir (dir));) {
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, ".."))
            continue;
        if (n % 64 == 0)
            names = xrealloc (names, (n + 64) * sizeof *names);
        names[n++] = savestring (e->d_name);
    }
    closedir (dir);
    for (size_t i = 0; i < n; i++) {
        char *inner = xmalloc (strlen (path) + strlen (names[i]) + 2);
        sprintf (inner, "%s%s%s", path, path[strlen (path) - 1] == '/' ? "" : "/", names[i]);
        pz_process (inner);
        free (inner);
        free (names[i]);
    }
    free (names);
}

/* Do what was asked with the file PATH, or with stdin if it is NULL. */
static void
pz_process (const char *path)
{
    struct stat st = { 0 };
    int wrong = 0, links = 0, replace = pz_force;
    int keep = pz_keep;
    size_t stem = 0;
    time_t own = 0;

    pz_input = path ? path : "<stdin>";
    if (path) {
        if (lstat (path, &st)) {
            if (errno == ENOENT && (pz_list || pz_mode != PZ_COMPRESS)) {
                char *alt = xmalloc (strlen (path) + 5);
                for (size_t i = 0; i < sizeof suffixes / sizeof *suffixes; i++) {
                    strcat (strcpy (alt, path), suffixes[i]);
                    if (!lstat (alt, &st)) {
                        pz_process (alt);
                        free (alt);
                        return;
                    }
                }
                free (alt);
            }
            if (errno == ENOENT || errno == ENOTDIR)
                PZ_SKIP ("%s does not exist", path);
            else
                PZ_SKIP ("%s: %s", path, strerror (errno));
            return;
        }
        own = st.st_mtime;              /* also of a link */
        int symlink = S_ISLNK (st.st_mode);
        if (symlink) {
            if (!pz_force && !pz_stdout) {
                PZ_SKIP ("%s is a symbolic link", path);
                return;
            }
            if (stat (path, &st)) {
                PZ_SKIP ("%s does not exist", path);
                return;
            }
        }
        if (S_ISDIR (st.st_mode)) {
            if (pz_recursive && !symlink)
                pz_folder (path);
            else
                PZ_SKIP ("%s is a directory", path);
            return;
        }
        int to_file = !pz_stdout && !pz_list && pz_mode != PZ_TEST;
        if (!S_ISREG (st.st_mode) && !S_ISFIFO (st.st_mode)) {
            PZ_SKIP ("%s is a special file or device", path);
            return;
        }
        links = st.st_nlink > 1 && !pz_force && !pz_keep && to_file;
        stem = pz_stem (path);
        if (pz_mode == PZ_COMPRESS && !pz_list && !pz_force) {
            size_t n = strlen (path), m = strlen (pz_suffix);
            if (n >= m && !strcmp (path + n - m, pz_suffix)) {
                int status = pz_status;
                PZ_SKIP ("%s ends with %s", path, pz_suffix);
                pz_status = status;
                return;
            }
        }
        if (pz_mode == PZ_EXPAND && to_file && !stem) {
            PZ_SKIP ("%s does not have compressed suffix", path);
            return;
        }
        pz_in = open (path, O_RDONLY | O_CLOEXEC);
        if (pz_in < 0)
            pz_abort (errno, "read error on %s (%s)", path, strerror (errno));
    } else {
        pz_in = 0;
        if (!fstat (0, &st) && S_ISREG (st.st_mode))
            own = st.st_mtime;
    }
    pz_have = 0;
    pz_read_bytes = 0;
    int plain = 0;
    if (pz_mode != PZ_COMPRESS || pz_list) {
        int what = pz_get_head ();
        if ((what == PZ_PLAIN || what == PZ_EMPTY) && pz_force && pz_stdout && pz_mode == PZ_EXPAND && !pz_list) {
            if (what == PZ_EMPTY)
                goto end;
            plain = 1;
        } else if (what != PZ_OK && !(what == PZ_METHOD && pz_list && pz_mode != PZ_TEST)) {
            PZ_SKIP (what == PZ_BAD_CRC ? "%s corrupt: header crc error" :
                     what == PZ_EMPTY ? "%s empty" : what == PZ_METHOD ? "%s unknown compression method" : "%s unrecognized format",
                     pz_input);
            goto end;
        }
    }
    char *shown = NULL;
    if (pz_list) {
        if (pz_head.name)
            shown = savestring (pz_head.name);
        else {
            shown = savestring (path ? path : "<stdin>");
            if (stem)
                strcpy (shown + stem, !strcmp (path + stem, ".tgz") ? ".tar" : "");
        }
        if (pz_mode == PZ_TEST)
            pz_expand (shown);
        else
            pz_show_quickly (shown);
        free (shown);
        fflush (stdout);
        goto end;
    }
    if (pz_mode == PZ_TEST) {
        pz_expand (pz_input);
        goto end;
    }
    time_t when = own;
    if (pz_stdout || !path) {
        pz_output = savestring ("<stdout>");
        pz_out = 1;
        if (pz_mode == PZ_COMPRESS && !pz_force && isatty (1))
            pz_abort (EINVAL, "trying to write compressed data to a terminal (use -f to force)");
    } else {
        if (pz_mode == PZ_COMPRESS) {
            pz_output = xmalloc (strlen (path) + strlen (pz_suffix) + 1);
            strcat (strcpy (pz_output, path), pz_suffix);
        } else {
            const char *name = pz_restore & 1 && pz_head.name && *pz_base (pz_head.name) ? pz_base (pz_head.name) : NULL;
            size_t folder = (size_t) (pz_base (path) - path);
            pz_output = xmalloc (strlen (path) + (name ? strlen (name) : 0) + 5);
            if (name)
                sprintf (pz_output, "%.*s%s", (int) folder, path, name);
            else
                sprintf (pz_output, "%.*s%s", (int) stem, path, !strcmp (path + stem, ".tgz") ? ".tar" : "");
            if (pz_restore & 2 && pz_head.when)
                when = pz_head.when;
        }
        struct stat dest;
        if (lstat (pz_output, &dest) == 0) {
            if (!pz_overwrite (pz_output)) {
                free (pz_output);
                pz_output = NULL;
                goto end;
            }
            if (st.st_dev == dest.st_dev && st.st_ino == dest.st_ino) {
                PZ_SKIP ("%s is the input file", pz_output);
                free (pz_output);
                pz_output = NULL;
                goto end;
            }
            replace = 1;
        }
        /* Publish only a complete stream. A forced overwrite must not
           truncate a linked file or lose the old output on a bad CRC. */
        size_t dir = (size_t) (pz_base (pz_output) - pz_output);
        static const char pattern[] = ".pigz.XXXXXX";
        char *temp = xmalloc (dir + sizeof pattern);
        memcpy (temp, pz_output, dir);
        memcpy (temp + dir, pattern, sizeof pattern);
        pz_out = bos_temp_open (temp);
        if (pz_out < 0)
            pz_abort (errno, "write error on %s (%s)", pz_output, strerror (errno));
        pz_unfinished = temp;
    }
    if (pz_verbose > 1) {
        fprintf (stderr, "%s to %s ", pz_input, pz_output);
        fflush (stderr);
    }
    if (plain)
        pz_copy ();
    else if (pz_mode == PZ_COMPRESS)
        pz_compress (path ? pz_base (path) : NULL, when);
    else
        wrong = pz_expand (pz_input);
    if (pz_verbose > 1)
        putc ('\n', stderr);
    if (!wrong && pz_unfinished) {
        struct timespec times[2] = { st.st_atim, { when, 0 } };
        if (pz_sync && fsync (pz_out))
            pz_abort (errno, "sync error on %s (%s)", pz_output, strerror (errno));
        if (fchown (pz_out, st.st_uid, st.st_gid))
            st.st_mode &= ~(mode_t) (S_ISUID | S_ISGID);
        fchmod (pz_out, st.st_mode & 07777);
        if (S_ISREG (st.st_mode))
            futimens (pz_out, times);
    }
    if (pz_unfinished) {
        if (close (pz_out))
            pz_abort (errno, "write error on %s (%s)", pz_output, strerror (errno));
        if (!wrong && (replace ? rename (pz_unfinished, pz_output) : bos_rename_noreplace (pz_unfinished, pz_output)))
            pz_abort (errno, "write error on %s (%s)", pz_output, strerror (errno));
        if (wrong)
            unlink (pz_unfinished);
        bos_temp_done (pz_unfinished);
        free (pz_unfinished);
        pz_unfinished = NULL;
        if (!wrong && !pz_keep) {
            if (links)
                pz_warn ("", "%s has hard links -- not unlinking", path);
            else
                unlink (path);
        }
    }
    free (pz_output);
    pz_output = NULL;
end:
    pz_keep = keep;
    if (path)
        close (pz_in);
}

/* ---- options ---- */

static const struct { const char *name; char letter; } pz_longs[] = {
    { "LZW", 'Z' }, { "lzw", 'Z' }, { "bits", 'Z' }, { "ascii", 'a' },
    { "alias", 'A' }, { "best", '9' }, { "blocksize", 'b' }, { "comment", 'C' }, { "decompress", 'd' }, { "fast", '1' },
    { "first", 'F' }, { "force", 'f' }, { "help", 'h' }, { "huffman", 'H' }, { "independent", 'i' }, { "iterations", 'I' },
    { "keep", 'k' }, { "license", 'L' }, { "list", 'l' }, { "maxsplits", 'J' }, { "name", 'N' }, { "no-name", 'n' },
    { "no-time", 'm' }, { "oneblock", 'O' }, { "processes", 'p' }, { "quiet", 'q' }, { "recursive", 'r' }, { "rle", 'U' },
    { "rsyncable", 'R' }, { "silent", 'q' }, { "stdout", 'c' }, { "suffix", 'S' }, { "synchronous", 'Y' }, { "test", 't' },
    { "time", 'M' }, { "to-stdout", 'c' }, { "uncompress", 'd' }, { "verbose", 'v' }, { "version", 'V' }, { "zip", 'K' },
    { "zlib", 'z' }
};

static size_t
pz_count (const char *text)
{
    size_t value = 0;

    if (!*text)
        pz_abort (EINVAL, "internal error: empty parameter");
    for (const char *p = text; *p; p++) {
        if (*p < '0' || *p > '9' || value > (SIZE_MAX - (size_t) (*p - '0')) / 10)
            pz_abort (EINVAL, "invalid numeric parameter: %s", text);
        value = value * 10 + (size_t) (*p - '0');
    }
    return value;
}

static void
pz_help (void)
{
    fflush (stdout);
    fputs ("Usage: pigz [options] [files ...]\n"
           "Compress each file to file.gz with several threads and remove it, or stdin\n"
           "to stdout without files.\n\n"
           "Options:\n"
           "  -0 to -9, -11        how hard to try (default 6); 11 is the same as 9\n"
           "  --fast, --best       the same as -1 and -9\n"
           "  -d, --decompress     expand files (as unpigz does)\n"
           "  -t, --test           only see whether they can be expanded\n"
           "  -l, --list           show sizes and names; with -t: exactly, -v: more\n"
           "  -c, --stdout         write to stdout and keep the files\n"
           "  -k, --keep           keep the files\n"
           "  -f, --force          overwrite files, follow links, write to a terminal\n"
           "  -r, --recursive      do so with all files in folders\n"
           "  -p, --processes n    use so many threads (default: one for each processor)\n"
           "  -b, --blocksize k    each compresses so many KiB at a time (default 128)\n"
           "  -i, --independent    use nothing of the blocks before\n"
           "  -R, --rsyncable      let the content decide where blocks end\n"
           "  -H, --huffman        no search for repeated text\n"
           "  -U, --rle            search only for repeated bytes\n"
           "  -z, --zlib           write zlib data (.zz)\n"
           "  -K, --zip            write a zip archive with one file (.zip)\n"
           "  -A, --alias name     the name in such an archive of stdin\n"
           "  -C, --comment text   store a comment\n"
           "  -S, --suffix .suf    the suffix in place of .gz\n"
           "  -n, --no-name        do not store the name and the time\n"
           "  -N, --name           store them; with -d: use those that are stored\n"
           "  -m, -T, --no-time    do not store the time, or do not set it\n"
           "  -M, --time           store it, or set it\n"
           "  -Y, --synchronous    wait until files are on the disk\n"
           "  -q, --quiet          no messages\n"
           "  -v, --verbose        name each file\n"
           "  -F, -I n, -J n, -O   accepted, for -11\n"
           "  -L, --license        show the licence\n"
           "  -V, --version        show the version\n"
           "  -h, --help           show this help\n"
           "  --                   only files after this\n", stderr);
    _exit (pz_status);
}

static void
pz_option (int letter, const char *value)
{
    size_t n;

    switch (letter) {
    case 'a': pz_abort (EINVAL, "invalid option: no ascii conversion: -a");
    case 'Z': pz_abort (EINVAL, "invalid option: LZW output not supported: -Z");
    case 'A': pz_alias = value; break;
    case 'b':
        n = pz_count (value);
        if (n < 32)
            pz_abort (EINVAL, "block size too small (must be >= 32K)");
        if (n > 524288)
            pz_abort (EINVAL, "block size too large: %s", value);
        pz_block = n * 1024;
        break;
    case 'C': pz_comment = value; break;
    case 'c': pz_stdout = 1; break;
    case 'd': pz_mode = PZ_EXPAND; break;
    case 'F': case 'O': break;
    case 'f': pz_force = 1; break;
    case 'H': pz_strategy = Z_HUFFMAN_ONLY; break;
    case 'h': if (pz_verbose) pz_help (); break;
    case 'I': case 'J': pz_count (value); break;
    case 'i': pz_alone = 1; break;
    case 'K': pz_format = PZ_ZIP; pz_suffix = ".zip"; break;
    case 'k': pz_keep = 1; break;
    case 'L': puts ("pigz of bash-os, under the MIT licence"); fflush (stdout); _exit (0);
    case 'l': pz_list = 1; break;
    case 'M': pz_save |= 2; pz_restore |= 2; break;
    case 'T': case 'm': pz_save &= ~2; pz_restore &= ~2; break;
    case 'N': pz_save = pz_restore = 3; break;
    case 'n': pz_save = pz_restore = 0; break;
    case 'p':
        n = pz_count (value);
        if ((int) n < 1)
            pz_abort (EINVAL, "invalid number of processes: %s", value);
        if (n > (INT_MAX - 3) / 2)
            pz_abort (EINVAL, "too many processes: %s", value);
        pz_threads = n > 1024 ? 1024 : (int) n;
        break;
    case 'q': pz_verbose = 0; break;
    case 'R': pz_rsync = 1; break;
    case 'r': pz_recursive = 1; break;
    case 'S':
        if (!*value)
            pz_abort (EINVAL, "suffix cannot be empty");
        pz_suffix = value;
        break;
    case 't': pz_mode = PZ_TEST; break;
    case 'U': pz_strategy = Z_RLE; break;
    case 'V':
        puts ("pigz 2.8");
        if (pz_verbose > 1)
            printf ("zlib %s\n", zlibVersion ());
        fflush (stdout);
        _exit (0);
    case 'v': pz_verbose++; break;
    case 'Y': pz_sync = 1; break;
    case 'z': pz_format = PZ_ZLIB; pz_suffix = ".zz"; break;
    }
}

/* Take the options in WORDS, and drop them from it. SOURCE: the variable that
   they come from. */
static int
pz_options (int n, char **words, const char *source)
{
    int left = 0, only_names = 0;

    for (int i = 0; i < n; i++) {
        const char *w = words[i];
        if (only_names || w[0] != '-' || !w[1]) {
            if (source)
                pz_abort (EINVAL, "cannot provide files in %s environment variable", source);
            words[left++] = !only_names && !strcmp (w, "-") ? NULL : words[i];
            continue;
        }
        if (w[1] == '-' && !w[2]) {
            only_names = 1;
            continue;
        }
        char one[2] = "";
        const char *letters = w + 1;
        if (w[1] == '-') {
            for (size_t k = 0; k < sizeof pz_longs / sizeof *pz_longs; k++)
                if (!strcmp (pz_longs[k].name, w + 2))
                    one[0] = pz_longs[k].letter;
            if (!*one)
                pz_abort (EINVAL, "invalid option: %s", w);
            letters = one;
        }
        for (const char *p = letters; *p; p++) {
            if (*p >= '0' && *p <= '9') {
                size_t level = 0;
                while (*p >= '0' && *p <= '9' && level < 1000)
                    level = level * 10 + (size_t) (*p++ - '0');
                p--;
                if (level > 9 && level != 11)
                    pz_abort (EINVAL, "only levels 0..9 and 11 are allowed");
                pz_level = level > 9 ? 9 : (int) level;
            } else if (strchr ("AbCIJpS", *p)) {
                if (p[1] && (*p == 'C' || *p == 'S'))
                    pz_abort (EINVAL, "invalid usage: -%c must be followed by space", *p);
                if (p[1] || (i + 1 < n && words[i + 1][0] != '-')) {
                    pz_option (*p, p[1] ? p + 1 : words[++i]);
                    break;
                }
                pz_abort (EINVAL, "missing parameter after -%c", *p);
            } else if (strchr ("acdFfHhiKkLlMmNnOqRrtTUVvYzZ", *p))
                pz_option (*p, NULL);
            else
                pz_abort (EINVAL, "invalid option: -%c", *p);
        }
    }
    return left;
}

static void
pz_variable (const char *name)
{
    char *text = getenv (name);
    int n = 0;

    if (!text)
        return;
    char **words = xmalloc ((strlen (text) / 2 + 2) * sizeof *words);
    text = savestring (text);
    for (char *w = strtok (text, " \t\n"); w; w = strtok (NULL, " \t\n"))
        words[n++] = w;
    pz_options (n, words, name);
    free (words);
}

static void
pz_main (int argc, char **argv)
{
    long cpus = sysconf (_SC_NPROCESSORS_ONLN);

#ifdef M_ARENA_MAX
    /* glibc would reserve 64 MB of address space for each thread, which
       "ulimit -v" counts. This process is pigz's own. */
    mallopt (M_ARENA_MAX, 1);
#endif
    pz_name = pz_base (argv[0]);
    pz_threads = cpus > 0 ? (int) cpus : 8;
    bos_pipe_as_given ();
    pz_variable ("GZIP");
    pz_variable ("PIGZ");
    if (!strcmp (pz_name, "unpigz"))
        pz_mode = PZ_EXPAND;
    int n = pz_options (argc - 1, argv + 1, NULL);
    if (argc == 1 && pz_verbose && isatty (pz_mode == PZ_COMPRESS ? 1 : 0))
        pz_help ();
    if (!n)
        pz_process (NULL);
    for (int i = 0; i < n; i++) {
        if (i == 1 && pz_stdout && pz_mode == PZ_COMPRESS && !pz_list && pz_format == PZ_ZIP)
            pz_warn ("warning: ", "output will be concatenated zip files -- %s will not be able to extract", pz_name);
        pz_process (argv[1 + i]);
    }
    fflush (stdout);
    _exit (pz_status);
}

int
pigz_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, pz_main);
}

char *pigz_doc[] = {
    "Compress each FILE to FILE.gz with several threads, or stdin to stdout.",
    "",
    "The files are the same as those of gzip, and most of its options are here.",
    "\"pigz --help\" lists all options.",
    "",
    "Options:",
    "  -d    expand files (as unpigz does)",
    "  -t    only see whether they can be expanded",
    "  -l    show sizes and names",
    "  -c    write to stdout and keep the files",
    "  -k    keep the files",
    "  -f    overwrite files, follow links, write to a terminal",
    "  -r    do so with all files in folders",
    "  -p N  use N threads (default: one for each processor)",
    "  -0 to -9  how hard to try (default 6)",
    "",
    "Exit Status:",
    "0; 1 if a file was left out; the number of the error if one ends the command.",
    (char *) NULL
};

struct builtin pigz_struct = {
    "pigz", pigz_builtin, BUILTIN_ENABLED, pigz_doc, "pigz [-0..-9|-11] [-cdfHhikKlmMnNqrRtTUvVYz] [-p N] [-b KIB] [-S SUFFIX] [-A NAME] [-C TEXT] [FILE...]", 0
};
