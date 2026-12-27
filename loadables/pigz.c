/* SPDX-License-Identifier: MIT */
/* pigz, unpigz: gzip with several threads. Written for bash-os from the manual
   page, RFC 1950 to 1952, the zip format and the observed behaviour of pigz
   2.8. */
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
#include "gzip-stream.h"
#include "run-apart.h"

#define PZ_WINDOW 32768

enum { PZ_GZIP, PZ_ZLIB, PZ_ZIP };
enum { PZ_COMPRESS, PZ_EXPAND, PZ_TEST };

static const char *pz_name = "pigz";
static int pz_status, pz_mode, pz_format, pz_level = 6, pz_strategy = Z_DEFAULT_STRATEGY;
static int pz_stdout, pz_keep, pz_force, pz_list, pz_recursive, pz_alone, pz_rsync, pz_sync;
static int pz_save = 3;                 /* 1: the name, 2: the time */
static int pz_restore = 2;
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
static int
pz_get (void)
{
    if (!pz_have && !pz_fill ())
        return -1;
    pz_have--;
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
};

static struct pz_job *pz_jobs;
static size_t pz_njobs, pz_given, pz_taken;
static pthread_mutex_t pz_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pz_work = PTHREAD_COND_INITIALIZER, pz_done = PTHREAD_COND_INITIALIZER;

/* With -R: the end of the first part of DATA that content alone decides, so
   that a change moves only the ends near it; 0 without one. */
static size_t
pz_cut (const unsigned char *data, size_t size)
{
    unsigned hash = 0;

    for (size_t i = 0; i < size; i++) {
        hash = (hash << 1 ^ data[i]) & 0xfff;
        if (hash == 0x7ff && i >= 12)
            return i + 1;
    }
    return 0;
}

static void
pz_deflate (z_stream *z, struct pz_job *j, int flush)
{
    int state;

    do {
        if (j->made == j->room) {
            j->room = j->room * 2 + 1024;
            j->out = xrealloc (j->out, j->room);
        }
        z->next_out = j->out + j->made;
        z->avail_out = (uInt) (j->room - j->made);
        state = deflate (z, flush);
        j->made = j->room - z->avail_out;
    } while (z->avail_out == 0 || (flush == Z_FINISH && state != Z_STREAM_END));
}

static void
pz_compress_job (struct pz_job *j, z_stream *z)
{
    size_t at = 0;

    deflateReset (z);
    if (j->known && !pz_alone)
        deflateSetDictionary (z, j->dictionary, (uInt) j->known);
    j->made = 0;
    if (pz_rsync)
        for (size_t n; (n = pz_cut (j->in + at, j->size - at));) {
            z->next_in = j->in + at;
            z->avail_in = (uInt) n;
            pz_deflate (z, j, pz_alone ? Z_FULL_FLUSH : Z_SYNC_FLUSH);
            at += n;
        }
    z->next_in = j->in + at;
    z->avail_in = (uInt) (j->size - at);
    pz_deflate (z, j, j->last ? Z_FINISH : Z_SYNC_FLUSH);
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
    size_t first = 0, next = 0, over = 0;
    int end = 0;

    *total = 0;
    *check = pz_format == PZ_ZLIB ? 1 : 0;
    if (!pz_jobs) {
        pz_njobs = pz_threads > 1 ? (size_t) pz_threads * 2 : 1;
        pz_jobs = xmalloc (pz_njobs * sizeof *pz_jobs);
        for (size_t i = 0; i < pz_njobs; i++) {
            pz_jobs[i].in = NULL;
            pz_jobs[i].out = NULL;
            pz_jobs[i].room = 0;
        }
        pz_start_deflate (&own);
    }
    next = first = pz_given;
    unsigned char *rest = pz_rsync ? xmalloc (pz_block) : NULL;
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
            n_ahead = 0;
            if (rest && j->size == pz_block) {  /* let the content end this block as well */
                size_t at = 0;
                for (size_t n; (n = pz_cut (j->in + at, j->size - at));)
                    at += n;
                over = at ? j->size - at : 0;
                memcpy (rest, j->in + j->size - over, over);
                j->size -= over;
                memcpy (ahead, rest, over);
                n_ahead = over;
            }
            n_ahead += pz_read (ahead + n_ahead, pz_block - n_ahead);
            end = j->last = n_ahead == 0;
            memcpy (j->dictionary, window, known);
            j->known = known;
            if (j->size >= PZ_WINDOW) {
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
                if (pthread_create (&id, &small, pz_thread, NULL))
                    pz_threads = started;
                else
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
    free (rest);
    return made;
}

/* ---- the formats ---- */

static unsigned char pz_text[131072];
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
        return 0x210000;                /* 1980-01-01 */
    return (uint32_t) (t->tm_year - 80) << 25 | (uint32_t) (t->tm_mon + 1) << 21 | (uint32_t) t->tm_mday << 16
           | (uint32_t) t->tm_hour << 11 | (uint32_t) t->tm_min << 5 | (uint32_t) t->tm_sec >> 1;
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
        if (pz_comment)
            pz_puts (pz_comment, n_comment + 1);
        pz_send ();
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
    if (large || start >= 0xffffffff) {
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
    pz_put (1, 2);
    pz_put (1, 2);
    pz_put (size, 4);
    pz_put (start, 4);
    pz_put (0, 2);
    pz_send ();
}

/* What a header tells. */
static struct {
    int kind;                           /* a PZ_ format, or 3 for that of compress */
    int later;                          /* zip: the sizes come after the data */
    int large;                          /* ... and have eight bytes */
    char *name;
    time_t when;
    unsigned long check;
    uint64_t size, packed;
} pz_head;

enum { PZ_OK, PZ_EMPTY, PZ_UNKNOWN, PZ_METHOD };

static char *
pz_get_name (size_t size, int *missing)
{
    size_t n = 0, room = 0;
    char *name = NULL;

    for (int c = 1; size-- && c;) {
        c = pz_get ();
        if (c < 0) {
            *missing = 1;
            break;
        }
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

/* Read the header of the input. */
static int
pz_get_head (void)
{
    int missing = 0, a = pz_get (), b, flags;

    free (pz_head.name);
    memset (&pz_head, 0, sizeof pz_head);
    if (a < 0)
        return PZ_EMPTY;
    b = pz_get ();
    if (b < 0)
        return PZ_UNKNOWN;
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
        if ((a << 8 | b) % 31 || (a & 15) != 8 || a >> 4 > 7)
            return PZ_UNKNOWN;
        pz_head.kind = PZ_ZLIB;
        return b & 32 ? PZ_METHOD : PZ_OK;
    }
    pz_head.kind = PZ_GZIP;
    int method = pz_get ();
    flags = pz_get ();
    if (method < 0 || flags < 0)
        return PZ_UNKNOWN;
    if (method != 8)
        return PZ_METHOD;
    if (flags & 0xe0)
        return PZ_UNKNOWN;
    pz_head.when = (time_t) (uint32_t) pz_number (4, &missing);
    pz_number (2, &missing);
    if (flags & 4)
        for (size_t n = (size_t) pz_number (2, &missing); n-- && !missing;)
            pz_get ();
    if (flags & 8)
        pz_head.name = pz_get_name (SIZE_MAX, &missing);
    if (flags & 16)
        free (pz_get_name (SIZE_MAX, &missing));
    if (flags & 2)
        pz_number (2, &missing);
    return missing ? PZ_UNKNOWN : PZ_OK;
}

/* Expand deflate data. NULL, or what is wrong with it. */
static const char *
pz_inflate (uint64_t *packed, uint64_t *total, unsigned long *check)
{
    static unsigned char made[131072];
    static char why[200];
    z_stream z = { 0 };
    int state = Z_OK;

    if (inflateInit2 (&z, -15) != Z_OK)
        pz_abort (ENOMEM, "not enough memory");
    *packed = *total = 0;
    *check = pz_head.kind == PZ_ZLIB ? 1 : 0;
    while (state != Z_STREAM_END) {
        if (!pz_have && !pz_fill ()) {
            inflateEnd (&z);
            return "incomplete deflate data";
        }
        z.next_in = pz_next;
        z.avail_in = (uInt) pz_have;
        do {
            z.next_out = made;
            z.avail_out = sizeof made;
            state = inflate (&z, Z_NO_FLUSH);
            size_t n = sizeof made - z.avail_out;
            if (state == Z_MEM_ERROR)
                pz_abort (ENOMEM, "not enough memory");
            if (state == Z_DATA_ERROR || state == Z_NEED_DICT) {
                snprintf (why, sizeof why, "invalid deflate data (%s)", z.msg ? z.msg : "needs a dictionary");
                inflateEnd (&z);
                return why;
            }
            *check = pz_head.kind == PZ_ZLIB ? adler32 (*check, made, (uInt) n) : crc32 (*check, made, (uInt) n);
            *total += n;
            if (pz_mode == PZ_EXPAND)
                pz_write (made, n);
        } while (z.avail_out == 0 && state != Z_STREAM_END);
        *packed += pz_have - z.avail_in;
        pz_next = z.next_in;
        pz_have = z.avail_in;
    }
    inflateEnd (&z);
    return NULL;
}

/* ---- lists ---- */

static void
pz_when (time_t when)
{
    char text[40] = "------ -----";
    time_t now = time (NULL);

    if (when)
        strftime (text, sizeof text, now - when > 15778476 || when > now ? "%b %e  %Y" : "%b %e %H:%M", localtime (&when));
    printf ("%s  ", text);
}

static void
pz_show (int kind, unsigned long check, time_t when, uint64_t packed, uint64_t total, int guess, const char *name)
{
    static const char *const kinds[] = { "gzip 8", "zlib 8", "zip  8", "lzw   " };

    if (pz_verbose < 1)
        return;
    if (!pz_titles++)
        printf ("%scompressed   original reduced  name\n", pz_verbose > 1 ? "method    check    timestamp    " : "");
    if (pz_verbose > 1) {
        if (kind < 0)
            printf ("        %08lx%16s", check, "");
        else {
            if (kind == 3 || (kind == PZ_ZIP && guess && !check))
                printf ("%s  --------  ", kinds[kind]);
            else
                printf ("%s  %08lx  ", kinds[kind], check);
            pz_when (when);
        }
    }
    printf ("%10llu ", (unsigned long long) packed);
    /* Deflate data of that size does not come from so little. */
    if (guess && (!packed || packed > total + total / 8 + 12))
        printf ("%10llu?  unk    %s\n", (unsigned long long) total, name);
    else
        printf ("%10llu  %5.1f%%  %s\n", (unsigned long long) total,
                100.0 * ((double) total - (double) packed) / (double) total, name);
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
        do
            for (; pz_have; pz_have--) {
                memmove (tail, tail + 1, 7);
                tail[7] = *pz_next++;
            }
        while (pz_fill ());
        size = pz_read_bytes;
    }
    size_t trailer = pz_head.kind == PZ_GZIP ? 8 : pz_head.kind == PZ_ZLIB ? 4 : 0;
    uint64_t packed = size > head + trailer ? size - head - trailer : 0, total = 0;
    unsigned long check = 0;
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

/* The part of NAME before the suffix of a compressed file, or 0. */
static size_t
pz_stem (const char *name)
{
    static const char *const suffixes[] = { ".z", "-z", "_z", ".Z", ".gz", "-gz", ".zz", "-zz", ".zip", ".ZIP", ".tgz" };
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

/* Expand, test or list the input, whose header is read. 0 if all is well. */
static int
pz_expand (const char *shown)
{
    uint64_t packed, total, all_packed = 0, all = 0;
    unsigned long check, all_check = 0;
    int parts = 0;

    if (pz_head.kind == 3) {
        const unsigned char magic[] = { 0x1f, 0x9d };
        unsigned char *rest = xmalloc (pz_have + 2);
        memcpy (rest, magic, 2);
        memcpy (rest + 2, pz_next, pz_have);
        size_t n = pz_have + 2;
        pz_have = 0;
        int wrong = bgz_unlzw (pz_in, pz_mode == PZ_EXPAND ? pz_out : -1, pz_input, rest, n);
        free (rest);
        return wrong;
    }
    for (;;) {
        int kind = pz_head.kind, missing = 0;
        const char *why = pz_inflate (&packed, &total, &check);
        if (why) {
            PZ_SKIP ("%s: corrupted -- %s", pz_input, why);
            return 1;
        }
        unsigned long want;
        uint64_t size = total;
        if (kind == PZ_ZLIB) {
            want = 0;
            for (int i = 0; i < 4; i++)
                want = want << 8 | (unsigned long) pz_number (1, &missing);
        } else if (kind == PZ_ZIP) {
            want = pz_head.check;
            size = pz_head.size;
            if (pz_head.later) {
                want = (unsigned long) pz_number (4, &missing);
                if (want == 0x08074b50)
                    want = (unsigned long) pz_number (4, &missing);
                pz_number (pz_head.large ? 8 : 4, &missing);
                size = pz_number (pz_head.large ? 8 : 4, &missing);
            }
        } else {
            want = (unsigned long) pz_number (4, &missing);
            size = total >> 32 << 32 | pz_number (4, &missing);
        }
        if (missing || want != check || size != total) {
            PZ_SKIP ("%s: corrupted -- %s", pz_input,
                     missing ? "missing trailer" : want != check ? kind == PZ_ZLIB ? "adler32 mismatch" : "crc32 mismatch"
                                                                 : "length mismatch");
            return 1;
        }
        if (pz_list)
            pz_show (kind, check, parts ? 0 : pz_head.when, packed, total, 0, parts ? "<...>" : shown);
        all_check = parts ? crc32_combine (all_check, check, (z_off_t) total) : check;
        all_packed += packed;
        all += total;
        parts++;
        if (!pz_have && !pz_fill ())
            break;
        if (kind == PZ_ZIP) {
            if (pz_have < 3 || pz_next[0] != 'P' || pz_next[1] != 'K' || pz_next[2] != 1)
                pz_warn ("warning: ", "%s: entries after the first were ignored", pz_input);
            break;
        }
        if (kind != PZ_GZIP || pz_get_head () != PZ_OK || pz_head.kind != PZ_GZIP) {
            if (pz_verbose > 1)
                pz_warn ("warning: ", "%s: trailing junk was ignored", pz_input);
            break;
        }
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
    if (isatty (0)) {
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
    int wrong = 0, links = 0;
    size_t stem = 0;
    time_t own = 0;

    pz_input = path ? path : "<stdin>";
    if (path) {
        if (lstat (path, &st)) {
            if (errno == ENOENT || errno == ENOTDIR)
                PZ_SKIP ("%s does not exist", path);
            else
                PZ_SKIP ("%s: %s", path, strerror (errno));
            return;
        }
        own = st.st_mtime;              /* also of a link */
        if (S_ISLNK (st.st_mode)) {
            if (!pz_force && !pz_stdout && !pz_list && pz_mode != PZ_TEST) {
                PZ_SKIP ("%s is a symbolic link", path);
                return;
            }
            if (stat (path, &st)) {
                PZ_SKIP ("%s does not exist", path);
                return;
            }
        }
        if (S_ISDIR (st.st_mode)) {
            if (pz_recursive)
                pz_folder (path);
            else
                PZ_SKIP ("%s is a directory", path);
            return;
        }
        int to_file = !pz_stdout && !pz_list && pz_mode != PZ_TEST;
        if (!S_ISREG (st.st_mode) && !pz_force && to_file) {
            PZ_SKIP ("%s is a special file", path);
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
        if (what == PZ_UNKNOWN && pz_force && pz_stdout && pz_mode == PZ_EXPAND && pz_read_bytes <= sizeof pz_buffer) {
            pz_have += (size_t) (pz_next - pz_buffer);
            pz_next = pz_buffer;
            plain = 1;                  /* as it is */
        } else if (what != PZ_OK) {
            PZ_SKIP (what == PZ_EMPTY ? "%s empty" : what == PZ_METHOD ? "%s unknown compression method" : "%s unrecognized format",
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
                shown[stem] = '\0';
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
            pz_abort (1, "trying to write compressed data to a terminal (use -f to force)");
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
            if (pz_restore & 1 && pz_head.when)
                when = pz_head.when;
        }
        pz_out = open (pz_output, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (pz_out < 0 && errno == EEXIST) {
            if (!pz_overwrite (pz_output)) {
                free (pz_output);
                pz_output = NULL;
                goto end;
            }
            pz_out = open (pz_output, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        }
        if (pz_out < 0)
            pz_abort (errno, "write error on %s (%s)", pz_output, strerror (errno));
        pz_unfinished = pz_output;
    }
    if (pz_verbose > 1) {
        fprintf (stderr, "%s to %s ", pz_input, pz_output);
        fflush (stderr);
    }
    if (plain)
        do
            pz_write (pz_next, pz_have);
        while (pz_fill ());
    else if (pz_mode == PZ_COMPRESS)
        pz_compress (path ? pz_base (path) : NULL, when);
    else
        wrong = pz_expand (pz_input);
    if (pz_verbose > 1)
        putc ('\n', stderr);
    if (wrong && pz_unfinished)
        unlink (pz_unfinished);
    if (!wrong && pz_unfinished) {
        struct timespec times[2] = { st.st_atim, { when, 0 } };
        if (pz_sync)
            fsync (pz_out);
        if (fchown (pz_out, st.st_uid, st.st_gid))
            st.st_mode &= ~(mode_t) (S_ISUID | S_ISGID);
        fchmod (pz_out, st.st_mode & 07777);
        if (pz_mode == PZ_COMPRESS || pz_restore & 2)
            futimens (pz_out, times);
    }
    if (pz_unfinished) {
        if (close (pz_out))
            pz_abort (errno, "write error on %s (%s)", pz_output, strerror (errno));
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
    if (path)
        close (pz_in);
}

/* ---- options ---- */

static const struct { const char *name; char letter; } pz_longs[] = {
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
        pz_abort (EINVAL, "invalid numeric parameter: %s", text);
    for (const char *p = text; *p; p++) {
        if (*p < '0' || *p > '9' || value > SIZE_MAX / 16)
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
           "  -m, --no-time        do not store the time, or do not set it\n"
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
    case 'A': pz_alias = value; break;
    case 'b':
        n = pz_count (value);
        if (n < 32)
            pz_abort (EINVAL, "block size too small (must be >= 32K)");
        if (n > 900000)
            pz_abort (EINVAL, "block size too large: %s", value);
        pz_block = n * 1024;
        break;
    case 'C': pz_comment = value; break;
    case 'c': pz_stdout = 1; break;
    case 'd': pz_mode = pz_mode == PZ_TEST ? PZ_TEST : PZ_EXPAND; break;
    case 'F': case 'O': break;
    case 'f': pz_force = 1; break;
    case 'H': pz_strategy = Z_HUFFMAN_ONLY; break;
    case 'h': pz_help ();
    case 'I': case 'J': pz_count (value); break;
    case 'i': pz_alone = 1; break;
    case 'K': pz_format = PZ_ZIP; pz_suffix = ".zip"; break;
    case 'k': pz_keep = 1; break;
    case 'L': puts ("pigz of bash-os, under the MIT licence"); fflush (stdout); _exit (0);
    case 'l': pz_list = 1; break;
    case 'M': pz_save |= 2; pz_restore |= 2; break;
    case 'm': pz_save &= ~2; pz_restore &= ~2; break;
    case 'N': pz_save = pz_restore = 3; break;
    case 'n': pz_save = pz_restore = 0; break;
    case 'p':
        n = pz_count (value);
        if (!n)
            pz_abort (EINVAL, "invalid number of processes: %s", value);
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
            words[left++] = words[i];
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
                if (p[1] || i + 1 < n) {
                    pz_option (*p, p[1] ? p + 1 : words[++i]);
                    break;
                }
                pz_abort (EINVAL, letters == one ? "missing parameter after %s" : "missing parameter after -%s",
                          letters == one ? w : p);
            } else if (strchr ("cdFfHhiKkLlMmNnOqRrtUVvYz", *p))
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
    char *text = getenv (name), *words[256];
    int n = 0;

    if (!text)
        return;
    text = savestring (text);
    for (char *w = strtok (text, " \t\n"); w && n < 256; w = strtok (NULL, " \t\n"))
        words[n++] = w;
    pz_options (n, words, name);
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
    if (!strncmp (pz_name, "un", 2) || !strncmp (pz_name, "gun", 3))
        pz_mode = PZ_EXPAND;
    bos_pipe_as_given ();
    pz_variable ("GZIP");
    pz_variable ("PIGZ");
    int n = pz_options (argc - 1, argv + 1, NULL);
    if (!n && isatty (pz_mode == PZ_COMPRESS && !pz_list ? 1 : 0) && !pz_force && pz_mode == PZ_COMPRESS && !pz_list)
        pz_help ();
    if (!n)
        pz_process (NULL);
    for (int i = 0; i < n; i++)
        pz_process (strcmp (argv[1 + i], "-") ? argv[1 + i] : NULL);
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
    "pigz", pigz_builtin, BUILTIN_ENABLED, pigz_doc, "pigz [-0..-9] [-cdfhikKlmnNqrRtvVz] [-p N] [-b KIB] [-S SUFFIX] [FILE...]", 0
};
