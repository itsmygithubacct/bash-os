/* SPDX-License-Identifier: MIT */
/* _git/odb.c — git objects: hashing and loose storage.
 *
 * The lookup across loose objects, packs and alternates is in store.c; this
 * file is the loose object format and the hashing that names an object.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <ctype.h>
#include <stdint.h>
#include <limits.h>
#include <zlib.h>

/* sha1dc — collision-detecting SHA-1. Vendored under _sha1dc/, flattened
   to builtins/_sha1dc_*.{c,h} by stage-helpers.py at build time. */
#include "_sha1dc_sha1.h"

#include "loadables.h"

#include "odb.h"
#include "lock.h"

const char *
bgit_type_name (enum bgit_type t)
{
    switch (t) {
    case BGIT_BLOB:   return "blob";
    case BGIT_TREE:   return "tree";
    case BGIT_COMMIT: return "commit";
    case BGIT_TAG:    return "tag";
    default:          return "unknown";
    }
}

int
bgit_type_valid_name (const char *name)
{
    return (strcmp (name, "blob") == 0
            || strcmp (name, "tree") == 0
            || strcmp (name, "commit") == 0
            || strcmp (name, "tag") == 0);
}

int
bgit_type_printable (const char *name)
{
    if (!name || !*name)
        return 0;
    for (const unsigned char *p = (const unsigned char *) name; *p; p++)
        if (*p <= ' ' || *p == 0x7f)
            return 0;
    return 1;
}

int
bgit_all_hex (const char *s)
{
    if (!s || !*s)
        return 0;
    for (const char *p = s; *p; p++)
        if (!isxdigit ((unsigned char) *p))
            return 0;
    return 1;
}

void
bgit_sha_to_hex (const unsigned char *sha, char *out)
{
    /* One table lookup per byte, the form index.c used. */
    static const char pairs[] =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
        "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
    for (int i = 0; i < 20; i++)
        memcpy (out + 2*i, pairs + 2*sha[i], 2);
    out[40] = '\0';
}

/* What a hexadecimal digit is worth, or -1. */
static int
bgit_hex_digit (unsigned char c)
{
    static const signed char worth[256] = {
        ['0'] = 1, ['1'] = 2, ['2'] = 3, ['3'] = 4, ['4'] = 5, ['5'] = 6,
        ['6'] = 7, ['7'] = 8, ['8'] = 9, ['9'] = 10,
        ['a'] = 11, ['b'] = 12, ['c'] = 13, ['d'] = 14, ['e'] = 15, ['f'] = 16,
        ['A'] = 11, ['B'] = 12, ['C'] = 13, ['D'] = 14, ['E'] = 15, ['F'] = 16,
    };
    return worth[c] - 1;
}

int
bgit_hex_to_sha (const char *hex, unsigned char *sha)
{
    for (int i = 0; i < 20; i++) {
        int hi = bgit_hex_digit ((unsigned char) hex[2*i]);
        int lo = hi < 0 ? -1 : bgit_hex_digit ((unsigned char) hex[2*i+1]);
        if (lo < 0) return -1;
        sha[i] = (unsigned char) ((hi << 4) | lo);
    }
    return hex[40] ? -1 : 0;
}

long
bgit_parse_header (const unsigned char *data, size_t len,
                   enum bgit_type *type, size_t *payload_size)
{
    /* Find space. */
    size_t i = 0;
    while (i < len && data[i] != ' ') i++;
    if (i >= len) return -1;
    if (i == 4 && memcmp (data, "blob", 4) == 0)        *type = BGIT_BLOB;
    else if (i == 4 && memcmp (data, "tree", 4) == 0)   *type = BGIT_TREE;
    else if (i == 6 && memcmp (data, "commit", 6) == 0) *type = BGIT_COMMIT;
    else if (i == 3 && memcmp (data, "tag", 3) == 0)    *type = BGIT_TAG;
    else                                                return -1;
    /* Parse size up to NUL. */
    size_t j = i + 1;
    size_t sz = 0;
    if (j >= len || data[j] < '0' || data[j] > '9') return -1;
    if (data[j] == '0' && j + 1 < len && data[j + 1] != '\0') return -1;
    while (j < len && data[j] != '\0') {
        if (data[j] < '0' || data[j] > '9') return -1;
        size_t digit = (size_t) (data[j] - '0');
        if (sz > (SIZE_MAX - digit) / 10) return -1;
        sz = sz * 10 + digit;
        j++;
    }
    if (j >= len || j >= LONG_MAX) return -1;
    *payload_size = sz;
    return (long) (j + 1);
}

int
bgit_sha1 (const unsigned char *data, size_t n, unsigned char digest[20])
{
    SHA1_CTX ctx;
    SHA1DCInit (&ctx);
    SHA1DCSetSafeHash (&ctx, 0);   /* always emit canonical SHA-1 */
    SHA1DCUpdate (&ctx, (const char *) data, n);
    return SHA1DCFinal (digest, &ctx) == 0 ? 0 : -1;
}

/* bgit_sha1 for bytes at any address. sha1dc loads whole words straight
   from its input, so an unaligned range is hashed through an aligned copy. */
static int
bgit_sha1_unaligned (const unsigned char *data, size_t n,
                     unsigned char digest[20])
{
    uint32_t bounce[1024];
    SHA1_CTX ctx;
    if ((uintptr_t) data % sizeof (uint32_t) == 0)
        return bgit_sha1 (data, n, digest);
    SHA1DCInit (&ctx);
    SHA1DCSetSafeHash (&ctx, 0);
    while (n > 0) {
        size_t k = n > sizeof bounce ? sizeof bounce : n;
        memcpy (bounce, data, k);
        SHA1DCUpdate (&ctx, (const char *) bounce, k);
        data += k;
        n -= k;
    }
    return SHA1DCFinal (digest, &ctx) == 0 ? 0 : -1;
}

int
bgit_fd_spans_add (struct bgit_fd_spans *spans, unsigned long long off,
                   const void *bytes, size_t n)
{
    const unsigned char *p = bytes;
    while (n > 0) {
        size_t len = n > BGIT_FD_SPAN_MAX ? BGIT_FD_SPAN_MAX : n;
        struct bgit_fd_span *s;
        if (spans->n == spans->cap) {
            size_t nc = spans->cap ? spans->cap * 2 : 64;
            struct bgit_fd_span *nv;
            if (nc < spans->cap || nc > SIZE_MAX / sizeof *nv) {
                errno = ENOMEM;
                return -1;
            }
            nv = realloc (spans->v, nc * sizeof *nv);
            if (!nv) return -1;
            spans->v = nv;
            spans->cap = nc;
        }
        s = &spans->v[spans->n];
        s->off = off;
        s->len = len;
        if (bgit_sha1_unaligned (p, len, s->sha) < 0) {
            errno = EINVAL;
            return -1;
        }
        spans->n++;
        off += len;
        p += len;
        n -= len;
    }
    return 0;
}

static int
bgit_fd_span_end_cmp (const void *a, const void *b)
{
    const struct bgit_fd_span *x = a, *y = b;
    unsigned long long ex = x->off + x->len, ey = y->off + y->len;
    return ex < ey ? -1 : ex > ey;
}

/* The pass reads into a window that keeps the last BGIT_FD_SPAN_MAX bytes
   of the previous read, so a span ending in a read lies wholly in it. */
int
bgit_sha1_fd (int fd, unsigned long long n, unsigned char digest[20],
              struct bgit_fd_spans *spans, int *changed)
{
    enum { WIN = 16 * BGIT_FD_SPAN_MAX };
    SHA1_CTX ctx;
    unsigned char *win;
    unsigned long long wstart = 0, wend = 0, end = n;
    size_t next = 0, nspans = spans ? spans->n : 0;
    *changed = 0;
    for (size_t i = 0; i < nspans; i++) {
        const struct bgit_fd_span *s = &spans->v[i];
        if (s->len == 0 || s->len > BGIT_FD_SPAN_MAX ||
            s->off > ULLONG_MAX - s->len) {
            errno = EINVAL;
            return -1;
        }
        if (s->off + s->len > end) end = s->off + s->len;
    }
    if (nspans > 1)
        qsort (spans->v, nspans, sizeof *spans->v, bgit_fd_span_end_cmp);
    win = malloc (WIN);
    if (!win) return -1;
    SHA1DCInit (&ctx);
    SHA1DCSetSafeHash (&ctx, 0);
    while (wend < end) {
        size_t keep, chunk;
        ssize_t r;
        off_t pos = (off_t) wend;
        if (pos < 0 || (unsigned long long) pos != wend) {
            errno = EOVERFLOW;
            goto fail;
        }
        if (wend - wstart > BGIT_FD_SPAN_MAX) {
            memmove (win, win + (size_t) (wend - wstart) - BGIT_FD_SPAN_MAX,
                     BGIT_FD_SPAN_MAX);
            wstart = wend - BGIT_FD_SPAN_MAX;
        }
        keep = (size_t) (wend - wstart);
        chunk = WIN - keep;
        if (end - wend < chunk) chunk = (size_t) (end - wend);
        r = pread (fd, win + keep, chunk, pos);
        if (r < 0) {
            if (errno == EINTR) continue;
            goto fail;
        }
        if (r == 0) {
            errno = EIO;
            goto fail;
        }
        if (wend < n)
            SHA1DCUpdate (&ctx, (const char *) win + keep,
                          n - wend < (unsigned long long) r
                          ? (size_t) (n - wend) : (size_t) r);
        wend += (unsigned long long) r;
        for (; next < nspans; next++) {
            const struct bgit_fd_span *s = &spans->v[next];
            unsigned char got[20];
            if (s->off + s->len > wend) break;
            if (s->off < wstart ||
                bgit_sha1_unaligned (win + (size_t) (s->off - wstart), s->len,
                                     got) < 0 ||
                memcmp (got, s->sha, 20) != 0)
                *changed = 1;
        }
    }
    free (win);
    return SHA1DCFinal (digest, &ctx) == 0 ? 0 : -1;
fail:
    free (win);
    return -1;
}

int
bgit_deflate (const unsigned char *data, size_t n, int level,
              unsigned char **out, size_t *out_len)
{
    z_stream s = {0};
    if (deflateInit (&s, level) != Z_OK) return -1;
    size_t cap = deflateBound (&s, n);
    unsigned char *buf = malloc (cap);
    if (!buf) { deflateEnd (&s); return -1; }
    s.next_in = (unsigned char *) data;
    s.avail_in = (uInt) n;
    s.next_out = buf;
    s.avail_out = (uInt) cap;
    int rc = deflate (&s, Z_FINISH);
    if (rc != Z_STREAM_END) {
        free (buf);
        deflateEnd (&s);
        return -1;
    }
    *out = buf;
    *out_len = cap - s.avail_out;
    deflateEnd (&s);
    return 0;
}

int
bgit_read_loose_at (const char *objects_dir, const char *sha,
                    unsigned char **out, size_t *out_len)
{
    if (!sha || strlen (sha) != 40) return -1;
    char path[4096];
    if (snprintf (path, sizeof path, "%s/%c%c/%s", objects_dir,
                  sha[0], sha[1], sha + 2) >= (int) sizeof path)
        return -1;
    int fd = open (path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat (fd, &st) < 0 || st.st_size < 0) { close (fd); return -1; }
    unsigned char *raw = malloc ((size_t) st.st_size ? (size_t) st.st_size : 1);
    if (!raw) { close (fd); return -1; }
    ssize_t got = 0;
    while (got < st.st_size) {
        ssize_t r = read (fd, raw + got, (size_t) (st.st_size - got));
        if (r < 0) {
            if (errno == EINTR) continue;
            free (raw); close (fd); return -1;
        }
        if (r == 0) break;
        got += r;
    }
    close (fd);

    /* Inflate. Loose objects use zlib format (window bits 15). */
    z_stream s = {0};
    if (inflateInit (&s) != Z_OK) {
        free (raw);
        return -1;
    }
    s.next_in = raw;
    s.avail_in = (uInt) got;
    size_t cap = (size_t) got * 4 + 256;
    unsigned char *buf = malloc (cap);
    if (!buf) { free (raw); inflateEnd (&s); return -1; }
    size_t total = 0;
    int z_rc;
    do {
        if (total + 4096 > cap) {
            cap = cap * 2 + 4096;
            unsigned char *nb = realloc (buf, cap);
            if (!nb) { free (buf); free (raw); inflateEnd (&s); return -1; }
            buf = nb;
        }
        s.next_out = buf + total;
        s.avail_out = (uInt) (cap - total);
        z_rc = inflate (&s, Z_NO_FLUSH);
        if (z_rc != Z_OK && z_rc != Z_STREAM_END) {
            free (buf); free (raw); inflateEnd (&s); return -1;
        }
        total = cap - s.avail_out;
    } while (z_rc != Z_STREAM_END);
    int behind = s.avail_in > 0;
    inflateEnd (&s);
    free (raw);
    if (behind) {
        /* Nobody writes that: the file was damaged. */
        fflush (stdout);
        fprintf (stderr, "error: garbage at end of loose object '%s'\n", sha);
        free (buf);
        return -1;
    }
    *out = buf;
    *out_len = total;
    return 0;
}

/* The objects written but not named yet. */
static struct bgit_loose_held {
    char *tmp, *path;
} *bgit_loose_held;
static size_t bgit_loose_n, bgit_loose_cap;
static int bgit_loose_holding;

int
bgit_loose_hold (void)
{
    int before = bgit_loose_holding;
    bgit_loose_holding = 1;
    return before;
}

/* All are written before the first of them is seen onto the disk here: a file
   system with a journal writes that once then for all, not once for each. */
int
bgit_loose_settle_with (int with, const char *name, int part)
{
    int rc = 0, batch = bgit_loose_n && bgit_sync_batch ();
    bgit_loose_holding = 0;
    if (with >= 0 && bgit_loose_n && bgit_sync_wanted (part)) sync_file_range (with, 0, 0, SYNC_FILE_RANGE_WRITE);
    for (size_t i = 0; i < bgit_loose_n && !rc; i++) {
        const char *tmp = bgit_loose_held[i].tmp;
        int fd = open (tmp, O_RDONLY | O_CLOEXEC);
        if (fd < 0 || ((!batch || bgit_sync_begin (fd) < 0) && bgit_sync (fd, BGIT_SYNC_LOOSE) < 0)) {
            builtin_error ("fdatasync %s: %s", tmp, strerror (errno));
            rc = -1;
        }
        if (fd >= 0) close (fd);
    }
    if (batch && !rc) {
        /* The folder of the objects: the last one's, without its two digits. */
        char dir[4096];
        snprintf (dir, sizeof dir, "%s", bgit_loose_held[bgit_loose_n - 1].path);
        for (int up = 0; up < 2; up++) *strrchr (dir, '/') = '\0';
        if (bgit_sync_all (dir) < 0) {
            builtin_error ("fsync in %s: %s", dir, strerror (errno));
            rc = -1;
        }
    }
    if (with >= 0 && !rc && bgit_sync (with, part) < 0) {
        builtin_error ("fdatasync %s: %s", name, strerror (errno));
        rc = -1;
    }
    for (size_t i = 0; i < bgit_loose_n; i++) {
        struct bgit_loose_held *held = &bgit_loose_held[i];
        if (!rc && rename (held->tmp, held->path) < 0) {
            builtin_error ("rename %s -> %s: %s", held->tmp, held->path,
                           strerror (errno));
            rc = -1;
        }
        if (rc) unlink (held->tmp);
        free (held->tmp);
        free (held->path);
    }
    free (bgit_loose_held);
    bgit_loose_held = NULL;
    bgit_loose_n = bgit_loose_cap = 0;
    return rc;
}

int
bgit_loose_settle (void)
{
    return bgit_loose_settle_with (-1, NULL, 0);
}

/* Note a written object for later. Returns 0 when it has to be done now. */
static int
bgit_loose_note (int fd, const char *tmp, const char *path)
{
    if (!bgit_loose_holding || !bgit_sync_wanted (BGIT_SYNC_LOOSE)) return 0;
    if (bgit_loose_n == bgit_loose_cap) {
        size_t cap = bgit_loose_cap ? bgit_loose_cap * 2 : 64;
        struct bgit_loose_held *grown = realloc (bgit_loose_held, cap * sizeof *grown);
        if (!grown) return 0;
        bgit_loose_held = grown;
        bgit_loose_cap = cap;
    }
    struct bgit_loose_held *held = &bgit_loose_held[bgit_loose_n];
    held->tmp = strdup (tmp);
    held->path = strdup (path);
    if (!held->tmp || !held->path) {
        free (held->tmp);
        free (held->path);
        return 0;
    }
    bgit_loose_n++;
    /* The disk can begin with it. */
    sync_file_range (fd, 0, 0, SYNC_FILE_RANGE_WRITE);
    return 1;
}

int
bgit_write_loose_at (const char *objects_dir, const char *sha,
                     const unsigned char *deflated, size_t dlen)
{
    char dir[4096], path[4096], tmp[4096];
    bgit_mkdir (objects_dir);
    snprintf (dir, sizeof dir, "%s/%c%c", objects_dir, sha[0], sha[1]);
    snprintf (path, sizeof path, "%s/%s", dir, sha + 2);
    /* If already present, success. */
    struct stat st;
    if (stat (path, &st) == 0) {
        /* Written anew is in use anew: a gc must not take it for an old one. */
        utimensat (AT_FDCWD, path, NULL, 0);
        return 0;
    }
    if (bgit_mkdir (dir) < 0 && errno != EEXIST) {
        builtin_error ("mkdir %s: %s", dir, strerror (errno));
        return -1;
    }
    /* The name under which gc looks for what a stopped command left. */
    snprintf (tmp, sizeof tmp, "%s/tmp_obj_XXXXXX", dir);
    int fd = mkstemp (tmp);
    if (fd < 0) {
        builtin_error ("mkstemp %s: %s", tmp, strerror (errno));
        return -1;
    }
    /* Nobody writes it again. */
    fchmod (fd, bgit_file_mode (0444));
    bgit_share (tmp);
    size_t off = 0;
    while (off < dlen) {
        ssize_t w = write (fd, deflated + off, dlen - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            builtin_error ("write %s: %s", tmp, strerror (errno));
            close (fd); unlink (tmp);
            return -1;
        }
        off += w;
    }
    if (bgit_loose_note (fd, tmp, path)) {
        close (fd);
        return 0;
    }
    if (bgit_sync (fd, BGIT_SYNC_LOOSE) < 0) {
        builtin_error ("fdatasync %s: %s", tmp, strerror (errno));
        close (fd); unlink (tmp);
        return -1;
    }
    close (fd);
    if (rename (tmp, path) < 0) {
        builtin_error ("rename %s -> %s: %s", tmp, path, strerror (errno));
        unlink (tmp);
        return -1;
    }
    return 0;
}

int
bgit_object_id (enum bgit_type type, const unsigned char *content, size_t len,
                unsigned char digest[20])
{
    char header[64];
    int n = snprintf (header, sizeof header, "%s %zu", bgit_type_name (type), len);
    SHA1_CTX ctx;
    SHA1DCInit (&ctx);
    SHA1DCSetSafeHash (&ctx, 0);
    SHA1DCUpdate (&ctx, header, (size_t) n + 1);
    if (len) SHA1DCUpdate (&ctx, (const char *) content, len);
    return SHA1DCFinal (digest, &ctx) == 0 ? 0 : -1;
}

int
bgit_write_object (const char *objects_dir, const char *type,
                   const unsigned char *content, size_t clen, int do_write,
                   char sha_hex[41])
{
    /* Header: "TYPE LEN\0" */
    char hdr[64];
    int hl = snprintf (hdr, sizeof hdr, "%s %zu", type, clen);
    if (hl <= 0 || hl >= (int) sizeof hdr) return -1;
    size_t pre_len = (size_t) hl + 1 + clen;  /* +1 for NUL */
    unsigned char *pre = malloc (pre_len);
    if (!pre) { builtin_error ("malloc"); return -1; }
    memcpy (pre, hdr, (size_t) hl);
    pre[hl] = '\0';
    memcpy (pre + hl + 1, content, clen);

    unsigned char digest[20];
    int collision = bgit_sha1 (pre, pre_len, digest);
    bgit_sha_to_hex (digest, sha_hex);
    if (collision < 0) {
        free (pre);
        builtin_error ("sha1dc: collision attempt detected for %s — refusing to write", sha_hex);
        return -1;
    }

    if (do_write) {
        unsigned char *deflated;
        size_t dlen;
        /* As git: quickly for now; a pack is made with more care. */
        if (bgit_deflate (pre, pre_len, Z_BEST_SPEED, &deflated, &dlen) < 0) {
            free (pre);
            builtin_error ("deflate failed");
            return -1;
        }
        free (pre);
        int rc = bgit_write_loose_at (objects_dir, sha_hex, deflated, dlen);
        free (deflated);
        return rc;
    }
    free (pre);
    return 0;
}

int
bgit_slurp_fd (int fd, unsigned char **out, size_t *out_len)
{
    size_t cap = 8192, n = 0;
    unsigned char *buf = malloc (cap);
    if (!buf) return -1;
    ssize_t r;
    while ((r = read (fd, buf + n, cap - n)) > 0) {
        n += r;
        if (n == cap) {
            cap *= 2;
            unsigned char *nb = realloc (buf, cap);
            if (!nb) { free (buf); return -1; }
            buf = nb;
        }
    }
    if (r < 0) { free (buf); return -1; }
    *out = buf;
    *out_len = n;
    return 0;
}

int
bgit_slurp_file (const char *path, unsigned char **out, size_t *out_len)
{
    int fd = open (path, O_RDONLY);
    if (fd < 0) {
        builtin_error ("hash: %s: %s", path, strerror (errno));
        return -1;
    }

    /* As much as the file says it has and one more, so that the end is seen
       with the second read; what it says need not be so. */
    struct stat st;
    size_t cap = 8192, n = 0;
    if (fstat (fd, &st) == 0 && S_ISREG (st.st_mode) && st.st_size > 0 &&
        (uintmax_t) st.st_size < SIZE_MAX / 4)
        cap = (size_t) st.st_size + 1;
    unsigned char *buf = malloc (cap);
    if (!buf) { close (fd); return -1; }

    ssize_t r;
    while ((r = read (fd, buf + n, cap - n)) > 0) {
        n += r;
        if (n == cap) {
            cap *= 2;
            unsigned char *nb = realloc (buf, cap);
            if (!nb) { free (buf); close (fd); return -1; }
            buf = nb;
        }
    }
    close (fd);
    if (r < 0) {
        builtin_error ("hash: %s: %s", path, strerror (errno));
        free (buf);
        return -1;
    }

    *out = buf;
    *out_len = n;
    return 0;
}
