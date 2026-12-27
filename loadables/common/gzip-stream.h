/* SPDX-License-Identifier: MIT */
/* Bounded gzip streams shared by gzip and tar. No external compressor. */
#ifndef BASHOS_GZIP_STREAM_H
#define BASHOS_GZIP_STREAM_H
#include <zlib.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include "utility-signal.h"

/* The output for messages, if gzip itself writes it. */
static const char *bgz_out_name;

/* tar -z: the compressor is a program of its own, which a closed pipe ends. */
static int bgz_as_child;

static int bgz_write(int fd, const unsigned char *p, size_t len)
{
    if (fd < 0) return 0; /* gzip -t */
    while (len) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (n <= 0) {
            int failed = n ? errno : EIO;
            if (bgz_as_child && failed == EPIPE) {
                builtin_error("Child returned status 141");
                builtin_error("Error is not recoverable: exiting now");
                return 1;
            }
            if (bgz_out_name) fputc('\n', stderr);
            builtin_error("%s: %s", bgz_out_name ? bgz_out_name : "write", strerror(failed));
            return 1;
        }
        p += n; len -= (size_t)n;
    }
    return 0;
}

/* rsyncable (gzip --rsyncable): end the deflate block, byte-aligned, at
   content-defined points, as GNU gzip does, so a local change to the input
   changes only the compressed bytes up to the next point past the 32 KiB
   window. A point is where the sum of the last BGZ_RSYNC_WIN input bytes is
   a multiple of BGZ_RSYNC_WIN (GNU's rule), except where the byte entering
   the window equals the one leaving it, so long runs of one value (zeros)
   do not make a point at every byte. */
#define BGZ_RSYNC_WIN 4096
static int bgz_encode_flags(int in, int out, int level, const char *name, unsigned long mtime, int rsyncable)
{
    z_stream z = {0};
    /* Written when it is full and at the end, never the header alone: who reads
       only that much would else be gone before the rest comes. */
    enum { ROOM = 262144 };
    unsigned char *dst = malloc(ROOM);
    if (!dst) { builtin_error("out of memory"); return 1; }
    if (deflateInit2(&z, level, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        builtin_error("cannot initialize gzip compressor"); free(dst); return 1;
    }
    z.next_out = dst; z.avail_out = ROOM;
    gz_header header = {0};
    header.os = 3; header.time = mtime; header.name = (Bytef *)name;
    deflateSetHeader(&z, &header);
    unsigned char src[32768];
    unsigned char window[BGZ_RSYNC_WIN];
    unsigned long rsum = 0, seen = 0;
    int rc = 0, done = 0;
    while (!done) {
        ssize_t n = bos_read (in, src, sizeof src);
        if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (n < 0) { builtin_error("read: %s", strerror(errno)); rc = 1; break; }
        size_t pos = 0;
        do {
            /* With rsyncable, feed the input up to each sync point and flush there. */
            size_t take = (size_t)n - pos;
            int flush = n ? Z_NO_FLUSH : Z_FINISH, status;
            if (rsyncable && n) {
                size_t i = pos;
                for (; i < (size_t)n; i++) {
                    unsigned char c = src[i], old = window[seen % BGZ_RSYNC_WIN];
                    int full = seen >= BGZ_RSYNC_WIN;
                    if (full) rsum -= old;
                    window[seen % BGZ_RSYNC_WIN] = c; rsum += c; seen++;
                    if (seen >= BGZ_RSYNC_WIN && rsum % BGZ_RSYNC_WIN == 0 && !(full && c == old)) {
                        i++; flush = Z_SYNC_FLUSH; break;
                    }
                }
                take = i - pos;
            }
            z.next_in = src + pos; z.avail_in = (uInt)take;
            pos += take;
            int full;
            do {
                status = deflate(&z, flush);
                if (status != Z_OK && status != Z_STREAM_END && status != Z_BUF_ERROR) { rc = 1; break; }
                full = !z.avail_out;
                if (full || status == Z_STREAM_END) {
                    if (bgz_write(out, dst, ROOM - z.avail_out)) { rc = 1; break; }
                    z.next_out = dst; z.avail_out = ROOM;
                }
            } while (z.avail_in || full || (!n && status != Z_STREAM_END));
        } while (!rc && pos < (size_t)n);
        if (rc) break;
        done = !n;
    }
    deflateEnd(&z);
    free(dst);
    return rc;
}

static inline int bgz_encode(int in, int out, int level, const char *name, unsigned long mtime)
{
    return bgz_encode_flags(in, out, level, name, mtime, 0);
}

/* bgz_decode results besides 0 and 1 (an error, already reported): every
   member decoded, then bytes that are not another member followed. GNU gzip
   ignores trailing garbage with a warning (exit status 2) and trailing zero
   bytes silently (warning only under -v). */
#define BGZ_TRAILING_GARBAGE 2
/* Set when the input ended inside a member. */
static int bgz_cut;
#define BGZ_TRAILING_ZEROS 3

/* At a member boundary, make at least two bytes available unless EOF comes
   first. Returns the bytes available, or -1 after a read error. */
static long bgz_fill2(int in, z_stream *z, unsigned char *src, size_t size)
{
    while (z->avail_in < 2) {
        if (z->avail_in) memmove(src, z->next_in, z->avail_in);
        z->next_in = src;
        ssize_t n = bos_read (in, src + z->avail_in, size - z->avail_in);
        if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (n < 0) { builtin_error("read: %s", strerror(errno)); return -1; }
        if (!n) break;
        z->avail_in += (uInt)n;
    }
    return (long)z->avail_in;
}

/* NAME, when given, prefixes the diagnostics as gzip does ("NAME: ..."). */
static int bgz_decode_named(int in, int out, unsigned long *mtime, const char *name,
                            const unsigned char *prefix, size_t prefix_len)
{
    const char *sep = name ? ": " : "";
    if (!name) name = "";
    z_stream z = {0};
    if (inflateInit2(&z, 15 + 16) != Z_OK) {
        builtin_error("cannot initialize gzip decompressor"); return 1;
    }
    unsigned char src[32768], dst[32768];
    gz_header header = {0};
    inflateGetHeader(&z, &header);
    int rc = 0, ended = 0, first = 1;
    if (prefix_len) {
        memcpy(src, prefix, prefix_len);
        z.next_in = src; z.avail_in = (uInt)prefix_len;
    }
    for (;;) {
        if (ended) {
            /* After a member: EOF, the next member, zero padding or garbage. */
            long avail = bgz_fill2(in, &z, src, sizeof src);
            if (avail < 0) { rc = 1; break; }
            if (!avail) break;
            if (z.next_in[0] == 0) {
                for (;;) {
                    while (z.avail_in && !z.next_in[0]) { z.next_in++; z.avail_in--; }
                    if (z.avail_in) break;
                    ssize_t n = bos_read (in, src, sizeof src);
                    if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
                    if (n < 0) { builtin_error("read: %s", strerror(errno)); rc = 1; break; }
                    if (!n) break;
                    z.next_in = src; z.avail_in = (uInt)n;
                }
                if (!rc) rc = z.avail_in ? BGZ_TRAILING_GARBAGE : BGZ_TRAILING_ZEROS;
                break;
            }
            if (avail < 2) {
                if (*name) fputc('\n', stderr);   /* gzip's blank line before the error */
                builtin_error("%s%sunexpected end of file", name, sep); bgz_cut = 1; rc = 1; break;
            }
            if (z.next_in[0] != 0x1f || z.next_in[1] != 0x8b) { rc = BGZ_TRAILING_GARBAGE; break; }
            /* Concatenated gzip members are a single decompressed stream. */
            Bytef *next = z.next_in; uInt remaining = z.avail_in;
            inflateReset(&z);
            z.next_in = next; z.avail_in = remaining;
            ended = 0;
        }
        if (!z.avail_in) {
            ssize_t n = bos_read (in, src, sizeof src);
            if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
            if (n < 0) { builtin_error("read: %s", strerror(errno)); rc = 1; break; }
            if (!n) {
                if (*name) fputc('\n', stderr);
                builtin_error("%s%sunexpected end of file", name, sep); bgz_cut = 1; rc = 1; break;
            }
            z.next_in = src; z.avail_in = (uInt)n;
        }
        z.next_out = dst; z.avail_out = sizeof dst;
        int status = inflate(&z, Z_NO_FLUSH);
        if (first && header.done) { if (mtime) *mtime = header.time; first = 0; }
        if (bgz_write(out, dst, sizeof dst - z.avail_out)) { rc = 1; break; }
        if (status == Z_STREAM_END) ended = 1;
        else if (status != Z_OK && status != Z_BUF_ERROR) {
            builtin_error("%s%sinvalid gzip data: %s", name, sep, z.msg ? z.msg : "decompression failed"); rc = 1; break;
        }
        else if (status == Z_BUF_ERROR && z.avail_in) {
            builtin_error("%s%sinvalid gzip data", name, sep); rc = 1; break;
        }
    }
    inflateEnd(&z);
    return rc;
}

static inline int bgz_decode(int in, int out, unsigned long *mtime)
{
    return bgz_decode_named(in, out, mtime, NULL, NULL, 0);
}
#include <stdlib.h>
/* compress(1)'s LZW (magic 1f 9d), as gunzip reads it: codes of 9 bits
   up to the header's maximum, read in groups of that many bytes, with
   code 256 clearing the table in block mode. HEAD holds the first USED
   bytes, already read. */
static inline int bgz_unlzw(int in, int out, const char *name, const unsigned char *head, size_t used)
{
    unsigned char *data = NULL; size_t len = used, cap = used + 65536;
    unsigned short *prefix = NULL; unsigned char *suffix = NULL, *stack = NULL, *obuf = NULL;
    int rc = 1;
    if (!(data = malloc(cap))) goto nomem;
    memcpy(data, head, used);
    for (;;) {
        if (len == cap) {
            unsigned char *nd = realloc(data, cap *= 2);
            if (!nd) goto nomem;
            data = nd;
        }
        ssize_t n = bos_read (in, data + len, cap - len);
        if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (n < 0) { builtin_error("read: %s", strerror(errno)); goto done; }
        if (!n) break;
        len += (size_t)n;
    }
    if (len < 3) { builtin_error("%s: unexpected end of file", name); bgz_cut = 1; goto done; }
    int maxbits = data[2] & 0x1f, block = data[2] & 0x80;
    if ((data[2] & 0x60) || maxbits < 9 || maxbits > 16) {
        builtin_error("%s: compressed with %d bits, can only handle 16 bits", name, maxbits); goto done;
    }
    long maxmax = 1L << maxbits;
    prefix = calloc((size_t)maxmax, sizeof *prefix); suffix = malloc((size_t)maxmax);
    stack = malloc((size_t)maxmax + 1); obuf = malloc(32768);
    if (!prefix || !suffix || !stack || !obuf) goto nomem;
    for (int i = 0; i < 256; i++) suffix[i] = (unsigned char)i;
    unsigned long long total = (unsigned long long)(len - 3) * 8, pos = 0, base = 0;
    const unsigned char *bits = data + 3;
    int n_bits = 9; long maxcode = (1L << n_bits) - 1, free_ent = block ? 257 : 256, oldcode = -1;
    int finchar = 0; size_t opos = 0;
    while (pos + (unsigned)n_bits <= total) {
        if (free_ent > maxcode) {
            /* A wider code starts at the next group of the old width. */
            unsigned long long g = (unsigned long long)n_bits * 8;
            pos = base + (pos - base + g - 1) / g * g; base = pos;
            n_bits++;
            maxcode = n_bits == maxbits ? maxmax : (1L << n_bits) - 1;
            continue;
        }
        size_t byte = (size_t)(pos >> 3);
        unsigned long w = bits[byte] | (unsigned long)(byte + 1 < len - 3 ? bits[byte + 1] : 0) << 8 |
                          (unsigned long)(byte + 2 < len - 3 ? bits[byte + 2] : 0) << 16;
        long code = (long)((w >> (pos & 7)) & ((1UL << n_bits) - 1));
        pos += (unsigned)n_bits;
        if (oldcode == -1) {
            if (code >= 256) { builtin_error("%s: corrupt input.", name); goto done; }
            obuf[opos++] = (unsigned char)(finchar = (int)(oldcode = code));
            continue;
        }
        if (code == 256 && block) {
            memset(prefix, 0, 256 * sizeof *prefix);
            free_ent = 256;
            unsigned long long g = (unsigned long long)n_bits * 8;
            pos = base + (pos - base + g - 1) / g * g; base = pos;
            n_bits = 9; maxcode = (1L << n_bits) - 1;
            continue;
        }
        long incode = code; size_t sp = 0;
        if (code >= free_ent) {
            if (code > free_ent) { builtin_error("%s: corrupt input.", name); goto done; }
            stack[sp++] = (unsigned char)finchar; code = oldcode;
        }
        while (code >= 256) {
            if (sp >= (size_t)maxmax) { builtin_error("%s: corrupt input.", name); goto done; }
            stack[sp++] = suffix[code]; code = prefix[code];
        }
        stack[sp++] = (unsigned char)(finchar = suffix[code]);
        while (sp) {
            obuf[opos++] = stack[--sp];
            if (opos == 32768) { if (bgz_write(out, obuf, opos)) goto done; opos = 0; }
        }
        if (free_ent < maxmax) {
            prefix[free_ent] = (unsigned short)oldcode; suffix[free_ent] = (unsigned char)finchar; free_ent++;
        }
        oldcode = incode;
    }
    if (opos && bgz_write(out, obuf, opos)) goto done;
    rc = 0;
    goto done;
nomem:
    builtin_error("%s: out of memory", name);
done:
    free(data); free(prefix); free(suffix); free(stack); free(obuf);
    return rc;
}

#endif
