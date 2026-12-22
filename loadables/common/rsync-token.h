/* SPDX-License-Identifier: MIT */
/* rsync: the content of a file as literal data and as blocks that the other
   side has already, plain or compressed. */
#ifndef BASHOS_RSYNC_TOKEN_H
#define BASHOS_RSYNC_TOKEN_H

#include "rsync-attrs.h"
#include <zlib.h>
#include <zstd.h>
#include "_lz4_lz4.h"

#define RS_CHUNK 32768
#define RS_ZBLOCK 16383                 /* most compressed data in one go */

/* Bytes that begin a part of a compressed file. */
enum { TK_END = 0, TK_LONG = 0x20, TK_RUN_LONG = 0x21, TK_DATA = 0x40, TK_REL = 0x80, TK_RUN_REL = 0xc0 };

typedef struct { int32_t count, size, len, rest; } rs_sums;     /* blocks: how many, how long; digest; last block */

static int rs_zip;                      /* the ZC_ kind agreed on, or ZC_NONE */
static int rs_zip_level;
static struct { int64_t literal, matched; } rs_data;

static void
rs_sums_write (const rs_sums *s)
{
    rs_w32 ((uint32_t) s->count);
    rs_w32 ((uint32_t) s->size);
    rs_w32 ((uint32_t) s->len);
    rs_w32 ((uint32_t) s->rest);
}

static void
rs_sums_read (rs_sums *s)
{
    s->count = (int32_t) rs_r32 ();
    s->size = (int32_t) rs_r32 ();
    s->len = (int32_t) rs_r32 ();
    s->rest = (int32_t) rs_r32 ();
    if (s->count < 0 || s->size < 0 || s->size > RS_BLOCK_MAX || s->len < 0 || s->len > 16 || s->rest < 0 || s->rest > s->size
        || (s->count && !s->size)) {
        rs_msg (M_ERROR, "Invalid block count, length or checksum length: %d, %d, %d, %d [%s]\n",
                (int) s->count, (int) s->size, (int) s->len, (int) s->rest, rs_whoami ());
        rs_exit (RX_PROTOCOL, "io.c(1975)");
    }
}

/* ----- sending ----- */

static struct {
    int32_t last, start, end;           /* the run of blocks not sent yet */
    int pending;                        /* data is still in the compressor */
    z_stream z;
    int z_up;
    ZSTD_CCtx *zstd;
    unsigned char out[RS_ZBLOCK + 2 + 1024];
    size_t out_n;
} rs_tx = { .last = -1 };

static void
rs_tx_data (const unsigned char *p, size_t n)
{
    rs_w8 (TK_DATA | (int) (n >> 8));
    rs_w8 ((int) (n & 0xff));
    rs_write (p, n);
}

/* Literal data, then block BLOCK (from 0), or -1 for the end of the file, or
   -2 for nothing: more literal data follows. HIST is the data of the block. */
static void
rs_send_part (int32_t block, const unsigned char *lit, size_t n, const unsigned char *hist, size_t hist_n)
{
    if (rs_zip == ZC_NONE) {
        for (size_t i = 0; i < n; ) {
            size_t k = n - i < RS_CHUNK ? n - i : RS_CHUNK;
            rs_w32 ((uint32_t) k);
            rs_write (lit + i, k);
            i += k;
        }
        if (block != -2)
            rs_w32 ((uint32_t) -(block + 1));
        return;
    }
    int flush = 0;
    if (rs_tx.last == -1) {
        rs_tx.end = 0;
        rs_tx.start = block;
        rs_tx.pending = 0;
        if (rs_zip == ZC_ZLIB || rs_zip == ZC_ZLIBX) {
            if (!rs_tx.z_up) {
                if (deflateInit2 (&rs_tx.z, rs_zip_level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK)
                    rs_exit (RX_PROTOCOL, "token.c(465)");
                rs_tx.z_up = 1;
            } else
                deflateReset (&rs_tx.z);
        } else if (rs_zip == ZC_ZSTD && !rs_tx.zstd) {
            rs_tx.zstd = rs_need (ZSTD_createCCtx ());
            ZSTD_CCtx_setParameter (rs_tx.zstd, ZSTD_c_compressionLevel, rs_zip_level);
        }
    } else if (rs_tx.last == -2)
        rs_tx.start = block;
    else if (n || block != rs_tx.last + 1 || block >= rs_tx.start + 65536) {
        int32_t step = rs_tx.start - rs_tx.end, more = rs_tx.last - rs_tx.start;
        if (step >= 0 && step <= 63)
            rs_w8 ((more ? TK_RUN_REL : TK_REL) + step);
        else {
            rs_w8 (more ? TK_RUN_LONG : TK_LONG);
            rs_w32 ((uint32_t) rs_tx.start);
        }
        if (more)
            rs_w16 (more);
        rs_tx.end = rs_tx.last;
        rs_tx.start = block;
    }
    rs_tx.last = block;
    if (n || rs_tx.pending) {
        flush = block != -2;
        if (rs_zip == ZC_LZ4) {
            /* each part stands for itself */
            for (size_t i = 0; i < n; ) {
                int k = n - i < RS_ZBLOCK ? (int) (n - i) : RS_ZBLOCK, r;
                while (!(r = LZ4_compress_default ((const char *) lit + i, (char *) rs_tx.out, k, RS_ZBLOCK)))
                    k /= 2;
                rs_tx_data (rs_tx.out, (size_t) r);
                i += (size_t) k;
            }
        } else if (rs_zip == ZC_ZSTD) {
            ZSTD_inBuffer in = { lit, n, 0 };
            size_t r;
            do {
                ZSTD_outBuffer out = { rs_tx.out, RS_ZBLOCK, rs_tx.out_n };
                r = ZSTD_compressStream2 (rs_tx.zstd, &out, &in, flush ? ZSTD_e_flush : ZSTD_e_continue);
                if (ZSTD_isError (r)) {
                    rs_msg (M_ERROR, "ZSTD_compressStream returned %s\n", ZSTD_getErrorName (r));
                    rs_exit (RX_STREAMIO, "token.c(740)");
                }
                rs_tx.out_n = out.pos;
                if (out.pos && (out.pos == RS_ZBLOCK || (flush && !r))) {
                    rs_tx_data (rs_tx.out, out.pos);
                    rs_tx.out_n = 0;
                }
            } while (in.pos < in.size || (flush && r));
        } else {
            z_stream *z = &rs_tx.z;
            size_t have = 0;
            z->next_in = (Bytef *) (uintptr_t) lit;
            z->avail_in = (uInt) n;
            do {
                z->next_out = rs_tx.out + have;
                z->avail_out = (uInt) (RS_ZBLOCK + 4 - have);
                int r = deflate (z, flush ? Z_SYNC_FLUSH : Z_NO_FLUSH);
                if (r != Z_OK && r != Z_BUF_ERROR) {
                    rs_msg (M_ERROR, "deflate returned %d\n", r);
                    rs_exit (RX_STREAMIO, "token.c(515)");
                }
                have = RS_ZBLOCK + 4 - z->avail_out;
                /* the last four bytes of a flush are known, and not sent */
                size_t send = have > RS_ZBLOCK ? RS_ZBLOCK : have;
                int done = !z->avail_in && z->avail_out;
                if (done && flush) {
                    if (have < 4 || memcmp (rs_tx.out + have - 4, "\0\0\377\377", 4))
                        rs_exit (RX_STREAMIO, "token.c(530)");
                    send = have = have - 4;
                }
                if (send && (send == RS_ZBLOCK || done)) {
                    rs_tx_data (rs_tx.out, send);
                    have -= send;
                    memmove (rs_tx.out, rs_tx.out + send, have);
                }
                if (done)
                    break;
            } while (1);
        }
        rs_tx.pending = !flush;
    }
    if (block == -1)
        rs_w8 (TK_END);
    else if (block >= 0 && rs_zip == ZC_ZLIB)
        /* the block is something to refer back to, on both sides */
        while (hist_n) {
            z_stream *z = &rs_tx.z;
            size_t k = hist_n > 0xffff ? 0xffff : hist_n;
            z->next_in = (Bytef *) (uintptr_t) hist;
            z->avail_in = (uInt) k;
            do {
                z->next_out = rs_tx.out;
                z->avail_out = sizeof rs_tx.out;
                int r = deflate (z, Z_SYNC_FLUSH);
                if (r != Z_OK && r != Z_BUF_ERROR)
                    rs_exit (RX_STREAMIO, "token.c(560)");
            } while (z->avail_in || !z->avail_out);
            hist += k;
            hist_n -= k;
        }
}

/* ----- receiving ----- */

static struct {
    int busy;                           /* in the middle of a file */
    int32_t block, run;                 /* the last block, and how many follow it */
    int synced;
    z_stream z;
    int z_up;
    ZSTD_DCtx *zstd;
    unsigned char in[RS_ZBLOCK + 1], out[RS_CHUNK * 4];
    size_t in_n, in_at;
    int more;                           /* the decompressor has output left */
    int saved;                          /* a byte read ahead, or -1 */
    int fed;                            /* data came since the last block */
} rs_rx = { .saved = -1 };

static void
rs_bad_data (const char *what)
{
    rs_msg (M_ERROR, "%s [%s]\n", what, rs_whoami ());
    rs_exit (RX_STREAMIO, "token.c(655)");
}

/* Decompress some of what is in rs_rx.in; how much came out? */
static size_t
rs_rx_unzip (void)
{
    size_t got = 0;
    if (rs_zip == ZC_LZ4) {
        int r = LZ4_decompress_safe ((const char *) rs_rx.in, (char *) rs_rx.out, (int) rs_rx.in_n, (int) sizeof rs_rx.out);
        if (r < 0)
            rs_bad_data ("LZ4 decompress failed");
        rs_rx.in_at = rs_rx.in_n;
        rs_rx.more = 0;
        return (size_t) r;
    }
    if (rs_zip == ZC_ZSTD) {
        ZSTD_inBuffer in = { rs_rx.in, rs_rx.in_n, rs_rx.in_at };
        ZSTD_outBuffer out = { rs_rx.out, sizeof rs_rx.out, 0 };
        size_t r = ZSTD_decompressStream (rs_rx.zstd, &out, &in);
        if (ZSTD_isError (r))
            rs_bad_data (rs_fmt ("ZSTD decompress failed: %s", ZSTD_getErrorName (r)));
        rs_rx.in_at = in.pos;
        got = out.pos;
        rs_rx.more = in.pos < in.size || out.pos == out.size;
        return got;
    }
    z_stream *z = &rs_rx.z;
    z->next_in = rs_rx.in + rs_rx.in_at;
    z->avail_in = (uInt) (rs_rx.in_n - rs_rx.in_at);
    z->next_out = rs_rx.out;
    z->avail_out = sizeof rs_rx.out;
    int r = inflate (z, Z_NO_FLUSH);
    if (r != Z_OK && r != Z_BUF_ERROR)
        rs_bad_data (rs_fmt ("inflate returned %d (%d bytes)", r, (int) rs_rx.in_n));
    rs_rx.in_at = rs_rx.in_n - z->avail_in;
    got = sizeof rs_rx.out - z->avail_out;
    rs_rx.more = z->avail_in || !z->avail_out;
    return got;
}

/* What a flush of the sender ends with, and it did not send. */
static void
rs_rx_sync (void)
{
    if ((rs_zip != ZC_ZLIB && rs_zip != ZC_ZLIBX) || !rs_rx.fed)
        return;
    z_stream *z = &rs_rx.z;
    static const unsigned char tail[4] = { 0, 0, 0xff, 0xff };
    z->next_in = (Bytef *) (uintptr_t) tail;
    z->avail_in = 4;
    z->next_out = rs_rx.out;
    z->avail_out = sizeof rs_rx.out;
    inflate (z, Z_SYNC_FLUSH);
    if (z->avail_out != sizeof rs_rx.out)
        rs_bad_data ("inflate: data after the end of a part");
    rs_rx.fed = 0;
}

/* The next part of a file: a positive number of bytes at *DATA, or -(block + 1),
   or 0 for its end. */
static int32_t
rs_receive_part (const unsigned char **data)
{
    static unsigned char plain[RS_CHUNK];
    if (rs_zip == ZC_NONE) {
        static int32_t left;
        if (!left) {
            int32_t v = (int32_t) rs_r32 ();
            if (v <= 0)
                return v;
            left = v;
        }
        int32_t k = left < RS_CHUNK ? left : RS_CHUNK;
        rs_read (plain, (size_t) k);
        left -= k;
        *data = plain;
        return k;
    }
    if (!rs_rx.busy) {
        rs_rx.busy = 1;
        rs_rx.block = 0;
        rs_rx.run = 0;
        rs_rx.more = 0;
        rs_rx.fed = 0;
        rs_rx.in_n = rs_rx.in_at = 0;
        if (rs_zip == ZC_ZSTD && !rs_rx.zstd)
            rs_rx.zstd = rs_need (ZSTD_createDCtx ());
        if (rs_zip == ZC_ZLIB || rs_zip == ZC_ZLIBX) {
            if (!rs_rx.z_up) {
                if (inflateInit2 (&rs_rx.z, -15) != Z_OK)
                    rs_exit (RX_PROTOCOL, "token.c(560)");
                rs_rx.z_up = 1;
            } else
                inflateReset (&rs_rx.z);
        }
    }
    for (;;) {
        if (rs_rx.more) {
            size_t n = rs_rx_unzip ();
            if (n) {
                *data = rs_rx.out;
                return (int32_t) n;
            }
            continue;
        }
        if (rs_rx.run) {
            rs_rx.run--;
            return -(++rs_rx.block + 1);
        }
        int c = rs_r8 ();
        if ((c & 0xc0) == TK_DATA) {
            rs_rx.in_n = (size_t) (c & 0x3f) << 8 | (size_t) rs_r8 ();
            rs_rx.in_at = 0;
            if (!rs_rx.in_n)
                rs_bad_data ("empty compressed part");
            rs_read (rs_rx.in, rs_rx.in_n);
            rs_rx.more = rs_rx.fed = 1;
            continue;
        }
        rs_rx_sync ();
        if (c == TK_END) {
            rs_rx.busy = 0;
            return 0;
        }
        if (c & 0x80) {
            rs_rx.block += c & 0x3f;
            c = (c & 0x40) != 0;
        } else if (c == TK_LONG || c == TK_RUN_LONG) {
            rs_rx.block = (int32_t) rs_r32 ();
            c = c == TK_RUN_LONG;
        } else
            rs_bad_data ("invalid token byte");
        if (rs_rx.block < 0 || rs_rx.block > INT32_MAX - 70000)
            rs_bad_data ("invalid block number");
        if (c)
            rs_rx.run = rs_r16 ();
        return -(rs_rx.block + 1);
    }
}

/* A block was copied: with zlib, later data may refer to it. */
static void
rs_receive_seen (const unsigned char *p, size_t n)
{
    if (rs_zip != ZC_ZLIB)
        return;
    z_stream *z = &rs_rx.z;
    while (n) {
        size_t k = n > 0xffff ? 0xffff : n;
        unsigned char head[5] = { 0, (unsigned char) k, (unsigned char) (k >> 8), (unsigned char) ~k, (unsigned char) (~k >> 8) };
        z->next_in = head;
        z->avail_in = 5;
        for (int part = 0; part < 2; part++) {
            do {
                z->next_out = rs_rx.out;
                z->avail_out = sizeof rs_rx.out;
                int r = inflate (z, Z_SYNC_FLUSH);
                if (r != Z_OK && r != Z_BUF_ERROR)
                    rs_bad_data ("inflate: block could not be added");
            } while (z->avail_in);
            if (!part) {
                z->next_in = (Bytef *) (uintptr_t) p;
                z->avail_in = (uInt) k;
            }
        }
        p += k;
        n -= k;
    }
}

#endif
