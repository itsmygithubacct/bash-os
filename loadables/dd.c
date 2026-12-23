/* bashdd.c — POSIX dd(1) subset as a bash builtin.
 *
 * Phase A.5 of bash-os shell-ergonomics. Closes the long-standing
 * "no dd in bash-os" gap that forces binhex-slurp workarounds in
 * bl-decrypt.sh and others.
 *
 *   bashdd [if=FILE] [of=FILE] [bs=N|ibs=N obs=N] [count=N]
 *          [skip=N] [seek=N]
 *          [cbs=N]
 *          [conv=notrunc,sync,noerror,swab,fsync,fdatasync,excl,nocreat,ucase,lcase,block,unblock,sparse,ascii,ebcdic,ibm]
 *          [iflag=fullblock,count_bytes,skip_bytes,OPEN]
 *          [oflag=append,seek_bytes,OPEN]
 *          [status=none|noxfer|progress]
 *
 * v2 surface is a sbase/toybox-equivalent subset plus cbs= with
 * conv=block/unblock (record reblocking, GNU dd byte-exact), ucase/lcase,
 * and the ascii/ebcdic/ibm code-table conversions.
 *
 * Block sizes accept POSIX suffixes:
 *   c=1, w=2, b=512, k=1024, K=1024, M=1024^2, G=1024^3
 *   xN multiplier:  bs=2x1024 → 2048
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
#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>

#include "loadables.h"
#include "gnu-quote.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"

/* conv=  */
#define DDC_NOTRUNC   (1<<0)
#define DDC_SYNC      (1<<1)
#define DDC_NOERROR   (1<<2)
#define DDC_SWAB      (1<<3)
#define DDC_FSYNC     (1<<4)
#define DDC_FDATASYNC (1<<5)
#define DDC_EXCL      (1<<6)
#define DDC_NOCREAT   (1<<7)
#define DDC_UCASE     (1<<8)
#define DDC_LCASE     (1<<9)
#define DDC_BLOCK     (1<<10)
#define DDC_UNBLOCK   (1<<11)
#define DDC_SPARSE    (1<<12)
#define DDC_ASCII     (1<<13)
#define DDC_EBCDIC    (1<<14)
#define DDC_IBM       (1<<15)
/* iflag= */
#define DDI_FULLBLOCK (1<<0)
#define DDI_COUNT_BYTES (1<<1)
#define DDI_SKIP_BYTES  (1<<2)
/* oflag= */
#define DDO_APPEND    (1<<0)
#define DDO_SEEK_BYTES (1<<1)
/* both: how the file is opened */
#define DDF_DIRECTORY (1<<16)
#define DDF_DSYNC     (1<<17)
#define DDF_SYNC      (1<<18)
#define DDF_NONBLOCK  (1<<19)
#define DDF_NOATIME   (1<<20)
#define DDF_NOCTTY    (1<<21)
#define DDF_NOFOLLOW  (1<<22)
#define DDF_CACHE     (1<<23)     /* direct, nocache: accepted, the cache is used */
#define DD_OPEN_FLAGS \
        { "directory", DDF_DIRECTORY }, { "dsync", DDF_DSYNC }, { "sync", DDF_SYNC }, \
        { "nonblock", DDF_NONBLOCK }, { "noatime", DDF_NOATIME }, { "noctty", DDF_NOCTTY }, \
        { "nofollow", DDF_NOFOLLOW }, { "direct", DDF_CACHE }, { "nocache", DDF_CACHE }
/* status= */
#define DDS_NONE      (1<<0)
#define DDS_NOXFER    (1<<1)
#define DDS_PROGRESS  (1<<2)

#ifndef O_CLOEXEC
#  define O_CLOEXEC 0
#endif

static volatile sig_atomic_t dd_interrupted;

static void
dd_sigint_handler (int sig)
{
    dd_interrupted = sig;
}

static volatile sig_atomic_t dd_sigusr1_progress;

static void
dd_sigusr1_handler (int sig)
{
    (void) sig;
    dd_sigusr1_progress = 1;
}

/* parsesize — POSIX 'c/w/b/k/K/M/G' + 'xN' multiplier expressions.
   Mirrors vendor/sbase/dd.c:19-39 but returns -1 on parse error
   instead of calling eprintf. */
static long long
dd_parsesize (const char *expr)
{
    const char *s = expr;
    long long n = 1;
    int too_big = 0;
    char *end;
    for (;;) {
        long long v;
        long long factor = 1;
        errno = 0;
        if (*s == '-') return -1;
        v = strtoll (s, &end, 10);
        if (end == s || v < 0) { errno = 0; return -1; }
        if (v == 0 && s[0] == '0' && s[1] == 'x')
            builtin_error ("warning: %s is a zero multiplier; use %s if that is intended",
                           bos_q ("0x"), bos_q ("00x"));
        if (errno || (n != 0 && v > LLONG_MAX / n)) { too_big = 1; n = 1; }
        else n *= v;
        s = end;
        switch (*s) {
            case 'c': factor = 1;          s++; break;
            case 'w': factor = 2;          s++; break;
            case 'b': factor = 512;        s++; break;
            case 'B': s++; break;
            case 'k': case 'K': case 'M': case 'G': {
                int power = *s == 'G' ? 3 : *s == 'M' ? 2 : 1;
                int base = 1024;
                s++;
                if (*s == 'B') { base = 1000; s++; }
                else if (s[0] == 'i' && s[1] == 'B') s += 2;
                while (power--) factor *= base;
                break;
            }
            default: break;
        }
        if (factor != 1) {
            if (n != 0 && factor > LLONG_MAX / n) { too_big = 1; n = 1; }
            else n *= factor;
        }
        if (*s != 'x' || !s[1]) break;
        s++;
    }
    errno = 0;
    if (*s) return -1;
    if (too_big) { errno = EOVERFLOW; return -1; }
    return n;
}

static int
dd_parse_nonnegative (const char *val, long long *out)
{
    long long n = dd_parsesize (val);
    if (n < 0) return -1;
    *out = n;
    return 0;
}

static int
dd_parse_positive (const char *val, long long *out)
{
    long long n = dd_parsesize (val);
    if (n <= 0) return -1;
    *out = n;
    return 0;
}

/* Stateful conv=swab matching GNU dd: swapping is global across the whole
   output stream, not per-block. An unpaired trailing byte in one block is
   carried and swapped with the first byte of the next block. This matters
   for odd block sizes (and conv=swab,sync, where sync pads the final block
   *before* swabbing). Returns the number of bytes now ready in `out`
   (which the caller owns and must size to at least `len + 1`). The carry
   state lives in *carry / *have_carry across calls; flush with len==0 to
   emit any final held byte. */
static size_t
dd_swab_stream (const unsigned char *in, size_t len,
                unsigned char *out,
                unsigned char *carry, int *have_carry)
{
    size_t oi = 0;
    size_t i = 0;
    if (len == 0) {
        /* Flush: emit a held byte unpaired (GNU leaves it as-is). */
        if (*have_carry) {
            out[oi++] = *carry;
            *have_carry = 0;
        }
        return oi;
    }
    if (*have_carry) {
        /* Pair the held byte with the first new byte: GNU swaps them so
           the new byte is emitted first, then the held byte. */
        out[oi++] = in[0];
        out[oi++] = *carry;
        *have_carry = 0;
        i = 1;
    }
    for (; i + 1 < len; i += 2) {
        out[oi++] = in[i + 1];
        out[oi++] = in[i];
    }
    if (i < len) {
        /* Odd leftover — hold it for the next block. */
        *carry = in[i];
        *have_carry = 1;
    }
    return oi;
}

/* conv=ebcdic, conv=ibm and conv=ascii: the POSIX dd code tables, from
   ASCII to EBCDIC, ASCII to IBM EBCDIC, and EBCDIC to ASCII (x1-103). */
static const unsigned char dd_tbl_ebcdic[256] = {
    0x00,0x01,0x02,0x03,0x37,0x2d,0x2e,0x2f,0x16,0x05,0x25,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x3c,0x3d,0x32,0x26,0x18,0x19,0x3f,0x27,0x1c,0x1d,0x1e,0x1f,
    0x40,0x5a,0x7f,0x7b,0x5b,0x6c,0x50,0x7d,0x4d,0x5d,0x5c,0x4e,0x6b,0x60,0x4b,0x61,
    0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0x7a,0x5e,0x4c,0x7e,0x6e,0x6f,
    0x7c,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xd1,0xd2,0xd3,0xd4,0xd5,0xd6,
    0xd7,0xd8,0xd9,0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xad,0xe0,0xbd,0x9a,0x6d,
    0x79,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x91,0x92,0x93,0x94,0x95,0x96,
    0x97,0x98,0x99,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xc0,0x4f,0xd0,0x5f,0x07,
    0x20,0x21,0x22,0x23,0x24,0x15,0x06,0x17,0x28,0x29,0x2a,0x2b,0x2c,0x09,0x0a,0x1b,
    0x30,0x31,0x1a,0x33,0x34,0x35,0x36,0x08,0x38,0x39,0x3a,0x3b,0x04,0x14,0x3e,0xe1,
    0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x51,0x52,0x53,0x54,0x55,0x56,0x57,
    0x58,0x59,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x70,0x71,0x72,0x73,0x74,0x75,
    0x76,0x77,0x78,0x80,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,0x90,0x6a,0x9b,0x9c,0x9d,0x9e,
    0x9f,0xa0,0xaa,0xab,0xac,0x4a,0xae,0xaf,0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,
    0xb8,0xb9,0xba,0xbb,0xbc,0xa1,0xbe,0xbf,0xca,0xcb,0xcc,0xcd,0xce,0xcf,0xda,0xdb,
    0xdc,0xdd,0xde,0xdf,0xea,0xeb,0xec,0xed,0xee,0xef,0xfa,0xfb,0xfc,0xfd,0xfe,0xff,
};
static const unsigned char dd_tbl_ibm[256] = {
    0x00,0x01,0x02,0x03,0x37,0x2d,0x2e,0x2f,0x16,0x05,0x25,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x3c,0x3d,0x32,0x26,0x18,0x19,0x3f,0x27,0x1c,0x1d,0x1e,0x1f,
    0x40,0x5a,0x7f,0x7b,0x5b,0x6c,0x50,0x7d,0x4d,0x5d,0x5c,0x4e,0x6b,0x60,0x4b,0x61,
    0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0x7a,0x5e,0x4c,0x7e,0x6e,0x6f,
    0x7c,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xd1,0xd2,0xd3,0xd4,0xd5,0xd6,
    0xd7,0xd8,0xd9,0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xad,0xe0,0xbd,0x5f,0x6d,
    0x79,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x91,0x92,0x93,0x94,0x95,0x96,
    0x97,0x98,0x99,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xc0,0x4f,0xd0,0xa1,0x07,
    0x20,0x21,0x22,0x23,0x24,0x15,0x06,0x17,0x28,0x29,0x2a,0x2b,0x2c,0x09,0x0a,0x1b,
    0x30,0x31,0x1a,0x33,0x34,0x35,0x36,0x08,0x38,0x39,0x3a,0x3b,0x04,0x14,0x3e,0xe1,
    0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x51,0x52,0x53,0x54,0x55,0x56,0x57,
    0x58,0x59,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x70,0x71,0x72,0x73,0x74,0x75,
    0x76,0x77,0x78,0x80,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,0x90,0x9a,0x9b,0x9c,0x9d,0x9e,
    0x9f,0xa0,0xaa,0xab,0xac,0xad,0xae,0xaf,0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,
    0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf,0xca,0xcb,0xcc,0xcd,0xce,0xcf,0xda,0xdb,
    0xdc,0xdd,0xde,0xdf,0xea,0xeb,0xec,0xed,0xee,0xef,0xfa,0xfb,0xfc,0xfd,0xfe,0xff,
};
static const unsigned char dd_tbl_ascii[256] = {
    0x00,0x01,0x02,0x03,0x9c,0x09,0x86,0x7f,0x97,0x8d,0x8e,0x0b,0x0c,0x0d,0x0e,0x0f,
    0x10,0x11,0x12,0x13,0x9d,0x85,0x08,0x87,0x18,0x19,0x92,0x8f,0x1c,0x1d,0x1e,0x1f,
    0x80,0x81,0x82,0x83,0x84,0x0a,0x17,0x1b,0x88,0x89,0x8a,0x8b,0x8c,0x05,0x06,0x07,
    0x90,0x91,0x16,0x93,0x94,0x95,0x96,0x04,0x98,0x99,0x9a,0x9b,0x14,0x15,0x9e,0x1a,
    0x20,0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xd5,0x2e,0x3c,0x28,0x2b,0x7c,
    0x26,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf,0xb0,0xb1,0x21,0x24,0x2a,0x29,0x3b,0x7e,
    0x2d,0x2f,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xcb,0x2c,0x25,0x5f,0x3e,0x3f,
    0xba,0xbb,0xbc,0xbd,0xbe,0xbf,0xc0,0xc1,0xc2,0x60,0x3a,0x23,0x40,0x27,0x3d,0x22,
    0xc3,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,
    0xca,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,0x70,0x71,0x72,0x5e,0xcc,0xcd,0xce,0xcf,0xd0,
    0xd1,0xe5,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0xd2,0xd3,0xd4,0x5b,0xd6,0xd7,
    0xd8,0xd9,0xda,0xdb,0xdc,0xdd,0xde,0xdf,0xe0,0xe1,0xe2,0xe3,0xe4,0x5d,0xe6,0xe7,
    0x7b,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0xe8,0xe9,0xea,0xeb,0xec,0xed,
    0x7d,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,0x50,0x51,0x52,0xee,0xef,0xf0,0xf1,0xf2,0xf3,
    0x5c,0x9f,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,
    0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0xfa,0xfb,0xfc,0xfd,0xfe,0xff,
};

/* conv=block / conv=unblock record-reblocking state, carried across read
   blocks (records may span the boundary between two input reads). GNU dd
   treats the input as a record stream independent of ibs/obs, so the
   conversion is stateful and the produced output is concatenated. */
typedef struct {
    long long cbs;          /* conversion-block size (record width)      */
    long long col;          /* bytes seen in the current record so far   */
    int started;            /* a record byte has been seen since the last
                               newline (block) / since last flush         */
    int trunc_marked;       /* block: this record already counted truncated */
    long long truncated;    /* block: total truncated-record count        */
    long long pending_sp;   /* unblock: trailing spaces held back, emitted
                               only if a non-space follows (else dropped)  */
    unsigned char nl, sp;   /* record end and pad bytes: EBCDIC after
                               conv=ebcdic or conv=ibm, else ASCII         */
} dd_block_state;

/* conv=block: input is newline-delimited records. Each record is emitted as
   exactly cbs bytes — short records space-padded, long records truncated to
   cbs (the overflow discarded, counted once). The newline itself is removed.
   Returns the number of bytes written to *out (caller sizes out >= len*?).
   Worst-case expansion: a stream of empty records ("\n\n...") yields cbs
   bytes per input newline, so the caller must size out to len*cbs. With
   len==0 this flushes a final unterminated record (padded to cbs). */
static size_t
dd_block_stream (const unsigned char *in, size_t len,
                 unsigned char *out, dd_block_state *st)
{
    size_t oi = 0;
    if (len == 0) {
        /* EOF flush: a record in progress (no terminating newline) is still
           padded out to cbs. A record that ended exactly on a newline left
           started=0, so nothing is emitted here. */
        if (st->started) {
            while (st->col < st->cbs) { out[oi++] = st->sp; st->col++; }
            st->started = 0;
            st->col = 0;
            st->trunc_marked = 0;
        }
        return oi;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = in[i];
        if (c == st->nl) {
            while (st->col < st->cbs) { out[oi++] = st->sp; st->col++; }
            st->col = 0;
            st->started = 0;
            st->trunc_marked = 0;
        } else {
            st->started = 1;
            if (st->col < st->cbs) {
                out[oi++] = c;
                st->col++;
            } else if (!st->trunc_marked) {
                st->trunc_marked = 1;
                st->truncated++;
            }
        }
    }
    return oi;
}

/* conv=unblock: input is fixed cbs-byte records. For each, trailing spaces
   are stripped and a newline appended. We process byte-at-a-time across the
   record stream: spaces are held in pending_sp; a non-space first flushes
   the held spaces, then itself; at record boundary (col == cbs) any held
   trailing spaces are dropped and a newline is emitted. With len==0 this
   flushes a final short record (held spaces dropped, newline appended) —
   but only if the record had any bytes at all. A call can emit its input,
   one newline per input byte (cbs=1), and up to cbs-1 spaces carried from
   earlier calls. The caller reserves 2*len+cbs bytes; EOF needs one byte. */
static size_t
dd_unblock_stream (const unsigned char *in, size_t len,
                   unsigned char *out, dd_block_state *st)
{
    size_t oi = 0;
    if (len == 0) {
        /* EOF flush: a short final record (col>0) gets its newline; held
           trailing spaces are dropped. A record that ended exactly on a
           boundary (col==0) emitted its newline already. */
        if (st->col > 0) {
            out[oi++] = st->nl;
            st->col = 0;
            st->pending_sp = 0;
        }
        return oi;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = in[i];
        if (c == st->sp) {
            st->pending_sp++;
        } else {
            while (st->pending_sp > 0) { out[oi++] = st->sp; st->pending_sp--; }
            out[oi++] = c;
        }
        st->col++;
        if (st->col == st->cbs) {
            /* End of a full record: drop held trailing spaces, terminate. */
            st->pending_sp = 0;
            out[oi++] = st->nl;
            st->col = 0;
        }
    }
    return oi;
}

/* Lookup-table entry shared by conv/iflag/oflag/status flag parsers. */
typedef struct { const char *name; int bit; } dd_flag_entry;

extern char *dd_doc[];

/* GNU dd's "WHAT: ‘VALUE’" diagnostic for a word of a list. An operand as a
   whole, or its number, is quoted as a file name is. */
static void
dd_bad_word (const char *what, const char *value)
{
    builtin_error ("%s %s", what, bos_q (value));
    bos_shim_try_help ("dd");
}

static int
dd_bad_operand (const char *operand)
{
    builtin_error ("unrecognized operand %s", bos_qaf (operand));
    bos_shim_try_help ("dd");
    return EXECUTION_FAILURE;
}

/* Parse a comma-separated flag list and OR matching bits into *out. WHAT
   names the list in GNU's diagnostic ("invalid conversion: 'X'"). */
static int
dd_parse_flags (const char *spec, const dd_flag_entry *table, int *out,
                const char *what)
{
    char buf[256];
    if (strlen (spec) >= sizeof buf) { dd_bad_word (what, spec); return -1; }
    strcpy (buf, spec);
    char *rest = buf;
    for (char *tok; (tok = strsep (&rest, ","));) {
        int hit = 0;
        for (int i = 0; table[i].name; i++) {
            if (!strcmp (tok, table[i].name)) {
                *out |= table[i].bit;
                hit = 1;
                break;
            }
        }
        if (!hit) {
            dd_bad_word (what, tok);
            return -1;
        }
    }
    return 0;
}

/* The open(2) flags for iflag= or oflag= words. */
static int
dd_open_flags (int flags)
{
    return (flags & DDF_DIRECTORY ? O_DIRECTORY : 0) | (flags & DDF_DSYNC ? O_DSYNC : 0)
           | (flags & DDF_SYNC ? O_SYNC : 0) | (flags & DDF_NONBLOCK ? O_NONBLOCK : 0)
           | (flags & DDF_NOATIME ? O_NOATIME : 0) | (flags & DDF_NOCTTY ? O_NOCTTY : 0)
           | (flags & DDF_NOFOLLOW ? O_NOFOLLOW : 0);
}

/* Repeatedly read until `want` bytes are filled or EOF/error. Used
   when iflag=fullblock — POSIX dd's default short-read on pipes is
   the canonical bashdd-fixes-everything use case. */
static ssize_t
dd_read_full (int fd, void *buf, size_t want)
{
    size_t got = 0;
    while (got < want && !dd_interrupted) {
        ssize_t r = read (fd, (char *) buf + got, want - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) break;        /* EOF */
        got += (size_t) r;
    }
    return (ssize_t) got;
}

/* GNU dd names a file in a diagnostic with quoteaf (shell-escape-always
   quoting): ASCII apostrophes in every locale. */
static void
dd_file_error (const char *what, const char *name, int err)
{
    fprintf (stderr, "dd: %s %s: %s\n", what, bos_qaf (name), strerror (err));
}

/* A failed positioning request is reported as GNU dd reports it and, like
   every other failure after the files are open, followed by the totals. */
static void
dd_position_error (const char *name, const char *what, int err, int status_none, int status_noxfer);

/* Skip bytes on input. Try lseek first; if input is a pipe /
   non-seekable, fall back to read-and-discard (POSIX skip semantic).
   Returns -1 on error and 1 when the input ends before NBYTES. */
static int
dd_skip_bytes (int fd, long long nbytes)
{
    if (nbytes <= 0) return 0;
    off_t total = (off_t) nbytes, at;
    struct stat st;
    if ((at = lseek (fd, total, SEEK_CUR)) >= 0)
        return fstat (fd, &st) == 0 && S_ISREG (st.st_mode)
               && st.st_size > 0 && at > st.st_size;
    if (errno != ESPIPE) return -1;
    /* Pipe: read+discard. */
    char buf[8192];
    while (total > 0) {
        size_t want = total > (off_t) sizeof buf ? sizeof buf : (size_t) total;
        ssize_t r = read (fd, buf, want);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        if (r == 0) break;
        total -= r;
    }
    return total > 0;
}

static double
dd_now_seconds (void)
{
    struct timespec ts;
    if (clock_gettime (CLOCK_MONOTONIC, &ts) < 0) return 0.0;
    return (double) ts.tv_sec + (double) ts.tv_nsec / 1000000000.0;
}

/* GNU human_readable() as dd calls it: autoscale, round to nearest, a
   space before the unit, SI letters and a trailing B.  The value is
   N * FROM / TO.  A quotient that integer arithmetic gives exactly is
   printed unscaled below BASE ("999 B"); any other quotient goes through
   long double and is always scaled at least once ("0.0 kB"). */
static void
dd_human (unsigned long long n, unsigned long long from, unsigned long long to,
          int iec, char *out, size_t outsz)
{
    static const char letters[] = "\0KMGTPEZYRQ";
    const int exponent_max = (int) sizeof letters - 2;
    unsigned int base = iec ? 1024 : 1000;
    unsigned long long amt = 0;
    int tenths = 0, rounding = 0, exponent = 0, exact = 0;
    char num[64];

    if (to <= from) {
        if (to && from % to == 0) {
            unsigned long long multiplier = from / to;
            amt = n * multiplier;
            exact = amt / multiplier == n;
        }
    } else if (from && to % from == 0) {
        unsigned long long divisor = to / from;
        unsigned long long r10 = (n % divisor) * 10;
        unsigned long long r2 = (r10 % divisor) * 2;
        amt = n / divisor;
        tenths = (int) (r10 / divisor);
        rounding = r2 < divisor ? 0 < r2 : 2 + (divisor < r2);
        exact = 1;
    }

    if (exact) {
        char frac[4] = "";
        if (base <= amt) {
            do {
                unsigned int r10 = (unsigned int) (amt % base) * 10 + (unsigned int) tenths;
                unsigned int r2 = (r10 % base) * 2 + (unsigned int) (rounding >> 1);
                amt /= base;
                tenths = (int) (r10 / base);
                rounding = r2 < base ? (r2 + (unsigned int) rounding) != 0
                                     : 2 + (base < r2 + (unsigned int) rounding);
                exponent++;
            } while (base <= amt && exponent < exponent_max);
            if (amt < 10) {
                if (2 < rounding + (tenths & 1)) {
                    tenths++;
                    rounding = 0;
                    if (tenths == 10) { amt++; tenths = 0; }
                }
                if (amt < 10) {
                    snprintf (frac, sizeof frac, ".%d", tenths);
                    tenths = rounding = 0;
                }
            }
        }
        if (5 < tenths + (0 < rounding + (int) (amt & 1))) {
            amt++;
            if (amt == base && exponent < exponent_max) {
                exponent++;
                snprintf (frac, sizeof frac, ".0");
                amt = 1;
            }
        }
        snprintf (num, sizeof num, "%llu%s", amt, frac);
    } else {
        long double damt = (long double) n * ((long double) from / (long double) to);
        long double e = 1;
        do {
            e *= base;
            exponent++;
        } while (e * base <= damt && exponent < exponent_max);
        damt /= e;
        snprintf (num, sizeof num, "%.1Lf", damt);
        if ((size_t) (1 + 2 + !iec) < strlen (num))
            snprintf (num, sizeof num, "%.0Lf", damt * 10 / 10);
    }

    if (exponent == 0)
        snprintf (out, outsz, "%s B", num);
    else
        snprintf (out, outsz, "%s %c%sB", num,
                  !iec && exponent == 1 ? 'k' : letters[exponent], iec ? "i" : "");
}

/* GNU's test for a size that human_readable() left unscaled ("999 B"). */
static int
dd_lacks_prefix (const char *text)
{
    size_t len = strlen (text);
    return len >= 2 && text[len - 2] == ' ';
}

/* The statistics line of GNU dd: the byte count, its SI and IEC forms when
   they add something, the elapsed time as %g seconds and the rate. */
static void
dd_print_xfer (long long bytes, double elapsed, int progress)
{
    char si[64], iec[64], rate[64], line[256];
    unsigned long long count = bytes > 0 ? (unsigned long long) bytes : 0;
    unsigned long long ns = elapsed > 0 ? (unsigned long long) (elapsed * 1e9 + 0.5) : 0;
    const char *tail = progress ? " [progress]" : "";

    dd_human (count, 1, 1, 0, si, sizeof si);
    dd_human (count, 1, 1, 1, iec, sizeof iec);
    if (ns > 0) {
        dd_human (count, 1000000000ULL, ns, 0, rate, sizeof rate);
        strncat (rate, "/s", sizeof rate - strlen (rate) - 1);
    } else {
        elapsed = 0;
        snprintf (rate, sizeof rate, "Infinity B/s");
    }
    if (dd_lacks_prefix (si))
        snprintf (line, sizeof line, "%lld %s copied", bytes, count == 1 ? "byte" : "bytes");
    else if (dd_lacks_prefix (iec))
        snprintf (line, sizeof line, "%lld bytes (%s) copied", bytes, si);
    else
        snprintf (line, sizeof line, "%lld bytes (%s, %s) copied", bytes, si, iec);
    fprintf (stderr, "%s, %g s, %s%s\n", line, elapsed, rate, tail);
}

/* The output side. GNU dd writes each input block as it is read only for
   bs= without a data-transforming conversion; otherwise it collects the
   data and writes it in obs-sized records, the last one partial. */
struct dd_out {
    int fd, direct, sparse, final_seek;
    unsigned char *buf;
    size_t len, obs;
    long long full, part, bytes;
    const char *name;
};

/* Write one output record (seeking over it for conv=sparse when it is all
   NUL). Returns 0, or -1 after GNU's diagnostic. */
static int
dd_write_record (struct dd_out *o, const unsigned char *b, size_t n)
{
    size_t off = 0;
    if (o->sparse && n > 0) {
        size_t z = 0;
        while (z < n && b[z] == 0) z++;
        if (z == n) {
            if (lseek (o->fd, (off_t) n, SEEK_CUR) < 0)
                o->sparse = 0;
            else {
                o->final_seek = 1;
                off = n;
            }
        }
        if (off < n) o->final_seek = 0;
    }
    /* Handle EINTR and short writes. */
    while (off < n) {
        ssize_t w = write (o->fd, b + off, n - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR && !dd_interrupted) continue;
            if (dd_interrupted) return -1;
            if (w == 0) errno = EIO; /* avoid looping on no progress */
            dd_file_error (!o->direct && n == o->obs ? "writing to" : "error writing", o->name, errno);
            /* A device can accept a prefix before reporting ENOSPC.
               Account for that partial output record and its bytes. */
            if (off > 0) {
                o->part++;
                o->bytes += (long long) off;
            }
            return -1;
        }
        off += (size_t) w;
    }
    if (n == o->obs) o->full++;
    else             o->part++;
    o->bytes += (long long) n;
    return 0;
}

static int
dd_put (struct dd_out *o, const unsigned char *b, size_t n)
{
    if (o->direct)
        return dd_write_record (o, b, n);
    while (n > 0) {
        size_t take = o->obs - o->len < n ? o->obs - o->len : n;
        memcpy (o->buf + o->len, b, take);
        o->len += take;
        b += take;
        n -= take;
        if (o->len == o->obs) {
            o->len = 0;
            if (dd_write_record (o, o->buf, o->obs) < 0) return -1;
        }
    }
    return 0;
}

static int
dd_flush_out (struct dd_out *o)
{
    if (o->direct || o->len == 0) return 0;
    size_t n = o->len;
    o->len = 0;
    return dd_write_record (o, o->buf, n);
}

int
dd_builtin (WORD_LIST *list)
{
    long long bs    = 0;
    long long ibs   = 512, obs = 512;
    long long cbs   = 0;
    long long count = -1;
    long long skip  = 0,   seek = 0;
    int conv = 0, iflag = 0, oflag = 0, status = 0;
    const char *iname = "-", *oname = "-";

    static const dd_flag_entry conv_tbl[] = {
        { "notrunc", DDC_NOTRUNC },
        { "sync",    DDC_SYNC    },
        { "noerror", DDC_NOERROR },
        { "swab",    DDC_SWAB    },
        { "fsync",   DDC_FSYNC   },
        { "fdatasync", DDC_FDATASYNC },
        { "excl",    DDC_EXCL    },
        { "nocreat", DDC_NOCREAT },
        { "ucase",   DDC_UCASE   },
        { "lcase",   DDC_LCASE   },
        { "block",   DDC_BLOCK   },
        { "unblock", DDC_UNBLOCK },
        { "sparse",  DDC_SPARSE  },
        { "ascii",   DDC_ASCII | DDC_UNBLOCK },
        { "ebcdic",  DDC_EBCDIC | DDC_BLOCK },
        { "ibm",     DDC_IBM | DDC_BLOCK },
        { NULL, 0 }
    };
    static const dd_flag_entry iflag_tbl[] = {
        { "fullblock", DDI_FULLBLOCK },
        { "count_bytes", DDI_COUNT_BYTES },
        { "skip_bytes",  DDI_SKIP_BYTES  },
        DD_OPEN_FLAGS,
        { NULL, 0 }
    };
    static const dd_flag_entry oflag_tbl[] = {
        { "append", DDO_APPEND },
        { "seek_bytes", DDO_SEEK_BYTES },
        DD_OPEN_FLAGS,
        { NULL, 0 }
    };
    static const dd_flag_entry status_tbl[] = {
        { "none",   DDS_NONE   },
        { "noxfer", DDS_NOXFER },
        { "progress", DDS_PROGRESS },
        { NULL, 0 }
    };

    /* Parse key=value operands. */
    int ended = 0;
    for (WORD_LIST *l = list; l; l = l->next) {
        const char *arg = l->word->word;
        if (!strcmp (arg, "--help")) {
            if (!bos_gnu_help ("dd"))
              for (char **dp = dd_doc; *dp; dp++) puts (*dp);
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (arg, "--version")) {
            puts ("dd 1.0 (bash-loadable)");
            return EXECUTION_SUCCESS;
        }
        /* GNU dd: the first "--" ends the options, wherever it stands; other
           words starting with '-' are unknown options. */
        if (!ended && !strcmp (arg, "--")) {
            ended = 1;
            continue;
        }
        if (arg[0] == '-' && arg[1] && l == list) {
            bos_shim_bad_option (arg, arg[1], "dd");
            return EXECUTION_FAILURE;
        }
        const char *eq = strchr (arg, '=');
        if (!eq)
            return dd_bad_operand (arg);
        size_t klen = (size_t) (eq - arg);
        const char *val = eq + 1;
#define K(s) (klen == strlen (s) && !memcmp (arg, s, klen))
        if      (K ("if"))     iname = val;
        else if (K ("of"))     oname = val;
        else if (K ("bs"))     { if (dd_parse_positive (val, &bs)    < 0) goto bad_size; }
        else if (K ("ibs"))    { if (dd_parse_positive (val, &ibs)   < 0) goto bad_size; }
        else if (K ("obs"))    { if (dd_parse_positive (val, &obs)   < 0) goto bad_size; }
        else if (K ("cbs"))    { if (dd_parse_positive (val, &cbs)   < 0) goto bad_size; }
        else if (K ("count")) {
            if (dd_parse_nonnegative (val, &count) < 0) goto bad_size;
            if (val[strlen (val) - 1] == 'B') iflag |= DDI_COUNT_BYTES;
        }
        else if (K ("skip") || K ("iseek")) {
            if (dd_parse_nonnegative (val, &skip) < 0) goto bad_size;
            if (val[strlen (val) - 1] == 'B') iflag |= DDI_SKIP_BYTES;
        }
        else if (K ("seek") || K ("oseek")) {
            if (dd_parse_nonnegative (val, &seek) < 0) goto bad_size;
            if (val[strlen (val) - 1] == 'B') oflag |= DDO_SEEK_BYTES;
        }
        else if (K ("conv"))   { if (dd_parse_flags (val, conv_tbl,   &conv, "invalid conversion:") < 0) return EXECUTION_FAILURE; }
        else if (K ("iflag"))  { if (dd_parse_flags (val, iflag_tbl,  &iflag, "invalid input flag:") < 0) return EXECUTION_FAILURE; }
        else if (K ("oflag"))  { if (dd_parse_flags (val, oflag_tbl,  &oflag, "invalid output flag:") < 0) return EXECUTION_FAILURE; }
        else if (K ("status")) { if (dd_parse_flags (val, status_tbl, &status, "invalid status level:") < 0) return EXECUTION_FAILURE; }
        else
            return dd_bad_operand (arg);
#undef K
        continue;
    bad_size:
        int err = errno;
        builtin_error (err ? "invalid number: %s: %s" : "invalid number: %s", bos_qaf (val), strerror (err));
        return EXECUTION_FAILURE;
    }
    if (bs > 0) { ibs = bs; obs = bs; }

    if (!!(conv & DDC_ASCII) + !!(conv & DDC_EBCDIC) + !!(conv & DDC_IBM) > 1) {
        builtin_error ("cannot combine any two of {ascii,ebcdic,ibm}");
        return EXECUTION_FAILURE;
    }
    /* GNU dd rejects combining the two reblocking modes, once cbs= makes
       them do anything. */
    if ((conv & DDC_BLOCK) && (conv & DDC_UNBLOCK) && cbs > 0) {
        builtin_error ("cannot combine block and unblock");
        return EXECUTION_FAILURE;
    }
    if ((conv & DDC_LCASE) && (conv & DDC_UCASE)) {
        builtin_error ("cannot combine lcase and ucase");
        return EXECUTION_FAILURE;
    }
    if ((conv & DDC_EXCL) && (conv & DDC_NOCREAT)) {
        builtin_error ("cannot combine excl and nocreat");
        return EXECUTION_FAILURE;
    }
    /* conv=block/unblock with cbs unset (0) is an identity passthrough in
       GNU dd, so only treat the reblocking as active when cbs > 0. */
    int reblock = (conv & (DDC_BLOCK | DDC_UNBLOCK)) && cbs > 0;

    /* Reject impossible offsets before opening (and possibly truncating)
       the destination. Keep the arithmetic wide until it is checked. */
    long long skip_bytes = skip, seek_bytes = seek;
    if (!(iflag & DDI_SKIP_BYTES)) {
        if (skip != 0 && ibs > LLONG_MAX / skip) {
            builtin_error ("skip offset overflow");
            return EXECUTION_FAILURE;
        }
        skip_bytes = ibs * skip;
    }
    if (!(oflag & DDO_SEEK_BYTES)) {
        if (seek != 0 && obs > LLONG_MAX / seek) {
            builtin_error ("seek offset overflow");
            return EXECUTION_FAILURE;
        }
        seek_bytes = obs * seek;
    }
    if ((off_t) skip_bytes < 0 || (uintmax_t) (off_t) skip_bytes != (uintmax_t) skip_bytes ||
        (off_t) seek_bytes < 0 || (uintmax_t) (off_t) seek_bytes != (uintmax_t) seek_bytes ||
        (uintmax_t) ibs > SIZE_MAX - 1 || (uintmax_t) cbs > SIZE_MAX - 1) {
        builtin_error ("size or offset exceeds the platform limit");
        return EXECUTION_FAILURE;
    }

    /* Open input. "-" means stdin. */
    int input_owned = strcmp (iname, "-") != 0;
    int output_owned = strcmp (oname, "-") != 0;
    int ifd;
    if (!input_owned) {
        ifd = STDIN_FILENO;
    } else {
        ifd = open (iname, O_RDONLY | O_CLOEXEC | dd_open_flags (iflag));
        if (ifd < 0) {
            dd_file_error ("failed to open", iname, errno);
            return EXECUTION_FAILURE;
        }
    }

    /* Open output. "-" means stdout. conv=notrunc inhibits O_TRUNC so
       in-place writes keep data outside the written range. */
    int ofd;
    if (!output_owned) {
        ofd = STDOUT_FILENO;
    } else {
        int flags = O_WRONLY | O_CREAT;
        if (conv & DDC_NOCREAT) flags &= ~O_CREAT;
        if (conv & DDC_EXCL) flags |= O_EXCL;
        /* Preserve skipped output blocks, then truncate at the seek position.
           Like GNU dd, seek_bytes below one obs block still opens truncated. */
        if (!(conv & DDC_NOTRUNC) && seek_bytes / obs == 0) flags |= O_TRUNC;
        if (oflag & DDO_APPEND) flags |= O_APPEND;
        ofd = open (oname, flags | O_CLOEXEC | dd_open_flags (oflag), 0666);
        if (ofd < 0) {
            dd_file_error ("failed to open", oname, errno);
            if (input_owned) close (ifd);
            return EXECUTION_FAILURE;
        }
    }

    /* Apply skip / seek. */
    int skipped = skip > 0 ? dd_skip_bytes (ifd, skip_bytes) : 0;
    if (skipped > 0 && !(status & DDS_NONE)) {
        /* As GNU dd says it; nothing is copied, and the status is 0. */
        char *q = bos_quotef (input_owned ? iname : "standard input");
        fprintf (stderr, "dd: %s: cannot skip to specified offset\n", q ? q : iname);
        free (q);
    }
    if (skipped < 0) {
        dd_position_error (input_owned ? iname : "standard input", "cannot skip", errno,
                           status & DDS_NONE, status & DDS_NOXFER);
        if (input_owned) close (ifd);
        if (output_owned) close (ofd);
        return EXECUTION_FAILURE;
    }
    if (seek > 0) {
        off_t position = lseek (ofd, (off_t) seek_bytes, SEEK_CUR);
        if (position < 0) {
            dd_position_error (output_owned ? oname : "standard output", "cannot seek", errno,
                               status & DDS_NONE, status & DDS_NOXFER);
            if (input_owned) close (ifd);
            if (output_owned) close (ofd);
            return EXECUTION_FAILURE;
        }
        if (output_owned && !(conv & DDC_NOTRUNC)) {
            struct stat st;
            if (fstat (ofd, &st) < 0 ||
                (S_ISREG (st.st_mode) && ftruncate (ofd, position) < 0)) {
                builtin_error ("truncate %s: %s", oname, strerror (errno));
                if (input_owned) close (ifd);
                close (ofd);
                return EXECUTION_FAILURE;
            }
        }
    }

    /* Main copy loop. */
    long long ifull = 0, ipart = 0, ofull = 0, opart = 0;
    long long bytes_total = 0;
    int final_seek = 0;     /* conv=sparse: the last output block was a seek */
    double start_time = dd_now_seconds ();
    double next_progress = start_time + 1.0;
    struct sigaction old_usr1;
    int have_usr1 = 0;

    if (status & DDS_PROGRESS) {
        struct sigaction sa;
        memset (&sa, 0, sizeof sa);
        sa.sa_handler = dd_sigusr1_handler;
        sigemptyset (&sa.sa_mask);
        if (sigaction (SIGUSR1, &sa, &old_usr1) == 0) {
            have_usr1 = 1;
            dd_sigusr1_progress = 0;
        }
    }

    unsigned char *ibuf = malloc ((size_t) ibs);
    /* Swab is global across blocks (GNU semantics): a held carry byte may
       prepend the next block's output, so the swab buffer needs room for
       ibs + 1 bytes. */
    unsigned char *swbuf = NULL;
    unsigned char swab_carry = 0;
    int swab_have_carry = 0;
    if ((conv & DDC_SWAB) && ibs > 0)
        swbuf = malloc ((size_t) ibs + 1);

    /* conv=block/unblock reblocking buffer + carried record state. block
       can expand (empty records emit cbs spaces each), so size to
       ibs*cbs+1. Unblock can add one newline per input byte and also flush
       spaces carried from earlier blocks, requiring 2*ibs+cbs bytes. */
    unsigned char *rebuf = NULL;
    dd_block_state rbstate;
    memset (&rbstate, 0, sizeof rbstate);
    rbstate.cbs = cbs;
    /* One translation table, composed as GNU dd does: EBCDIC to ASCII,
       then the case fold, then ASCII to EBCDIC. Records are framed after
       translation, so conv=ebcdic pads and splits with EBCDIC bytes. */
    unsigned char xlate[256];
    int translate = (conv & (DDC_UCASE | DDC_LCASE | DDC_ASCII | DDC_EBCDIC | DDC_IBM)) != 0;
    for (int c = 0; c < 256; c++) {
        unsigned char v = (conv & DDC_ASCII) ? dd_tbl_ascii[c] : (unsigned char) c;
        if (conv & DDC_UCASE) v = (unsigned char) toupper (v);
        else if (conv & DDC_LCASE) v = (unsigned char) tolower (v);
        if (conv & DDC_EBCDIC) v = dd_tbl_ebcdic[v];
        else if (conv & DDC_IBM) v = dd_tbl_ibm[v];
        xlate[c] = v;
    }
    rbstate.nl = (conv & DDC_EBCDIC) ? dd_tbl_ebcdic['\n'] : (conv & DDC_IBM) ? dd_tbl_ibm['\n'] : '\n';
    rbstate.sp = (conv & DDC_EBCDIC) ? dd_tbl_ebcdic[' '] : (conv & DDC_IBM) ? dd_tbl_ibm[' '] : ' ';
    if (reblock) {
        size_t rbsz;
        /* conv=swab runs before the reblocker (GNU order), and a carried
           swab byte can make one block's input ibs + 1 bytes. */
        size_t rin = (size_t) ibs + ((conv & DDC_SWAB) ? 1 : 0);
        if (conv & DDC_BLOCK) {
            /* rin*cbs may overflow for absurd sizes; guard it. Both rin and
               cbs are positive here, so compare in size_t arithmetic. */
            if ((size_t) cbs > (SIZE_MAX - 1) / rin) {
                builtin_error ("cbs reblock buffer overflow");
                free (ibuf); free (swbuf);
                if (have_usr1) sigaction (SIGUSR1, &old_usr1, NULL);
                if (input_owned) close (ifd);
                if (output_owned) close (ofd);
                return EXECUTION_FAILURE;
            }
            rbsz = rin * (size_t) cbs + 1;
        } else {
            if (rin > (SIZE_MAX - (size_t) cbs) / 2) {
                builtin_error ("cbs reblock buffer overflow");
                free (ibuf); free (swbuf);
                if (have_usr1) sigaction (SIGUSR1, &old_usr1, NULL);
                if (input_owned) close (ifd);
                if (output_owned) close (ofd);
                return EXECUTION_FAILURE;
            }
            rbsz = 2 * rin + (size_t) cbs;
        }
        rebuf = malloc (rbsz);
    }

    if (!ibuf || ((conv & DDC_SWAB) && !swbuf) || (reblock && !rebuf)) {
        builtin_error ("malloc: %s", strerror (errno));
        free (ibuf);
        free (swbuf);
        free (rebuf);
        if (have_usr1) sigaction (SIGUSR1, &old_usr1, NULL);
        if (input_owned) close (ifd);
        if (output_owned) close (ofd);
        return EXECUTION_FAILURE;
    }

    struct sigaction old_int, int_action = { 0 };
    int have_int = 0;
    int rc = EXECUTION_SUCCESS;
    struct dd_out out = { 0 };
    out.fd = ofd;
    out.obs = (size_t) obs;
    out.sparse = (conv & DDC_SPARSE) != 0;
    out.name = output_owned ? oname : "standard output";
    out.direct = bs > 0 && !(conv & (DDC_UCASE | DDC_LCASE | DDC_ASCII | DDC_EBCDIC | DDC_IBM | DDC_SWAB | DDC_BLOCK | DDC_UNBLOCK));
    if (!out.direct && !(out.buf = malloc ((size_t) obs))) {
        builtin_error ("memory exhausted");
        rc = EXECUTION_FAILURE;
        goto done;
    }
    dd_interrupted = 0;
    if (sigaction (SIGINT, NULL, &old_int) == 0 && old_int.sa_handler == SIG_DFL) {
        int_action.sa_handler = dd_sigint_handler;
        sigemptyset (&int_action.sa_mask);
        have_int = sigaction (SIGINT, &int_action, NULL) == 0;
    }

    /* Track the intended position: a failed read may itself move the file
       offset.  ESPIPE means a stream, where seeking past a block is impossible. */
    off_t input_pos = lseek (ifd, 0, SEEK_CUR);
    int input_seek_errno = input_pos < 0 ? errno : 0;
    long long bytes_in = 0;  /* input bytes read, for iflag=count_bytes */
    while (!dd_interrupted &&
           ((iflag & DDI_COUNT_BYTES) ? (count < 0 || bytes_in < count)
                                    : (count < 0 || (ifull + ipart) < count))) {
        ssize_t r;
        size_t want = (size_t) ibs;
        if ((iflag & DDI_COUNT_BYTES) && count >= 0) {
            long long remain = count - bytes_in;
            if (remain <= 0) break;
            if (remain < ibs) want = (size_t) remain;
        }
        if (iflag & DDI_FULLBLOCK) {
            r = dd_read_full (ifd, ibuf, want);
        } else {
            do { r = read (ifd, ibuf, want); }
            while (r < 0 && errno == EINTR && !dd_interrupted);
        }
        if (dd_interrupted) goto done;
        if (r < 0) {
            int read_errno = errno;
            const char *name = input_owned ? iname : "standard input";
            if (!(conv & DDC_NOERROR) || !(status & DDS_NONE)) {
                /* GNU dd names the file with quoteaf (shell-escape-always
                   quoting): ASCII apostrophes in every locale. */
                fputs ("dd: error reading '", stderr);
                for (const char *q = name; *q; q++) {
                    if (*q == '\'') fputs ("'\\''", stderr);
                    else fputc (*q, stderr);
                }
                fprintf (stderr, "': %s\n", strerror (read_errno));
            }
            if (!(conv & DDC_NOERROR)) {
                rc = EXECUTION_FAILURE;
                break;
            }
            if (!(status & DDS_NONE)) {
                fprintf (stderr, "%lld+%lld records in\n", ifull, ipart);
                fprintf (stderr, "%lld+%lld records out\n", out.full, out.part);
                if (!(status & DDS_NOXFER))
                    dd_print_xfer (out.bytes, dd_now_seconds () - start_time, 0);
            }
            if (input_seek_errno != ESPIPE) {
                int seek_error = input_seek_errno;
                if (!seek_error) {
                    off_t current = lseek (ifd, 0, SEEK_CUR);
                    if (input_pos <= (off_t) (LLONG_MAX - ibs) && current >= 0) {
                        input_pos += (off_t) ibs;
                        if (lseek (ifd, input_pos, SEEK_SET) < 0)
                            seek_error = errno;
                    } else
                        seek_error = current < 0 ? errno : EOVERFLOW;
                }
                if (seek_error) {
                    fprintf (stderr, "dd: %s: cannot seek: %s\n", name, strerror (seek_error));
                    rc = EXECUTION_FAILURE;
                    input_seek_errno = ESPIPE; /* do not repeat the diagnostic */
                }
            }
            if (!(conv & DDC_SYNC)) continue;
            r = 0; /* a failed block is a partial input record */
        } else if (r == 0) break;
        else if (!input_seek_errno) {
            if (input_pos <= (off_t) (LLONG_MAX - r)) input_pos += r;
            else input_seek_errno = EOVERFLOW;
        }
        if (r == ibs) ifull++;
        else          ipart++;
        bytes_in += r;

        /* conv ordering matches GNU dd: sync-pad the short block, then
           translate (case-fold / charset), then swab the (possibly padded)
           block. conv=sync pads with NULs, or with spaces when
           conv=block/unblock is active (POSIX; the pad spaces form trailing
           records, and are translated like input, e.g. to EBCDIC). With
           reblock active the translated, swabbed bytes feed the record
           reblocker, which owns the output framing. */
        if ((conv & DDC_SYNC) && r < ibs) {
            memset (ibuf + r, reblock ? ' ' : 0, (size_t) (ibs - r));
            r = (ssize_t) ibs;
        }
        if (translate)
            for (ssize_t k = 0; k < r; k++)
                ibuf[k] = xlate[ibuf[k]];

        unsigned char *wbuf = ibuf;
        size_t wlen = (size_t) r;

        if (reblock) {
            const unsigned char *rsrc = ibuf;
            size_t rlen = (size_t) r;
            if (conv & DDC_SWAB) {
                rlen = dd_swab_stream (ibuf, (size_t) r, swbuf,
                                       &swab_carry, &swab_have_carry);
                rsrc = swbuf;
            }
            /* A zero length would be the reblocker's EOF flush. */
            if (rlen == 0)
                wlen = 0;
            else if (conv & DDC_BLOCK)
                wlen = dd_block_stream (rsrc, rlen, rebuf, &rbstate);
            else
                wlen = dd_unblock_stream (rsrc, rlen, rebuf, &rbstate);
            wbuf = rebuf;
        } else {
            /* Select the write source. conv=swab streams through the global
               carry buffer; the produced length can differ from r by one
               byte (a held carry consumed from a previous block). */
            if (conv & DDC_SWAB) {
                wbuf = swbuf;
                wlen = dd_swab_stream (ibuf, (size_t) r, swbuf,
                                       &swab_carry, &swab_have_carry);
            }
        }

        /* conv=sparse (GNU): seek over an all-NUL output record instead of
           writing it; an unseekable output drops the advisory request. */
        if (dd_put (&out, wbuf, wlen) < 0) {
            rc = EXECUTION_FAILURE;
            goto done;
        }

        if (status & DDS_PROGRESS) {
            double now = dd_now_seconds ();
            if (dd_sigusr1_progress || now >= next_progress) {
                dd_sigusr1_progress = 0;
                dd_print_xfer (out.bytes, now - start_time, 1);
                next_progress = now + 1.0;
            }
        }
    }

    if (dd_interrupted) goto done;
    /* Flush a final unterminated record for conv=block/unblock. block pads
       a short trailing record to cbs with spaces; unblock terminates a
       short trailing record with a newline. */
    if (rc == EXECUTION_SUCCESS && reblock) {
        size_t flen;
        /* GNU feeds a held swab byte to the reblocker before its flush. */
        if ((conv & DDC_SWAB) && swab_have_carry) {
            unsigned char tail = swab_carry;
            swab_have_carry = 0;
            flen = (conv & DDC_BLOCK) ? dd_block_stream (&tail, 1, rebuf, &rbstate)
                                      : dd_unblock_stream (&tail, 1, rebuf, &rbstate);
            if (dd_put (&out, rebuf, flen) < 0)
                rc = EXECUTION_FAILURE;
        }
        if (conv & DDC_BLOCK)
            flen = dd_block_stream (NULL, 0, rebuf, &rbstate);
        else
            flen = dd_unblock_stream (NULL, 0, rebuf, &rbstate);
        if (rc == EXECUTION_SUCCESS && dd_put (&out, rebuf, flen) < 0)
            rc = EXECUTION_FAILURE;
    }

    /* Flush any held swab carry byte (odd-length stream). GNU emits the
       trailing unpaired byte verbatim. */
    if (rc == EXECUTION_SUCCESS && (conv & DDC_SWAB) && swab_have_carry) {
        unsigned char tail = swab_carry;
        swab_have_carry = 0;
        if (dd_put (&out, &tail, 1) < 0)
            rc = EXECUTION_FAILURE;
    }
    /* The last, partial output record. */
    if (rc == EXECUTION_SUCCESS && dd_flush_out (&out) < 0)
        rc = EXECUTION_FAILURE;

done:
    ofull = out.full;
    opart = out.part;
    bytes_total = out.bytes;
    final_seek = out.final_seek;
    free (out.buf);
    /* A trailing sparse seek leaves the file short: extend it, as GNU dd
       does, so the hole is part of the output. */
    if (final_seek) {
        struct stat st;
        off_t end = lseek (ofd, 0, SEEK_CUR);
        if (fstat (ofd, &st) == 0 && S_ISREG (st.st_mode) && end > st.st_size
            && ftruncate (ofd, end) < 0) {
            builtin_error ("failed to truncate to %lld bytes in output file %s: %s",
                           (long long) end, output_owned ? oname : "standard output",
                           strerror (errno));
            rc = EXECUTION_FAILURE;
        }
    }
    free (rebuf);
    free (swbuf);
    free (ibuf);
    if (rc == EXECUTION_SUCCESS && !dd_interrupted) {
        if ((conv & DDC_FSYNC) && fsync (ofd) < 0) {
            builtin_error ("fsync: %s", strerror (errno));
            rc = EXECUTION_FAILURE;
        }
#if defined (_POSIX_SYNCHRONIZED_IO) && _POSIX_SYNCHRONIZED_IO > 0
        if (rc == EXECUTION_SUCCESS && (conv & DDC_FDATASYNC) && fdatasync (ofd) < 0) {
            builtin_error ("fdatasync: %s", strerror (errno));
            rc = EXECUTION_FAILURE;
        }
#else
        if (rc == EXECUTION_SUCCESS && (conv & DDC_FDATASYNC) && fsync (ofd) < 0) {
            builtin_error ("fdatasync: %s", strerror (errno));
            rc = EXECUTION_FAILURE;
        }
#endif
    }
    if (have_usr1) sigaction (SIGUSR1, &old_usr1, NULL);
    if (input_owned) close (ifd);
    if (output_owned && close (ofd) < 0) {
        builtin_error ("close %s: %s", oname, strerror (errno));
        rc = EXECUTION_FAILURE;
    }

    /* Summary unless status=none. */
    if (!(status & DDS_NONE)) {
        fprintf (stderr, "%lld+%lld records in\n",  ifull, ipart);
        fprintf (stderr, "%lld+%lld records out\n", ofull, opart);
        if (!(status & DDS_NOXFER))
            dd_print_xfer (bytes_total, dd_now_seconds () - start_time, 0);
    }
    if (have_int) sigaction (SIGINT, &old_int, NULL);
    int interrupted = dd_interrupted;
    dd_interrupted = 0;
    if (interrupted) raise (interrupted);
    return rc;
}

static void
dd_position_error (const char *name, const char *what, int err, int status_none, int status_noxfer)
{
    fprintf (stderr, "dd: %s: %s: %s\n", name, what, strerror (err));
    if (status_none) return;
    fputs ("0+0 records in\n0+0 records out\n", stderr);
    if (!status_noxfer) dd_print_xfer (0, 0.0, 0);
}

char *dd_doc[] = {
    "Convert and copy a file (POSIX dd subset).",
    "",
    "    bashdd [if=FILE] [of=FILE] [bs=N|ibs=N obs=N] [cbs=N] [count=N]",
    "           [skip=N] [seek=N]",
    "           [conv=notrunc,sync,noerror,swab,fsync,fdatasync,excl,nocreat,",
    "                 ucase,lcase,block,unblock,sparse,ascii,ebcdic,ibm]",
    "           [iflag=fullblock,count_bytes,skip_bytes,OPEN]",
    "           [oflag=append,seek_bytes,OPEN]",
    "           OPEN: directory, dsync, sync, nonblock, noatime, noctty, nofollow;",
    "           direct and nocache are accepted and change nothing",
    "           [status=none|noxfer|progress]",
    "    bashdd --help | --version",
    "",
    "Block sizes accept POSIX suffixes (c=1, w=2, b=512, k=1024,",
    "K=1024, M=1024^2, G=1024^3) and 'xN' multipliers (e.g. 2x1024).",
    "",
    "conv=block reblocks newline-delimited records to fixed cbs-byte",
    "records (space-padded / truncated); conv=unblock reverses it",
    "(strip trailing spaces, append newline). Both require cbs=N.",
    "conv=sparse seeks over all-NUL output blocks instead of writing them.",
    "conv=ebcdic and conv=ibm translate ASCII to an EBCDIC table, and",
    "conv=ascii translates EBCDIC to ASCII; with cbs=N they also block",
    "(ebcdic, ibm) or unblock (ascii) the records.",
    (char *) NULL
};

struct builtin bashdd_struct = {
    "bashdd",
    dd_builtin,
    BUILTIN_ENABLED,
    dd_doc,
    "bashdd [if=FILE] [of=FILE] [bs=N] [count=N] [skip=N] [seek=N] [conv=...] [iflag=...] [oflag=...] [status=...]",
    0
};

/* Also register under the bare `dd` name so `type -t dd == builtin`
   holds. Same function pointer. The /bin/dd shim still routes
   external fork-execs through _bash_shim → builtin dispatch. */
struct builtin dd_struct = {
    "dd",
    dd_builtin,
    BUILTIN_ENABLED,
    dd_doc,
    "dd [if=FILE] [of=FILE] [bs=N] [count=N] [skip=N] [seek=N] [conv=...] [iflag=...] [oflag=...] [status=...]",
    0
};
