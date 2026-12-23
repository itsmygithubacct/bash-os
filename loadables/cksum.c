/* SPDX-License-Identifier: MIT */
/* cksum.c — POSIX cksum(1) as a bash builtin.
 *
 * Phase S of bash-os POSIX gap-fillers.
 *
 *   cksum [FILE...]
 *       Print "<crc> <bytes> <name>" lines, one per FILE. With no
 *       FILE, reads stdin and prints "<crc> <bytes>" with no name.
 *       An explicit "-" reads stdin and retains "-" as the name.
 *   cksum -a md5|sha1|sha224|sha256|sha384|sha512 [FILE...]
 *       Match GNU cksum digest modes for common algorithms, defaulting
 *       to tagged output: "SHA256 (FILE) = HEX". --untagged emits
 *       "HEX  FILE". With stdin, FILE is "-". blake2b is also accepted,
 *       with -l/--length BITS (a multiple of 8, at most 512) selecting a
 *       shorter BLAKE2b digest tagged "BLAKE2b-BITS".
 *   cksum [-a ALG] -c|--check [--quiet] [--status] [--strict] [-w]
 *         [--ignore-missing] [FILE...]
 *       Verify GNU checksum lists: tagged "ALG (FILE) = HEX" lines of
 *       any supported digest, or untagged "HEX  FILE" lines of the -a
 *       algorithm. Reports and exit status follow GNU cksum.
 *
 * Algorithm: POSIX-defined CRC-32 (the "Ethernet" polynomial 0x04C11DB7
 * as a non-reflected CRC, with the file length appended as input bytes
 * before the final XOR-with-zero, per POSIX.1-2024 cksum spec). NOT
 * the same as gzip's CRC-32 (which is reflected). Digest modes use the
 * same vendored mbedTLS primitives as crypto.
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
#include <stdint.h>
#include <inttypes.h>
#include <fcntl.h>
#include <ctype.h>
#include <strings.h>
#include <sys/stat.h>

#include "_mbedtls_md5.h"
#include "_mbedtls_sha1.h"
#include "_mbedtls_sha256.h"
#include "_mbedtls_sha512.h"
#include "_monocypher_monocypher.h"
#include "loadables.h"
#include "utility-signal.h"
#include "gnu-longopt.h"
#include "name-error.h"
#include "gnu-quote.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "argv-permute.h"

/* POSIX cksum CRC-32 table (non-reflected, polynomial 0x04C11DB7). */
/* bck_table[N][B]: what the byte B adds to the CRC with N bytes after it. */
static uint32_t bck_table[16][256];
static int bck_table_init = 0;

static void
bck_init_table (void)
{
    if (bck_table_init) return;
    for (int i = 0; i < 256; i++) {
        uint32_t c = (uint32_t) i << 24;
        for (int j = 0; j < 8; j++) {
            c = (c & 0x80000000U) ? (c << 1) ^ 0x04C11DB7U : (c << 1);
        }
        bck_table[0][i] = c;
    }
    for (int n = 1; n < 16; n++)
        for (int i = 0; i < 256; i++)
            bck_table[n][i] = bck_table[n - 1][i] << 8 ^ bck_table[0][bck_table[n - 1][i] >> 24];
    bck_table_init = 1;
}

/* The CRC after the N bytes at P, sixteen of them at a time. */
static uint32_t
bck_crc (uint32_t crc, const unsigned char *p, size_t n)
{
    for (; n >= 16; p += 16, n -= 16) {
        uint32_t sum = bck_table[15][p[0] ^ crc >> 24] ^ bck_table[14][p[1] ^ (crc >> 16 & 0xFF)]
                       ^ bck_table[13][p[2] ^ (crc >> 8 & 0xFF)] ^ bck_table[12][p[3] ^ (crc & 0xFF)];
        for (int i = 4; i < 16; i += 4)
            sum ^= bck_table[15 - i][p[i]] ^ bck_table[14 - i][p[i + 1]]
                   ^ bck_table[13 - i][p[i + 2]] ^ bck_table[12 - i][p[i + 3]];
        crc = sum;
    }
    for (; n; p++, n--)
        crc = crc << 8 ^ bck_table[0][(crc >> 24 ^ *p) & 0xFF];
    return crc;
}

/* Stream FD into the running CRC + byte count. POSIX algorithm. */
static int
bck_compute_fd (int fd, uint32_t *crc_out, uint64_t *bytes_out)
{
    bck_init_table ();
    uint32_t crc = 0;
    uint64_t bytes = 0;
    unsigned char buf[65536];
    ssize_t n = 0;
    while ((n = bos_read (fd, buf, sizeof buf)) > 0) {
        crc = bck_crc (crc, buf, (size_t) n);
        bytes += (uint64_t) n;
    }
    if (n < 0) return -1;
    /* POSIX: append length octets least-significant first, omitting high
       zero bytes, then final XOR with 0xFFFFFFFF. */
    uint64_t len = bytes;
    while (len > 0) {
        crc = (crc << 8) ^ bck_table[0][((crc >> 24) ^ (len & 0xFF)) & 0xFF];
        len >>= 8;
    }
    crc = ~crc;
    *crc_out = crc;
    *bytes_out = bytes;
    return 0;
}

enum bck_alg {
    BCK_ALG_CRC = 0,
    BCK_ALG_MD5,
    BCK_ALG_SHA1,
    BCK_ALG_SHA224,
    BCK_ALG_SHA256,
    BCK_ALG_SHA384,
    BCK_ALG_SHA512,
    BCK_ALG_SHA512_224,
    BCK_ALG_SHA512_256,
    BCK_ALG_BLAKE2B,
    /* GNU cksum's legacy algorithms: like crc, a number and a size. */
    BCK_ALG_BSD,
    BCK_ALG_SYSV,
    BCK_ALG_CRC32B,
    BCK_ALG_SM3
};

/* crc, bsd, sysv and crc32b print a checksum and a size, not a digest. */
static int
bck_legacy (enum bck_alg alg)
{
    return alg == BCK_ALG_CRC || alg == BCK_ALG_BSD || alg == BCK_ALG_SYSV || alg == BCK_ALG_CRC32B;
}

/* The BSD sum (16-bit rotate-and-add, 1024-byte blocks), the System V
   sum (byte sum folded to 16 bits, 512-byte blocks) and the reflected
   CRC-32 of zlib/ISO-HDLC (crc32b), as documented for GNU sum/cksum. */
static int
bck_compute_legacy_fd (int fd, enum bck_alg alg, uint32_t *value, uint64_t *bytes_out)
{
    static uint32_t table[256];
    static int table_ready;
    uint32_t bsd = 0, sum = 0, crc = 0xFFFFFFFFU;
    uint64_t bytes = 0;
    unsigned char buf[8192];
    ssize_t n;

    if (alg == BCK_ALG_CRC)
        return bck_compute_fd (fd, value, bytes_out);
    if (alg == BCK_ALG_CRC32B && !table_ready) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int j = 0; j < 8; j++)
                c = (c & 1) ? (c >> 1) ^ 0xEDB88320U : c >> 1;
            table[i] = c;
        }
        table_ready = 1;
    }
    while ((n = bos_read (fd, buf, sizeof buf)) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            if (alg == BCK_ALG_BSD) {
                bsd = (bsd >> 1) + ((bsd & 1) << 15);
                bsd = (bsd + buf[i]) & 0xFFFF;
            } else if (alg == BCK_ALG_SYSV) {
                sum += buf[i];
            } else {
                crc = table[(crc ^ buf[i]) & 0xFF] ^ (crc >> 8);
            }
        }
        bytes += (uint64_t) n;
    }
    if (n < 0) return -1;
    if (alg == BCK_ALG_BSD) *value = bsd;
    else if (alg == BCK_ALG_SYSV) {
        uint32_t r = (sum & 0xFFFF) + (sum >> 16);
        *value = (r & 0xFFFF) + (r >> 16);
    } else *value = ~crc;
    *bytes_out = bytes;
    return 0;
}

/* One legacy result line (NAME NULL for unnamed stdin). */
static void
bck_print_legacy (enum bck_alg alg, uint32_t value, uint64_t bytes, const char *name, int delim, int raw)
{
    if (raw) {
        unsigned char b[4] = { (unsigned char) (value >> 24), (unsigned char) (value >> 16),
                               (unsigned char) (value >> 8), (unsigned char) value };
        int wide = alg == BCK_ALG_CRC || alg == BCK_ALG_CRC32B;
        fwrite (wide ? b : b + 2, 1, wide ? 4 : 2, stdout);
        return;
    }
    if (alg == BCK_ALG_BSD)
        printf ("%05" PRIu32 " %5" PRIu64, value, (bytes + 1023) / 1024);
    else if (alg == BCK_ALG_SYSV)
        printf ("%" PRIu32 " %" PRIu64, value, (bytes + 511) / 512);
    else
        printf ("%" PRIu32 " %" PRIu64, value, bytes);
    if (name)
        printf (" %s", name);
    putchar (delim);
}

/* sum(1) is these two algorithms. sysv is System V (-s); otherwise BSD. */
int
bck_sum_compute (int fd, int sysv, uint32_t *value, uint64_t *bytes)
{
    return bck_compute_legacy_fd (fd, sysv ? BCK_ALG_SYSV : BCK_ALG_BSD, value, bytes);
}

void
bck_sum_print (int sysv, uint32_t value, uint64_t bytes, const char *name)
{
    bck_print_legacy (sysv ? BCK_ALG_SYSV : BCK_ALG_BSD, value, bytes, name, '\n', 0);
}

static enum bck_alg
bck_parse_alg (const char *alg)
{
    if (!strcmp (alg, "crc")) return BCK_ALG_CRC;
    if (!strcmp (alg, "md5")) return BCK_ALG_MD5;
    if (!strcmp (alg, "sha1")) return BCK_ALG_SHA1;
    if (!strcmp (alg, "sha224")) return BCK_ALG_SHA224;
    if (!strcmp (alg, "sha256")) return BCK_ALG_SHA256;
    if (!strcmp (alg, "sha384")) return BCK_ALG_SHA384;
    if (!strcmp (alg, "sha512")) return BCK_ALG_SHA512;
    if (!strcmp (alg, "sha512224") || !strcmp (alg, "sha512/224")) return BCK_ALG_SHA512_224;
    if (!strcmp (alg, "sha512256") || !strcmp (alg, "sha512/256")) return BCK_ALG_SHA512_256;
    if (!strcmp (alg, "blake2b")) return BCK_ALG_BLAKE2B;
    if (!strcmp (alg, "bsd")) return BCK_ALG_BSD;
    if (!strcmp (alg, "sysv")) return BCK_ALG_SYSV;
    if (!strcmp (alg, "crc32b")) return BCK_ALG_CRC32B;
    if (!strcmp (alg, "sm3")) return BCK_ALG_SM3;
    return (enum bck_alg) -1;
}

static const char *
bck_alg_tag (enum bck_alg alg)
{
    switch (alg) {
    case BCK_ALG_MD5: return "MD5";
    case BCK_ALG_SHA1: return "SHA1";
    case BCK_ALG_SHA224: return "SHA224";
    case BCK_ALG_SHA256: return "SHA256";
    case BCK_ALG_SHA384: return "SHA384";
    case BCK_ALG_SHA512: return "SHA512";
    case BCK_ALG_SHA512_224: return "SHA512/224";
    case BCK_ALG_SHA512_256: return "SHA512/256";
    case BCK_ALG_BLAKE2B: return "BLAKE2b";
    case BCK_ALG_SM3: return "SM3";
    case BCK_ALG_CRC:
    default: return "CRC";
    }
}

/* BLAKE2b digest bytes: -l/--length BITS / 8 (GNU's default is 64). The
   check mode sets it from each line's tag or digest. */
static size_t bck_b2_len = 64;

/* shasum -U folds CR and CRLF into LF, including across reads. */
static int bck_universal, bck_bits;
static unsigned int bck_tail, bck_tail_bits;
static int bck_pend_cr;

static ssize_t
bck_read_digest (int fd, unsigned char *buf, size_t cap)
{
    if (!bck_universal && !bck_bits) return bos_read (fd, buf, cap);
    unsigned char raw[8192];
    for (;;) {
        size_t count = cap - bck_pend_cr;
        ssize_t n = bos_read (fd, raw, count < sizeof raw ? count : sizeof raw);
        if (n < 0) return n;
        size_t used = 0;
        if (bck_bits) {
            for (ssize_t i = 0; i < n; i++) {
                if (raw[i] != '0' && raw[i] != '1') continue;
                bck_tail = (bck_tail << 1) | (raw[i] - '0');
                if (++bck_tail_bits == 8) {
                    buf[used++] = (unsigned char) bck_tail;
                    bck_tail = bck_tail_bits = 0;
                }
            }
            if (used || !n) return (ssize_t) used;
            continue;
        }
        for (ssize_t i = 0; i < n; i++) {
            unsigned char c = raw[i];
            if (bck_pend_cr) {
                bck_pend_cr = 0;
                buf[used++] = '\n';
                if (c == '\n') continue;
            }
            if (c == '\r') bck_pend_cr = 1;
            else buf[used++] = c;
        }
        if (!n && bck_pend_cr) {
            bck_pend_cr = 0;
            buf[used++] = '\n';
        }
        if (used || !n) return (ssize_t) used;
    }
}

static size_t
bck_alg_digest_len (enum bck_alg alg)
{
    switch (alg) {
    case BCK_ALG_MD5: return 16;
    case BCK_ALG_SHA1: return 20;
    case BCK_ALG_SHA224: return 28;
    case BCK_ALG_SHA256: return 32;
    case BCK_ALG_SHA384: return 48;
    case BCK_ALG_SHA512: return 64;
    case BCK_ALG_SHA512_224: return 28;
    case BCK_ALG_SHA512_256: return 32;
    case BCK_ALG_BLAKE2B: return bck_b2_len;
    case BCK_ALG_SM3: return 32;
    case BCK_ALG_CRC:
    default: return 0;
    }
}

static void
bck_hex (const unsigned char *digest, size_t len, char *out)
{
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hx[(digest[i] >> 4) & 0x0f];
        out[i * 2 + 1] = hx[digest[i] & 0x0f];
    }
    out[len * 2] = '\0';
}

/* RFC 4648 base64 (with '=' padding) of LEN digest bytes, for --base64. */
static void
bck_base64 (const unsigned char *d, size_t len, char *out)
{
    static const char tab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        unsigned long w = (unsigned long) d[i] << 16;
        if (i + 1 < len) w |= (unsigned long) d[i + 1] << 8;
        if (i + 2 < len) w |= d[i + 2];
        out[o++] = tab[(w >> 18) & 63];
        out[o++] = tab[(w >> 12) & 63];
        out[o++] = i + 1 < len ? tab[(w >> 6) & 63] : '=';
        out[o++] = i + 2 < len ? tab[w & 63] : '=';
    }
    out[o] = '\0';
}

static int
bck_base64_value (unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* The digest field of a checksum line, in hexadecimal or (as --base64
   writes it) base64, as lowercase hex in OUT. -1 when TEXT is neither
   form of a LEN-byte digest. */
static int
bck_digest_to_hex (const char *text, size_t len, char *out)
{
    size_t n = strlen (text);
    if (n == 2 * len) {
        for (size_t i = 0; i < n; i++) {
            if (!isxdigit ((unsigned char) text[i])) return -1;
            out[i] = (char) tolower ((unsigned char) text[i]);
        }
        out[n] = '\0';
        return 0;
    }
    if (!len || n != 4 * ((len + 2) / 3)) return -1;
    unsigned char bytes[66];
    size_t got = 0;
    for (size_t i = 0; i < n; i += 4) {
        int v[4], pad = 0;
        for (int k = 0; k < 4; k++) {
            unsigned char c = (unsigned char) text[i + k];
            if (c == '=' && i + 4 == n && k >= 2) { v[k] = 0; pad++; continue; }
            if (pad) return -1;
            if ((v[k] = bck_base64_value (c)) < 0) return -1;
        }
        unsigned long w = ((unsigned long) v[0] << 18) | ((unsigned long) v[1] << 12)
                        | ((unsigned long) v[2] << 6) | (unsigned long) v[3];
        unsigned char b[3] = { (unsigned char) (w >> 16), (unsigned char) (w >> 8), (unsigned char) w };
        for (int k = 0; k < 3 - pad; k++) bytes[got++] = b[k];
    }
    if (got != len) return -1;
    bck_hex (bytes, len, out);
    return 0;
}

/* SM3 (GB/T 32905-2016; the published description in
   draft-shen-sm3-hash): SHA-256-style padding, 64-word expansion and a
   64-round compression with the T, FF, GG, P0 and P1 functions. */
#define BCK_ROTL(x, n) ((uint32_t) (((x) << ((n) & 31)) | ((x) >> ((32 - ((n) & 31)) & 31))))
typedef struct { uint32_t v[8]; unsigned char buf[64]; size_t used; uint64_t bytes; } bck_sm3;

static void
bck_sm3_block (bck_sm3 *c, const unsigned char *b)
{
    uint32_t w[68], w1[64];
    for (int j = 0; j < 16; j++)
        w[j] = (uint32_t) b[4 * j] << 24 | (uint32_t) b[4 * j + 1] << 16 | (uint32_t) b[4 * j + 2] << 8 | b[4 * j + 3];
    for (int j = 16; j < 68; j++) {
        uint32_t x = w[j - 16] ^ w[j - 9] ^ BCK_ROTL (w[j - 3], 15);
        w[j] = (x ^ BCK_ROTL (x, 15) ^ BCK_ROTL (x, 23)) ^ BCK_ROTL (w[j - 13], 7) ^ w[j - 6];
    }
    for (int j = 0; j < 64; j++) w1[j] = w[j] ^ w[j + 4];
    uint32_t a = c->v[0], bb = c->v[1], cc = c->v[2], d = c->v[3];
    uint32_t e = c->v[4], f = c->v[5], g = c->v[6], h = c->v[7];
    for (int j = 0; j < 64; j++) {
        uint32_t t = j < 16 ? 0x79cc4519u : 0x7a879d8au;
        uint32_t ss1 = BCK_ROTL (BCK_ROTL (a, 12) + e + BCK_ROTL (t, j), 7);
        uint32_t ss2 = ss1 ^ BCK_ROTL (a, 12);
        uint32_t ff = j < 16 ? a ^ bb ^ cc : (a & bb) | (a & cc) | (bb & cc);
        uint32_t gg = j < 16 ? e ^ f ^ g : (e & f) | (~e & g);
        uint32_t tt1 = ff + d + ss2 + w1[j];
        uint32_t tt2 = gg + h + ss1 + w[j];
        d = cc; cc = BCK_ROTL (bb, 9); bb = a; a = tt1;
        h = g; g = BCK_ROTL (f, 19); f = e; e = tt2 ^ BCK_ROTL (tt2, 9) ^ BCK_ROTL (tt2, 17);
    }
    c->v[0] ^= a; c->v[1] ^= bb; c->v[2] ^= cc; c->v[3] ^= d;
    c->v[4] ^= e; c->v[5] ^= f; c->v[6] ^= g; c->v[7] ^= h;
}

static void
bck_sm3_init (bck_sm3 *c)
{
    static const uint32_t iv[8] = { 0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
                                    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e };
    memcpy (c->v, iv, sizeof iv);
    c->used = 0;
    c->bytes = 0;
}

static void
bck_sm3_update (bck_sm3 *c, const unsigned char *p, size_t n)
{
    c->bytes += n;
    while (n) {
        size_t take = 64 - c->used < n ? 64 - c->used : n;
        memcpy (c->buf + c->used, p, take);
        c->used += take; p += take; n -= take;
        if (c->used == 64) { bck_sm3_block (c, c->buf); c->used = 0; }
    }
}

static void
bck_sm3_final (bck_sm3 *c, unsigned char out[32])
{
    uint64_t bits = c->bytes * 8;
    unsigned char pad = 0x80, zero = 0, len[8];
    bck_sm3_update (c, &pad, 1);
    while (c->used != 56) bck_sm3_update (c, &zero, 1);
    for (int i = 0; i < 8; i++) len[i] = (unsigned char) (bits >> (56 - 8 * i));
    bck_sm3_update (c, len, 8);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (unsigned char) (c->v[i] >> 24); out[4 * i + 1] = (unsigned char) (c->v[i] >> 16);
        out[4 * i + 2] = (unsigned char) (c->v[i] >> 8); out[4 * i + 3] = (unsigned char) c->v[i];
    }
}

static int
bck_compute_digest_fd (int fd, enum bck_alg alg, unsigned char digest[64])
{
    unsigned char buf[8192];
    ssize_t n = 0;
    int rc = 0;

    bck_pend_cr = 0;
    bck_tail = bck_tail_bits = 0;
    switch (alg) {
    case BCK_ALG_MD5: {
        mbedtls_md5_context ctx;
        mbedtls_md5_init (&ctx);
        rc = mbedtls_md5_starts (&ctx);
        while (rc == 0 && (n = bck_read_digest (fd, buf, sizeof buf)) > 0)
            rc = mbedtls_md5_update (&ctx, buf, (size_t) n);
        if (rc == 0 && n < 0) rc = -1;
        if (rc == 0) rc = mbedtls_md5_finish (&ctx, digest);
        mbedtls_md5_free (&ctx);
        return rc;
    }
    case BCK_ALG_SHA1: {
        mbedtls_sha1_context ctx;
        mbedtls_sha1_init (&ctx);
        rc = mbedtls_sha1_starts (&ctx);
        while (rc == 0 && (n = bck_read_digest (fd, buf, sizeof buf)) > 0)
            rc = mbedtls_sha1_update (&ctx, buf, (size_t) n);
        if (rc == 0 && n < 0) rc = -1;
        if (rc == 0) rc = mbedtls_sha1_finish_bits (&ctx, digest, bck_tail, bck_tail_bits);
        mbedtls_sha1_free (&ctx);
        return rc;
    }
    case BCK_ALG_SHA224:
    case BCK_ALG_SHA256: {
        mbedtls_sha256_context ctx;
        mbedtls_sha256_init (&ctx);
        rc = mbedtls_sha256_starts (&ctx, alg == BCK_ALG_SHA224);
        while (rc == 0 && (n = bck_read_digest (fd, buf, sizeof buf)) > 0)
            rc = mbedtls_sha256_update (&ctx, buf, (size_t) n);
        if (rc == 0 && n < 0) rc = -1;
        if (rc == 0) rc = mbedtls_sha256_finish_bits (&ctx, digest, bck_tail, bck_tail_bits);
        mbedtls_sha256_free (&ctx);
        return rc;
    }
    case BCK_ALG_SHA384:
    case BCK_ALG_SHA512:
    case BCK_ALG_SHA512_224:
    case BCK_ALG_SHA512_256: {
        int kind = alg == BCK_ALG_SHA384 ? 1
                 : alg == BCK_ALG_SHA512_256 ? 2
                 : alg == BCK_ALG_SHA512_224 ? 3 : 0;
        mbedtls_sha512_context ctx;
        mbedtls_sha512_init (&ctx);
        rc = mbedtls_sha512_starts (&ctx, kind);
        while (rc == 0 && (n = bck_read_digest (fd, buf, sizeof buf)) > 0)
            rc = mbedtls_sha512_update (&ctx, buf, (size_t) n);
        if (rc == 0 && n < 0) rc = -1;
        if (rc == 0) rc = mbedtls_sha512_finish_bits (&ctx, digest, bck_tail, bck_tail_bits);
        mbedtls_sha512_free (&ctx);
        return rc;
    }
    case BCK_ALG_BLAKE2B: {
        crypto_blake2b_ctx ctx;
        crypto_blake2b_init (&ctx, bck_b2_len);
        while ((n = bck_read_digest (fd, buf, sizeof buf)) > 0)
            crypto_blake2b_update (&ctx, buf, (size_t) n);
        if (n < 0) return -1;
        crypto_blake2b_final (&ctx, digest);
        return 0;
    }
    case BCK_ALG_SM3: {
        bck_sm3 ctx;
        bck_sm3_init (&ctx);
        while ((n = bck_read_digest (fd, buf, sizeof buf)) > 0)
            bck_sm3_update (&ctx, buf, (size_t) n);
        if (n < 0) return -1;
        bck_sm3_final (&ctx, digest);
        return 0;
    }
    case BCK_ALG_CRC:
    default:
        return -1;
    }
}

/* --check: verify checksum lists. */
struct bck_check {
    int quiet, status, strict, warn, ignore;
    int alg_given;
    enum bck_alg alg;
};

static int bck_needs_escape (const char *s) { return strpbrk (s, "\\\n\r") != NULL; }

static void
bck_write_name (const char *s, int escape)
{
    for (; *s; s++) {
        if (escape && *s == '\\') fputs ("\\\\", stdout);
        else if (escape && *s == '\n') fputs ("\\n", stdout);
        else if (escape && *s == '\r') fputs ("\\r", stdout);
        else putchar ((unsigned char) *s);
    }
}

static void
bck_put_name (const char *s)
{
    int escape = bck_needs_escape (s);
    if (escape) putchar ('\\');
    bck_write_name (s, escape);
}

static int
bck_unescape (char *s)
{
    char *out = s;
    while (*s) {
        if (*s == '\\') {
            s++;
            if (*s == 'n') *out++ = '\n';
            else if (*s == 'r') *out++ = '\r';
            else if (*s == '\\') *out++ = '\\';
            else return -1;
            s++;
        } else *out++ = *s++;
    }
    *out = 0;
    return 0;
}

/* Hash NAME with ALG into HEX. MISSING is set when it does not exist. */
/* GNU's name for a checksum list or a listed file in a diagnostic: quoted
   only when needed, and standard input (a list read from "-") called
   'standard input'. Each returns its own static buffer, replaced on the
   next call. */
static const char *
bck_list_label (const char *file)
{
    static char *shown;
    free (shown);
    shown = bos_quotef (strcmp (file, "-") ? file : "standard input");
    return shown ? shown : file;
}

static const char *
bck_file_label (const char *file)
{
    static char *shown;
    free (shown);
    shown = bos_quotef (file);
    return shown ? shown : file;
}

/* QUIET (--ignore-missing) silences the error only for a missing file. */
static int
bck_hash_name (const char *name, enum bck_alg alg, char *hex, int quiet, int *missing)
{
    unsigned char digest[64];
    int from_stdin = !strcmp (name, "-");
    int fd = from_stdin ? STDIN_FILENO : open (name, O_RDONLY);
    *missing = 0;
    if (fd < 0) {
        *missing = errno == ENOENT;
        if (!(quiet && *missing)) builtin_error ("%s: %s", bck_file_label (name), strerror (errno));
        return -1;
    }
    int failed = bck_compute_digest_fd (fd, alg, digest) < 0;
    int saved = errno;
    if (!from_stdin) close (fd);
    if (failed) {
        builtin_error ("%s: %s", bck_file_label (name), strerror (saved ? saved : EIO));
        return -1;
    }
    bck_hex (digest, bck_alg_digest_len (alg), hex);
    return 0;
}

static int
bck_verify (const char *file, const struct bck_check *o)
{
    static const enum bck_alg tagged[] = {
        BCK_ALG_MD5, BCK_ALG_SHA1, BCK_ALG_SHA224, BCK_ALG_SHA256,
        BCK_ALG_SHA384, BCK_ALG_SHA512_224, BCK_ALG_SHA512_256, BCK_ALG_SHA512,
        BCK_ALG_BLAKE2B, BCK_ALG_SM3
    };
    int from_stdin = !strcmp (file, "-");
    FILE *f = from_stdin ? fdopen (dup (STDIN_FILENO), "r") : fopen (file, "r");
    if (!f) { builtin_error ("%s: %s", bck_file_label (file), strerror (errno)); return 1; }
    char *line = NULL;
    size_t cap = 0, number = 0, valid = 0, matched = 0, bad = 0, mismatched = 0, unreadable = 0;
    enum bck_alg last = o->alg;
    int rc = 0;
    ssize_t n;
    int mode_column = -1;
    while ((n = getline (&line, &cap, f)) >= 0) {
        number++;
        if (n && line[n - 1] == '\n') line[--n] = 0;
        if (n && line[n - 1] == '\r') line[--n] = 0;
        if (!n || line[0] == '#') continue;
        if ((size_t) n != strlen (line)) goto malformed;
        /* Leading blanks, then an optional '\'. BSD tags allow blanks
           around '(', ')' and '='. An untagged line is HEX, a blank or a
           tab (one is enough), an optional '*', then the name. */
        char *p = line, *name = NULL, *digest = NULL;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) continue;
        int escape = *p == '\\';
        if (escape) p++;
        enum bck_alg alg = (enum bck_alg) -1;
        bck_b2_len = 64;
        for (size_t i = 0; i < sizeof tagged / sizeof tagged[0]; i++) {
            const char *tag = bck_alg_tag (tagged[i]);
            size_t tl = strlen (tag);
            if (!strncmp (p, tag, tl)) {
                char *q = p + tl;
                if (*q == ' ') q++;
                if (*q == '(') {
                    alg = tagged[i];
                    name = q + 1;
                    break;
                }
            }
            /* "BLAKE2b-BITS (": a shorter digest, as GNU's -l writes. */
            if (tagged[i] == BCK_ALG_BLAKE2B && !strncmp (p, tag, tl) && p[tl] == '-') {
                char *end;
                errno = 0;
                unsigned long long bits = isdigit ((unsigned char) p[tl + 1])
                    ? strtoull (p + tl + 1, &end, 0) : 0;
                if (*end == ' ') end++;
                if (errno || !bits || bits > 512 || bits % 8 || *end != '(')
                    goto malformed;
                bck_b2_len = (size_t) bits / 8;
                alg = tagged[i];
                name = end + 1;
                break;
            }
        }
        if ((int) alg >= 0) {
            if (o->alg_given && alg != o->alg) goto malformed;
            char *end = strrchr (name, ')');
            if (!end) goto malformed;
            *end = 0;
            digest = end + 1;
            while (*digest == ' ' || *digest == '\t') digest++;
            if (*digest != '=') goto malformed;
            digest++;
            while (*digest == ' ' || *digest == '\t') digest++;
        } else {
            /* The digest runs to the first blank: hex, or base64 as
               --base64 writes it. */
            size_t hl = 0;
            while (p[hl] && p[hl] != ' ' && p[hl] != '\t') hl++;
            if (o->alg == BCK_ALG_BLAKE2B && o->alg_given) {
                /* GNU infers an untagged BLAKE2b digest's length from its
                   hex digits; it reads no untagged base64 BLAKE2b line. */
                size_t hx = 0;
                while (isxdigit ((unsigned char) p[hx])) hx++;
                if (hx != hl || hx < 2 || hx % 2 || hx > 128) goto malformed;
                bck_b2_len = hx / 2;
            }
            if (!o->alg_given || !hl || !p[hl]) goto malformed;
            char *np = p + hl;
            np++;
            int marked = *np == ' ' || *np == '*';
            if (mode_column < 0) mode_column = marked;
            if (mode_column) {
                if (!marked) goto malformed;
                np++;
            }
            alg = o->alg;
            digest = p;
            name = np;
            p[hl] = 0;
        }
        last = alg;
        char wanted[129];
        if (bck_digest_to_hex (digest, bck_alg_digest_len (alg), wanted) < 0) goto malformed;
        if (!*name || (escape && bck_unescape (name))) goto malformed;
        valid++;
        char actual[129];
        int missing = 0;
        /* GNU reports an unreadable listed file even under --status;
           --ignore-missing silences only one that does not exist. */
        int failed = bck_hash_name (name, alg, actual, o->ignore, &missing) < 0;
        if (failed && missing && o->ignore) continue;
        int matches = !failed && !strcmp (actual, wanted);
        matched += matches;
        if (!matches) { rc = 1; if (failed) unreadable++; else mismatched++; }
        if (!o->status && (!o->quiet || !matches)) {
            bck_put_name (name);
            printf (": %s\n", matches ? "OK" : failed ? "FAILED open or read" : "FAILED");
        }
        continue;
malformed:
        bad++;
        if (o->warn && !o->status)
            builtin_error ("%s: %zu: improperly formatted %s checksum line", bck_list_label (file), number, bck_alg_tag (last));
    }
    if (ferror (f)) { if (!o->status) builtin_error ("%s: read error", bck_list_label (file)); rc = 1; }
    free (line);
    if (fclose (f)) rc = 1;
    /* As GNU: a list with no well-formed line gets only that error, even
       under --status; otherwise the WARNING counts come first and "no file
       was verified" (--ignore-missing found no good one) last. */
    if (!valid) {
        builtin_error ("%s: no properly formatted checksum lines found", bck_list_label (file));
        return 1;
    }
    if (!o->status) {
        if (bad) builtin_error ("WARNING: %zu line%s improperly formatted", bad, bad == 1 ? " is" : "s are");
        if (unreadable) builtin_error ("WARNING: %zu listed file%s could not be read", unreadable, unreadable == 1 ? "" : "s");
        if (mismatched) builtin_error ("WARNING: %zu computed checksum%s did NOT match", mismatched, mismatched == 1 ? "" : "s");
    }
    if (o->ignore && !matched) {
        if (!o->status) builtin_error ("%s: no file was verified", bck_list_label (file));
        return 1;
    }
    if (bad && o->strict) rc = 1;
    return rc;
}

static int
bck_try (void)
{
    bos_shim_try_help ("cksum");
    return EXECUTION_FAILURE;
}

/* Output encodings of a digest: hex (default), --base64 and --raw. */
enum { BCK_ENC_HEX, BCK_ENC_BASE64, BCK_ENC_RAW };

static void
bck_print_digest (enum bck_alg alg, const char *name,
                  const unsigned char digest[64], int untagged, int delim, int enc)
{   /* UNTAGGED 2: the line marks binary mode (--untagged --binary) */
    char hex[129];
    size_t dlen = bck_alg_digest_len (alg);
    if (enc == BCK_ENC_RAW) {
        /* --raw: the digest bytes alone, no name or line end. */
        fwrite (digest, 1, dlen, stdout);
        return;
    }
    if (enc == BCK_ENC_BASE64) bck_base64 (digest, dlen, hex);
    else bck_hex (digest, dlen, hex);
    /* A newline or a backslash in the name is escaped, and the line is marked. */
    int escape = delim != '\0' && bck_needs_escape (name);
    if (escape) putchar ('\\');
    if (untagged) {
        fputs (hex, stdout);
        putchar (' ');
        putchar (untagged == 2 ? '*' : ' ');
        bck_write_name (name, escape);
        putchar (delim);
    } else if (alg == BCK_ALG_BLAKE2B && bck_b2_len < 64) {
        printf ("%s-%zu (", bck_alg_tag (alg), bck_b2_len * 8);
        bck_write_name (name, escape);
        printf (") = %s%c", hex, delim);
    } else {
        fputs (bck_alg_tag (alg), stdout);
        fputs (" (", stdout);
        bck_write_name (name, escape);
        printf (") = %s%c", hex, delim);
    }
}

static int cksum_main (WORD_LIST *);
static int bck_stdin_used;      /* some input was standard input */

/* Options may follow the operands and short options may share a word, as
   getopt allows (round 69, a7-003). */
/* --debug: how a CRC is worked out. GNU cksum names the processor feature
   it uses, and says nothing for the other algorithms; here it is a table. */
static void
bck_debug (enum bck_alg alg)
{
    if (alg == BCK_ALG_CRC || alg == BCK_ALG_CRC32B)
        builtin_error ("using a lookup table, no hardware support");
}

int
cksum_builtin (WORD_LIST *list)
{
    static const char *const long_args[] = { "algorithm", "length", NULL };
    WORD_LIST *args = bos_permute (list, "a:l:bctwz", long_args);
    bck_stdin_used = 0;
    int rc = cksum_main (args);
    dispose_words (args);
    if (bck_stdin_used && fcntl (STDIN_FILENO, F_GETFD) < 0) {
        builtin_error ("standard input: %s", strerror (errno));
        rc = EXECUTION_FAILURE;
    }
    if (bos_write_failed ())
        rc = EXECUTION_FAILURE;
    return rc;
}

static int
cksum_main (WORD_LIST *list)
{
    /* --help first: the shell's GNU help (bos-gnu-help.h), also when run by
       timeout or env. */
    if (list && list->word && strcmp (list->word->word, "--help") == 0
        && bos_gnu_help ("cksum"))
        return EXECUTION_SUCCESS;
    int rc = EXECUTION_SUCCESS;
    int delim = '\n';   /* '\0' under -z/--zero */
    enum bck_alg selected_alg = BCK_ALG_CRC;
    int untagged = 0, check = 0, tag_given = 0, binary = -1, base64 = 0, raw = 0, debug = 0, enc;
    struct bck_check co = { 0, 0, 0, 0, 0, 0, BCK_ALG_CRC };
    const char *length_arg = NULL;
    bck_b2_len = 64;
    bck_universal = bck_bits = 0;

    while (list && list->word->word[0] == '-' && list->word->word[1]) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (!strcmp (w, "--help")) { builtin_usage (); return EXECUTION_SUCCESS; }
        if (!strcmp (w, "--version")) {
            puts ("cksum 1.0 (bash-loadable)");
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "-z") || !strcmp (w, "--zero")) {
            delim = '\0';
            list = list->next;
            continue;
        }
        if (!strcmp (w, "--tag")) {
            untagged = 0;
            tag_given = 1;
            binary = 1;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-b") || !strcmp (w, "--binary")) { binary = 1; list = list->next; continue; }
        if (!strcmp (w, "-t") || !strcmp (w, "--text")) { binary = 0; list = list->next; continue; }
        if (!strcmp (w, "-c") || !strcmp (w, "--check")) { check = 1; list = list->next; continue; }
        if (!strcmp (w, "-w") || !strcmp (w, "--warn")) { co.warn = 1; list = list->next; continue; }
        if (!strcmp (w, "--quiet")) { co.quiet = 1; list = list->next; continue; }
        if (!strcmp (w, "--status")) { co.status = 1; list = list->next; continue; }
        if (!strcmp (w, "--strict")) { co.strict = 1; list = list->next; continue; }
        if (!strcmp (w, "--ignore-missing")) { co.ignore = 1; list = list->next; continue; }
        if (!strcmp (w, "--base64")) { base64 = 1; list = list->next; continue; }
        if (!strcmp (w, "--raw")) { raw = 1; list = list->next; continue; }
        if (!strcmp (w, "--debug")) { debug = 1; list = list->next; continue; }
        if (!strcmp (w, "--universal")) { bck_universal = 1; list = list->next; continue; }
        if (!strcmp (w, "--bits")) { bck_bits = 1; list = list->next; continue; }
        if (!strcmp (w, "--untagged")) {
            if (tag_given) binary = -1;
            untagged = 1;
            tag_given = 0;
            list = list->next;
            continue;
        }
        /* -l BITS / -lBITS / --length BITS / --length=BITS (blake2b). */
        if (!strcmp (w, "-l") || !strcmp (w, "--length")) {
            if (!list->next) {
                if (w[1] == 'l') builtin_error ("option requires an argument -- 'l'");
                else builtin_error ("option '--length' requires an argument");
                return bck_try ();
            }
            list = list->next;
            length_arg = list->word->word;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-l", 2) && w[2]) { length_arg = w + 2; list = list->next; continue; }
        if (!strncmp (w, "--length=", 9)) { length_arg = w + 9; list = list->next; continue; }
        /* -a ALG / -aALG / --algorithm ALG / --algorithm=ALG. */
        const char *alg_name = NULL;
        if (!strcmp (w, "-a") || !strcmp (w, "--algorithm")) {
            if (!list->next) {
                bos_shim_missing_arg (w, 'a', "cksum");
                return EXECUTION_FAILURE;
            }
            list = list->next;
            alg_name = list->word->word;
        } else if (!strncmp (w, "-a", 2) && w[2]) {
            alg_name = w + 2;
        } else if (!strncmp (w, "--algorithm=", 12)) {
            alg_name = w + 12;
        }
        if (alg_name) {
            enum bck_alg parsed = bck_parse_alg (alg_name);
            if ((int) parsed < 0) {
                /* GNU's exact-match keyword error, listing its algorithms. */
                static const char *const names[] = { "bsd", "sysv", "crc", "crc32b", "md5", "sha1",
                    "sha224", "sha256", "sha384", "sha512", "blake2b", "sm3", NULL };
                fflush (stdout);
                builtin_error ("invalid argument %s for %s", bos_q (alg_name), bos_q ("--algorithm"));
                bos_argmatch_list (names, NULL);
                return bck_try ();
            }
            selected_alg = parsed;
            co.alg_given = 1;
            list = list->next;
            continue;
        }
        /* A cluster of the flags that take no argument ("-cw"), as GNU's
           getopt takes it; anything else is GNU's option error. */
        if (w[1] != '-' && !w[strspn (w + 1, "zcw") + 1]) {
            for (const char *c = w + 1; *c; c++)
                if (*c == 'z') delim = '\0';
                else if (*c == 'c') check = 1;
                else co.warn = 1;
            list = list->next;
            continue;
        }
        bos_shim_bad_option (w, w[1] == '-' ? 0 : w[strspn (w + 1, "zcw") + 1], "cksum");
        return EXECUTION_FAILURE;
    }
    if (length_arg) {
        /* GNU xnumtoumax: decimal, optional blanks and '+', clamped to 512. */
        const char *d = length_arg;
        while (isspace ((unsigned char) *d)) d++;
        if (*d == '+') d++;
        unsigned long long bits = 0;
        int ok = isdigit ((unsigned char) *d);
        for (; ok && *d; d++) {
            if (!isdigit ((unsigned char) *d)) { ok = 0; break; }
            if (bits <= 512) bits = bits * 10 + (unsigned) (*d - '0');
        }
        if (!ok) {
            builtin_error ("invalid length: %s", bos_q (length_arg));
            return EXECUTION_FAILURE;
        }
        if (selected_alg != BCK_ALG_BLAKE2B) {
            builtin_error ("--length is only supported with --algorithm=blake2b");
            return EXECUTION_FAILURE;
        }
        if (bits > 512) bits = 512;
        if (bits % 8) {
            builtin_error ("invalid length: %s", bos_q (length_arg));
            builtin_error ("length is not a multiple of 8");
            return EXECUTION_FAILURE;
        }
        bck_b2_len = bits ? (size_t) bits / 8 : 64;
    }
    if (base64 && raw) {
        builtin_error ("--base64 and --raw are mutually exclusive");
        return bck_try ();
    }
    if (bck_bits && (bck_universal || check || selected_alg < BCK_ALG_SHA1
                     || selected_alg > BCK_ALG_SHA512_256)) {
        builtin_error ("--bits requires a SHA algorithm in digest mode");
        return bck_try ();
    }
    if (bck_universal && bck_legacy (selected_alg)) {
        builtin_error ("--universal requires a digest algorithm");
        return bck_try ();
    }
    if (bck_universal && check) {
        builtin_error ("--universal is not supported when verifying checksums");
        return bck_try ();
    }
    if (!untagged && binary == 0) {
        builtin_error ("--text mode is only supported with --untagged");
        return bck_try ();
    }
    /* CRC output has no base64 form: GNU ignores --base64 there. */
    enc = raw ? BCK_ENC_RAW : base64 && !bck_legacy (selected_alg) ? BCK_ENC_BASE64 : BCK_ENC_HEX;
    if (check) {
        if (co.alg_given && bck_legacy (selected_alg)) {
            builtin_error ("--check is not supported with --algorithm={bsd,sysv,crc,crc32b}");
            return EXECUTION_FAILURE;
        }
        if (binary >= 0) {
            builtin_error ("the --binary and --text options are meaningless when verifying checksums");
            return bck_try ();
        }
        if (delim == '\0') {
            builtin_error ("the --zero option is not supported when verifying checksums");
            return bck_try ();
        }
        co.alg = selected_alg;
        if (!list) return bck_verify ("-", &co) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
        for (WORD_LIST *p = list; p; p = p->next)
            if (bck_verify (p->word->word, &co)) rc = EXECUTION_FAILURE;
        return rc;
    }
    {
        const char *only = co.ignore ? "ignore-missing" : co.status ? "status" : co.warn ? "warn"
            : co.quiet ? "quiet" : co.strict ? "strict" : NULL;
        if (only) {
            builtin_error ("the --%s option is meaningful only when verifying checksums", only);
            return bck_try ();
        }
    }
    if (raw && list && list->next) {
        builtin_error ("the --raw option is not supported with multiple files");
        return EXECUTION_FAILURE;
    }
    if (!list) {
        bck_stdin_used = 1;
        if (untagged && binary == 1) untagged = 2;
        if (!bck_legacy (selected_alg)) {
            unsigned char digest[64];
            if (bck_compute_digest_fd (STDIN_FILENO, selected_alg, digest) < 0) {
                bos_name_error ("-", errno);
                return EXECUTION_FAILURE;
            }
            bck_print_digest (selected_alg, "-", digest, untagged, delim, enc);
            return EXECUTION_SUCCESS;
        }
        uint32_t crc;
        uint64_t bytes;
        if (bck_compute_legacy_fd (STDIN_FILENO, selected_alg, &crc, &bytes) < 0) {
            bos_name_error ("-", errno);
            return EXECUTION_FAILURE;
        }
        bck_print_legacy (selected_alg, crc, bytes, NULL, delim, enc == BCK_ENC_RAW);
        if (debug) bck_debug (selected_alg);
        return EXECUTION_SUCCESS;
    }
    if (untagged && binary == 1) untagged = 2;
    for (WORD_LIST *p = list; p; p = p->next) {
        const char *path = p->word->word;
        int fd;
        /* A literal '-' selects stdin. Other dash-leading names can be
           supplied after the '--' option separator. */
        int from_stdin = (strcmp (path, "-") == 0);
        if (from_stdin) {
            fd = STDIN_FILENO;
            bck_stdin_used = 1;
        } else {
            fd = open (path, O_RDONLY);
            if (fd < 0) {
                bos_name_error (path, errno);
                rc = EXECUTION_FAILURE;
                continue;
            }
            {
                struct stat st;
                if (fstat (fd, &st) == 0 && S_ISDIR (st.st_mode)) {
                    bos_name_error (path, EISDIR);
                    close (fd);
                    rc = EXECUTION_FAILURE;
                    continue;
                }
            }
        }
        if (!bck_legacy (selected_alg)) {
            unsigned char digest[64];
            if (bck_compute_digest_fd (fd, selected_alg, digest) < 0) {
                bos_name_error (path, errno);
                if (!from_stdin) close (fd);
                rc = EXECUTION_FAILURE;
                continue;
            }
            bck_print_digest (selected_alg, from_stdin ? "-" : path, digest, untagged, delim, enc);
            if (!from_stdin) close (fd);
            continue;
        }
        uint32_t crc;
        uint64_t bytes;
        if (bck_compute_legacy_fd (fd, selected_alg, &crc, &bytes) < 0) {
            bos_name_error (path, errno);
            if (!from_stdin) close (fd);
            rc = EXECUTION_FAILURE;
            continue;
        }
        bck_print_legacy (selected_alg, crc, bytes, path, delim, enc == BCK_ENC_RAW);
        if (debug) { bck_debug (selected_alg); debug = 0; }
        if (!from_stdin) close (fd);
    }
    return rc;
}

char *cksum_doc[] = {
    "POSIX CRC-32 + byte-count, plus common GNU cksum digest modes.",
    "",
    "    cksum [-a bsd|sysv|crc|crc32b|md5|sha1|sha224|sha256|sha384|sha512|blake2b|sm3] [-l BITS] [-z] [--tag|--untagged] [--base64|--raw] [FILE...]",
    "    cksum [-a ALG] -c|--check [--quiet|--status] [--strict] [-w] [--ignore-missing] [FILE...]",
    "    cksum --help | --version",
    "        CRC mode prints '<crc> <bytes> <FILE>'. Digest modes",
    "        default to tagged output, e.g. 'SHA256 (FILE) = HEX'.",
    "        With no FILE or '-', read stdin. Explicit '-' operands keep their name.",
    "        Without FILE, CRC stdin omits its name; digest stdin is named '-'.",
    "        Use -- before dash-leading filenames.",
    "",
    "    -a, --algorithm=ALG   bsd, sysv, crc, crc32b, md5, sha1, sha224, sha256, sha384,",
    "                          sha512, sha512224, sha512256, blake2b or sm3",
    "                          (bsd and sysv as GNU sum -r and sum -s; crc32b is the zlib CRC-32;",
    "                          sha512224 and sha512256 are SHA-512/224 and SHA-512/256)",
    "    --universal           hash text after turning CR and CRLF into LF",
    "    --bits                hash a bit string, skipping bytes other than 0 and 1",
    "    --debug               say how a CRC is worked out, on standard error",
    "    -l, --length=BITS     blake2b digest length: a multiple of 8, at most 512",
    "                          (larger values mean 512); tagged 'BLAKE2b-BITS'",
    "    -c, --check           verify tagged lines (any digest) or, with -a,",
    "                          untagged 'HEX  FILE' lines; --quiet, --status,",
    "                          --strict, -w/--warn and --ignore-missing as GNU",
    "    -z, --zero            end each output line with NUL, not newline",
    "    --tag / --untagged    tagged or reversed digest output",
    "    --base64              base64 digests instead of hex (CRC output unchanged);",
    "                          -c accepts either form",
    "    --raw                 the binary digest alone (CRC: 4 bytes, big-endian);",
    "                          one FILE at most",
    "",
    "Algorithm is POSIX-mandated CRC-32 (polynomial 0x04C11DB7,",
    "non-reflected, with length-byte injection + final XOR).",
    "sm3 is the SM3 digest (GB/T 32905-2016).",
    (char *)NULL
};

struct builtin cksum_struct = {
    "cksum",
    cksum_builtin,
    BUILTIN_ENABLED,
    cksum_doc,
    "cksum [FILE...]",
    0
};
