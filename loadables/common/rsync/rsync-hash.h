/* SPDX-License-Identifier: MIT */
/* rsync: the checksums of files and of blocks. */
#ifndef BASHOS_RSYNC_HASH_H
#define BASHOS_RSYNC_HASH_H

#include "rsync/rsync-base.h"
#include "_md4_md4.h"
#include "_mbedtls_md5.h"
#include "_mbedtls_sha1.h"
#include "xxh3-digest.h"

#define RS_SUM_MAX 20

typedef struct {
    int kind;
    union { MD4_CTX md4; mbedtls_md5_context md5; mbedtls_sha1_context sha; xh64_state x64; xh3_state x3; } u;
} rs_hash;

static const struct { const char *name; int kind, len; } rs_hash_names[] = {
    { "xxh128", CS_XXH128, 16 }, { "xxh3", CS_XXH3, 8 }, { "xxh64", CS_XXH64, 8 },
    { "md5", CS_MD5, 16 }, { "md4", CS_MD4, 16 }, { "sha1", CS_SHA1, 20 }, { "none", CS_NONE, 1 },
    { "xxhash", CS_XXH64, 8 }
};
#define RS_HASHES (sizeof rs_hash_names / sizeof *rs_hash_names)

static int
rs_hash_len (int kind)
{
    for (size_t i = 0; i < RS_HASHES; i++)
        if (rs_hash_names[i].kind == kind)
            return rs_hash_names[i].len;
    return 0;
}

static int
rs_hash_find (const char *name, size_t n)
{
    for (size_t i = 0; i < RS_HASHES; i++)
        if (strlen (rs_hash_names[i].name) == n && !strncasecmp (rs_hash_names[i].name, name, n))
            return rs_hash_names[i].kind;
    return CS_AUTO;
}

static void
rs_hash_init (rs_hash *h, int kind)
{
    h->kind = kind;
    switch (kind) {
        case CS_MD4: MD4_Init (&h->u.md4); break;
        case CS_MD5: mbedtls_md5_init (&h->u.md5); mbedtls_md5_starts (&h->u.md5); break;
        case CS_SHA1: mbedtls_sha1_init (&h->u.sha); mbedtls_sha1_starts (&h->u.sha); break;
        case CS_XXH64: xh64_init (&h->u.x64, 0); break;
        case CS_XXH3:
        case CS_XXH128: xh3_init (&h->u.x3); break;
    }
}

static void
rs_hash_add (rs_hash *h, const void *p, size_t n)
{
    switch (h->kind) {
        case CS_MD4: MD4_Update (&h->u.md4, p, n); break;
        case CS_MD5: mbedtls_md5_update (&h->u.md5, p, n); break;
        case CS_SHA1: mbedtls_sha1_update (&h->u.sha, p, n); break;
        case CS_XXH64: xh64_update (&h->u.x64, p, n); break;
        case CS_XXH3:
        case CS_XXH128: xh3_update (&h->u.x3, p, n); break;
    }
}

static void
rs_hash_end (rs_hash *h, unsigned char *out)
{
    xh_128 x;
    switch (h->kind) {
        case CS_NONE: *out = 0; break;
        case CS_MD4: MD4_Final (out, &h->u.md4); break;
        case CS_MD5: mbedtls_md5_finish (&h->u.md5, out); break;
        case CS_SHA1: mbedtls_sha1_finish (&h->u.sha, out); break;
        case CS_XXH64: xh_put64 (out, xh64_final (&h->u.x64)); break;
        case CS_XXH3: xh_put64 (out, xh3_final (&h->u.x3, 1).lo); break;
        case CS_XXH128:
            x = xh3_final (&h->u.x3, 0);
            xh_put64 (out, x.lo);
            xh_put64 (out + 8, x.hi);
            break;
    }
}

/* The strong checksum of a block, which depends on the seed of this run. */
static void
rs_block_sum (int kind, const void *p, size_t n, unsigned char *out)
{
    rs_hash h;
    unsigned char seed[4];
    xh_128 x;
    switch (kind) {
        case CS_XXH64: {
            xh64_state s;
            xh64_init (&s, rs_seed);
            xh64_update (&s, p, n);
            xh_put64 (out, xh64_final (&s));
            return;
        }
        case CS_XXH3:
            xh_put64 (out, xh3_sum64 (p, n, rs_seed));
            return;
        case CS_XXH128:
            x = xh3_sum128 (p, n, rs_seed);
            xh_put64 (out, x.lo);
            xh_put64 (out + 8, x.hi);
            return;
    }
    seed[0] = (unsigned char) rs_seed; seed[1] = (unsigned char) (rs_seed >> 8);
    seed[2] = (unsigned char) (rs_seed >> 16); seed[3] = (unsigned char) (rs_seed >> 24);
    rs_hash_init (&h, kind);
    if (rs_seed && kind == CS_MD5 && rs_seed_order)
        rs_hash_add (&h, seed, 4);
    rs_hash_add (&h, p, n);
    if (rs_seed && (kind == CS_MD4 || (kind == CS_MD5 && !rs_seed_order)))
        rs_hash_add (&h, seed, 4);
    rs_hash_end (&h, out);
}

/* The rolling checksum: the sum of the bytes, and the sum of those sums. */
static uint32_t
rs_roll_sum (const void *data, size_t n)
{
    const signed char *p = data;
    uint32_t a = 0, b = 0;
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        b += 4 * (a + (uint32_t) p[i]) + 3 * (uint32_t) p[i + 1] + 2 * (uint32_t) p[i + 2] + (uint32_t) p[i + 3];
        a += (uint32_t) (p[i] + p[i + 1] + p[i + 2] + p[i + 3]);
    }
    for (; i < n; i++) {
        a += (uint32_t) p[i];
        b += a;
    }
    return (a & 0xffff) | b << 16;
}

/* The whole of an open file, from its start. */
static int
rs_file_sum (int fd, int kind, unsigned char *out)
{
    static unsigned char *buf;
    rs_hash h;
    ssize_t n;
    off_t at = 0;
    if (!buf)
        buf = rs_alloc (256 * 1024);
    rs_hash_init (&h, kind);
    while ((n = pread (fd, buf, 256 * 1024, at)) != 0) {
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        rs_hash_add (&h, buf, (size_t) n);
        at += n;
        rs_keepalive ();
    }
    rs_hash_end (&h, out);
    return 0;
}

#endif
