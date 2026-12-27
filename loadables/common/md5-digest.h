/* SPDX-License-Identifier: MIT */
/* MD5 (RFC 1321) for the formats and protocols that ask for it, and for the key
   digests of sort -R. Not for security. The calculation is that of mbed TLS. */
#ifndef BASHOS_MD5_DIGEST_H
#define BASHOS_MD5_DIGEST_H

#include <string.h>
#include "hex.h"
#if __has_include ("_mbedtls_md5.h")
#include "_mbedtls_md5.h"
#else   /* the source tree, where a test compiles one command */
#include "../_mbedtls/md5.h"
#endif

typedef mbedtls_md5_context bos_md5;

static inline void
bos_md5_init (bos_md5 *m)
{
    mbedtls_md5_init (m);
    mbedtls_md5_starts (m);
}

static inline void
bos_md5_add (bos_md5 *m, const void *data, size_t n)
{
    mbedtls_md5_update (m, data, n);
}

static inline void
bos_md5_end (bos_md5 *m, unsigned char digest[16])
{
    mbedtls_md5_finish (m, digest);
}

/* The digest as 32 digits. */
static inline void
bos_md5_end_text (bos_md5 *m, char text[33])
{
    unsigned char digest[16];
    mbedtls_md5_finish (m, digest);
    bos_hex_text (digest, sizeof digest, text);
}

static inline void
bos_md5_text (const void *data, size_t n, char text[33])
{
    bos_md5 m;
    bos_md5_init (&m);
    bos_md5_add (&m, data, n);
    bos_md5_end_text (&m, text);
}

#endif
