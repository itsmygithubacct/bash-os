/* SPDX-License-Identifier: MIT */
/* signatures.h: make and check a signature over a whole message, in this
   process. crypto.c has the code, for its own words and for commands that name
   crypto under "requires" in config/helpers.json.

   A function that returns int gives 0 for a good signature or a finished one,
   else -1. HASH is sha1, sha256, sha384 or sha512. */
#ifndef BASHOS_SIGNATURES_H
#define BASHOS_SIGNATURES_H
#include <stddef.h>

/* Big-endian numbers of a private key. */
struct bos_rsa_key {
    const unsigned char *n, *e, *d, *p, *q;
    size_t n_len, e_len, d_len, p_len, q_len;
};

/* PKCS #1 version 1.5. The signature is as long as the modulus. */
int bos_rsa_sign (const struct bos_rsa_key *key, const char *hash, const unsigned char *msg, size_t len,
                  unsigned char *sig, size_t room, size_t *sig_len);
int bos_rsa_verify (const unsigned char *n, size_t n_len, const unsigned char *e, size_t e_len, const char *hash,
                    const unsigned char *msg, size_t len, const unsigned char *sig, size_t sig_len);

/* P-256 with SHA-256 or P-384 with SHA-384, by BITS. PK is the uncompressed
   point with its first byte 4, SIG is r and s one after the other. */
int bos_ecdsa_sign (int bits, const unsigned char *sk, const unsigned char *msg, size_t len, unsigned char *sig);
int bos_ecdsa_verify (int bits, const unsigned char *pk, const unsigned char *msg, size_t len, const unsigned char *sig);

void bos_ed25519_sign (const unsigned char seed[32], const unsigned char *msg, size_t len, unsigned char sig[64]);
int bos_ed25519_verify (const unsigned char pk[32], const unsigned char *msg, size_t len, const unsigned char sig[64]);
int bos_ed448_verify (const unsigned char pk[57], const unsigned char *msg, size_t len, const unsigned char sig[114]);
#endif
