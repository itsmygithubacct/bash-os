/* SPDX-License-Identifier: MIT */
/* Encryption with a password in the openssl builtin: PBES1 and PBES2 of
   PKCS #5 (RFC 8018) and the older schemes of PKCS #12 (RFC 7292, appendices
   B and C). Schemes made on DES, RC2 or RC4 work when oc_legacy is set. It is
   included by openssl-key.h after its functions for DER. */
#ifndef OPENSSL_PBE_H
#define OPENSSL_PBE_H

#include "openssl/openssl-scrypt.h"

#define OK_OID_PBES2 "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d"
#define OK_OID_PBKDF2 "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c"
#define OW_OID_RC2 "\x2a\x86\x48\x86\xf7\x0d\x03\x02"

static const struct { const char *cipher; int n; const char *oid; } ok_cipher_oids[] = {
    { "aes-128-cbc", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x02" }, { "aes-192-cbc", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x16" },
    { "aes-256-cbc", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x2a" }, { "des-ede3-cbc", 8, "\x2a\x86\x48\x86\xf7\x0d\x03\x07" },
    { "aes-128-ofb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x03" }, { "aes-192-ofb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x17" },
    { "aes-256-ofb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x2b" }, { "aes-128-cfb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x04" },
    { "aes-192-cfb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x18" }, { "aes-256-cfb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x2c" },
    { "aes-128-ecb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x01" }, { "aes-192-ecb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x15" },
    { "aes-256-ecb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x29" },
    { "des-ecb", 5, "\x2b\x0e\x03\x02\x06" }, { "des-cbc", 5, "\x2b\x0e\x03\x02\x07" }, { "des-ofb", 5, "\x2b\x0e\x03\x02\x08" },
    { "des-cfb", 5, "\x2b\x0e\x03\x02\x09" }, { "rc2-cbc", 8, OW_OID_RC2 }, { "rc2-40-cbc", 8, OW_OID_RC2 },
    { "rc2-64-cbc", 8, OW_OID_RC2 }, { "rc4", 8, "\x2a\x86\x48\x86\xf7\x0d\x03\x04" }, { "rc4-40", 8, "\x2a\x86\x48\x86\xf7\x0d\x03\x04" },
    { "des-ede-ecb", 5, "\x2b\x0e\x03\x02\x11" },
    { "bf-cbc", 10, "\x2b\x06\x01\x04\x01\x97\x55\x01\x01\x02" }
};

/* HMAC as a part of PBKDF2 and PBMAC1. */
static const struct ow_prf { const char *digest, *name; int n; const char *oid; } ow_prfs[] = {
    { "sha1", "hmacWithSHA1", 8, "\x2a\x86\x48\x86\xf7\x0d\x02\x07" }, { "sha224", "hmacWithSHA224", 8, "\x2a\x86\x48\x86\xf7\x0d\x02\x08" },
    { "sha256", "hmacWithSHA256", 8, "\x2a\x86\x48\x86\xf7\x0d\x02\x09" }, { "sha384", "hmacWithSHA384", 8, "\x2a\x86\x48\x86\xf7\x0d\x02\x0a" },
    { "sha512", "hmacWithSHA512", 8, "\x2a\x86\x48\x86\xf7\x0d\x02\x0b" },
    { "sha512-224", "hmacWithSHA512-224", 8, "\x2a\x86\x48\x86\xf7\x0d\x02\x0c" },
    { "sha512-256", "hmacWithSHA512-256", 8, "\x2a\x86\x48\x86\xf7\x0d\x02\x0d" }, { "md5", "hmacWithMD5", 8, "\x2a\x86\x48\x86\xf7\x0d\x02\x06" },
    { "sha3-224", "id-hmacWithSHA3-224", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x0d" },
    { "sha3-256", "id-hmacWithSHA3-256", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x0e" },
    { "sha3-384", "id-hmacWithSHA3-384", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x0f" },
    { "sha3-512", "id-hmacWithSHA3-512", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x10" }, { NULL, NULL, 0, NULL }
};

/* The schemes that are one object: a digest and a cipher. */
static const struct ow_scheme { const char *brief, *name, *cipher, *digest; int is_12, n; const char *oid; } ow_schemes[] = {
    { "PBE-SHA1-RC4-128", "pbeWithSHA1And128BitRC4", "rc4", "sha1", 1, 10, "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x01" },
    { "PBE-SHA1-RC4-40", "pbeWithSHA1And40BitRC4", "rc4-40", "sha1", 1, 10, "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x02" },
    { "PBE-SHA1-3DES", "pbeWithSHA1And3-KeyTripleDES-CBC", "des-ede3-cbc", "sha1", 1, 10, "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x03" },
    { "PBE-SHA1-2DES", "pbeWithSHA1And2-KeyTripleDES-CBC", "des-ede-cbc", "sha1", 1, 10, "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x04" },
    { "PBE-SHA1-RC2-128", "pbeWithSHA1And128BitRC2-CBC", "rc2-cbc", "sha1", 1, 10, "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x05" },
    { "PBE-SHA1-RC2-40", "pbeWithSHA1And40BitRC2-CBC", "rc2-40-cbc", "sha1", 1, 10, "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x06" },
    { "PBE-MD5-DES", "pbeWithMD5AndDES-CBC", "des-cbc", "md5", 0, 9, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x03" },
    { "PBE-MD5-RC2-64", "pbeWithMD5AndRC2-CBC", "rc2-64-cbc", "md5", 0, 9, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x06" },
    { "PBE-SHA1-DES", "pbeWithSHA1AndDES-CBC", "des-cbc", "sha1", 0, 9, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0a" },
    { "PBE-SHA1-RC2-64", "pbeWithSHA1AndRC2-CBC", "rc2-64-cbc", "sha1", 0, 9, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0b" },
    { NULL, NULL, NULL, NULL, 0, 0, NULL }
};

/* How something is encrypted: a scheme, or PBES2 when there is none. The salt
   and the start value point into the data, or into MADE. */
enum { OW_MOST_SALT = 4096 };

/* How to encrypt: with a scheme, or else with a cipher in PBES2. */
struct ow_wish {
    const struct ow_scheme *scheme;
    const struct oc_cipher *cipher;
    const struct ow_prf *prf;           /* NULL for the one with SHA-256 */
    long rounds, salt;                  /* 0 for the usual length */
    struct oh_cost cost;                /* for scrypt */
};

struct ow_pbe {
    const struct ow_scheme *scheme;
    const struct ow_prf *prf;
    struct oc_cipher cipher;            /* its kind is OC_NONE when it cannot be used */
    long rounds;
    struct oh_cost cost;                /* for scrypt, which then stands in place of PBKDF2 */
    struct ok_der salt, iv;
    uint8_t made[OW_MOST_SALT + 16];
    char text[200];                     /* as pkcs12 -info shows it */
};

/* Encrypt or decrypt the N bytes at IN with a key of a cipher, onto OUT. */
static int
ok_crypt (struct ok_buf *out, const struct oc_cipher *cipher, const uint8_t *key, const uint8_t *iv, int encrypt,
          const uint8_t *in, size_t n)
{
    static struct oc_ctx c;
    ok_room (out, n + 32);
    oc_start (&c, cipher, key, iv, encrypt, 1);
    out->n += oc_update (&c, in, n, out->p + out->n);
    int last = oc_end (&c, out->p + out->n);
    explicit_bzero (&c, sizeof c);
    if (last < 0)
        return -1;
    out->n += last;
    return 0;
}

/* One character of UTF-8, or -1. */
static long
ow_utf8 (const uint8_t **p, const uint8_t *end)
{
    static const long least[] = { 0, 0, 0x80, 0x800, 0x10000 };
    const uint8_t *at = *p;
    int n = *at < 0x80 ? 1 : *at >= 0xc2 && *at < 0xe0 ? 2 : *at >= 0xe0 && *at < 0xf0 ? 3 : *at >= 0xf0 && *at < 0xf5 ? 4 : 0;
    if (!n || end - at < n)
        return -1;
    long c = n == 1 ? *at : *at & (0x7f >> n);
    for (int i = 1; i < n; i++) {
        if ((at[i] & 0xc0) != 0x80)
            return -1;
        c = c << 6 | (at[i] & 0x3f);
    }
    if (c < least[n] || c > 0x10ffff || (c >= 0xd800 && c < 0xe000))
        return -1;
    *p = at + n;
    return c;
}

/* The password in UTF-16 with a zero at its end. One that is no UTF-8 is
   taken byte by byte. */
static void
ow_wide (const char *pass, struct ok_buf *out)
{
    const uint8_t *p = (const uint8_t *) pass, *end = p + strlen (pass);
    for (int utf8 = 1; utf8 >= 0; utf8--) {
        const uint8_t *at = p;
        long c = 0;
        out->n = 0;
        while (at < end && (c = utf8 ? ow_utf8 (&at, end) : *at++) >= 0) {
            uint8_t two[4] = { c >> 8, c, 0, 0 };
            if (c > 0xffff) {
                c -= 0x10000;
                two[0] = 0xd8 | c >> 18, two[1] = c >> 10, two[2] = 0xdc | (c >> 8 & 3), two[3] = c;
                ok_put (out, two, 4);
            } else
                ok_put (out, two, 2);
        }
        if (at == end && c >= 0)
            break;
    }
    ok_put (out, "\0", 2);
}

/* The derivation of PKCS #12: ID 1 is for a key, 2 for a start value and 3 for
   a MAC. PASS may be NULL, which is not the same as an empty password. */
static void
ow_kdf12 (int id, const struct od_digest *d, const char *pass, struct ok_der salt, long rounds, uint8_t *out, size_t n)
{
    struct ok_buf wide = { 0 }, all = { 0 };
    size_t v = d->block, u = d->size;
    uint8_t first[168], sum[64], add[168];
    struct od_ctx c;
    if (pass)
        ow_wide (pass, &wide);
    for (size_t i = 0; salt.n && i < (salt.n + v - 1) / v * v; i++)
        ok_put (&all, &salt.p[i % salt.n], 1);
    for (size_t i = 0; wide.n && i < (wide.n + v - 1) / v * v; i++)
        ok_put (&all, &wide.p[i % wide.n], 1);
    memset (first, id, sizeof first);
    while (n) {
        od_init (&c, d);
        od_update (&c, first, v);
        if (all.n)
            od_update (&c, all.p, all.n);
        od_final (&c, sum, u);
        for (long i = 1; i < rounds; i++) {
            od_init (&c, d);
            od_update (&c, sum, u);
            od_final (&c, sum, u);
        }
        size_t take = n < u ? n : u;
        memcpy (out, sum, take);
        out += take;
        n -= take;
        for (size_t i = 0; i < v; i++)
            add[i] = sum[i % u];
        for (size_t at = 0; at < all.n; at += v) {
            unsigned carry = 1;
            for (size_t i = v; i-- > 0; carry >>= 8)
                all.p[at + i] = carry += all.p[at + i] + add[i];
        }
    }
    explicit_bzero (sum, sizeof sum);
    explicit_bzero (add, sizeof add);
    explicit_bzero (&c, sizeof c);
    ok_free (&wide);
    ok_free (&all);
}

/* The derivation of PBES1: sixteen bytes, the key and then the start value. */
static void
ow_kdf1 (const struct od_digest *d, const char *pass, struct ok_der salt, long rounds, uint8_t *out)
{
    uint8_t sum[64];
    struct od_ctx c;
    od_init (&c, d);
    od_update (&c, pass, strlen (pass));
    od_update (&c, salt.p, salt.n);
    od_final (&c, sum, d->size);
    for (long i = 1; i < rounds; i++) {
        od_init (&c, d);
        od_update (&c, sum, d->size);
        od_final (&c, sum, d->size);
    }
    memcpy (out, sum, 16);
    explicit_bzero (sum, sizeof sum);
}

/* Encrypt or decrypt with what P says. -1 when that cannot be done, or the
   padding shows that the password is wrong. */
static int
ow_crypt (struct ok_buf *out, const struct ow_pbe *p, const char *pass, int encrypt, const uint8_t *in, size_t n)
{
    uint8_t key[32], both[16], iv[16] = { 0 };
    const char *text = pass ? pass : "";
    if (p->cipher.kind == OC_NONE)
        return -1;
    if (p->cost.n) {
        if (oh_scrypt (text, strlen (text), p->salt.p, p->salt.n, &p->cost, key, p->cipher.key) < 0)
            return -1;
        if (p->iv.n)
            memcpy (iv, p->iv.p, p->iv.n);
    } else if (!p->scheme) {
        od_pbkdf2 (od_find (p->prf->digest), text, strlen (text), p->salt.p, p->salt.n, p->rounds, key, p->cipher.key);
        if (p->iv.n)
            memcpy (iv, p->iv.p, p->iv.n);
    } else if (p->scheme->is_12) {
        ow_kdf12 (1, od_find (p->scheme->digest), pass, p->salt, p->rounds, key, p->cipher.key);
        if (p->cipher.iv)
            ow_kdf12 (2, od_find (p->scheme->digest), pass, p->salt, p->rounds, iv, p->cipher.iv);
    } else {
        ow_kdf1 (od_find (p->scheme->digest), text, p->salt, p->rounds, both);
        memcpy (key, both, 8);
        memcpy (iv, both + 8, 8);
    }
    int status = ok_crypt (out, &p->cipher, key, iv, encrypt, in, n);
    explicit_bzero (key, sizeof key);
    explicit_bzero (both, sizeof both);
    explicit_bzero (iv, sizeof iv);
    return status;
}

static const struct ow_prf *
ow_find_prf (const char *digest)
{
    const struct ow_prf *p = ow_prfs;
    while (p->digest && strcmp (p->digest, digest))
        p++;
    return p->digest ? p : NULL;
}

/* An AlgorithmIdentifier of a PRF, which may be left out of IN for SHA-1. */
static int
ow_take_prf (struct ok_der *in, const struct ow_prf **prf)
{
    struct ok_der body, oid, nothing;
    *prf = ow_prfs;
    if (!in->n)
        return 0;
    if (ok_take (in, OK_SEQUENCE, &body) < 0 || ok_take (&body, OK_OID, &oid) < 0 ||
        (body.n && (ok_take (&body, OK_NULL, &nothing) < 0 || body.n)))
        return -1;
    for (*prf = ow_prfs; (*prf)->digest; (*prf)++)
        if (oid.n == (size_t) (*prf)->n && !memcmp (oid.p, (*prf)->oid, oid.n))
            return 0;
    return -1;
}

static void
ow_put_prf (struct ok_buf *b, const struct ow_prf *prf)
{
    size_t start = b->n;
    ok_put_tlv (b, OK_OID, prf->oid, prf->n);
    ok_put_tlv (b, OK_NULL, NULL, 0);
    ok_wrap (b, start, OK_SEQUENCE);
}

/* The parameters of PBKDF2, with its name. LENGTH is 0 when none is there. */
static int
ow_take_pbkdf2 (struct ok_der *in, struct ok_der *salt, long *rounds, long *length, const struct ow_prf **prf)
{
    struct ok_der kdf, oid, body;
    *length = 0;
    if (ok_take (in, OK_SEQUENCE, &kdf) < 0 || ok_take (&kdf, OK_OID, &oid) < 0 || !OK_IS (oid, OK_OID_PBKDF2) ||
        ok_take (&kdf, OK_SEQUENCE, &body) < 0 || kdf.n || ok_take (&body, OK_OCTETS, salt) < 0 ||
        ok_take_small (&body, rounds) < 0 || *rounds < 1)
        return -1;
    if (body.n && body.p[0] == OK_INTEGER && (ok_take_small (&body, length) < 0 || *length < 1))
        return -1;
    return ow_take_prf (&body, prf) < 0 || body.n ? -1 : 0;
}

static void
ow_put_pbkdf2 (struct ok_buf *b, struct ok_der salt, long rounds, long length, const struct ow_prf *prf)
{
    size_t start = b->n, inner;
    ok_put_tlv (b, OK_OID, OK_OID_PBKDF2, 9);
    inner = b->n;
    ok_put_tlv (b, OK_OCTETS, salt.p, salt.n);
    ok_put_small (b, rounds);
    if (length)
        ok_put_small (b, length);
    if (prf != ow_prfs)                 /* SHA-1 is what is meant without one */
        ow_put_prf (b, prf);
    ok_wrap (b, inner, OK_SEQUENCE);
    ok_wrap (b, start, OK_SEQUENCE);
}

#define OW_OID_SCRYPT "\x2b\x06\x01\x04\x01\xda\x47\x04\x0b"

/* The parameters of scrypt, with its name; 1 when it is another function. */
static int
ow_take_scrypt (struct ok_der *in, struct ok_der *salt, struct oh_cost *cost, long *length)
{
    struct ok_der all = *in, kdf, oid, body;
    long n, r, p;
    if (ok_take (&all, OK_SEQUENCE, &kdf) < 0 || ok_take (&kdf, OK_OID, &oid) < 0 || !OK_IS (oid, OW_OID_SCRYPT))
        return 1;
    *in = all;
    *length = 0;
    if (ok_take (&kdf, OK_SEQUENCE, &body) < 0 || kdf.n || ok_take (&body, OK_OCTETS, salt) < 0 || ok_take_small (&body, &n) < 0 ||
        ok_take_small (&body, &r) < 0 || ok_take_small (&body, &p) < 0 || n < 0 || r < 0 || p < 0 ||
        (body.n && (ok_take_small (&body, length) < 0 || body.n || *length < 1)))
        return -1;
    *cost = (struct oh_cost) { n, r, p };
    return oh_good_cost (cost, OH_MOST) ? 0 : -1;
}

/* The number that stands for the effective bits of an RC2 key. */
static int
ow_rc2_version (int key)
{
    return key == 5 ? 160 : key == 8 ? 120 : 58;
}

/* Take the AlgorithmIdentifier of a password scheme from IN. 0 also when its
   cipher cannot be used, -1 when it is not known or not well formed. */
static int
ow_read (struct ok_der *in, struct ow_pbe *p)
{
    struct ok_der alg, oid, both, enc;
    memset (p, 0, sizeof *p);
    if (ok_take (in, OK_SEQUENCE, &alg) < 0 || ok_take (&alg, OK_OID, &oid) < 0)
        return -1;
    if (!OK_IS (oid, OK_OID_PBES2)) {
        const struct ow_scheme *s = ow_schemes;
        while (s->oid && (oid.n != (size_t) s->n || memcmp (oid.p, s->oid, oid.n)))
            s++;
        if (!s->oid || ok_take (&alg, OK_SEQUENCE, &both) < 0 || alg.n || ok_take (&both, OK_OCTETS, &p->salt) < 0)
            return -1;
        p->rounds = 1;
        if (both.n && (ok_take_small (&both, &p->rounds) < 0 || both.n || p->rounds < 1))
            return -1;
        p->scheme = s;
        oc_find (s->cipher, &p->cipher);
        if (!s->is_12 && !oc_legacy)
            p->cipher.kind = OC_NONE;
        snprintf (p->text, sizeof p->text, "%s, Iteration %ld", s->name, p->rounds);
        return 0;
    }
    long length, version = 0;
    size_t i = 0;
    if (ok_take (&alg, OK_SEQUENCE, &both) < 0 || alg.n)
        return -1;
    int other = ow_take_scrypt (&both, &p->salt, &p->cost, &length);
    if (other < 0 || (other && ow_take_pbkdf2 (&both, &p->salt, &p->rounds, &length, &p->prf) < 0) ||
        ok_take (&both, OK_SEQUENCE, &enc) < 0 || both.n || ok_take (&enc, OK_OID, &oid) < 0)
        return -1;
    while (i < sizeof ok_cipher_oids / sizeof *ok_cipher_oids &&
           (oid.n != (size_t) ok_cipher_oids[i].n || memcmp (oid.p, ok_cipher_oids[i].oid, oid.n)))
        i++;
    if (i == sizeof ok_cipher_oids / sizeof *ok_cipher_oids || !oc_find (ok_cipher_oids[i].cipher, &p->cipher))
        return -1;
    if (!other)
        snprintf (p->text, sizeof p->text, "PBES2, scrypt, %s, Salt length: %zu, Cost(N): %llu, Block size(r): %llu, Parallelism(p): %llu",
                  p->cipher.name, p->salt.n, (unsigned long long) p->cost.n, (unsigned long long) p->cost.r, (unsigned long long) p->cost.p);
    else
        snprintf (p->text, sizeof p->text, "PBES2, PBKDF2, %s, Iteration %ld, PRF %s", p->cipher.name, p->rounds, p->prf->name);
    if (OK_IS (oid, OW_OID_RC2)) {
        struct ok_der inner;
        if (ok_take (&enc, OK_SEQUENCE, &inner) < 0 || ok_take_small (&inner, &version) < 0 || ok_take (&inner, OK_OCTETS, &p->iv) < 0)
            return -1;
        if (version == 160 || version == 120)
            oc_find (version == 160 ? "rc2-40-cbc" : "rc2-64-cbc", &p->cipher);
        else if (version != 58)
            return -1;
    } else if (enc.n && ok_take (&enc, OK_OCTETS, &p->iv) < 0)
        return -1;
    if (p->iv.n != (size_t) p->cipher.iv || (length && length != p->cipher.key))
        return -1;
    return 0;
}

/* Choose a new salt and start value, and put the AlgorithmIdentifier. -1 when
   there is none for the cipher, or it cannot be used. */
static int
ow_make (struct ok_buf *b, struct ow_pbe *p, const struct ow_wish *wish)
{
    const struct ow_scheme *scheme = wish->scheme;
    const struct oc_cipher *cipher = wish->cipher;
    struct oc_cipher whole;
    size_t start = b->n, inner, which = 0;
    long salt = wish->salt ? wish->salt : scheme ? 8 : 16;
    if (salt < 0 || salt > OW_MOST_SALT)
        return -1;
    memset (p, 0, sizeof *p);
    p->scheme = scheme;
    p->rounds = wish->rounds;
    os_random (NULL, p->made, sizeof p->made);
    if (scheme) {
        p->salt = (struct ok_der) { p->made, salt };
        if (!oc_find (scheme->cipher, &p->cipher) || p->cipher.kind == OC_NONE || (!scheme->is_12 && !oc_legacy))
            return -1;
        ok_put_tlv (b, OK_OID, scheme->oid, scheme->n);
        inner = b->n;
        ok_put_tlv (b, OK_OCTETS, p->salt.p, p->salt.n);
        ok_put_small (b, p->rounds);
        ok_wrap (b, inner, OK_SEQUENCE);
        ok_wrap (b, start, OK_SEQUENCE);
        return 0;
    }
    if (cipher->kind == OC_RC4 && oc_find ("rc4", &whole))
        cipher = &whole;                /* the length of the key has no place in it */
    if (cipher->mode == OC_CFB1 || cipher->mode == OC_CFB8) {
        /* These have no number of their own, and OpenSSL takes the plain one. */
        whole = *cipher;
        whole.name[strlen (whole.name) - 1] = '\0';
        whole.mode = OC_CFB;
        cipher = &whole;
    }
    while (which < sizeof ok_cipher_oids / sizeof *ok_cipher_oids && strcasecmp (ok_cipher_oids[which].cipher, cipher->name))
        which++;
    if (which == sizeof ok_cipher_oids / sizeof *ok_cipher_oids || cipher->kind == OC_NONE)
        return -1;
    p->cipher = *cipher;
    p->prf = wish->prf ? wish->prf : ow_find_prf ("sha256");
    p->cost = wish->cost;
    p->salt = (struct ok_der) { p->made, salt };
    p->iv = (struct ok_der) { p->made + OW_MOST_SALT, cipher->iv };
    ok_put_tlv (b, OK_OID, OK_OID_PBES2, 9);
    size_t both = b->n;
    if (p->cost.n) {
        size_t kdf = b->n;
        if (!oh_good_cost (&p->cost, OH_MOST))
            return -1;
        ok_put_tlv (b, OK_OID, OW_OID_SCRYPT, 9);
        inner = b->n;
        ok_put_tlv (b, OK_OCTETS, p->salt.p, p->salt.n);
        ok_put_small (b, p->cost.n);
        ok_put_small (b, p->cost.r);
        ok_put_small (b, p->cost.p);
        if (cipher->kind == OC_RC2)
            ok_put_small (b, cipher->key);
        ok_wrap (b, inner, OK_SEQUENCE);
        ok_wrap (b, kdf, OK_SEQUENCE);
    } else
        ow_put_pbkdf2 (b, p->salt, p->rounds, cipher->kind == OC_RC2 ? cipher->key : 0, p->prf);
    inner = b->n;
    ok_put_tlv (b, OK_OID, ok_cipher_oids[which].oid, ok_cipher_oids[which].n);
    size_t value = b->n;
    if (cipher->kind == OC_RC2)
        ok_put_small (b, ow_rc2_version (cipher->key));
    ok_put_tlv (b, OK_OCTETS, p->iv.p, p->iv.n);
    if (cipher->kind == OC_RC2)
        ok_wrap (b, value, OK_SEQUENCE);
    ok_wrap (b, inner, OK_SEQUENCE);
    ok_wrap (b, both, OK_SEQUENCE);
    ok_wrap (b, start, OK_SEQUENCE);
    return 0;
}

/* Is there a form for what is wished? */
static int
ow_can_make (const struct ow_wish *wish)
{
    struct ok_buf b = { 0 };
    struct ow_pbe p;
    int can = !ow_make (&b, &p, wish);
    ok_free (&b);
    return can;
}

/* EncryptedPrivateKeyInfo around what DER holds. */
static int
ow_encrypt (struct ok_buf *b, const struct ow_wish *wish, const char *password, const struct ok_buf *der)
{
    struct ow_pbe p;
    size_t start = b->n, inner;
    if (ow_make (b, &p, wish) < 0) {
        b->n = start;
        return -1;
    }
    inner = b->n;
    int status = ow_crypt (b, &p, password, 1, der->p, der->n);
    ok_wrap (b, inner, OK_OCTETS);
    ok_wrap (b, start, OK_SEQUENCE);
    return status;
}

static int
ok_encrypt (struct ok_buf *b, const struct oc_cipher *cipher, const char *password, const struct ok_buf *der)
{
    return ow_encrypt (b, &(struct ow_wish) { .cipher = cipher, .rounds = 2048 }, password, der);
}

/* The key inside EncryptedPrivateKeyInfo, whose content is BODY. */
static int
ok_decrypt (struct ok_buf *out, struct ok_der body, const char *password)
{
    struct ow_pbe p;
    struct ok_der data;
    if (ow_read (&body, &p) < 0 || ok_take (&body, OK_OCTETS, &data) < 0)
        return -1;
    return ow_crypt (out, &p, password, 0, data.p, data.n);
}

#endif
