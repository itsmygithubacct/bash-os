/* SPDX-License-Identifier: MIT */
/* ssh-private.h: the keys of ssh-keygen in all the forms that files hold them
   in: OpenSSH's own container (PROTOCOL.key), PKCS #1, SEC 1 and PKCS #8,
   each with or without a passphrase. Written for bash-os from those
   descriptions and the behaviour of OpenSSH.

   In memory a key is what the protocol makes of it: the public blob of
   RFC 4253, and the private fields as an agent takes them. */
#ifndef BASHOS_SSH_PRIVATE_H
#define BASHOS_SSH_PRIVATE_H

#include <stdint.h>
#include <sys/stat.h>

#include "ssh-keys.h"
#include "_mbedtls_aes.h"
#include "_mbedtls_bignum.h"
#include "_mbedtls_chacha20.h"
#include "_mbedtls_ecp.h"
#include "_mbedtls_gcm.h"
#include "_mbedtls_poly1305.h"
#include "_monocypher_monocypher-ed25519.h"
#include "_libssh_libssh.h"

/* In the bundled libssh; its header is not one for users. */
int bcrypt_pbkdf (const char *pass, size_t passlen, const uint8_t *salt, size_t saltlen, uint8_t *key, size_t keylen,
                  unsigned int rounds);

/* ---- bytes that grow ---- */

struct sp_bytes { unsigned char *p; size_t n, room; };

static void
sp_drop (struct sp_bytes *b)
{
    if (b->p)
        explicit_bzero (b->p, b->room);
    free (b->p);
    memset (b, 0, sizeof *b);
}

/* Add N bytes and return where they are; with no DATA they are zeros. The
   old copy is wiped when they move, as private keys pass through here. */
static unsigned char *
sp_put (struct sp_bytes *b, const void *data, size_t n)
{
    if (b->room - b->n < n + 1) {
        size_t room = (b->n + n) * 2 + 64;
        unsigned char *p = calloc (1, room);
        if (!p) {
            fprintf (stderr, "ssh-keygen: out of memory\n");
            _exit (255);
        }
        if (b->n)
            memcpy (p, b->p, b->n);
        if (b->p)
            explicit_bzero (b->p, b->room);
        free (b->p);
        b->p = p;
        b->room = room;
    }
    unsigned char *to = b->p + b->n;
    if (data && n)
        memcpy (to, data, n);
    else
        memset (to, 0, n);
    b->n += n;
    b->p[b->n] = 0;
    return to;
}

static void
sp_put_number (struct sp_bytes *b, uint64_t value, int size)
{
    unsigned char *to = sp_put (b, NULL, size);
    for (int i = size; i-- > 0; value >>= 8)
        to[i] = value;
}

/* A string of the protocol: its length, then the bytes. */
static void
sp_put_string (struct sp_bytes *b, const void *data, size_t n)
{
    sp_put_number (b, n, 4);
    sp_put (b, data, n);
}

static void
sp_put_text (struct sp_bytes *b, const char *text)
{
    sp_put_string (b, text, strlen (text));
}

/* A number that is not negative, from big-endian bytes. */
static void
sp_put_mpint (struct sp_bytes *b, const unsigned char *p, size_t n)
{
    while (n && !*p)
        p++, n--;
    int high = n && *p & 0x80;
    sp_put_number (b, n + high, 4);
    if (high)
        sp_put (b, "", 1);
    sp_put (b, p, n);
}

static uint64_t
sp_number (const unsigned char *p, int size)
{
    uint64_t value = 0;
    for (int i = 0; i < size; i++)
        value = value << 8 | p[i];
    return value;
}

/* The text with lines of WIDTH characters. */
static char *
sp_wrapped (const unsigned char *data, size_t n, int width)
{
    char *code = sk_encode (data, n);
    size_t len = strlen (code);
    char *text = malloc (len + len / width + 2), *p = text;
    for (size_t i = 0; text && i < len; i += width) {
        size_t some = len - i < (size_t) width ? len - i : (size_t) width;
        memcpy (p, code + i, some);
        p += some;
        *p++ = '\n';
    }
    if (text)
        *p = '\0';
    sk_forget (code);
    return text ? text : sk_fmt ("%s", "");
}

/* Base64 with white space in it. 0 when it is not that. */
static int
sp_unwrap (const char *text, size_t n, struct sp_bytes *out)
{
    char *code = malloc (n + 1);
    size_t k = 0, len = 0;
    for (size_t i = 0; code && i < n; i++)
        if (!isspace ((unsigned char) text[i]))
            code[k++] = text[i];
    unsigned char *to = sp_put (out, NULL, k / 4 * 3 + 3);
    int bad = !code || !k || mbedtls_base64_decode (to, k / 4 * 3 + 3, &len, (unsigned char *) code, k);
    out->n = out->n - (k / 4 * 3 + 3) + (bad ? 0 : len);
    if (code)
        explicit_bzero (code, n);
    free (code);
    return !bad;
}

/* A whole file, or standard input for "-". -1 with errno when it cannot be read. */
static int
sp_read_file (const char *path, struct sp_bytes *out)
{
    int fd = strcmp (path, "-") ? open (path, O_RDONLY | O_CLOEXEC) : 0, saved = 0;
    if (fd < 0)
        return -1;
    char some[8192];
    for (;;) {
        ssize_t got = read (fd, some, sizeof some);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
            saved = errno;
        if (got <= 0)
            break;
        sp_put (out, some, got);
        if (out->n > 64 << 20) {
            saved = EFBIG;
            break;
        }
    }
    explicit_bzero (some, sizeof some);
    if (!out->p)
        sp_put (out, NULL, 0);
    if (fd)
        close (fd);
    errno = saved;
    return saved ? -1 : 0;
}

/* ---- keys ---- */

struct sp_key {
    struct sp_bytes public;     /* the blob, which may be a certificate */
    struct sp_bytes private;    /* the type and its fields; empty in a public key */
    char *comment;              /* NULL when the form of the file has none */
};

enum sp_error { SP_OK, SP_ERRNO, SP_PASSPHRASE, SP_CRYPTO, SP_MODE, SP_FORMAT, SP_SHORT, SP_INCOMPLETE, SP_LARGE, SP_TYPE, SP_CURVE,
    SP_POINT, SP_LENGTH, SP_NEGATIVE, SP_SIGNATURE, SP_CERTIFICATE, SP_CIPHER };

static const char *
sp_error_text (int error)
{
    switch (error) {
        case SP_ERRNO: return strerror (errno);
        case SP_PASSPHRASE: return "incorrect passphrase supplied to decrypt private key";
        case SP_CRYPTO: return "error in libcrypto";
        case SP_MODE: return "bad permissions";
        case SP_FORMAT: return "invalid format";
        case SP_SHORT: return "passphrase is too short (minimum five characters)";
        case SP_INCOMPLETE: return "incomplete message";
        case SP_LARGE: return "string is too large";
        case SP_TYPE: return "unknown or unsupported key type";
        case SP_CURVE: return "elliptic curve does not match";
        case SP_POINT: return "invalid elliptic curve value";
        case SP_LENGTH: return "Invalid key length";
        case SP_NEGATIVE: return "bignum is negative";
        case SP_SIGNATURE: return "incorrect signature";
        case SP_CERTIFICATE: return "invalid certificate";
        case SP_CIPHER: return "key encrypted using unsupported cipher";
    }
    return "success";
}

static void
sp_key_drop (struct sp_key *k)
{
    sp_drop (&k->public);
    sp_drop (&k->private);
    free (k->comment);
    memset (k, 0, sizeof *k);
}

/* The I-th string of the N bytes at P, NULL when there are fewer. */
static const unsigned char *
sp_string (const unsigned char *p, size_t n, int i, size_t *len)
{
    size_t at = 0;
    const unsigned char *q = NULL;
    for (; i >= 0; i--)
        if (!(q = sk_field (p, n, &at, len)))
            return NULL;
    return q;
}

/* The public half of the private fields. */
static int
sp_make_public (struct sp_key *k)
{
    const unsigned char *f[7];
    size_t n[7], at = 0;
    int count = 0;
    while (count < 7 && (f[count] = sk_field (k->private.p, k->private.n, &at, &n[count])))
        count++;
    char *type = sk_algorithm (k->private.p, k->private.n);
    int good = 0;
    k->public.n = 0;
    if (type && !strcmp (type, "ssh-rsa") && count == 7) {
        sp_put_text (&k->public, type);
        sp_put_string (&k->public, f[2], n[2]);
        sp_put_string (&k->public, f[1], n[1]);
        good = 1;
    } else if (type && !strcmp (type, "ssh-ed25519") && count == 3 && n[1] == 32 && n[2] == 64) {
        sp_put_text (&k->public, type);
        sp_put_string (&k->public, f[1], n[1]);
        good = 1;
    } else if (type && !strncmp (type, "ecdsa-sha2-nistp", 16) && count == 4) {
        sp_put_text (&k->public, type);
        sp_put_string (&k->public, f[1], n[1]);
        sp_put_string (&k->public, f[2], n[2]);
        good = 1;
    }
    free (type);
    return good;
}

/* The plain key inside a certificate, or the key itself. */
static void
sp_plain (const unsigned char *blob, size_t len, struct sp_bytes *out)
{
    char *type = sk_algorithm (blob, len), *end;
    out->n = 0;
    if (!type || !sk_is_cert (type) || !(end = strstr (type, "-cert-v01@openssh.com")))
        sp_put (out, blob, len);
    else {
        *end = '\0';
        int fields = !strcmp (type, "ssh-ed25519") ? 1 : 2;
        sp_put_text (out, type);
        for (int i = 0; i < fields; i++) {
            size_t n = 0;
            const unsigned char *p = sp_string (blob, len, i + 2, &n);
            sp_put_string (out, p, p ? n : 0);
        }
    }
    free (type);
}

/* ---- OpenSSH's container ---- */

#define SP_BEGIN "-----BEGIN OPENSSH PRIVATE " "KEY-----\n"
#define SP_END "-----END OPENSSH PRIVATE " "KEY-----\n"

enum sp_mode { SP_CBC, SP_CTR, SP_GCM, SP_CHACHA };

static const struct sp_cipher { const char *name; int key, iv, block, tag; enum sp_mode mode; } sp_ciphers[] = {
    { "aes256-ctr", 32, 16, 16, 0, SP_CTR }, { "aes192-ctr", 24, 16, 16, 0, SP_CTR },
    { "aes128-ctr", 16, 16, 16, 0, SP_CTR }, { "aes256-cbc", 32, 16, 16, 0, SP_CBC },
    { "aes192-cbc", 24, 16, 16, 0, SP_CBC }, { "aes128-cbc", 16, 16, 16, 0, SP_CBC },
    { "aes256-gcm@openssh.com", 32, 12, 16, 16, SP_GCM }, { "aes128-gcm@openssh.com", 16, 12, 16, 16, SP_GCM },
    { "chacha20-poly1305@openssh.com", 64, 0, 8, 16, SP_CHACHA }, { NULL }
};

static const struct sp_cipher *
sp_find_cipher (const char *name)
{
    for (const struct sp_cipher *c = sp_ciphers; c->name; c++)
        if (!strcmp (c->name, name))
            return c;
    return NULL;
}

/* AES-CBC over N bytes, which are whole blocks, in place. */
static int
sp_cbc (const unsigned char *key, int bits, const unsigned char *iv, unsigned char *data, size_t n, int encrypt)
{
    mbedtls_aes_context aes;
    unsigned char chain[16], next[16];
    memcpy (chain, iv, 16);
    mbedtls_aes_init (&aes);
    int bad = encrypt ? mbedtls_aes_setkey_enc (&aes, key, bits) : mbedtls_aes_setkey_dec (&aes, key, bits);
    for (size_t at = 0; at < n && !bad; at += 16) {
        memcpy (next, data + at, 16);
        for (int i = 0; encrypt && i < 16; i++)
            data[at + i] ^= chain[i];
        bad = mbedtls_aes_crypt_ecb (&aes, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT, data + at, data + at);
        for (int i = 0; !encrypt && i < 16; i++)
            data[at + i] ^= chain[i];
        memcpy (chain, encrypt ? data + at : next, 16);
    }
    mbedtls_aes_free (&aes);
    return !bad;
}

/* Encrypt or decrypt the N bytes at DATA in place; the tag follows them. */
static int
sp_crypt (const struct sp_cipher *c, const unsigned char *key, const unsigned char *iv, unsigned char *data, size_t n,
          int encrypt)
{
    unsigned char *tag = data + n;
    if (c->mode == SP_CBC)
        return sp_cbc (key, c->key * 8, iv, data, n, encrypt);
    if (c->mode == SP_CTR) {
        mbedtls_aes_context aes;
        unsigned char counter[16], stream[16];
        size_t at = 0;
        memcpy (counter, iv, 16);
        mbedtls_aes_init (&aes);
        int bad = mbedtls_aes_setkey_enc (&aes, key, c->key * 8);
        if (!bad)
            bad = mbedtls_aes_crypt_ctr (&aes, n, &at, counter, stream, data, data);
        mbedtls_aes_free (&aes);
        return !bad;
    }
    if (c->mode == SP_GCM) {
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init (&gcm);
        int bad = mbedtls_gcm_setkey (&gcm, MBEDTLS_CIPHER_ID_AES, key, c->key * 8);
        if (!bad)
            bad = encrypt ? mbedtls_gcm_crypt_and_tag (&gcm, MBEDTLS_GCM_ENCRYPT, n, iv, 12, NULL, 0, data, data, 16, tag)
                          : mbedtls_gcm_auth_decrypt (&gcm, n, iv, 12, NULL, 0, tag, 16, data, data);
        mbedtls_gcm_free (&gcm);
        return !bad;
    }
    /* The first half of the key is for the text and, with block 0, for the
       key of the tag. The packet number that makes the nonce is 0 here. */
    unsigned char nonce[12] = { 0 }, once[32] = { 0 }, sum[16];
    int bad = mbedtls_chacha20_crypt (key, nonce, 0, sizeof once, once, once);
    if (!bad && !encrypt) {
        bad = mbedtls_poly1305_mac (once, data, n, sum);
        int differs = 0;
        for (int i = 0; i < 16; i++)
            differs |= sum[i] ^ tag[i];
        bad = bad || differs;
    }
    if (!bad)
        bad = mbedtls_chacha20_crypt (key, nonce, 1, n, data, data);
    if (!bad && encrypt)
        bad = mbedtls_poly1305_mac (once, data, n, tag);
    explicit_bzero (once, sizeof once);
    return !bad;
}

/* The container as text. An empty PASSPHRASE leaves it open. */
static char *
sp_write_container (const struct sp_key *k, const char *passphrase, const struct sp_cipher *cipher, int rounds)
{
    struct sp_bytes out = { 0 }, options = { 0 }, inner = { 0 };
    unsigned char salt[16], check[4], material[64 + 16] = { 0 };
    int locked = passphrase && *passphrase && cipher;
    size_t block = locked ? cipher->block : 8, tag = locked ? cipher->tag : 0;
    char *text = NULL;
    if (!sk_random (salt, sizeof salt) || !sk_random (check, sizeof check))
        goto done;
    if (locked) {
        sp_put_string (&options, salt, sizeof salt);
        sp_put_number (&options, rounds, 4);
        if (bcrypt_pbkdf (passphrase, strlen (passphrase), salt, sizeof salt, material, cipher->key + cipher->iv, rounds))
            goto done;
    }
    sp_put (&inner, check, 4);
    sp_put (&inner, check, 4);
    sp_put (&inner, k->private.p, k->private.n);
    sp_put_text (&inner, k->comment ? k->comment : "");
    for (unsigned char pad = 1; inner.n % block; pad++)
        sp_put (&inner, &pad, 1);
    size_t n = inner.n;
    sp_put (&inner, NULL, tag);
    if (locked && !sp_crypt (cipher, material, material + cipher->key, inner.p, n, 1))
        goto done;
    sp_put (&out, "openssh-key-v1", 15);
    sp_put_text (&out, locked ? cipher->name : "none");
    sp_put_text (&out, locked ? "bcrypt" : "none");
    sp_put_string (&out, options.p, options.n);
    sp_put_number (&out, 1, 4);
    sp_put_string (&out, k->public.p, k->public.n);
    sp_put_string (&out, inner.p, n);
    sp_put (&out, inner.p + n, tag);
    char *code = sp_wrapped (out.p, out.n, 70);
    text = sk_fmt ("%s%s%s", SP_BEGIN, code, SP_END);
    sk_forget (code);
done:
    explicit_bzero (material, sizeof material);
    sp_drop (&out);
    sp_drop (&options);
    sp_drop (&inner);
    return text;
}

/* Why there is no field at AT. */
static int
sp_field_error (const unsigned char *p, size_t n, size_t at)
{
    return n - at >= 4 && sp_number (p + at, 4) > 0x8000000 - 4 ? SP_LARGE : SP_INCOMPLETE;
}

static int sp_check_public (const unsigned char *p, size_t n);

/* Read the container in TEXT. SP_FORMAT when it is none at all. */
static int
sp_read_container (const char *text, const char *passphrase, struct sp_key *k, int public)
{
    struct sp_bytes blob = { 0 };
    int error = SP_FORMAT;
    const char *end;
    if (strncmp (text, SP_BEGIN, strlen (SP_BEGIN)) || !(end = strstr (text, "\n" SP_END)))
        return SP_FORMAT;
    text += strlen (SP_BEGIN);
    if (end < text || !sp_unwrap (text, end - text, &blob) || blob.n < 15 || memcmp (blob.p, "openssh-key-v1", 15))
        goto done;
    size_t at = 15, n[5];
    const unsigned char *f[5];
    for (int i = 0; i < (public ? 4 : 5); i++) {
        if (i == 3) {
            if (blob.n - at < 4) {
                error = SP_INCOMPLETE;
                goto done;
            }
            if (sp_number (blob.p + at, 4) != 1)
                goto done;
            at += 4;
        }
        if (!(f[i] = sk_field (blob.p, blob.n, &at, &n[i]))) {
            error = sp_field_error (blob.p, blob.n, at);
            goto done;
        }
    }
    if ((error = sp_check_public (f[3], n[3])) != SP_OK)
        goto done;
    error = SP_FORMAT;
    k->public.n = 0;
    sp_put (&k->public, f[3], n[3]);
    if (public) {
        error = SP_OK;
        goto done;
    }
    char *name = sk_dup ((const char *) f[0], n[0]), *kdf = sk_dup ((const char *) f[1], n[1]);
    const struct sp_cipher *cipher = sp_find_cipher (name);
    int open = !strcmp (name, "none"), hashed = !strcmp (kdf, "bcrypt"), plain = !strcmp (kdf, "none");
    free (name);
    free (kdf);
    if ((!open && !cipher) || (!hashed && !plain)) {
        error = SP_CIPHER;
        goto done;
    }
    if (open != plain)
        goto done;
    unsigned char *inner = (unsigned char *) f[4];
    size_t len = n[4];
    if (!open) {
        unsigned char material[64 + 16];
        size_t salt_n, k_at = 0;
        const unsigned char *salt = sk_field (f[2], n[2], &k_at, &salt_n);
        if (!salt || n[2] - k_at != 4 || len % cipher->block ||
            blob.n - at != (size_t) cipher->tag)
            goto done;
        if (!passphrase || !*passphrase) {
            error = SP_PASSPHRASE;
            goto done;
        }
        unsigned rounds = sp_number (f[2] + k_at, 4);
        int good = rounds && rounds <= 1 << 24 &&
                   !bcrypt_pbkdf (passphrase, strlen (passphrase), salt, salt_n, material, cipher->key + cipher->iv, rounds) &&
                   sp_crypt (cipher, material, material + cipher->key, inner, len, 0);
        explicit_bzero (material, sizeof material);
        if (!good) {
            error = SP_PASSPHRASE;
            goto done;
        }
    } else if (blob.n != at)
        goto done;
    if (len < 8 || memcmp (inner, inner + 4, 4)) {
        error = open ? SP_FORMAT : SP_PASSPHRASE;
        goto done;
    }
    /* The type tells how many fields come before the comment. */
    size_t from = 8, to = 8, comment_n;
    char *type = sk_algorithm (inner + 8, len - 8);
    int fields = !type ? 0 : !strcmp (type, "ssh-rsa") ? 7 : !strcmp (type, "ssh-ed25519") ? 3 :
                 !strncmp (type, "ecdsa-sha2-nistp", 16) && !sk_is_cert (type) ? 4 : 0;
    free (type);
    for (int i = 0; i < fields; i++)
        if (!sk_field (inner, len, &to, &n[0]))
            goto done;
    const unsigned char *comment = fields ? sk_field (inner, len, &(size_t) { to }, &comment_n) : NULL;
    if (!comment)
        goto done;
    /* What fills the last block counts up from one. */
    size_t after = to + 4 + comment_n;
    for (size_t i = after; i < len; i++)
        if (inner[i] != ((i - after + 1) & 0xff)) {
            error = SP_FORMAT;
            goto done;
        }
    k->private.n = 0;
    sp_put (&k->private, inner + from, to - from);
    free (k->comment);
    k->comment = sk_dup ((const char *) comment, comment_n);
    error = sp_make_public (k) && k->public.n == n[3] && !memcmp (k->public.p, f[3], n[3]) ? SP_OK : SP_FORMAT;
done:
    sp_drop (&blob);
    return error;
}

/* ---- DER ---- */

enum { SP_INTEGER = 2, SP_BITS = 3, SP_OCTETS = 4, SP_NULL = 5, SP_OID = 6, SP_SEQUENCE = 0x30, SP_TAG0 = 0xa0, SP_TAG1 = 0xa1 };

struct sp_der { const unsigned char *p; size_t n; };

/* Take the next element, which must have TAG. */
static int
sp_take (struct sp_der *in, int tag, struct sp_der *body)
{
    if (in->n < 2 || in->p[0] != tag)
        return 0;
    size_t len = in->p[1], head = 2;
    if (len & 0x80) {
        size_t size = len & 0x7f;
        if (!size || size > 4 || in->n < 2 + size)
            return 0;
        len = sp_number (in->p + 2, size);
        head += size;
    }
    if (len > in->n - head)
        return 0;
    *body = (struct sp_der) { in->p + head, len };
    in->p += head + len;
    in->n -= head + len;
    return 1;
}

static int
sp_is_oid (struct sp_der der, const char *oid, size_t n)
{
    return der.n == n && !memcmp (der.p, oid, n);
}

static void
sp_put_der (struct sp_bytes *b, int tag, const void *data, size_t n)
{
    unsigned char head[6] = { tag, n };
    int size = 2;
    if (n >= 0x80) {
        int more = n > 0xffffff ? 4 : n > 0xffff ? 3 : n > 0xff ? 2 : 1;
        head[1] = 0x80 | more;
        for (int i = 0; i < more; i++)
            head[size++] = n >> 8 * (more - 1 - i);
    }
    sp_put (b, head, size);
    sp_put (b, data, n);
}

static void
sp_put_integer (struct sp_bytes *b, const unsigned char *p, size_t n)
{
    while (n && !*p)
        p++, n--;
    struct sp_bytes body = { 0 };
    if (!n || *p & 0x80)
        sp_put (&body, "", 1);
    sp_put (&body, p, n);
    sp_put_der (b, SP_INTEGER, body.p, body.n);
    sp_drop (&body);
}

#define SP_OID_RSA "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
#define SP_OID_EC "\x2a\x86\x48\xce\x3d\x02\x01"
#define SP_OID_ED25519 "\x2b\x65\x70"
#define SP_OID_PBES2 "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d"
#define SP_OID_PBKDF2 "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c"
#define SP_OID_HMAC_SHA1 "\x2a\x86\x48\x86\xf7\x0d\x02\x07"
#define SP_OID_HMAC_SHA256 "\x2a\x86\x48\x86\xf7\x0d\x02\x09"
#define SP_OID_AES "\x60\x86\x48\x01\x65\x03\x04\x01" /* and 02, 22 or 42 for CBC */

static const struct sp_curve { const char *name, *oid; int oid_n, size, id; } sp_curves[] = {
    { "nistp256", "\x2a\x86\x48\xce\x3d\x03\x01\x07", 8, 32, MBEDTLS_ECP_DP_SECP256R1 },
    { "nistp384", "\x2b\x81\x04\x00\x22", 5, 48, MBEDTLS_ECP_DP_SECP384R1 },
    { "nistp521", "\x2b\x81\x04\x00\x23", 5, 66, MBEDTLS_ECP_DP_SECP521R1 }, { NULL }
};

static const struct sp_curve *
sp_find_curve (const unsigned char *name, size_t n)
{
    for (const struct sp_curve *c = sp_curves; c->name; c++)
        if (name && strlen (c->name) == n && !memcmp (c->name, name, n))
            return c;
    return NULL;
}

static int
sp_random_mbedtls (void *unused, unsigned char *out, size_t n)
{
    (void) unused;
    return sk_random (out, n) ? 0 : -1;
}

/* The point that belongs to the private number D. Its size, or 0. */
static size_t
sp_make_point (const struct sp_curve *curve, struct sp_der d, unsigned char *out, size_t room)
{
    mbedtls_ecp_group group;
    mbedtls_ecp_point point;
    mbedtls_mpi number;
    size_t n = 0;
    mbedtls_ecp_group_init (&group);
    mbedtls_ecp_point_init (&point);
    mbedtls_mpi_init (&number);
    if (mbedtls_ecp_group_load (&group, curve->id) || mbedtls_mpi_read_binary (&number, d.p, d.n) ||
        mbedtls_ecp_mul (&group, &point, &number, &group.G, sp_random_mbedtls, NULL) ||
        mbedtls_ecp_point_write_binary (&group, &point, MBEDTLS_ECP_PF_UNCOMPRESSED, &n, out, room))
        n = 0;
    mbedtls_mpi_free (&number);
    mbedtls_ecp_point_free (&point);
    mbedtls_ecp_group_free (&group);
    return n;
}

/* RSAPrivateKey: the version, then n, e, d, p, q, dp, dq and iqmp. */
static int
sp_take_rsa (struct sp_der in, struct sp_key *k)
{
    struct sp_der body, f[9];
    if (!sp_take (&in, SP_SEQUENCE, &body))
        return 0;
    for (int i = 0; i < 9; i++)
        if (!sp_take (&body, SP_INTEGER, &f[i]))
            return 0;
    static const int order[] = { 1, 2, 3, 8, 4, 5 };
    k->private.n = 0;
    sp_put_text (&k->private, "ssh-rsa");
    for (int i = 0; i < 6; i++)
        sp_put_mpint (&k->private, f[order[i]].p, f[order[i]].n);
    return sp_make_public (k);
}

/* ECPrivateKey; the curve may be known from outside. */
static int
sp_take_ec (struct sp_der in, struct sp_der oid, struct sp_key *k)
{
    struct sp_der body, version, number, more, inside;
    unsigned char point[140];
    size_t n = 0;
    if (!sp_take (&in, SP_SEQUENCE, &body) || !sp_take (&body, SP_INTEGER, &version) || !sp_take (&body, SP_OCTETS, &number))
        return 0;
    if (sp_take (&body, SP_TAG0, &more) && sp_take (&more, SP_OID, &inside))
        oid = inside;
    const struct sp_curve *curve = sp_curves;
    while (curve->name && !sp_is_oid (oid, curve->oid, curve->oid_n))
        curve++;
    if (!curve->name)
        return 0;
    if (!(n = sp_make_point (curve, number, point, sizeof point)))
        return 0;
    /* The public half may be there as well, and has to be the same one. */
    if (sp_take (&body, SP_TAG1, &more) && sp_take (&more, SP_BITS, &inside) && inside.n && inside.n == n + 1 &&
        memcmp (inside.p + 1, point, n))
        return 0;
    char *type = sk_fmt ("ecdsa-sha2-%s", curve->name);
    k->private.n = 0;
    sp_put_text (&k->private, type);
    sp_put_text (&k->private, curve->name);
    sp_put_string (&k->private, point, n);
    sp_put_mpint (&k->private, number.p, number.n);
    free (type);
    return sp_make_public (k);
}

/* PrivateKeyInfo of PKCS #8. */
static int
sp_take_pkcs8 (struct sp_der in, struct sp_key *k)
{
    struct sp_der body, version, algorithm, oid, curve = { NULL, 0 }, inside;
    if (!sp_take (&in, SP_SEQUENCE, &body) || !sp_take (&body, SP_INTEGER, &version) ||
        !sp_take (&body, SP_SEQUENCE, &algorithm) || !sp_take (&algorithm, SP_OID, &oid) ||
        !sp_take (&body, SP_OCTETS, &inside))
        return 0;
    if (sp_is_oid (oid, SP_OID_RSA, 9))
        return sp_take_rsa (inside, k);
    if (sp_is_oid (oid, SP_OID_EC, 7)) {
        sp_take (&algorithm, SP_OID, &curve);
        return sp_take_ec (inside, curve, k);
    }
    struct sp_der seed;
    if (!sp_is_oid (oid, SP_OID_ED25519, 3) || !sp_take (&inside, SP_OCTETS, &seed) || seed.n != 32)
        return 0;
    unsigned char copy[32], secret[64], public[32];
    memcpy (copy, seed.p, 32);
    crypto_ed25519_key_pair (secret, public, copy);
    k->private.n = 0;
    sp_put_text (&k->private, "ssh-ed25519");
    sp_put_string (&k->private, public, 32);
    sp_put_string (&k->private, secret, 64);
    explicit_bzero (secret, sizeof secret);
    return sp_make_public (k);
}

/* ---- the encryption of PEM ---- */

static void
sp_hmac (int hash, const unsigned char *key, size_t key_n, const unsigned char *data, size_t n, unsigned char *out)
{
    unsigned char pad[64 + 256], block[64] = { 0 };
    memcpy (block, key, key_n);
    for (int i = 0; i < 64; i++)
        pad[i] = block[i] ^ 0x36;
    memcpy (pad + 64, data, n);
    size_t size = sk_digest (pad, 64 + n, hash, out);
    for (int i = 0; i < 64; i++)
        pad[i] = block[i] ^ 0x5c;
    memcpy (pad + 64, out, size);
    sk_digest (pad, 64 + size, hash, out);
}

static int
sp_pbkdf2 (int hash, const char *secret, const unsigned char *salt, size_t salt_n, unsigned rounds, unsigned char *out,
           size_t n)
{
    unsigned char key[64], block[128 + 4], sum[64], all[64];
    size_t key_n = strlen (secret), size = hash == SK_SHA1 ? 20 : 32;
    if (salt_n > 128 || !rounds || rounds > 100000000)
        return 0;
    if (key_n > 64)
        key_n = sk_digest ((const unsigned char *) secret, key_n, hash, key);
    else
        memcpy (key, secret, key_n);
    for (uint32_t i = 1; n; i++) {
        memcpy (block, salt, salt_n);
        for (int j = 0; j < 4; j++)
            block[salt_n + j] = i >> (24 - 8 * j);
        sp_hmac (hash, key, key_n, block, salt_n + 4, sum);
        memcpy (all, sum, size);
        for (unsigned j = 1; j < rounds; j++) {
            sp_hmac (hash, key, key_n, sum, size, sum);
            for (size_t b = 0; b < size; b++)
                all[b] ^= sum[b];
        }
        size_t some = n < size ? n : size;
        memcpy (out, all, some);
        out += some;
        n -= some;
    }
    explicit_bzero (key, sizeof key);
    return 1;
}

/* Take off the padding of CBC. */
static int
sp_unpad (struct sp_bytes *b)
{
    unsigned char pad = b->n ? b->p[b->n - 1] : 0;
    if (!pad || pad > 16 || pad > b->n)
        return 0;
    for (int i = 1; i <= pad; i++)
        if (b->p[b->n - i] != pad)
            return 0;
    b->n -= pad;
    return 1;
}

static void
sp_pad (struct sp_bytes *b)
{
    unsigned char pad = 16 - b->n % 16;
    memset (sp_put (b, NULL, pad), pad, pad);
}

/* EncryptedPrivateKeyInfo with PBES2; the key goes onto OUT. */
static int
sp_unlock_pkcs8 (struct sp_der in, const char *passphrase, struct sp_bytes *out)
{
    struct sp_der body, how, oid, both, kdf, scheme, options, salt, count, size, prf, data, iv;
    if (!sp_take (&in, SP_SEQUENCE, &body) || !sp_take (&body, SP_SEQUENCE, &how) || !sp_take (&how, SP_OID, &oid) ||
        !sp_is_oid (oid, SP_OID_PBES2, 9) || !sp_take (&how, SP_SEQUENCE, &both) || !sp_take (&both, SP_SEQUENCE, &kdf) ||
        !sp_take (&both, SP_SEQUENCE, &scheme) || !sp_take (&kdf, SP_OID, &oid) || !sp_is_oid (oid, SP_OID_PBKDF2, 9) ||
        !sp_take (&kdf, SP_SEQUENCE, &options) || !sp_take (&options, SP_OCTETS, &salt) ||
        !sp_take (&options, SP_INTEGER, &count) || count.n > 5 || !sp_take (&body, SP_OCTETS, &data) || data.n % 16)
        return SP_CRYPTO;
    int hash = SK_SHA1;
    sp_take (&options, SP_INTEGER, &size);
    if (sp_take (&options, SP_SEQUENCE, &prf) && sp_take (&prf, SP_OID, &oid)) {
        if (sp_is_oid (oid, SP_OID_HMAC_SHA256, 8))
            hash = SK_SHA256;
        else if (!sp_is_oid (oid, SP_OID_HMAC_SHA1, 8))
            return SP_CRYPTO;
    }
    if (!sp_take (&scheme, SP_OID, &oid) || oid.n != 9 || memcmp (oid.p, SP_OID_AES, 8) || !sp_take (&scheme, SP_OCTETS, &iv) ||
        iv.n != 16)
        return SP_CRYPTO;
    int key_n = oid.p[8] == 0x02 ? 16 : oid.p[8] == 0x16 ? 24 : oid.p[8] == 0x2a ? 32 : 0;
    unsigned char key[32];
    if (!key_n)
        return SP_CRYPTO;
    out->n = 0;
    sp_put (out, data.p, data.n);
    int good = sp_pbkdf2 (hash, passphrase, salt.p, salt.n, sp_number (count.p, count.n), key, key_n) &&
               sp_cbc (key, key_n * 8, iv.p, out->p, out->n, 0) && sp_unpad (out);
    explicit_bzero (key, sizeof key);
    return good ? SP_OK : SP_PASSPHRASE;
}

/* The key that the older encryption of PEM makes of a passphrase and the
   first eight bytes of the IV. */
static void
sp_old_key (const char *passphrase, const unsigned char *salt, unsigned char *key, size_t n)
{
    struct sp_bytes b = { 0 };
    unsigned char sum[16];
    for (size_t at = 0; at < n; at += 16) {
        b.n = 0;
        if (at)
            sp_put (&b, sum, 16);
        sp_put (&b, passphrase, strlen (passphrase));
        sp_put (&b, salt, 8);
        mbedtls_md5 (b.p, b.n, sum);
        memcpy (key + at, sum, n - at < 16 ? n - at : 16);
    }
    sp_drop (&b);
}

static int
sp_from_hex (const char *text, unsigned char *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned value;
        if (!isxdigit ((unsigned char) text[2 * i]) || !isxdigit ((unsigned char) text[2 * i + 1]) ||
            sscanf (text + 2 * i, "%2x", &value) != 1)
            return 0;
        out[i] = value;
    }
    return 1;
}

/* ---- PEM ---- */

/* The first block in TEXT whose label is LABEL, or with none any label that
   ends in a private key's. Its label goes to NAME and its inside to DER;
   HEAD is where the headers would start. */
static int
sp_find_pem (const char *text, const char *label, char name[40], struct sp_bytes *der, const char **head)
{
    for (const char *p = text; (p = strstr (p, "-----BEGIN ")); p++) {
        if (p != text && p[-1] != '\n')
            continue;
        const char *from = p + 11, *stop = strstr (from, "-----");
        if (!stop || stop - from >= 40 || memchr (from, '\n', stop - from))
            continue;
        memcpy (name, from, stop - from);
        name[stop - from] = '\0';
        size_t n = strlen (name);
        if (label ? strcmp (name, label) : n < 11 || strcmp (name + n - 11, "PRIVATE KEY"))
            continue;
        char *last = sk_fmt ("-----END %s-----", name);
        const char *body = stop + 5, *end = strstr (body, last), *gap;
        free (last);
        if (!end)
            return 0;
        body += strspn (body, "\r\n");
        *head = body;
        if (memchr (body, ':', end - body) && (gap = strstr (body, "\n\n")) && gap < end)
            body = gap;
        return sp_unwrap (body, end - body, der);
    }
    return 0;
}

static int
sp_read_pem (const char *text, const char *passphrase, struct sp_key *k)
{
    struct sp_bytes der = { 0 }, plain = { 0 };
    char name[40];
    const char *head;
    int error = SP_CRYPTO;
    if (!sp_find_pem (text, NULL, name, &der, &head))
        goto done;
    int locked = 0;
    if (!strcmp (name, "ENCRYPTED PRIVATE " "KEY")) {
        error = !passphrase || !*passphrase ? SP_PASSPHRASE
                                            : sp_unlock_pkcs8 ((struct sp_der) { der.p, der.n }, passphrase, &plain);
        if (error)
            goto done;
        locked = 1;
        memmove (name, name + 10, strlen (name + 10) + 1);
        sp_drop (&der);
        der = plain;
        memset (&plain, 0, sizeof plain);
    } else if (!strncmp (head, "Proc-Type: 4,ENCRYPTED", 22)) {
        const char *info = strstr (head, "DEK-Info: ");
        int bits = 0;
        unsigned char iv[16], key[32];
        if (!info || sscanf (info, "DEK-Info: AES-%d-CBC,", &bits) != 1 || (bits != 128 && bits != 192 && bits != 256) ||
            !sp_from_hex (strchr (info, ',') + 1, iv, 16) || der.n % 16)
            goto done;
        if (!passphrase || !*passphrase) {
            error = SP_PASSPHRASE;
            goto done;
        }
        sp_old_key (passphrase, iv, key, bits / 8);
        int good = sp_cbc (key, bits, iv, der.p, der.n, 0) && sp_unpad (&der);
        explicit_bzero (key, sizeof key);
        if (!good) {
            error = SP_PASSPHRASE;
            goto done;
        }
        locked = 1;
    }
    struct sp_der in = { der.p, der.n };
    int good = !strcmp (name, "RSA PRIVATE " "KEY") ? sp_take_rsa (in, k)
             : !strcmp (name, "EC PRIVATE " "KEY") ? sp_take_ec (in, (struct sp_der) { NULL, 0 }, k)
             : !strcmp (name, "PRIVATE " "KEY") ? sp_take_pkcs8 (in, k) : 0;
    /* One wrong passphrase in some hundred leaves padding that looks right. */
    error = good ? SP_OK : locked ? SP_PASSPHRASE : SP_CRYPTO;
    free (k->comment);
    k->comment = NULL;
done:
    sp_drop (&der);
    sp_drop (&plain);
    return error;
}

enum sp_form { SP_OPENSSH, SP_PEM, SP_PKCS8 };

/* The exponents of the Chinese remainder theorem: D modulo P-1 or Q-1. */
static void
sp_put_exponent (struct sp_bytes *b, const unsigned char *d, size_t d_n, const unsigned char *p, size_t p_n)
{
    mbedtls_mpi x, y, z;
    unsigned char out[2048];
    size_t n = 0;
    mbedtls_mpi_init (&x);
    mbedtls_mpi_init (&y);
    mbedtls_mpi_init (&z);
    if (!mbedtls_mpi_read_binary (&x, d, d_n) && !mbedtls_mpi_read_binary (&y, p, p_n) && !mbedtls_mpi_sub_int (&y, &y, 1) &&
        !mbedtls_mpi_mod_mpi (&z, &x, &y) && (n = mbedtls_mpi_size (&z)) <= sizeof out)
        mbedtls_mpi_write_binary (&z, out, n);
    sp_put_integer (b, out, n);
    explicit_bzero (out, sizeof out);
    mbedtls_mpi_free (&x);
    mbedtls_mpi_free (&y);
    mbedtls_mpi_free (&z);
}

/* The key as PEM text, for RSA and EC keys. */
static char *
sp_write_pem (const struct sp_key *k, enum sp_form form, const char *passphrase, int *error)
{
    const unsigned char *f[7] = { NULL };
    size_t n[7] = { 0 }, at = 0;
    for (int i = 0; i < 7 && (f[i] = sk_field (k->private.p, k->private.n, &at, &n[i])); i++)
        ;
    struct sp_bytes body = { 0 }, der = { 0 }, algorithm = { 0 }, more = { 0 };
    const struct sp_curve *curve = f[6] ? NULL : sp_find_curve (f[1], n[1]);
    const char *name = f[6] ? "RSA PRIVATE " "KEY" : "EC PRIVATE " "KEY", *headers = "";
    char *text = NULL, *made = NULL;
    int locked = passphrase && *passphrase;
    unsigned char iv[16], salt[16], key[16];
    if (locked && strlen (passphrase) < 5) {
        *error = SP_SHORT;
        return NULL;
    }
    *error = SP_CRYPTO;
    if ((!f[6] && !curve) || !sk_random (iv, 16) || !sk_random (salt, 16))
        return NULL;
    if (f[6]) {
        sp_put_integer (&body, NULL, 0);
        static const int order[] = { 1, 2, 3, 5, 6 };
        for (int i = 0; i < 5; i++)
            sp_put_integer (&body, f[order[i]], n[order[i]]);
        sp_put_exponent (&body, f[3], n[3], f[5], n[5]);
        sp_put_exponent (&body, f[3], n[3], f[6], n[6]);
        sp_put_integer (&body, f[4], n[4]);
        sp_put_der (&algorithm, SP_OID, SP_OID_RSA, 9);
        sp_put_der (&algorithm, SP_NULL, NULL, 0);
    } else {
        unsigned char number[66] = { 0 };
        while (n[3] && !*f[3])
            f[3]++, n[3]--;
        if (n[3] > (size_t) curve->size)
            return NULL;
        memcpy (number + curve->size - n[3], f[3], n[3]);
        sp_put_der (&body, SP_INTEGER, "\1", 1);
        sp_put_der (&body, SP_OCTETS, number, curve->size);
        explicit_bzero (number, sizeof number);
        if (form == SP_PEM) {
            sp_put_der (&more, SP_OID, curve->oid, curve->oid_n);
            sp_put_der (&body, SP_TAG0, more.p, more.n);
        }
        struct sp_bytes bits = { 0 };
        sp_put (&bits, "", 1);
        sp_put (&bits, f[2], n[2]);
        more.n = 0;
        sp_put_der (&more, SP_BITS, bits.p, bits.n);
        sp_put_der (&body, SP_TAG1, more.p, more.n);
        sp_drop (&bits);
        sp_put_der (&algorithm, SP_OID, SP_OID_EC, 7);
        sp_put_der (&algorithm, SP_OID, curve->oid, curve->oid_n);
    }
    sp_put_der (&der, SP_SEQUENCE, body.p, body.n);
    if (form == SP_PKCS8) {
        name = "PRIVATE " "KEY";
        body.n = 0;
        sp_put_integer (&body, NULL, 0);
        sp_put_der (&body, SP_SEQUENCE, algorithm.p, algorithm.n);
        sp_put_der (&body, SP_OCTETS, der.p, der.n);
        der.n = 0;
        sp_put_der (&der, SP_SEQUENCE, body.p, body.n);
    }
    if (locked && form == SP_PEM) {
        char hex[33];
        for (int i = 0; i < 16; i++)
            sprintf (hex + 2 * i, "%02X", iv[i]);
        headers = made = sk_fmt ("Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,%s\n\n", hex);
        sp_old_key (passphrase, iv, key, 16);
        sp_pad (&der);
        if (!sp_cbc (key, 128, iv, der.p, der.n, 1))
            goto done;
    } else if (locked) {
        /* PBES2 with PBKDF2, HMAC-SHA-256 and AES-128-CBC. */
        name = "ENCRYPTED PRIVATE " "KEY";
        if (!sp_pbkdf2 (SK_SHA256, passphrase, salt, 16, 2048, key, 16))
            goto done;
        sp_pad (&der);
        if (!sp_cbc (key, 128, iv, der.p, der.n, 1))
            goto done;
        struct sp_bytes a = { 0 }, b = { 0 }, c = { 0 };
        sp_put_der (&a, SP_OID, SP_OID_HMAC_SHA256, 8);
        sp_put_der (&a, SP_NULL, NULL, 0);
        sp_put_der (&b, SP_OCTETS, salt, 16);
        sp_put_der (&b, SP_INTEGER, "\x08\x00", 2);
        sp_put_der (&b, SP_SEQUENCE, a.p, a.n);
        a.n = 0;
        sp_put_der (&a, SP_OID, SP_OID_PBKDF2, 9);
        sp_put_der (&a, SP_SEQUENCE, b.p, b.n);
        sp_put_der (&c, SP_SEQUENCE, a.p, a.n);
        a.n = 0;
        sp_put_der (&a, SP_OID, SP_OID_AES "\x02", 9);
        sp_put_der (&a, SP_OCTETS, iv, 16);
        sp_put_der (&c, SP_SEQUENCE, a.p, a.n);
        a.n = 0;
        sp_put_der (&a, SP_OID, SP_OID_PBES2, 9);
        sp_put_der (&a, SP_SEQUENCE, c.p, c.n);
        body.n = 0;
        sp_put_der (&body, SP_SEQUENCE, a.p, a.n);
        sp_put_der (&body, SP_OCTETS, der.p, der.n);
        der.n = 0;
        sp_put_der (&der, SP_SEQUENCE, body.p, body.n);
        sp_drop (&a);
        sp_drop (&b);
        sp_drop (&c);
    }
    char *code = sp_wrapped (der.p, der.n, 64);
    text = sk_fmt ("-----BEGIN %s-----\n%s%s-----END %s-----\n", name, headers, code, name);
    sk_forget (code);
    *error = SP_OK;
done:
    explicit_bzero (key, sizeof key);
    free (made);
    sp_drop (&body);
    sp_drop (&der);
    sp_drop (&algorithm);
    sp_drop (&more);
    return text;
}

/* The public key as SubjectPublicKeyInfo, or for PEM an RSA key as
   RSAPublicKey. NULL for a key that has no such form. */
static char *
sp_write_public_pem (const struct sp_bytes *public, enum sp_form form)
{
    const unsigned char *f[3] = { NULL };
    size_t n[3] = { 0 }, at = 0;
    for (int i = 0; i < 3 && (f[i] = sk_field (public->p, public->n, &at, &n[i])); i++)
        ;
    struct sp_bytes body = { 0 }, der = { 0 }, algorithm = { 0 }, all = { 0 };
    const char *name = "PUBLIC KEY";
    if (!f[2])
        return NULL;
    if (n[0] == 7 && !memcmp (f[0], "ssh-rsa", 7)) {
        sp_put_integer (&body, f[2], n[2]);
        sp_put_integer (&body, f[1], n[1]);
        sp_put_der (&der, SP_SEQUENCE, body.p, body.n);
        sp_put_der (&algorithm, SP_OID, SP_OID_RSA, 9);
        sp_put_der (&algorithm, SP_NULL, NULL, 0);
        if (form == SP_PEM)
            name = "RSA PUBLIC KEY";
    } else {
        const struct sp_curve *curve = sp_find_curve (f[1], n[1]);
        if (!curve)
            return NULL;
        sp_put (&der, f[2], n[2]);
        sp_put_der (&algorithm, SP_OID, SP_OID_EC, 7);
        sp_put_der (&algorithm, SP_OID, curve->oid, curve->oid_n);
    }
    if (*name == 'P') {
        body.n = 0;
        sp_put (&body, "", 1);
        sp_put (&body, der.p, der.n);
        sp_put_der (&all, SP_SEQUENCE, algorithm.p, algorithm.n);
        sp_put_der (&all, SP_BITS, body.p, body.n);
        der.n = 0;
        sp_put_der (&der, SP_SEQUENCE, all.p, all.n);
    }
    char *code = sp_wrapped (der.p, der.n, 64);
    char *text = sk_fmt ("-----BEGIN %s-----\n%s-----END %s-----\n", name, code, name);
    free (code);
    sp_drop (&body);
    sp_drop (&der);
    sp_drop (&algorithm);
    sp_drop (&all);
    return text;
}

/* The blob for the public key in PEM text. */
static int
sp_read_public_pem (const char *text, enum sp_form form, struct sp_bytes *public)
{
    struct sp_bytes der = { 0 };
    struct sp_der in, body, algorithm, oid, bits, curve, n, e;
    char name[40];
    const char *head;
    int good = 0;
    public->n = 0;
    if (!sp_find_pem (text, form == SP_PEM ? "RSA PUBLIC KEY" : "PUBLIC KEY", name, &der, &head) &&
        (form == SP_PEM || (form = SP_PEM, !sp_find_pem (text, "RSA PUBLIC KEY", name, &der, &head))))
        goto done;
    in = (struct sp_der) { der.p, der.n };
    if (form == SP_PKCS8) {
        if (!sp_take (&in, SP_SEQUENCE, &body) || !sp_take (&body, SP_SEQUENCE, &algorithm) ||
            !sp_take (&algorithm, SP_OID, &oid) || !sp_take (&body, SP_BITS, &bits) || bits.n < 2)
            goto done;
        in = (struct sp_der) { bits.p + 1, bits.n - 1 };
        if (sp_is_oid (oid, SP_OID_EC, 7)) {
            const struct sp_curve *c = sp_curves;
            if (!sp_take (&algorithm, SP_OID, &curve))
                goto done;
            while (c->name && !sp_is_oid (curve, c->oid, c->oid_n))
                c++;
            if (!c->name || in.n != 1u + 2 * c->size || in.p[0] != 4)
                goto done;
            char *type = sk_fmt ("ecdsa-sha2-%s", c->name);
            sp_put_text (public, type);
            sp_put_text (public, c->name);
            sp_put_string (public, in.p, in.n);
            free (type);
            good = 1;
            goto done;
        }
        if (sp_is_oid (oid, SP_OID_ED25519, 3) && in.n == 32) {
            sp_put_text (public, "ssh-ed25519");
            sp_put_string (public, in.p, in.n);
            good = 1;
            goto done;
        }
        if (!sp_is_oid (oid, SP_OID_RSA, 9))
            goto done;
    }
    if (sp_take (&in, SP_SEQUENCE, &body) && sp_take (&body, SP_INTEGER, &n) && sp_take (&body, SP_INTEGER, &e)) {
        sp_put_text (public, "ssh-rsa");
        sp_put_mpint (public, e.p, e.n);
        sp_put_mpint (public, n.p, n.n);
        good = 1;
    }
done:
    sp_drop (&der);
    return good && sp_check_public (public->p, public->n) == SP_OK;
}

/* ---- files ---- */

/* Read the private key in TEXT, of whatever form it is. */
static int
sp_read_private (const char *text, const char *passphrase, struct sp_key *k)
{
    int error = sp_read_container (text, passphrase, k, 0);
    return error == SP_FORMAT ? sp_read_pem (text, passphrase, k) : error;
}

static char *
sp_write_private (const struct sp_key *k, enum sp_form form, const char *passphrase, const struct sp_cipher *cipher,
                  int rounds, int *error)
{
    char *type = sk_algorithm (k->private.p, k->private.n);
    if (!type || !strcmp (type, "ssh-ed25519"))
        form = SP_OPENSSH;
    free (type);
    *error = SP_OK;
    if (form != SP_OPENSSH)
        return sp_write_pem (k, form, passphrase, error);
    char *text = sp_write_container (k, passphrase, cipher, rounds);
    if (!text)
        *error = SP_CRYPTO;
    return text;
}

/* The key for libssh, which must have been set up with ssh_init. */
static ssh_key
sp_for_libssh (const struct sp_key *k)
{
    ssh_key key = NULL;
    char *text = sp_write_container (k, "", NULL, 0);
    if (!text || ssh_pki_import_privkey_base64 (text, NULL, NULL, NULL, &key) != SSH_OK)
        key = NULL;
    sk_forget (text);
    return key;
}

/* ---- checking public keys ---- */

/* These are inside libssh; their header needs its configuration. */
typedef struct ssh_signature_struct *kg_signature;
int ssh_pki_import_pubkey_blob (const ssh_string blob, ssh_key *key);
int ssh_pki_import_cert_blob (const ssh_string blob, ssh_key *key);
int ssh_pki_export_pubkey_blob (const ssh_key key, ssh_string *blob);
int ssh_pki_import_signature_blob (const ssh_string blob, const ssh_key key, kg_signature *signature);
int ssh_pki_export_signature_blob (const kg_signature signature, ssh_string *blob);
kg_signature pki_sign_data (const ssh_key key, int hash, const unsigned char *data, size_t n);
int pki_verify_data_signature (kg_signature signature, const ssh_key key, const unsigned char *data, size_t n);
void ssh_signature_free (kg_signature signature);
enum { KG_AUTO, KG_SHA1, KG_SHA256, KG_SHA384, KG_SHA512 };
static ssh_key
sp_ssh_public (const struct sp_bytes *blob)
{
    struct sp_bytes plain = { 0 };
    ssh_key key = NULL;
    sp_plain (blob->p, blob->n, &plain);
    ssh_string text = ssh_string_from_data (plain.p, plain.n);
    if (!text || ssh_pki_import_pubkey_blob (text, &key) != SSH_OK)
        key = NULL;
    ssh_string_free (text);
    sp_drop (&plain);
    return key;
}

/* Whether the key BLOB made SIGNATURE for the N bytes. SHA-1 will not do. */
static int
sp_verify (const struct sp_bytes *blob, const unsigned char *signature, size_t signature_n, const void *data, size_t n)
{
    struct sp_bytes plain = { 0 };
    sp_plain (blob->p, blob->n, &plain);
    char *type = sk_algorithm (plain.p, plain.n), *method = sk_algorithm (signature, signature_n);
    int fits = type && method && (!strcmp (type, "ssh-rsa") ? !strcmp (method, "rsa-sha2-256") || !strcmp (method, "rsa-sha2-512")
                                                    : !strcmp (type, method));
    ssh_key key = fits ? sp_ssh_public (&plain) : NULL;
    ssh_string text = key ? ssh_string_from_data (signature, signature_n) : NULL;
    kg_signature made = NULL;
    int good = text && ssh_pki_import_signature_blob (text, key, &made) == SSH_OK && made &&
               pki_verify_data_signature (made, key, data, n) == SSH_OK;
    ssh_signature_free (made);
    ssh_string_free (text);
    ssh_key_free (key);
    free (type);
    free (method);
    sp_drop (&plain);
    return good;
}

/* Whether a blob holds a sound key or certificate and nothing else: SP_OK or
   what is wrong. The signature of a certificate is checked too. */
static int
sp_check_public (const unsigned char *p, size_t n)
{
    size_t at = 0, len = 0;
    const unsigned char *f;
#define NEXT if (!(f = sk_field (p, n, &at, &len))) return sp_field_error (p, n, at)
    NEXT;
    char type[64];
    if (len >= sizeof type || memchr (f, 0, len))
        return SP_TYPE;
    memcpy (type, f, len);
    type[len] = '\0';
    char *end = strstr (type, "-cert-v01@openssh.com");
    int cert = end && !end[21];
    if (cert)
        *end = '\0';
    if (!strcmp (type, "ssh-ed25519")) {
        if (cert)
            NEXT;
        NEXT;
        if (len != 32)
            return SP_FORMAT;
    } else if (!strcmp (type, "ssh-rsa")) {
        if (cert)
            NEXT;
        for (int i = 0; i < 2; i++) {
            NEXT;
            if (len && *f & 0x80)
                return SP_NEGATIVE;
        }
        while (len && !*f)
            f++, len--;
        if (len * 8 < 1024 + 8 && (len < 128 || !(*f & 0x80)))
            return SP_LENGTH;
    } else if (!strncmp (type, "ecdsa-sha2-nistp", 16)) {
        const struct sp_curve *curve = sp_find_curve ((unsigned char *) type + 11, strlen (type) - 11);
        if (!curve)
            return SP_TYPE;
        if (cert)
            NEXT;
        NEXT;
        if (sp_find_curve (f, len) != curve)
            return SP_CURVE;
        NEXT;
        if (len != (size_t) curve->size * 2 + 1 || *f != 4)
            return SP_FORMAT;
        mbedtls_ecp_group group;
        mbedtls_ecp_point point;
        mbedtls_ecp_group_init (&group);
        mbedtls_ecp_point_init (&point);
        int bad = mbedtls_ecp_group_load (&group, curve->id) || mbedtls_ecp_point_read_binary (&group, &point, f, len) ||
                  mbedtls_ecp_check_pubkey (&group, &point);
        mbedtls_ecp_point_free (&point);
        mbedtls_ecp_group_free (&group);
        if (bad)
            return SP_CRYPTO;
    } else
        return SP_TYPE;
    if (cert) {
        if (n - at < 12)
            return SP_INCOMPLETE;
        unsigned long kind = sp_number (p + at + 8, 4);
        at += 12;
        NEXT;
        NEXT;
        if (n - at < 16)
            return SP_INCOMPLETE;
        at += 16;
        for (int i = 0; i < 3; i++)
            NEXT;
        const unsigned char *signer;
        size_t signer_n;
        NEXT;
        signer = f;
        signer_n = len;
        size_t whole = at;
        NEXT;
        if (kind != 1 && kind != 2)
            return SP_CERTIFICATE;
        struct sp_bytes ca = { 0 };
        char *name = sk_algorithm (signer, signer_n);
        int bad = !name || sk_is_cert (name) || sp_check_public (signer, signer_n);
        free (name);
        if (bad)
            return SP_CERTIFICATE;
        sp_put (&ca, signer, signer_n);
        bad = !sp_verify (&ca, f, len, p, whole);
        sp_drop (&ca);
        if (bad)
            return SP_SIGNATURE;
    }
#undef NEXT
    return at == n ? SP_OK : SP_FORMAT;
}

/* All of the N bytes at AT. */
static int
sp_write_at (int fd, const char *text, size_t n, off_t at)
{
    while (n) {
        ssize_t some = at < 0 ? write (fd, text, n) : pwrite (fd, text, n, at);
        if (some < 0 && errno == EINTR)
            continue;
        if (some <= 0) {
            errno = some ? errno : EIO;
            return -1;
        }
        text += some;
        n -= some;
        at += at < 0 ? 0 : some;
    }
    return 0;
}

/* Write TEXT to a file, new or not. -1 with errno on failure. What the file
   held may be the only copy of a key: it is written over in place, so that
   its owner and its other names stay, but what needs new room comes first.
   When that does not fit the old text is still whole. A file made here goes
   again. */
static int
sp_write_file (const char *path, const char *text, int mode)
{
    size_t n = strlen (text);
    int made = 1, fd = open (path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode), saved = 0;
    if (fd < 0 && errno == EEXIST) {
        made = 0;
        fd = open (path, O_WRONLY | O_CREAT | O_CLOEXEC, mode);
    }
    struct stat st;
    if (fd < 0)
        return -1;
    if (fstat (fd, &st))
        saved = errno;
    else if (!S_ISREG (st.st_mode))
        saved = sp_write_at (fd, text, n, -1) ? errno : 0;
    else {
        size_t old = st.st_size < (off_t) n ? (size_t) st.st_size : n;
        if (sp_write_at (fd, text + old, n - old, old)) {
            saved = errno;
            if (ftruncate (fd, st.st_size) && !saved)
                saved = errno;
        } else if (sp_write_at (fd, text, old, 0) || ftruncate (fd, n))
            saved = errno;
    }
    if (close (fd) && !saved)
        saved = errno;
    if (saved && made)
        unlink (path);
    errno = saved;
    return saved ? -1 : 0;
}

#endif
