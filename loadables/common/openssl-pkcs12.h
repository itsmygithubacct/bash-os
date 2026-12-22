/* SPDX-License-Identifier: MIT */
/* PKCS #12 of the openssl builtin, RFC 7292. Files are written with PBES2
   (AES or Triple DES in CBC) or the SHA-1 Triple DES password scheme, and a
   MAC from the PKCS #12 key derivation. RC2 and the other legacy ciphers are
   refused: an option that names one ends with an error, and a file that uses
   one is not decrypted with a different cipher. */
#ifndef OPENSSL_PKCS12_H
#define OPENSSL_PKCS12_H

#define OP_OID_DATA "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"
#define OP_OID_ENCRYPTED "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x06"
#define OP_OID_CERT_BAG "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01\x03"
#define OP_OID_KEY_BAG "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01\x01"
#define OP_OID_SHROUDED "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01\x02"
#define OP_OID_X509 "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x16\x01"
#define OP_OID_FNAME "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x14"
#define OP_OID_KEYID "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x15"
#define OP_OID_PBE3 "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x03"

enum { OP_MAX_ITER = 10000000, OP_MAX_SALT = 1024, OP_MAX_FILE = 8 * 1024 * 1024, OP_MAX_BAGS = 64, OP_MAX_NAMES = 32 };

enum { OP_PBE_NONE = 1, OP_PBE_PBES2, OP_PBE_3DES, OP_PBE_BAD, OP_PBE_UNKNOWN };

struct op_attr { int kind; char *text; uint8_t *bytes; size_t n; };

struct op_bag {
    int is_cert, has_key;
    struct ox_cert cert;
    struct ok_key key;
    struct op_attr *attr;
    int n_attr;
};

struct op_pbe {
    int kind;
    struct oc_cipher cipher;
    const struct od_digest *prf;
    long iter;
    uint8_t key[32], iv[16], salt[OP_MAX_SALT];
    size_t n_salt;
    char desc[160];
};

/* ---- passwords and the PKCS #12 key derivation, RFC 7292 appendix B ---- */

static void
op_wipe (char *s)
{
    if (!s)
        return;
    explicit_bzero (s, strlen (s));
    free (s);
}

static int
op_same (const uint8_t *a, const uint8_t *b, size_t n)
{
    unsigned diff = 0;
    for (size_t i = 0; i < n; i++)
        diff |= a[i] ^ b[i];
    return diff == 0;
}

/* UTF-16BE of PASS plus the two trailing zero bytes OpenSSL adds. */
static uint8_t *
op_bmp (const char *pass, size_t *n)
{
    size_t len = pass ? strlen (pass) : 0;
    uint8_t *p = xmalloc (len * 2 + 2);
    for (size_t i = 0; i < len; i++)
        p[2 * i] = 0, p[2 * i + 1] = (uint8_t) pass[i];
    p[len * 2] = p[len * 2 + 1] = 0;
    *n = len * 2 + 2;
    return p;
}

static char *
op_bmp_text (const uint8_t *p, size_t n)
{
    if (n % 2)
        return NULL;
    char *s = xmalloc (n * 2 + 1);
    size_t o = 0;
    for (size_t i = 0; i < n; i += 2) {
        unsigned c = (unsigned) p[i] << 8 | p[i + 1];
        if (c < 0x80)
            s[o++] = (char) c;
        else if (c < 0x800)
            s[o++] = (char) (0xc0 | c >> 6), s[o++] = (char) (0x80 | (c & 0x3f));
        else {
            s[o++] = (char) (0xe0 | c >> 12);
            s[o++] = (char) (0x80 | (c >> 6 & 0x3f));
            s[o++] = (char) (0x80 | (c & 0x3f));
        }
    }
    s[o] = '\0';
    return s;
}

/* ID 1 is a cipher key, 2 an IV and 3 a MAC key. PASS is already UTF-16. */
static int
op_kdf (int id, const struct od_digest *d, const uint8_t *pass, size_t n_pass, const uint8_t *salt, size_t n_salt,
        long iter, uint8_t *out, size_t n)
{
    int u = d->size, v = d->block;
    if (iter < 1 || iter > OP_MAX_ITER || u < 1 || u > 64 || v < 1 || v > 168 || n_salt > OP_MAX_SALT || n_pass > 8192)
        return -1;
    size_t slen = n_salt ? (size_t) v * ((n_salt + v - 1) / v) : 0;
    size_t plen = n_pass ? (size_t) v * ((n_pass + v - 1) / v) : 0;
    uint8_t *I = slen + plen ? xmalloc (slen + plen) : NULL, *D = xmalloc (v);
    memset (D, id, v);
    for (size_t i = 0; i < slen; i++)
        I[i] = salt[i % n_salt];
    for (size_t i = 0; i < plen; i++)
        I[slen + i] = pass[i % n_pass];
    while (n) {
        struct od_ctx c;
        uint8_t A[64];
        od_init (&c, d);
        od_update (&c, D, v);
        od_update (&c, I, slen + plen);
        od_final (&c, A, 0);
        for (long round = 1; round < iter; round++) {
            od_init (&c, d);
            od_update (&c, A, u);
            od_final (&c, A, 0);
        }
        size_t take = n < (size_t) u ? n : (size_t) u;
        memcpy (out, A, take);
        out += take;
        n -= take;
        if (!n || !I) {
            explicit_bzero (A, sizeof A);
            break;
        }
        uint8_t B[168];
        for (int j = 0; j < v; j++)
            B[j] = A[j % u];
        for (int j = v - 1; j >= 0; j--)
            if (++B[j])
                break;
        for (size_t j = 0; j < slen + plen; j += v) {
            unsigned carry = 0;
            for (int k = v - 1; k >= 0; k--) {
                unsigned sum = I[j + k] + B[k] + carry;
                I[j + k] = (uint8_t) sum;
                carry = sum >> 8;
            }
        }
        explicit_bzero (A, sizeof A);
        explicit_bzero (B, sizeof B);
    }
    explicit_bzero (D, v);
    free (D);
    if (I) {
        explicit_bzero (I, slen + plen);
        free (I);
    }
    return 0;
}

static const struct od_digest *
op_digest_oid (struct ok_der oid)
{
    for (size_t i = 0; i < sizeof ok_digest_oids / sizeof *ok_digest_oids; i++)
        if (oid.n == (size_t) ok_digest_oids[i].n && !memcmp (oid.p, ok_digest_oids[i].oid, oid.n))
            return od_find (ok_digest_oids[i].digest);
    return NULL;
}

static const char *
op_prf_name (const struct od_digest *d)
{
    if (d && !strcmp (d->name, "sha224"))
        return "hmacWithSHA224";
    if (d && !strcmp (d->name, "sha256"))
        return "hmacWithSHA256";
    if (d && !strcmp (d->name, "sha384"))
        return "hmacWithSHA384";
    if (d && !strcmp (d->name, "sha512"))
        return "hmacWithSHA512";
    if (d && !strcmp (d->name, "sha512-224"))
        return "hmacWithSHA512-224";
    if (d && !strcmp (d->name, "sha512-256"))
        return "hmacWithSHA512-256";
    return "hmacWithSHA1";
}

static int
op_cipher_oid (struct ok_der oid, struct oc_cipher *cipher)
{
    for (size_t i = 0; i < sizeof ok_cipher_oids / sizeof *ok_cipher_oids; i++)
        if (oid.n == (size_t) ok_cipher_oids[i].n && !memcmp (oid.p, ok_cipher_oids[i].oid, oid.n) &&
            oc_find (ok_cipher_oids[i].cipher, cipher) && cipher->kind != OC_NONE)
            return 0;
    return -1;
}

/* What -keypbe and -certpbe name. BAD is a scheme OpenSSL knows and this
   program will not replace with another cipher. */
static int
op_pbe_name (const char *name, struct oc_cipher *cipher)
{
    static const char *const cbc[] = { "aes-128-cbc", "aes-192-cbc", "aes-256-cbc", "des-ede3-cbc" };
    if (!strcmp (name, "NONE"))
        return OP_PBE_NONE;
    if (!strcasecmp (name, "PBE-SHA1-3DES") || !strcmp (name, "pbeWithSHA1And3-KeyTripleDES-CBC"))
        return OP_PBE_3DES;
    for (size_t i = 0; i < sizeof cbc / sizeof *cbc; i++)
        if (!strcasecmp (name, cbc[i]) && oc_find (cbc[i], cipher))
            return OP_PBE_PBES2;
    const struct od_digest *d = od_find (name);
    if (d && d->kind != OD_NONE && d->size)
        return OP_PBE_BAD;
    struct oc_cipher found;
    if (oc_find (name, &found)) {
        if (!strcasecmp (name, "aes128") || !strcasecmp (name, "aes192") || !strcasecmp (name, "aes256") ||
            !strcasecmp (name, "des") || !strcasecmp (name, "des3"))
            return OP_PBE_UNKNOWN;
        return OP_PBE_BAD;
    }
    if (strstr (name, "RC2") || strstr (name, "rc2") || strstr (name, "RC4") || strstr (name, "rc4") ||
        strstr (name, "PBE-") || strstr (name, "BF") || strstr (name, "bf"))
        return OP_PBE_BAD;
    return OP_PBE_UNKNOWN;
}

static void
op_pbe_clear (struct op_pbe *p)
{
    explicit_bzero (p->key, sizeof p->key);
    explicit_bzero (p->iv, sizeof p->iv);
}

/* Read an AlgorithmIdentifier. PASS is the PKCS #12 password; NULL_PASS is
   the empty password that is not even the two zero bytes. */
/* Consume one AlgorithmIdentifier. What follows it in IN stays there. */
static int
op_pbe_read (struct ok_der *in, const char *pass, int null_pass, struct op_pbe *p)
{
    struct ok_der alg, oid;
    memset (p, 0, sizeof *p);
    p->prf = od_find ("sha1");
    if (ok_take (in, OK_SEQUENCE, &alg) < 0 || ok_take (&alg, OK_OID, &oid) < 0)
        return -1;
    if (OK_IS (oid, OK_OID_PBES2)) {
        struct ok_der params, kdf, kdf_oid, kdf_params, salt, enc, enc_oid, iv, prf, prf_oid;
        long rounds, length = 0;
        if (ok_take (&alg, OK_SEQUENCE, &params) < 0 || alg.n || ok_take (&params, OK_SEQUENCE, &kdf) < 0 ||
            ok_take (&kdf, OK_OID, &kdf_oid) < 0 || !OK_IS (kdf_oid, OK_OID_PBKDF2) || ok_take (&kdf, OK_SEQUENCE, &kdf_params) < 0 ||
            kdf.n || ok_take (&kdf_params, OK_OCTETS, &salt) < 0 || ok_take_small (&kdf_params, &rounds) < 0)
            return -1;
        int with_length = !ok_take_small (&kdf_params, &length);
        if (!ok_take (&kdf_params, OK_SEQUENCE, &prf)) {
            struct ok_der nullb;
            int last;
            if (ok_take (&prf, OK_OID, &prf_oid) < 0 || prf_oid.n != 8 || memcmp (prf_oid.p, "\x2a\x86\x48\x86\xf7\x0d\x02", 7))
                return -1;
            last = prf_oid.p[7];
            if (prf.n && (ok_take (&prf, OK_NULL, &nullb) < 0 || prf.n))
                return -1;
            p->prf = NULL;
            for (size_t i = 0; i < sizeof ok_prfs / sizeof *ok_prfs; i++)
                if (ok_prfs[i].last == last)
                    p->prf = od_find (ok_prfs[i].digest);
            if (!p->prf)
                return -1;
        }
        if (kdf_params.n || ok_take (&params, OK_SEQUENCE, &enc) < 0 || params.n || ok_take (&enc, OK_OID, &enc_oid) < 0 ||
            ok_take (&enc, OK_OCTETS, &iv) < 0 || enc.n || op_cipher_oid (enc_oid, &p->cipher) < 0)
            return -1;
        if (salt.n > OP_MAX_SALT || iv.n != (size_t) p->cipher.iv || rounds < 1 || rounds > OP_MAX_ITER)
            return rounds > OP_MAX_ITER ? -2 : -1;
        if (with_length && length != p->cipher.key)
            return -1;
        p->kind = OP_PBE_PBES2;
        p->iter = rounds;
        p->n_salt = salt.n;
        memcpy (p->salt, salt.p, salt.n);
        memcpy (p->iv, iv.p, iv.n);
        od_pbkdf2 (p->prf, pass ? pass : "", pass ? strlen (pass) : 0, p->salt, p->n_salt, rounds, p->key, p->cipher.key);
        snprintf (p->desc, sizeof p->desc, "PBES2, PBKDF2, %s, Iteration %ld, PRF %s", p->cipher.name, rounds,
                  op_prf_name (p->prf));
        return 0;
    }
    if (OK_IS (oid, OP_OID_PBE3)) {
        struct ok_der params, salt;
        long rounds;
        if (ok_take (&alg, OK_SEQUENCE, &params) < 0 || alg.n || ok_take (&params, OK_OCTETS, &salt) < 0 ||
            ok_take_small (&params, &rounds) < 0 || params.n)
            return -1;
        if (salt.n > OP_MAX_SALT || salt.n < 1 || rounds < 1 || rounds > OP_MAX_ITER)
            return rounds > OP_MAX_ITER ? -2 : -1;
        const struct od_digest *sha1 = od_find ("sha1");
        uint8_t *bmp = NULL;
        size_t n_bmp = 0;
        int bad = 0;
        if (!null_pass) {
            bmp = op_bmp (pass, &n_bmp);
            bad = op_kdf (1, sha1, bmp, n_bmp, salt.p, salt.n, rounds, p->key, 24) < 0 ||
                  op_kdf (2, sha1, bmp, n_bmp, salt.p, salt.n, rounds, p->iv, 8) < 0;
            explicit_bzero (bmp, n_bmp);
            free (bmp);
        } else
            bad = op_kdf (1, sha1, NULL, 0, salt.p, salt.n, rounds, p->key, 24) < 0 ||
                  op_kdf (2, sha1, NULL, 0, salt.p, salt.n, rounds, p->iv, 8) < 0;
        if (bad)
            return -2;
        if (!oc_find ("des-ede3-cbc", &p->cipher))
            return -1;
        p->kind = OP_PBE_3DES;
        p->iter = rounds;
        snprintf (p->desc, sizeof p->desc, "pbeWithSHA1And3-KeyTripleDES-CBC, Iteration %ld", rounds);
        return 0;
    }
    return -1;
}

static int
op_pbe_write (struct ok_buf *b, int kind, const struct oc_cipher *cipher, const char *pass, int null_pass, long iter,
              struct op_pbe *made)
{
    memset (made, 0, sizeof *made);
    made->kind = kind;
    made->iter = iter;
    if (kind == OP_PBE_PBES2) {
        size_t which = 0;
        while (which < sizeof ok_cipher_oids / sizeof *ok_cipher_oids && strcasecmp (ok_cipher_oids[which].cipher, cipher->name))
            which++;
        if (which == sizeof ok_cipher_oids / sizeof *ok_cipher_oids || cipher->mode != OC_CBC)
            return -1;
        made->cipher = *cipher;
        os_random (NULL, made->salt, 16);
        os_random (NULL, made->iv, cipher->iv);
        made->n_salt = 16;
        od_pbkdf2 (od_find ("sha256"), pass ? pass : "", pass ? strlen (pass) : 0, made->salt, 16, iter, made->key, cipher->key);
        size_t scheme = b->n, both, one, two;
        ok_put_tlv (b, OK_OID, OK_OID_PBES2, 9);
        both = b->n;
        one = b->n;
        ok_put_tlv (b, OK_OID, OK_OID_PBKDF2, 9);
        two = b->n;
        ok_put_tlv (b, OK_OCTETS, made->salt, 16);
        ok_put_small (b, (unsigned long) iter);
        ok_put (b, "\x30\x0c\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x09\x05\x00", 14);
        ok_wrap (b, two, OK_SEQUENCE);
        ok_wrap (b, one, OK_SEQUENCE);
        one = b->n;
        ok_put_tlv (b, OK_OID, ok_cipher_oids[which].oid, ok_cipher_oids[which].n);
        ok_put_tlv (b, OK_OCTETS, made->iv, cipher->iv);
        ok_wrap (b, one, OK_SEQUENCE);
        ok_wrap (b, both, OK_SEQUENCE);
        ok_wrap (b, scheme, OK_SEQUENCE);
        snprintf (made->desc, sizeof made->desc, "PBES2, PBKDF2, %s, Iteration %ld, PRF hmacWithSHA256", cipher->name, iter);
        return 0;
    }
    uint8_t *bmp = NULL;
    size_t n_bmp = 0;
    const struct od_digest *sha1 = od_find ("sha1");
    os_random (NULL, made->salt, 8);
    made->n_salt = 8;
    int status = 0;
    if (!null_pass) {
        bmp = op_bmp (pass, &n_bmp);
        status = op_kdf (1, sha1, bmp, n_bmp, made->salt, 8, iter, made->key, 24) < 0 ||
                 op_kdf (2, sha1, bmp, n_bmp, made->salt, 8, iter, made->iv, 8) < 0;
        explicit_bzero (bmp, n_bmp);
        free (bmp);
    } else
        status = op_kdf (1, sha1, NULL, 0, made->salt, 8, iter, made->key, 24) < 0 ||
                 op_kdf (2, sha1, NULL, 0, made->salt, 8, iter, made->iv, 8) < 0;
    if (status || !oc_find ("des-ede3-cbc", &made->cipher))
        return -1;
    size_t scheme = b->n, params = 0;
    ok_put_tlv (b, OK_OID, OP_OID_PBE3, 10);
    params = b->n;
    ok_put_tlv (b, OK_OCTETS, made->salt, 8);
    ok_put_small (b, (unsigned long) iter);
    ok_wrap (b, params, OK_SEQUENCE);
    ok_wrap (b, scheme, OK_SEQUENCE);
    snprintf (made->desc, sizeof made->desc, "pbeWithSHA1And3-KeyTripleDES-CBC, Iteration %ld", iter);
    return 0;
}

static int
op_encrypt (struct ok_buf *out, struct op_pbe *p, const uint8_t *in, size_t n)
{
    return ok_crypt (out, &p->cipher, p->key, p->iv, 1, in, n);
}

/* ---- bags ---- */

static void
op_bag_free (struct op_bag *b)
{
    if (!b)
        return;
    if (b->is_cert)
        ox_free (&b->cert);
    if (b->has_key)
        ok_key_free (&b->key);
    for (int i = 0; i < b->n_attr; i++) {
        free (b->attr[i].text);
        free (b->attr[i].bytes);
    }
    free (b->attr);
    free (b);
}

static void
op_add_attr (struct op_bag *b, int kind, char *text, const uint8_t *bytes, size_t n)
{
    b->attr = xrealloc (b->attr, (b->n_attr + 1) * sizeof *b->attr);
    b->attr[b->n_attr].kind = kind;
    b->attr[b->n_attr].text = text;
    b->attr[b->n_attr].bytes = NULL;
    b->attr[b->n_attr].n = n;
    if (bytes && n) {
        b->attr[b->n_attr].bytes = xmalloc (n);
        memcpy (b->attr[b->n_attr].bytes, bytes, n);
    }
    b->n_attr++;
}

static int
op_take_attrs (struct ok_der set, struct op_bag *bag)
{
    while (set.n) {
        struct ok_der one, oid, values, body;
        if (ok_take (&set, OK_SEQUENCE, &one) < 0 || ok_take (&one, OK_OID, &oid) < 0 || ok_take (&one, OA_SET, &values) < 0)
            return -1;
        if (OK_IS (oid, OP_OID_FNAME)) {
            while (values.n) {
                int tag = ok_next (&values, &body, NULL);
                if (tag < 0)
                    return -1;
                if (tag == OA_BMP) {
                    char *text = op_bmp_text (body.p, body.n);
                    if (text)
                        op_add_attr (bag, 1, text, NULL, 0);
                }
            }
        } else if (OK_IS (oid, OP_OID_KEYID)) {
            while (values.n)
                if (ok_take (&values, OK_OCTETS, &body) < 0)
                    return -1;
                else
                    op_add_attr (bag, 2, NULL, body.p, body.n);
        }
    }
    return 0;
}

static void
op_put_attrs (struct ok_buf *b, const char *name, const uint8_t *id, size_t n_id)
{
    if ((!name || !*name) && !n_id)
        return;
    size_t set = b->n;
    if (name && *name) {
        size_t seq = b->n, inner, bmp, len = strlen (name);
        ok_put_tlv (b, OK_OID, OP_OID_FNAME, 9);
        inner = b->n;
        bmp = b->n;
        for (size_t i = 0; i < len; i++) {
            uint8_t pair[2] = { 0, (uint8_t) name[i] };
            ok_put (b, pair, 2);
        }
        ok_wrap (b, bmp, OA_BMP);
        ok_wrap (b, inner, OA_SET);
        ok_wrap (b, seq, OK_SEQUENCE);
    }
    if (n_id) {
        size_t seq = b->n, inner;
        ok_put_tlv (b, OK_OID, OP_OID_KEYID, 9);
        inner = b->n;
        ok_put_tlv (b, OK_OCTETS, id, n_id);
        ok_wrap (b, inner, OA_SET);
        ok_wrap (b, seq, OK_SEQUENCE);
    }
    oa_sort_set (b, set);
    ok_wrap (b, set, OA_SET);
}

static int
op_same_key (const struct ok_key *priv, const struct ox_cert *c)
{
    if (!c->has_key || priv->type != c->key.type)
        return 0;
    if (priv->type == OK_RSA)
        return !mbedtls_mpi_cmp_mpi (&priv->rsa[OK_N], &c->key.rsa[OK_N]) &&
               !mbedtls_mpi_cmp_mpi (&priv->rsa[OK_E], &c->key.rsa[OK_E]);
    if (priv->type == OK_EC)
        return priv->curve == c->key.curve && !mbedtls_ecp_point_cmp (&priv->point, &c->key.point);
    if (priv->type == OK_ED25519 || priv->type == OK_X25519)
        return !memcmp (priv->public, c->key.public, 32);
    return 0;
}

static void
op_put_data (struct ok_buf *b, const uint8_t *data, size_t n)
{
    size_t seq = b->n, wrap;
    ok_put_tlv (b, OK_OID, OP_OID_DATA, 9);
    wrap = b->n;
    ok_put_tlv (b, OK_OCTETS, data, n);
    ok_wrap (b, wrap, 0xa0);
    ok_wrap (b, seq, OK_SEQUENCE);
}

static int
op_put_encrypted (struct ok_buf *b, int kind, const struct oc_cipher *cipher, const char *pass, int null_pass, long iter,
                  const uint8_t *data, size_t n)
{
    struct ok_buf cipher_text = { 0 }, alg = { 0 };
    struct op_pbe made;
    size_t seq = b->n, wrap, ed, info;
    int status = op_pbe_write (&alg, kind, cipher, pass, null_pass, iter, &made);
    if (!status)
        status = op_encrypt (&cipher_text, &made, data, n);
    op_pbe_clear (&made);
    if (status) {
        ok_free (&alg);
        ok_free (&cipher_text);
        return -1;
    }
    ok_put_tlv (b, OK_OID, OP_OID_ENCRYPTED, 9);
    wrap = b->n;
    ed = b->n;
    ok_put_small (b, 0);
    info = b->n;
    ok_put_tlv (b, OK_OID, OP_OID_DATA, 9);
    ok_put (b, alg.p, alg.n);
    size_t ct = b->n;
    ok_put (b, cipher_text.p, cipher_text.n);
    ok_wrap (b, ct, 0x80);
    ok_wrap (b, info, OK_SEQUENCE);
    ok_wrap (b, ed, OK_SEQUENCE);
    ok_wrap (b, wrap, 0xa0);
    ok_wrap (b, seq, OK_SEQUENCE);
    ok_free (&alg);
    ok_free (&cipher_text);
    return 0;
}

static void
op_put_bag (struct ok_buf *b, const char *oid, size_t n_oid, const struct ok_buf *value, const char *name,
            const uint8_t *id, size_t n_id)
{
    size_t seq = b->n, wrap;
    ok_put_tlv (b, OK_OID, oid, n_oid);
    wrap = b->n;
    ok_put (b, value->p, value->n);
    ok_wrap (b, wrap, 0xa0);
    op_put_attrs (b, name, id, n_id);
    ok_wrap (b, seq, OK_SEQUENCE);
}

static int
op_mac (const struct od_digest *d, const uint8_t *pass, size_t n_pass, const uint8_t *salt, size_t n_salt, long iter,
        const uint8_t *data, size_t n, uint8_t *out)
{
    uint8_t key[64];
    struct od_hmac h;
    if (op_kdf (3, d, pass, n_pass, salt, n_salt, iter, key, d->size) < 0)
        return -1;
    od_hmac_key (&h, d, key, d->size);
    od_update (&h.inner, data, n);
    od_hmac_final (&h, out);
    explicit_bzero (key, sizeof key);
    explicit_bzero (&h, sizeof h);
    return 0;
}

/* ---- reading ---- */

static int
op_read_file (const char *name, struct ok_buf *all)
{
    if (os_open_in (name) < 0)
        return -1;
    int status = ok_read_all (os_in, all);
    if (os_in != stdin)
        fclose (os_in);
    os_in = NULL;
    if (!status && all->n > OP_MAX_FILE) {
        fputs ("pkcs12: file is too large\n", stderr);
        return -2;
    }
    return status;
}

static int
op_load_key_mem (struct ok_key *k, const struct ok_buf *all, char **password, const char *shown)
{
    int status = -1;
    ok_key_init (k);
    if (all->n) {
        const char *at = (char *) all->p, *end = at + all->n;
        struct ok_block block;
        int found;
        while (status < 0 && (found = ok_next_pem (&at, end, &block)) != 0) {
            size_t n = strlen (block.label);
            int wanted = found > 0 && n >= 11 && !strcmp (block.label + n - 11, "PRIVATE KEY");
            if (wanted && *block.dek) {
                const char *pass = ok_need_password (password, shown);
                if (!pass || ok_decrypt_pem (&block, pass) < 0)
                    wanted = 0;
            }
            if (wanted) {
                status = ok_from_der (k, block.der.p, block.der.n, 0, password, shown);
                if (status < 0) {
                    ok_key_free (k);
                    ok_key_init (k);
                }
            }
            ok_free (&block.der);
        }
        if (status < 0 && all->p[0] == OK_SEQUENCE)
            status = ok_from_der (k, all->p, all->n, 0, password, shown);
    }
    if (status < 0)
        ok_key_free (k);
    return status;
}

static int
op_load_certs_mem (const struct ok_buf *all, struct ox_list *list)
{
    if (!all->n)
        return 0;
    FILE *f = tmpfile ();
    if (!f || fwrite (all->p, 1, all->n, f) != all->n) {
        if (f)
            fclose (f);
        return -1;
    }
    rewind (f);
    int n = ox_read_certs (f, OF_ANY, OP_MAX_BAGS, list);
    fclose (f);
    return n < 0 ? -1 : n;
}

static void
op_show_bag (const struct op_bag *b)
{
    if (!b->n_attr)
        fputs ("Bag Attributes: <No Attributes>\n", os_out);
    else {
        fputs ("Bag Attributes\n", os_out);
        for (int i = 0; i < b->n_attr; i++) {
            if (b->attr[i].kind == 1)
                fprintf (os_out, "    friendlyName: %s\n", b->attr[i].text);
            else if (b->attr[i].kind == 2 && b->attr[i].bytes) {
                fputs ("    localKeyID:", os_out);
                for (size_t k = 0; k < b->attr[i].n; k++)
                    fprintf (os_out, " %02X", b->attr[i].bytes[k]);
                fputs (" \n", os_out);
            }
        }
    }
    if (b->is_cert) {
        oz_show_name ("subject", b->cert.subject, OX_DEFAULT);
        oz_show_name ("issuer", b->cert.issuer, OX_DEFAULT);
        struct ok_buf der = { 0 };
        ok_put (&der, b->cert.der.p, b->cert.der.n);
        ok_write_pem ("CERTIFICATE", NULL, &der);
        ok_free (&der);
    }
}

static int
op_one_bag (struct ok_der *in, const char *pass, int null_pass, int info, int nokeys, struct op_bag **bags, int *n_bags)
{
    struct ok_der bag, oid, value, body, ct;
    struct op_bag *one;
    if (*n_bags >= OP_MAX_BAGS || ok_take (in, OK_SEQUENCE, &bag) < 0 || ok_take (&bag, OK_OID, &oid) < 0 ||
        ok_take (&bag, 0xa0, &value) < 0)
        return -1;
    one = xmalloc (sizeof *one);
    memset (one, 0, sizeof *one);
    if (bag.n && bag.p[0] == OA_SET) {
        struct ok_der set;
        if (ok_take (&bag, OA_SET, &set) < 0 || op_take_attrs (set, one) < 0)
            goto bad;
    }
    if (bag.n)
        goto bad;
    if (OK_IS (oid, OP_OID_CERT_BAG)) {
        struct ok_der seq, coid, wrap, cert;
        if (ok_take (&value, OK_SEQUENCE, &seq) < 0 || ok_take (&seq, OK_OID, &coid) < 0 || !OK_IS (coid, OP_OID_X509) ||
            ok_take (&seq, 0xa0, &wrap) < 0 || ok_take (&wrap, OK_OCTETS, &cert) < 0 || seq.n || wrap.n || value.n ||
            ox_cert_parse (&one->cert, cert.p, cert.n, 0))
            goto bad;
        one->is_cert = 1;
        if (info)
            fputs ("Certificate bag\n", stderr);
    } else if (OK_IS (oid, OP_OID_KEY_BAG)) {
        /* -nokeys must not load or fail the key. The certificate bags stay. */
        if (nokeys) {
            if (info)
                fputs ("Key bag\n", stderr);
            op_bag_free (one);
            return 0;
        }
        if (ok_from_der (&one->key, value.p, value.n, 0, NULL, "pkcs12") < 0)
            goto bad;
        one->has_key = 1;
        if (info)
            fputs ("Key bag\n", stderr);
    } else if (OK_IS (oid, OP_OID_SHROUDED)) {
        struct op_pbe pbe;
        struct ok_buf plain = { 0 };
        int read;
        if (ok_take (&value, OK_SEQUENCE, &body) < 0 || value.n)
            goto bad;
        read = op_pbe_read (&body, pass, null_pass, &pbe);
        if (read == -2) {
            fputs ("pkcs12: too many iterations\n", stderr);
            goto bad;
        }
        if (read < 0 || ok_take (&body, OK_OCTETS, &ct) < 0 || body.n) {
            op_pbe_clear (&pbe);
            goto bad;
        }
        if (info)
            fprintf (stderr, "Shrouded Keybag: %s\n", pbe.desc);
        if (nokeys) {
            op_pbe_clear (&pbe);
            op_bag_free (one);
            return 0;
        }
        read = ok_crypt (&plain, &pbe.cipher, pbe.key, pbe.iv, 0, ct.p, ct.n);
        op_pbe_clear (&pbe);
        if (read < 0 || ok_from_der (&one->key, plain.p, plain.n, 0, NULL, "pkcs12") < 0) {
            ok_free (&plain);
            fputs ("Error outputting keys and certificates\n", stderr);
            goto bad;
        }
        ok_free (&plain);
        one->has_key = 1;
    } else
        goto bad;
    bags[(*n_bags)++] = one;
    return 0;
bad:
    op_bag_free (one);
    return -1;
}

static int
op_walk_safe (struct ok_der contents, const char *pass, int null_pass, int info, int nokeys, struct op_bag **bags,
             int *n_bags)
{
    struct ok_der body;
    if (ok_take (&contents, OK_SEQUENCE, &body) < 0)
        return -1;
    while (body.n)
        if (op_one_bag (&body, pass, null_pass, info, nokeys, bags, n_bags) < 0)
            return -1;
    return contents.n ? -1 : 0;
}

static int
op_walk_auth (struct ok_der auth, const char *pass, int null_pass, int info, int nokeys, struct op_bag **bags, int *n_bags)
{
    struct ok_der body;
    if (ok_take (&auth, OK_SEQUENCE, &body) < 0)
        return -1;
    while (body.n) {
        struct ok_der ci, oid, wrap, inner, content, ct, data_oid;
        struct op_pbe pbe;
        int read;
        if (ok_take (&body, OK_SEQUENCE, &ci) < 0 || ok_take (&ci, OK_OID, &oid) < 0)
            return -1;
        if (OK_IS (oid, OP_OID_DATA)) {
            struct ok_der octets;
            if (info)
                fputs ("PKCS7 Data\n", stderr);
            if (ok_take (&ci, 0xa0, &wrap) < 0 || ok_take (&wrap, OK_OCTETS, &octets) < 0 || wrap.n || ci.n ||
                op_walk_safe ((struct ok_der) { octets.p, octets.n }, pass, null_pass, info, nokeys, bags, n_bags) < 0)
                return -1;
            continue;
        }
        if (!OK_IS (oid, OP_OID_ENCRYPTED))
            return -1;
        if (ok_take (&ci, 0xa0, &wrap) < 0 || ok_take (&wrap, OK_SEQUENCE, &inner) < 0 || wrap.n || ci.n)
            return -1;
        long version;
        /* The body cannot be the same object as the input: ok_take writes both. */
        if (ok_take_small (&inner, &version) < 0 || ok_take (&inner, OK_SEQUENCE, &content) < 0 || inner.n)
            return -1;
        if (ok_take (&content, OK_OID, &data_oid) < 0 || !OK_IS (data_oid, OP_OID_DATA))
            return -1;
        read = op_pbe_read (&content, pass, null_pass, &pbe);
        if (read == -2) {
            fputs ("pkcs12: too many iterations\n", stderr);
            return -1;
        }
        if (read < 0) {
            fputs ("Error outputting keys and certificates\n", stderr);
            return -1;
        }
        {
            struct ok_der look = content, part, all;
            int tag = ok_next (&look, &part, &all);
            if ((tag != 0x80 && tag != 0xa0) || look.n) {
                op_pbe_clear (&pbe);
                fputs ("Error outputting keys and certificates\n", stderr);
                return -1;
            }
            ct = part;
        }
        if (info)
            fprintf (stderr, "PKCS7 Encrypted data: %s\n", pbe.desc);
        struct ok_buf plain = { 0 };
        read = ok_crypt (&plain, &pbe.cipher, pbe.key, pbe.iv, 0, ct.p, ct.n);
        op_pbe_clear (&pbe);
        if (read < 0 || op_walk_safe ((struct ok_der) { plain.p, plain.n }, pass, null_pass, info, nokeys, bags, n_bags) < 0) {
            ok_free (&plain);
            fputs ("Error outputting keys and certificates\n", stderr);
            return -1;
        }
        ok_free (&plain);
    }
    return auth.n ? -1 : 0;
}

static int
op_import (const char *in_name, const char *out_name, const char *pass, const char *passout, int null_pass, int info,
           int macver, int nodes, int nokeys, int nocerts, int clcerts, int cacerts,
           const struct oc_cipher *out_cipher, int out_bad)
{
    struct ok_buf all = { 0 };
    struct op_bag *bags[OP_MAX_BAGS];
    char *asked = NULL;
    int n_bags = 0, status = 1, read = op_read_file (in_name, &all);
    if (read < 0) {
        ok_free (&all);
        return 1;
    }
    struct ok_der top = { all.p, all.n }, body, mac_body, digest, alg, oid, mac, salt;
    long version, iter = 1;
    int has_mac = 0;
    const struct od_digest *mac_d = NULL;
    if (ok_take (&top, OK_SEQUENCE, &body) < 0 || top.n || ok_take_small (&body, &version) < 0 || version != 3)
        goto bad_file;
    {
        struct ok_der ci, ci_oid, wrap, octets, rest;
        if (ok_take (&body, OK_SEQUENCE, &ci) < 0 || ok_take (&ci, OK_OID, &ci_oid) < 0 || !OK_IS (ci_oid, OP_OID_DATA) ||
            ok_take (&ci, 0xa0, &wrap) < 0 || ok_take (&wrap, OK_OCTETS, &octets) < 0 || wrap.n || ci.n)
            goto bad_file;
        rest = octets;
        if (body.n) {
            struct ok_der di;
            if (ok_take (&body, OK_SEQUENCE, &mac_body) < 0 || body.n || ok_take (&mac_body, OK_SEQUENCE, &di) < 0 ||
                ok_take (&di, OK_SEQUENCE, &alg) < 0 || ok_take (&alg, OK_OID, &oid) < 0)
                goto bad_file;
            if (alg.n && (ok_take (&alg, OK_NULL, &digest) < 0 || alg.n))
                goto bad_file;
            if (ok_take (&di, OK_OCTETS, &mac) < 0 || di.n || ok_take (&mac_body, OK_OCTETS, &salt) < 0)
                goto bad_file;
            if (mac_body.n && (ok_take_small (&mac_body, &iter) < 0 || mac_body.n))
                goto bad_file;
            if (iter < 1 || iter > OP_MAX_ITER || salt.n > OP_MAX_SALT) {
                if (iter > OP_MAX_ITER)
                    fputs ("pkcs12: too many iterations\n", stderr);
                else
                    goto bad_file;
                goto done;
            }
            mac_d = op_digest_oid (oid);
            if (!mac_d)
                goto bad_file;
            has_mac = 1;
        }
        /* OpenSSL asks only after the file parses, and before it reports the MAC. */
        if (!pass) {
            asked = os_ask_once ("Enter Import Password:");
            if (!asked) {
                fputs ("Can't read Password\n", stderr);
                goto done;
            }
            pass = asked;
        }
        if (info && has_mac) {
            fprintf (stderr, "MAC: %s, Iteration %ld\n", mac_d->name, iter);
            fprintf (stderr, "MAC length: %ld, salt length: %ld\n", (long) mac.n, (long) salt.n);
        }
        if (macver) {
            if (!has_mac)
                fputs ("Warning: MAC is absent!\n", stderr);
            else {
                uint8_t got[64], *bmp = NULL;
                size_t n_bmp = 0;
                int ok = 0;
                if (mac.n == (size_t) mac_d->size && mac.n <= sizeof got) {
                    if (pass && !pass[0] && !op_mac (mac_d, NULL, 0, salt.p, salt.n, iter, octets.p, octets.n, got) &&
                        op_same (got, mac.p, mac.n))
                        ok = 1, null_pass = 1;
                    if (!ok) {
                        bmp = null_pass ? NULL : op_bmp (pass, &n_bmp);
                        if (!op_mac (mac_d, bmp, null_pass ? 0 : n_bmp, salt.p, salt.n, iter, octets.p, octets.n, got) &&
                            op_same (got, mac.p, mac.n))
                            ok = 1;
                    }
                }
                if (bmp) {
                    explicit_bzero (bmp, n_bmp);
                    free (bmp);
                }
                explicit_bzero (got, sizeof got);
                if (!ok) {
                    fputs ("Mac verify error: invalid password?\n", stderr);
                    goto done;
                }
            }
        }
        if (op_walk_auth ((struct ok_der) { octets.p, octets.n }, pass, null_pass, info, nokeys, bags, &n_bags) < 0)
            goto done;
    }
    if (!nokeys || !nocerts) {
        if (out_name && ok_open_out (out_name, 1) < 0)
            goto done;
        if (!os_out)
            os_out = stdout;
        for (int i = 0; i < n_bags; i++) {
            int user = 0;
            if (bags[i]->is_cert) {
                if (nocerts)
                    continue;
                for (int a = 0; a < bags[i]->n_attr; a++)
                    user |= bags[i]->attr[a].kind == 2;
                if (clcerts && !user)
                    continue;
                if (cacerts && user)
                    continue;
                op_show_bag (bags[i]);
            } else if (!nokeys) {
                op_show_bag (bags[i]);
                fputs ("Key Attributes: <No Attributes>\n", os_out);
                const struct oc_cipher *cipher = nodes ? NULL : out_cipher;
                if (out_bad || (cipher && ok_write (&bags[i]->key, OW_PRIVATE, 0, cipher, passout) < 0) ||
                    (!cipher && ok_write (&bags[i]->key, OW_PRIVATE, 0, NULL, NULL) < 0)) {
                    fputs ("Error outputting keys and certificates\n", stderr);
                    goto done;
                }
            }
        }
    }
    status = 0;
    goto done;
bad_file:
    fputs ("pkcs12: could not read the PKCS#12 file\n", stderr);
done:
    for (int i = 0; i < n_bags; i++)
        op_bag_free (bags[i]);
    ok_free (&all);
    op_wipe (asked);
    return status;
}

/* ---- writing ---- */

static int
op_export (const char *in_name, const char *key_name, const char *certfile, const char *out_name, const char *passin,
           const char *pass, int null_pass, const char *friendly, char **canames, int n_canames, int cert_kind, int key_kind,
           const struct oc_cipher *cert_cipher, const struct oc_cipher *key_cipher, const struct od_digest *mac_d, long iter,
           int nomac, int nokeys, int nocerts)
{
    struct ok_buf in_all = { 0 }, extra_all = { 0 }, certs_der = { 0 }, key_der = { 0 }, safe = { 0 }, pfx = { 0 };
    struct ok_key key;
    struct ox_list certs = { 0 }, extra = { 0 };
    int have_key = 0, status = 1, ee = -1;
    const char *shown = !in_name || !strcmp (in_name, "-") ? "<stdin>" : in_name;
    char *key_pw = passin ? savestring (passin) : NULL;
    char *asked = NULL;
    memset (&key, 0, sizeof key);
    if (nokeys && nocerts) {
        fputs ("Nothing to export due to -noout or -nocerts and -nokeys\n", stderr);
        goto done;
    }
    if (nocerts)
        fputs ("Warning: -chain option ignored with -nocerts\n", stderr);
    if (!nokeys) {
        const char *from = key_name ? key_name : in_name;
        const char *key_shown = !from || !strcmp (from, "-") ? "<stdin>" : from;
        const char *what = key_name ? "private key from -inkey file" : "private key from -in file";
        struct ok_buf *src = &in_all;
        if (key_name || !in_all.n) {
            if (op_read_file (from, key_name ? &extra_all : &in_all) < 0)
                goto open_key;
            src = key_name ? &extra_all : &in_all;
        }
        if (op_load_key_mem (&key, src, &key_pw, key_shown) < 0) {
            fprintf (stderr, "Could not find %s from %s\n", what, key_shown);
            goto done;
        }
        have_key = 1;
        if (key_name) {
            ok_free (&extra_all);
            memset (&extra_all, 0, sizeof extra_all);
        }
        goto keys_done;
    open_key:
        /* op_read_file already said the file could not be opened, except we
           want the key wording when the name was given. os_open_in printed
           its own line for a missing path; a missing -inkey file is reported
           by us only when os_open_in was not the one that failed. */
        goto done;
    }
keys_done:
    if (!nocerts) {
        if (!in_all.n && op_read_file (in_name, &in_all) < 0)
            goto done;
        if (op_load_certs_mem (&in_all, &certs) <= 0) {
            fprintf (stderr, "Could not find certificates from -in file from %s\n", shown);
            goto done;
        }
        if (have_key) {
            for (int i = 0; i < certs.n; i++)
                if (op_same_key (&key, &certs.c[i])) {
                    ee = i;
                    break;
                }
            if (ee < 0) {
                fprintf (stderr, "No cert in -in file '%s' matches private key\n", shown);
                goto done;
            }
        }
        if (certfile) {
            const char *cshown = !strcmp (certfile, "-") ? "<stdin>" : certfile;
            if (op_read_file (certfile, &extra_all) < 0)
                goto done;
            if (op_load_certs_mem (&extra_all, &extra) <= 0) {
                fprintf (stderr, "Could not find extra certificates from -certfile from %s\n", cshown);
                goto done;
            }
        }
    }
    if (!pass) {
        if (null_pass)
            pass = "";
        else {
            asked = os_ask ("Enter Export Password", 1);
            if (!asked) {
                fputs ("Can't read Password\n", stderr);
                goto done;
            }
            pass = asked;
        }
    }
    {
        uint8_t id[20];
        int have_id = 0, cname = 0;
        size_t start = certs_der.n;
        if (ee >= 0) {
            ox_digest ("sha1", (struct ok_der) { certs.c[ee].der.p, certs.c[ee].der.n }, id);
            have_id = 1;
        }
        for (int pass_n = 0; pass_n < 2; pass_n++) {
            struct ox_list *list = pass_n ? &extra : &certs;
            for (int i = 0; i < list->n; i++) {
                if (!pass_n && i == ee)
                    continue;
                struct ok_buf value = { 0 }, bag = { 0 };
                const char *alias = cname < n_canames ? canames[cname++] : NULL;
                size_t seq = value.n, wrap;
                ok_put_tlv (&value, OK_OID, OP_OID_X509, 10);
                wrap = value.n;
                ok_put_tlv (&value, OK_OCTETS, list->c[i].der.p, list->c[i].der.n);
                ok_wrap (&value, wrap, 0xa0);
                ok_wrap (&value, seq, OK_SEQUENCE);
                op_put_bag (&bag, OP_OID_CERT_BAG, 11, &value, alias, NULL, 0);
                ok_put (&certs_der, bag.p, bag.n);
                ok_free (&value);
                ok_free (&bag);
            }
        }
        if (ee >= 0) {
            struct ok_buf value = { 0 }, bag = { 0 }, rest = { 0 };
            size_t seq = value.n, wrap;
            ok_put (&rest, certs_der.p, certs_der.n);
            certs_der.n = start;
            ok_put_tlv (&value, OK_OID, OP_OID_X509, 10);
            wrap = value.n;
            ok_put_tlv (&value, OK_OCTETS, certs.c[ee].der.p, certs.c[ee].der.n);
            ok_wrap (&value, wrap, 0xa0);
            ok_wrap (&value, seq, OK_SEQUENCE);
            op_put_bag (&bag, OP_OID_CERT_BAG, 11, &value, friendly, id, 20);
            ok_put (&certs_der, bag.p, bag.n);
            ok_put (&certs_der, rest.p, rest.n);
            ok_free (&value);
            ok_free (&bag);
            ok_free (&rest);
        }
        if (certs_der.n) {
            ok_wrap (&certs_der, start, OK_SEQUENCE);
            if (cert_kind == OP_PBE_NONE)
                op_put_data (&safe, certs_der.p, certs_der.n);
            else if (op_put_encrypted (&safe, cert_kind, cert_cipher, pass, null_pass, iter, certs_der.p, certs_der.n) < 0)
                goto create_bad;
        }
        if (have_key) {
            struct ok_buf info = { 0 }, bag = { 0 };
            size_t ks = key_der.n;
            if (key_kind == OP_PBE_NONE) {
                ok_put_private (&info, &key);
                op_put_bag (&bag, OP_OID_KEY_BAG, 11, &info, friendly, have_id ? id : NULL, have_id ? 20 : 0);
            } else {
                struct op_pbe made;
                struct ok_buf plain = { 0 }, epi = { 0 };
                ok_put_private (&plain, &key);
                if (op_pbe_write (&epi, key_kind, key_cipher, pass, null_pass, iter, &made) < 0) {
                    ok_free (&plain);
                    goto create_bad;
                }
                size_t ct = epi.n;
                if (op_encrypt (&epi, &made, plain.p, plain.n) < 0) {
                    op_pbe_clear (&made);
                    ok_free (&plain);
                    ok_free (&epi);
                    goto create_bad;
                }
                ok_wrap (&epi, ct, OK_OCTETS);
                ok_wrap (&epi, 0, OK_SEQUENCE);
                op_pbe_clear (&made);
                ok_free (&plain);
                op_put_bag (&bag, OP_OID_SHROUDED, 11, &epi, friendly, have_id ? id : NULL, have_id ? 20 : 0);
                ok_free (&epi);
            }
            ok_put (&key_der, bag.p, bag.n);
            ok_wrap (&key_der, ks, OK_SEQUENCE);
            op_put_data (&safe, key_der.p, key_der.n);
            ok_free (&info);
            ok_free (&bag);
        }
    }
    if (!safe.n)
        goto create_bad;
    ok_wrap (&safe, 0, OK_SEQUENCE);
    ok_put_small (&pfx, 3);
    op_put_data (&pfx, safe.p, safe.n);
    if (!nomac) {
        uint8_t mac_out[64], salt[8], *bmp = NULL;
        size_t n_bmp = 0, mac_seq, di, alg;
        os_random (NULL, salt, sizeof salt);
        if (!null_pass)
            bmp = op_bmp (pass, &n_bmp);
        if (op_mac (mac_d, bmp, null_pass ? 0 : n_bmp, salt, sizeof salt, iter, safe.p, safe.n, mac_out) < 0) {
            if (bmp) {
                explicit_bzero (bmp, n_bmp);
                free (bmp);
            }
            fputs ("pkcs12: too many iterations\n", stderr);
            goto done;
        }
        if (bmp) {
            explicit_bzero (bmp, n_bmp);
            free (bmp);
        }
        mac_seq = pfx.n;
        di = pfx.n;
        alg = pfx.n;
        {
            int place = ok_digest_oid (mac_d);
            ok_put_tlv (&pfx, OK_OID, ok_digest_oids[place].oid, ok_digest_oids[place].n);
        }
        ok_put_tlv (&pfx, OK_NULL, "", 0);
        ok_wrap (&pfx, alg, OK_SEQUENCE);
        ok_put_tlv (&pfx, OK_OCTETS, mac_out, mac_d->size);
        ok_wrap (&pfx, di, OK_SEQUENCE);
        ok_put_tlv (&pfx, OK_OCTETS, salt, sizeof salt);
        ok_put_small (&pfx, (unsigned long) iter);
        ok_wrap (&pfx, mac_seq, OK_SEQUENCE);
        explicit_bzero (mac_out, sizeof mac_out);
    }
    ok_wrap (&pfx, 0, OK_SEQUENCE);
    if (ok_open_out (out_name, 1) < 0)
        goto done;
    if (fwrite (pfx.p, 1, pfx.n, os_out) != pfx.n)
        goto done;
    status = 0;
    goto done;
create_bad:
    fprintf (stderr, "Error creating PKCS12 structure for %s\n", out_name ? out_name : "<NULL>");
done:
    if (have_key)
        ok_key_free (&key);
    ox_list_free (&certs);
    ox_list_free (&extra);
    ok_free (&in_all);
    ok_free (&extra_all);
    ok_free (&certs_der);
    ok_free (&key_der);
    ok_free (&safe);
    ok_free (&pfx);
    op_wipe (key_pw);
    op_wipe (asked);
    return status;
}

/* The missing-file line for a private key names the role of the file. */
static int
op_missing_key (const char *name, int inkey)
{
    const char *shown = !name || !strcmp (name, "-") ? "<stdin>" : name;
    if (name && strcmp (name, "-") && strncmp (name, "file:", 5)) {
        FILE *f = fopen (name, "rb");
        if (!f) {
            fprintf (stderr, "Could not open file or uri for loading %s from %s: %s\n",
                     inkey ? "private key from -inkey file" : "private key from -in file", shown, strerror (errno));
            return 1;
        }
        fclose (f);
    }
    return 0;
}

enum {
    O12_EXPORT = 10, O12_IN, O12_OUT, O12_INKEY, O12_CERTFILE, O12_NAME, O12_CANAME, O12_PASSIN, O12_PASSOUT, O12_PASSWORD,
    O12_KEYPBE, O12_CERTPBE, O12_MACALG, O12_ITER, O12_NOMAC, O12_NODES, O12_NOENC, O12_NOKEYS, O12_NOCERTS, O12_CLCERTS,
    O12_CACERTS, O12_INFO, O12_NOOUT, O12_NOMACVER
};

static const struct os_option op_options[] = {
    { "export", O12_EXPORT, 0, "Make a PKCS#12 file" },
    { "in", O12_IN, 's', "Input file" },
    { "out", O12_OUT, 's', "Output file" },
    { "inkey", O12_INKEY, 's', "Private key, if not in the input" },
    { "certfile", O12_CERTFILE, 's', "Extra certificates" },
    { "name", O12_NAME, 's', "Friendly name of the key and its certificate" },
    { "caname", O12_CANAME, 's', "Friendly name of the next other certificate" },
    { "passin", O12_PASSIN, 's', "Password of the input key, or of the file being read" },
    { "passout", O12_PASSOUT, 's', "Password of the new file, or of an output key" },
    { "password", O12_PASSWORD, 's', "Password of the PKCS#12 file" },
    { "keypbe", O12_KEYPBE, 's', "Encryption of the key: AES-256-CBC, PBE-SHA1-3DES or NONE" },
    { "certpbe", O12_CERTPBE, 's', "Encryption of the certificates" },
    { "macalg", O12_MACALG, 's', "Digest of the MAC" },
    { "iter", O12_ITER, 'p', "Iterations of the password derivation" },
    { "nomac", O12_NOMAC, 0, "Do not add a MAC; certificates are not encrypted" },
    { "nodes", O12_NODES, 0, "Write the private key without a password" },
    { "noenc", O12_NOENC, 0, "Same as -nodes" },
    { "nokeys", O12_NOKEYS, 0, "Do not write private keys" },
    { "nocerts", O12_NOCERTS, 0, "Do not write certificates" },
    { "clcerts", O12_CLCERTS, 0, "Only certificates that have a local key id" },
    { "cacerts", O12_CACERTS, 0, "Only certificates that have no local key id" },
    { "info", O12_INFO, 0, "Show how the file is arranged, on the error output" },
    { "noout", O12_NOOUT, 0, "Do not write keys or certificates" },
    { "nomacver", O12_NOMACVER, 0, "Do not check the MAC" },
    { NULL, 0, 0, NULL }
};

static int
os_pkcs12 (void)
{
    int option, export = 0, nomac = 0, nodes = 0, nokeys = 0, nocerts = 0, clcerts = 0, cacerts = 0, info = 0, macver = 1;
    int iter_set = 0, cipher_set = 0, cipher_bad = 0, keypbe_set = 0, key_bad = 0, cert_bad = 0, n_canames = 0;
    int cert_kind = OP_PBE_PBES2, key_kind = OP_PBE_PBES2;
    long iter = 2048;
    const char *in_name = NULL, *out_name = NULL, *key_name = NULL, *certfile = NULL, *friendly = NULL;
    const char *passin_s = NULL, *passout_s = NULL, *password_s = NULL, *unknown = NULL, *enc_name = NULL;
    const char *mac_name = NULL;
    const struct od_digest *mac_d = od_find ("sha256");
    struct oc_cipher cert_cipher, key_cipher, out_cipher;
    char *canames[OP_MAX_NAMES], *passin = NULL, *passout = NULL, *password = NULL;
    memset (&cert_cipher, 0, sizeof cert_cipher);
    memset (&key_cipher, 0, sizeof key_cipher);
    memset (&out_cipher, 0, sizeof out_cipher);
    oc_find ("aes-256-cbc", &cert_cipher);
    key_cipher = out_cipher = cert_cipher;
    while ((option = os_next (op_options, 1)) != OS_END) {
        if (option == OS_WRONG)
            return 1;
        if (option == OS_HELP)
            return os_help (op_options, "", "Read or write a PKCS#12 file.");
        if (option == OS_OTHER) {
            struct oc_cipher found;
            if (os_opt.first != os_opt.other) {
                fprintf (stderr, "%s: Multiple cipher or unknown options: -%s and -%s\n", os_prog, os_opt.first, os_opt.other);
                return os_usage ();
            }
            enc_name = os_opt.other;
            nodes = 0;
            if (oc_find (os_opt.other, &found) && found.kind != OC_NONE) {
                size_t i = 0;
                for (; i < sizeof ok_cipher_oids / sizeof *ok_cipher_oids; i++)
                    if (!strcasecmp (ok_cipher_oids[i].cipher, found.name))
                        break;
                if (i < sizeof ok_cipher_oids / sizeof *ok_cipher_oids && found.mode == OC_CBC) {
                    out_cipher = found;
                    cipher_set = 1;
                    cipher_bad = 0;
                    unknown = NULL;
                } else {
                    cipher_bad = 1;
                    cipher_set = 0;
                    unknown = NULL;
                    out_cipher = found;
                }
            } else if (oc_find (os_opt.other, &found)) {
                cipher_bad = 1;
                cipher_set = 0;
                unknown = NULL;
                out_cipher = found;
            } else {
                unknown = os_opt.other;
                cipher_set = 0;
                cipher_bad = 0;
            }
            continue;
        }
        switch (option) {
        case O12_EXPORT: export = 1; break;
        case O12_IN: in_name = os_opt.arg; break;
        case O12_OUT: out_name = os_opt.arg; break;
        case O12_INKEY: key_name = os_opt.arg; break;
        case O12_CERTFILE: certfile = os_opt.arg; break;
        case O12_NAME: friendly = os_opt.arg; break;
        case O12_CANAME:
            if (n_canames < OP_MAX_NAMES)
                canames[n_canames++] = os_opt.arg;
            break;
        case O12_PASSIN: passin_s = os_opt.arg; break;
        case O12_PASSOUT: passout_s = os_opt.arg; break;
        case O12_PASSWORD: password_s = os_opt.arg; break;
        case O12_KEYPBE:
        case O12_CERTPBE: {
            struct oc_cipher found;
            int kind = op_pbe_name (os_opt.arg, &found);
            if (kind == OP_PBE_UNKNOWN) {
                fprintf (stderr, "Unknown PBE algorithm %s\n", os_opt.arg);
                return os_usage ();
            }
            /* Printed once after -out is known. A later good name clears it. */
            if (kind == OP_PBE_BAD) {
                if (option == O12_KEYPBE)
                    key_bad = keypbe_set = 1;
                else
                    cert_bad = 1;
                break;
            }
            if (option == O12_KEYPBE) {
                key_kind = kind;
                keypbe_set = 1;
                key_bad = 0;
                if (kind == OP_PBE_PBES2)
                    key_cipher = found;
            } else {
                cert_kind = kind;
                cert_bad = 0;
                if (kind == OP_PBE_PBES2)
                    cert_cipher = found;
            }
            break;
        }
        case O12_MACALG: mac_name = os_opt.arg; break;
        case O12_ITER:
            iter = os_opt.number;
            iter_set = 1;
            if (iter > OP_MAX_ITER) {
                fputs ("pkcs12: too many iterations\n", stderr);
                return 1;
            }
            break;
        case O12_NOMAC: nomac = 1; break;
        case O12_NODES:
        case O12_NOENC:
            nodes = 1;
            cipher_set = 0;
            cipher_bad = 0;
            unknown = NULL;
            enc_name = option == O12_NODES ? "nodes" : "noenc";
            break;
        case O12_NOKEYS: nokeys = 1; break;
        case O12_NOCERTS: nocerts = 1; break;
        case O12_CLCERTS: clcerts = 1; break;
        case O12_CACERTS: cacerts = 1; break;
        case O12_INFO: info = 1; break;
        case O12_NOOUT: nokeys = nocerts = 1; break;
        case O12_NOMACVER: macver = 0; break;
        }
    }
    if (os_no_extra ())
        return 1;
    if (unknown) {
        fprintf (stderr, "%s: Unknown option or cipher: %s\n", os_prog, unknown);
        return os_usage ();
    }
    if (mac_name) {
        mac_d = od_find (mac_name);
        if (!mac_d || ok_digest_oid (mac_d) < 0) {
            fprintf (stderr, "%s: Unknown option or message digest: %s\n", os_prog, mac_name);
            return os_usage ();
        }
    }
    /* OpenSSL reports this while building the file, after every option, and only on -export. */
    if (export && (key_bad || cert_bad)) {
        fprintf (stderr, "Error creating PKCS12 structure for %s\n", out_name ? out_name : "<NULL>");
        return 1;
    }
    if (passin_s && !(passin = os_password (passin_s)))
        return 1;
    if (passout_s && !(passout = os_password (passout_s)))
        return 1;
    if (password_s && !(password = os_password (password_s)))
        return 1;
    if (export) {
        if (info)
            fputs ("Warning: -info option ignored with -export\n", stderr);
        if (!macver)
            fputs ("Warning: -nomacver option ignored with -export\n", stderr);
        if (clcerts)
            fputs ("Warning: -clcerts option ignored with -export\n", stderr);
        if (cacerts)
            fputs ("Warning: -cacerts option ignored with -export\n", stderr);
        if (nodes || cipher_set || cipher_bad)
            fprintf (stderr, "Warning: output encryption option -%s ignored with -export\n", enc_name ? enc_name : "cipher");
        if (nomac)
            cert_kind = OP_PBE_NONE;
        if (password)
            op_wipe (passout), passout = password, password = NULL;
        if (!nokeys && op_missing_key (key_name ? key_name : in_name, key_name != NULL)) {
            op_wipe (passin);
            op_wipe (passout);
            return 1;
        }
        /* -nodes with -nomac and no password is the empty password, still in BMP form. */
        const char *export_pass = passout;
        if (nodes && nomac && !passout)
            export_pass = "";
        int status = op_export (in_name, key_name, certfile, out_name, passin, export_pass, 0, friendly, canames,
                                n_canames, cert_kind, key_kind, &cert_cipher, &key_cipher, mac_d, iter, nomac, nokeys,
                                nocerts);
        op_wipe (passin);
        if (passout != password)
            op_wipe (passout);
        op_wipe (password);
        return status;
    }
    if (key_name)
        fputs ("Warning: -inkey option ignored without -export\n", stderr);
    if (certfile)
        fputs ("Warning: -certfile option ignored without -export\n", stderr);
    if (friendly)
        fputs ("Warning: -name option ignored without -export\n", stderr);
    if (n_canames)
        fputs ("Warning: -caname option ignored without -export\n", stderr);
    if (keypbe_set)
        fputs ("Warning: -keypbe option ignored without -export\n", stderr);
    if (mac_name)
        fputs ("Warning: -macalg option ignored without -export\n", stderr);
    if (nomac)
        fputs ("Warning: -nomac option ignored without -export\n", stderr);
    if (iter_set)
        fputs ("Warning: -iter and -noiter option ignored without -export\n", stderr);
    if (password)
        op_wipe (passin), passin = password, password = NULL;
    if (!nodes && !cipher_set && !cipher_bad)
        oc_find ("aes-256-cbc", &out_cipher);
    int status = op_import (in_name, out_name, passin, passout, 0, info, macver, nodes, nokeys, nocerts, clcerts,
                            cacerts, cipher_set ? &out_cipher : nodes ? NULL : &out_cipher, cipher_bad);
    op_wipe (passin);
    op_wipe (passout);
    op_wipe (password);
    return status;
}

#endif
