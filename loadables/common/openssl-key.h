/* SPDX-License-Identifier: MIT */
/* Keys of the openssl builtin: RSA, the NIST curves P-256, P-384 and P-521,
   Ed25519 and X25519; reading and writing them as DER and PEM (PKCS #1,
   PKCS #8, SEC 1, RFC 5280, RFC 8410), and what is done with them. The large
   numbers and curves come from the bundled mbed TLS, Ed25519 and X25519 from
   Monocypher; the rest is written from the standards.

   It is included by openssl.c after its functions for input, output,
   passwords and base64. */
#ifndef OPENSSL_KEY_H
#define OPENSSL_KEY_H

#include "_mbedtls_ecp.h"
#include "_mbedtls_ecdsa.h"
#include "_monocypher_monocypher-ed25519.h"

/* ---- bytes that grow ---- */

struct ok_buf { uint8_t *p; size_t n, room; };

static void
ok_free (struct ok_buf *b)
{
    if (b->p)
        explicit_bzero (b->p, b->room);
    free (b->p);
    memset (b, 0, sizeof *b);
}

/* Room for N more bytes. Old copies are wiped, as keys pass through here. */
static uint8_t *
ok_room (struct ok_buf *b, size_t n)
{
    if (b->room - b->n < n) {
        size_t room = (b->n + n) * 2 + 64;
        uint8_t *p = xmalloc (room);
        if (b->n)
            memcpy (p, b->p, b->n);
        if (b->p)
            explicit_bzero (b->p, b->room);
        free (b->p);
        b->p = p;
        b->room = room;
    }
    return b->p + b->n;
}

static void
ok_put (struct ok_buf *b, const void *data, size_t n)
{
    uint8_t *to = ok_room (b, n);
    if (n)
        memcpy (to, data, n);
    b->n += n;
}

/* ---- DER ---- */

enum { OK_INTEGER = 0x02, OK_BITS = 0x03, OK_OCTETS = 0x04, OK_NULL = 0x05, OK_OID = 0x06, OK_SEQUENCE = 0x30 };

struct ok_der { const uint8_t *p; size_t n; };

/* Take the next element from IN. Returns its tag, or -1. ALL, when given, is
   the element with its header. */
static int
ok_next (struct ok_der *in, struct ok_der *body, struct ok_der *all)
{
    if (in->n < 2 || (in->p[0] & 0x1f) == 0x1f)
        return -1;
    int tag = in->p[0];
    size_t head = 2, n = in->p[1];
    if (n & 0x80) {
        size_t more = n & 0x7f;
        if (!more || more > 4 || in->n < 2 + more)
            return -1;
        n = 0;
        for (size_t i = 0; i < more; i++)
            n = n << 8 | in->p[2 + i];
        head += more;
    }
    if (n > in->n - head)
        return -1;
    if (all)
        *all = (struct ok_der) { in->p, head + n };
    *body = (struct ok_der) { in->p + head, n };
    in->p += head + n;
    in->n -= head + n;
    return tag;
}

/* Take an element that must have TAG. */
static int
ok_take (struct ok_der *in, int tag, struct ok_der *body)
{
    struct ok_der rest = *in;
    if (ok_next (&rest, body, NULL) != tag)
        return -1;
    *in = rest;
    return 0;
}

/* Put a header before what B has from START on. */
static void
ok_wrap (struct ok_buf *b, size_t start, int tag)
{
    size_t n = b->n - start;
    uint8_t head[6] = { tag };
    int more = 0;
    if (n > 127) {
        while (n >> (8 * more))
            more++;
        head[1] = 0x80 | more;
        for (int i = 0; i < more; i++)
            head[2 + i] = n >> (8 * (more - 1 - i));
    } else
        head[1] = n;
    ok_room (b, 2 + more);
    memmove (b->p + start + 2 + more, b->p + start, n);
    memcpy (b->p + start, head, 2 + more);
    b->n += 2 + more;
}

static void
ok_put_tlv (struct ok_buf *b, int tag, const void *data, size_t n)
{
    size_t start = b->n;
    ok_put (b, data, n);
    ok_wrap (b, start, tag);
}

static void
ok_put_small (struct ok_buf *b, unsigned long value)
{
    uint8_t bytes[9];
    int n = 0;
    do
        bytes[8 - n++] = value;
    while (value >>= 8);
    if (bytes[9 - n] & 0x80)
        bytes[8 - n++] = 0;
    ok_put_tlv (b, OK_INTEGER, bytes + 9 - n, n);
}

static void
ok_put_mpi (struct ok_buf *b, const mbedtls_mpi *x)
{
    size_t start = b->n, n = mbedtls_mpi_bitlen (x) / 8 + 1;
    uint8_t *to = ok_room (b, n);
    if (mbedtls_mpi_write_binary (x, to, n))
        memset (to, 0, n);
    b->n += n;
    ok_wrap (b, start, OK_INTEGER);
}

/* A number that is not negative. */
static int
ok_take_mpi (struct ok_der *in, mbedtls_mpi *x)
{
    struct ok_der body;
    if (ok_take (in, OK_INTEGER, &body) < 0 || !body.n || body.p[0] & 0x80)
        return -1;
    /* A limb of zeros at the top would upset the test for primes. */
    while (body.n > 1 && !*body.p)
        body.p++, body.n--;
    return mbedtls_mpi_read_binary (x, body.p, body.n) ? -1 : 0;
}

static int
ok_take_small (struct ok_der *in, long *value)
{
    struct ok_der body;
    if (ok_take (in, OK_INTEGER, &body) < 0 || !body.n || body.n > 4 || body.p[0] & 0x80)
        return -1;
    *value = 0;
    for (size_t i = 0; i < body.n; i++)
        *value = *value << 8 | body.p[i];
    return 0;
}

#define OK_IS(der, bytes) ((der).n == sizeof (bytes) - 1 && !memcmp ((der).p, bytes, sizeof (bytes) - 1))

/* ---- keys ---- */

#define OK_OID_RSA "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
#define OK_OID_EC "\x2a\x86\x48\xce\x3d\x02\x01"
#define OK_OID_PRIME_FIELD "\x2a\x86\x48\xce\x3d\x01\x01"
#define OK_OID_X25519 "\x2b\x65\x6e"
#define OK_OID_ED25519 "\x2b\x65\x70"

struct ok_curve {
    const char *name, *nist, *other;    /* OTHER is a name that gives a remark */
    mbedtls_ecp_group_id id;
    int bits, bytes, n_oid;
    const char *oid;
    uint8_t seed[20];                   /* from which B was made, FIPS 186 */
};

static const struct ok_curve ok_curves[] = {
    { "prime256v1", "P-256", "secp256r1", MBEDTLS_ECP_DP_SECP256R1, 256, 32, 8, "\x2a\x86\x48\xce\x3d\x03\x01\x07",
      { 0xc4, 0x9d, 0x36, 0x08, 0x86, 0xe7, 0x04, 0x93, 0x6a, 0x66, 0x78, 0xe1, 0x13, 0x9d, 0x26, 0xb7, 0x81, 0x9f, 0x7e, 0x90 } },
    { "secp384r1", "P-384", NULL, MBEDTLS_ECP_DP_SECP384R1, 384, 48, 5, "\x2b\x81\x04\x00\x22",
      { 0xa3, 0x35, 0x92, 0x6a, 0xa3, 0x19, 0xa2, 0x7a, 0x1d, 0x00, 0x89, 0x6a, 0x67, 0x73, 0xa4, 0x82, 0x7a, 0xcd, 0xac, 0x73 } },
    { "secp521r1", "P-521", NULL, MBEDTLS_ECP_DP_SECP521R1, 521, 66, 5, "\x2b\x81\x04\x00\x23",
      { 0xd0, 0x9e, 0x88, 0x00, 0x29, 0x1c, 0xb8, 0x53, 0x96, 0xcc, 0x67, 0x17, 0x39, 0x32, 0x84, 0xaa, 0xa0, 0xda, 0x64, 0xba } },
    { NULL, NULL, NULL, MBEDTLS_ECP_DP_NONE, 0, 0, 0, NULL, { 0 } }
};

enum ok_type { OK_NOTHING, OK_RSA, OK_EC, OK_ED25519, OK_X25519 };
enum ok_form { OK_UNCOMPRESSED, OK_COMPRESSED, OK_HYBRID };

/* RSA numbers: the modulus, the exponents, the primes, and the private
   exponent and inverse for each prime. */
enum { OK_N, OK_E, OK_D, OK_P, OK_Q, OK_DP, OK_DQ, OK_QI, OK_NUMBERS };

struct ok_key {
    enum ok_type type;
    int private;
    mbedtls_mpi rsa[OK_NUMBERS];
    const struct ok_curve *curve;
    mbedtls_ecp_group group;
    mbedtls_mpi secret;
    mbedtls_ecp_point point;
    enum ok_form form, base_form;       /* how POINT is written, and the generator */
    int explicit, no_seed;              /* the curve is written out as numbers */
    int no_public;                      /* the file had no public point */
    uint8_t seed[32], public[32];       /* of Ed25519 and X25519 */
};

static void
ok_key_init (struct ok_key *k)
{
    memset (k, 0, sizeof *k);
    for (int i = 0; i < OK_NUMBERS; i++)
        mbedtls_mpi_init (&k->rsa[i]);
    mbedtls_ecp_group_init (&k->group);
    mbedtls_mpi_init (&k->secret);
    mbedtls_ecp_point_init (&k->point);
}

static void
ok_key_free (struct ok_key *k)
{
    for (int i = 0; i < OK_NUMBERS; i++)
        mbedtls_mpi_free (&k->rsa[i]);
    mbedtls_ecp_group_free (&k->group);
    mbedtls_mpi_free (&k->secret);
    mbedtls_ecp_point_free (&k->point);
    explicit_bzero (k, sizeof *k);
}

static const char *
ok_type_name (const struct ok_key *k)
{
    return k->type == OK_RSA ? "RSA" : k->type == OK_EC ? "EC" : k->type == OK_ED25519 ? "ED25519" : "X25519";
}

static const struct ok_curve *
ok_curve_find (const char *name)
{
    for (const struct ok_curve *c = ok_curves; c->name; c++)
        if (!strcmp (c->name, name) || !strcmp (c->nist, name) || (c->other && !strcmp (c->other, name)))
            return c;
    return NULL;
}

static int
ok_set_curve (struct ok_key *k, const struct ok_curve *curve)
{
    k->type = OK_EC;
    k->curve = curve;
    return mbedtls_ecp_group_load (&k->group, curve->id) ? -1 : 0;
}

/* ---- the numbers of a key ---- */

/* Fill in the public half of a private key. */
static int
ok_derive_public (struct ok_key *k)
{
    if (k->type == OK_EC)
        return mbedtls_ecp_check_privkey (&k->group, &k->secret) ||
               mbedtls_ecp_mul (&k->group, &k->point, &k->secret, &k->group.G, os_random, NULL) ? -1 : 0;
    if (k->type == OK_X25519)
        crypto_x25519_public_key (k->public, k->seed);
    else if (k->type == OK_ED25519) {
        uint8_t secret[64], seed[32];
        memcpy (seed, k->seed, 32);     /* it is wiped by the call */
        crypto_ed25519_key_pair (secret, k->public, seed);
        explicit_bzero (secret, sizeof secret);
    }
    return 0;
}

/* The dots and plus signs while a prime is looked for. */
static int ok_show_work;

static int
ok_prime (mbedtls_mpi *x, size_t bits, const mbedtls_mpi *e)
{
    static const uint8_t small[] = { 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
                                     97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179,
                                     181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251 };
    uint8_t data[MBEDTLS_MPI_MAX_SIZE];
    size_t n = (bits + 7) / 8;
    int status = -1;
    mbedtls_mpi less, common;
    mbedtls_mpi_init (&less);
    mbedtls_mpi_init (&common);
    for (;;) {
        os_random (NULL, data, n);
        data[0] &= 0xff >> (n * 8 - bits);
        if (mbedtls_mpi_read_binary (x, data, n) || mbedtls_mpi_set_bit (x, bits - 1, 1) ||
            mbedtls_mpi_set_bit (x, bits - 2, 1) || mbedtls_mpi_set_bit (x, 0, 1))
            break;
        size_t i = 0;
        mbedtls_mpi_uint left = 1;
        for (; i < sizeof small && left; i++)
            if (mbedtls_mpi_mod_int (&left, x, small[i]))
                goto out;
        if (!left)
            continue;
        if (ok_show_work)
            fputc ('.', stderr);
        int not = mbedtls_mpi_is_prime_ext (x, 1, os_random, NULL);
        if (not == MBEDTLS_ERR_MPI_NOT_ACCEPTABLE)
            continue;
        if (not || mbedtls_mpi_sub_int (&less, x, 1) || mbedtls_mpi_gcd (&common, &less, e))
            break;
        if (mbedtls_mpi_cmp_int (&common, 1))
            continue;
        not = mbedtls_mpi_is_prime_ext (x, 63, os_random, NULL);
        if (not == MBEDTLS_ERR_MPI_NOT_ACCEPTABLE)
            continue;
        if (!not) {
            for (int k = 0; ok_show_work && k < 64; k++)
                fputc ('+', stderr);
            if (ok_show_work)
                fputc ('\n', stderr);
            status = 0;
        }
        break;
    }
out:
    explicit_bzero (data, sizeof data);
    mbedtls_mpi_free (&less);
    mbedtls_mpi_free (&common);
    return status;
}

/* What follows from the primes and exponents: DP, DQ and QI. */
static int
ok_rsa_parts (const mbedtls_mpi *rsa, mbedtls_mpi *dp, mbedtls_mpi *dq, mbedtls_mpi *qi)
{
    mbedtls_mpi less;
    mbedtls_mpi_init (&less);
    int bad = mbedtls_mpi_sub_int (&less, &rsa[OK_P], 1) || mbedtls_mpi_mod_mpi (dp, &rsa[OK_D], &less) ||
              mbedtls_mpi_sub_int (&less, &rsa[OK_Q], 1) || mbedtls_mpi_mod_mpi (dq, &rsa[OK_D], &less) ||
              mbedtls_mpi_inv_mod (qi, &rsa[OK_Q], &rsa[OK_P]);
    mbedtls_mpi_free (&less);
    return bad ? -1 : 0;
}

/* D is the inverse of E modulo the least common multiple of P-1 and Q-1. */
static int
ok_rsa_multiple (const mbedtls_mpi *rsa, mbedtls_mpi *multiple)
{
    mbedtls_mpi p, q, common;
    mbedtls_mpi_init (&p);
    mbedtls_mpi_init (&q);
    mbedtls_mpi_init (&common);
    int bad = mbedtls_mpi_sub_int (&p, &rsa[OK_P], 1) || mbedtls_mpi_sub_int (&q, &rsa[OK_Q], 1) ||
              mbedtls_mpi_gcd (&common, &p, &q) || mbedtls_mpi_div_mpi (&p, NULL, &p, &common) ||
              mbedtls_mpi_mul_mpi (multiple, &p, &q);
    mbedtls_mpi_free (&p);
    mbedtls_mpi_free (&q);
    mbedtls_mpi_free (&common);
    return bad ? -1 : 0;
}

static int
ok_make_rsa (struct ok_key *k, size_t bits, const mbedtls_mpi *e)
{
    mbedtls_mpi *rsa = k->rsa, multiple, apart;
    int status = -1;
    mbedtls_mpi_init (&multiple);
    mbedtls_mpi_init (&apart);
    k->type = OK_RSA;
    k->private = 1;
    if (mbedtls_mpi_copy (&rsa[OK_E], e))
        goto out;
    do {
        if (ok_prime (&rsa[OK_P], (bits + 1) / 2, e))
            goto out;
        do                              /* primes that are close are easy to find */
            if (ok_prime (&rsa[OK_Q], bits / 2, e) || mbedtls_mpi_sub_mpi (&apart, &rsa[OK_P], &rsa[OK_Q]))
                goto out;
        while (mbedtls_mpi_bitlen (&apart) + 100 < bits / 2);
        if (mbedtls_mpi_cmp_mpi (&rsa[OK_P], &rsa[OK_Q]) < 0)
            mbedtls_mpi_swap (&rsa[OK_P], &rsa[OK_Q]);
        if (mbedtls_mpi_mul_mpi (&rsa[OK_N], &rsa[OK_P], &rsa[OK_Q]) || ok_rsa_multiple (rsa, &multiple) ||
            mbedtls_mpi_inv_mod (&rsa[OK_D], e, &multiple))
            goto out;
    } while (mbedtls_mpi_bitlen (&rsa[OK_N]) != bits || mbedtls_mpi_bitlen (&rsa[OK_D]) <= bits / 2);
    status = ok_rsa_parts (rsa, &rsa[OK_DP], &rsa[OK_DQ], &rsa[OK_QI]);
out:
    mbedtls_mpi_free (&multiple);
    mbedtls_mpi_free (&apart);
    return status;
}

/* A new key of the type, and for EC the curve, that K has. */
static int
ok_make (struct ok_key *k)
{
    k->private = 1;
    if (k->type == OK_EC)
        return mbedtls_ecp_gen_privkey (&k->group, &k->secret, os_random, NULL) ? -1 : ok_derive_public (k);
    os_random (NULL, k->seed, 32);
    return ok_derive_public (k);
}

/* Whether the public half is sound. */
static int
ok_check_public (struct ok_key *k)
{
    if (k->type == OK_EC)
        return !mbedtls_ecp_check_pubkey (&k->group, &k->point);
    if (k->type != OK_RSA)
        return 1;
    return mbedtls_mpi_get_bit (&k->rsa[OK_N], 0) && mbedtls_mpi_get_bit (&k->rsa[OK_E], 0) &&
           mbedtls_mpi_cmp_int (&k->rsa[OK_E], 1) > 0 && mbedtls_mpi_cmp_mpi (&k->rsa[OK_E], &k->rsa[OK_N]) < 0 &&
           mbedtls_mpi_is_prime_ext (&k->rsa[OK_N], 5, os_random, NULL) == MBEDTLS_ERR_MPI_NOT_ACCEPTABLE;
}

/* Whether the whole key is. */
static int
ok_check (struct ok_key *k)
{
    if (!k->private)
        return ok_check_public (k);
    int good = 0;
    if (k->type != OK_RSA) {
        struct ok_key again;
        ok_key_init (&again);
        again.type = k->type;
        memcpy (again.seed, k->seed, 32);
        if (k->type != OK_EC)
            good = !ok_derive_public (&again) && !memcmp (again.public, k->public, 32);
        else if (!ok_set_curve (&again, k->curve) && !mbedtls_mpi_copy (&again.secret, &k->secret))
            good = ok_check_public (k) && !ok_derive_public (&again) && !mbedtls_ecp_point_cmp (&again.point, &k->point);
        ok_key_free (&again);
        return good;
    }
    const mbedtls_mpi *rsa = k->rsa;
    mbedtls_mpi x, y, z, multiple;
    mbedtls_mpi_init (&x);
    mbedtls_mpi_init (&y);
    mbedtls_mpi_init (&z);
    mbedtls_mpi_init (&multiple);
    good = mbedtls_mpi_cmp_int (&rsa[OK_E], 1) > 0 && mbedtls_mpi_get_bit (&rsa[OK_E], 0) &&
           !mbedtls_mpi_is_prime_ext (&rsa[OK_P], 40, os_random, NULL) &&
           !mbedtls_mpi_is_prime_ext (&rsa[OK_Q], 40, os_random, NULL) &&
           !mbedtls_mpi_mul_mpi (&x, &rsa[OK_P], &rsa[OK_Q]) && !mbedtls_mpi_cmp_mpi (&x, &rsa[OK_N]) &&
           !ok_rsa_multiple (rsa, &multiple) && !mbedtls_mpi_mul_mpi (&x, &rsa[OK_D], &rsa[OK_E]) &&
           !mbedtls_mpi_mod_mpi (&x, &x, &multiple) && !mbedtls_mpi_cmp_int (&x, 1) &&
           !ok_rsa_parts (rsa, &x, &y, &z) && !mbedtls_mpi_cmp_mpi (&x, &rsa[OK_DP]) &&
           !mbedtls_mpi_cmp_mpi (&y, &rsa[OK_DQ]) && !mbedtls_mpi_cmp_mpi (&z, &rsa[OK_QI]);
    mbedtls_mpi_free (&x);
    mbedtls_mpi_free (&y);
    mbedtls_mpi_free (&z);
    mbedtls_mpi_free (&multiple);
    return good;
}

/* ---- keys as DER ---- */

/* A point of an EC key in the form it is to be written in. */
static void
ok_put_point (struct ok_buf *b, const struct ok_key *k, const mbedtls_ecp_point *point, enum ok_form form)
{
    uint8_t out[1 + 2 * 66];
    size_t n = 0;
    if (mbedtls_ecp_point_write_binary (&k->group, point, MBEDTLS_ECP_PF_UNCOMPRESSED, &n, out, sizeof out))
        return;
    if (form != OK_UNCOMPRESSED && n > 1)
        out[0] = (form == OK_COMPRESSED ? 2 : 6) | (out[n - 1] & 1);
    ok_put (b, out, form == OK_COMPRESSED ? 1 + (n - 1) / 2 : n);
}

static int
ok_read_point (struct ok_key *k, struct ok_der in)
{
    uint8_t plain[1 + 2 * 66];
    size_t size = k->curve->bytes;
    if (!in.n)
        return -1;
    int first = in.p[0];
    k->form = first == 4 ? OK_UNCOMPRESSED : first < 4 ? OK_COMPRESSED : OK_HYBRID;
    if (first == 6 || first == 7) {
        if (in.n != 1 + 2 * size || (in.p[in.n - 1] & 1) != (first & 1))
            return -1;
        memcpy (plain, in.p, in.n);
        plain[0] = 4;
        in.p = plain;
    } else if (first != 4 && ((first != 2 && first != 3) || in.n != 1 + size))
        return -1;
    return mbedtls_ecp_point_read_binary (&k->group, &k->point, in.p, in.n) ||
           mbedtls_ecp_check_pubkey (&k->group, &k->point) ? -1 : 0;
}

/* The coefficient A of the curve, which is P-3 for all of them. */
static int
ok_curve_a (const struct ok_key *k, mbedtls_mpi *a)
{
    return mbedtls_mpi_sub_int (a, &k->group.P, 3) ? -1 : 0;
}

static void
ok_put_field (struct ok_buf *b, const mbedtls_mpi *x, size_t n)
{
    size_t start = b->n;
    uint8_t *to = ok_room (b, n);
    if (mbedtls_mpi_write_binary (x, to, n))
        memset (to, 0, n);
    b->n += n;
    ok_wrap (b, start, OK_OCTETS);
}

/* ECParameters: the name of the curve, or all its numbers. */
static void
ok_put_parameters (struct ok_buf *b, const struct ok_key *k)
{
    if (!k->explicit) {
        ok_put_tlv (b, OK_OID, k->curve->oid, k->curve->n_oid);
        return;
    }
    size_t start = b->n, inner;
    mbedtls_mpi a;
    mbedtls_mpi_init (&a);
    ok_curve_a (k, &a);
    ok_put_small (b, 1);
    inner = b->n;
    ok_put_tlv (b, OK_OID, OK_OID_PRIME_FIELD, sizeof OK_OID_PRIME_FIELD - 1);
    ok_put_mpi (b, &k->group.P);
    ok_wrap (b, inner, OK_SEQUENCE);
    inner = b->n;
    ok_put_field (b, &a, k->curve->bytes);
    ok_put_field (b, &k->group.B, k->curve->bytes);
    if (!k->no_seed) {
        uint8_t bits[21] = { 0 };
        memcpy (bits + 1, k->curve->seed, 20);
        ok_put_tlv (b, OK_BITS, bits, 21);
    }
    ok_wrap (b, inner, OK_SEQUENCE);
    inner = b->n;
    ok_put_point (b, k, &k->group.G, k->base_form);
    ok_wrap (b, inner, OK_OCTETS);
    ok_put_mpi (b, &k->group.N);
    ok_put_small (b, 1);
    ok_wrap (b, start, OK_SEQUENCE);
    mbedtls_mpi_free (&a);
}

/* Take ECParameters. Numbers are taken when they are those of a known curve. */
static int
ok_take_parameters (struct ok_der *in, struct ok_key *k)
{
    struct ok_der body, field, curve, x;
    if (!ok_take (in, OK_OID, &body)) {
        for (const struct ok_curve *c = ok_curves; c->name; c++)
            if (body.n == (size_t) c->n_oid && !memcmp (body.p, c->oid, body.n))
                return ok_set_curve (k, c);
        return -1;
    }
    long version;
    mbedtls_mpi number, a;
    if (ok_take (in, OK_SEQUENCE, &body) < 0 || ok_take_small (&body, &version) < 0 || version < 1 || version > 3 ||
        ok_take (&body, OK_SEQUENCE, &field) < 0 || ok_take (&field, OK_OID, &x) < 0 || !OK_IS (x, OK_OID_PRIME_FIELD))
        return -1;
    int status = -1;
    mbedtls_mpi_init (&number);
    mbedtls_mpi_init (&a);
    if (ok_take_mpi (&field, &number) < 0)
        goto out;
    for (const struct ok_curve *c = ok_curves; c->name; c++)
        if (mbedtls_mpi_bitlen (&number) == (size_t) c->bits) {
            if (ok_set_curve (k, c) < 0 || mbedtls_mpi_cmp_mpi (&number, &k->group.P) || ok_curve_a (k, &a) < 0 ||
                ok_take (&body, OK_SEQUENCE, &curve) < 0 || ok_take (&curve, OK_OCTETS, &x) < 0 ||
                mbedtls_mpi_read_binary (&number, x.p, x.n) || mbedtls_mpi_cmp_mpi (&number, &a) ||
                ok_take (&curve, OK_OCTETS, &x) < 0 || mbedtls_mpi_read_binary (&number, x.p, x.n) ||
                mbedtls_mpi_cmp_mpi (&number, &k->group.B))
                goto out;
            k->no_seed = !curve.n;
            if (ok_take (&body, OK_OCTETS, &x) < 0 || ok_read_point (k, x) < 0 ||
                mbedtls_ecp_point_cmp (&k->point, &k->group.G) || ok_take_mpi (&body, &number) < 0 ||
                mbedtls_mpi_cmp_mpi (&number, &k->group.N))
                goto out;
            k->explicit = 1;
            k->base_form = OK_UNCOMPRESSED;     /* whatever the file had */
            status = 0;
            break;
        }
out:
    mbedtls_mpi_free (&number);
    mbedtls_mpi_free (&a);
    return status;
}

/* The AlgorithmIdentifier of the key. */
static void
ok_put_algorithm (struct ok_buf *b, const struct ok_key *k)
{
    size_t start = b->n;
    if (k->type == OK_RSA) {
        ok_put_tlv (b, OK_OID, OK_OID_RSA, sizeof OK_OID_RSA - 1);
        ok_put_tlv (b, OK_NULL, NULL, 0);
    } else if (k->type == OK_EC) {
        ok_put_tlv (b, OK_OID, OK_OID_EC, sizeof OK_OID_EC - 1);
        ok_put_parameters (b, k);
    } else
        ok_put_tlv (b, OK_OID, k->type == OK_X25519 ? OK_OID_X25519 : OK_OID_ED25519, 3);
    ok_wrap (b, start, OK_SEQUENCE);
}

static int
ok_take_algorithm (struct ok_der *in, struct ok_key *k)
{
    struct ok_der body, oid;
    if (ok_take (in, OK_SEQUENCE, &body) < 0 || ok_take (&body, OK_OID, &oid) < 0)
        return -1;
    if (OK_IS (oid, OK_OID_RSA))
        k->type = OK_RSA;
    else if (OK_IS (oid, OK_OID_EC))
        return ok_take_parameters (&body, k);
    else if (OK_IS (oid, OK_OID_ED25519))
        k->type = OK_ED25519;
    else if (OK_IS (oid, OK_OID_X25519))
        k->type = OK_X25519;
    else
        return -1;
    return 0;
}

/* RSAPrivateKey of PKCS #1, or ECPrivateKey of SEC 1. */
static void
ok_put_old_private (struct ok_buf *b, const struct ok_key *k, int parameters)
{
    size_t start = b->n;
    if (k->type == OK_RSA) {
        ok_put_small (b, 0);
        for (int i = 0; i < OK_NUMBERS; i++)
            ok_put_mpi (b, &k->rsa[i]);
    } else {
        ok_put_small (b, 1);
        ok_put_field (b, &k->secret, k->curve->bytes);
        size_t inner = b->n;
        if (parameters) {
            ok_put_parameters (b, k);
            ok_wrap (b, inner, 0xa0);
        }
        if (!k->no_public) {
            inner = b->n;
            ok_put (b, "", 1);
            ok_put_point (b, k, &k->point, k->form);
            ok_wrap (b, inner, OK_BITS);
            ok_wrap (b, inner, 0xa1);
        }
    }
    ok_wrap (b, start, OK_SEQUENCE);
}

static int
ok_take_rsa (struct ok_der body, struct ok_key *k, int private)
{
    long version;
    if (private && (ok_take_small (&body, &version) < 0 || version != 0))
        return -1;
    k->type = OK_RSA;
    k->private = private;
    for (int i = 0; i < (private ? OK_NUMBERS : OK_D); i++)
        if (ok_take_mpi (&body, &k->rsa[i]) < 0)
            return -1;
    if (mbedtls_mpi_bitlen (&k->rsa[OK_N]) > MBEDTLS_MPI_MAX_BITS || !mbedtls_mpi_cmp_int (&k->rsa[OK_N], 0))
        return -1;
    return body.n ? -1 : 0;
}

/* ECPrivateKey; its curve may be known from outside. */
static int
ok_take_ec (struct ok_der body, struct ok_key *k)
{
    long version;
    struct ok_der secret, part, bits;
    if (ok_take_small (&body, &version) < 0 || version != 1 || ok_take (&body, OK_OCTETS, &secret) < 0)
        return -1;
    if (!ok_take (&body, 0xa0, &part) && ok_take_parameters (&part, k) < 0)
        return -1;
    if (!k->curve || mbedtls_mpi_read_binary (&k->secret, secret.p, secret.n) || ok_derive_public (k) < 0)
        return -1;
    k->private = 1;
    k->no_public = 1;
    if (!ok_take (&body, 0xa1, &part)) {
        if (ok_take (&part, OK_BITS, &bits) < 0 || bits.n < 2 || bits.p[0])
            return -1;
        bits.p++, bits.n--;
        if (ok_read_point (k, bits) < 0)
            return -1;
        k->no_public = 0;
    }
    return 0;
}

/* PrivateKeyInfo of PKCS #8. */
static void
ok_put_private (struct ok_buf *b, const struct ok_key *k)
{
    size_t start = b->n, inner;
    ok_put_small (b, 0);
    ok_put_algorithm (b, k);
    inner = b->n;
    if (k->type == OK_RSA || k->type == OK_EC)
        ok_put_old_private (b, k, 0);
    else
        ok_put_tlv (b, OK_OCTETS, k->seed, 32);
    ok_wrap (b, inner, OK_OCTETS);
    ok_wrap (b, start, OK_SEQUENCE);
}

/* SubjectPublicKeyInfo. */
static void
ok_put_public (struct ok_buf *b, const struct ok_key *k)
{
    size_t start = b->n, inner;
    ok_put_algorithm (b, k);
    inner = b->n;
    ok_put (b, "", 1);
    if (k->type == OK_RSA) {
        size_t numbers = b->n;
        ok_put_mpi (b, &k->rsa[OK_N]);
        ok_put_mpi (b, &k->rsa[OK_E]);
        ok_wrap (b, numbers, OK_SEQUENCE);
    } else if (k->type == OK_EC)
        ok_put_point (b, k, &k->point, k->form);
    else
        ok_put (b, k->public, 32);
    ok_wrap (b, inner, OK_BITS);
    ok_wrap (b, start, OK_SEQUENCE);
}

static int
ok_take_public (struct ok_der body, struct ok_key *k)
{
    struct ok_der bits, inner;
    if (ok_take_algorithm (&body, k) < 0 || ok_take (&body, OK_BITS, &bits) < 0 || bits.n < 2 || bits.p[0] || body.n)
        return -1;
    bits.p++, bits.n--;
    if (k->type == OK_RSA)
        return ok_take (&bits, OK_SEQUENCE, &inner) < 0 ? -1 : ok_take_rsa (inner, k, 0);
    if (k->type == OK_EC)
        return ok_read_point (k, bits);
    if (bits.n != 32)
        return -1;
    memcpy (k->public, bits.p, 32);
    return 0;
}

static int
ok_take_private (struct ok_der body, struct ok_key *k)
{
    long version;
    struct ok_der octets, inner;
    if (ok_take_small (&body, &version) < 0 || version > 1 || ok_take_algorithm (&body, k) < 0 ||
        ok_take (&body, OK_OCTETS, &octets) < 0)
        return -1;
    if (k->type == OK_RSA || k->type == OK_EC) {
        if (ok_take (&octets, OK_SEQUENCE, &inner) < 0)
            return -1;
        return k->type == OK_RSA ? ok_take_rsa (inner, k, 1) : ok_take_ec (inner, k);
    }
    if (ok_take (&octets, OK_OCTETS, &inner) < 0 || inner.n != 32)
        return -1;
    memcpy (k->seed, inner.p, 32);
    k->private = 1;
    return ok_derive_public (k);
}

/* ---- encryption with a password ---- */

#define OK_OID_PBES2 "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d"
#define OK_OID_PBKDF2 "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c"

static const struct { const char *cipher; int n; const char *oid; } ok_cipher_oids[] = {
    { "aes-128-cbc", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x02" }, { "aes-192-cbc", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x16" },
    { "aes-256-cbc", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x2a" }, { "des-ede3-cbc", 8, "\x2a\x86\x48\x86\xf7\x0d\x03\x07" },
    { "aes-128-ofb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x03" }, { "aes-192-ofb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x17" },
    { "aes-256-ofb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x2b" }, { "aes-128-cfb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x04" },
    { "aes-192-cfb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x18" }, { "aes-256-cfb", 9, "\x60\x86\x48\x01\x65\x03\x04\x01\x2c" }
};

static const struct { const char *digest; int last; } ok_prfs[] = {     /* 1.2.840.113549.2.LAST */
    { "sha1", 7 }, { "sha224", 8 }, { "sha256", 9 }, { "sha384", 10 }, { "sha512", 11 }, { "sha512-224", 12 },
    { "sha512-256", 13 }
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

/* EncryptedPrivateKeyInfo with PBES2 around what DER holds. */
static int
ok_encrypt (struct ok_buf *b, const struct oc_cipher *cipher, const char *password, const struct ok_buf *der)
{
    size_t which = 0;
    while (which < sizeof ok_cipher_oids / sizeof *ok_cipher_oids && strcasecmp (ok_cipher_oids[which].cipher, cipher->name))
        which++;
    if (which == sizeof ok_cipher_oids / sizeof *ok_cipher_oids || cipher->kind == OC_NONE)
        return -1;
    uint8_t salt[16], iv[16], key[32];
    os_random (NULL, salt, sizeof salt);
    os_random (NULL, iv, sizeof iv);
    od_pbkdf2 (od_find ("sha256"), password, strlen (password), salt, sizeof salt, 2048, key, cipher->key);
    size_t start = b->n, scheme, both, one, two;
    scheme = b->n;
    ok_put_tlv (b, OK_OID, OK_OID_PBES2, 9);
    both = b->n;
    one = b->n;
    ok_put_tlv (b, OK_OID, OK_OID_PBKDF2, 9);
    two = b->n;
    ok_put_tlv (b, OK_OCTETS, salt, sizeof salt);
    ok_put_small (b, 2048);
    ok_put (b, "\x30\x0c\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x09\x05\x00", 14);
    ok_wrap (b, two, OK_SEQUENCE);
    ok_wrap (b, one, OK_SEQUENCE);
    one = b->n;
    ok_put_tlv (b, OK_OID, ok_cipher_oids[which].oid, ok_cipher_oids[which].n);
    ok_put_tlv (b, OK_OCTETS, iv, cipher->iv);
    ok_wrap (b, one, OK_SEQUENCE);
    ok_wrap (b, both, OK_SEQUENCE);
    ok_wrap (b, scheme, OK_SEQUENCE);
    one = b->n;
    int status = ok_crypt (b, cipher, key, iv, 1, der->p, der->n);
    ok_wrap (b, one, OK_OCTETS);
    ok_wrap (b, start, OK_SEQUENCE);
    explicit_bzero (key, sizeof key);
    return status;
}

/* The key inside EncryptedPrivateKeyInfo, whose content is BODY. */
static int
ok_decrypt (struct ok_buf *out, struct ok_der body, const char *password)
{
    struct ok_der scheme, oid, both, kdf, inner, salt, iv, data;
    long rounds, length;
    const struct od_digest *digest = od_find ("sha1");
    struct oc_cipher cipher = { .kind = OC_NONE };
    if (ok_take (&body, OK_SEQUENCE, &scheme) < 0 || ok_take (&body, OK_OCTETS, &data) < 0 ||
        ok_take (&scheme, OK_OID, &oid) < 0 || !OK_IS (oid, OK_OID_PBES2) || ok_take (&scheme, OK_SEQUENCE, &both) < 0 ||
        ok_take (&both, OK_SEQUENCE, &kdf) < 0 || ok_take (&kdf, OK_OID, &oid) < 0 || !OK_IS (oid, OK_OID_PBKDF2) ||
        ok_take (&kdf, OK_SEQUENCE, &inner) < 0 || ok_take (&inner, OK_OCTETS, &salt) < 0 ||
        ok_take_small (&inner, &rounds) < 0 || rounds < 1)
        return -1;
    int with_length = !ok_take_small (&inner, &length);
    struct ok_der prf;
    if (!ok_take (&inner, OK_SEQUENCE, &prf)) {
        if (ok_take (&prf, OK_OID, &oid) < 0 || oid.n != 8 || memcmp (oid.p, "\x2a\x86\x48\x86\xf7\x0d\x02", 7))
            return -1;
        digest = NULL;
        for (size_t i = 0; i < sizeof ok_prfs / sizeof *ok_prfs; i++)
            if (ok_prfs[i].last == oid.p[7])
                digest = od_find (ok_prfs[i].digest);
        if (!digest)
            return -1;
    }
    if (ok_take (&both, OK_SEQUENCE, &inner) < 0 || ok_take (&inner, OK_OID, &oid) < 0 || ok_take (&inner, OK_OCTETS, &iv) < 0)
        return -1;
    for (size_t i = 0; i < sizeof ok_cipher_oids / sizeof *ok_cipher_oids; i++)
        if (oid.n == (size_t) ok_cipher_oids[i].n && !memcmp (oid.p, ok_cipher_oids[i].oid, oid.n))
            oc_find (ok_cipher_oids[i].cipher, &cipher);
    if (cipher.kind == OC_NONE || iv.n != (size_t) cipher.iv || (with_length && length != cipher.key))
        return -1;
    uint8_t key[32];
    od_pbkdf2 (digest, password, strlen (password), salt.p, salt.n, rounds, key, cipher.key);
    int status = ok_crypt (out, &cipher, key, iv.p, 0, data.p, data.n);
    explicit_bzero (key, sizeof key);
    return status;
}

/* ---- PEM ---- */

/* Write DER as a PEM block to os_out, with the lines of HEADERS in it. */
static void
ok_write_pem (const char *label, const char *headers, const struct ok_buf *der)
{
    struct os_encoder e = { .n = 0 };
    fprintf (os_out, "-----BEGIN %s-----\n%s", label, headers ? headers : "");
    os_encode (&e, der->p, der->n);
    os_encode_end (&e);
    fprintf (os_out, "-----END %s-----\n", label);
    explicit_bzero (&e, sizeof e);
}

struct ok_block { char label[64]; char dek[80]; struct ok_buf der; };

/* The next PEM block in the text at *AT, up to END. 1 when there is one, -1
   when it is damaged, 0 at the end. */
static int
ok_next_pem (const char **at, const char *end, struct ok_block *block)
{
    static const char begin[] = "-----BEGIN ", dashes[] = "-----";
    memset (block, 0, sizeof *block);
    for (const char *line = *at, *next; line < end; line = next) {
        const char *stop = memchr (line, '\n', end - line);
        next = stop ? stop + 1 : end;
        if (!stop)
            stop = end;
        while (stop > line && isspace ((unsigned char) stop[-1]))
            stop--;
        *at = next;
        size_t n = stop - line;
        if (n < sizeof begin - 1 + 6 || memcmp (line, begin, sizeof begin - 1) || memcmp (stop - 5, dashes, 5))
            continue;
        n -= sizeof begin - 1 + 5;
        if (n >= sizeof block->label)
            continue;
        memcpy (block->label, line + sizeof begin - 1, n);
        char last[96];
        int n_last = snprintf (last, sizeof last, "-----END %s-----", block->label);
        struct os_decoder d = { 0 };
        int headers = 0;
        for (line = next; line < end; line = next) {
            stop = memchr (line, '\n', end - line);
            next = stop ? stop + 1 : end;
            if (!stop)
                stop = end;
            while (stop > line && isspace ((unsigned char) stop[-1]))
                stop--;
            n = stop - line;
            *at = next;
            if (n == (size_t) n_last && !memcmp (line, last, n))
                return d.n || !block->der.n ? -1 : 1;
            if (memchr (line, ':', n)) {
                headers = 1;
                if (n > 10 && !memcmp (line, "DEK-Info: ", 10) && n - 10 < sizeof block->dek)
                    memcpy (block->dek, line + 10, n - 10);
                continue;
            }
            if (!n && headers)
                continue;
            ok_room (&block->der, n + 3);
            ssize_t made = d.over ? -1 : os_decode (&d, (const uint8_t *) line, n, block->der.p + block->der.n);
            if (made < 0 || d.over)
                return -1;
            block->der.n += made;
        }
        return -1;
    }
    return 0;
}

/* Take off the older encryption of PEM, which DEK-Info describes. */
static int
ok_decrypt_pem (struct ok_block *block, const char *password)
{
    struct oc_cipher cipher;
    size_t n_iv;
    char *comma = strchr (block->dek, ',');
    if (!comma)
        return -1;
    *comma = '\0';
    uint8_t *iv = os_hex (comma + 1, &n_iv), key[32];
    if (!iv || !oc_find (block->dek, &cipher) || cipher.kind == OC_NONE || n_iv != (size_t) cipher.iv || n_iv < 8) {
        free (iv);
        return -1;
    }
    struct ok_buf plain = { 0 };
    od_bytes_to_key (od_find ("md5"), password, strlen (password), iv, 8, key, cipher.key);
    int status = ok_crypt (&plain, &cipher, key, iv, 0, block->der.p, block->der.n);
    explicit_bzero (key, sizeof key);
    free (iv);
    ok_free (&block->der);
    block->der = plain;
    return status;
}

/* ---- keys from files ---- */

enum { OF_ANY, OF_PEM, OF_DER };

static int
ok_read_all (FILE *f, struct ok_buf *b)
{
    size_t got;
    do {
        ok_room (b, 65536);
        got = fread (b->p + b->n, 1, 65536, f);
        b->n += got;
    } while (got);
    return ferror (f) ? -1 : 0;
}

/* The password for NAME, asked for once when none was given. */
static const char *
ok_need_password (char **password, const char *name)
{
    if (!*password) {
        char what[PATH_MAX + 32];
        snprintf (what, sizeof what, "Enter pass phrase for %s", name);
        char prompt[sizeof what + 1];
        snprintf (prompt, sizeof prompt, "%s:", what);
        *password = os_ask_once (prompt);
    }
    return *password;
}

/* A key in DER of any of the known kinds. 0, or -1 when it is not one. */
static int
ok_from_der (struct ok_key *k, const uint8_t *data, size_t n, int public, char **password, const char *name)
{
    struct ok_der in = { data, n }, body, look, x;
    if (ok_take (&in, OK_SEQUENCE, &body) < 0)
        return -1;
    look = body;
    int first = ok_next (&look, &x, NULL), second = ok_next (&look, &x, NULL);
    if (first == OK_SEQUENCE && second == OK_OCTETS) {
        struct ok_buf plain = { 0 };
        const char *pass = ok_need_password (password, name);
        int status = pass && !ok_decrypt (&plain, body, pass) ? 0 : -1;
        struct ok_der inside = { plain.p, plain.n };
        if (!status)
            status = ok_take (&inside, OK_SEQUENCE, &body) < 0 ? -1 : ok_take_private (body, k);
        ok_free (&plain);
        return status;
    }
    if (first == OK_INTEGER && second == OK_SEQUENCE)
        return ok_take_private (body, k);
    if (first == OK_INTEGER && second == OK_OCTETS)
        return ok_take_ec (body, k);
    if (first == OK_INTEGER && second == OK_INTEGER && look.n)
        return ok_take_rsa (body, k, 1);
    if (public && first == OK_SEQUENCE && second == OK_BITS)
        return ok_take_public (body, k);
    if (public && first == OK_INTEGER && second == OK_INTEGER)
        return ok_take_rsa (body, k, 0);
    return -1;
}

/* Read the key in the file NAME, or standard input. A public key will do when
   PUBLIC is set. WHAT is how the command names the key in messages. */
static int
ok_load (struct ok_key *k, const char *name, int format, int public, const char *source, const char *what)
{
    int standard = !name || !strcmp (name, "-"), status = -1;
    const char *shown = standard ? "<stdin>" : name;
    if (!standard && !strncmp (name, "file:", 5))
        name += 5;
    FILE *f = standard ? stdin : fopen (name, "rb");
    char kind[80];
    if (strstr (what, "private key"))
        snprintf (kind, sizeof kind, "%s", what);
    else
        snprintf (kind, sizeof kind, "private key%s%s", *what ? " of " : "", what);
    ok_key_init (k);
    if (!f) {
        fprintf (stderr, "Could not open file or uri for loading %s from %s: %s\n", kind, shown, strerror (errno));
        return -1;
    }
    struct ok_buf all = { 0 };
    char *password = source ? savestring (source) : NULL;
    int bad = ok_read_all (f, &all);
    if (!standard)
        fclose (f);
    if (!bad && format != OF_DER) {
        const char *at = (char *) all.p, *end = at + all.n;
        struct ok_block block;
        int found;
        while (status < 0 && (found = ok_next_pem (&at, end, &block)) != 0) {
            size_t n = strlen (block.label);
            int private = n >= 11 && !strcmp (block.label + n - 11, "PRIVATE KEY");
            int wanted = found > 0 && (private || (public && n >= 10 && !strcmp (block.label + n - 10, "PUBLIC KEY")));
            if (wanted && *block.dek) {
                const char *pass = ok_need_password (&password, shown);
                if (!pass || ok_decrypt_pem (&block, pass) < 0)
                    wanted = 0;
            }
            if (wanted) {
                status = ok_from_der (k, block.der.p, block.der.n, public, &password, shown);
                if (status < 0) {
                    ok_key_free (k);
                    ok_key_init (k);
                }
            }
            ok_free (&block.der);
        }
    }
    if (!bad && status < 0 && format != OF_PEM && all.n && all.p[0] == OK_SEQUENCE)
        status = ok_from_der (k, all.p, all.n, public, &password, shown);
    ok_free (&all);
    if (password) {
        explicit_bzero (password, strlen (password));
        free (password);
    }
    if (status < 0) {
        fprintf (stderr, "Could not find %s from %s\n", kind, shown);
        ok_key_free (k);
    }
    return status;
}

/* ---- keys to files ---- */

/* A new file. Only the owner may read it when it is for a private key. */
static int
ok_open_out (const char *name, int private)
{
    if (!private || !name || !strcmp (name, "-"))
        return os_open_out (name);
    int fd = open (name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    os_out = fd < 0 ? NULL : fdopen (fd, "wb");
    if (os_out)
        return 0;
    int error = errno;
    fprintf (stderr, "%s: Can't open \"%s\" for writing, %s\n", os_prog, name, strerror (error));
    errno = error;
    return -1;
}

enum ok_how { OW_PRIVATE, OW_OLD, OW_PUBLIC, OW_RSA_PUBLIC };

/* Write the key to os_out. A CIPHER encrypts a private key with PASSWORD,
   which is asked for when it is NULL. -1 when the key has no such form, -2
   when there is no password. */
static int
ok_write (const struct ok_key *k, enum ok_how how, int der, const struct oc_cipher *cipher, const char *password)
{
    struct ok_buf plain = { 0 }, made = { 0 };
    char label[40], headers[128] = "", *asked = NULL;
    int status = 0;
    switch (how) {
    case OW_PRIVATE: ok_put_private (&plain, k); strcpy (label, "PRIVATE KEY"); break;
    case OW_OLD:
        if (k->type != OK_RSA && k->type != OK_EC)
            return -1;
        ok_put_old_private (&plain, k, 1);
        snprintf (label, sizeof label, "%s PRIVATE KEY", ok_type_name (k));
        break;
    case OW_PUBLIC: ok_put_public (&plain, k); strcpy (label, "PUBLIC KEY"); break;
    default: {
        size_t start = plain.n;
        ok_put_mpi (&plain, &k->rsa[OK_N]);
        ok_put_mpi (&plain, &k->rsa[OK_E]);
        ok_wrap (&plain, start, OK_SEQUENCE);
        strcpy (label, "RSA PUBLIC KEY");
    }
    }
    if (cipher && (how == OW_PRIVATE || (how == OW_OLD && !der))) {
        if (!password)
            password = asked = os_ask ("Enter PEM pass phrase", 1);
        if (!password)
            status = -2;
        else if (how == OW_PRIVATE) {
            status = ok_encrypt (&made, cipher, password, &plain);
            strcpy (label, "ENCRYPTED PRIVATE KEY");
        } else if (cipher->kind == OC_NONE || cipher->iv < 8)
            status = -1;
        else {
            uint8_t iv[16], key[32];
            os_random (NULL, iv, sizeof iv);
            od_bytes_to_key (od_find ("md5"), password, strlen (password), iv, 8, key, cipher->key);
            status = ok_crypt (&made, cipher, key, iv, 1, plain.p, plain.n);
            explicit_bzero (key, sizeof key);
            int n = snprintf (headers, sizeof headers, "Proc-Type: 4,ENCRYPTED\nDEK-Info: %s,", cipher->name);
            for (int i = 0; i < cipher->iv; i++)
                n += snprintf (headers + n, sizeof headers - n, "%02X", iv[i]);
            snprintf (headers + n, sizeof headers - n, "\n\n");
        }
        if (asked) {
            explicit_bzero (asked, strlen (asked));
            free (asked);
        }
        ok_free (&plain);
        plain = made;
    }
    if (!status && der)
        fwrite (plain.p, 1, plain.n, os_out);
    else if (!status)
        ok_write_pem (label, headers, &plain);
    ok_free (&plain);
    return status;
}

/* ---- keys as text ---- */

static void
ok_show_bytes (const char *name, const uint8_t *data, size_t n, int indent)
{
    fprintf (os_out, "%*s%s\n", indent, "", name);
    for (size_t i = 0; i < n; i++)
        fprintf (os_out, "%*s%02x%s", i % 15 ? 0 : indent + 4, "", data[i], i + 1 == n ? "\n" : i % 15 == 14 ? ":\n" : ":");
}

static void
ok_show_number (const char *name, const mbedtls_mpi *x, int indent)
{
    if (mbedtls_mpi_bitlen (x) <= 64) {
        uint64_t value = 0;
        uint8_t bytes[8];
        mbedtls_mpi_write_binary (x, bytes, 8);
        for (int i = 0; i < 8; i++)
            value = value << 8 | bytes[i];
        fprintf (os_out, "%*s%s %llu (0x%llx)\n", indent, "", name, (unsigned long long) value, (unsigned long long) value);
        return;
    }
    struct ok_buf b = { 0 };
    size_t bits = mbedtls_mpi_bitlen (x), n = bits / 8 + 1;
    mbedtls_mpi_write_binary (x, ok_room (&b, n), n);
    ok_show_bytes (name, b.p, n, indent);       /* a zero comes first when the top bit is set */
    b.n = n;
    ok_free (&b);
}

/* What there is to say about the curve. */
static void
ok_show_curve (const struct ok_key *k, int indent)
{
    if (!k->explicit) {
        fprintf (os_out, "%*sASN1 OID: %s\n%*sNIST CURVE: %s\n", indent, "", k->curve->name, indent, "", k->curve->nist);
        return;
    }
    mbedtls_mpi a;
    mbedtls_mpi_init (&a);
    ok_curve_a (k, &a);
    fprintf (os_out, "%*sField Type: prime-field\n", indent, "");
    ok_show_number ("Prime:", &k->group.P, indent);
    ok_show_number ("A:   ", &a, indent);
    ok_show_number ("B:   ", &k->group.B, indent);
    struct ok_buf point = { 0 };
    ok_put_point (&point, k, &k->group.G, k->base_form);
    ok_show_bytes (k->base_form == OK_COMPRESSED ? "Generator (compressed):" : k->base_form == OK_HYBRID ? "Generator (hybrid):"
                   : "Generator (uncompressed):", point.p, point.n, indent);
    ok_free (&point);
    ok_show_number ("Order: ", &k->group.N, indent);
    fprintf (os_out, "%*sCofactor:  1 (0x1)\n", indent, "");
    if (!k->no_seed)
        ok_show_bytes ("Seed:", k->curve->seed, 20, indent);
    mbedtls_mpi_free (&a);
}

static void
ok_show (const struct ok_key *k, int private, int indent)
{
    private = private && k->private;
    if (k->type == OK_RSA) {
        static const char *const names[] = { "modulus:", "publicExponent:", "privateExponent:", "prime1:", "prime2:",
                                             "exponent1:", "exponent2:", "coefficient:" };
        fprintf (os_out, "%*s%s-Key: (%zu bit%s)\n", indent, "", private ? "Private" : "Public",
                 mbedtls_mpi_bitlen (&k->rsa[OK_N]), private ? ", 2 primes" : "");
        for (int i = 0; private && i < OK_NUMBERS; i++)
            ok_show_number (names[i], &k->rsa[i], indent);
        if (!private) {
            ok_show_number ("Modulus:", &k->rsa[OK_N], indent);
            ok_show_number ("Exponent:", &k->rsa[OK_E], indent);
        }
        return;
    }
    if (k->type == OK_EC) {
        uint8_t secret[66];
        fprintf (os_out, "%*s%s-Key: (%d bit)\n", indent, "", private ? "Private" : "Public", k->curve->bits);
        if (private && !mbedtls_mpi_write_binary (&k->secret, secret, k->curve->bytes))
            ok_show_bytes ("priv:", secret, k->curve->bytes, indent);
        explicit_bzero (secret, sizeof secret);
        struct ok_buf point = { 0 };
        ok_put_point (&point, k, &k->point, k->form);
        ok_show_bytes ("pub:", point.p, point.n, indent);
        ok_free (&point);
        ok_show_curve (k, indent);
        return;
    }
    fprintf (os_out, "%*s%s %s-Key:\n", indent, "", ok_type_name (k), private ? "Private" : "Public");
    if (private)
        ok_show_bytes ("priv:", k->seed, 32, indent);
    ok_show_bytes ("pub:", k->public, 32, indent);
}

/* ---- signatures and encryption ---- */

/* The digests that signatures name, with their object identifiers. */
static const struct { const char *digest; int n; const char *oid; } ok_digest_oids[] = {
    { "md5", 8, "\x2a\x86\x48\x86\xf7\x0d\x02\x05" }, { "sha1", 5, "\x2b\x0e\x03\x02\x1a" },
    { "sha224", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x04" }, { "sha256", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x01" },
    { "sha384", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x02" }, { "sha512", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x03" },
    { "sha512-224", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x05" }, { "sha512-256", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x06" },
    { "sha3-224", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x07" }, { "sha3-256", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x08" },
    { "sha3-384", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x09" }, { "sha3-512", 9, "\x60\x86\x48\x01\x65\x03\x04\x02\x0a" },
    { "ripemd160", 5, "\x2b\x24\x03\x02\x01" }, { "sm3", 8, "\x2a\x81\x1c\xcf\x55\x01\x83\x78" }
};

/* The place of D in that table; -2 for MD5-SHA1, which is signed without a
   name, and -1 for one that RSA does not take. */
static int
ok_digest_oid (const struct od_digest *d)
{
    if (d->kind == OD_MD5SHA1)
        return -2;
    for (size_t i = 0; i < sizeof ok_digest_oids / sizeof *ok_digest_oids; i++) {
        const struct od_digest *other = od_find (ok_digest_oids[i].digest);
        if (other->kind == d->kind && other->size == d->size && other->block == d->block && !strcmp (other->shown, d->shown))
            return i;
    }
    return -1;
}

static void
ok_digest (const struct od_digest *d, const void *data, size_t n, uint8_t *out)
{
    struct od_ctx c;
    od_init (&c, d);
    od_update (&c, data, n);
    od_final (&c, out, 0);
}

static size_t
ok_rsa_size (const struct ok_key *k)
{
    return (mbedtls_mpi_bitlen (&k->rsa[OK_N]) + 7) / 8;
}

/* The operation with the public exponent, on as many bytes as the modulus. */
static int
ok_rsa_public (const struct ok_key *k, const uint8_t *in, uint8_t *out)
{
    size_t size = ok_rsa_size (k);
    mbedtls_mpi x;
    mbedtls_mpi_init (&x);
    int bad = mbedtls_mpi_read_binary (&x, in, size) || mbedtls_mpi_cmp_mpi (&x, &k->rsa[OK_N]) >= 0 ||
              mbedtls_mpi_exp_mod (&x, &x, &k->rsa[OK_E], &k->rsa[OK_N], NULL) || mbedtls_mpi_write_binary (&x, out, size);
    mbedtls_mpi_free (&x);
    return bad ? -1 : 0;
}

/* The operation with the private key, by the Chinese remainder theorem. The
   input is blinded, and the result checked, so that neither time nor a fault
   tells of the primes. */
static int
ok_rsa_private (const struct ok_key *k, const uint8_t *in, uint8_t *out)
{
    size_t size = ok_rsa_size (k);
    const mbedtls_mpi *rsa = k->rsa;
    mbedtls_mpi v[7], *x = &v[0], *blind = &v[1], *back = &v[2], *one = &v[3], *two = &v[4], *y = &v[5], *test = &v[6];
    for (int i = 0; i < 7; i++)
        mbedtls_mpi_init (&v[i]);
    int bad = mbedtls_mpi_read_binary (x, in, size) || mbedtls_mpi_cmp_mpi (x, &rsa[OK_N]) >= 0;
    do
        bad = bad || mbedtls_mpi_fill_random (blind, size, os_random, NULL) || mbedtls_mpi_mod_mpi (blind, blind, &rsa[OK_N]) ||
              mbedtls_mpi_gcd (test, blind, &rsa[OK_N]);
    while (!bad && mbedtls_mpi_cmp_int (test, 1));
    bad = bad || mbedtls_mpi_inv_mod (back, blind, &rsa[OK_N]) ||
          mbedtls_mpi_exp_mod (blind, blind, &rsa[OK_E], &rsa[OK_N], NULL) || mbedtls_mpi_mul_mpi (y, x, blind) ||
          mbedtls_mpi_mod_mpi (y, y, &rsa[OK_N]) || mbedtls_mpi_exp_mod (one, y, &rsa[OK_DP], &rsa[OK_P], NULL) ||
          mbedtls_mpi_exp_mod (two, y, &rsa[OK_DQ], &rsa[OK_Q], NULL) || mbedtls_mpi_sub_mpi (one, one, two) ||
          mbedtls_mpi_mul_mpi (one, one, &rsa[OK_QI]) || mbedtls_mpi_mod_mpi (one, one, &rsa[OK_P]) ||
          mbedtls_mpi_mul_mpi (y, one, &rsa[OK_Q]) || mbedtls_mpi_add_mpi (y, y, two) || mbedtls_mpi_mul_mpi (y, y, back) ||
          mbedtls_mpi_mod_mpi (y, y, &rsa[OK_N]) || mbedtls_mpi_exp_mod (test, y, &rsa[OK_E], &rsa[OK_N], NULL) ||
          mbedtls_mpi_cmp_mpi (test, x) || mbedtls_mpi_write_binary (y, out, size);
    for (int i = 0; i < 7; i++)
        mbedtls_mpi_free (&v[i]);
    return bad ? -1 : 0;
}

/* The mask of PKCS #1, over N bytes at OUT. */
static void
ok_mask (const struct od_digest *d, const uint8_t *seed, size_t n_seed, uint8_t *out, size_t n)
{
    uint8_t sum[64], number[4];
    for (uint32_t i = 0; n; i++) {
        struct od_ctx c;
        od_put_be32 (number, i);
        od_init (&c, d);
        od_update (&c, seed, n_seed);
        od_update (&c, number, 4);
        od_final (&c, sum, 0);
        for (int k = 0; k < d->size && n; k++, n--)
            *out++ ^= sum[k];
    }
}

enum ok_padding { OP_PKCS1, OP_PSS, OP_OAEP, OP_NONE };
enum { OK_SALT_DIGEST = -1, OK_SALT_AUTO = -2, OK_SALT_MAX = -3, OK_SALT_AUTO_DIGEST = -4 };

/* How a key is to be used. */
struct ok_use {
    enum ok_padding padding;
    const struct od_digest *digest;     /* of the data, or NULL */
    const struct od_digest *mask, *oaep;
    long salt;
    uint8_t *label;
    size_t n_label;
};

/* DigestInfo: SUM with the name of its digest. */
static int
ok_put_digest_info (struct ok_buf *b, const struct od_digest *d, const uint8_t *sum)
{
    int which = ok_digest_oid (d);
    size_t start = b->n;
    if (which == -2)
        ok_put (b, sum, d->size);
    if (which < 0)
        return which == -2 ? 0 : -1;
    ok_put_tlv (b, OK_OID, ok_digest_oids[which].oid, ok_digest_oids[which].n);
    ok_put_tlv (b, OK_NULL, NULL, 0);
    ok_wrap (b, start, OK_SEQUENCE);
    ok_put_tlv (b, OK_OCTETS, sum, d->size);
    ok_wrap (b, start, OK_SEQUENCE);
    return 0;
}

/* The digest of eight zeros, SUM and the salt, which is what PSS signs. */
static void
ok_pss_sum (const struct od_digest *d, const uint8_t *sum, const uint8_t *salt, size_t n_salt, uint8_t *out)
{
    struct od_ctx c;
    od_init (&c, d);
    od_update (&c, "\0\0\0\0\0\0\0", 8);
    od_update (&c, sum, d->size);
    od_update (&c, salt, n_salt);
    od_final (&c, out, 0);
}

/* Put 00 01 FF.. 00 before the N bytes at DATA, to fill BLOCK. */
static int
ok_pad_one (uint8_t *block, size_t size, const uint8_t *data, size_t n)
{
    if (n + 11 > size)
        return -1;
    memset (block, 0xff, size);
    block[0] = 0;
    block[1] = 1;
    block[size - n - 1] = 0;
    memcpy (block + size - n, data, n);
    return 0;
}

static int
ok_rsa_sign (const struct ok_key *k, const struct ok_use *use, const uint8_t *data, size_t n, struct ok_buf *out)
{
    size_t size = ok_rsa_size (k), bits = mbedtls_mpi_bitlen (&k->rsa[OK_N]);
    uint8_t block[MBEDTLS_MPI_MAX_SIZE];
    if (use->digest && n != (size_t) use->digest->size)
        return -1;
    if (use->padding == OP_NONE) {
        if (n != size)
            return -1;
        memcpy (block, data, n);
    } else if (use->padding == OP_PSS) {
        const struct od_digest *d = use->digest ? use->digest : od_find ("sha1");
        const struct od_digest *mask = use->mask ? use->mask : d;
        size_t em = (bits + 6) / 8, h = d->size;
        if (n != h || em < h + 2)
            return -1;
        long salt = use->salt == OK_SALT_DIGEST ? (long) h : use->salt < 0 ? (long) (em - h - 2) : use->salt;
        if (use->salt == OK_SALT_AUTO_DIGEST && salt > (long) h)
            salt = h;
        if ((size_t) salt > em - h - 2)
            return -1;
        uint8_t *start = block + size - em, *db = start;
        size_t n_db = em - h - 1;
        memset (block, 0, size);
        db[n_db - salt - 1] = 1;
        os_random (NULL, db + n_db - salt, salt);
        ok_pss_sum (d, data, db + n_db - salt, salt, start + n_db);
        ok_mask (mask, start + n_db, h, db, n_db);
        start[0] &= 0xff >> (8 * em - (bits - 1));
        start[em - 1] = 0xbc;
    } else {
        struct ok_buf info = { 0 };
        if (use->digest && ok_put_digest_info (&info, use->digest, data) < 0)
            return -1;
        int bad = ok_pad_one (block, size, use->digest ? info.p : data, use->digest ? info.n : n);
        ok_free (&info);
        if (bad)
            return -1;
    }
    ok_room (out, size);
    if (ok_rsa_private (k, block, out->p + out->n) < 0)
        return -1;
    out->n += size;
    return 0;
}

/* What a signature with the first padding holds. */
static int
ok_rsa_recover (const struct ok_key *k, const struct ok_use *use, const uint8_t *sig, size_t n, struct ok_buf *out)
{
    size_t size = ok_rsa_size (k), i = 2;
    uint8_t block[MBEDTLS_MPI_MAX_SIZE];
    if (n != size || ok_rsa_public (k, sig, block) < 0)
        return -1;
    if (use->padding == OP_NONE) {
        ok_put (out, block, size);
        return 0;
    }
    if (use->padding != OP_PKCS1 || size < 11 || block[0] || block[1] != 1)
        return -1;
    while (i < size && block[i] == 0xff)
        i++;
    if (i == size || block[i] || i < 10)
        return -1;
    i++;
    if (use->digest) {
        struct ok_buf info = { 0 };
        size_t sum = use->digest->size;
        int bad = size - i < sum || ok_put_digest_info (&info, use->digest, block + size - sum) < 0 || info.n != size - i ||
                  memcmp (info.p, block + i, info.n);
        ok_free (&info);
        if (bad)
            return -1;
        i = size - sum;
    }
    ok_put (out, block + i, size - i);
    return 0;
}

static int
ok_rsa_verify (const struct ok_key *k, const struct ok_use *use, const uint8_t *data, size_t n, const uint8_t *sig, size_t n_sig)
{
    size_t size = ok_rsa_size (k), bits = mbedtls_mpi_bitlen (&k->rsa[OK_N]);
    if (use->digest && n != (size_t) use->digest->size)
        return 0;
    if (use->padding != OP_PSS) {
        struct ok_buf held = { 0 };
        int good = !ok_rsa_recover (k, use, sig, n_sig, &held) && held.n == n && (!n || !memcmp (held.p, data, n));
        ok_free (&held);
        return good;
    }
    const struct od_digest *d = use->digest ? use->digest : od_find ("sha1");
    const struct od_digest *mask = use->mask ? use->mask : d;
    uint8_t block[MBEDTLS_MPI_MAX_SIZE], sum[64];
    size_t em = (bits + 6) / 8, h = d->size;
    if (n != h || n_sig != size || em < h + 2 || ok_rsa_public (k, sig, block) < 0 || (em < size && block[0]))
        return 0;
    uint8_t *start = block + size - em;
    size_t n_db = em - h - 1, at = 0;
    uint8_t top = 0xff >> (8 * em - (bits - 1));
    if (start[em - 1] != 0xbc || start[0] & ~top)
        return 0;
    ok_mask (mask, start + n_db, h, start, n_db);
    start[0] &= top;
    while (at < n_db && !start[at])
        at++;
    if (at == n_db || start[at] != 1)
        return 0;
    size_t salt = n_db - at - 1;
    if ((use->salt >= 0 && salt != (size_t) use->salt) || (use->salt == OK_SALT_DIGEST && salt != h) ||
        (use->salt == OK_SALT_MAX && salt != em - h - 2))
        return 0;
    ok_pss_sum (d, data, start + at + 1, salt, sum);
    return !memcmp (sum, start + n_db, h);
}

static int
ok_rsa_encrypt (const struct ok_key *k, const struct ok_use *use, const uint8_t *data, size_t n, struct ok_buf *out)
{
    size_t size = ok_rsa_size (k);
    uint8_t block[MBEDTLS_MPI_MAX_SIZE] = { 0 };
    if (use->padding == OP_NONE) {
        if (n != size)
            return -1;
        memcpy (block, data, n);
    } else if (use->padding == OP_PKCS1) {
        if (n + 11 > size)
            return -1;
        block[1] = 2;
        for (size_t i = 2; i < size - n - 1; i++)
            do
                os_random (NULL, block + i, 1);
            while (!block[i]);
        if (n)
            memcpy (block + size - n, data, n);
    } else if (use->padding == OP_OAEP) {
        const struct od_digest *d = use->oaep ? use->oaep : od_find ("sha1"), *mask = use->mask ? use->mask : d;
        size_t h = d->size;
        if (size < 2 * h + 2 || n > size - 2 * h - 2)
            return -1;
        uint8_t *seed = block + 1, *db = seed + h;
        size_t n_db = size - h - 1;
        ok_digest (d, use->label, use->n_label, db);
        db[n_db - n - 1] = 1;
        if (n)
            memcpy (db + n_db - n, data, n);
        os_random (NULL, seed, h);
        ok_mask (mask, seed, h, db, n_db);
        ok_mask (mask, db, n_db, seed, h);
    } else
        return -1;
    ok_room (out, size);
    int bad = ok_rsa_public (k, block, out->p + out->n);
    explicit_bzero (block, sizeof block);
    if (bad)
        return -1;
    out->n += size;
    return 0;
}

/* The pseudorandom function of the answer to wrong padding. */
static void
ok_reject_bytes (const uint8_t *key, const char *label, size_t bits, uint8_t *out, size_t n)
{
    uint8_t sum[32], number[2];
    for (unsigned i = 0; n; i++) {
        struct od_hmac h;
        od_hmac_key (&h, od_find ("sha256"), key, 32);
        number[0] = i >> 8, number[1] = i;
        od_update (&h.inner, number, 2);
        od_update (&h.inner, label, strlen (label));
        number[0] = bits >> 8, number[1] = bits;
        od_update (&h.inner, number, 2);
        od_hmac_final (&h, sum);
        size_t take = n < 32 ? n : 32;
        memcpy (out, sum, take);
        out += take;
        n -= take;
    }
}

/* A message that depends only on the key and the data takes the place of one
   whose padding is wrong, so that nobody learns that it was (the implicit
   rejection of draft-irtf-cfrg-rsa-guidance). */
static size_t
ok_reject (const struct ok_key *k, const uint8_t *in, size_t size, uint8_t *out)
{
    uint8_t secret[MBEDTLS_MPI_MAX_SIZE], key[32], lengths[256];
    struct od_hmac h;
    mbedtls_mpi_write_binary (&k->rsa[OK_D], secret, size);
    ok_digest (od_find ("sha256"), secret, size, key);
    od_hmac_key (&h, od_find ("sha256"), key, 32);
    od_update (&h.inner, in, size);
    od_hmac_final (&h, key);
    ok_reject_bytes (key, "length", 2048, lengths, sizeof lengths);
    ok_reject_bytes (key, "message", size * 8, out, size);
    unsigned most = size - 11, mask = most, n = 0;
    for (int i = 1; i < 16; i <<= 1)
        mask |= mask >> i;
    for (int i = 0; i < 128; i++) {
        unsigned x = (lengths[2 * i] << 8 | lengths[2 * i + 1]) & mask;
        unsigned fits = -(unsigned) (x < most + 1);
        n = (x & fits) | (n & ~fits);
    }
    explicit_bzero (secret, sizeof secret);
    explicit_bzero (key, sizeof key);
    return n;
}

static int
ok_rsa_decrypt (const struct ok_key *k, const struct ok_use *use, const uint8_t *data, size_t n, struct ok_buf *out)
{
    size_t size = ok_rsa_size (k);
    uint8_t whole[MBEDTLS_MPI_MAX_SIZE] = { 0 }, block[MBEDTLS_MPI_MAX_SIZE];
    if (n > size || size < 11)
        return -1;
    if (n)
        memcpy (whole + size - n, data, n);
    if (ok_rsa_private (k, whole, block) < 0)
        return -1;
    int status = 0;
    if (use->padding == OP_NONE)
        ok_put (out, block, size);
    else if (use->padding == OP_PKCS1) {
        uint8_t other[MBEDTLS_MPI_MAX_SIZE];
        size_t n_other = ok_reject (k, whole, size, other), zero = 0;
        unsigned good = (block[0] == 0) & (block[1] == 2), found = 0;
        for (size_t i = 2; i < size; i++) {
            unsigned is = block[i] == 0;
            zero |= i & -(size_t) (is & !found);
            found |= is;
        }
        good &= found & (zero >= 10);
        size_t keep = -(size_t) good, length = ((size - zero - 1) & keep) | (n_other & ~keep);
        for (size_t i = 0; i < size; i++)
            block[i] = (block[i] & keep) | (other[i] & ~keep);
        ok_put (out, block + size - length, length);
        explicit_bzero (other, sizeof other);
    } else if (use->padding == OP_OAEP) {
        const struct od_digest *d = use->oaep ? use->oaep : od_find ("sha1"), *mask = use->mask ? use->mask : d;
        size_t h = d->size, at = 0;
        uint8_t sum[64];
        if (size < 2 * h + 2)
            status = -1;
        else {
            uint8_t *seed = block + 1, *db = seed + h;
            size_t n_db = size - h - 1;
            ok_mask (mask, db, n_db, seed, h);
            ok_mask (mask, seed, h, db, n_db);
            ok_digest (d, use->label, use->n_label, sum);
            unsigned wrong = block[0], found = 0;
            for (size_t i = 0; i < h; i++)
                wrong |= sum[i] ^ db[i];
            for (size_t i = h; i < n_db; i++) {
                unsigned one = db[i] == 1;
                at |= i & -(size_t) (one & !found);
                wrong |= !found & !one & (db[i] != 0);
                found |= one;
            }
            if (wrong || !found)
                status = -1;
            else
                ok_put (out, db + at + 1, n_db - at - 1);
        }
    } else
        status = -1;
    explicit_bzero (block, sizeof block);
    return status;
}

/* Sign DATA, which is a digest except for Ed25519. */
static int
ok_sign (struct ok_key *k, const struct ok_use *use, const uint8_t *data, size_t n, struct ok_buf *out)
{
    if (k->type == OK_RSA)
        return ok_rsa_sign (k, use, data, n, out);
    if (k->type == OK_ED25519) {
        uint8_t secret[64], public[32], seed[32];
        memcpy (seed, k->seed, 32);
        crypto_ed25519_key_pair (secret, public, seed);
        ok_room (out, 64);
        crypto_ed25519_sign (out->p + out->n, secret, data, n);
        out->n += 64;
        explicit_bzero (secret, sizeof secret);
        return 0;
    }
    if (k->type != OK_EC || (use->digest && n != (size_t) use->digest->size))
        return -1;
    mbedtls_mpi r, s;
    mbedtls_mpi_init (&r);
    mbedtls_mpi_init (&s);
    int bad = mbedtls_ecdsa_sign (&k->group, &r, &s, &k->secret, data, n, os_random, NULL);
    size_t start = out->n;
    if (!bad) {
        ok_put_mpi (out, &r);
        ok_put_mpi (out, &s);
        ok_wrap (out, start, OK_SEQUENCE);
    }
    mbedtls_mpi_free (&r);
    mbedtls_mpi_free (&s);
    return bad ? -1 : 0;
}

/* 1 when SIG is the signature of DATA, 0 when it is not, and -1 when it is no
   signature of this kind at all. */
static int
ok_verify (struct ok_key *k, const struct ok_use *use, const uint8_t *data, size_t n, const uint8_t *sig, size_t n_sig)
{
    if (k->type == OK_RSA)
        return ok_rsa_verify (k, use, data, n, sig, n_sig);
    if (k->type == OK_ED25519)
        return n_sig == 64 && !crypto_ed25519_check (sig, k->public, data, n);
    if (k->type != OK_EC || (use->digest && n != (size_t) use->digest->size))
        return 0;
    struct ok_der in = { sig, n_sig }, body;
    mbedtls_mpi r, s;
    mbedtls_mpi_init (&r);
    mbedtls_mpi_init (&s);
    int good = -1;
    if (!ok_take (&in, OK_SEQUENCE, &body) && !in.n && !ok_take_mpi (&body, &r) && !ok_take_mpi (&body, &s) && !body.n)
        good = !mbedtls_ecdsa_verify (&k->group, data, n, &k->point, &r, &s);
    mbedtls_mpi_free (&r);
    mbedtls_mpi_free (&s);
    return good;
}

/* The secret that two keys share. */
static int
ok_share (struct ok_key *k, const struct ok_key *peer, struct ok_buf *out)
{
    if (k->type == OK_X25519) {
        uint8_t any = 0;
        ok_room (out, 32);
        crypto_x25519 (out->p + out->n, k->seed, peer->public);
        for (int i = 0; i < 32; i++)
            any |= out->p[out->n + i];
        out->n += 32;
        return any ? 0 : -1;
    }
    mbedtls_ecp_point shared;
    mbedtls_ecp_point_init (&shared);
    size_t n = k->curve->bytes;
    int bad = mbedtls_ecp_mul (&k->group, &shared, &k->secret, &peer->point, os_random, NULL) ||
              mbedtls_ecp_is_zero (&shared) || mbedtls_mpi_write_binary (&shared.X, ok_room (out, n), n);
    if (!bad)
        out->n += n;
    mbedtls_ecp_point_free (&shared);
    return bad ? -1 : 0;
}

#endif
