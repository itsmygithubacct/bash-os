/* SPDX-License-Identifier: MIT */
/* scrypt of the openssl builtin, RFC 7914. */
#ifndef OPENSSL_SCRYPT_H
#define OPENSSL_SCRYPT_H

struct oh_cost { uint64_t n; uint64_t r, p; };

enum { OH_MOST = 32 * 1024 * 1024 };    /* the memory OpenSSL allows */

/* Are these numbers possible, and in MOST bytes of memory? */
static int
oh_good_cost (const struct oh_cost *c, uint64_t most)
{
    if (c->n < 2 || c->n & (c->n - 1) || !c->r || !c->p || c->r > (1u << 30) || c->p > ((1u << 30) - 1) / c->r)
        return 0;
    if (c->r * 16 < 64 && c->n >> (c->r * 16))
        return 0;
    if (c->n > UINT64_MAX / 128 / c->r / 2)
        return 0;
    return 128 * c->r * c->p + 128 * c->r * (c->n + 2) <= most;
}

static uint32_t
oh_turn (uint32_t x, int n)
{
    return x << n | x >> (32 - n);
}

/* Salsa20/8 on sixteen words. */
static void
oh_salsa (uint32_t *b)
{
    /* The places of the four words of each step: columns, then rows. */
    static const uint8_t steps[8][4] = { { 0, 4, 8, 12 }, { 5, 9, 13, 1 }, { 10, 14, 2, 6 }, { 15, 3, 7, 11 },
                                         { 0, 1, 2, 3 }, { 5, 6, 7, 4 }, { 10, 11, 8, 9 }, { 15, 12, 13, 14 } };
    uint32_t x[16];
    memcpy (x, b, sizeof x);
    for (int round = 0; round < 4; round++)
        for (int i = 0; i < 8; i++) {
            uint32_t *w = x;
            const uint8_t *s = steps[i];
            w[s[1]] ^= oh_turn (w[s[0]] + w[s[3]], 7);
            w[s[2]] ^= oh_turn (w[s[1]] + w[s[0]], 9);
            w[s[3]] ^= oh_turn (w[s[2]] + w[s[1]], 13);
            w[s[0]] ^= oh_turn (w[s[3]] + w[s[2]], 18);
        }
    for (int i = 0; i < 16; i++)
        b[i] += x[i];
}

/* Mix the 2 R blocks of IN; the even ones come first in OUT. */
static void
oh_mix (const uint32_t *in, uint32_t *out, size_t r)
{
    uint32_t x[16];
    memcpy (x, in + (2 * r - 1) * 16, sizeof x);
    for (size_t i = 0; i < 2 * r; i++) {
        for (int j = 0; j < 16; j++)
            x[j] ^= in[i * 16 + j];
        oh_salsa (x);
        memcpy (out + (i / 2 + (i & 1 ? r : 0)) * 16, x, sizeof x);
    }
}

/* Derive SIZE bytes. The cost has to be a good one. -1 without memory. */
static int
oh_scrypt (const char *pass, size_t n_pass, const uint8_t *salt, size_t n_salt, const struct oh_cost *c, uint8_t *out, size_t size)
{
    size_t words = 32 * c->r, n_block = words * 4, n_all = n_block * c->p;
    uint8_t *all = malloc (n_all);
    uint32_t *table = malloc (n_block * c->n), *x = malloc (2 * n_block), *y = x + words;
    int status = -1;
    if (!all || !table || !x)
        goto out;
    od_pbkdf2 (od_find ("sha256"), pass, n_pass, salt, n_salt, 1, all, n_all);
    for (uint64_t part = 0; part < c->p; part++) {
        uint8_t *b = all + part * n_block;
        for (size_t i = 0; i < words; i++)
            x[i] = b[4 * i] | b[4 * i + 1] << 8 | b[4 * i + 2] << 16 | (uint32_t) b[4 * i + 3] << 24;
        for (uint64_t i = 0; i < c->n; i++) {
            memcpy (table + i * words, x, n_block);
            oh_mix (x, y, c->r);
            memcpy (x, y, n_block);
        }
        for (uint64_t i = 0; i < c->n; i++) {
            uint64_t at = (x[words - 16] | (uint64_t) x[words - 15] << 32) & (c->n - 1);
            const uint32_t *v = table + at * words;
            for (size_t j = 0; j < words; j++)
                x[j] ^= v[j];
            oh_mix (x, y, c->r);
            memcpy (x, y, n_block);
        }
        for (size_t i = 0; i < words; i++)
            for (int j = 0; j < 4; j++)
                b[4 * i + j] = x[i] >> (8 * j);
    }
    od_pbkdf2 (od_find ("sha256"), pass, n_pass, all, n_all, 1, out, size);
    status = 0;
out:
    if (all)
        explicit_bzero (all, n_all);
    if (table)
        explicit_bzero (table, n_block * c->n);
    if (x)
        explicit_bzero (x, 2 * n_block);
    free (all);
    free (table);
    free (x);
    return status;
}

#endif
