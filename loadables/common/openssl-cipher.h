/* SPDX-License-Identifier: MIT */
/* The ciphers of the openssl builtin: AES and ChaCha20 of the bundled mbed
   TLS and Triple DES written from FIPS 46-3, in the modes ECB, CBC, CTR, CFB
   and OFB, with the padding of PKCS #7. */
#ifndef OPENSSL_CIPHER_H
#define OPENSSL_CIPHER_H

#include "_mbedtls_aes.h"
#include "_mbedtls_chacha20.h"

enum oc_kind { OC_NONE, OC_AES, OC_DES3, OC_CHACHA };
enum oc_mode { OC_ECB, OC_CBC, OC_CTR, OC_CFB, OC_CFB8, OC_CFB1, OC_OFB };

struct oc_cipher {
    char name[24];                      /* as in messages, upper case */
    enum oc_kind kind;
    enum oc_mode mode;
    int key, iv, block;
};

/* ---- DES ---- */

struct oc_des { uint64_t keys[3][16]; };

/* Pick the bits listed in TABLE, counted from the left of a word of FROM
   bits. */
static uint64_t
oc_pick (uint64_t x, const uint8_t *table, int n, int from)
{
    uint64_t out = 0;
    for (int i = 0; i < n; i++)
        out = out << 1 | (x >> (from - table[i]) & 1);
    return out;
}

static void
oc_des_key (uint64_t *keys, const uint8_t *key)
{
    static const uint8_t first[56] = {
        57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4 };
    static const uint8_t second[48] = {
        14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32 };
    uint64_t k = 0;
    for (int i = 0; i < 8; i++)
        k = k << 8 | key[i];
    k = oc_pick (k, first, 56, 64);
    uint32_t c = k >> 28, d = k & 0xfffffff;
    for (int i = 0; i < 16; i++) {
        int n = i < 2 || i == 8 || i == 15 ? 1 : 2;
        c = (c << n | c >> (28 - n)) & 0xfffffff;
        d = (d << n | d >> (28 - n)) & 0xfffffff;
        keys[i] = oc_pick ((uint64_t) c << 28 | d, second, 48, 56);
    }
}

static uint32_t oc_des_boxes[8][64];    /* the S-boxes with the permutation after them */
static uint64_t oc_des_ends[2][8][256]; /* the permutations of a whole block, by its bytes */

static void
oc_des_tables (void)
{
    static const char boxes[8][65] = {
        "E4D12FB83A6C5907" "0F74E2D1A6CB9538" "41E8D62BFC973A50" "FC8249175B3EA06D",
        "F18E6B34972DC05A" "3D47F28EC01A69B5" "0E7BA4D158C6932F" "D8A13F42B67C05E9",
        "A09E63F51DC7B428" "D709346A285ECBF1" "D6498F30B12C5AE7" "1AD069874FE3B52C",
        "7DE3069A1285BC4F" "D8B56F03472C1AE9" "A690CB7DF13E5284" "3F06A1D8945BC72E",
        "2C417AB6853FD0E9" "EB2C47D150FA3986" "421BAD78F9C5630E" "B8C71E2D6F09A453",
        "C1AF92680D34E75B" "AF427C9561DE0B38" "9EF528C3704A1DB6" "432C95FABE17608D",
        "4B2EF08D3C975A61" "D0B7491AE35C2F86" "14BDC37EAF680592" "6BD814A7950FE23C",
        "D2846FB1A93E50C7" "1FD8A374C56B0E92" "7B419CE206ADF358" "21E74A8DFC90356B"
    };
    static const uint8_t after[32] = { 16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
                                       2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25 };
    static const uint8_t before[64] = {
        58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
        64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7 };
    static const uint8_t end[64] = {
        40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
        37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25 };
    if (oc_des_boxes[0][0])
        return;
    for (int at = 0; at < 8; at++)
        for (uint64_t i = 0; i < 256; i++) {
            oc_des_ends[0][at][i] = oc_pick (i << (56 - 8 * at), before, 64, 64);
            oc_des_ends[1][at][i] = oc_pick (i << (56 - 8 * at), end, 64, 64);
        }
    for (int box = 0; box < 8; box++)
        for (int i = 0; i < 64; i++) {
            /* The outer two bits choose the row. */
            int at = (i & 32) | (i & 1) << 4 | (i >> 1 & 15), c = boxes[box][at];
            uint32_t x = (uint32_t) (c <= '9' ? c - '0' : c - 'A' + 10) << (28 - 4 * box);
            oc_des_boxes[box][i] = oc_pick (x, after, 32, 32);
        }
}

static uint64_t
oc_des_whole (uint64_t (*table)[256], uint64_t x)
{
    uint64_t out = 0;
    for (int at = 0; at < 8; at++)
        out |= table[at][x >> (56 - 8 * at) & 255];
    return out;
}

static uint64_t
oc_des_rounds (uint64_t x, const uint64_t *keys, int backwards)
{
    x = oc_des_whole (oc_des_ends[0], x);
    uint32_t left = x >> 32, right = x;
    for (int i = 0; i < 16; i++) {
        uint64_t key = keys[backwards ? 15 - i : i];
        uint32_t f = 0;
        /* Six bits for each box: its four and one of each neighbour. */
        uint32_t turned = right << 31 | right >> 1;
        for (int box = 0; box < 8; box++) {
            uint32_t six = turned >> 26;
            turned = turned << 4 | turned >> 28;
            f |= oc_des_boxes[box][six ^ (key >> (42 - 6 * box) & 63)];
        }
        uint32_t next = left ^ f;
        left = right;
        right = next;
    }
    return oc_des_whole (oc_des_ends[1], (uint64_t) right << 32 | left);
}

/* ---- blocks and modes ---- */

struct oc_ctx {
    const struct oc_cipher *cipher;
    int encrypt;
    mbedtls_aes_context aes;
    mbedtls_chacha20_context chacha;
    struct oc_des des;
    uint8_t iv[16], stream[16], held[16];
    int stream_used, n_held, pad;
};

static void
oc_one_block (struct oc_ctx *c, int encrypt, const uint8_t *in, uint8_t *out)
{
    if (c->cipher->kind == OC_AES) {
        mbedtls_aes_crypt_ecb (&c->aes, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT, in, out);
        return;
    }
    uint64_t x = 0;
    for (int i = 0; i < 8; i++)
        x = x << 8 | in[i];
    for (int i = 0; i < 3; i++)
        x = oc_des_rounds (x, c->des.keys[encrypt ? i : 2 - i], encrypt ? i == 1 : i != 1);
    for (int i = 8; i--; x >>= 8)
        out[i] = x;
}

static void
oc_start (struct oc_ctx *c, const struct oc_cipher *cipher, const uint8_t *key, const uint8_t *iv, int encrypt, int pad)
{
    memset (c, 0, sizeof *c);
    c->cipher = cipher;
    c->encrypt = encrypt;
    c->pad = pad && cipher->mode <= OC_CBC;
    memcpy (c->iv, iv, cipher->iv);
    c->stream_used = cipher->block;
    if (cipher->kind == OC_AES) {
        mbedtls_aes_init (&c->aes);
        if (encrypt || cipher->mode > OC_CBC)
            mbedtls_aes_setkey_enc (&c->aes, key, cipher->key * 8);
        else
            mbedtls_aes_setkey_dec (&c->aes, key, cipher->key * 8);
    } else if (cipher->kind == OC_DES3) {
        oc_des_tables ();
        for (int i = 0; i < 3; i++)
            oc_des_key (c->des.keys[i], key + (cipher->key == 16 && i == 2 ? 0 : 8 * i));
    } else {
        mbedtls_chacha20_init (&c->chacha);
        mbedtls_chacha20_setkey (&c->chacha, key);
        mbedtls_chacha20_starts (&c->chacha, iv + 4, od_le32 (iv));
    }
}

static void
oc_whole_block (struct oc_ctx *c, const uint8_t *in, uint8_t *out)
{
    int n = c->cipher->block;
    uint8_t x[16];
    if (c->cipher->mode == OC_ECB) {
        oc_one_block (c, c->encrypt, in, out);
        return;
    }
    if (c->encrypt) {
        for (int i = 0; i < n; i++)
            x[i] = in[i] ^ c->iv[i];
        oc_one_block (c, 1, x, out);
        memcpy (c->iv, out, n);
    } else {
        uint8_t next[16];
        memcpy (next, in, n);
        oc_one_block (c, 0, in, x);
        for (int i = 0; i < n; i++)
            out[i] = x[i] ^ c->iv[i];
        memcpy (c->iv, next, n);
    }
}

static void
oc_stream (struct oc_ctx *c, const uint8_t *in, size_t n, uint8_t *out)
{
    int size = c->cipher->block;
    enum oc_mode mode = c->cipher->mode;
    if (c->cipher->kind == OC_CHACHA) {
        mbedtls_chacha20_update (&c->chacha, n, in, out);
        return;
    }
    for (size_t at = 0; at < n; at++) {
        if (mode == OC_CFB1) {
            uint8_t made = 0;
            for (int bit = 7; bit >= 0; bit--) {
                oc_one_block (c, 1, c->iv, c->stream);
                int plain = in[at] >> bit & 1, other = plain ^ c->stream[0] >> 7, fed = c->encrypt ? other : plain;
                made |= other << bit;
                for (int i = 0; i < size; i++)
                    c->iv[i] = c->iv[i] << 1 | (i + 1 < size ? c->iv[i + 1] >> 7 : fed);
            }
            out[at] = made;
            continue;
        }
        if (mode == OC_CFB8) {
            uint8_t was = in[at];
            oc_one_block (c, 1, c->iv, c->stream);
            out[at] = was ^ c->stream[0];
            memmove (c->iv, c->iv + 1, size - 1);
            c->iv[size - 1] = c->encrypt ? out[at] : was;
            continue;
        }
        if (c->stream_used == size) {
            oc_one_block (c, 1, c->iv, c->stream);
            c->stream_used = 0;
            if (mode == OC_CTR)
                for (int i = size; i-- && !++c->iv[i];)
                    ;
            else if (mode == OC_OFB)
                memcpy (c->iv, c->stream, size);
        }
        uint8_t was = in[at];
        out[at] = was ^ c->stream[c->stream_used];
        if (mode == OC_CFB)
            c->iv[c->stream_used] = c->encrypt ? out[at] : was;
        c->stream_used++;
    }
}

/* Work on N bytes; OUT has room for a block more. The last block waits when
   its padding is to be taken off. Returns how many bytes came out. */
static size_t
oc_update (struct oc_ctx *c, const uint8_t *in, size_t n, uint8_t *out)
{
    size_t made = 0, size = c->cipher->block;
    if (c->cipher->mode > OC_CBC || c->cipher->kind == OC_CHACHA) {
        oc_stream (c, in, n, out);
        return n;
    }
    while (n) {
        if ((size_t) c->n_held == size) {
            oc_whole_block (c, c->held, out + made);
            made += size;
            c->n_held = 0;
        }
        size_t take = size - c->n_held < n ? size - c->n_held : n;
        memcpy (c->held + c->n_held, in, take);
        c->n_held += take;
        in += take;
        n -= take;
    }
    if ((size_t) c->n_held == size && (c->encrypt || !c->pad)) {
        oc_whole_block (c, c->held, out + made);
        made += size;
        c->n_held = 0;
    }
    return made;
}

/* What is left at the end; -1 when it does not fit or the padding is wrong. */
static int
oc_end (struct oc_ctx *c, uint8_t *out)
{
    int size = c->cipher->block;
    if (c->cipher->mode > OC_CBC || c->cipher->kind == OC_CHACHA)
        return 0;
    if (c->encrypt && c->pad) {
        memset (c->held + c->n_held, size - c->n_held, size - c->n_held);
        oc_whole_block (c, c->held, out);
        return size;
    }
    if (!c->pad)
        return c->n_held ? -1 : 0;
    if (c->n_held != size)
        return -1;
    oc_whole_block (c, c->held, out);
    int fill = out[size - 1];
    if (fill < 1 || fill > size)
        return -1;
    for (int i = size - fill; i < size; i++)
        if (out[i] != fill)
            return -1;
    return size - fill;
}

/* ---- names ---- */

/* The cipher NAME; 1 when found. Known names of ciphers that do not work here
   have the kind OC_NONE. */
static int
oc_find (const char *name, struct oc_cipher *c)
{
    static const struct { const char *name, *is; } others[] = {
        { "aes128", "aes-128-cbc" }, { "aes192", "aes-192-cbc" }, { "aes256", "aes-256-cbc" },
        { "des3", "des-ede3-cbc" }, { "des-ede", "des-ede-ecb" }, { "des-ede3", "des-ede3-ecb" }
    };
    static const struct { const char *name, *shown; } old[] = {
        { "des", "DES-CBC" }, { "des-cbc", "DES-CBC" }, { "des-ecb", "DES-ECB" }, { "des-cfb", "DES-CFB" },
        { "des-ofb", "DES-OFB" }, { "bf", "BF-CBC" }, { "blowfish", "BF-CBC" }, { "bf-cbc", "BF-CBC" },
        { "bf-ecb", "BF-ECB" }, { "bf-cfb", "BF-CFB" }, { "bf-ofb", "BF-OFB" }, { "rc4", "RC4" }, { "rc4-40", "RC4-40" },
        { "rc2", "RC2-CBC" }, { "rc2-cbc", "RC2-CBC" }, { "rc2-ecb", "RC2-ECB" }, { "cast", "CAST5-CBC" },
        { "cast5-cbc", "CAST5-CBC" }, { "seed", "SEED-CBC" }, { "seed-cbc", "SEED-CBC" }
    };
    static const char *const modes[] = { "ecb", "cbc", "ctr", "cfb", "cfb8", "cfb1", "ofb" };
    memset (c, 0, sizeof *c);
    for (size_t i = 0; i < sizeof others / sizeof *others; i++)
        if (!strcasecmp (others[i].name, name))
            name = others[i].is;
    if (!strcasecmp (name, "chacha20")) {
        strcpy (c->name, "ChaCha20");
        c->kind = OC_CHACHA, c->mode = OC_CTR, c->key = 32, c->iv = 16, c->block = 1;
        return 1;
    }
    for (size_t i = 0; i < sizeof old / sizeof *old; i++)
        if (!strcasecmp (old[i].name, name)) {
            strcpy (c->name, old[i].shown);
            c->key = 16, c->iv = 8, c->block = 8;
            return 1;
        }
    static const struct { const char *start; enum oc_kind kind; int key, block; } families[] = {
        { "aes-128-", OC_AES, 16, 16 }, { "aes-192-", OC_AES, 24, 16 }, { "aes-256-", OC_AES, 32, 16 },
        { "des-ede3-", OC_DES3, 24, 8 }, { "des-ede-", OC_DES3, 16, 8 },
        { "aria-128-", OC_NONE, 16, 16 }, { "aria-192-", OC_NONE, 24, 16 }, { "aria-256-", OC_NONE, 32, 16 },
        { "camellia-128-", OC_NONE, 16, 16 }, { "camellia-192-", OC_NONE, 24, 16 }, { "camellia-256-", OC_NONE, 32, 16 },
        { "sm4-", OC_NONE, 16, 16 }
    };
    for (size_t i = 0; i < sizeof families / sizeof *families; i++) {
        size_t n = strlen (families[i].start);
        if (strncasecmp (families[i].start, name, n))
            continue;
        for (int mode = 0; mode < 7; mode++)
            if (!strcasecmp (modes[mode], name + n)) {
                if (families[i].kind == OC_DES3 && (mode == OC_CTR || (families[i].key == 16 && mode > OC_CFB && mode != OC_OFB)))
                    return 0;
                for (size_t k = 0; name[k] && k < sizeof c->name - 1; k++)
                    c->name[k] = toupper ((unsigned char) name[k]);
                c->kind = families[i].kind;
                c->mode = mode;
                c->key = families[i].key;
                c->block = families[i].block;
                c->iv = mode == OC_ECB ? 0 : c->block;
                return 1;
            }
    }
    return 0;
}

#endif
