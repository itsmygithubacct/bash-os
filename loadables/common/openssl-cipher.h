/* SPDX-License-Identifier: MIT */
/* The ciphers of the openssl builtin: AES and ChaCha20 of the bundled mbed
   TLS and Triple DES written from FIPS 46-3, in the modes ECB, CBC, CTR, CFB
   and OFB, with the padding of PKCS #7. DES, RC2 (RFC 2268) and RC4 are only
   for files that still use them: they work when oc_legacy is set. */
#ifndef OPENSSL_CIPHER_H
#define OPENSSL_CIPHER_H

#include "_mbedtls_aes.h"
#include "_mbedtls_chacha20.h"

static int oc_legacy;                   /* the old ciphers may be used */

enum oc_kind { OC_NONE, OC_AES, OC_DES3, OC_CHACHA, OC_RC2, OC_RC4 };
enum oc_mode { OC_ECB, OC_CBC, OC_CTR, OC_CFB, OC_CFB8, OC_CFB1, OC_OFB };

struct oc_cipher {
    char name[24];                      /* as in messages, upper case */
    enum oc_kind kind;
    enum oc_mode mode;
    int key, iv, block;
};


/* ---- RC2, with as many effective bits as the key has ---- */

static void
oc_rc2_key (uint16_t *words, const uint8_t *key, int n)
{
    static const uint8_t pi[257] =
        "\xd9\x78\xf9\xc4\x19\xdd\xb5\xed\x28\xe9\xfd\x79\x4a\xa0\xd8\x9d\xc6\x7e\x37\x83\x2b\x76\x53\x8e\x62\x4c\x64\x88\x44\x8b\xfb\xa2"
        "\x17\x9a\x59\xf5\x87\xb3\x4f\x13\x61\x45\x6d\x8d\x09\x81\x7d\x32\xbd\x8f\x40\xeb\x86\xb7\x7b\x0b\xf0\x95\x21\x22\x5c\x6b\x4e\x82"
        "\x54\xd6\x65\x93\xce\x60\xb2\x1c\x73\x56\xc0\x14\xa7\x8c\xf1\xdc\x12\x75\xca\x1f\x3b\xbe\xe4\xd1\x42\x3d\xd4\x30\xa3\x3c\xb6\x26"
        "\x6f\xbf\x0e\xda\x46\x69\x07\x57\x27\xf2\x1d\x9b\xbc\x94\x43\x03\xf8\x11\xc7\xf6\x90\xef\x3e\xe7\x06\xc3\xd5\x2f\xc8\x66\x1e\xd7"
        "\x08\xe8\xea\xde\x80\x52\xee\xf7\x84\xaa\x72\xac\x35\x4d\x6a\x2a\x96\x1a\xd2\x71\x5a\x15\x49\x74\x4b\x9f\xd0\x5e\x04\x18\xa4\xec"
        "\xc2\xe0\x41\x6e\x0f\x51\xcb\xcc\x24\x91\xaf\x50\xa1\xf4\x70\x39\x99\x7c\x3a\x85\x23\xb8\xb4\x7a\xfc\x02\x36\x5b\x25\x55\x97\x31"
        "\x2d\x5d\xfa\x98\xe3\x8a\x92\xae\x05\xdf\x29\x10\x67\x6c\xba\xc9\xd3\x00\xe6\xcf\xe1\x9e\xa8\x2c\x63\x16\x01\x3f\x58\xe2\x89\xa9"
        "\x0d\x38\x34\x1b\xab\x33\xff\xb0\xbb\x48\x0c\x5f\xb9\xb1\xcd\x2e\xc5\xf3\xdb\x47\xe5\xa5\x9c\x77\x0a\xa6\x20\x68\xfe\x7f\xc1\xad";
    uint8_t x[128];
    memcpy (x, key, n);
    for (int i = n; i < 128; i++)
        x[i] = pi[(x[i - 1] + x[i - n]) & 255];
    x[128 - n] = pi[x[128 - n]];
    for (int i = 127 - n; i >= 0; i--)
        x[i] = pi[x[i + 1] ^ x[i + n]];
    for (int i = 0; i < 64; i++)
        words[i] = x[2 * i] | x[2 * i + 1] << 8;
    explicit_bzero (x, sizeof x);
}

/* Sixteen rounds that mix, and one that mashes after the 5th and the 11th. */
static void
oc_rc2_block (const uint16_t *k, int encrypt, const uint8_t *in, uint8_t *out)
{
    static const int turn[4] = { 1, 2, 3, 5 };
    uint16_t r[4];
    for (int i = 0; i < 4; i++)
        r[i] = in[2 * i] | in[2 * i + 1] << 8;
    for (int step = 0; step < 16; step++) {
        int round = encrypt ? step : 15 - step;
        for (int j = 0; j < 4 && encrypt; j++) {
            r[j] += k[4 * round + j] + (r[(j + 3) & 3] & r[(j + 2) & 3]) + (~r[(j + 3) & 3] & r[(j + 1) & 3]);
            r[j] = r[j] << turn[j] | r[j] >> (16 - turn[j]);
        }
        for (int j = 3; j >= 0 && !encrypt; j--) {
            r[j] = r[j] >> turn[j] | r[j] << (16 - turn[j]);
            r[j] -= k[4 * round + j] + (r[(j + 3) & 3] & r[(j + 2) & 3]) + (~r[(j + 3) & 3] & r[(j + 1) & 3]);
        }
        if (encrypt && (round == 4 || round == 10))
            for (int j = 0; j < 4; j++)
                r[j] += k[r[(j + 3) & 3] & 63];
        if (!encrypt && (round == 5 || round == 11))
            for (int j = 3; j >= 0; j--)
                r[j] -= k[r[(j + 3) & 3] & 63];
    }
    for (int i = 0; i < 4; i++) {
        out[2 * i] = r[i];
        out[2 * i + 1] = r[i] >> 8;
    }
}

/* ---- RC4 ---- */

struct oc_rc4 { uint8_t s[256], i, j; };

static void
oc_rc4_key (struct oc_rc4 *c, const uint8_t *key, int n)
{
    uint8_t j = 0;
    for (int i = 0; i < 256; i++)
        c->s[i] = i;
    for (int i = 0; i < 256; i++) {
        uint8_t x = c->s[i];
        j += x + key[i % n];
        c->s[i] = c->s[j];
        c->s[j] = x;
    }
    c->i = c->j = 0;
}

static void
oc_rc4_stream (struct oc_rc4 *c, const uint8_t *in, size_t n, uint8_t *out)
{
    while (n--) {
        uint8_t x = c->s[++c->i];
        c->j += x;
        c->s[c->i] = c->s[c->j];
        c->s[c->j] = x;
        *out++ = *in++ ^ c->s[(uint8_t) (x + c->s[c->i])];
    }
}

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
    uint64_t chacha_left;       /* bytes until its counter of 32 bits is used up */
    struct oc_des des;
    uint16_t rc2[64];
    struct oc_rc4 rc4;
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
    if (c->cipher->kind == OC_RC2) {
        oc_rc2_block (c->rc2, encrypt, in, out);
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
            oc_des_key (c->des.keys[i], key + (cipher->key == 8 || (cipher->key == 16 && i == 2) ? 0 : 8 * i));
    } else if (cipher->kind == OC_RC2)
        oc_rc2_key (c->rc2, key, cipher->key);
    else if (cipher->kind == OC_RC4)
        oc_rc4_key (&c->rc4, key, cipher->key);
    else {
        mbedtls_chacha20_init (&c->chacha);
        mbedtls_chacha20_setkey (&c->chacha, key);
        mbedtls_chacha20_starts (&c->chacha, iv + 4, bos_le32 (iv));
        c->chacha_left = (((uint64_t) 1 << 32) - bos_le32 (iv)) * 64;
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
        /* The library ends with the counter, the first 4 bytes of the IV.
           OpenSSL then goes on with the next 4. */
        while (n > c->chacha_left) {
            size_t first = c->chacha_left;
            mbedtls_chacha20_update (&c->chacha, first, in, out);
            in += first, out += first, n -= first;
            for (int i = 4; i < 8 && !++c->iv[i]; i++);
            mbedtls_chacha20_starts (&c->chacha, c->iv + 4, 0);
            c->chacha_left = (uint64_t) 1 << 38;
        }
        mbedtls_chacha20_update (&c->chacha, n, in, out);
        c->chacha_left -= n;
        return;
    }
    if (c->cipher->kind == OC_RC4) {
        oc_rc4_stream (&c->rc4, in, n, out);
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
    if (c->cipher->mode > OC_CBC) {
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
    if (c->cipher->mode > OC_CBC)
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

/* The cipher NAME; 1 when found. Known names of ciphers that do not work here,
   or only with -legacy, have the kind OC_NONE. */
static int
oc_find (const char *name, struct oc_cipher *c)
{
    static const struct { const char *name, *is; } others[] = {
        { "aes128", "aes-128-cbc" }, { "aes192", "aes-192-cbc" }, { "aes256", "aes-256-cbc" },
        { "des3", "des-ede3-cbc" }, { "des-ede", "des-ede-ecb" }, { "des-ede3", "des-ede3-ecb" }
    };
    static const struct { const char *name, *shown; enum oc_kind kind; enum oc_mode mode; int key, iv, block; } old[] = {
        { "des", "DES-CBC", OC_DES3, OC_CBC, 8, 8, 8 }, { "des-cbc", "DES-CBC", OC_DES3, OC_CBC, 8, 8, 8 },
        { "des-ecb", "DES-ECB", OC_DES3, OC_ECB, 8, 0, 8 }, { "des-cfb", "DES-CFB", OC_DES3, OC_CFB, 8, 8, 8 },
        { "des-cfb1", "DES-CFB1", OC_DES3, OC_CFB1, 8, 8, 8 }, { "des-cfb8", "DES-CFB8", OC_DES3, OC_CFB8, 8, 8, 8 },
        { "des-ofb", "DES-OFB", OC_DES3, OC_OFB, 8, 8, 8 },
        { "rc4", "RC4", OC_RC4, OC_CTR, 16, 0, 1 }, { "rc4-40", "RC4-40", OC_RC4, OC_CTR, 5, 0, 1 },
        { "rc2", "RC2-CBC", OC_RC2, OC_CBC, 16, 8, 8 }, { "rc2-128", "RC2-CBC", OC_RC2, OC_CBC, 16, 8, 8 },
        { "rc2-cbc", "RC2-CBC", OC_RC2, OC_CBC, 16, 8, 8 },
        { "rc2-ecb", "RC2-ECB", OC_RC2, OC_ECB, 16, 0, 8 }, { "rc2-cfb", "RC2-CFB", OC_RC2, OC_CFB, 16, 8, 8 },
        { "rc2-ofb", "RC2-OFB", OC_RC2, OC_OFB, 16, 8, 8 }, { "rc2-40", "RC2-40-CBC", OC_RC2, OC_CBC, 5, 8, 8 },
        { "rc2-40-cbc", "RC2-40-CBC", OC_RC2, OC_CBC, 5, 8, 8 }, { "rc2-64", "RC2-64-CBC", OC_RC2, OC_CBC, 8, 8, 8 },
        { "rc2-64-cbc", "RC2-64-CBC", OC_RC2, OC_CBC, 8, 8, 8 },
        { "bf", "BF-CBC", OC_NONE, OC_CBC, 16, 8, 8 }, { "blowfish", "BF-CBC", OC_NONE, OC_CBC, 16, 8, 8 },
        { "bf-cbc", "BF-CBC", OC_NONE, OC_CBC, 16, 8, 8 }, { "bf-ecb", "BF-ECB", OC_NONE, OC_ECB, 16, 0, 8 },
        { "bf-cfb", "BF-CFB", OC_NONE, OC_CFB, 16, 8, 8 }, { "bf-ofb", "BF-OFB", OC_NONE, OC_OFB, 16, 8, 8 },
        { "cast", "CAST5-CBC", OC_NONE, OC_CBC, 16, 8, 8 }, { "cast-cbc", "CAST5-CBC", OC_NONE, OC_CBC, 16, 8, 8 },
        { "cast5-cbc", "CAST5-CBC", OC_NONE, OC_CBC, 16, 8, 8 }, { "seed", "SEED-CBC", OC_NONE, OC_CBC, 16, 16, 16 },
        { "seed-cbc", "SEED-CBC", OC_NONE, OC_CBC, 16, 16, 16 }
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
            c->kind = oc_legacy ? old[i].kind : OC_NONE;
            c->mode = old[i].mode;
            c->key = old[i].key, c->iv = old[i].iv, c->block = old[i].block;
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
