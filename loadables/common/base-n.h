/* SPDX-License-Identifier: MIT */
/* Streaming encoders for base32 and basenc. */
#ifndef BASHOS_BASE_N_H
#define BASHOS_BASE_N_H
#include <unistd.h>
#include <fcntl.h>
#include <inttypes.h>
#include "shim-prog-name.h"
#include "gnu-longopt.h"

enum bn_format {
    BN_64 = BOS_OPT_FIRST, BN_URL, BN_32, BN_HEX32, BN_16, BN_MSB, BN_LSB, BN_Z85
};

static const struct bos_longopt bn_options[] = {
    {"base64", BOS_NO_ARG, BN_64}, {"base64url", BOS_NO_ARG, BN_URL},
    {"base32", BOS_NO_ARG, BN_32}, {"base32hex", BOS_NO_ARG, BN_HEX32},
    {"base16", BOS_NO_ARG, BN_16}, {"base2msbf", BOS_NO_ARG, BN_MSB},
    {"base2lsbf", BOS_NO_ARG, BN_LSB}, {"z85", BOS_NO_ARG, BN_Z85},
    {"decode", BOS_NO_ARG, 'd'}, {"ignore-garbage", BOS_NO_ARG, 'i'},
    {"wrap", BOS_REQ_ARG, 'w'}, {"help", BOS_NO_ARG, BOS_OPT_HELP},
    {"version", BOS_NO_ARG, BOS_OPT_VERSION}, {NULL, 0, 0}
};

struct bn_stream {
    unsigned char buf[16384];
    size_t used, width, column;
    int failed;
};

static void bn_flush(struct bn_stream *s)
{
    size_t pos = 0;
    while (pos < s->used && !s->failed) {
        ssize_t n = write(1, s->buf + pos, s->used - pos);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            builtin_error("write error: %s", strerror(errno));
            s->failed = 1;
        } else pos += n;
    }
    s->used = 0;
}

static void bn_byte(struct bn_stream *s, unsigned char c)
{
    s->buf[s->used++] = c;
    if (s->used == sizeof s->buf) bn_flush(s);
}

static void bn_symbol(struct bn_stream *s, unsigned char c)
{
    bn_byte(s, c);
    if (s->width && ++s->column == s->width) {
        bn_byte(s, '\n');
        s->column = 0;
    }
}

static unsigned bn_reverse(unsigned c)
{
    c = ((c & 0x55) << 1) | ((c >> 1) & 0x55);
    c = ((c & 0x33) << 2) | ((c >> 2) & 0x33);
    return ((c & 15) << 4) | (c >> 4);
}

static int bn_convert(int fd, int fmt, int decode, int ignore, size_t width)
{
    static const char *const alphabets[] = {
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "0123456789ABCDEFGHIJKLMNOPQRSTUV",
        "0123456789ABCDEF", "01", "01",
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"
    };
    const char *alphabet = alphabets[fmt - BN_64];
    int table[256];
    for (int i = 0; i < 256; i++) table[i] = -1;
    for (int i = 0; alphabet[i]; i++) table[(unsigned char)alphabet[i]] = i;
    if (fmt == BN_16)
        for (int i = 0; i < 6; i++) table['a' + i] = 10 + i;

    struct bn_stream out = {.width = width};
    /* Z85 validates each 30 KiB block before writing any part of it. */
    unsigned char input[30 * 1024];
    int z85_encode = fmt == BN_Z85 && !decode;
    unsigned char pending[5];
    int held = 0;
    int step = fmt <= BN_URL ? 6 : fmt <= BN_HEX32 ? 5 : fmt == BN_16 ? 4 : 1;
    int block = step == 6 ? 4 : step == 5 ? 8 : 1;
    unsigned mask = (1u << step) - 1, bits = 0;
    int left = 0, count = 0, pad = 0, invalid = 0;
    uint64_t z = 0;
    for (;;) {
        size_t n = 0;
        do {
            ssize_t got = read(fd, input + n, sizeof input - n);
            if (got < 0 && errno == EINTR) continue;
            if (got < 0) {
                builtin_error("read error: %s", strerror(errno));
                return 1;
            }
            if (!got) break;
            n += got;
            if (!z85_encode) break;
        } while (n < sizeof input);
        if (!n) break;
        if (z85_encode && n % 4) goto bad;
        for (size_t i = 0; i < n; i++) {
            unsigned c = input[i];
            int d = table[c];
            if (decode && (c == '\n' || (ignore && d < 0 && !(block > 1 && c == '=')))) continue;
            if (fmt == BN_Z85) {
                if (decode) {
                    if (d < 0) goto bad;
                    z = z * 85 + d;
                    if (++count < 5) continue;
                    if (z > UINT32_MAX) goto bad;
                    for (int j = 24; j >= 0; j -= 8) bn_byte(&out, z >> j);
                } else {
                    z = (z << 8) | c;
                    if (++count < 4) continue;
                    char digits[5];
                    for (int j = 4; j >= 0; j--) { digits[j] = alphabet[z % 85]; z /= 85; }
                    for (int j = 0; j < 5; j++) bn_symbol(&out, digits[j]);
                }
                count = 0;
                z = 0;
            } else if (!decode) {
                bits = (bits << 8) | (fmt == BN_LSB ? bn_reverse(c) : c);
                left += 8;
                while (left >= step) {
                    left -= step;
                    bn_symbol(&out, alphabet[(bits >> left) & mask]);
                    count = (count + 1) % block;
                }
            } else if (block > 1 && c == '=') {
                if (!pad) {
                    if (!count) goto bad;
                    pad = block - count;
                }
                if (!--pad) {
                    if (left >= step || (bits & ((1u << left) - 1))) goto bad;
                    left = count = 0;
                    bits = 0;
                }
            } else {
                if (d < 0 || pad) goto bad;
                bits = (bits << step) | d;
                left += step;
                count = (count + 1) % block;
                if (left >= 8) {
                    left -= 8;
                    c = (bits >> left) & 255;
                    if (step == 5) pending[held++] = c;
                    else bn_byte(&out, fmt == BN_LSB ? bn_reverse(c) : c);
                }
            }
            if (held && !count) {
                for (int j = 0; j < held; j++) bn_byte(&out, pending[j]);
                held = 0;
            }
        }
        if (out.failed) return 1;
    }
    if (fmt == BN_Z85 && count) invalid = 1;
    if (decode) {
        /* A short Base32 group ending in padding is never committed.
           Unpadded input can still supply complete bytes at EOF. */
        if (pad) held = 0;
        if (pad || left >= step || (bits & ((1u << left) - 1))) invalid = 1;
    } else {
        if (left) {
            bn_symbol(&out, alphabet[(bits << (step - left)) & mask]);
            for (int j = count + 1; j < block; j++) bn_symbol(&out, '=');
        }
        if (out.column) bn_byte(&out, '\n');
    }
    goto finish;
bad:
    invalid = 1;
finish:
    for (int j = 0; j < held; j++) bn_byte(&out, pending[j]);
    bn_flush(&out);
    if (invalid) {
        if (!decode && fmt == BN_Z85)
            builtin_error("invalid input (length must be multiple of 4 characters)");
        else builtin_error("invalid input");
    }
    return invalid || out.failed;
}

static int bn_main(WORD_LIST *list, int fixed)
{
    int fmt = fixed ? BN_32 : 0, decode = 0, ignore = 0, rc = 1, opt;
    size_t width = 76;
    const char *name = fixed ? "base32" : "basenc";
    bos_getopt g;
    bos_getopt_init(&g, bos_shim_prog_name(name), "diw:",
                    bn_options + (fixed ? BN_Z85 - BN_64 + 1 : 0), list);
    while ((opt = bos_getopt_next(&g)) != -1) {
        if (opt >= BN_64 && opt <= BN_Z85) fmt = opt;
        else if (opt == 'd') decode = 1;
        else if (opt == 'i') ignore = 1;
        else if (opt == 'w') {
            char *end;
            errno = 0;
            intmax_t v = strtoimax(g.optarg, &end, 10);
            if (*end || end == g.optarg || v < 0) {
                char *q = bos_quote(g.optarg);
                builtin_error("invalid wrap size: %s", q ? q : g.optarg);
                free(q);
                goto done;
            }
            width = errno == ERANGE || v > PTRDIFF_MAX ? 0 : (size_t)v;
        } else if (opt == BOS_OPT_HELP || opt == BOS_OPT_VERSION) {
            if (opt == BOS_OPT_VERSION) printf("%s (bash-os)\n", name);
            else {
                printf("Usage: %s %s[-di] [-w COLS] [FILE]\n", name, fixed ? "" : "ENCODING ");
                if (!fixed) puts("Select --base64, --base64url, --base32, --base32hex, --base16, --base2msbf, --base2lsbf or --z85.");
                puts("Decode with -d, skip stray symbols with -i and disable wrapping with -w0.");
            }
            rc = fflush(stdout) != 0;
            goto done;
        } else goto done;
    }
    if (!fmt) {
        builtin_error("missing encoding type");
        bos_shim_try_help(name);
        goto done;
    }
    if (g.noperands > 1) {
        char *q = bos_quote(g.operands[1]);
        builtin_error("extra operand %s", q ? q : g.operands[1]);
        free(q);
        bos_shim_try_help(name);
        goto done;
    }
    const char *file = g.noperands ? g.operands[0] : "-";
    int standard = !strcmp(file, "-");
    int fd = standard ? 0 : open(file, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        builtin_error("%s: %s", file, strerror(errno));
        goto done;
    }
    rc = bn_convert(fd, fmt, decode, ignore, width);
    if (!standard && close(fd)) rc = 1;
done:
    bos_getopt_free(&g);
    return rc;
}
#endif
