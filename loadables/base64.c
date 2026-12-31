/* SPDX-License-Identifier: MIT */
/* GNU-compatible base64 command; bashbase64 retains its unwrapped default. */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include "loadables.h"
#include "utility-signal.h"
#include "name-error.h"
#include "base64-codec.h"
#include "base64.h"
#include "shim-prog-name.h"
#include "gnu-longopt.h"

/* Two or three sextets leave four or two unused low bits. GNU rejects
   nonzero fill bits but retains the bytes decoded before the error. */
static int nonzero_tail(unsigned bits, int count)
{
    return (count == 2 && (bits & 15)) || (count == 3 && (bits & 3));
}

/* Decode incrementally, including concatenated padded groups. Only LF is
   ignored without -i. Emit each completed byte even if a later byte is bad. */
static int base64_decode(int fd, int ignore)
{
    unsigned char input[16384], output[16384];
    size_t used = 0;
    unsigned bits = 0;
    int count = 0, need_pad = 0, invalid = 0, newline = 0;
    for (;;) {
        ssize_t n = read(fd, input, sizeof input);
        if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (n < 0) { builtin_error("read error: %s", strerror(errno)); return 1; }
        if (!n) break;
        for (ssize_t i = 0; i < n; i++) {
            if (!count && !need_pad) {
                size_t whole = bos_base64_groups(input + i, (size_t)(n - i), output + used, 0);
                used += whole / 4 * 3;
                if (whole) newline = 0;
                if ((i += (ssize_t)whole) == n) break;
            }
            unsigned char c = input[i];
            newline = c == '\n';
            if (newline) continue;
            int value = bos_base64_value(c, 0);
            if (value < 0 && c != '=' && ignore) continue;
            if (need_pad) {
                if (c != '=') { invalid = 1; break; }
                need_pad = count = 0;
                continue;
            }
            if (c == '=') {
                if (nonzero_tail(bits, count)) { invalid = 1; break; }
                if (count == 2) need_pad = 1;
                else if (count == 3) count = 0;
                else { invalid = 1; break; }
                continue;
            }
            if (value < 0) { invalid = 1; break; }
            bits = (bits << 6) | (unsigned)value;
            count++;
            if (count >= 2) output[used++] = (unsigned char)(bits >> (8 - 2 * count));
            if (count == 4) count = 0;
        }
        if (b64_write_all(1, (const char *)output, used) < 0) return 1;
        used = 0;
        if (invalid) break;
    }
    /* "YQ=" at the end of a line: GNU takes the padding as whole. */
    if (newline && !ignore) need_pad = 0;
#ifdef BASHOS_BASE64_REQUIRE_PADDING
    if (count) invalid = 1;
#endif
    if (invalid || need_pad || count == 1 || nonzero_tail(bits, count)) {
        builtin_error("invalid input");
        return 1;
    }
    return 0;
}

/* Use the signed index range of 64-bit Debian on all targets. */
static int base64_width(const char *s, uint64_t *width)
{
    char *end;
    errno = 0;
    intmax_t n = strtoimax(s, &end, 10);
    if (end == s || *end || n < 0) return -1;
    *width = errno == ERANGE || n > INT64_MAX ? 0 : (uint64_t)n;
    return 0;
}

static const struct bos_longopt base64_longopts[] = {
    { "decode", BOS_NO_ARG, 'd' },
    { "wrap", BOS_REQ_ARG, 'w' },
    { "ignore-garbage", BOS_NO_ARG, 'i' },
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

int base64_builtin(WORD_LIST *list)
{
    int decode = 0, ignore = 0, c, rc;
    uint64_t wrap = 76;
    const char *file = NULL, *prog = bos_shim_prog_name("base64");
    bos_getopt g;

    /* glibc getopt_long scanning and diagnostics, as GNU base64: every
       option is read (wherever it is) before the operands are checked. */
    bos_getopt_init(&g, prog, "diw:", base64_longopts, list);
    while ((c = bos_getopt_next(&g)) != -1) {
        switch (c) {
        case 'd': decode = 1; break;
        case 'i': ignore = 1; break;
        case 'w':
            if (base64_width(g.optarg, &wrap) < 0) {
                char *q = bos_quote(g.optarg);
                builtin_error("invalid wrap size: %s", q ? q : g.optarg);
                free(q);
                bos_getopt_free(&g);
                return 1;
            }
            break;
        case BOS_OPT_HELP:
            bos_getopt_free(&g);
            puts("Usage: base64 [-di] [-w COLS] [FILE]\nEncode or decode FILE, or standard input. Default wrap: 76.\n-d, --decode  -i, --ignore-garbage  -w, --wrap=COLS (0 disables wrapping)");
            return fflush(stdout) ? 1 : 0;
        case BOS_OPT_VERSION:
            bos_getopt_free(&g);
            puts("base64 (bash-os) " BASHOS_VERSION); return fflush(stdout) ? 1 : 0;
        default:
            bos_getopt_free(&g);
            return 1;
        }
    }
    if (g.noperands > 1) {
        char *q = bos_quote(g.operands[1]);
        builtin_error("extra operand %s", q ? q : g.operands[1]);
        free(q);
        bos_shim_try_help("base64");
        bos_getopt_free(&g);
        return 1;
    }
    if (g.noperands) file = g.operands[0];
    int fd = !file || !strcmp(file, "-") ? 0 : open(file, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        bos_name_error (file, errno);
        bos_getopt_free(&g);
        return 1;
    }
    rc = decode ? base64_decode(fd, ignore) : b64_encode(fd, 1, 0, wrap, "read error");
    if (fd != 0 && close(fd) < 0) rc = 1;
    bos_getopt_free(&g);
    return rc;
}

char *base64_doc[] = {
    "RFC 4648 base64 with GNU wrapping, decoding and ignore-garbage options.",
    "With no FILE or FILE '-', read standard input. Default line width is 76.",
    NULL
};
struct builtin base64_struct = {
    "base64", base64_builtin, BUILTIN_ENABLED, base64_doc,
    "base64 [-di] [-w COLS] [FILE]", 0
};
