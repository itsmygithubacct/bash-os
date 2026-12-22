/* SPDX-License-Identifier: MIT */
/* BLAKE2b files and GNU/BSD checksum-file verification, using bundled
   Monocypher. -l picks the digest length in bits, as GNU b2sum does; in
   checking, each line's own tag or digest length decides instead. */
#include <config.h>
#include "loadables.h"
#include "_monocypher_monocypher.h"

static size_t b2_bytes = 64;
static char b2_tag[24] = "BLAKE2b";

static void
b2_set_bits (unsigned long bits)
{
    b2_bytes = bits / 8;
    if (bits == 512)
        snprintf (b2_tag, sizeof b2_tag, "BLAKE2b");
    else
        snprintf (b2_tag, sizeof b2_tag, "BLAKE2b-%lu", bits);
}

/* A checksum line names its length: "BLAKE2b-N (" when tagged, otherwise
   the number of hex digits. A length that cannot be makes the line
   malformed, through a tag and length no line matches. */
static void
b2_line_setup (const char *p)
{
    if (!strncmp (p, "BLAKE2b", 7)) {
        const char *q = p + 7;
        if (*q != '-') { b2_set_bits (512); return; }
        char *end;
        unsigned long bits = isdigit ((unsigned char) q[1]) ? strtoul (q + 1, &end, 10) : 0;
        if (bits && bits % 8 == 0 && bits <= 512 && (*end == ' ' || *end == '(')) {
            b2_set_bits (bits);
            /* keep the line's own spelling, such as BLAKE2b-512 */
            snprintf (b2_tag, sizeof b2_tag, "%.*s", (int) (end - p), p);
            return;
        }
    } else {
        size_t n = 0;
        while (isxdigit ((unsigned char) p[n])) n++;
        if (n && n % 2 == 0 && n * 4 <= 512) { b2_set_bits (n * 4); return; }
    }
    b2_set_bits (512);
    snprintf (b2_tag, sizeof b2_tag, "\001");
}

static int b2_init (crypto_blake2b_ctx *c) { (void) c; return 0; }
static int b2_starts (crypto_blake2b_ctx *c) { crypto_blake2b_init (c, b2_bytes); return 0; }
static int b2_update (crypto_blake2b_ctx *c, const unsigned char *d, size_t n) { crypto_blake2b_update (c, d, n); return 0; }
static int b2_finish (crypto_blake2b_ctx *c, unsigned char *h) { crypto_blake2b_final (c, h); return 0; }
static void b2_free (crypto_blake2b_ctx *c) { (void) c; }

enum { B2_OPT_LENGTH = 0x4000 };

#define SUM_NAME "b2sum"
#define SUM_TAG b2_tag
#define SUM_FORMAT_NAME "BLAKE2b"
#define SUM_HEX ((int) b2_bytes * 2)
#define SUM_CTX crypto_blake2b_ctx
#define SUM_INIT(c) b2_init (c)
#define SUM_STARTS(c) b2_starts (c)
#define SUM_UPDATE b2_update
#define SUM_FINISH b2_finish
#define SUM_FREE b2_free
#define SUM_SHORTOPTS "bctwzl:"
#define SUM_EXTRA_LONGOPTS { "length", BOS_REQ_ARG, 'l' },
#define SUM_LINE_SETUP(p) b2_line_setup (p)
/* GNU: digits only; 0 and lengths past 512 mean 512; others must be a
   multiple of 8. */
#define SUM_EXTRA_CASES \
        case 'l': { \
            const char *a = g.optarg; char *end; \
            unsigned long bits = 0; \
            if (!a || !isdigit ((unsigned char) *a) || (bits = strtoul (a, &end, 10), *end)) { \
                builtin_error ("invalid length: %s", bos_q (a ? a : "")); rc = 1; goto done; } \
            if (bits == 0 || bits > 512) bits = 512; \
            if (bits % 8) { \
                builtin_error ("invalid length: %s", bos_q (a)); \
                builtin_error ("length is not a multiple of 8"); rc = 1; goto done; } \
            b2_set_bits (bits); break; }
#include "sum-file.h"

int b2sum_builtin (WORD_LIST *list) { b2_set_bits (512); return sum_main (list); }

char *b2sum_doc[] = {
    "Print BLAKE2b checksums or verify GNU/BSD checksum files with -c.",
    "-l BITS picks a shorter digest; -b/-t select the marker; --tag selects BSD",
    "output; -z ends records with NUL.",
    "Verification: --quiet, --status, --strict, --warn, --ignore-missing.", NULL
};
struct builtin b2sum_struct = {
    "b2sum", b2sum_builtin, BUILTIN_ENABLED, b2sum_doc,
    "b2sum [-bctwz] [-l BITS] [--tag] [FILE...]", 0
};
