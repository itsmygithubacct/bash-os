/* SPDX-License-Identifier: MIT */
/* BLAKE2b output size is part of the hash initialization. */
#include <config.h>
#include "loadables.h"
#include "_monocypher_monocypher.h"

#define SUM_NAME "b2sum"
#define SUM_TAG "BLAKE2b"
#define SUM_HEX 128
#define SUM_VARIABLE_LENGTH
#define SUM_CTX crypto_blake2b_ctx
#define SUM_INIT(c) crypto_blake2b_init((c), hex_len / 2)
#define SUM_STARTS(c) 0
#define SUM_UPDATE(c, p, n) (crypto_blake2b_update((c), (p), (n)), 0)
#define SUM_FINISH(c, p) (crypto_blake2b_final((c), (p)), 0)
#define SUM_FREE(c) crypto_wipe((c), sizeof *(c))
#include "sum-file.h"

int b2sum_builtin(WORD_LIST *list) { return sum_main(list); }

char *b2sum_doc[] = {
    "Compute BLAKE2b checksums or verify a checksum list with -c.",
    "Use -l BITS or --length=BITS for a byte-aligned size up to 512 bits.",
    "Use --tag for named digests and -z for NUL-terminated output.", NULL
};
struct builtin b2sum_struct = {
    "b2sum", b2sum_builtin, BUILTIN_ENABLED, b2sum_doc,
    "b2sum [-bctwz] [-l BITS] [--tag] [FILE...]", 0
};
