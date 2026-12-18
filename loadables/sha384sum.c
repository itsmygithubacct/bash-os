/* SPDX-License-Identifier: MIT */
/* SHA-384 files and GNU/BSD checksum-file verification, using bundled mbedTLS. */
#include <config.h>
#include "loadables.h"
#include "_mbedtls_sha512.h"

#define SUM_NAME "sha384sum"
#define SUM_TAG "SHA384"
#define SUM_HEX 96
#define SUM_CTX mbedtls_sha512_context
#define SUM_INIT mbedtls_sha512_init
#define SUM_STARTS(c) mbedtls_sha512_starts((c), 1)
#define SUM_UPDATE mbedtls_sha512_update
#define SUM_FINISH mbedtls_sha512_finish
#define SUM_FREE mbedtls_sha512_free
#include "sum-file.h"

int sha384sum_builtin(WORD_LIST *list) { return sum_main(list); }

char *sha384sum_doc[] = {
    "Print SHA-384 checksums or verify GNU/BSD checksum files with -c.",
    "-b/-t select the marker; --tag selects BSD output; -z ends records with NUL.",
    "Verification: --quiet, --status, --strict, --warn, --ignore-missing.", NULL
};
struct builtin sha384sum_struct = {
    "sha384sum", sha384sum_builtin, BUILTIN_ENABLED, sha384sum_doc,
    "sha384sum [-bctwz] [--tag] [FILE...]", 0
};
