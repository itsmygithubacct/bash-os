/* SPDX-License-Identifier: MIT */
/* SHA-1 files and GNU/BSD checksum-file verification, using bundled mbedTLS. */
#include <config.h>
#include "loadables.h"
#include "_mbedtls_sha1.h"

#define SUM_NAME "sha1sum"
#define SUM_TAG "SHA1"
#define SUM_HEX 40
#define SUM_CTX mbedtls_sha1_context
#define SUM_INIT mbedtls_sha1_init
#define SUM_STARTS(c) mbedtls_sha1_starts((c))
#define SUM_UPDATE mbedtls_sha1_update
#define SUM_FINISH mbedtls_sha1_finish
#define SUM_FREE mbedtls_sha1_free
#include "sum-file.h"

int sha1sum_builtin(WORD_LIST *list) { return sum_main(list); }

char *sha1sum_doc[] = {
    "Print SHA-1 checksums or verify GNU/BSD checksum files with -c.",
    "-b/-t select the marker; --tag selects BSD output; -z ends records with NUL.",
    "Verification: --quiet, --status, --strict, --warn, --ignore-missing.", NULL
};
struct builtin sha1sum_struct = {
    "sha1sum", sha1sum_builtin, BUILTIN_ENABLED, sha1sum_doc,
    "sha1sum [-bctwz] [--tag] [FILE...]", 0
};
