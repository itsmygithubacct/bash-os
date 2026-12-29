/* SPDX-License-Identifier: MIT */
/* What liblzma before 5.6 does not have; Ubuntu 24.04 builds with 5.4. */
#ifndef BASHOS_LZMA_OLDER_H
#define BASHOS_LZMA_OLDER_H

#include <lzma.h>
#include <stdint.h>

/* The number in the file format. An older library refuses such a filter. */
#ifndef LZMA_FILTER_RISCV
#  define LZMA_FILTER_RISCV LZMA_VLI_C(0x0B)
#endif

/* xz's default block size for CHAIN, UINT64_MAX when it has none.
   liblzma before 5.6 does not export it; the documented rule is three
   times the LZMA2 dictionary, and at least 1 MiB. */
static inline uint64_t
bos_lzma_block_size (const lzma_filter *chain)
{
#if LZMA_VERSION >= UINT32_C(50060002)
    return lzma_mt_block_size (chain);
#else
    for (; chain->id != LZMA_VLI_UNKNOWN; chain++)
        if (chain->id == LZMA_FILTER_LZMA2) {
            uint64_t size = (uint64_t) ((const lzma_options_lzma *) chain->options)->dict_size * 3;
            return size > (UINT64_C(1) << 20) ? size : UINT64_C(1) << 20;
        }
    return UINT64_MAX;
#endif
}

#endif
