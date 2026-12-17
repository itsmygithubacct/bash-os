/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_UCS_WIDTH_H
#define BASHOS_UCS_WIDTH_H

#include <stddef.h>
#include <stdint.h>
#include <wchar.h>

/* Characters reported as wide by Debian 13's wcwidth in C.UTF-8
   where the bundled musl reports a different width. */
static const struct { uint32_t first, last; } bos_wide_ranges[] = {
    { 0x2630, 0x2637 },
    { 0x268A, 0x268F },
    { 0x2FFC, 0x2FFF },
    { 0x31BB, 0x31BF },
    { 0x31E4, 0x31E5 },
    { 0x31EF, 0x31EF },
    { 0x3248, 0x324F },
    { 0x4DC0, 0x4DFF },
    { 0x16FF0, 0x16FF1 },
    { 0x18AF3, 0x18CD5 },
    { 0x18CFF, 0x18D08 },
    { 0x1AFF0, 0x1AFF3 },
    { 0x1AFF5, 0x1AFFB },
    { 0x1AFFD, 0x1AFFE },
    { 0x1B11F, 0x1B122 },
    { 0x1B132, 0x1B132 },
    { 0x1B155, 0x1B155 },
    { 0x1D300, 0x1D356 },
    { 0x1D360, 0x1D376 },
    { 0x1F6D6, 0x1F6D7 },
    { 0x1F6DC, 0x1F6DF },
    { 0x1F6FB, 0x1F6FC },
    { 0x1F7F0, 0x1F7F0 },
    { 0x1F90C, 0x1F90C },
    { 0x1F972, 0x1F972 },
    { 0x1F977, 0x1F979 },
    { 0x1F9A3, 0x1F9A4 },
    { 0x1F9AB, 0x1F9AD },
    { 0x1F9CB, 0x1F9CC },
    { 0x1FA74, 0x1FA77 },
    { 0x1FA7B, 0x1FA7C },
    { 0x1FA83, 0x1FA89 },
    { 0x1FA8F, 0x1FA8F },
    { 0x1FA96, 0x1FAC6 },
    { 0x1FACE, 0x1FADC },
    { 0x1FADF, 0x1FAE9 },
    { 0x1FAF0, 0x1FAF8 },
};

static inline int
bos_wcwidth (wchar_t wc)
{
    int width = wcwidth (wc);
    if (width == 2 || wc < 0x2630)
        return width;

    uint32_t cp = (uint32_t) wc;
    size_t lo = 0, hi = sizeof bos_wide_ranges / sizeof bos_wide_ranges[0];
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (cp < bos_wide_ranges[mid].first)
            hi = mid;
        else if (cp > bos_wide_ranges[mid].last)
            lo = mid + 1;
        else
            return 2;
    }
    return width;
}

#endif
