/* SPDX-License-Identifier: MIT */
/* human-size.h: a number of bytes as the commands of util-linux show it: the
   largest unit that fits, and one decimal where that is not 0. */
#ifndef BASHOS_HUMAN_SIZE_H
#define BASHOS_HUMAN_SIZE_H

#include <locale.h>
#include <stdint.h>
#include <stdio.h>

enum { BOS_SIZE_LONG = 1,       /* KiB and not K */
       BOS_SIZE_SPACE = 2 };    /* a blank before the unit */

/* BYTES in the largest unit that fits: whole ones, and the rest in 1/TIMES, where
   a half goes up. Returns the power of 1024. TIMES is at most 100. */
static inline int
bos_size_split (uint64_t bytes, unsigned times, uint64_t *whole, unsigned *part)
{
    int power = 0;
    while (power < 6 && bytes >> (10 * (power + 1)))
        power++;
    int shift = 10 * power;
    *whole = bytes >> shift;
    *part = 0;
    if (shift) {
        /* The product has more than 64 bits, so its last 8 are taken off early. */
        uint64_t rest = bytes - (*whole << shift);
        rest = ((rest >> 8) * times + ((rest & 255) * times >> 8) + ((uint64_t) 1 << (shift - 9))) >> (shift - 8);
        *whole += rest / times;
        *part = rest % times;
    }
    return power;
}

static inline char *
bos_human_size (uint64_t bytes, int how, char *text, size_t room)
{
    uint64_t whole;
    unsigned tenths;
    int power = bos_size_split (bytes, 10, &whole, &tenths);
    struct lconv *local = localeconv ();
    const char *point = local && local->decimal_point && *local->decimal_point ? local->decimal_point : ".";
    char decimal[32] = "";
    if (tenths)
        snprintf (decimal, sizeof decimal, "%s%u", point, tenths);
    snprintf (text, room, "%llu%s%s%c%s", (unsigned long long) whole, decimal,
              how & BOS_SIZE_SPACE ? " " : "", "BKMGTPE"[power],
              how & BOS_SIZE_LONG && power ? "iB" : "");
    return text;
}
#endif
