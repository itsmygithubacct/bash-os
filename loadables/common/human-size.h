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

static inline char *
bos_human_size (uint64_t bytes, int how, char *text, size_t room)
{
    int power = 0;
    while (power < 6 && bytes >> (10 * (power + 1)))
        power++;
    int shift = 10 * power;
    uint64_t whole = bytes >> shift, rest = bytes - (whole << shift), tenths = 0;
    if (shift) {
        /* One decimal, a half goes up. In two parts, as the product of a
           large rest does not fit in 64 bits. */
        tenths = ((rest >> 8) * 10 + ((rest & 255) * 10 >> 8) + ((uint64_t) 1 << (shift - 9))) >> (shift - 8);
        whole += tenths / 10;
        tenths %= 10;
    }
    struct lconv *local = localeconv ();
    const char *point = local && local->decimal_point && *local->decimal_point ? local->decimal_point : ".";
    char decimal[32] = "";
    if (tenths)
        snprintf (decimal, sizeof decimal, "%s%d", point, (int) tenths);
    snprintf (text, room, "%llu%s%s%c%s", (unsigned long long) whole, decimal,
              how & BOS_SIZE_SPACE ? " " : "", "BKMGTPE"[power],
              how & BOS_SIZE_LONG && power ? "iB" : "");
    return text;
}
#endif
