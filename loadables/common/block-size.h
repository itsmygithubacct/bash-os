/* SPDX-License-Identifier: MIT */
/* block-size.h — the SIZE argument of df and du's -B and --block-size, and of
 * the variables that stand in for them.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */
#ifndef BOS_BLOCK_SIZE_H
#define BOS_BLOCK_SIZE_H

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sized-number.h"


struct bos_block_size {
    int human;                  /* 1024 or 1000 for "human-readable" and "si" */
    uint64_t size;              /* bytes in a block otherwise */
    char unit[4];               /* printed after each amount */
    int group;                  /* a leading ': group the digits */
};

/* GNU's SIZE for -B, --block-size and the DF_BLOCK_SIZE, DU_BLOCK_SIZE,
   BLOCK_SIZE and BLOCKSIZE variables (coreutils manual, "Block size", and observed
   coreutils 9.7): a leading ' asks for digit grouping (digit-group.h). Then
   "human-readable" or "si" (or the start of either), or a positive integer (C
   notation: 0x10 and 010 work) and/or a unit letter K, M, G, T, P or E
   (k, m, g and t also), powers of 1024, followed by "B" for powers of 1000
   or "iB" for powers of 1024. A unit without a number also names the
   suffix printed after each amount ("K", "kB", "MiB"). Returns 0, or -1
   for an invalid argument, -2 for an invalid suffix, -3 for a size that
   does not fit in 64 bits. */
static inline int
bos_parse_block_size (const char *arg, struct bos_block_size *o)
{
    static const char units[] = "kKmMgGtTpPeEzZyY";
    uintmax_t n;

    if (!arg)
        return -1;
    o->group = *arg == '\'';
    if (o->group)
        arg++;
    o->human = 0;
    if (*arg && (!strncmp ("human-readable", arg, strlen (arg))
                 || !strncmp ("si", arg, strlen (arg)))) {
        o->human = arg[0] == 'h' ? 1024 : 1000;
        return 0;
    }
    int r = bos_sized_number (arg, 0, units, &n);
    if (r == BOS_SIZED_INVALID || !n)
        return BOS_SIZED_INVALID;       /* "0K", "08" and "0x" too: zero comes first */
    if (r)
        return r;
    o->size = n;
    o->unit[0] = '\0';
    if (strchr (units, *arg)) {
        int si = arg[1] == 'B';
        snprintf (o->unit, sizeof o->unit, "%c%s", si && toupper ((unsigned char) *arg) == 'K'
                  ? 'k' : toupper ((unsigned char) *arg), arg + 1);
    }
    return 0;
}

/* -B/--block-size SIZE: GNU's three diagnostics (plain quotes, no Try line), status 1. */
static inline int
bos_block_size_arg (const char *arg, const char *opt, struct bos_block_size *o)
{
    int r = bos_parse_block_size (arg, o);
    return r ? bos_sized_error (r, opt, arg) : 0;
}

#endif
