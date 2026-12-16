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

#include "gnu-quote.h"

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
    uint64_t n = 1, mult = 1, base = 1024;
    int have_number = 0, power = 0;
    char *end;

    if (!arg)
        return -1;
    o->group = *arg == '\'';
    if (o->group)
        arg++;
    const char *p = arg;
    o->human = 0;
    if (*arg && (!strncmp ("human-readable", arg, strlen (arg))
                 || !strncmp ("si", arg, strlen (arg)))) {
        o->human = arg[0] == 'h' ? 1024 : 1000;
        return 0;
    }
    while (*p == ' ' || (*p >= '\t' && *p <= '\r'))
        p++;
    if (*p == '-')
        return -1;
    if (isdigit ((unsigned char) *p) || (*p == '+' && isdigit ((unsigned char) p[1]))) {
        uintmax_t v;
        errno = 0;
        v = strtoumax (p, &end, 0);
        if (errno == ERANGE || v > UINT64_MAX)
            return -3;
        n = (uint64_t) v;
        if (n == 0)
            return -1;    /* "0K", "08" and "0x" too: zero comes first */
        have_number = 1;
        p = end;
    } else if (p != arg || !*p || !strchr ("KMGTPEZYkmgtpezy", *p)) {
        return -1;
    }
    if (*p) {
        static const char letters[] = "KMGTPEZY";
        const char *l = strchr (letters, toupper ((unsigned char) *p));
        if (!l || strchr ("pezy", *p))
            return -2;
        power = (int) (l - letters) + 1;
        p++;
        if (p[0] == 'B' && !p[1])
            base = 1000;
        else if (p[0] == 'i' && p[1] == 'B' && !p[2])
            base = 1024;
        else if (*p)
            return -2;
        for (int i = 0; i < power; i++) {
            if (mult > UINT64_MAX / base)
                return -3;
            mult *= base;
        }
    }
    if (n > UINT64_MAX / mult)
        return -3;
    o->size = n * mult;
    o->unit[0] = '\0';
    if (!have_number && power) {
        char letter = "KMGTPEZY"[power - 1];
        if (base == 1000 && letter == 'K')
            letter = 'k';
        snprintf (o->unit, sizeof o->unit, "%c%s", letter,
                  base == 1000 ? "B" : strchr (arg, 'i') ? "iB" : "");
    }
    return 0;
}

/* -B/--block-size SIZE: GNU's three diagnostics (no Try line), status 1. */
static inline int
bos_block_size_arg (const char *arg, const char *opt, struct bos_block_size *o)
{
    int r = bos_parse_block_size (arg, o);
    if (r == 0)
        return 0;
    char *q = bos_quote (arg);
    if (r == -2)
        builtin_error ("invalid suffix in %s argument %s", opt, q ? q : arg);
    else if (r == -3)
        builtin_error ("%s argument %s too large", opt, q ? q : arg);
    else
        builtin_error ("invalid %s argument %s", opt, q ? q : arg);
    free (q);
    return -1;
}

#endif
