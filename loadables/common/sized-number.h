/* SPDX-License-Identifier: MIT */
/* A count with a unit, as coreutils and diffutils read it ("10", "0x10", "2K",
   "3MB", "4GiB", "b"). Written for bash-os from the coreutils manual ("Block
   size") and observed behaviour. */
#ifndef BOS_SIZED_NUMBER_H
#define BOS_SIZED_NUMBER_H
#include "runtime.h"
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <string.h>

enum { BOS_SIZED_INVALID = -1, BOS_SIZED_SUFFIX = -2, BOS_SIZED_LARGE = -3 };

/* The number of TEXT in *OUT, and 0; or one of the values above. A number that
   does not fit leaves UINTMAX_MAX in *OUT, for commands that take it as "all",
   and one with a wrong suffix the digits before it.
   BASE is that of strtoumax(3); UNITS are the letters this command knows. A
   letter alone means one of it. K, M and so on are powers of 1024, also as KiB,
   and of 1000 as KB; b is 512, B is 1024, w is 2 and c is 1. */
BOS_SHARED int bos_sized_number (const char *text, int base, const char *units, uintmax_t *out);

/* Say what is wrong with ARG, the argument of OPTION ("-S"). Returns -1. */
BOS_SHARED int bos_sized_error (int wrong, const char *option, const char *arg);

#ifdef BOS_BODIES
BOS_SHARED int
bos_sized_number (const char *text, int base, const char *units, uintmax_t *out)
{
  static const char powers[] = "KMGTPEZYRQ";
  const char *p = text;
  char *end;
  int large = 0, power = 0;
  uintmax_t unit = 1024;

  while (isspace ((unsigned char) *p)) p++;
  if (*p == '-')
    return BOS_SIZED_INVALID;
  errno = 0;
  *out = strtoumax (p, &end, base);
  if (end != p)
    large = errno == ERANGE;
  else if (*text && strchr (units, *text))
    *out = 1, end = (char *) text;
  else
    return BOS_SIZED_INVALID;
  if (*end)
    {
      const char *letter = strchr (powers, strchr ("kmgt", *end) ? toupper ((unsigned char) *end) : *end);
      if (!strchr (units, *end))
        return BOS_SIZED_SUFFIX;
      if (letter)
        {
          power = (int) (letter - powers) + 1;
          if (end[1] == 'B') unit = 1000, end++;
          else if (end[1] == 'i' && end[2] == 'B') end += 2;
        }
      else if (strchr ("bwB", *end))
        power = 1, unit = *end == 'b' ? 512 : *end == 'w' ? 2 : 1024;
      else if (*end != 'c')
        return BOS_SIZED_SUFFIX;        /* 'p' of df and du: known, without a meaning */
      if (end[1])
        return BOS_SIZED_SUFFIX;
    }
  while (power--)
    if (__builtin_mul_overflow (*out, unit, out))
      large = 1;
  if (large)
    *out = UINTMAX_MAX;
  return large ? BOS_SIZED_LARGE : 0;
}

BOS_SHARED int
bos_sized_error (int wrong, const char *option, const char *arg)
{
  builtin_error (wrong == BOS_SIZED_SUFFIX ? "invalid suffix in %s argument '%s'"
                 : wrong == BOS_SIZED_LARGE ? "%s argument '%s' too large" : "invalid %s argument '%s'", option, arg);
  return -1;
}
#endif
#endif
