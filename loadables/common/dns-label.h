/* SPDX-License-Identifier: MIT */
/* Names with other letters than ASCII, in the form that DNS has them in. */
#ifndef BASHOS_DNS_LABEL_H
#define BASHOS_DNS_LABEL_H

#include <limits.h>
#include <stddef.h>
#include <string.h>

/* The label of N bytes at S as DNS has it, into OUT of SIZE bytes: as it is,
   or in the form of RFC 3492 behind "xn--" when it has other letters than
   ASCII. Returns the length, or -1. */
static int
bos_dns_label (const char *s, size_t n, char *out, size_t size)
{
  static const char digit[] = "abcdefghijklmnopqrstuvwxyz0123456789";
  unsigned code[64];
  size_t count = 0, plain = 0, used = 0;
  for (size_t i = 0; i < n; count++)
    {
      unsigned char b = (unsigned char) s[i++];
      int more = b < 0x80 ? 0 : (b & 0xE0) == 0xC0 ? 1 : (b & 0xF0) == 0xE0 ? 2 : (b & 0xF8) == 0xF0 ? 3 : -1;
      if (more < 0 || count == 64 || i + (size_t) more > n) return -1;
      code[count] = more ? b & (0x3Fu >> more) : b;
      while (more--) code[count] = code[count] << 6 | ((unsigned char) s[i++] & 0x3F);
      plain += code[count] < 0x80;
    }
  if (size < 80 || n > 250) return -1;
  if (plain != count) { memcpy (out, "xn--", 4); used = 4; }
  for (size_t i = 0; i < count; i++)
    if (code[i] < 0x80 && used < size) out[used++] = (char) code[i];
  if (plain == count) return (int) used;
  if (plain) out[used++] = '-';
  unsigned next = 0x80, delta = 0, bias = 72;
  for (size_t done = plain; done < count; next++, delta++)
    {
      unsigned least = UINT_MAX;
      for (size_t i = 0; i < count; i++)
        if (code[i] >= next && code[i] < least) least = code[i];
      delta += (least - next) * (unsigned) (done + 1);
      next = least;
      for (size_t i = 0; i < count; i++)
        {
          if (code[i] < next) delta++;
          if (code[i] != next) continue;
          unsigned q = delta;
          for (unsigned k = 36;; k += 36)
            {
              unsigned t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
              if (used + 1 >= size) return -1;
              if (q < t) break;
              out[used++] = digit[t + (q - t) % (36 - t)];
              q = (q - t) / (36 - t);
            }
          out[used++] = digit[q];
          /* How large the next step will be, from this one. */
          delta = done == plain ? delta / 700 : delta / 2;
          delta += delta / (unsigned) (done + 1);
          for (bias = 0; delta > 455; bias += 36) delta /= 35;
          bias += 36 * delta / (delta + 38);
          delta = 0;
          done++;
        }
    }
  return (int) used;
}

#endif
