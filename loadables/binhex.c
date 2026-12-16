/* binhex.c — hex-encode/decode a byte stream. Loadable for bash.
 *
 * Bash variables are C strings; storing a NUL byte truncates the
 * value. That cuts off whole classes of binary processing in pure
 * bash. binhex sidesteps the limit by operating on FILE DESCRIPTORS
 * (read(2)/write(2), no variable in the byte path) and producing
 * NUL-free ASCII (lowercase hex) output that IS storable.
 *
 * Encode (default):
 *     binhex < bin > hex
 *     hexvar=$(binhex bin)
 *
 * Decode (-d):
 *     binhex -d < hex > bin
 *     printf '%s' "$hexvar" | binhex -d > bin
 *
 * Part of a file (encode only), without reading what comes before:
 *     binhex -s 3221225472 -n 16 disk.img   # 16 bytes at 3 GiB
 *     binhex -s -4 disk.img                 # the last 4 bytes
 *     binhex -v start -s -4 -n 0 disk.img   # start=offset of those bytes
 * Offsets and counts are 64-bit. A seekable input is positioned with
 * lseek(2); a pipe is read through. Status 3: the input cannot be
 * positioned there (a pipe that ends first, -s -N on a pipe or before
 * the start of the file).
 *
 * Format: lowercase hex, 2 chars per byte, no separators, no
 * line wrapping. Space, tab, CR, and LF, plus one leading
 * "0x"/"0X", are tolerated on decode. One non-hex character is
 * skipped. Two adjacent non-hex characters discard the rest of
 * the line, as in xxd -r -p. A trailing nibble is ignored once
 * a byte has been written. Input that never forms a byte fails.
 *
 * Companion docs:
 *     /docs/bash/NUL-LIMIT.txt — why this exists
 *
 * --- LICENSE ---
 * MIT License
 *
 * Copyright (c) 2026 bash_linux contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * Note: when compiled and statically linked into GNU Bash, the resulting
 * combined binary is a derivative work of bash and is governed by GPL-3+
 * (bash's license). MIT for this source file is GPL-3+-compatible, so
 * the binary's GPL-3+ status is unchanged. The MIT grant lets anyone
 * lift this file into a non-GPL project independently of our build.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>

#include "loadables.h"
#include "unwind_prot.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <stdint.h>

/* Largest value of the (64-bit) off_t, without relying on a typemax
   header that loadables do not see. */
#define BINHEX_OFF_MAX \
  ((off_t) ((((uintmax_t) 1) << (sizeof (off_t) * 8 - 1)) - 1))

/* Status for an input that cannot be positioned at the asked offset. */
#define BINHEX_CANNOT_SEEK 3

#define BUFSZ 4096
static const char hexdigits[16] = "0123456789abcdef";

/* Encode bytes from `in_fd` to `out_fd` as 2-char-per-byte lowercase hex;
   with `limit` >= 0 stop after that many bytes. Data is streamed BUFSZ
   bytes at a time. Returns 0 on success, 1 on read/write error. */
static int
binhex_encode (int in_fd, int out_fd, off_t limit)
{
  unsigned char inbuf[BUFSZ];
  char outbuf[2 * BUFSZ];
  ssize_t n;
  size_t i, o, want;

  for (;;)
    {
      if (limit == 0)
        return 0;
      want = BUFSZ;
      if (limit > 0 && limit < (off_t) BUFSZ)
        want = (size_t) limit;
      n = read (in_fd, inbuf, want);
      if (n < 0)
        {
          if (errno == EINTR) { QUIT; continue; }
          builtin_error ("read: %s", strerror (errno));
          return 1;
        }
      if (n == 0)
        return 0;
      if (limit > 0)
        limit -= n;
      for (i = 0, o = 0; i < (size_t)n; i++)
        {
          outbuf[o++] = hexdigits[(inbuf[i] >> 4) & 0xf];
          outbuf[o++] = hexdigits[inbuf[i] & 0xf];
        }
      /* Loop write to handle short writes / EINTR. */
      char *p = outbuf;
      size_t left = o;
      while (left > 0)
        {
          ssize_t w = write (out_fd, p, left);
          if (w < 0)
            {
              if (errno == EINTR) { QUIT; continue; }
              /* "write error: REASON"; in a command script (xxd) this
                 also fails the script with that command's status. */
              sh_wrerror ();
              return 1;
            }
          p += w;
          left -= (size_t)w;
        }
    }
}

/* Map a hex digit to its 0..15 value. Returns -1 on invalid char.
   ASCII-locale only (we don't deal with EBCDIC). */
static int
hexval (int c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* Push one character into the xxd -r -p nibble window.
   n1 is the newest value, n2 the previous, n3 the one before.
   vim huntype(HEX_POSTSCRIPT) starts at n1=-1, n2=0, n3=0, ign_garb=1.
   Leading non-hex shifts that window but is otherwise ignored.
   After data has started, n1/n2/n3 all negative means two adjacent
   non-hex characters: the caller discards the rest of the line. */
static void
binhex_feed (int c, int *n1, int *n2, int *n3, int *ign_garb,
             unsigned char *out, size_t *o, int *emitted, int *bad,
             int *saw_digit, int *skip)
{
  int v;

  *n3 = *n2;
  *n2 = *n1;
  v = hexval (c);
  *n1 = v;
  if (v < 0 && *ign_garb)
    {
      *bad = 1;
      return;
    }
  *ign_garb = 0;
  if (v < 0)
    *bad = 1;
  else
    *saw_digit = 1;
  if (*n2 >= 0 && *n1 >= 0)
    {
      out[(*o)++] = (unsigned char)((*n2 << 4) | *n1);
      *n1 = -1;
      *emitted = 1;
    }
  else if (*n1 < 0 && *n2 < 0 && *n3 < 0)
    *skip = 1;
}

/* Decode hex from `in_fd` to bytes on `out_fd`.
   Space, tab, CR, and LF never enter the nibble window. One leading
   0x/0X is stripped; xxd itself does not do that. One non-hex character
   is skipped. Two adjacent non-hex characters discard the rest of the
   line, matching xxd -r -p. A trailing nibble is ignored once a byte
   was written. Input that never forms a byte still fails.
   Returns 0 on success. */
static int
binhex_decode (int in_fd, int out_fd)
{
  char inbuf[BUFSZ];
  unsigned char outbuf[BUFSZ + 1];
  ssize_t n;
  size_t i, o;
  int n1 = -1, n2 = 0, n3 = 0, ign_garb = 1;
  int saw_nonws = 0;    /* for 0x prefix detection — only at the start */
  int prev_zero = 0;    /* saw a leading '0' that might begin "0x" */
  int emitted = 0;      /* at least one complete byte */
  int bad = 0;          /* saw a non-hex character */
  int saw_digit = 0;    /* saw a hex digit that entered the window */
  int skip = 0;         /* discard through the next newline */

  for (;;)
    {
      n = read (in_fd, inbuf, BUFSZ);
      if (n < 0)
        {
          if (errno == EINTR) { QUIT; continue; }
          builtin_error ("read: %s", strerror (errno));
          return 1;
        }
      if (n == 0)
        break;
      for (i = 0, o = 0; i < (size_t)n; i++)
        {
          int c = (unsigned char)inbuf[i];
          if (skip)
            {
              if (c == '\n')
                {
                  skip = 0;
                  ign_garb = 1;
                }
              continue;
            }
          if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
            continue;
          /* Strip a single leading 0x/0X if we haven't started decoding. */
          if (!saw_nonws && c == '0')
            {
              prev_zero = 1;
              saw_nonws = 1;
              continue;
            }
          if (prev_zero && (c == 'x' || c == 'X'))
            {
              prev_zero = 0;
              continue;
            }
          if (prev_zero)
            {
              /* That '0' was a real digit, not a prefix. */
              binhex_feed ('0', &n1, &n2, &n3, &ign_garb, outbuf, &o,
                           &emitted, &bad, &saw_digit, &skip);
              prev_zero = 0;
            }
          saw_nonws = 1;
          binhex_feed (c, &n1, &n2, &n3, &ign_garb, outbuf, &o,
                       &emitted, &bad, &saw_digit, &skip);
        }
      if (o > 0)
        {
          unsigned char *p = outbuf;
          size_t left = o;
          while (left > 0)
            {
              ssize_t w = write (out_fd, p, left);
              if (w < 0)
                {
                  if (errno == EINTR) { QUIT; continue; }
                  sh_wrerror ();
                  return 1;
                }
              p += w;
              left -= (size_t)w;
            }
        }
    }
  if (!emitted && (saw_digit || prev_zero || bad))
    {
      if (bad && !saw_digit && !prev_zero)
        builtin_error ("invalid hex character");
      else
        builtin_error ("odd number of hex digits in input");
      return 1;
    }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Buffered byte input and output for the codec modes (-e, -x, -r).    */
/* Read errors give status 2, write errors status 1.                   */

#define BH_OUTSZ 65536

struct bh_in
{
  int fd;
  off_t limit;                  /* bytes still to read; -1: no limit */
  size_t len, pos;
  int eof;
  unsigned char buf[BUFSZ];
};

struct bh_out
{
  int fd;
  size_t len;
  int err;
  char buf[BH_OUTSZ];
};

/* What a codec run holds. bh_release closes and frees it at the end,
   and bash's unwind-protect runs it too when QUIT longjmps out of the
   builtin, so an interrupt leaks no descriptor or buffer. */
#define BH_NMEM 6

struct bh_res
{
  int fd[2];                    /* the FILE operand, -O FILE; -1: none */
  void *mem[BH_NMEM];
};

static void
bh_release (void *arg)
{
  struct bh_res *res = (struct bh_res *) arg;
  int k;

  for (k = 0; k < 2; k++)
    if (res->fd[k] >= 0)
      {
        close (res->fd[k]);
        res->fd[k] = -1;
      }
  for (k = 0; k < BH_NMEM; k++)
    {
      free (res->mem[k]);
      res->mem[k] = NULL;
    }
}

/* (Re)allocate a buffer that bh_release frees: P is NULL or a buffer
   from here. */
static void *
bh_hold (struct bh_res *res, void *p, size_t n)
{
  int k;

  for (k = 0; k < BH_NMEM; k++)
    if (res->mem[k] == p)
      return res->mem[k] = xrealloc (p, n);
  abort ();
}

static void
bh_drop (struct bh_res *res, void *p)
{
  int k;

  for (k = 0; k < BH_NMEM; k++)
    if (res->mem[k] == p)
      {
        res->mem[k] = NULL;
        break;
      }
  free (p);
}

/* Next byte of the input, -1 at the end, -2 on a read error. */
static int
bh_getc (struct bh_in *in)
{
  ssize_t n;
  size_t want;

  if (in->pos < in->len)
    return in->buf[in->pos++];
  if (in->eof)
    return -1;
  for (;;)
    {
      if (in->limit == 0)
        {
          in->eof = 1;
          return -1;
        }
      want = BUFSZ;
      if (in->limit > 0 && in->limit < (off_t) BUFSZ)
        want = (size_t) in->limit;
      QUIT;
      n = read (in->fd, in->buf, want);
      if (n < 0)
        {
          if (errno == EINTR) { QUIT; continue; }
          builtin_error ("read: %s", strerror (errno));
          in->eof = 1;
          return -2;
        }
      if (n == 0)
        {
          in->eof = 1;
          return -1;
        }
      if (in->limit > 0)
        in->limit -= n;
      in->len = (size_t) n;
      in->pos = 1;
      return in->buf[0];
    }
}

static int
bh_write_all (int fd, const char *p, size_t left)
{
  while (left > 0)
    {
      ssize_t w = write (fd, p, left);
      if (w < 0)
        {
          if (errno == EINTR) { QUIT; continue; }
          sh_wrerror ();
          return 1;
        }
      p += w;
      left -= (size_t) w;
    }
  return 0;
}

/* After a write error the buffer is only emptied: the rest of the
   output is dropped, and the caller sees the error (and stops: every
   loop that reads input or makes output checks out->err). */
static int
bh_flush (struct bh_out *out)
{
  QUIT;
  if (!out->err && out->len > 0
      && bh_write_all (out->fd, out->buf, out->len))
    out->err = 1;
  out->len = 0;
  return out->err;
}

static inline void
bh_putc (struct bh_out *out, int c)
{
  if (out->len >= BH_OUTSZ)
    bh_flush (out);
  out->buf[out->len++] = (char) c;
}

static void
bh_putn (struct bh_out *out, const char *s, size_t n)
{
  while (n > 0)
    {
      size_t room;
      if (out->len == BH_OUTSZ)
        bh_flush (out);
      room = BH_OUTSZ - out->len;
      if (room > n)
        room = n;
      memcpy (out->buf + out->len, s, room);
      out->len += room;
      s += room;
      n -= room;
    }
}

static void
bh_puts (struct bh_out *out, const char *s)
{
  bh_putn (out, s, strlen (s));
}

/* N zero bytes, a block at a time; stops at a write error. Returns the
   number written into the buffer. */
static intmax_t
bh_zeros (struct bh_out *out, intmax_t n)
{
  static const char zero[BH_OUTSZ];
  intmax_t done = 0;

  while (done < n && !out->err)
    {
      size_t k = BH_OUTSZ - out->len;
      if (k == 0)
        {
          bh_flush (out);       /* QUIT is here, once per block */
          continue;
        }
      if ((intmax_t) k > n - done)
        k = (size_t) (n - done);
      bh_putn (out, zero, k);
      done += (intmax_t) k;
    }
  return done;
}

/* ------------------------------------------------------------------ */
/* -e ENC: the RFC 4648 and basenc(1) encodings, as basenc.sh does     */
/* them. Encoding wraps the text at -w COLS (0: one unterminated line). */
/* Decoding drops newlines; other bytes outside the alphabet are       */
/* invalid unless -i. Bytes decoded before an error are written; the   */
/* status is then 4 and nothing is printed (the caller words it).      */

#define BH_INVALID 4

enum bh_enc { E_B64, E_B64URL, E_B32, E_B32HEX, E_B16, E_B2M, E_B2L, E_Z85 };

static const struct { const char *name; enum bh_enc enc; } bh_encs[] = {
  { "base64", E_B64 }, { "base64url", E_B64URL }, { "base32", E_B32 },
  { "base32hex", E_B32HEX }, { "base16", E_B16 }, { "base2msbf", E_B2M },
  { "base2lsbf", E_B2L }, { "z85", E_Z85 }, { NULL, E_B64 }
};

static const char *
bh_alphabet (enum bh_enc e)
{
  switch (e)
    {
    case E_B64: return "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    case E_B64URL: return "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    case E_B32: return "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    case E_B32HEX: return "0123456789ABCDEFGHIJKLMNOPQRSTUV";
    case E_B16: return "0123456789ABCDEF";
    case E_Z85: return "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";
    default: return "01";
    }
}

struct bh_wrap
{
  struct bh_out *out;
  intmax_t wrap, col;
};

static inline void
bh_wputc (struct bh_wrap *w, int c)
{
  bh_putc (w->out, c);
  if (w->wrap > 0 && ++w->col == w->wrap)
    {
      bh_putc (w->out, '\n');
      w->col = 0;
    }
}

static int
bh_encode (struct bh_in *in, struct bh_out *out, enum bh_enc e, intmax_t wrap,
           struct bh_res *res)
{
  const char *a = bh_alphabet (e);
  struct bh_wrap w = { out, wrap, 0 };
  unsigned char g[5];
  int c, r = 0, k;

  if (e == E_Z85)
    {
      /* The whole input first: a length that is not a multiple of 4
         is an error with no output. */
      unsigned char *all = NULL;
      size_t n = 0, cap = 0, i;
      while ((c = bh_getc (in)) >= 0)
        {
          if (n == cap)
            {
              cap = cap ? cap * 2 : 65536;
              all = (unsigned char *) bh_hold (res, all, cap);
            }
          all[n++] = (unsigned char) c;
        }
      if (c == -2 || n % 4 != 0)
        {
          bh_drop (res, all);
          return c == -2 ? 2 : BH_INVALID;
        }
      for (i = 0; i < n && !out->err; i += 4)
        {
          unsigned long v = ((unsigned long) all[i] << 24) | ((unsigned long) all[i + 1] << 16)
                            | ((unsigned long) all[i + 2] << 8) | all[i + 3];
          bh_wputc (&w, a[v / 52200625 % 85]);
          bh_wputc (&w, a[v / 614125 % 85]);
          bh_wputc (&w, a[v / 7225 % 85]);
          bh_wputc (&w, a[v / 85 % 85]);
          bh_wputc (&w, a[v % 85]);
        }
      bh_drop (res, all);
    }
  else
    for (;;)
      {
        if (out->err)
          return 1;             /* a write failed: stop reading */
        c = bh_getc (in);
        if (c == -2)
          return 2;
        if (c >= 0)
          {
            if (e == E_B16)
              {
                bh_wputc (&w, a[c >> 4]);
                bh_wputc (&w, a[c & 15]);
                continue;
              }
            if (e == E_B2M || e == E_B2L)
              {
                for (k = 0; k < 8; k++)
                  bh_wputc (&w, '0' + ((c >> (e == E_B2M ? 7 - k : k)) & 1));
                continue;
              }
            g[r++] = (unsigned char) c;
          }
        if (e == E_B64 || e == E_B64URL)
          {
            if (r == 3 || (c < 0 && r > 0))
              {
                unsigned long v = ((unsigned long) g[0] << 16)
                                  | ((r > 1 ? (unsigned long) g[1] : 0) << 8)
                                  | (r > 2 ? g[2] : 0);
                bh_wputc (&w, a[(v >> 18) & 63]);
                bh_wputc (&w, a[(v >> 12) & 63]);
                bh_wputc (&w, r > 1 ? a[(v >> 6) & 63] : '=');
                bh_wputc (&w, r > 2 ? a[v & 63] : '=');
                r = 0;
              }
          }
        else if (r == 5 || (c < 0 && r > 0))
          {
            /* base32, base32hex: 5 bytes -> 8 characters. */
            static const int nchars[6] = { 0, 2, 4, 5, 7, 8 };
            uint64_t v = 0;
            for (k = 0; k < 5; k++)
              v = (v << 8) | (k < r ? g[k] : 0);
            for (k = 0; k < 8; k++)
              bh_wputc (&w, k < nchars[r] ? a[(v >> (35 - 5 * k)) & 31] : '=');
            r = 0;
          }
        if (c < 0)
          break;
      }
  if (w.wrap > 0 && w.col > 0)
    bh_putc (out, '\n');
  return bh_flush (out);
}

struct bh_dec
{
  enum bh_enc e;
  struct bh_out *out;
  int q, bits, qn, qv[8];
  int bad, stopped, last;
  uint64_t acc;                 /* z85 needs 33 bits, also on ILP32 */
  int nacc;
};

/* Is P data characters a valid final quantum? */
static int
bh_valid (const struct bh_dec *d, int p)
{
  if (d->q == 4)
    return p == 2 || p == 3;
  return p == 2 || p == 4 || p == 5 || p == 7;
}

/* Write the bytes of the first P data values of the quantum; 0 when
   bits are left over that are not zero. */
static int
bh_qbytes (struct bh_dec *d, int p)
{
  unsigned long acc = 0;
  int nb = 0, k;

  for (k = 0; k < p; k++)
    {
      acc = (acc << d->bits) | (unsigned long) d->qv[k];
      nb += d->bits;
      if (nb >= 8)
        {
          nb -= 8;
          bh_putc (d->out, (int) ((acc >> nb) & 255));
          acc &= (1UL << nb) - 1;
        }
    }
  return acc == 0;
}

static int
bh_lead (const struct bh_dec *d)
{
  int p;
  for (p = 0; p < d->qn && d->qv[p] >= 0; p++)
    ;
  return p;
}

/* One alphabet value: 0.., -1 for '=' padding, -2 for a stray byte. */
static void
bh_sym (struct bh_dec *d, int s)
{
  int p, k;

  d->last = s;
  if (d->stopped)
    return;
  switch (d->e)
    {
    case E_B64: case E_B64URL: case E_B32: case E_B32HEX:
      if (s == -2)
        {
          d->bad = d->stopped = 1;
          return;
        }
      d->qv[d->qn++] = s;
      if (d->qn < d->q)
        return;
      p = bh_lead (d);
      if (p == d->q)
        {
          bh_qbytes (d, p);
          d->qn = 0;
          return;
        }
      if (!bh_qbytes (d, p))
        d->bad = 1;
      for (k = p; k < d->q; k++)
        if (d->qv[k] != -1)
          d->bad = 1;
      if (!bh_valid (d, p))
        d->bad = 1;
      d->qn = 0;
      if (d->bad)
        d->stopped = 1;
      return;
    case E_B16: case E_B2M: case E_B2L: case E_Z85:
      if (s < 0)
        {
          d->bad = d->stopped = 1;
          return;
        }
      if (d->e == E_B16)
        {
          d->acc = (d->acc << 4) | (uint64_t) s;
          if (++d->nacc == 2)
            {
              bh_putc (d->out, (int) d->acc);
              d->acc = 0, d->nacc = 0;
            }
        }
      else if (d->e == E_Z85)
        {
          d->acc = d->acc * 85 + (uint64_t) s;
          if (++d->nacc == 5)
            {
              if (d->acc > UINT64_C (4294967295))
                {
                  d->bad = d->stopped = 1;
                  return;
                }
              bh_putc (d->out, (int) ((d->acc >> 24) & 255));
              bh_putc (d->out, (int) ((d->acc >> 16) & 255));
              bh_putc (d->out, (int) ((d->acc >> 8) & 255));
              bh_putc (d->out, (int) (d->acc & 255));
              d->acc = 0, d->nacc = 0;
            }
        }
      else
        {
          if (d->e == E_B2M)
            d->acc = (d->acc << 1) | (uint64_t) s;
          else
            d->acc |= (uint64_t) s << d->nacc;
          if (++d->nacc == 8)
            {
              bh_putc (d->out, (int) d->acc);
              d->acc = 0, d->nacc = 0;
            }
        }
      return;
    }
}

static int
bh_decode (struct bh_in *in, struct bh_out *out, enum bh_enc e, int ignore)
{
  signed char dec[256];
  const char *a = bh_alphabet (e);
  struct bh_dec d;
  int c = 0, i, padded, newline = 0;

  memset (&d, 0, sizeof d);
  d.e = e;
  d.out = out;
  d.q = (e == E_B64 || e == E_B64URL) ? 4 : 8;
  d.bits = d.q == 4 ? 6 : 5;
  memset (dec, -1, sizeof dec);
  for (i = 0; a[i]; i++)
    dec[(unsigned char) a[i]] = (signed char) i;
  if (e == E_B16)
    for (i = 10; i < 16; i++)
      dec['a' + i - 10] = (signed char) i;
  else if (e == E_B32HEX)
    {
      /* GNU also reads W-Z with their standard base32 values. */
      dec['W'] = 22; dec['X'] = 23; dec['Y'] = 24; dec['Z'] = 25;
    }
  padded = e == E_B64 || e == E_B64URL || e == E_B32 || e == E_B32HEX;

  while (!out->err && (c = bh_getc (in)) >= 0)
    {
      newline = c == '\n';
      if (newline)
        continue;
      if (dec[c] >= 0)
        bh_sym (&d, dec[c]);
      else if (padded && c == '=')
        bh_sym (&d, -1);
      else if (!ignore)
        bh_sym (&d, -2);
    }
  if (out->err)
    return 1;                   /* a write failed: input not read on */
  if (c == -2)
    {
      bh_flush (out);
      return 2;
    }

  if (padded && d.qn > 0)
    {
      /* A final partial quantum (at the end, or before a stray byte). */
      int p = bh_lead (&d), k;
      if (newline && !ignore && d.last == -1)
        {
          /* Padding cut short by the end of the line: GNU takes it as whole. */
          if (!bh_qbytes (&d, p) || !bh_valid (&d, p))
            d.bad = 1;
          for (k = p; k < d.qn; k++)
            if (d.qv[k] != -1)
              d.bad = 1;
        }
      else if ((e == E_B32 || e == E_B32HEX) && d.last == -1)
        d.bad = 1;      /* base32 writes nothing of it after '=' padding */
      else if (p < d.qn)
        {
          bh_qbytes (&d, p);    /* unfinished padding: keep the bytes */
          d.bad = 1;
        }
      else if (!bh_qbytes (&d, p) || !bh_valid (&d, p))
        d.bad = 1;
    }
  else if (!padded && d.nacc > 0)
    d.bad = 1;
  if (bh_flush (out))
    return 1;
  return d.bad ? BH_INVALID : 0;
}

/* ------------------------------------------------------------------ */
/* -x FLAGS: the xxd forward dump (xxd.sh's layout). FLAGS letters:    */
/* u upper-case hex, d decimal offsets, a autoskip, b bits, E EBCDIC   */
/* text column, e little-endian groups, p plain hex, i C-include body  */
/* ('-' for none). -c COLS, -g GROUP as xxd.sh resolved them; -o ADDR  */
/* is the offset shown for the first byte; -t VAR receives the number  */
/* of bytes dumped.                                                    */

static const char bh_ebcdic[257] =
  "................................"
  "................................"
  " ...........<(+|&.........!$*);~"
  "-/.........,%_>?.........`:#@'=\""
  ".abcdefghi.......jklmnopqr^....."
  "..stuvwxyz...[...............].."
  "{ABCDEFGHI......}JKLMNOPQR......"
  "\\.STUVWXYZ......0123456789......";

struct bh_xxd
{
  int upper, decimal, autoskip, bits, ebcdic, le, plain, cinc;
  intmax_t cols, group, addr;
};

/* xxd's autoskip: the first all-zero row of a run prints, the last is
   kept and printed before the next other row (or at the end), and the
   rows between become one '*' line. */
struct bh_skip
{
  intmax_t zseen;
  char *zline;
  size_t zlen;
};

static void
bh_xline (struct bh_out *out, struct bh_skip *s, const char *l, size_t len, int nz)
{
  if (!nz && s->zseen == 1)
    {
      memcpy (s->zline, l, len);
      s->zlen = len;
    }
  if (nz || s->zseen++ == 0)
    {
      if (nz)
        {
          if (nz < 0)
            s->zseen--;
          if (s->zseen == 2)
            {
              bh_putn (out, s->zline, s->zlen);
              bh_putc (out, '\n');
            }
          if (s->zseen > 2)
            bh_puts (out, "*\n");
        }
      if (nz >= 0 || s->zseen > 0)
        {
          bh_putn (out, l, len);
          bh_putc (out, '\n');
        }
      if (nz)
        s->zseen = 0;
    }
}

static int
bh_xxd_dump (struct bh_in *in, struct bh_out *out, const struct bh_xxd *x,
             intmax_t *total, struct bh_res *res)
{
  const char *hx = x->upper ? "0123456789ABCDEF" : "0123456789abcdef";
  unsigned char *row;
  char *line, text[256];
  size_t ll = 0, linesz;
  intmax_t tot = 0, cn, k;
  uintmax_t shown;
  struct bh_skip skip = { 0, NULL, 0 };
  int c = 0, v;

  for (v = 0; v < 256; v++)
    text[v] = x->ebcdic ? bh_ebcdic[v] : (v >= 32 && v < 127 ? (char) v : '.');

  if (x->plain && x->cols == 0)
    {
      while (!out->err && (c = bh_getc (in)) >= 0)
        {
          bh_putc (out, hx[c >> 4]);
          bh_putc (out, hx[c & 15]);
          tot++;
        }
      bh_putc (out, '\n');
      *total = tot;
      bh_flush (out);
      return c == -2 ? 2 : out->err;
    }
  if (x->cinc)
    {
      while (!out->err && (c = bh_getc (in)) >= 0)
        {
          if (tot == 0)
            bh_puts (out, "  ");
          else if (tot % x->cols == 0)
            bh_puts (out, ",\n  ");
          else
            bh_puts (out, ", ");
          if (x->bits)
            {
              bh_puts (out, "0b");
              for (k = 7; k >= 0; k--)
                bh_putc (out, '0' + ((c >> k) & 1));
            }
          else
            {
              bh_puts (out, x->upper ? "0X" : "0x");
              bh_putc (out, hx[c >> 4]);
              bh_putc (out, hx[c & 15]);
            }
          tot++;
        }
      if (tot)
        bh_putc (out, '\n');
      *total = tot;
      bh_flush (out);
      return c == -2 ? 2 : out->err;
    }

  if (x->plain)
    {
      intmax_t col = 0;
      while (!out->err && (c = bh_getc (in)) >= 0)
        {
          bh_putc (out, hx[c >> 4]);
          bh_putc (out, hx[c & 15]);
          tot++;
          if (++col == x->cols)
            {
              bh_putc (out, '\n');
              col = 0;
            }
        }
      if (col > 0)
        bh_putc (out, '\n');
      *total = tot;
      bh_flush (out);
      return c == -2 ? 2 : out->err;
    }

  row = (unsigned char *) bh_hold (res, NULL, (size_t) x->cols);
  linesz = (size_t) x->cols * 10 + 64;
  line = (char *) bh_hold (res, NULL, linesz);
  skip.zline = (char *) bh_hold (res, NULL, linesz);
  while (!out->err)
    {
      for (cn = 0; cn < x->cols && (c = bh_getc (in)) >= 0; cn++)
        row[cn] = (unsigned char) c;
      if (cn == 0)
        break;
      /* The shown address wraps past INTMAX_MAX as in xxd; the sum is
         done unsigned, so that is not signed overflow. */
      shown = (uintmax_t) x->addr + (uintmax_t) tot;
      if (x->decimal)
        ll = (size_t) snprintf (line, 64, "%08jd:", (intmax_t) shown);
      else
        ll = (size_t) snprintf (line, 64, "%08jx:", shown);
      if (x->le)
        {
          size_t alen = ll, grplen = (size_t) (2 * x->group + 1);
          size_t tcol = alen + 2 + grplen * (size_t) ((x->cols + x->group - 1) / x->group);
          memset (line + alen, ' ', tcol + (size_t) cn - alen);
          for (k = 0; k < cn; k++)
            {
              size_t xs = (size_t) (k ^ (x->group - 1));
              size_t cpos = alen + 1 + (grplen * xs) / (size_t) x->group;
              line[cpos] = hx[row[k] >> 4];
              line[cpos + 1] = hx[row[k] & 15];
              line[tcol + (size_t) k] = text[row[k]];
            }
          ll = tcol + (size_t) cn;
        }
      else
        {
          line[ll++] = ' ';
          for (k = 0; k < x->cols; k++)
            {
              if (k < cn)
                {
                  if (x->bits)
                    {
                      for (v = 7; v >= 0; v--)
                        line[ll++] = '0' + ((row[k] >> v) & 1);
                    }
                  else
                    {
                      line[ll++] = hx[row[k] >> 4];
                      line[ll++] = hx[row[k] & 15];
                    }
                }
              else
                {
                  memset (line + ll, ' ', x->bits ? 8 : 2);
                  ll += x->bits ? 8 : 2;
                }
              if ((k + 1) % x->group == 0 || k == x->cols - 1)
                line[ll++] = ' ';
            }
          line[ll++] = ' ';
          for (k = 0; k < cn; k++)
            line[ll++] = text[row[k]];
        }
      if (!x->autoskip)
        {
          bh_putn (out, line, ll);
          bh_putc (out, '\n');
        }
      else
        {
          /* A short last row always prints, as in xxd. */
          int nz = 0;
          if (cn < x->cols)
            nz = 1;
          for (k = 0; k < cn && !nz; k++)
            if (row[k])
              nz = 1;
          bh_xline (out, &skip, line, ll, nz);
        }
      tot += cn;
      if (cn < x->cols)
        break;
    }
  /* xxd flushes a held zero row after a final full row. */
  if (x->autoskip && tot % x->cols == 0)
    bh_xline (out, &skip, line, tot ? ll : 0, -1);
  bh_drop (res, row);
  bh_drop (res, line);
  bh_drop (res, skip.zline);
  *total = tot;
  bh_flush (out);
  return c == -2 ? 2 : out->err;
}

/* ------------------------------------------------------------------ */
/* -r FLAGS: xxd -r (xxd.sh's port of xxd's reader). FLAGS: p plain    */
/* hex, b bits dump, '-' neither. -c COLS bytes per line, -o BASE is   */
/* added to every offset. Output goes to -O FILE (patched in place, not */
/* truncated) or standard output. A seekable output is written at the  */
/* offsets; any other (a pipe, a FIFO as -O) is written in order with  */
/* gaps zero-filled, and an offset before the data written stops the   */
/* input: status 5. So does an offset outside the 64-bit range.        */

#define BH_SEEKBACK 5

struct bh_rev
{
  int plain, bits, seekable, failed;
  intmax_t cols, base, have, want, hi, p;
  int ign, n1, n2, n3, bb, bcnt;
  int fd;
  off_t origin;                 /* seekable: file offset of position 0 */
  intmax_t cur;                 /* sequential: bytes written so far */
  struct bh_out *out;
  int err;
  intmax_t runat;               /* seekable: position of run[0] */
  size_t runlen;
  unsigned char run[BH_OUTSZ];
};

/* A position past the largest file offset: a write error, as the
   write itself would fail there. */
static void
bh_rev_toofar (struct bh_rev *r)
{
  errno = EFBIG;
  sh_wrerror ();
  r->err = 1;
}

/* Seekable output: write the pending run of consecutive bytes. */
static void
bh_rev_flushrun (struct bh_rev *r)
{
  size_t done = 0;
  off_t at;

  QUIT;
  while (done < r->runlen && !r->err)
    {
      ssize_t w;
      if (__builtin_add_overflow (r->origin, r->runat, &at)
          || __builtin_add_overflow (at, done, &at))
        {
          bh_rev_toofar (r);
          break;
        }
      w = pwrite (r->fd, r->run + done, r->runlen - done, at);
      if (w < 0 && errno == EINTR) { QUIT; continue; }
      if (w <= 0)
        {
          sh_wrerror ();
          r->err = 1;
          break;
        }
      done += (size_t) w;
    }
  r->runlen = 0;
}

static void
bh_rev_put (struct bh_rev *r, int byte)
{
  if (r->err)
    return;
  if (r->have == INTMAX_MAX)
    {
      bh_rev_toofar (r);        /* no byte fits at the largest offset */
      return;
    }
  if (r->seekable)
    {
      if (r->runlen > 0
          && (r->runlen == sizeof r->run || r->have != r->runat + (intmax_t) r->runlen))
        bh_rev_flushrun (r);
      if (r->runlen == 0)
        r->runat = r->have;
      r->run[r->runlen++] = (unsigned char) byte;
      return;
    }
  if (r->cur < r->have)
    r->cur += bh_zeros (r->out, r->have - r->cur);
  bh_putc (r->out, byte);
  r->cur++;
  if (r->out->err)
    r->err = 1;                 /* reported by bh_flush */
}

/* Position before data; 0 when the output cannot go back there (a pipe,
   or before the start of the output, as xxd's fseek fails there). */
static int
bh_rev_seek (struct bh_rev *r)
{
  intmax_t t;

  if (__builtin_add_overflow (r->base, r->want, &t))
    {
      /* Past either end of the offsets: xxd's sum wraps to a position
         it cannot seek to. */
      r->failed = 1;
      return 0;
    }
  if (t == r->have)
    return 1;
  if (r->seekable && t >= 0)
    r->have = t;
  else if (t < r->have)
    {
      r->failed = 1;
      return 0;
    }
  else
    {
      if (t > r->hi)
        r->hi = t;
      r->have = t;
    }
  return 1;
}

static void
bh_rev_eol (struct bh_rev *r)
{
  if (!r->plain)
    r->want = 0;
  r->p = r->cols;
  r->ign = 1;
}

/* Unless it failed, bh_rev_put has made sure have < INTMAX_MAX; want is
   the dump's offset, which may wrap as xxd's does. */
static void
bh_rev_wrote (struct bh_rev *r)
{
  if (r->err)
    return;                     /* the run stops at this character */
  r->have++;
  r->want = (intmax_t) ((uintmax_t) r->want + 1);
  if (r->have > r->hi)
    r->hi = r->have;
}

/* One character; 0 go on, 1 skip the rest of the line, 2 stop. */
static int
bh_rev_char (struct bh_rev *r, int c)
{
  if (r->bits)
    {
      r->n1 = hexval (c);
      if (r->n1 == -1 && r->ign)
        return 0;
      if (c == '0')
        r->bb = (r->bb << 1) & 255, r->bcnt++;
      else if (c == '1')
        r->bb = ((r->bb << 1) | 1) & 255, r->bcnt++;
      r->ign = 0;
      if (r->p >= r->cols)
        {
          if (r->n1 < 0)
            r->p = 0, r->bcnt = 0;
          else
            r->want = (intmax_t) (((uintmax_t) r->want << 4) | (uintmax_t) r->n1);
          return 0;
        }
      if (!bh_rev_seek (r))
        return 2;
      if (r->bcnt == 8)
        {
          bh_rev_put (r, r->bb);
          bh_rev_wrote (r);
          r->bb = 0, r->bcnt = 0;
          if (++r->p >= r->cols)
            return 1;
        }
      if (c == '\n')
        bh_rev_eol (r);
      return 0;
    }
  if (r->plain && (c == ' ' || c == '\n' || c == '\t'))
    return 0;
  r->n3 = r->n2;
  r->n2 = r->n1;
  r->n1 = hexval (c);
  if (r->n1 == -1 && r->ign)
    return 0;
  r->ign = 0;
  if (!r->plain && r->p >= r->cols)
    {
      if (r->n1 < 0)
        r->p = 0;
      else
        r->want = (intmax_t) (((uintmax_t) r->want << 4) | (uintmax_t) r->n1);
      return 0;
    }
  if (!bh_rev_seek (r))
    return 2;
  if (r->n2 >= 0 && r->n1 >= 0)
    {
      bh_rev_put (r, (r->n2 << 4) | r->n1);
      bh_rev_wrote (r);
      r->n1 = -1;
      if (!r->plain && ++r->p >= r->cols)
        return 1;
    }
  else if (r->n1 < 0 && r->n2 < 0 && r->n3 < 0)
    return 1;
  if (c == '\n')
    bh_rev_eol (r);
  return 0;
}

static int
bh_reverse (struct bh_in *in, int plain, int bits, intmax_t cols,
            intmax_t base, const char *outpath, struct bh_res *res)
{
  struct bh_rev *rp;
  struct bh_out *out;
  struct stat st;
  int c, rc, skipping = 0, ofd = STDOUT_FILENO;

  rp = (struct bh_rev *) bh_hold (res, NULL, sizeof *rp);
  memset (rp, 0, sizeof *rp);
  rp->plain = plain, rp->bits = bits, rp->cols = cols, rp->base = base;
  rp->p = cols, rp->ign = 1, rp->n1 = -1;
  if (outpath)
    {
      ofd = open (outpath, O_WRONLY | O_CREAT | O_CLOEXEC, 0666);
      if (ofd < 0)
        {
          builtin_error ("%s: %s", outpath, strerror (errno));
          bh_drop (res, rp);
          return 1;
        }
      res->fd[1] = ofd;
      /* Seek wherever lseek works, as xxd's fseek does: files, block
         devices and devices like /dev/null are patched in place; a
         FIFO, pipe, socket or terminal (ESPIPE) is written in order. */
      rp->seekable = lseek (ofd, 0, SEEK_CUR) >= 0;
    }
  else if (fstat (ofd, &st) == 0 && S_ISREG (st.st_mode)
           && !(fcntl (ofd, F_GETFL) & O_APPEND))
    {
      rp->seekable = 1;
      rp->origin = lseek (ofd, 0, SEEK_CUR);
      if (rp->origin < 0)
        rp->seekable = 0, rp->origin = 0;
    }
  rp->fd = ofd;
  out = (struct bh_out *) bh_hold (res, NULL, sizeof *out);
  out->fd = ofd, out->len = 0, out->err = 0;
  rp->out = out;

  while ((c = bh_getc (in)) >= 0)
    {
      /* bash's read drops NUL bytes; xxd.sh drops CR. */
      if (c == 0 || c == '\r')
        continue;
      if (skipping)
        {
          if (c == '\n')
            skipping = 0;
          continue;
        }
      rc = bh_rev_char (rp, c);
      if (rc == 2)
        break;
      if (rc == 1)
        {
          /* Rest of the line skipped. Its end-of-line reset can be
             done now: nothing on the line is read anymore. */
          bh_rev_eol (rp);
          if (c != '\n')
            skipping = 1;
        }
      if (rp->err || out->err)
        break;
    }
  rc = 0;
  if (c == -2)
    rc = 2;
  if (rp->seekable)
    bh_rev_flushrun (rp);
  if (!rp->err && !rp->seekable && rp->cur < rp->hi)
    {
      /* Gaps up to the furthest position are zero-filled. */
      rp->cur += bh_zeros (out, rp->hi - rp->cur);
    }
  if (bh_flush (out) || rp->err)
    rc = 1;
  else if (rp->seekable && !outpath)
    {
      off_t end;
      if (!__builtin_add_overflow (rp->origin, rp->hi, &end))
        lseek (ofd, end, SEEK_SET);
    }
  bh_drop (res, out);
  rc = rp->err ? 1 : rc;
  if (rc == 0 && rp->failed)
    rc = BH_SEEKBACK;
  bh_drop (res, rp);
  if (outpath)
    {
      res->fd[1] = -1;
      if (close (ofd) < 0 && rc == 0)
        {
          builtin_error ("%s: %s", outpath, strerror (errno));
          rc = 1;
        }
    }
  return rc;
}

/* Parse "[+|-]DIGITS" into a sign character ('+', '-' or 0) and a
   non-negative 64-bit value. Returns 0 on success. */
static int
binhex_parse_off (const char *s, int *sign, off_t *val)
{
  intmax_t v;

  *sign = 0;
  if (*s == '+' || *s == '-')
    *sign = *s++;
  if (*s < '0' || *s > '9' || legal_number (s, &v) == 0
      || v < 0 || (uintmax_t) v > (uintmax_t) BINHEX_OFF_MAX)
    return 1;
  *val = (off_t) v;
  return 0;
}

/* Read and drop `count` bytes. Returns 0, 1 on a read error, or
   BINHEX_CANNOT_SEEK when the input ends first. */
static int
binhex_skip (int fd, off_t count)
{
  unsigned char buf[BUFSZ];
  ssize_t n;

  while (count > 0)
    {
      n = read (fd, buf, count < (off_t) BUFSZ ? (size_t) count : BUFSZ);
      if (n < 0)
        {
          if (errno == EINTR) { QUIT; continue; }
          builtin_error ("read: %s", strerror (errno));
          return 1;
        }
      if (n == 0)
        return BINHEX_CANNOT_SEEK;
      count -= n;
    }
  return 0;
}

/* Position `fd` for -s: sign 0 = absolute, '+' = from the current
   position, '-' = before the end. A pipe is read through (absolute and
   relative offsets both count from where it is). `*start` receives the
   resulting file offset, or the number of bytes read through. */
static int
binhex_position (int fd, int sign, off_t off, off_t *start)
{
  off_t r;
  int rc;

  *start = 0;
  if (sign == '-')
    r = lseek (fd, -off, SEEK_END);
  else
    r = lseek (fd, off, sign == '+' ? SEEK_CUR : SEEK_SET);
  if (r >= 0)
    {
      *start = r;
      return 0;
    }
  if (errno != ESPIPE || sign == '-')
    {
      builtin_error ("cannot seek: %s", strerror (errno));
      return BINHEX_CANNOT_SEEK;
    }
  rc = binhex_skip (fd, off);
  if (rc == BINHEX_CANNOT_SEEK)
    builtin_error ("cannot seek: end of input before offset %jd",
                   (intmax_t) off);
  else if (rc == 0)
    *start = off;
  return rc;
}

/* Parse a signed 64-bit number for -c, -g, -o and -w. */
static int
binhex_parse_num (const char *s, intmax_t *val)
{
  return legal_number (s, val) == 0;
}

/* Set NAME to the number V, as read and printf -v do: a readonly or
   noassign variable is a failure. Returns 0 on success. */
static int
binhex_setvar (const char *name, intmax_t v)
{
  char buf[32];
  SHELL_VAR *var;

  snprintf (buf, sizeof buf, "%jd", v);
  var = builtin_bind_variable ((char *) name, buf, 0);
  return var == 0 || readonly_p (var) || noassign_p (var);
}

/* The -x / -r FLAGS letters, '-' being none. Returns 0 when valid. */
static int
binhex_flags (const char *s, const char *allowed)
{
  for (; *s; s++)
    if (*s != '-' && strchr (allowed, *s) == NULL)
      return 1;
  return 0;
}

int
binhex_builtin (WORD_LIST *list)
{
  int opt;
  int decode = 0;
  int in_fd = -1;
  int close_in = 0;
  const char *path = NULL;
  int ranged = 0, seek_given = 0, seek_sign = 0;
  off_t seek_off = 0, limit = -1, start = 0;
  const char *startvar = NULL;
  const char *encname = NULL, *xflags = NULL, *rflags = NULL;
  const char *totalvar = NULL, *outpath = NULL;
  int ignore = 0, cols_given = 0, group_given = 0, wrap_given = 0;
  intmax_t wrap = 76, cols = 16, group = 2, addr = 0, num;
  enum bh_enc enc = E_B64;

  reset_internal_getopt ();
  while ((opt = internal_getopt (list, "ds:n:v:e:w:ix:r:c:g:o:t:O:")) != -1)
    {
      switch (opt)
        {
        case 'd':
          decode = 1;
          break;
        case 's':
          if (binhex_parse_off (list_optarg, &seek_sign, &seek_off))
            {
              builtin_error ("%s: invalid offset", list_optarg);
              return (EX_USAGE);
            }
          seek_given = ranged = 1;
          break;
        case 'n':
          {
            int sign;
            if (binhex_parse_off (list_optarg, &sign, &limit) || sign)
              {
                builtin_error ("%s: invalid byte count", list_optarg);
                return (EX_USAGE);
              }
            ranged = 1;
          }
          break;
        case 'v':
        case 't':
          if (legal_identifier (list_optarg) == 0)
            {
              sh_invalidid (list_optarg);
              return (EX_USAGE);
            }
          if (opt == 'v')
            {
              startvar = list_optarg;
              ranged = 1;
            }
          else
            totalvar = list_optarg;
          break;
        case 'e':
          {
            int k;
            for (k = 0; bh_encs[k].name; k++)
              if (strcmp (bh_encs[k].name, list_optarg) == 0)
                break;
            if (bh_encs[k].name == NULL)
              {
                builtin_error ("%s: unknown encoding", list_optarg);
                return (EX_USAGE);
              }
            enc = bh_encs[k].enc;
            encname = list_optarg;
          }
          break;
        case 'i':
          ignore = 1;
          break;
        case 'x':
        case 'r':
          if (binhex_flags (list_optarg, opt == 'x' ? "udabEepi" : "pb"))
            {
              builtin_error ("%s: invalid flags", list_optarg);
              return (EX_USAGE);
            }
          if (opt == 'x')
            xflags = list_optarg;
          else
            rflags = list_optarg;
          break;
        case 'w':
        case 'c':
        case 'g':
        case 'o':
          if (binhex_parse_num (list_optarg, &num)
              || (opt != 'o' && num < 0))
            {
              builtin_error ("%s: invalid number", list_optarg);
              return (EX_USAGE);
            }
          if (opt == 'w')
            wrap = num, wrap_given = 1;
          else if (opt == 'c')
            cols = num, cols_given = 1;
          else if (opt == 'g')
            group = num, group_given = 1;
          else
            addr = num;
          break;
        case 'O':
          outpath = list_optarg;
          break;
        CASE_HELPOPT;
        default:
          builtin_usage ();
          return (EX_USAGE);
        }
    }
  list = loptend;

  if ((encname != NULL) + (xflags != NULL) + (rflags != NULL) > 1)
    {
      builtin_error ("-e, -x and -r are separate modes");
      builtin_usage ();
      return (EX_USAGE);
    }
  if ((decode || encname || rflags) && ranged)
    {
      builtin_error ("-s, -n and -v apply only to encoding");
      builtin_usage ();
      return (EX_USAGE);
    }
  if ((decode && (xflags || rflags))
      || (ignore && !(encname && decode))
      || (wrap_given && !encname)
      || ((cols_given || addr) && !(xflags || rflags))
      || (group_given && !xflags)
      || (totalvar && !xflags)
      || (outpath && !rflags))
    {
      builtin_error ("option not valid in this mode");
      builtin_usage ();
      return (EX_USAGE);
    }
  if ((xflags || rflags) && cols <= 0 && !(xflags && strchr (xflags, 'p')))
    {
      builtin_error ("%jd: invalid number of columns", cols);
      return (EX_USAGE);
    }
  if (xflags && !strchr (xflags, 'p') && !strchr (xflags, 'i')
      && (group < 1 || group > cols || cols > 256))
    {
      builtin_error ("-c 1..256 and -g 1..COLS are needed for a dump");
      return (EX_USAGE);
    }

  if (list != 0)
    {
      path = list->word->word;
      if (list->next != 0)
        {
          builtin_error ("at most one FILE argument is accepted");
          builtin_usage ();
          return (EX_USAGE);
        }
    }

  if (path == NULL || (path[0] == '-' && path[1] == '\0'))
    in_fd = STDIN_FILENO;
  else
    {
      in_fd = open (path, O_RDONLY | O_CLOEXEC);
      if (in_fd < 0)
        {
          builtin_error ("%s: %s", path, strerror (errno));
          return (encname || xflags || rflags) ? 2 : EXECUTION_FAILURE;
        }
      close_in = 1;
    }

  /* From here every return goes through run_unwind_frame, which runs
     bh_release; a QUIT longjmp out of a read or write runs it too. */
  struct bh_res res;
  memset (&res, 0, sizeof res);
  res.fd[0] = close_in ? in_fd : -1;
  res.fd[1] = -1;
  begin_unwind_frame ("binhex");
  add_unwind_protect (bh_release, &res);

  int rc = 0;
  if (seek_given)
    rc = binhex_position (in_fd, seek_sign, seek_off, &start);
  else if (startvar)
    {
      /* No -s: report where the input is (0 for a pipe). */
      start = lseek (in_fd, 0, SEEK_CUR);
      if (start < 0)
        start = 0;
    }
  if (rc == 0 && startvar && binhex_setvar (startvar, (intmax_t) start))
    rc = 1;
  if (rc == 0 && (encname || xflags || rflags))
    {
      /* The codec modes: statuses 1 write error, 2 read error,
         4 invalid input (-e), 5 cannot seek backwards (-r). */
      struct bh_in *in = (struct bh_in *) bh_hold (&res, NULL, sizeof *in);
      struct bh_out *out = (struct bh_out *) bh_hold (&res, NULL, sizeof *out);
      intmax_t total = 0;

      in->fd = in_fd, in->limit = limit, in->len = in->pos = 0, in->eof = 0;
      out->fd = STDOUT_FILENO, out->len = 0, out->err = 0;
      if (encname)
        rc = decode ? bh_decode (in, out, enc, ignore)
                    : bh_encode (in, out, enc, wrap, &res);
      else if (rflags)
        rc = bh_reverse (in, strchr (rflags, 'p') != NULL,
                         strchr (rflags, 'b') != NULL, cols, addr, outpath,
                         &res);
      else
        {
          struct bh_xxd x;
          memset (&x, 0, sizeof x);
          x.upper = strchr (xflags, 'u') != NULL;
          x.decimal = strchr (xflags, 'd') != NULL;
          x.autoskip = strchr (xflags, 'a') != NULL;
          x.bits = strchr (xflags, 'b') != NULL;
          x.ebcdic = strchr (xflags, 'E') != NULL;
          x.le = strchr (xflags, 'e') != NULL;
          x.plain = strchr (xflags, 'p') != NULL;
          x.cinc = strchr (xflags, 'i') != NULL;
          x.cols = cols, x.group = group, x.addr = addr;
          rc = bh_xxd_dump (in, out, &x, &total, &res);
          if (totalvar && binhex_setvar (totalvar, total) && rc == 0)
            rc = 1;
        }
      run_unwind_frame ("binhex");
      return rc;
    }
  if (rc == 0)
    rc = decode
      ? binhex_decode (in_fd, STDOUT_FILENO)
      : binhex_encode (in_fd, STDOUT_FILENO, limit);

  run_unwind_frame ("binhex");
  fflush (stdout);
  if (rc == BINHEX_CANNOT_SEEK)
    return rc;
  return rc == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

char *binhex_doc[] = {
  "Hex-encode or decode a byte stream — bypasses bash's NUL-byte",
  "variable-storage limit by reading/writing via file descriptors",
  "(read(2)/write(2)) and producing NUL-free ASCII hex output.",
  "",
  "Without -d:  read raw bytes, emit lowercase 2-char-per-byte hex.",
  "With    -d:  read hex. Space, tab, CR, LF, and one leading",
  "             0x/0X are skipped. One non-hex character is skipped;",
  "             two adjacent non-hex characters discard the rest of",
  "             the line, matching xxd -r -p. A trailing nibble is",
  "             ignored after a byte. Input that never forms a byte",
  "             fails. NULs are kept.",
  "",
  "Encoding options (64-bit offsets; the input is streamed):",
  "  -s OFF    start at byte OFF; +OFF: OFF bytes past the current",
  "            position; -OFF: OFF bytes before the end. A pipe is",
  "            read through to OFF.",
  "  -n COUNT  encode at most COUNT bytes.",
  "  -v VAR    set VAR to the start offset (bytes read through, for",
  "            a pipe).",
  "Exit status 3: the input cannot be positioned at OFF (a pipe ends",
  "first, -OFF on a pipe or before the start of the file).",
  "",
  "Codec modes (the fast paths of basenc, base32 and xxd):",
  "  -e ENC [-w COLS]   encode in ENC: base64, base64url, base32,",
  "            base32hex, base16, base2msbf, base2lsbf or z85, as",
  "            basenc(1) does; lines of COLS characters (76; 0: one",
  "            line with no newline).",
  "  -d -e ENC [-i]     decode ENC; newlines are skipped, other bytes",
  "            outside the alphabet are invalid unless -i.",
  "  -x FLAGS [-c COLS] [-g N] [-o ADDR] [-t VAR] [-s OFF] [-n COUNT]",
  "            xxd dump; FLAGS letters u (upper case), d (decimal",
  "            offsets), a (autoskip), b (bits), E (EBCDIC text), e",
  "            (little-endian), p (plain), i (C include body), - none.",
  "            ADDR is the offset shown first; VAR gets the byte count.",
  "  -r FLAGS [-c COLS] [-o BASE] [-O FILE]",
  "            xxd -r; FLAGS p (plain), b (bits) or -; BASE is added",
  "            to every offset; FILE is patched in place (a FIFO is",
  "            written in order).",
  "Codec statuses: 1 write error, 2 read error, 4 invalid input",
  "(nothing printed), 5 cannot seek backwards (-r to a pipe).",
  "",
  "Examples:",
  "    h=$(binhex /etc/hostname)        # capture binary as hex var",
  "    printf %s \"$h\" | binhex -d > /tmp/copy",
  "    binhex < bin.dat | sha256sum     # hash arbitrary binary",
  "    binhex -s -16 disk.img           # the last 16 bytes",
  "",
  "See /docs/bash/NUL-LIMIT.txt for the full picture.",
  (char *)NULL
};

struct builtin binhex_struct = {
  "binhex",
  binhex_builtin,
  BUILTIN_ENABLED,
  binhex_doc,
  "binhex [-d] [-s [+|-]OFF] [-n COUNT] [-v VAR] [-e ENC [-w COLS] [-i]] [-x FLAGS|-r FLAGS [-c COLS] [-g N] [-o OFF] [-t VAR] [-O FILE]] [FILE]",
  0
};
