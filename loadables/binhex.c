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

#include <sys/types.h>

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

  reset_internal_getopt ();
  while ((opt = internal_getopt (list, "ds:n:v:")) != -1)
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
          if (legal_identifier (list_optarg) == 0)
            {
              sh_invalidid (list_optarg);
              return (EX_USAGE);
            }
          startvar = list_optarg;
          ranged = 1;
          break;
        CASE_HELPOPT;
        default:
          builtin_usage ();
          return (EX_USAGE);
        }
    }
  list = loptend;

  if (decode && ranged)
    {
      builtin_error ("-s, -n and -v apply only to encoding");
      builtin_usage ();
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
      in_fd = open (path, O_RDONLY);
      if (in_fd < 0)
        {
          builtin_error ("%s: %s", path, strerror (errno));
          return (EXECUTION_FAILURE);
        }
      close_in = 1;
    }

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
  if (rc == 0 && startvar)
    {
      char buf[32];
      snprintf (buf, sizeof buf, "%jd", (intmax_t) start);
      if (builtin_bind_variable ((char *) startvar, buf, 0) == 0)
        rc = 1;
    }
  if (rc == 0)
    rc = decode
      ? binhex_decode (in_fd, STDOUT_FILENO)
      : binhex_encode (in_fd, STDOUT_FILENO, limit);

  if (close_in)
    close (in_fd);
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
  "binhex [-d] [-s [+|-]OFF] [-n COUNT] [-v VAR] [FILE]",
  0
};
