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

#define BUFSZ 4096
static const char hexdigits[16] = "0123456789abcdef";

/* Encode bytes from `in_fd` to `out_fd` as 2-char-per-byte lowercase hex.
   Returns 0 on success, 1 on read/write error. */
static int
binhex_encode (int in_fd, int out_fd)
{
  unsigned char inbuf[BUFSZ];
  char outbuf[2 * BUFSZ];
  ssize_t n;
  size_t i, o;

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
        return 0;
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

int
binhex_builtin (WORD_LIST *list)
{
  int opt;
  int decode = 0;
  int in_fd = -1;
  int close_in = 0;
  const char *path = NULL;

  reset_internal_getopt ();
  while ((opt = internal_getopt (list, "d")) != -1)
    {
      switch (opt)
        {
        case 'd':
          decode = 1;
          break;
        CASE_HELPOPT;
        default:
          builtin_usage ();
          return (EX_USAGE);
        }
    }
  list = loptend;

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

  int rc = decode
    ? binhex_decode (in_fd, STDOUT_FILENO)
    : binhex_encode (in_fd, STDOUT_FILENO);

  if (close_in)
    close (in_fd);
  fflush (stdout);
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
  "Examples:",
  "    h=$(binhex /etc/hostname)        # capture binary as hex var",
  "    printf %s \"$h\" | binhex -d > /tmp/copy",
  "    binhex < bin.dat | sha256sum     # hash arbitrary binary",
  "",
  "See /docs/bash/NUL-LIMIT.txt for the full picture.",
  (char *)NULL
};

struct builtin binhex_struct = {
  "binhex",
  binhex_builtin,
  BUILTIN_ENABLED,
  binhex_doc,
  "binhex [-d] [FILE]",
  0
};
