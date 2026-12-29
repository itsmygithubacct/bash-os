/* SPDX-License-Identifier: MIT */
/* basenc.c — encode or decode data in one of several text encodings.
 *
 *   basenc ENCODING [-di] [-w COLS] [FILE]
 *
 * ENCODING is --base64, --base64url, --base32, --base32hex, --base16,
 * --base2msbf, --base2lsbf or --z85; the last one given wins. Written for
 * bash-os from RFC 4648, the ZeroMQ Z85 specification (RFC 32/Z85) and
 * the observed behaviour of GNU coreutils 9.7 basenc:
 *
 *  - Encoding wraps lines at COLS characters (76 by default, 0 for none)
 *    and ends with a newline unless wrapping is off. Z85 input must be a
 *    multiple of 4 bytes.
 *  - Decoding always skips newlines; -i skips every other character that
 *    is not in the alphabet too. Bytes are written as soon as they are
 *    complete, and decoding stops at the first bad character with
 *    "invalid input". Padding, where the encoding has it, must complete
 *    its group exactly; an unpadded last group is accepted if its length
 *    is possible and its unused bits are zero. Base16 accepts lower case.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>

#include "loadables.h"
#include "base64.h"
#include "utility-signal.h"
#include "name-error.h"
#include "gnu-quote.h"
#include "shim-prog-name.h"
#include "gnu-longopt.h"

enum bn_kind {
  BN_NONE, BN_BASE64, BN_BASE64URL, BN_BASE32, BN_BASE32HEX, BN_BASE16,
  BN_BASE2MSBF, BN_BASE2LSBF, BN_Z85
};

static const char bn_b32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
static const char bn_b32hex[] = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
static const char bn_b16[] = "0123456789ABCDEF";
static const char bn_z85[] =
  "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
  ".-:+=^!/*?&<>()[]{}@%$#";

/* Bits per character, characters per group, and the alphabet. */
struct bn_codec {
  int bits, group;
  const char *alphabet;
  int padded;
};

static struct bn_codec
bn_codec_of (enum bn_kind k)
{
  struct bn_codec c = { 0, 0, NULL, 0 };
  switch (k)
    {
    case BN_BASE64: c = (struct bn_codec) { 6, 4, bos_base64_letters, 1 }; break;
    case BN_BASE64URL: c = (struct bn_codec) { 6, 4, bos_base64url_letters, 1 }; break;
    case BN_BASE32: c = (struct bn_codec) { 5, 8, bn_b32, 1 }; break;
    case BN_BASE32HEX: c = (struct bn_codec) { 5, 8, bn_b32hex, 1 }; break;
    case BN_BASE16: c = (struct bn_codec) { 4, 2, bn_b16, 0 }; break;
    case BN_BASE2MSBF: case BN_BASE2LSBF:
      c = (struct bn_codec) { 1, 8, "01", 0 }; break;
    case BN_Z85: c = (struct bn_codec) { 0, 5, bn_z85, 0 }; break;
    default: break;
    }
  return c;
}

/* Output through stdio; errors are checked once at the end. */
struct bn_out {
  uint64_t wrap, col;
  int any;
};

static void
bn_put (struct bn_out *o, char ch)
{
  if (o->wrap && o->col == o->wrap)
    {
      putchar ('\n');
      o->col = 0;
    }
  putchar (ch);
  o->col++;
  o->any = 1;
}

static void
bn_write (struct bn_out *o, const char *text, size_t n)
{
  while (n)
    {
      if (o->wrap && o->col == o->wrap)
        {
          putchar ('\n');
          o->col = 0;
        }
      size_t part = n;
      if (o->wrap && o->wrap - o->col < n)
        part = (size_t) (o->wrap - o->col);
      fwrite (text, 1, part, stdout);
      o->col += part;
      o->any = 1;
      text += part;
      n -= part;
    }
}

static int
bn_finish_output (void)
{
  if (fflush (stdout) == 0 && !ferror (stdout))
    return 0;
  builtin_error ("write error: %s", strerror (errno ? errno : EIO));
  clearerr (stdout);
  return 1;
}

static void
bn_error (const char *msg)
{
  fflush (stdout);
  builtin_error ("%s", msg);
}

/* Read until BUF is full or the input ends. Returns the count, or -1. */
static ssize_t
bn_fill (int fd, unsigned char *buf, size_t size)
{
  size_t got = 0;
  while (got < size)
    {
      ssize_t n = read (fd, buf + got, size - got);
      if (n < 0 && errno == EINTR && !bos_program_is_dead ())
        continue;
      if (n < 0)
        {
          fflush (stdout);
          builtin_error ("read error: %s", strerror (errno));
          return -1;
        }
      if (n == 0)
        break;
      got += (size_t) n;
      QUIT;
    }
  return (ssize_t) got;
}

/* 65520 is a multiple of 3, 4, 5 and 8, so every full block encodes
   without carrying bytes over. */
#define BN_BLOCK 65520

/* The letters for N bytes of IN, made in TEXT. */
static void
bn_encode_bits (const struct bn_codec *c, const unsigned char *in, size_t n,
                char *text, struct bn_out *o)
{
  uint32_t acc = 0;
  int nbits = 0;
  size_t out = 0;
  unsigned mask = (1u << c->bits) - 1;
  if (c->bits == 6)
    out = bos_base64_encode (in, n, text, c->alphabet, 1);
  else
    {
      for (size_t i = 0; i < n; i++)
        {
          acc = (acc << 8) | in[i];
          nbits += 8;
          while (nbits >= c->bits)
            {
              nbits -= c->bits;
              text[out++] = c->alphabet[(acc >> nbits) & mask];
            }
        }
      if (nbits)
        text[out++] = c->alphabet[(acc << (c->bits - nbits)) & mask];
      if (c->padded)
        while (out % (size_t) c->group)
          text[out++] = '=';
    }
  bn_write (o, text, out);
}

static int
bn_encode (enum bn_kind kind, int fd, uint64_t wrap)
{
  struct bn_codec c = bn_codec_of (kind);
  struct bn_out o = { wrap, 0, 0 };
  unsigned char *buf = xmalloc (BN_BLOCK);
  char *text = c.bits > 1 ? xmalloc (2 * BN_BLOCK + 8) : NULL;
  int rc = 0;
  for (;;)
    {
      ssize_t n = bn_fill (fd, buf, BN_BLOCK);
      if (n < 0)
        { rc = 1; break; }
      if (n == 0)
        break;
      if (kind == BN_Z85 && n % 4)
        {
          bn_error ("invalid input (length must be multiple of 4 characters)");
          rc = 1;
          break;
        }
      if (kind == BN_BASE2MSBF || kind == BN_BASE2LSBF)
        for (ssize_t i = 0; i < n; i++)
          for (int b = 0; b < 8; b++)
            {
              int bit = kind == BN_BASE2MSBF ? 7 - b : b;
              bn_put (&o, (buf[i] >> bit) & 1 ? '1' : '0');
            }
      else if (kind == BN_Z85)
        for (ssize_t i = 0; i < n; i += 4)
          {
            uint32_t v = ((uint32_t) buf[i] << 24) | ((uint32_t) buf[i + 1] << 16)
                         | ((uint32_t) buf[i + 2] << 8) | buf[i + 3];
            char d[5];
            for (int k = 4; k >= 0; k--)
              {
                d[k] = bn_z85[v % 85];
                v /= 85;
              }
            for (int k = 0; k < 5; k++)
              bn_put (&o, d[k]);
          }
      else
        bn_encode_bits (&c, buf, (size_t) n, text, &o);
      if (n < BN_BLOCK)
        break;
    }
  if (o.any && wrap && o.col)
    putchar ('\n');
  free (text);
  free (buf);
  return bn_finish_output () || rc;
}

/* The value of CH in the alphabet, or -1. Base16 also takes a-f. */
static int
bn_value (enum bn_kind kind, const struct bn_codec *c, unsigned char ch)
{
  if (kind == BN_BASE16 && ch >= 'a' && ch <= 'f')
    ch -= 'a' - 'A';
  if (!ch)
    return -1;
  const char *p = strchr (c->alphabet, ch);
  return p ? (int) (p - c->alphabet) : -1;
}

/* Lengths a last group may have without padding: those that end on a
   whole byte with fewer than 8 bits left over. */
static int
bn_partial_ok (const struct bn_codec *c, int count)
{
  if (count <= 0 || count >= c->group)
    return 0;
  int bits = count * c->bits;
  return bits >= 8 && bits % 8 < c->bits;
}

/* Base32 holds the bytes of a group until the group ends, as GNU does:
   input that ends inside a group's padding, right after an '=', drops
   them, while anything after the padding, even a newline, releases them
   before the error. */
struct bn_pending {
  unsigned char b[8];
  int n, hold;
};

static void
bn_emit (struct bn_pending *p, int byte)
{
  if (p->hold)
    p->b[p->n++] = (unsigned char) byte;
  else
    putchar (byte);
}

static void
bn_release (struct bn_pending *p)
{
  fwrite (p->b, 1, (size_t) p->n, stdout);
  p->n = 0;
}

/* A bad character inside a base32 group: GNU drops the group's bytes when
   the input ends before the group's 8 characters are filled and its last
   character is an '=' (the bad one or a later one). Without -i, a
   newline after that '=' counts as a last character that is not one. Skipped characters (newlines,
   and garbage with -i) do not count. BUF[AT] is the bad character; FULL
   is whether more input may follow the buffer. */
static int
bn_drop_group (enum bn_kind kind, const struct bn_codec *c, int ignore,
               const unsigned char *buf, ssize_t n, ssize_t at, int count,
               int full)
{
  int len = count + 1, pad = buf[at] == '=';   /* the last one is '=' */
  for (ssize_t i = at + 1; i < n && len < 8; i++)
    {
      if (buf[i] == '\n')
        {
          if (!ignore)
            pad = 0;      /* a newline after the last '=' releases them */
          continue;
        }
      if (ignore && buf[i] != '=' && bn_value (kind, c, buf[i]) < 0)
        continue;
      pad = buf[i] == '=';
      len++;
    }
  return len < 8 && !full && pad;
}

static int
bn_decode (enum bn_kind kind, int fd, int ignore)
{
  struct bn_codec c = bn_codec_of (kind);
  unsigned char *buf = xmalloc (BN_BLOCK);
  unsigned char *whole = c.bits == 6 ? xmalloc (BN_BLOCK / 4 * 3) : NULL;
  uint64_t acc = 0;
  int nbits = 0, count = 0, pads = 0, invalid = 0, rc = 0, last_pad = 0;
  int bad_bits = 0;     /* the padded group had unused bits set */
  struct bn_pending pend = { { 0 }, 0, kind == BN_BASE32 || kind == BN_BASE32HEX };

  for (;;)
    {
      ssize_t n = bn_fill (fd, buf, BN_BLOCK);
      if (n < 0)
        { rc = 1; break; }
      /* GNU checks a base64url block for the plain base64 characters
         before decoding any of it. */
      if (kind == BN_BASE64URL && !ignore
          && (memchr (buf, '+', (size_t) n) || memchr (buf, '/', (size_t) n)))
        {
          invalid = 1;
          break;
        }
      for (ssize_t i = 0; i < n && !invalid; i++)
        {
          if (whole && !count && !pads)
            {
              size_t used = bos_base64_groups (buf + i, (size_t) (n - i), whole, kind == BN_BASE64URL);
              if (used)
                {
                  fwrite (whole, 1, used / 4 * 3, stdout);
                  last_pad = 0;
                  if ((i += (ssize_t) used) == n)
                    break;
                }
            }
          unsigned char ch = buf[i];
          if (ch == '\n')
            {
              if (!ignore)
                last_pad = 0;
              continue;
            }
          int v = bn_value (kind, &c, ch);
          if (pads)
            {
              if (ch == '=')
                {
                  last_pad = 1;
                  if (--pads == 0)
                    {
                      bn_release (&pend);
                      if (bad_bits)
                        {
                          invalid = 1;
                          break;
                        }
                    }
                  continue;
                }
              if (ignore && v < 0 && ch != '=')
                continue;
              if (bn_drop_group (kind, &c, ignore, buf, n, i, c.group - pads,
                                 n == BN_BLOCK))
                pend.n = 0;
              invalid = 1;
              break;
            }
          if (c.padded && ch == '=')
            {
              uint64_t tail = nbits ? acc & ((1u << nbits) - 1) : 0;
              if (!bn_partial_ok (&c, count) || (tail && !pend.hold))
                {
                  if (pend.hold && bn_drop_group (kind, &c, ignore, buf, n, i,
                                                  count, n == BN_BLOCK))
                    pend.n = 0;
                  invalid = 1;
                  break;
                }
              bad_bits = tail != 0;
              pads = c.group - count - 1;
              count = nbits = 0;
              acc = 0;
              last_pad = 1;
              if (!pads)
                {
                  bn_release (&pend);
                  if (bad_bits)
                    {
                      invalid = 1;
                      break;
                    }
                }
              continue;
            }
          if (v < 0)
            {
              if (ignore && ch != '=')
                continue;
              if (pend.hold && count
                  && bn_drop_group (kind, &c, ignore, buf, n, i, count,
                                    n == BN_BLOCK))
                pend.n = 0;
              invalid = 1;
              break;
            }
          if (kind == BN_Z85)
            {
              acc = acc * 85 + (unsigned) v;
              if (++count == 5)
                {
                  if (acc > 0xffffffffu)
                    {
                      invalid = 1;
                      break;
                    }
                  putchar ((int) (acc >> 24) & 0xff);
                  putchar ((int) (acc >> 16) & 0xff);
                  putchar ((int) (acc >> 8) & 0xff);
                  putchar ((int) acc & 0xff);
                  acc = 0;
                  count = 0;
                }
              continue;
            }
          if (kind == BN_BASE2LSBF)
            acc |= (uint64_t) v << count;
          else
            {
              acc = (acc << c.bits) | (unsigned) v;
              nbits += c.bits;
            }
          count++;
          if (kind == BN_BASE2LSBF)
            {
              if (count == 8)
                {
                  putchar ((int) acc);
                  acc = 0;
                  count = 0;
                }
              continue;
            }
          if (nbits >= 8)
            {
              nbits -= 8;
              bn_emit (&pend, (int) (acc >> nbits) & 0xff);
              acc &= nbits ? (1u << nbits) - 1 : 0;
            }
          last_pad = 0;
          if (count == c.group)
            {
              count = 0;
              bn_release (&pend);
            }
        }
      if (invalid || n < BN_BLOCK)
        break;
    }

  if (!rc && !invalid && count)
    {
      uint64_t tail = nbits ? acc & ((1u << nbits) - 1) : 0;
      if (kind == BN_Z85 || kind == BN_BASE2LSBF || kind == BN_BASE2MSBF
          || kind == BN_BASE16 || !bn_partial_ok (&c, count) || tail)
        invalid = 1;
    }
  int drop = !rc && !invalid && pads && last_pad;
  if (!rc && !invalid && pads)
    invalid = 1;
  if (drop)
    pend.n = 0;
  else
    bn_release (&pend);
  free (whole);
  free (buf);
  if (bn_finish_output ())
    rc = 1;
  if (invalid && !rc)
    {
      bn_error ("invalid input");
      rc = 1;
    }
  return rc;
}

/* Match 64-bit Debian even on 32-bit targets. A count above INT64_MAX
   disables wrapping. Negative or malformed counts are errors. */
static int
bn_wrap (const char *s, uint64_t *wrap)
{
  char *end;
  errno = 0;
  intmax_t n = strtoimax (s, &end, 10);
  if (end == s || *end || n < 0)
    return -1;
  *wrap = errno == ERANGE || n > INT64_MAX ? 0 : (uint64_t) n;
  return 0;
}

enum { BN_OPT_KIND = 1000 };

static const struct bos_longopt bn_longopts[] = {
  { "base64", BOS_NO_ARG, BN_OPT_KIND + BN_BASE64 },
  { "base64url", BOS_NO_ARG, BN_OPT_KIND + BN_BASE64URL },
  { "base32", BOS_NO_ARG, BN_OPT_KIND + BN_BASE32 },
  { "base32hex", BOS_NO_ARG, BN_OPT_KIND + BN_BASE32HEX },
  { "base16", BOS_NO_ARG, BN_OPT_KIND + BN_BASE16 },
  { "base2msbf", BOS_NO_ARG, BN_OPT_KIND + BN_BASE2MSBF },
  { "base2lsbf", BOS_NO_ARG, BN_OPT_KIND + BN_BASE2LSBF },
  { "decode", BOS_NO_ARG, 'd' },
  { "ignore-garbage", BOS_NO_ARG, 'i' },
  { "wrap", BOS_REQ_ARG, 'w' },
  { "z85", BOS_NO_ARG, BN_OPT_KIND + BN_Z85 },
  { "help", BOS_NO_ARG, BOS_OPT_HELP },
  { "version", BOS_NO_ARG, BOS_OPT_VERSION },
  { NULL, 0, 0 }
};

static const char bn_help[] =
  "Usage: basenc [OPTION]... [FILE]\n"
  "Write FILE, or standard input, in the chosen text encoding, or with -d\n"
  "turn that encoding back into the original bytes.\n"
  "\n"
  "Encodings (give one; the last one given is used):\n"
  "      --base64          RFC 4648 base64 ('+' and '/')\n"
  "      --base64url       RFC 4648 base64 for URLs and file names ('-' and '_')\n"
  "      --base32          RFC 4648 base32\n"
  "      --base32hex       RFC 4648 base32 with the extended hex alphabet\n"
  "      --base16          hexadecimal, two upper-case digits per byte\n"
  "      --base2msbf       eight '0'/'1' digits per byte, high bit first\n"
  "      --base2lsbf       eight '0'/'1' digits per byte, low bit first\n"
  "      --z85             ZeroMQ Z85; input must be a multiple of 4 bytes\n"
  "\n"
  "Options:\n"
  "  -d, --decode          decode instead of encoding\n"
  "  -i, --ignore-garbage  when decoding, skip characters outside the alphabet\n"
  "  -w, --wrap=COLS       break encoded lines after COLS characters\n"
  "                        (default 76; 0 writes one line with no newline)\n"
  "      --help            show this help and exit\n"
  "      --version         show the version and exit\n"
  "\n"
  "With no FILE, or when FILE is -, read standard input. Newlines are\n"
  "always skipped when decoding. Exit status is 1 for invalid input.\n";

/* base32's options: basenc's, without the encodings. */
static const struct bos_longopt bn_fixed_longopts[] = {
  { "decode", BOS_NO_ARG, 'd' },
  { "ignore-garbage", BOS_NO_ARG, 'i' },
  { "wrap", BOS_REQ_ARG, 'w' },
  { "help", BOS_NO_ARG, BOS_OPT_HELP },
  { "version", BOS_NO_ARG, BOS_OPT_VERSION },
  { NULL, 0, 0 }
};

static const char bn_base32_help[] =
  "Usage: base32 [OPTION]... [FILE]\n"
  "Write FILE, or standard input, as RFC 4648 base32, or with -d turn\n"
  "base32 back into the original bytes.\n"
  "\n"
  "  -d, --decode          decode instead of encoding\n"
  "  -i, --ignore-garbage  when decoding, skip characters outside the alphabet\n"
  "  -w, --wrap=COLS       break encoded lines after COLS characters\n"
  "                        (default 76; 0 writes one line with no newline)\n"
  "      --help            show this help and exit\n"
  "      --version         show the version and exit\n"
  "\n"
  "With no FILE, or when FILE is -, read standard input.\n";

/* basenc, or with FIXED >= 0 a command for one encoding (base32), which
   takes no encoding option. Exported for base32.c. */
int
bashos_basenc_run (WORD_LIST *list, const char *name, int fixed)
{
  int decode = 0, ignore = 0, c, rc;
  enum bn_kind kind = fixed >= 0 ? (enum bn_kind) fixed : BN_NONE;
  uint64_t wrap = 76;
  const char *file = NULL, *prog = bos_shim_prog_name (name);
  bos_getopt g;

  bos_getopt_init (&g, prog, "diw:", fixed >= 0 ? bn_fixed_longopts : bn_longopts, list);
  while ((c = bos_getopt_next (&g)) != -1)
    {
      switch (c)
        {
        case 'd': decode = 1; break;
        case 'i': ignore = 1; break;
        case 'w':
          if (bn_wrap (g.optarg, &wrap) < 0)
            {
              builtin_error ("invalid wrap size: %s", bos_q (g.optarg));
              bos_getopt_free (&g);
              return 1;
            }
          break;
        case BOS_OPT_HELP:
          bos_getopt_free (&g);
          fputs (fixed == BN_BASE32 ? bn_base32_help : bn_help, stdout);
          return fflush (stdout) ? 1 : 0;
        case BOS_OPT_VERSION:
          bos_getopt_free (&g);
          printf ("%s (bash-os)\n", name);
          return fflush (stdout) ? 1 : 0;
        default:
          if (fixed < 0 && c >= BN_OPT_KIND + BN_BASE64 && c <= BN_OPT_KIND + BN_Z85)
            {
              kind = (enum bn_kind) (c - BN_OPT_KIND);
              break;
            }
          bos_getopt_free (&g);
          return 1;
        }
    }
  if (kind == BN_NONE)
    {
      builtin_error ("missing encoding type");
      bos_shim_try_help ("basenc");
      bos_getopt_free (&g);
      return 1;
    }
  if (g.noperands > 1)
    {
      builtin_error ("extra operand %s", bos_q (g.operands[1]));
      bos_shim_try_help (name);
      bos_getopt_free (&g);
      return 1;
    }
  if (g.noperands)
    file = g.operands[0];
  int fd = !file || !strcmp (file, "-") ? 0 : open (file, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    {
      bos_name_error (file, errno);
      bos_getopt_free (&g);
      return 1;
    }
  rc = decode ? bn_decode (kind, fd, ignore) : bn_encode (kind, fd, wrap);
  if (fd != 0 && close (fd) < 0)
    rc = 1;
  bos_getopt_free (&g);
  return rc;
}

int
basenc_builtin (WORD_LIST *list)
{
  return bashos_basenc_run (list, "basenc", -1);
}

int bashos_basenc_base32 = BN_BASE32;

char *basenc_doc[] = {
  "Encode or decode data as base64, base64url, base32, base32hex,",
  "base16, base2 (either bit order) or Z85.",
  "",
  "Choose the encoding with --base64, --base64url, --base32, --base32hex,",
  "--base16, --base2msbf, --base2lsbf or --z85. -d decodes, -i skips",
  "characters outside the alphabet, and -w COLS wraps encoded lines",
  "(76 by default, 0 for none). Reads FILE, or standard input.",
  (char *) NULL
};

struct builtin basenc_struct = {
  "basenc",
  basenc_builtin,
  BUILTIN_ENABLED,
  basenc_doc,
  "basenc ENCODING [-di] [-w COLS] [FILE]",
  0
};
