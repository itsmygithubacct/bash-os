/* SPDX-License-Identifier: MIT */
/* uudecode.c — decode traditional uuencode (`begin MODE NAME`) and
 *                   base64-uuencode (`begin-base64 MODE NAME`) streams.
 *
 *   uudecode [-cm] [-o OUT] [FILE...]
 *
 * Written independently. Header rules, statuses and partial output follow
 * GNU sharutils uudecode as black-box runs of it show them: the first line
 * starting "begin" must be a valid header, malformed input stops with
 * status 2 and keeps what was already decoded, an unreadable FILE gives
 * status 4 after the others are decoded, and an output failure stops with
 * status 8. A zero-length base64 line is malformed input and stays status
 * 2. GNU sharutils exits 8 for that line, because fwrite of a zero-length
 * buffer fails its check; that status is not copied. -m is a no-op.
 *
 * FILE = "-" or omitted reads stdin. -o "-" or "/dev/stdout" writes to
 * stdout (does not chmod). Otherwise the output path defaults to the
 * filename baked into the begin line, with its mode's permission bits.
 */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include "loadables.h"
#include "gnu-longopt.h"

#define BU_INVALID   2		/* malformed input: stops the run */
#define BU_NO_INPUT  4		/* a FILE cannot be opened: the rest still run */
#define BU_NO_OUTPUT 8		/* the output cannot be opened or written: stops */

#define BU_LINE 16384

static int
b64val (int c)
{
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

/* SRC cannot be decoded, for the reason TEXT. */
static int
bu_fatal (const char *src, const char *text)
{
  fflush (stdout);
  fprintf (stderr, "uudecode fatal error:\n%s: %s\n", src, text);
  return BU_INVALID;
}

/* The base64 text S, decoded in place. -1: it is none. */
static int
bu_decode_name (char *s)
{
  char *to = s;
  unsigned v = 0;
  int bits = 0;

  for (; *s && *s != '='; s++)
    {
      int d = b64val ((unsigned char) *s);
      if (d < 0)
	return -1;
      v = (v << 6 | (unsigned) d) & 0xffffff;
      if ((bits += 6) >= 8)
	*to++ = (char) (v >> (bits -= 8));
    }
  *to = 0;
  return 0;
}

/* Find the header. The first line starting "begin" decides: it is
   "begin " or "begin-base64 ", either with "-encoded" when the name is in
   base64, an octal mode as scanf reads one (sign and
   leading blanks allowed, it ends at the first non-octal digit), then a
   non-empty name running to the newline with trailing blanks dropped.
   A header cut off before its newline is not one. */
static int
bu_header (FILE *in, const char *src, int *is_b64, unsigned *mode,
	   char *name)
{
  char line[BU_LINE];
  const char *p;
  size_t len;
  unsigned long v = 0;
  int neg = 0, digits = 0, encoded;

  do
    if (!fgets (line, sizeof line, in))
      goto bad;
  while (strncmp (line, "begin", 5));

  p = line + 5;
  if ((*is_b64 = !strncmp (p, "-base64", 7)))
    p += 7;
  if ((encoded = !strncmp (p, "-encoded", 8)))
    p += 8;
  if (*p++ != ' ')
    goto bad;
  len = strlen (line);
  if (line[len - 1] != '\n')
    goto bad;

  while (isspace ((unsigned char) *p)) p++;
  if (*p == '+' || *p == '-')
    neg = *p++ == '-';
  for (; *p >= '0' && *p <= '7'; p++, digits++)
    v = v * 8 + (unsigned) (*p - '0');
  if (!digits)
    goto bad;
  *mode = (unsigned) (neg ? -v : v) & 0777;

  while (isspace ((unsigned char) *p)) p++;
  len = strlen (p);
  while (len && isspace ((unsigned char) p[len - 1])) len--;
  if (!len)
    goto bad;
  memcpy (name, p, len);
  name[len] = 0;
  if (encoded && (bu_decode_name (name) < 0 || !*name))
    goto bad;
  return 0;

bad:
  return bu_fatal (src, "Invalid or missing 'begin' line");
}

/* Traditional uuencode. The first byte of a line gives its decoded length;
   a zero length ends the data, and the next line must be "end". As with
   GNU, the length alone counts: a line shorter than it says decodes the
   bytes after it in the line buffer, which are its newline, the NUL fgets
   stores, and whatever earlier, longer lines left there (zero at first). */
#define UU_DEC(c) (((unsigned) (c) - ' ') & 077)

static int
bu_body_uu (FILE *in, FILE *out, const char *src)
{
  char buf[BU_LINE];
  int n;

  memset (buf, 0, sizeof buf);
  for (;;)
    {
      const unsigned char *p = (const unsigned char *) buf + 1;
      if (!fgets (buf, sizeof buf, in))
	{
	  return bu_fatal (src, "Short file");
	}
      if ((n = UU_DEC (buf[0])) == 0)
	break;
      for (; n > 0; p += 4, n -= 3)
	{
	  unsigned a = UU_DEC (p[0]), b = UU_DEC (p[1]);
	  unsigned c = UU_DEC (p[2]), d = UU_DEC (p[3]);
	  putc ((a << 2 | b >> 4) & 0xff, out);
	  if (n > 1)
	    putc ((b << 4 | c >> 2) & 0xff, out);
	  if (n > 2)
	    putc ((c << 6 | d) & 0xff, out);
	}
    }
  if (!fgets (buf, sizeof buf, in)
      || (strcmp (buf, "end\n") && strcmp (buf, "end\r\n")))
    {
      builtin_error ("%s: no end line", src);
      return BU_INVALID;
    }
  return 0;
}

/* One four-character base64 group into OUT: the byte count, or -1. */
static int
bu_quantum (const unsigned char *q, unsigned char *out)
{
  int a = b64val (q[0]), b = b64val (q[1]), c, d;

  if (a < 0 || b < 0)
    return -1;
  out[0] = (unsigned char) (a << 2 | b >> 4);
  if (q[2] == '=')
    return q[3] == '=' ? 1 : -1;
  if ((c = b64val (q[2])) < 0)
    return -1;
  out[1] = (unsigned char) (b << 4 | c >> 2);
  if (q[3] == '=')
    return 2;
  if ((d = b64val (q[3])) < 0)
    return -1;
  out[2] = (unsigned char) (c << 6 | d);
  return 3;
}

/* Base64 lines up to one starting "====". Newlines are not data; every
   other byte joins a four-character group, which may span lines, and a group
   left incomplete at the terminator is dropped. A line with no base64
   characters is invalid input (status 2): GNU sharutils exits 8 there.
   A line with a bad group writes nothing, so the output keeps only the
   lines before it. */
static int
bu_body_b64 (FILE *in, FILE *out, const char *src)
{
  char buf[BU_LINE];
  unsigned char group[4], obuf[BU_LINE];
  int held = 0;

  for (;;)
    {
      size_t len, made = 0;
      if (!fgets (buf, sizeof buf, in))
	{
	  return bu_fatal (src, "Short file");
	}
      if (!strncmp (buf, "====", 4))
	return 0;
      len = strlen (buf);
      int payload = 0;
      for (size_t i = 0; i < len; i++)
	{
	  int k;
	  if (buf[i] == '\n')
	    continue;
	  payload = 1;
	  group[held++] = (unsigned char) buf[i];
	  if (held < 4)
	    continue;
	  held = 0;
	  if ((k = bu_quantum (group, obuf + made)) < 0)
	    {
	      return bu_fatal (src, "invalid input");
	    }
	  made += (size_t) k;
	}
      /* A line with no base64 characters is invalid input (status 2).
         GNU sharutils fwrite's that empty decode with nmemb 1 and exits 8.
         Do not copy that. */
      if (!payload)
	{
	  return bu_fatal (src, "invalid input");
	}
      if (made && fwrite (obuf, 1, made, out) != made)
	return -1;
    }
}

/* Decode the first stream in IN: 0, or the status that ends the run. */
static int
bu_decode (FILE *in, const char *src, const char *override, int ignore_chmod)
{
  char name[BU_LINE];
  unsigned mode = 0;
  int is_b64, rc, to_stdout;
  const char *outpath;
  FILE *out;

  if ((rc = bu_header (in, src, &is_b64, &mode, name)) != 0)
    return rc;

  /* Output: -o overrides; "-" or "/dev/stdout" goes to stdout untouched. */
  outpath = override ? override : name;
  to_stdout = !strcmp (outpath, "-") || !strcmp (outpath, "/dev/stdout");
  out = to_stdout ? stdout : fopen (outpath, "wb");
  if (!out || (!to_stdout && fchmod (fileno (out), mode) < 0 && !ignore_chmod))
    {
      builtin_error ("%s: %s", outpath, strerror (errno));
      if (out)
	fclose (out);
      return BU_NO_OUTPUT;
    }

  rc = is_b64 ? bu_body_b64 (in, out, src) : bu_body_uu (in, out, src);
  if (to_stdout ? fflush (out) != 0 || ferror (out) : fclose (out) != 0)
    rc = -1;
  if (rc < 0)
    {
      builtin_error ("%s: %s", outpath, strerror (errno));
      rc = BU_NO_OUTPUT;
    }
  return rc;
}

static void
bu_usage (FILE *out)
{
  fputs ("Usage:  uudecode [ -<flag> [<val>] | --<name>[{=| }<val>] ]... [<file>...]\n", out);
}

int
uudecode_builtin (WORD_LIST *list)
{
  static const struct bos_longopt longopts[] = {
    { "output-file", BOS_REQ_ARG, 'o' }, { "ignore-chmod", BOS_NO_ARG, 'c' },
    { "version", BOS_NO_ARG, 'v' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
  };
  const char *override = NULL;
  int status = EXECUTION_SUCCESS, ignore_chmod = 0, c;
  bos_getopt g;

  bos_getopt_init (&g, "uudecode", "chmo:v", longopts, list);   /* -m does nothing */
  g.posix = 1;
  g.no_hint = 1;
  while ((c = bos_getopt_next (&g)) != -1)
    switch (c)
      {
      case 'm': break;
      case 'c': ignore_chmod = 1; break;
      case 'o': override = g.optarg; break;
      case 'h':
	bu_usage (stdout);
	fputs ("Decode an encoded file.\n\n"
	       "  -o, --output-file=FILE     direct output to FILE\n"
	       "  -c, --ignore-chmod         go on when the permissions cannot be set\n"
	       "  -h, --help                 display usage information and exit\n"
	       "  -v, --version              output version information and exit\n\n"
	       "With no <file>, or when it is -, read standard input.\n", stdout);
	goto done;
      case 'v': puts ("uudecode (bash-os) 4.15.2"); goto done;
      default:
	bu_usage (stderr);
	bos_try_help ("uudecode");
	status = EXECUTION_FAILURE;
	goto done;
      }

  if (!g.noperands)
    status = bu_decode (stdin, "standard input", override, ignore_chmod);
  for (int i = 0; i < g.noperands; i++)
    {
      const char *src = g.operands[i];
      int is_stdin = !strcmp (src, "-"), rc;
      FILE *in = is_stdin ? stdin : fopen (src, "r");
      if (!in)
	{
	  builtin_error ("%s: %s", src, strerror (errno));
	  status = BU_NO_INPUT;
	  continue;
	}
      rc = bu_decode (in, is_stdin ? "standard input" : src, override, ignore_chmod);
      if (!is_stdin)
	fclose (in);
      if (rc)
	{
	  status = rc;
	  break;
	}
    }
done:
  bos_getopt_free (&g);
  return status;
}

char *uudecode_doc[] = {
  "Decode traditional uuencode and base64-uuencode streams.",
  "",
  "    uudecode [-cm] [-o OUT] [FILE...]",
  "",
  "Each FILE ('-' or none for stdin) is searched for its first line",
  "starting 'begin': 'begin MODE NAME' starts uuencoded lines ending with",
  "a zero-length line and 'end', 'begin-base64 MODE NAME' base64 lines",
  "ending with '===='. Output goes to NAME, or OUT with -o, with the",
  "permission bits of MODE; '-' and '/dev/stdout' write to stdout. -m is",
  "accepted as a no-op.",
  "",
  "Exit status is 2 for malformed input and 8 when the output cannot be",
  "written, both stopping at once and keeping what was decoded; 4 when a",
  "FILE cannot be opened, after decoding the others; otherwise 0.",
  "A zero-length base64 line stays status 2. GNU sharutils exits 8 for",
  "that line because fwrite of a zero-length buffer fails its check;",
  "that status-8 result is not copied.",
  (char *) NULL
};

struct builtin uudecode_struct = {
  "uudecode", uudecode_builtin, BUILTIN_ENABLED, uudecode_doc,
  "uudecode [-cm] [-o OUT] [FILE...]", 0
};
