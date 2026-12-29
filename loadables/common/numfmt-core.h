/* SPDX-License-Identifier: MIT */
/* The numfmt builtin and the "coreutils numfmt" verb share this command. */
#ifndef BASH_OS_NUMFMT_CORE_H
#define BASH_OS_NUMFMT_CORE_H

#include "runtime.h"

BOS_SHARED int bcu_numfmt_cmd (WORD_LIST *list);

/* Modules supply their own copy. In the shell only _runtime/numfmt.c
   supplies the command, using the other runtime helpers by reference. */
#if defined (BOS_BODIES) || defined (BOS_NUMFMT_HERE)
#include <ctype.h>
#include <errno.h>
#include <float.h>
#include <inttypes.h>
#include <langinfo.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "own-stdin.h"

/* ===================================================================
 * numfmt — reformat numbers to and from human-readable scales.
 *
 * The GNU numfmt(1) surface: --from/--to (none, auto, si, iec, iec-i),
 * --from-unit/--to-unit, --round, --suffix, --padding, --grouping,
 * --format, --field, -d/--delimiter, --header[=N], --invalid, -z and
 * --debug (GNU's warnings). Operands and stdin lines are
 * split into fields; only the selected fields (default 1) are converted.
 * Conversion errors exit 2, stopping at the first one unless --invalid
 * selects fail/warn/ignore; option errors exit 1.
 * =================================================================== */

extern char *this_command_name;

/* Both entry points report "numfmt: message" without a script location. */
static void bcu_nf_error (const char *fmt, ...)
  __attribute__ ((format (printf, 1, 2)));
static void
bcu_nf_error (const char *fmt, ...)
{
  va_list ap;
  fflush (stdout);
  fputs ("numfmt: ", stderr);
  va_start (ap, fmt);
  vfprintf (stderr, fmt, ap);
  va_end (ap);
  fputc ('\n', stderr);
  fflush (stderr);
}

typedef enum { BCU_SCALE_NONE, BCU_SCALE_AUTO, BCU_SCALE_SI, BCU_SCALE_IEC, BCU_SCALE_IEC_I } bcu_scale_t;
typedef enum { BCU_ROUND_UP, BCU_ROUND_DOWN, BCU_ROUND_FROM_ZERO, BCU_ROUND_TO_ZERO, BCU_ROUND_NEAREST } bcu_round_t;
typedef enum { BCU_INVAL_ABORT, BCU_INVAL_FAIL, BCU_INVAL_WARN, BCU_INVAL_IGNORE } bcu_inval_t;
typedef enum { BCU_NF_OK, BCU_NF_OVERFLOW, BCU_NF_INVALID, BCU_NF_FORBIDDEN,
               BCU_NF_BAD_SUFFIX, BCU_NF_MISSING_I, BCU_NF_TRAILING } bcu_nf_err;

/* Digits a long double prints without loss (LDBL_DIG), and 999Q. */
#define BCU_NF_UNSCALED_DIGITS 18
#define BCU_NF_MAX_DIGITS      33

typedef struct { uintmax_t lo, hi; } bcu_nf_range;

typedef struct {
  bcu_scale_t from, to;
  bcu_round_t round;
  bcu_inval_t inval;
  const char *suffix;
  uintmax_t from_unit, to_unit;
  int grouping;
  intmax_t padding;          /* >0 right-align, <0 left-align, 0 none */
  int zero_width;            /* width of a %0Nf format */
  long precision;            /* precision of a %.Nf format, or -1 */
  char *fmt_prefix, *fmt_suffix;
  int auto_padding;
  int delimiter;             /* -1: blanks separate fields */
  int line_delim;
  bcu_nf_range *fields;      /* NULL: only field 1 */
  size_t nfields;
  const char *radix;
  size_t radix_len;
  int stop;                  /* an abort-mode conversion error was reported */
  int debug;                 /* --debug: warn about likely misuse */
  int lossy;                 /* current field may have lost precision */
} bcu_numfmt_t;

static const char *const bcu_nf_from_names[] = { "none", "auto", "si", "iec", "iec-i", NULL };
static const bcu_scale_t bcu_nf_from_types[] = { BCU_SCALE_NONE, BCU_SCALE_AUTO, BCU_SCALE_SI, BCU_SCALE_IEC, BCU_SCALE_IEC_I };
static const char *const bcu_nf_to_names[] = { "none", "si", "iec", "iec-i", NULL };
static const bcu_scale_t bcu_nf_to_types[] = { BCU_SCALE_NONE, BCU_SCALE_SI, BCU_SCALE_IEC, BCU_SCALE_IEC_I };
static const char *const bcu_nf_round_names[] = { "up", "down", "from-zero", "towards-zero", "nearest", NULL };
static const char *const bcu_nf_inval_names[] = { "abort", "fail", "warn", "ignore", NULL };

static int
bcu_nf_try (void)
{
  fprintf (stderr, "Try 'numfmt --help' for more information.\n");
  return EXECUTION_FAILURE;
}

static void
bcu_nf_error_quoted (const char *fmt, const char *arg)
{
  char *q = bos_quote (arg);
  bcu_nf_error (fmt, q ? q : arg);
  free (q);
}

static long double
bcu_nf_abs (long double v)
{
  return v < 0 ? -v : v;
}

static long double
bcu_nf_pow (long double base, long n)
{
  long double r = 1;
  while (n-- > 0) r *= base;
  return r;
}

/* Round to an integer without libm. Magnitudes this large already have
   no fractional bits worth keeping in a long double. */
static long double
bcu_nf_round (long double v, bcu_round_t mode)
{
  if (v >= 9.2e18L || v <= -9.2e18L)
    return v;
  intmax_t i = (intmax_t) v;              /* truncates towards zero */
  switch (mode)
    {
    case BCU_ROUND_UP:        if ((long double) i < v) i++; break;
    case BCU_ROUND_DOWN:      if ((long double) i > v) i--; break;
    case BCU_ROUND_FROM_ZERO:
      if (v < 0 && (long double) i > v) i--;
      else if (v > 0 && (long double) i < v) i++;
      break;
    case BCU_ROUND_TO_ZERO:   break;
    case BCU_ROUND_NEAREST:   i = (intmax_t) (v < 0 ? v - 0.5L : v + 0.5L); break;
    }
  return (long double) i;
}

/* --from-unit/--to-unit: N, NK (K=1000) or NKi (Ki=1024), nonzero. */
static int
bcu_nf_unit_size (const char *s, uintmax_t *out)
{
  const char *units = "KMGTPEZYRQ";
  char *end = NULL;
  uintmax_t n = 0;
  if (!isdigit ((unsigned char) *s)) goto bad;
  errno = 0;
  n = strtoumax (s, &end, 10);
  if (errno) goto bad;
  if (*end)
    {
      char unit = *end == 'k' ? 'K' : *end;
      const char *pos = strchr (units, unit);
      if (!pos) goto bad;
      int power = (int) (pos - units) + 1;
      uintmax_t base = 1000;
      end++;
      if (*end == 'i') { base = 1024; end++; }
      if (*end) goto bad;
      while (power--)
        {
          if (n > UINTMAX_MAX / base) goto bad;
          n *= base;
        }
    }
  if (n == 0) goto bad;
  *out = n;
  return 0;
bad:
  bcu_nf_error_quoted ("invalid unit size: %s", s);
  return -1;
}

static int
bcu_nf_add_range (bcu_numfmt_t *nf, uintmax_t lo, uintmax_t hi)
{
  bcu_nf_range *grown = realloc (nf->fields, (nf->nfields + 1) * sizeof *grown);
  if (!grown) { bcu_nf_error ("out of memory"); return -1; }
  nf->fields = grown;
  nf->fields[nf->nfields].lo = lo;
  nf->fields[nf->nfields].hi = hi;
  nf->nfields++;
  return 0;
}

/* cut(1)-style field list: N, N-, N-M, -M and a lone '-', separated by
   commas or blanks. */
static int
bcu_nf_parse_fields (bcu_numfmt_t *nf, const char *spec)
{
  const char *p = strcmp (spec, "-") == 0 ? "1-" : spec;
  for (;;)
    {
      uintmax_t lo = 0, hi = 0;
      int have_lo = 0, have_hi = 0, dash = 0;
      while (isdigit ((unsigned char) *p))
        {
          if (lo > (UINTMAX_MAX - 1) / 10) goto too_large;
          lo = lo * 10 + (uintmax_t) (*p++ - '0');
          have_lo = 1;
        }
      if (*p == '-')
        {
          dash = 1;
          p++;
          if (have_lo && lo == 0) goto from_one;
          while (isdigit ((unsigned char) *p))
            {
              if (hi > (UINTMAX_MAX - 1) / 10) goto too_large;
              hi = hi * 10 + (uintmax_t) (*p++ - '0');
              have_hi = 1;
            }
          if (*p == '-')
            {
              bcu_nf_error ("invalid field range");
              return bcu_nf_try ();
            }
        }
      if (*p && *p != ',' && !isblank ((unsigned char) *p))
        {
          bcu_nf_error_quoted ("invalid field value %s", p);
          return bcu_nf_try ();
        }
      if (dash)
        {
          uintmax_t first = have_lo ? lo : 1;
          if (!have_hi)
            hi = UINTMAX_MAX;
          else if (hi < first)
            {
              bcu_nf_error ("invalid decreasing range");
              return bcu_nf_try ();
            }
          if (bcu_nf_add_range (nf, first, hi) < 0) return EXECUTION_FAILURE;
        }
      else
        {
          if (lo == 0) goto from_one;
          if (bcu_nf_add_range (nf, lo, lo) < 0) return EXECUTION_FAILURE;
        }
      if (!*p) break;
      p++;
    }
  return EXECUTION_SUCCESS;
from_one:
  bcu_nf_error ("fields are numbered from 1");
  return bcu_nf_try ();
too_large:
  bcu_nf_error ("field number is too large");
  return bcu_nf_try ();
}

/* --format: one %[0]['][-][N][.N]f directive, with literal text around
   it. As in GNU numfmt, the prefix keeps the first bytes of the text,
   one per character or %% pair, and both sides are printed verbatim. */
static int
bcu_nf_parse_format (bcu_numfmt_t *nf, const char *fmt)
{
  size_t i = 0, prefix_len = 0;
  char *q;
  while (!(fmt[i] == '%' && fmt[i + 1] != '%'))
    {
      if (!fmt[i])
        {
          q = bos_quote (fmt);
          bcu_nf_error ("format %s has no %% directive", q ? q : fmt);
          free (q);
          return EXECUTION_FAILURE;
        }
      prefix_len++;
      i += (fmt[i] == '%') + 1;
    }
  i++;
  int zero = 0;
  for (;;)
    {
      size_t skip = strspn (fmt + i, " ");
      i += skip;
      if (fmt[i] == '\'') { nf->grouping = 1; i++; }
      else if (fmt[i] == '0') { zero = 1; i++; }
      else if (!skip) break;
    }
  char *end = NULL;
  errno = 0;
  intmax_t pad = strtoimax (fmt + i, &end, 10);
  if (pad < 0)
    nf->padding = pad;
  else if (pad > 0)
    {
      if (zero) nf->zero_width = pad > INT_MAX ? INT_MAX : (int) pad;
      else nf->padding = pad;
    }
  i = (size_t) (end - fmt);
  if (!fmt[i])
    {
      q = bos_quote (fmt);
      bcu_nf_error ("format %s ends in %%", q ? q : fmt);
      free (q);
      return EXECUTION_FAILURE;
    }
  if (fmt[i] == '.')
    {
      i++;
      errno = 0;
      long prec = strtol (fmt + i, &end, 10);
      if (errno == ERANGE || prec < 0 || isblank ((unsigned char) fmt[i]) || fmt[i] == '+')
        {
          q = bos_quote (fmt);
          bcu_nf_error ("invalid precision in format %s", q ? q : fmt);
          free (q);
          return EXECUTION_FAILURE;
        }
      nf->precision = prec;
      i = (size_t) (end - fmt);
    }
  if (fmt[i] != 'f')
    {
      q = bos_quote (fmt);
      bcu_nf_error ("invalid format %s, directive must be %%[0]['][-][N][.][N]f", q ? q : fmt);
      free (q);
      return EXECUTION_FAILURE;
    }
  i++;
  size_t suffix_pos = i;
  for (; fmt[i]; i += (fmt[i] == '%') + 1)
    if (fmt[i] == '%' && fmt[i + 1] != '%')
      {
        q = bos_quote (fmt);
        bcu_nf_error ("format %s has too many %% directives", q ? q : fmt);
        free (q);
        return EXECUTION_FAILURE;
      }
  if (prefix_len)
    {
      nf->fmt_prefix = savestring (fmt);
      nf->fmt_prefix[prefix_len] = '\0';
    }
  if (fmt[suffix_pos])
    nf->fmt_suffix = savestring (fmt + suffix_pos);
  return EXECUTION_SUCCESS;
}

/* Parse [-]DIGITS[.DIGITS][blanks][SUFFIX[i]]. PRECISION is the number of
   fraction digits, or 0 once a scale suffix was applied. */
static bcu_nf_err
bcu_nf_parse_number (bcu_numfmt_t *nf, const char *s, long double *out,
                     size_t *precision, const char **rest)
{
  const char *p = s;
  long double v = 0;
  int negative = 0, digits = 0, any = 0;
  *precision = 0;
  *rest = s;
  nf->lossy = 0;
  if (*p == '-') { negative = 1; p++; }
  for (; isdigit ((unsigned char) *p); p++)
    {
      int d = *p - '0';
      any = 1;
      if (v != 0 || d) digits++;
      if (digits > BCU_NF_UNSCALED_DIGITS) nf->lossy = 1;
      if (digits > BCU_NF_MAX_DIGITS) return BCU_NF_OVERFLOW;
      v = v * 10 + d;
    }
  int radix = strncmp (p, nf->radix, nf->radix_len) == 0;
  if (!any && !radix) return BCU_NF_INVALID;
  if (radix)
    {
      p += nf->radix_len;
      const char *start = p;
      long double frac = 0;
      int fdigits = 0;
      for (; isdigit ((unsigned char) *p); p++)
        {
          int d = *p - '0';
          if (frac != 0 || d) fdigits++;
          if (fdigits > BCU_NF_UNSCALED_DIGITS) nf->lossy = 1;
          if (fdigits > BCU_NF_MAX_DIGITS) return BCU_NF_OVERFLOW;
          frac = frac * 10 + d;
        }
      if (p == start) return BCU_NF_INVALID;
      *precision = (size_t) (p - start);
      v += frac / bcu_nf_pow (10, (long) *precision);
    }
  if (negative) v = -v;
  if (*p)
    {
      while (isblank ((unsigned char) *p)) p++;
      if (*p && !strchr ("KkMGTPEZYRQ", *p)) return BCU_NF_BAD_SUFFIX;
      if (nf->from == BCU_SCALE_NONE) return BCU_NF_FORBIDDEN;
      if (!*p)
        {
          /* Blanks after the number but no suffix letter. */
          *rest = p;
          return BCU_NF_TRAILING;
        }
      long power = (long) (strchr ("KMGTPEZYRQ", *p == 'k' ? 'K' : *p) - "KMGTPEZYRQ") + 1;
      long double base = (nf->from == BCU_SCALE_IEC || nf->from == BCU_SCALE_IEC_I) ? 1024 : 1000;
      p++;
      if (nf->from == BCU_SCALE_AUTO && *p == 'i')
        { base = 1024; p++; }
      else if (nf->from == BCU_SCALE_IEC_I)
        {
          if (*p != 'i') return BCU_NF_MISSING_I;
          p++;
        }
      *precision = 0;
      v *= bcu_nf_pow (base, power);
    }
  *out = v;
  *rest = p;
  return *p ? BCU_NF_TRAILING : BCU_NF_OK;
}

static void
bcu_nf_report (const bcu_numfmt_t *nf, bcu_nf_err e, const char *text, const char *rest)
{
  if (nf->inval == BCU_INVAL_IGNORE)
    return;
  switch (e)
    {
    case BCU_NF_OVERFLOW: bcu_nf_error_quoted ("value too large to be converted: %s", text); break;
    case BCU_NF_INVALID: bcu_nf_error_quoted ("invalid number: %s", text); break;
    case BCU_NF_FORBIDDEN: bcu_nf_error_quoted ("rejecting suffix in input: %s (consider using --from)", text); break;
    case BCU_NF_BAD_SUFFIX: bcu_nf_error_quoted ("invalid suffix in input: %s", text); break;
    case BCU_NF_MISSING_I: bcu_nf_error_quoted ("missing 'i' suffix in input: %s (e.g Ki/Mi/Gi)", text); break;
    case BCU_NF_TRAILING:
      {
        char *a = bos_quote (text), *b = bos_quote (rest);
        bcu_nf_error ("invalid suffix in input %s: %s", a ? a : text, b ? b : rest);
        free (a);
        free (b);
        break;
      }
    case BCU_NF_OK: break;
    }
}

static char *
bcu_nf_printf (const char *fmt, ...)
{
  va_list ap;
  va_start (ap, fmt);
  int n = vsnprintf (NULL, 0, fmt, ap);
  va_end (ap);
  if (n < 0) return NULL;
  char *out = malloc ((size_t) n + 1);
  if (!out) return NULL;
  va_start (ap, fmt);
  vsnprintf (out, (size_t) n + 1, fmt, ap);
  va_end (ap);
  return out;
}

/* Render VAL with the output scale, rounding and suffix. */
static char *
bcu_nf_render (const bcu_numfmt_t *nf, long double val, size_t precision)
{
  char fmt[64], *f = fmt;
  const char *suffix = nf->suffix ? nf->suffix : "";
  *f++ = '%';
  if (nf->grouping) *f++ = '\'';
  if (nf->zero_width) f += sprintf (f, "0%d", nf->zero_width);
  if (nf->to == BCU_SCALE_NONE)
    {
      long double scale = bcu_nf_pow (10, (long) precision);
      val = bcu_nf_round (val * scale, nf->round) / scale;
      strcpy (f, ".*Lf%s");
      return bcu_nf_printf (fmt, (int) precision, val, suffix);
    }
  long double base = nf->to == BCU_SCALE_SI ? 1000 : 1024;
  int power = 0;
  if (val >= -LDBL_MAX && val <= LDBL_MAX)
    while (bcu_nf_abs (val) >= base) { val /= base; power++; }
  long adjust = 0;
  if (nf->precision != -1)
    adjust = power * 3 < nf->precision ? power * 3 : nf->precision;
  else if (bcu_nf_abs (val) < 10)
    adjust = 1;           /* one decimal digit below 10 */
  long double scale = bcu_nf_pow (10, adjust);
  val = bcu_nf_round (val * scale, nf->round) / scale;
  if (bcu_nf_abs (val) >= base) { val /= base; power++; }
  int show_decimal = val != 0 && bcu_nf_abs (val) < 10 && power > 0;
  int prec = nf->precision == -1 ? show_decimal : (int) nf->precision;
  static const char *const units[] = { "", "K", "M", "G", "T", "P", "E", "Z", "Y", "R", "Q" };
  const char *unit = power == 1 && nf->to == BCU_SCALE_SI ? "k" : power <= 10 ? units[power] : "(error)";
  strcpy (f, ".*Lf%s%s%s");
  return bcu_nf_printf (fmt, prec, val, unit,
                        nf->to == BCU_SCALE_IEC_I && power > 0 ? "i" : "", suffix);
}

/* Display width of a rendered number: its character count. */
static int
bcu_nf_width (const char *s)
{
  size_t n = mbstowcs (NULL, s, 0);
  return n == (size_t) -1 ? (int) strlen (s) : (int) n;
}

static int
bcu_nf_included (const bcu_numfmt_t *nf, uintmax_t field)
{
  if (!nf->fields) return field == 1;
  for (size_t i = 0; i < nf->nfields; i++)
    if (nf->fields[i].lo <= field && field <= nf->fields[i].hi)
      return 1;
  return 0;
}

/* Convert one field in place. Returns 1 when it converted (or was not
   selected), 0 when it was invalid. */
static int
bcu_nf_field (bcu_numfmt_t *nf, char *text, uintmax_t field)
{
  if (!bcu_nf_included (nf, field))
    {
      fputs (text, stdout);
      return 1;
    }
  if (nf->suffix)
    {
      size_t tl = strlen (text), sl = strlen (nf->suffix);
      if (tl > sl && strcmp (text + tl - sl, nf->suffix) == 0)
        text[tl - sl] = '\0';
    }
  char *p = text;
  while (*p && isblank ((unsigned char) *p)) p++;
  intmax_t padding = nf->padding;
  if (nf->auto_padding)
    padding = (text < p || field > 1) ? (intmax_t) strlen (text) : 0;

  long double val = 0;
  size_t precision = 0;
  const char *rest = p;
  bcu_nf_err e = bcu_nf_parse_number (nf, p, &val, &precision, &rest);
  if (e != BCU_NF_OK)
    {
      bcu_nf_report (nf, e, p, rest);
      goto invalid;
    }
  if (nf->lossy && nf->debug)
    bcu_nf_error_quoted ("large input value %s: possible precision loss", p);
  if (nf->from_unit != 1 || nf->to_unit != 1)
    val = val * nf->from_unit / nf->to_unit;

  size_t used = nf->precision == -1 ? precision : (size_t) nf->precision;
  int exponent = 0;
  if (val >= -LDBL_MAX && val <= LDBL_MAX)
    for (long double t = bcu_nf_abs (val); t >= 10; t /= 10) exponent++;
  if (nf->to == BCU_SCALE_NONE && (size_t) exponent + used > BCU_NF_UNSCALED_DIGITS)
    {
      if (nf->inval != BCU_INVAL_IGNORE)
        {
          if (used)
            bcu_nf_error ("value/precision too large to be printed: '%Lg/%zu' (consider using --to)", val, used);
          else
            bcu_nf_error ("value too large to be printed: '%Lg' (consider using --to)", val);
        }
      goto invalid;
    }
  if (exponent > BCU_NF_MAX_DIGITS - 1)
    {
      if (nf->inval != BCU_INVAL_IGNORE)
        bcu_nf_error ("value too large to be printed: '%Lg' (cannot handle values > 999Q)", val);
      goto invalid;
    }
  char *out = bcu_nf_render (nf, val, used);
  if (!out)
    {
      bcu_nf_error ("failed to prepare value '%Lf' for printing", val);
      nf->stop = 1;
      return 0;
    }
  intmax_t pad = 0;
  if (padding)
    {
      intmax_t width = bcu_nf_width (out);
      if (padding < 0 && padding < -width) pad = padding + width;
      else if (padding > 0 && width < padding) pad = padding - width;
    }
  if (nf->fmt_prefix) fputs (nf->fmt_prefix, stdout);
  for (intmax_t i = pad; i > 0; i--) putchar (' ');
  fputs (out, stdout);
  for (intmax_t i = pad; i < 0; i++) putchar (' ');
  if (nf->fmt_suffix) fputs (nf->fmt_suffix, stdout);
  free (out);
  return 1;

invalid:
  if (nf->inval == BCU_INVAL_ABORT)
    nf->stop = 1;
  else
    fputs (text, stdout);
  return 0;
}

/* Split LINE into fields (blank-separated, or on the -d character),
   convert the selected ones and print the result. */
static int
bcu_nf_line (bcu_numfmt_t *nf, char *line, int newline)
{
  uintmax_t field = 0;
  int valid = 1;
  for (;;)
    {
      char *start = line, *end = line;
      field++;
      if (nf->delimiter >= 0)
        {
          if (*start != (char) nf->delimiter)
            while (*end && *end != (char) nf->delimiter) end++;
        }
      else
        {
          while (*end && (isblank ((unsigned char) *end) || *end == '\n')) end++;
          while (*end && !isblank ((unsigned char) *end) && *end != '\n') end++;
        }
      int last = *end == '\0';
      *end = '\0';
      if (!bcu_nf_field (nf, start, field)) valid = 0;
      if (nf->stop) return 0;
      if (last) break;
      putchar (nf->delimiter >= 0 ? nf->delimiter : ' ');
      line = end + 1;
    }
  if (newline) putchar (nf->line_delim);
  return valid;
}

static int
bcu_numfmt_run (bos_getopt *g, bcu_numfmt_t *nf)
{
  const char *format = NULL;
  uintmax_t header = 0;
  int field_seen = 0, c, k;

  while ((c = bos_getopt_next (g)) != -1)
    switch (c)
      {
      case 'f':
        if ((k = bos_argmatch ("numfmt", "--from", g->optarg, bcu_nf_from_names, NULL)) < 0) return EXECUTION_FAILURE;
        nf->from = bcu_nf_from_types[k];
        break;
      case 't':
        if ((k = bos_argmatch ("numfmt", "--to", g->optarg, bcu_nf_to_names, NULL)) < 0) return EXECUTION_FAILURE;
        nf->to = bcu_nf_to_types[k];
        break;
      case 'F':
        if (bcu_nf_unit_size (g->optarg, &nf->from_unit) < 0) return EXECUTION_FAILURE;
        break;
      case 'T':
        if (bcu_nf_unit_size (g->optarg, &nf->to_unit) < 0) return EXECUTION_FAILURE;
        break;
      case 'r':
        if ((k = bos_argmatch ("numfmt", "--round", g->optarg, bcu_nf_round_names, NULL)) < 0) return EXECUTION_FAILURE;
        nf->round = (bcu_round_t) k;
        break;
      case 'i':
        if ((k = bos_argmatch ("numfmt", "--invalid", g->optarg, bcu_nf_inval_names, NULL)) < 0) return EXECUTION_FAILURE;
        nf->inval = (bcu_inval_t) k;
        break;
      case 'p':
        {
          char *end = NULL;
          errno = 0;
          nf->padding = strtoimax (g->optarg, &end, 10);
          if (end == g->optarg || *end || nf->padding == 0)
            {
              bcu_nf_error_quoted ("invalid padding value %s", g->optarg);
              return EXECUTION_FAILURE;
            }
          break;
        }
      case 's': nf->suffix = g->optarg; break;
      case 'G': nf->grouping = 1; break;
      case 'd':
        if (g->optarg[0] && g->optarg[1])
          {
            bcu_nf_error ("the delimiter must be a single character");
            return EXECUTION_FAILURE;
          }
        nf->delimiter = (unsigned char) g->optarg[0];
        break;
      case 'l':
        if (field_seen++)
          {
            bcu_nf_error ("multiple field specifications");
            return EXECUTION_FAILURE;
          }
        if (bcu_nf_parse_fields (nf, g->optarg) != EXECUTION_SUCCESS) return EXECUTION_FAILURE;
        break;
      case 'H':
        header = 1;
        if (g->optarg)
          {
            char *end = NULL;
            errno = 0;
            header = strtoumax (g->optarg, &end, 10);
            if (!isdigit ((unsigned char) *g->optarg) || errno || *end || header == 0)
              {
                bcu_nf_error_quoted ("invalid header value %s", g->optarg);
                return EXECUTION_FAILURE;
              }
          }
        break;
      case 'm': format = g->optarg; break;
      case 'z': nf->line_delim = '\0'; break;
      case 'D': nf->debug = 1; break;
      case BOS_OPT_VERSION:
        puts ("numfmt (bash-os coreutils)");
        return EXECUTION_SUCCESS;
      case BOS_OPT_HELP:
        printf ("Usage: numfmt [OPTION]... [NUMBER]...\n"
                "  --from-unit=N  count each input unit as N bytes\n"
                "  --to-unit=N    express the result in units of N bytes\n");
        return EXECUTION_SUCCESS;
      default:
        return EXECUTION_FAILURE;
      }

  if (format && nf->grouping)
    {
      bcu_nf_error ("--grouping cannot be combined with --format");
      return EXECUTION_FAILURE;
    }
  if (format && bcu_nf_parse_format (nf, format) != EXECUTION_SUCCESS)
    return EXECUTION_FAILURE;
  if (nf->grouping && nf->to != BCU_SCALE_NONE)
    {
      bcu_nf_error ("grouping cannot be combined with --to");
      return EXECUTION_FAILURE;
    }
  nf->auto_padding = nf->padding == 0 && nf->delimiter < 0;
  /* --debug warnings, in GNU numfmt's order and words (G214). */
  if (nf->debug && nf->from == BCU_SCALE_NONE && nf->to == BCU_SCALE_NONE
      && !nf->grouping && nf->padding == 0 && !format)
    bcu_nf_error ("no conversion option specified");
  if (nf->debug && nf->grouping)
    {
      const char *sep = nl_langinfo (THOUSEP);
      if (!sep || !*sep)
        bcu_nf_error ("grouping has no effect in this locale");
    }
  if (nf->debug && header && g->noperands)
    bcu_nf_error ("--header ignored with command-line input");

  int valid = 1;
  if (g->noperands)
    for (int i = 0; i < g->noperands && !nf->stop; i++)
      {
        char *copy = savestring (g->operands[i]);
        valid &= bcu_nf_line (nf, copy, 1);
        free (copy);
      }
  else
    {
      FILE *in = bos_own_stdin ();
      if (!in)
        {
          bcu_nf_error ("stdin: %s", strerror (errno));
          return EXECUTION_FAILURE;
        }
      char *line = NULL;
      size_t cap = 0;
      ssize_t len;
      while (header && getdelim (&line, &cap, nf->line_delim, in) > 0)
        {
          fputs (line, stdout);
          header--;
        }
      while (!nf->stop && (len = getdelim (&line, &cap, nf->line_delim, in)) > 0)
        {
          int newline = line[len - 1] == (char) nf->line_delim;
          if (newline) line[len - 1] = '\0';
          valid &= bcu_nf_line (nf, line, newline);
        }
      int read_error = ferror (in);
      free (line);
      fclose (in);
      if (read_error)
        {
          bcu_nf_error ("error reading input");
          return EXECUTION_FAILURE;
        }
    }
  if (nf->debug && !valid && !nf->stop)
    bcu_nf_error ("failed to convert some of the input numbers");
  if (nf->stop) return 2;
  if (!valid && (nf->inval == BCU_INVAL_ABORT || nf->inval == BCU_INVAL_FAIL)) return 2;
  return EXECUTION_SUCCESS;
}

/* Diagnostics carry the program name GNU numfmt prints. */
BOS_SHARED int
bcu_numfmt_cmd (WORD_LIST *list)
{
  static const struct bos_longopt longopts[] = {
    { "from",            BOS_REQ_ARG, 'f' },
    { "from-unit",       BOS_REQ_ARG, 'F' },
    { "to",              BOS_REQ_ARG, 't' },
    { "to-unit",         BOS_REQ_ARG, 'T' },
    { "round",           BOS_REQ_ARG, 'r' },
    { "padding",         BOS_REQ_ARG, 'p' },
    { "suffix",          BOS_REQ_ARG, 's' },
    { "grouping",        BOS_NO_ARG,  'G' },
    { "delimiter",       BOS_REQ_ARG, 'd' },
    { "field",           BOS_REQ_ARG, 'l' },
    { "debug",           BOS_NO_ARG,  'D' },
    { "-debug",          BOS_NO_ARG,  'D' },
    { "header",          BOS_OPT_ARG, 'H' },
    { "format",          BOS_REQ_ARG, 'm' },
    { "invalid",         BOS_REQ_ARG, 'i' },
    { "zero-terminated", BOS_NO_ARG,  'z' },
    { "help",            BOS_NO_ARG,  BOS_OPT_HELP },
    { "version",         BOS_NO_ARG,  BOS_OPT_VERSION },
    { NULL, 0, 0 }
  };
  bcu_numfmt_t nf;
  bos_getopt g;
  memset (&nf, 0, sizeof nf);
  nf.from = nf.to = BCU_SCALE_NONE;
  nf.round = BCU_ROUND_FROM_ZERO;
  nf.inval = BCU_INVAL_ABORT;
  nf.from_unit = nf.to_unit = 1;
  nf.precision = -1;
  nf.delimiter = -1;
  nf.line_delim = '\n';
  nf.radix = nl_langinfo (RADIXCHAR);
  if (!nf.radix || !*nf.radix) nf.radix = ".";
  nf.radix_len = strlen (nf.radix);

  char *saved = this_command_name;
  this_command_name = (char *) "numfmt";
  bos_getopt_init (&g, "numfmt", "d:z", longopts, list);
  int rc = bcu_numfmt_run (&g, &nf);
  bos_getopt_free (&g);
  this_command_name = saved;
  free (nf.fields);
  free (nf.fmt_prefix);
  free (nf.fmt_suffix);
  return rc;
}
#endif
#endif
