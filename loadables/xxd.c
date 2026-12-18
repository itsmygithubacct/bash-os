/* SPDX-License-Identifier: MIT */
/* Byte-oriented hex dumps and reconstruction. */
#include <config.h>
#include <stdio.h>
#include <unistd.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include "loadables.h"

enum dump_mode { HEX_ROWS, PLAIN, BITS, INCLUDE, LITTLE };

static int
xx_digit (int c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

/* Addressed rows may patch an existing file. On a pipe, fill forward
   gaps with zero bytes and reject backwards movement. */
static int
xx_reverse (FILE *in, FILE *out, enum dump_mode mode, int cols, long base)
{
  char *line = NULL;
  size_t cap = 0;
  int plain = mode == PLAIN, bits = mode == BITS ? 1 : 4;
  int value = 0, width = 0, status = 0;
  long pos = 0;
  while (getline (&line, &cap, in) >= 0)
    {
      char *p = line;
      int count = 0;
      if (!plain)
        {
          char *end;
          unsigned long addr = strtoul (p, &end, 16);
          if (end == p || *end != ':') continue;
          long target;
          if (addr > LONG_MAX || __builtin_add_overflow ((long)addr, base, &target)
              || target < 0) { status = 5; break; }
          if (target != pos && fseek (out, target, SEEK_SET))
            {
              if (target < pos) { status = 5; break; }
              while (pos < target && !ferror (out)) { fputc (0, out); pos++; }
            }
          pos = target;
          p = end + 1;
          while (*p == ' ') p++;
          width = value = 0;
        }
      for (; *p && (plain || count < cols); p++)
        {
          int d = xx_digit (*p);
          if (d < 0 || (bits == 1 && d > 1))
            {
              if (!plain && (*p != ' ' || p[1] == ' ')) break;
              continue;
            }
          value = (value << bits) | d;
          width += bits;
          if (width == 8)
            {
              if (pos == LONG_MAX) { status = 5; break; }
              fputc (value, out);
              width = value = 0;
              count++;
              pos++;
            }
        }
      if (status || ferror (out)) break;
    }
  free (line);
  if (status) builtin_error ("cannot seek to requested output position");
  return status;
}

struct xx_style {
  int upper, decimal, ebcdic, color;
};

/* Display the printable subset of EBCDIC. The three letter ranges in
   each case are separated by gaps in the encoding. */
static int
xx_display (unsigned char c, int ebcdic)
{
  if (!ebcdic) return c >= 32 && c <= 126 ? c : 0;
  if (c >= 0xf0 && c <= 0xf9) return '0' + c - 0xf0;
  int start = c & 0x40 ? 'A' : 'a';
  int code = c & ~0x40;
  if (code >= 0x81 && code <= 0x89) return start + code - 0x81;
  if (code >= 0x91 && code <= 0x99) return start + 9 + code - 0x91;
  if (code >= 0xa2 && code <= 0xa9) return start + 18 + code - 0xa2;
  static const char punct[256] = {
    [0x40]=' ', [0x4b]='.', [0x4c]='<', [0x4d]='(', [0x4e]='+', [0x4f]='|',
    [0x50]='&', [0x5a]='!', [0x5b]='$', [0x5c]='*', [0x5d]=')', [0x5e]=';', [0x5f]='~',
    [0x60]='-', [0x61]='/', [0x6b]=',', [0x6c]='%', [0x6d]='_', [0x6e]='>', [0x6f]='?',
    [0x79]='`', [0x7a]=':', [0x7b]='#', [0x7c]='@', [0x7d]='\'', [0x7e]='=', [0x7f]='"',
    [0x9a]='^', [0xad]='[', [0xbd]=']', [0xc0]='{', [0xd0]='}', [0xe0]='\\'
  };
  return punct[c];
}

static void
xx_color (FILE *out, unsigned char c, int ebcdic)
{
  int whitespace = c == '\r' || (ebcdic ? c == 0x05 || c == 0x25 : c == '\t' || c == '\n');
  int color = xx_display (c, ebcdic) ? 32 : c == 0 ? 37 : c == 255 ? 34
              : whitespace ? 33 : 31;
  fprintf (out, "\033[1;%dm", color);
}

static void
xx_row (FILE *out, const unsigned char *data, int len, int cols,
        int group, enum dump_mode mode, unsigned long addr, struct xx_style style)
{
  fprintf (out, style.decimal ? "%08lu: " : "%08lx: ", addr);
  int tail = style.color && mode == HEX_ROWS && len < cols;
  for (int j = 0; j < (tail ? len : cols); j++)
    {
      if (j && j % group == 0) fputc (' ', out);
      int k = mode == LITTLE ? j - j % group + group - 1 - j % group : j;
      if (k >= len) fputs (mode == BITS ? "        " : "  ", out);
      else if (mode == BITS)
        for (int bit = 7; bit >= 0; bit--) fputc ('0' + ((data[k] >> bit) & 1), out);
      else
        {
          if (style.color) xx_color (out, data[k], style.ebcdic);
          fprintf (out, style.upper ? "%02X" : "%02x", data[k]);
          if (style.color) fputs ("\033[0m", out);
        }
    }
  if (tail)
    {
      int gaps = (cols - 1) / group - (len - 1) / group;
      int boundary = len % group == 0;
      fprintf (out, "%*s", cols - len + gaps + boundary, "");
      for (int j = len; j < cols; j++) fputs ("\033[1;31m \033[0m", out);
      if (boundary) fputc (' ', out);
    }
  if (!tail || len % group) fputs ("  ", out);
  for (int j = 0; j < len; j++)
    {
      int c = xx_display (data[j], style.ebcdic);
      if (style.color) xx_color (out, data[j], style.ebcdic);
      fputc (c ? c : '.', out);
      if (style.color) fputs ("\033[0m", out);
    }
  fputc ('\n', out);
}

int
xxd_builtin (WORD_LIST *list)
{
  enum dump_mode mode = HEX_ROWS;
  struct xx_style style = {0};
  int autoskip = 0, reverse = 0, status = 0;
  long cols = -1, group = -1, offset = 0, limit = LONG_MAX, bias = 0;
  const char *name = NULL;
  while (list)
    {
      const char *w = list->word->word;
      if (*w != '-' || !w[1]) break;
      list = list->next;
      if (!strcmp (w, "--")) break;
      if (!strcmp (w, "--help") || !strcmp (w, "-h"))
        { puts ("Usage: xxd [options] [infile [outfile]]\nUse -p for plain hex, -r to decode, -c for row width."); return 0; }
      if (!strcmp (w, "-v") || !strcmp (w, "-version") || !strcmp (w, "--version"))
        { fputs ("xxd (bash-os)\n", stderr); return 0; }
      switch (w[1])
        {
        case 'a': autoskip = !autoskip; break;
        case 'p': mode = PLAIN; break;
        case 'i': mode = INCLUDE; break;
        case 'b': mode = BITS; break;
        case 'e': mode = LITTLE; break;
        case 'E': style.ebcdic = 1; break;
        case 'u': style.upper = 1; break;
        case 'r': reverse = 1; break;
        case 'd': style.decimal = 1; break;
        case 'R': case 'c': case 'g': case 'l': case 's': case 'o': case 'n':
          {
            const char *arg = w + 2;
            if (!*arg || !strcmp (w, "-cols") || !strcmp (w, "-seek")
                || !strcmp (w, "-len") || !strcmp (w, "-groupsize")
                || !strcmp (w, "-name") || !strcmp (w, "-offset"))
              {
                if (!list) goto usage;
                arg = list->word->word;
                list = list->next;
              }
            if (w[1] == 'R')
              {
                if (!strcmp (arg, "always")) style.color = 1;
                else if (!strcmp (arg, "never")) style.color = 0;
                else if (!strcmp (arg, "auto")) style.color = -1;
                else goto usage;
                break;
              }
            if (w[1] == 'n') { name = arg; break; }
            char *end;
            errno = 0;
            long v = strtol (arg, &end, 0);
            if (errno || end == arg || *end) goto usage;
            switch (w[1])
              {
              case 'c': if (v < 0) goto bad_columns; cols = v; break;
              case 'g': group = v; break;
              case 's': offset = v; break;
              case 'l': if (v >= 0) limit = v; break;
              case 'o': bias = v; break;
              }
            break;
          }
        default: goto usage;
        }
    }
  if (list && list->next && list->next->next) goto usage;
  if (reverse && mode != HEX_ROWS && mode != PLAIN && mode != BITS) goto usage;
  if (cols < 0 || (!cols && mode != PLAIN))
    cols = mode == PLAIN ? 30 : mode == BITS ? 6 : mode == INCLUDE ? 12 : 16;
  if (cols > 256 && mode != PLAIN && mode != INCLUDE) goto bad_columns;
  if (group < 0) group = mode == BITS ? 1 : mode == LITTLE ? 4 : 2;
  if (!group || group > cols) group = cols;
  if (mode == LITTLE && (group & (group - 1))) goto usage;

  const char *src = list ? list->word->word : "-";
  const char *dst = list && list->next ? list->next->word->word : "-";
  /* Keep EOF and buffered data local to this invocation. */
  int use_stdin = !strcmp (src, "-");
  FILE *in;
  if (use_stdin)
    {
      int fd = dup (STDIN_FILENO);
      in = fd < 0 ? NULL : fdopen (fd, "rb");
      if (!in && fd >= 0)
        {
          int saved = errno;
          close (fd);
          errno = saved;
        }
    }
  else in = fopen (src, "rb");
  if (!in) { builtin_error ("%s: %s", src, strerror (errno)); return 2; }
  FILE *out = stdout;
  if (strcmp (dst, "-"))
    {
      out = reverse ? fopen (dst, "r+b") : fopen (dst, "wb");
      if (!out && reverse && errno == ENOENT) out = fopen (dst, "wb");
      if (!out)
        {
          builtin_error ("%s: %s", dst, strerror (errno));
          fclose (in);
          return 3;
        }
    }
  if (style.color < 0) style.color = isatty (fileno (out)) && !getenv ("NO_COLOR");
  if (reverse)
    {
      status = xx_reverse (in, out, mode, mode == PLAIN ? 0 : cols, offset);
      goto done;
    }
  if (offset && fseek (in, offset, offset < 0 ? SEEK_END : SEEK_SET))
    {
      if (offset < 0) { status = 4; goto done; }
      for (long j = 0; j < offset; j++)
        if (fgetc (in) == EOF) { status = 4; goto done; }
    }
  if (offset < 0) offset = ftell (in);
  if (mode == INCLUDE || mode == PLAIN)
    {
      char *ident = NULL;
      if (mode == INCLUDE && (name || !use_stdin))
        {
          const char *s = name ? name : src;
          ident = xmalloc (strlen (s) + 3);
          char *p = ident;
          if (isdigit ((unsigned char)*s)) { *p++ = '_'; *p++ = '_'; }
          while (*s) { *p++ = isalnum ((unsigned char)*s) ? *s : '_'; s++; }
          *p = 0;
          fprintf (out, "unsigned char %s[] = {\n", ident);
        }
      long n = 0;
      int c;
      while (n < limit && !ferror (out) && (c = fgetc (in)) != EOF)
        {
          if (mode == INCLUDE)
            {
              if (n) fputc (',', out);
              if (n && n % cols == 0) fputc ('\n', out);
              fputs (n % cols ? " 0x" : "  0x", out);
            }
          fprintf (out, style.upper ? "%02X" : "%02x", c);
          n++;
          if (mode == PLAIN && cols && n % cols == 0) fputc ('\n', out);
        }
      if (n && (mode == INCLUDE || !cols || n % cols)) fputc ('\n', out);
      if (ident)
        {
          fprintf (out, "};\nunsigned int %s_len = %ld;\n", ident, n);
          free (ident);
        }
    }
  else
    {
      unsigned char row[256], zero[256] = {0};
      int zeros = 0;
      unsigned long addr = (unsigned long)offset + bias;
      while (limit && !ferror (out))
        {
          size_t n = fread (row, 1, limit < cols ? limit : cols, in);
          if (!n) break;
          if (autoskip && n == (size_t)cols && !memcmp (row, zero, n))
            {
              if (!zeros) xx_row (out, row, n, cols, group, mode, addr, style);
              if (zeros < 4) zeros++;
            }
          else
            {
              if (zeros >= 3) fputs ("*\n", out);
              else if (zeros == 2)
                xx_row (out, zero, cols, cols, group, mode, addr - cols, style);
              zeros = 0;
              xx_row (out, row, n, cols, group, mode, addr, style);
            }
          addr += n;
          limit -= n;
        }
      /* A final zero row carries the file length for reverse mode. */
      if (zeros >= 4) fputs ("*\n", out);
      else if (zeros == 3)
        xx_row (out, zero, cols, cols, group, mode, addr - 2 * cols, style);
      if (zeros >= 2)
        xx_row (out, zero, cols, cols, group, mode, addr - cols, style);
    }
done:
  if (status == 4) builtin_error ("Sorry, cannot seek.");
  if (ferror (in)) status = 2;
  if (use_stdin) fflush (in);
  fclose (in);
  if (fflush (out) || ferror (out)) status = 3;
  if (out != stdout && fclose (out)) status = 3;
  return status;
bad_columns:
  builtin_error ("invalid number of columns (max. 256).");
  return 1;
usage:
  builtin_usage ();
  return 1;
}

char *xxd_doc[] = {
  "Dump bytes as grouped hex and printable text, or decode with -r.",
  "Use -p for plain hex, -b for bits, -e for little endian or -i for C.",
  "Use -a to abbreviate runs of zero rows or -r -b to read bit dumps.",
  "Use -E for EBCDIC text and -R always, never or auto for color.",
  "Set columns with -c, group size with -g, start with -s and length with -l.",
  (char *)0
};

struct builtin xxd_struct = {
  "xxd", xxd_builtin, BUILTIN_ENABLED, xxd_doc,
  "xxd [OPTIONS] [INFILE [OUTFILE]]", 0
};
