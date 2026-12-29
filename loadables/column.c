/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* Field splitting and row storage adapted from OpenBSD column.c 1.27
   and FreeBSD column.c (supplied revision, SHA-256
   1884e3501fa72b89462733c1fb5396e0a7c892a9de9c4df1012fc2f49f7f9450). */
/*
 * Copyright (c) 1989, 1993, 1994
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* Half-line buffering, flushing and shift handling adapted from OpenBSD
   col.c 1.21. Wide glyph handling adapted from FreeBSD col.c (supplied
   revision, SHA-256
   f0b220906a78f4c762167fb8f87d1202eff5dc9cd690d1ef6d1827c92dbdde03). */
/*
 * Copyright (c) 1990, 1993, 1994
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * Michael Rendell of the Memorial University of Newfoundland.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* column.c — bundled column(1) / col(1) / colrm(1) bash loadable.
 *
 * Phase MISSING_LOADABLES T2 of bash-os (ML-T2-11).
 *
 * Three small text utilities, one .c, three exported builtins so each
 * registered name (column, col, colrm) dispatches to its
 * own argv handler via the builtin lookup table. The companion files
 * col.c and colrm.c keep a source entry for each name in the catalog.
 *
 *   column [-t] [-s SEPSTR] [-o OUTSTR] [FILE...]
 *      Aligned table mode. SEPSTR (default " \t") names the set of
 *      bytes that separate input fields. Without -s, runs of those
 *      bytes collapse into one separator; with -s, each char in
 *      SEPSTR splits, so consecutive separators produce empty
 *      fields (matching `column -s : -t /etc/passwd`). OUTSTR
 *      (default "  ") joins output columns. Missing fields are padded
 *      through the final table column, which is not right-padded.
 *      Option parsing follows getopt shape for the implemented
 *      options, so `-ts :`, `-s:`, and `-o::` are accepted.
 *      Non-table mode supports `-S N` / `--use-spaces=N` as the
 *      util-linux no-tabs layout knob.
 *      Cells are padded by display width in the active locale. Control
 *      characters have zero width and invalid input bytes are escaped.
 *      -N NAMES / --table-columns=NAMES (comma-separated) prints a header
 *      row. -J / --json prints the table as util-linux JSON instead: keys
 *      are the -N names in ASCII lower case, the array is -n NAME /
 *      --table-name=NAME (default "table"), empty or missing cells are
 *      null, and a row with more fields than names is an error.
 *      -l N / --table-columns-limit=N makes the N-th field the rest of the
 *      line. -R / --table-right, -H / --table-hide and -O / --table-order
 *      take util-linux column lists (names, numbers, ranges, 0, -1, and
 *      '-' for -H) to right-align, hide and reorder columns. -T, -W and -E
 *      name the columns that give way when the table is wider than the
 *      output (-c, the terminal, COLUMNS, 80): truncated, wrapped, or
 *      shrunk with the longer cells ending their line. The split of the
 *      excess between several such columns follows util-linux 2.41 as
 *      observed, up to the order of columns with equal cells. -C names one
 *      column and its properties (right, hidden, trunc, wrap, json=TYPE...).
 *      -d hides
 *      the -N header, -e repeats it every LINES rows, -L keeps blank lines,
 *      and -r/-i/-p draw a tree from child and parent ID columns.
 *
 * Source counterparts (read for spec shape, not vendored):
 *   research/refs/util-linux/text-utils/column.c
 *   research/refs/util-linux/text-utils/col.c
 *   research/refs/util-linux/text-utils/colrm.c
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <wchar.h>
#include <wctype.h>
#include <langinfo.h>
#include <sys/ioctl.h>

#include "loadables.h"
#include "free-list.h"
#include "utility-signal.h"
#include "shim-prog-name.h"
#include "closed-stdout.h"
#include "gnu-longopt.h"
#include "mb-valid.h"
#include "ucs-width.h"
#include "wide-input.h"
#include "finish-output.h"


/* ===================================================================
 * Shared helpers — stream slurp and getline-style read.
 * =================================================================== */

/* util-linux column stops at the first input it cannot read, before it
   prints anything. */
static void
bcol_read_failed (void)
{
  builtin_error ("read failed: %s", strerror (errno));
}

static FILE *
bcol_open (const char *path, FILE **in_stdin)
{
  if (path == NULL)
    {
      if (*in_stdin == NULL)
        *in_stdin = bos_own_stdin ();
      if (*in_stdin == NULL)
        bcol_read_failed ();
      return *in_stdin;
    }
  FILE *fp = fopen (path, "r");
  if (!fp)
    builtin_error ("%s: %s", path, strerror (errno));
  return fp;
}

/* Read one line including its newline (if any) into *out (malloc'd or
 * realloc'd; caller frees). Returns the byte length (0 = EOF with no
 * data, -1 = ferror). The trailing '\n' is included in the count when
 * present; callers strip it themselves. */
static ssize_t
bcol_getline (FILE *fp, char **out, size_t *cap)
{
  if (bos_stopped ()) return 0;
  ssize_t len = getdelim (out, cap, '\n', fp);
  if (ferror (fp) || (len < 0 && !feof (fp)))
    return -1;
  return len < 0 ? 0 : len;
}

/* column ignores whitespace-only records in both layout modes. */
static int
bcol_blank (const char *line, size_t len)
{
  for (size_t i = 0; i < len && line[i]; i++)
    if (!isspace ((unsigned char) line[i]))
      return 0;
  return 1;
}

/* ===================================================================
 * column verb.
 * =================================================================== */

typedef struct
{
  char **fields;
  char *storage;    /* data cells share one editable copy of the record */
  char *branch;     /* tree label with its prefix */
  int n;            /* count */
  int cap;          /* capacity */
} bcol_row;

static void
bcol_row_free (bcol_row *r)
{
  if (r->storage)
    free (r->fields);
  else
    bos_free_list (r->fields, r->n);
  free (r->storage);
  free (r->branch);
  r->fields = NULL;
  r->n = 0;
  r->cap = 0;
}

static int
bcol_row_push (bcol_row *r, const char *s, size_t len)
{
  if (r->n >= r->cap)
    {
      if (r->cap > INT_MAX / 2)
        return -1;
      int ncap = r->cap ? r->cap * 2 : 4;
      char **nf = realloc (r->fields, (size_t) ncap * sizeof (*nf));
      if (!nf)
        return -1;
      r->fields = nf;
      r->cap = ncap;
    }
  if (r->storage)
    {
      char *cell = (char *) s;
      if (len) cell[len] = '\0';
      r->fields[r->n++] = len ? cell : "";
      return 0;
    }
  char *copy = malloc (len + 1);
  if (!copy)
    return -1;
  memcpy (copy, s, len);
  copy[len] = '\0';
  r->fields[r->n++] = copy;
  return 0;
}

static size_t bcol_character (const char *s, size_t len, wchar_t *wc, int *valid);

/* The input separators as characters of the locale (-s). */
static wchar_t *bcol_wseps;

/* Bytes of the separator character at S, or 0 when S starts some other
   character; *STEP gets the length of that character. */
static size_t
bcol_sep_at (const char *s, size_t len, size_t *step)
{
  if ((unsigned char) *s < 128)
    {
      *step = 1;
      return *s && wcschr (bcol_wseps, (wchar_t) *s) != NULL;
    }
  wchar_t wc;
  int valid;
  size_t n = bcol_character (s, len, &wc, &valid);
  *step = n;
  return valid && wc && bcol_wseps && wcschr (bcol_wseps, wc) ? n : 0;
}

/* Split LINE into fields at the separator characters. If sflag is 0 (no
 * -s given) runs of separators collapse into one and leading runs are
 * skipped. If sflag is 1 each separator makes one cut, so consecutive
 * separators yield empty fields. With LIMIT (-l) the LIMIT-th field is
 * the rest of the line, separators and all. */
static int
bcol_split (const char *line, size_t len, int sflag, long limit, bcol_row *out)
{
  size_t i = 0, step;
  len = strnlen (line, len);
  out->storage = strndup (line, len);
  if (!out->storage)
    return -1;
  line = out->storage;
  if (!sflag)
    {
      while (i < len && bcol_sep_at (line + i, len - i, &step))
        i += step;
      while (i < len)
        {
          if (limit && out->n == limit - 1)
            return bcol_row_push (out, line + i, len - i);
          size_t j = i;
          while (j < len && !bcol_sep_at (line + j, len - j, &step))
            j += step;
          if (bcol_row_push (out, line + i, j - i) != 0)
            return -1;
          if (j < len)
            j += step;
          while (j < len && bcol_sep_at (line + j, len - j, &step))
            j += step;
          i = j;
        }
      return 0;
    }
  /* sflag: split on every separator. */
  size_t start = 0;
  for (i = 0; i < len && !(limit && out->n == limit - 1); i += step)
    {
      size_t n = bcol_sep_at (line + i, len - i, &step);
      if (n)
        {
          if (bcol_row_push (out, line + start, i - start) != 0)
            return -1;
          start = i + n;
        }
    }
  if (bcol_row_push (out, line + start, len - start) != 0)
    return -1;
  return 0;
}

/* util-linux reads each line as characters of the locale. A line with a
   byte that is not part of a valid character is rewritten first: such a
   byte stays if it is printable, else it becomes the text \xNN. Returns
   the new length, or -1 when out of memory. */
static ssize_t
bcol_encode_invalid (char **line, size_t *cap, size_t len)
{
  size_t i = 0, bad = 0;
  while (i < len && (unsigned char) (*line)[i] < 128)
    i++;
  while (i < len)
    {
      wchar_t wc;
      int valid;
      size_t n = bcol_character (*line + i, len - i, &wc, &valid);
      if (!valid)
        bad++;
      i += n;
    }
  if (!bad)
    return (ssize_t) len;
  if (bad > (SIZE_MAX - len - 1) / 3)
    { errno = ENOMEM; return -1; }
  char *out = malloc (len + 3 * bad + 1);
  if (!out)
    return -1;
  size_t o = 0;
  for (i = 0; i < len;)
    {
      wchar_t wc;
      int valid;
      size_t n = bcol_character (*line + i, len - i, &wc, &valid);
      unsigned char c = (unsigned char) (*line)[i];
      if (valid)
        memcpy (out + o, *line + i, n), o += n;
      else if (isprint (c))
        out[o++] = (char) c;
      else
        o += (size_t) sprintf (out + o, "\\x%02x", c);
      i += n;
    }
  out[o] = 0;
  free (*line);
  *line = out;
  *cap = len + 3 * bad + 1;
  return (ssize_t) o;
}



/* A CSI colour sequence (ESC [ ... final) occupies no columns. */
static size_t
bcol_ansi (const char *s, size_t len, size_t i)
{
  if (i + 1 < len && s[i] == '\033' && s[i + 1] == '[')
    {
      size_t j = i + 2;
      while (j < len && ((s[j] >= '0' && s[j] <= '9') || s[j] == ';' || s[j] == ':'))
        j++;
      if (j < len && s[j] == 'm')
        return j + 1;
    }
  return i;
}

/* Nonprinting characters occupy no display columns in either locale. */
static size_t
bcol_width (const char *s)
{
  size_t len = strlen (s), width = 0;
  for (size_t i = 0; i < len;)
    {
      wchar_t wc;
      int valid;
      if (s[i] >= ' ' && s[i] <= '~')
        {
          width++;
          i++;
          continue;
        }
      size_t next = bcol_ansi (s, len, i);
      if (next != i)
        {
          i = next;
          continue;
        }
      i += bcol_character (s + i, len - i, &wc, &valid);
      int w = valid ? bos_wcwidth (wc) : 1;
      if (w > 0)
        width += (size_t) w;
    }
  return width;
}

/* util-linux JSON string: quote and backslash escaped, C0 controls as \b
   \f \n \r \t or \u00XX, DEL retained, and a byte that is not a valid
   character in the locale written as the text \\xNN. Names (LOWER) are
   folded to ASCII lower case. */
static void
bcol_json_string (const char *s, int lower)
{
  size_t len = strlen (s);
  putchar ('"');
  for (size_t i = 0; i < len;)
    {
      unsigned char c = (unsigned char) s[i];
      if (c < 0x80 || lower)
        {
          if (c == '"' || c == '\\')
            { putchar ('\\'); putchar (c); }
          else if (c < 0x20)
            {
              const char *named = strchr ("\bb\ff\nn\rr\tt", c);
              if (named)
                printf ("\\%c", named[1]);
              else
                printf ("\\u%04x", c);
            }
          else
            putchar (lower && c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
          i++;
          continue;
        }
      wchar_t wc;
      int valid = 0;
      size_t n = MB_CUR_MAX > 1 ? bcol_character (s + i, len - i, &wc, &valid) : 1;
      if (valid)
        fwrite (s + i, 1, n, stdout);
      else
        printf ("\\\\x%02x", c);
      i += n;
    }
  putchar ('"');
}

/* Split -N NAMES at commas; empty names are skipped (util-linux). */
static int
bcol_names (const char *spec, bcol_row *names)
{
  const char *p = spec;
  while (*p)
    {
      const char *end = strchr (p, ',');
      size_t len = end ? (size_t) (end - p) : strlen (p);
      if (len && bcol_row_push (names, p, len) != 0)
        return -1;
      p += len;
      if (*p == ',')
        p++;
    }
  return 0;
}

/* -R, -H and -O name columns by -N name, by number from 1, by a range
   of numbers (A-B), as 0 for all of them, '-' for every column without a
   name, or -1 for the last one not hidden. Each
   column named in SPEC gets FLAG; ORDER (for -O, where only names,
   numbers and -1 count) instead gets the columns appended in turn. A
   column named twice in -O is placed once (util-linux 2.41 then drops
   another column, which is not copied here).
   Returns -1, after util-linux's message, for an unknown name. */
static int
bcol_columns (const char *spec, const bcol_row *names, int n_cols,
              const char *hidden, char *flag, int *order, int *n_order)
{
  const char *p = spec;
  while (*p)
    {
      const char *end = strchr (p, ',');
      size_t len = end ? (size_t) (end - p) : strlen (p);
      int from = -1, to = -2;
      for (int k = 0; k < names->n && from < 0; k++)
        if (strlen (names->fields[k]) == len && !strncmp (names->fields[k], p, len))
          from = to = k;
      size_t digits = strspn (p, "0123456789");
      if (from >= 0)
        ;
      else if (len == 2 && !strncmp (p, "-1", 2))
        {
          for (int k = n_cols - 1; k >= 0 && from < 0; k--)
            if (!hidden || !hidden[k])
              from = to = k;
        }
      else if (!order && len == 1 && *p == '-')
        from = names->n, to = n_cols - 1;
      else if (digits && digits == len)
        {
          long v = strtol (p, NULL, 10);
          if (v == 0 && !order)
            from = 0, to = n_cols - 1;
          else if (v >= 1 && v <= n_cols)
            from = to = (int) v - 1;
        }
      else if (!order && digits && digits < len && p[digits] == '-'
               && strspn (p + digits + 1, "0123456789") == len - digits - 1
               && len > digits + 1)
        {
          long a = strtol (p, NULL, 10), b = strtol (p + digits + 1, NULL, 10);
          from = a < 1 ? 0 : a > n_cols ? n_cols : (int) (a - 1);
          to = b > n_cols ? n_cols - 1 : (int) (b - 1);
          if (from > to)
            from = 0, to = -1;
        }
      if (from < 0 && len)
        {
          builtin_error ("undefined column name '%.*s'", (int) len, p);
          return -1;
        }
      for (int k = from; k <= to && k >= 0; k++)
        {
          if (!order)
            flag[k] = 1;
          else if (!flag[k])
            {
              flag[k] = 1;
              order[(*n_order)++] = k;
            }
        }
      p += len;
      if (*p == ',')
        p++;
    }
  return 0;
}

static const char *
bcol_field (const bcol_row *r, int c)
{
  return c < r->n ? r->fields[c] : "";
}

/* json= of -C: the cell as a string, as it is, as true or false, or as an
   array. */
enum bcol_json_type {
  BCOL_JSON_STRING, BCOL_JSON_PLAIN, BCOL_JSON_BOOLEAN, BCOL_JSON_ARRAY
};

struct bcol_attr {
  const char *name;
  size_t len;
  int right, hide, trunc, wrap, noext;
  enum bcol_json_type json;
};

/* Follow parent links to close nested arrays without recursing on input. */
static void
bcol_json_level (bcol_row *rows, int start, int indent, const bcol_row *names,
                 const int *vis, const int *up, int last, const int *first,
                 const int *next, const struct bcol_attr *attrs)
{
  for (int r = start, k = 0; !bos_stopped () && !ferror (stdout);)
    {
      printf ("%*s%s\n", indent, "", k ? "},{" : "{");
      if (last < 0)
        putchar ('\n');
      int kids = first && first[r] >= 0;
      for (int i = 0; i <= last; i++)
        {
          int c = vis[i];
          if (c >= names->n)
            continue;
          printf ("%*s", indent + 3, "");
          bcol_json_string (names->fields[c], 1);
          fputs (": ", stdout);
          enum bcol_json_type type = attrs ? attrs[c].json : BCOL_JSON_STRING;
          const char *cell = bcol_field (&rows[r], c);
          if (type == BCOL_JSON_BOOLEAN)
            fputs (*cell && !strchr ("0nN", *cell) ? "true" : "false", stdout);
          else if (type == BCOL_JSON_ARRAY && !*cell)
            fputs ("[]", stdout);
          else if (!*cell)
            fputs ("null", stdout);
          else if (type == BCOL_JSON_PLAIN)
            fputs (cell, stdout);
          else if (type == BCOL_JSON_ARRAY)
            {
              printf ("[\n%*s", indent + 7, "");
              bcol_json_string (cell, 0);
              printf ("\n%*s]", indent + 3, "");
            }
          else
            bcol_json_string (cell, 0);
          fputs (i < last || kids ? ",\n" : "\n", stdout);
        }
      if (kids)
        {
          printf ("%*s\"children\": [\n", indent + 3, "");
          r = first[r];
          indent += 6;
          k = 0;
          continue;
        }
      while (next[r] < 0)
        {
          printf ("%*s}\n", indent, "");
          if (!up || up[r] < 0)
            return;
          r = up[r];
          indent -= 6;
          printf ("%*s]\n", indent + 3, "");
        }
      r = next[r];
      k = 1;
    }
}

/* util-linux JSON: the rows from ROOT along NEXT, and with --tree each
   row's children (FIRST) nested in a "children" array. */
static void
bcol_json (bcol_row *rows, int n_rows, const bcol_row *names, const char *tname,
           const int *vis, int n_vis, int root, const int *first, const int *next, const int *up,
           const struct bcol_attr *attrs)
{
  if (n_rows == 0 || root < 0)
    return;
  int last = -1;
  for (int i = 0; i < n_vis; i++)
    if (vis[i] < names->n)
      last = i;
  fputs ("{\n   ", stdout);
  bcol_json_string (tname, 1);
  fputs (": [\n", stdout);
  bcol_json_level (rows, root, 6, names, vis, up, last, first, next, attrs);
  fputs ("   ]\n}\n", stdout);
}

/* Terminal size the util-linux way: the width of a terminal on stdout,
   else COLUMNS, else 80; the height from LINES, else from a terminal on
   stdout, stderr or stdin, else 24. */
static long
bcol_term_size (int lines)
{
  struct winsize ws;
  if (!lines && isatty (STDOUT_FILENO)
      && ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0)
    return ws.ws_col;
  const char *env = getenv (lines ? "LINES" : "COLUMNS");
  if (env && *env)
    {
      char *end;
      errno = 0;
      long v = strtol (env, &end, 10);
      if (!errno && !*end && v > 0 && v <= INT_MAX)
        return v;
    }
  if (lines)
    {
      static const int fds[] = { STDOUT_FILENO, STDERR_FILENO, STDIN_FILENO };
      for (int i = 0; i < 3; i++)
        if (isatty (fds[i]) && ioctl (fds[i], TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0)
          return ws.ws_row;
      return 24;
    }
  return 80;
}

/* Controls in a clipped segment become replacement characters. In a
   single-byte locale that replacement is unavailable. */
static size_t
bcol_cut (const char *s, size_t len, size_t maxw, size_t *width, size_t *replace)
{
  size_t i = 0, used = 0;
  while (i < len)
    {
      wchar_t wc;
      int valid;
      size_t ansi = bcol_ansi (s, len, i);
      if (ansi != i)
        {
          i = ansi;
          continue;
        }
      size_t n = bcol_character (s + i, len - i, &wc, &valid);
      int x = valid ? bos_wcwidth (wc) : 1;
      if (x < 0 && used < maxw)
        {
          if (MB_CUR_MAX == 1)
            { *width = 0; return 0; }
          (*replace)++;
          x = 1;
        }
      size_t cw = x > 0 ? (size_t) x : 0;
      if ((used == maxw && x < 0) || used + cw > maxw)
        break;
      used += cw;
      i += n;
    }
  *width = used;
  return i;
}

/* -r/-i/-p name one column: a -N name, a number from 1, or -1 for the
   last visible column. Returns its index, or -1 after util-linux's
   message. */
static int
bcol_column1 (const char *spec, const bcol_row *names, int n_cols, const char *hidden)
{
  for (int k = 0; k < names->n; k++)
    if (!strcmp (names->fields[k], spec))
      return k;
  if (!strcmp (spec, "-1"))
    for (int k = n_cols - 1; k >= 0; k--)
      if (!hidden[k])
        return k;
  size_t digits = strspn (spec, "0123456789");
  if (digits && !spec[digits])
    {
      long v = strtol (spec, NULL, 10);
      if (v >= 1 && v <= n_cols)
        return (int) v - 1;
    }
  builtin_error ("undefined column name '%s'", spec);
  return -1;
}

/* Rows sorted by their parent field, for --tree. */
static const bcol_row *bcol_sort_rows;
static int bcol_sort_col;

static int
bcol_by_parent (const void *a, const void *b)
{
  int x = *(const int *) a, y = *(const int *) b;
  int d = strcmp (bcol_field (&bcol_sort_rows[x], bcol_sort_col),
                  bcol_field (&bcol_sort_rows[y], bcol_sort_col));
  return d ? d : (x > y) - (x < y);
}

/* Mean cell width of a column and its sample standard deviation. */
static double
bcol_width_stats (const bcol_row *rows, int n_rows, int column, double *dev)
{
  double sum = 0, sq = 0;
  for (int r = 0; r < n_rows; r++)
    sum += (double) bcol_width (bcol_field (&rows[r], column));
  double avg = n_rows ? sum / n_rows : 0;
  *dev = 0;
  if (n_rows > 1)
    {
      for (int r = 0; r < n_rows; r++)
        {
          double d = (double) bcol_width (bcol_field (&rows[r], column)) - avg;
          sq += d * d;
        }
      /* Square root by Newton's method (no libm here). */
      double v = sq / (n_rows - 1), x = v > 1 ? v : 1;
      for (int it = 0; it < 64 && v > 0; it++)
        x = (x + v / x) / 2;
      *dev = v > 0 ? x : 0;
    }
  return avg;
}

/* Sort by mean plus three standard deviations. Ties go to the later
   column first. Very wide tables must not require a quadratic sort. */
typedef struct
{
  double avg, dev;
  int index;
} bcol_stat;

static int
bcol_compare_width (const void *a, const void *b)
{
  const bcol_stat *x = a, *y = b;
  double u = x->avg + 3 * x->dev, v = y->avg + 3 * y->dev;
  return u == v ? y->index - x->index : u > v ? -1 : 1;
}

static void
bcol_by_width (bcol_stat *order, int n, const bcol_row *rows, int n_rows, const int *vis)
{
  for (int i = 0; i < n; i++)
    {
      order[i].index = i;
      order[i].avg = bcol_width_stats (rows, n_rows, vis[i], &order[i].dev);
    }
  qsort (order, (size_t) n, sizeof *order, bcol_compare_width);
}

/* Take BY cells from column I, but no more than it can give (its minimum
   MINW) or the table needs. */
static void
bcol_narrow (size_t *w, const size_t *minw, int i, size_t by, size_t *total, size_t width, int exact)
{
  size_t can = w[i] > minw[i] ? w[i] - minw[i] : 0;
  if (by > can)
    by = can;
  if (exact && by > *total - width)
    by = *total - width;
  w[i] -= by;
  *total -= by;
}

/* Shrink the visible columns (widths W, minimums MINW, N of them) until
   the table fits in WIDTH, in the order and steps util-linux 2.41 was
   observed to take. RED marks the columns that may shrink and NOEXT those
   that ignore extremes; CELLW is the widest data cell of each. Going from
   the widest-varying column to the narrowest:
   1. The first column, then the NOEXT columns whose widths vary much, then
      the other NOEXT columns drop to mean plus deviation.
   2. The columns that vary much give up cells in turn: three from the
      first one, one from each other.
   3. The same for all columns.
   A step may free more than needed; the NOEXT columns get that back, and
   then the last column unless it is right-aligned. */
static void
bcol_fit (size_t *w, const size_t *minw, const size_t *cellw, int n, size_t seplen,
          size_t width, const char *red, const char *noext, int last_right,
          const bcol_row *rows, int n_rows, const int *vis, bcol_stat *order)
{
  if (n == 0)
    return;
  size_t total = seplen * (size_t) (n - 1);
  for (int i = 0; i < n; i++)
    total += w[i];
  if (total <= width)
    return;
  bcol_by_width (order, n, rows, n_rows, vis);
  for (int pass = 0; pass < 3; pass++)
    for (int k = 0; k < n && total > width; k++)
      {
        int i = order[k].index, varies = order[k].avg < 2.2 * order[k].dev;
        if (pass == 0 ? k > 0 || !red[i] : !noext[i] || (pass == 1 && !varies))
          continue;
        size_t target = (size_t) (order[k].avg + order[k].dev);
        if (w[i] > target)
          bcol_narrow (w, minw, i, w[i] - target, &total, width, 1);
      }
  for (int all = 0; all < 2; all++)
    for (size_t before = total + 1; total > width && total < before;)
      {
        before = total;
        for (int k = 0; k < n && total > width; k++)
          if (red[order[k].index] && (all || order[k].avg < 2.2 * order[k].dev))
            bcol_narrow (w, minw, order[k].index, k ? 1 : 3, &total, width, 0);
      }
  for (int k = 0; k < n && total < width; k++)
    {
      int i = order[k].index;
      if (noext[i] && w[i] < cellw[i])
        {
          size_t add = cellw[i] - w[i] < width - total ? cellw[i] - w[i] : width - total;
          w[i] += add;
          total += add;
        }
    }
  if (total < width && !last_right)
    w[n - 1] += width - total;
}

/* -m: spread the space left over across the columns one at a time,
   visiting them from the widest-varying to the narrowest. */
static void
bcol_maxout (size_t *w, const int *vis, int n, size_t seplen, size_t width,
             const bcol_row *rows, int n_rows, bcol_stat *order)
{
  if (n <= 0)
    return;
  size_t total = seplen * (size_t) (n - 1);
  for (int i = 0; i < n; i++)
    total += w[i];
  if (total >= width)
    return;
  bcol_by_width (order, n, rows, n_rows, vis);
  size_t extra = width - total;
  for (int k = 0; k < n; k++)
    w[order[k].index] += extra / n + ((size_t) k < extra % n);
}

/* Go on with a row on a new line, at its column N: the cells before that
   are blank. */
static void
bcol_next_line (int n, const size_t *w, const char *outsep)
{
  putchar ('\n');
  for (int i = 0; i < n; i++)
    {
      for (size_t p = 0; p < w[i] && !ferror (stdout) && !bos_stopped (); p++) putchar (' ');
      fputs (outsep, stdout);
    }
}

/* Print one table row: trunc cells (-T) are cut to the column width, wrap
   cells (-W) continue on following lines, and any other cell wider than
   its column ends the line, the rest of the row continuing below at its
   own column (util-linux). */
static void
bcol_print_row (const bcol_row *row, const int *vis, int n_vis, const size_t *w,
                const char *right, const char *trunc, const char *wrap,
                const char *outsep, int fill_last, size_t *off)
{
  size_t *length = off + n_vis, *width = length + n_vis;
  for (int i = 0; i < n_vis; i++)
    {
      const char *s = bcol_field (row, vis[i]);
      off[i] = 0;
      length[i] = strlen (s);
      width[i] = bcol_width (s);
    }
  for (size_t line = 0, more = 1; more && !ferror (stdout) && !bos_stopped (); line++)
    {
      more = 0;
      for (int i = 0; i < n_vis; i++)
        {
          int k = vis[i];
          const char *field = bcol_field (row, k);
          size_t len = length[i], cellw = width[i];
          int last = i + 1 == n_vis;
          const char *seg = "";
          size_t seglen = 0, segw = 0;
          size_t replace = 0;
          /* Only the first line of a wrapped cell is right-aligned. */
          int to_right = right[k] && line == 0;
          if (wrap[k] && !trunc[k] && (line || cellw > w[i]))
            {
              if (off[i] < len)
                {
                  seg = field + off[i];
                  if (cellw <= w[i])
                    seglen = len - off[i], segw = cellw;
                  else
                    seglen = bcol_cut (seg, len - off[i], w[i], &segw, &replace);
                  /* A continuation that cannot be converted in the C
                     locale is printed verbatim. Advance in source bytes. */
                  if (line && !seglen && MB_CUR_MAX == 1)
                    seglen = len - off[i], segw = cellw;
                  width[i] -= segw - replace;
                  off[i] = seglen ? off[i] + seglen : len;
                  if (off[i] < len)
                    more = 1;
                }
            }
          else if (line == 0)
            {
              seg = field;
              if (trunc[k] && cellw > w[i])
                seglen = bcol_cut (field, len, w[i], &segw, &replace);
              else
                seglen = len, segw = cellw;
              off[i] = len;
            }
          size_t pad = segw < w[i] ? w[i] - segw : 0;
          if (to_right && (seglen || !last || fill_last))
            for (size_t p = 0; p < pad && !ferror (stdout) && !bos_stopped (); p++) putchar (' ');
          if (!replace)
            fwrite (seg, 1, seglen, stdout);
          else
            for (size_t j = 0; j < seglen;)
              {
                wchar_t wc;
                int valid;
                size_t n = bcol_character (seg + j, seglen - j, &wc, &valid);
                if (valid && bos_wcwidth (wc) < 0)
                  bos_write_wide (0xfffd, stdout);
                else
                  fwrite (seg + j, 1, n, stdout);
                j += n;
              }
          if (last)
            {
              /* -m pads the last column too. */
              if (fill_last && segw > w[i] && !to_right)
                {
                  bcol_next_line (i, w, outsep);
                  for (size_t p = 0; p < w[i] && !ferror (stdout) && !bos_stopped (); p++) putchar (' ');
                }
              if (fill_last && !to_right)
                for (size_t p = 0; p < pad && !ferror (stdout) && !bos_stopped (); p++) putchar (' ');
              break;
            }
          if (segw > w[i] && !to_right)
            {
              bcol_next_line (i + 1, w, outsep);
              continue;
            }
          if (!to_right)
            for (size_t p = 0; p < pad && !ferror (stdout) && !bos_stopped (); p++) putchar (' ');
          fputs (outsep, stdout);
        }
      putchar ('\n');
    }
}

/* A count as util-linux's options take it: a decimal number up to
   2^32 - 1. The diagnostic starts with WHAT. */
static int
bcol_number (const char *arg, const char *what, unsigned long *value)
{
  const char *p = arg;
  char *end = NULL;
  while (isspace ((unsigned char) *p))
    p++;
  errno = 0;
  unsigned long long v = strtoull (p, &end, 10);
  if (end == p)
    errno = 0;                  /* musl sets EINVAL here */
  int bad = errno == 0 && (end == p || *end);
  if (!bad && !errno && *p != '-' && v <= 0xffffffffULL)
    {
      *value = (unsigned long) v;
      return 0;
    }
  int error = errno ? errno : ERANGE;
  builtin_error ("%s argument: '%s'%s%s", what, arg, bad ? "" : ": ", bad ? "" : strerror (error));
  return -1;
}

/* The options that take a column list, by their letters in table_spec[]. */
static const char bcol_spec_letters[] = "RHOTEWrip";
enum { BCOL_R, BCOL_H, BCOL_O, BCOL_T, BCOL_E, BCOL_W, BCOL_TREE,
       BCOL_TREE_ID, BCOL_TREE_PARENT, BCOL_N_SPECS };

/* One -C definition. As util-linux 2.41 does, ignore attributes it does not
   know, and everything from width= on: it takes a width but then neither
   uses it nor reads the attributes after it. */
static void
bcol_attribute (const char *spec, struct bcol_attr *a)
{
  static const struct { const char *name; size_t flag; } flags[] = {
    { "right", offsetof (struct bcol_attr, right) },
    { "hidden", offsetof (struct bcol_attr, hide) },
    { "trunc", offsetof (struct bcol_attr, trunc) },
    { "wrap", offsetof (struct bcol_attr, wrap) },
    { "noextreme", offsetof (struct bcol_attr, noext) },
  };
  a->name = "";
  for (;; spec++)
    {
      size_t n = strcspn (spec, ",");
      if (n >= 6 && !strncmp (spec, "width=", 6))
        return;
      if (n >= 5 && !strncmp (spec, "name=", 5))
        { a->name = spec + 5; a->len = n - 5; }
      else if (n >= 5 && !strncmp (spec, "json=", 5))
        {
          const char *type = spec + 5;
          size_t tn = n - 5;
          a->json = tn >= 5 && !strncmp (type, "array", 5)
                      && (tn == 5 || type[5] == '-') ? BCOL_JSON_ARRAY
                    : (tn == 4 || tn == 7) && !strncmp (type, "boolean", tn)
                      ? BCOL_JSON_BOOLEAN
                    : (tn == 6 && !strncmp (type, "number", 6))
                      || (tn == 5 && !strncmp (type, "float", 5)) ? BCOL_JSON_PLAIN
                    : BCOL_JSON_STRING;
        }
      else
        for (size_t k = 0; k < sizeof flags / sizeof flags[0]; k++)
          if (n == strlen (flags[k].name) && !strncmp (spec, flags[k].name, n))
            *(int *) ((char *) a + flags[k].flag) = 1;
      spec += n;
      if (!*spec)
        return;
    }
}

/* G takes the operands; the caller frees them. */
static int
bcol_column (WORD_LIST *list, bos_getopt *g)
{
  const char *seps = " \t";
  const char *outsep = "  ";
  int sflag = 0;
  int tflag = 0;
  int xflag = 0;
  unsigned long output_width = 80;
  unsigned long use_spaces = 0;
  int spaced = 0;            /* -S given */
  int jflag = 0;
  struct bcol_attr attrs[256] = {0};
  size_t nattrs = 0;
  const char *colnames = NULL;      /* -N NAMES */
  const char *tname = NULL;         /* -n NAME */
  const char *table_spec[BCOL_N_SPECS] = { NULL };  /* by BCOL_* */
  unsigned long limit = 0;          /* -l NUMBER */
  int width_given = 0;              /* -c WIDTH */
  int noheadings = 0;               /* -d */
  int header_repeat = 0;            /* -e */
  int keep_empty = 0;               /* -L */
  int maxout = 0;                   /* -m */

  /* In the order util-linux lists them for an ambiguous prefix. --columns
     is the old name of --output-width. */
  static const struct bos_longopt longopts[] = {
    { "columns", BOS_REQ_ARG, 'c' },
    { "fillrows", BOS_NO_ARG, 'x' },
    { "help", BOS_NO_ARG, 'h' },
    { "json", BOS_NO_ARG, 'J' },
    { "keep-empty-lines", BOS_NO_ARG, 'L' },
    { "output-separator", BOS_REQ_ARG, 'o' },
    { "output-width", BOS_REQ_ARG, 'c' },
    { "separator", BOS_REQ_ARG, 's' },
    { "table", BOS_NO_ARG, 't' },
    { "table-columns", BOS_REQ_ARG, 'N' },
    { "table-column", BOS_REQ_ARG, 'C' },
    { "table-columns-limit", BOS_REQ_ARG, 'l' },
    { "table-hide", BOS_REQ_ARG, 'H' },
    { "table-name", BOS_REQ_ARG, 'n' },
    { "table-maxout", BOS_NO_ARG, 'm' },
    { "table-noextreme", BOS_REQ_ARG, 'E' },
    { "table-noheadings", BOS_NO_ARG, 'd' },
    { "table-order", BOS_REQ_ARG, 'O' },
    { "table-right", BOS_REQ_ARG, 'R' },
    { "table-truncate", BOS_REQ_ARG, 'T' },
    { "table-wrap", BOS_REQ_ARG, 'W' },
    { "table-empty-lines", BOS_NO_ARG, 'L' },
    { "table-header-repeat", BOS_NO_ARG, 'e' },
    { "tree", BOS_REQ_ARG, 'r' },
    { "tree-id", BOS_REQ_ARG, 'i' },
    { "tree-parent", BOS_REQ_ARG, 'p' },
    { "use-spaces", BOS_REQ_ARG, 'S' },
    { "version", BOS_NO_ARG, 'V' },
    { NULL, 0, 0 }
  };
  bos_getopt_init (g, bos_shim_prog_name ("column"),
                   "C:c:dE:eH:hi:JLl:mN:n:O:o:p:R:r:S:s:T:tVW:x", longopts, list);
  for (int c; (c = bos_getopt_next (g)) != -1;)
    {
      const char *spec;
      if (strchr ("tJx", c))
        {
          tflag |= c == 't';
          jflag |= c == 'J';
          xflag |= c == 'x';
          if (xflag && (tflag || jflag))
            {
              builtin_error ("mutually exclusive arguments: %s --fillrows",
                             jflag ? "--json" : "--table");
              return EXECUTION_FAILURE;
            }
          continue;
        }
      if (c < 128 && (spec = strchr (bcol_spec_letters, c)))
        {
          table_spec[spec - bcol_spec_letters] = g->optarg;
          continue;
        }
      switch (c)
        {
        case 'C':
          if (nattrs >= sizeof attrs / sizeof attrs[0])
            { builtin_error ("too many column definitions"); return EXECUTION_FAILURE; }
          bcol_attribute (g->optarg, &attrs[nattrs++]);
          break;
        case 'c':
          width_given = 1;
          if (strcmp (g->optarg, "unlimited") == 0)
            output_width = 0;
          else if (bcol_number (g->optarg, "invalid columns", &output_width) < 0)
            return EXECUTION_FAILURE;
          break;
        case 'l':
          if (bcol_number (g->optarg, "invalid columns limit", &limit) < 0)
            return EXECUTION_FAILURE;
          if (limit == 0)
            { builtin_error ("columns limit must be greater than zero"); return EXECUTION_FAILURE; }
          break;
        case 'S':
          spaced = 1;
          if (bcol_number (g->optarg, "invalid spaces", &use_spaces) < 0)
            return EXECUTION_FAILURE;
          break;
        case 'd': noheadings = 1; break;
        case 'e': header_repeat = 1; break;
        case 'L': keep_empty = 1; break;
        case 'm': maxout = 1; break;
        case 'N': colnames = g->optarg; break;
        case 'n': tname = g->optarg; break;
        case 'o': outsep = g->optarg; break;
        case 's': seps = g->optarg; sflag = 1; break;
        case 'h':
          builtin_help ();
          return EXECUTION_SUCCESS;
        case 'V':
          puts ("column 1.0 (bash-loadable)");
          return EXECUTION_SUCCESS;
        default:
          return EXECUTION_FAILURE;
        }
    }
  char **files = g->operands;
  int n_files = g->noperands;

  /* The separators are characters of the locale. */
  {
    mbstate_t st = {0};
    const char *src = seps;
    size_t n = mbsrtowcs (NULL, &src, 0, &st);
    if (n == (size_t) -1)
      {
        builtin_error ("failed to parse input separator: %s", strerror (EILSEQ));
        return EXECUTION_FAILURE;
      }
    bcol_wseps = calloc (n + 1, sizeof *bcol_wseps);
    if (!bcol_wseps)
      { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
    src = seps;
    memset (&st, 0, sizeof st);
    mbsrtowcs (bcol_wseps, &src, n + 1, &st);
  }
  /* util-linux: the --table-* options need table or JSON output, and JSON
     needs the column names. */
  /* -r (--tree) implies table output and needs -i and -p. */
  if (table_spec[BCOL_TREE])
    {
      if (!table_spec[BCOL_TREE_ID] || !table_spec[BCOL_TREE_PARENT])
        {
          builtin_error ("options --tree-id and --tree-parent are required for tree formatting");
          return EXECUTION_FAILURE;
        }
      tflag = 1;
    }
  if (colnames && nattrs)
    { builtin_error ("mutually exclusive arguments: --table-column --table-columns"); return EXECUTION_FAILURE; }
  if ((nattrs || colnames || tname || table_spec[BCOL_R] || table_spec[BCOL_H] || table_spec[BCOL_O]
       || table_spec[BCOL_T] || table_spec[BCOL_E] || table_spec[BCOL_W])
      && !tflag && !jflag)
    {
      builtin_error ("option --table required for all --table-*");
      return EXECUTION_FAILURE;
    }
  /* Without -c: the terminal's width when stdout is one, else COLUMNS,
     else 80 (util-linux). */
  if (!width_given)
    output_width = bcol_term_size (0);
  if (jflag && !colnames && !nattrs)
    {
      builtin_error ("option --table-columns or --table-column required for --json");
      return EXECUTION_FAILURE;
    }
  if (jflag)
    tflag = 1;

  if (!tflag)
    {
      char **items = NULL;
      int n_items = 0, cap_items = 0;
      size_t maxw = 0;
      int rc = EXECUTION_SUCCESS;
      int n_streams = n_files ? n_files : 1;
      FILE *in_stdin = NULL;
      int unopened = 0;

      for (int fi = 0; fi < n_streams; fi++)
        {
          FILE *fp = bcol_open (n_files ? files[fi] : NULL, &in_stdin);
          if (!fp)
            { unopened++; continue; }
          char *line = NULL;
          size_t cap = 0;
          ssize_t got;
          while ((got = bcol_getline (fp, &line, &cap)) > 0)
            {
              got = bcol_encode_invalid (&line, &cap, (size_t) got);
              if (got < 0)
                break;
              if (line[got - 1] == '\n')
                got--;
              if (bcol_blank (line, (size_t) got))
                {
                  /* -L keeps it, as an empty item. */
                  if (!keep_empty)
                    continue;
                  got = 0;
                }
              if (n_items >= cap_items)
                {
                  if (cap_items > INT_MAX / 2)
                    { errno = EOVERFLOW; got = -1; break; }
                  int nc = cap_items ? cap_items * 2 : 16;
                  char **ni = realloc (items, (size_t) nc * sizeof (*ni));
                  if (!ni) { rc = EXECUTION_FAILURE; free (line); if (fp != in_stdin) fclose (fp); goto columnar_cleanup; }
                  items = ni;
                  cap_items = nc;
                }
              char *copy = malloc ((size_t) got + 1);
              if (!copy) { rc = EXECUTION_FAILURE; free (line); if (fp != in_stdin) fclose (fp); goto columnar_cleanup; }
              memcpy (copy, line, (size_t) got);
              copy[got] = '\0';
              items[n_items++] = copy;
              size_t width = bcol_width (copy);
              if (width > maxw)
                maxw = width;
            }
          if (got < 0)
            bcol_read_failed ();
          free (line);
          if (fp != in_stdin) fclose (fp);
          if (got < 0)
            { rc = EXECUTION_FAILURE; goto columnar_cleanup; }
        }
      /* The status counts them when there is nothing to print. */
      if (unopened)
        rc = n_items > 0 ? EXECUTION_FAILURE : unopened & 255;

      if (n_items > 0)
        {
          size_t colstep;
          if (spaced)
            colstep = maxw + (size_t) use_spaces;
          else
            colstep = maxw ? ((maxw + 8) & ~(size_t) 7) : 8;
          size_t fit = colstep ? (size_t) output_width / colstep : 1;
          if (maxw >= output_width)
            fit = 1;
          else if (spaced && colstep)
            {
              if (!fit && !xflag) fit = 1;
              if (output_width % colstep >= maxw) fit++;
            }
          else if (!fit && xflag && colstep)
            fit = (size_t) n_items;
          int n_cols = fit > (size_t) n_items ? n_items : (int) fit;
          if (n_cols < 1) n_cols = 1;
          int n_rows = 1 + (n_items - 1) / n_cols;

          for (int r = 0; r < n_rows && !bos_stopped () && !ferror (stdout); r++)
            {
              size_t pos = 0;   /* display column reached, in tab mode */
              for (int c = 0; c < n_cols; c++)
                {
                  int idx = xflag ? (r * n_cols + c) : (c * n_rows + r);
                  if (idx >= n_items || ferror (stdout) || bos_stopped ())
                    break;
                  if (!spaced)
                    {
                      /* Tab up to the column's start, a tab stop. */
                      for (; pos < (size_t) c * colstep; pos = (pos | 7) + 1)
                        putchar ('\t');
                      pos += bcol_width (items[idx]);
                    }
                  fputs (items[idx], stdout);
                  if (spaced)
                    {
                      if (c + 1 < n_cols && idx + (xflag ? 1 : n_rows) < n_items)
                        {
                          size_t pad = colstep - bcol_width (items[idx]);
                          for (size_t sp = 0; sp < pad && !ferror (stdout) && !bos_stopped (); sp++)
                            putchar (' ');
                        }
                    }
                }
              putchar ('\n');
            }
        }

columnar_cleanup:
      if (in_stdin)
        fclose (in_stdin);
      bos_free_list (items, n_items);
      return rc;
    }

  bcol_row *rows = NULL;
  int n_rows = 0, cap_rows = 0;
  int n_cols = 0;
  int rc = EXECUTION_SUCCESS;
  bcol_row names = { 0 };
  char *hidden = NULL, *right = NULL, *seen = NULL, *trunc = NULL, *wrap = NULL;
  char *noext = NULL, *red = NULL;
  int *vis = NULL, n_vis = 0;
  int *first = NULL, *next = NULL, *up = NULL, *tail = NULL, *byparent = NULL;
  size_t *colw = NULL, *w = NULL, *minw = NULL, *natural = NULL, *cellw = NULL;
  char *prefix = NULL;
  bcol_stat *stats = NULL;
  size_t *segments = NULL;
  int n_streams = n_files ? n_files : 1;
  FILE *in_stdin = NULL;

  if (colnames && bcol_names (colnames, &names) != 0)
    { rc = EXECUTION_FAILURE; goto cleanup; }
  for (size_t k = 0; k < nattrs; k++)
    if (bcol_row_push (&names, attrs[k].name, attrs[k].len) != 0)
      { rc = EXECUTION_FAILURE; goto cleanup; }
  /* -N in table output: the names form a header row, measured like data
     and padded through every column; there is one even when NAMES is
     empty, but none without a data row (util-linux). -d keeps the names
     for addressing columns but prints no header. */
  int header = (colnames || nattrs) && !jflag && !noheadings;
  int hdr = header;     /* rows[0] is the header */

  int unopened = 0;
  for (int fi = 0; fi < n_streams; fi++)
    {
      FILE *fp = bcol_open (n_files ? files[fi] : NULL, &in_stdin);
      if (!fp)
        { unopened++; continue; }
      char *line = NULL;
      size_t cap = 0;
      ssize_t got = 0;
      while (header || (got = bcol_getline (fp, &line, &cap)) > 0)
        {
          int blank = 0;
          if (!header)
            {
              got = bcol_encode_invalid (&line, &cap, (size_t) got);
              if (got < 0)
                { rc = EXECUTION_FAILURE; free (line); if (fp != in_stdin) fclose (fp); goto cleanup; }
              if (line[got - 1] == '\n')
                got--;
              /* -L keeps a whitespace-only line as a row without cells. */
              blank = bcol_blank (line, (size_t) got);
              if (blank && !keep_empty)
                continue;
            }
          if (n_rows >= cap_rows)
            {
              if (cap_rows > INT_MAX / 2)
                { errno = EOVERFLOW; got = -1; break; }
              int nc = cap_rows ? cap_rows * 2 : 16;
              bcol_row *nr = realloc (rows, (size_t) nc * sizeof (*nr));
              if (!nr) { rc = EXECUTION_FAILURE; free (line); if (fp != in_stdin) fclose (fp); goto cleanup; }
              rows = nr;
              cap_rows = nc;
            }
          rows[n_rows] = (bcol_row){0};
          if (header)
            {
              header = 0;
              for (int k = 0; k < names.n; k++)
                if (bcol_row_push (&rows[n_rows], names.fields[k], strlen (names.fields[k])) != 0)
                  { n_rows++; rc = EXECUTION_FAILURE; free (line); if (fp != in_stdin) fclose (fp); goto cleanup; }
            }
          else if (!blank
                   && bcol_split (line, (size_t) got, sflag, limit, &rows[n_rows]) != 0)
            { n_rows++; rc = EXECUTION_FAILURE; free (line); if (fp != in_stdin) fclose (fp); goto cleanup; }
          /* Count the names and retained rows, skipping discarded blanks. */
          if (jflag && rows[n_rows].n > names.n)
            {
              builtin_error ("line %ld: for JSON the name of the column %d is required",
                             (long) n_rows + 1 + (names.n > 0), names.n + 1);
              n_rows++;
              rc = EXECUTION_FAILURE;
              free (line);
              if (fp != in_stdin) fclose (fp);
              goto cleanup;
            }
          if (rows[n_rows].n > n_cols)
            n_cols = rows[n_rows].n;
          n_rows++;
        }
      if (got < 0)
        bcol_read_failed ();
      free (line);
      if (fp != in_stdin) fclose (fp);
      if (got < 0)
        { rc = EXECUTION_FAILURE; goto cleanup; }
    }

  /* -H, -O and -R name the columns the input made (and the -N names):
     the hidden ones are left out, -O's come first and the rest follow in
     input order, and -R's are padded on the left. As util-linux, an empty
     last cell is not padded even when right-aligned. */
  /* Without a data row util-linux prints no header either. */
  if (hdr && n_rows == 1)
    {
      bcol_row_free (&rows[0]);
      n_rows = 0;
    }
  /* A table is a success, whatever could not be opened for it. */
  if (n_rows == 0 && unopened)
    {
      rc = unopened & 255;
      goto cleanup;
    }
  if (!n_rows)
    goto cleanup;
  int n_data = n_rows - hdr;
  int total = n_cols > names.n ? n_cols : names.n;
  size_t slots = (size_t) total + 1;
  hidden = calloc (slots, 1);
  right = calloc (slots, 1);
  seen = calloc (slots, 1);
  trunc = calloc (slots, 1);
  wrap = calloc (slots, 1);
  noext = calloc (slots, 1);
  red = calloc (slots, 1);
  vis = calloc (slots, sizeof (*vis));
  first = malloc (((size_t) n_rows + 1) * sizeof (*first));
  next = malloc (((size_t) n_rows + 1) * sizeof (*next));
  if (!hidden || !right || !seen || !trunc || !wrap || !noext || !red || !vis || !first || !next)
    {
      builtin_error ("out of memory");
      rc = EXECUTION_FAILURE;
      goto cleanup;
    }
  for (size_t k = 0; k < nattrs; k++)
    {
      right[k] = attrs[k].right; hidden[k] = attrs[k].hide;
      trunc[k] = attrs[k].trunc; wrap[k] = attrs[k].wrap; noext[k] = attrs[k].noext;
    }
  if (n_rows > 0
      && ((table_spec[BCOL_H] && bcol_columns (table_spec[BCOL_H], &names, total, NULL, hidden, NULL, NULL) < 0)
          || (table_spec[BCOL_O] && bcol_columns (table_spec[BCOL_O], &names, total, hidden, seen, vis, &n_vis) < 0)
          || (table_spec[BCOL_R] && bcol_columns (table_spec[BCOL_R], &names, total, hidden, right, NULL, NULL) < 0)
          || (table_spec[BCOL_T] && bcol_columns (table_spec[BCOL_T], &names, total, hidden, trunc, NULL, NULL) < 0)
          || (table_spec[BCOL_W] && bcol_columns (table_spec[BCOL_W], &names, total, hidden, wrap, NULL, NULL) < 0)
          || (table_spec[BCOL_E] && bcol_columns (table_spec[BCOL_E], &names, total, hidden, noext, NULL, NULL) < 0)))
    {
      rc = EXECUTION_FAILURE;
      goto cleanup;
    }
  for (int k = 0; k < total; k++)
    if (!seen[k])
      vis[n_vis++] = k;
  {
    int kept = 0;
    for (int i = 0; i < n_vis; i++)
      if (!hidden[vis[i]])
        vis[kept++] = vis[i];
    n_vis = kept;
  }

  /* Data rows as a list (NEXT) or, with -r, as a forest: the row whose -i
     cell matches another row's -p cell adopts it, in input order, unless
     that would make a cycle; a later row with the same ID takes the child
     over. Children print below their parent, the -r column prefixed by the
     tree lines. */
  int root = n_data > 0 ? 0 : -1;
  for (int r = 0; r < n_data; r++)
    first[r] = -1, next[r] = r + 1 < n_data ? r + 1 : -1;
  if (table_spec[BCOL_TREE] && n_data > 0)
    {
      bcol_row *data = rows + hdr;
      int tc = bcol_column1 (table_spec[BCOL_TREE], &names, total, hidden);
      int ic = tc < 0 ? -1 : bcol_column1 (table_spec[BCOL_TREE_ID], &names, total, hidden);
      int pc = ic < 0 ? -1 : bcol_column1 (table_spec[BCOL_TREE_PARENT], &names, total, hidden);
      up = malloc ((size_t) n_data * sizeof (*up));
      tail = malloc ((size_t) n_data * sizeof (*tail));
      byparent = malloc ((size_t) n_data * sizeof (*byparent));
      if (pc < 0 || !up || !tail || !byparent)
        {
          if (pc >= 0)
            builtin_error ("out of memory");
          rc = EXECUTION_FAILURE;
          goto cleanup;
        }
      for (int r = 0; r < n_data; r++)
        first[r] = next[r] = up[r] = tail[r] = -1, byparent[r] = r;
      bcol_sort_rows = data;
      bcol_sort_col = pc;
      qsort (byparent, (size_t) n_data, sizeof (*byparent), bcol_by_parent);
      for (int r = 0; r < n_data; r++)
        {
          const char *id = bcol_field (&data[r], ic);
          if (!*id)
            continue;
          int lo = 0, hi = n_data;
          while (lo < hi)
            {
              int mid = lo + (hi - lo) / 2;
              if (strcmp (bcol_field (&data[byparent[mid]], pc), id) < 0)
                lo = mid + 1;
              else
                hi = mid;
            }
          for (; lo < n_data && !strcmp (bcol_field (&data[byparent[lo]], pc), id); lo++)
            {
              int c = byparent[lo], a;
              for (a = r; a >= 0 && a != c; a = up[a])
                ;
              if (a == c)
                continue;
              if (up[c] >= 0)
                {
                  int *link = &first[up[c]], prev = -1;
                  while (*link != c)
                    prev = *link, link = &next[*link];
                  *link = next[c];
                  if (tail[up[c]] == c)
                    tail[up[c]] = prev;
                }
              next[c] = -1;
              if (tail[r] >= 0)
                next[tail[r]] = c;
              else
                first[r] = c;
              tail[r] = c;
              up[c] = r;
            }
        }
      /* Roots stay in input order. */
      root = -1;
      for (int r = n_data - 1; r >= 0; r--)
        if (up[r] < 0)
          next[r] = root, root = r;
      if (!jflag)
        {
          /* Pre-order walk: give each row its tree lines, then reorder. */
          int utf8 = !strcmp (nl_langinfo (CODESET), "UTF-8");
          const char *vert = utf8 ? "\xe2\x94\x82 " : "| ";
          const char *branch = utf8 ? "\xe2\x94\x9c\xe2\x94\x80" : "|-";
          const char *lastbr = utf8 ? "\xe2\x94\x94\xe2\x94\x80" : "`-";
          bcol_row *sorted = malloc (((size_t) n_rows) * sizeof (*sorted));
          int *stack = malloc ((size_t) n_data * sizeof (*stack));
          if (!sorted || !stack)
            {
              free (sorted);
              free (stack);
              builtin_error ("out of memory");
              rc = EXECUTION_FAILURE;
              goto cleanup;
            }
          if (hdr)
            sorted[0] = rows[0];
          int out = hdr, sp = 0;
          for (int r = root; r >= 0; r = next[r])
            {
              stack[sp++] = r;
              while (sp)
                {
                  int x = stack[--sp];
                  size_t plen = 0, depth = 0;
                  for (int a = x; up[a] >= 0; a = up[a])
                    depth++;
                  if (depth)
                    {
                      free (prefix);
                      prefix = malloc (depth * 6 + 1);
                      if (!prefix)
                        {
                          free (sorted);
                          free (stack);
                          builtin_error ("out of memory");
                          rc = EXECUTION_FAILURE;
                          goto cleanup;
                        }
                      /* Right to left: this row's branch, then one
                         segment per ancestor below the root. */
                      size_t at = depth * 6;
                      prefix[at] = 0;
                      int a = x;
                      for (size_t d = 0; d < depth; d++, a = up[a])
                        {
                          const char *piece = d == 0 ? (next[a] >= 0 ? branch : lastbr)
                                                     : (next[a] >= 0 ? vert : "  ");
                          size_t n = strlen (piece);
                          at -= n;
                          memcpy (prefix + at, piece, n);
                        }
                      plen = depth * 6 - at;
                      memmove (prefix, prefix + at, plen + 1);
                      while (data[x].n <= tc)
                        if (bcol_row_push (&data[x], "", 0) != 0)
                          break;
                      size_t olen = strlen (bcol_field (&data[x], tc));
                      char *cell = data[x].n > tc ? malloc (plen + olen + 1) : NULL;
                      if (!cell)
                        {
                          free (sorted);
                          free (stack);
                          builtin_error ("out of memory");
                          rc = EXECUTION_FAILURE;
                          goto cleanup;
                        }
                      memcpy (cell, prefix, plen);
                      memcpy (cell + plen, data[x].fields[tc], olen + 1);
                      if (data[x].storage)
                        data[x].branch = cell;
                      else
                        free (data[x].fields[tc]);
                      data[x].fields[tc] = cell;
                    }
                  sorted[out++] = data[x];
                  /* Children in order: push them last first. */
                  int nk = 0;
                  for (int c = first[x]; c >= 0; c = next[c])
                    nk++;
                  sp += nk;
                  int at = sp;
                  for (int c = first[x]; c >= 0; c = next[c])
                    stack[--at] = c;
                }
            }
          free (stack);
          free (rows);
          rows = sorted;
          cap_rows = n_rows;
        }
    }

  if (jflag)
    {
      if (rc == EXECUTION_SUCCESS)
        bcol_json (rows, n_rows, &names, tname ? tname : "table", vis, n_vis,
                   root, table_spec[BCOL_TREE] ? first : NULL, next, up, nattrs ? attrs : NULL);
      goto cleanup;
    }
  /* -L rows without a single cell: util-linux prints nothing and fails. */
  if (total == 0)
    {
      if (n_rows > 0)
        rc = EXECUTION_FAILURE;
      goto cleanup;
    }

  /* Widths: the widest cell of each visible column, header included. When
     the table is wider than the output, the -T, -W and -E columns (and,
     without -E, the last column, whose cells are never padded) give way,
     but never below the header or one column. */
  colw = calloc (slots, sizeof (*colw));
  w = calloc (slots, sizeof (*w));
  minw = calloc (slots, sizeof (*minw));
  natural = calloc (slots, sizeof (*natural));
  cellw = calloc (slots, sizeof (*cellw));
  stats = calloc (slots, sizeof (*stats));
  segments = calloc (slots, 3 * sizeof (*segments));
  if (!stats || !segments || !colw || !w || !minw || !natural || !cellw)
    {
      builtin_error ("out of memory");
      rc = EXECUTION_FAILURE;
      goto cleanup;
    }
  for (int r = 0; r < n_rows; r++)
    for (int k = 0; k < rows[r].n; k++)
      {
        size_t cw = bcol_width (rows[r].fields[k]);
        if (cw > colw[k])
          colw[k] = cw;
      }
  int any_noext = 0;
  for (int i = 0; i < n_vis; i++)
    any_noext |= noext[vis[i]];
  char *noext_vis = seen;   /* reused: per visible position */
  for (int i = 0; i < n_vis; i++)
    {
      int k = vis[i];
      natural[i] = w[i] = colw[k];
      minw[i] = hdr ? bcol_width (bcol_field (&rows[0], k)) : 0;
      if (minw[i] < 1)
        minw[i] = 1;
      cellw[i] = colw[k];
      if (hdr && colw[k] == minw[i])
        {
          cellw[i] = 0;
          for (int r = hdr; r < n_rows; r++)
            {
              size_t cw = bcol_width (bcol_field (&rows[r], k));
              if (cw > cellw[i]) cellw[i] = cw;
            }
        }
      /* The implicit -E applies before -O rearranges the columns. */
      noext_vis[i] = any_noext ? noext[k] : k + 1 == total;
      red[i] = trunc[k] || wrap[k] || noext_vis[i];
    }
  if (maxout && n_vis && output_width > 0)
    {
      size_t minimum = (n_vis - 1) * strlen (outsep);
      for (int i = 0; i < n_vis; i++)
        minimum += minw[i];
      for (int i = 0; i < n_vis && minimum > (size_t) output_width; i++)
        minw[i]--, minimum--;
    }
  if (n_vis && output_width > 0)
    bcol_fit (w, minw, cellw, n_vis, strlen (outsep), (size_t) output_width, red, noext_vis,
              maxout || right[vis[n_vis - 1]], rows + hdr, n_rows - hdr, vis, stats);
  if (maxout && output_width > 0)
    {
      int visible = 0;
      for (int i = 0; i < n_vis; i++)
        if (w[i] || !natural[i])
          {
            vis[visible] = vis[i];
            w[visible++] = w[i];
          }
      n_vis = visible;
    }
  /* -m widens the table to the output width. */
  if (maxout && output_width > 0)
    bcol_maxout (w, vis, n_vis, strlen (outsep), (size_t) output_width,
                 rows + hdr, n_rows - hdr, stats);

  long page = header_repeat && hdr ? bcol_term_size (1) : 0;
  for (int r = 0; r < n_rows && !ferror (stdout) && !bos_stopped (); r++)
    {
      int d = r - hdr;
      if (page && d > 0 && d % page == 0)
        bcol_print_row (&rows[0], vis, n_vis, w, right, trunc, wrap, outsep, maxout, segments);
      bcol_print_row (&rows[r], vis, n_vis, w, right, trunc, wrap, outsep, maxout, segments);
    }

cleanup:
  free (hidden);
  free (right);
  free (seen);
  free (trunc);
  free (wrap);
  free (noext);
  free (red);
  free (vis);
  free (first);
  free (next);
  free (up);
  free (tail);
  free (byparent);
  free (w);
  free (minw);
  free (natural);
  free (cellw);
  free (prefix);
  free (stats);
  free (segments);
  if (in_stdin)
    fclose (in_stdin);
  bcol_row_free (&names);
  for (int r = 0; r < n_rows; r++)
    bcol_row_free (&rows[r]);
  free (rows);
  free (colw);
  return rc;
}

int
column_builtin (WORD_LIST *list)
{
  bos_getopt g;
  int held = bos_hold_stdout ();
  int rc = bcol_column (list, &g);
  free (bcol_wseps);
  bcol_wseps = NULL;
  bcol_sort_rows = NULL;
  bcol_sort_col = 0;
  if (!held) rc = bos_finish_output (rc);
  bos_getopt_free (&g);
  bos_release_stdout (held);
  return rc;
}

/* Decode one character without changing the bytes used for output. Invalid
   bytes consume one position so the next character can still be decoded. */
static size_t
bcol_character (const char *s, size_t len, wchar_t *wc, int *valid)
{
  if ((unsigned char) *s < 128)
    {
      *wc = *s;
      *valid = 1;
      return 1;
    }
  mbstate_t state = {0};
  size_t n = mbrtowc (wc, s, len, &state);
  /* musl's C locale maps the high bytes to characters of its own. */
  *valid = n != (size_t) -1 && n != (size_t) -2
           && (MB_CUR_MAX > 1 || (unsigned char) *s < 0x80);
  if (!*valid)
    { *wc = (unsigned char) *s; return 1; }
  return n ? n : 1;
}

/* ===================================================================
 * col verb.
 * =================================================================== */

/* Keep only occupied half-lines. A plain ASCII line stays compact until a
   reverse feed brings the cursor back to it. */
typedef struct
{
  size_t column;
  wchar_t wc;
  signed char width, alt;
} col_glyph;

typedef struct col_line
{
  struct col_line *prev, *next;
  int64_t number;
  char *plain;
  col_glyph *glyph;
  size_t n, cap;
  int unsorted;
} col_line;

typedef struct
{
  col_line *head, *tail;
  int64_t line, high, floor, printed, limit;
  size_t cursor;
  int back, alt, last_alt, warned, fine, pass, overwrite, spaces;
  int before;       /* a backspace over a wide character went past column 0 */
} col_page;

static void
col_blanks (int64_t count, int fine)
{
  int half = fine && (count & 1);
  int64_t lines = (count + !fine) / 2;
  for (int64_t i = 0; i < lines && !ferror (stdout) && !bos_stopped (); i++)
    putchar ('\n');
  if (half)
    fputs (lines ? "\0339" : "\0339\r", stdout);
}

/* Equal columns retain input order, including zero-width characters. */
static int
col_compare (const void *a, const void *b)
{
  const col_glyph *x = *(const col_glyph *const *) a;
  const col_glyph *y = *(const col_glyph *const *) b;
  if (x->column != y->column)
    return x->column < y->column ? -1 : 1;
  return (x > y) - (x < y);
}

static void
col_shift (col_page *p, int alt)
{
  if (alt != p->last_alt)
    {
      putchar (alt ? '\016' : '\017');
      p->last_alt = alt;
    }
}

static int
col_write (col_page *p, const col_line *l)
{
  col_glyph **order = NULL;
  if (l->unsorted)
    {
      order = reallocarray (NULL, l->n, sizeof *order);
      if (!order)
        return -1;
      for (size_t i = 0; i < l->n; i++)
        order[i] = l->glyph + i;
      qsort (order, l->n, sizeof *order, col_compare);
    }
  col_blanks (l->number - p->printed, p->fine);
  p->printed = l->number;
  if (l->plain)
    {
      col_shift (p, 0);
      fputs (l->plain, stdout);
    }
  size_t pos = 0;
  for (size_t i = 0; i < l->n && !ferror (stdout) && !bos_stopped ();)
    {
      size_t first = i, at = (order ? order[i] : l->glyph + i)->column;
      do
        i++;
      while (i < l->n && (order ? order[i] : l->glyph + i)->column == at);
      if (p->overwrite)
        first = i - 1;
      int tabs = !p->spaces && at > pos && at - pos > 1;
      while (pos < at && !ferror (stdout))
        {
          size_t gap = 8 - pos % 8;
          if (tabs && gap <= at - pos)
            putchar ('\t'), pos += gap;
          else
            putchar (' '), pos++;
        }
      for (size_t k = first; k < i; k++)
        {
          const col_glyph *g = order ? order[k] : l->glyph + k;
          col_shift (p, g->alt);
          if (g->wc < 128)
            putchar (g->wc);
          else
            bos_write_wide (g->wc, stdout);
          if (k + 1 < i)
            {
              for (int j = 0; j < g->width; j++)
                putchar ('\b');
            }
          else
            {
              pos += g->width;
              /* A partial overlap cannot be emitted without backspacing. */
              if (p->overwrite && i < l->n && g->width > 1
                  && at + g->width > (order ? order[i] : l->glyph + i)->column)
                goto finished;
            }
        }
    }
finished:
  free (order);
  return 0;
}

static void
col_pop (col_page *p)
{
  col_line *l = p->head;
  p->head = l->next;
  if (p->head)
    p->head->prev = NULL;
  else
    p->tail = NULL;
  free (l->plain);
  free (l->glyph);
  free (l);
}

static col_line *
col_current (col_page *p)
{
  int64_t at = p->line + (!p->fine && (p->line & 1));
  if (p->floor && at < p->floor)
    {
      if (!p->warned)
        builtin_error ("warning: can't back up %s.", p->line < 0 ? "past first line" : "-- line already flushed");
      p->warned = 1;
      p->line += p->floor - at;
      at = p->floor;
    }
  if (at - p->floor >= p->limit + 32)
    {
      p->floor = at - p->limit;
      while (p->head && p->head->number < p->floor)
        {
          if (col_write (p, p->head) < 0)
            return NULL;
          col_pop (p);
        }
    }
  col_line *prev = p->head && at < p->head->number ? NULL : p->tail;
  while (prev && prev->number > at)
    prev = prev->prev;
  if (prev && prev->number == at)
    return prev;
  col_line *l = calloc (1, sizeof *l);
  if (!l)
    return NULL;
  l->number = at;
  l->prev = prev;
  l->next = prev ? prev->next : p->head;
  if (l->next)
    l->next->prev = l;
  else
    p->tail = l;
  if (prev)
    prev->next = l;
  else
    p->head = l;
  if (at < p->printed)
    p->printed = at;
  return l;
}

static int
col_add (col_page *p, col_line *l, wchar_t wc, int width)
{
  if (l->n == l->cap)
    {
      size_t cap = l->cap ? l->cap * 2 : 32;
      if (l->plain)
        cap += strlen (l->plain);
      col_glyph *v = reallocarray (l->glyph, cap, sizeof *v);
      if (!v)
        return -1;
      l->glyph = v;
      l->cap = cap;
      if (l->plain)
        {
          for (size_t i = 0; l->plain[i]; i++)
            if (l->plain[i] != ' ')
              v[l->n++] = (col_glyph){ i, l->plain[i], 1, 0 };
          free (l->plain);
          l->plain = NULL;
        }
    }
  if (l->n && p->cursor < l->glyph[l->n - 1].column)
    l->unsorted = 1;
  l->glyph[l->n++] = (col_glyph){ p->cursor, wc, width, p->alt };
  if (width > 0) p->cursor += width;
  p->back = width;
  return 0;
}

static int
col_input (col_page *p, const char *s, size_t len)
{
  col_line *l = NULL;
  size_t end = len - (s[len - 1] == '\n');
  if (!p->alt && !p->cursor && end && s[end - 1] != ' ')
    {
      size_t i = 0;
      while (i < end && s[i] >= ' ' && s[i] <= '~'
             && !(s[i] == ' ' && i && s[i - 1] == ' '))
        i++;
      if (i == end)
        {
          l = col_current (p);
          if (!l)
            return -1;
          if (!l->plain && !l->n)
            {
              l->plain = strndup (s, end);
              if (!l->plain)
                return -1;
              p->cursor = end;
              p->back = 1;
              s += end;
              len -= end;
            }
        }
    }
  for (size_t i = 0; i < len && !bos_stopped ();)
    {
      wchar_t wc;
      int valid;
      size_t n = bcol_character (s + i, len - i, &wc, &valid);
      if (!valid)
        {
          if (mbrtowc (NULL, s + i, len - i, &(mbstate_t){0}) == (size_t) -2)
            break;
          char escape[5];
          snprintf (escape, sizeof escape, "\\x%02x", (unsigned char) s[i++]);
          if (!l && !(l = col_current (p)))
            return -1;
          for (int k = 0; k < 4; k++)
            if (col_add (p, l, escape[k], 1) < 0)
              return -1;
          continue;
        }
      i += n;
      switch (wc)
        {
        case '\b':
          if (p->cursor)
            {
              if (p->back < 0)
                p->cursor++;
              else if (p->cursor < (size_t) p->back)
                p->cursor = 0, p->before = 1;
              else
                p->cursor -= (size_t) p->back;
            }
          continue;
        case '\r': p->cursor = 0; p->before = 0; continue;
        case '\t': p->cursor += 8 - p->cursor % 8; continue;
        case '\016': p->alt = 1; continue;
        case '\017': p->alt = 0; continue;
        case '\v': p->line -= 2; l = NULL; continue;
        case '\n':
          p->cursor = 0;
          p->before = 0;
          p->line += 2;
          if (p->line > p->high)
            p->high = p->line;
          l = NULL;
          continue;
        case '\033':
          if (i == len)
            continue;
          i += bcol_character (s + i, len - i, &wc, &valid);
          if (wc == 7) p->line -= 2;
          if (wc == 8) p->line--;
          if (wc == 9 && ++p->line > p->high) p->high = p->line;
          l = NULL;
          continue;
        }
      int w = wc >= ' ' && wc <= '~' ? 1 : bos_wcwidth (wc);
      if (iswspace (wc))
        {
          if (w > 0) p->cursor += w;
          continue;
        }
      if (!p->pass && !iswgraph (wc))
        continue;
      if (!l && !(l = col_current (p)))
        return -1;
      if (col_add (p, l, wc, w) < 0)
        return -1;
    }
  return 0;
}

static int
col_filter (col_page *p, FILE *in)
{
  char *line = NULL;
  size_t cap = 0;
  ssize_t got;
  int rc = 0;
  while (!ferror (stdout) && !bos_stopped () && (got = bcol_getline (in, &line, &cap)) > 0)
    if (col_input (p, line, (size_t) got) < 0)
      { rc = -1; break; }
  free (line);
  if (!rc && (p->high || p->cursor || p->before))
    {
      while (p->head && !ferror (stdout) && !bos_stopped ())
        {
          if (col_write (p, p->head) < 0)
            { rc = -1; break; }
          col_pop (p);
        }
      col_shift (p, 0);
      int64_t last = p->printed < 0 ? 0 : p->printed;
      int64_t blanks = p->high - last + (p->high & 1);
      if (p->high >= last)
        col_blanks (blanks ? blanks : 2, p->fine);
    }
  while (p->head)
    col_pop (p);
  if (rc)
    builtin_error ("out of memory");
  return rc ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

static int
bcol_col (WORD_LIST *list)
{
  col_page page = { .limit = 256, .back = 1 };
  static const struct bos_longopt longopts[] = {
    { "no-backspaces", BOS_NO_ARG, 'b' },
    { "fine", BOS_NO_ARG, 'f' },
    { "pass", BOS_NO_ARG, 'p' },
    { "tabs", BOS_NO_ARG, 'h' },
    { "spaces", BOS_NO_ARG, 'x' },
    { "lines", BOS_REQ_ARG, 'l' },
    { "version", BOS_NO_ARG, 'V' },
    { "help", BOS_NO_ARG, 'H' },
    { NULL, 0, 0 }
  };
  bos_getopt g;
  bos_getopt_init (&g, bos_shim_prog_name ("col"), "bfhl:pxVH", longopts, list);
  int rc = -1;
  for (int c; rc < 0 && (c = bos_getopt_next (&g)) != -1;)
    switch (c)
      {
      case 'b': page.overwrite = 1; break;
      case 'h': page.spaces = 0; break;
      case 'x': page.spaces = 1; break;
      case 'f': page.fine = 1; break;
      case 'p': page.pass = 1; break;
      case 'l':
        {
          unsigned long lines;
          if (bcol_number (g.optarg, "bad -l", &lines) < 0)
            rc = EXECUTION_FAILURE;
          else
            page.limit = (int64_t) lines * 2;
          break;
        }
      case 'H':
        builtin_help ();
        rc = EXECUTION_SUCCESS;
        break;
      case 'V':
        puts ("col 1.0 (bash-loadable)");
        rc = EXECUTION_SUCCESS;
        break;
      default:
        rc = EXECUTION_FAILURE;
      }
  /* col reads only its standard input. */
  if (rc < 0 && g.noperands)
    {
      builtin_error ("bad usage");
      bos_shim_try_help ("col");
      rc = EXECUTION_FAILURE;
    }
  bos_getopt_free (&g);
  if (rc >= 0)
    return rc;

  FILE *in = bos_own_stdin ();
  if (!in)
    return EXECUTION_SUCCESS;
  rc = col_filter (&page, in);
  fclose (in);
  return rc;
}

int
col_builtin (WORD_LIST *list)
{
  int held = bos_hold_stdout ();
  int rc = bcol_col (list);
  if (!held) rc = bos_finish_output (rc);
  bos_release_stdout (held);
  return rc;
}

/* ===================================================================
 * colrm verb.
 * =================================================================== */

int
colrm_builtin (WORD_LIST *list)
{
  unsigned long first = 0, second = 0;
  static const struct bos_longopt longopts[] = {
    { "version", BOS_NO_ARG, 'V' },
    { "help", BOS_NO_ARG, 'h' },
    { NULL, 0, 0 }
  };
  bos_getopt g;
  bos_getopt_init (&g, bos_shim_prog_name ("colrm"), "Vh", longopts, list);
  int c = bos_getopt_next (&g);
  bos_getopt_free (&g);
  if (c == 'h')
    { builtin_help (); return EXECUTION_SUCCESS; }
  if (c == 'V')
    { puts ("colrm 1.0 (bash-loadable)"); return EXECUTION_SUCCESS; }
  if (c != -1)
    return EXECUTION_FAILURE;
  /* util-linux takes the first two words as they come, even "--", and
     ignores the rest. */
  if (list && (bcol_number (list->word->word, "first", &first) < 0
               || (list->next && bcol_number (list->next->word->word, "second", &second) < 0)))
    return EXECUTION_FAILURE;

  long start = (long) first, end = (long) second;
  char *line = NULL;
  size_t cap = 0;
  ssize_t got;
  int rc = EXECUTION_SUCCESS, seen = 0;
  FILE *in = bos_own_stdin ();
  if (!in)
    {
      builtin_error ("fgetwc() failed: %s", strerror (errno));
      return EXECUTION_FAILURE;
    }
  while (rc == EXECUTION_SUCCESS && (got = bcol_getline (in, &line, &cap)) > 0)
    {
      /* A byte that is no character ends the output there; one cut off by
         the end of the input is dropped (util-linux). */
      int partial;
      size_t text_len = bos_mb_valid (line, (size_t) got, &partial);
      if (text_len < (size_t) got)
        {
          got = (ssize_t) text_len;
          if (!partial || (!seen && !text_len))
            rc = EXECUTION_FAILURE;
        }
      seen = 1;
      if (start == 0)
        {
          fwrite (line, 1, (size_t) got, stdout);
          continue;
        }
      long column = 0, trailing_pad = 0;
      int removing = 0, tail = 0;
      for (size_t pos = 0; pos < (size_t) got; )
        {
          wchar_t wc;
          int valid;
          size_t n = bcol_character (line + pos, (size_t) got - pos,
                                     &wc, &valid);
          const char *text = line + pos;
          pos += n;
          if (wc == '\n')
            { putchar ('\n'); column = trailing_pad = 0; removing = tail = 0; continue; }
          if (tail)
            {
              for (long cell = 0; cell < trailing_pad; cell++)
                putchar (' ');
              trailing_pad = 0;
              fwrite (text, 1, n, stdout);
              continue;
            }
          long previous = column;
          int width = valid ? bos_wcwidth (wc) : 1;
          if (wc == '\b')
            { if (column > 0) column--; }
          else if (wc == '\t')
            column += 8 - column % 8;
          else if (width > 0)
            column += width;
          if (!removing && column < start)
            { fwrite (text, 1, n, stdout); continue; }
          if (!removing)
            {
              /* Retain the part before START of a tab or wide glyph. */
              for (long cell = previous; cell < start - 1; cell++)
                putchar (' ');
              removing = 1;
            }
          if (end && column >= end)
            {
              /* Right-side cells matter only when more text follows on
                 this line. Do not materialize padding at newline or EOF.
                 This also retains historical reversed-range padding. */
              trailing_pad = column - end;
              tail = 1;
            }
        }
    }
  if (got < 0 || rc != EXECUTION_SUCCESS)
    {
      int error = got < 0 ? errno : EILSEQ;
      fflush (stdout);
      builtin_error ("fgetwc() failed: %s", strerror (error));
      rc = EXECUTION_FAILURE;
    }
  free (line);
  fclose (in);
  if (ferror (stdout) || fflush (stdout) == EOF)
    {
      builtin_error ("write error");
      __fpurge (stdout);
      clearerr (stdout);
      rc = EXECUTION_FAILURE;
    }
  return rc;
}

/* ===================================================================
 * Bash builtin registration — three names, three structs, all from
 * this translation unit. The companion files col.c and colrm.c are
 * intentionally empty to avoid duplicate definitions.
 * =================================================================== */

char *column_doc[] = {
  "Aligned-column formatter (util-linux column subset).",
  "",
  "    column [-x] [-L] [-c WIDTH] [FILE...]",
  "    column -t [-s SEPSTR] [-o OUTSTR] [-N NAMES] [-dLe] [-l NUM] [-R COLS]",
  "              [-H COLS] [-O COLS] [-T COLS] [-W COLS] [-E COLS]",
  "              [-r COL -i COL -p COL] [-c WIDTH] [FILE...]",
  "    column -J -N NAMES [-n NAME] [-s SEPSTR] [FILE...]",
  "    column --help | --version",
  "",
  "  -t          table mode",
  "  -x          fill rows before columns in non-table mode",
  "  -c WIDTH    output width (default: the terminal's, else COLUMNS, else",
  "              80); 0 or 'unlimited' never shrinks a table; --columns is",
  "              an older name for --output-width",
  "  -m, --table-maxout            widen the table to the output width",
  "  -S NUM      use NUM spaces between non-table columns, no tabs",
  "  -s SEPSTR   each character in SEPSTR splits input fields (preserves",
  "              empty fields between consecutive separators)",
  "  -o OUTSTR   column join string (default '  ')",
  "              getopt-style -ts:, -s:, and -o:: forms are accepted",
  "  -N NAMES, --table-columns=NAMES",
  "              comma-separated column names: a header row with -t,",
  "              the keys (in lower case) with -J",
  "  -d, --table-noheadings        keep -N names but print no header",
  "  -e, --table-header-repeat     repeat the header every LINES rows",
  "              (LINES, else the terminal height, else 24)",
  "  -L, --keep-empty-lines        keep whitespace-only lines (empty rows)",
  "  -J, --json  print the table as JSON; empty cells are null",
  "  -n NAME, --table-name=NAME",
  "              JSON table name (default table)",
  "  -l NUM, --table-columns-limit=NUM",
  "              at most NUM input columns; the last holds the rest of the line",
  "  -R COLS, --table-right=COLS   right-align these columns",
  "  -H COLS, --table-hide=COLS    do not print these columns ('-': unnamed ones)",
  "  -O COLS, --table-order=COLS   print these columns first, in this order",
  "  -T COLS, --table-truncate=COLS   truncate these columns when the table",
  "              is wider than the output",
  "  -W COLS, --table-wrap=COLS    wrap these columns onto more lines instead",
  "  -E COLS, --table-noextreme=COLS  these columns may give up width; a",
  "              longer cell then ends its line (default: the last column)",
  "              COLS is a comma-separated list of -N names, numbers from 1,",
  "              ranges such as 1-3 (not -O), 0 for all (not -O) and -1 for",
  "              the last visible column",
  "  -C PROPS, --table-column=PROPS   describe one column: name=NAME, right,",
  "              hidden, trunc, wrap, noextreme, json=TYPE (string, number,",
  "              float, boolean, array-string, array-number), with commas",
  "  -r COL, --tree=COL            draw COL as a tree of the rows: each row",
  "  -i COL, --tree-id=COL         whose -i cell is another row's -p cell is",
  "  -p COL, --tree-parent=COL     that row's parent (needs -i and -p)",
  "  --help      show usage",
  "  --version   show version",
  "",
  "Non-table mode formats each input line as one item.",
  "In table mode without -s, runs of whitespace collapse into one separator.",
  "Cells are padded by display width in the active locale.",
  (char *) NULL
};

struct builtin column_struct = {
  "column",
  column_builtin,
  BUILTIN_ENABLED,
  column_doc,
  "column [-xL] [-c WIDTH] [-t [-m] [-s SEPSTR] [-o OUTSTR] [-N NAMES] [-dLe] [-l NUM] [-R|-H|-O|-T|-W|-E COLS] [-r COL -i COL -p COL]] [-J -N NAMES [-n NAME]] [FILE...]",
  0
};

char *col_doc[] = {
  "Filter CTL-H overstrike sequences (util-linux col).",
  "",
  "    col [-bfhpx] [-l NUM]",
  "    col --help | --version",
  "",
  "  -b, --no-backspaces  keep only the last character drawn at each column",
  "  -x, --spaces         write blank runs as spaces, not tabs",
  "  -h, --tabs           write blank runs as tabs (the default)",
  "  -l, --lines NUM      keep NUM lines for reverse feeds",
  "  -p, --pass           pass unknown controls through",
  "  -f, --fine           preserve half-line motions",
  "  -H, --help     show usage",
  "  -V, --version  show version",
  "",
  "Carriage returns and backspaces move back on the line; without -b the",
  "characters drawn at one column come out as overstrikes. Vertical tabs",
  "and ESC followed by control-G, H or I move between lines.",
  "Invalid multibyte bytes (all above 127 in the C locale) show as \\xNN.",
  (char *) NULL
};

struct builtin col_struct = {
  "col",
  col_builtin,
  BUILTIN_ENABLED,
  col_doc,
  "col [-bfhpx] [-l NUM]",
  0
};

char *colrm_doc[] = {
  "Remove display columns from each stdin line (util-linux colrm).",
  "",
  "    colrm [START [END]]",
  "    colrm --help | --version",
  "",
  "  START      1-based first column to remove",
  "  END        1-based last column to remove (omit = to end-of-line)",
  "  -h, --help     show usage",
  "  -V, --version  show version",
  "",
  "Tabs use eight-column stops; backspaces retreat one display column.",
  "Multibyte characters use locale display widths; partially removed cells become spaces.",
  "START zero passes input through; END zero removes through end-of-line.",
  "A byte that is not part of a character ends the output with an error.",
  (char *) NULL
};

struct builtin colrm_struct = {
  "colrm",
  colrm_builtin,
  BUILTIN_ENABLED,
  colrm_doc,
  "colrm [START [END]]",
  0
};
