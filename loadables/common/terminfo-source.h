/* SPDX-License-Identifier: MIT */
/* The sources of terminal descriptions: read them, give them the values that termcap leaves unsaid, and follow
   what "use=" names. For tic, captoinfo, infotocap and toe.
   Adapted for bash-os from comp_scan.c, parse_entry.c, comp_parse.c, comp_error.c and captoinfo.c of ncurses 6.5,
   by Zeyd M. Ben-Halim, Eric S. Raymond and Thomas E. Dickey, which have this notice:

   Copyright 2018-2024,2025 Thomas E. Dickey
   Copyright 1998-2016,2017 Free Software Foundation, Inc.

   Permission is hereby granted, free of charge, to any person obtaining a
   copy of this software and associated documentation files (the
   "Software"), to deal in the Software without restriction, including
   without limitation the rights to use, copy, modify, merge, publish,
   distribute, distribute with modifications, sublicense, and/or sell
   copies of the Software, and to permit persons to whom the Software is
   furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be included
   in all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
   OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
   IN NO EVENT SHALL THE ABOVE COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
   DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
   OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR
   THE USE OR OTHER DEALINGS IN THE SOFTWARE.

   Except as contained in this notice, the name(s) of the above copyright
   holders shall not be used in advertising or otherwise to promote the
   sale, use or other dealings in this Software without prior written
   authorization.
*/
#ifndef BOS_TERMINFO_SOURCE_H
#define BOS_TERMINFO_SOURCE_H

#include "terminfo-entry.h"

#define TIC_MAX_TOKEN 32768             /* names, or one capability */
#define TIC_LONG_TEXT 600               /* from here on a separator may be missing */
#define TIC_MAX_USES 40
#define TIC_MANY_USES 32
#define TIC_NAME 512
#define TIC_MAX_SOURCE (256u << 20)

enum { TIC_UNKNOWN, TIC_INFO, TIC_CAP };

/* What the source is made of; the first three are the types of capabilities. */
enum { TIC_FLAG = TI_BOOL, TIC_NUMBER = TI_NUM, TIC_STRING = TI_STR, TIC_CANCEL, TIC_NAMES, TIC_UNDEF, TIC_END, TIC_NONE };

struct tic_entry {
  struct ti_entry e;
  size_t comment, comment_end;          /* what stands before it in the source */
  struct tic_entry **link;              /* for each "use=" */
  int state;                            /* 1: its "use=" are in it */
};

struct tic_names { struct { const char *name; size_t length, entry, next; } *all; size_t n, room, *head, heads; };

struct tic {
  const char *me, *file;
  char *d;                              /* the source */
  size_t n;
  /* the line being read */
  char *text, *at;
  size_t room, begin, next;
  int ended, first, newline, line, col, fatal;
  /* the last token */
  char *token, *value;
  int number, pushed, sep, form, start;
  size_t comment, comment_end;
  char current[TIC_NAME + 1], pushed_name[TIC_NAME + 1];
  int extended, dotted, literal, silent, strict, verbose, check, info, cap;
  struct tic_entry **all;
  size_t count, all_room;
  struct tic_entry *disk;               /* compiled entries that were used */
  size_t disks;
  short by_name[2048], by_code[1024];   /* places of the capabilities, plus one */
  int indexed;
  struct ti_style style;
};

struct tic_user { const char *name; signed char types, params; };

static inline void
tic_first_name (const char *names, char to[TIC_NAME + 1])
{
  snprintf (to, TIC_NAME + 1, "%.*s", (int) strcspn (names, "|"), names);
}

static inline unsigned
tic_hash_n (const char *s, size_t n)
{
  unsigned h = 2166136261u;
  for (size_t i = 0; i < n; i++)
    h = (h ^ (unsigned char) s[i]) * 16777619u;
  return h ^ h >> 15;
}

static inline unsigned
tic_hash (const char *s)
{
  return tic_hash_n (s, strlen (s));
}

struct tic_text { char *s; size_t n, room; };

static inline void
tic_add (struct tic_text *b, int c)
{
  if (b->n + 2 > b->room)
    b->s = xrealloc (b->s, b->room = b->room * 2 + 64);
  b->s[b->n++] = (char) c;
  b->s[b->n] = '\0';
}

static inline void
tic_adds (struct tic_text *b, const char *s)
{
  while (*s)
    tic_add (b, (unsigned char) *s++);
}

/* The rest is in infocmp.c, which tic and toe need as well. */
void bashos_tic_warn (const struct tic *t, const char *format, ...) __attribute__ ((format (printf, 2, 3)));
int bashos_tic_cannot (const char *me, const char *what, const char *path);
int bashos_tic_load (const char *me, const char *file, char **d, size_t *n);
void bashos_tic_say_entry (struct tic *t, const struct ti_entry *e);
char *bashos_tic_visible (const char *s);
int bashos_tic_find (const struct tic *t, const char *name, int code);
const struct tic_user *bashos_tic_user (const char *name);
void bashos_tic_usual_acs (const struct tic *t, struct ti_entry *e);
void bashos_tic_name_entries (const struct tic *t, struct tic_names *names);
int bashos_tic_differ (const char *a, const char *b);
int bashos_tic_read (struct tic *t);
int bashos_tic_resolve (struct tic *t, int merge);
void bashos_tic_free (struct tic *t);

static inline struct ti_value *
tic_v (const struct tic *t, struct ti_entry *e, const char *name)
{
  int i = bashos_tic_find (t, name, 0);
  return &e->v[i < 0 ? 0 : i];
}

#ifdef BOS_TERMINFO_SOURCE_BODY

/* ---- messages ---- */

static void
tic_where (const struct tic *t)
{
  fflush (stdout);
  fprintf (stderr, "\"%s\"", t->file);
  if (t->line > 0)
    fprintf (stderr, ", line %d", t->line);
  if (t->col > 0)
    fprintf (stderr, ", col %d", t->col);
  if (*t->current)
    fprintf (stderr, ", terminal '%s'", t->current);
  fputs (": ", stderr);
}

void
bashos_tic_warn (const struct tic *t, const char *format, ...)
{
  va_list args;
  if (t->fatal || t->silent)
    return;
  tic_where (t);
  va_start (args, format);
  vfprintf (stderr, format, args);
  va_end (args);
  putc ('\n', stderr);
}

/* A fault after which nothing more is read or said. */
static void __attribute__ ((format (printf, 2, 3)))
tic_abort (struct tic *t, const char *format, ...)
{
  va_list args;
  if (t->fatal)
    return;
  tic_where (t);
  va_start (args, format);
  vfprintf (stderr, format, args);
  va_end (args);
  putc ('\n', stderr);
  t->fatal = 1;
}

static void
tic_say_name (struct tic *t, const char *name)
{
  snprintf (t->current, sizeof t->current, "%s", name);
}

void
bashos_tic_say_entry (struct tic *t, const struct ti_entry *e)
{
  tic_first_name (e->names, t->current);
}

/* C as it is shown in messages. */
static const char *
tic_shown (int c, char to[5])
{
  c &= 0xff;
  if (c < 32 || c == 127)
    sprintf (to, "^%c", c ^ 64);
  else if (c < 127)
    sprintf (to, "%c", c);
  else if (c < 160 || c == 255)
    sprintf (to, "~%c", c == 255 ? '?' : c - 64);
  else
    sprintf (to, "M-%c", c - 128);
  return to;
}

/* S as it is shown in messages, in new memory. */
char *
bashos_tic_visible (const char *s)
{
  char *to = xmalloc (4 * strlen (s) + 3), *p = to;
  static const char from[] = "\"\\\n\r\b\t\033", as[] = "\"\\nrbte";

  *p++ = '"';
  for (; *s; s++)
    {
      int c = (unsigned char) *s;
      const char *q = strchr (from, c);
      if (q)
        p += sprintf (p, "\\%c", as[q - from]);
      else if (c >= ' ' && c < 127)
        *p++ = (char) c;
      else if (c < ' ' || c == 127)
        p += sprintf (p, "\\^%c", c ^ 64);
      else
        p += sprintf (p, "\\%03o", c);
    }
  strcpy (p, "\"");
  return to;
}

/* ---- names of capabilities ---- */

static void
tic_index (struct tic *t)
{
  for (int i = 0; i < TI_ALL; i++)
    {
      const struct ti_name *n = ti_name (i);
      unsigned h = tic_hash (n->name) % 2048;
      while (t->by_name[h])
        h = (h + 1) % 2048;
      t->by_name[h] = (short) (i + 1);
      if (!*n->code)
        continue;
      /* Two capabilities may have the same code: the later one gets it, but a string before a flag. */
      h = tic_hash (n->code) % 1024;
      while (t->by_code[h] && strcmp (ti_name (t->by_code[h] - 1)->code, n->code))
        h = (h + 1) % 1024;
      t->by_code[h] = (short) (i + 1);
    }
  t->indexed = 1;
}

/* Where the capability NAME stands; -1 for none. With CODE it is a name of termcap, where only two letters count. */
int
bashos_tic_find (const struct tic *t, const char *name, int code)
{
  const short *index = code ? t->by_code : t->by_name;
  size_t length = strlen (name);
  if (code && length < 2)
    return -1;
  length = code ? 2 : length;
  unsigned size = code ? 1024 : 2048, h = tic_hash_n (name, length) % size;
  for (; index[h]; h = (h + 1) % size)
    {
      const struct ti_name *n = ti_name (index[h] - 1);
      const char *own = code ? n->code : n->name;
      if (!strncmp (own, name, length) && !own[length])
        return index[h] - 1;
    }
  return -1;
}

static int
tic_find_long (const char *name)
{
  for (int i = 0; i < TI_ALL; i++)
    if (ti_name (i)->longname && !strcmp (ti_name (i)->longname, name))
      return i;
  return -1;
}

static const struct { const char *old, *now, *from; int form; } tic_aliases[] = {
  { "BO", "mr", "AT&T", TIC_CAP }, { "CI", "vi", "AT&T", TIC_CAP }, { "CV", "ve", "AT&T", TIC_CAP },
  { "DS", "mh", "AT&T", TIC_CAP }, { "FE", "LF", "AT&T", TIC_CAP }, { "FL", "LO", "AT&T", TIC_CAP },
  { "XS", "mk", "AT&T", TIC_CAP }, { "EN", "@7", "XENIX", TIC_CAP }, { "GE", "ae", "XENIX", TIC_CAP },
  { "GS", "as", "XENIX", TIC_CAP }, { "HM", "kh", "XENIX", TIC_CAP }, { "LD", "kL", "XENIX", TIC_CAP },
  { "PD", "kN", "XENIX", TIC_CAP }, { "PN", "po", "XENIX", TIC_CAP }, { "PS", "pf", "XENIX", TIC_CAP },
  { "PU", "kP", "XENIX", TIC_CAP }, { "RT", "@8", "XENIX", TIC_CAP }, { "UP", "ku", "XENIX", TIC_CAP },
  { "KA", "k;", "Tek", TIC_CAP }, { "KB", "F1", "Tek", TIC_CAP }, { "KC", "F2", "Tek", TIC_CAP },
  { "KD", "F3", "Tek", TIC_CAP }, { "KE", "F4", "Tek", TIC_CAP }, { "KF", "F5", "Tek", TIC_CAP },
  { "BC", "Sb", "Tek", TIC_CAP }, { "FC", "Sf", "Tek", TIC_CAP }, { "HS", "mh", "IRIS", TIC_CAP },
  { "GG", NULL, "XENIX", TIC_CAP }, { "G6", NULL, "XENIX", TIC_CAP }, { "G7", NULL, "XENIX", TIC_CAP },
  { "G5", NULL, "XENIX", TIC_CAP }, { "G8", NULL, "XENIX", TIC_CAP }, { "Gr", NULL, "XENIX", TIC_CAP },
  { "Gu", NULL, "XENIX", TIC_CAP }, { "Gd", NULL, "XENIX", TIC_CAP },
  { "Gh", NULL, "XENIX", TIC_CAP }, { "Gv", NULL, "XENIX", TIC_CAP }, { "Gc", NULL, "XENIX", TIC_CAP },
  { "kq", "%1", "IBM", TIC_CAP }, { "sb", "sr", "BSD", TIC_CAP }, { "CF", "vi", "XENIX", TIC_CAP },
  { "CO", "ve", "XENIX", TIC_CAP }, { "EE", "mh", "XENIX", TIC_CAP },
  { "font0", "s0ds", "IBM", TIC_INFO }, { "font1", "s1ds", "IBM", TIC_INFO }, { "font2", "s2ds", "IBM", TIC_INFO },
  { "font3", "s3ds", "IBM", TIC_INFO }, { "ksel", "kslt", "IBM", TIC_INFO }, { "kbtab", "kcbt", "IBM", TIC_INFO },
};

/* Names that are not standard but known (user_caps(5)): their types, as bits, and for strings the number of
   parameters. */

const struct tic_user *
bashos_tic_user (const char *name)
{
  static const struct tic_user all[] = {
    { "AN", 1, 0 }, { "AX", 1, 0 }, { "BD", 4, 0 }, { "BE", 4, 0 }, { "C0", 4, 0 }, { "C8", 1, 0 }, { "CE", 4, 0 },
    { "CO", 2, 1 }, { "CS", 4, 0 }, { "Cr", 4, 0 }, { "Cs", 4, 1 }, { "Csr", 4, 1 }, { "E0", 4, 0 }, { "E3", 4, 0 },
    { "G0", 1, 0 }, { "KJ", 4, 1 }, { "Ms", 4, 2 }, { "NQ", 1, 0 }, { "OL", 2, 1 }, { "PE", 4, 0 }, { "PS", 4, 0 },
    { "RGB", 7, 1 }, { "RV", 4, 0 }, { "Rmol", 4, 0 }, { "S0", 4, 1 }, { "Se", 4, 0 }, { "Smol", 4, 0 },
    { "Smulx", 4, 1 }, { "Ss", 4, 1 }, { "TF", 1, 0 }, { "TS", 4, 0 }, { "U8", 2, 1 }, { "WS", 4, 2 },
    { "XC", 4, 1 }, { "XF", 1, 0 }, { "XM", 4, 1 }, { "XR", 4, 0 }, { "XT", 1, 0 }, { "Z0", 4, 0 }, { "Z1", 4, 0 },
    { "blink2", 4, 0 }, { "csl", 4, 0 }, { "fd", 4, 0 }, { "fe", 4, 0 }, { "grbom", 4, 0 }, { "gsbom", 4, 0 },
    { "kDC3", 4, 0 }, { "kDC4", 4, 0 }, { "kDC5", 4, 0 }, { "kDC6", 4, 0 }, { "kDC7", 4, 0 }, { "kDN", 4, 0 },
    { "kDN3", 4, 0 }, { "kDN4", 4, 0 }, { "kDN5", 4, 0 }, { "kDN6", 4, 0 }, { "kDN7", 4, 0 }, { "kEND3", 4, 0 },
    { "kEND4", 4, 0 }, { "kEND5", 4, 0 }, { "kEND6", 4, 0 }, { "kEND7", 4, 0 }, { "kHOM3", 4, 0 },
    { "kHOM4", 4, 0 }, { "kHOM5", 4, 0 }, { "kHOM6", 4, 0 }, { "kHOM7", 4, 0 }, { "kIC3", 4, 0 }, { "kIC4", 4, 0 },
    { "kIC5", 4, 0 }, { "kIC6", 4, 0 }, { "kIC7", 4, 0 }, { "kLFT3", 4, 0 }, { "kLFT4", 4, 0 }, { "kLFT5", 4, 0 },
    { "kLFT6", 4, 0 }, { "kLFT7", 4, 0 }, { "kNXT3", 4, 0 }, { "kNXT4", 4, 0 }, { "kNXT5", 4, 0 },
    { "kNXT6", 4, 0 }, { "kNXT7", 4, 0 }, { "kPRV3", 4, 0 }, { "kPRV4", 4, 0 }, { "kPRV5", 4, 0 },
    { "kPRV6", 4, 0 }, { "kPRV7", 4, 0 }, { "kRIT3", 4, 0 }, { "kRIT4", 4, 0 }, { "kRIT5", 4, 0 },
    { "kRIT6", 4, 0 }, { "kRIT7", 4, 0 }, { "kUP", 4, 0 }, { "kUP3", 4, 0 }, { "kUP4", 4, 0 }, { "kUP5", 4, 0 },
    { "kUP6", 4, 0 }, { "kUP7", 4, 0 }, { "ka2", 4, 0 }, { "kb1", 4, 0 }, { "kb3", 4, 0 }, { "kc2", 4, 0 },
    { "kxIN", 4, 0 }, { "kxOUT", 4, 0 }, { "norm", 4, 0 }, { "opaq", 4, 0 }, { "rmxx", 4, 0 }, { "rv", 4, 0 },
    { "setal", 4, 1 }, { "smul2", 4, 0 }, { "smxx", 4, 0 }, { "xm", 4, 8 }, { "xr", 4, 0 },
  };
  size_t low = 0, high = sizeof all / sizeof *all;
  while (low < high)
    {
      size_t middle = (low + high) / 2;
      int c = strcmp (name, all[middle].name);
      if (!c)
        return &all[middle];
      if (c < 0)
        high = middle;
      else
        low = middle + 1;
    }
  return NULL;
}

/* ---- characters of the source ---- */

/* Take the next line that is no comment, without the blanks at its start. */
static int
tic_line (struct tic *t)
{
  size_t from, length;
  do
    {
      from = t->next;
      if (from >= t->n || t->fatal)
        {
          t->at = NULL;
          t->ended = 1;
          return 0;
        }
      const char *end = memchr (t->d + from, '\n', t->n - from);
      length = end ? (size_t) (end - t->d) - from + 1 : t->n - from;
      if (memchr (t->d + from, 0, length))
        {
          tic_abort (t, "This is not a text-file");
          t->at = NULL;
          return 0;
        }
      if (length + 2 > t->room)
        t->text = xrealloc (t->text, t->room = length * 2 + 1024);
      memcpy (t->text, t->d + from, length);
      if (!end)
        {
          t->text[length++] = '\n';
          t->ended = 1;
        }
      t->text[length] = '\0';
      t->begin = from;
      t->next = from + (end ? length : length - 1);
      if (!t->line && length > 1 && ((t->text[0] == 032 && t->text[1] == 1) || (t->text[0] == 036 && t->text[1] == 2)))
        {
          tic_abort (t, "This is a compiled terminal description, not a source");
          t->at = NULL;
          return 0;
        }
      t->line++;
      t->col = 0;
    }
  while (t->text[0] == '#');
  for (t->at = t->text; *t->at == ' ' || *t->at == '\t'; t->at++)
    t->col = *t->at == '\t' ? (t->col | 7) + 1 : t->col + 1;
  length -= (size_t) (t->at - t->text);
  if (length > 1 && t->at[length - 2] == '\r')
    strcpy (t->at + length - 2, "\n");
  return 1;
}

static int
tic_next (struct tic *t)
{
  if (t->fatal)
    return EOF;
  if (!t->at || !*t->at)
    {
      if (!tic_line (t))
        return EOF;
    }
  else if (*t->at == '\t')
    t->col |= 7;
  t->first = t->at == t->text;
  if (t->first)
    t->newline = 0;
  t->col++;
  return (unsigned char) *t->at++;
}

static void
tic_back (struct tic *t, int c)
{
  if (!t->at || t->at == t->text)
    {
      tic_abort (t, "cannot backspace off beginning of line");
      return;
    }
  *--t->at = (char) c;
  t->col--;
}

static int
tic_blank (int c)
{
  return c == ' ' || c == '\t';
}

/* The last character of the line but FROM_END, blanks at its end not counted. */
static int
tic_last (const struct tic *t, size_t from_end)
{
  size_t n = strlen (t->at);
  while (n && isspace ((unsigned char) t->at[n - 1]))
    n--;
  return n > from_end ? t->at[n - 1 - from_end] : 0;
}

/* A line of termcap goes on behind a backslash. */
static int
tic_joined (struct tic *t, int c)
{
  if (c == '\\')
    while ((c = tic_next (t)) == '\n' || tic_blank (c))
      ;
  return c;
}

/* Leave out all up to the separator. */
static void
tic_panic (struct tic *t, int sep)
{
  int c;
  while ((c = tic_next (t)) != sep && c != EOF)
    ;
}

/* ---- tokens ---- */

static int
tic_early_end (struct tic *t)
{
  tic_abort (t, "Premature EOF");
  return EOF;
}

/* Put the value of a string at TO, without its escapes, up to the separator. Returns what ended it. */
static int
tic_string (struct tic *t, char *to, const char *stop)
{
  int c, last = 0, count = 0, told = 0;
  int strict = t->form == TIC_CAP && t->strict;
  char shown[5];

  while ((c = tic_next (t)) != t->sep && c != EOF)
    {
      if (to >= stop - 1)
        {
          while ((c = tic_next (t)) != t->sep && c != EOF)
            ;
          break;
        }
      if (t->form == TIC_CAP && c == '\n')
        break;
      if (c == '^' && last != '%')
        {
          if ((c = tic_next (t)) == EOF)
            return tic_early_end (t);
          if (c < ' ' || c > '~')
            bashos_tic_warn (t, "Illegal ^ character - '%s'", tic_shown (c, shown));
          if (c == '?' && t->form != TIC_CAP)
            *to++ = '\177';
          else
            {
              c &= 037;
              *to++ = (char) (c ? c : (c = 128));
            }
        }
      else if (c == '\\')
        {
          if ((c = tic_next (t)) == EOF)
            return tic_early_end (t);
          if ((c >= '0' && c <= '7') || (strict && isdigit (c)))
            {
              int number = c - '0';
              for (int i = 0; i < 2; i++)
                {
                  if ((c = tic_next (t)) == EOF)
                    return tic_early_end (t);
                  if (!isdigit (c))
                    {
                      tic_back (t, c);
                      break;
                    }
                  if (c > '7' && !strict)
                    bashos_tic_warn (t, "Non-octal digit `%c' in \\ sequence", c);
                  number = number * 8 + c - '0';
                }
              number &= 0xff;
              *to++ = (char) (number || strict ? number : 0200);
            }
          else if (c == '\n')
            continue;
          else
            {
              static const char from[] = "Enrbft\\^,", as[] = "\033\n\r\b\f\t\\^,", more[] = "aels:", be[] = "\a\033\n :";
              const char *p = c ? strchr (from, c) : NULL;
              if (p)
                *to++ = as[p - from];
              else
                {
                  if (c != '|' && !strict)
                    {
                      if (c && (p = strchr (more, c)))
                        c = be[p - more];
                      else
                        bashos_tic_warn (t, "Illegal character '%s' in \\ sequence", tic_shown (c, shown));
                    }
                  *to++ = (char) c;
                }
            }
        }
      else if (c == '\n' && t->form == TIC_INFO)
        {
          /* It goes on in the next line when that begins with a blank. */
          if (count > TIC_LONG_TEXT && !told++)
            bashos_tic_warn (t, "Very long string found.  Missing separator?");
          continue;
        }
      else
        *to++ = (char) c;
      if (t->col <= 1)
        {
          tic_back (t, c);
          c = '\n';
          break;
        }
      last = c;
      if (++count > TIC_LONG_TEXT && !told++)
        bashos_tic_warn (t, "Very long string found.  Missing separator?");
    }
  *to = '\0';
  return c;
}

/* Would the comma that was just read end the names? Not when what follows it reads like more of a description. */
static int
tic_ends_names (struct tic *t)
{
  int last = tic_last (t, 0);
  if (tic_last (t, 1) == ':' || last == '\\' || last == ':')
    return 0;
  char *s = t->at;
  while (isspace ((unsigned char) *s))
    s++;
  if (!islower ((unsigned char) *s))
    return 0;
  char *name = s;
  while (isalnum ((unsigned char) *s))
    s++;
  if (*s == '#' || *s == '=' || *s == '@')
    return 1;
  if (*s != ',')
    return 0;
  *s = '\0';
  int known = bashos_tic_find (t, name, 0) >= 0;
  *s = ',';
  return known;
}

/* The names of an entry, whose first character is in the token already. They also tell the form of the entry. */
static int
tic_read_names (struct tic *t, size_t start)
{
  char *to = t->token + 1, *name_end = NULL, *list_end = NULL;
  int c;

  t->comment = start;
  t->comment_end = t->begin;
  t->start = t->line;
  t->form = TIC_UNKNOWN;
  while ((c = tic_next (t)) != '\n')
    {
      if (c == EOF)
        {
          tic_early_end (t);
          return TIC_END;
        }
      if (c == '|')
        {
          list_end = to;
          if (!name_end)
            name_end = to;
        }
      else if (c == ':' && tic_last (t, 0) != ',')
        {
          t->form = TIC_CAP;
          t->sep = ':';
          break;
        }
      else if (c == ',')
        {
          t->form = TIC_INFO;
          t->sep = ',';
          if (!name_end || tic_ends_names (t))
            break;
        }
      else
        c = tic_joined (t, c);
      if (to - t->token >= TIC_MAX_TOKEN - 2)
        break;
      *to++ = (char) c;
    }
  *to = '\0';
  if (t->form == TIC_UNKNOWN)
    {
      /* Names that end with |\ are found in old files of termcap. */
      t->form = TIC_CAP;
      t->sep = ':';
    }
  else if (t->form == TIC_INFO)
    {
      for (--to; to > t->token && (tic_blank (*to) || *to == ','); to--)
        ;
      to[1] = '\0';
    }
  if (name_end)
    snprintf (t->current, sizeof t->current, "%.*s", (int) (name_end - t->token), t->token);
  if (list_end)
    {
      if (!*list_end || !list_end[1] || list_end[1] == '|')
        bashos_tic_warn (t, "empty longname field");
      else if (!strchr (list_end, ' '))
        bashos_tic_warn (t, "older tic versions may treat the description field as an alias");
    }
  else
    list_end = t->token + strlen (t->token);
  for (const char *s = t->token; s < list_end; s++)
    if (isspace ((unsigned char) *s) || strchr ("/$[]!*?", *s))
      {
        if (isspace ((unsigned char) *s))
          bashos_tic_warn (t, "whitespace in name or alias field");
        else if (*s == '/')
          bashos_tic_warn (t, "slashes aren't allowed in names or aliases");
        else
          bashos_tic_warn (t, "dubious character `%c' in name or alias field", *s);
        break;
      }
  return TIC_NAMES;
}

/* The next token, which may be a capability with a dot before it: then *DOTTED is set, and it does not count. */
static int
tic_one_token (struct tic *t, int *dotted)
{
  static const char marks[] = "@%&*!#";
  size_t start;
  char *to = t->token, shown[5], digits[80], *end;
  int c;

  if (t->ended && (!t->at || !*t->at))
    return TIC_END;
  for (;;)
    {
      start = t->next;
      while ((c = tic_next (t)) == '\n' || tic_blank (c))
        if (c == '\n')
          t->newline = 1;
      c = tic_joined (t, c);
      t->value = NULL;
      if (c == EOF)
        return TIC_END;
      if (t->sep == ':' && c == ':')
        c = tic_next (t);
      if (c == '.' && !t->dotted)
        {
          *dotted = 1;
          while ((c = tic_next (t)) == '.' || tic_blank (c))
            ;
        }
      if (c == EOF)
        return TIC_END;
      if (isalnum (c) || (c == '.' && t->dotted) || (c && strchr (marks, c)))
        break;
      bashos_tic_warn (t, "Illegal character (expected alphanumeric or %s) - '%s'", marks, tic_shown (c, shown));
      tic_panic (t, t->sep);
    }
  *to++ = (char) c;
  if (t->first)
    return tic_read_names (t, start);
  if (t->newline && t->form == TIC_CAP)
    {
      bashos_tic_warn (t, "Missing backslash before newline");
      t->newline = 0;
    }
  while ((c = tic_next (t)) != EOF && (isalnum (c) || c == (t->form == TIC_INFO ? '_' : ';')))
    {
      if (to - t->token >= TIC_MAX_TOKEN - 2)
        {
          c = EOF;
          break;
        }
      *to++ = (char) c;
    }
  *to++ = '\0';
  switch (c)
    {
    case ',': case ':':
      if (c == t->sep)
        return TIC_FLAG;
      tic_abort (t, "Separator inconsistent with syntax");
      return TIC_END;
    case '@':
      if ((c = tic_next (t)) != t->sep)
        bashos_tic_warn (t, "Missing separator after `%s', have %s", t->token, tic_shown (c, shown));
      return TIC_CANCEL;
    case '#':
      {
        size_t n = 0;
        while (isalnum (c = tic_next (t)))
          {
            digits[n++] = (char) c;
            if (n >= sizeof digits - 1)
              break;
          }
        digits[n] = '\0';
        long number = strtol (digits, &end, 0);
        if (end == digits)
          bashos_tic_warn (t, "no value given for `%s'", t->token);
        if (*end || c != t->sep)
          bashos_tic_warn (t, "Missing separator for `%s'", t->token);
        if (number > 0x7fffffffL)
          {
            bashos_tic_warn (t, "limiting value of `%s' from %#lx to %#x", t->token, (unsigned long) number, 0x7fffffffu);
            number = 0x7fffffffL;
          }
        t->number = (int) number;
        return TIC_NUMBER;
      }
    case '=':
      c = tic_string (t, to, t->token + TIC_MAX_TOKEN);
      if (c != t->sep)
        bashos_tic_warn (t, "Missing separator");
      t->value = to;
      return TIC_STRING;
    case EOF:
      return TIC_END;
    default:
      bashos_tic_warn (t, "Illegal character - '%s'", tic_shown (c, shown));
      return TIC_UNDEF;
    }
}

static int
tic_token (struct tic *t)
{
  int type = t->pushed, dotted;
  if (type != TIC_NONE)
    {
      tic_say_name (t, t->pushed_name);
      t->pushed = TIC_NONE;
      return t->fatal ? TIC_END : type;
    }
  do
    {
      dotted = 0;
      type = tic_one_token (t, &dotted);
    }
  while (dotted && !t->fatal && !interrupt_state);
  return t->fatal || interrupt_state ? TIC_END : type;
}

/* The token will be read once more. */
static void
tic_push_token (struct tic *t, int type)
{
  t->pushed = type;
  strcpy (t->pushed_name, t->current);
}

/* ---- the strings of termcap ---- */

struct tic_convert { struct tic *t; struct tic_text out; int stack[16], depth, top, param, m, n, r; };

static void
tic_pop (struct tic_convert *k)
{
  if (k->depth)
    k->top = k->stack[--k->depth];
  else if (k->top)
    k->top = 0;
  else
    bashos_tic_warn (k->t, "I'm confused");
  k->param++;
}

/* The character at S, which may be written with \ or ^, as a constant of terminfo. Returns its length. */
static int
tic_constant (struct tic_convert *k, const char *s)
{
  int c = (unsigned char) *s, length = c != 0;
  char text[8];

  if (c == '\\')
    {
      c = (unsigned char) s[1];
      length = c ? 2 : 1;
      if (!c)
        c = '\\';
      else if (c >= '0' && c <= '3')
        {
          c = 0;
          for (length = 1; isdigit ((unsigned char) s[length]); length++)
            c = (8 * c + s[length] - '0') & 0xff;
        }
    }
  else if (c == '^')
    {
      c = (unsigned char) s[1];
      length = c ? 2 : 1;
      c = c == '?' ? 127 : c & 0x1f;
    }
  if (c)
    {
      snprintf (text, sizeof text, isgraph (c) && !strchr (",'\\:", c) ? "%%'%c'" : "%%{%d}", c);
      tic_adds (&k->out, text);
    }
  return length;
}

/* Push N copies of the parameter, unless it is on the stack already. */
static void
tic_push (struct tic_convert *k, int param, int n)
{
  if (k->r && (param == 1 || param == 2))
    param = 3 - param;
  for (int i = 0; i < n; i++)
    {
      tic_adds (&k->out, "%p");
      tic_add (&k->out, '0' + param);
    }
  if (k->top == param)
    {
      if (n > 1)
        {
          bashos_tic_warn (k->t, "string may not be optimal");
          tic_adds (&k->out, "%Pa");
          while (n-- > 0)
            tic_adds (&k->out, "%ga");
        }
      return;
    }
  if (k->top && k->depth < (int) (sizeof k->stack / sizeof *k->stack))
    k->stack[k->depth++] = k->top;
  else if (k->top)
    bashos_tic_warn (k->t, "string too complex to convert");
  k->top = param;
  if (k->n && param < 3)
    tic_adds (&k->out, "%{96}%^");
  if (k->m && param < 3)
    tic_adds (&k->out, "%{127}%^");
}

/* termcap's S, the value of CAP, as terminfo writes it, in new memory. PARAMS: see bashos_ti_params. */
static char *
tic_from_termcap (struct tic *t, const char *cap, const char *s, int params)
{
  struct tic_convert k = { .t = t, .param = 1 };
  const char *delay = s;
  size_t digits = 0;
  char shown[5];

  tic_add (&k.out, 0);
  k.out.n = 0;
  if (params >= 0 && isdigit ((unsigned char) *s))
    digits = strspn (s, "0123456789*.");
  for (s += digits; *s; )
    {
      if (*s != '%')
        {
          tic_add (&k.out, (unsigned char) *s++);
          continue;
        }
      s++;
      if (params < 1)
        {
          tic_add (&k.out, '%');
          continue;
        }
      int c = (unsigned char) *s;
      s += c != 0;
      if (c == '0' && (*s == '2' || *s == '3'))
        c = (unsigned char) *s++;
      switch (c)
        {
        case '%': tic_adds (&k.out, "%%"); break;
        case 'i': tic_adds (&k.out, "%i"); break;
        case '\\': tic_adds (&k.out, "%\\"); break;
        case 'f': k.param++; break;
        case 'b': k.param--; break;
        case 'r': case 'm': case 'n':
          if ((*(c == 'r' ? &k.r : c == 'm' ? &k.m : &k.n))++ == 1)
            bashos_tic_warn (t, "saw %%%c twice in %s", c, cap);
          break;
        case '6': case 'B':
          tic_push (&k, k.param, 1);
          tic_adds (&k.out, "%{10}%/%{16}%*");
          tic_push (&k, k.param, 1);
          tic_adds (&k.out, "%{10}%m%+");
          break;
        case '8': case 'D':
          tic_push (&k, k.param, 2);
          tic_adds (&k.out, "%{2}%*%-");
          break;
        case '>':
          if (!s[0] || !s[1])
            {
              bashos_tic_warn (t, "expected two characters after %%>");
              tic_adds (&k.out, "%>");
              break;
            }
          tic_push (&k, k.param, 2);
          tic_adds (&k.out, "%?");
          s += tic_constant (&k, s);
          tic_adds (&k.out, "%>%t");
          s += tic_constant (&k, s);
          tic_adds (&k.out, "%+%;");
          break;
        case 'a':
          if (*s && strchr ("=+-*/", *s) && (s[1] == 'p' || s[1] == 'c') && s[2])
            {
              int length = 2, operator = *s;
              if (operator != '=')
                tic_push (&k, k.param, 1);
              if (s[1] == 'p')
                {
                  tic_push (&k, k.param + s[2] - '@', 1);
                  if (k.param != k.top)
                    {
                      tic_pop (&k);
                      k.param--;
                    }
                  length++;
                }
              else
                length += tic_constant (&k, s + 2);
              if (operator == '=')
                k.top = k.r && (k.param == 1 || k.param == 2) ? 3 - k.param : k.param;
              else
                {
                  tic_add (&k.out, '%');
                  tic_add (&k.out, operator);
                }
              s += length;
              break;
            }
          tic_push (&k, k.param, 1);
          s += tic_constant (&k, s);
          tic_adds (&k.out, "%+");
          break;
        case '+':
          tic_push (&k, k.param, 1);
          s += tic_constant (&k, s);
          tic_adds (&k.out, "%+%c");
          tic_pop (&k);
          break;
        case '-':
          s += tic_constant (&k, s);
          tic_push (&k, k.param, 1);
          tic_adds (&k.out, "%-%c");
          tic_pop (&k);
          break;
        case 's': case '.': case '2': case '3': case 'd':
          tic_push (&k, k.param, 1);
          tic_adds (&k.out, c == 's' ? "%s" : c == '.' ? "%c" : c == '2' ? "%2d" : c == '3' ? "%3d" : "%d");
          tic_pop (&k);
          break;
        default:
          tic_add (&k.out, '%');
          if (c)
            s--;
          bashos_tic_warn (t, "unknown %% code %s (%#x) in %s", tic_shown ((unsigned char) *s, shown), (unsigned) (unsigned char) *s, cap);
        }
    }
  if (digits)
    {
      tic_adds (&k.out, "$<");
      while (digits--)
        tic_add (&k.out, *delay++);
      tic_adds (&k.out, "/>");
    }
  return k.out.s;
}

/* ---- what the source leaves unsaid ---- */

static void
tic_set (struct ti_value *v, int state, int num, char *str)
{
  free (v->str);
  *v = (struct ti_value) { (signed char) state, num, str };
}

static void
tic_default (struct ti_value *v, const char *text)
{
  if (v->state == TI_ABSENT)
    tic_set (v, TI_SET, 0, savestring (text));
}

/* TEXT, with the delay that the number DELAY gives, for V when it has no value. */
static void
tic_default_delay (struct ti_value *v, const char *text, const struct ti_value *delay)
{
  char s[40];
  if (delay->state == TI_SET && delay->num > 0)
    snprintf (s, sizeof s, "%s$<%d>", text, delay->num);
  else
    snprintf (s, sizeof s, "%s", text);
  tic_default (v, s);
}

/* Compare strings of capabilities without their delays: 0 when they are the same. */
int
bashos_tic_differ (const char *a, const char *b)
{
  for (;; a++, b++)
    {
      if (a[0] == '$' && a[1] == '<')
        a += 2 + strspn (a + 2, "0123456789.*/>");
      if (b[0] == '$' && b[1] == '<')
        b += 2 + strspn (b + 2, "0123456789.*/>");
      if (*a != *b)
        return 1;
      if (!*a)
        return 0;
    }
}

static const char tic_vt_acs[] = "``aaffggiijjkkllmmnnooppqqrrssttuuvvwwxxyyzz{{||}}~~";

void
bashos_tic_usual_acs (const struct tic *t, struct ti_entry *e)
{
  if (tic_v (t, e, "smacs")->state == TI_SET && tic_v (t, e, "rmacs")->state == TI_SET)
    tic_default (&e->v[TI_ACSC], tic_vt_acs);
}

/* "ko" lists the capabilities that keys send, with a comma after each. */
static void
tic_keys_of_ko (struct tic *t, struct ti_entry *e)
{
  static const char keys[][2][6] = {
    { "al", "kil1" }, { "bt", "kcbt" }, { "cd", "ked" }, { "ce", "kel" }, { "cl", "kclr" }, { "ct", "tbc" },
    { "dc", "kdch1" }, { "dl", "kdl1" }, { "do", "kcud1" }, { "ei", "krmir" }, { "ho", "khome" }, { "ic", "kich1" },
    { "im", "kIC" }, { "le", "kcub1" }, { "nd", "kcuf1" }, { "nl", "kent" }, { "st", "khts" }, { "ta", "" },
    { "up", "kcuu1" },
  };
  struct ti_value *ko = tic_v (t, e, "OTko"), *ic = tic_v (t, e, "kich1"), *im = tic_v (t, e, "kIC");
  const char *end;

  if (ko->state != TI_SET)
    return;
  for (const char *s = ko->str; (end = strchr (s, ',')); s = end + 1)
    {
      size_t i = 0, all = sizeof keys / sizeof *keys;
      while (i < all && (end - s != 2 || memcmp (keys[i][0], s, 2)))
        i++;
      if (i == all)
        bashos_tic_warn (t, "unknown capability `%.*s' in ko string", (int) (end - s), s);
      if (i == all || !*keys[i][1])
        continue;
      struct ti_value *from = &e->v[bashos_tic_find (t, keys[i][0], 1)], *key = tic_v (t, e, keys[i][1]);
      if (from->state == TI_ABSENT)
        bashos_tic_warn (t, "no value for ko capability %s", keys[i][0]);
      else if (key->state != TI_ABSENT)
        {
          if (from->state == TI_SET && key->state == TI_SET && strcmp (from->str, key->str))
            bashos_tic_warn (t, "%s (%s) already has an explicit value %s, ignoring ko", keys[i][1], keys[i][0], key->str);
        }
      else if (from->state == TI_CANCELLED)
        tic_set (key, TI_CANCELLED, 0, NULL);
      else
        {
          /* without the delays */
          struct tic_text b = { 0 };
          tic_add (&b, 0);
          b.n = 0;
          for (const char *p = from->str; *p; p++)
            {
              if (p[0] == '$' && p[1] == '<')
                {
                  p += strcspn (p, ">");
                  if (!*p)
                    break;
                }
              else
                tic_add (&b, (unsigned char) *p);
            }
          tic_set (key, TI_SET, 0, b.s);
        }
    }
  /* There is a key for "ic" but none for "im", which has therefore another; alone it gets the first. */
  const char *i = strchr (ko->str, 'i');
  if (i && i[1] == 'm' && ic->state == TI_ABSENT && im->state == TI_SET)
    {
      *ic = *im;
      *im = (struct ti_value) { TI_ABSENT, 0, NULL };
    }
}

/* What every terminal did that termcap was made for, unless its entry says otherwise. HAS_BASE: another entry that it
   names has said it. */
static void
tic_complete_termcap (struct tic *t, struct ti_entry *e, int has_base)
{
  struct ti_value *cr = tic_v (t, e, "cr"), *cud1 = tic_v (t, e, "cud1"), *ind = tic_v (t, e, "ind"),
                  *nel = tic_v (t, e, "nel"), *ht = tic_v (t, e, "ht"), *it = tic_v (t, e, "it"), *nl = tic_v (t, e, "OTnl"),
                  *feed = tic_v (t, e, "OTdN"), *back = tic_v (t, e, "OTdB"), *is3 = tic_v (t, e, "is3"),
                  *i2 = tic_v (t, e, "OTi2"), *rs2 = tic_v (t, e, "rs2"), *rs = tic_v (t, e, "OTrs"), *v;
  int newline = tic_v (t, e, "OTNL")->state == TI_SET, tabs = tic_v (t, e, "OTpt")->state == TI_SET;

  if (!has_base)
    {
      if (i2->state == TI_SET)
        tic_default (is3, i2->str);
      if (rs->state == TI_SET)
        tic_default (rs2, rs->str);
      tic_default_delay (cr, "\r", tic_v (t, e, "OTdC"));
      if ((back->state == TI_SET && back->num > 0) || tic_v (t, e, "OTbs")->state == TI_SET)
        tic_default_delay (tic_v (t, e, "cub1"), "\b", back);
      else if ((v = tic_v (t, e, "OTbc"))->state == TI_SET)
        tic_default (tic_v (t, e, "cub1"), v->str);
      if (nl->state == TI_SET)
        tic_default (cud1, nl->str);
      else if (!newline)
        tic_default_delay (cud1, "\n", feed);
      if (ind->state == TI_ABSENT && tic_v (t, e, "OTns")->state != TI_SET)
        {
          if (nl->state == TI_SET)
            tic_set (cud1, TI_SET, 0, savestring (nl->str));
          else if (!newline)
            tic_default_delay (ind, "\n", feed);
        }
      v = ind->state == TI_SET ? ind : cud1;
      if (newline)
        tic_default_delay (nel, "\n", feed);
      else if (nel->state == TI_ABSENT && cr->state == TI_SET && v->state == TI_SET && strlen (cr->str) + strlen (v->str) < 266)
        {
          struct tic_text b = { 0 };
          tic_adds (&b, cr->str);
          tic_adds (&b, v->str);
          tic_set (nel, TI_SET, 0, b.s);
        }
      /* One that does not work can still be a part of the newline. */
      if (tic_v (t, e, "OTxr")->state == TI_SET || tic_v (t, e, "OTnc")->state == TI_SET)
        tic_set (cr, TI_ABSENT, 0, NULL);
      tic_default_delay (ht, "\t", tic_v (t, e, "OTdT"));
      if (tabs && it->state == TI_ABSENT)
        tic_set (it, TI_SET, 8, NULL);
      tic_default (tic_v (t, e, "bel"), "\a");
    }
  if (tabs)
    {
      if (it->state == TI_CANCELLED || (it->state == TI_SET && it->num != 8))
        bashos_tic_warn (t, "hardware tabs with a width other than 8: %d", it->state == TI_CANCELLED ? -2 : it->num);
      else if (ht->state == TI_SET && bashos_tic_differ (ht->str, "\t"))
        {
          char *shown = bashos_tic_visible (ht->str);
          bashos_tic_warn (t, "hardware tabs with a non-^I tab string %s", shown);
          free (shown);
        }
      else
        {
          tic_default (ht, "\t");
          tic_set (it, TI_SET, 8, NULL);
        }
    }
  tic_keys_of_ko (t, e);
  if (!has_base && tic_v (t, e, "hc")->state == TI_ABSENT)
    {
      tic_default (tic_v (t, e, "kbs"), "\b");
      tic_default (tic_v (t, e, "kcub1"), "\b");
      tic_default (tic_v (t, e, "kcud1"), "\n");
    }

  /* XENIX named the characters of lines one by one. */
  static const char lines[][2] = { "4j", "1k", "2l", "3m", "Cn", "Hq", "Rt", "Lu", "Uv", "Dw", "Vx" };
  struct tic_text acs = { 0 };
  int some = 0;
  for (size_t i = 0; i < sizeof lines / sizeof *lines; i++)
    some |= tic_v (t, e, (char[]) { 'O', 'T', 'G', lines[i][0], 0 })->state == TI_SET;
  if (!some)
    {
      bashos_tic_usual_acs (t, e);
      return;
    }
  v = &e->v[TI_ACSC];
  if (v->state == TI_SET)
    tic_adds (&acs, v->str);
  for (size_t i = 0; i < sizeof lines / sizeof *lines; i++)
    {
      const struct ti_value *line = tic_v (t, e, (char[]) { 'O', 'T', 'G', lines[i][0], 0 });
      if (line->state == TI_SET && strlen (line->str) == 1)
        {
          tic_add (&acs, lines[i][1]);
          tic_add (&acs, (unsigned char) line->str[0]);
        }
    }
  if (acs.n)
    {
      tic_set (v, TI_SET, 0, acs.s);
      bashos_tic_warn (t, "acsc string synthesized from XENIX capabilities");
    }
}

/* AIX has the characters of lines in box1, in an order of its own. */
static void
tic_complete_terminfo (struct tic *t, struct ti_entry *e)
{
  struct ti_value *box = tic_v (t, e, "box1"), *v = &e->v[TI_ACSC];
  struct tic_text acs = { 0 };

  if (box->state != TI_SET)
    return;
  if (v->state == TI_SET)
    tic_adds (&acs, v->str);
  for (size_t i = 0; i < 11 && box->str[i]; i++)
    {
      tic_add (&acs, "lqkxjmwuvtn"[i]);
      tic_add (&acs, (unsigned char) box->str[i]);
    }
  if (acs.n)
    {
      tic_set (v, TI_SET, 0, acs.s);
      bashos_tic_warn (t, "acsc string synthesized from AIX capabilities");
      tic_set (box, TI_ABSENT, 0, NULL);
    }
}

/* ---- entries ---- */

static int
tic_good_name (const char *name)
{
  for (const char *p = name; *p; p++)
    if (*p <= ' ' || *p > '~' || strchr ("/\\|=,:", *p) || (p > name && (*p == '#' || *p == '@')))
      return 0;
  return 1;
}

static void
tic_take_use (struct tic *t, struct ti_entry *e, int termcap, int *told)
{
  const char *name = t->value;
  if (!name || !*name)
    bashos_tic_warn (t, "missing name for use-clause");
  else if (!tic_good_name (name))
    bashos_tic_warn (t, "invalid name for use-clause \"%s\"", name);
  else if (e->nuse >= TIC_MAX_USES)
    bashos_tic_warn (t, "too many use-clauses, ignored \"%s\"", name);
  else
    {
      if (e->nuse >= TIC_MANY_USES)
        bashos_tic_warn (t, "possibly too many use-clauses (%zu vs %d), \"%s\"", e->nuse, TIC_MANY_USES, name);
      e->use = xrealloc (e->use, (e->nuse + 1) * sizeof *e->use);
      e->use[e->nuse++] = (struct ti_use) { savestring (name), t->line, t->col };
      if (e->nuse > 1 && termcap && !(*told)++)
        bashos_tic_warn (t, "Legacy termcap allows only a trailing tc= clause");
    }
}

/* Put the capability that was read, of TYPE, into E. */
static void
tic_take (struct tic *t, struct ti_entry *e, int type, int *told)
{
  static const char *const kinds[] = { "boolean", "numeric", "string" }, *const types[] = { "boolean", "number", "string" };
  const char *name = t->token;
  int termcap = t->form == TIC_CAP, at = bashos_tic_find (t, name, termcap);

  if (at < 0)
    {
      if (termcap && e->nuse && !(*told)++)
        bashos_tic_warn (t, "Legacy termcap allows only a trailing tc= clause");
      for (size_t i = 0; i < sizeof tic_aliases / sizeof *tic_aliases; i++)
        if (tic_aliases[i].form == t->form && !strcmp (tic_aliases[i].old, name))
          {
            const char *kind = termcap ? "termcap" : "terminfo";
            if (!tic_aliases[i].now)
              {
                bashos_tic_warn (t, "%s (%s %s extension) ignored", name, tic_aliases[i].from, kind);
                return;
              }
            at = bashos_tic_find (t, tic_aliases[i].now, termcap);
            bashos_tic_warn (t, "%s (%s %s extension) aliased to %s", name, tic_aliases[i].from, kind, tic_aliases[i].now);
            break;
          }
      if (at < 0 && !termcap)
        at = tic_find_long (name);
    }
  if (at < 0 && t->extended)
    {
      const struct tic_user *user = bashos_tic_user (name);
      if (user && type != TIC_CANCEL && !(type <= TIC_STRING && user->types & 1 << type))
        {
          bashos_tic_warn (t, "expected %s-type for %s, have %s", types[user->types & 1 ? 0 : user->types & 2 ? 1 : 2], name,
                    type <= TIC_STRING ? types[type] : "unknown");
          return;
        }
      if (type != TIC_UNDEF)
        {
          int kind = type;
          if (type == TIC_CANCEL)
            {
              const struct ti_ext *known = bashos_ti_ext (e, name, -1, 0);
              kind = known ? known->type : TI_STR;
            }
          if (t->verbose)
            bashos_tic_warn (t, "extended capability '%s'", name);
          char *text = type != TIC_STRING ? NULL : termcap ? tic_from_termcap (t, name, t->value, 0) : savestring (t->value);
          tic_set (&bashos_ti_ext (e, name, kind, 1)->v, type == TIC_CANCEL ? TI_CANCELLED : TI_SET,
                   type == TIC_NUMBER ? t->number : 0, text);
          return;
        }
    }
  if (at < 0)
    {
      bashos_tic_warn (t, "unknown capability '%s'", name);
      return;
    }
  /* The code "ma" is a number as well as a string, and "MT" a flag. */
  if ((type == TIC_CANCEL || type == TIC_NUMBER) && !strcmp (name, "ma"))
    at = bashos_tic_find (t, "ma", 0);
  if (termcap && !strcmp (name, "MT") && type != TIC_STRING)
    at = bashos_tic_find (t, "OTMT", 0);
  if (type != TIC_CANCEL && ti_type (at) != type)
    {
      if (type != TIC_FLAG || ti_type (at) != TI_STR)
        {
          bashos_tic_warn (t, "wrong type used for %s capability '%s'", kinds[ti_type (at)], name);
          return;
        }
      type = TIC_STRING;                /* one without a value is empty */
    }
  if (type == TIC_CANCEL)
    tic_set (&e->v[at], TI_CANCELLED, 0, NULL);
  else if (type == TIC_STRING)
    {
      const char *text = t->value ? t->value : "";
      tic_set (&e->v[at], TI_SET, 0, termcap ? tic_from_termcap (t, name, text, bashos_ti_params (at)) : savestring (text));
    }
  else
    tic_set (&e->v[at], TI_SET, type == TIC_NUMBER ? t->number : 0, NULL);
}

static int
tic_by_ext_name (const void *a, const void *b)
{
  const struct ti_ext *x = a, *y = b;
  int c = strcmp (x->name, y->name);
  return c ? c : x->type - y->type;
}

/* Read an entry. Returns 0 at the end. */
static int
tic_parse (struct tic *t, struct tic_entry *x)
{
  struct ti_entry *e = &x->e;
  char name[TIC_NAME + 1];
  int type = tic_token (t), told = 0;

  if (type == TIC_END)
    return 0;
  if (type != TIC_NAMES)
    {
      tic_abort (t, "Entry does not start with terminal names in column one");
      return 0;
    }
  const char *names = t->token;
  /* The two letters of old systems are no name by themselves. */
  if (t->form == TIC_CAP && !t->extended && isgraph ((unsigned char) names[0]) && names[0] != '|'
      && isgraph ((unsigned char) names[1]) && names[1] != '|' && names[2] == '|')
    names += 3;
  e->names = savestring (names);
  e->line = t->start;
  e->termcap = t->form == TIC_CAP;
  x->comment = t->comment;
  x->comment_end = t->comment_end;
  tic_first_name (e->names, name);
  if (!tic_good_name (name))
    {
      bashos_tic_warn (t, "invalid entry name \"%s\"", name);
      strcpy (name, "invalid");
    }
  tic_say_name (t, name);
  for (const char *p = e->names, *end; (end = strchr (p, '|')); p = end + 1)
    if (end - p > 32)
      bashos_tic_warn (t, "%s `%.*s' may be too long", p == e->names ? "primary name" : "alias", (int) (end - p), p);
  while ((type = tic_token (t)) != TIC_END && type != TIC_NAMES)
    if (!strcmp (t->token, "use") || !strcmp (t->token, "tc"))
      tic_take_use (t, e, *t->token == 't', &told);
    else
      tic_take (t, e, type, &told);
  tic_push_token (t, type);
  bashos_tic_say_entry (t, e);
  if (e->next > 1)
    qsort (e->ext, e->next, sizeof *e->ext, tic_by_ext_name);
  if (t->literal)
    return 1;
  if (t->form == TIC_CAP)
    {
      /* A fragment, with a plus in its name, is left as it is, and so is what "tc" brings. */
      int has_base = strchr (e->names, '+') != NULL;
      for (size_t i = 0; i < e->nuse; i++)
        has_base |= !strchr (e->use[i].name, '+');
      tic_complete_termcap (t, e, has_base);
    }
  else
    tic_complete_terminfo (t, e);
  return 1;
}

static void
tic_free_entry (struct tic_entry *x)
{
  bashos_ti_free (&x->e);
  free (x->link);
  free (x);
}

/* Read all entries. Returns -1 when the source cannot be understood. */
int
bashos_tic_read (struct tic *t)
{
  t->pushed = TIC_NONE;
  t->token = xmalloc (TIC_MAX_TOKEN);
  *t->token = '\0';
  if (!t->indexed)
    tic_index (t);
  while (!t->fatal && !interrupt_state)
    {
      struct tic_entry *x = xmalloc (sizeof *x);
      memset (x, 0, sizeof *x);
      int some = tic_parse (t, x);
      if (some && !t->fatal && !isalnum ((unsigned char) x->e.names[0]))
        tic_abort (t, "terminal names must start with letter or digit");
      if (!some || t->fatal)
        {
          tic_free_entry (x);
          break;
        }
      if (t->count == t->all_room)
        t->all = xrealloc (t->all, (t->all_room = t->all_room * 2 + 64) * sizeof *t->all);
      t->all[t->count++] = x;
    }
  return t->fatal || interrupt_state ? -1 : 0;
}

void
bashos_tic_free (struct tic *t)
{
  for (size_t i = 0; i < t->count; i++)
    tic_free_entry (t->all[i]);
  for (size_t i = 0; i < t->disks; i++)
    bashos_ti_free (&t->disk[i].e);
  free (t->all);
  free (t->disk);
  free (t->d);
  free (t->text);
  free (t->token);
}

/* ---- use= ---- */

/* All names of all entries, their descriptions too. */
void
bashos_tic_name_entries (const struct tic *t, struct tic_names *names)
{
  memset (names, 0, sizeof *names);
  names->heads = t->count * 4 + 64;
  names->head = xmalloc (names->heads * sizeof *names->head);
  memset (names->head, 0, names->heads * sizeof *names->head);
  for (size_t i = 0; i < t->count; i++)
    for (const char *p = t->all[i]->e.names;; p++)
      {
        size_t length = strcspn (p, "|");
        size_t *head = &names->head[tic_hash_n (p, length) % names->heads];
        if (names->n == names->room)
          names->all = xrealloc (names->all, (names->room = names->room * 2 + 256) * sizeof *names->all);
        names->all[names->n].name = p;
        names->all[names->n].length = length;
        names->all[names->n].entry = i;
        names->all[names->n].next = *head;
        *head = ++names->n;
        p += length;
        if (!*p)
          break;
      }
}

/* The last entry with NAME, other than the one at EXCEPT; -1 for none. */
static long
tic_named (const struct tic_names *names, const char *name, size_t except)
{
  size_t length = strlen (name);
  for (size_t i = names->head[tic_hash (name) % names->heads]; i; i = names->all[i - 1].next)
    if (names->all[i - 1].length == length && names->all[i - 1].entry != except && !memcmp (names->all[i - 1].name, name, length))
      return (long) names->all[i - 1].entry;
  return -1;
}

/* Take from FROM what TO says nothing about. What TO cancels stays away. */
static void
tic_merge (struct ti_entry *to, const struct ti_entry *from)
{
  for (int i = 0; i < TI_ALL; i++)
    if (to->v[i].state == TI_ABSENT && from->v[i].state != TI_ABSENT)
      {
        to->v[i] = from->v[i];
        if (from->v[i].str)
          to->v[i].str = savestring (from->v[i].str);
      }
  for (size_t i = 0; i < from->next; i++)
    {
      const struct ti_ext *x = &from->ext[i];
      struct ti_ext *mine = NULL;
      if (x->v.state == TI_ABSENT)
        {
          /* A name without a value is handed on as well. */
          if (!bashos_ti_ext (to, x->name, -1, 0))
            bashos_ti_ext (to, x->name, x->type, 1);
          continue;
        }
      for (size_t k = 0; k < to->next && !mine; k++)
        if (!strcmp (to->ext[k].name, x->name) && (to->ext[k].type == x->type || to->ext[k].v.state == TI_CANCELLED))
          mine = &to->ext[k];
      /* Only now is it known what was cancelled. A flag of this kind comes back all the same. */
      if (mine && mine->v.state == TI_CANCELLED)
        mine->type = x->type;
      if (mine && mine->v.state != TI_ABSENT && (mine->v.state != TI_CANCELLED || x->type != TI_BOOL))
        continue;
      mine = bashos_ti_ext (to, x->name, x->type, 1);
      tic_set (&mine->v, x->v.state, x->v.num, x->v.str ? savestring (x->v.str) : NULL);
    }
}

static void
tic_merge_uses (struct tic_entry *x)
{
  signed char own[TI_ALL];
  size_t own_ext = x->e.next;

  for (int i = 0; i < TI_ALL; i++)
    own[i] = x->e.v[i].state;
  for (size_t u = 0; u < x->e.nuse; u++)
    {
      if (x->link[u])
        tic_merge (&x->e, &x->link[u]->e);
      free (x->e.use[u].name);
    }
  x->e.nuse = 0;
  /* What only others cancelled is not there; names of its own kind stay, without a value. */
  for (int i = 0; i < TI_ALL; i++)
    if (x->e.v[i].state == TI_CANCELLED && own[i] == TI_ABSENT)
      x->e.v[i].state = TI_ABSENT;
  for (size_t i = own_ext; i < x->e.next; i++)
    if (x->e.ext[i].v.state == TI_CANCELLED)
      x->e.ext[i].v.state = TI_ABSENT;
  if (x->e.next > 1)
    qsort (x->e.ext, x->e.next, sizeof *x->e.ext, tic_by_ext_name);
}

/* Find what each "use=" names, in the source or among the compiled entries, and put it in. Returns -1 when that
   cannot be done for all. */
int
bashos_tic_resolve (struct tic *t, int merge)
{
  struct tic_names names;
  int missing = 0;
  size_t uses = 0, left = 0;

  bashos_tic_name_entries (t, &names);
  for (size_t i = 0; i < t->count; i++)
    uses += t->all[i]->e.nuse;
  t->disk = xmalloc ((uses + 1) * sizeof *t->disk);
  t->col = -1;
  for (size_t i = 0; i < t->count && !interrupt_state; i++)
    {
      struct tic_entry *x = t->all[i];
      if (!x->e.nuse)
        continue;
      left++;
      bashos_tic_say_entry (t, &x->e);
      x->link = xmalloc (x->e.nuse * sizeof *x->link);
      for (size_t u = 0; u < x->e.nuse; u++)
        {
          const char *name = x->e.use[u].name;
          long at = tic_named (&names, name, i);
          x->link[u] = at < 0 ? NULL : t->all[at];
          for (size_t k = 0; k < t->disks && !x->link[u]; k++)
            if (!strcmp (t->disk[k].e.asked, name))
              x->link[u] = &t->disk[k];
          if (!x->link[u])
            {
              struct tic_entry *y = &t->disk[t->disks];
              memset (y, 0, sizeof *y);
              if (bashos_ti_find (NULL, name, t->extended, &y->e) == 0)
                {
                  y->e.asked = name;
                  t->disks++;
                  x->link[u] = y;
                }
            }
          for (size_t k = 0; k < u && x->link[u]; k++)
            if (x->link[k] && !strcmp (x->link[k]->e.names, x->link[u]->e.names))
              {
                bashos_tic_warn (t, "duplicate use=%s", name);
                break;
              }
          if (!x->link[u])
            {
              missing = 1;
              t->line = x->e.use[u].line;
              bashos_tic_warn (t, "resolution of use=%s failed", name);
            }
        }
    }
  free (names.all);
  free (names.head);
  if (missing || interrupt_state)
    return -1;
  for (size_t i = 0; i < t->disks; i++)
    t->disk[i].e.asked = NULL;
  if (!merge)
    return 0;
  while (left && !interrupt_state)
    {
      size_t before = left;
      for (size_t i = 0; i < t->count; i++)
        {
          struct tic_entry *x = t->all[i];
          size_t u = 0;
          while (u < x->e.nuse && !x->link[u]->e.nuse)
            u++;
          if (!x->e.nuse || u < x->e.nuse)
            continue;
          tic_merge_uses (x);
          left--;
        }
      if (left != before)
        continue;
      for (size_t i = 0; i < t->count; i++)
        for (size_t u = 0; u < t->all[i]->e.nuse; u++)
          bashos_tic_warn (t, "problem with use=%s", t->all[i]->e.use[u].name);
      bashos_tic_warn (t, "merge failed, infinite loop");
      return -1;
    }
  return interrupt_state ? -1 : 0;
}

/* ---- files ---- */

int
bashos_tic_cannot (const char *me, const char *what, const char *path)
{
  int e = errno;
  fflush (stdout);
  fprintf (stderr, "%s: %s '%s': %s\n", me, what, path, strerror (e));
  return -1;
}

/* Read all of FILE into D and N. */
int
bashos_tic_load (const char *me, const char *file, char **d, size_t *n)
{
  struct stat st;
  size_t room = 0;
  int own = strcmp (file, "-") != 0, fd = 0;

  if (own && stat (file, &st) == 0 && !S_ISREG (st.st_mode) && !S_ISCHR (st.st_mode) && !S_ISFIFO (st.st_mode))
    {
      fprintf (stderr, "%s: cannot open '%s'; it is not a file\n", me, file);
      return -1;
    }
  if (own && (fd = open (file, O_RDONLY | O_CLOEXEC)) < 0)
    return bashos_tic_cannot (me, "cannot open", file);
  int rc = 0, whole = own && S_ISREG (st.st_mode);
  while (rc == 0)
    {
      if (*n == room)
        *d = xrealloc (*d, room = room * 2 + 65536);
      ssize_t r = read (fd, *d + *n, room - *n);
      if (r == 0)
        break;
      if (r < 0 && errno == EINTR && !interrupt_state)
        continue;
      if (r > 0 && *n + (size_t) r > TIC_MAX_SOURCE)
        {
          errno = EFBIG;
          r = -1;
        }
      if (r < 0)
        rc = bashos_tic_cannot (me, "cannot read", file);
      /* Do not wait for the end of what may have none. */
      else if (!whole && memchr (*d + *n, 0, (size_t) r))
        {
          fprintf (stderr, "%s: %s is not a text-file\n", me, own ? file : "<stdin>");
          rc = -1;
        }
      else
        *n += (size_t) r;
    }
  if (own)
    close (fd);
  return rc;
}

#endif
#endif
