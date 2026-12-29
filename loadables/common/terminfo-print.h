/* SPDX-License-Identifier: MIT */
/* The text of terminal descriptions, as terminfo or as termcap: for infocmp and tic.
   Adapted for bash-os from dump_entry.c, comp_expand.c, captoinfo.c, trim_sgr0.c and capdefaults.c of ncurses 6.5,
   by Zeyd M. Ben-Halim, Eric S. Raymond and Thomas E. Dickey, which have this notice:

   Copyright 2018-2023,2024 Thomas E. Dickey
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
#ifndef BOS_TERMINFO_PRINT_H
#define BOS_TERMINFO_PRINT_H

#include "terminfo-expand.h"

#define TP_SHORT 32                     /* a wrapped line has at least so many columns */
#define TP_CARETS 10                    /* so many control characters may be ^X in terminfo */
#define TP_TERMCAP 1023                 /* longer entries of termcap break old programs */
#define TP_NAME 32                      /* the longest name after "use=" */
#define TP_DEEP 64                      /* tabs before an expression */

/* ---- escapes ---- */

/* These differ from isprint for DEL and what is above it. */
static int
tp_plain (int c)
{
  return c >= ' ' && c < 127;
}

static int
tp_octal (int c)
{
  return c >= '0' && c <= '7';
}

/* TEXT with escapes, in new memory: for INFO as terminfo has them, else for long names. NUMBERS: 'n' shows
   character constants as numbers, 'c' numbers as characters. */
static char *
tp_expand (const char *text, int info, int numbers)
{
  char *to = xmalloc (strlen (text) * 4 + 9), *p = to;
  size_t caret[TP_CARETS];
  int code[TP_CARETS], carets = 0;
  const char *end = text + strlen (text);

  while (end > text && end[-1] == ' ')
    end--;
  for (const char *s = text; *s; s++)
    {
      int c = (unsigned char) *s;
      if (c == '%' && tp_plain ((unsigned char) s[1]))
        {
          *p++ = *s++;
          if (numbers == 'n' && s[0] == '\'' && s[1] != '\\' && tp_plain ((unsigned char) s[1]) && s[2] == '\'')
            {
              p += sprintf (p, "{%d}", s[1]);
              s += 2;
              continue;
            }
          if (numbers == 'c' && s[0] == '{' && isdigit ((unsigned char) s[1]))
            {
              char *after;
              long value = strtol (s + 1, &after, 0);
              if (*after == '}' && value >= ' ' && value < 127)
                {
                  p += sprintf (p, value == '\\' || value == '\'' ? "'\\%c'" : "'%c'", (int) value);
                  s = after;
                  continue;
                }
            }
          if (*s == ',' && !numbers)
            *p++ = '\\';
          *p++ = *s;
        }
      else if (c == 128)
        p += sprintf (p, "\\0");
      else if (c == '\033')
        p += sprintf (p, "\\E");
      else if (info && ((c == '\\' && (s == text || s[-1] != '^')) || c == ',' || c == '^'))
        {
          *p++ = '\\';
          *p++ = (char) c;
        }
      else if (c == ' ' && info && (s == text || s >= end))
        p += sprintf (p, "\\s");
      else if (tp_plain (c) && c != ',' && c != '^' && (info || (c != ':' && c != '!')))
        *p++ = (char) c;
      else if (c == '\r')
        p += sprintf (p, "\\r");
      else if (c == '\n')
        p += sprintf (p, "\\n");
      else if (c < 32 && isdigit ((unsigned char) s[1]))
        p += sprintf (p, "^%c", c + '@');
      else
        {
          if (carets < TP_CARETS && (c < 32 || (info && c == 127)))
            {
              caret[carets] = (size_t) (p - to);
              code[carets++] = c;
            }
          p += sprintf (p, "\\%03o", c);
        }
    }
  *p = '\0';
  /* In a short string they are most likely control characters, in a long one just binary codes. */
  if (carets && (!info || (p - to) - 4 * carets < 4))
    while (--carets >= 0)
      {
        char *at = to + caret[carets];
        *at++ = '^';
        *at++ = (char) (code[carets] ^ '@');
        memmove (at, at + 2, strlen (at + 2) + 1);
      }
  return to;
}

char *
bashos_ti_escape (const char *text, int form)
{
  return tp_expand (text, form != 'L', 0);
}

/* Has S parameters? For LAYOUT: enough to be shown on several lines. */
static int
tp_has_params (const char *s, int layout)
{
  int params = 0;
  size_t length = strlen (s);
  for (const char *p = s; *p; p++)
    if (p[0] == '%' && p[1] == 'p')
      params = 1;
    else if (p[0] == '%' && p[1] == ';')
      return params;
  return params && (!layout || length > 50);
}

int
bashos_ti_has_params (const char *s)
{
  return tp_has_params (s, 0);
}

/* How the string of the capability at I is taken: 1 with delays and parameters, 0 with delays, -1 as it is. */
int
bashos_ti_params (int i)
{
  static const char list[] =
    " birep chr colornm cpi csnm csr cub cud cuf cup cuu cvr cwin dch defc dial dispc dl ech getm hpa ich il"
    " indn initc initp kHLP kHOM kIC kLFT lpi mc5p mrcup mvpa pfkey pfloc pfx pfxl pln qdial rcsd rep rin sclk"
    " scp scs scsd setab setaf setb setcolor setf sgr sgr1 slength slines smgbp smglp smglr smgrp smgtb smgtp"
    " tsl u0 u1 u2 u3 u4 u5 u6 u7 u8 u9 vpa wind wingo ";
  char key[24];
  if (i == TI_ACSC || !strcmp (ti_name (i)->name, "fln") || !strncmp (ti_name (i)->name, "OTG", 3))
    return -1;
  if (strlen (ti_name (i)->name) > 16)
    return 0;
  snprintf (key, sizeof key, " %s ", ti_name (i)->name);
  return strstr (list, key) != NULL;
}

/* ---- to termcap ---- */

static void
tp_char (struct ic_text *t, int c)
{
  char b = (char) c;
  ic_add (t, &b, 1);
}

/* A constant behind %+ or %>. */
static void
tp_constant (struct ic_text *t, int c)
{
  char b[16];
  if (c >= 0 && tp_plain (c))
    {
      if (c == ':' || c == '\\')
        tp_char (t, '\\');
      tp_char (t, c);
      return;
    }
  snprintf (b, sizeof b, c >= 0 && c < 32 ? "^%c" : "\\%03o", c >= 0 && c < 32 ? c + '@' : c & 0xff);
  ic_adds (t, b);
}

/* The constant at S, which ends before AFTER: 'c' or {n}. Returns its length, 0 for none. */
static size_t
tp_read_constant (const char *s, const char *after, int *value)
{
  size_t n = 0;
  if (s[0] == '%' && s[1] == '\'' && s[2] && s[3] == '\'')
    {
      *value = (unsigned char) s[2];
      n = 4;
    }
  else if (s[0] == '%' && s[1] == '{')
    {
      char *end;
      long v = strtol (s + 2, &end, 10);
      if (end == s + 2 || *end != '}' || v < -0xffff || v > 0xffff)
        return 0;
      *value = (int) v;
      n = (size_t) (end + 1 - s);
    }
  return n && !strncmp (s + n, after, strlen (after)) ? n + strlen (after) : 0;
}

/* The colours that xterm has shorter sequences for the first sixteen of, told for all alike. */
static const char *
tp_colors (const char *s, struct ic_text *out)
{
  int a, b, c, used = 0;
  if (sscanf (s, "[%%?%%p1%%{8}%%<%%t%d%%p1%%d%%e%%p1%%{16}%%<%%t%d%%p1%%{8}%%-%%d%%e%d%n", &a, &b, &c, &used) != 3
      || !((a == 4 && b == 10 && c == 48) || (a == 3 && b == 9 && c == 38))
      || (strncmp (s + used, ";5;%p1%d%;m", 11) && strncmp (s + used, ":5:%p1%d%;m", 11)))
    return NULL;
  ic_adds (out, c == 48 ? "[48;5;%dm" : "[38;5;%dm");
  return s + used + 11;
}

/* The escape at S, behind its backslash, for a termcap that reads only what BSD's did. */
static const char *
tp_strict_escape (const char *s, struct ic_text *out)
{
  char b[8];
  if (tp_octal ((unsigned char) *s))
    {
      size_t n = 1;
      int code = *s - '0';
      while (n < 3 && tp_octal ((unsigned char) s[n]))
        code = code * 8 + (s[n++] - '0');
      snprintf (b, sizeof b, "%03o", (unsigned) (code ? code & 0xff : 0200));
      ic_adds (out, b);
      return s + n;
    }
  if (strchr ("E\\nrtbf", *s))
    tp_char (out, *s);
  else if (*s == 'e' || *s == 'l')
    tp_char (out, *s == 'e' ? 'E' : 'n');
  else
    {
      snprintf (b, sizeof b, "%03o", *s == 's' ? ' ' : (unsigned) (unsigned char) *s);
      ic_adds (out, b);
    }
  return s + 1;
}

/* The operator at S, behind its percent sign. NULL when termcap has none like it. */
static const char *
tp_operator (const char *s, struct ic_text *out, int strict, int *seen)
{
  char b[4] = "%";
  if (isdigit ((unsigned char) *s))
    {
      size_t n = strspn (s, "0123456789");
      /* Only %2 and %3, which may be written with a zero before them. */
      if (n > 2 || (n == 2 && *s != '0') || (strict && s[n - 1] > '3') || (s[n] && strchr ("oxX.", s[n])))
        return NULL;
      b[1] = strict && s[n - 1] < '2' ? 'd' : s[n - 1];
      ic_adds (out, b);
      return s + n + (s[n] != '\0');
    }
  switch (*s)
    {
    case '%': tp_char (out, '%'); break;
    case 'd': ic_adds (out, "%d"); break;
    case 'c': ic_adds (out, "%."); break;
    case 'i': ic_adds (out, "%i"); break;
    case 's':
      /* Not of termcap, but useful for keys that are programmed. */
      if (strict)
        return NULL;
      ic_adds (out, "%s");
      break;
    case 'p':
      if (!*++s || *s >= '3')
        return NULL;
      if (*s == '2' && !*seen)
        ic_adds (out, "%r");
      *seen |= *s == '1' || *s == '2';
      break;
    default:
      return NULL;
    }
  return s + 1;
}

/* S, a string of terminfo with its escapes, as termcap has it, in new memory; NULL when it cannot say that.
   PARAMS: see bashos_ti_params. */
char *
bashos_ti_to_termcap (const char *s, int params, int strict)
{
  struct ic_text out = { 0 };
  const char *end = s + strlen (s);
  size_t caret[TP_CARETS];
  int code[TP_CARETS], carets = 0, seen = 0, saw_n = 0, saw_m = 0;

  ic_add (&out, "", 0);
  /* A delay at the end goes to the front. */
  if (end > s + 1 && end[-1] == '>')
    {
      const char *p = end - 1;
      if (p > s && p[-1] == '/')
        p--;
      const char *digits = p;
      while (digits > s && (isdigit ((unsigned char) digits[-1]) || digits[-1] == '.' || digits[-1] == '*'))
        digits--;
      if (digits > s + 1 && digits[-1] == '<' && digits[-2] == '$')
        {
          ic_add (&out, digits, (size_t) (p - digits));
          end = digits - 2;
        }
    }
  while (*s && s < end)
    {
      const char *next;
      size_t a, b;
      int first, more;

      if (*s == '^')
        {
          if (s + 1 >= end)
            ic_adds (&out, "\\136");
          else if (s[1] == '?')
            ic_adds (&out, "\\177");    /* ^? was never known to termcap */
          else
            ic_add (&out, s, 2);
          s += 2;
        }
      else if (*s == ':')
        {
          ic_adds (&out, "\\072");
          s++;
        }
      else if (*s == '\\')
        {
          if (s + 1 >= end)
            {
              ic_adds (&out, "\\134");
              break;
            }
          s++;
          if (*s == '^')
            ic_adds (&out, "\\136");
          else if (*s == ',')
            tp_char (&out, ',');
          else
            {
              tp_char (&out, '\\');
              if (tp_octal ((unsigned char) s[0]) && tp_octal ((unsigned char) s[1]) && tp_octal ((unsigned char) s[2]) && carets < TP_CARETS)
                {
                  int c = (s[0] - '0') * 64 + (s[1] - '0') * 8 + s[2] - '0';
                  caret[carets] = out.n - 1;
                  code[carets] = c;
                  carets += c < 32 && (c || !strict);
                }
              if (strict)
                {
                  s = tp_strict_escape (s, &out);
                  continue;
                }
              tp_char (&out, *s);
            }
          s++;
        }
      else if (s[0] == '$' && s[1] == '<')
        s += 2 + strspn (s + 2, "0123456789.*/>");
      else if (*s == '[' && (next = tp_colors (s, &out)))
        s = next;
      else if (s[0] == '%' && s[1] == '%')
        {
          ic_adds (&out, "%%");
          s += 2;
        }
      else if (*s != '%' || params < 1)
        tp_char (&out, *s++);
      else if (!strncmp (s, "%?", 2) && (a = tp_read_constant (s + 2, "%>%t", &first)) && (b = tp_read_constant (s + 2 + a, "%+%;", &more)))
        {
          ic_adds (&out, "%>");
          tp_constant (&out, first);
          tp_constant (&out, more);
          s += 2 + a + b;
        }
      else if (s[1] == 'p' && isdigit ((unsigned char) s[2]) && !strncmp (s + 3, "%{10}%/%{16}%*%p", 16) && s[19] == s[2]
               && !strncmp (s + 20, "%{10}%m%+", 9))
        {
          ic_adds (&out, "%B");
          s += 29;
        }
      else if ((a = tp_read_constant (s, "%+%c", &first)))
        {
          ic_adds (&out, "%+");
          tp_constant (&out, first);
          s += a;
        }
      else if (!strncmp (s, "%{2}%*%-", 8))
        {
          ic_adds (&out, "%D");
          s += 8;
        }
      else if (!strncmp (s, "%{96}%^", 7))
        {
          if (!saw_n++)
            ic_adds (&out, "%n");
          s += 7;
        }
      else if (!strncmp (s, "%{127}%^", 8))
        {
          if (!saw_m++)
            ic_adds (&out, "%m");
          s += 8;
        }
      else if (!(s = tp_operator (s + 1, &out, strict, &seen)))
        {
          free (out.s);
          return NULL;
        }
    }
  if (carets && (long) out.n - 4 * carets < 4)
    while (--carets >= 0)
      {
        char *at = out.s + caret[carets];
        *at++ = '^';
        *at++ = (char) (code[carets] | '@');
        memmove (at, at + 2, strlen (at + 2) + 1);
      }
  return out.s;
}

/* ---- sgr0 ---- */

/* Behind the delay at S; NULL when there is none. */
static const char *
tp_after_delay (const char *s)
{
  int state = 0;                        /* 1 a number, 2 its point, 3 what is behind it */
  if (s[0] != '$' || s[1] != '<')
    return NULL;
  for (s += 2; *s; s++)
    if (*s == '>')
      return state ? s + 1 : NULL;
    else if (*s == '*' || *s == '/')
      {
        if (!state)
          return NULL;
      }
    else if (*s == '.')
      {
        if (state > 1)
          return NULL;
        state = 2;
      }
    else if (!isdigit ((unsigned char) *s) || state == 3)
      return NULL;
    else
      state = state == 2 ? 3 : 1;
  return NULL;
}

/* What sgr says with the ninth parameter, the character set, as SET, without delays. */
static char *
tp_ninth (const char *sgr, int set)
{
  struct ti_param given[TI_PARAMS] = { 0 };
  struct ti_needs needs;
  int faults;
  char *text, *to;

  if (ti_scan (sgr, &needs) < 0 || (!needs.named && !needs.taken))
    return NULL;
  given[8].number = set;
  if (!(text = ti_expand_told (sgr, given, &faults)))
    return NULL;
  to = text;
  for (const char *s = text, *after; *s; )
    if (*s == '\\')
      {
        *to++ = *s++;
        if (*s)
          *to++ = *s++;
      }
    else if ((after = tp_after_delay (s)))
      s = after;
    else
      *to++ = *s++;
  *to = '\0';
  return text;
}

/* CODE, when it stands at the start of S, goes to its end. */
static void
tp_to_end (char *s, const char *code)
{
  size_t n = code ? strlen (code) : 0, all = strlen (s);
  if (n && all > n && !strncmp (s, code, n))
    {
      memmove (s, s + n, all - n);
      memcpy (s + all - n, code, n);
    }
}

static size_t
tp_csi (const char *s)
{
  return (unsigned char) s[0] == 0233 ? 1 : s[0] == '\033' && s[1] == '[' ? 2 : 0;
}

/* Behind a zero that says nothing. */
static const char *
tp_skip_zero (const char *s)
{
  return s[0] != '0' ? s : s[1] == ';' ? s + 2 : isalpha ((unsigned char) s[1]) ? s + 1 : s;
}

/* Does one of these begin like all of the other? */
static int
tp_similar (const char *a, const char *b)
{
  size_t n = tp_csi (a);
  if (n && n == tp_csi (b))
    {
      a += n;
      b += n;
      if (*a != *b)
        {
          a = tp_skip_zero (a);
          b = tp_skip_zero (b);
        }
    }
  size_t x = strlen (a), y = strlen (b);
  return x && y && !strncmp (a, b, x < y ? x : y);
}

/* How much of S is PART, whose delays may differ; 0 when it does not begin with that. A delay at the end stays. */
static size_t
tp_part (const char *part, const char *s)
{
  size_t used = 0, delay = 0;
  while (*part)
    {
      if (*part != *s)
        return 0;
      used += delay;
      delay = 0;
      if (part[0] == '$' && part[1] == '<' && s[1] == '<')
        {
          size_t a = 2 + strspn (part + 2, "0123456789/"), b = 2 + strspn (s + 2, "0123456789/");
          part += a + (part[a] == '>');
          b += s[b] == '>';
          delay = b;
          s += b;
          continue;
        }
      used++;
      part++;
      s++;
    }
  return used;
}

static void
tp_cut (char *at, size_t n)
{
  memmove (at, at + n, strlen (at + n) + 1);
}

/* The sgr0 of E, in new memory, for termcap's "me", which leaves the character set alone: programs that know only
   termcap cannot expect more. SGR: the one that says what is a part of it. NULL without sgr0. */
static char *
tp_trim_sgr0 (const struct ti_entry *e, const char *sgr)
{
  const char *sgr0 = e->v[TI_SGR0].state == TI_SET ? e->v[TI_SGR0].str : NULL;
  const char *smacs = e->v[TI_SMACS].state == TI_SET ? e->v[TI_SMACS].str : NULL;
  const char *rmacs = e->v[TI_RMACS].state == TI_SET ? e->v[TI_RMACS].str : NULL;
  char *on = sgr0 && sgr ? tp_ninth (sgr, 1) : NULL, *off = on ? tp_ninth (sgr, 0) : NULL, *end, *at;
  int found = 0;

  if (!sgr0)
    return NULL;
  end = savestring (sgr0);
  if (!on || !off)
    goto unchanged;
  tp_to_end (on, smacs);
  tp_to_end (off, rmacs);
  tp_to_end (end, rmacs);
  if (!tp_similar (off, end) || tp_similar (off, on))
    goto unchanged;
  if (rmacs && strlen (off) > strlen (rmacs))
    for (size_t i = 0; i <= strlen (off) - strlen (rmacs) && !found; i++)
      {
        size_t n = tp_part (rmacs, off + i);
        if (n)
          tp_cut (off + i, n);
        found = n != 0;
      }
  /* 10 would choose the usual font. */
  if (!found && tp_csi (off) && off[strlen (off) - 1] == 'm')
    {
      at = off + (tp_skip_zero (off + tp_csi (off)) - off);
      const char *after = at[0] == '1' ? tp_skip_zero (at + 1) : at;
      if (at[0] == '1' && after != at + 1)
        {
          size_t n = (size_t) (after - at);
          at -= at[-1] == ';';
          n += *at == ';';
          tp_cut (at, n);
          found = 1;
        }
    }
  if (!found && *off && (at = strstr (end, off)) && strcmp (end, off))
    {
      tp_cut (at, strlen (off));
      free (off);
      off = savestring (end);
    }
  free (on);
  free (end);
  return off;

unchanged:
  free (on);
  free (off);
  strcpy (end, sgr0);
  return end;
}

char *
bashos_ti_trim_sgr0 (const struct ti_entry *e)
{
  return tp_trim_sgr0 (e, e->v[TI_SGR].state == TI_SET ? e->v[TI_SGR].str : NULL);
}

/* ---- order ---- */

struct ic_key { const char *key, *name; const struct ti_value *v; int type, number, state; };

static int
ic_by_key (const void *a, const void *b)
{
  return strcmp (((const struct ic_key *) a)->key, ((const struct ic_key *) b)->key);
}

static const char *
ic_shown_name (const struct ti_name *n, char form)
{
  return form == 'L' ? n->longname : form == 'C' ? n->code : n->name;
}

/* The letter of a system whose capabilities are the only ones wanted: a, b, h, s, or 0 for all. */
char
bashos_ti_system (const char *subset)
{
  static const char *const names[] = { "SVr1", "SVR1", "Ultrix", "HP", "AIX", "BSD" };
  for (size_t i = 0; subset && i < 6; i++)
    if (!strcmp (subset, names[i]))
      return "ssshab"[i];
  return 0;
}

/* What -v tells of the way entries are printed. */
void
bashos_ti_say_style (const struct ti_style *s, const char *me)
{
  static const char systems[] = "shab";
  char system = bashos_ti_system (s->subset);
  fprintf (stderr, "%s: sorting by %s order\n", me,
           s->sort == 'd' ? "term structure" : s->sort == 'c' ? "termcap name" : s->sort == 'l' ? "C variable" : "terminfo name");
  fprintf (stderr, "%s: width = %d, tversion = %d, outform = %d\n", me, s->width,
           system ? (int) (strchr (systems, system) - systems) + 1 : 0,
           s->plain ? 4 : s->form == 'C' ? 2 : s->form == 'L');
}

/* Does SYSTEM know the capability at I? */
static int
tp_known (int i, char system)
{
  return !system || (strchr (ti_name (i)->subsets, system) && (system != 'h' || (strcmp (ti_name (i)->name, "meml") && strcmp (ti_name (i)->name, "memu"))));
}

/* The state in which a value is printed: AT is its place in TOLD. A string that was dropped must not come back by
   "use=" either. */
static int
ic_state (const struct ti_style *s, const struct ti_value *v, size_t at, int type)
{
  if (!s->told)
    return v->state;
  if (type == TI_STR && v->state == TI_ABSENT)
    return s->told[at] & TI_ELSEWHERE ? TI_CANCELLED : TI_ABSENT;
  return s->told[at] & ~TI_ELSEWHERE;
}

/* The capabilities of one type in their order. ALL: also those without a value. */
static struct ic_key *
ic_keys (const struct ti_entry *e, const struct ti_style *s, int type, int all, size_t *count)
{
  static const int base[4] = { 0, TI_BOOLS, TI_STR0, TI_ALL };
  char sort = s->sort ? s->sort : s->form == 'L' ? 'l' : s->form == 'C' ? 'c' : 'i', system = bashos_ti_system (s->subset);
  struct ic_key *key = xmalloc ((size_t) (base[type + 1] - base[type]) * sizeof *key + (e->next + 1) * sizeof *key);
  size_t n = 0;

  for (int i = base[type]; i < base[type + 1]; i++)
    {
      const struct ti_name *name = ti_name (i);
      int state = ic_state (s, &e->v[i], (size_t) i, type);
      if ((state == TI_ABSENT && !all) || !tp_known (i, system))
        continue;
      if (s->form == 'I' && sort != 'l' && !s->extended && !s->plain && !strncmp (name->name, "OT", 2))
        continue;
      key[n].key = sort == 'l' ? name->longname : sort == 'c' ? name->code : name->name;
      key[n].name = ic_shown_name (name, s->form);
      key[n].v = &e->v[i];
      key[n].type = type;
      key[n].state = state;
      key[n++].number = i;
    }
  if (sort != 'd')
    qsort (key, n, sizeof *key, ic_by_key);
  /* The values with names of their own keep the order of the file. */
  if (s->extended && !system)
    for (size_t i = 0; i < e->next; i++)
      if (e->ext[i].type == type && (all || ic_state (s, &e->ext[i].v, TI_ALL + i, type) != TI_ABSENT))
        {
          key[n].key = key[n].name = e->ext[i].name;
          key[n].v = &e->ext[i].v;
          key[n].type = type;
          key[n].state = ic_state (s, &e->ext[i].v, TI_ALL + i, type);
          key[n++].number = -1;
        }
  *count = n;
  return key;
}

/* ---- lines ---- */

enum { TP_FIRST = 1, TP_SECOND = 2, TP_END = 4, TP_RAW = 8 };

struct tp {
  const struct ti_style *s;
  const struct ti_entry *e;
  struct ic_text out, one;
  const char *separator, *trailer, *sgr;
  int column, before, indent, width, one_line, termcap, wrapped;
};

static void
tp_begin (struct tp *t, const struct ti_style *s, const struct ti_entry *e)
{
  memset (t, 0, sizeof *t);
  t->s = s;
  t->e = e;
  t->width = s->width;
  t->one_line = s->one_line;
  t->indent = 8;
  t->termcap = s->form == 'C';
  t->wrapped = t->width <= 0;
  t->separator = t->termcap ? ":" : t->width > 0 && !t->one_line ? ", " : ",";
  t->trailer = t->termcap ? "\\\n\t:" : "\n\t";
  ic_add (&t->out, "", 0);
  ic_add (&t->one, "", 0);
}

static void
tp_end (struct tp *t)
{
  free (t->out.s);
  free (t->one.s);
}

static void
tp_trim (struct tp *t)
{
  while (t->out.n && t->out.s[t->out.n - 1] == ' ')
    t->out.s[--t->out.n] = '\0';
}

static void
tp_break (struct tp *t)
{
  t->before = t->column;
  tp_trim (t);
  ic_adds (&t->out, t->trailer);
  t->column = t->indent;
}

/* The length of the operator whose percent sign is at AT. */
static int
tp_operator_length (const struct tp *t, const char *s, int at)
{
  int c = s[at + 1], n = 1;
  if (at && s[at - 1] == '\\')
    return 0;
  if (t->termcap)
    return c == '>' ? 4 : c == '+' ? 3 : 2;
  if (c == '\'')
    return 4;
  if (c != '{')
    return c && strchr ("pPg", c) ? 3 : 2;
  while (s[at + n] && s[at + n] != '}')
    n++;
  return s[at + n] ? n + 1 : 1;
}

/* Where to break S, SIZE characters or fewer behind FROM: not within an escape or an operator. */
static int
tp_split (const struct tp *t, const char *s, int from, int size)
{
  for (int n = size - 1; n > 0; n--)
    if (s[from + n] == '\\')
      return s[from + n - 1] == '\\' && n > 1 ? n - 1 : n;
    else if (!isalnum ((unsigned char) s[from + n]))
      break;
  for (int n = size - 1; n > 0; n--)
    if (s[from + n] == '%')
      return n + tp_operator_length (t, s, from + n) > size ? n : size;
  return size;
}

/* Add TEXT. NEED: the length of all that must stand on its line. */
static void
tp_add (struct tp *t, const char *text, int need, int mode)
{
  int gaps = (int) strlen (t->separator), want = gaps + need;

  t->wrapped = t->width <= 0;
  if (mode & TP_FIRST && t->column > t->indent && t->column + want > t->width)
    tp_break (t);
  if (!(mode & TP_END) || mode & TP_RAW || !t->s->wrap || t->width < 0 || t->column + want <= t->width)
    {
      ic_adds (&t->out, text);
      if (mode & TP_END)
        ic_adds (&t->out, t->separator);
      t->column += (int) strlen (text);
      return;
    }
  /* A blank could not be told from one that was put before the line. */
  struct ic_text fill = { 0 };
  const char *usual = t->trailer, *equal;
  int step = 0, room = t->width > TP_SHORT ? t->width : TP_SHORT, base, tag;

  ic_add (&fill, "", 0);
  for (const char *s = text; *s; s++)
    ic_add (&fill, *s == ' ' ? "\\s" : s, *s == ' ' ? 2 : 1);
  need = (int) fill.n;
  if (t->termcap)
    t->trailer = "\\\n\t ";
  equal = t->termcap ? NULL : strchr (fill.s, '=');
  base = equal ? (int) (equal + 1 - fill.s) : t->column > 8 ? t->column - 8 : 0;
  base = base > 8 ? 8 : base;
  tag = t->termcap && t->out.n && !(mode & TP_FIRST) ? 3 : 0;
  /* An expression that was laid out already stays so. */
  if (!t->s->indent || !strchr (fill.s, '\n'))
    while (t->column + need + gaps > room)
      {
        int size = room - tag;
        if (step)
          {
            ic_add (&t->out, "        ", (size_t) base);
            size -= base;
          }
        if (size > (int) fill.n - step)
          size = (int) fill.n - step;
        size = tp_split (t, fill.s, step, size);
        ic_add (&t->out, fill.s + step, (size_t) size);
        step += size;
        need -= size;
        if (need <= 0)
          break;
        tp_break (t);
        t->wrapped = 1;
        tag = 0;
      }
  if (need > 0)
    {
      if (step)
        ic_add (&t->out, "        ", (size_t) base);
      ic_adds (&t->out, fill.s + step);
    }
  ic_adds (&t->out, t->separator);
  t->trailer = usual;
  tp_break (t);
  free (fill.s);
}

static void
tp_item (struct tp *t, const char *text)
{
  tp_add (t, text, (int) strlen (text), TP_FIRST | TP_END);
}

static void
tp_warn (const struct tp *t, const char *what)
{
  if (t->s->warn)
    t->s->warn (t->s->warn_to, what);
}

static void
tp_tabs (struct tp *t, int level)
{
  for (int i = 0; i < level && i < TP_DEEP; i++)
    ic_add (&t->one, "\t", 1);
}

/* Is there nothing but tabs before the last percent sign on its line? */
static int
tp_leads (const struct tp *t)
{
  size_t n = t->one.n - 1;
  while (n && t->one.s[n - 1] == '\t')
    n--;
  return n && t->one.s[n - 1] == '\n';
}

/* Lay out the expression at S, with its conditions on lines of their own. */
static const char *
tp_layout (struct tp *t, const char *name, const char *s, int level)
{
  int percent = 0, params = tp_has_params (s, 1);
  char b[TP_NAME + 80];

  while (*s)
    {
      if (*s == '%')
        {
          /* A second one is the percent sign itself. */
          percent = 1;
          ic_add (&t->one, s++, 1);
          continue;
        }
      if (*s == ' ')
        {
          ic_adds (&t->one, "\\s");
          s++;
          continue;
        }
      if ((*s == '\\' || *s == '^') && s[1])
        {
          percent = 0;
          ic_add (&t->one, s, 2);
          s += 2;
          continue;
        }
      if (percent && (*s == '?' || *s == 't' || *s == 'e'))
        {
          percent = 0;
          t->one.s[t->one.n - 1] = '\n';
          tp_tabs (t, *s == 'e' ? level : level + 1);
          ic_adds (&t->one, "%");
          ic_add (&t->one, s++, 1);
          if (s[-1] == 'e')
            {
              /* On the same level, as it goes on with a condition of its own. */
              params = tp_has_params (s, 1);
              if (!params && *s && *s != '%')
                {
                  ic_adds (&t->one, "\n");
                  tp_tabs (t, level + 1);
                }
            }
          else if (s[-1] == '?')
            {
              s = tp_layout (t, name, s, level + 1);
              if (*s && *s != '%')
                {
                  ic_adds (&t->one, "\n");
                  tp_tabs (t, level + 1);
                }
            }
          else if (level == 1 && t->s->checking)
            {
              snprintf (b, sizeof b, "%%%c without %%? in %.32s", *s, name);
              tp_warn (t, b);
            }
          continue;
        }
      if (percent && *s == ';')
        {
          percent = 0;
          if (level > 1)
            {
              t->one.s[t->one.n - 1] = '\n';
              tp_tabs (t, level);
              ic_adds (&t->one, "%;");
              s++;
              if (s[0] == '%' && s[1] && !strchr ("?e;", s[1]))
                {
                  ic_adds (&t->one, "\n");
                  tp_tabs (t, level);
                }
              return s;
            }
          if (t->s->checking)
            {
              snprintf (b, sizeof b, "%%; without %%? in %.32s", name);
              tp_warn (t, b);
            }
        }
      else if (percent && *s == 'p' && params && !tp_leads (t))
        {
          t->one.s[t->one.n - 1] = '\n';
          tp_tabs (t, level + 1);
          ic_adds (&t->one, "%");
        }
      percent = 0;
      ic_add (&t->one, s++, 1);
    }
  return s;
}

/* Large numbers near a power of two are easier to read in hexadecimal. */
static int
tp_near_power (int n)
{
  if (n > 255)
    for (int k = 8; k < 32; k++)
      if ((1L << k) - 16 <= n && (1L << k) + 16 > n)
        return 1;
  return 0;
}

/* ---- entries ---- */

static void
tp_flags_and_numbers (struct tp *t, int type, size_t *most)
{
  size_t n;
  struct ic_key *key = ic_keys (t->e, t->s, type, 0, &n);

  *most = 0;
  for (size_t i = 0; i < n; i++)
    {
      char number[24] = "@";
      if (key[i].state == TI_SET)
        {
          /* What a compiled entry would need. */
          size_t at = key[i].number < 0 ? (type ? TI_NUMS : TI_BOOLS) + 1 : (size_t) key[i].number + 1 - (type ? TI_BOOLS : 0);
          *most = at > *most ? at : *most;
          if (type)
            sprintf (number, !t->termcap && tp_near_power (key[i].v->num) ? "#%#x" : "#%d", key[i].v->num);
          else
            *number = '\0';
        }
      t->one.n = 0;
      ic_adds (&t->one, key[i].name);
      ic_adds (&t->one, number);
      tp_item (t, t->one.s);
    }
  free (key);
}

/* A string that termcap has no way to say, for people to read. */
static void
tp_untranslated (struct tp *t, const char *name, const char *text)
{
  struct ic_text b = { 0 };
  ic_add (&b, "", 0);
  for (; *text; text++)
    {
      if (*text == ':')
        ic_adds (&b, "\\");
      ic_add (&b, text, 1);
      if (*text == '\\' && text[1])
        ic_add (&b, ++text, 1);
    }
  int need = 3 + (int) strlen (name) + (int) b.n;
  tp_add (t, "..", need, TP_FIRST | TP_RAW);
  tp_add (t, name, need - 2, TP_RAW);
  tp_add (t, "=", (int) b.n + 1, TP_SECOND | TP_RAW);
  tp_add (t, b.s, (int) b.n, TP_END | TP_RAW);
  free (b.s);
}

/* The text of E in T->out. NO_DOTS: without what cannot be translated. Returns its length, for terminfo that of the
   compiled entry. */
static size_t
tp_entry (struct tp *t, int no_dots)
{
  const struct ti_entry *e = t->e;
  const struct ti_value *v = e->v;
  size_t bools, numbers, strings = 0, length = 0, n;
  int some, inserts = v[TI_ICH1].state == TI_SET || v[TI_ICH].state == TI_SET;
  char system = bashos_ti_system (t->s->subset);
  struct ic_key *key;

  t->out.n = 0;
  for (const char *p = e->names; *p; p++)
    ic_add (&t->out, *p == ':' && t->termcap ? "=" : p, 1);
  ic_adds (&t->out, t->separator);
  t->column = (int) t->out.n;
  if (!t->one_line)
    tp_break (t);
  n = t->out.n;
  tp_flags_and_numbers (t, TI_BOOL, &bools);
  if (t->column != t->indent && !t->one_line)
    tp_break (t);
  tp_flags_and_numbers (t, TI_NUM, &numbers);
  if (t->column != t->indent && !t->one_line)
    tp_break (t);
  some = t->out.n != n;

  key = ic_keys (e, t->s, TI_STR, 1, &n);
  for (size_t i = 0; i < n; i++)
    {
      const char *name = key[i].name, *value = key[i].v->str;
      int at = key[i].number, state = key[i].state;
      char *trimmed = NULL, *text, *converted;

      if (t->termcap)
        {
          /* What repeats the reset string is left out, and programs cannot read longer names. */
          if (strlen (name) > 2 || ((at == TI_IS3 || at == TI_RS2) && state == TI_SET && v[TI_OTRS].state == TI_SET && !strcmp (value, v[TI_OTRS].str)))
            continue;
          /* Old versions of vi insert with "ic" only when these are there. */
          if (inserts && (at == TI_SMIR || at == TI_RMIR) && key[i].v->state == TI_ABSENT)
            {
              state = TI_SET;
              value = "";
            }
          if (at == TI_SGR0 && state == TI_SET)
            value = trimmed = tp_trim_sgr0 (e, t->sgr);
        }
      if (state == TI_ABSENT)
        continue;
      if (state == TI_CANCELLED)
        {
          t->one.n = 0;
          ic_adds (&t->one, name);
          ic_adds (&t->one, "@");
          tp_item (t, t->one.s);
          some = 1;
          continue;
        }
      strings = at < 0 ? TI_STRS + 1 : strings > (size_t) (at - TI_STR0) ? strings : (size_t) (at - TI_STR0) + 1;
      length += strlen (value) + 1;
      text = tp_expand (value, t->termcap || (t->s->form == 'I' && !t->s->plain), t->s->literals);
      if (t->termcap)
        {
          int params = at >= 0 ? bashos_ti_params (at) : *text == 'k' ? 0 : tp_has_params (text, 0);
          converted = bashos_ti_to_termcap (text, params, t->s->bsd);
          if (converted)
            {
              int all = (int) strlen (converted);
              tp_add (t, name, (int) strlen (name) + 1 + all, TP_FIRST);
              tp_add (t, "=", 1 + all, TP_SECOND);
              tp_add (t, converted, all, TP_END);
              free (converted);
            }
          else if (!no_dots)
            {
              tp_untranslated (t, name, text);
              some = 1;
            }
        }
      else
        {
          t->one.n = 0;
          ic_adds (&t->one, name);
          ic_adds (&t->one, "=");
          if (t->s->indent && !t->s->plain)
            tp_layout (t, name, text, 1);
          else
            ic_adds (&t->one, text);
          tp_item (t, t->one.s);
          some = 1;
        }
      free (text);
      free (trimmed);
    }
  free (key);

  /* Names that only one system has. */
  for (int i = TI_STR0; i < TI_ALL && system == 'h'; i++)
    if (v[i].state == TI_SET && (!strcmp (ti_name (i)->name, "meml") || !strcmp (ti_name (i)->name, "memu")))
      {
        t->one.n = 0;
        ic_adds (&t->one, ti_name (i)->name);
        ic_adds (&t->one, "=");
        ic_adds (&t->one, v[i].str);
        tp_item (t, t->one.s);
        some = 1;
      }
  if (system == 'a' && v[TI_ACSC].state == TI_SET)
    {
      static const char lines[] = "lqkxjmwuvtn";
      char box[sizeof lines] = "";
      size_t k = 0;
      for (const char *s; k < sizeof lines - 1 && (s = strchr (v[TI_ACSC].str, lines[k])); k++)
        box[k] = s[1];
      if (k == sizeof lines - 1)
        {
          char *text = tp_expand (box, t->s->form == 'I' && !t->s->plain, t->s->literals);
          t->one.n = 0;
          ic_adds (&t->one, "box1=");
          ic_adds (&t->one, text);
          tp_item (t, t->one.s);
          free (text);
          some = 1;
        }
    }

  /* Go back to the end of the last line. */
  if (some && !(t->s->wrap && t->wrapped))
    {
      size_t less = t->out.n >= 2 && !strcmp (t->out.s + t->out.n - 2, "\n\t") ? 2 : t->out.n >= 4 && !strcmp (t->out.s + t->out.n - 4, "\\\n\t:") ? 4 : 0;
      if (less)
        {
          t->out.s[t->out.n -= less] = '\0';
          t->column = t->before;
          ic_adds (&t->out, " ");
        }
    }
  if (t->termcap)
    return t->out.n;
  length += 12 + bools + 2 * numbers + strlen (e->names) + 1;
  return length + length % 2 + 2 * strings;
}

/* Only characters of lines that stand for themselves can be told in termcap; without the others the character set is
   of no use. */
static void
tp_drop_set (struct ti_entry *e, FILE *to)
{
  if (e->v[TI_ACSC].state != TI_SET)
    return;
  for (const char *s = e->v[TI_ACSC].str; s[0] && s[1]; s += 2)
    if (strchr ("lmkjtuvwqxn", s[0]) && s[0] != s[1])
      {
        e->v[TI_SMACS].state = e->v[TI_RMACS].state = TI_ABSENT;
        fputs ("# (rmacs/smacs removed for consistency)\n", to);
        return;
      }
}

/* Take away NAME with the numbers from FIRST to LAST until EXCESS characters are gone. */
static int
tp_drop_keys (struct ti_entry *e, const char *name, int first, int last, long excess)
{
  int gone = 0, step = first < last ? 1 : -1;
  for (int k = first; k != last + step && excess >= 0; k += step)
    {
      char full[16];
      snprintf (full, sizeof full, "%s%d", name, k);
      for (int i = TI_STR0; i < TI_ALL; i++)
        if (e->v[i].state == TI_SET && !strcmp (ti_name (i)->name, full) && tp_known (i, 'b'))
          {
            e->v[i].state = TI_ABSENT;
            excess -= (long) strlen (e->v[i].str) + 5;
            gone++;
          }
    }
  return gone;
}

/* The names of termcap that stand for others. */
static void
tp_old_names (struct ti_entry *c)
{
  static const char *const delays[][2] = { { "cr", "OTdC" }, { "nel", "OTdN" }, { "cub1", "OTdB" }, { "ht", "OTdT" } };
  struct ti_value *v = c->v;
  int from[4], to[4];

  for (int k = 0; k < 4; k++)
    for (int i = TI_BOOLS; i < TI_ALL; i++)
      if (!strcmp (ti_name (i)->name, delays[k][0]))
        from[k] = i;
      else if (!strcmp (ti_name (i)->name, delays[k][1]))
        to[k] = i;
  for (int k = 0; k < 4; k++)
    {
      const char *star = v[from[k]].state == TI_SET ? strchr (v[from[k]].str, '*') : NULL;
      if (star && (short) atoi (star + 1))
        v[to[k]] = (struct ti_value) { TI_SET, (short) atoi (star + 1), NULL };
    }
  if (v[TI_OTI2].state != TI_SET && v[TI_IS3].state == TI_SET)
    {
      v[TI_OTI2] = v[TI_IS3];
      v[TI_IS3].state = TI_ABSENT;
    }
  if (v[TI_OTRS].state != TI_SET && v[TI_RS2].state == TI_SET && v[TI_RS1].state != TI_SET && v[TI_RS3].state != TI_SET)
    {
      v[TI_OTRS] = v[TI_RS2];
      v[TI_RS2].state = TI_ABSENT;
    }
  if (v[TI_OTUG].state == TI_ABSENT && v[TI_XMC].state != TI_ABSENT && v[TI_SMUL].state == TI_SET)
    v[TI_OTUG] = v[TI_XMC];
  v[TI_OTNL].state = v[TI_NEL].state == TI_SET && !strcmp (v[TI_NEL].str, "\n") ? TI_SET : TI_ABSENT;
}

/* Make the entry of T, which is C, short enough for old programs, and say what that takes. */
static void
tp_shorten (struct tp *t, struct ti_entry *c, struct ti_style *s, FILE *to)
{
  static const char why[] = "removed to fit entry within 1023 bytes";
  int no_dots = s->no_dots, changed = 0;
  size_t n;

  if (!no_dots)
    fprintf (to, "# (untranslatable capabilities %s)\n", why);
  if (tp_entry (t, 1) <= TP_TERMCAP)
    return;
  /* Names of their own are most likely those of keys. Longer ones are not there anyway. */
  for (size_t i = 0; i < c->next; i++)
    if (c->ext[i].type == TI_STR && c->ext[i].v.state == TI_SET && s->extended)
      {
        c->v[TI_SGR].state = TI_ABSENT;
        if (strlen (c->ext[i].name) <= 2)
          fprintf (to, "# (%s %s)\n", c->ext[i].name, why);
        changed = 1;
        if (tp_entry (t, 1) <= TP_TERMCAP)
          break;
      }
  if (c->v[TI_SGR].state == TI_SET)
    {
      c->v[TI_SGR].state = TI_ABSENT;
      fprintf (to, "# (sgr %s)\n", why);
      changed = 1;
    }
  if ((!changed || tp_entry (t, 1) > TP_TERMCAP) && c->v[TI_ACSC].state == TI_SET)
    {
      tp_drop_set (c, to);
      c->v[TI_ACSC].state = TI_ABSENT;
      fprintf (to, "# (acsc %s)\n", why);
      changed = 1;
    }
  if (changed && tp_entry (t, 1) <= TP_TERMCAP)
    return;
  s->subset = "BSD";
  fputs ("# (terminfo-only capabilities suppressed to fit entry within 1023 bytes)\n", to);
  n = tp_entry (t, 1);
  if (n > TP_TERMCAP && tp_drop_keys (c, "lf", 0, 10, (long) n - TP_TERMCAP))
    {
      fputs ("# (some labels capabilities suppressed to fit entry within 1023 bytes)\n", to);
      n = tp_entry (t, 1);
    }
  if (n > TP_TERMCAP && tp_drop_keys (c, "kf", 60, 0, (long) n - TP_TERMCAP))
    {
      fputs ("# (some function-key capabilities suppressed to fit entry within 1023 bytes)\n", to);
      n = tp_entry (t, 1);
    }
  if (n > TP_TERMCAP)
    {
      fflush (to);
      fprintf (stderr, "%s: %.*s entry is %zu bytes long\n", s->me ? s->me : "infocmp", bashos_ti_first_name (c->names), c->names, n);
      fprintf (to, "# WARNING: this entry, %zu bytes long, may core-dump older termcap libraries!\n", n);
    }
}

/* Leave out the blanks and separators at the end, and print. */
static size_t
tp_show (struct tp *t, FILE *to)
{
  char end = t->termcap ? ':' : ',', *s = t->out.s;
  for (size_t j = t->out.n; j-- > 1; )
    if (s[j] == '\n')
      continue;
    else if (isspace ((unsigned char) s[j]) || (t->termcap && s[j] == '\\'))
      t->out.n = j;
    else if (s[j] == end && s[j - 1] != '\\')
      t->out.n = j + 1;
    else
      break;
  s[t->out.n] = '\0';
  fputs (s, to);
  putc ('\n', to);
  return t->out.n;
}

/* The lengths of the text for termcap, or of the compiled entry for terminfo. */
size_t
bashos_ti_length (const struct ti_entry *e, const struct ti_style *style)
{
  struct tp t;
  tp_begin (&t, style, e);
  size_t n = tp_entry (&t, 1);
  tp_end (&t);
  return n;
}

/* Print E, or with "checking" only say what is wrong. Returns the length of the text. */
size_t
bashos_ti_print (const struct ti_entry *e, const struct ti_style *style, FILE *to)
{
  struct ti_style s = *style;
  struct ti_entry c = *e;
  struct tp t;
  size_t n;

  tp_begin (&t, &s, &c);
  t.sgr = e->v[TI_SGR].state == TI_SET ? e->v[TI_SGR].str : NULL;
  if (t.termcap)
    tp_old_names (&c);
  n = tp_entry (&t, s.no_dots);
  if (t.termcap && !s.unlimited && n > TP_TERMCAP)
    tp_shorten (&t, &c, &s, to);
  else if (!tp_known (TI_ACSC, bashos_ti_system (s.subset)) && c.v[TI_ACSC].state == TI_SET)
    {
      tp_drop_set (&c, to);
      tp_entry (&t, s.no_dots);
    }
  for (size_t i = 0; i < e->nuse && !s.checking; i++)
    {
      const char *kind = s.uses_as_termcap ? "tc" : "use";
      int length = (int) strlen (e->use[i].name);
      char b[TP_NAME + 80];
      if (t.termcap)
        tp_trim (&t);
      if (length > TP_NAME)
        {
          snprintf (b, sizeof b, "\"%s\" field too long (%d), limit to %d", kind, length, TP_NAME);
          tp_warn (&t, b);
          length = TP_NAME;
        }
      snprintf (b, sizeof b, "%s=%.*s", kind, length, e->use[i].name);
      tp_item (&t, b);
    }
  n = s.checking ? 0 : tp_show (&t, to);
  tp_end (&t);
  return n;
}

/* The compiled entry as text: HOW 1 in hexadecimal, 2 in base64, 3 both. */
void
bashos_ti_dump (const unsigned char *data, size_t length, int how, const struct ti_style *style, FILE *to)
{
  static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  struct ti_entry none = { 0 };
  struct tp t;
  char b[8];

  tp_begin (&t, style, &none);
  t.separator = "";
  t.trailer = "\n";
  t.indent = 0;
  if (how & 1)
    {
      tp_item (&t, "hex:");
      for (size_t i = 0; i < length; i++)
        {
          sprintf (b, "%02X", data[i]);
          tp_item (&t, b);
        }
    }
  if (how & 2)
    {
      if (t.out.n)
        tp_item (&t, "\n");
      tp_item (&t, "b64:");
      for (size_t i = 0; i < length; i += 3)
        {
          unsigned v = (unsigned) data[i] << 16 | (i + 1 < length ? (unsigned) data[i + 1] << 8 : 0) | (i + 2 < length ? data[i + 2] : 0u);
          size_t left = length - i;
          for (int k = 0; k < (left > 2 ? 2 : (int) left + 1); k++)
            {
              b[0] = digits[v >> (18 - 6 * k) & 63];
              b[1] = '\0';
              tp_item (&t, b);
            }
          /* The third of three bytes ends the last two characters. */
          if (left > 2)
            {
              b[0] = digits[v >> 6 & 63];
              b[1] = digits[v & 63];
              b[2] = '\0';
              tp_item (&t, b);
            }
          else
            tp_item (&t, left == 1 ? "==" : "=");
        }
    }
  tp_show (&t, to);
  tp_end (&t);
}
#endif
