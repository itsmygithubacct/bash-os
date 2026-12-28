/* SPDX-License-Identifier: MIT */
/* infocmp.c - print and compare compiled descriptions of terminals.
 *
 * Written from infocmp(1), terminfo(5) and term(5) and from what the program
 * of ncurses 6.5 prints. The functions with bashos_ti_ names are meant for tic
 * and toe as well.
 */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "terminfo-entry.h"
#include "terminfo-names.h"

/* ---- strings that grow ---- */

struct ic_text { char *s; size_t n, room; };

static void
ic_add (struct ic_text *t, const char *s, size_t n)
{
  if (t->n + n + 1 > t->room)
    {
      t->room = (t->n + n + 1) * 2;
      t->s = xrealloc (t->s, t->room);
    }
  memcpy (t->s + t->n, s, n);
  t->n += n;
  t->s[t->n] = '\0';
}

static void
ic_adds (struct ic_text *t, const char *s)
{
  ic_add (t, s, strlen (s));
}

/* ---- entries ---- */

void
bashos_ti_free (struct ti_entry *e)
{
  for (int i = TI_STR0; i < TI_ALL; i++)
    free (e->v[i].str);
  for (size_t i = 0; i < e->next; i++)
    {
      free (e->ext[i].name);
      free (e->ext[i].v.str);
    }
  for (size_t i = 0; i < e->nuse; i++)
    free (e->use[i].name);
  free (e->use);
  free (e->ext);
  free (e->names);
  free (e->from);
  memset (e, 0, sizeof *e);
}

struct ti_ext *
bashos_ti_ext (struct ti_entry *e, const char *name, int type, int add)
{
  for (size_t i = 0; i < e->next; i++)
    if (!strcmp (e->ext[i].name, name) && (type < 0 || e->ext[i].type == type))
      return &e->ext[i];
  if (!add)
    return NULL;
  e->ext = xrealloc (e->ext, (e->next + 1) * sizeof *e->ext);
  memset (&e->ext[e->next], 0, sizeof *e->ext);
  e->ext[e->next].name = savestring (name);
  e->ext[e->next].type = type;
  return &e->ext[e->next++];
}

static int
ic_u16 (const unsigned char *p)
{
  return p[0] | p[1] << 8;
}

static int
ic_s16 (const unsigned char *p)
{
  return (int16_t) ic_u16 (p);
}

struct ic_table { const unsigned char *flags, *nums, *strs, *text; int nflags, nnums, nstrs, len, wide; };

static struct ti_value
ic_number (const struct ic_table *t, int i)
{
  struct ti_value v = { TI_ABSENT, 0, NULL };
  const unsigned char *p = t->nums + (size_t) i * (t->wide ? 4 : 2);
  int n = t->wide ? (int32_t) ((uint32_t) ic_u16 (p) | (uint32_t) ic_u16 (p + 2) << 16) : ic_s16 (p);
  if (n >= 0)
    {
      v.state = TI_SET;
      v.num = n;
    }
  else if (n == -2)
    v.state = TI_CANCELLED;
  return v;
}

static struct ti_value
ic_string (const struct ic_table *t, int i, size_t *end)
{
  struct ti_value v = { TI_ABSENT, 0, NULL };
  int at = ic_s16 (t->strs + (size_t) i * 2);
  if (at == -2)
    v.state = TI_CANCELLED;
  else if (at >= 0 && at < t->len)
    {
      size_t n = strnlen ((const char *) t->text + at, (size_t) (t->len - at));
      if (n < (size_t) (t->len - at))
        {
          v.state = TI_SET;
          v.str = xmalloc (n + 1);
          memcpy (v.str, t->text + at, n + 1);
          if (end)
            *end += n + 1;
        }
    }
  return v;
}

/* Take the tables apart that start at *AT; -1 when they do not fit. */
static int
ic_table (const unsigned char *d, size_t len, size_t *at, struct ic_table *t, size_t names)
{
  size_t p = *at;
  if (t->nflags < 0 || t->nnums < 0 || t->nstrs < 0 || t->len < 0)
    return -1;
  t->flags = d + p;
  p += (size_t) t->nflags;
  if (t->nnums || t->nstrs || names || t->len)
    p += p & 1;
  t->nums = d + p;
  p += (size_t) t->nnums * (t->wide ? 4 : 2);
  t->strs = d + p;
  p += ((size_t) t->nstrs + names) * 2;
  t->text = d + p;
  p += (size_t) t->len;
  if (p > len)
    return -1;
  *at = p;
  return 0;
}

/* Does an offset spoil the entry? One of the two marks does not, and one far
   beyond the text only stands for nothing; the end of the text does. */
static int
ic_bad_offset (const struct ic_table *t)
{
  for (int i = 0; i < t->nstrs; i++)
    {
      int at = ic_s16 (t->strs + (size_t) i * 2);
      if (at < -2 || at == t->len)
        return 1;
    }
  return 0;
}

int
bashos_ti_decode (const unsigned char *d, size_t len, int extended, struct ti_entry *e)
{
  struct ic_table t = { 0 };
  size_t at;

  memset (e, 0, sizeof *e);
  if (len < 12 || (ic_u16 (d) != 0x11a && ic_u16 (d) != 0x21e))
    return -1;
  int names = ic_s16 (d + 2);
  t.wide = ic_u16 (d) == 0x21e;
  t.nflags = ic_s16 (d + 4);
  t.nnums = ic_s16 (d + 6);
  t.nstrs = ic_s16 (d + 8);
  t.len = ic_s16 (d + 10);
  at = 12;
  if (names <= 0 || at + (size_t) names > len || t.nflags > TI_BOOLS || t.nnums > TI_NUMS || t.nstrs > TI_STRS)
    return -1;
  e->names = xmalloc ((size_t) names + 1);
  memcpy (e->names, d + at, (size_t) names);
  e->names[names] = '\0';
  at += (size_t) names;
  if (ic_table (d, len, &at, &t, 0) < 0)
    {
      bashos_ti_free (e);
      return -1;
    }
  if (ic_bad_offset (&t))
    {
      bashos_ti_free (e);
      return -2;
    }
  for (int i = 0; i < t.nflags; i++)
    e->v[i].state = t.flags[i] == 1 ? TI_SET : t.flags[i] == 0xfe ? TI_CANCELLED : TI_ABSENT;
  for (int i = 0; i < t.nnums; i++)
    e->v[TI_BOOLS + i] = ic_number (&t, i);
  for (int i = 0; i < t.nstrs; i++)
    e->v[TI_STR0 + i] = ic_string (&t, i, NULL);

  /* Damage in the second part matters only when it is asked for. */
  at += at & 1;
  if (extended && at + 10 <= len)
    {
      struct ic_table x = { 0 };
      size_t base = 0, count;
      x.wide = t.wide;
      x.nflags = ic_s16 (d + at);
      x.nnums = ic_s16 (d + at + 2);
      x.nstrs = ic_s16 (d + at + 4);
      x.len = ic_s16 (d + at + 8);
      at += 10;
      /* A second part that is cut off spoils the entry. */
      count = (size_t) (x.nflags + x.nnums + x.nstrs);
      int used = ic_s16 (d + at - 4);
      if (used < 0 || (!t.wide && used >= 4096) || x.nflags < 0 || x.nnums < 0 || x.nstrs < 0 || ic_table (d, len, &at, &x, count) < 0)
        {
          bashos_ti_free (e);
          return -1;
        }
      if (!count)
        return 0;
      if (ic_bad_offset (&x))
        {
          bashos_ti_free (e);
          return -2;
        }
      e->ext = xmalloc (count * sizeof *e->ext);
      memset (e->ext, 0, count * sizeof *e->ext);
      e->next = count;
      for (size_t i = 0; i < count; i++)
        {
          struct ti_ext *q = &e->ext[i];
          int k = (int) i;
          q->name = NULL;
          if (k < x.nflags)
            {
              q->type = TI_BOOL;
              q->v.state = x.flags[k] == 1 ? TI_SET : x.flags[k] == 0xfe ? TI_CANCELLED : TI_ABSENT;
            }
          else if ((k -= x.nflags) < x.nnums)
            {
              q->type = TI_NUM;
              q->v = ic_number (&x, k);
            }
          else
            {
              q->type = TI_STR;
              q->v = ic_string (&x, k - x.nnums, &base);
            }
        }
      for (size_t i = 0; i < count; i++)
        {
          int off = ic_s16 (x.strs + ((size_t) x.nstrs + i) * 2);
          size_t from = base + (size_t) (off < 0 ? 0 : off);
          if (off < 0 || from >= (size_t) x.len || !x.text[from])
            {
              /* Each value has a name. */
              bashos_ti_free (e);
              return -2;
            }
          size_t n = strnlen ((const char *) x.text + from, (size_t) x.len - from);
          e->ext[i].name = xmalloc (n + 1);
          memcpy (e->ext[i].name, x.text + from, n);
          e->ext[i].name[n] = '\0';
        }
    }
  return 0;
}

/* The compiled form without the last byte of padding. */
static void
ic_put16 (struct ic_text *t, int n)
{
  char b[2] = { (char) (n & 255), (char) (n >> 8 & 255) };
  ic_add (t, b, 2);
}

static void
ic_put_number (struct ic_text *t, const struct ti_value *v, int wide)
{
  int n = v->state == TI_SET ? v->num : v->state == TI_CANCELLED ? -2 : -1;
  if (!wide && n > 0x7fff)
    n = 0x7fff;
  ic_put16 (t, n & 0xffff);
  if (wide)
    ic_put16 (t, n >> 16 & 0xffff);
}

static void
ic_put_string (struct ic_text *t, struct ic_text *pool, const struct ti_value *v)
{
  if (v->state != TI_SET)
    ic_put16 (t, v->state == TI_CANCELLED ? -2 : -1);
  else
    {
      ic_put16 (t, (int) pool->n);
      ic_add (pool, v->str, strlen (v->str) + 1);
    }
}

/* Capability I is one that newer terminfo no longer has. */
static int
ic_obsolete (int i)
{
  return i >= TI_STR0 + 394 || (i < TI_STR0 && i >= TI_BOOLS + 33) || (i < TI_BOOLS && i >= 37);
}

static int
ic_flag_byte (const struct ti_value *v)
{
  return v->state == TI_SET;
}

static int
ic_by_ext_name (const void *a, const void *b)
{
  return strcmp (((const struct ti_ext *) a)->name, ((const struct ti_ext *) b)->name);
}

int
bashos_ti_encode (const struct ti_entry *e, int extended, unsigned char **data, size_t *len)
{
  struct ic_text t = { 0 }, pool = { 0 };
  int count[3] = { 0, 0, 0 }, base[3] = { 0, TI_BOOLS, TI_STR0 }, size[3] = { TI_BOOLS, TI_NUMS, TI_STRS };
  int wide = 0, ext[3] = { 0, 0, 0 };

  for (int k = 0; k < 3; k++)
    for (int i = 0; i < size[k]; i++)
      if (e->v[base[k] + i].state != TI_ABSENT && (extended || !ic_obsolete (base[k] + i)))
        {
          count[k] = i + 1;
          if (k == TI_NUM && e->v[base[k] + i].state == TI_SET && e->v[base[k] + i].num > 0x7fff)
            wide = 1;
        }
  if (extended)
    for (size_t i = 0; i < e->next; i++)
      if (e->ext[i].v.state != TI_ABSENT || e->ext[i].type != TI_BOOL)
        {
          ext[e->ext[i].type]++;
          if (e->ext[i].type == TI_NUM && e->ext[i].v.state == TI_SET && e->ext[i].v.num > 0x7fff)
            wide = 1;
        }
  ic_put16 (&t, wide ? 0x21e : 0x11a);
  ic_put16 (&t, (int) strlen (e->names) + 1);
  for (int k = 0; k < 3; k++)
    ic_put16 (&t, count[k]);
  ic_put16 (&t, 0);
  ic_add (&t, e->names, strlen (e->names) + 1);
  for (int i = 0; i < count[0]; i++)
    {
      char c = (char) ic_flag_byte (&e->v[i]);
      ic_add (&t, &c, 1);
    }
  if (t.n & 1)
    ic_add (&t, "", 1);
  for (int i = 0; i < count[1]; i++)
    ic_put_number (&t, &e->v[TI_BOOLS + i], wide);
  for (int i = 0; i < count[2]; i++)
    ic_put_string (&t, &pool, &e->v[TI_STR0 + i]);
  if (pool.n > 0x7fff)
    goto big;
  t.s[10] = (char) (pool.n & 255);
  t.s[11] = (char) (pool.n >> 8);
  if (pool.n)
    ic_add (&t, pool.s, pool.n);

  if (ext[0] || ext[1] || ext[2])
    {
      struct ic_text names = { 0 }, offs = { 0 };
      if (t.n & 1)
        ic_add (&t, "", 1);
      size_t head = t.n;
      int used = 0;
      pool.n = 0;
      for (int k = 0; k < 3; k++)
        ic_put16 (&t, ext[k]);
      ic_put16 (&t, 0);
      ic_put16 (&t, 0);
      for (int k = 0; k < 3; k++)
        {
          for (size_t i = 0; i < e->next; i++)
            {
              const struct ti_ext *x = &e->ext[i];
              if (x->type != k || (k == TI_BOOL && x->v.state == TI_ABSENT))
                continue;
              if (k == TI_BOOL)
                {
                  char c = (char) ic_flag_byte (&x->v);
                  ic_add (&t, &c, 1);
                }
              else if (k == TI_NUM)
                ic_put_number (&t, &x->v, wide);
              else
                {
                  used += x->v.state == TI_SET;
                  ic_put_string (&t, &pool, &x->v);
                }
              ic_put16 (&offs, (int) names.n);
              ic_add (&names, x->name, strlen (x->name) + 1);
              used++;
            }
          if (k == TI_BOOL && (t.n & 1))
            ic_add (&t, "", 1);
        }
      ic_add (&t, offs.s, offs.n);
      if (pool.n)
        ic_add (&t, pool.s, pool.n);
      ic_add (&t, names.s, names.n);
      size_t total = pool.n + names.n;
      free (names.s);
      free (offs.s);
      if (total > 0x7fff)
        goto big;
      t.s[head + 6] = (char) (used & 255);
      t.s[head + 7] = (char) (used >> 8);
      t.s[head + 8] = (char) (total & 255);
      t.s[head + 9] = (char) (total >> 8);
    }
  free (pool.s);
  *data = (unsigned char *) t.s;
  *len = t.n;
  return 0;
big:
  free (pool.s);
  free (t.s);
  return -1;
}

/* ---- where descriptions are ---- */

static const char *
ic_env (const char *name)
{
  SHELL_VAR *v = find_variable (name);
  const char *s = v && exported_p (v) ? value_cell (v) : NULL;
  return s && *s ? s : NULL;
}

size_t
bashos_ti_dirs (char ***list)
{
  static const char *const usual[] = { "/etc/terminfo", "/usr/share/terminfo" };
  size_t n = 0;
  char **l = NULL;
  const char *one = ic_env ("TERMINFO"), *home = ic_env ("HOME"), *many = ic_env ("TERMINFO_DIRS");

#define IC_DIR(text) (l = xrealloc (l, (n + 2) * sizeof *l), l[n++] = (text), l[n] = NULL)
  if (one)
    IC_DIR (savestring (one));
  if (home)
    {
      char *s = xmalloc (strlen (home) + 11);
      sprintf (s, "%s/.terminfo", home);
      IC_DIR (s);
    }
  while (many)
    {
      size_t k = strcspn (many, ":");
      char *s = xmalloc (k + 1);
      memcpy (s, many, k);
      s[k] = '\0';
      if (!k)
        {
          free (s);
          s = savestring (usual[0]);
        }
      IC_DIR (s);
      many = many[k] ? many + k + 1 : NULL;
    }
  for (size_t i = 0; i < sizeof usual / sizeof *usual; i++)
    IC_DIR (savestring (usual[i]));
  size_t kept = 0;
  for (size_t i = 0; i < n; i++)
    {
      int again = 0;
      for (size_t j = 0; j < kept; j++)
        again |= !strcmp (l[i], l[j]);
      if (again)
        free (l[i]);
      else
        l[kept++] = l[i];
    }
  *list = l;
  return kept;
}

int
bashos_ti_load (const char *file, int extended, struct ti_entry *e)
{
  FILE *f = fopen (file, "re");
  unsigned char *d;
  size_t n;
  struct stat st;

  if (!f)
    return -1;
  if (fstat (fileno (f), &st) < 0 || !S_ISREG (st.st_mode))
    {
      fclose (f);
      return -1;
    }
  d = xmalloc (65536);
  n = fread (d, 1, 65536, f);
  fclose (f);
  int rc = bashos_ti_decode (d, n, extended, e);
  free (d);
  if (rc == -2 || rc > 0)
    fprintf (stderr, "\"%s\": corrupt data found in convert_strings\n", file);
  if (rc < 0)
    return -1;
  e->from = savestring (file);
  return 0;
}

static int
ic_find_in (const char *dir, const char *name, int extended, struct ti_entry *e)
{
  size_t size = strlen (dir) + strlen (name) + 8;
  char *path = xmalloc (size);
  int rc;
  snprintf (path, size, "%s/%c/%s", dir, *name, name);
  rc = bashos_ti_load (path, extended, e);
  if (rc < 0)
    {
      snprintf (path, size, "%s/%02x/%s", dir, (unsigned char) *name, name);
      rc = bashos_ti_load (path, extended, e);
    }
  free (path);
  return rc;
}

/* Find NAME below DIR, or in the usual places. */
int
bashos_ti_find (const char *dir, const char *name, int extended, struct ti_entry *e)
{
  char **list;
  int rc = -1;

  if (!*name || strchr (name, '/') || !strcmp (name, ".") || !strcmp (name, ".."))
    return -1;
  if (dir)
    return ic_find_in (dir, name, extended, e);
  size_t n = bashos_ti_dirs (&list);
  for (size_t i = 0; i < n; i++)
    {
      if (rc < 0)
        rc = ic_find_in (list[i], name, extended, e);
      free (list[i]);
    }
  free (list);
  return rc;
}

/* ---- printing ---- */

/* Is this the character that termcap's %+ adds, or one of the two of %>? */
static int
ic_after_plus (const unsigned char *s, const unsigned char *p)
{
  return (p >= s + 2 && (p[-1] == '+' || p[-1] == '>') && p[-2] == '%')
         || (p >= s + 3 && p[-2] == '>' && p[-3] == '%');
}

/* A backslash after an operator's percent sign, or after a caret has no second one, and a blank after a percent sign no escape. */
static int
ic_plain_after (const unsigned char *s, const unsigned char *p, int operator)
{
  return (operator && (*p == '\\' || *p == ' ')) || (*p == '\\' && p > s && p[-1] == '^');
}

/* The escapes of a source file in form I, L or C. Control characters are ^X
   in short strings and before digits, else octal. */
char *
bashos_ti_escape (const char *text, int form)
{
  struct ic_text t = { 0 };
  int termcap = form == 'C' || form == 'K';
  int controls = 0, rest = 0, sign = 0;
  /* With parameters these two count for one more in termcap. */
  int extra = termcap && strchr (text, '%');
  const unsigned char *s = (const unsigned char *) text, *tail = s + strlen (text);

  while (tail > s && tail[-1] == ' ')
    tail--;
  for (const unsigned char *p = s; *p; p++)
    if (*p == '%' && (p[1] == '%' || p[1] == '^'))
      {
        rest += 2;
        p++;
        sign = 0;
      }
    else if (sign = p > s && p[-1] == '%' && !sign, ic_plain_after (s, p, sign))
      rest += termcap && *p == '\\' ? 4 : 1;
    else if (*p == 033 || *p == '\n' || *p == '\r' || *p == '\\' || *p == '^' || (*p == ',' && !termcap)
        || *p == 0200 || (*p == ' ' && (p == s || p >= tail) && !(termcap && ic_after_plus (s, p))))
      rest += 2;
    else if (*p > 0200)
      rest += 4;
    else if (termcap && *p < ' ' && ic_after_plus (s, p))
      rest += 2;
    else if (*p < ' ' || *p == 0177)
      {
        controls++;
        rest += (isdigit (p[1]) && !(termcap && *p == 0177)) || (*p == 0177 && extra) ? 2 : 0;
      }
    else
      rest += *p == ':' && extra ? 2 : 1;
  int caret = controls <= 10 && rest <= 3;
  int percent = 0, operator = 0, left = 10;
  ic_add (&t, "", 0);
  for (const unsigned char *p = s; *p; p++)
    {
      char b[8] = { (char) *p, 0 };
      /* An operator such as %^ stays as it is. */
      operator = percent;
      percent = *p == '%' && !percent;
      int in_literal = p >= s + 2 && p[-1] == '\'' && p[-2] == '%' && p[1] == '\'';
      if (form != 'L' && ic_plain_after (s, p, operator))
        {
          if (termcap && *p == '\\')
            strcpy (b, "\\134");
        }
      else if (*p == 033)
        strcpy (b, "\\E");
      else if (*p == '\n')
        strcpy (b, "\\n");
      else if (*p == '\r')
        strcpy (b, "\\r");
      else if (*p == 0200)
        strcpy (b, form == 'K' || (termcap && ic_after_plus (s, p)) ? "\\200" : "\\0");
      else if (*p > 0200)
        sprintf (b, "\\%03o", *p);
      else if (*p == 0177)
        strcpy (b, form == 'I' && caret ? "^?" : "\\177");
      else if (*p < ' ')
        {
          int short_form = caret || isdigit (p[1]) || (termcap && ic_after_plus (s, p));
          if (form == 'L')
            short_form = left-- > 0;
          sprintf (b, short_form ? "^%c" : "\\%03o", short_form ? *p + '@' : *p);
        }
      else if (form == 'L')
        {
          if (!operator && strchr (",:^!", *p))
            sprintf (b, "\\%03o", *p);
          else if (*p == ',')
            strcpy (b, "\\,");
        }
      else if (*p == '\\')
        strcpy (b, "\\\\");
      else if (*p == ' ' && (p == s || p >= tail) && !in_literal
               && !(termcap && ic_after_plus (s, p)))
        strcpy (b, form == 'K' ? "\\040" : "\\s");
      else if (*p == '^' && !operator && !(termcap && ic_after_plus (s, p)))
        strcpy (b, termcap ? "\\136" : "\\^");
      else if (*p == ',' && !termcap)
        strcpy (b, "\\,");
      else if (*p == ':' && form != 'I')
        strcpy (b, termcap && !ic_after_plus (s, p) ? "\\072" : "\\:");
      ic_adds (&t, b);
    }
  return t.s;
}

/* Character constants as numbers (HOW 'n') or numbers as characters ('c'). */
static char *
ic_literals (const char *s, int how)
{
  struct ic_text t = { 0 };
  ic_add (&t, "", 0);
  while (*s)
    {
      char b[16];
      size_t n = 1;
      if (*s == '%' && s[1] == '%')
        n = 2;
      else if (how == 'n' && *s == '%' && s[1] == '\'' && s[2] > ' ' - 1 && s[2] < 0177 && s[2] != '\\' && s[3] == '\'')
        {
          sprintf (b, "%%{%d}", s[2]);
          ic_adds (&t, b);
          s += 4;
          continue;
        }
      else if (how == 'c' && *s == '%' && s[1] == '{' && isdigit ((unsigned char) s[2]))
        {
          char *end;
          long v = strtol (s + 2, &end, 10);
          if (*end == '}' && v >= ' ' && v < 0177)
            {
              sprintf (b, "%%'%c'", (int) v);
              ic_adds (&t, b);
              s = end + 1;
              continue;
            }
        }
      ic_add (&t, s, n);
      s += n;
    }
  return t.s;
}

/* Numbers near a power of two are shown in hexadecimal. */
static int
ic_near_power (int n)
{
  if (n >= 256)
    for (int k = 8; k < 31; k++)
      if (n >= (1 << k) - 16 && n < (1 << k) + 16)
        return 1;
  return n == 0x7fffffff;
}

struct ic_out { const struct ti_style *s; FILE *to; int col, used, held; };

static void
ic_break (struct ic_out *o)
{
  if (o->s->width && o->col)
    fputs (o->s->form == 'C' ? "\\\n" : "\n", o->to);
  o->col = o->used = 0;
}

static void
ic_item (struct ic_out *o, const char *text)
{
  int n = (int) strlen (text);
  const char *end = o->s->form == 'C' ? ":" : ",";

  if (o->s->width == 0)
    {
      fprintf (o->to, "%s%s", text, end);
      return;
    }
  if (o->held)
    fputs (" ,", o->to);
  /* The blanks and commas between are not counted. */
  if (o->col && (o->s->width == 1 || strchr (text, '\n') || o->used + n > o->s->width - (o->s->form == 'C' ? 9 : 10)))
    ic_break (o);
  /* In long form a blank at the end of the last item goes, with the comma. */
  o->held = (o->s->form == 'L' || (o->s->plain && o->s->form == 'I')) && n && text[n - 1] == ' ';
  if (o->held)
    end = "";
  if (o->s->form == 'C')
    fprintf (o->to, "%s%s:", o->col ? "" : "\t:", text);
  else
    fprintf (o->to, "%s%.*s%s", o->col ? " " : "\t", n - o->held, text, end);
  o->col = 1;
  o->used += strchr (text, '\n') ? 100000 : n;
}

static int
ic_by_first (const void *a, const void *b)
{
  return *(const unsigned char *) a - *(const unsigned char *) b;
}

/* The line drawing pairs in order. Of two for the same line the later counts. */
static void
ic_sort_pairs (char *s)
{
  size_t all = strlen (s), n = 0;

  for (size_t i = 0; i + 1 < all; i += 2)
    {
      size_t later = i + 2;
      while (later + 1 < all && s[later] != s[i])
        later += 2;
      if (later + 1 < all)
        continue;
      s[2 * n] = s[i];
      s[2 * n++ + 1] = s[i + 1];
    }
  /* an odd one at the end stays there */
  if (all % 2)
    s[2 * n] = s[all - 1];
  s[2 * n + all % 2] = '\0';
  qsort (s, n, 2, ic_by_first);
}

/* ---- conversion to termcap ---- */

/* Evaluate TEXT with all parameters zero but the ninth, which is ALT. */
static char *
ic_all_zero (const char *s, int alt)
{
  struct ic_text t = { 0 };
  int stack[32], n = 0, skip = 0, vars[52] = { 0 };

#define IC_PUSH(x) do { int v_ = (x); if (n < 32) stack[n++] = v_; } while (0)
#define IC_POP() (n ? stack[--n] : 0)
  ic_add (&t, "", 0);
  for (; *s; s++)
    {
      char b[24];
      int a, c;
      if (*s != '%' || !s[1])
        {
          if (!skip)
            ic_add (&t, s, 1);
          continue;
        }
      s++;
      if (skip)
        {
          /* Look for the end of what is not chosen. */
          if (*s == '?')
            skip += 2;
          else if (*s == ';')
            skip = skip > 2 ? skip - 2 : 0;
          else if (*s == 'e' && skip == 1)
            skip = 0;
          else if (*s == '\'' && s[1])
            s += 2;
          if (!*s)
            break;
          continue;
        }
      switch (*s)
        {
        case '%': ic_add (&t, "%", 1); break;
        case 'p': s += s[1] != 0; IC_PUSH (*s == '9' ? alt : 0); break;
        case '\'': if (s[1] && s[2]) { IC_PUSH ((unsigned char) s[1]); s += 2; } break;
        case '{': IC_PUSH (atoi (s + 1)); while (s[1] && *s != '}') s++; break;
        case 'P': s += s[1] != 0; a = IC_POP (); if (isalpha ((unsigned char) *s)) vars[(*s | 32) - 'a' + (isupper ((unsigned char) *s) ? 26 : 0)] = a; break;
        case 'g': s += s[1] != 0; if (isalpha ((unsigned char) *s)) IC_PUSH (vars[(*s | 32) - 'a' + (isupper ((unsigned char) *s) ? 26 : 0)]); break;
        case 'd': sprintf (b, "%d", IC_POP ()); ic_adds (&t, b); break;
        case 'c': a = IC_POP (); b[0] = (char) (a ? a : 0200); ic_add (&t, b, 1); break;
        case 't': if (!IC_POP ()) skip = 1; break;
        case 'e': skip = 2; break;
        case '!': a = IC_POP (); IC_PUSH (!a); break;
        case '~': a = IC_POP (); IC_PUSH (~a); break;
        case '+': case '-': case '*': case '/': case 'm': case '&': case '|': case '^':
        case '=': case '<': case '>': case 'A': case 'O':
          c = IC_POP ();
          a = IC_POP ();
          IC_PUSH (*s == '+' ? (int) ((unsigned) a + (unsigned) c) : *s == '-' ? (int) ((unsigned) a - (unsigned) c)
                   : *s == '*' ? (int) ((unsigned) a * (unsigned) c) : *s == '/' ? (c > 0 ? a / c : 0) : *s == 'm' ? (c > 0 ? a % c : 0)
                   : *s == '&' ? a & c : *s == '|' ? a | c : *s == '^' ? a ^ c : *s == '=' ? a == c
                   : *s == '<' ? a < c : *s == '>' ? a > c : *s == 'A' ? a && c : a || c);
          break;
        default:
          break;
        }
    }
  return t.s;
}

/* Behind the start of a control sequence and a zero in it that says nothing. */
static const char *
ic_after_csi (const char *s)
{
  size_t n = !strncmp (s, "\033[", 2) ? 2 : *s == '\233';
  if (n && s[n] == '0' && s[n + 1] == ';')
    n += 2;
  else if (n && s[n] == '0' && s[n + 1] == 'm')
    n++;
  return s + n;
}

/* Does one of these begin like all of the other? */
static int
ic_same_reset (const char *a, const char *b)
{
  if (!*a || !*b)
    return 0;
  const char *x = ic_after_csi (a), *y = ic_after_csi (b);
  if (x != a && y != b)
    a = x, b = y;
  while (*a && *b)
    if (*a++ != *b++)
      return 0;
  return 1;
}

static void
ic_cut (char *at, size_t n)
{
  memmove (at, at + n, strlen (at + n) + 1);
}

/* termcap's "me" leaves the character set alone: it is what sgr says for no
   attribute, without rmacs. When rmacs is not a part of it, what sgr0 has
   more than that remains, be it only the delay, as with Debian's. */
static char *
ic_plain_sgr0 (const struct ti_entry *e)
{
  const char *sgr0 = e->v[TI_SGR0].state == TI_SET ? e->v[TI_SGR0].str : NULL;
  const char *sgr = e->v[TI_SGR].state == TI_SET ? e->v[TI_SGR].str : NULL;
  const char *rmacs = e->v[TI_RMACS].state == TI_SET ? e->v[TI_RMACS].str : "";
  char *off, *on, *at;

  if (!sgr0)
    return NULL;
  if (!sgr)
    return savestring (sgr0);
  off = ic_all_zero (sgr, 0);
  on = ic_all_zero (sgr, 1);
  int differ = strcmp (on, off) && ic_same_reset (sgr0, off);
  if (!differ && *rmacs && strcmp (on, off) && !strstr (on, rmacs))
    {
      /* They may be the same but for rmacs. */
      char *a = savestring (sgr0), *b = savestring (off), *in;
      if ((in = strstr (a, rmacs)))
        ic_cut (in, strlen (rmacs));
      if ((in = strstr (b, rmacs)))
        ic_cut (in, strlen (rmacs));
      differ = ic_same_reset (a, b);
      free (a);
      free (b);
    }
  /* What sgr says in both cases does not switch the character set. */
  int in_both = *rmacs && strstr (on, rmacs);
  free (on);
  if (!differ)
    {
      free (off);
      return savestring (sgr0);
    }
  if ((at = strrchr (off, '$')) && at[1] == '<')
    *at = '\0';
  if (*rmacs && strlen (off) > strlen (rmacs) && !in_both && (at = strstr (off, rmacs)))
    {
      ic_cut (at, strlen (rmacs));
      return off;
    }
  /* 10 is a character set as well. */
  at = (char *) ic_after_csi (off);
  if (at != off && off[strlen (off) - 1] == 'm' && !strncmp (at, "10m", 3))
    {
      if (at[-1] == ';')
        ic_cut (at - 1, 3);
      else
        ic_cut (at, 2);
    }
  at = strstr (sgr0, off);
  if (at && strcmp (sgr0, off))
    {
      char *rest = savestring (sgr0);
      ic_cut (rest + (at - sgr0), strlen (off));
      free (off);
      return rest;
    }
  return off;
}

/* The delay in front, as termcap wants it: only one at the end counts. */
static void
ic_termcap_delay (struct ic_text *t, char *s)
{
  char *put = s;
  char last[32] = "";
  while (*s)
    {
      size_t n = s[0] == '$' && s[1] == '<' ? strspn (s + 2, "0123456789.*/") : 0;
      if (n && s[2 + n] == '>')
        {
          size_t k = strcspn (s + 2, "/>");
          if (!s[3 + n] && k < sizeof last)
            {
              memcpy (last, s + 2, k);
              last[k] = '\0';
            }
          s += n + 3;
        }
      else
        *put++ = *s++;
    }
  *put = '\0';
  ic_adds (t, last);
}

/* Colours that differ for the first sixteen are told in the general form. */
static char *
ic_only_indexed (char *s)
{
  static const char *const usual[] = {
    "\033[%?%p1%{8}%<%t3%p1%d%e%p1%{16}%<%t9%p1%{8}%-%d%e38;5;%p1%d%;m", "\033[38;5;%p1%dm",
    "\033[%?%p1%{8}%<%t4%p1%d%e%p1%{16}%<%t10%p1%{8}%-%d%e48;5;%p1%d%;m", "\033[48;5;%p1%dm",
    "\033[%?%p1%{8}%<%t3%p1%d%e%p1%{16}%<%t9%p1%{8}%-%d%e38:5:%p1%d%;m", "\033[38;5;%p1%dm",
    "\033[%?%p1%{8}%<%t4%p1%d%e%p1%{16}%<%t10%p1%{8}%-%d%e48:5:%p1%d%;m", "\033[48;5;%p1%dm"
  };
  for (int i = 0; i < 8; i += 2)
    if (!strcmp (s, usual[i]))
      strcpy (s, usual[i + 1]);
  return s;
}

/* What stands for a constant: %'c' or %{n}. Returns its length. */
static int
ic_constant (const char *s, int *value)
{
  int used = 0;
  if (!strncmp (s, "%'", 2) && s[2] && s[3] == '\'')
    {
      *value = (unsigned char) s[2];
      return 4;
    }
  return sscanf (s, "%%{%3d}%n", value, &used) == 1 && used && *value > 0 && *value < 256 ? used : 0;
}

/* The expressions that termcap has a letter for, with a parameter pushed at
   their start. Returns the length and the letters in TO. */
static int
ic_termcap_letters (const char *s, char to[8])
{
  static const char *const forms[][2] = {
    { "%p1%{10}%/%{16}%*%p1%{10}%m%+", "%B" }, { "%p1%p1%{2}%*%-", "%D" },
  };
  int low, more, a, b;
  if (s[0] != '%' || s[1] != 'p' || !s[2])
    return 0;
  for (size_t i = 0; i < sizeof forms / sizeof *forms; i++)
    {
      size_t k = 0;
      /* The same parameter each time, whichever it is. */
      while (forms[i][0][k] && (s[k] == forms[i][0][k] || (k > 1 && s[k - 1] == 'p' && s[k] == s[2]) || k == 2))
        k++;
      if (!forms[i][0][k])
        {
          strcpy (to, forms[i][1]);
          return (int) k;
        }
    }
  if (strncmp (s + 3, s, 3) || strncmp (s + 6, "%?", 2))
    return 0;
  if (!(a = ic_constant (s + 8, &low)) || strncmp (s + 8 + a, "%>%t", 4) || !(b = ic_constant (s + 12 + a, &more))
      || strncmp (s + 12 + a + b, "%+%;", 4))
    return 0;
  to[0] = '%';
  to[1] = '>';
  to[2] = (char) low;
  to[3] = (char) more;
  to[4] = '\0';
  return 16 + a + b;
}

/* Turn the parameters into termcap's; 0 when it cannot say that. */
static int
ic_termcap_params (const char *s, struct ic_text *t, int bsd)
{
  int seen = 0, changed = 0;

  while (*s)
    {
      int p = 0, wide = 0, used = 0;
      char letters[8];
      if (*s != '%')
        {
          ic_add (t, s++, 1);
          continue;
        }
      if (s[1] == '%' || s[1] == 'i')
        {
          ic_add (t, s, 2);
          s += 2;
          continue;
        }
      if (s[1] == 'p')
        {
          p = s[2] - '0';
          if (p < 1 || p > 2)
            return 0;
          if (!seen && p == 2)
            ic_adds (t, "%r");
          seen = 1;
          if ((used = ic_termcap_letters (s, letters)))
            {
              ic_adds (t, letters);
              s += used;
              continue;
            }
          s += 3;
          /* %n and %m hold for all parameters, and are said once. */
          if (!strncmp (s, "%{96}%^", 7) || !strncmp (s, "%{127}%^", 8) || !strncmp (s, "%'`'%^", 6))
            {
              int with = s[2] == '1' ? 'm' : 'n';
              if (changed && changed != with)
                return 0;
              if (!changed)
                ic_adds (t, with == 'm' ? "%m" : "%n");
              changed = with;
              s += s[1] == '\'' ? 6 : with == 'm' ? 8 : 7;
            }
          if (*s != '%')
            continue;
          /* The next operator may take it right away. */
          if (s[1] == 'p' || s[1] == '%')
            continue;
        }
      const char *q = s + 1;
      if (*q == '0' && isdigit ((unsigned char) q[1]))
        q++;
      if ((*q == '2' || *q == '3') && q[1] == 'd')
        {
          wide = *q - '0';
          used = (int) (q + 2 - s);
        }
      if (wide)
        {
          char b[4] = { '%', (char) ('0' + wide), 0, 0 };
          ic_adds (t, b);
        }
      else if (s[1] == 'd')
        {
          ic_adds (t, "%d");
          used = 2;
        }
      else if (s[1] == 'c')
        {
          ic_adds (t, "%.");
          used = 2;
        }
      else if (s[1] == 's' && !bsd)
        {
          ic_adds (t, "%s");
          used = 2;
        }
      else if (s[1] == '\'' || s[1] == '{')
        {
          int ch, n = ic_constant (s, &ch);
          if (!n || strncmp (s + n, "%+%c", 4))
            return 0;
          const char *end = s + n;
          char c = (char) ch;
          ic_adds (t, "%+");
          ic_add (t, &c, 1);
          s = end + 4;
          continue;
        }
      else if (isalpha ((unsigned char) s[1]) && !strchr ("aeglmostuxAOPSX", s[1]))
        {
          ic_add (t, s, 2);
          used = 2;
        }
      if (!used)
        return 0;
      s += used;
    }
  return 1;
}

/* Expressions on lines of their own: those with a condition and long ones. */
static char *
ic_indented (const char *s)
{
  struct ic_text t = { 0 };
  int depth = 0, later = -1;

  ic_add (&t, "", 0);
  int whole = !strstr (s, "%?") && strlen (s) <= 52;
#define IC_LINE(level) do { if (!whole) { ic_adds (&t, "\n"); for (int k_ = 0; k_ < (level); k_++) ic_adds (&t, "\t"); } later = -1; } while (0)
  while (*s)
    {
      size_t n = (*s == '%' || *s == '\\') && s[1] ? 2 : 1;
      char op = *s == '%' ? s[1] : 0;
      if (op == '?' || op == 'p')
        IC_LINE (2 + depth);
      else if (op == 't' && depth)
        IC_LINE (2 + depth);
      else if ((op == 'e' || op == ';') && depth)
        IC_LINE (1 + depth);
      else if (later >= 0)
        IC_LINE (later);
      if (op == '\'' && s[2])
        {
          size_t k = s[2] == '\\' ? (isdigit ((unsigned char) s[3]) ? 4 : 2) : s[2] == '^' ? 2 : 1;
          if (strlen (s) > 2 + k && s[2 + k] == '\'')
            n = 3 + k;
        }
      /* Blanks have their escape here. */
      if (*s == ' ' || (n == 4 && s[2] == ' '))
        {
          ic_adds (&t, *s == ' ' ? "\\s" : "%'\\s'");
          s += n;
          continue;
        }
      ic_add (&t, s, n);
      s += n;
      if (op == '?')
        depth++;
      else if (op == ';' && depth)
        {
          depth--;
          later = 2 + depth;
        }
      else if (op == 'e' && depth && s[0] != '%' && s[strcspn (s, "%")] && s[strcspn (s, "%") + 1] == ';')
        later = 2 + depth;
    }
  return t.s;
}

/* The length of what must stay together at S: an escape or an operator. */
static size_t
ic_unit (const char *s)
{
  size_t n = 1;

  if (*s == '\\')
    return isdigit ((unsigned char) s[1]) && isdigit ((unsigned char) s[2]) ? 4 : s[1] ? 2 : 1;
  if (*s == '^' && s[1])
    return 2;
  if (*s != '%' || !s[1])
    return 1;
  if (s[1] == '{')
    return strchr (s, '}') ? (size_t) (strchr (s, '}') - s) + 1 : 2;
  if (s[1] == '\'' && s[2])
    {
      size_t k = 2 + ic_unit (s + 2);
      return s[k] == '\'' ? k + 1 : 2;
    }
  if (strchr ("pPg", s[1]))
    return s[2] ? 3 : 2;
  while (s[n] && strchr (":#. 0123456789", s[n]))
    n++;
  return s[n] ? n + 1 : n;
}

/* Every blank as an escape. */
static char *
ic_blanks (const char *s)
{
  struct ic_text t = { 0 };

  ic_add (&t, "", 0);
  for (; *s; s++)
    ic_add (&t, *s == ' ' ? "\\s" : s, *s == ' ' ? 2 : 1);
  return t.s;
}

/* Long strings on several lines. */
static char *
ic_wrapped (const char *s, int first, int width, int termcap)
{
  struct ic_text t = { 0 };
  size_t n = strlen (s), room = (size_t) (width < 32 ? 32 : width);
  room = room > (size_t) first + 8 ? room - (size_t) first + (size_t) termcap : 8;
  ic_add (&t, "", 0);
  while (n > room)
    {
      size_t k = 0;
      while (k < room)
        {
          size_t step = ic_unit (s + k);
          /* An escape does not end at the last place. */
          if (k + step + (s[k] == '\\' && !termcap) > room)
            break;
          k += step;
        }
      k = k ? k : ic_unit (s);
      ic_add (&t, s, k);
      ic_adds (&t, termcap ? "\\\n\t" : "\n\t");
      for (int i = 0; i < first; i++)
        ic_adds (&t, " ");
      s += k;
      n -= k;
    }
  ic_adds (&t, s);
  return t.s;
}

struct ic_key { const char *key, *name; const struct ti_value *v; int type, number; };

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

/* May NAME be shown with this style? */
static int
ic_in_subset (const struct ti_name *n, const struct ti_style *s)
{
  const char *set = s->subset;
  if (!strncmp (n->name, "OT", 2) && s->form == 'I' && !s->extended && s->sort != 'l' && !(set && !strcmp (set, "BSD")))
    return 0;
  if (!set)
    return 1;
  char c = !strcmp (set, "SVr1") || !strcmp (set, "Ultrix") ? 's' : !strcmp (set, "HP") ? 'h' : !strcmp (set, "AIX") ? 'a' : !strcmp (set, "BSD") ? 'b' : 0;
  return !c || strchr (n->subsets, c) != NULL;
}

/* Names of one system that its own subset does show. */
static int
ic_kept (int i, const char *subset)
{
  const char *name = ti_name (i)->name;
  if (!strcmp (subset, "AIX"))
    return !strncmp (name, "box", 3);
  return (!strcmp (name, "meml") || !strcmp (name, "memu"))
         && strcmp (subset, "SVr1") && strcmp (subset, "Ultrix") && strcmp (subset, "BSD");
}

/* The capabilities of one type in their order. */
static struct ic_key *
ic_keys (const struct ti_entry *e, const struct ti_style *s, int type, size_t *count)
{
  static const int base[4] = { 0, TI_BOOLS, TI_STR0, TI_ALL };
  char sort = s->sort ? s->sort : s->form == 'L' ? 'l' : s->form == 'C' ? 'c' : 'i';
  struct ic_key *key = xmalloc ((size_t) (base[type + 1] - base[type]) * sizeof *key + (e->next + 1) * sizeof *key);
  size_t n = 0;

  for (int i = base[type]; i < base[type + 1]; i++)
    {
      const struct ti_name *name = ti_name (i);
      if (e->v[i].state == TI_ABSENT || !ic_in_subset (name, s)
          || (s->subset && s->form == 'I' && !s->extended && ic_obsolete (i) && !ic_kept (i, s->subset)))
        continue;
      key[n].key = sort == 'l' ? name->longname : sort == 'c' ? name->code : name->name;
      key[n].name = ic_shown_name (name, s->form);
      key[n].v = &e->v[i];
      key[n].type = type;
      key[n++].number = i;
    }
  if (sort != 'd')
    qsort (key, n, sizeof *key, ic_by_key);
  /* The values with names of their own keep the order of the file; termcap
     has none of them unless all is asked for. */
  if (s->extended && (s->form != 'C' || !s->subset))
    for (size_t i = 0; i < e->next; i++)
      if (e->ext[i].type == type && e->ext[i].v.state != TI_ABSENT && (s->form != 'C' || type != TI_STR || strlen (e->ext[i].name) <= 2))
        {
          key[n].key = key[n].name = e->ext[i].name;
          key[n].v = &e->ext[i].v;
          key[n].type = type;
          key[n++].number = -1;
        }
  *count = n;
  return key;
}

/* Does this capability take parameters? */
static int
ic_has_params (int number)
{
  static const char *const names[] = {
    "birep", "chr", "cpi", "csnm", "csr", "cub", "cud", "cuf", "cup", "cuu", "cvr", "cwin",
    "dch", "defc", "dial", "dispc", "dl", "ech", "hpa", "ich", "il", "indn", "initc",
    "initp", "lpi", "mc5p", "mrcup", "pfkey", "pfloc", "pfx", "pfxl", "pln", "qdial", "rep",
    "rin", "scp", "scs", "scsd", "setab", "setaf", "setb", "setcolor", "setf", "sgr", "sgr1",
    "slength", "slines", "smgbp", "smglp", "smglr", "smgrp", "smgtb", "smgtp", "tsl", "u6",
    "vpa", "wind", "wingo", "mvpa", "u0", "u1", "u2",
    "u3", "u4", "u5", "u7", "u8", "u9",
    "colornm", "getm", "kHLP", "kHOM", "kIC", "kLFT", "rcsd", "sclk"
  };
  if (number < 0)
    return 1;
  for (size_t i = 0; i < sizeof names / sizeof *names; i++)
    if (!strcmp (names[i], ti_name (number)->name))
      return 1;
  return 0;
}

/* NAME=VALUE as it is shown, or NULL when it is left out. */
static char *
ic_capability (const struct ic_key *k, const struct ti_style *s)
{
  struct ic_text t = { 0 };
  char number[24];

  ic_adds (&t, k->name);
  if (k->v->state == TI_CANCELLED)
    ic_adds (&t, "@");
  else if (k->type == TI_NUM)
    {
      sprintf (number, s->form != 'C' && ic_near_power (k->v->num) ? "#%#x" : "#%d", k->v->num);
      ic_adds (&t, number);
    }
  else if (k->type == TI_STR)
    {
      char *text = s->literals ? ic_literals (k->v->str, s->literals) : savestring (k->v->str), *shown, *more = NULL;
      char form = s->form;
      const char *prefix = "";
      if (k->number == TI_ACSC)
        ic_sort_pairs (text);
      if (form == 'C')
        {
          struct ic_text c = { 0 }, d = { 0 };
          char *copy = savestring (text);
          ic_add (&c, "", 0);
          ic_add (&d, "", 0);
          ic_termcap_delay (&c, copy);
          if (!ic_has_params (k->number))
            {
              ic_adds (&c, copy);
              free (text);
              text = c.s;
            }
          else if (ic_termcap_params (ic_only_indexed (copy), &d, s->bsd))
            {
              ic_adds (&c, d.s);
              free (text);
              text = c.s;
            }
          else
            {
              free (c.s);
              if (s->no_dots)
                {
                  free (d.s);
                  free (copy);
                  free (text);
                  free (t.s);
                  return NULL;
                }
              prefix = "..";
              form = 'D';
            }
          free (d.s);
          free (copy);
        }
      shown = bashos_ti_escape (text, form == 'C' && s->bsd ? 'K' : form == 'I' && s->plain ? 'L' : form);
      if (s->indent && s->form != 'C' && k->type == TI_STR)
        {
          more = ic_indented (shown);
          free (shown);
          shown = more;
        }
      if (s->wrap && !*prefix && !strchr (shown, '\n'))
        {
          /* In termcap a colon stands before the name. */
          int first = (int) t.n + 1 + (form == 'C');
          more = ic_blanks (shown);
          if (strlen (more) + (size_t) first > (size_t) s->width)
            {
              free (shown);
              shown = ic_wrapped (more, first, s->width, s->form == 'C');
            }
          free (more);
        }
      ic_adds (&t, "=");
      ic_adds (&t, shown);
      free (text);
      free (shown);
      if (*prefix)
        {
          char *all = xmalloc (t.n + 3);
          sprintf (all, "%s%s", prefix, t.s);
          free (t.s);
          return all;
        }
    }
  return t.s;
}

static void
ic_print_body (const struct ti_entry *e, const struct ti_style *s, FILE *to)
{
  struct ic_out o = { s, to, 0, 0, 0 };
  const char *after = s->form == 'C' ? ":" : ",";

  const char *next = !s->width ? "" : s->form == 'C' ? "\\\n" : "\n";

  /* A colon would end the names of termcap. */
  for (const char *p = e->names; *p; p++)
    putc (*p == ':' && s->form == 'C' ? '=' : *p, to);
  fputs (after, to);
  for (int k = 0; k < 3; k++)
    {
      size_t n;
      struct ic_key *key = ic_keys (e, s, k, &n);
      for (size_t i = 0, begun = 0; i < n; i++)
        {
          char *text = ic_capability (&key[i], s);
          if (!text)
            continue;
          fputs (next, to);
          next = "";
          if (!begun++)
            ic_break (&o);
          ic_item (&o, text);
          free (text);
        }
      free (key);
    }
  for (size_t i = 0; i < e->nuse; i++)
    {
      char *text = xmalloc (strlen (e->use[i].name) + 5);
      sprintf (text, "%s=%s", s->form == 'C' ? "tc" : "use", e->use[i].name);
      fputs (next, to);
      next = "";
      ic_item (&o, text);
      free (text);
    }
  if (o.col || !s->width || *next)
    putc ('\n', to);
}

static size_t
ic_try (const struct ti_entry *e, const struct ti_style *s, char **text)
{
  size_t n = 0;
  FILE *f = open_memstream (text, &n);
  ic_print_body (e, s, f);
  fclose (f);
  /* The last line's end does not count. */
  return n ? n - 1 : 0;
}

int
bashos_ti_first_name (const char *names)
{
  return (int) strcspn (names, "|");
}

/* Do the line-drawing characters stand for themselves? */
static int
ic_usual_acs (const char *acs)
{
  for (; acs[0] && acs[1]; acs += 2)
    if (strchr ("jklmnqtuvwx", acs[0]) && acs[0] != acs[1])
      return 0;
  return 1;
}

/* A character set unlike the usual one cannot be told in termcap. */
static int
ic_drop_acs (struct ti_entry *e, FILE *to)
{
  if (e->v[TI_ACSC].state != TI_SET || ic_usual_acs (e->v[TI_ACSC].str))
    return 0;
  fprintf (to, "# (rmacs/smacs removed for consistency)\n");
  e->v[TI_SMACS].state = e->v[TI_RMACS].state = TI_ABSENT;
  return 1;
}

/* Settle "me" of C, a changed copy of E, for the rmacs that it has now. */
static void
ic_termcap_reset (struct ti_entry *c, const struct ti_entry *e, char **me)
{
  struct ti_entry now = *c;
  if (c->v[TI_SGR0].state != TI_SET)
    return;
  now.v[TI_SGR0] = e->v[TI_SGR0];
  now.v[TI_SGR] = e->v[TI_SGR];
  char *s = ic_plain_sgr0 (&now);
  free (*me);
  c->v[TI_SGR0].str = *me = s;
}

static struct ti_value *
ic_function_key (struct ti_entry *e, int number)
{
  char name[16];
  sprintf (name, "kf%d", number);
  for (int i = TI_STR0; i < TI_ALL; i++)
    if (!strcmp (ti_name (i)->name, name))
      return &e->v[i];
  return NULL;
}

void
bashos_ti_print (const struct ti_entry *e, const struct ti_style *style, FILE *to)
{
  struct ti_style s = *style;
  struct ti_entry c = *e;
  char *text = NULL, *me = NULL, empty[] = "";

  if (s.form == 'C')
    {
      /* Names of termcap that stand for others. */
      struct ti_value *i2 = &c.v[TI_OTI2], *rs = &c.v[TI_OTRS];
      if (i2->state == TI_ABSENT && c.v[TI_IS3].state == TI_SET)
        {
          *i2 = c.v[TI_IS3];
          c.v[TI_IS3].state = TI_ABSENT;
        }
      if (rs->state != TI_SET && c.v[TI_RS1].state != TI_SET && c.v[TI_RS3].state != TI_SET && c.v[TI_RS2].state == TI_SET)
        {
          *rs = c.v[TI_RS2];
          c.v[TI_RS2].state = TI_ABSENT;
        }
      /* What only repeats the reset string is left out. */
      static const int repeat[] = { TI_RS2, TI_IS3 };
      for (size_t i = 0; i < 2; i++)
        if (rs->state == TI_SET && c.v[repeat[i]].state == TI_SET && !strcmp (rs->str, c.v[repeat[i]].str))
          c.v[repeat[i]].state = TI_ABSENT;
      if ((c.v[TI_ICH1].state == TI_SET || c.v[TI_ICH].state == TI_SET) && c.v[TI_SMIR].state == TI_ABSENT)
        {
          c.v[TI_SMIR] = (struct ti_value) { TI_SET, 0, empty };
          if (c.v[TI_RMIR].state == TI_ABSENT)
            c.v[TI_RMIR] = c.v[TI_SMIR];
        }
      c.v[TI_OTNL].state = c.v[TI_NEL].state == TI_SET && !strcmp (c.v[TI_NEL].str, "\n") ? TI_SET : TI_ABSENT;
      if (c.v[TI_OTUG].state == TI_ABSENT && c.v[TI_SMUL].state == TI_SET)
        c.v[TI_OTUG] = c.v[TI_XMC];
      if (c.v[TI_SGR0].state == TI_SET)
        ic_termcap_reset (&c, e, &me);
    }
  size_t n;

  n = ic_try (&c, &s, &text);
  if (s.subset && (s.form != 'C' || s.unlimited || n <= 1023) && ic_drop_acs (&c, to))
    {
      if (s.form == 'C')
        ic_termcap_reset (&c, e, &me);
      free (text);
      n = ic_try (&c, &s, &text);
    }
  if (s.form == 'C' && !s.unlimited && n > 1023)
    {
      static const char why[] = "removed to fit entry within 1023 bytes";
      free (text);
      s.no_dots = 1;
      fprintf (to, "# (untranslatable capabilities %s)\n", why);
      n = ic_try (&c, &s, &text);
      /* They were never there, but -x names those that termcap could name. */
      for (size_t i = 0; s.extended && n > 1023 && i < c.next; i++)
        if (c.ext[i].type == TI_STR && c.ext[i].v.state == TI_SET && strlen (c.ext[i].name) <= 2)
          fprintf (to, "# (%s %s)\n", c.ext[i].name, why);
      int strings = 0;
      for (size_t i = 0; s.extended && i < c.next; i++)
        strings |= c.ext[i].type == TI_STR && c.ext[i].v.state == TI_SET;
      if (n > 1023 && c.v[TI_SGR].state == TI_SET)
        {
          free (text);
          /* With extended strings nothing is said of it. */
          if (!strings)
            fprintf (to, "# (sgr %s)\n", why);
          c.v[TI_SGR].state = TI_ABSENT;
          n = ic_try (&c, &s, &text);
        }
      /* acsc goes together with them, even when that would do. */
      if (n > 1023 && ic_drop_acs (&c, to))
        ic_termcap_reset (&c, e, &me);
      if (n > 1023 && c.v[TI_ACSC].state == TI_SET)
        {
          free (text);
          fprintf (to, "# (acsc %s)\n", why);
          c.v[TI_ACSC].state = TI_ABSENT;
          n = ic_try (&c, &s, &text);
        }
      if (n > 1023)
        {
          free (text);
          fprintf (to, "# (terminfo-only capabilities suppressed to fit entry within 1023 bytes)\n");
          s.subset = "BSD";
          n = ic_try (&c, &s, &text);
        }
      /* A key that goes takes its text off the length, not its line. */
      size_t left = n > 1023 ? n + 2 : 0;
      for (int f = 63, told = 0; left > 1023 && f >= 0; f--)
        {
          struct ti_value *v = ic_function_key (&c, f);
          if (!v || v->state != TI_SET)
            continue;
          if (!told++)
            fprintf (to, "# (some function-key capabilities suppressed to fit entry within 1023 bytes)\n");
          /* Counted as in terminfo, though the text is that of termcap. */
          char *item = bashos_ti_escape (v->str, s.bsd ? 'K' : 'I');
          size_t length = strlen (item) + 4;
          free (item);
          size_t before = n;
          free (text);
          v->state = TI_ABSENT;
          n = ic_try (&c, &s, &text);
          /* Those above the tenth were not in the text. */
          if (n < before)
            left -= length < left ? length : left;
        }
      if (n > 1023)
        {
          fprintf (to, "# WARNING: this entry, %zu bytes long, may core-dump older termcap libraries!\n", n);
          if (!s.me)
            fflush (to);
          fprintf (stderr, "%s: %.*s entry is %zu bytes long\n", s.me ? s.me : "infocmp", bashos_ti_first_name (e->names), e->names, n);
        }
    }
  fputs (text, to);
  free (text);
  free (me);
}

void
bashos_ti_dump (const unsigned char *data, size_t len, int how, FILE *to)
{
  static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  int one_line = how & 4, col = 0;
  if (how & 1)
    {
      col = fprintf (to, "hex:");
      for (size_t i = 0; i < len; i++)
        {
          if (!one_line && col >= 60)
            {
              putc ('\n', to);
              col = 0;
            }
          col += fprintf (to, "%02X", data[i]);
        }
      if (!one_line && col >= 60)
        {
          putc ('\n', to);
          col = -1;
        }
      putc ('\n', to);
    }
  if (how & 2)
    {
      /* The line goes on counting after the hexadecimal form. */
      col = fprintf (to, "b64:") + (how & 1 ? col + 1 + !(col % 4) : 0);
      for (size_t i = 0; i < len; i += 3)
        {
          unsigned v = (unsigned) data[i] << 16 | (i + 1 < len ? (unsigned) data[i + 1] << 8 : 0) | (i + 2 < len ? data[i + 2] : 0u);
          char b[4] = { digits[v >> 18], digits[v >> 12 & 63], i + 1 < len ? digits[v >> 6 & 63] : '=', i + 2 < len ? digits[v & 63] : '=' };
          for (int k = 0; k < 4; k++)
            {
              if (!one_line && col >= 60)
                {
                  putc ('\n', to);
                  col = 0;
                }
              putc (b[k], to);
              col++;
            }
        }
      putc ('\n', to);
    }
}

/* ---- comparing ---- */

struct ic_options {
  struct ti_style style;
  int long_order, tables, initializer, dump, ignore_delays, reports, use, literal_width;
  const char *first_dir, *other_dir;
};

/* Without delays when asked. */
static char *
ic_undelayed (const char *s)
{
  char *r = savestring (s), *put = r;
  while (*s)
    {
      size_t n = s[0] == '$' && s[1] == '<' ? strspn (s + 2, "0123456789.*/") : 0;
      if (n && s[2 + n] == '>')
        s += n + 3;
      else
        *put++ = *s++;
    }
  *put = '\0';
  return r;
}

static int
ic_same (const struct ti_value *a, const struct ti_value *b, int type, const struct ic_options *o)
{
  if (a->state != b->state)
    return !o->style.quiet && a->state != TI_SET && b->state != TI_SET;
  if (a->state != TI_SET || type == TI_BOOL)
    return 1;
  if (type == TI_NUM)
    return a->num == b->num;
  if (!strcmp (a->str, b->str))
    return 1;
  if (!o->ignore_delays)
    return 0;
  char *x = ic_undelayed (a->str), *y = ic_undelayed (b->str);
  int same = !strcmp (x, y);
  free (x);
  free (y);
  return same;
}

static void
ic_show_value (const struct ti_value *v, int type, const struct ic_options *o, int sorted)
{
  if (type == TI_BOOL && (!o->style.quiet || v->state != TI_CANCELLED))
    fputs (v->state == TI_SET ? "T" : "F", stdout);
  else if (v->state != TI_SET)
    fputs (!o->style.quiet ? "NULL" : v->state == TI_ABSENT ? "-" : "@", stdout);
  else if (type == TI_NUM)
    printf ("%d", v->num);
  else
    {
      char *copy = savestring (v->str), *s;
      if (sorted)
        ic_sort_pairs (copy);
      s = bashos_ti_escape (copy, o->style.form == 'I' ? 'I' : 'L');
      free (copy);
      printf ("'%s'", s);
      free (s);
    }
}

static const struct ti_value *
ic_value (const struct ti_entry *e, const struct ic_key *k)
{
  static const struct ti_value none;
  if (k->number >= 0)
    return &e->v[k->number];
  for (size_t i = 0; i < e->next; i++)
    if (e->ext[i].type == k->type && !strcmp (e->ext[i].name, k->name))
      return &e->ext[i].v;
  return &none;
}

/* Report HOW ('d', 'c' or 'n') the entries differ. */
static void
ic_compare (struct ti_entry *e, size_t n, int how, const struct ic_options *o)
{
  static const char *const title[] = { "booleans", "numbers", "strings" };
  struct ti_entry all;
  struct ti_style s = o->style;

  s.subset = NULL;
  if (o->long_order && !s.sort)
    s.sort = 'l';
  printf ("comparing %s to ", e[0].asked);
  for (size_t i = 1; i < n; i++)
    printf ("%s%s", i > 1 ? ", " : "", e[i].asked);
  puts (".");
  /* An entry with every name, only for the order. */
  memset (&all, 0, sizeof all);
  all.names = savestring ("");
  for (int i = 0; i < TI_ALL; i++)
    all.v[i].state = TI_SET;
  for (size_t i = 0; i < n; i++)
    for (size_t j = 0; j < e[i].next; j++)
      bashos_ti_ext (&all, e[i].ext[j].name, e[i].ext[j].type, 1)->v.state = TI_SET;
  if (all.next > 1)
    qsort (all.ext, all.next, sizeof *all.ext, ic_by_ext_name);
  for (int type = 0; type < 3; type++)
    {
      size_t count;
      struct ic_key *key = ic_keys (&all, &s, type, &count);
      if (!s.quiet)
        printf ("    comparing %s.\n", title[type]);
      for (size_t i = 0; i < count; i++)
        {
          const struct ti_value *a = ic_value (&e[0], &key[i]);
          if (!s.extended && key[i].number >= TI_STR0 + 411)
            continue;
          if (how == 'n')
            {
              if (type == TI_BOOL)      /* one that is not there is just false */
                break;
              int found = 0;
              for (size_t j = 0; j < n; j++)
                found |= ic_value (&e[j], &key[i])->state == TI_SET;
              if (!found)
                printf ("\t!%s.\n", key[i].name);
              continue;
            }
          const struct ti_value *b = ic_value (&e[1], &key[i]);
          if (how == 'd' && !ic_same (a, b, type, o))
            {
              printf ("\t%s: ", key[i].name);
              ic_show_value (a, type, o, key[i].number == TI_ACSC);
              fputs (type == TI_BOOL && !s.quiet ? ":" : ", ", stdout);
              ic_show_value (b, type, o, key[i].number == TI_ACSC);
              puts (".");
            }
          int common = how == 'c';
          for (size_t j = 1; j < n && common; j++)
            common = ic_same (a, ic_value (&e[j], &key[i]), type, o);
          if (common && (type == TI_BOOL || a->state == TI_SET
                                                        || (type != TI_BOOL && a->state == TI_CANCELLED && b->state == TI_CANCELLED)))
            {
              printf ("\t%s= ", key[i].name);
              if (type == TI_STR && a->state == TI_CANCELLED)
                fputs ("''", stdout);
              else
                ic_show_value (a, type, o, key[i].number == TI_ACSC);
              puts (".");
            }
        }
      free (key);
    }
  if (how == 'n')
    puts ("\t!use.");
  bashos_ti_free (&all);
}

/* The first entry told with "use=" of the others. */
static void
ic_relative (struct ti_entry *e, size_t n, const struct ic_options *o)
{
  struct ti_entry *a = &e[0];
  for (size_t i = 1; i < n; i++)
    for (size_t j = 0; j < e[i].next; j++)
      bashos_ti_ext (a, e[i].ext[j].name, e[i].ext[j].type, 1);
  for (size_t i = 0; i < TI_ALL + a->next; i++)
    {
      int type = i < TI_ALL ? ti_type ((int) i) : a->ext[i - TI_ALL].type;
      struct ti_value *v = i < TI_ALL ? &a->v[i] : &a->ext[i - TI_ALL].v;
      struct ic_key k = { NULL, i < TI_ALL ? NULL : a->ext[i - TI_ALL].name, NULL, type, i < TI_ALL ? (int) i : -1 };
      const struct ti_value *first = NULL;
      int cancelled = 0;
      for (size_t j = 1; j < n && !first; j++)
        {
          const struct ti_value *w = ic_value (&e[j], &k);
          if (w->state == TI_CANCELLED)
            cancelled = 1;
          else if (w->state == TI_SET)
            first = w;
        }
      if (first && cancelled)
        {
          /* The first of them took it away from the others. */
          if (v->state != TI_SET)
            v->state = TI_ABSENT;
          continue;
        }
      if (!first)
        continue;
      if (v->state != TI_SET)
        v->state = TI_CANCELLED;
      else if (ic_same (v, first, type, o))
        v->state = TI_ABSENT;
    }
  for (size_t i = 1; i < n; i++)
    {
      a->use = xrealloc (a->use, (a->nuse + 1) * sizeof *a->use);
      memset (&a->use[a->nuse], 0, sizeof *a->use);
      a->use[a->nuse++].name = savestring (e[i].asked);
    }
  bashos_ti_print (a, &o->style, stdout);
}

/* ---- tables in C ---- */

static void
ic_c_string (const char *s)
{
  putchar ('"');
  for (; *s; s++)
    if (*s >= ' ' && *s < 0177 && *s != '"' && *s != '\\')
      putchar (*s);
    else
      printf ("\\%03o", (unsigned char) *s);
  putchar ('"');
}

static void
ic_c_value (const char *id, const char *name, const struct ti_value *v, int type)
{
  if (type == TI_BOOL)
    fputs (v->state == TI_SET ? "TRUE" : v->state == TI_CANCELLED ? "CANCELLED_BOOLEAN" : "FALSE", stdout);
  else if (v->state != TI_SET)
    fputs (type == TI_NUM ? (v->state == TI_ABSENT ? "ABSENT_NUMERIC" : "CANCELLED_NUMERIC")
           : v->state == TI_ABSENT ? "ABSENT_STRING" : "CANCELLED_STRING", stdout);
  else if (type == TI_NUM)
    printf ("%d", v->num);
  else
    printf ("%s_s_%s", id, name);
  puts (",");
}

static int
ic_pad (const char *id)
{
  int n = 17 - (int) strlen (id);
  return n > 0 ? n : 0;
}

static void
ic_tables (const struct ti_entry *e, const struct ic_options *o)
{
  static const char *const kind[] = { "char %s_bool", "short %s_number", "char * %s_string" };
  static const int base[4] = { 0, TI_BOOLS, TI_STR0, TI_ALL };
  char *id = xmalloc (strlen (e->names) + 1);
  size_t next[3] = { 0, 0, 0 };

  sprintf (id, "%.*s", bashos_ti_first_name (e->names), e->names);
  for (char *p = id; *p; p++)
    if (!isalnum ((unsigned char) *p))
      *p = '_';
  if (o->style.extended)
    for (size_t i = 0; i < e->next; i++)
      next[e->ext[i].type]++;
  if (o->initializer)
    {
      int any = next[0] + next[1] + next[2] != 0;
      printf ("\t{\n\t\t%s_alias_data,\n\t\t(char *)0,\t/* pointer to string table */\n"
              "\t\t%s_bool_data,\n\t\t%s_number_data,\n\t\t%s_string_data,\n#if NCURSES_XNAMES\n"
              "\t\t(char *)0,\t/* pointer to extended string table */\n", id, id, id, id);
      if (any)
        printf ("\t\t%s_string_ext_data,\t/* ...corresponding names */\n", id);
      else
        puts ("\t\t(char **)0,\t/* ...corresponding names */");
      printf ("\t\t%zu,\t\t/* count total Booleans */\n\t\t%zu,\t\t/* count total Numbers */\n"
              "\t\t%zu,\t\t/* count total Strings */\n\t\t%zu,\t\t/* count extensions to Booleans */\n"
              "\t\t%zu,\t\t/* count extensions to Numbers */\n\t\t%zu,\t\t/* count extensions to Strings */\n"
              "#endif /* NCURSES_XNAMES */\n\t}\n",
              TI_BOOLS + next[0], TI_NUMS + next[1], TI_STRS + next[2], next[0], next[1], next[2]);
    }
  if (o->tables)
    {
      printf ("\nstatic char %s_alias_data[] = \"%s\";\n\n", id, e->names);
      for (int i = TI_STR0; i < TI_ALL; i++)
        if (e->v[i].state == TI_SET)
          {
            printf ("static char %s_s_%-*s[] = ", id, ic_pad (id), ti_name (i)->name);
            ic_c_string (e->v[i].str);
            puts (";");
          }
      if (o->style.extended)
        for (size_t i = 0; i < e->next; i++)
          if (e->ext[i].type == TI_STR && e->ext[i].v.state == TI_SET)
            {
              printf ("static char %s_s_%-*s[] = ", id, ic_pad (id), e->ext[i].name);
              ic_c_string (e->ext[i].v.str);
              puts (";");
            }
      putchar ('\n');
      for (int k = 0; k < 3; k++)
        {
          printf ("static ");
          printf (kind[k], id);
          puts ("_data[] = {");
          for (int i = base[k]; i < base[k + 1]; i++)
            {
              printf ("\t/* %3d: %-8s */\t", i - base[k], ti_name (i)->name);
              ic_c_value (id, ti_name (i)->name, &e->v[i], k);
            }
          int at = base[k + 1] - base[k];
          if (o->style.extended)
            for (size_t i = 0; i < e->next; i++)
              if (e->ext[i].type == k)
                {
                  printf ("\t/* %3d: %-8s */\t", at++, e->ext[i].name);
                  ic_c_value (id, e->ext[i].name, &e->ext[i].v, k);
                }
          puts ("};");
        }
      if (next[0] + next[1] + next[2])
        {
          int at[3] = { TI_BOOLS, TI_NUMS, TI_STRS };
          printf ("static char * %s_string_ext_data[] = {\n", id);
          for (int k = 0; k < 3; k++)
            for (size_t i = 0; i < e->next; i++)
              if (e->ext[i].type == k)
                {
                  printf ("\t/* %3d: %s */\t", at[k]++, k == 0 ? "bool" : k == 1 ? "num" : "str");
                  ic_c_string (e->ext[i].name);
                  puts (",");
                }
          puts ("};");
        }
    }
  free (id);
}

/* ---- the command ---- */

static void
ic_usage (void)
{
  fputs ("Usage: infocmp [options] [-A directory] [-B directory] [termname...]\n"
         "Options:\n"
         "  -I, -L, -C, -K  terminfo names, long names, termcap, termcap for BSD\n"
         "  -r              with -C: also names that BSD does not know\n"
         "  -d, -c, -n      compare: what differs, what is the same, what none has\n"
         "  -u              tell the first terminal by \"use=\" of the others\n"
         "  -0, -1, -w N    all on one line, one item a line, or N columns\n"
         "  -W, -f, -T      wrap long strings, indent expressions, no size limit\n"
         "  -g, -G          character constants as numbers, numbers as characters\n"
         "  -s [d|i|l|c]    order: database, name, long name, termcap name\n"
         "  -R NAME         only what SVr1, Ultrix, HP, AIX or BSD know\n"
         "  -x, -t, -q      also user-defined names, no comments, short reports\n"
         "  -p              ignore delays when comparing\n"
         "  -A DIR, -B DIR  database of the first terminal, of the others\n"
         "  -Q N            the compiled form: 1 hexadecimal, 2 base64, 3 both\n"
         "  -E, -e          tables for C, the initializer for C\n"
         "  -D, -V, -v N    list databases, print the version, tell more\n", stderr);
}

static int
ic_count (const char *s, int *n)
{
  char *end;
  long v = strtol (s, &end, 0);
  if (*end || end == s)
    {
      fprintf (stderr, "Expected a number, not \"%s\"\n", s);
      return -1;
    }
  *n = (int) v;
  return 0;
}

int
infocmp_builtin (WORD_LIST *list)
{
  struct ic_options o;
  struct ti_entry *e = NULL;
  size_t n = 0, room = 0;
  int status = 1, how = 0, verbose = 0, number;

  if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help ("infocmp"))
    return EXECUTION_SUCCESS;
  memset (&o, 0, sizeof o);
  o.style.form = 'I';
  o.style.width = 60;
  clearerr (stdout);
  WORD_LIST *names = NULL;
  for (; list; list = list->next)
    {
      if (list->word->word[0] != '-' || !list->word->word[1])
        {
          names = make_word_list (list->word, names);
          continue;
        }
      if (!strcmp (list->word->word, "--"))
        {
          list = list->next;
          break;
        }
      for (const char *p = list->word->word + 1; *p; p++)
        {
          const char *arg = NULL;
          if (strchr ("ABQRsvw", *p))
            {
              if (p[1])
                arg = p + 1;
              else if (list->next)
                {
                  list = list->next;
                  arg = list->word->word;
                }
              else
                {
                  fprintf (stderr, "infocmp: option requires an argument -- '%c'\n", *p);
                  ic_usage ();
                  return EXECUTION_FAILURE;
                }
            }
          switch (*p)
            {
            case '0': o.style.width = 0; break;
            case '1': o.style.width = 1; break;
            case 'A': o.first_dir = arg; break;
            case 'B': o.other_dir = arg; break;
            case 'C': case 'K':
              o.style.form = 'C';
              o.style.bsd |= *p == 'K';
              o.style.subset = "BSD";
              break;
            case 'D':
              {
                char **dirs;
                size_t count = bashos_ti_dirs (&dirs);
                for (size_t i = 0; i < count; i++)
                  {
                    struct stat st;
                    if (stat (dirs[i], &st) == 0 && S_ISDIR (st.st_mode))
                      puts (dirs[i]);
                    free (dirs[i]);
                  }
                free (dirs);
                return sh_chkwrite (EXECUTION_SUCCESS);
              }
            case 'E': o.tables = 1; break;
            case 'e': o.initializer = 1; break;
            case 'F': case 'i':
              fprintf (stderr, "infocmp: option -%c is not supported here\n", *p);
              return EXECUTION_FAILURE;
            case 'I': o.style.form = 'I'; o.style.subset = NULL; o.long_order = 1; break;
            case 'l': o.style.form = 'I'; break;
            case 'L': o.style.form = 'L'; break;
            case 'Q':
              if (ic_count (arg, &number) < 0)
                return EXECUTION_FAILURE;
              o.dump = number;
              break;
            case 'R': o.style.subset = arg; break;
            case 'T': o.style.unlimited = 1; break;
            case 'U': break;
            case 'V':
              puts ("ncurses 6.5.20250216");
              return sh_chkwrite (EXECUTION_SUCCESS);
            case 'W': o.style.wrap = 1; break;
            case 'a': o.style.extended = 1; break;
            case 'c': case 'd': case 'n': how = *p; break;
            case 'f': o.style.indent = 1; break;
            case 'g': o.style.literals = 'n'; break;
            case 'G': o.style.literals = 'c'; break;
            case 'p': o.ignore_delays = 1; break;
            case 'q': o.style.quiet = 1; break;
            case 'r': o.style.subset = NULL; break;
            case 's':
              if (!*arg || !strchr ("dilc", *arg))
                {
                  fputs ("infocmp: unknown sort mode\n", stderr);
                  return EXECUTION_FAILURE;
                }
              o.style.sort = *arg;
              break;
            case 't': o.style.no_dots = 1; break;
            case 'u': how = 'u'; break;
            case 'v':
              if (ic_count (arg, &verbose) < 0)
                return EXECUTION_FAILURE;
              break;
            case 'w':
              if (ic_count (arg, &number) < 0)
                return EXECUTION_FAILURE;
              o.style.width = number > 0 ? number : 1;
              break;
            case 'x': o.style.extended = 1; break;
            default:
              fprintf (stderr, "infocmp: invalid option -- '%c'\n", *p);
              ic_usage ();
              return EXECUTION_FAILURE;
            }
          if (arg)
            break;
        }
    }

  for (; list; list = list->next)
    names = make_word_list (list->word, names);
  WORD_LIST *given = list = REVERSE_LIST (names, WORD_LIST *);
  SHELL_VAR *term = find_variable ("TERM");
  const char *type = term && exported_p (term) ? value_cell (term) : NULL;
  /* TERM stands for what is missing. */
  int own = !list || (how && !list->next);
  while (list || own)
    {
      const char *name = list ? list->word->word : type;
      if (list)
        list = list->next;
      else
        own = 0;
      if (!name)
        break;
      if (n == room)
        e = xrealloc (e, (room += 8) * sizeof *e);
      if (bashos_ti_find (n ? o.other_dir : o.first_dir, name, o.style.extended, &e[n]) < 0)
        {
          fflush (stdout);
          fprintf (stderr, "infocmp: error: no match in terminfo database for terminal type \"%s\"\n", name);
          goto done;
        }
      e[n].asked = name;
      n++;
    }
  if (!n)
    {
      fputs ("infocmp: environment variable TERM not set\n", stderr);
      goto done;
    }
  if (o.long_order && !o.style.sort && o.style.form == 'I')
    o.style.sort = 'l';
  status = 0;
  if (!how && n > 1)
    how = 'd';
  if (o.tables || o.initializer)
    ic_tables (&e[0], &o);
  else if (o.dump & 3)
    {
      unsigned char *data;
      size_t len;
      if (!o.style.quiet)
        printf ("#\tReconstructed via infocmp from file: %s\n", e[0].from);
      if (bashos_ti_encode (&e[0], o.style.extended, &data, &len) == 0)
        {
          bashos_ti_dump (data, len, (o.dump & 3) | (o.style.width ? 0 : 4), stdout);
          free (data);
        }
    }
  else if (how == 'u')
    ic_relative (e, n, &o);
  else if (!how)
    {
      if (!o.style.quiet)
        printf ("#\tReconstructed via infocmp from file: %s\n", e[0].from);
      bashos_ti_print (&e[0], &o.style, stdout);
    }
  else
    ic_compare (e, n, how, &o);
done:
  while (given)
    {
      WORD_LIST *next = given->next;
      free (given);
      given = next;
    }
  for (size_t i = 0; i < n; i++)
    bashos_ti_free (&e[i]);
  free (e);
  fflush (stderr);
  return status ? status : sh_chkwrite (EXECUTION_SUCCESS);
}

char *infocmp_doc[] = {
  "Print or compare descriptions of terminals.",
  "",
  "Without options, print the compiled description of TERMINAL, or of the",
  "terminal in TERM, as source for tic. With several, show how they differ.",
  "",
  "Options:",
  "  -1, -0, -w N     one item a line, all on one line, or lines of N columns",
  "  -C, -L, -x       as termcap, with long names, also user-defined names",
  "  -d, -c, -n       what differs, what is the same, what none has",
  "  -u               tell the first terminal by \"use=\" of the others",
  "  -A DIR, -B DIR   where to look for the first and for the others",
  "  -D, -V           list the databases, print the version",
  "",
  "Exit Status:",
  "Returns success unless a terminal is not found or an option is wrong.",
  (char *) NULL
};

struct builtin infocmp_struct = {
  "infocmp", infocmp_builtin, BUILTIN_ENABLED, infocmp_doc,
  "infocmp [-01cCdDeEfgGIKlLnpqrtTuUVWx] [-A DIR] [-B DIR] [-Q N] [-R SUBSET] [-s KEY] [-v N] [-w N] [TERMINAL...]", 0
};
