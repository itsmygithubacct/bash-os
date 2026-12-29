/* SPDX-License-Identifier: MIT */
/* infocmp.c - print and compare descriptions of terminals.
 *
 * Compiled entries and C tables were written from infocmp(1), terminfo(5) and term(5) and from what the program of
 * ncurses 6.5 prints. The text of entries (common/terminfo-print.h), comparing and explaining them
 * (common/terminfo-compare.h) and reading sources (common/terminfo-source.h) are adapted from ncurses 6.5. The
 * functions with bashos_ti_ and bashos_tic_ names also serve tic, toe, tput, tset and cfdisk.
 */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "terminfo-entry.h"
#include "terminfo-names.h"
#define BOS_TERMINFO_SOURCE_BODY
#include "terminfo-source.h"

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
      if (e->v[base[k] + i].state != TI_ABSENT && (k != TI_BOOL || e->v[i].state == TI_SET) && (extended || !ic_obsolete (base[k] + i)))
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

#include "terminfo-print.h"

int
bashos_ti_first_name (const char *names)
{
  return (int) strcspn (names, "|");
}

/* The pairs for the characters of lines in order, each once. Of two for the same line the later counts. */
void
bashos_ti_fix_acsc (struct ti_entry *e)
{
  struct ti_value *v = &e->v[TI_ACSC];
  unsigned char map[256] = { 0 };
  int before = 0, sorted = 1;
  char odd = '\0', *to;

  if (v->state != TI_SET)
    return;
  for (const unsigned char *s = (const unsigned char *) v->str; *s; s += 2)
    {
      sorted &= *s > before;
      before = *s;
      if (!s[1])
        {
          odd = (char) *s;
          break;
        }
      map[*s] = s[1];
    }
  if (sorted)
    return;
  to = v->str;
  for (int c = 1; c < 256; c++)
    if (map[c])
      {
        *to++ = (char) c;
        *to++ = (char) map[c];
      }
  if (odd)
    *to++ = odd;
  *to = '\0';
}

#include "terminfo-compare.h"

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
  fputs ("Usage: infocmp [options] [-A directory] [-B directory] [termname...]\nOptions:\n"
         "  -0    print single-row                  -e    format output for C initializer\n"
         "  -1    print single-column               -f    with -1, format complex strings\n"
         "  -C    use termcap-names                 -g    format %'char' to %{number}\n"
         "  -D    print database locations          -i    analyze initialization/reset\n"
         "  -E    format output as C tables         -l    output terminfo names\n"
         "  -F    compare terminfo-files            -n    list capabilities in neither\n"
         "  -G    format %{number} to %'char'       -p    ignore padding specifiers\n"
         "  -I    use terminfo-names                -Q number  dump compiled description\n"
         "  -K    use termcap-names and BSD syntax  -q    brief listing, removes headers\n"
         "  -L    use long names                    -r    with -C, output in termcap form\n"
         "  -R subset (see manpage)                 -r    with -F, resolve use-references\n"
         "  -T    eliminate size limits (test)      -s [d|i|l|c] sort fields\n"
         "  -U    do not post-process entries       -t    suppress commented-out capabilities\n"
         "  -V    print version                     -u    produce source with 'use='\n"
         "  -W    wrap long strings per -w[n]       -v number  (verbose)\n"
         "  -a    with -F, list commented-out caps  -w number  (width)\n"
         "  -c    list common capabilities          -x    unknown capabilities are user-defined\n"
         "  -d    list different capabilities\n", stderr);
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
  const char **asked = NULL;
  size_t n = 0;
  int status = 1, how = 0, files = 0, analyze = 0, number;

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
            case '0': o.style.width = 65535; o.style.one_line = 1; break;
            case '1': o.style.width = 0; break;
            case 'A': o.first_dir = arg; break;
            case 'B': o.other_dir = arg; break;
            case 'C': case 'K':
              o.style.form = 'C';
              o.style.uses_as_termcap = 1;
              o.style.bsd |= *p == 'K';
              o.style.subset = "BSD";
              o.style.sort = o.style.sort ? o.style.sort : 'c';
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
            case 'F': files = 1; break;
            case 'I':
              o.style.form = 'I';
              o.style.uses_as_termcap = 0;
              o.style.subset = NULL;
              o.style.sort = o.style.sort ? o.style.sort : 'l';
              break;
            case 'i': analyze = 1; break;
            case 'l': o.style.form = 'I'; o.style.uses_as_termcap = 0; break;
            case 'L':
              o.style.form = 'L';
              o.style.uses_as_termcap = 0;
              o.style.sort = o.style.sort ? o.style.sort : 'l';
              break;
            case 'Q':
              if (ic_count (arg, &number) < 0)
                return EXECUTION_FAILURE;
              o.dump = number;
              break;
            case 'R': o.style.subset = arg; break;
            case 'T': o.style.unlimited = 1; break;
            case 'U': o.literal = 1; break;
            case 'V':
              puts ("ncurses 6.5.20250216");
              return sh_chkwrite (EXECUTION_SUCCESS);
            case 'W': o.style.wrap = 1; break;
            case 'a': o.style.extended = o.dotted = 1; break;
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
            case 't': o.dotted = 0; o.style.no_dots = 1; break;
            case 'u': how = 'u'; break;
            case 'v':
              if (ic_count (arg, &o.verbose) < 0)
                return EXECUTION_FAILURE;
              break;
            case 'w':
              if (ic_count (arg, &number) < 0)
                return EXECUTION_FAILURE;
              o.style.width = number;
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
  size_t want = 0;
  for (WORD_LIST *l = list; l; l = l->next)
    want++;
  /* TERM stands for what is missing. */
  int own = !want || (how && want == 1);
  want += (size_t) own;
  if (own && !type)
    {
      fputs ("infocmp: environment variable TERM not set\n", stderr);
      goto done;
    }
  if (!how && want > 2)
    {
      fputs ("infocmp: too many names to compare\n", stderr);
      goto done;
    }
  if (!how && want == 2)
    how = 'd';
  if (!o.style.sort)
    o.style.sort = 'i';
  if (o.verbose)
    bashos_ti_say_style (&o.style, "infocmp");
  e = xmalloc (want * sizeof *e);
  asked = xmalloc (want * sizeof *asked);
  for (size_t i = 0; i < want; i++)
    {
      asked[i] = list ? list->word->word : type;
      list = list ? list->next : NULL;
    }
  if (files)
    {
      status = EXECUTION_SUCCESS;
      if (how == 'u')
        fputs ("Sorry, -u doesn't work with -F\n", stderr);
      else if (!how)
        fputs ("Use `tic -[CI] <file>' for this.\n", stderr);
      else if (want != 2)
        fputs ("File comparison needs exactly two file arguments.\n", stderr);
      else
        status = ic_compare_files (asked, how, &o);
      goto done;
    }
  for (; n < want; n++)
    {
      const char *folder = n ? o.other_dir : o.first_dir;
      if (o.verbose && folder)
        fprintf (stderr, "infocmp: reading entry %s from file %s/%c/%s\n", asked[n], folder, *asked[n], asked[n]);
      else if (o.verbose)
        fprintf (stderr, "infocmp: reading entry %s from database\n", asked[n]);
      if (bashos_ti_find (folder, asked[n], o.style.extended, &e[n]) < 0)
        {
          fflush (stdout);
          fprintf (stderr, "infocmp: error: no match in terminfo database for terminal type \"%s\"\n", asked[n]);
          goto done;
        }
      e[n].asked = asked[n];
      bashos_ti_fix_acsc (&e[n]);
    }
  ic_align (e, n);
  status = EXECUTION_SUCCESS;
  if (o.tables || o.initializer)
    ic_tables (&e[0], &o);
  else if (analyze)
    ic_analyze (&e[0], &o);
  else if (how && how != 'u')
    {
      ic_title (asked, n, how, &o);
      ic_compare (e, n, how, &o);
    }
  else
    {
      if (o.verbose && how)
        fputs ("infocmp: dumping use entry\n", stderr);
      else if (o.verbose)
        fprintf (stderr, "infocmp: about to dump %s\n", asked[0]);
      if (!how && !o.style.quiet)
        printf ("#\tReconstructed via infocmp from file: %s\n", e[0].from);
      if (o.dump & 3)
        {
          unsigned char *data;
          size_t len;
          if (bashos_ti_encode (&e[0], o.style.extended, &data, &len) == 0)
            {
              bashos_ti_dump (data, len, o.dump & 3, &o.style, stdout);
              free (data);
            }
        }
      else
        {
          struct ti_value kept[TI_ALL];
          signed char *told = NULL;
          memcpy (kept, e[0].v, sizeof kept);
          if (how && o.style.form == 'C')
            tp_old_names (&e[0]);
          if (how)
            told = ic_relative (e, n, &o);
          o.style.told = told;
          for (size_t i = 1; i < n; i++)
            {
              e[0].use = xrealloc (e[0].use, (e[0].nuse + 1) * sizeof *e[0].use);
              memset (&e[0].use[e[0].nuse], 0, sizeof *e[0].use);
              e[0].use[e[0].nuse++].name = savestring (asked[i]);
            }
          size_t length = bashos_ti_print (&e[0], &o.style, stdout);
          memcpy (e[0].v, kept, sizeof kept);
          free (told);
          if (o.verbose)
            {
              fflush (stdout);
              fprintf (stderr, "infocmp: length %zu\n", length);
            }
        }
    }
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
  free (asked);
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
  "  -F               compare two files of source, given instead of TERMINAL",
  "  -i               explain the strings that prepare the terminal",
  "  -A DIR, -B DIR   where to look for the first and for the others",
  "  -D, -V           list the databases, print the version",
  "",
  "Exit Status:",
  "Returns success unless a terminal is not found or an option is wrong.",
  (char *) NULL
};

struct builtin infocmp_struct = {
  "infocmp", infocmp_builtin, BUILTIN_ENABLED, infocmp_doc,
  "infocmp [-01acCdDeEfFgGiIKlLnpqrtTuUVWx] [-A DIR] [-B DIR] [-Q N] [-R SUBSET] [-s KEY] [-v N] [-w N] [TERMINAL...]", 0
};
