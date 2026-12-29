/* SPDX-License-Identifier: MIT */
/* Compiled entries and sources of terminal descriptions beside each other, entries told by "use=" of others, and
   strings of control sequences explained. For infocmp.
   Adapted for bash-os from infocmp.c, dump_entry.c and alloc_ttype.c of ncurses 6.5, by Zeyd M. Ben-Halim,
   Eric S. Raymond and Thomas E. Dickey, which have this notice:

   Copyright 2020-2024,2025 Thomas E. Dickey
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
#ifndef BOS_TERMINFO_COMPARE_H
#define BOS_TERMINFO_COMPARE_H

#include "terminfo-source.h"

/* Without -x only the names of terminfo proper are compared, not what stands after them for termcap. */
#define IC_BOOLS 37
#define IC_NUMS 33
#define IC_STRS 394

struct ic_options {
  struct ti_style style;
  int tables, initializer, dump, ignore_delays, dotted, literal, verbose, short_names;
  const char *first_dir, *other_dir;
};

/* ---- values ---- */

/* The length of a delay at S. */
static size_t
ic_delay (const char *s)
{
  size_t n = s[0] == '$' && s[1] == '<' ? strspn (s + 2, "0123456789.*/") : 0;
  return n && s[2 + n] == '>' ? n + 3 : 0;
}

static int
ic_same_undelayed (const char *s, const char *t)
{
  for (;; s++, t++)
    {
      for (size_t n; (n = ic_delay (s)); s += n)
        ;
      for (size_t n; (n = ic_delay (t)); t += n)
        ;
      if (*s != *t)
        return 0;
      if (!*s)
        return 1;
    }
}

/* Are A and B, the values at I, the same? Not there and taken away are not. */
static int
ic_same (const struct ti_value *a, const struct ti_value *b, int type, int i, const struct ic_options *o)
{
  if (a->state != b->state)
    return 0;
  if (a->state != TI_SET || type == TI_BOOL)
    return 1;
  if (type == TI_NUM)
    return a->num == b->num;
  return !strcmp (a->str, b->str) || (o->ignore_delays && i != TI_ACSC && ic_same_undelayed (a->str, b->str));
}

/* Neither is a value; the short reports tell taken away from not there. */
static int
ic_neither (const struct ti_value *a, const struct ti_value *b, int type, const struct ic_options *o)
{
  int least = type == TI_BOOL ? TI_CANCELLED : TI_ABSENT;
  return o->style.quiet ? type != TI_BOOL && a->state == TI_ABSENT && b->state == TI_ABSENT
         : (a->state == least || a->state == TI_CANCELLED) && (b->state == least || b->state == TI_CANCELLED);
}

static void
ic_show_value (const struct ti_value *v, int type, const struct ic_options *o)
{
  if (type == TI_BOOL && v->state != TI_CANCELLED)
    putchar (v->state == TI_SET ? 'T' : 'F');
  else if (v->state != TI_SET)
    fputs (!o->style.quiet ? "NULL" : v->state == TI_ABSENT ? "-" : "@", stdout);
  else if (type == TI_NUM)
    printf ("%d", v->num);
  else
    {
      char *s = tp_expand (v->str, o->style.form == 'I', o->style.literals);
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

/* ---- names of the user ---- */

/* What TO takes away, without knowing its type, may be a flag or a number of FROM. */
static void
ic_adjust_cancels (struct ti_entry *to, struct ti_entry *from)
{
  for (size_t i = 0; i < to->next; i++)
    if (to->ext[i].type == TI_STR && to->ext[i].v.state == TI_CANCELLED)
      for (int type = TI_BOOL; type <= TI_NUM; type++)
        if (bashos_ti_ext (from, to->ext[i].name, type, 0))
          {
            to->ext[i].type = type;
            to->ext[i].v.state = type == TI_BOOL ? TI_ABSENT : TI_CANCELLED;
            break;
          }
}

/* Give the first entry the names of all others. */
static void
ic_align (struct ti_entry *e, size_t n)
{
  for (size_t i = 1; i < n; i++)
    {
      ic_adjust_cancels (&e[i], &e[0]);
      ic_adjust_cancels (&e[0], &e[i]);
      for (size_t k = 0; k < e[i].next; k++)
        bashos_ti_ext (&e[0], e[i].ext[k].name, e[i].ext[k].type, 1);
    }
  if (n > 1 && e[0].next > 1)
    qsort (e[0].ext, e[0].next, sizeof *e[0].ext, ic_by_ext_name);
}

/* ---- reports ---- */

static int
ic_same_uses (const struct ti_entry *a, const struct ti_entry *b)
{
  if (a->nuse != b->nuse)
    return 0;
  for (size_t i = 0, k; i < a->nuse; i++)
    {
      for (k = 0; k < b->nuse && strcmp (a->use[i].name, b->use[k].name); k++)
        ;
      if (k == b->nuse)
        return 0;
    }
  return 1;
}

static void
ic_show_uses (const struct ti_entry *e)
{
  if (!e->nuse)
    fputs ("NULL", stdout);
  for (size_t i = 0; i < e->nuse; i++)
    printf (i ? " %s" : "%s", e->use[i].name);
}

static void
ic_title (const char *const *name, size_t n, int how, const struct ic_options *o)
{
  if (o->verbose)
    fprintf (stderr, "infocmp: dumping %s\n", how == 'c' ? "common capabilities" : "differences");
  printf ("comparing %s", name[0]);
  for (size_t i = 1; i < n; i++)
    printf (i > 1 ? ", %s" : " to %s", name[i]);
  puts (".");
}

/* Report HOW ('d', 'c' or 'n') entries that are aligned differ. */
static void
ic_compare (struct ti_entry *e, size_t n, int how, const struct ic_options *o)
{
  static const char *const title[] = { "booleans", "numbers", "strings" };
  static const int most[] = { IC_BOOLS, TI_BOOLS + IC_NUMS, TI_STR0 + IC_STRS };
  struct ti_style s = o->style;

  s.subset = NULL;
  if (o->short_names)
    {
      s.form = 'I';
      s.sort = 'i';
      s.plain = 1;
    }
  for (int type = 0; type < 3; type++)
    {
      size_t count;
      struct ic_key *key = ic_keys (&e[0], &s, type, 1, &count);
      if (!s.quiet)
        printf ("    comparing %s.\n", title[type]);
      for (size_t i = 0; i < count; i++)
        {
          const struct ti_value *a = ic_value (&e[0], &key[i]);
          int at = key[i].number;
          if (!s.extended && at > most[type])
            continue;
          if (how == 'd')
            {
              const struct ti_value *b = ic_value (&e[1], &key[i]);
              if (ic_neither (a, b, type, o) || ic_same (a, b, type, at, o))
                continue;
              printf ("\t%s: ", key[i].name);
              ic_show_value (a, type, o);
              fputs (type == TI_BOOL && !s.quiet ? ":" : ", ", stdout);
              ic_show_value (b, type, o);
              puts (".");
              continue;
            }
          /* A flag is never unknown, only false. */
          int found = how == 'n' ? type != TI_BOOL && a->state == TI_ABSENT : type == TI_BOOL || a->state != TI_ABSENT;
          for (size_t j = 1; j < n && found; j++)
            found = ic_same (a, ic_value (&e[j], &key[i]), type, at, o);
          if (found && how == 'n')
            printf ("\t!%s.\n", key[i].name);
          else if (found)
            {
              printf ("\t%s= ", key[i].name);
              if (type == TI_STR && a->state == TI_CANCELLED)
                fputs ("''", stdout);
              else
                ic_show_value (a, type, o);
              puts (".");
            }
        }
      free (key);
    }
  int found = how == 'n' ? !e[0].nuse : how == 'c' ? e[0].nuse != 0 : !ic_same_uses (&e[0], &e[1]);
  for (size_t j = 1; j < n && found && how != 'd'; j++)
    found = how == 'n' ? !e[j].nuse : ic_same_uses (&e[0], &e[j]);
  if (!found)
    return;
  fputs (how == 'n' ? "\t!use" : "\tuse: ", stdout);
  if (how != 'n')
    ic_show_uses (&e[0]);
  if (how == 'd')
    {
      fputs (", ", stdout);
      ic_show_uses (&e[1]);
    }
  puts (".");
}

/* What the first entry, which is aligned, must say when the others, in their order, are used: for each value the
   state in which it is printed, in new memory. */
static signed char *
ic_relative (const struct ti_entry *e, size_t n, const struct ic_options *o)
{
  const struct ti_entry *a = &e[0];
  signed char *told = xmalloc (TI_ALL + a->next);
  for (size_t i = 0; i < TI_ALL + a->next; i++)
    {
      int type = i < TI_ALL ? ti_type ((int) i) : a->ext[i - TI_ALL].type;
      const struct ti_value *v = i < TI_ALL ? &a->v[i] : &a->ext[i - TI_ALL].v, *w = NULL;
      struct ic_key k = { NULL, i < TI_ALL ? NULL : a->ext[i - TI_ALL].name, NULL, type, i < TI_ALL ? (int) i : -1, 0 };
      for (size_t j = 1; j < n && !w; j++)
        {
          w = ic_value (&e[j], &k);
          if (w->state == TI_ABSENT || (type == TI_NUM && w->state != TI_SET))
            w = NULL;
        }
      told[i] = TI_ABSENT;
      if (type == TI_BOOL)
        {
          if (v->state != (w ? w->state : TI_ABSENT))
            told[i] = w ? TI_CANCELLED : TI_SET;
        }
      else if (w && (w->state == TI_CANCELLED ? v->state != TI_ABSENT : !ic_same (v, w, type, k.number, o)))
        told[i] = v->state == TI_SET ? TI_SET : TI_CANCELLED;
      else if (!w)
        told[i] = v->state;
      if (w && w->state == TI_SET)
        told[i] |= TI_ELSEWHERE;
    }
  return told;
}

/* ---- control sequences ---- */

struct ic_word { const char *from, *to; };

static const struct ic_word ic_sequences[] = {
  /* of X3.64 and iBCS2 */
  { "\033c", "RIS" }, { "\0337", "SC" }, { "\0338", "RC" }, { "\033[r", "RSR" }, { "\033[m", "SGR0" },
  { "\033[2J", "ED2" },
  /* of ISO 2022: DEC graphics, British and American characters */
  { "\033(0", "ISO DEC G0" }, { "\033(A", "ISO UK G0" }, { "\033(B", "ISO US G0" }, { "\033)0", "ISO DEC G1" },
  { "\033)A", "ISO UK G1" }, { "\033)B", "ISO US G1" },
  /* DEC's own, which many emulators know */
  { "\033=", "DECPAM" }, { "\033>", "DECPNM" }, { "\033<", "DECANSI" }, { "\033[!p", "DECSTR" }, { "\033 F", "S7C1T" },
  { NULL, NULL }
}, ic_modes[] = {
  { "2", "AM" }, { "4", "IRM" }, { "12", "SRM" }, { "20", "LNM" }, { NULL, NULL }
}, ic_private_modes[] = {
  { "1", "CKM" }, { "2", "ANM" }, { "3", "COLM" }, { "4", "SCLM" }, { "5", "SCNM" }, { "6", "OM" }, { "7", "AWM" },
  { "8", "ARM" }, { NULL, NULL }
}, ic_highlights[] = {
  { "0", "NORMAL" }, { "1", "+BOLD" }, { "2", "+DIM" }, { "3", "+ITALIC" }, { "4", "+UNDERLINE" }, { "5", "+BLINK" },
  { "6", "+FASTBLINK" }, { "7", "+REVERSE" }, { "8", "+INVISIBLE" }, { "9", "+DELETED" }, { "10", "MAIN-FONT" },
  { "11", "ALT-FONT-1" }, { "12", "ALT-FONT-2" }, { "13", "ALT-FONT-3" }, { "14", "ALT-FONT-4" }, { "15", "ALT-FONT-5" },
  { "16", "ALT-FONT-6" }, { "17", "ALT-FONT-7" }, { "18", "ALT-FONT-8" }, { "19", "ALT-FONT-9" }, { "20", "FRAKTUR" },
  { "21", "DOUBLEUNDER" }, { "22", "-DIM" }, { "23", "-ITALIC" }, { "24", "-UNDERLINE" }, { "25", "-BLINK" },
  { "26", "-FASTBLINK" }, { "27", "-REVERSE" }, { "28", "-INVISIBLE" }, { "29", "-DELETED" }, { NULL, NULL }
};

static size_t
ic_csi (const char *s)
{
  return s[0] == '\033' && s[1] == '[' ? 2 : (unsigned char) s[0] == 0233;
}

/* The N bytes at S are parameters: print PREFIX and what TABLE calls them. */
static void
ic_words (const struct ic_word *table, const char *prefix, const char *s, size_t n)
{
  const char *end = s + n, *between = "";
  printf ("{%s", prefix);
  while (s < end)
    {
      size_t length = strcspn (s, ";"), i = 0;
      if (length > (size_t) (end - s))
        length = (size_t) (end - s);
      while (table[i].from && (strlen (table[i].from) != length || memcmp (table[i].from, s, length)))
        i++;
      if (length)
        {
          fputs (between, stdout);
          fwrite (table[i].from ? table[i].to : s, 1, table[i].from ? strlen (table[i].to) : length, stdout);
          between = ";";
        }
      s += length + 1;
    }
  putchar ('}');
}

/* S begins with OTHER when delays do not count: the length of that part, with a delay at its end if OTHER has one. */
static size_t
ic_begins (const char *s, const char *other)
{
  const char *p = s;
  int some = 0;
  for (size_t n;; p++, other++, some = 1)
    {
      int delayed = 0;
      for (; (n = ic_delay (other)); other += n)
        delayed = 1;
      if (*other || delayed)
        for (; (n = ic_delay (p)); p += n)
          ;
      if (!*other)
        return some ? (size_t) (p - s) : 0;
      if (*p != *other)
        return 0;
    }
}

/* Print what the start of S is, and return its length; 0 when that is not known. CAP: where S comes from. */
static size_t
ic_explain (const struct ti_entry *e, int cap, const char *s)
{
  size_t csi = ic_csi (s), n;
  /* First other capabilities of this entry, but not function keys. */
  for (int i = TI_STR0; i < TI_ALL; i++)
    {
      const char *name = ti_name (i)->name, *own = ti_name (cap)->name;
      if (i == cap || e->v[i].state != TI_SET || (name[0] == 'k' && name[1] == 'f') || !(n = ic_begins (s, e->v[i].str)))
        continue;
      /* Two equal strings of these should not just name each other. */
      if ((!strncmp (own, "is", 2) || !strncmp (own, "rs", 2) || !strncmp (name, "is", 2) || !strncmp (name, "rs", 2)) && cap < i)
        continue;
      printf ("{%s}", name);
      return n;
    }
  for (const struct ic_word *w = ic_sequences; w->from; w++)
    {
      size_t skip = csi ? 2 : 0;
      n = strlen (w->from);
      if ((csi && !ic_csi (w->from)) || n <= skip || strncmp (w->from + skip, s + csi, n - skip))
        continue;
      printf ("{%s}", w->to);
      return n - skip + csi;
    }
  if (!csi)
    return 0;
  int private = s[csi] == '?';
  const char *p = s + csi + private;
  n = strspn (p, "0123456789;");
  if (n && strspn (p, ";") < n)
    {
      if (p[n] == 'h' || p[n] == 'l')
        {
          ic_words (private ? ic_private_modes : ic_modes, private ? p[n] == 'h' ? "DEC+" : "DEC-" : p[n] == 'h' ? "ECMA+" : "ECMA-", p, n);
          return (size_t) (p - s) + n + 1;
        }
      if (p[n] == 'm' && !private)
        {
          ic_words (ic_highlights, "SGR:", p, n);
          return csi + n + 1;
        }
    }
  /* The whole screen scrolls again; the last line. */
  char text[40];
  int lines = e->v[TI_BOOLS + 2].state == TI_SET ? e->v[TI_BOOLS + 2].num : -1;
  static const struct ic_word of_lines[] = { { "1;%dr", "RSR" }, { "%d;1H", "LL" }, { "%dH", "LL" } };
  for (int i = 0; i < 3; i++)
    {
      snprintf (text, sizeof text, of_lines[i].from, lines);
      n = strlen (text);
      if (strncmp (s + csi, text, n))
        continue;
      printf ("{%s}", of_lines[i].to);
      return csi + n;
    }
  return 0;
}

/* Explain the strings that prepare a terminal and its keys. */
static void
ic_analyze (const struct ti_entry *e, const struct ic_options *o)
{
  static const char *const names[] = { "is1", "is2", "is3", "rs1", "rs2", "rs3", "smcup", "rmcup", "smkx", "rmkx" };
  for (size_t i = 0; i < sizeof names / sizeof *names; i++)
    {
      int cap = TI_STR0;
      while (strcmp (ti_name (cap)->name, names[i]))
        cap++;
      if (e->v[cap].state != TI_SET)
        continue;
      printf ("%s: ", names[i]);
      for (const char *s = e->v[cap].str; *s;)
        {
          size_t n = ic_explain (e, cap, s);
          if (!n)
            {
              char one[2] = { *s, '\0' }, *text = tp_expand (one, o->style.form == 'I', o->style.literals);
              fputs (text, stdout);
              free (text);
              n = 1;
            }
          s += n;
        }
      putchar ('\n');
    }
}

/* ---- sources ---- */

struct ic_match { size_t *with, n; };

static void
ic_add_match (struct ic_match *m, size_t with)
{
  if (m->n && m->with[m->n - 1] == with)
    return;
  m->with = xrealloc (m->with, (m->n + 1) * sizeof *m->with);
  m->with[m->n++] = with;
}

static int
ic_by_place (const void *a, const void *b)
{
  size_t x = *(const size_t *) a, y = *(const size_t *) b;
  return x < y ? -1 : x > y;
}

/* Which entries of both files have a name in common? Descriptions are no names. */
static void
ic_match_names (struct tic *t, struct ic_match *match[2])
{
  struct tic_names names;
  bashos_tic_name_entries (&t[1], &names);
  for (size_t i = 0; i < t[0].count; i++)
    {
      struct ic_match all = { NULL, 0 };
      for (const char *s = t[0].all[i]->e.names;; s++)
        {
          size_t length = strcspn (s, "|");
          if (!s[length] && s != t[0].all[i]->e.names)
            break;
          for (size_t k = names.head[tic_hash_n (s, length) % names.heads]; k; k = names.all[k - 1].next)
            {
              const char *other = names.all[k - 1].name;
              if (names.all[k - 1].length == length && !memcmp (other, s, length)
                  && (other[length] || other == t[1].all[names.all[k - 1].entry]->e.names))
                {
                  all.with = xrealloc (all.with, (all.n + 1) * sizeof *all.with);
                  all.with[all.n++] = names.all[k - 1].entry;
                }
            }
          s += length;
          if (!*s)
            break;
        }
      if (all.n)
        qsort (all.with, all.n, sizeof *all.with, ic_by_place);
      for (size_t k = 0; k < all.n; k++)
        if (!k || all.with[k] != all.with[k - 1])
          {
            ic_add_match (&match[0][i], all.with[k]);
            ic_add_match (&match[1][all.with[k]], i);
          }
      free (all.with);
    }
  free (names.all);
  free (names.head);
}

static char *
ic_first (const struct tic_entry *x)
{
  char *s = savestring (x->e.names);
  s[bashos_ti_first_name (s)] = '\0';
  return s;
}

/* The two entries as an aligned pair, whose values still belong to them. */
static int
ic_pair (struct ti_entry pair[2], struct tic_entry *a, struct tic_entry *b, const struct ic_options *o)
{
  int same;
  ic_align ((pair[0] = a->e, pair[1] = b->e, pair), 2);
  a->e = pair[0];
  b->e = pair[1];
  same = ic_same_uses (&pair[0], &pair[1]);
  for (int i = 0; i < TI_ALL && same; i++)
    same = ic_same (&pair[0].v[i], &pair[1].v[i], ti_type (i), i, o);
  for (size_t i = 0; i < pair[0].next && same; i++)
    {
      struct ic_key k = { NULL, pair[0].ext[i].name, NULL, pair[0].ext[i].type, -1, 0 };
      same = ic_same (&pair[0].ext[i].v, ic_value (&pair[1], &k), k.type, -1, o);
    }
  return same;
}

/* Read the two files and report HOW their entries differ. */
static int
ic_compare_files (const char *const file[2], int how, const struct ic_options *options)
{
  struct tic t[2];
  struct ic_match *match[2] = { NULL, NULL };
  struct ic_options o = *options;
  int status = EXECUTION_FAILURE;

  memset (t, 0, sizeof t);
  if (o.verbose)
    bashos_ti_say_style (&(struct ti_style) { .form = 'I', .width = 65535, .plain = 1 }, "infocmp");
  for (int n = 0; n < 2; n++)
    {
      t[n].me = "infocmp";
      t[n].file = file[n];
      t[n].extended = o.style.extended;
      t[n].dotted = o.dotted;
      t[n].strict = o.style.bsd;
      t[n].verbose = o.verbose;
      t[n].literal = 1;
      t[n].silent = o.literal;
      if (bashos_tic_load ("infocmp", file[n], &t[n].d, &t[n].n) < 0 || bashos_tic_read (&t[n]) < 0)
        goto done;
      if (o.verbose)
        fprintf (stderr, "Resolving file %d...\n", n);
      t[n].silent = 0;
      if (bashos_tic_resolve (&t[n], o.style.unlimited) < 0)
        {
          fprintf (stderr, "There are unresolved use entries in %s:\n", file[n]);
          for (size_t i = 0; i < t[n].count; i++)
            for (size_t u = 0; u < t[n].all[i]->e.nuse; u++)
              if (!t[n].all[i]->link[u])
                {
                  fprintf (stderr, "%s\n", t[n].all[i]->e.names);
                  break;
                }
          goto done;
        }
      for (size_t i = 0; o.style.unlimited && !o.literal && i < t[n].count; i++)
        bashos_tic_usual_acs (&t[n], &t[n].all[i]->e);
      match[n] = xmalloc ((t[n].count + 1) * sizeof *match[n]);
      memset (match[n], 0, (t[n].count + 1) * sizeof *match[n]);
    }
  if (o.verbose)
    fputs ("Entries are now in core...\n", stderr);
  ic_match_names (t, match);
  if (o.verbose)
    fputs ("Name matches are done...\n", stderr);
  for (int n = 0; n < 2; n++)
    for (size_t i = 0; i < t[n].count; i++)
      if (match[n][i].n > 1)
        {
          char *name = ic_first (t[n].all[i]);
          fprintf (stderr, "%s in file %d (%s) has %zu matches in file %d (%s):\n", name, n + 1, file[n], match[n][i].n, 2 - n, file[!n]);
          free (name);
          for (size_t k = 0; k < match[n][i].n; k++)
            {
              name = ic_first (t[!n].all[match[n][i].with[k]]);
              fprintf (stderr, "\t%s\n", name);
              free (name);
            }
        }
  for (int n = 0; n < 2; n++)
    {
      printf ("In file %d (%s) only:\n", n + 1, file[n]);
      for (size_t i = 0; i < t[n].count; i++)
        if (!match[n][i].n)
          printf ("\t%.*s\n", bashos_ti_first_name (t[n].all[i]->e.names), t[n].all[i]->e.names);
    }
  o.short_names = 1;
  for (int differing = 0; differing < 2; differing++)
    {
      puts (differing ? "Differing entries:" : "The following entries are equivalent:");
      for (size_t i = 0; i < t[0].count && !interrupt_state; i++)
        if (match[0][i].n == 1)
          {
            struct tic_entry *a = t[0].all[i], *b = t[1].all[match[0][i].with[0]];
            struct ti_entry pair[2];
            if (!differing)
              {
                bashos_ti_fix_acsc (&a->e);
                bashos_ti_fix_acsc (&b->e);
              }
            if (ic_pair (pair, a, b, &o) == differing)
              continue;
            char *name[2] = { ic_first (a), ic_first (b) };
            if (!differing)
              printf ("%s = %s\n", name[0], name[1]);
            else
              {
                ic_title ((const char *const *) name, 2, how, &o);
                ic_compare (pair, 2, how, &o);
              }
            free (name[0]);
            free (name[1]);
          }
    }
  status = EXECUTION_SUCCESS;
done:
  for (int n = 0; n < 2; n++)
    {
      for (size_t i = 0; match[n] && i < t[n].count; i++)
        free (match[n][i].with);
      free (match[n]);
      bashos_tic_free (&t[n]);
    }
  return status;
}
#endif
