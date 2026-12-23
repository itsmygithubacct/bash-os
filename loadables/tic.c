/* SPDX-License-Identifier: MIT */
/* tic.c - compile descriptions of terminals, and translate between the forms of terminfo and termcap.
 *
 * tic, captoinfo and infotocap. Written from tic(1), captoinfo(1), terminfo(5), termcap(5), term(5) and
 * user_caps(5) and from what the programs of ncurses 6.5 do. Compiled entries and printing are in infocmp.c.
 */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "terminfo-entry.h"

#define TIC_MAX_SOURCE (256u << 20)
#define TIC_SYSTEM "/etc/terminfo"
#define TIC_MAX_TEXT 0x7fff             /* offsets in compiled entries have 16 bits */

enum { TIC_UNKNOWN, TIC_INFO, TIC_CAP };

struct tic_entry {
  struct ti_entry e;
  size_t comment, comment_end;          /* what stands before it in the source */
  struct tic_entry *next;               /* what it is waiting for, by the name ASKED */
  const char *asked;
  int state;                            /* 0 as read, 1 being resolved, 2 done, -1 failed */
};

struct tic {
  const char *me, *file, *only;
  char *d;
  size_t n, at;
  int line, col, form;
  int extended, dotted, literal, check, verbose, count_written, summary, resolve, failed, joined, wrong, badname;
  char current[80];
  struct tic_entry *all, *root;
  size_t count, room;
  struct ti_style style;
  int translate, dump;
  char *dir;
  char **written;
  size_t nwritten;
};

/* ---- messages ---- */

static void
tic_where (const struct tic *t, int line, int col, const char *name)
{
  fflush (stdout);
  fprintf (stderr, "\"%s\", line %d", t->file, line);
  if (col > 0)
    fprintf (stderr, ", col %d", col);
  if (*name)
    fprintf (stderr, ", terminal '%s'", name);
  fputs (": ", stderr);
}

#define TIC_WARN(t, ...) (tic_where ((t), (t)->line, (t)->col, (t)->current), fprintf (stderr, __VA_ARGS__), putc ('\n', stderr))
#define TIC_ABOUT(t, x, ...) TIC_ABOUT_LINE (t, x, (x)->e.line, __VA_ARGS__)
#define TIC_ABOUT_LINE(t, x, at, ...) \
  do { char name_[80]; tic_primary (name_, sizeof name_, (x)->e.names); tic_where ((t), (at), -1, name_); \
       fprintf (stderr, __VA_ARGS__); putc ('\n', stderr); } while (0)

static void
tic_primary (char *to, size_t room, const char *names)
{
  snprintf (to, room, "%.*s", bashos_ti_first_name (names), names);
}

/* ---- characters of the source ---- */

static int
tic_peek (const struct tic *t, size_t ahead)
{
  return t->at + ahead < t->n ? (unsigned char) t->d[t->at + ahead] : EOF;
}

static int
tic_next (struct tic *t)
{
  if (t->at >= t->n)
    return EOF;
  int c = (unsigned char) t->d[t->at++];
  if (c == '\n')
    {
      t->line++;
      t->col = 0;
    }
  else
    t->col = c == '\t' ? (t->col | 7) + 1 : t->col + 1;
  return c;
}

/* ---- strings ---- */

struct tic_text { char *s; size_t n, room; };

static void
tic_add (struct tic_text *b, int c)
{
  if (b->n + 2 > b->room)
    b->s = xrealloc (b->s, b->room = b->room * 2 + 32);
  b->s[b->n++] = (char) c;
  b->s[b->n] = '\0';
}

static void
tic_adds (struct tic_text *b, const char *s)
{
  if (!b->s)
    *(b->s = xmalloc (b->room = 32)) = '\0';
  while (*s)
    tic_add (b, (unsigned char) *s++);
}

/* The value of a string up to the separator, with its escapes taken away. A NUL is kept as \200, as compiled entries cannot hold one. */
static char *
tic_string (struct tic *t, int sep)
{
  struct tic_text b = { 0 };
  int c, told = 0;

  tic_adds (&b, "");
  while ((c = tic_peek (t, 0)) != EOF && c != sep)
    {
      if (c == '\n')
        {
          if (t->form == TIC_CAP)
            {
              t->col++;
              TIC_WARN (t, "Missing separator");
              t->col--;
              t->joined = 1;
              break;
            }
          int next = tic_peek (t, 1);
          if (next != '\n' && !isspace (next))
            {
              /* The next entry begins, or nothing comes. */
              int line = t->line, col = t->col;
              if (next != EOF)
                {
                  t->line++;
                  t->col = 0;
                }
              else
                t->col++;
              TIC_WARN (t, "Missing separator");
              t->line = line;
              t->col = col;
              break;
            }
          tic_next (t);
          while (isspace (tic_peek (t, 0)))
            tic_next (t);
          continue;
        }
      tic_next (t);
      if (c == '^' && b.n && b.s[b.n - 1] == '%')
        tic_add (&b, c);
      else if (c == '^')
        {
          c = tic_next (t);
          if (c == EOF)
            break;
          if (c < ' ' || c > '~')
            TIC_WARN (t, "Illegal ^ character - '%s'", c == '\n' ? "\\n" : "?");
          c = c == '?' && t->form == TIC_INFO ? 0x7f : c & 0x1f;
          tic_add (&b, c ? c : 0x80);
        }
      else if (c == '\\')
        {
          c = tic_next (t);
          if (c == EOF)
            break;
          if (c >= '0' && c <= '7')
            {
              int v = c - '0';
              for (int i = 0; i < 2 && isdigit (tic_peek (t, 0)); i++)
                {
                  c = tic_next (t);
                  if (c > '7')
                    TIC_WARN (t, "Non-octal digit `%c' in \\ sequence", c);
                  v = v * 8 + c - '0';
                }
              v &= 0xff;
              tic_add (&b, v ? v : 0x80);
            }
          else if (c == '\n')
            while (isspace (tic_peek (t, 0)))
              tic_next (t);
          else if (c == '\r' && tic_peek (t, 0) == '\n')
            ;
          else
            {
              static const char from[] = "Eenrbsftla^,:|\\", to[] = "\033\033\n\r\b \f\t\n\a^,:|\\";
              const char *p = strchr (from, c);
              if (!p || !c)
                TIC_WARN (t, "Illegal character '%c' in \\ sequence", c);
              tic_add (&b, p && c ? (unsigned char) to[p - from] : c);
            }
        }
      else
        tic_add (&b, c ? c : 0x80);
      if (b.n == 600 && !told++)
        TIC_WARN (t, "Very long string found.  Missing separator?");
    }
  return b.s;
}

/* ---- the strings of termcap ---- */

/* Does the capability get parameters? termcap's own forms stand only in those that do. */
static int
tic_params (const char *name)
{
  static const char list[] =
    " csr hpa cup mrcup ech dch dl cud ich indn il cub cuf rin cuu pfkey pfloc pfx rep vpa sgr wind tsl mc5p"
    " pln kHLP kHOM kIC kLFT smgl sclk cwin wingo dial qdial u0 u1 u2 u3 u4 u5 u6 u7 u8 u9 initc initp scp"
    " setf setb cpi lpi chr cvr defc mvpa scs smgbp smglp smgrp smgtp scsd rcsd csnm getm setaf setab pfxl"
    " smglr smgtb birep colornm setcolor slines dispc sgr1 slength ";
  char key[24];
  if (strlen (name) > 16)
    return 0;
  snprintf (key, sizeof key, " %s ", name);
  return strstr (list, key) != NULL;
}

static void
tic_push (struct tic_text *b, int *param, int swapped)
{
  char s[24];
  int n = swapped && *param <= 2 ? 3 - *param : *param;
  snprintf (s, sizeof s, "%%p%c", '0' + n);
  tic_adds (b, s);
}

static void
tic_constant (struct tic_text *b, int c)
{
  char s[24];
  snprintf (s, sizeof s, isgraph (c) && !strchr (",':^\\", c) ? "%%'%c'" : "%%{%d}", c);
  tic_adds (b, s);
}

/* termcap's S as terminfo writes it. A delay stands before the text there. */
static char *
tic_from_termcap (const char *s, int params, int delays)
{
  struct tic_text b = { 0 };
  char delay[32] = "";
  char pushed[16] = "";
  int param = 1, swapped = 0;
  size_t n = 0;

  tic_adds (&b, "");
  if (delays && isdigit ((unsigned char) *s))
    {
      while (n < sizeof delay - 2 && (isdigit ((unsigned char) s[n]) || s[n] == '.'))
        n++;
      if (s[n] == '*')
        n++;
      memcpy (delay, s, n);
      delay[n] = '\0';
      s += n;
    }
  for (; *s; s++)
    {
      if (*s != '%' || !params)
        {
          tic_add (&b, (unsigned char) *s);
          continue;
        }
      int c = (unsigned char) *++s;
      char tail[8];
      if (!c)
        {
          tic_add (&b, '%');
          break;
        }
      /* a value that %>, %+ or %a left behind is what is printed next */
      switch (c)
        {
        case '%': tic_adds (&b, "%%"); break;
        case 'r': swapped = 1; break;
        case 'i': tic_adds (&b, "%i"); break;
        case 'n': case 'm':
          snprintf (pushed, sizeof pushed, "%%{%d}%%^", c == 'n' ? 96 : 127);
          break;
        case 'f': param++; break;
        case 'b': param--; break;
        case '0':
          if (s[1] != '2' && s[1] != '3')
            {
              tic_adds (&b, "%0");
              break;
            }
          c = (unsigned char) *++s;
          /* FALLTHROUGH */
        case 'd': case '2': case '3': case '.': case 's':
          tic_push (&b, &param, swapped);
          tic_adds (&b, pushed);
          snprintf (tail, sizeof tail, c == '2' || c == '3' ? "%%%cd" : c == '.' ? "%%c" : "%%%c", c);
          tic_adds (&b, tail);
          param++;
          break;
        case '+':
          if (!s[1])
            break;
          tic_push (&b, &param, swapped);
          tic_adds (&b, pushed);
          tic_constant (&b, (unsigned char) *++s);
          tic_adds (&b, "%+%c");
          param++;
          break;
        case '-':
          if (!s[1])
            break;
          tic_constant (&b, (unsigned char) *++s);
          tic_push (&b, &param, swapped);
          tic_adds (&b, pushed);
          tic_adds (&b, "%-%c");
          param++;
          break;
        case '>':
          if (!s[1] || !s[2])
            break;
          tic_push (&b, &param, swapped);
          tic_push (&b, &param, swapped);
          tic_adds (&b, pushed);
          tic_adds (&b, "%?");
          tic_constant (&b, (unsigned char) *++s);
          tic_adds (&b, "%>%t");
          tic_constant (&b, (unsigned char) *++s);
          tic_adds (&b, "%+%;");
          break;
        case 'a':
          if (s[1] && strchr ("=+-*/", s[1]) && (s[2] == 'c' || s[2] == 'p') && s[3])
            {
              int op = s[1], amount = (unsigned char) s[3];
              if (op != '=')
                tic_push (&b, &param, swapped);
              if (s[2] == 'p')
                {
                  int other = param + amount - '@';
                  tic_push (&b, &other, swapped);
                }
              else
                tic_constant (&b, amount);
              if (op != '=')
                {
                  tic_add (&b, '%');
                  tic_add (&b, op);
                }
              s += 3;
            }
          else
            tic_adds (&b, "%a");
          break;
        case 'B': case '6':
          tic_push (&b, &param, swapped);
          tic_adds (&b, "%{10}%/%{16}%*");
          tic_push (&b, &param, swapped);
          tic_adds (&b, "%{10}%m%+");
          break;
        case 'D': case '8':
          tic_push (&b, &param, swapped);
          tic_push (&b, &param, swapped);
          tic_adds (&b, "%{2}%*%-");
          break;
        default:
          tic_add (&b, '%');
          tic_add (&b, c);
          break;
        }
    }
  if (*delay)
    {
      tic_adds (&b, "$<");
      tic_adds (&b, delay);
      tic_adds (&b, "/>");
    }
  return b.s;
}

/* ---- names of capabilities ---- */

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

static int
tic_by_name (const char *name)
{
  for (int i = 0; i < TI_ALL; i++)
    if (!strcmp (ti_name (i)->name, name))
      return i;
  return -1;
}

/* Extended capabilities with a type of their own (user_caps(5)), -1 for others. */
static int
tic_user_type (const char *name)
{
  static const char flags[] = " AN AX C8 G0 NQ TF XF XT ", numbers[] = " CO OL U8 ";
  static const char strings[] =
    " BD BE C0 CE CS Cr Cs E0 E3 KJ Ms PE PS RV Rmol S0 Se Smol Smulx Ss TS WS XC XM XR Z0 Z1 blink2 csl fd fe"
    " grbom gsbom ka2 kb1 kb3 kc2 kDN kUP kxIN kxOUT norm opaq rmxx rv setal smul2 smxx xm xr ";
  static const char keys[] = " kDC kDN kEND kHOM kIC kLFT kNXT kPRV kRIT kUP ";
  char word[12];
  size_t n = strlen (name);

  if (!n || n > 8)
    return -1;
  sprintf (word, " %s ", name);
  if (strstr (strings, word))
    return TI_STR;
  if (strstr (flags, word))
    return TI_BOOL;
  if (strstr (numbers, word))
    return TI_NUM;
  if (name[n - 1] < '3' || name[n - 1] > '7')
    return -1;
  sprintf (word, " %.*s ", (int) n - 1, name);
  return strstr (keys, word) ? TI_STR : -1;
}

static int
tic_find_name (const char *name, int form, int type)
{
  int found = -1, same = -1;
  for (int i = 0; i < TI_ALL; i++)
    if (!strcmp (form == TIC_CAP ? ti_name (i)->code : ti_name (i)->name, name) && *name)
      {
        if (ti_type (i) == type)
          {
            /* two strings share the code ML, and the later one gets it */
            if (form != TIC_CAP)
              return i;
            same = i;
          }
        if (found < 0)
          found = i;
      }
  if (same >= 0)
    return same;
  /* What tic -L prints is read again. */
  for (int i = 0; found < 0 && form == TIC_INFO && *name && i < TI_ALL; i++)
    if (ti_name (i)->longname && !strcmp (ti_name (i)->longname, name))
      found = i;
  return found;
}

static struct ti_value *
tic_value (struct ti_entry *e, const char *name)
{
  int i = tic_by_name (name);
  return i < 0 ? NULL : &e->v[i];
}

/* ---- entries of the source ---- */

static void tic_finish (struct tic *);

static void
tic_set (struct ti_value *v, int state, int num, char *str)
{
  free (v->str);
  *v = (struct ti_value) { (signed char) state, num, str };
}

/* Would the comma at AT end the names? Not when what follows it reads like more of the description. */
static int
tic_ends_names (const struct tic *t, size_t at)
{
  char name[40];
  size_t k = 0;

  /* A name that stands alone has no description with commas. */
  size_t begin = at;
  while (begin && t->d[begin - 1] != '\n')
    begin--;
  if (!memchr (t->d + begin, '|', at - begin))
    return 1;
  for (at++; at < t->n && (t->d[at] == ' ' || t->d[at] == '\t' || t->d[at] == '\r'); at++)
    ;
  if (at >= t->n || t->d[at] == '\n' || t->d[at] == ',')
    return 1;
  while (at < t->n && k < sizeof name - 1 && (isalnum ((unsigned char) t->d[at]) || t->d[at] == '_'))
    name[k++] = t->d[at++];
  name[k] = '\0';
  if (!k || at >= t->n || !memchr ("=#@,", t->d[at], 4))
    return 0;
  return t->d[at] == '=' || (strncmp (name, "OT", 2) && tic_find_name (name, TIC_INFO, TI_BOOL) >= 0);
}

/* Read the names of an entry. Returns 0 when there is no separator. */
static int
tic_names (struct tic *t, struct ti_entry *e)
{
  size_t start = t->at, end;

  /* Each entry says by its first line what form it has, whatever the one before
     had. It is termcap when a colon ends the names and no comma the line. */
  size_t colon = 0, comma = 0, line = start;
  while (line < t->n && t->d[line] != '\n')
    line++;
  for (end = start; end < line && t->d[end] != '|' && !colon && !comma; end++)
    if (t->d[end] == ',')
      comma = end;
    else if (t->d[end] == ':')
      colon = end;
  if (!comma)
    {
      const char *p = memchr (t->d + start, ':', line - start);
      size_t last = line;
      while (last > start && isspace ((unsigned char) t->d[last - 1]))
        last--;
      colon = p ? (size_t) (p - t->d) : 0;
      if (!colon || (last > start && t->d[last - 1] == ','))
        for (end = start; end < line && !comma; end++)
          if (t->d[end] == ',' && tic_ends_names (t, end))
            comma = end;
    }
  end = comma ? comma : line;
  if (end < t->n && t->d[end] == ',')
    t->form = TIC_INFO;
  else if (colon)
    {
      end = colon;
      t->form = TIC_CAP;
    }
  else if (memchr (t->d + start, ',', end - start))
    t->form = TIC_INFO;
  else
    {
      t->joined = 2;
      t->form = TIC_CAP;
    }
  size_t n = end - start;
  while (n && isspace ((unsigned char) t->d[start + n - 1]))
    n--;
  if (t->d[start + (n ? n - 1 : 0)] == ',' && end < t->n && t->d[end] == '\n')
    n--;
  e->line = t->line;
  while (t->at < end + (end < t->n && t->d[end] != '\n'))
    tic_next (t);
  while (t->form == TIC_INFO && tic_peek (t, 0) == ',')
    tic_next (t);
  e->names = xmalloc (n + 1);
  memcpy (e->names, t->d + start, n);
  e->names[n] = '\0';
  e->termcap = 0;
  /* A name that stands alone is named in messages only later. */
  if (strchr (e->names, '|'))
    tic_primary (t->current, sizeof t->current, e->names);
  return 1;
}

/* The entry before has a name that is none, which is said at its end. */
static int
tic_bad_name (struct tic *t)
{
  if (!t->badname)
    return 0;
  TIC_WARN (t, "terminal names must start with letter or digit");
  return -1;
}

/* Say what is wrong with the names. Returns -1 when it is no entry at all. */
static int
tic_check_names (struct tic *t, struct ti_entry *e)
{
  const char *last = strrchr (e->names, '|');
  int col = t->col, first;

  if (tic_bad_name (t) < 0)
    return -1;
  t->badname = !isalnum ((unsigned char) e->names[0]);
  if (tic_peek (t, 0) == '\n' && ((t->form == TIC_INFO && last) || t->joined == 2))
    t->col++;
  if (last && last[1] && !strpbrk (last + 1, " \t"))
    TIC_WARN (t, "older tic versions may treat the description field as an alias");
  if (last && !last[1])
    TIC_WARN (t, "empty longname field");
  first = bashos_ti_first_name (e->names);
  if (first > 255)
    TIC_WARN (t, "primary name `%.*s' may be too long", first, e->names);
  const char *stop = last ? last : e->names + strlen (e->names);
  for (const char *p = e->names; p < stop; p += strcspn (p, "|") + (p[strcspn (p, "|")] != 0))
    {
      size_t k = strcspn (p, "| \t/!$*?[]");
      if (p[k] == '|' || !p[k])
        continue;
      if (!isspace ((unsigned char) p[k]) && p[k] != '/')
        {
          TIC_WARN (t, "dubious character `%c' in name or alias field", p[k]);
          break;
        }
      TIC_WARN (t, p[k] == '/' ? "slashes aren't allowed in names or aliases" : "whitespace in name or alias field");
      break;
    }
  tic_finish (t);
  /* The two letters of old systems are no name by themselves. */
  if (t->form == TIC_CAP && !t->extended && first == 2 && e->names[2])
    memmove (e->names, e->names + 3, strlen (e->names + 3) + 1);
  first = bashos_ti_first_name (e->names);
  size_t bad = strcspn (e->names, " \t/#=@:\\");
  for (size_t k = 0; k < bad; k++)
    if (e->names[k] & 0x80)
      bad = k;
  if (bad < (size_t) first && !t->badname)
    TIC_WARN (t, "invalid entry name \"%.*s\"", first, e->names);
  if (bad < (size_t) first && !t->badname)
    strcpy (t->current, "invalid");
  else
    tic_primary (t->current, sizeof t->current, e->names);
  t->col = col;
  return 0;
}

/* Go to the next capability. Returns 0 at the end of the entry. */
static int
tic_skip (struct tic *t)
{
  int missing = 0;
  for (;;)
    {
      int c = tic_peek (t, 0), next = 0, indented = 0;
      if (c == EOF)
        return 0;
      if (c == '\n' || !t->at || t->d[t->at - 1] == '\n')
        {
          /* An entry goes on in lines that begin with a blank, or with what no
             name can begin with. Empty lines and comments do not count. */
          size_t k = c == '\n';
          for (;;)
            {
              size_t begin = k;
              while ((next = tic_peek (t, k)) == ' ' || next == '\t' || next == '\r')
                k++;
              indented = k > begin;
              if (next == '#')
                while ((next = tic_peek (t, k)) != '\n' && next != EOF)
                  k++;
              if (next != '\n')
                break;
              k++;
            }
          if (next == EOF || (!indented && (isalnum (next) || strchr ("@%&*!", next))))
            return 0;
          while (k--)
            tic_next (t);
          missing = t->form == TIC_CAP && indented && !t->joined;
          t->joined = 0;
          c = next;
        }
      if (c == '\\' && t->form == TIC_CAP && (tic_peek (t, 1) == '\n' || (tic_peek (t, 1) == '\r' && tic_peek (t, 2) == '\n')))
        {
          while (tic_next (t) != '\n')
            ;
          t->joined = 1;
          while (isspace (tic_peek (t, 0)) && tic_peek (t, 0) != '\n')
            tic_next (t);
        }
      else if (isspace (c) || (c == ':' && t->form == TIC_CAP))
        tic_next (t);
      else
        {
          t->joined = 0;
          if (missing)
            {
              t->col++;
              TIC_WARN (t, "Missing backslash before newline");
              t->col--;
            }
          return 1;
        }
    }
}

static void
tic_panic (struct tic *t, int sep)
{
  int c;
  while ((c = tic_peek (t, 0)) != EOF && c != sep && c != '\n')
    tic_next (t);
  if (c == sep)
    tic_next (t);
}

static void
tic_add_use (struct tic *t, struct ti_entry *e, char *name)
{
  e->use = xrealloc (e->use, (e->nuse + 1) * sizeof *e->use);
  e->use[e->nuse++] = (struct ti_use) { name, t->line, t->col };
}

/* Read one capability into E. */
static void
tic_capability (struct tic *t, struct ti_entry *e)
{
  static const char *const kinds[] = { "boolean", "numeric", "string" };
  int sep = t->form == TIC_CAP ? ':' : ',', c, dots = 0, type, number = 0;
  struct tic_text name = { 0 };
  char *text = NULL;

  tic_adds (&name, "");
  if (tic_peek (t, 0) == '.')
    {
      dots = 1;
      tic_next (t);
      if (tic_peek (t, 0) == '.' && t->dotted)
        {
          tic_next (t);
          TIC_WARN (t, "Illegal character - '.'");
          TIC_WARN (t, "unknown capability '.'");
          tic_panic (t, sep);
          goto out;
        }
      if (!t->dotted)
        {
          /* The value may hold an escaped separator. */
          while ((c = tic_peek (t, 0)) != EOF && c != sep && c != '\n')
            {
              tic_next (t);
              if ((c == '\\' || c == '^') && tic_peek (t, 0) != '\n')
                tic_next (t);
            }
          if (c == sep)
            tic_next (t);
          goto out;
        }
    }
  c = tic_peek (t, 0);
  if (!isalnum (c) && (c == EOF || !strchr ("@%&*!#", c)))
    {
      tic_next (t);
      TIC_WARN (t, "Illegal character (expected alphanumeric or @%%&*!#) - '%c'", c);
      tic_panic (t, sep);
      goto out;
    }
  tic_add (&name, tic_next (t));
  while ((c = tic_peek (t, 0)) != EOF && c != sep && (isalnum (c) || c == '_' || (t->form == TIC_CAP && name.n < 2 && c == ';')))
    tic_add (&name, tic_next (t));
  type = c == '=' ? TI_STR : c == '#' ? TI_NUM : c == '@' ? -1 : TI_BOOL;
  if (type == TI_STR)
    {
      tic_next (t);
      text = tic_string (t, sep);
    }
  else if (type == TI_NUM)
    {
      tic_next (t);
      size_t k = 0;
      char *end;
      if (tic_peek (t, 0) == '-')
        k = 0;
      else if (tic_peek (t, 0) == '0' && (tic_peek (t, 1) | 32) == 'x')
        for (k = 2; isxdigit (tic_peek (t, k)); k++)
          ;
      else
        while (isdigit (tic_peek (t, k)))
          k++;
      char digits[32];
      snprintf (digits, sizeof digits, "%.*s", (int) (k < 31 ? k : 31), t->d + t->at);
      errno = 0;
      long v = strtol (digits, &end, 0);
      size_t used = (size_t) (end - digits);
      number = v > 0x7fffffffL || errno ? 0x7fffffff : (int) v;
      for (size_t i = 0; i < (used ? used : 0); i++)
        tic_next (t);
      if (!used)
        TIC_WARN (t, "no value given for `%s'", name.s);
    }
  else if (type == -1)
    tic_next (t);
  else if (c != sep)
    {
      if (c != EOF && c != '\n')
        tic_next (t);
      if (c == (sep == ':' ? ',' : ':'))
        {
          TIC_WARN (t, "Separator inconsistent with syntax");
          t->wrong = 1;
          goto out;
        }
      if (c == EOF || c == '\n')
        t->col++;
      if (c < ' ')
        TIC_WARN (t, "Illegal character - '^%c'", c == EOF ? '?' : c + '@');
      else
        TIC_WARN (t, "Illegal character - '%c'", c);
      if (tic_find_name (name.s, t->form, TI_BOOL) < 0)
        TIC_WARN (t, "unknown capability '%s'", name.s);
      else
        TIC_WARN (t, "wrong type used for boolean capability '%s'", name.s);
      if (c == EOF || c == '\n')
        t->col--;
      goto out;
    }
  c = tic_peek (t, 0);
  if (c == sep)
    tic_next (t);
  else if (type != TI_STR && type != TI_BOOL && c != EOF)
    {
      if (c != '\n')
        tic_next (t);
      else
        t->col++;
      if (type == TI_NUM)
        TIC_WARN (t, "Missing separator for `%s'", name.s);
      else if (c < ' ')
        TIC_WARN (t, "Missing separator after `%s', have ^%c", name.s, c + '@');
      else
        TIC_WARN (t, "Missing separator after `%s', have %c", name.s, c);
      if (c == '\n')
        t->col--;
    }

  if (!dots && (!strcmp (name.s, "tc") || (t->form == TIC_INFO && !strcmp (name.s, "use"))))
    {
      if (type != TI_STR || !*text)
        {
          TIC_WARN (t, "missing name for use-clause");
          goto out;
        }
      if (t->form == TIC_CAP && e->nuse)
        TIC_WARN (t, "Legacy termcap allows only a trailing tc= clause");
      tic_add_use (t, e, text);
      text = NULL;
      goto out;
    }
  int at = dots ? -1 : tic_find_name (name.s, t->form, type < 0 ? TI_BOOL : type);
  /* Without a value these two codes mean the later of their names as well. */
  if (t->form == TIC_CAP && (type < 0 || type == TI_BOOL) && !strcmp (name.s, "ML"))
    at = tic_by_name ("smglr");
  else if (t->form == TIC_CAP && type == TI_BOOL && !strcmp (name.s, "ma"))
    at = tic_by_name ("OTma");
  if (at < 0 && !dots)
    for (size_t i = 0; i < sizeof tic_aliases / sizeof *tic_aliases; i++)
      if (tic_aliases[i].form == t->form && !strcmp (tic_aliases[i].old, name.s))
        {
          const char *kind = t->form == TIC_CAP ? "termcap" : "terminfo";
          if (!tic_aliases[i].now)
            {
              TIC_WARN (t, "%s (%s %s extension) ignored", name.s, tic_aliases[i].from, kind);
              goto out;
            }
          TIC_WARN (t, "%s (%s %s extension) aliased to %s", name.s, tic_aliases[i].from, kind, tic_aliases[i].now);
          at = tic_find_name (tic_aliases[i].now, t->form, type < 0 ? TI_BOOL : type);
          break;
        }
  if (at < 0)
    {
      if (!t->extended && !dots)
        {
          TIC_WARN (t, "unknown capability '%s'", name.s);
          goto out;
        }
      int wanted = type < 0 || dots ? -1 : tic_user_type (name.s);
      if (wanted >= 0 && wanted != type)
        {
          static const char *const types[] = { "boolean", "number", "string" };
          TIC_WARN (t, "expected %s-type for %s, have %s", types[wanted], name.s, types[type]);
          goto out;
        }
      if (t->verbose && !dots)
        TIC_WARN (t, "extended capability '%s'", name.s);
      char *full = xmalloc (name.n + 2);
      sprintf (full, "%s%s", dots ? "." : "", name.s);
      int kind = type;
      if (type < 0)
        {
          kind = TI_STR;
          for (size_t i = 0; i < e->next; i++)
            if (!strcmp (e->ext[i].name, full))
              kind = e->ext[i].type;
        }
      struct ti_ext *x = bashos_ti_ext (e, full, kind, 1);
      free (full);
      if (x)
        {
          tic_set (&x->v, type < 0 ? TI_CANCELLED : TI_SET, number, text);
          text = NULL;
        }
      goto out;
    }
  if (type >= 0 && ti_type (at) != type)
    {
      /* A flag where a text was wanted is an empty text. */
      if (ti_type (at) == TI_STR && type == TI_BOOL)
        {
          if (e->v[at].state == TI_ABSENT)
            tic_set (&e->v[at], TI_SET, 0, savestring (""));
        }
      else
        TIC_WARN (t, "wrong type used for %s capability '%s'", kinds[ti_type (at)], name.s);
      goto out;
    }
  if (type == TI_STR && t->form == TIC_CAP)
    {
      char *s = tic_from_termcap (text, tic_params (ti_name (at)->name), at != TI_ACSC);
      free (text);
      text = s;
    }
  tic_set (&e->v[at], type < 0 ? TI_CANCELLED : TI_SET, number, text);
  text = NULL;
out:
  free (text);
  free (name.s);
}

/* ---- what the source leaves unsaid ---- */

static void
tic_default (struct ti_entry *e, const char *name, const char *text)
{
  struct ti_value *v = tic_value (e, name);
  if (v && v->state == TI_ABSENT)
    tic_set (v, TI_SET, 0, savestring (text));
}

static const char *
tic_text_of (struct ti_entry *e, const char *name)
{
  struct ti_value *v = tic_value (e, name);
  return v && v->state == TI_SET ? v->str : NULL;
}

static int
tic_flag_of (struct ti_entry *e, const char *name)
{
  struct ti_value *v = tic_value (e, name);
  return v && v->state == TI_SET;
}

/* XENIX named the characters of lines one by one. */
static void
tic_synthesize_acs (struct tic *t, struct ti_entry *e)
{
  static const char map[][2] = { "4j", "1k", "2l", "3m", "Cn", "Hq", "Rt", "Lu", "Uv", "Dw", "Vx" };
  char acs[2 * sizeof map / sizeof *map + 1], name[] = "OTG?";
  size_t n = 0;

  for (size_t i = 0; i < sizeof map / sizeof *map; i++)
    {
      name[3] = map[i][0];
      const char *s = tic_text_of (e, name);
      if (s && *s && !s[1])
        {
          acs[n++] = map[i][1];
          acs[n++] = *s;
        }
    }
  acs[n] = '\0';
  if (n)
    {
      tic_set (&e->v[TI_ACSC], TI_SET, 0, savestring (acs));
      TIC_WARN (t, "acsc string synthesized from XENIX capabilities");
    }
}

/* AIX has the line drawing characters in box1, in an order of its own. */
static void
tic_acs_of_box (struct tic *t, struct ti_entry *e)
{
  static const char order[] = "lqkxjmwuvtn", sorted[] = "jklmnqtuvwx";
  struct ti_value *box = tic_value (e, "box1");
  char acs[2 * sizeof order];
  size_t n = 0;

  if (box->state != TI_SET || !*box->str)
    return;
  for (const char *p = sorted; *p; p++)
    {
      size_t at = (size_t) (strchr (order, *p) - order);
      if (at < strlen (box->str))
        {
          acs[n++] = *p;
          acs[n++] = box->str[at];
        }
    }
  acs[n] = '\0';
  tic_set (&e->v[TI_ACSC], TI_SET, 0, savestring (acs));
  tic_set (box, TI_ABSENT, 0, NULL);
  TIC_WARN (t, "acsc string synthesized from AIX capabilities");
}

/* "ko" lists the capabilities that keys send. */
static void
tic_keys_of_ko (struct tic *t, struct ti_entry *e)
{
  static const char *const keys[][2] = {
    { "ae", "krmir" }, { "bs", "kbs" }, { "bt", "kcbt" }, { "cd", "ked" }, { "ce", "kel" }, { "cl", "kclr" },
    { "ct", "ktbc" }, { "dc", "kdch1" }, { "dl", "kdl1" }, { "do", "kcud1" }, { "ei", "krmir" }, { "ho", "khome" },
    { "ic", "kich1" }, { "im", "kich1" }, { "le", "kcub1" }, { "nd", "kcuf1" }, { "sf", "kind" }, { "sr", "kri" },
    { "st", "khts" }, { "ta", NULL }, { "up", "kcuu1" }, { "al", "kil1" },
  };
  /* Each ends with a comma; what follows the last one does not count. */
  for (const char *ko = tic_text_of (e, "OTko"); ko && strchr (ko, ','); ko = strchr (ko, ',') + 1)
    {
      int k = (int) strcspn (ko, ",");
      size_t i = 0, all = sizeof keys / sizeof *keys;
      while (i < all && (k != 2 || memcmp (keys[i][0], ko, 2)))
        i++;
      if (i == all)
        TIC_WARN (t, "unknown capability `%.*s' in ko string", k, ko);
      if (i == all || !keys[i][1])
        continue;
      struct ti_value *key = tic_value (e, keys[i][1]);
      int from = tic_find_name (keys[i][0], TIC_CAP, TI_STR);
      if (from < 0 || e->v[from].state != TI_SET)
        TIC_WARN (t, "no value for ko capability %s", keys[i][0]);
      else if (key && key->state == TI_ABSENT)
        tic_set (key, TI_SET, 0, savestring (e->v[from].str));
    }
}

/* TEXT with the delay that the number NAME gives, if there is one. */
static void
tic_with_delay (struct ti_entry *e, const char *name, const char *text, char to[32])
{
  struct ti_value *v = tic_value (e, name);
  if (v && v->state == TI_SET && v->num > 0)
    snprintf (to, 32, "%s$<%d>", text, v->num);
  else
    snprintf (to, 32, "%s", text);
}

/* What every terminal did that termcap was made for, unless its entry says otherwise. */
static void
tic_usual (struct ti_entry *e)
{
  struct ti_value *v;
  const char *s, *down;
  char *cr;
  int newline = tic_flag_of (e, "OTNL");
  char feed[32], back[32], tab[32], ret[32];

  /* the times that old entries give for the plain characters */
  tic_with_delay (e, "OTdN", "\n", feed);
  tic_with_delay (e, "OTdB", "\b", back);
  tic_with_delay (e, "OTdT", "\t", tab);
  tic_with_delay (e, "OTdC", "\r", ret);

  if ((s = tic_text_of (e, "OTrs")))
    tic_default (e, "rs2", s);
  if ((s = tic_text_of (e, "OTi2")))
    tic_default (e, "is3", s);
  tic_default (e, "bel", "\a");
  if (!tic_flag_of (e, "OTnc") && !tic_flag_of (e, "OTxr"))
    tic_default (e, "cr", ret);
  cr = tic_value (e, "cr")->state == TI_CANCELLED ? NULL : savestring (tic_text_of (e, "cr") ? tic_text_of (e, "cr") : ret);
  if (tic_flag_of (e, "OTnc") || tic_flag_of (e, "OTxr"))
    tic_set (tic_value (e, "cr"), TI_ABSENT, 0, NULL);
  if (tic_flag_of (e, "OTbs") || back[1])
    tic_default (e, "cub1", back);
  else if ((s = tic_text_of (e, "OTbc")))
    tic_default (e, "cub1", s);
  s = tic_text_of (e, "OTnl");
  v = tic_value (e, "cud1");
  if (s && (v->state != TI_SET || (v->state == TI_SET && !strcmp (v->str, "\n"))))
    tic_set (v, TI_SET, 0, savestring (s));
  else if (!newline)
    tic_default (e, "cud1", feed);
  if (!s && !newline && !tic_flag_of (e, "OTns"))
    tic_default (e, "ind", feed);
  if (tic_value (e, "nel")->state == TI_ABSENT)
    {
      down = tic_text_of (e, "ind");
      if (!down)
        down = tic_text_of (e, "cud1");
      if (newline)
        tic_default (e, "nel", feed);
      else if (cr && down)
        {
          struct tic_text b = { 0 };
          tic_adds (&b, cr);
          tic_adds (&b, down);
          tic_default (e, "nel", b.s);
          free (b.s);
        }
    }
  tic_default (e, "ht", tab);
  if (tic_value (e, "hc")->state == TI_ABSENT)
    tic_default (e, "kbs", "\b");
  free (cr);
}

/* "pt": there are tabs, and where nothing else is said, one every eight columns. */
static void
tic_tabs_of_pt (struct tic *t, struct ti_entry *e)
{
  struct ti_value *width = tic_value (e, "it"), *tab = tic_value (e, "ht");
  if (!tic_flag_of (e, "OTpt"))
    return;
  if (width->state == TI_SET && width->num != 8)
    TIC_WARN (t, "hardware tabs with a width other than 8: %d", width->num);
  else if (tab->state == TI_SET && strcmp (tab->str, "\t") && strncmp (tab->str, "\t$<", 3))
    {
      /* A tab is shown as \t here. */
      struct tic_text b = { 0 };
      const char *p = tab->str;
      tic_adds (&b, "");
      for (; *p == '\t'; p++)
        tic_adds (&b, "\\t");
      char *rest = bashos_ti_escape (p, 'I');
      tic_adds (&b, rest);
      free (rest);
      char *shown = b.s;
      TIC_WARN (t, "hardware tabs with a non-^I tab string \"%s\"", shown);
      free (shown);
    }
  else
    tic_default (e, "ht", "\t");
  if (width->state == TI_ABSENT)
    tic_set (width, TI_SET, 8, NULL);
}

static void
tic_complete (struct ti_entry *e)
{
  /* With a second character set, but none said, that of the VT100 is meant. */
  if (tic_text_of (e, "smacs") && tic_text_of (e, "rmacs"))
    tic_default (e, "acsc", "``aaffggiijjkkllmmnnooppqqrrssttuuvvwwxxyyzz{{||}}~~");
}

/* Now that all of E is known. A fragment, with a plus in its names, is left as it is, and so is what "tc" brings. */
static void
tic_complete_termcap (struct tic *t, struct ti_entry *e)
{
  int usual = !e->nuse && !strchr (e->names, '+');
  if (usual)
    tic_usual (e);
  tic_tabs_of_pt (t, e);
  tic_keys_of_ko (t, e);
  if (usual && tic_value (e, "hc")->state == TI_ABSENT)
    {
      tic_default (e, "kcub1", "\b");
      tic_default (e, "kcud1", "\n");
    }
  if (e->v[TI_ACSC].state == TI_ABSENT)
    tic_synthesize_acs (t, e);
  tic_complete (e);
}

static int
tic_by_ext_name (const void *a, const void *b)
{
  return strcmp (((const struct ti_ext *) a)->name, ((const struct ti_ext *) b)->name);
}

/* Complete the entry read last, if there is one. */
static void
tic_finish (struct tic *t)
{
  if (!t->count)
    return;
  struct ti_entry *e = &t->all[t->count - 1].e;
  if (e->next > 1)
    qsort (e->ext, e->next, sizeof *e->ext, tic_by_ext_name);
  /* It is completed when the next names are read, by the form that those have. */
  if (t->form != TIC_CAP && !t->literal)
    {
      char next[sizeof t->current];
      strcpy (next, t->current);
      tic_primary (t->current, sizeof t->current, e->names);
      tic_acs_of_box (t, e);
      strcpy (t->current, next);
    }
  if (t->form != TIC_CAP || t->literal)
    return;
  e->termcap = 1;
  char next[sizeof t->current];
  strcpy (next, t->current);
  tic_primary (t->current, sizeof t->current, e->names);
  tic_complete_termcap (t, e);
  strcpy (t->current, next);
}

/* Read all entries. Returns -1 when the source cannot be understood. */
static int
tic_read (struct tic *t)
{
  t->line = 1;
  size_t comment = 0;
  while (t->at < t->n)
    {
      int c = tic_peek (t, 0);
      if (c == '#' || c == '\n' || c == '\r')
        {
          while ((c = tic_next (t)) != EOF && c != '\n')
            ;
          continue;
        }
      size_t before = t->at;
      struct ti_entry e;
      memset (&e, 0, sizeof e);
      if (isspace (c))
        {
          size_t k = 0;
          while (isspace (tic_peek (t, k)) && tic_peek (t, k) != '\n')
            k++;
          if (tic_peek (t, k) == '\n' || tic_peek (t, k) == EOF)
            {
              while ((c = tic_next (t)) != EOF && c != '\n')
                ;
              continue;
            }
        }
      if (!isspace (c) && !isalnum (c) && !strchr ("@%&*!", c))
        {
          t->col++;
          TIC_WARN (t, "Illegal character (expected alphanumeric or @%%&*!#) - '%c'", c);
          return -2;
        }
      if (isspace (c) || !tic_names (t, &e))
        {
          if (isspace (c))
            while ((c = tic_peek (t, 0)) != EOF && c != '\n' && (isspace (tic_next (t)) || (tic_peek (t, 0) != ',' && tic_peek (t, 0) != ':')))
              ;
          tic_next (t);
          TIC_WARN (t, "Separator inconsistent with syntax");
          bashos_ti_free (&e);
          return -1;
        }
      if (tic_check_names (t, &e) < 0)
        {
          bashos_ti_free (&e);
          return -1;
        }
      while (!t->wrong && tic_skip (t))
        tic_capability (t, &e);
      if (t->count == t->room)
        t->all = xrealloc (t->all, (t->room = t->room * 2 + 16) * sizeof *t->all);
      t->all[t->count++] = (struct tic_entry) { .e = e, .comment = comment, .comment_end = before };
      while ((c = tic_peek (t, 0)) != EOF && c != '\n')
        tic_next (t);
      tic_next (t);
      comment = t->at;
      if (interrupt_state || t->wrong)
        return -1;
    }
  /* The end is where the last line ends. */
  if (t->n && t->d[t->n - 1] == '\n')
    {
      size_t k = t->n - 1;
      while (k && t->d[k - 1] != '\n')
        k--;
      t->line--;
      t->col = 1;
      for (; k < t->n - 1; k++)
        t->col = t->d[k] == '\t' ? ((t->col - 1) | 7) + 2 : t->col + 1;
    }
  if (tic_bad_name (t) < 0)
    return -1;
  tic_finish (t);
  return 0;
}

/* ---- use= ---- */

static int
tic_has_name (const char *names, const char *name)
{
  size_t n = strlen (name);
  const char *last = strrchr (names, '|');
  for (const char *p = names; ; )
    {
      size_t k = strcspn (p, "|");
      if (k == n && !memcmp (p, name, n) && (p == names || p != last + 1 || !strpbrk (p, " \t")))
        return 1;
      if (!p[k])
        return 0;
      p += k + 1;
    }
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
      if (mine)
        tic_set (&mine->v, x->v.state, x->v.num, x->v.str ? savestring (x->v.str) : NULL);
    }
}

/* An entry of the source with NAME, other than X. */
static struct tic_entry *
tic_entry_named (struct tic *t, const struct tic_entry *x, const char *name)
{
  for (size_t i = 0; i < t->count; i++)
    if (&t->all[i] != x && tic_has_name (t->all[i].e.names, name))
      return &t->all[i];
  return NULL;
}

/* Say of all names after "use=" that lead nowhere, before anything is put together. */
static int
tic_all_known (struct tic *t)
{
  int known = 1;
  for (struct tic_entry *x = t->all; x < t->all + t->count; x++)
    for (size_t u = 0; u < x->e.nuse; u++)
      {
        struct ti_entry other;
        if (tic_entry_named (t, x, x->e.use[u].name))
          continue;
        if (bashos_ti_find (NULL, x->e.use[u].name, 1, &other) == 0)
          bashos_ti_free (&other);
        else
          {
            TIC_ABOUT_LINE (t, x, x->e.use[u].line, "resolution of use=%s failed", x->e.use[u].name);
            known = 0;
          }
      }
  return known;
}

static int
tic_resolve (struct tic *t, struct tic_entry *x, int depth)
{
  if (x->state)
    return x->state == 2 ? 0 : -1;
  signed char own[TI_ALL];
  for (int i = 0; i < TI_ALL; i++)
    own[i] = x->e.v[i].state;
  size_t own_ext = x->e.next;
  x->state = 1;
  for (size_t u = 0; u < x->e.nuse; u++)
    {
      const char *name = x->e.use[u].name;
      struct tic_entry *y = tic_entry_named (t, x, name);
      x->asked = name;
      if (!depth)
        t->root = x;
      if (y && (y->state == 1 || depth > 500))
        {
          /* the way from the first entry to here, and the step that closes the ring */
          for (struct tic_entry *z = t->root; z; z = z == x ? NULL : z->next)
            TIC_ABOUT_LINE (t, x, x->e.use[u].line, "problem with use=%s", z->asked);
          TIC_ABOUT_LINE (t, x, x->e.use[u].line, "merge failed, infinite loop");
          return x->state = -1;
        }
      if (y)
        {
          x->next = y;
          if (tic_resolve (t, y, depth + 1) < 0)
            return x->state = -1;
          tic_merge (&x->e, &y->e);
          continue;
        }
      struct ti_entry other;
      if (bashos_ti_find (NULL, name, 1, &other) < 0)
        {
          TIC_ABOUT_LINE (t, x, x->e.use[u].line, "resolution of use=%s failed", name);
          return x->state = -1;
        }
      tic_merge (&x->e, &other);
      bashos_ti_free (&other);
    }
  /* What only others cancelled is not there; names of its own kind stay, without a value. */
  for (int i = 0; i < TI_ALL; i++)
    if (x->e.v[i].state == TI_CANCELLED && own[i] == TI_ABSENT)
      x->e.v[i].state = TI_ABSENT;
  for (size_t i = own_ext; i < x->e.next; i++)
    if (x->e.ext[i].v.state == TI_CANCELLED)
      x->e.ext[i].v.state = TI_ABSENT;
  if (x->e.next > 1)
    qsort (x->e.ext, x->e.next, sizeof *x->e.ext, tic_by_ext_name);
  if (!t->literal)
    tic_complete (&x->e);
  x->state = 2;
  return 0;
}

static void
tic_drop_uses (struct ti_entry *e)
{
  for (size_t i = 0; i < e->nuse; i++)
    free (e->use[i].name);
  e->nuse = 0;
}

/* ---- checks ---- */

/* Does every branch of the expression have its beginning? */
static void
tic_check_text (struct tic *t, struct tic_entry *x, const char *name, const char *s)
{
  int level = 0;
  char primary[80];
  tic_primary (primary, sizeof primary, x->e.names);
  for (; *s; s++)
    {
      if (*s != '%' || !*++s)
        {
          if (!*s)
            break;
          continue;
        }
      if (*s == '\'' && s[1] && s[2])
        s += 2;
      else if (*s == '?')
        level++;
      else if ((*s == 't' || *s == 'e' || *s == ';') && level <= 0)
        TIC_ABOUT (t, x, "%s: %%%c without %%? in %s", primary, *s, name);
      else if (*s == ';')
        level--;
    }
}

static void
tic_check (struct tic *t, struct tic_entry *x)
{
  for (int i = TI_STR0; i < TI_ALL; i++)
    if (x->e.v[i].state == TI_SET && tic_params (ti_name (i)->name))
      tic_check_text (t, x, ti_name (i)->name, x->e.v[i].str);
  for (size_t i = 0; i < x->e.next; i++)
    if (x->e.ext[i].type == TI_STR && x->e.ext[i].v.state == TI_SET)
      tic_check_text (t, x, x->e.ext[i].name, x->e.ext[i].v.str);
}

/* ---- the database ---- */

static const char *
tic_env (const char *name)
{
  SHELL_VAR *v = find_variable (name);
  const char *s = v && exported_p (v) ? value_cell (v) : NULL;
  return s && *s ? s : NULL;
}

/* Can entries be written to DIR, now or once it is made? */
static int
tic_usable (const char *dir)
{
  struct stat st;
  if (stat (dir, &st) == 0)
    {
      if (!S_ISDIR (st.st_mode))
        errno = ENOTDIR;
      return S_ISDIR (st.st_mode) && access (dir, R_OK | W_OK | X_OK) == 0;
    }
  if (errno != ENOENT)
    return 0;
  char *up = savestring (dir), *slash = strrchr (up, '/');
  if (slash == up)
    up[1] = '\0';
  else if (slash)
    *slash = '\0';
  int ok = access (slash ? up : ".", W_OK | X_OK) == 0;
  free (up);
  return ok;
}

static int
tic_cannot (const struct tic *t, const char *what, const char *path)
{
  int e = errno;
  fflush (stdout);
  fprintf (stderr, "%s: %s '%s': %s\n", t->me, what, path, strerror (e));
  return -1;
}

/* A word about FAULT, with the number and text of errno. */
static int
tic_fail (const struct tic *t, const struct tic_entry *x, const char *fault)
{
  int e = errno;
  TIC_ABOUT (t, x, "%s: (errno %d) %s", fault, e, strerror (e));
  return -1;
}

static int
tic_make_dir (const char *path)
{
  struct stat st;
  if (mkdir (path, 0777) == 0)
    return 0;
  if (errno != EEXIST || stat (path, &st) < 0)
    return errno == ENOENT && lstat (path, &st) == 0 ? (errno = EEXIST, -1) : -1;
  if (S_ISDIR (st.st_mode) && access (path, R_OK | W_OK | X_OK) == 0)
    return 0;
  errno = EPERM;
  return -1;
}

/* Settle where compiled entries go: what was given, or else TERMINFO or the folder of the system, or else one of
   the user's own. X is the first entry, for the message. */
static int
tic_place (struct tic *t, const char *given, const struct tic_entry *x)
{
  const char *home = tic_env ("HOME"), *env = tic_env ("TERMINFO");
  const char *first = given ? given : env ? env : TIC_SYSTEM;
  char *own = NULL;
  int ok = tic_make_dir (first) == 0;

  if (!ok && !given && home)
    {
      own = xmalloc (strlen (home) + 11);
      sprintf (own, "%s/.terminfo", home);
      first = own;
      ok = tic_make_dir (first) == 0;
    }
  if (ok)
    {
      t->dir = realpath (first, NULL);
      ok = t->dir != NULL;
    }
  if (!ok)
    tic_fail (t, x, first);
  free (own);
  return ok ? 0 : -1;
}

static int
tic_list_places (const char *me, const char *given)
{
  const char *home = tic_env ("HOME"), *env = tic_env ("TERMINFO");
  const char *first = given ? given : env ? env : TIC_SYSTEM;
  int status = EXECUTION_SUCCESS;

  if (tic_usable (first))
    puts (first);
  else
    {
      fprintf (stderr, "%s: %s (no permission)\n", me, first);
      status = EXECUTION_FAILURE;
    }
  if (home)
    {
      char *own = xmalloc (strlen (home) + 11);
      sprintf (own, "%s/.terminfo", home);
      if (tic_usable (own))
        puts (own);
      free (own);
    }
  return sh_chkwrite (status);
}

/* Put DATA, or a link to TARGET, at PATH in one step, so that a reader never sees half an entry. */
static int
tic_put (const struct tic *t, const struct tic_entry *x, const char *path, const unsigned char *data, size_t len,
         const char *target)
{
  size_t room = strlen (path) + 32;
  char *temp = xmalloc (room);
  const char *slash = strrchr (path, '/');
  int fd = -1, ok = 0;

  for (int i = 0; i < 100 && !ok && fd < 0; i++)
    {
      snprintf (temp, room, "%.*s/.tic-%ld-%d", (int) (slash - path), path, (long) getpid (), i);
      if (target)
        ok = symlink (target, temp) == 0;
      else
        fd = open (temp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0666);
      if (!ok && fd < 0 && errno != EEXIST)
        break;
    }
  if (fd >= 0)
    {
      size_t done = 0;
      ok = 1;
      while (ok && done < len)
        {
          ssize_t w = write (fd, data + done, len - done);
          if (w > 0)
            done += (size_t) w;
          else if (w == 0 || errno != EINTR)
            ok = 0;
        }
      if (close (fd) < 0)
        ok = 0;
      if (!ok)
        {
          int e = errno;
          unlink (temp);
          errno = e;
        }
    }
  if (ok && rename (temp, path) < 0)
    {
      int e = errno;
      unlink (temp);
      errno = e;
      ok = 0;
    }
  if (!ok)
    {
      int e = errno;
      snprintf (temp, room, "cannot open %s", path);
      errno = e;
      tic_fail (t, x, temp);
    }
  free (temp);
  return ok ? 0 : -1;
}

static int
tic_was_written (struct tic *t, const char *name)
{
  for (size_t i = 0; i < t->nwritten; i++)
    if (!strcmp (t->written[i], name))
      return 1;
  t->written = xrealloc (t->written, (t->nwritten + 1) * sizeof *t->written);
  t->written[t->nwritten++] = savestring (name);
  return 0;
}

/* A number that is a character is written as one: %{65} as %'A'. */
static void
tic_shorten (struct ti_entry *e)
{
  for (int i = 0; i < TI_ALL; i++)
    {
      if (ti_type (i) != TI_STR || e->v[i].state != TI_SET || !e->v[i].str)
        continue;
      char *to = e->v[i].str;
      for (const char *p = to; *p; )
        {
          int n = 0, used = 0;
          if (*p != '%' || !p[1])
            {
              *to++ = *p++;
              continue;
            }
          if (p[1] == '{' && isdigit ((unsigned char) p[2]) && p[2] != '0' &&
              sscanf (p, "%%{%3d}%n", &n, &used) == 1 && used && n >= 32 && n < 127 && n != '\\')
            {
              to += sprintf (to, "%%'%c'", n);
              p += used;
              continue;
            }
          *to++ = *p++;
          *to++ = *p++;
        }
      *to = '\0';
    }
}

static int
tic_write (struct tic *t, struct tic_entry *x)
{
  unsigned char *data;
  size_t len;
  char *names, *next, *name;
  int rc = 0;

  tic_shorten (&x->e);
  if (bashos_ti_encode (&x->e, t->extended, &data, &len) < 0 || len > 32768)
    {
      TIC_ABOUT (t, x, "entry is larger than 32768 bytes");
      return -1;
    }
  names = savestring (x->e.names);
  char *description = strrchr (names, '|');
  if (description)
    *description = '\0';
  next = strchr (names, '|');
  if (next)
    *next++ = '\0';
  name = names;
  size_t room = strlen (t->dir) + strlen (x->e.names) + 8;
  char *path = xmalloc (room), *target = xmalloc (room + 16);
  if (tic_was_written (t, name))
    TIC_ABOUT (t, x, "name multiply defined.");
  snprintf (path, room, "%s/%c", t->dir, *name);
  if (tic_make_dir (path) < 0)
    rc = tic_fail (t, x, path);
  else
    {
      snprintf (path, room, "%s/%c/%s", t->dir, *name, name);
      if (strchr (name, '/'))           /* never out of the folder */
        {
          snprintf (target, room + 16, "cannot open %s", path);
          errno = ENOENT;
          rc = tic_fail (t, x, target);
        }
      else
        rc = tic_put (t, x, path, data, len, NULL);
      t->count_written += rc == 0;
    }
  while (rc == 0 && next)
    {
      char *alias = next;
      next = strchr (alias, '|');
      if (next)
        *next++ = '\0';
      if (!*alias || !strcmp (alias, ".") || !strcmp (alias, ".."))
        continue;
      if (strchr (alias, '/'))
        {
          TIC_ABOUT (t, x, "cannot link alias %s.", alias);
          continue;
        }
      if (!strcmp (alias, name))
        {
          TIC_ABOUT (t, x, "self-synonym ignored");
          continue;
        }
      tic_was_written (t, alias);
      snprintf (path, room, "%s/%c", t->dir, *alias);
      if (tic_make_dir (path) < 0)
        {
          rc = tic_fail (t, x, path);
          break;
        }
      snprintf (path, room, "%s/%c/%s", t->dir, *alias, alias);
      if (*alias == *name)
        snprintf (target, room, "%s", name);
      else
        snprintf (target, room, "../%c/%s", *name, name);
      rc = tic_put (t, x, path, NULL, 0, target);
    }
  free (path);
  free (target);
  free (names);
  free (data);
  return rc;
}

/* ---- the command ---- */

static void
tic_usage (const char *me)
{
  fprintf (stderr, "Usage: %s [-e names] [-o dir] [-R name] [-v[n]] [-V] [-w[n]] [-1aCDcfGgIKLNrsTtUx] source-file\n\n"
           "Options:\n"
           "  -o DIR          write compiled entries below DIR\n"
           "  -e NAMES        only these terminals: a list with commas, or a file with a /\n"
           "  -x, -a          keep user-defined names; also those with a dot before them\n"
           "  -c              check the source, write nothing\n"
           "  -s              tell how many entries were written, and where\n"
           "  -I, -L, -C, -K  print as terminfo, with long names, as termcap, for BSD\n"
           "  -r              put what \"use=\" names into the entry when printing\n"
           "  -0, -1, -w[N]   all on one line, one item a line, or N columns\n"
           "  -f, -W          indent expressions, wrap long strings\n"
           "  -g, -G          character constants as numbers, numbers as characters\n"
           "  -N, -U          do not add what the source leaves unsaid\n"
           "  -q, -t, -T      no comments, nothing that is commented out, no size limit\n"
           "  -R NAME         only what SVr1, Ultrix, HP, AIX or BSD know\n"
           "  -Q[N]           the compiled form: 1 hexadecimal, 2 base64, 3 both\n"
           "  -D, -V, -v[N]   list databases, print the version, tell more\n", me);
}

static int
tic_load (struct tic *t, const char *file)
{
  struct stat st;
  int fd, own = strcmp (file, "-") != 0;

  if (!own)
    {
      t->file = "<stdin>";
      fd = 0;
    }
  else if (stat (file, &st) == 0 && !S_ISREG (st.st_mode) && !S_ISCHR (st.st_mode) && !S_ISFIFO (st.st_mode))
    {
      fprintf (stderr, "%s: cannot open '%s'; it is not a file\n", t->me, file);
      return -1;
    }
  else if ((fd = open (file, O_RDONLY | O_CLOEXEC)) < 0)
    return tic_cannot (t, "cannot open", file);
  size_t room = 0;
  for (;;)
    {
      if (t->n == room)
        t->d = xrealloc (t->d, room = room * 2 + 65536);
      ssize_t r = read (fd, t->d + t->n, room - t->n);
      if (r > 0)
        t->n += (size_t) r;
      else if (r == 0)
        break;
      else if (errno != EINTR || interrupt_state)
        {
          tic_cannot (t, "cannot read", file);
          if (own)
            close (fd);
          return -1;
        }
      if (t->n > TIC_MAX_SOURCE)
        {
          errno = EFBIG;
          tic_cannot (t, "cannot read", file);
          if (own)
            close (fd);
          return -1;
        }
    }
  if (own)
    close (fd);
  if (t->n && t->d[t->n - 1] != '\n')
    {
      if (t->n == room)
        t->d = xrealloc (t->d, room + 1);
      t->d[t->n++] = '\n';
    }
  return 0;
}

/* The names after -e: a list, or the lines of a file. */
static char *
tic_only (const struct tic *t, const char *arg)
{
  if (!strchr (arg, '/'))
    return savestring (arg);
  FILE *f = fopen (arg, "re");
  struct tic_text b = { 0 };
  int c;
  if (!f)
    {
      tic_cannot (t, "cannot open", arg);
      return NULL;
    }
  tic_adds (&b, "");
  while ((c = getc (f)) != EOF)
    tic_add (&b, isspace (c) ? ',' : c);
  fclose (f);
  return b.s;
}

static int
tic_wanted (const struct tic *t, const char *names)
{
  char name[256];
  if (!t->only)
    return 1;
  for (const char *p = t->only; *p; )
    {
      size_t k = strcspn (p, ",");
      if (k && k < sizeof name)
        {
          memcpy (name, p, k);
          name[k] = '\0';
          if (tic_has_name (names, name))
            return 1;
        }
      p += k + (p[k] == ',');
    }
  return 0;
}

static void
tic_print (struct tic *t, struct tic_entry *x)
{
  if (!t->style.quiet)
    for (size_t i = x->comment; i < x->comment_end; )
      {
        const char *end = memchr (t->d + i, '\n', x->comment_end - i);
        size_t n = end ? (size_t) (end - t->d) - i + 1 : x->comment_end - i;
        fwrite (t->d + i, 1, n, stdout);
        i += n;
      }
  unsigned char *data;
  size_t length;
  if (!t->dump)
    bashos_ti_print (&x->e, &t->style, stdout);
  else if (bashos_ti_encode (&x->e, t->extended, &data, &length) == 0)
    {
      bashos_ti_dump (data, length, t->dump, stdout);
      free (data);
    }
}

int
bashos_tic (WORD_LIST *list, const char *me, int form)
{
  struct tic t;
  const char *file = NULL, *out = NULL;
  char *only = NULL;
  int status = EXECUTION_FAILURE, places = 0, extra = 0;

  if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help (me))
    return EXECUTION_SUCCESS;
  memset (&t, 0, sizeof t);
  t.me = me;
  t.style.form = form ? (char) form : 'I';
  t.style.width = 60;
  t.style.me = t.me;
  t.translate = form != 0;
  clearerr (stdout);
  for (int options = 1; list; list = list->next)
    {
      const char *w = list->word->word;
      if (!options || w[0] != '-' || !w[1])
        {
          extra += file != NULL;
          file = w;
          continue;
        }
      if (!strcmp (w, "--"))
        {
          options = 0;
          continue;
        }
      for (const char *p = w + 1; *p; p++)
        {
          const char *arg = NULL;
          int number = 0;
          if (strchr ("eoR", *p))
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
                  fprintf (stderr, "%s: option requires an argument -- '%c'\n", me, *p);
                  tic_usage (me);
                  goto done;
                }
            }
          else if (strchr ("Qvw", *p))
            {
              char option = *p;
              int digits = 0;
              while (isdigit ((unsigned char) p[1]))
                {
                  number = number < 100000 ? number * 10 + *++p - '0' : (p++, number);
                  digits++;
                }
              if (option == 'Q')
                t.dump = digits ? number : 3;
              else if (option == 'v')
                t.verbose = digits ? number : 1;
              else
                t.style.width = digits && number ? number : 60;
              continue;
            }
          switch (*p)
            {
            case '0': t.style.width = 0; break;
            case '1': t.style.width = 1; break;
            case 'a': t.dotted = t.extended = t.style.extended = 1; break;
            case 'C': case 'K':
              /* -K says how termcap is to look, but does not ask for it. */
              if (*p == 'C')
                {
                  t.translate = 1;
                  if (t.style.form != 'L')
                    t.style.form = 'C';
                }
              else
                t.style.bsd = 1;
              break;
            case 'c': t.check = 1; break;
            case 'D': places = 1; break;
            case 'e':
              free (only);
              if (!(only = tic_only (&t, arg)))
                goto done;
              break;
            case 'f': t.style.indent = 1; break;
            case 'G': t.style.literals = 'c'; break;
            case 'g': t.style.literals = 'n'; break;
            case 'I':
              t.translate = 1;
              if (t.style.form != 'C' || form)
                t.style.form = 'I';
              break;
            case 'L': t.translate = 1; t.style.form = 'L'; break;
            case 'N': t.style.plain = t.literal = 1; break;
            case 'o': out = arg; break;
            case 'q': t.style.quiet = 1; break;
            case 'R': t.style.subset = arg; break;
            case 'r': t.resolve = 1; break;
            case 's': t.summary = 1; break;
            case 'T': t.style.unlimited = 1; break;
            case 't': t.style.no_dots = 1; break;
            case 'U': t.literal = 1; break;
            case 'V':
              puts ("ncurses 6.5.20250216");
              status = sh_chkwrite (EXECUTION_SUCCESS);
              goto done;
            case 'W': t.style.wrap = 1; break;
            case 'x': t.extended = t.style.extended = 1; break;
            default:
              fprintf (stderr, "%s: invalid option -- '%c'\n", me, *p);
              tic_usage (me);
              goto done;
            }
          if (arg)
            break;
        }
    }
  t.only = only;
  if (places)
    {
      status = tic_list_places (me, out);
      goto done;
    }
  if (extra || !file)
    {
      const char *type = tic_env ("TERM"), *caps = tic_env ("TERMCAP");
      if (!extra && form == 'I' && type)
        {
          /* captoinfo by itself takes the entry of this terminal. */
          file = caps && *caps == '/' ? caps : "/etc/termcap";
          if (!only)
            t.only = only = savestring (type);
        }
      else
        {
          fprintf (stderr, "%s: %s  Usage:\n\t%s [-e names] [-o dir] [-R name] [-v[n]] [-V] [-w[n]] [-1aCDcfGgIKLNrsTtUx] source-file\n", me,
                   extra ? "Too many file names." : "File name needed.", me);
          goto done;
        }
    }
  t.file = file;
  if (tic_load (&t, file) < 0)
    goto done;
  int got = tic_read (&t);
  if (got < 0)
    {
      /* A file that does not begin with a name is no failure. */
      if (got == -2)
        status = EXECUTION_SUCCESS;
      goto done;
    }
  status = EXECUTION_SUCCESS;
  if (!t.translate || t.check || t.resolve)
    {
      if (!tic_all_known (&t))
        {
          status = t.check ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
          goto done;
        }
      for (size_t i = 0; i < t.count; i++)
        if (tic_resolve (&t, &t.all[i], 0) < 0)
          {
            status = t.check ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
            goto done;
          }
      for (size_t i = 0; i < t.count; i++)
        tic_drop_uses (&t.all[i].e);
    }
  if (!t.translate && !t.check && t.count && tic_place (&t, out, &t.all[t.count - 1]) < 0)
    {
      status = EXECUTION_FAILURE;
      goto done;
    }
  for (size_t i = 0; i < t.count && !interrupt_state; i++)
    {
      struct tic_entry *x = &t.all[i];
      if (!tic_wanted (&t, x->e.names))
        continue;
      if (t.check)
        tic_check (&t, x);
      else if (t.translate)
        tic_print (&t, x);
      else if (tic_write (&t, x) < 0)
        {
          status = EXECUTION_FAILURE;
          goto done;
        }
    }
  if (t.summary && t.dir)
    fprintf (stderr, "%d entries written to %s\n", t.count_written, t.dir);
  if (interrupt_state)
    status = 128 + 2;
done:
  for (size_t i = 0; i < t.count; i++)
    bashos_ti_free (&t.all[i].e);
  for (size_t i = 0; i < t.nwritten; i++)
    free (t.written[i]);
  free (t.written);
  free (t.all);
  free (t.d);
  free (t.dir);
  free (only);
  fflush (stderr);
  return status ? status : sh_chkwrite (EXECUTION_SUCCESS);
}

static struct tic_entry *
tic_used (struct tic *t, const struct tic_entry *x, size_t u)
{
  for (size_t i = 0; i < t->count; i++)
    if (tic_has_name (t->all[i].e.names, x->e.use[u].name))
      return &t->all[i];
  return NULL;
}

/* For toe: which entries of FILE use which, or with REVERSE are used by which. */
int
bashos_tic_uses (const char *file, int reverse)
{
  struct tic t;
  char name[256];

  memset (&t, 0, sizeof t);
  t.me = "toe";
  t.file = file;
  t.extended = 1;
  if (access (file, R_OK) < 0)
    {
      fprintf (stderr, "toe: can't open %s\n", file);
      return EXECUTION_FAILURE;
    }
  struct stat st;
  if (stat (file, &st) == 0 && !S_ISDIR (st.st_mode) && tic_load (&t, file) == 0)
    tic_read (&t);
  for (size_t i = 0; i < t.count && !interrupt_state; i++)
    {
      struct tic_entry *x = &t.all[i];
      int some = 0;
      tic_primary (name, sizeof name, x->e.names);
      if (!reverse)
        for (size_t u = 0; u < x->e.nuse; u++)
          {
            printf ("%s%s", some ? "" : name, some ? " " : ": ");
            some = 1;
            fputs (x->e.use[u].name, stdout);
          }
      else
        for (size_t k = 0; k < t.count; k++)
          for (size_t u = 0; u < t.all[k].e.nuse; u++)
            if (tic_used (&t, &t.all[k], u) == x)
              {
                printf ("%s%s", some ? "" : name, some ? " " : ": ");
            some = 1;
                printf ("%.*s", bashos_ti_first_name (t.all[k].e.names), t.all[k].e.names);
              }
      if (some)
        putchar ('\n');
    }
  for (size_t i = 0; i < t.count; i++)
    bashos_ti_free (&t.all[i].e);
  free (t.all);
  free (t.d);
  return EXECUTION_SUCCESS;
}

int
tic_builtin (WORD_LIST *list)
{
  return bashos_tic (list, "tic", 0);
}

char *tic_doc[] = {
  "Compile descriptions of terminals.",
  "",
  "Read FILE, which holds entries in the form of terminfo or termcap, and",
  "write a compiled entry for each terminal to the database: to DIR, to the",
  "folder in TERMINFO, to /etc/terminfo, or to ~/.terminfo when that one",
  "cannot be written. With - as FILE, read the standard input.",
  "",
  "Options:",
  "  -x               also user-defined names",
  "  -o DIR           write below DIR",
  "  -e NAMES         only these terminals, with commas between them",
  "  -c, -s           only check the source; tell how many were written",
  "  -I, -L, -C       print the entries instead: as terminfo, with long",
  "                   names, or as termcap",
  "  -1, -0, -w N     one item a line, all on one line, or lines of N columns",
  "  -r               print entries with all that \"use=\" brings",
  "",
  "Exit Status:",
  "Returns success unless the source has a fault that stops the work, or an",
  "entry cannot be written.",
  (char *) NULL
};

struct builtin tic_struct = {
  "tic", tic_builtin, BUILTIN_ENABLED, tic_doc,
  "tic [-01acCDfgGIKLNqrstTUVWx] [-e NAMES] [-o DIR] [-Q[N]] [-R SUBSET] [-v[N]] [-w[N]] FILE", 0
};
