/* SPDX-License-Identifier: MIT */
/* bashgettext.c — look a message up in a script's own .mo catalog.
 *
 *   bashgettext [-v VAR] [-c CONTEXT] DOMAIN MSGID [MSGID-PLURAL COUNT]
 *
 * Finds the translation of MSGID the way GNU gettext does for a program
 * that called bindtextdomain (DOMAIN, $TEXTDOMAINDIR):
 *
 *   - the message locale is the first non-empty one of LC_ALL,
 *     LC_MESSAGES and LANG; when it is C or POSIX (or C.<codeset>),
 *     or none is set, nothing is translated;
 *   - otherwise each colon-separated entry of LANGUAGE is tried in turn,
 *     or the locale name when LANGUAGE is empty; an entry of C or POSIX
 *     ends the search untranslated;
 *   - each entry LL_TT.CODESET@MOD is tried from the most specific name
 *     to the bare language, as GNU does (LL_TT.utf8 for LL_TT.UTF-8, then
 *     LL_TT, LL.CODESET, LL...), in
 *     DIR/NAME/LC_MESSAGES/DOMAIN.mo, DIR being $TEXTDOMAINDIR or
 *     /usr/share/locale;
 *   - a catalog that exists but lacks MSGID does not stop the search.
 *
 * With MSGID-PLURAL and COUNT the form is chosen with the catalog's
 * Plural-Forms expression (n != 1 when it has none). COUNT is read as
 * the ngettext program reads it: a decimal unsigned long, anything else
 * selects the plural rule's value for 99.
 *
 * The catalogs are read, never written, mapped or executed. A file is
 * used only if it is a regular file of at most 16 MiB with a valid .mo
 * header (either byte order, major revision 0 or 1), tables inside the
 * file and every string it returns NUL-terminated inside the file.
 * Anything else is skipped as if the file were absent. The plural
 * expression is parsed by a bounded recursive-descent evaluator (C
 * operators ?: || && == != < > <= >= + - * / % ! and parentheses over n
 * and decimal numbers); a malformed expression or a division by zero
 * selects the first form. No character set conversion is done: the
 * translation is printed as the catalog holds it.
 *
 * Bash's $"..." uses the same lookup (bashos_gettext_localetrans, called
 * from locale.c when this builtin is compiled in), with TEXTDOMAIN and
 * TEXTDOMAINDIR as the domain and directory.
 *
 * Exit status: 0 with the translation printed (no newline added) or
 * assigned to VAR; 1, with nothing printed and VAR left alone, when there
 * is no translation; 2 for a usage error.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "loadables.h"

#define BGT_MAX_FILE (16UL * 1024 * 1024)
#define BGT_MAX_NAME 255
#define BGT_MAX_LANGLIST 4096
#define BGT_MAX_EXPR 512
#define BGT_MAX_DEPTH 64
#define BGT_CACHE 4
#define BGT_DEFAULT_DIR "/usr/share/locale"

struct bgt_cat {
  int used;
  dev_t dev;
  ino_t ino;
  off_t size;
  struct timespec mtime;
  unsigned char *data;
  size_t len;
  int swap;
  uint32_t n, otab, ttab;
  unsigned long nplurals;
  char plural[BGT_MAX_EXPR + 1];	/* empty: no expression, use n != 1 */
};

static struct bgt_cat bgt_cache[BGT_CACHE];
static unsigned int bgt_next;

static uint32_t
bgt_u32 (const struct bgt_cat *c, size_t off)
{
  const unsigned char *p = c->data + off;
  if (c->swap)
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
  return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0];
}

/* String I of table TAB (otab or ttab): its start and length, checked to
   lie inside the file and end in a NUL. Returns 0 when invalid. */
static int
bgt_string (const struct bgt_cat *c, uint32_t tab, uint32_t i,
	    const char **sp, size_t *lenp)
{
  uint64_t ent = (uint64_t)tab + (uint64_t)i * 8;
  uint32_t l, o;

  if (ent + 8 > c->len)
    return 0;
  l = bgt_u32 (c, ent);
  o = bgt_u32 (c, ent + 4);
  if ((uint64_t)o + l >= c->len || c->data[(size_t)o + l] != '\0')
    return 0;
  *sp = (const char *)c->data + o;
  *lenp = l;
  return 1;
}

/* Index of the entry whose msgid (its first NUL-terminated string) is
   KEY, or -1. */
static long
bgt_find (const struct bgt_cat *c, const char *key)
{
  size_t klen = strlen (key);
  const char *s;
  size_t l;
  uint32_t i;

  for (i = 0; i < c->n; i++)
    {
      if (bgt_string (c, c->otab, i, &s, &l) == 0)
	continue;
      if (klen <= l && memcmp (s, key, klen) == 0 && s[klen] == '\0')
	return (long)i;
    }
  return -1;
}

/* --- Plural-Forms expression ------------------------------------------ */

struct bgt_ev {
  const char *p;
  unsigned long n;
  int err;
};

static unsigned long bgt_expr (struct bgt_ev *, int, int);

static void
bgt_ws (struct bgt_ev *e)
{
  while (*e->p == ' ' || *e->p == '\t' || *e->p == '\n' || *e->p == '\r')
    e->p++;
}

static unsigned long
bgt_prim (struct bgt_ev *e, int live, int d)
{
  unsigned long v;

  bgt_ws (e);
  if (d > BGT_MAX_DEPTH)
    {
      e->err = 1;
      return 0;
    }
  if (*e->p == '!')
    {
      e->p++;
      return !bgt_prim (e, live, d + 1);
    }
  if (*e->p == '(')
    {
      e->p++;
      v = bgt_expr (e, live, d + 1);
      bgt_ws (e);
      if (*e->p != ')')
	{
	  e->err = 1;
	  return 0;
	}
      e->p++;
      return v;
    }
  if (*e->p == 'n')
    {
      e->p++;
      return e->n;
    }
  if (*e->p >= '0' && *e->p <= '9')
    {
      v = 0;
      while (*e->p >= '0' && *e->p <= '9')
	{
	  unsigned long dg = (unsigned long)(*e->p - '0');
	  if (v > (ULONG_MAX - dg) / 10)
	    {
	      e->err = 1;
	      return 0;
	    }
	  v = v * 10 + dg;
	  e->p++;
	}
      return v;
    }
  e->err = 1;
  return 0;
}

/* Binary operators by precedence level, lowest first. */
static int
bgt_binop (struct bgt_ev *e, int level)
{
  const char *p = e->p;

  switch (level)
    {
    case 0:
      if (p[0] == '|' && p[1] == '|') return 2;
      break;
    case 1:
      if (p[0] == '&' && p[1] == '&') return 2;
      break;
    case 2:
      if ((p[0] == '=' || p[0] == '!') && p[1] == '=') return 2;
      break;
    case 3:
      if ((p[0] == '<' || p[0] == '>') && p[1] == '=') return 2;
      if (p[0] == '<' || p[0] == '>') return 1;
      break;
    case 4:
      if (p[0] == '+' || p[0] == '-') return 1;
      break;
    case 5:
      if (p[0] == '*' || p[0] == '/' || p[0] == '%') return 1;
      break;
    }
  return 0;
}

static unsigned long
bgt_level (struct bgt_ev *e, int level, int live, int d)
{
  unsigned long l, r;
  int w;
  char op0, op1;

  if (d > BGT_MAX_DEPTH)
    {
      e->err = 1;
      return 0;
    }
  if (level > 5)
    return bgt_prim (e, live, d + 1);
  l = bgt_level (e, level + 1, live, d + 1);
  for (;;)
    {
      bgt_ws (e);
      if (e->err || (w = bgt_binop (e, level)) == 0)
	return l;
      op0 = e->p[0];
      op1 = w == 2 ? e->p[1] : 0;
      e->p += w;
      /* || and && do not evaluate a right side they do not need. */
      if (level == 0)
	{
	  r = bgt_level (e, level + 1, live && !l, d + 1);
	  l = l || r;
	  continue;
	}
      if (level == 1)
	{
	  r = bgt_level (e, level + 1, live && l, d + 1);
	  l = l && r;
	  continue;
	}
      r = bgt_level (e, level + 1, live, d + 1);
      switch (op0)
	{
	case '=': l = l == r; break;
	case '!': l = l != r; break;
	case '<': l = op1 ? l <= r : l < r; break;
	case '>': l = op1 ? l >= r : l > r; break;
	case '+': l = l + r; break;
	case '-': l = l - r; break;
	case '*': l = l * r; break;
	case '/':
	case '%':
	  if (r == 0)
	    {
	      if (live)
		e->err = 1;
	      l = 0;
	    }
	  else
	    l = op0 == '/' ? l / r : l % r;
	  break;
	}
    }
}

static unsigned long
bgt_expr (struct bgt_ev *e, int live, int d)
{
  unsigned long c, a, b;

  if (d > BGT_MAX_DEPTH)
    {
      e->err = 1;
      return 0;
    }
  c = bgt_level (e, 0, live, d + 1);
  bgt_ws (e);
  if (e->err || *e->p != '?')
    return c;
  e->p++;
  a = bgt_expr (e, live && c, d + 1);
  bgt_ws (e);
  if (*e->p != ':')
    {
      e->err = 1;
      return 0;
    }
  e->p++;
  b = bgt_expr (e, live && !c, d + 1);
  return c ? a : b;
}

/* Plural form index for N; 0 when the expression is unusable. */
static unsigned long
bgt_plural (const struct bgt_cat *c, unsigned long n)
{
  struct bgt_ev e;
  unsigned long v;

  if (c->plural[0] == '\0')
    return n != 1;
  e.p = c->plural;
  e.n = n;
  e.err = 0;
  v = bgt_expr (&e, 1, 0);
  bgt_ws (&e);
  if (*e.p == ';')
    {
      e.p++;
      bgt_ws (&e);
    }
  if (e.err || *e.p != '\0')
    return 0;
  return v;
}

/* Read "Plural-Forms: nplurals=K; plural=EXPR;" from the header entry. */
static void
bgt_header (struct bgt_cat *c)
{
  const char *h, *p, *end, *q;
  size_t l, el;
  long i;
  unsigned long np;
  char *ep;

  c->nplurals = 2;
  c->plural[0] = '\0';
  i = bgt_find (c, "");
  if (i < 0 || bgt_string (c, c->ttab, (uint32_t)i, &h, &l) == 0)
    return;
  end = h + l;
  for (p = h; p < end; p = q + 1)
    {
      q = memchr (p, '\n', (size_t)(end - p));
      if (q == 0)
	q = end;
      if ((size_t)(q - p) > 13 && strncmp (p, "Plural-Forms:", 13) == 0)
	break;
      if (q == end)
	return;
    }
  if (p >= end)
    return;
  /* The line ends at q; strtoul and the copy below stay before it. */
  p += 13;
  while (p < q && (*p == ' ' || *p == '\t'))
    p++;
  if ((size_t)(q - p) < 9 || strncmp (p, "nplurals=", 9) != 0)
    return;
  p += 9;
  if (p >= q || *p < '0' || *p > '9')
    return;
  errno = 0;
  np = strtoul (p, &ep, 10);
  if (errno || ep > q || np == 0)
    return;
  p = ep;
  while (p < q && *p != ';')
    p++;
  if (p >= q)
    return;
  p++;
  while (p < q && (*p == ' ' || *p == '\t'))
    p++;
  if ((size_t)(q - p) < 7 || strncmp (p, "plural=", 7) != 0)
    return;
  p += 7;
  el = (size_t)(q - p);
  if (el == 0 || el > BGT_MAX_EXPR)
    return;
  c->nplurals = np;
  memcpy (c->plural, p, el);
  c->plural[el] = '\0';
}

/* --- Catalog files ---------------------------------------------------- */

static int
bgt_read (int fd, unsigned char *buf, size_t len)
{
  size_t got = 0;
  ssize_t r;

  while (got < len)
    {
      r = read (fd, buf + got, len - got);
      if (r < 0 && errno == EINTR)
	continue;
      if (r <= 0)
	return 0;
      got += (size_t)r;
    }
  return 1;
}

static const struct bgt_cat *
bgt_load (const char *path)
{
  struct stat st;
  struct bgt_cat c, *slot;
  unsigned int i;
  uint32_t magic, rev;
  int fd, save = errno;

  /* Only regular files are opened: a FIFO or device node in a catalog
     directory is never touched. */
  if (stat (path, &st) < 0 || !S_ISREG (st.st_mode))
    {
      errno = save;
      return 0;
    }
  fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
  if (fd < 0)
    {
      errno = save;
      return 0;
    }
  if (fstat (fd, &st) < 0 || !S_ISREG (st.st_mode)
      || st.st_size < 28 || (unsigned long)st.st_size > BGT_MAX_FILE)
    goto fail;
  for (i = 0; i < BGT_CACHE; i++)
    {
      slot = &bgt_cache[i];
      if (slot->used && slot->dev == st.st_dev && slot->ino == st.st_ino
	  && slot->size == st.st_size
	  && slot->mtime.tv_sec == st.st_mtim.tv_sec
	  && slot->mtime.tv_nsec == st.st_mtim.tv_nsec)
	{
	  close (fd);
	  errno = save;
	  return slot;
	}
    }

  memset (&c, 0, sizeof c);
  c.len = (size_t)st.st_size;
  c.data = malloc (c.len);
  if (c.data == 0 || bgt_read (fd, c.data, c.len) == 0)
    goto fail_free;
  magic = (uint32_t)c.data[0] | (uint32_t)c.data[1] << 8
	  | (uint32_t)c.data[2] << 16 | (uint32_t)c.data[3] << 24;
  if (magic == 0x950412deU)
    c.swap = 0;
  else if (magic == 0xde120495U)
    c.swap = 1;
  else
    goto fail_free;
  rev = bgt_u32 (&c, 4);
  if ((rev >> 16) > 1)
    goto fail_free;
  c.n = bgt_u32 (&c, 8);
  c.otab = bgt_u32 (&c, 12);
  c.ttab = bgt_u32 (&c, 16);
  if ((uint64_t)c.n * 8 > c.len
      || (uint64_t)c.otab + (uint64_t)c.n * 8 > c.len
      || (uint64_t)c.ttab + (uint64_t)c.n * 8 > c.len)
    goto fail_free;
  close (fd);
  c.dev = st.st_dev;
  c.ino = st.st_ino;
  c.size = st.st_size;
  c.mtime = st.st_mtim;
  c.used = 1;
  bgt_header (&c);

  slot = &bgt_cache[bgt_next++ % BGT_CACHE];
  if (slot->used)
    free (slot->data);
  *slot = c;
  errno = save;
  return slot;

fail_free:
  free (c.data);
fail:
  close (fd);
  errno = save;
  return 0;
}

/* Translation of KEY in the catalog at PATH, form chosen for N when
   PLURAL; 0 when the file is unusable or lacks KEY. */
static const char *
bgt_lookup_file (const char *path, const char *key, int plural,
		 unsigned long n)
{
  const struct bgt_cat *c;
  const char *t, *p, *end, *z;
  size_t tl;
  unsigned long idx;
  long i;

  c = bgt_load (path);
  if (c == 0)
    return 0;
  i = bgt_find (c, key);
  if (i < 0 || bgt_string (c, c->ttab, (uint32_t)i, &t, &tl) == 0)
    return 0;
  if (!plural)
    return t;
  idx = bgt_plural (c, n);
  if (idx >= c->nplurals)
    idx = 0;
  end = t + tl;
  for (p = t; idx > 0; idx--)
    {
      z = memchr (p, '\0', (size_t)(end - p));
      if (z == 0 || z + 1 >= end)
	return t;
      p = z + 1;
    }
  return p;
}

/* GNU _nl_normalize_codeset: lower-case letters and digits only, "iso"
   in front of an all-digit result. */
static void
bgt_normcs (const char *cs, size_t len, char *out, size_t outsz)
{
  size_t i, o = 0;
  int alpha = 0;

  for (i = 0; i < len; i++)
    if ((cs[i] >= 'A' && cs[i] <= 'Z') || (cs[i] >= 'a' && cs[i] <= 'z'))
      alpha = 1;
  if (!alpha && outsz > 3)
    {
      memcpy (out, "iso", 3);
      o = 3;
    }
  for (i = 0; i < len && o + 1 < outsz; i++)
    {
      char ch = cs[i];
      if (ch >= 'A' && ch <= 'Z')
	out[o++] = (char)(ch - 'A' + 'a');
      else if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9'))
	out[o++] = ch;
    }
  out[o] = '\0';
}

#define XPG_NORM_CODESET 1
#define XPG_CODESET 2
#define XPG_TERRITORY 4
#define XPG_MODIFIER 8

/* Try every name GNU derives from the locale name NAME (LEN bytes). */
static const char *
bgt_lookup_lang (const char *dir, const char *domain, const char *name,
		 size_t len, const char *key, int plural, unsigned long n)
{
  const char *lang, *terr = 0, *cs = 0, *mod = 0, *p, *end = name + len, *r;
  size_t langl, terrl = 0, csl = 0, modl = 0;
  char norm[BGT_MAX_NAME + 4], path[PATH_MAX];
  int mask = 0, cnt, w;

  lang = name;
  for (p = name; p < end && *p != '_' && *p != '.' && *p != '@'; p++)
    ;
  langl = (size_t)(p - name);
  if (langl == 0)
    return 0;
  if (p < end && *p == '_')
    {
      terr = ++p;
      while (p < end && *p != '.' && *p != '@')
	p++;
      terrl = (size_t)(p - terr);
      mask |= XPG_TERRITORY;
    }
  if (p < end && *p == '.')
    {
      cs = ++p;
      while (p < end && *p != '@')
	p++;
      csl = (size_t)(p - cs);
      mask |= XPG_CODESET;
      bgt_normcs (cs, csl, norm, sizeof norm);
      if (strlen (norm) != csl || memcmp (norm, cs, csl) != 0)
	mask |= XPG_NORM_CODESET;
    }
  if (p < end && *p == '@')
    {
      mod = ++p;
      modl = (size_t)(end - p);
      mask |= XPG_MODIFIER;
    }

  for (cnt = mask; cnt >= 0; cnt--)
    {
      if ((cnt & ~mask) != 0
	  || ((cnt & XPG_CODESET) && (cnt & XPG_NORM_CODESET)))
	continue;
      w = snprintf (path, sizeof path, "%s/%.*s%s%.*s%s%.*s%s%s%s%.*s/LC_MESSAGES/%s.mo",
		    dir, (int)langl, lang,
		    (cnt & XPG_TERRITORY) ? "_" : "",
		    (int)((cnt & XPG_TERRITORY) ? terrl : 0), terr ? terr : "",
		    (cnt & XPG_CODESET) ? "." : "",
		    (int)((cnt & XPG_CODESET) ? csl : 0), cs ? cs : "",
		    (cnt & XPG_NORM_CODESET) ? "." : "",
		    (cnt & XPG_NORM_CODESET) ? norm : "",
		    (cnt & XPG_MODIFIER) ? "@" : "",
		    (int)((cnt & XPG_MODIFIER) ? modl : 0), mod ? mod : "",
		    domain);
      if (w < 0 || (size_t)w >= sizeof path)
	continue;
      r = bgt_lookup_file (path, key, plural, n);
      if (r)
	return r;
    }
  return 0;
}

static const char *
bgt_var (const char *name)
{
  const char *v = get_string_value (name);
  return (v && *v) ? v : 0;
}

/* The C or POSIX locale, under any codeset: no translation. */
static int
bgt_c_locale (const char *l, size_t len)
{
  if ((len == 1 && l[0] == 'C') || (len == 5 && memcmp (l, "POSIX", 5) == 0))
    return 1;
  if (len > 2 && l[0] == 'C' && (l[1] == '.' || l[1] == '@'))
    return 1;
  if (len > 6 && memcmp (l, "POSIX", 5) == 0 && (l[5] == '.' || l[5] == '@'))
    return 1;
  return 0;
}

/* A locale name usable as a directory component. */
static int
bgt_name_ok (const char *s, size_t len)
{
  return len > 0 && len <= BGT_MAX_NAME && s[0] != '.'
	 && memchr (s, '/', len) == 0;
}

/* The lookup itself; returns a string inside a cached catalog, valid
   until the next lookup, or 0. */
static const char *
bgt_translate (const char *domain, const char *dir, const char *ctx,
	       const char *msgid, int plural, unsigned long n)
{
  const char *loc, *langs, *p, *e, *r;
  char *key;
  size_t dl, kl, cl;

  if (domain == 0 || msgid == 0 || *msgid == '\0')
    return 0;
  dl = strlen (domain);
  if (!bgt_name_ok (domain, dl))
    return 0;
  if (dir == 0 || *dir == '\0')
    dir = BGT_DEFAULT_DIR;
  if (strlen (dir) >= PATH_MAX)
    return 0;

  loc = bgt_var ("LC_ALL");
  if (loc == 0)
    loc = bgt_var ("LC_MESSAGES");
  if (loc == 0)
    loc = bgt_var ("LANG");
  if (loc == 0 || bgt_c_locale (loc, strlen (loc)))
    return 0;
  langs = bgt_var ("LANGUAGE");
  if (langs == 0)
    langs = loc;
  if (strlen (langs) > BGT_MAX_LANGLIST)
    return 0;

  kl = strlen (msgid);
  cl = ctx ? strlen (ctx) : 0;
  key = malloc (cl + 1 + kl + 1);
  if (key == 0)
    return 0;
  if (ctx)
    {
      memcpy (key, ctx, cl);
      key[cl++] = '\004';
    }
  memcpy (key + cl, msgid, kl + 1);

  r = 0;
  for (p = langs; *p && r == 0; p = *e ? e + 1 : e)
    {
      e = strchr (p, ':');
      if (e == 0)
	e = p + strlen (p);
      if (e == p)
	continue;
      if (bgt_c_locale (p, (size_t)(e - p)))
	break;
      if (!bgt_name_ok (p, (size_t)(e - p)))
	continue;
      r = bgt_lookup_lang (dir, domain, p, (size_t)(e - p), key, plural, n);
    }
  free (key);
  return r;
}

/* For bash's $"...": a fresh copy of the translation of STRING in DOMAIN
   (catalogs under DIR), or 0. */
char *
bashos_gettext_localetrans (const char *domain, const char *dir,
			    const char *string)
{
  const char *r = bgt_translate (domain, dir, 0, string, 0, 1);
  char *t;

  if (r == 0)
    return 0;
  t = xmalloc (strlen (r) + 1);
  strcpy (t, r);
  return t;
}

int
bashgettext_builtin (WORD_LIST *list)
{
  const char *var = 0, *ctx = 0, *domain, *msgid, *mplural = 0, *count;
  const char *r;
  unsigned long n = 1;
  char *ep;
  int opt;

  reset_internal_getopt ();
  while ((opt = internal_getopt (list, "v:c:")) != -1)
    {
      switch (opt)
	{
	case 'v':
	  var = list_optarg;
	  break;
	case 'c':
	  ctx = list_optarg;
	  break;
	CASE_HELPOPT;
	default:
	  builtin_usage ();
	  return EX_USAGE;
	}
    }
  list = loptend;
  if (list == 0 || list->next == 0
      || (list->next->next && list->next->next->next == 0)
      || (list->next->next && list->next->next->next->next))
    {
      builtin_usage ();
      return EX_USAGE;
    }
  if (var && legal_identifier (var) == 0 && valid_array_reference (var, 0) == 0)
    {
      sh_invalidid ((char *)var);
      return EX_USAGE;
    }
  domain = list->word->word;
  msgid = list->next->word->word;
  if (list->next->next)
    {
      mplural = list->next->next->word->word;
      count = list->next->next->next->word->word;
      errno = 0;
      n = strtoul (count, &ep, 10);
      if (errno != 0 || *count == '\0' || *ep != '\0')
	n = 99;
    }

  r = bgt_translate (domain, get_string_value ("TEXTDOMAINDIR"), ctx,
		     msgid, mplural != 0, n);
  if (r == 0)
    return EXECUTION_FAILURE;
  if (var)
    {
      if (builtin_bind_variable ((char *)var, (char *)r, 0) == 0)
	return EXECUTION_FAILURE;
      return EXECUTION_SUCCESS;
    }
  fputs (r, stdout);
  return sh_chkwrite (EXECUTION_SUCCESS);
}

char *bashgettext_doc[] = {
  "Look MSGID up in DOMAIN's message catalog.",
  "",
  "Prints the translation of MSGID, or with -v assigns it to VAR, the way",
  "GNU gettext finds it: the message locale is LC_ALL, LC_MESSAGES or LANG",
  "(nothing is translated in C or POSIX); the languages tried are those in",
  "LANGUAGE, else the locale's; each catalog is",
  "$TEXTDOMAINDIR/LANG/LC_MESSAGES/DOMAIN.mo (/usr/share/locale when",
  "TEXTDOMAINDIR is unset), LANG running from LL_TT.CODESET@MOD down to LL.",
  "",
  "With MSGID-PLURAL and COUNT, the form for COUNT is chosen with the",
  "catalog's Plural-Forms rule. -c CONTEXT looks the message up in CONTEXT.",
  "Catalogs are only read; a file that is not a valid .mo file is skipped.",
  "",
  "Exit status: 0 when a translation was found; 1, with no output, when",
  "there is none; 2 for a usage error.",
  (char *)NULL
};

struct builtin bashgettext_struct = {
  "bashgettext", bashgettext_builtin, BUILTIN_ENABLED, bashgettext_doc,
  "bashgettext [-v VAR] [-c CONTEXT] DOMAIN MSGID [MSGID-PLURAL COUNT]", 0
};
