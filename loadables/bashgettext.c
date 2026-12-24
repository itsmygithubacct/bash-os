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
 *   - nothing is translated either when a locale the environment names, for
 *     any category, is not installed: setlocale (LC_ALL, "") then fails and
 *     leaves a program in the C locale;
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
 * Plural-Forms expression (the germanic rule n != 1 when it has none or
 * it does not parse). COUNT is read as the ngettext program reads it: a
 * decimal unsigned long, anything else selects the plural rule's value
 * for 99.
 *
 * The catalogs are read, never written, mapped or executed. A file is
 * used only if it is a regular file of at most 16 MiB with a valid .mo
 * header (either byte order, major revision 0 or 1), tables inside the
 * file and every string it returns NUL-terminated inside the file.
 * Anything else is skipped as if the file were absent. The plural
 * expression is parsed by a bounded recursive-descent evaluator (C
 * operators ?: || && == != < > <= >= + - * / % ! and parentheses over n
 * and decimal numbers), read as GNU reads it: nplurals= and plural= in
 * either order, the rule ending at ';' or the end of the line. A rule
 * that does not parse falls back to the germanic rule n != 1, as in GNU;
 * a division by zero, or an index beyond nplurals or beyond the forms the
 * translation holds, selects the first form, as GNU's plural_lookup does.
 * The translation is converted, as GNU gettext converts it, from the
 * charset the catalog's header declares (Content-Type: ...; charset=X)
 * to the codeset of the current LC_CTYPE locale (nl_langinfo (CODESET)),
 * so an ISO-8859-1 or KOI8-R catalog prints UTF-8 in a UTF-8 locale.
 * A catalog with no charset is used as it is. As with glibc's gettext, a
 * catalog is skipped (the LANGUAGE search goes on) when its translation
 * does not convert (an invalid byte) or when iconv cannot open its charset
 * at all (an unknown name, the placeholder CHARSET); the name is first
 * cleaned of quotes and trailing junk (";", a CRLF's "\r") as glibc does.
 *
 * Bash's $"..." uses the same lookup (bashos_gettext_localetrans, called
 * from locale.c when this builtin is compiled in), with TEXTDOMAIN and
 * TEXTDOMAINDIR as the domain and directory.  The shell sets its locale
 * category by category, so only the message locale it has in effect counts.
 *
 * Exit status: 0 with the translation printed (no newline added) or
 * assigned to VAR; 1, with nothing printed and VAR left alone, when there
 * is no translation or VAR is readonly or cannot be assigned; 2 for a
 * usage error.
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
#include <langinfo.h>
#include <locale.h>
#include <iconv.h>

#include "loadables.h"
#include "iconv-translit.h"
#include "utility-signal.h"

#define BGT_MAX_FILE (16UL * 1024 * 1024)
#define BGT_MAX_NAME 255
#define BGT_MAX_LANGLIST 4096
#define BGT_MAX_DEPTH 100
#define BGT_CACHE 4
#define BGT_DEFAULT_DIR "/usr/share/locale"
#define BGT_MAX_CHARSET 64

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
  const char *plural;		/* inside data; 0: the germanic rule n != 1 */
  char charset[BGT_MAX_CHARSET];	/* the header's charset=, or "" */
  int charset_bad;		/* charset= names none that can exist */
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

/* The expression is read as GNU's plural.y reads it: blanks are spaces
   and tabs; it ends at ';', a newline or the end of the header. A syntax
   error makes the catalog use the germanic rule n != 1 (nplurals 2),
   decided when the catalog is loaded; a division by zero on the branch
   being evaluated, or nesting deeper than BGT_MAX_DEPTH, selects the first
   form, as GNU's evaluator does. Only real nesting counts toward the
   depth: a parenthesis, a ?: branch or a '!'. Every other step consumes
   input, and the expression is NUL-terminated inside the catalog. */

#define BGT_ESYNTAX 1
#define BGT_EEVAL 2

struct bgt_ev {
  const char *p;
  unsigned long n;
  int err;
};

static unsigned long bgt_expr (struct bgt_ev *, int, int);

static void
bgt_ws (struct bgt_ev *e)
{
  while (*e->p == ' ' || *e->p == '\t')
    e->p++;
}

static void
bgt_seterr (struct bgt_ev *e, int err)
{
  if (e->err == 0 || err == BGT_ESYNTAX)
    e->err = err;
}

static unsigned long
bgt_prim (struct bgt_ev *e, int live, int d)
{
  unsigned long v;

  bgt_ws (e);
  if (*e->p == '!' && e->p[1] != '=')
    {
      e->p++;
      if (d >= BGT_MAX_DEPTH)
	{
	  bgt_seterr (e, BGT_EEVAL);
	  return 0;
	}
      return !bgt_prim (e, live, d + 1);
    }
  if (*e->p == '(')
    {
      e->p++;
      if (d >= BGT_MAX_DEPTH)
	{
	  bgt_seterr (e, BGT_EEVAL);
	  return 0;
	}
      v = bgt_expr (e, live, d + 1);
      if (e->err)
	return 0;
      bgt_ws (e);
      if (*e->p != ')')
	{
	  bgt_seterr (e, BGT_ESYNTAX);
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
      /* Wraps like GNU's lexer; unsigned arithmetic is defined. */
      v = 0;
      while (*e->p >= '0' && *e->p <= '9')
	v = v * 10 + (unsigned long)(*e->p++ - '0');
      return v;
    }
  bgt_seterr (e, BGT_ESYNTAX);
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

/* LEVEL runs 0..6 and only increases, so this recursion is bounded by
   the fixed number of levels; D is passed through unchanged. */
static unsigned long
bgt_level (struct bgt_ev *e, int level, int live, int d)
{
  unsigned long l, r;
  int w;
  char op0, op1;

  if (level > 5)
    return bgt_prim (e, live, d);
  l = bgt_level (e, level + 1, live, d);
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
	  r = bgt_level (e, level + 1, live && !l, d);
	  l = l || r;
	  continue;
	}
      if (level == 1)
	{
	  r = bgt_level (e, level + 1, live && l, d);
	  l = l && r;
	  continue;
	}
      r = bgt_level (e, level + 1, live, d);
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
		bgt_seterr (e, BGT_EEVAL);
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

  c = bgt_level (e, 0, live, d);
  bgt_ws (e);
  if (e->err || *e->p != '?')
    return c;
  e->p++;
  if (d >= BGT_MAX_DEPTH)
    {
      bgt_seterr (e, BGT_EEVAL);
      return 0;
    }
  a = bgt_expr (e, live && c, d + 1);
  if (e->err)
    return 0;
  bgt_ws (e);
  if (*e->p != ':')
    {
      bgt_seterr (e, BGT_ESYNTAX);
      return 0;
    }
  e->p++;
  b = bgt_expr (e, live && !c, d + 1);
  return c ? a : b;
}

/* Evaluate EXPR for N; LIVE 0 only checks the syntax. Returns the value,
   with *ERRP set to 0, BGT_ESYNTAX or BGT_EEVAL. */
static unsigned long
bgt_eval (const char *expr, unsigned long n, int live, int *errp)
{
  struct bgt_ev e;
  unsigned long v;

  e.p = expr;
  e.n = n;
  e.err = 0;
  v = bgt_expr (&e, live, 0);
  if (e.err == 0)
    {
      bgt_ws (&e);
      if (*e.p != ';' && *e.p != '\n' && *e.p != '\0')
	e.err = BGT_ESYNTAX;
    }
  *errp = e.err;
  return v;
}

/* Plural form index for N: the germanic rule when the catalog has no
   usable expression, 0 when the evaluation fails. */
static unsigned long
bgt_plural (const struct bgt_cat *c, unsigned long n)
{
  unsigned long v;
  int err;

  if (c->plural == 0)
    return n != 1;
  v = bgt_eval (c->plural, n, 1, &err);
  return err ? 0 : v;
}

/* Read nplurals= and plural= from the header entry, in either order and
   anywhere in it, as GNU's extract_plural_expression does. The header is
   NUL-terminated inside the catalog (bgt_string), so strstr, strtoul and
   the evaluator stay inside it. */
static void
bgt_header (struct bgt_cat *c)
{
  const char *h, *pl, *np;
  size_t l;
  long i;
  unsigned long nplurals;
  char *ep;
  int err;

  c->nplurals = 2;
  c->plural = 0;
  c->charset[0] = '\0';
  c->charset_bad = 0;
  i = bgt_find (c, "");
  if (i < 0 || bgt_string (c, c->ttab, (uint32_t)i, &h, &l) == 0)
    return;
  /* As GNU's _nl_find_msg: the name after "charset=" up to a blank or
     newline. glibc's iconv then drops what cannot be part of a charset
     name (quotes, a ';', the '\r' of a CRLF header), ignores a "//"
     and what follows it and a trailing '/', and knows no name with a
     '/' inside; the name is read the same way here, since musl's
     iconv_open refuses such junk. An empty result means the locale's
     own charset. A name too long for any real charset cannot be
     opened, so its catalog is skipped. The header ends in a NUL inside
     the file (bgt_string), so the scan stays inside it. */
  pl = strstr (h, "charset=");
  if (pl)
    {
      size_t o = 0;
      int slash = 0;

      for (pl += 8; *pl && strchr (" \t\n", *pl) == 0; pl++)
	{
	  if (*pl == '/')
	    {
	      if (pl[1] == '/')
		break;
	      slash = 1;
	    }
	  else if ((*pl >= 'A' && *pl <= 'Z') || (*pl >= 'a' && *pl <= 'z')
		   || (*pl >= '0' && *pl <= '9') || strchr ("_.:-", *pl))
	    {
	      if (slash || o + 1 >= sizeof c->charset)
		{
		  c->charset_bad = 1;
		  o = 0;
		  break;
		}
	      c->charset[o++] = *pl;
	    }
	}
      c->charset[o] = '\0';
    }
  pl = strstr (h, "plural=");
  np = strstr (h, "nplurals=");
  if (pl == 0 || np == 0)
    return;
  np += 9;
  while (*np == ' ' || (*np >= '\t' && *np <= '\r'))
    np++;
  if (*np < '0' || *np > '9')
    return;
  nplurals = strtoul (np, &ep, 10);
  pl += 7;
  bgt_eval (pl, 0, 0, &err);
  if (err == BGT_ESYNTAX)
    return;
  c->nplurals = nplurals;
  c->plural = pl;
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

/* GNU _nl_normalize_codeset, defined below. */
static void bgt_normcs (const char *, size_t, char *, size_t);

/* The last converted translation; valid until the next conversion. */
static char *bgt_conv_buf;

/* Charsets GNU msgfmt accepts and glibc's iconv converts that musl's
   iconv lacks, with the ASCII bytes each maps to themselves (glibc's
   JOHAB has a won sign at '\\'; VISCII uses C0 controls for letters). */
static int
bgt_ascii_same (const char *ncs, const char *s, size_t len)
{
  static const char *const names[] = {
    "koi8t", "cp874", "euctw", "georgianps", "johab", "viscii"
  };
  size_t i;
  int known = 0, johab;

  for (i = 0; i < sizeof names / sizeof names[0]; i++)
    if (strcmp (ncs, names[i]) == 0)
      known = 1;
  if (!known)
    return 0;
  johab = strcmp (ncs, "johab") == 0;
  for (i = 0; i < len; i++)
    {
      unsigned char ch = (unsigned char)s[i];
      if (ch == '\t' || ch == '\n')
	continue;
      if (ch < 0x20 || ch > 0x7e || (johab && ch == '\\'))
	return 0;
    }
  return 1;
}

static char *
bgt_to_ascii (const char *charset, const char *s, size_t len, int utf8)
{
  char *out, *op, *ip = (char *)s;
  unsigned char *wide;
  size_t il = len, ol = len * 4, count;
  iconv_t cd = iconv_open ("UTF-32LE", charset);

  if (cd == (iconv_t)-1)
    return 0;
  wide = malloc (ol ? ol : 1);
  if (!wide)
    {
      iconv_close (cd);
      return 0;
    }
  op = (char *)wide;
  if (iconv (cd, &ip, &il, &op, &ol) != 0)
    {
      iconv_close (cd);
      free (wide);
      return 0;
    }
  iconv_close (cd);
  count = ((char *)op - (char *)wide) / 4;
  out = malloc (count * 16 + 1);
  if (!out)
    {
      free (wide);
      return 0;
    }
  op = out;
  for (size_t i = 0; i < count; i++)
    {
      const unsigned char *b = wide + i * 4;
      uint32_t cp = (uint32_t)b[0] | (uint32_t)b[1] << 8
        | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
      size_t lo = 0, hi = sizeof bic_tl / sizeof bic_tl[0];

      if (cp < 128)
        {
          *op++ = (char)cp;
          continue;
        }
      while (lo < hi)
        {
          size_t mid = lo + (hi - lo) / 2;
          if (bic_tl[mid].cp < cp)
            lo = mid + 1;
          else
            hi = mid;
        }
      if (lo < sizeof bic_tl / sizeof bic_tl[0] && bic_tl[lo].cp == cp)
        {
          unsigned at = utf8 ? bic_tl[lo].utf8 : bic_tl[lo].c;
          const uint16_t *p = bic_tl_pool + at + 1;
          int replaced = 0;
          for (unsigned k = at ? bic_tl_pool[at] : 0; k; k--, p += 1 + *p)
            {
              unsigned j = 1;
              while (j <= *p && p[j] < 128)
                j++;
              if (j <= *p || *p > 16)
                continue;
              for (j = 1; j <= *p; j++)
                *op++ = (char)p[j];
              replaced = 1;
              break;
            }
          if (replaced)
            continue;
        }
      *op++ = '?';
    }
  *op = '\0';
  free (wide);
  return out;
}

/* S (LEN bytes and the NUL that follows them inside the catalog)
   converted from catalog C's charset to the LC_CTYPE codeset. The NUL is
   converted with them, as glibc converts it, which only matters for a
   charset such as UTF-16 whose NUL is not a single byte. Returns S
   itself when no conversion applies: the catalog names no charset (or
   an empty one, the locale's own), or the two are the same. Returns 0,
   which skips the catalog as glibc's _nl_find_msg does, when S does not
   convert or iconv cannot convert between the two at all: an unknown
   name, the placeholder CHARSET, one too long or with a '/' inside. (GNU
   libintl on other C libraries uses the bytes as they are then; glibc,
   the reference, does not use the translation.) One exception: musl's
   iconv lacks a few charsets glibc converts, and a translation in one of
   them that is plain ASCII is used as it is, which is what glibc's
   conversion gives. */
static const char *
bgt_convert1 (const struct bgt_cat *c, const char *s, size_t len)
{
  char from[BGT_MAX_CHARSET + 4], to[BGT_MAX_CHARSET + 4], *out, *op, *nb;
  const char *cs, *locale_cs;
  char *ip;
  size_t il, ol, size, done;
  iconv_t cd;

  if (c->charset_bad)
    return 0;
  if (c->charset[0] == '\0')
    return s;
  locale_cs = nl_langinfo (CODESET);
  cs = get_string_value ("OUTPUT_CHARSET");
  if (cs == 0 || *cs == '\0')
    cs = locale_cs;
  if (cs == 0 || *cs == '\0')
    return s;
  bgt_normcs (c->charset, strlen (c->charset), from, sizeof from);
  bgt_normcs (cs, strlen (cs), to, sizeof to);
  if (strcmp (from, to) == 0)
    return s;
  cd = iconv_open (cs, c->charset);
  if (cd == (iconv_t)-1)
    return bgt_ascii_same (from, s, len) ? s : 0;

  if (strcmp (to, "ascii") == 0 || strcmp (to, "usascii") == 0
      || strcmp (to, "ansix341968") == 0 || strcmp (to, "iso646") == 0
      || strcmp (to, "iso646us") == 0)
    {
      iconv_close (cd);
      out = bgt_to_ascii (c->charset, s, len,
                         locale_cs && strcasecmp (locale_cs, "UTF-8") == 0);
      if (!out)
        return 0;
      free (bgt_conv_buf);
      bgt_conv_buf = out;
      return out;
    }

  size = len * 4 + 16;
  out = malloc (size);
  if (out == 0)
    {
      iconv_close (cd);
      return 0;
    }
  ip = (char *)s;
  il = len + 1;
  op = out;
  ol = size - 1;
  for (;;)
    {
      /* With the input consumed, end in the initial shift state of a
	 stateful target charset (ISO-2022-JP, say). The result is used up
	 to its first NUL; a terminator is added after all of it. */
      if (il > 0)
	{
	  if (iconv (cd, &ip, &il, &op, &ol) != (size_t)-1)
	    continue;
	}
      else if (iconv (cd, 0, 0, &op, &ol) != (size_t)-1)
	break;
      if (errno != E2BIG || size > BGT_MAX_FILE * 4)
	{
	  free (out);
	  iconv_close (cd);
	  return 0;
	}
      done = (size_t)(op - out);
      nb = realloc (out, size * 2);
      if (nb == 0)
	{
	  free (out);
	  iconv_close (cd);
	  return 0;
	}
      out = nb;
      size *= 2;
      op = out + done;
      ol = size - 1 - done;
    }
  iconv_close (cd);
  *op = '\0';
  free (bgt_conv_buf);
  bgt_conv_buf = out;
  return out;
}

/* bgt_convert1, leaving errno alone as bgt_load does. */
static const char *
bgt_convert (const struct bgt_cat *c, const char *s, size_t len)
{
  const char *r;
  int save = errno;

  r = bgt_convert1 (c, s, len);
  errno = save;
  return r;
}

/* Translation of KEY in the catalog at PATH, form chosen for N when
   PLURAL, converted to the locale's codeset; 0 when the file is
   unusable, lacks KEY or the translation does not convert. */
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
    return bgt_convert (c, t, tl);
  /* As GNU's plural_lookup: an index the rule's nplurals does not allow
     selects the first form, and so does one past the forms the
     translation holds. The translation is followed by a NUL inside the
     file (bgt_string), so P never passes END and *END is '\0'. */
  idx = bgt_plural (c, n);
  if (idx >= c->nplurals)
    idx = 0;
  end = t + tl;
  for (p = t; idx > 0; idx--)
    {
      z = memchr (p, '\0', (size_t)(end - p));
      if (z == 0)
	return bgt_convert (c, t, strlen (t));
      p = z + 1;
    }
  return bgt_convert (c, p, strlen (p));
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

/* A SIGINT or terminating signal arrived: stop looking. The caller frees
   what it holds and then runs QUIT (the builtin) or lets bash's next QUIT
   act ($"..."), so nothing is left allocated by a longjmp. */
static int
bgt_interrupted (void)
{
  return interrupt_state || bos_program_is_dead ();
}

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
      if (bgt_interrupted ())
	return 0;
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

/* Non-zero when every locale the variables name is installed, as
   setlocale (LC_ALL, "") needs. */
static int
bgt_locales_installed (void)
{
  static const struct { const char *name; int mask; } cat[] = {
    { "LC_CTYPE", LC_CTYPE_MASK }, { "LC_NUMERIC", LC_NUMERIC_MASK },
    { "LC_TIME", LC_TIME_MASK }, { "LC_COLLATE", LC_COLLATE_MASK },
    { "LC_MONETARY", LC_MONETARY_MASK }, { "LC_MESSAGES", LC_MESSAGES_MASK },
#ifdef LC_PAPER_MASK
    { "LC_PAPER", LC_PAPER_MASK }, { "LC_NAME", LC_NAME_MASK },
    { "LC_ADDRESS", LC_ADDRESS_MASK }, { "LC_TELEPHONE", LC_TELEPHONE_MASK },
    { "LC_MEASUREMENT", LC_MEASUREMENT_MASK },
    { "LC_IDENTIFICATION", LC_IDENTIFICATION_MASK },
#else
    { "LC_PAPER", LC_CTYPE_MASK }, { "LC_NAME", LC_CTYPE_MASK },
    { "LC_ADDRESS", LC_CTYPE_MASK }, { "LC_TELEPHONE", LC_CTYPE_MASK },
    { "LC_MEASUREMENT", LC_CTYPE_MASK }, { "LC_IDENTIFICATION", LC_CTYPE_MASK },
#endif
  };
  const char *all = bgt_var ("LC_ALL"), *lang = bgt_var ("LANG"), *v;
  locale_t l;
  size_t i;

  for (i = 0; i < sizeof (cat) / sizeof (cat[0]); i++)
    {
      v = all ? all : bgt_var (cat[i].name);
      if (v == 0)
	v = lang;
      if (v == 0)
	continue;
      l = newlocale (cat[i].mask, v, (locale_t) 0);
      if (l == (locale_t) 0)
	return 0;
      freelocale (l);
    }
  return 1;
}

/* A locale name usable as a directory component. */
static int
bgt_name_ok (const char *s, size_t len)
{
  return len > 0 && len <= BGT_MAX_NAME && s[0] != '.'
	 && memchr (s, '/', len) == 0;
}

/* The message locale the variables name, or 0. */
static const char *
bgt_message_locale (void)
{
  const char *loc = bgt_var ("LC_ALL");

  if (loc == 0)
    loc = bgt_var ("LC_MESSAGES");
  return loc ? loc : bgt_var ("LANG");
}

/* The lookup itself, in the message locale LOC; returns a string inside a
   cached catalog or the conversion buffer (bgt_conv_buf), valid until the
   next lookup, or 0. */
static const char *
bgt_translate (const char *loc, const char *domain, const char *dir,
	       const char *ctx, const char *msgid, int plural, unsigned long n)
{
  const char *langs, *p, *e, *r;
  char *key;
  size_t dl, kl, cl;

  if (domain == 0 || msgid == 0)
    return 0;
  dl = strlen (domain);
  if (!bgt_name_ok (domain, dl))
    return 0;
  if (dir == 0 || *dir == '\0')
    dir = BGT_DEFAULT_DIR;
  if (strlen (dir) >= PATH_MAX)
    return 0;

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
      if (bgt_interrupted ())
	break;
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
  const char *r;
  char *t;

  r = bgt_translate (setlocale (LC_MESSAGES, 0), domain, dir, 0, string, 0, 1);
  if (r == 0)
    return 0;
  t = xmalloc (strlen (r) + 1);
  strcpy (t, r);
  return t;
}

/* The lookup for the gettext and ngettext builtins; see bgt_translate. */
const char *
bashos_gettext_find (const char *domain, const char *dir, const char *ctx,
		     const char *msgid, int plural, unsigned long n)
{
  return bgt_locales_installed ()
	 ? bgt_translate (bgt_message_locale (), domain, dir, ctx, msgid,
			  plural, n)
	 : 0;
}

/* COUNT as the ngettext program reads it. */
unsigned long
bashos_gettext_count (const char *count)
{
  unsigned long n;
  char *ep;

  errno = 0;
  n = strtoul (count, &ep, 10);
  return (errno != 0 || *count == '\0' || *ep != '\0') ? 99 : n;
}

int
bashgettext_builtin (WORD_LIST *list)
{
  const char *var = 0, *ctx = 0, *domain, *msgid, *mplural = 0;
  const char *r;
  unsigned long n = 1;
  char *copy;
  SHELL_VAR *v;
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
      n = bashos_gettext_count (list->next->next->next->word->word);
    }

  r = bashos_gettext_find (domain, get_string_value ("TEXTDOMAINDIR"), ctx,
			   msgid, mplural != 0, n);
  /* bgt_translate has freed what it allocated; nothing leaks if this
     longjmps. */
  QUIT;
  if (r == 0)
    return EXECUTION_FAILURE;
  if (var)
    {
      /* A private copy: R points into the catalog cache or the
	 conversion buffer, and the assignment must not depend on either
	 staying put. As printf -v
	 does, a readonly or noassign VAR is a failure, and special
	 variables (LANG, TEXTDOMAIN, ...) take effect. */
      copy = savestring (r);
      /* Binding can longjmp (a bad subscript, set -u, an interrupt in a
	 ${ ...; } subscript); the copy is freed either way. */
      begin_unwind_frame ("bashgettext -v");
      add_unwind_protect (xfree, copy);
      v = builtin_bind_variable ((char *)var, copy, 0);
      run_unwind_frame ("bashgettext -v");
      stupidly_hack_special_variables (var);
      return (v == 0 || ASSIGN_DISALLOWED (v, 0)) ? EXECUTION_FAILURE
						  : EXECUTION_SUCCESS;
    }
  fputs (r, stdout);
  return sh_chkwrite (EXECUTION_SUCCESS);
}

char *bashgettext_doc[] = {
  "Look MSGID up in DOMAIN's message catalog.",
  "",
  "Prints the translation of MSGID, or with -v assigns it to VAR, the way",
  "GNU gettext finds it: the message locale is LC_ALL, LC_MESSAGES or LANG",
  "(nothing is translated in C or POSIX, or when a locale the environment",
  "names is not installed); the languages tried are those in",
  "LANGUAGE, else the locale's; each catalog is",
  "$TEXTDOMAINDIR/LANG/LC_MESSAGES/DOMAIN.mo (/usr/share/locale when",
  "TEXTDOMAINDIR is unset), LANG running from LL_TT.CODESET@MOD down to LL.",
  "",
  "With MSGID-PLURAL and COUNT, the form for COUNT is chosen with the",
  "catalog's Plural-Forms rule. -c CONTEXT looks the message up in CONTEXT.",
  "The translation is converted from the catalog's charset to OUTPUT_CHARSET or the locale's.",
  "Catalogs are only read; a file that is not a valid .mo file is skipped.",
  "",
  "Exit status: 0 when a translation was found; 1, with no output, when",
  "there is none or VAR cannot be assigned; 2 for a usage error.",
  (char *)NULL
};

struct builtin bashgettext_struct = {
  "bashgettext", bashgettext_builtin, BUILTIN_ENABLED, bashgettext_doc,
  "bashgettext [-v VAR] [-c CONTEXT] DOMAIN MSGID [MSGID-PLURAL COUNT]", 0
};
