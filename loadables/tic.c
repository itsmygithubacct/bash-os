/* SPDX-License-Identifier: MIT */
/* tic.c - compile descriptions of terminals, and translate between the forms of terminfo and termcap.
 *
 * tic, captoinfo and infotocap. The sources are read by common/terminfo-source.h and checked by
 * common/terminfo-check.h, which are adapted from ncurses 6.5; what is here was written from tic(1), captoinfo(1),
 * term(5) and user_caps(5) and from what the programs of ncurses do. Compiled entries and printing are in infocmp.c.
 */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "loadables.h"
#include "free-list.h"
#include "bos-gnu-help.h"
#include "terminfo-entry.h"
#include "terminfo-source.h"
#include "terminfo-check.h"

#define TIC_SYSTEM "/etc/terminfo"

struct tic_job {
  struct tic t;
  char **only;                          /* the terminals that are wanted; NULL for all */
  size_t nonly;
  char *dir;                            /* where compiled entries go */
  char **written;
  size_t nwritten;
  int count_written, dump;
  struct tic_text name;                 /* a name within <> in a comment */
  int in_name;
};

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

/* A word about FAULT, with the number and text of errno. */
static int
tic_fail (const struct tic_job *j, const char *fault)
{
  int e = errno;
  bashos_tic_warn (&j->t, "%s: (errno %d) %s", fault, e, strerror (e));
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
   the user's own. */
static int
tic_place (struct tic_job *j, const char *given)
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
      j->dir = realpath (first, NULL);
      ok = j->dir != NULL;
    }
  if (!ok)
    tic_fail (j, first);
  free (own);
  return ok ? 0 : -1;
}

/* Print the folders that entries can go to. */
static int
tic_list_places (const char *me, const char *given)
{
  const char *home = tic_env ("HOME"), *env = tic_env ("TERMINFO"), *tried = NULL;
  const char *first = given ? given : env ? env : TIC_SYSTEM;

  if (tic_usable (first))
    puts (first);
  else
    tried = first;
  if (home)
    {
      char *own = xmalloc (strlen (home) + 11);
      sprintf (own, "%s/.terminfo", home);
      if (tic_usable (own))
        puts (own);
      else if (!given && !env)
        {
          fflush (stdout);
          fprintf (stderr, "%s: %s (no permission)\n", me, own);
          free (own);
          return EXECUTION_FAILURE;
        }
      free (own);
    }
  if (tried)
    {
      fflush (stdout);
      fprintf (stderr, "%s: %s (no permission)\n", me, tried);
      return EXECUTION_FAILURE;
    }
  return sh_chkwrite (EXECUTION_SUCCESS);
}

/* Put DATA, or a link to TARGET, at PATH in one step, so that a reader never sees half an entry. */
static int
tic_put (const struct tic_job *j, const char *path, const unsigned char *data, size_t len,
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
      tic_fail (j, temp);
    }
  free (temp);
  return ok ? 0 : -1;
}

static int
tic_was_written (struct tic_job *j, const char *name)
{
  for (size_t i = 0; i < j->nwritten; i++)
    if (!strcmp (j->written[i], name))
      return 1;
  j->written = xrealloc (j->written, (j->nwritten + 1) * sizeof *j->written);
  j->written[j->nwritten++] = savestring (name);
  return 0;
}

/* A number that is a character is written as one, %{65} as %'A', which is shorter and faster to expand. */
static void
tic_shorten (struct ti_entry *e)
{
  for (int i = TI_STR0; i < TI_ALL; i++)
    {
      if (e->v[i].state != TI_SET || !strchr (e->v[i].str, '{'))
        continue;
      char *to = e->v[i].str;
      for (const char *p = to; *p; )
        {
          char *end;
          long value;
          if (p[0] == '%' && p[1] == '{' && (value = strtol (p + 2, &end, 0)) >= ' ' && value < 127 && value != '\\' && *end == '}')
            {
              to += sprintf (to, "%%'%c'", (int) value);
              p = end + 1;
              continue;
            }
          if (*p == '\\' && p[1])
            *to++ = *p++;
          *to++ = *p++;
        }
      *to = '\0';
    }
}

static int
tic_write (struct tic_job *j, struct tic_entry *x)
{
  struct tic *t = &j->t;
  unsigned char *data;
  size_t len;
  char *names, *next, *name;
  int rc = 0;

  tic_shorten (&x->e);
  t->line = x->e.line;
  snprintf (t->current, sizeof t->current, "%.*s", bashos_ti_first_name (x->e.names), x->e.names);
  if (bashos_ti_encode (&x->e, t->extended, &data, &len) < 0 || len > 32768)
    {
      bashos_tic_warn (t, "entry is larger than 32768 bytes");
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
  size_t room = strlen (j->dir) + strlen (x->e.names) + 8;
  char *path = xmalloc (room), *target = xmalloc (room + 16);
  if (tic_was_written (j, name))
    bashos_tic_warn (t, "name multiply defined.");
  snprintf (path, room, "%s/%c", j->dir, *name);
  if (tic_make_dir (path) < 0)
    rc = tic_fail (j, path);
  else
    {
      snprintf (path, room, "%s/%c/%s", j->dir, *name, name);
      if (strchr (name, '/'))           /* never out of the folder */
        {
          snprintf (target, room + 16, "cannot open %s", path);
          errno = ENOENT;
          rc = tic_fail (j, target);
        }
      else
        rc = tic_put (j, path, data, len, NULL);
      j->count_written += rc == 0;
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
          bashos_tic_warn (t, "cannot link alias %s.", alias);
          continue;
        }
      if (!strcmp (alias, name))
        {
          bashos_tic_warn (t, "self-synonym ignored");
          continue;
        }
      tic_was_written (j, alias);
      snprintf (path, room, "%s/%c", j->dir, *alias);
      if (tic_make_dir (path) < 0)
        {
          rc = tic_fail (j, path);
          break;
        }
      snprintf (path, room, "%s/%c/%s", j->dir, *alias, alias);
      if (*alias == *name)
        snprintf (target, room, "%s", name);
      else
        snprintf (target, room, "../%c/%s", *name, name);
      rc = tic_put (j, path, NULL, 0, target);
    }
  free (path);
  free (target);
  free (names);
  free (data);
  return rc;
}

/* ---- the command ---- */

#define TIC_USAGE "[-e names] [-o dir] [-R name] [-v[n]] [-V] [-w[n]] [-1aCDcfGgIKLNrsTtUx] source-file\n"

static void
tic_usage (const char *me)
{
  fprintf (stderr, "Usage: %s %s\n", me, TIC_USAGE);
  fputs ("Options:\n"
         "  -0         format translation output all capabilities on one line\n"
         "  -1         format translation output one capability per line\n"
         "  -a         retain commented-out capabilities (sets -x also)\n"
         "  -C         translate entries to termcap source form\n"
         "  -D         print list of tic's database locations (first must be writable)\n"
         "  -c         check only, validate input without compiling or translating\n"
         "  -e<names>  translate/compile only entries named by comma-separated list\n"
         "  -f         format complex strings for readability\n"
         "  -G         format %{number} to %'char'\n"
         "  -g         format %'char' to %{number}\n"
         "  -I         translate entries to terminfo source form\n"
         "  -K         translate entries to termcap source form with BSD syntax\n"
         "  -L         translate entries to full terminfo source form\n"
         "  -N         disable smart defaults for source translation\n"
         "  -o<dir>    set output directory for compiled entry writes\n"
         "  -Q[n]      dump compiled description\n"
         "  -q    brief listing, removes headers\n"
         "  -R<name>   restrict translation to given terminfo/termcap version\n"
         "  -r         force resolution of all use entries in source translation\n"
         "  -s         print summary statistics\n"
         "  -T         remove size-restrictions on compiled description\n"
         "  -t         suppress commented-out capabilities\n"
         "  -U         suppress post-processing of entries\n"
         "  -V         print version\n"
         "  -W         wrap long strings according to -w[n] option\n"
         "  -v[n]      set verbosity level\n"
         "  -w[n]      set format width for translation output\n"
         "  -x         treat unknown capabilities as user-defined\n"
         "\n"
         "Parameters:\n"
         "  <file>     file to translate or compile\n", stderr);
}

static void
tic_add_only (struct tic_job *j, const char *s, size_t n)
{
  while (n && isspace ((unsigned char) *s))
    s++, n--;
  while (n && isspace ((unsigned char) s[n - 1]))
    n--;
  if (!n)
    return;
  j->only = xrealloc (j->only, (j->nonly + 1) * sizeof *j->only);
  j->only[j->nonly] = xmalloc (n + 1);
  memcpy (j->only[j->nonly], s, n);
  j->only[j->nonly++][n] = '\0';
}

/* The names after -e: a list, or the lines of a file. */
static int
tic_set_only (struct tic_job *j, const char *arg, int tell)
{
  char *d = NULL;
  size_t n = 0;
  int list = !strchr (arg, '/');

  bos_free_list (j->only, j->nonly);
  j->only = xmalloc (sizeof *j->only);
  j->nonly = 0;
  if (!list && bashos_tic_load (j->t.me, arg, &d, &n) < 0)
    {
      free (d);
      return -1;
    }
  const char *s = list ? arg : d, *end = s + (list ? strlen (arg) : n);
  while (s < end)
    {
      const char *stop = memchr (s, list ? ',' : '\n', (size_t) (end - s));
      stop = stop ? stop : end;
      tic_add_only (j, s, (size_t) (stop - s));
      s = stop + 1;
    }
  free (d);
  if (tell)
    fputs ("Entries that will be compiled:\n", stderr);
  for (size_t i = 0; tell && i < j->nonly; i++)
    fprintf (stderr, "%zu:%s\n", i + 1, j->only[i]);
  return 0;
}

static int
tic_wanted (const struct tic_job *j, const char *names)
{
  if (!j->only)
    return 1;
  for (const char *p = names;; p++)
    {
      size_t n = strcspn (p, "|");
      for (size_t i = 0; i < j->nonly; i++)
        if (strlen (j->only[i]) == n && !memcmp (j->only[i], p, n))
          return 1;
      p += n;
      if (!*p)
        return 0;
    }
}

/* Print C of a comment. A name of terminfo within <> becomes that of termcap. */
static void
tic_translate (struct tic_job *j, int c)
{
  struct tic_text *b = &j->name;
  if (!j->in_name)
    {
      b->n = 0;
      j->in_name = c == '<';
      if (!j->in_name)
        putchar (c);
      return;
    }
  if (c != '\n' && c != '@' && c != '>')
    {
      tic_add (b, c);
      return;
    }
  j->in_name = 0;
  const char *name = b->n ? b->s : "";
  size_t n = c == '>' ? strcspn (name, strchr (name, '#') ? "#" : "=") : strlen (name);
  int at = -1;
  if (c == '>')
    {
      char *key = savestring (name);
      key[n] = '\0';
      at = bashos_tic_find (&j->t, key, 0);
      free (key);
    }
  if (at >= 0 && strchr (ti_name (at)->subsets, 'b'))
    printf (":%s%s:", ti_name (at)->code, name + n);
  else
    printf ("<%s%c", name, c);
}

static void
tic_print (struct tic_job *j, struct tic_entry *x)
{
  struct tic *t = &j->t;
  unsigned char *data;
  size_t length;

  for (size_t i = x->comment; !t->style.quiet && i < x->comment_end; i++)
    if (t->info)
      putchar (t->d[i]);
    else
      tic_translate (j, (unsigned char) t->d[i]);
  bashos_ti_fix_acsc (&x->e);
  if (!j->dump)
    {
      length = bashos_ti_print (&x->e, &t->style, stdout);
      if (t->verbose && t->style.unlimited)
        printf ("# length=%zu\n", length);
    }
  else if (bashos_ti_encode (&x->e, t->extended, &data, &length) == 0)
    {
      bashos_ti_dump (data, length, j->dump, &t->style, stdout);
      free (data);
    }
}

/* The comments behind the last entry. */
static void
tic_print_rest (const struct tic *t)
{
  int comment = 0, some = 0;
  char before = '\0';
  for (size_t i = t->all[t->count - 1]->comment_end; i < t->n; before = t->d[i++])
    {
      if (before == '\n')
        {
          comment = t->d[i] == '#';
          some |= comment;
        }
      if (some && (comment || (before == '\n' && t->d[i] == '\n')))
        putchar (t->d[i]);
    }
}

/* What the printing has to say. */
static void
tic_tell (void *to, const char *what)
{
  const struct tic *t = to;
  if (*what == '%')
    bashos_tic_warn (t, "%s: %s", t->current, what);
  else
    bashos_tic_warn (t, "%s", what);
}

/* Give the entries without a character set of lines the usual one, and with -v look for faults. */
static void
tic_check_all (struct tic *t)
{
  t->col = -1;
  for (size_t i = 0; i < t->count && !interrupt_state; i++)
    {
      t->line = t->all[i]->e.line;
      bashos_tic_say_entry (t, &t->all[i]->e);
      if (t->verbose)
        tic_check_entry (t, &t->all[i]->e);
      else if (!t->literal)
        bashos_tic_usual_acs (t, &t->all[i]->e);
    }
}

/* Do what the options ask for with the entries that were read. */
static int
tic_work (struct tic_job *j, const char *out, int resolve, int summary)
{
  struct tic *t = &j->t;
  int compile = !t->info && !t->cap && !t->check;

  if (resolve || t->check || compile)
    {
      if (bashos_tic_resolve (t, 1) == 0)
        tic_check_all (t);
      else
        return t->check ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
    }
  if (compile && tic_place (j, out) < 0)
    return EXECUTION_FAILURE;
  for (size_t i = 0; t->check && !t->style.unlimited && (t->cap || t->info) && i < t->count && !interrupt_state; i++)
    if (tic_wanted (j, t->all[i]->e.names))
      {
        size_t length = bashos_ti_length (&t->all[i]->e, &t->style);
        bashos_tic_say_entry (t, &t->all[i]->e);
        if (length > (t->style.form == 'C' ? 1023 : 4096))
          fprintf (stderr, "%s: resolved %s entry is %zu bytes long\n", t->me, t->current, length);
      }
  if (!compile)
    t->col = t->line = -1;
  for (size_t i = 0; i < t->count && !interrupt_state; i++)
    {
      struct tic_entry *x = t->all[i];
      if (!tic_wanted (j, x->e.names))
        continue;
      bashos_tic_say_entry (t, &x->e);
      if (t->check)
        {
          t->line = x->e.line;
          bashos_ti_fix_acsc (&x->e);
          bashos_ti_print (&x->e, &t->style, stdout);
        }
      else if (!compile)
        tic_print (j, x);
      else if (tic_write (j, x) < 0)
        return EXECUTION_FAILURE;
    }
  if (!compile && !t->check && !j->only && t->count && !t->style.quiet)
    tic_print_rest (t);
  if (summary && compile && j->count_written)
    fprintf (stderr, "%d entries written to %s\n", j->count_written, j->dir);
  else if (summary && compile)
    fputs ("No entries written\n", stderr);
  return EXECUTION_SUCCESS;
}

int
bashos_tic (WORD_LIST *list, const char *me, int form)
{
  struct tic_job j;
  struct tic *t = &j.t;
  const char *file = NULL, *out = NULL;
  int status = EXECUTION_FAILURE, extra = 0, resolve = 0, summary = 0, smart = 1;

  if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help (me))
    return EXECUTION_SUCCESS;
  memset (&j, 0, sizeof j);
  t->me = me;
  t->style.me = me;
  t->style.form = form == 'C' ? 'C' : 'I';
  t->style.sort = form == 'C' ? 'c' : 'i';
  t->style.width = 60;
  t->style.warn = tic_tell;
  t->style.warn_to = t;
  t->info = form == 'I';
  t->cap = form == 'C';
  clearerr (stdout);
  for (int options = 1; list; list = list->next)
    {
      const char *w = list->word->word;
      if (!options || w[0] != '-' || !w[1])
        {
          extra += file != NULL;
          file = file ? file : w;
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
              while (isdigit ((unsigned char) p[1]))
                number = number < 1000000 ? number * 10 + *++p - '0' : (p++, number);
              if (option == 'Q')
                j.dump = number & 3;
              else if (option == 'v')
                t->verbose = number > 1 ? number : 1;
              else
                t->style.width = number;
              continue;
            }
          switch (*p)
            {
            case '0': t->style.width = 65535; t->style.one_line = 1; break;
            case '1': t->style.width = 0; break;
            case 'a': t->dotted = t->extended = 1; break;
            case 'C': t->cap = 1; t->style.form = 'C'; t->style.sort = 'c'; break;
            case 'c': t->check = 1; break;
            case 'D': status = tic_list_places (me, out); goto done;
            case 'e':
              if (tic_set_only (&j, arg, summary) < 0)
                goto done;
              break;
            case 'f': t->style.indent = 1; break;
            case 'G': t->style.literals = 'c'; break;
            case 'g': t->style.literals = 'n'; break;
            case 'I': t->info = 1; t->style.form = 'I'; t->style.sort = 'i'; break;
            case 'K': t->strict = t->style.bsd = 1; break;
            case 'L': t->info = 1; t->style.form = 'L'; t->style.sort = 'l'; break;
            case 'N': smart = 0; t->literal = 1; break;
            case 'o': out = arg; break;
            case 'q': t->style.quiet = 1; break;
            case 'R': t->style.subset = arg; break;
            case 'r': resolve = 1; break;
            case 's': summary = 1; break;
            case 'T': t->style.unlimited = 1; break;
            case 't': t->dotted = 0; t->style.no_dots = 1; break;
            case 'U': t->literal = 1; break;
            case 'V':
              puts ("ncurses 6.5.20250216");
              status = sh_chkwrite (EXECUTION_SUCCESS);
              goto done;
            case 'W': t->style.wrap = 1; break;
            case 'x': t->extended = 1; break;
            default:
              fprintf (stderr, "%s: invalid option -- '%c'\n", me, *p);
              tic_usage (me);
              goto done;
            }
          if (arg)
            break;
        }
    }
  t->style.extended = t->extended;
  t->style.checking = t->check;
  t->style.indent |= t->check;
  t->style.uses_as_termcap = t->cap;
  if (!smart && (t->info || t->check))
    {
      t->style.form = 'I';
      t->style.plain = 1;
    }
  if (!t->info && !t->check)
    t->style.indent = j.dump = 0;
  if (extra || (!file && !t->info))
    {
      fprintf (stderr, "%s: %s  Usage:\n\t%s %s", me, extra ? "Too many file names." : "File name needed.", me, TIC_USAGE);
      goto done;
    }
  if (!file)
    {
      /* The entry of this terminal, which may stand in TERMCAP itself. */
      const char *type = tic_env ("TERM"), *caps = tic_env ("TERMCAP");
      file = "/etc/termcap";
      if (type && caps)
        {
          if (tic_set_only (&j, type, summary) < 0)
            goto done;
          if (access (caps, F_OK) == 0)
            file = caps;
          else
            {
              file = "TERMCAP";
              t->n = strlen (caps) + 1;
              t->d = xmalloc (t->n + 1);
              sprintf (t->d, "%s\n", caps);
            }
        }
    }
  t->file = strcmp (file, "-") ? file : "<stdin>";
  if (!t->d && bashos_tic_load (j.t.me, file, &t->d, &t->n) < 0)
    goto done;
  if (t->verbose && (t->info || t->cap || t->check))
    bashos_ti_say_style (&t->style, me);
  if (bashos_tic_read (t) == 0)
    status = tic_work (&j, out, resolve, summary);
done:
  if (interrupt_state)
    status = 128 + 2;
  bashos_tic_free (t);
  bos_free_list (j.written, j.nwritten);
  bos_free_list (j.only, j.nonly);
  free (j.name.s);
  free (j.dir);
  fflush (stderr);
  return status ? status : sh_chkwrite (EXECUTION_SUCCESS);
}

/* For toe: which entries of FILE use which, or with REVERSE are used by which. */
int
bashos_tic_uses (const char *file, int reverse)
{
  struct tic_job j;
  struct tic *t = &j.t;
  struct stat st;

  memset (&j, 0, sizeof j);
  t->me = "toe";
  t->strict = 1;
  t->file = file;
  t->extended = 1;
  if (access (file, R_OK) < 0)
    {
      fprintf (stderr, "toe: can't open %s\n", file);
      return EXECUTION_FAILURE;
    }
  int status = EXECUTION_SUCCESS;
  if (stat (file, &st) == 0 && !S_ISDIR (st.st_mode)
      && (bashos_tic_load (j.t.me, file, &t->d, &t->n) < 0 || bashos_tic_read (t) < 0))
    status = EXECUTION_FAILURE;
  if (!reverse && status == EXECUTION_SUCCESS)
    for (size_t i = 0; i < t->count; i++)
      {
        const struct ti_entry *e = &t->all[i]->e;
        if (e->nuse)
          printf ("%.*s:", bashos_ti_first_name (e->names), e->names);
        for (size_t u = 0; u < e->nuse; u++)
          printf (" %s", e->use[u].name);
        if (e->nuse)
          putchar ('\n');
      }
  if (reverse && status == EXECUTION_SUCCESS)
    {
      struct tic_names names;
      struct tic_text *users = xmalloc ((t->count + 1) * sizeof *users);
      memset (users, 0, (t->count + 1) * sizeof *users);
      bashos_tic_name_entries (t, &names);
      for (size_t i = 0; i < t->count && !interrupt_state; i++)
        for (size_t u = 0; u < t->all[i]->e.nuse; u++)
          {
            const char *use = t->all[i]->e.use[u].name;
            size_t length = strlen (use), last = t->count;
            for (size_t k = names.head[tic_hash (use) % names.heads]; k; k = names.all[k - 1].next)
              if (names.all[k - 1].length == length && names.all[k - 1].entry != last
                  && !memcmp (names.all[k - 1].name, use, length))
                {
                  last = names.all[k - 1].entry;        /* an entry may have a name twice */
                  const char *s = t->all[i]->e.names;
                  tic_add (&users[names.all[k - 1].entry], ' ');
                  for (int n = bashos_ti_first_name (s); n--; s++)
                    tic_add (&users[names.all[k - 1].entry], *s);
                }
          }
      for (size_t i = 0; i < t->count; i++)
        {
          if (users[i].n)
            printf ("%.*s:%s\n", bashos_ti_first_name (t->all[i]->e.names), t->all[i]->e.names, users[i].s);
          free (users[i].s);
        }
      free (users);
      free (names.all);
      free (names.head);
    }
  bashos_tic_free (t);
  return interrupt_state ? 128 + 2 : status;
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
