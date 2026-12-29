/* SPDX-License-Identifier: MIT */
/* toe.c - list the compiled descriptions of terminals.
 *
 * Written from toe(1), terminfo(5) and term(5) and from what the program of ncurses 6.5 does. Sources, for -u
 * and -U, are read by common/terminfo-source.h, compiled entries in infocmp.c.
 */
#include <config.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "loadables.h"
#include "free-list.h"
#include "bos-gnu-help.h"
#include "terminfo-entry.h"

#define TOE_MAX_FILE 65536

struct toe_entry {
  char *name, *text;            /* text: what the last of its names says */
  struct ti_entry e;
  size_t place, order;
};

struct toe {
  struct toe_entry *all;
  size_t n, room;
  int keep;
};

static void
toe_show (const char *name, const char *text)
{
  printf ("%-10s\t%s\n", name, text);
}

/* Read NAME below the directory FD; it counts when its first name is the one of the file. */
static void
toe_file (struct toe *t, int fd, const char *name, size_t place)
{
  struct stat st;
  struct ti_entry e;
  unsigned char *data;
  size_t n = 0;

  if (fstatat (fd, name, &st, 0) < 0 || !S_ISREG (st.st_mode))
    return;
  int f = openat (fd, name, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  data = xmalloc (TOE_MAX_FILE);
  while (f >= 0 && n < TOE_MAX_FILE)
    {
      ssize_t r = read (f, data + n, TOE_MAX_FILE - n);
      if (r > 0)
        n += (size_t) r;
      else if (r == 0 || errno != EINTR || interrupt_state)
        break;
    }
  if (f >= 0)
    close (f);
  if (f < 0 || bashos_ti_decode (data, n, 1, &e) < 0)
    {
      fflush (stdout);
      fprintf (stderr, "toe: couldn't open terminfo file %s.\n", name);
      free (data);
      return;
    }
  size_t first = (size_t) bashos_ti_first_name (e.names);
  if (strlen (name) == first && !strncmp (e.names, name, first))
    {
      const char *last = strrchr (e.names, '|');
      const char *text = last ? last + 1 : "(No description)";
      if (!t->keep)
        toe_show (name, text);
      else
        {
          if (t->n == t->room)
            t->all = xrealloc (t->all, (t->room = t->room * 2 + 64) * sizeof *t->all);
          t->all[t->n] = (struct toe_entry) { savestring (name), savestring (text), e, place, t->n };
          t->n++;
          free (data);
          return;
        }
    }
  free (data);
  bashos_ti_free (&e);
}

static void
toe_folder (struct toe *t, const char *path, size_t place, int heading)
{
  DIR *top = opendir (path), *sub;
  struct dirent *d, *f;

  if (!top)
    return;
  if (heading)
    printf ("#\n#%s:\n#\n", path);
  while (!interrupt_state && (d = readdir (top)))
    {
      if (!strcmp (d->d_name, ".") || !strcmp (d->d_name, ".."))
        continue;
      int fd = openat (dirfd (top), d->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK);
      if (fd < 0)
        continue;
      if (!(sub = fdopendir (fd)))
        {
          close (fd);
          continue;
        }
      while (!interrupt_state && (f = readdir (sub)))
        toe_file (t, dirfd (sub), f->d_name, place);
      closedir (sub);
    }
  closedir (top);
}

static int
toe_order (const void *a, const void *b)
{
  const struct toe_entry *x = a, *y = b;
  int c = strcmp (x->name, y->name);
  return c ? c : x->order < y->order ? -1 : x->order > y->order;
}

static int
toe_same_value (const struct ti_value *a, const struct ti_value *b)
{
  return a->state == b->state && a->num == b->num && (!a->str || !b->str ? a->str == b->str : !strcmp (a->str, b->str));
}

/* Are all values of the user in A also in B? Names without a value do not count. */
static int
toe_within (const struct ti_entry *a, const struct ti_entry *b)
{
  int same = 1;
  for (size_t i = 0, k; i < a->next && same; i++)
    {
      for (k = 0; k < b->next && (b->ext[k].type != a->ext[i].type || strcmp (b->ext[k].name, a->ext[i].name)); k++)
        ;
      same = a->ext[i].v.state == TI_ABSENT || (k < b->next && toe_same_value (&a->ext[i].v, &b->ext[k].v));
    }
  return same;
}

static int
toe_same (const struct ti_entry *a, const struct ti_entry *b)
{
  int same = !strcmp (a->names, b->names);
  for (int i = 0; i < TI_ALL && same; i++)
    same = toe_same_value (&a->v[i], &b->v[i]);
  return same && toe_within (a, b) && toe_within (b, a);
}

/* The sorted list; with several folders a column for each of them says who has an entry. */
static void
toe_sorted (struct toe *t, char **folders, size_t count)
{
  if (t->n)
    qsort (t->all, t->n, sizeof *t->all, toe_order);
  for (size_t i = 0; t->n && count > 1 && i < count; i++)
    {
      for (size_t k = 0; k < i + 1; k++)
        fputs ("--", stdout);
      printf ("> %s\n", folders[i]);
    }
  for (size_t i = 0, next; i < t->n && !interrupt_state; i = next)
    {
      for (next = i + 1; count > 1 && next < t->n && !strcmp (t->all[next].name, t->all[i].name); next++)
        ;
      if (count > 1)
        {
          const struct toe_entry *before = NULL;
          size_t at = i;
          for (size_t k = 0; k < count; k++)
            {
              const struct toe_entry *x = NULL;
              for (; at < next && t->all[at].place == k; at++)
                x = x ? x : &t->all[at];
              int same = x && before && toe_same (&x->e, &before->e);
              putchar (!x ? '-' : same ? '+' : '*');
              putchar ('-');
              before = x ? x : before;
            }
          fputs (":\t", stdout);
        }
      toe_show (t->all[i].name, t->all[i].text);
    }
}

static int
toe_usage (void)
{
  fflush (stdout);
  fprintf (stderr, "usage: toe [-ahsuUV] [-v n] [file...]\n");
  return EXECUTION_FAILURE;
}

int
toe_builtin (WORD_LIST *list)
{
  struct toe t = { 0 };
  int every = 0, heading = 0, sorted = 0;
  const char *source = NULL, *uses = NULL, *used = NULL;
  char **folders = NULL;
  size_t n = 0;

  if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help ("toe"))
    return EXECUTION_SUCCESS;
  /* Options may stand behind the folders. */
  for (WORD_LIST *l = list, *given; l; l = l->next)
    {
      const char *word = l->word->word;
      if (!strcmp (word, "--"))
        {
          for (l = l->next; l; l = l->next)
            {
              folders = xrealloc (folders, (n + 1) * sizeof *folders);
              folders[n++] = savestring (l->word->word);
            }
          break;
        }
      if (*word != '-' || !word[1])
        {
          folders = xrealloc (folders, (n + 1) * sizeof *folders);
          folders[n++] = savestring (word);
          continue;
        }
      given = l;
      for (const char *p = word + 1; *p; p++)
        switch (*p)
          {
          case 'a': every = 1; break;
          case 'h': heading = 1; break;
          case 's': sorted = 1; break;
          case 'v': break;
          case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9':
            break;              /* how much -v tells, which is nothing here */
          case 'V':
            puts ("ncurses 6.5.20250216");
            bos_free_list (folders, n);
            return sh_chkwrite (EXECUTION_SUCCESS);
          case 'u': case 'U':
            source = p[1] ? p + 1 : given->next ? given->next->word->word : NULL;
            if (!source)
              fprintf (stderr, "toe: option requires an argument -- '%c'\n", *p);
            else
              {
                l = p[1] ? l : l->next;
                *(*p == 'u' ? &uses : &used) = source;
                p = "u";
                break;
              }
            /* fall through */
          default:
            if (*p != 'u' && *p != 'U')
              fprintf (stderr, "toe: invalid option -- '%c'\n", *p);
            bos_free_list (folders, n);
            return toe_usage ();
          }
    }
  int status = EXECUTION_SUCCESS;
  if (uses || used)
    status = bashos_tic_uses (uses ? uses : used, !uses);
  else
    {
      if (!n)
        {
          char **usual;
          struct stat *seen = NULL, st;
          size_t have = bashos_ti_dirs (&usual);
          for (size_t i = 0; i < have; i++)
            {
              /* An entry that stands in TERMINFO itself is no folder, but it is found first. */
              int inside = !strncmp (usual[i], "b64:", 4) || !strncmp (usual[i], "hex:", 4), again = 0;
              memset (&st, 0, sizeof st);
              if (inside ? every : stat (usual[i], &st) < 0)
                {
                  free (usual[i]);
                  continue;
                }
              for (size_t k = 0; k < n; k++)
                again |= !inside && seen[k].st_dev == st.st_dev && seen[k].st_ino == st.st_ino;
              if (again || (n && !every))
                {
                  free (usual[i]);
                  continue;
                }
              folders = xrealloc (folders, (n + 1) * sizeof *folders);
              seen = xrealloc (seen, (n + 1) * sizeof *seen);
              seen[n] = st;
              folders[n++] = usual[i];
            }
          free (usual);
          free (seen);
        }
      t.keep = sorted;
      for (size_t i = 0; i < n; i++)
        toe_folder (&t, folders[i], i, heading);
      if (sorted)
        toe_sorted (&t, folders, n);
    }
  for (size_t i = 0; i < t.n; i++)
    {
      free (t.all[i].name);
      free (t.all[i].text);
      bashos_ti_free (&t.all[i].e);
    }
  free (t.all);
  bos_free_list (folders, n);
  if (interrupt_state)
    status = 128 + 2;
  return status ? status : sh_chkwrite (EXECUTION_SUCCESS);
}

char *toe_doc[] = {
  "List the terminals whose descriptions are installed.",
  "",
  "Print the first name and the description of each compiled entry below the",
  "given folders, or below the first folder in which terminals are looked for:",
  "TERMINFO, ~/.terminfo, TERMINFO_DIRS, /etc/terminfo and",
  "/usr/share/terminfo.",
  "",
  "Options:",
  "  -a        all of these folders, not only the first",
  "  -h        a heading for each folder",
  "  -s        sort by name; with several folders, show which of them have an",
  "            entry: * the first or a different one, + the same as before",
  "  -u FILE   which entries of a source use which others",
  "  -U FILE   which entries of a source are used by which others",
  "  -v[N], -V  tell more (does nothing); print the version",
  "",
  "Exit Status:",
  "Returns success unless FILE cannot be read or an option is wrong.",
  (char *) NULL
};

struct builtin toe_struct = {
  "toe", toe_builtin, BUILTIN_ENABLED, toe_doc,
  "toe [-ahsV] [-v[N]] [-u FILE] [-U FILE] [FOLDER...]", 0
};
