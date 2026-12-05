/* SPDX-License-Identifier: MIT */
/* bashproctitle.c — set the command line other programs see for this shell.
 *
 *   bashproctitle [--] NAME [ARG]...
 *
 * ps -o args, pgrep -f, pkill -f, top -c and /proc/PID/cmdline all read
 * the argument area the kernel built at exec, [arg_start, arg_end) in
 * /proc/self/stat. A script started through a "#!" line shows its
 * interpreter there ("/bin/bash /bin/sleep 9.43" for the bashy-box /bin
 * shim). This builtin writes "NAME ARG..." over that area in place, with
 * plain stores into this process's own memory, and changes nothing else:
 * not $0, not the positional parameters, not comm, not the environment.
 *
 * Two layouts are used, both read back as "NAME ARG..." by procps and by
 * this tree's ps, pgrep, pkill, pidof, top and w:
 *
 *   - single string: "NAME ARG...\0", zero padding, and a non-zero last
 *     byte. A non-zero last byte tells the kernel the area holds one
 *     setproctitle(3)-style string, so /proc/PID/cmdline returns exactly
 *     "NAME ARG...\0" with no padding. Used when the line, with its NUL,
 *     fits in one page (the most the kernel reads in that mode) and either
 *     there are no ARGs or the base of NAME fits in comm's 15 bytes.
 *   - separate strings: "NAME\0ARG\0...\0" and zero padding. The kernel
 *     returns the whole area, so readers see trailing NULs, which procps
 *     and these loadables drop. Used for longer lines, and for a NAME
 *     longer than comm with ARGs, which pidof can only match as argv[0].
 *
 * libc's program name (program_invocation_name and
 * program_invocation_short_name; musl's __progname_full and __progname)
 * and bash's shell_name point into the area at startup, so err(3),
 * warn(3), error(3) or bash's own messages would print a fragment of the
 * new line afterwards. Before the first byte is written, the libc names
 * are pointed at a private copy of NAME (the short name at its base) and
 * a shell_name inside the area at a private copy of itself. The copies
 * are never freed: other code may have kept the pointers.
 *
 * The builtin prints nothing on failure. It returns 1 and changes nothing
 * when /proc/self/stat or /proc/self/maps cannot be read, the bounds are
 * not in one writable mapping or overlap the environment, or "NAME\0ARG\0
 * ...\0" does not fit in the area.
 *
 * Copyright (c) 2026 bash_linux contributors
 * MIT License — full text in the repository's LICENSE file.
 */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include "loadables.h"

extern char *program_invocation_name;
extern char *program_invocation_short_name;

#define BPT_COMM_MAX 15

/* Read a small /proc file whole. Returns the length or -1. */
static ssize_t
bpt_read (const char *path, char *buf, size_t cap)
{
  int fd = open (path, O_RDONLY | O_CLOEXEC);
  size_t n = 0;

  if (fd < 0)
    return -1;
  while (n < cap - 1)
    {
      ssize_t got = read (fd, buf + n, cap - 1 - n);
      if (got < 0 && errno == EINTR)
        continue;
      if (got <= 0)
        break;
      n += (size_t) got;
    }
  close (fd);
  buf[n] = '\0';
  return n ? (ssize_t) n : -1;
}

/* Fields 48-51 of /proc/self/stat: arg_start, arg_end, env_start,
   env_end. They are counted from the ")" that ends comm, which may itself
   hold spaces and parentheses. */
static int
bpt_bounds (uintptr_t *as, uintptr_t *ae, uintptr_t *es, uintptr_t *ee)
{
  char buf[4096], *p, *end;
  unsigned long long v[4];
  int field;

  if (bpt_read ("/proc/self/stat", buf, sizeof buf) < 0)
    return -1;
  p = strrchr (buf, ')');
  if (p == 0)
    return -1;
  /* Step over fields 3 (the state letter) to 47, some of which may be
     negative, then read 48 to 51 as unsigned numbers. */
  p++;
  for (field = 3; field <= 51; field++)
    {
      while (*p == ' ')
        p++;
      if (*p == '\0' || *p == '\n')
        return -1;
      if (field < 48)
        {
          p += strcspn (p, " \n");
          continue;
        }
      if (*p < '0' || *p > '9')
        return -1;
      errno = 0;
      v[field - 48] = strtoull (p, &end, 10);
      if (errno || (*end != ' ' && *end != '\n' && *end != '\0'))
        return -1;
      p = end;
    }
  if (v[0] == 0 || v[1] <= v[0] || v[0] > UINTPTR_MAX || v[1] > UINTPTR_MAX
      || v[2] > UINTPTR_MAX || v[3] > UINTPTR_MAX)
    return -1;
  *as = (uintptr_t) v[0];
  *ae = (uintptr_t) v[1];
  *es = (uintptr_t) v[2];
  *ee = (uintptr_t) v[3];
  return 0;
}

/* Whether [lo, hi) lies inside one readable and writable private mapping. */
static int
bpt_writable (uintptr_t lo, uintptr_t hi)
{
  FILE *fp = fopen ("/proc/self/maps", "re");
  char *line = 0;
  size_t cap = 0;
  int ok = 0;

  if (fp == 0)
    return 0;
  while (getline (&line, &cap, fp) > 0)
    {
      unsigned long long a, b;
      char perm[5];
      if (sscanf (line, "%llx-%llx %4s", &a, &b, perm) != 3)
        continue;
      if (a <= lo && hi <= b)
        {
          ok = perm[0] == 'r' && perm[1] == 'w' && perm[3] == 'p';
          break;
        }
    }
  free (line);
  fclose (fp);
  return ok;
}

static const char *
bpt_base (const char *s)
{
  const char *slash = strrchr (s, '/');
  return slash && slash[1] ? slash + 1 : s;
}

int
bashproctitle_builtin (WORD_LIST *list)
{
  WORD_LIST *w;
  uintptr_t as, ae, es, ee;
  size_t size, joined = 0, page, n;
  long ps;
  int nargs = 0, single;
  char *area, *buf, *name, *copy;

  reset_internal_getopt ();
  switch (internal_getopt (list, ""))
    {
    case -1:
      break;
    CASE_HELPOPT;
    default:
      builtin_usage ();
      return EX_USAGE;
    }
  list = loptend;
  if (list == 0 || list->word->word[0] == '\0')
    {
      builtin_usage ();
      return EX_USAGE;
    }

  /* "NAME\0ARG\0...\0" needs one byte per character plus one per word;
     the single string needs the same with spaces for all but the last. */
  for (w = list; w; w = w->next)
    {
      n = strlen (w->word->word) + 1;
      if (joined > SIZE_MAX - n)
        return EXECUTION_FAILURE;
      joined += n;
      if (w != list)
        nargs++;
    }

  if (bpt_bounds (&as, &ae, &es, &ee) < 0)
    return EXECUTION_FAILURE;
  size = ae - as;
  /* Never touch the environment, wherever the kernel put it. */
  if (es < ee && es < ae && as < ee)
    return EXECUTION_FAILURE;
  if (joined > size || !bpt_writable (as, ae))
    return EXECUTION_FAILURE;

  ps = sysconf (_SC_PAGESIZE);
  page = ps > 0 ? (size_t) ps : 4096;
  name = list->word->word;
  /* joined counts the line's NUL; one more byte must stay for the
     non-zero end marker. */
  single = joined < size && joined <= page
           && (nargs == 0 || strlen (bpt_base (name)) <= BPT_COMM_MAX);

  buf = malloc (size);
  copy = strdup (name);
  if (buf == 0 || copy == 0)
    {
      free (buf);
      free (copy);
      return EXECUTION_FAILURE;
    }
  memset (buf, 0, size);
  n = 0;
  for (w = list; w; w = w->next)
    {
      size_t len = strlen (w->word->word);
      memcpy (buf + n, w->word->word, len);
      n += len;
      buf[n++] = (single && w->next) ? ' ' : '\0';
    }
  if (single)
    buf[size - 1] = ' ';

  area = (char *) as;
  /* Repoint everything that names this program before the area changes. */
  if (shell_name && (uintptr_t) shell_name >= as && (uintptr_t) shell_name < ae)
    {
      char *sn = strdup (shell_name);
      if (sn == 0)
        {
          free (buf);
          free (copy);
          return EXECUTION_FAILURE;
        }
      shell_name = sn;
    }
  program_invocation_name = copy;
  program_invocation_short_name = (char *) bpt_base (copy);

  memcpy (area, buf, size);
  free (buf);
  return EXECUTION_SUCCESS;
}

char *bashproctitle_doc[] = {
  "Show this shell to ps and pgrep as NAME with arguments ARG.",
  "",
  "Rewrites this process's command line, the argument area the kernel",
  "filled in when the shell started, so that /proc/PID/cmdline, ps -o args,",
  "pgrep -f and pkill -f read \"NAME ARG...\". $0, the positional parameters,",
  "the environment and the process name in comm stay as they were. Later",
  "libc and shell diagnostics name NAME, never a piece of the old line.",
  "",
  "A short line is stored as one string; a line longer than a page, or a",
  "NAME longer than 15 bytes with arguments, keeps NUL separators.",
  "",
  "Exit status: 0 when the line was replaced; 1, with no output and",
  "nothing changed, when /proc cannot be read or the line does not fit;",
  "2 for a usage error.",
  (char *)NULL
};

struct builtin bashproctitle_struct = {
  "bashproctitle", bashproctitle_builtin, BUILTIN_ENABLED, bashproctitle_doc,
  "bashproctitle [--] NAME [ARG]...", 0
};
