/* SPDX-License-Identifier: MIT */
/* numfmt.c — the numfmt(1) command as a bash loadable builtin.
 *
 *   numfmt [OPTION]... [NUMBER]...
 *
 * The same command as "coreutils numfmt": the code is in
 * common/numfmt-core.h, which coreutils.c includes too, so each builds
 * without the other. Written for bash-os from the coreutils manual and the
 * observed behaviour of GNU coreutils 9.7 numfmt.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <inttypes.h>
#include <ctype.h>
#include <float.h>
#include <stdarg.h>
#include <langinfo.h>
#include <limits.h>

#include "loadables.h"
#include "gnu-quote.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"

/* The helpers numfmt-core.h expects, as coreutils.c has them. */

static void *
bcu_calloc (size_t n, size_t size)
{
  if (size && n > SIZE_MAX / size)
    {
      fatal_error ("numfmt: allocation too large");
      abort ();
    }
  size_t total = n * size;
  void *p = xmalloc (total ? total : 1);
  memset (p, 0, total);
  return p;
}

static char *
bcu_strdup (const char *s)
{
  size_t n = strlen (s) + 1;
  char *p = xmalloc (n);
  memcpy (p, s, n);
  return p;
}

/* Argument lists made here borrow Bash's words and own only their nodes. */
static void
bcu_free_nodes (WORD_LIST **head)
{
  while (*head)
    {
      WORD_LIST *next = (*head)->next;
      free (*head);
      *head = next;
    }
}

/* "PROG: message" on stderr, after flushing standard output. */
static void bcu_err (const char *prog, const char *fmt, ...)
  __attribute__ ((format (printf, 2, 3)));
static void
bcu_err (const char *prog, const char *fmt, ...)
{
  va_list ap;
  fflush (stdout);
  fprintf (stderr, "%s: ", prog);
  va_start (ap, fmt);
  vfprintf (stderr, fmt, ap);
  va_end (ap);
  fputc ('\n', stderr);
  fflush (stderr);
}

static int
bcu_argmatch (const char *prog, const char *option, const char *arg,
              const char *const *names, const int *vals)
{
  int ambiguous, value = bos_argmatch_find (arg, names, vals, &ambiguous);
  if (value >= 0)
    return value;
  bcu_err (prog, "%s argument %s for %s", ambiguous ? "ambiguous" : "invalid",
           bos_q (arg), bos_q (option));
  bos_argmatch_list (names, vals);
  bos_shim_try_help (prog);
  return -1;
}

#include "numfmt-core.h"

int
numfmt_builtin (WORD_LIST *list)
{
  return bcu_numfmt_cmd (list);
}

char *numfmt_doc[] = {
  "Convert numbers to and from human-readable sizes.",
  "",
  "Read each NUMBER, or the numbers on standard input when there is none,",
  "and write it scaled, rounded, padded or formatted as the options say:",
  "--from and --to (none, auto, si, iec, iec-i), --round, --suffix,",
  "--padding, --format, --grouping, --field, --delimiter, --header and",
  "--invalid. See numfmt --help.",
  "",
  "Exit Status: 0 on success, 1 for a usage error, 2 when a number could",
  "not be converted.",
  (char *) NULL
};

struct builtin numfmt_struct = {
  "numfmt",
  numfmt_builtin,
  BUILTIN_ENABLED,
  numfmt_doc,
  "numfmt [OPTION]... [NUMBER]...",
  0
};
