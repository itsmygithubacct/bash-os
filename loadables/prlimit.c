/* SPDX-License-Identifier: MIT AND GPL-2.0-or-later */
/* MIT, but for this: the reading and setting of limits follows sys-utils/prlimit.c of util-linux 2.41.
   Copyright (C) 2011 Davidlohr Bueso
   Licence of those parts: GPL-2.0-or-later, text in loadables/common/COPYING.GPL-2.0.txt. */
/* prlimit.c — prlimit(8) subset over prlimit(2).
 *
 *   prlimit [--resource RES]                 (no --pid: the calling process)
 *   prlimit --pid PID
 *   prlimit --pid PID --resource RES
 *   prlimit --pid PID --resource RES SOFT[:HARD]
 *   prlimit --pid PID --nofile[=SOFT[:HARD]]
 *   prlimit --json --pid PID [--resource RES]
 *   prlimit --raw --noheadings --pid PID [--resource RES]
 *   prlimit --nofile=SOFT[:HARD] COMMAND [ARG...]
 *   prlimit --help | --version
 *
 * v1 covers arbitrary-PID query/set and spawn-and-exec mode.
 *
 * Source counterpart:
 *   research/refs/util-linux/sys-utils/prlimit.c
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include "text-table.h"
#include "child-wait.h"
#include "own-life.h"

typedef struct bpl_res {
  const char *name;
  const char *description;
  const char *units; /* NULL when util-linux prints an empty UNITS cell */
  int resource;
} bpl_res;

typedef struct bpl_alias {
  const char *longopt;
  char shortopt;
  const char *resource_name;
} bpl_alias;

/* Descriptions and units match util-linux 2.41 prlimit_desc[]. */
static const bpl_res bpl_resources[] = {
#ifdef RLIMIT_AS
  { "AS", "address space limit", "bytes", RLIMIT_AS },
#endif
#ifdef RLIMIT_CORE
  { "CORE", "max core file size", "bytes", RLIMIT_CORE },
#endif
#ifdef RLIMIT_CPU
  { "CPU", "CPU time", "seconds", RLIMIT_CPU },
#endif
#ifdef RLIMIT_DATA
  { "DATA", "max data size", "bytes", RLIMIT_DATA },
#endif
#ifdef RLIMIT_FSIZE
  { "FSIZE", "max file size", "bytes", RLIMIT_FSIZE },
#endif
#ifdef RLIMIT_LOCKS
  { "LOCKS", "max number of file locks held", "locks", RLIMIT_LOCKS },
#endif
#ifdef RLIMIT_MEMLOCK
  { "MEMLOCK", "max locked-in-memory address space", "bytes", RLIMIT_MEMLOCK },
#endif
#ifdef RLIMIT_MSGQUEUE
  { "MSGQUEUE", "max bytes in POSIX mqueues", "bytes", RLIMIT_MSGQUEUE },
#endif
#ifdef RLIMIT_NICE
  { "NICE", "max nice prio allowed to raise", NULL, RLIMIT_NICE },
#endif
#ifdef RLIMIT_NOFILE
  { "NOFILE", "max number of open files", "files", RLIMIT_NOFILE },
#endif
#ifdef RLIMIT_NPROC
  { "NPROC", "max number of processes", "processes", RLIMIT_NPROC },
#endif
#ifdef RLIMIT_RSS
  { "RSS", "max resident set size", "bytes", RLIMIT_RSS },
#endif
#ifdef RLIMIT_RTPRIO
  { "RTPRIO", "max real-time priority", NULL, RLIMIT_RTPRIO },
#endif
#ifdef RLIMIT_RTTIME
  { "RTTIME", "timeout for real-time tasks", "microsecs", RLIMIT_RTTIME },
#endif
#ifdef RLIMIT_SIGPENDING
  { "SIGPENDING", "max number of pending signals", "signals", RLIMIT_SIGPENDING },
#endif
#ifdef RLIMIT_STACK
  { "STACK", "max stack size", "bytes", RLIMIT_STACK },
#endif
  { NULL, NULL, NULL, 0 }
};

static const bpl_alias bpl_aliases[] = {
  { "as",         'v', "AS" },
  { "core",       'c', "CORE" },
  { "cpu",        't', "CPU" },
  { "data",       'd', "DATA" },
  { "fsize",      'f', "FSIZE" },
  { "locks",      'x', "LOCKS" },
  { "memlock",    'l', "MEMLOCK" },
  { "msgqueue",   'q', "MSGQUEUE" },
  { "nice",       'e', "NICE" },
  { "nofile",     'n', "NOFILE" },
  { "nproc",      'u', "NPROC" },
  { "rss",        'm', "RSS" },
  { "rtprio",     'r', "RTPRIO" },
  { "rttime",     'y', "RTTIME" },
  { "sigpending", 'i', "SIGPENDING" },
  { "stack",      's', "STACK" },
  { NULL,          0, NULL }
};

/* Errors go out at once, before what is still kept for standard output. */
static void
bpl_say (const char *format, ...)
{
  va_list args;
  fputs ("prlimit: ", stderr);
  va_start (args, format);
  vfprintf (stderr, format, args);
  va_end (args);
  putc ('\n', stderr);
}

static int
bpl_prlimit (pid_t pid, int resource, const struct rlimit *newlim,
             struct rlimit *oldlim)
{
#if defined (SYS_prlimit64)
  return (int) syscall (SYS_prlimit64, pid, resource, newlim, oldlim);
#else
  return prlimit (pid, resource, newlim, oldlim);
#endif
}

static const bpl_res *
bpl_find_res (const char *name)
{
  for (const bpl_res *r = bpl_resources; r->name; r++)
    if (strcasecmp (r->name, name) == 0)
      return r;
  return NULL;
}

static const bpl_alias *
bpl_find_short_alias (char opt)
{
  for (const bpl_alias *a = bpl_aliases; a->longopt; a++)
    if (a->shortopt == opt)
      return a;
  return NULL;
}

#define BPL_MAX_SELECTED 64

typedef struct {
  const bpl_res *res;
  const char *spec;
} bpl_request;

static int
bpl_select_resource (bpl_request *selected, int *nselected,
                     const char *name, const char *spec)
{
  const bpl_res *res = bpl_find_res (name);
  if (!res)
    {
      builtin_error ("unknown resource: %s", name);
      return EX_USAGE;
    }
  if (*nselected == BPL_MAX_SELECTED)
    {
      builtin_error ("too many resource options");
      return EX_USAGE;
    }
  selected[(*nselected)++] = (bpl_request){ res, spec };
  return EXECUTION_SUCCESS;
}

static void
bpl_format_limit (char *buf, size_t bufsz, rlim_t v)
{
  if (v == RLIM_INFINITY)
    snprintf (buf, bufsz, "unlimited");
  else
    snprintf (buf, bufsz, "%llu", (unsigned long long) v);
}

/* Bits recording which side(s) of a SOFT:HARD spec were given explicitly;
 * an omitted side is later filled from the resource's current limit, to
 * match prlimit(1)'s `:hard` / `soft:` partial-range forms. */
#define BPL_SOFT (1 << 0)
#define BPL_HARD (1 << 1)

static int
bpl_parse_limit_value (const char *s, rlim_t *out)
{
  char *end = NULL;
  const unsigned char *p;
  unsigned long long v;
  if (strcmp (s, "unlimited") == 0 || strcmp (s, "-1") == 0)
    { *out = RLIM_INFINITY; return 0; }
  if (*s == '\0')
    return -1;
  for (p = (const unsigned char *) s; *p; p++)
    if (*p < '0' || *p > '9')
      return -1;
  errno = 0;
  v = strtoull (s, &end, 10);
  if (errno || !end || *end != '\0' || (unsigned long long) (rlim_t) v != v)
    return -1;
  *out = (rlim_t) v;
  return 0;
}

/* Parse a SOFT[:HARD] spec. *found records which sides were explicit
 * (BPL_SOFT/BPL_HARD); an empty side ("soft:" or ":hard") leaves the
 * corresponding rlimit field untouched for the caller to fill from the
 * current limit. Mirrors prlimit(1)'s get_range(). */
static int
bpl_parse_limit_pair (const char *s, struct rlimit *lim, int *found)
{
  char *copy = strdup (s);
  char *colon;
  int rc = -1;
  if (!copy)
    return -1;
  *found = 0;
  lim->rlim_cur = lim->rlim_max = 0;
  colon = strchr (copy, ':');
  if (colon)
    *colon++ = '\0';
  if (!colon)
    {
      /* bare value or "unlimited" → both soft and hard */
      if (bpl_parse_limit_value (copy, &lim->rlim_cur) == 0)
        {
          lim->rlim_max = lim->rlim_cur;
          *found = BPL_SOFT | BPL_HARD;
          rc = 0;
        }
    }
  else
    {
      int ok = 1;
      if (*copy != '\0')          /* left of colon: soft */
        {
          if (bpl_parse_limit_value (copy, &lim->rlim_cur) == 0)
            *found |= BPL_SOFT;
          else
            ok = 0;
        }
      if (ok && *colon != '\0')   /* right of colon: hard */
        {
          if (bpl_parse_limit_value (colon, &lim->rlim_max) == 0)
            *found |= BPL_HARD;
          else
            ok = 0;
        }
      /* a bare ":" (neither side given) is not a valid spec */
      if (ok && *found != 0)
        rc = 0;
    }
  free (copy);
  return rc;
}

/* Fill any side not explicitly given from the resource's current limit on
 * PID, matching prlimit(1)'s get_unknown_hardsoft(). */
static int
bpl_fill_unspecified (pid_t pid, const bpl_res *res, struct rlimit *lim,
                      int found)
{
  struct rlimit cur;
  if (found == (BPL_SOFT | BPL_HARD))
    return 0;
  if (bpl_prlimit (pid, res->resource, NULL, &cur) < 0)
    {
      bpl_say ("failed to get old %s limit: %s", res->name, strerror (errno));
      return -1;
    }
  if (!(found & BPL_SOFT))
    lim->rlim_cur = cur.rlim_cur;
  if (!(found & BPL_HARD))
    lim->rlim_max = cur.rlim_max;
  return 0;
}

/* Reject soft > hard, matching prlimit(1)'s explicit check (the kernel
 * would otherwise return EINVAL with a less specific message). */
static int
bpl_check_soft_le_hard (const bpl_res *res, const struct rlimit *lim)
{
  if (lim->rlim_cur > lim->rlim_max
      && (lim->rlim_cur != RLIM_INFINITY || lim->rlim_max != RLIM_INFINITY))
    {
      builtin_error ("the soft limit %s cannot exceed the hard limit",
                     res->name);
      return -1;
    }
  return 0;
}

static int
bpl_parse_pid (const char *s, pid_t *out)
{
  char *end = NULL;
  long v;
  errno = 0;
  v = strtol (s, &end, 10);
  if (errno || !end || end == s || *end != '\0' || v < INT_MIN || v > INT_MAX)
    {
      if (v < INT_MIN || v > INT_MAX)
        errno = ERANGE;
      return -1;
    }
  *out = (pid_t) v;
  return 0;
}

#define BPL_COLS 5
static const char *const bpl_heads[BPL_COLS] = { "RESOURCE", "DESCRIPTION", "SOFT", "HARD", "UNITS" };

typedef struct {
  int json, raw, no_heads, verbose;
  int ncols, col[TT_COLUMNS];
} bpl_view;

/* Set the columns from LIST; more of them come from a second -o. */
static int
bpl_columns (bpl_view *view, const char *list)
{
  view->ncols = 0;
  if (!*list)
    return -1;
  while (*list)
    {
      size_t n = strcspn (list, ",");
      int c = 0;
      while (c < BPL_COLS && (strlen (bpl_heads[c]) != n || strncasecmp (bpl_heads[c], list, n)))
        c++;
      if (c == BPL_COLS)
        {
          bpl_say ("unknown column: %.*s", (int) (n ? n : strlen (list)), list);
          return -1;
        }
      if (view->ncols == TT_COLUMNS)
        return -1;
      view->col[view->ncols++] = c;
      list += n + (list[n] == ',');
    }
  return 0;
}

static void
bpl_print_json_one (pid_t pid, const bpl_res *res, const struct rlimit *lim)
{
  char soft[64], hard[64];
  bpl_format_limit (soft, sizeof soft, lim->rlim_cur);
  bpl_format_limit (hard, sizeof hard, lim->rlim_max);
  printf ("{\"pid\":%ld,\"resource\":\"%s\",\"soft\":\"%s\",\"hard\":\"%s\"}",
          (long) pid, res->name, soft, hard);
}

/* Show the N limits in SELECTED that have no new value. */
static int
bpl_show (pid_t pid, const bpl_view *view, const bpl_request *selected, int n)
{
  struct tt table = { 0 };
  int shown = 0;
  table.mode = view->raw ? TT_RAW : TT_TABLE;
  table.no_heads = view->no_heads;
  table.ncols = view->ncols;
  table.screen = view->raw ? 0 : tt_screen ();
  for (int i = 0; i < view->ncols; i++)
    {
      int c = view->col[i];
      table.col[i].name = bpl_heads[c];
      table.col[i].flags = c == 2 || c == 3 ? TT_RIGHT : TT_TRUNC;
    }
  if (view->json && n > 1)
    printf ("{\"pid\":%ld,\"limits\":[", (long) pid);
  for (int k = 0; k < n; k++)
    {
      const bpl_res *res = selected[k].res;
      struct rlimit lim;
      char soft[64], hard[64];
      if (selected[k].spec)
        continue;
      if (bpl_prlimit (pid, res->resource, NULL, &lim) < 0)
        {
          bpl_say ("failed to get the %s resource limit: %s", res->name, strerror (errno));
          tt_free (&table);
          return EXECUTION_FAILURE;
        }
      if (view->json)
        {
          if (shown++)
            putchar (',');
          bpl_print_json_one (pid, res, &lim);
          continue;
        }
      bpl_format_limit (soft, sizeof soft, lim.rlim_cur);
      bpl_format_limit (hard, sizeof hard, lim.rlim_max);
      const char *text[BPL_COLS] = { res->name, res->description, soft, hard, res->units };
      int row = tt_add (&table, -1);
      for (int i = 0; i < view->ncols && row >= 0; i++)
        table.row[row].cell[i] = text[view->col[i]] ? savestring (text[view->col[i]]) : NULL;
      shown++;
    }
  if (view->json)
    puts (n > 1 ? "]}" : "");
  else if (shown)
    tt_print (&table);
  tt_free (&table);
  return EXECUTION_SUCCESS;
}

static int
bpl_set_one (pid_t pid, const bpl_res *res, const char *spec, int verbose)
{
  struct rlimit newlim;
  int found;
  if (bpl_parse_limit_pair (spec, &newlim, &found) < 0)
    {
      builtin_error ("failed to parse %s limit", res->name);
      return EXECUTION_FAILURE;
    }
  if (bpl_fill_unspecified (pid, res, &newlim, found) < 0)
    return EXECUTION_FAILURE;
  if (bpl_check_soft_le_hard (res, &newlim) < 0)
    return EXECUTION_FAILURE;
  /* util-linux 2.41 reports a refused limit this way and exits 1, both
   * for --pid and for COMMAND mode (where COMMAND is then not run);
   * 126 would read as "COMMAND found but not executable" (r97-a1-001). */
  if (verbose)
    {
      char soft[64], hard[64];
      bpl_format_limit (soft, sizeof soft, newlim.rlim_cur);
      bpl_format_limit (hard, sizeof hard, newlim.rlim_max);
      printf ("New %s limit for pid %ld: <%s:%s>\n", res->name, (long) (pid ? pid : getpid ()), soft, hard);
    }
  if (bpl_prlimit (pid, res->resource, &newlim, NULL) < 0)
    {
      bpl_say ("failed to set the %s resource limit: %s", res->name,
                     strerror (errno));
      return EXECUTION_FAILURE;
    }
  return EXECUTION_SUCCESS;
}

static int
bpl_spawn (const bpl_request *selected, int nselected, char **argv, int verbose)
{
  pid_t child;
  int status;

  bos_child_wait child_wait;
  if (bos_child_wait_begin (&child_wait) < 0)
    {
      builtin_error ("SIGCHLD setup: %s", strerror (errno));
      return EXECUTION_FAILURE;
    }
  maybe_make_export_env ();
  fflush (stdout);
  fflush (stderr);
  child = fork ();
  if (child < 0)
    {
      builtin_error ("fork: %s", strerror (errno));
      bos_child_wait_end (&child_wait);
      return EXECUTION_FAILURE;
    }
  if (child == 0)
    {
      bos_child_wait_child (&child_wait);
      for (int i = 0; i < nselected; i++)
        if (selected[i].spec)
          {
            int rc = bpl_set_one (0, selected[i].res, selected[i].spec, verbose);
            if (rc != EXECUTION_SUCCESS)
              {
                fflush (stdout);
                _exit (rc);
              }
          }
      execvp (argv[0], argv);
      int saved = errno;
      builtin_error ("failed to execute %s: %s", argv[0], strerror (saved));
      _exit (saved == ENOENT ? 127 : 126);
    }

  while (bos_wait_program (child, &status) < 0)
    {
      if (errno == EINTR)
        continue;
      bos_child_wait_end (&child_wait);
      builtin_error ("waitpid: %s", strerror (errno));
      return EXECUTION_FAILURE;
    }
  bos_child_wait_end (&child_wait);
  if (WIFEXITED (status))
    return WEXITSTATUS (status);
  if (WIFSIGNALED (status))
    return 128 + WTERMSIG (status);
  return EXECUTION_FAILURE;
}

typedef struct {
  pid_t pid;
  const bpl_view *view;
  const bpl_request *selected;
  int nselected;
} bpl_job;

/* Set the limits that have a value, then show the ones that have none. */
static int
bpl_work (void *arg)
{
  const bpl_job *job = arg;
  pid_t pid = job->pid ? job->pid : getpid ();
  for (int i = 0; i < job->nselected; i++)
    if (job->selected[i].spec
        && bpl_set_one (pid, job->selected[i].res, job->selected[i].spec, job->view->verbose) != EXECUTION_SUCCESS)
      return EXECUTION_FAILURE;
  return bpl_show (pid, job->view, job->selected, job->nselected);
}

int
prlimit_builtin (WORD_LIST *list)
{
  enum { NOHEADINGS = BOS_OPT_FIRST, RAW, VERBOSE, JSON, RESOURCE };
  static const struct bos_longopt longopts[] = {
    { "pid", BOS_REQ_ARG, 'p' }, { "output", BOS_REQ_ARG, 'o' }, { "as", BOS_OPT_ARG, 'v' },
    { "core", BOS_OPT_ARG, 'c' }, { "cpu", BOS_OPT_ARG, 't' }, { "data", BOS_OPT_ARG, 'd' },
    { "fsize", BOS_OPT_ARG, 'f' }, { "locks", BOS_OPT_ARG, 'x' }, { "memlock", BOS_OPT_ARG, 'l' },
    { "msgqueue", BOS_OPT_ARG, 'q' }, { "nice", BOS_OPT_ARG, 'e' }, { "nofile", BOS_OPT_ARG, 'n' },
    { "nproc", BOS_OPT_ARG, 'u' }, { "rss", BOS_OPT_ARG, 'm' }, { "rtprio", BOS_OPT_ARG, 'r' },
    { "rttime", BOS_OPT_ARG, 'y' }, { "sigpending", BOS_OPT_ARG, 'i' }, { "stack", BOS_OPT_ARG, 's' },
    { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { "noheadings", BOS_NO_ARG, NOHEADINGS },
    { "raw", BOS_NO_ARG, RAW }, { "verbose", BOS_NO_ARG, VERBOSE },
    { "json", BOS_NO_ARG, JSON }, { "resource", BOS_REQ_ARG, RESOURCE }, { NULL, 0, 0 }
  };
  bpl_request selected[BPL_MAX_SELECTED];
  bpl_view view = { .ncols = BPL_COLS, .col = { 0, 1, 2, 3, 4 } };
  bos_getopt g;
  pid_t pid = 0;
  int nselected = 0, new_values = 0, c, rc = EXECUTION_FAILURE;

  bos_getopt_init (&g, "prlimit", "p:o:v::c::t::d::f::x::l::q::e::n::u::m::r::y::i::s::Vh", longopts, list);
  g.posix = 1;                  /* the command's own options are not ours */
  while ((c = bos_getopt_next (&g)) != -1)
    {
      const char *spec = g.optarg;
      const char *name = NULL;
      switch (c)
        {
        case 'p':
          if (bpl_parse_pid (g.optarg, &pid) < 0)
            {
              bpl_say ("invalid PID argument: '%s'%s%s", g.optarg, errno ? ": " : "", errno ? strerror (errno) : "");
              goto done;
            }
          break;
        case 'o':
          if (bpl_columns (&view, g.optarg) < 0)
            goto done;
          break;
        case 'h': bos_gnu_help ("prlimit"); rc = EXECUTION_SUCCESS; goto done;
        case 'V': puts ("prlimit from util-linux 2.41.5"); rc = EXECUTION_SUCCESS; goto done;
        case NOHEADINGS: view.no_heads = 1; break;
        case RAW: view.raw = 1; break;
        case VERBOSE: view.verbose = 1; break;
        case JSON: view.json = 1; break;
        case RESOURCE:
          /* not in Debian's: --resource NAME [LIMITS] */
          name = g.optarg;
          spec = NULL;
          if (g.next && g.next->word->word[0] != '-')
            {
              spec = g.next->word->word;
              g.next = g.next->next;
            }
          break;
        case BOS_OPT_ERROR: goto done;
        default:
          name = bpl_find_short_alias ((char) c)->resource_name;
          if (spec && *spec == '=' && !g.longname)
            spec++;             /* -n=SOFT:HARD as util-linux takes it */
        }
      if (name)
        {
          if (bpl_select_resource (selected, &nselected, name, spec) != EXECUTION_SUCCESS)
            {
              rc = EX_USAGE;
              goto done;
            }
          if (spec)
            {
              struct rlimit lim;
              int found;
              if (bpl_parse_limit_pair (spec, &lim, &found) < 0)
                {
                  bpl_say ("failed to parse %s limit", selected[nselected - 1].res->name);
                  goto done;
                }
              new_values++;
            }
        }
    }
  if (g.noperands && pid)
    {
      bpl_say ("options --pid and COMMAND are mutually exclusive");
      goto done;
    }
  if (view.json && view.raw)
    {
      bpl_say ("choose only one output mode");
      rc = EX_USAGE;
      goto done;
    }
  if (g.noperands)
    {
      rc = bpl_spawn (selected, nselected, g.operands, view.verbose);
      goto done;
    }
  if (!nselected)
    for (; bpl_resources[nselected].name; nselected++)
      selected[nselected] = (bpl_request) { &bpl_resources[nselected], NULL };
  {
    bpl_job job = { pid, &view, selected, nselected };
    /* Without a process prlimit changes only itself, not the shell. */
    rc = !pid && new_values ? bos_own_life ("prlimit", bpl_work, &job) : bpl_work (&job);
  }
done:
  bos_getopt_free (&g);
  return rc;
}

char *prlimit_doc[] = {
  "Show or set the resource limits of a process.",
  "",
  "    prlimit [--resource RES]            (no --pid: its own limits)",
  "    prlimit --pid PID",
  "    prlimit --pid PID --resource RES",
  "    prlimit --pid PID --resource RES SOFT[:HARD]",
  "    prlimit --pid PID --nofile[=SOFT[:HARD]]",
  "    prlimit --json --pid PID [--resource RES]",
  "    prlimit --raw --noheadings --pid PID [--resource RES]",
  "    prlimit [--nofile=SOFT[:HARD]]... COMMAND [ARG...]",
  "    prlimit --help | --version",
  "",
  "Without a process it shows its own limits, which are those of the shell, or",
  "runs COMMAND with new ones. New limits without a process or COMMAND end with",
  "prlimit: the shell keeps its own. Use --pid $$ or ulimit to change those.",
  "",
  "Options:",
  "  -p, --pid PID           the process",
  "  -o, --output LIST       columns: RESOURCE, DESCRIPTION, SOFT, HARD, UNITS",
  "      --noheadings        no line with the names of the columns",
  "      --raw               print words that are not aligned",
  "      --json              print JSON (not in Debian's)",
  "      --resource NAME     a limit by name (not in Debian's)",
  "      --verbose           tell about each new limit",
  "  -h, --help              show this help",
  "  -V, --version           show the version",
  "",
  "Limits, each with an optional new value:",
  "  -v, --as                address space",
  "  -c, --core              size of a core file",
  "  -t, --cpu               CPU time",
  "  -d, --data              data segment",
  "  -f, --fsize             size of a file",
  "  -x, --locks             file locks",
  "  -l, --memlock           memory locked in RAM",
  "  -q, --msgqueue          bytes in POSIX message queues",
  "  -e, --nice              highest nice priority",
  "  -n, --nofile            open files",
  "  -u, --nproc             processes",
  "  -m, --rss               resident memory",
  "  -r, --rtprio            real-time priority",
  "  -y, --rttime            time of real-time tasks",
  "  -i, --sigpending        waiting signals",
  "  -s, --stack             stack",
  "",
  "A value is SOFT, SOFT:HARD, SOFT: (keep hard) or :HARD (keep soft);",
  "each is a number, unlimited or -1.",
  (char *)0
};

struct builtin prlimit_struct = {
  "prlimit",
  prlimit_builtin,
  BUILTIN_ENABLED,
  prlimit_doc,
  "prlimit --pid PID [--resource RES [SOFT[:HARD]]] | --nofile=LIMIT COMMAND",
  0
};
