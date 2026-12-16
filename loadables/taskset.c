/* SPDX-License-Identifier: MIT */
/* taskset.c — taskset(1) subset over sched_{get,set}affinity(2).
 *
 *   taskset [-c] -p PID
 *   taskset [-c] -p MASK|LIST PID
 *   taskset [-c] MASK|LIST COMMAND [ARG...]
 *   taskset --help | --version
 *
 * v1 covers the CPU-mask and CPU-list forms used by init/service smoke
 * tests and fork-exec callers.
 *
 * Source counterpart:
 *   research/refs/util-linux/schedutils/taskset.c
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "child-wait.h"
#include "command-run.h"
#include "shim-prog-name.h"

static int
bts_parse_pid (const char *s, pid_t *out)
{
  char *end = NULL;
  long v;
  if (!s || !*s) return -1;
  errno = 0;
  v = strtol (s, &end, 10);
  if (errno || !end || *end != '\0' || v < INT_MIN || v > INT_MAX)
    return -1;
  *out = (pid_t) v;
  return 0;
}

static int
bts_parse_mask (const char *s, cpu_set_t *set)
{
  const char *p = s;
  int bit = 0;
  if (!s) return -1;
  if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
  /* A comma may follow a digit, as in the masks of /proc. */
  for (const char *q = p; *q; q++)
    if (!isxdigit ((unsigned char) *q) && !(*q == ',' && q > p && q[-1] != ','))
      return -1;

  CPU_ZERO (set);
  for (const char *q = p + strlen (p); q > p; )
    {
      unsigned char c = (unsigned char) *--q;
      if (c == ',') continue;
      int v = (c >= '0' && c <= '9') ? c - '0'
              : (c >= 'a' && c <= 'f') ? c - 'a' + 10
              : c - 'A' + 10;
      for (int n = 0; n < 4; n++, bit++)
        {
          if (bit >= CPU_SETSIZE)
            {
              if (v & (1 << n)) return -1;
              continue;
            }
          if (v & (1 << n))
            CPU_SET (bit, set);
        }
    }
  return 0;
}

static int
bts_parse_cpu_list (const char *s, cpu_set_t *set)
{
  const char *p = s;
  if (!s || !*s) return -1;
  CPU_ZERO (set);
  while (*p)
    {
      char *end = NULL;
      errno = 0;
      long first = strtol (p, &end, 10);
      if (errno || end == p || first < 0)
        return -1;
      long last = first, stride = 1;
      if (*end == '-')
        {
          p = end + 1;
          errno = 0;
          last = strtol (p, &end, 10);
          if (errno || end == p || last < first)
            return -1;
          /* A range may take a stride: 0-6:2 is 0,2,4,6. */
          if (*end == ':')
            {
              p = end + 1;
              errno = 0;
              stride = strtol (p, &end, 10);
              if (errno || end == p || stride <= 0)
                return -1;
            }
        }
      /* CPUs above the largest are left out. */
      for (long cpu = first; cpu <= last && cpu < CPU_SETSIZE; cpu += stride)
        CPU_SET ((int) cpu, set);
      if (*end == '\0') break;
      if (*end != ',') return -1;
      p = end + 1;
      if (!*p) return -1;
    }
  return 0;
}

static void
bts_format_mask (const cpu_set_t *set, char *buf, size_t bufsz)
{
  int high = 0;
  for (int cpu = 0; cpu < CPU_SETSIZE; cpu++)
    if (CPU_ISSET (cpu, set))
      high = cpu;

  int nibbles = high / 4 + 1;
  size_t off = 0;
  for (int nib = nibbles - 1; nib >= 0 && off + 1 < bufsz; nib--)
    {
      int v = 0;
      for (int bit = 0; bit < 4; bit++)
        {
          int cpu = nib * 4 + bit;
          if (cpu < CPU_SETSIZE && CPU_ISSET (cpu, set))
            v |= 1 << bit;
        }
      buf[off++] = (char) (v < 10 ? '0' + v : 'a' + v - 10);
    }
  if (off == 0 && bufsz > 1) buf[off++] = '0';
  buf[off < bufsz ? off : bufsz - 1] = '\0';
}

static void
bts_format_cpu_list (const cpu_set_t *set, char *buf, size_t bufsz)
{
  size_t off = 0;
  int first_item = 1;

  if (bufsz == 0) return;
  buf[0] = '\0';

  for (int cpu = 0; cpu < CPU_SETSIZE; cpu++)
    {
      if (!CPU_ISSET (cpu, set)) continue;
      int start = cpu;
      while (cpu + 1 < CPU_SETSIZE && CPU_ISSET (cpu + 1, set))
        cpu++;
      int end = cpu;

      int n;
      /* util-linux's cpulist_create writes a range only for three or more
         CPUs; a pair stays "0,1". */
      if (start == end)
        n = snprintf (buf + off, off < bufsz ? bufsz - off : 0,
                      "%s%d", first_item ? "" : ",", start);
      else if (end == start + 1)
        n = snprintf (buf + off, off < bufsz ? bufsz - off : 0,
                      "%s%d,%d", first_item ? "" : ",", start, end);
      else
        n = snprintf (buf + off, off < bufsz ? bufsz - off : 0,
                      "%s%d-%d", first_item ? "" : ",", start, end);
      if (n < 0) break;
      if ((size_t) n >= (off < bufsz ? bufsz - off : 0))
        {
          buf[bufsz - 1] = '\0';
          return;
        }
      off += (size_t) n;
      first_item = 0;
    }

  if (first_item && bufsz > 1)
    {
      buf[0] = '0';
      buf[1] = '\0';
    }
}

static int
bts_get_affinity (pid_t pid, cpu_set_t *set)
{
  if (sched_getaffinity (pid, sizeof *set, set) < 0)
    {
      builtin_error ("failed to get pid %ld's affinity: %s", (long) pid, strerror (errno));
      return EXECUTION_FAILURE;
    }
  return EXECUTION_SUCCESS;
}

static int
bts_set_affinity (pid_t pid, const cpu_set_t *set)
{
  if (sched_setaffinity (pid, sizeof *set, set) < 0)
    {
      builtin_error ("failed to set pid %ld's affinity: %s", (long) pid, strerror (errno));
      return EXECUTION_FAILURE;
    }
  return EXECUTION_SUCCESS;
}

static int
bts_run_command (const cpu_set_t *set, char **argv)
{
  bos_child_wait child_wait;
  if (bos_child_wait_begin (&child_wait) < 0) {
      builtin_error ("SIGCHLD setup: %s", strerror (errno));
      return EXECUTION_FAILURE;
  }

  maybe_make_export_env ();
  fflush (stdout);
  fflush (stderr);
  /* The shim exits after this call. A background builtin can also be
     the sole command in its process. In either case keep the PID. */
  pid_t pid = bos_shim_standalone () || bos_owns_process () ? 0 : fork ();
  if (pid < 0)
    {
      int e = errno;
      bos_child_wait_end (&child_wait);
      builtin_error ("fork: %s", strerror (e));
      return EXECUTION_FAILURE;
    }
  if (pid == 0)
    {
      bos_child_wait_child (&child_wait);
      if (sched_setaffinity (0, sizeof *set, set) < 0)
        {
          fprintf (stderr, "taskset: failed to set pid %ld's affinity: %s\n", (long) getpid (), strerror (errno));
          _exit (EXECUTION_FAILURE);
        }
      execvp (argv[0], argv);
      int err = errno;
      fprintf (stderr, "taskset: failed to execute %s: %s\n", argv[0], strerror (err));
      _exit (err == ENOENT ? 127 : 126);
    }

  int status = 0;
  pid_t w;
  while ((w = waitpid (pid, &status, 0)) < 0 && errno == EINTR) ;
  bos_child_wait_end (&child_wait);
  if (w < 0)
    {
      builtin_error ("waitpid: %s", strerror (errno));
      return EXECUTION_FAILURE;
    }
  if (WIFEXITED (status)) return WEXITSTATUS (status);
  if (WIFSIGNALED (status)) return 128 + WTERMSIG (status);
  return EXECUTION_FAILURE;
}

/* Show PID's affinity and, given WANT, set it and show the result. */
static int
bts_pid_affinity (pid_t pid, int cpu_list, const cpu_set_t *want)
{
  cpu_set_t oldset;
  if (bts_get_affinity (pid, &oldset) != EXECUTION_SUCCESS)
    return EXECUTION_FAILURE;
  char oldbuf[CPU_SETSIZE * 6 + 2];
  if (cpu_list)
    {
      bts_format_cpu_list (&oldset, oldbuf, sizeof oldbuf);
      printf ("pid %ld's current affinity list: %s\n", (long) pid, oldbuf);
    }
  else
    {
      bts_format_mask (&oldset, oldbuf, sizeof oldbuf);
      printf ("pid %ld's current affinity mask: %s\n", (long) pid, oldbuf);
    }

  if (want)
    {
      cpu_set_t newset = *want;
      if (bts_set_affinity (pid, &newset) != EXECUTION_SUCCESS)
        return EXECUTION_FAILURE;
      /* Linux intersects the request with online and permitted CPUs. */
      if (bts_get_affinity (pid, &newset) != EXECUTION_SUCCESS)
        return EXECUTION_FAILURE;
      char newbuf[CPU_SETSIZE * 6 + 2];
      if (cpu_list)
        {
          bts_format_cpu_list (&newset, newbuf, sizeof newbuf);
          printf ("pid %ld's new affinity list: %s\n", (long) pid, newbuf);
        }
      else
        {
          bts_format_mask (&newset, newbuf, sizeof newbuf);
          printf ("pid %ld's new affinity mask: %s\n", (long) pid, newbuf);
        }
    }
  return EXECUTION_SUCCESS;
}

static int
bts_task_entry (const struct dirent *d)
{
  return d->d_name[0] >= '0' && d->d_name[0] <= '9';
}

static int
bts_task_order (const struct dirent **a, const struct dirent **b)
{
  long x = atol ((*a)->d_name), y = atol ((*b)->d_name);
  return x < y ? -1 : x > y;
}

static void
bts_help (void)
{
  puts ("taskset — taskset(1) subset over sched_getaffinity/sched_setaffinity");
  puts ("usage: taskset [-ac] -p PID");
  puts ("       taskset [-ac] -p MASK|LIST PID");
  puts ("       taskset [-c] MASK|LIST COMMAND [ARG...]");
  puts ("       taskset --help | --version");
  puts ("");
  puts ("MASK is a hexadecimal CPU affinity mask, with optional 0x prefix.");
  puts ("-c/--cpu-list treats affinity values as CPU lists such as 0,2-3 or");
  puts ("0-7:2 (every second CPU from 0 to 7). -a/--all-tasks with -p acts on");
  puts ("every thread of the process.");
}

static int
bts_bad_usage (void)
{
  builtin_error ("bad usage");
  bos_try_help ("taskset");
  return EXECUTION_FAILURE;
}

int
taskset_builtin (WORD_LIST *list)
{
  static const struct bos_longopt longopts[] = {
    { "all-tasks", BOS_NO_ARG, 'a' }, { "pid", BOS_NO_ARG, 'p' },
    { "cpu-list", BOS_NO_ARG, 'c' }, { "help", BOS_NO_ARG, 'h' },
    { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
  };
  bos_getopt g;
  int c, rc = EXECUTION_FAILURE, cpu_list = 0, all_tasks = 0, n;
  pid_t pid = 0;
  cpu_set_t set;

  bos_getopt_init (&g, "taskset", "apchV", longopts, list);
  g.posix = 1;                  /* the command's own options are not ours */
  while ((c = bos_getopt_next (&g)) != -1)
    switch (c)
      {
      case 'a': all_tasks = 1; break;
      case 'c': cpu_list = 1; break;
      case 'p':
        {
          /* The PID is the last word, whatever else follows. */
          WORD_LIST *last = list;
          while (last->next) last = last->next;
          if (bts_parse_pid (last->word->word, &pid) < 0)
            {
              builtin_error ("invalid PID argument: '%s'", last->word->word);
              goto done;
            }
          break;
        }
      case 'h': bts_help (); rc = EXECUTION_SUCCESS; goto done;
      case 'V': puts ("taskset from util-linux 2.41.5"); rc = EXECUTION_SUCCESS; goto done;
      default: goto done;
      }

  n = g.noperands;
  if (pid ? n < 1 || n > 2 : n < 2)
    {
      rc = bts_bad_usage ();
      goto done;
    }
  if (n > 1 && (cpu_list ? bts_parse_cpu_list : bts_parse_mask) (g.operands[0], &set) < 0)
    {
      builtin_error ("failed to parse CPU %s: %s", cpu_list ? "list" : "mask", g.operands[0]);
      goto done;
    }
  if (!pid)
    rc = bts_run_command (&set, g.operands + 1);
  else if (!all_tasks)
    rc = bts_pid_affinity (pid, cpu_list, n == 2 ? &set : NULL);
  else
    {
      /* With -a, every thread of the process, in /proc order. */
      char dir[64];
      struct dirent **names = NULL;
      snprintf (dir, sizeof dir, "/proc/%ld/task", (long) pid);
      int tasks = scandir (dir, &names, bts_task_entry, bts_task_order);
      rc = EXECUTION_SUCCESS;   /* a process that is gone has none */
      for (int i = 0; i < tasks; i++)
        {
          if (rc == EXECUTION_SUCCESS)
            rc = bts_pid_affinity ((pid_t) atol (names[i]->d_name), cpu_list, n == 2 ? &set : NULL);
          free (names[i]);
        }
      free (names);
    }
done:
  bos_getopt_free (&g);
  return rc;
}

char *taskset_doc[] = {
  "Run or query commands with a CPU affinity mask.",
  "",
  "    taskset [-ac] -p PID",
  "    taskset [-ac] -p MASK|LIST PID",
  "    taskset [-c] MASK|LIST COMMAND [ARG...]",
  "",
  "MASK is hexadecimal, with optional 0x prefix. With -c/--cpu-list,",
  "affinity values are CPU lists such as 0,2-3 or 0-7:2. With -a,",
  "-p shows or sets every thread of the process.",
  (char *) NULL
};

struct builtin taskset_struct = {
  "taskset",
  taskset_builtin,
  BUILTIN_ENABLED,
  taskset_doc,
  "taskset [-c] -p [MASK|LIST] PID | [-c] MASK|LIST COMMAND [ARG...]",
  0
};
