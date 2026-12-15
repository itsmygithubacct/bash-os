/* SPDX-License-Identifier: MIT */
/* chrt.c — chrt(1) subset over sched_get*/ /* sched_set* syscalls.
 *
 *   chrt -m
 *   chrt -p PID
 *   chrt [policy] PRIO COMMAND [ARG...]
 *   chrt [policy] --pid PRIO PID
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <errno.h>
#include <dirent.h>
#include <limits.h>
#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "loadables.h"
#include "child-wait.h"

#ifndef SCHED_BATCH
#  define SCHED_BATCH 3
#endif
#ifndef SCHED_IDLE
#  define SCHED_IDLE 5
#endif
#ifndef SCHED_DEADLINE
#  define SCHED_DEADLINE 6
#endif
#ifndef SCHED_RESET_ON_FORK
#  define SCHED_RESET_ON_FORK 0x40000000
#endif

struct bchrt_sched_attr {
  uint32_t size;
  uint32_t sched_policy;
  uint64_t sched_flags;
  int32_t sched_nice;
  uint32_t sched_priority;
  uint64_t sched_runtime;
  uint64_t sched_deadline;
  uint64_t sched_period;
};

static void
bchrt_usage_stderr (void)
{
  fprintf (stderr, "Try 'chrt --help' for more information.\n");
}

static void
bchrt_bad_usage (void)
{
  fprintf (stderr, "chrt: bad usage\n");
  bchrt_usage_stderr ();
}

static void
bchrt_help (void)
{
  builtin_help ();
}

static const char *
bchrt_policy_name (int policy)
{
  switch (policy & ~SCHED_RESET_ON_FORK)
    {
    case SCHED_OTHER: return "SCHED_OTHER";
    case SCHED_FIFO: return "SCHED_FIFO";
    case SCHED_RR: return "SCHED_RR";
    case SCHED_BATCH: return "SCHED_BATCH";
    case SCHED_IDLE: return "SCHED_IDLE";
    case SCHED_DEADLINE: return "SCHED_DEADLINE";
    default: return "SCHED_UNKNOWN";
    }
}

static int
bchrt_parse_long (const char *s, long min, long max, long *out)
{
  char *end = NULL;
  long v;
  if (!s || !*s) return -1;
  errno = 0;
  v = strtol (s, &end, 10);
  if (errno || !end || *end != '\0' || v < min || v > max)
    return -1;
  *out = v;
  return 0;
}

static int
bchrt_parse_u64 (const char *s, uint64_t *out)
{
  char *end = NULL;
  unsigned long long v;
  if (!s || !*s) return -1;
  errno = 0;
  v = strtoull (s, &end, 10);
  if (errno || !end || *end != '\0')
    return -1;
  *out = (uint64_t) v;
  return 0;
}

static int
bchrt_parse_pid (const char *s, pid_t *out)
{
  long v;
  if (bchrt_parse_long (s, 0, INT_MAX, &v) < 0)
    return -1;
  *out = (pid_t) v;
  return 0;
}

static int
bchrt_sys_getscheduler (pid_t pid)
{
#ifdef SYS_sched_getscheduler
  return (int) syscall (SYS_sched_getscheduler, pid);
#else
  (void) pid;
  errno = ENOSYS;
  return -1;
#endif
}

static int
bchrt_sys_getparam (pid_t pid, struct sched_param *sp)
{
#ifdef SYS_sched_getparam
  return (int) syscall (SYS_sched_getparam, pid, sp);
#else
  (void) pid;
  (void) sp;
  errno = ENOSYS;
  return -1;
#endif
}

static int
bchrt_sys_setscheduler (pid_t pid, int policy, const struct sched_param *sp)
{
#ifdef SYS_sched_setscheduler
  return (int) syscall (SYS_sched_setscheduler, pid, policy, sp);
#else
  (void) pid;
  (void) policy;
  (void) sp;
  errno = ENOSYS;
  return -1;
#endif
}

static int
bchrt_get_attr (pid_t pid, struct bchrt_sched_attr *attr)
{
#ifdef SYS_sched_getattr
  memset (attr, 0, sizeof *attr);
  attr->size = sizeof *attr;
  return (int) syscall (SYS_sched_getattr, pid, attr, sizeof *attr, 0);
#else
  (void) pid;
  (void) attr;
  errno = ENOSYS;
  return -1;
#endif
}

static int
bchrt_set_attr (pid_t pid, const struct bchrt_sched_attr *attr)
{
#ifdef SYS_sched_setattr
  return (int) syscall (SYS_sched_setattr, pid, attr, 0);
#else
  (void) pid;
  (void) attr;
  errno = ENOSYS;
  return -1;
#endif
}

static int bchrt_verbose;   /* -v: show the policy before and after a change */

static int
bchrt_print_pid_as (pid_t pid, const char *which)
{
  errno = 0;
  int policy = bchrt_sys_getscheduler (pid);
  if (policy < 0)
    {
      fprintf (stderr, "chrt: failed to get pid %ld's policy: %s\n",
               (long) pid, strerror (errno));
      return EXECUTION_FAILURE;
    }

  struct sched_param sp;
  memset (&sp, 0, sizeof sp);
  if (bchrt_sys_getparam (pid, &sp) < 0)
    {
      fprintf (stderr, "chrt: failed to get pid %ld's policy: %s\n",
               (long) pid, strerror (errno));
      return EXECUTION_FAILURE;
    }

  printf ("pid %ld's %s scheduling policy: %s\n",
          (long) pid, which, bchrt_policy_name (policy));
  printf ("pid %ld's %s scheduling priority: %d\n",
          (long) pid, which, sp.sched_priority);

  struct bchrt_sched_attr attr;
  if (bchrt_get_attr (pid, &attr) == 0)
    {
      int base = policy & ~SCHED_RESET_ON_FORK;
      /* util-linux 2.41 shows the runtime (custom slice) only for
       * SCHED_OTHER and SCHED_BATCH, and with SCHED_DEADLINE's deadline
       * and period; the kernel also reports a slice for SCHED_IDLE
       * (r97-a1-002). */
      if (attr.sched_runtime
          && (base == SCHED_OTHER || base == SCHED_BATCH
              || base == SCHED_DEADLINE))
        printf ("pid %ld's %s runtime parameter: %llu\n",
                (long) pid, which, (unsigned long long) attr.sched_runtime);
      if (base == SCHED_DEADLINE)
        {
          printf ("pid %ld's %s deadline parameter: %llu\n",
                  (long) pid, which, (unsigned long long) attr.sched_deadline);
          printf ("pid %ld's %s period parameter: %llu\n",
                  (long) pid, which, (unsigned long long) attr.sched_period);
        }
    }
  return EXECUTION_SUCCESS;
}

static int
bchrt_print_pid (pid_t pid)
{
  return bchrt_print_pid_as (pid, "current");
}

static int
bchrt_print_max (void)
{
  int policies[] = { SCHED_OTHER, SCHED_FIFO, SCHED_RR, SCHED_BATCH,
                     SCHED_IDLE, SCHED_DEADLINE };
  for (size_t i = 0; i < sizeof policies / sizeof policies[0]; i++)
    {
      int minp = sched_get_priority_min (policies[i]);
      int maxp = sched_get_priority_max (policies[i]);
      if (minp < 0 || maxp < 0)
        minp = maxp = 0;
      printf ("%s min/max priority\t: %d/%d\n",
              bchrt_policy_name (policies[i]), minp, maxp);
    }
  return EXECUTION_SUCCESS;
}

static int
bchrt_set_pid_quiet (pid_t pid, int policy, int reset_on_fork, int prio,
                     uint64_t runtime, uint64_t deadline, uint64_t period)
{
  int base = policy & ~SCHED_RESET_ON_FORK;
  if (reset_on_fork) policy |= SCHED_RESET_ON_FORK;

  if (base == SCHED_DEADLINE)
    {
      struct bchrt_sched_attr attr;
      memset (&attr, 0, sizeof attr);
      attr.size = sizeof attr;
      attr.sched_policy = (uint32_t) base;
      if (reset_on_fork) attr.sched_flags = 1; /* SCHED_FLAG_RESET_ON_FORK */
      attr.sched_priority = (uint32_t) prio;
      attr.sched_runtime = runtime;
      attr.sched_deadline = deadline;
      attr.sched_period = period;
      if (bchrt_set_attr (pid, &attr) < 0)
        {
          fprintf (stderr, "chrt: failed to set pid %ld's policy: %s\n",
                   (long) pid, strerror (errno));
          return EXECUTION_FAILURE;
        }
      return EXECUTION_SUCCESS;
    }

  struct sched_param sp;
  memset (&sp, 0, sizeof sp);
  sp.sched_priority = prio;
  if (bchrt_sys_setscheduler (pid, policy, &sp) < 0)
    {
      fprintf (stderr, "chrt: failed to set pid %ld's policy: %s\n",
               (long) pid, strerror (errno));
      return EXECUTION_FAILURE;
    }
  return EXECUTION_SUCCESS;
}

/* Set PID's policy; with -v show it before and after. */
static int
bchrt_set_pid (pid_t pid, int policy, int reset_on_fork, int prio,
               uint64_t runtime, uint64_t deadline, uint64_t period)
{
  if (bchrt_verbose && bchrt_print_pid_as (pid, "current") != EXECUTION_SUCCESS)
    return EXECUTION_FAILURE;
  if (bchrt_set_pid_quiet (pid, policy, reset_on_fork, prio,
                           runtime, deadline, period) != EXECUTION_SUCCESS)
    return EXECUTION_FAILURE;
  if (bchrt_verbose)
    return bchrt_print_pid_as (pid, "new");
  return EXECUTION_SUCCESS;
}

/* /proc/PID/task lists the individual scheduler targets in the group.  Like
   chrt(1), apply each operation as it is encountered; threads may disappear
   or appear while the directory is being read. */
static int
bchrt_all_tasks (pid_t pid, int set, int policy, int reset_on_fork, int prio,
                 uint64_t runtime, uint64_t deadline, uint64_t period)
{
  char path[64];
  DIR *dir;
  struct dirent *entry;
  int result = EXECUTION_SUCCESS;

  if (pid == 0)
    snprintf (path, sizeof path, "/proc/self/task");
  else
    snprintf (path, sizeof path, "/proc/%ld/task", (long) pid);
  dir = opendir (path);
  if (!dir)
    {
      fprintf (stderr, "chrt: failed to %s pid %ld's policy: %s\n",
               set ? "set" : "get", (long) pid,
               strerror (errno == ENOENT ? ESRCH : errno));
      return EXECUTION_FAILURE;
    }
  for (;;)
    {
      pid_t tid;
      errno = 0;
      entry = readdir (dir);
      if (!entry)
        {
          if (errno)
            {
              fprintf (stderr, "chrt: failed to read %s: %s\n", path, strerror (errno));
              result = EXECUTION_FAILURE;
            }
          break;
        }
      if (bchrt_parse_pid (entry->d_name, &tid) < 0 || tid == 0)
        continue;
      result = set ? bchrt_set_pid (tid, policy, reset_on_fork, prio,
                                    runtime, deadline, period)
                   : bchrt_print_pid (tid);
      if (result != EXECUTION_SUCCESS) break;
    }
  closedir (dir);
  return result;
}

static int
bchrt_argv_from_list (WORD_LIST *list, char ***out)
{
  int argc = 0;
  char **argv;
  for (WORD_LIST *p = list; p; p = p->next) argc++;
  argv = calloc ((size_t) argc + 1, sizeof *argv);
  if (!argv)
    {
      fprintf (stderr, "chrt: calloc: %s\n", strerror (errno));
      return -1;
    }
  int i = 0;
  for (WORD_LIST *p = list; p; p = p->next) argv[i++] = p->word->word;
  argv[argc] = NULL;
  *out = argv;
  return argc;
}

static int
bchrt_run_command (int policy, int reset_on_fork, int prio,
                   uint64_t runtime, uint64_t deadline, uint64_t period,
                   WORD_LIST *cmd)
{
  char **argv = NULL;
  if (bchrt_argv_from_list (cmd, &argv) < 0)
    return EXECUTION_FAILURE;

  bos_child_wait child_wait;
  if (bos_child_wait_begin (&child_wait) < 0) {
      builtin_error ("SIGCHLD setup: %s", strerror (errno));
      free (argv); return EXECUTION_FAILURE;
  }

  maybe_make_export_env ();
  fflush (stdout);
  fflush (stderr);
  pid_t pid = fork ();
  if (pid < 0)
    {
      int e = errno;
      bos_child_wait_end (&child_wait);
      free (argv);
      fprintf (stderr, "chrt: fork: %s\n", strerror (e));
      return EXECUTION_FAILURE;
    }
  if (pid == 0)
    {
      bos_child_wait_child (&child_wait);
      if (bchrt_set_pid_quiet (0, policy, reset_on_fork, prio,
                               runtime, deadline, period) != EXECUTION_SUCCESS)
        _exit (1);
      execvp (argv[0], argv);
      int err = errno;
      fprintf (stderr, "chrt: %s: %s\n", argv[0], strerror (err));
      _exit (err == ENOENT ? 127 : 126);
    }
  free (argv);

  int status = 0;
  pid_t w;
  while ((w = waitpid (pid, &status, 0)) < 0 && errno == EINTR) ;
  bos_child_wait_end (&child_wait);
  if (w < 0)
    {
      fprintf (stderr, "chrt: waitpid: %s\n", strerror (errno));
      return EXECUTION_FAILURE;
    }
  if (WIFEXITED (status)) return WEXITSTATUS (status);
  if (WIFSIGNALED (status)) return 128 + WTERMSIG (status);
  return EXECUTION_FAILURE;
}

int
chrt_builtin (WORD_LIST *list)
{
  bchrt_verbose = 0;
  if (!list)
    {
      bchrt_bad_usage ();
      return EXECUTION_FAILURE;
    }

  int policy = SCHED_RR;
  int pid_mode = 0, max_mode = 0, reset_on_fork = 0, all_tasks = 0;
  uint64_t runtime = 0, deadline = 0, period = 0;

  while (list)
    {
      const char *w = list->word->word;
      if (strcmp (w, "--") == 0) { list = list->next; break; }
      if (strcmp (w, "-h") == 0 || strcmp (w, "--help") == 0)
        { bchrt_help (); return EXECUTION_SUCCESS; }
      if (strcmp (w, "-V") == 0 || strcmp (w, "--version") == 0)
        { puts ("chrt 0.1"); return EXECUTION_SUCCESS; }
      if (strcmp (w, "-m") == 0 || strcmp (w, "--max") == 0)
        { max_mode = 1; list = list->next; continue; }
      if (strcmp (w, "-p") == 0 || strcmp (w, "--pid") == 0)
        { pid_mode = 1; list = list->next; continue; }
      if (strcmp (w, "-o") == 0 || strcmp (w, "--other") == 0)
        { policy = SCHED_OTHER; list = list->next; continue; }
      if (strcmp (w, "-b") == 0 || strcmp (w, "--batch") == 0)
        { policy = SCHED_BATCH; list = list->next; continue; }
      if (strcmp (w, "-i") == 0 || strcmp (w, "--idle") == 0)
        { policy = SCHED_IDLE; list = list->next; continue; }
      if (strcmp (w, "-f") == 0 || strcmp (w, "--fifo") == 0)
        { policy = SCHED_FIFO; list = list->next; continue; }
      if (strcmp (w, "-r") == 0 || strcmp (w, "--rr") == 0)
        { policy = SCHED_RR; list = list->next; continue; }
      if (strcmp (w, "-d") == 0 || strcmp (w, "--deadline") == 0)
        { policy = SCHED_DEADLINE; list = list->next; continue; }
      if (strcmp (w, "-R") == 0 || strcmp (w, "--reset-on-fork") == 0)
        { reset_on_fork = 1; list = list->next; continue; }
      if (strcmp (w, "-a") == 0 || strcmp (w, "--all-tasks") == 0)
        { all_tasks = 1; list = list->next; continue; }
      if (strcmp (w, "-v") == 0 || strcmp (w, "--verbose") == 0)
        { bchrt_verbose = 1; list = list->next; continue; }
      if (strcmp (w, "-T") == 0 || strcmp (w, "--sched-runtime") == 0 ||
          strcmp (w, "-P") == 0 || strcmp (w, "--sched-period") == 0 ||
          strcmp (w, "-D") == 0 || strcmp (w, "--sched-deadline") == 0)
        {
          const char *opt = w;
          list = list->next;
          if (!list || bchrt_parse_u64 (list->word->word,
                (strcmp (opt, "-T") == 0 || strcmp (opt, "--sched-runtime") == 0) ? &runtime :
                (strcmp (opt, "-P") == 0 || strcmp (opt, "--sched-period") == 0) ? &period :
                &deadline) < 0)
            {
              fprintf (stderr, "chrt: invalid argument for %s\n", opt);
              return EXECUTION_FAILURE;
            }
          list = list->next;
          continue;
        }
      if (w[0] == '-')
        {
          if (w[1] == '-')
            fprintf (stderr, "chrt: unrecognized option '%s'\n", w);
          else
            fprintf (stderr, "chrt: invalid option -- '%c'\n", w[1]);
          bchrt_usage_stderr ();
          return EXECUTION_FAILURE;
        }
      break;
    }

  if (max_mode)
    return bchrt_print_max ();

  int argc = 0;
  for (WORD_LIST *p = list; p; p = p->next) argc++;

  if (pid_mode)
    {
      if (argc == 1)
        {
          pid_t pid;
          if (bchrt_parse_pid (list->word->word, &pid) < 0)
            {
              fprintf (stderr, "chrt: invalid PID argument: '%s'\n", list->word->word);
              return EXECUTION_FAILURE;
            }
          return all_tasks ? bchrt_all_tasks (pid, 0, policy, reset_on_fork, 0,
                                              runtime, deadline, period)
                           : bchrt_print_pid (pid);
        }
      if (argc == 2)
        {
          long prio_l;
          pid_t pid;
          if (bchrt_parse_long (list->word->word, 0, INT_MAX, &prio_l) < 0)
            { bchrt_bad_usage (); return EXECUTION_FAILURE; }
          if (bchrt_parse_pid (list->next->word->word, &pid) < 0)
            {
              fprintf (stderr, "chrt: invalid PID argument: '%s'\n", list->next->word->word);
              return EXECUTION_FAILURE;
            }
          return all_tasks ? bchrt_all_tasks (pid, 1, policy, reset_on_fork,
                                             (int) prio_l, runtime, deadline, period)
                           : bchrt_set_pid (pid, policy, reset_on_fork, (int) prio_l,
                                            runtime, deadline, period);
        }
      bchrt_bad_usage ();
      return EXECUTION_FAILURE;
    }

  if (argc < 2)
    {
      bchrt_bad_usage ();
      return EXECUTION_FAILURE;
    }
  long prio_l;
  if (bchrt_parse_long (list->word->word, 0, INT_MAX, &prio_l) < 0)
    {
      bchrt_bad_usage ();
      return EXECUTION_FAILURE;
    }

  return bchrt_run_command (policy, reset_on_fork, (int) prio_l,
                            runtime, deadline, period, list->next);
}

char *chrt_doc[] = {
  "Show or change process scheduling policy and priority.",
  "",
  "    chrt -m",
  "    chrt -p PID",
  "    chrt [policy] PRIO COMMAND [ARG...]",
  "    chrt [policy] --pid PRIO PID",
  "",
  "Policy flags: -o/-b/-i/-f/-r/-d for OTHER/BATCH/IDLE/FIFO/RR/DEADLINE.",
  (char *) NULL
};

struct builtin chrt_struct = {
  "chrt",
  chrt_builtin,
  BUILTIN_ENABLED,
  chrt_doc,
  "chrt [-m] [-p PID] | [policy] PRIO COMMAND [ARG...]",
  0
};
