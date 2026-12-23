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
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "child-wait.h"
#include "own-life.h"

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
  if (!errno && !*end && *s == '-' && v)
    errno = ERANGE;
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

  if (pid == 0)
    pid = getpid ();
  printf ("pid %ld's %s scheduling policy: %s%s\n",
          (long) pid, which, bchrt_policy_name (policy),
          policy & SCHED_RESET_ON_FORK ? "|SCHED_RESET_ON_FORK" : "");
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

  /* With this call OTHER and BATCH take a runtime too, a time slice of their
     own; without one the default slice returns. */
    {
      struct bchrt_sched_attr attr;
      memset (&attr, 0, sizeof attr);
      attr.size = sizeof attr;
      attr.sched_policy = (uint32_t) base;
      if (reset_on_fork) attr.sched_flags = 1; /* SCHED_FLAG_RESET_ON_FORK */
      attr.sched_priority = (uint32_t) prio;
      if (base != SCHED_DEADLINE)
        {
          errno = 0;            /* the call sets the nice value too: keep it */
          attr.sched_nice = getpriority (PRIO_PROCESS, (id_t) pid);
          if (attr.sched_nice == -1 && errno) attr.sched_nice = 0;
        }
      attr.sched_runtime = runtime;
      attr.sched_deadline = deadline;
      attr.sched_period = period;
      if (bchrt_set_attr (pid, &attr) == 0)
        return EXECUTION_SUCCESS;
      if (errno != ENOSYS || base == SCHED_DEADLINE)
        {
          fprintf (stderr, "chrt: failed to set pid %ld's policy: %s\n",
                   (long) pid, strerror (errno));
          return EXECUTION_FAILURE;
        }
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

  if (pid == 0 && set)
    {
      fprintf (stderr, "chrt: cannot obtain the list of tasks: %s\n", strerror (ENOENT));
      return EXECUTION_FAILURE;
    }
  snprintf (path, sizeof path, "/proc/%ld/task", (long) pid);
  dir = opendir (path);
  if (!dir)
    {
      /* A process that is gone has no tasks to show. */
      if (!set)
        return EXECUTION_SUCCESS;
      fprintf (stderr, "chrt: cannot obtain the list of tasks: %s\n", strerror (errno));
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
bchrt_run_command (int policy, int reset_on_fork, int prio,
                   uint64_t runtime, uint64_t deadline, uint64_t period,
                   char **argv)
{
  bos_child_wait child_wait;
  if (bos_child_wait_begin (&child_wait) < 0) {
      builtin_error ("SIGCHLD setup: %s", strerror (errno));
      return EXECUTION_FAILURE;
  }

  maybe_make_export_env ();
  fflush (stdout);
  fflush (stderr);
  pid_t pid = fork ();
  if (pid < 0)
    {
      int e = errno;
      bos_child_wait_end (&child_wait);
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
      fprintf (stderr, "chrt: failed to execute %s: %s\n", argv[0], strerror (err));
      _exit (err == ENOENT ? 127 : 126);
    }

  int status = 0;
  pid_t w;
  while ((w = bos_wait_program (pid, &status)) < 0 && errno == EINTR) ;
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

typedef struct {
  pid_t pid;
  int all_tasks, policy, reset_on_fork, prio;
  uint64_t runtime, deadline, period;
  char **words;
} bchrt_change;

static int
bchrt_change_work (void *arg)
{
  const bchrt_change *w = arg;
  return w->all_tasks
         ? bchrt_all_tasks (w->pid, 1, w->policy, w->reset_on_fork, w->prio, w->runtime, w->deadline, w->period)
         : bchrt_set_pid (w->pid, w->policy, w->reset_on_fork, w->prio, w->runtime, w->deadline, w->period);
}

/* Process 0 is chrt itself. As in util-linux it changes its own policy, and
   the rest of the line is then a command, "0" and what follows. */
static int
bchrt_own_work (void *arg)
{
  const bchrt_change *w = arg;
  int rc = bchrt_change_work (arg);
  if (rc != EXECUTION_SUCCESS)
    return rc;
  fflush (stdout);
  execvp (w->words[0], w->words);
  int err = errno;
  fprintf (stderr, "chrt: failed to execute %s: %s\n", w->words[0], strerror (err));
  return err == ENOENT ? 127 : 126;
}

/* An option's count of nanoseconds. */
static int
bchrt_time_arg (const char *arg, const char *what, uint64_t *out)
{
  if (bchrt_parse_u64 (arg, out) == 0)
    return 0;
  fprintf (stderr, "chrt: invalid %s argument: '%s'%s%s\n", what, arg, errno == ERANGE ? ": " : "",
           errno == ERANGE ? strerror (ERANGE) : "");
  return -1;
}

int
chrt_builtin (WORD_LIST *list)
{
  static const struct bos_longopt longopts[] = {
    { "all-tasks", BOS_NO_ARG, 'a' }, { "batch", BOS_NO_ARG, 'b' },
    { "deadline", BOS_NO_ARG, 'd' }, { "fifo", BOS_NO_ARG, 'f' },
    { "idle", BOS_NO_ARG, 'i' }, { "pid", BOS_NO_ARG, 'p' },
    { "help", BOS_NO_ARG, 'h' }, { "max", BOS_NO_ARG, 'm' },
    { "other", BOS_NO_ARG, 'o' }, { "rr", BOS_NO_ARG, 'r' },
    { "sched-runtime", BOS_REQ_ARG, 'T' }, { "sched-period", BOS_REQ_ARG, 'P' },
    { "sched-deadline", BOS_REQ_ARG, 'D' }, { "reset-on-fork", BOS_NO_ARG, 'R' },
    { "verbose", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
  };
  bos_getopt g;
  int c, rc = EXECUTION_FAILURE;
  int policy = SCHED_RR, pid_mode = 0, reset_on_fork = 0, all_tasks = 0;
  uint64_t runtime = 0, deadline = 0, period = 0;
  pid_t pid = 0;
  long prio;

  bchrt_verbose = 0;
  bos_getopt_init (&g, "chrt", "abdfioprRmT:P:D:vhV", longopts, list);
  g.posix = 1;                  /* the command's own options are not ours */
  while ((c = bos_getopt_next (&g)) != -1)
    switch (c)
      {
      case 'a': all_tasks = 1; break;
      case 'b': policy = SCHED_BATCH; break;
      case 'd': policy = SCHED_DEADLINE; break;
      case 'f': policy = SCHED_FIFO; break;
      case 'i': policy = SCHED_IDLE; break;
      case 'o': policy = SCHED_OTHER; break;
      case 'r': policy = SCHED_RR; break;
      case 'R': reset_on_fork = 1; break;
      case 'v': bchrt_verbose = 1; break;
      case 'T': if (bchrt_time_arg (g.optarg, "runtime", &runtime) < 0) goto done; break;
      case 'P': if (bchrt_time_arg (g.optarg, "period", &period) < 0) goto done; break;
      case 'D': if (bchrt_time_arg (g.optarg, "deadline", &deadline) < 0) goto done; break;
      case 'p':
        {
          /* The PID is the last word, whatever else follows. */
          WORD_LIST *last = list;
          while (last->next) last = last->next;
          if (bchrt_parse_pid (last->word->word, &pid) < 0)
            {
              fprintf (stderr, "chrt: invalid PID argument: '%s'\n", last->word->word);
              goto done;
            }
          pid_mode = 1;
          break;
        }
      case 'm': rc = bchrt_print_max (); goto done;
      case 'h': bchrt_help (); rc = EXECUTION_SUCCESS; goto done;
      case 'V': puts ("chrt from util-linux 2.41.5"); rc = EXECUTION_SUCCESS; goto done;
      default: goto done;
      }

  if (g.noperands < (pid_mode ? 1 : 2))
    {
      bchrt_bad_usage ();
      goto done;
    }
  if (pid_mode && g.noperands == 1)
    {
      rc = all_tasks ? bchrt_all_tasks (pid, 0, policy, reset_on_fork, 0, runtime, deadline, period)
                     : bchrt_print_pid (pid);
      goto done;
    }
  if (bchrt_parse_long (g.operands[0], INT_MIN, INT_MAX, &prio) < 0)
    {
      fprintf (stderr, "chrt: invalid priority argument: '%s'\n", g.operands[0]);
      goto done;
    }
  if ((deadline || period) && policy != SCHED_DEADLINE)
    {
      fprintf (stderr, "chrt: --sched-{deadline,period} options are supported for SCHED_DEADLINE only\n");
      goto done;
    }
  if (runtime && policy != SCHED_DEADLINE && policy != SCHED_OTHER && policy != SCHED_BATCH)
    {
      fprintf (stderr, "chrt: --sched-runtime option is supported for SCHED_OTHER, SCHED_BATCH and SCHED_DEADLINE\n");
      goto done;
    }
  if (prio < sched_get_priority_min (policy) || prio > sched_get_priority_max (policy))
    {
      fprintf (stderr, "chrt: unsupported priority value for the policy: %ld: see --max for valid range\n", prio);
      goto done;
    }
  if (pid_mode)
    {
      bchrt_change change = { pid, all_tasks, policy, reset_on_fork, (int) prio, runtime, deadline, period, g.operands + 1 };
      rc = pid ? bchrt_change_work (&change) : bos_own_life ("chrt", bchrt_own_work, &change);
    }
  else
    {
      char **command = g.operands + 1;
      if (!strcmp (command[0], "--") && command[1]) command++;
      rc = bchrt_run_command (policy, reset_on_fork, (int) prio, runtime, deadline, period, command);
    }
done:
  bos_getopt_free (&g);
  return rc;
}

char *chrt_doc[] = {
  "Show or change process scheduling policy and priority.",
  "",
  "    chrt -m",
  "    chrt -p PID",
  "    chrt [policy] PRIO COMMAND [ARG...]",
  "    chrt [policy] --pid PRIO PID",
  "",
  "PID 0 is chrt itself, which ends at once: the shell keeps its policy.",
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
