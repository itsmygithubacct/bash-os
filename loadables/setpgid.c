/* SPDX-License-Identifier: MIT */
/* Change a process group in the caller, or start a program in its own. */
#include <config.h>

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "loadables.h"
#include "command-run.h"

/* pid_t is signed on the target systems. Check each decimal digit against
   its positive limit before doing any arithmetic or narrowing conversion. */
static int
setpgid_id (const char *arg, const char *kind, pid_t *id)
{
  const uintmax_t limit = (UINTMAX_C (1) << (sizeof (pid_t) * CHAR_BIT - 1)) - 1;
  uintmax_t n = 0;
  const char *p = arg;
  if (*p == '+')
    p++;
  if (!*p)
    {
      builtin_error ("expected a decimal %s", kind);
      return -1;
    }
  for (; *p; p++)
    {
      if (*p < '0' || *p > '9')
        {
          builtin_error ("%s: invalid %s", arg, kind);
          return -1;
        }
      unsigned int digit = (unsigned int) (*p - '0');
      if (n > (limit - digit) / 10)
        {
          builtin_error ("%s: %s out of range", arg, kind);
          return -1;
        }
      n = n * 10 + digit;
    }
  *id = (pid_t) n;
  return 0;
}

static int
setpgid_numeric (WORD_LIST *list)
{
  if (!list || !list->next || list->next->next)
    {
      builtin_usage ();
      return EX_USAGE;
    }
  pid_t pid, group;
  if (setpgid_id (list->word->word, "pid", &pid) < 0
      || setpgid_id (list->next->word->word, "pgrpid", &group) < 0)
    return EXECUTION_FAILURE;

  /* Leave both zero defaults and all session and child checks to the kernel. */
  if (setpgid (pid, group) < 0)
    {
      int error = errno;
      builtin_error ("%s %s: %s", list->word->word, list->next->word->word,
                     strerror (error));
      return EXECUTION_FAILURE;
    }
  return EXECUTION_SUCCESS;
}

static int
setpgid_program (WORD_LIST *list)
{
  if (!list)
    {
      builtin_error ("missing program");
      return EXECUTION_FAILURE;
    }

  size_t count = 0;
  for (WORD_LIST *w = list; w; w = w->next)
    {
      if (count >= SIZE_MAX / sizeof (char *) - 1)
        {
          builtin_error ("too many program arguments");
          return EXECUTION_FAILURE;
        }
      count++;
    }
  char **argv = malloc ((count + 1) * sizeof *argv);
  if (!argv)
    {
      builtin_error ("cannot allocate program arguments: %s", strerror (errno));
      return EXECUTION_FAILURE;
    }
  size_t i = 0;
  for (WORD_LIST *w = list; w; w = w->next)
    argv[i++] = w->word->word;
  argv[i] = NULL;

  /* Always use a child here. Even a caller with the shim variable set may
     be a shell that will go on to execute more commands in its old group. */
  bos_child_wait guard;
  pid_t pid = bos_program_start (&guard, 0);
  if (pid == 0)
    {
      if (setpgid (0, 0) < 0)
        {
          int error = errno;
          fprintf (stderr, "setpgid: cannot create process group: %s\n",
                   strerror (error));
          fflush (stderr);
          _exit (EXECUTION_FAILURE);
        }
      /* An actual exec observes close-on-exec and the shell's current
         exports. Preserve every program argument, including empty words. */
      bos_exec_program (argv[0], argv, export_env, 0);
      int error = errno;
      int status = error == ENOENT || error == ENOTDIR ? 127 : 126;
      fprintf (stderr, "setpgid: %s: %s\n", argv[0], strerror (error));
      fflush (stderr);
      _exit (status);
    }
  free (argv);
  if (pid < 0)
    return EXECUTION_FAILURE;
  return bos_program_end (&guard, pid, EXECUTION_FAILURE);
}

/* A malformed ID must not turn a numeric request into a fork. A path or
   an explicit -- selects a program unambiguously. For a bare name followed
   by just a group number, check whether the name denotes a program. */
static int
setpgid_numeric_form (WORD_LIST *list)
{
  const char *first = list->word->word;
  if (strchr (first, '/'))
    return 0;
  if (!*first || strchr ("+-0123456789 \t\n\r\v\f", *first))
    return 1;
  if (list->next && !list->next->next)
    {
      const char *second = list->next->word->word;
      if (*second == '+' || *second == '-')
        second++;
      if (!*second || (*second >= '0' && *second <= '9'))
        {
          char *path = find_user_command (first);
          if (!path)
            return 1;
          free (path);
        }
    }
  return 0;
}

int
setpgid_builtin (WORD_LIST *list)
{
  const char *marker = get_string_value ("BASHOS_SHIM_COMMAND");
  int shim = marker && !strcmp (marker, "setpgid=setpgid");
  if (!list)
    return shim ? setpgid_program (NULL) : setpgid_numeric (NULL);

  const char *first = list->word->word;
  if (!strcmp (first, "--"))
    return setpgid_program (list->next);
  if (shim)
    {
      if (!strcmp (first, "-h") || !strcmp (first, "--help"))
        {
          printf ("Usage: setpgid [--] program [argument ...]\n"
                  "Run program as the leader of a new process group.\n");
          return sh_chkwrite (EXECUTION_SUCCESS);
        }
      if (!strcmp (first, "-V") || !strcmp (first, "--version"))
        {
          printf ("setpgid (bash-os)\n");
          return sh_chkwrite (EXECUTION_SUCCESS);
        }
      if (*first == '-' && first[1])
        {
          builtin_error ("invalid option: %s", first);
          return EXECUTION_FAILURE;
        }
      return setpgid_program (list);
    }
  if (setpgid_numeric_form (list))
    return setpgid_numeric (list);
  return setpgid_program (list);
}

char *setpgid_doc[] = {
  "Set the process group ID of a process.",
  "",
  "Supply exactly two IDs to change group membership in the current shell.",
  "  pid       numeric process identifier, >= 0",
  "  pgrpid    numeric process group identifier, >=0",
  "IDs must fit pid_t. Zero pid selects the calling process.",
  "For zero pgrpid, the new process group ID is the target process ID.",
  "The target must be in the caller's session and cannot be a session leader.",
  "It must be the caller or a child that has yet to execute a new program.",
  "",
  "Use setpgid [--] program [argument ...] to start a child in its own",
  "process group and wait for its exit status. Use -- to force program mode.",
  (char *) NULL
};

struct builtin setpgid_struct = {
  "setpgid", setpgid_builtin, BUILTIN_ENABLED, setpgid_doc,
  "setpgid pid pgrpid", 0
};
