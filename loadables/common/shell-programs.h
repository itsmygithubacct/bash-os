/* SPDX-License-Identifier: MIT */
/* The programs that have the name of a command of the shell: pwd, echo, true,
   false, test, [ and kill. env, find -exec, xargs and the like start these,
   which differ from the shell's own: they have long options, pwd shows the
   physical folder, kill names and lists signals as procps does. Written for
   bash-os from the manual pages and the observed behaviour of coreutils 9.7
   and procps 4.0.4. */

#ifndef BASHOS_SHELL_PROGRAMS_H
#define BASHOS_SHELL_PROGRAMS_H

#include "signal-names.h"

static int
bcu_shell_builtin (const char *name, WORD_LIST *args)
{
  struct builtin *b = builtin_address_internal ((char *) name, 0);
  if (!b)
    {
      bcu_err (name, "not available");
      return EX_NOTFOUND;
    }
  char *was = this_command_name;
  this_command_name = (char *) name;
  int rc = b->function (args);
  this_command_name = was;
  return rc;
}

/* --help or --version, alone on the command line, for a program that takes
   every other word as it is. */
static int
bcu_only_word (const char *name, WORD_LIST *args, const char *usage)
{
  if (!args || args->next)
    return 0;
  if (!strcmp (args->word->word, "--version"))
    printf ("%s (bash-os coreutils)\n", name);
  else if (!strcmp (args->word->word, "--help"))
    fputs (usage, stdout);
  else
    return 0;
  return 1;
}

static int
bcu_pwd_cmd (WORD_LIST *args)
{
  static const struct { const char *name; int letter; } longs[] = {
    { "--logical", 'L' }, { "--physical", 'P' }, { "--help", 'h' }, { "--version", 'v' }
  };
  int logical = getenv ("POSIXLY_CORRECT") != NULL, only = 0, operands = 0;
  for (WORD_LIST *l = args; l; l = l->next)
    {
      const char *w = l->word->word;
      if (only || *w != '-' || !w[1])
        {
          operands = 1;
          only |= getenv ("POSIXLY_CORRECT") != NULL;
          continue;
        }
      if (!strcmp (w, "--"))
        {
          only = 1;
          continue;
        }
      if (w[1] == '-')
        {
          size_t n = strcspn (w, "="), k = 0;
          while (k < 4 && strncmp (w, longs[k].name, n))
            k++;
          if (k == 4 || w[n])
            {
              if (k == 4)
                bcu_err ("pwd", "unrecognized option '%s'", w);
              else
                bcu_err ("pwd", "option '%s' doesn't allow an argument", longs[k].name);
              bcu_try_help ("pwd");
              return EXECUTION_FAILURE;
            }
          switch (longs[k].letter)
            {
            case 'L': logical = 1; break;
            case 'P': logical = 0; break;
            case 'v':
              puts ("pwd (bash-os coreutils)");
              return EXECUTION_SUCCESS;
            default:
              fputs ("Usage: pwd [OPTION]...\n"
                     "Show the folder this runs in.\n\n"
                     "  -L, --logical   as PWD has it, with links, when that is right\n"
                     "  -P, --physical  without links; so it is unless POSIXLY_CORRECT is set\n"
                     "      --help      show this help and exit\n"
                     "      --version   show the version and exit\n", stdout);
              return EXECUTION_SUCCESS;
            }
          continue;
        }
      for (const char *p = w + 1; *p; p++)
        if (*p == 'L' || *p == 'P')
          logical = *p == 'L';
        else
          {
            bcu_err ("pwd", "invalid option -- '%c'", *p);
            bcu_try_help ("pwd");
            return EXECUTION_FAILURE;
          }
    }
  if (operands)
    bcu_err ("pwd", "ignoring non-option arguments");

  const char *set = getenv ("PWD");
  struct stat here, there;
  if (logical && set && *set == '/' && !strstr (set, "/./") && !strstr (set, "/../")
      && stat (set, &there) == 0 && stat (".", &here) == 0
      && there.st_dev == here.st_dev && there.st_ino == here.st_ino)
    {
      size_t n = strlen (set);
      if (!(n > 1 && !strcmp (set + n - 2, "/.")) && !(n > 2 && !strcmp (set + n - 3, "/..")))
        {
          puts (set);
          return EXECUTION_SUCCESS;
        }
    }
  char *path = getcwd (NULL, 0);
  if (!path)
    {
      bcu_err ("pwd", "couldn't find directory entry in '..': %s", strerror (errno));
      return EXECUTION_FAILURE;
    }
  puts (path);
  free (path);
  return EXECUTION_SUCCESS;
}

static int
bcu_kill_usage (int status)
{
  fflush (stdout);
  fputs ("\nUsage:\n kill [options] <pid> [...]\n\nOptions:\n"
         " <pid> [...]            the processes to signal\n"
         " -<signal>, -s, --signal <signal>\n"
         "                        the signal to send, by name or number\n"
         " -q, --queue <value>    a number to send along\n"
         " -l, --list=[<signal>]  list the names of signals, or translate one\n"
         " -L, --table            list signals with their numbers\n\n"
         " -h, --help     show this help and exit\n"
         " -V, --version  show the version and exit\n\n"
         "For more details see kill(1).\n", status ? stderr : stdout);
  return status;
}

static int
bcu_kill_send (const char *name, pid_t pid, int number, const union sigval *value)
{
  if ((value ? sigqueue (pid, number, *value) : kill (pid, number)) == 0)
    return EXECUTION_SUCCESS;
  bcu_err (name, "(%ld): %s", (long) pid, strerror (errno));
  return EXECUTION_FAILURE;
}

static int
bcu_kill_run (WORD_LIST *args, const char **pids)
{
  int number = SIGTERM, rc = EXECUTION_SUCCESS, taken = 0, only = 0;
  union sigval value, *with = NULL;
  size_t n = 0;

  if (!args)
    return bcu_kill_usage (EXECUTION_FAILURE);
  for (WORD_LIST *l = args; l; l = l->next)
    {
      const char *w = l->word->word, *v = NULL;
      if (only || *w != '-' || !w[1])
        {
          pids[n++] = l->word->word;
          continue;
        }
      if (!strcmp (w, "--"))
        {
          only = 1;
          continue;
        }
      if (!taken && sk_signal (w + 1) >= 0)
        {
          number = sk_signal (w + 1);
          taken = 1;
          continue;
        }
      size_t len = strlen (w);
      if (!strcmp (w, "--table") || !strncmp (w, "-L", 2))
        {
          sk_list_signals (1);
          return EXECUTION_SUCCESS;
        }
      if (!strcmp (w, "--help") || !strcmp (w, "-h"))
        return bcu_kill_usage (EXECUTION_SUCCESS);
      if (!strcmp (w, "--version") || !strcmp (w, "-V"))
        {
          puts ("kill (bash-os)");
          return EXECUTION_SUCCESS;
        }
      if (!strncmp (w, "-l", 2) || !strcmp (w, "--list") || !strncmp (w, "--list=", 7))
        {
          v = w[1] == 'l' ? (w[2] ? w + 2 : NULL) : len > 6 ? w + 7 : NULL;
          if (!v && l->next)
            v = l->next->word->word;
          if (!v)
            {
              sk_list_signals (0);
              return EXECUTION_SUCCESS;
            }
          int found = sk_signal (v);
          const char *name = NULL;
          for (int i = 0; i < SK_SIGNALS; i++)
            if (sk_signals[i].number == found)
              name = sk_signals[i].name;
          if (!name)
            bcu_err ("kill", "unknown signal name %s", v);
          else if (isdigit ((unsigned char) *v))
            puts (name);
          else
            printf ("%d\n", found);
          return EXECUTION_SUCCESS;
        }
      int queue = !strncmp (w, "-q", 2) || !strcmp (w, "--queue") || !strncmp (w, "--queue=", 8);
      if (queue || !strncmp (w, "-s", 2) || !strcmp (w, "--signal") || !strncmp (w, "--signal=", 9))
        {
          const char *eq = strchr (w, '=');
          v = w[1] != '-' ? (w[2] ? w + 2 : NULL) : eq ? eq + 1 : NULL;
          if (!v && l->next)
            v = (l = l->next)->word->word;
          if (!v)
            {
              bcu_err ("kill", "invalid argument %c", queue ? 'q' : 's');
              return bcu_kill_usage (EXECUTION_FAILURE);
            }
          if (!queue)
            {
              number = sk_signal (v);
              continue;
            }
          char *end;
          errno = 0;
          long x = strtol (v, &end, 10);
          if (errno || end == v || *end)
            {
              bcu_err ("kill", "must be an integer value to be passed with the signal.: '%s'", v);
              return EXECUTION_FAILURE;
            }
          value.sival_int = (int) x;
          with = &value;
          continue;
        }
      if (isdigit ((unsigned char) w[1]))
        {
          /* No signal: a process group. */
          pids[n++] = l->word->word;
          continue;
        }
      bcu_err ("kill", "invalid argument %c", w[1] == '-' ? w[2] : w[1]);
      return bcu_kill_usage (EXECUTION_FAILURE);
    }
  if (!n)
    return bcu_kill_usage (EXECUTION_FAILURE);
  for (size_t i = 0; i < n; i++)
    {
      const char *w = pids[i];
      char *end;
      errno = 0;
      long pid = strtol (w, &end, 10);
      if (errno || end == w || *end || pid != (pid_t) pid)
        {
          bcu_err ("kill", "failed to parse argument: '%s'", w);
          return EXECUTION_FAILURE;
        }
      if (bcu_kill_send ("kill", (pid_t) pid, number, with) != EXECUTION_SUCCESS)
        rc = EXECUTION_FAILURE;
    }
  return rc;
}

static int
bcu_kill_cmd (WORD_LIST *args)
{
  const char **pids = xmalloc ((list_length ((GENERIC_LIST *) args) + 1) * sizeof *pids);
  int rc = bcu_kill_run (args, pids);
  free (pids);
  return rc;
}

/* The status of the program NAME, or -1 when it is none of these. */
static int
bcu_shell_program (const char *name, WORD_LIST *args)
{
  if (!strcmp (name, "pwd"))
    return bcu_pwd_cmd (args);
  if (!strcmp (name, "kill"))
    return bcu_kill_cmd (args);
  if (!strcmp (name, "test"))
    return bcu_shell_builtin (name, args);
  if (!strcmp (name, "echo"))
    return bcu_only_word (name, args,
                          "Usage: echo [SHORT-OPTION]... [STRING]...\n"
                          "  or:  echo LONG-OPTION\n"
                          "Print the STRINGs with a space between them.\n\n"
                          "  -n         without the newline at the end\n"
                          "  -e         read backslash escapes such as \\n, \\t, \\\\ and \\0NNN\n"
                          "  -E         do not read them; so it is unless -e is given\n"
                          "  --help     show this help and exit\n"
                          "  --version  show the version and exit\n")
           ? EXECUTION_SUCCESS : bcu_shell_builtin (name, args);
  if (!strcmp (name, "[") && !(args && !args->next && args->word->word[0] == '-' && args->word->word[1] == '-'))
    {
      WORD_LIST *last = args;
      while (last && last->next)
        last = last->next;
      if (!last || strcmp (last->word->word, "]"))
        {
          bcu_err ("[", "missing %s", bos_q ("]"));
          return 2;
        }
    }
  if (!strcmp (name, "["))
    return bcu_only_word (name, args,
                          "Usage: test EXPRESSION\n"
                          "  or:  [ EXPRESSION ]\n"
                          "Exit with status 0 when EXPRESSION is true and 1 when it is false.\n"
                          "The expressions are those of the shell: see help test.\n")
           ? EXECUTION_SUCCESS : bcu_shell_builtin (name, args);
  if (!strcmp (name, "true") || !strcmp (name, "false"))
    {
      int no = *name == 'f';
      bcu_only_word (name, args,
                     no ? "Usage: false [ignored command line arguments]\n"
                          "  or:  false OPTION\nDo nothing, and exit with status 1.\n\n"
                          "  --help     show this help and exit\n  --version  show the version and exit\n"
                        : "Usage: true [ignored command line arguments]\n"
                          "  or:  true OPTION\nDo nothing, and exit with status 0.\n\n"
                          "  --help     show this help and exit\n  --version  show the version and exit\n");
      return no ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
    }
  return -1;
}

#endif
