/* SPDX-License-Identifier: MIT */
/* Resolve the effective credential afresh, including after a change of UID. */
#ifndef _GNU_SOURCE
# define _GNU_SOURCE 1
#endif
#include <config.h>

#include <errno.h>
#include <inttypes.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "loadables.h"
#include "closed-stdout.h"
#include "gnu-longopt.h"
#include "utility-signal.h"

char *whoami_doc[] = {
  "Print user name.",
  "",
  "Display name of current user.",
  "Look up the effective user ID in the account database. If it has",
  "no name, report an error and return status 1. No operands are accepted.",
  "",
  "  --help       Show this description.",
  "  --version    Identify this implementation.",
  (char *) NULL
};

#define WHOAMI_SYNOPSIS "whoami [--help] [--version]"

static int
whoami_run (bos_getopt *args)
{
  /* There are no nonterminal options. The scanner collects any operands
     before it returns a banner request, an error, or end of options. */
  switch (bos_getopt_next (args))
    {
    case BOS_OPT_HELP:
      puts ("Usage: " WHOAMI_SYNOPSIS);
      for (int i = 0; whoami_doc[i] && !ferror (stdout) && !bos_stopped (); ++i)
        puts (whoami_doc[i]);
      return EXECUTION_SUCCESS;
    case BOS_OPT_VERSION:
      puts ("whoami (bash-os) 1.0");
      return EXECUTION_SUCCESS;
    case -1:
      break;
    default:
      return EXECUTION_FAILURE;
    }

  if (args->noperands)
    {
      fprintf (stderr, "whoami: extra operand %s\n", bos_q (args->operands[0]));
      bos_try_help ("whoami");
      return EXECUTION_FAILURE;
    }

  uid_t uid = geteuid ();
  errno = 0;
  struct passwd *pw = getpwuid (uid);
  if (bos_stopped ())
    return EXECUTION_FAILURE;
  if (!pw || !pw->pw_name || !*pw->pw_name)
    {
      int error = errno;
      fprintf (stderr, "whoami: cannot find name for user ID %ju%s%s\n",
               (uintmax_t) uid, error ? ": " : "", error ? strerror (error) : "");
      return EXECUTION_FAILURE;
    }
  puts (pw->pw_name);
  return EXECUTION_SUCCESS;
}

int
whoami_builtin (WORD_LIST *list)
{
  static const struct bos_longopt options[] = {
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
  };
  bos_getopt args;
  int held = bos_hold_stdout ();
  bos_getopt_init (&args, "whoami", "", options, list);
  int status = whoami_run (&args);
  bos_getopt_free (&args);
  if (fflush (stdout) == EOF || ferror (stdout))
    status = EXECUTION_FAILURE;
  status = sh_chkwrite (status);
  bos_release_stdout (held);
  return status;
}

struct builtin whoami_struct = {
  "whoami", whoami_builtin, BUILTIN_ENABLED, whoami_doc, WHOAMI_SYNOPSIS, 0
};
