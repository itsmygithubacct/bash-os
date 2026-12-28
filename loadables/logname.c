/* SPDX-License-Identifier: MIT */
/* Report the login session even when the process has changed credentials. */
#ifndef _GNU_SOURCE
# define _GNU_SOURCE 1
#endif
#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pwd.h>
#include <sys/stat.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include "loadables.h"
#include "closed-stdout.h"
#include "login-session.h"
#include "read-all.h"
#include "gnu-longopt.h"
#include "utility-signal.h"

char *logname_doc[] = {
  "Display user login name.",
  "",
  "Use the login recorded for this session. If none can be determined,",
  "write a diagnostic and return status 1.",
  "This command ignores the LOGNAME and USER variables.",
  "It accepts --help and --version and rejects operands.",
  (char *) NULL
};

#define LOGNAME_SYNOPSIS "logname [--help] [--version]"

static int
logname_trusted (int fd, mode_t type)
{
  struct stat st;
  return fstat (fd, &st) == 0 && (st.st_mode & S_IFMT) == type
         && st.st_uid == 0 && !(st.st_mode & (S_IWGRP | S_IWOTH));
}

static const char *
logname_record (char *line, size_t size, pid_t sid)
{
  if (size != strlen (line) || strncmp (line, "uid=", 4)
      || line[4] < '0' || line[4] > '9')
    return NULL;
  char *p;
  errno = 0;
  uintmax_t uid = strtoumax (line + 4, &p, 10);
  if (errno || uid >= (uintmax_t) ((uid_t) -1) || strncmp (p, " start=", 7))
    return NULL;
  p += 7;
  if (*p < '0' || *p > '9')
    return NULL;
  unsigned long long start = strtoull (p, &p, 10);
  if (errno || !start || strcmp (p, "\n") || start != bos_login_start (sid))
    return NULL;
  struct passwd *pw = getpwuid ((uid_t) uid);
  return pw ? pw->pw_name : NULL;
}

static const char *
logname_session (void)
{
  pid_t sid = getsid (0);
  if (sid <= 0)
    return NULL;
  char name[32];
  snprintf (name, sizeof name, "%ld", (long) sid);
  int dir = open (BOS_LOGIN_DIR, O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC);
  if (dir < 0)
    return NULL;
  int fd = -1;
  if (logname_trusted (dir, S_IFDIR))
    fd = openat (dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  close (dir);
  if (fd < 0)
    return NULL;
  size_t size;
  char *line = logname_trusted (fd, S_IFREG) ? bos_read_all (fd, 96, &size) : NULL;
  close (fd);
  if (!line)
    return NULL;
  const char *login = logname_record (line, size, sid);
  free (line);
  return login;
}

/* Read the Linux audit identity directly. In particular, some libc login
   functions simply consult the environment. An unset audit UID is printed
   as the unsigned representation of -1. */
static const char *
logname_audit (void)
{
  char buf[32];
  size_t len = 0;
  int fd = open ("/proc/self/loginuid", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return NULL;

  while (len < sizeof buf)
    {
      ssize_t n = bos_read (fd, buf + len, sizeof buf - len);
      if (n == 0)
        break;
      if (n < 0)
        {
          if (errno == EINTR && !bos_stopped ())
            continue;
          close (fd);
          return NULL;
        }
      len += (size_t) n;
    }
  close (fd);
  if (len == sizeof buf)
    return NULL;
  if (len && buf[len - 1] == '\n')
    --len;
  if (!len)
    return NULL;

  uintmax_t value = 0;
  const uintmax_t limit = (uintmax_t) ((uid_t) -1) - 1;
  for (size_t i = 0; i < len; ++i)
    {
      unsigned int digit = (unsigned char) buf[i] - '0';
      if (digit > 9 || value > (limit - digit) / 10)
        return NULL;
      value = value * 10 + digit;
    }
  struct passwd *pw = getpwuid ((uid_t) value);
  return pw ? pw->pw_name : NULL;
}

static int
logname_run (bos_getopt *args)
{
  switch (bos_getopt_next (args))
    {
    case BOS_OPT_HELP:
      puts ("Usage: " LOGNAME_SYNOPSIS);
      for (int i = 0; logname_doc[i] && !ferror (stdout) && !bos_stopped (); ++i)
        puts (logname_doc[i]);
      return EXECUTION_SUCCESS;
    case BOS_OPT_VERSION:
      puts ("logname (bash-os) 1.0");
      return EXECUTION_SUCCESS;
    case -1:
      break;
    default:
      return EXECUTION_FAILURE;
    }
  if (args->noperands)
    {
      fprintf (stderr, "logname: extra operand %s\n", bos_q (args->operands[0]));
      bos_try_help ("logname");
      return EXECUTION_FAILURE;
    }

  const char *name = logname_session ();
  if (!name && !bos_stopped ())
    name = logname_audit ();
#if defined (__GLIBC__)
  /* glibc can also consult the terminal's login record. Do not call
     getlogin on musl, where LOGNAME can supply the answer. */
  if ((!name || !*name) && !bos_stopped ())
    name = getlogin ();
#endif
  if (bos_stopped ())
    return EXECUTION_FAILURE;
  if (!name || !*name)
    {
      fputs ("logname: no login name\n", stderr);
      return EXECUTION_FAILURE;
    }
  puts (name);
  return EXECUTION_SUCCESS;
}

int
logname_builtin (WORD_LIST *list)
{
  static const struct bos_longopt options[] = {
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
  };
  bos_getopt args;
  int held = bos_hold_stdout ();
  bos_getopt_init (&args, "logname", "", options, list);
  int status = logname_run (&args);
  bos_getopt_free (&args);
  if (fflush (stdout) == EOF || ferror (stdout))
    status = EXECUTION_FAILURE;
  status = sh_chkwrite (status);
  bos_release_stdout (held);
  return status;
}

struct builtin logname_struct = {
  "logname", logname_builtin, BUILTIN_ENABLED, logname_doc, LOGNAME_SYNOPSIS, 0
};
