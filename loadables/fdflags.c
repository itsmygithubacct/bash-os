/* SPDX-License-Identifier: MIT */
/* Inspect the shell's open files and change flags on selected descriptors. */
#include <config.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "loadables.h"
#include "write-all.h"

/* The descriptor and the open file description have separate flag words.
   In particular, a duplicate shares append mode but has its own cloexec. */
enum fdflags_word { FDFLAGS_FILE, FDFLAGS_DESCRIPTOR };

static const struct fdflags_entry {
  const char *name;
  enum fdflags_word word;
  int bit;
} fdflags_names[] = {
  { "append",   FDFLAGS_FILE, O_APPEND },
#ifdef O_ASYNC
  { "async",    FDFLAGS_FILE, O_ASYNC },
#endif
#ifdef O_SYNC
  { "sync",     FDFLAGS_FILE, O_SYNC },
#endif
  { "nonblock", FDFLAGS_FILE, O_NONBLOCK },
#ifdef O_FSYNC
  { "fsync",    FDFLAGS_FILE, O_FSYNC },
#endif
#ifdef O_DSYNC
  { "dsync",    FDFLAGS_FILE, O_DSYNC },
#endif
#ifdef O_RSYNC
  { "rsync",    FDFLAGS_FILE, O_RSYNC },
#endif
#ifdef O_DIRECT
  { "direct",   FDFLAGS_FILE, O_DIRECT },
#endif
#ifdef O_NOATIME
  { "noatime",  FDFLAGS_FILE, O_NOATIME },
#endif
  { "cloexec",  FDFLAGS_DESCRIPTOR, FD_CLOEXEC },
  { NULL,       FDFLAGS_FILE, 0 }
};

struct fdflags_change {
  int mask;
  int value;
};

/* Unrecognized changes produce a diagnostic. Valid changes in the same
   list still apply, in order, to every selected descriptor. */
static void
fdflags_parse (const char *arg, struct fdflags_change changes[2])
{
  while (*arg)
    {
      size_t len = strcspn (arg, ",");
      const struct fdflags_entry *entry = fdflags_names;
      while (entry->name && (strlen (entry->name) + 1 != len
                             || memcmp (arg + 1, entry->name, len - 1) != 0))
        entry++;
      if ((*arg != '+' && *arg != '-') || !entry->name)
        builtin_error ("unknown file descriptor flag: %.*s",
                       (int) (len > 128 ? 128 : len), arg);
      else
        {
          struct fdflags_change *change = &changes[entry->word];
          change->mask |= entry->bit;
          if (*arg == '+')
            change->value |= entry->bit;
          else
            change->value &= ~entry->bit;
        }
      arg += len;
      if (*arg)
        arg++;
    }
}

static int
fdflags_number (const char *s)
{
  int fd = 0;
  if (*s == '+')
    s++;
  if (!*s)
    return -1;
  for (; *s; s++)
    {
      int digit = *s - '0';
      if (digit < 0 || digit > 9 || fd > (INT_MAX - digit) / 10)
        return -1;
      fd = fd * 10 + digit;
    }
  return fd;
}

static int
fdflags_control (int fd, int op, int arg)
{
  int rc;
  do
    rc = fcntl (fd, op, arg);
  while (rc < 0 && errno == EINTR && !bos_stopped ());
  return rc;
}

/* A failed lookup during an explicit query is diagnostic only. During
   enumeration an unused slot is normal, including in the fallback scan. */
static int
fdflags_get (int fd, int flags[2], int scanning)
{
  flags[FDFLAGS_DESCRIPTOR] = fdflags_control (fd, F_GETFD, 0);
  if (flags[FDFLAGS_DESCRIPTOR] >= 0)
    {
      flags[FDFLAGS_FILE] = fdflags_control (fd, F_GETFL, 0);
      if (flags[FDFLAGS_FILE] >= 0)
        return 0;
    }
  if (!scanning || errno != EBADF)
    builtin_error ("%d: %s", fd, strerror (errno));
  return -1;
}

static int
fdflags_set (int fd, const struct fdflags_change changes[2])
{
  int flags[2];
  if (fdflags_get (fd, flags, 0) < 0)
    return 0;  /* Like a query, a closed descriptor is diagnostic only. */

  int file = (flags[FDFLAGS_FILE] & ~changes[FDFLAGS_FILE].mask)
             | changes[FDFLAGS_FILE].value;
  int desc = (flags[FDFLAGS_DESCRIPTOR] & ~changes[FDFLAGS_DESCRIPTOR].mask)
             | changes[FDFLAGS_DESCRIPTOR].value;
  if (file != flags[FDFLAGS_FILE] && fdflags_control (fd, F_SETFL, file) < 0)
    {
      builtin_error ("%d: F_SETFL: %s", fd, strerror (errno));
      return -1;
    }
  if (desc != flags[FDFLAGS_DESCRIPTOR] && fdflags_control (fd, F_SETFD, desc) < 0)
    {
      int error = errno;
      if (file != flags[FDFLAGS_FILE]
          && fdflags_control (fd, F_SETFL, flags[FDFLAGS_FILE]) < 0)
        builtin_error ("%d: cannot restore file status flags: %s", fd, strerror (errno));
      builtin_error ("%d: F_SETFD: %s", fd, strerror (error));
      return -1;
    }
  return 0;
}

/* Assemble the whole record before writing it. A failure must not leave
   buffered data or a sticky error in the shell's stdout stream. */
static int
fdflags_show (int fd, int verbose, int scanning)
{
  int flags[2];
  if (fdflags_get (fd, flags, scanning) < 0)
    return 0;

  char line[128];
  int n = snprintf (line, sizeof line, "%d:", fd);
  if (n < 0 || (size_t) n >= sizeof line)
    goto overflow;
  size_t used = (size_t) n;
  int comma = 0;
  for (const struct fdflags_entry *e = fdflags_names; e->name; e++)
    {
      int on = flags[e->word] & e->bit;
      if (!on && !verbose)
        continue;
      size_t length = strlen (e->name);
      if (sizeof line - used < length + 3)
        goto overflow;
      if (comma)
        line[used++] = ',';
      if (verbose)
        line[used++] = on ? '+' : '-';
      memcpy (line + used, e->name, length);
      used += length;
      comma = 1;
    }
  line[used++] = '\n';
  return bos_write_all (STDOUT_FILENO, line, used);

overflow:
  errno = EOVERFLOW;
  return -1;
}

static int
fdflags_write_error (int error)
{
  if (!bos_program_is_dead ())
    builtin_error ("write error: %s", strerror (error));
  return EXECUTION_FAILURE;
}

static int
fdflags_list (int verbose)
{
  /* The proc directory also finds descriptors above a lowered soft limit.
     Its own descriptor must never appear in the report. */
  DIR *dir = opendir ("/proc/self/fd");
  if (dir)
    {
      int own = dirfd (dir);
      int read_error = 0, write_error = 0;
      while (!bos_stopped ())
        {
          errno = 0;
          struct dirent *ent = readdir (dir);
          if (!ent)
            {
              read_error = errno;
              break;
            }
          int fd = fdflags_number (ent->d_name);
          if (fd >= 0 && fd != own && fdflags_show (fd, verbose, 1) < 0)
            {
              write_error = errno;
              break;
            }
        }
      if (closedir (dir) < 0 && !read_error)
        read_error = errno;
      if (write_error)
        return fdflags_write_error (write_error);
      if (read_error)
        {
          builtin_error ("cannot list open descriptors: %s", strerror (read_error));
          return EXECUTION_FAILURE;
        }
    }
  else
    {
      /* Also works with no free descriptor for opendir. */
      long limit = sysconf (_SC_OPEN_MAX);
      if (limit <= 0)
        {
          builtin_error ("cannot determine the file descriptor limit");
          return EXECUTION_FAILURE;
        }
#if LONG_MAX > INT_MAX
      if (limit > INT_MAX)
        limit = INT_MAX;
#endif
      for (int fd = 0; fd < limit && !bos_stopped (); fd++)
        if (fdflags_show (fd, verbose, 1) < 0)
          return fdflags_write_error (errno);
    }
  return bos_stopped () ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

int
fdflags_builtin (WORD_LIST *list)
{
  struct fdflags_change changes[2] = { { 0, 0 }, { 0, 0 } };
  int verbose = 0, setting = 0;
  while (list)
    {
      const char *option = list->word->word;
      if (option[0] != '-' || !option[1] || (option[1] >= '0' && option[1] <= '9'))
        break;
      list = list->next;
      if (!strcmp (option, "--"))
        break;
      if (!strcmp (option, "--help"))
        {
          builtin_help ();
          return sh_chkwrite (EXECUTION_SUCCESS);
        }
      for (const char *p = option + 1; *p; p++)
        {
          if (*p == 'v')
            verbose = 1;
          else if (*p == 's')
            {
              const char *arg = p + 1;
              if (!*arg)
                {
                  if (!list)
                    {
                      builtin_error ("-s requires a flag list");
                      return EX_USAGE;
                    }
                  arg = list->word->word;
                  list = list->next;
                }
              fdflags_parse (arg, changes);
              setting = 1;
              break;
            }
          else
            {
              builtin_error ("invalid option: -%c", *p);
              return EX_USAGE;
            }
        }
    }

  /* With no descriptors a change has no targets. */
  if (setting && !list)
    return EXECUTION_SUCCESS;
  if (!setting && fflush (stdout) == EOF)
    {
      int error = errno;
      clearerr (stdout);
      return fdflags_write_error (error);
    }
  if (!list)
    return fdflags_list (verbose);

  int status = EXECUTION_SUCCESS;
  for (; list; list = list->next)
    {
      if (bos_stopped ())
        return EXECUTION_FAILURE;
      const char *arg = list->word->word;
      int fd = fdflags_number (arg);
      if (fd < 0)
        {
          builtin_error ("%s: invalid file descriptor", arg);
          status = EXECUTION_FAILURE;
        }
      else if (setting)
        {
          if (fdflags_set (fd, changes) < 0)
            status = EXECUTION_FAILURE;
        }
      else if (fdflags_show (fd, verbose, 0) < 0)
        return fdflags_write_error (errno);
    }
  return status;
}

char *fdflags_doc[] = {
  "Display and modify file descriptor flags.",
  "",
  "fdflags [-v] [fd ...]",
  "fdflags -s changes fd [fd ...]",
  "",
  "With no descriptors, list all open files in this shell. Each line",
  "starts with the descriptor number and a colon. Normally only enabled",
  "flags appear. With -v, each flag has a + or - showing its state.",
  "",
  "Use -s with comma-separated changes such as +append,-nonblock.",
  "A plus enables a flag and a minus clears it. File status flags affect",
  "duplicates of the same open file. The cloexec flag affects only the",
  "selected descriptor and closes it when a new program is executed.",
  "Unknown flags are diagnosed and skipped. Other changes still apply.",
  (char *) NULL
};

struct builtin fdflags_struct = {
  "fdflags", fdflags_builtin, BUILTIN_ENABLED, fdflags_doc, "fdflags", 0
};
