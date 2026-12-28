/* SPDX-License-Identifier: MIT */
/* Account selection, alias handling and record layout adapted from the
   MIT rash-os id applet (Rash/id.c). The loadable uses libc account and
   membership queries and handles separate real and effective credentials.

   MIT License

   Copyright (c) 2026 itsmygithubacct

   Permission is hereby granted, free of charge, to any person obtaining a copy
   of this software and associated documentation files (the "Software"), to deal
   in the Software without restriction, including without limitation the rights
   to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
   copies of the Software, and to permit persons to whom the Software is
   furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be included in all
   copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
   OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
   SOFTWARE. */
#ifndef _GNU_SOURCE
# define _GNU_SOURCE 1
#endif
#include <config.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "loadables.h"
#include "closed-stdout.h"
#include "gnu-longopt.h"
#include "utility-signal.h"

#define ID_SYNOPSIS "id [-aGgnruz] [USER ...]"

char *id_doc[] = {
  "Display user and group IDs.",
  "",
  "With no USER, report the calling process's credentials. Otherwise",
  "look up each account by name or numeric UID. A leading + forces a",
  "decimal UID lookup. After a failed lookup, continue with the next USER.",
  "",
  "Choose one field or omit the selector for a full report.",
  "  -u, --user       User ID",
  "  -g, --group      Primary group ID",
  "  -G, --groups     Primary and supplementary group IDs",
  "  -Z, --context    Current SELinux context, when available",
  "",
  "  -n, --name       Resolve selected IDs to names.",
  "  -r, --real       Use the real ID for -u or -g.",
  "  -z, --zero       Terminate fields with NUL. For multiple users,",
  "                   end each -G list with an additional NUL.",
  "  -a               Accepted for compatibility and ignored.",
  "      --help       Show this description.",
  "      --version    Identify this implementation.",
  "",
  "Return 1 on invalid arguments, missing users or requested names,",
  "or a failure to retrieve groups or write output.",
  (char *) NULL
};

enum id_selection {
  ID_FULL = 0, ID_USER = 1, ID_GROUP = 2, ID_GROUPS = 4, ID_CONTEXT = 8
};

struct id_options {
  unsigned int selection;
  int names, real, zero;
};

struct id_credentials {
  uid_t ruid, euid;
  gid_t rgid, egid;
};

/* Reserve the all-ones UID. Reject signs other than one optional + and
   require the entire operand to be consumed, even on 32-bit targets. */
static struct passwd *
id_account (const char *word)
{
  if (!*word)
    {
      errno = ENOENT;
      return NULL;
    }
  if (*word != '+')
    {
      struct passwd *pw = getpwnam (word);
      if (pw)
        return pw;
    }

  errno = 0;
  while (isspace ((unsigned char) *word))
    ++word;
  if (*word == '+')
    ++word;
  if (*word < '0' || *word > '9')
    return NULL;
  char *end;
  errno = 0;
  uintmax_t number = strtoumax (word, &end, 10);
  if (errno || *end || number >= (uintmax_t) ((uid_t) -1))
    return NULL;
  return getpwuid ((uid_t) number);
}

/* Compact in encounter order. A slot stores one plus an index into the
   compacted prefix, so every gid_t value is usable, including zero. */
static int
id_unique_groups (gid_t *ids, int count)
{
  size_t size = 2 * (size_t) count + 1;
  int *seen = calloc (size, sizeof *seen);
  if (!seen)
    return -1;
  int used = 0;
  for (int i = 0; i < count; ++i)
    {
      if (bos_stopped ())
        {
          free (seen);
          errno = EINTR;
          return -1;
        }
      gid_t gid = ids[i];
      size_t slot = (size_t) gid % size;
      while (seen[slot] && ids[seen[slot] - 1] != gid)
        slot = (slot + 1) % size;
      if (!seen[slot])
        {
          ids[used++] = gid;
          seen[slot] = used;
        }
    }
  free (seen);
  return used;
}

/* Use kernel memberships only for the current process. For an operand,
   getgrouplist uses the account database without changing shell groups.
   Keep two slots free at the front for the primary credentials. */
static int
id_memberships (gid_t **result, const char *login, gid_t primary)
{
  enum { ID_GROUP_LIMIT = 65536 };
  int capacity = 16;
  for (;;)
    {
      if (bos_stopped ())
        {
          errno = EINTR;
          return -1;
        }
      gid_t *v = realloc (*result, ((size_t) capacity + 2) * sizeof *v);
      if (!v)
        return -1;
      *result = v;

      int needed = capacity;
      if (login)
        {
          errno = 0;
          int n = getgrouplist (login, primary, v + 2, &needed);
          if (n >= 0 && n <= capacity)
            return n;
          if (needed <= capacity)
            {
              if (!errno)
                errno = EIO;
              return -1;
            }
        }
      else
        {
          int n = getgroups (capacity, v + 2);
          if (n >= 0)
            return n;
          if (errno != EINVAL)
            return -1;
          needed = getgroups (0, NULL);
          if (needed < 0)
            return -1;
        }
      /* Grow geometrically even if memberships change between calls. */
      if (needed > ID_GROUP_LIMIT || capacity == ID_GROUP_LIMIT)
        {
          errno = EOVERFLOW;
          return -1;
        }
      capacity *= 2;
      if (capacity < needed)
        capacity = needed;
      if (capacity > ID_GROUP_LIMIT)
        capacity = ID_GROUP_LIMIT;
    }
}

static int
id_groups (gid_t **result, const struct id_credentials *creds,
           int named, int list_only)
{
  gid_t primary = creds->egid;
  int count;
  if (named)
    {
      /* The account selected by name can be an alias. Resolve memberships
         under the canonical UID entry, retaining the operand's own GID. */
      struct passwd *pw = getpwuid (creds->ruid);
      if (!pw || !pw->pw_name || !*pw->pw_name)
        {
          errno = ENOENT;
          return -1;
        }
      if (strnlen (pw->pw_name, 4096) == 4096)
        {
          errno = EOVERFLOW;
          return -1;
        }
      primary = pw->pw_gid;
      /* A subsequent libc lookup may reuse the passwd storage. */
      char *login = strdup (pw->pw_name);
      if (!login)
        return -1;
      count = id_memberships (result, login, primary);
      int error = errno;
      free (login);
      errno = error;
    }
  else
    count = id_memberships (result, NULL, primary);
  if (count < 0)
    return -1;
  gid_t *ids = *result;
  ids[0] = list_only ? creds->rgid : primary;
  ids[1] = primary;
  return id_unique_groups (ids, count + 2);
}

/* A missing name in a full report merely omits the parenthesis. In name
   mode the number still occupies its field, but the command must fail. */
static int
id_field (const struct id_options *opt, int group, uintmax_t number)
{
  const char *name = NULL;
  int status = EXECUTION_SUCCESS;
  if (opt->selection == ID_FULL || opt->names)
    {
      if (group)
        {
          struct group *gr = getgrgid ((gid_t) number);
          if (gr)
            name = gr->gr_name;
        }
      else
        {
          struct passwd *pw = getpwuid ((uid_t) number);
          if (pw)
            name = pw->pw_name;
        }
    }
  if (opt->names)
    {
      if (name && *name)
        {
          fputs (name, stdout);
          return status;
        }
      fflush (stdout);
      fprintf (stderr, "id: cannot find name for %s ID %ju\n",
               group ? "group" : "user", number);
      status = EXECUTION_FAILURE;
    }
  printf ("%ju", number);
  if (name && *name)
    printf ("(%s)", name);
  return status;
}

static void
id_header (const struct id_options *opt, const struct id_credentials *creds)
{
  fputs ("uid=", stdout);
  id_field (opt, 0, creds->ruid);
  fputs (" gid=", stdout);
  id_field (opt, 1, creds->rgid);
  if (creds->euid != creds->ruid)
    {
      fputs (" euid=", stdout);
      id_field (opt, 0, creds->euid);
    }
  if (creds->egid != creds->rgid)
    {
      fputs (" egid=", stdout);
      id_field (opt, 1, creds->egid);
    }
}

/* A different Linux security module can also populate attr/current. Only
   use that interface when the SELinux control file is present. */
static int
id_has_selinux (void)
{
  return access ("/sys/fs/selinux/enforce", F_OK) == 0;
}

static int
id_print_context (int standalone)
{
  char label[4097];
  int fd = open ("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  ssize_t n;
  do
    n = bos_read (fd, label, sizeof label);
  while (n < 0 && errno == EINTR && !bos_stopped ());
  int error = errno;
  close (fd);
  if (n < 0 || n == (ssize_t) sizeof label)
    {
      errno = n < 0 ? error : EOVERFLOW;
      return -1;
    }
  while (n > 0 && (label[n - 1] == '\0' || label[n - 1] == '\n'))
    --n;
  if (!n || memchr (label, '\0', (size_t) n))
    {
      errno = EIO;
      return -1;
    }
  if (!standalone)
    fputs (" context=", stdout);
  fwrite (label, 1, (size_t) n, stdout);
  return 0;
}

static int
id_report (const struct id_options *opt, const char *operand,
           int multiple, int posix)
{
  struct id_credentials creds;
  if (operand)
    {
      struct passwd *pw = id_account (operand);
      if (!pw)
        {
          int error = errno;
          fflush (stdout);
          fprintf (stderr, "id: %s: no such user%s%s\n", bos_q (operand),
                   error ? ": " : "", error ? strerror (error) : "");
          return EXECUTION_FAILURE;
        }
      creds.ruid = creds.euid = pw->pw_uid;
      creds.rgid = creds.egid = pw->pw_gid;
    }
  else
    {
      creds.ruid = getuid ();
      creds.euid = geteuid ();
      creds.rgid = getgid ();
      creds.egid = getegid ();
    }

  int status = EXECUTION_SUCCESS;
  if (opt->selection == ID_USER)
    status = id_field (opt, 0, opt->real ? creds.ruid : creds.euid);
  else if (opt->selection == ID_GROUP)
    status = id_field (opt, 1, opt->real ? creds.rgid : creds.egid);
  else
    {
      int full = opt->selection == ID_FULL;
      gid_t *ids = NULL;
      int count = id_groups (&ids, &creds, operand != NULL, !full);
      if (count < 0)
        {
          int error = errno;
          free (ids);
          if (!bos_stopped ())
            {
              fflush (stdout);
              fprintf (stderr, "id: cannot get groups%s%s: %s\n",
                       operand ? " for user " : "", operand ? bos_q (operand) : "",
                       strerror (error));
            }
          return EXECUTION_FAILURE;
        }
      if (full)
        {
          id_header (opt, &creds);
          fputs (" groups=", stdout);
        }
      int separator = full ? ',' : opt->zero ? '\0' : ' ';
      for (int i = 0; i < count && !ferror (stdout) && !bos_stopped (); ++i)
        {
          if (i)
            putchar (separator);
          if (id_field (opt, 1, ids[i]) != EXECUTION_SUCCESS)
            status = EXECUTION_FAILURE;
        }
      free (ids);
      if (ferror (stdout) || bos_stopped ())
        return EXECUTION_FAILURE;
      if (full && !operand && !posix && id_has_selinux ())
        id_print_context (0);
      /* Count operands, including failed lookups, when deciding whether
         a group list needs its own record delimiter. */
      if (opt->zero && multiple)
        putchar ('\0');
    }
  putchar (opt->zero ? '\0' : '\n');
  return status;
}

static int
id_run (bos_getopt *args)
{
  struct id_options opt = { 0 };
  int c;
  while ((c = bos_getopt_next (args)) != -1)
    switch (c)
      {
      case 'a': break;
      case 'g': opt.selection |= ID_GROUP; break;
      case 'G': opt.selection |= ID_GROUPS; break;
      case 'u': opt.selection |= ID_USER; break;
      case 'n': opt.names = 1; break;
      case 'r': opt.real = 1; break;
      case 'z': opt.zero = 1; break;
      case 'Z':
        if (!id_has_selinux ())
          {
            fputs ("id: --context (-Z) works only on an SELinux-enabled kernel\n",
                   stderr);
            return EXECUTION_FAILURE;
          }
        opt.selection |= ID_CONTEXT;
        break;
      case BOS_OPT_HELP:
        puts ("Usage: " ID_SYNOPSIS);
        for (int i = 0; id_doc[i] && !ferror (stdout) && !bos_stopped (); ++i)
          puts (id_doc[i]);
        return EXECUTION_SUCCESS;
      case BOS_OPT_VERSION:
        puts ("id (bash-os) 1.0");
        return EXECUTION_SUCCESS;
      default:
        return EXECUTION_FAILURE;
      }

  if (opt.selection & (opt.selection - 1))
    {
      fputs ("id: cannot print \"only\" of more than one choice\n", stderr);
      return EXECUTION_FAILURE;
    }
  if (opt.selection == ID_FULL && (opt.names || opt.real))
    {
      fputs ("id: printing only names or real IDs requires -u, -g, or -G\n", stderr);
      return EXECUTION_FAILURE;
    }
  if (opt.selection == ID_FULL && opt.zero)
    {
      fputs ("id: option --zero not permitted in default format\n", stderr);
      return EXECUTION_FAILURE;
    }
  if (opt.selection == ID_CONTEXT)
    {
      if (args->noperands)
        {
          fputs ("id: cannot print security context when user specified\n", stderr);
          return EXECUTION_FAILURE;
        }
      if (id_print_context (1) < 0)
        {
          fprintf (stderr, "id: cannot get security context: %s\n", strerror (errno));
          return EXECUTION_FAILURE;
        }
      putchar (opt.zero ? '\0' : '\n');
      return EXECUTION_SUCCESS;
    }

  if (!args->noperands)
    return id_report (&opt, NULL, 0, args->posix);
  int status = EXECUTION_SUCCESS;
  for (int i = 0; i < args->noperands; ++i)
    {
      if (bos_stopped () || ferror (stdout))
        return EXECUTION_FAILURE;
      if (id_report (&opt, args->operands[i], args->noperands > 1, args->posix)
          != EXECUTION_SUCCESS)
        status = EXECUTION_FAILURE;
    }
  return status;
}

int
id_builtin (WORD_LIST *list)
{
  static const struct bos_longopt options[] = {
    { "context", BOS_NO_ARG, 'Z' },
    { "group", BOS_NO_ARG, 'g' },
    { "groups", BOS_NO_ARG, 'G' },
    { "name", BOS_NO_ARG, 'n' },
    { "real", BOS_NO_ARG, 'r' },
    { "user", BOS_NO_ARG, 'u' },
    { "zero", BOS_NO_ARG, 'z' },
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
  };
  bos_getopt args;
  int held = bos_hold_stdout ();
  bos_getopt_init (&args, "id", "aGgnruzZ", options, list);
  int status = id_run (&args);
  bos_getopt_free (&args);
  if (fflush (stdout) == EOF || ferror (stdout))
    status = EXECUTION_FAILURE;
  status = sh_chkwrite (status);
  bos_release_stdout (held);
  return status;
}

struct builtin id_struct = {
  "id", id_builtin, BUILTIN_ENABLED, id_doc, ID_SYNOPSIS, 0
};
