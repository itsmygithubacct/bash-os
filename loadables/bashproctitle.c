/* SPDX-License-Identifier: MIT */
/* bashproctitle.c — set the command line other programs see for this shell.
 *
 *   bashproctitle [--] NAME [ARG]...
 *
 * ps -o args, pgrep -f, pkill -f, top -c and /proc/PID/cmdline all read
 * the argument area the kernel built at exec, [arg_start, arg_end) in
 * /proc/self/stat. A script started through a "#!" line shows its
 * interpreter there ("/bin/bash /bin/sleep 9.43" for the bashy-box /bin
 * shim). This builtin writes "NAME ARG..." over that area in place, with
 * plain stores into this process's own memory, and changes nothing else:
 * not $0, not the positional parameters, not comm, not the environment.
 *
 * Two layouts are used, both read back as "NAME ARG..." by procps and by
 * this tree's ps, pgrep, pkill, pidof, top and w:
 *
 *   - single string: "NAME ARG...\0", zero padding, and a non-zero last
 *     byte. A non-zero last byte tells the kernel the area holds one
 *     setproctitle(3)-style string, so /proc/PID/cmdline returns exactly
 *     "NAME ARG...\0" with no padding. Used when the line, with its NUL,
 *     fits in one page (the most the kernel reads in that mode) and either
 *     there are no ARGs or the base of NAME fits in comm's 15 bytes.
 *   - separate strings: "NAME\0ARG\0...\0" and zero padding. The kernel
 *     returns the whole area, so readers see trailing NULs, which procps
 *     and these loadables drop. Used for longer lines, for a NAME
 *     longer than comm with ARGs, and for the ARGV0 of `exec -a' below
 *     when it is not the script's name: pidof can match those only as
 *     argv[0], since comm does not name them.
 *
 * libc's program name (program_invocation_name and
 * program_invocation_short_name; musl's __progname_full and __progname)
 * and bash's shell_name point into the area at startup, so err(3),
 * warn(3), error(3) or bash's own messages would print a fragment of the
 * new line afterwards. Before the first byte is written, the libc names
 * are pointed at a private copy of NAME (the short name at its base) and
 * a shell_name inside the area at a private copy of itself. The copies
 * are never freed: other code may have kept the pointers.
 *
 * The shell itself calls bashos_proctitle_command in the child it forks
 * to run a utility builtin in the background ("sleep 5 &" in a script)
 * or as a pipeline element ("sleep 5 | tail -n1"),
 * whose argument area holds the script shell's line ("bash -s"), often
 * shorter than the command. There the line may continue into the
 * environment area that directly follows the arguments, as setproctitle(3)
 * does: the environment strings it covers are first moved to private
 * copies (environ and the shell's startup array point at them), so only
 * that child's /proc/PID/environ shows the change. The builtin does this
 * only for the ARGV0 of `exec -a' below.
 *
 * The shell now calls bashos_proctitle_exec there, which also shows the
 * environment an exec would have passed (prefix assignments, later
 * exports, _) in /proc/PID/environ, for ps e and other readers. Where the
 * kernel allows PR_SET_MM_MAP (CONFIG_CHECKPOINT_RESTORE; no privilege
 * needed) the line and the environment go in a new block laid out as exec
 * lays them out. Elsewhere the line is set as above and the environment
 * strings are written over the environment area, which keeps its size:
 * new and changed strings first, then the rest, while they fit.
 *
 * A script started by another bash-os shell's `exec -a ARGV0 FILE' (FILE
 * a "#!" bash script, such as the image's /bin shim) learns ARGV0 from that
 * shell; the kernel drops it. When NAME is FILE's base name, as the shim
 * passes it, the line starts with ARGV0 instead, as an exec'd program's
 * would ("exec -a worker sleep 9" shows "worker 9"). The handoff string,
 * BASHOS_EXEC_ARGV0, leaves /proc/PID/environ then: with PR_SET_MM_MAP the
 * line and environment go in a new block as below; otherwise the string is
 * cut out of the environment area and the line, if ARGV0 makes it longer
 * than the area, may continue into that area as for a forked child.
 *
 * The builtin prints nothing on failure. It returns 1 and changes nothing
 * when /proc/self/stat or /proc/self/maps cannot be read, the bounds are
 * not in one writable mapping or overlap the environment, or "NAME\0ARG\0
 * ...\0" does not fit in the area.
 *
 * Copyright (c) 2026 bash_linux contributors
 * MIT License — full text in the repository's LICENSE file.
 */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include "loadables.h"

extern char *program_invocation_name;
extern char **environ;
extern char *program_invocation_short_name;
/* shell.c (patches/exec-argv0-title.patch): the NAME of the `exec -a NAME
   FILE' that started this script, and FILE's base name; absent or 0
   otherwise. */
extern char *bashos_exec_argv0 __attribute__ ((weak));
extern char *bashos_exec_argv0_base __attribute__ ((weak));

#define BPT_COMM_MAX 15

static int bpt_exec_argv0 (WORD_LIST *, WORD_LIST *);

/* Read a small /proc file whole. Returns the length or -1. */
static ssize_t
bpt_read (const char *path, char *buf, size_t cap)
{
  int fd = open (path, O_RDONLY | O_CLOEXEC);
  size_t n = 0;

  if (fd < 0)
    return -1;
  while (n < cap - 1)
    {
      ssize_t got = read (fd, buf + n, cap - 1 - n);
      if (got < 0 && errno == EINTR)
        continue;
      if (got <= 0)
        break;
      n += (size_t) got;
    }
  close (fd);
  buf[n] = '\0';
  return n ? (ssize_t) n : -1;
}

/* Fields 26-28 (start_code, end_code, start_stack) and 45-51
   (start_data, end_data, start_brk, arg_start, arg_end, env_start,
   env_end) of /proc/self/stat, in that order, into V. They are counted
   from the ")" that ends comm, which may itself hold spaces and
   parentheses. */
#define BPT_NSTAT 10
static int
bpt_stat (unsigned long long *v)
{
  char buf[4096], *p, *end;
  int field, k = 0;

  if (bpt_read ("/proc/self/stat", buf, sizeof buf) < 0)
    return -1;
  p = strrchr (buf, ')');
  if (p == 0)
    return -1;
  /* Step over the fields not wanted, some of which may be negative, and
     read the wanted ones as unsigned numbers. */
  p++;
  for (field = 3; field <= 51; field++)
    {
      while (*p == ' ')
        p++;
      if (*p == '\0' || *p == '\n')
        return -1;
      if (!((field >= 26 && field <= 28) || field >= 45))
        {
          p += strcspn (p, " \n");
          continue;
        }
      if (*p < '0' || *p > '9')
        return -1;
      errno = 0;
      v[k++] = strtoull (p, &end, 10);
      if (errno || (*end != ' ' && *end != '\n' && *end != '\0'))
        return -1;
      p = end;
    }
  return 0;
}

/* The argument and environment bounds out of bpt_stat's fields. */
static int
bpt_bounds_of (const unsigned long long *f, uintptr_t *as, uintptr_t *ae,
               uintptr_t *es, uintptr_t *ee)
{
  const unsigned long long *v = f + 6;

  if (v[0] == 0 || v[1] <= v[0] || v[0] > UINTPTR_MAX || v[1] > UINTPTR_MAX
      || v[2] > UINTPTR_MAX || v[3] > UINTPTR_MAX)
    return -1;
  *as = (uintptr_t) v[0];
  *ae = (uintptr_t) v[1];
  *es = (uintptr_t) v[2];
  *ee = (uintptr_t) v[3];
  return 0;
}

static int
bpt_bounds (uintptr_t *as, uintptr_t *ae, uintptr_t *es, uintptr_t *ee)
{
  unsigned long long v[BPT_NSTAT];

  if (bpt_stat (v) < 0)
    return -1;
  return bpt_bounds_of (v, as, ae, es, ee);
}

/* Whether [lo, hi) lies inside one readable and writable private mapping. */
static int
bpt_writable (uintptr_t lo, uintptr_t hi)
{
  FILE *fp = fopen ("/proc/self/maps", "re");
  char *line = 0;
  size_t cap = 0;
  int ok = 0;

  if (fp == 0)
    return 0;
  while (getline (&line, &cap, fp) > 0)
    {
      unsigned long long a, b;
      char perm[5];
      if (sscanf (line, "%llx-%llx %4s", &a, &b, perm) != 3)
        continue;
      if (a <= lo && hi <= b)
        {
          ok = perm[0] == 'r' && perm[1] == 'w' && perm[3] == 'p';
          break;
        }
    }
  free (line);
  fclose (fp);
  return ok;
}

static const char *
bpt_base (const char *s)
{
  const char *slash = strrchr (s, '/');
  return slash && slash[1] ? slash + 1 : s;
}

/* Point every environment string that lies in [lo, hi) at a private copy,
   in environ and in the array bash was started with, so that libc and the
   shell read the same values after the area is reused. Nothing changes
   unless every copy can be made. */
static int
bpt_move_env (uintptr_t lo, uintptr_t hi)
{
  char **lists[2], **copies, **e;
  size_t count = 0, i, k;
  int l;

  lists[0] = environ;
  lists[1] = shell_environment != environ ? shell_environment : 0;
  for (l = 0; l < 2; l++)
    for (e = lists[l]; e && *e; e++)
      if ((uintptr_t) *e >= lo && (uintptr_t) *e < hi)
        count++;
  if (count == 0)
    return 0;
  copies = calloc (count, sizeof (char *));
  if (copies == 0)
    return -1;
  k = 0;
  for (l = 0; l < 2; l++)
    for (e = lists[l]; e && *e; e++)
      if ((uintptr_t) *e >= lo && (uintptr_t) *e < hi)
        {
          size_t len = strnlen (*e, hi - (uintptr_t) *e);
          char *c = malloc (len + 1);
          if (c == 0)
            {
              for (i = 0; i < k; i++)
                free (copies[i]);
              free (copies);
              return -1;
            }
          memcpy (c, *e, len);
          c[len] = '\0';
          copies[k++] = c;
        }
  k = 0;
  for (l = 0; l < 2; l++)
    for (e = lists[l]; e && *e; e++)
      if ((uintptr_t) *e >= lo && (uintptr_t) *e < hi)
        *e = copies[k++];
  /* The copies stay for good: other code may have kept the pointers. */
  free (copies);
  return 0;
}

/* The shell's areas, read once by bashos_proctitle_prepare in the shell
   before it forks a background command, so each such child need not read
   /proc again: a fork keeps the same addresses and mappings. 0 = not read,
   1 = read, -1 = unusable. */
static int bpt_cache;
static uintptr_t bpt_c_as, bpt_c_ae, bpt_c_es, bpt_c_ee;
static int bpt_c_args_rw, bpt_c_all_rw;
static unsigned long long bpt_c_stat[BPT_NSTAT];
/* Where a line bpt_set continued into the environment area ends (just past
   its NUL), or 0. */
static uintptr_t bpt_line_end;

/* Store "NAME ARG..." as this process's command line. With MAY_USE_ENV, a
   line longer than the argument area may continue into the environment
   area that directly follows it (the kernel reads such a line as one
   string, as setproctitle(3) writes it), after the environment strings
   there are moved to private copies. The environment area then holds the
   end of the line and NULs up to the next intact string. With SEPARATE,
   only the "NAME\0ARG\0...\0" layout is used, within the argument area. */
static int
bpt_set (WORD_LIST *list, int may_use_env, int separate)
{
  WORD_LIST *w;
  uintptr_t as, ae, es, ee;
  size_t size, joined = 0, page, n, room, clear = 0;
  long ps;
  int nargs = 0, single, spill = 0;
  char *area, *buf, *name, *copy;

  /* "NAME\0ARG\0...\0" needs one byte per character plus one per word;
     the single string needs the same with spaces for all but the last. */
  for (w = list; w; w = w->next)
    {
      n = strlen (w->word->word) + 1;
      if (joined > SIZE_MAX - n)
        return EXECUTION_FAILURE;
      joined += n;
      if (w != list)
        nargs++;
    }

  if (may_use_env && bpt_cache)
    {
      if (bpt_cache < 0)
        return EXECUTION_FAILURE;
      as = bpt_c_as; ae = bpt_c_ae; es = bpt_c_es; ee = bpt_c_ee;
    }
  else if (bpt_bounds (&as, &ae, &es, &ee) < 0)
    return EXECUTION_FAILURE;
  size = ae - as;
  /* Never touch the environment, wherever the kernel put it, unless the
     caller allows a long line to continue into it. */
  if (es < ee && es < ae && as < ee)
    return EXECUTION_FAILURE;

  ps = sysconf (_SC_PAGESIZE);
  page = ps > 0 ? (size_t) ps : 4096;
  name = list->word->word;

  if (joined > size && separate)
    return EXECUTION_FAILURE;
  if (joined > size)
    {
      /* One string only (the kernel follows it past arg_end when the
         byte before arg_end is not a NUL, which a line this long ensures),
         at most a page, in one writable mapping with the environment. */
      if (!may_use_env || es != ae || ee <= es || joined > ee - as
          || joined > page
          /* An explicit exec -a name must remain visible even if it
             exceeds the short command name limit. */
          || (nargs && strlen (bpt_base (name)) > BPT_COMM_MAX
              && !(&bashos_exec_argv0 && name == bashos_exec_argv0))
          || !(bpt_cache > 0 ? bpt_c_all_rw : bpt_writable (as, ee)))
        return EXECUTION_FAILURE;
      /* Clear the rest of the last environment string the line reaches. */
      area = (char *) as;
      for (clear = joined; clear < ee - as && area[clear - 1] != '\0'; clear++)
        ;
      if (bpt_move_env (es, as + clear) < 0)
        return EXECUTION_FAILURE;
      spill = 1;
    }
  else if (!(may_use_env && bpt_cache > 0 ? bpt_c_args_rw : bpt_writable (as, ae)))
    return EXECUTION_FAILURE;

  /* joined counts the line's NUL; one more byte must stay for the
     non-zero end marker. */
  single = spill || (!separate && joined < size && joined <= page
           && (nargs == 0 || strlen (bpt_base (name)) <= BPT_COMM_MAX));
  room = spill ? clear : size;

  buf = malloc (room);
  copy = strdup (name);
  if (buf == 0 || copy == 0)
    {
      free (buf);
      free (copy);
      return EXECUTION_FAILURE;
    }
  memset (buf, 0, room);
  n = 0;
  for (w = list; w; w = w->next)
    {
      size_t len = strlen (w->word->word);
      memcpy (buf + n, w->word->word, len);
      n += len;
      buf[n++] = (single && w->next) ? ' ' : '\0';
    }
  if (single && !spill)
    buf[size - 1] = ' ';

  area = (char *) as;
  /* Repoint everything that names this program before the area changes. */
  if (shell_name && (uintptr_t) shell_name >= as && (uintptr_t) shell_name < ae)
    {
      char *sn = strdup (shell_name);
      if (sn == 0)
        {
          free (buf);
          free (copy);
          return EXECUTION_FAILURE;
        }
      shell_name = sn;
    }
  program_invocation_name = copy;
  program_invocation_short_name = (char *) bpt_base (copy);

  memcpy (area, buf, room);
  free (buf);
  bpt_line_end = spill ? as + joined : 0;
  return EXECUTION_SUCCESS;
}

int
bashproctitle_builtin (WORD_LIST *list)
{
  reset_internal_getopt ();
  switch (internal_getopt (list, ""))
    {
    case -1:
      break;
    case GETOPT_HELP:
      builtin_help ();
      return sh_chkwrite (EX_USAGE);
    default:
      builtin_usage ();
      return EX_USAGE;
    }
  list = loptend;
  if (list == 0 || list->word->word[0] == '\0')
    {
      builtin_usage ();
      return EX_USAGE;
    }
  /* A script started by `exec -a ARGV0 FILE' that names itself by FILE's
     base name (the /bin shim) shows ARGV0, as the program would. */
  if (&bashos_exec_argv0 && &bashos_exec_argv0_base && bashos_exec_argv0
      && bashos_exec_argv0[0] && bashos_exec_argv0_base
      && strcmp (list->word->word, bashos_exec_argv0_base) == 0)
    {
      WORD_DESC wd;
      WORD_LIST first;

      wd.word = bashos_exec_argv0;
      wd.flags = 0;
      first.word = &wd;
      first.next = list->next;
      return bpt_exec_argv0 (&first, list);
    }
  return bpt_set (list, 0, 0);
}

/* For the shell, before it forks a background command or a pipeline
   element: note the areas once, for bashos_proctitle_command in the
   children. */
void
bashos_proctitle_prepare (void)
{
  if (bpt_cache)
    return;
  if (bpt_stat (bpt_c_stat) < 0
      || bpt_bounds_of (bpt_c_stat, &bpt_c_as, &bpt_c_ae, &bpt_c_es, &bpt_c_ee) < 0)
    {
      bpt_cache = -1;
      return;
    }
  bpt_c_args_rw = bpt_writable (bpt_c_as, bpt_c_ae);
  bpt_c_all_rw = bpt_c_es == bpt_c_ae && bpt_c_ee > bpt_c_es
                 && bpt_writable (bpt_c_as, bpt_c_ee);
  bpt_cache = 1;
}

/* For the shell: a forked child that runs a utility builtin by itself
   ("sleep 5 &" or "sleep 5 | tail -n1" in a script) shows that command, LIST, as an exec'd program
   would. The line may continue into the environment area, which only this
   child's /proc/PID/environ shows. Prints nothing; 0 on success. */
int
bashos_proctitle_command (WORD_LIST *list)
{
  if (list == 0 || list->word == 0 || list->word->word[0] == '\0')
    return EXECUTION_FAILURE;
  return bpt_set (list, 1, 0);
}

/* struct prctl_mm_map of <linux/prctl.h>, spelled out: glibc's
   <sys/prctl.h> does not define it and musl's clashes with the kernel's. */
struct bpt_mm_map
{
  uint64_t start_code, end_code, start_data, end_data, start_brk, brk,
           start_stack, arg_start, arg_end, env_start, env_end, auxv;
  uint32_t auxv_size, exe_fd;
};
typedef char bpt_mm_map_size_check[sizeof (struct bpt_mm_map) == 104 ? 1 : -1];
#define BPT_PR_SET_MM 35
#define BPT_PR_SET_MM_MAP 14

/* Lay out "NAME\0ARG\0...\0" and then ENV's strings in a new anonymous
   block, as exec lays out a program's arguments and environment, and point
   the kernel's bounds for /proc/self/cmdline and /proc/self/environ at it.
   PR_SET_MM_MAP needs a kernel with CONFIG_CHECKPOINT_RESTORE; it needs no
   privilege when the executable stays the same. Every other field is
   passed back as it is. The shell's own areas are not touched. */
static int
bpt_map_exec (WORD_LIST *list, char **env)
{
  unsigned long long f[BPT_NSTAT];
  struct bpt_mm_map m;
  WORD_LIST *w;
  char **e, *block;
  size_t size = 0, at = 0, n;
  long brk;

  for (w = list; w; w = w->next)
    {
      n = strlen (w->word->word) + 1;
      if (size > SIZE_MAX / 2 - n)
        return -1;
      size += n;
    }
  for (e = env; e && *e; e++)
    {
      n = strlen (*e) + 1;
      if (size > SIZE_MAX / 2 - n)
        return -1;
      size += n;
    }
  if (bpt_cache > 0)
    memcpy (f, bpt_c_stat, sizeof f);
  else if (bpt_cache < 0 || bpt_stat (f) < 0)
    return -1;

  /* Anonymous memory: the kernel reads these areas only from mappings
     that are not backed by a file. */
  block = mmap (0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                -1, 0);
  if (block == MAP_FAILED)
    return -1;
  for (w = list; w; w = w->next)
    {
      n = strlen (w->word->word) + 1;
      memcpy (block + at, w->word->word, n);
      at += n;
    }
  memset (&m, 0, sizeof m);
  m.arg_start = (uintptr_t) block;
  m.arg_end = m.env_start = (uintptr_t) block + at;
  for (e = env; e && *e; e++)
    {
      n = strlen (*e) + 1;
      memcpy (block + at, *e, n);
      at += n;
    }
  m.env_end = (uintptr_t) block + at;
  m.start_code = f[0];
  m.end_code = f[1];
  m.start_stack = f[2];
  m.start_data = f[3];
  m.end_data = f[4];
  m.start_brk = f[5];
  m.exe_fd = (uint32_t) -1;
  /* The current break, read last: nothing allocates after this. */
  brk = syscall (SYS_brk, 0);
  if (brk <= 0)
    {
      munmap (block, size);
      return -1;
    }
  m.brk = (uint64_t) brk;
  if (prctl (BPT_PR_SET_MM, BPT_PR_SET_MM_MAP, (unsigned long) &m,
             (unsigned long) sizeof m, 0UL) != 0)
    {
      munmap (block, size);
      return -1;
    }
  /* The block stays for good: the kernel reads it from now on. */
  return 0;
}

/* Whether the NUL-separated strings in [AREA, AREA + LEN) include S, whose
   length with its NUL is SLEN. */
static int
bpt_area_has (const char *area, size_t len, const char *s, size_t slen)
{
  const char *p = area, *end = area + len;

  while (p < end)
    {
      size_t n = strnlen (p, (size_t) (end - p));
      if (n + 1 == slen && memcmp (p, s, slen) == 0)
        return 1;
      p += n + 1;
    }
  return 0;
}

/* The order bpt_env_in_place keeps S in when not all of ENV fits: 0 for a
   string the shell was not started with, 1 for one it was, 2 for a new
   value of a variable the shell sets for every command (PWD, OLDPWD,
   SHLVL, _), which yields to the shell's own strings. */
static int
bpt_env_rank (const char *area, size_t len, const char *s, size_t slen)
{
  static const char *const own[] = { "PWD=", "OLDPWD=", "SHLVL=", "_=", 0 };
  int i;

  if (bpt_area_has (area, len, s, slen))
    return 1;
  for (i = 0; own[i]; i++)
    if (strncmp (s, own[i], strlen (own[i])) == 0)
      return 2;
  return 0;
}

/* Without PR_SET_MM_MAP: write ENV's strings over the environment area,
   which keeps the size the kernel gave it at exec. When everything fits it
   holds exactly ENV, in order, and NULs after it. Otherwise the strings the
   shell was not started with (prefix assignments, later exports, a changed
   value) go first, then the unchanged ones, then new values of PWD,
   OLDPWD, SHLVL and _, each while it fits. A line bpt_set continued into
   the area keeps its bytes and the strings follow it. The strings the shell's arrays point at are first moved to private
   copies, as in bpt_set. Returns 0 when all of ENV is there, 1 when some
   strings were left out, -1 when nothing changed. */
static int
bpt_env_in_place (char **env)
{
  uintptr_t as, ae, es, ee, lo;
  size_t room, at = 0, n, total = 0;
  char **e, *buf;
  int pass, last, dropped = 0, rw;

  if (bpt_cache > 0)
    {
      as = bpt_c_as; ae = bpt_c_ae; es = bpt_c_es; ee = bpt_c_ee;
    }
  else if (bpt_cache < 0 || bpt_bounds (&as, &ae, &es, &ee) < 0)
    return -1;
  lo = bpt_line_end > es ? bpt_line_end : es;
  if (ee <= lo || (es < ae && as < ee))
    return -1;
  rw = bpt_cache > 0 && es == ae && bpt_c_all_rw ? 1 : bpt_writable (es, ee);
  if (!rw)
    return -1;
  room = ee - lo;
  buf = calloc (1, room);
  if (buf == 0)
    return -1;
  for (e = env; e && *e; e++)
    total += strlen (*e) + 1;
  last = total <= room ? 3 : 2;
  for (pass = last == 3 ? 3 : 0; pass <= last; pass++)
    for (e = env; e && *e; e++)
      {
        n = strlen (*e) + 1;
        /* When all fit, pass 3 takes every string in order. Otherwise
           pass 0 takes the new strings, pass 1 the unchanged ones and
           pass 2 the new ones the shell sets by itself. */
        if (pass < 3 && bpt_env_rank ((char *) lo, room, *e, n) != pass)
          continue;
        if (n > room - at)
          {
            dropped++;
            continue;
          }
        memcpy (buf + at, *e, n);
        at += n;
      }
  if (bpt_move_env (es, ee) < 0)
    {
      free (buf);
      return -1;
    }
  memcpy ((char *) lo, buf, room);
  free (buf);
  return dropped ? 1 : 0;
}

/* For the shell: the child it forked to run a utility builtin by itself
   ("sleep 5 &", "V=1 sleep 5 | tail -n1") shows that command, LIST, and
   the environment ENV an exec would have passed it (prefix assignments,
   exports since the shell started, _), as the program would to ps,
   pgrep -f, pidof and /proc/PID/environ readers. The child's own
   variables, environ and the parent shell are unchanged. With
   PR_SET_MM_MAP both are exact; without it the command line is set as
   bashos_proctitle_command does and ENV is written over the environment
   area, as much as fits. Prints nothing; 0 when both are exact. */
int
bashos_proctitle_exec (WORD_LIST *list, char **env)
{
  int line, vars;

  if (list == 0 || list->word == 0 || list->word->word[0] == '\0')
    return EXECUTION_FAILURE;
  if (bpt_map_exec (list, env) == 0)
    return EXECUTION_SUCCESS;
  line = bpt_set (list, 1, 0);
  vars = env ? bpt_env_in_place (env) : -1;
  return line == EXECUTION_SUCCESS && vars == 0 ? EXECUTION_SUCCESS
                                                : EXECUTION_FAILURE;
}

#define BPT_ARGV0_VAR "BASHOS_EXEC_ARGV0="

/* Take the string that starts with PREFIX out of the environment area the
   kernel shows in /proc/self/environ: the strings after it move up and NULs
   fill the end. The shell's arrays point at private copies first, as in
   bpt_set. 0 when it is gone or was never there. */
static int
bpt_env_drop (const char *prefix)
{
  uintptr_t as, ae, es, ee;
  size_t plen = strlen (prefix), n, len = 0;
  char *p, *end, *hit = 0;

  if (bpt_bounds (&as, &ae, &es, &ee) < 0 || ee <= es || (es < ae && as < ee))
    return -1;
  end = (char *) ee;
  for (p = (char *) es; p < end; p += n + 1)
    {
      n = strnlen (p, (size_t) (end - p));
      if (n >= plen && memcmp (p, prefix, plen) == 0)
        {
          hit = p;
          len = n + (p + n < end);
          break;
        }
    }
  if (hit == 0)
    return 0;
  if (!bpt_writable (es, ee) || bpt_move_env (es, ee) < 0)
    return -1;
  memmove (hit, hit + len, (size_t) (end - hit) - len);
  memset (end - len, 0, len);
  return 0;
}

/* The builtin in a script started by `exec -a ARGV0 FILE': show FIRST
   (ARGV0 ARG...) as exec lays out a program's line, in a new block with
   the environment the kernel passed minus the handoff string, where
   PR_SET_MM_MAP is allowed. Otherwise drop that string from the area and
   set the line in place: separate strings when ARGV0 is not FILE's name,
   else (or when those do not fit) one string, continuing into the
   environment area if ARGV0 makes it longer than the shell's own line. Failing that, LIST (the
   script's base name and ARGs) as before. */
static int
bpt_exec_argv0 (WORD_LIST *first, WORD_LIST *list)
{
  uintptr_t as, ae, es, ee;
  char **env = 0, *p, *end;
  size_t count = 0, k = 0, n;
  int done = -1;

  if (bpt_bounds (&as, &ae, &es, &ee) == 0 && es < ee && !(es < ae && as < ee))
    {
      end = (char *) ee;
      for (p = (char *) es; p < end; p += n + 1)
        {
          n = strnlen (p, (size_t) (end - p));
          if (n && p + n < end)
            count++;
        }
      env = calloc (count + 1, sizeof (char *));
      if (env)
        {
          for (p = (char *) es; p < end; p += n + 1)
            {
              n = strnlen (p, (size_t) (end - p));
              if (n && p + n < end
                  && strncmp (p, BPT_ARGV0_VAR, sizeof BPT_ARGV0_VAR - 1) != 0)
                env[k++] = p;
            }
          done = bpt_map_exec (first, env);
          free (env);
        }
    }
  if (done == 0)
    return EXECUTION_SUCCESS;
  bpt_env_drop (BPT_ARGV0_VAR);
  /* comm keeps FILE's base name. A single string "ARGV0 ARG..." reads as
     a setproctitle line, which pidof matches by comm (r89-a3-002): pidof
     ARGV0 found nothing and pidof FILE found the process. ARGV0 therefore
     goes in a string of its own, as exec lays it out, when it differs
     from FILE's name and the line fits the argument area. */
  if (strcmp (first->word->word, list->word->word) != 0
      && bpt_set (first, 0, 1) == EXECUTION_SUCCESS)
    return EXECUTION_SUCCESS;
  if (bpt_set (first, 1, 0) == EXECUTION_SUCCESS)
    return EXECUTION_SUCCESS;
  return bpt_set (list, 0, 0);
}

char *bashproctitle_doc[] = {
  "Show this shell to ps and pgrep as NAME with arguments ARG.",
  "",
  "Rewrites this process's command line, the argument area the kernel",
  "filled in when the shell started, so that /proc/PID/cmdline, ps -o args,",
  "pgrep -f and pkill -f read \"NAME ARG...\". $0, the positional parameters,",
  "the environment and the process name in comm stay as they were. Later",
  "libc and shell diagnostics name NAME, never a piece of the old line.",
  "",
  "A short line is stored as one string; a line longer than a page, a",
  "NAME longer than 15 bytes with arguments, or an exec -a ARGV0 other",
  "than the script's name keeps NUL separators.",
  "",
  "In a script started by `exec -a ARGV0 FILE', a NAME equal to FILE's",
  "base name stands for ARGV0, which exec -a asked for.",
  "",
  "Exit status: 0 when the line was replaced; 1, with no output and",
  "nothing changed, when /proc cannot be read or the line does not fit;",
  "2 for a usage error.",
  (char *)NULL
};

struct builtin bashproctitle_struct = {
  "bashproctitle", bashproctitle_builtin, BUILTIN_ENABLED, bashproctitle_doc,
  "bashproctitle [--] NAME [ARG]...", 0
};
