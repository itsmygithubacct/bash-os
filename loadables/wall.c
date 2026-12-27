/* SPDX-License-Identifier: MIT */
/* wall.c — wall(1) + write(1) bundled (MISSING_LOADABLES T2 / ML-T2-14).
 *
 * Two builtins exported from this single translation unit, using the
 * project's standing "multi-builtin per source" idiom established in
 * MISSING_LOADABLES T2 / ML-T2-11 (column/col/colrm). A
 * companion stub write.c exists at the same directory so
 * patch-bash-loadables.sh's `cp examples/loadables/${name}.c` step has
 * a file at the expected path. All symbols live here.
 *
 * Subcommands / verbs:
 *
 *   wall [options] [FILE | MESSAGE...]
 *       Send the words, a file or standard input to the terminal of every
 *       USER_PROCESS entry in utmp, each terminal once, as util-linux's
 *       wall lays it out: lines of 79 columns between blank ones, after a
 *       line that names the sender. A terminal that takes nothing more is
 *       left to a process of its own, which gives up after --timeout.
 *       -g GROUP restricts delivery to users in GROUP.
 *
 *   write TTY MSG [MSG ...]
 *       Read the message from the joined positional args, or from
 *       stdin if only TTY is given. Write a write(1)-style banner
 *       ("Message from USER@HOST on SRC_TTY at HH:MM ...") + the
 *       message + a trailing "EOF" line to the single TTY path. TTY
 *       is taken verbatim if it begins with `/`; otherwise resolved
 *       under $BASHWALL_DEV_DIR (default /dev). Honors the same
 *       messages-disabled gate as wall unless caller is root.
 *
 * Environment knobs (testing / staging):
 *
 *   BASHWALL_UTMP        Alternate utmp file (default /var/run/utmp).
 *   BASHWALL_DEV_DIR     Base dir prepended to non-absolute ut_line
 *                        / TTY arguments (default /dev). When it is set,
 *                        wall also writes to files that are no terminal.
 *   BASHWALL_NOBANNER    Set to "1" to suppress the leading banner
 *                        (matches `wall --nobanner`).
 *   BASHWALL_HOST        Override hostname in the banner (default
 *                        gethostname(2)).
 *   BASHWALL_USER        Override username in the banner (default
 *                        getlogin / $USER / $LOGNAME / pw_name).
 *   BASHWALL_GROUP_FILE  Alternate group database for -g (default
 *                        /etc/group).
 *   BASHWALL_PASSWD_FILE Alternate passwd database for -g primary-gid
 *                        checks (default /etc/passwd).
 *   BASHWALL_FORCE_MESG  Set to "1" to enforce the messages-disabled
 *                        gate even when the calling euid is 0. Used
 *                        by the test fixture so the gate is
 *                        exercisable without dropping privileges.
 *
 * Written from wall(1), write(1), utmp(5) and observed output.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <pwd.h>
#include <grp.h>
#include <limits.h>
#include <ctype.h>
#include <poll.h>
#include <signal.h>
#include <wchar.h>
#include <wctype.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <utmp.h>
#include "bos-utmp.h"

#include "loadables.h"
#include "bos-gnu-help.h"
#include "child-wait.h"
#include "gnu-longopt.h"
#include "ucs-width.h"
#include "shim-prog-name.h"

#define BW_UTMP_DEFAULT     "/var/run/utmp"
#define BW_DEV_DIR_DEFAULT  "/dev"
#define BW_GROUP_DEFAULT    "/etc/group"
#define BW_PASSWD_DEFAULT   "/etc/passwd"
#define BW_MSG_HARDCAP      (64 * 1024)   /* Match wall(1) practical cap. */

/* ------------------------------------------------------------------- *
 *  Small helpers
 * ------------------------------------------------------------------- */

static const char *
bw_env (const char *name, const char *fallback)
{
  const char *s = getenv (name);
  return (s && *s) ? s : fallback;
}

static int
bw_env_bool (const char *name)
{
  const char *s = getenv (name);
  return (s && s[0] == '1' && s[1] == '\0');
}

/* Return 1 when ttymsg-style writes to PATH are permitted under the
   "messages enabled" gate (group-write OR other-write). Root bypasses
   the gate unless BASHWALL_FORCE_MESG=1. Returns 0 when gated off, -1
   on stat error.  errno is preserved on failure. */
static int
bw_messages_enabled (const char *path)
{
  struct stat st;
  if (stat (path, &st) < 0) return -1;
  if (geteuid () == 0 && !bw_env_bool ("BASHWALL_FORCE_MESG"))
    return 1;
  return (st.st_mode & (S_IWGRP | S_IWOTH)) ? 1 : 0;
}

/* Resolve a bare line name (e.g. "pts/0") to a filesystem path. If RAW
   begins with `/` it is taken verbatim (truncated into OUT if needed).
   Otherwise prepend $BASHWALL_DEV_DIR + '/'. Returns the length of the
   path placed into OUT (excluding NUL). */
static size_t
bw_resolve_tty (const char *raw, char *out, size_t outsz)
{
  if (!raw || !*raw || outsz == 0) { if (outsz) out[0] = '\0'; return 0; }
  int n;
  if (raw[0] == '/')
    n = snprintf (out, outsz, "%s", raw);
  else
    n = snprintf (out, outsz, "%s/%s", bw_env ("BASHWALL_DEV_DIR", BW_DEV_DIR_DEFAULT), raw);
  if (n < 0) { out[0] = '\0'; return 0; }
  return (size_t) ((size_t) n < outsz ? (size_t) n : outsz - 1);
}

/* Resolve the calling username for the banner, preferring (in order)
   $BASHWALL_USER, getlogin(), getpwuid(getuid()), or the literal
   "<someone>". */
static const char *
bw_user_name (void)
{
  const char *u = getenv ("BASHWALL_USER");
  if (u && *u) return u;
  u = getlogin ();
  if (u && *u) return u;
  errno = 0;
  struct passwd *pw = getpwuid (getuid ());
  if (pw && pw->pw_name && *pw->pw_name) return pw->pw_name;
  builtin_error ("cannot get passwd uid: %s", !pw && errno && errno != ENOENT ? strerror (errno) : "Success");
  return "<someone>";
}

static const char *
bw_host_name (char *buf, size_t cap)
{
  const char *h = getenv ("BASHWALL_HOST");
  if (h && *h) return h;
  if (gethostname (buf, cap) == 0) { buf[cap - 1] = '\0'; return buf; }
  return "localhost";
}

static int
bw_parse_long_field (const char *s, long *out)
{
  char *end;
  long v;

  if (!s || !*s)
    return 0;
  errno = 0;
  v = strtol (s, &end, 10);
  if (errno || end == s || *end != '\0')
    return 0;
  *out = v;
  return 1;
}

static int
bw_user_list_contains (const char *list, const char *user)
{
  size_t ulen;

  if (!list || !user || !*user)
    return 0;
  ulen = strlen (user);
  while (*list)
    {
      const char *start;
      size_t len;

      while (*list == ',' || isspace ((unsigned char) *list))
        list++;
      start = list;
      while (*list && *list != ',')
        list++;
      len = (size_t) (list - start);
      while (len > 0 && isspace ((unsigned char) start[len - 1]))
        len--;
      if (len == ulen && strncmp (start, user, ulen) == 0)
        return 1;
    }
  return 0;
}

static int
bw_group_info (const char *group, long *gid, char *members, size_t members_sz)
{
  const char *path = bw_env ("BASHWALL_GROUP_FILE", BW_GROUP_DEFAULT);
  FILE *fp = fopen (path, "r");
  char line[4096];

  if (gid)
    *gid = -1;
  if (members && members_sz)
    members[0] = '\0';
  if (!fp)
    return 0;

  while (fgets (line, sizeof line, fp))
    {
      char *name = line;
      char *passwd = strchr (name, ':');
      char *gid_s;
      char *users;
      char *nl;
      long parsed_gid;

      if (!passwd)
        continue;
      *passwd++ = '\0';
      gid_s = strchr (passwd, ':');
      if (!gid_s)
        continue;
      *gid_s++ = '\0';
      users = strchr (gid_s, ':');
      if (!users)
        continue;
      *users++ = '\0';
      nl = strchr (users, '\n');
      if (nl)
        *nl = '\0';
      if (strcmp (name, group) != 0)
        continue;
      if (!bw_parse_long_field (gid_s, &parsed_gid))
        parsed_gid = -1;
      if (gid)
        *gid = parsed_gid;
      if (members && members_sz)
        {
          snprintf (members, members_sz, "%s", users);
          members[members_sz - 1] = '\0';
        }
      fclose (fp);
      return 1;
    }
  fclose (fp);
  return 0;
}

static int
bw_user_primary_gid_matches (const char *user, long want_gid)
{
  const char *path;
  FILE *fp;
  char line[4096];

  if (!user || !*user || want_gid < 0)
    return 0;
  path = bw_env ("BASHWALL_PASSWD_FILE", BW_PASSWD_DEFAULT);
  fp = fopen (path, "r");
  if (!fp)
    return 0;

  while (fgets (line, sizeof line, fp))
    {
      char *name = line;
      char *passwd = strchr (name, ':');
      char *uid_s;
      char *gid_s;
      char *rest;
      long gid;

      if (!passwd)
        continue;
      *passwd++ = '\0';
      uid_s = strchr (passwd, ':');
      if (!uid_s)
        continue;
      *uid_s++ = '\0';
      gid_s = strchr (uid_s, ':');
      if (!gid_s)
        continue;
      *gid_s++ = '\0';
      rest = strchr (gid_s, ':');
      if (rest)
        *rest = '\0';
      if (strcmp (name, user) != 0)
        continue;
      fclose (fp);
      return bw_parse_long_field (gid_s, &gid) && gid == want_gid;
    }
  fclose (fp);
  return 0;
}

static int
bw_group_matches_user (const char *group, const char *user)
{
  long gid;
  char members[4096];

  if (!group || !*group)
    return 1;
  if (!bw_group_info (group, &gid, members, sizeof members))
    return 0;
  return bw_user_list_contains (members, user)
         || bw_user_primary_gid_matches (user, gid);
}

/* Calling terminal — best-effort, matches util-linux wall's
   ttyname(STDOUT_FILENO) preference; falls back to "<no tty>". */
static const char *
bw_src_tty (char *buf, size_t cap)
{
  const char *t = ttyname (STDOUT_FILENO);
  if (!t) t = ttyname (STDIN_FILENO);
  if (!t) return "<no tty>";
  if (strncmp (t, "/dev/", 5) == 0) t += 5;
  snprintf (buf, cap, "%s", t);
  return buf;
}

/* Join positional args into a heap-allocated single-string message, or
   read stdin if no args. CRLF line endings are normalized: a lone LF
   becomes CRLF on output so terminals don't show stair-step indent.
   Output may contain embedded NUL bytes; *out_len is authoritative. */
static int
bw_compose_message (WORD_LIST *args, char **out, size_t *out_len)
{
  *out = NULL;
  *out_len = 0;
  if (args)
    {
      /* Join with spaces; trailing CRLF.  Compute size first. */
      size_t total = 0;
      WORD_LIST *p;
      for (p = args; p; p = p->next)
        {
          total += strlen (p->word->word);
          if (p->next) total += 1; /* space sep */
        }
      total += 2; /* trailing \r\n */
      if (total > BW_MSG_HARDCAP)
        { builtin_error ("message exceeds hard cap (%d bytes)", BW_MSG_HARDCAP); return -1; }
      char *m = (char *) malloc (total + 1);
      if (!m) { builtin_error ("malloc: %s", strerror (errno)); return -1; }
      size_t off = 0;
      for (p = args; p; p = p->next)
        {
          size_t l = strlen (p->word->word);
          memcpy (m + off, p->word->word, l);
          off += l;
          if (p->next) m[off++] = ' ';
        }
      m[off++] = '\r';
      m[off++] = '\n';
      m[off] = '\0';
      *out = m;
      *out_len = off;
      return 0;
    }
  /* Standard input. Read up to hardcap; reject larger. */
  size_t cap = 4096, len = 0;
  char *m = (char *) malloc (cap);
  if (!m) { builtin_error ("malloc: %s", strerror (errno)); return -1; }
  for (;;)
    {
      if (len + 2 >= cap)
        {
          size_t newcap = cap * 2;
          if (newcap > BW_MSG_HARDCAP + 64) newcap = BW_MSG_HARDCAP + 64;
          if (newcap == cap)
            { free (m); builtin_error ("stdin exceeds hard cap (%d bytes)", BW_MSG_HARDCAP); return -1; }
          char *n = (char *) realloc (m, newcap);
          if (!n) { free (m); builtin_error ("realloc: %s", strerror (errno)); return -1; }
          m = n; cap = newcap;
        }
      ssize_t r = read (STDIN_FILENO, m + len, cap - len - 1);
      if (r < 0) { if (errno == EINTR) continue; free (m); builtin_error ("read: %s", strerror (errno)); return -1; }
      if (r == 0) break;
      len += (size_t) r;
      if (len > BW_MSG_HARDCAP) { free (m); builtin_error ("stdin exceeds hard cap (%d bytes)", BW_MSG_HARDCAP); return -1; }
    }
  /* Append trailing \r\n if not already CRLF-terminated. */
  if (len < 2 || m[len - 2] != '\r' || m[len - 1] != '\n')
    {
      if (len > 0 && m[len - 1] == '\n') len--; /* drop bare LF, replace */
      m[len++] = '\r';
      m[len++] = '\n';
    }
  m[len] = '\0';
  *out = m;
  *out_len = len;
  return 0;
}

/* ------------------------------------------------------------------- *
 *  Banner emit
 * ------------------------------------------------------------------- */

/* Text on its way to terminals. */
struct bw_text { char *s; size_t n, room; int col; };

#define BW_COLUMNS 79

static void
bw_add (struct bw_text *t, const char *s, size_t n)
{
  if (t->n + n > t->room)
    {
      t->room = (t->n + n) * 2 + 256;
      t->s = xrealloc (t->s, t->room);
    }
  memcpy (t->s + t->n, s, n);
  t->n += n;
}

/* End a line, with blanks to column 79 over what the terminal had there. A
   character that went past it leaves as many blanks as it is too far. */
static void
bw_end_line (struct bw_text *t)
{
  char blanks[BW_COLUMNS + 1];
  int n = abs (BW_COLUMNS - t->col);
  n = snprintf (blanks, sizeof blanks, "%*s", n, "");
  bw_add (t, blanks, n < BW_COLUMNS ? (size_t) n : BW_COLUMNS);
  bw_add (t, "\r\n", 2);
  t->col = 0;
}

/* Add S so that it cannot steer a terminal: control characters as ^X, bytes
   that are no character of the locale as \NNN. FOLD: lines of 79 columns,
   filled with blanks; otherwise a newline becomes CR LF. */
static void
bw_add_careful (struct bw_text *t, const char *s, size_t len, int fold)
{
  mbstate_t state;
  memset (&state, 0, sizeof state);
  for (size_t i = 0; i < len;)
    {
      unsigned char c = (unsigned char) s[i];
      char buf[8];
      const char *out = buf;
      size_t used = 1, n = 1;
      int width = 1;

      if (c == '\n')
        {
          if (fold)
            bw_end_line (t);
          else if (t->n && t->s[t->n - 1] == '\r')
            bw_add (t, "\n", 1);
          else
            bw_add (t, "\r\n", 2);
          i++;
          continue;
        }
      if (fold && c == '\t' && t->col > BW_COLUMNS)
        {
          /* as Debian's does it after a character that went past the end */
          t->col = BW_COLUMNS + 7;
          bw_end_line (t);
          bw_add (t, "\t", 1);
          t->col = 1;
          i++;
          continue;
        }
      if (c == '\r' || c == '\a' || c == '\t')
        {
          bw_add (t, s + i++, 1);
          t->col = c == '\r' ? 0 : c == '\t' ? t->col + 7 - t->col % 8 : t->col;
          continue;
        }
      if (c < 0x20 || c == 0x7f)
        {
          buf[0] = '^';
          buf[1] = (char) (c ^ 0x40);
          n = 2;
          width = 2;
        }
      else if (c < 0x80)
        buf[0] = (char) c;
      else
        {
          wchar_t wc;
          used = MB_CUR_MAX > 1 ? mbrtowc (&wc, s + i, len - i, &state) : (size_t) -1;
          if (used != (size_t) -1 && used != (size_t) -2 && used && iswprint (wc))
            {
              out = s + i;
              n = used;
              width = bos_wcwidth (wc);
              if (width < 0)
                width = 0;
            }
          else
            {
              memset (&state, 0, sizeof state);
              used = 1;
              n = (size_t) (width = snprintf (buf, sizeof buf, "\\%03o", c));
            }
        }
      if (fold && t->col >= BW_COLUMNS)
        bw_end_line (t);
      bw_add (t, out, n);
      t->col += width;
      i += used;
    }
}

/* The line that names the sender, between blank ones. */
static void
bw_add_sender (struct bw_text *t)
{
  char hostbuf[256] = {0}, ttybuf[64] = {0}, date[40] = {0}, *line;
  const char *tty = ttyname (STDOUT_FILENO);
  time_t now = time (NULL);
  struct tm tm;

  if (tty)
    {
      snprintf (ttybuf, sizeof ttybuf, "%s", !strncmp (tty, "/dev/", 5) ? tty + 5 : tty);
      tty = ttybuf;
    }
  else
    tty = "somewhere";
  localtime_r (&now, &tm);
  strftime (date, sizeof date, "%a %b %e %H:%M:%S %Y", &tm);
  if (asprintf (&line, "Broadcast message from %s@%s (%s) (%s):", bw_user_name (),
                bw_host_name (hostbuf, sizeof hostbuf), tty, date) < 0)
    return;
  bw_add (t, "\r", 1);
  bw_end_line (t);
  bw_add (t, line, strlen (line));
  for (size_t n = strlen (line); n < BW_COLUMNS; n++)
    bw_add (t, " ", 1);
  bw_add (t, "\a\a\r\n", 4);
  free (line);
}

static size_t
bw_banner_write (char *buf, size_t cap)
{
  if (bw_env_bool ("BASHWALL_NOBANNER")) return 0;
  char hostbuf[256] = {0};
  char ttybuf[64] = {0};
  const char *user = bw_user_name ();
  const char *host = bw_host_name (hostbuf, sizeof hostbuf);
  const char *tty  = bw_src_tty  (ttybuf,  sizeof ttybuf);
  time_t now = time (NULL);
  struct tm tm;
  localtime_r (&now, &tm);
  /* util-linux write.c precedes the banner with three BEL bytes to alert
     the recipient: printf("\r\n\a\a\a"); then the "Message from ..." line. */
  int n = snprintf (buf, cap,
                    "\r\n\a\a\aMessage from %s@%s on %s at %02d:%02d ...\r\n",
                    user, host, tty, tm.tm_hour, tm.tm_min);
  if (n < 0) return 0;
  return (size_t) ((size_t) n < cap ? (size_t) n : cap - 1);
}

static int bw_write_all (int, const char *, size_t);

static int
bw_careful_write (int fd, const char *msg, size_t msg_len)
{
  struct bw_text t = { 0 };
  bw_add_careful (&t, msg, msg_len, 0);
  int rc = t.n ? bw_write_all (fd, t.s, t.n) : 0;
  free (t.s);
  return rc;
}

/* Complete each buffer even when a terminal accepts only a prefix. */
static int
bw_write_all (int fd, const char *buf, size_t len)
{
  while (len)
    {
      ssize_t n = write (fd, buf, len);
      if (n < 0)
        {
          if (errno == EINTR) continue;
          return -1;
        }
      if (n == 0) { errno = EIO; return -1; }
      buf += n;
      len -= (size_t) n;
    }
  return 0;
}

/* Open a utmp tty relative to the configured device directory without
   following symlinks. It does not block, and is a terminal unless ANY. */
static int
bw_open_utmp_tty (const char *line, struct stat *st, int any)
{
  if (!line || !*line || *line == '/') { errno = EINVAL; return -1; }
  char *copy = strdup (line), *save = NULL;
  if (!copy) return -1;
  int dir = open (bw_env ("BASHWALL_DEV_DIR", BW_DEV_DIR_DEFAULT),
                  O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  int fd = -1, saved;
  if (dir < 0) goto out;
  char *part = strtok_r (copy, "/", &save);
  while (part)
    {
      if (!strcmp (part, ".") || !strcmp (part, ".."))
        { errno = EINVAL; goto out; }
      char *next = strtok_r (NULL, "/", &save);
      if (next)
        {
          int child = openat (dir, part, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
          if (child < 0) goto out;
          close (dir); dir = child;
        }
      else
        {
          fd = openat (dir, part, O_WRONLY | O_NOCTTY | O_CLOEXEC | (any ? O_APPEND : 0) | O_NOFOLLOW | O_NONBLOCK);
          if (fd < 0) goto out;
          if (fstat (fd, st) < 0 || (!any && (!S_ISCHR (st->st_mode) || !isatty (fd))))
            { saved = errno ? errno : ENOTTY; close (fd); fd = -1; errno = saved; goto out; }
        }
      part = next;
    }
out:
  saved = errno; if (dir >= 0) close (dir); free (copy); errno = saved; return fd;
}

/* Give FD, which does not block, the LEN bytes at S within SECONDS. */
static int
bw_write_within (int fd, const char *s, size_t len, unsigned seconds)
{
  time_t end = time (NULL) + (time_t) seconds;
  while (len)
    {
      ssize_t n = write (fd, s, len);
      if (n > 0)
        {
          s += n;
          len -= (size_t) n;
        }
      else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
          struct pollfd p = { .fd = fd, .events = POLLOUT };
          time_t now = time (NULL);
          if (now >= end)
            return -1;
          (void) poll (&p, 1, end - now > 60 ? 60000 : (int) (end - now) * 1000);
        }
      else if (n == 0 || errno != EINTR)
        return -1;
    }
  return 0;
}

/* Send T to the terminal at FD. What it does not take at once is left to a
   process that nobody waits for. */
static int
bw_send (int fd, const struct bw_text *t, unsigned seconds)
{
  size_t at = 0;
  bos_child_wait guard;
  while (at < t->n)
    {
      ssize_t n = write (fd, t->s + at, t->n - at);
      if (n > 0)
        at += (size_t) n;
      else if (n == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK))
        return -1;
      else if (errno != EINTR)
        break;
    }
  if (at == t->n)
    return 0;
  if (bos_child_wait_begin (&guard) < 0)
    return -1;
  pid_t pid = fork ();
  if (!pid)
    {
      if (fork () == 0)
        {
          /* no open pipe of the caller may stay open for this long */
          for (int i = 0; i < 3; i++)
            if (i != fd)
              close (i);
          signal (SIGINT, SIG_IGN);
          signal (SIGHUP, SIG_IGN);
          (void) bw_write_within (fd, t->s + at, t->n - at, seconds);
        }
      _exit (0);
    }
  while (pid > 0 && waitpid (pid, NULL, 0) < 0 && errno == EINTR)
    ;
  bos_child_wait_end (&guard);
  return pid < 0 ? -1 : 0;
}

/* ------------------------------------------------------------------- *
 *  wall builtin (broadcast)
 * ------------------------------------------------------------------- */

/* Helper for the de-duplicating utmp walk. Returns 1 if SEEN already
   contains LINE; otherwise appends and returns 0.  *cap doubles on
   growth. */
static int
bw_seen_add (char ***seen, size_t *n, size_t *cap, const char *line)
{
  for (size_t i = 0; i < *n; i++)
    if (strcmp ((*seen)[i], line) == 0) return 1;
  if (*n == *cap)
    {
      size_t nc = (*cap == 0) ? 8 : *cap * 2;
      char **g = (char **) realloc (*seen, nc * sizeof (char *));
      if (!g) return -1;
      *seen = g; *cap = nc;
    }
  (*seen)[(*n)++] = strdup (line);
  return (*seen)[*n - 1] ? 0 : -1;
}

int
wall_builtin (WORD_LIST *list)
{
  struct bw_text text = { 0 };
  unsigned timeout = 300;
  static const struct bos_longopt longopts[] = {
    { "group", BOS_REQ_ARG, 'g' }, { "nobanner", BOS_NO_ARG, 'n' },
    { "timeout", BOS_REQ_ARG, 't' }, { "version", BOS_NO_ARG, 'V' },
    { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
  };
  const char *group = NULL;
  char group_name[256];
  int nobanner = bw_env_bool ("BASHWALL_NOBANNER"), c, n_targets = 0, n_failed = 0;
  FILE *in = NULL;
  bos_getopt g;

  bos_getopt_init (&g, "wall", "g:nt:Vh", longopts, list);
  while ((c = bos_getopt_next (&g)) != -1)
    switch (c)
      {
      case 'h':
        bos_gnu_help ("wall");
        bos_getopt_free (&g);
        return sh_chkwrite (EXECUTION_SUCCESS);
      case 'V':
        puts ("wall from util-linux 2.41.5");
        bos_getopt_free (&g);
        return sh_chkwrite (EXECUTION_SUCCESS);
      case 'g':
        {
          char members[4096], *end;
          long gid = strtol (g.optarg, &end, 10);
          group = g.optarg;
          if (*group && !*end)
            {
              struct group *gr = getgrgid ((gid_t) gid);
              if (!gr)
                { builtin_error ("%s: unknown gid", group); goto refused; }
              snprintf (group_name, sizeof group_name, "%s", gr->gr_name);
              group = group_name;
              break;
            }
          if (!bw_group_info (group, &gid, members, sizeof members))
            { builtin_error ("invalid group argument: '%s'", group); goto refused; }
          break;
        }
      case 'n':
        /* Matches util-linux: --nobanner is honored only for root; for
           anyone else it warns and the banner is still printed. */
        if (geteuid () == 0)
          nobanner = 1;
        else
          builtin_error ("--nobanner is available only for root");
        break;
      case 't':
        {
          char *end;
          errno = 0;
          unsigned long seconds = strtoul (g.optarg, &end, 10);
          int wide = errno == ERANGE || seconds > UINT_MAX || (*g.optarg == '-' && seconds);
          if (!*g.optarg || *end || wide)
            { builtin_error ("invalid timeout argument: '%s'%s", g.optarg,
                             !*end && wide ? ": Numerical result out of range" : ""); goto refused; }
          if (!seconds)
            { builtin_error ("invalid timeout argument: %s", g.optarg); goto refused; }
          timeout = (unsigned) seconds;
          break;
        }
      default:
      refused:
        bos_getopt_free (&g);
        return EXECUTION_FAILURE;
      }

  if (nobanner)
    bw_end_line (&text);
  else
    {
      bw_add_sender (&text);
      bw_end_line (&text);
    }

  /* One operand may name a file with the message. */
  if (g.noperands == 1)
    in = fopen (g.operands[0], "re");
  if (g.noperands && !in)
    {
      for (int i = 0; i < g.noperands; i++)
        {
          if (i)
            bw_add_careful (&text, " ", 1, 1);
          bw_add_careful (&text, g.operands[i], strlen (g.operands[i]), 1);
        }
      bw_add (&text, "\r\n", 2);
    }
  else
    {
      /* a line ends at a NUL in it, as with Debian's */
      char *line = NULL;
      size_t room = 0;
      ssize_t n;
      int fd = in ? -1 : fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
      if (!in && (fd < 0 || !(in = fdopen (fd, "r"))))
        {
          if (fd >= 0) close (fd);
          fd = -1;
        }
      while (in && (n = getline (&line, &room, in)) >= 0 && text.n < BW_MSG_HARDCAP)
        {
          QUIT;
          if (bos_program_is_dead ()) break;
          bw_add_careful (&text, line, strlen (line), 1);
        }
      free (line);
      if (in) fclose (in);
    }
  text.col = 0;
  bw_end_line (&text);
  bos_getopt_free (&g);

  FILE *utmp = fopen (bw_env ("BASHWALL_UTMP", BW_UTMP_DEFAULT), "re");
  char **seen = NULL;
  size_t seen_n = 0, seen_cap = 0;
  struct utmp u;
  while (utmp && fread (&u, sizeof u, 1, utmp) == 1)
    {
      char line[UT_LINESIZE + 1], user[UT_NAMESIZE + 1];
      struct stat st;
      if (u.ut_type != USER_PROCESS || !u.ut_line[0] || u.ut_line[0] == ':' || !u.ut_user[0])
        continue;
      memcpy (line, u.ut_line, UT_LINESIZE);
      line[UT_LINESIZE] = '\0';
      memcpy (user, u.ut_user, UT_NAMESIZE);
      user[UT_NAMESIZE] = '\0';
      if (group && !bw_group_matches_user (group, user))
        continue;
      int dup = bw_seen_add (&seen, &seen_n, &seen_cap, line);
      if (dup)
        {
          if (dup < 0) break;
          continue;
        }
      /* A terminal that is gone, or closed to messages, is no failure. */
      int fd = bw_open_utmp_tty (line, &st, getenv ("BASHWALL_DEV_DIR") != NULL);
      if (fd < 0)
        continue;
      if ((geteuid () || bw_env_bool ("BASHWALL_FORCE_MESG")) && !(st.st_mode & (S_IWGRP | S_IWOTH)))
        {
          close (fd);
          continue;
        }
      if (bw_send (fd, &text, timeout) == 0)
        n_targets++;
      else if (errno != EIO && errno != ENXIO)
        {
          n_failed++;
          builtin_error ("%s: %s", line, strerror (errno));
        }
      close (fd);
    }
  if (utmp) fclose (utmp);
  for (size_t i = 0; i < seen_n; i++) free (seen[i]);
  free (seen);
  free (text.s);
  return n_failed && !n_targets ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

/* ------------------------------------------------------------------- *
 *  write builtin (single-target)
 * ------------------------------------------------------------------- */


/* Match user and optional line in utmp, choosing the least idle enabled tty.
   Keep the checked fd open so the final write cannot follow a changed path. */
static int
bw_find_user_tty (const char *name, const char *requested, char *path, size_t pathsz)
{
  FILE *fp = fopen (bw_env ("BASHWALL_UTMP", BW_UTMP_DEFAULT), "rb");
  if (!fp) return -1;
  if (requested && !strncmp (requested, "/dev/", 5)) requested += 5;
  struct utmp u; int best = -1, found = 0; time_t newest = 0;
  while (fread (&u, sizeof u, 1, fp) == 1)
    {
      char user[UT_NAMESIZE + 1], line[UT_LINESIZE + 1]; struct stat st;
      if (u.ut_type != USER_PROCESS) continue;
      memcpy (user, u.ut_user, UT_NAMESIZE); user[UT_NAMESIZE] = 0;
      memcpy (line, u.ut_line, UT_LINESIZE); line[UT_LINESIZE] = 0;
      if (strcmp (user, name) || !*line || (requested && strcmp (line, requested))) continue;
      found = 1;
      int fd = bw_open_utmp_tty (line, &st, 0);
      if (fd < 0) continue;
      if (!(geteuid () == 0 && !bw_env_bool ("BASHWALL_FORCE_MESG")) &&
          !(st.st_mode & (S_IWGRP | S_IWOTH))) { close (fd); continue; }
      if (best < 0 || st.st_atime > newest)
        {
          if (best >= 0) close (best);
          best = fd; newest = st.st_atime;
          (void) fcntl (fd, F_SETFL, fcntl (fd, F_GETFL) & ~O_NONBLOCK);
          bw_resolve_tty (line, path, pathsz);
        }
      else close (fd);
    }
  int err = ferror (fp) ? (errno ? errno : EIO) : 0;
  fclose (fp);
  if (err) { if (best >= 0) close (best); errno = err; return -1; }
  if (best < 0) errno = found ? EACCES : ENOENT;
  return best;
}

int
write_builtin (WORD_LIST *list)
{
  if (!list) { builtin_error ("usage: write TTY [MSG ...]"); return EX_USAGE; }
  const char *raw = list->word->word;
  WORD_LIST *args = list->next;

  if (!strcmp (raw, "-h") || !strcmp (raw, "--help"))
    {
      bos_gnu_help ("write");
      return sh_chkwrite (EXECUTION_SUCCESS);
    }
  if (!strcmp (raw, "-V") || !strcmp (raw, "--version"))
    {
      puts ("write from util-linux 2.41.5");
      return sh_chkwrite (EXECUTION_SUCCESS);
    }

  char path[PATH_MAX] = {0};
  bw_resolve_tty (raw, path, sizeof path);

  /* Reject empty / unresolved paths and obvious symlink-escape vectors. */
  if (!path[0]) { builtin_error ("empty TTY"); return EX_USAGE; }
  struct stat st;
  int fd = -1;
  if (stat (path, &st) < 0)
    {
      if (errno != ENOENT || strchr (raw, '/'))
        { builtin_error ("%s: %s", path, strerror (errno)); return EXECUTION_FAILURE; }
      if (args && args->next) { builtin_error ("usage: write USER [TTY]"); return EX_USAGE; }
      const char *requested = args ? args->word->word : NULL;
      fd = bw_find_user_tty (raw, requested, path, sizeof path);
      if (fd < 0) { builtin_error ("%s: %s", raw, strerror (errno)); return EXECUTION_FAILURE; }
      args = NULL; /* USER [TTY] reads the message from stdin. */
    }
  else
    {
      int gate = bw_messages_enabled (path);
      if (gate < 0)
        { builtin_error ("stat %s: %s", path, strerror (errno)); return EXECUTION_FAILURE; }
      if (gate == 0)
        { builtin_error ("%s has messages disabled", path); return EXECUTION_FAILURE; }
    }

  char *msg = NULL;
  size_t msg_len = 0;
  if (bw_compose_message (args, &msg, &msg_len) < 0)
    { if (fd >= 0) close (fd); return EXECUTION_FAILURE; }

  char banner[512];
  size_t banner_len = bw_banner_write (banner, sizeof banner);

  if (fd < 0) fd = open (path, O_WRONLY | O_APPEND | O_NOCTTY);
  if (fd < 0)
    { builtin_error ("open %s: %s", path, strerror (errno)); free (msg); return EXECUTION_FAILURE; }
  if (banner_len && bw_write_all (fd, banner, banner_len) < 0)
    { builtin_error ("write %s: %s", path, strerror (errno)); close (fd); free (msg); return EXECUTION_FAILURE; }
  /* Escape control/high bytes (ESC -> ^[, etc.) like util-linux write(1)'s
     fputs_careful(), so a sender can't inject terminal escape sequences. */
  if (msg_len && bw_careful_write (fd, msg, msg_len) < 0)
    { builtin_error ("write %s: %s", path, strerror (errno)); close (fd); free (msg); return EXECUTION_FAILURE; }
  /* write(1) prints a trailing "EOF\r\n" when stdin reaches end-of-file;
     emit the same so consumers can detect the message boundary. */
  if (!bw_env_bool ("BASHWALL_NOBANNER") &&
      bw_write_all (fd, "EOF\r\n", 5) < 0)
    { builtin_error ("write %s: %s", path, strerror (errno)); close (fd); free (msg); return EXECUTION_FAILURE; }
  close (fd);
  free (msg);
  return EXECUTION_SUCCESS;
}

/* ------------------------------------------------------------------- *
 *  Builtin docs + structs
 * ------------------------------------------------------------------- */

char *wall_doc[] = {
  "Broadcast a message to every logged-in terminal (wall(1)).",
  "",
  "The message is the words, or what one operand that names a file has in it,",
  "or what comes on standard input.",
  "",
  "Options:",
  "  -g, --group GROUP    only to users in GROUP, a name or number",
  "  -n, --nobanner       without the line that names the sender (only root)",
  "  -t, --timeout N      give up a terminal that takes nothing for N seconds (300)",
  "  -h, --help           show this help",
  "  -V, --version        show the version",
  "",
  "A terminal that others may not write to (see mesg) gets nothing, except from",
  "root. The users are those in /var/run/utmp.",
  (char *) NULL
};

struct builtin wall_struct = {
  "wall",
  wall_builtin,
  BUILTIN_ENABLED,
  wall_doc,
  "wall [-n|--nobanner] [-t|--timeout N] [-g GROUP|--group GROUP] [-h|--help] [MSG ...]",
  0
};

char *write_doc[] = {
  "Send a message to a single terminal (write(1)).",
  "",
  "    write TTY [MSG ...] | write USER [TTY]  select a terminal or utmp session",
  "                             resolved under $BASHWALL_DEV_DIR.",
  "",
  "Writes a banner (\"Message from USER@HOST on SRCTTY at HH:MM ...\")",
  "followed by the message + a trailing EOF marker. Refuses when the",
  "destination has messages disabled (S_IWGRP|S_IWOTH both clear), except",
  "for root unless BASHWALL_FORCE_MESG=1 is set.",
  "",
  "Env: BASHWALL_UTMP, BASHWALL_DEV_DIR, BASHWALL_NOBANNER, BASHWALL_HOST,",
  "     BASHWALL_USER, BASHWALL_FORCE_MESG.",
  (char *) NULL
};

struct builtin write_struct = {
  "write",
  write_builtin,
  BUILTIN_ENABLED,
  write_doc,
  "write TTY [MSG ...]",
  0
};
