/* SPDX-License-Identifier: MIT */
/* sv-runit.h — the command line of runit's sv, for sv.c.
 *
 *   sv [-v] [-w SECONDS] COMMAND SERVICE...
 *
 * A service is one of two kinds. One of our own lives in the services folder
 * of sv.c and is run by the supervisor there. Any other is a folder that a
 * runsv looks after; that one is spoken to through its supervise folder, whose
 * layout is runit's: a pipe `control` that takes one letter for each order, a
 * pipe `ok` that has a reader as long as runsv runs, and `status`, 20 bytes:
 *    0-11  since when, a TAI64N label
 *   12-15  the process, least significant byte first, 0 when there is none
 *   16     not 0 when it is paused
 *   17     what is wanted, `u` or `d`
 *   18     not 0 when it has got TERM
 *   19     0 down, 1 running, 2 its finish script is running
 *
 * All that is said goes to standard output, as runit has it, in its words. The
 * status is the number of services that something went wrong with, 99 at most,
 * and 100 when the command line is wrong.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#ifndef BASH_OS_SV_RUNIT_H
#define BASH_OS_SV_RUNIT_H

#include "utility-signal.h"

extern void restore_original_signals (void);
extern volatile sig_atomic_t interrupt_state, terminating_signal;

#define SVR_USAGE 100
#define SVR_WAIT 7
#define SVR_TAI_BASE 4611686018427387914ULL

struct svr_state {
  long pid;                     /* 0 when it does not run */
  int phase;                    /* as in the last byte of the status file */
  int paused, want, termed, normally_up;
  long long since;              /* Unix time of the last change */
  long part;                    /* and the nanoseconds, where they are known */
  char more[300];               /* what our own supervisor knows besides */
};

struct svr_service {
  const char *word;             /* as it was given; NULL when it is done with */
  char own[97];                 /* the name of one of ours, or "" */
  int dir;                      /* else its folder */
  int err;                      /* or why there is none */
  long pid0;                    /* the process it had at the start */
  pid_t job;                    /* works on the order, 0 when none does */
  int job_err;                  /* what the job has to say comes from here */
  int member;                   /* came with a bundle, which has the order */
};

static int svr_failed;          /* how many went wrong */
static int svr_wait;            /* seconds */
static unsigned svr_looks;      /* how often it was looked; every other time is one of runit's,
                                   and only then a ./check is run */

/* The words that go with an error number in runit's messages. */
static const char *
svr_why (int err)
{
  switch (err)
    {
    case ENOENT: return "file does not exist";
    case EACCES: return "access denied";
    case EPERM: return "permission denied";
    case ENOTDIR: return "not a directory";
    case EISDIR: return "is a directory";
    case ENXIO: return "device not configured";
    case ENAMETOOLONG: return "file name too long";
    case EIO: return "input/output error";
    default: return strerror (err);
    }
}

/* Say what is wrong with a service, ERR being 0 when no system call failed. */
static void
svr_say (const char *kind, const char *service, const char *text, int err)
{
  printf ("%s: %s: %s%s%s\n", kind, service, text, err ? ": " : "",
          err ? svr_why (err) : "");
  svr_failed++;
}

/* ---- a folder that a runsv looks after ---- */

/* What runsv says of the service in DIR. 1, 0 when no runsv runs, -1 when it
   cannot be told; both are said here, but for GONE_OK the first is as wanted. */
static int
svr_runit_state (const char *service, int dir, struct svr_state *s, int gone_ok)
{
  unsigned char raw[20];
  memset (s, 0, sizeof *s);
  int fd = openat (dir, "supervise/ok", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0 && errno == ENXIO)
    {
      if (gone_ok) printf ("ok: %s: runsv not running\n", service);
      else svr_say ("fail", service, "runsv not running", 0);
      return 0;
    }
  if (fd < 0)
    { svr_say ("warning", service, "unable to open supervise/ok", errno); return -1; }
  close (fd);
  fd = openat (dir, "supervise/status", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0)
    { svr_say ("warning", service, "unable to open supervise/status", errno); return -1; }
  ssize_t got = read (fd, raw, sizeof raw);
  int err = errno;
  close (fd);
  if (got < 0)
    { svr_say ("warning", service, "unable to read supervise/status", err); return -1; }
  if (got != (ssize_t) sizeof raw)
    {
      svr_say ("warning", service, "unable to read supervise/status: bad format", 0);
      return -1;
    }
  unsigned long long label = 0;
  for (int i = 0; i < 8; i++) label = label << 8 | raw[i];
  s->since = (long long) (label - SVR_TAI_BASE);
  s->part = (long) ((unsigned long) raw[8] << 24 | (unsigned long) raw[9] << 16 |
                    (unsigned long) raw[10] << 8 | raw[11]);
  s->pid = (long) ((unsigned long) raw[15] << 24 | (unsigned long) raw[14] << 16 |
                   (unsigned long) raw[13] << 8 | raw[12]);
  s->paused = raw[16];
  s->want = raw[17];
  s->termed = raw[18];
  s->phase = raw[19];
  struct stat st;
  s->normally_up = fstatat (dir, "down", &st, 0) < 0;
  return 1;
}

static int
svr_runit_order (struct svr_service *v, const char *letters)
{
  struct svr_state s;
  int gone_ok = *letters == 'x';
  if (svr_runit_state (v->word, v->dir, &s, gone_ok) <= 0) return -1;
  if (s.want == *letters && (*letters != 'd' || s.termed)) return 0;
  int fd = openat (v->dir, "supervise/control", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0)
    {
      if (errno != ENXIO)
        svr_say ("warning", v->word, "unable to open supervise/control", errno);
      else if (gone_ok) printf ("ok: %s: runsv not running\n", v->word);
      else svr_say ("fail", v->word, "runsv not running", 0);
      return -1;
    }
  size_t n = strlen (letters);
  struct sigaction ignore = { .sa_handler = SIG_IGN }, saved;
  sigaction (SIGPIPE, &ignore, &saved);
  ssize_t put = write (fd, letters, n);
  int err = put < 0 ? errno : 0;
  sigaction (SIGPIPE, &saved, NULL);
  close (fd);
  if (put != (ssize_t) n)
    { svr_say ("warning", v->word, "unable to write to supervise/control", err); return -1; }
  return 1;
}

/* ---- one of our own ---- */

static void
svr_own_line (const char *name, const char *leaf, char *out, size_t size, time_t *when)
{
  char p[512];
  struct stat st;
  *out = '\0';
  if (when) *when = 0;
  if (bsv_path (p, sizeof p, bsv_run_dir, name, leaf) < 0) return;
  FILE *f = fopen (p, "r");
  if (!f) return;
  if (when && fstat (fileno (f), &st) == 0) *when = st.st_mtime;
  if (fgets (out, (int) size, f)) out[strcspn (out, "\r\n")] = '\0';
  fclose (f);
}

static int
svr_own_file (const char *base, const char *name, const char *leaf)
{
  char p[512];
  return bsv_path (p, sizeof p, base, name, leaf) == 0 && access (p, F_OK) == 0;
}

/* When the machine was started: a service without any trace is down since. */
static long long
svr_boot_time (void)
{
  struct timespec up;
  if (clock_gettime (CLOCK_BOOTTIME, &up) < 0) return (long long) time (NULL);
  return (long long) time (NULL) - up.tv_sec;
}

static void
svr_own_state (const char *name, struct svr_state *s)
{
  char line[256];
  time_t when;
  memset (s, 0, sizeof *s);
  s->pid = (long) bsv_service_pid (name);
  s->normally_up = !svr_own_file (bsv_sv_dir, name, "disabled") &&
                   !svr_own_file (bsv_sv_dir, name, "masked");
  int down = svr_own_file (bsv_run_dir, name, "down");
  int watched = bsv_super_running (name);
  svr_own_line (name, "status", line, sizeof line, &when);
  s->since = when ? (long long) when : svr_boot_time ();
  s->want = down || svr_own_file (bsv_run_dir, name, "once") ? 'd' : watched ? 'u' : 0;
  if (s->pid)
    {
      char p[64], buf[1024];
      s->phase = 1;
      unsigned long long ticks = bsv_start_time ((pid_t) s->pid);
      long hz = sysconf (_SC_CLK_TCK);
      if (ticks && hz > 0) s->since = svr_boot_time () + (long long) (ticks / (unsigned long) hz);
      snprintf (p, sizeof p, "/proc/%ld/stat", s->pid);
      int fd = open (p, O_RDONLY | O_CLOEXEC);
      ssize_t n = fd < 0 ? -1 : read (fd, buf, sizeof buf - 1);
      if (fd >= 0) close (fd);
      if (n > 0)
        {
          buf[n] = '\0';
          char *end = strrchr (buf, ')');
          s->paused = end && end[1] && end[2] == 'T';
        }
      s->termed = down && watched;
      if (!watched) strcpy (s->more, "no supervisor");
      else if (!strncmp (line, "ready", 5) && line[5] == ' ') strcpy (s->more, "ready");
      else if (!strncmp (line, "readiness-failed", 16)) strcpy (s->more, "not ready");
      else if (!strncmp (line, "reloading", 9)) strcpy (s->more, "reloading");
    }
  else if (*line && strcmp (line, "down") && strcmp (line, "stopped") &&
           !(strchr (line, '=') && !strncmp (line, "r", 1) && strstr (line, "pid=")))
    snprintf (s->more, sizeof s->more, "%s", line);
}

/* Whether one of ours is as far as its readiness goes. With NOW its ./check is
   run again: it was ready once, and the question is whether it still is. */
static int svr_check_script (int dir, const char *service);

static int
svr_own_ready (const char *name, int now)
{
  char run[512], line[256];
  struct bsv_readiness_policy policy;
  if (!bsv_service_exists (name, run, sizeof run)) return 1;
  svr_own_line (name, "status", line, sizeof line, NULL);
  if (bsv_service_is_oneshot (run)) return !strcmp (line, "oneshot-ok");
  if (bsv_readiness_policy_for (name, run, &policy) < 0) return 0;
  if (!policy.enabled) return 1;
  if (strncmp (line, "ready ", 6) && strncmp (line, "reloading", 9)) return 0;
  if (!now || policy.mode != BSV_READY_PROBE) return 1;
  char folder[512];
  if (bsv_path (folder, sizeof folder, bsv_sv_dir, name, NULL) < 0) return 0;
  int dir = open (folder, O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (dir < 0) return 0;
  int ready = svr_check_script (dir, NULL);
  close (dir);
  return ready;
}

/* Carry out LETTERS for the service NAME. This may take as long as the service
   takes to stop. */
static int
svr_own_do (const char *name, const char *letters)
{
  switch (*letters)
    {
    case 'u': return bsv_up_target (name);
    case 'o': bsv_start_once = 1; return bsv_up_target (name);
    case 'x':
    case 'd': return bsv_down_target (name);
    default: return bsv_restart_target (name);
    }
}

/* Give one of ours its order. With LATER it is carried out by a process of its
   own, so that the wait can end before that does. */
static int
svr_own_order (struct svr_service *v, const char *letters, int later)
{
  static const struct { char letter; int sig; } signals[] = {
    { 'p', SIGSTOP }, { 'c', SIGCONT }, { 'h', SIGHUP }, { 'a', SIGALRM },
    { 'i', SIGINT }, { 'q', SIGQUIT }, { '1', SIGUSR1 }, { '2', SIGUSR2 },
    { 't', SIGTERM }, { 'k', SIGKILL }
  };
  if (v->member) return 0;
  if (!strcmp (letters, "tc") && !bsv_service_pid (v->own)) return 0;
  for (size_t i = 0; !letters[1] && i < sizeof signals / sizeof *signals; i++)
    if (signals[i].letter == *letters)
      {
        /* One that does not run has nothing to get: no error, as with runsv. */
        pid_t pid = bsv_service_pid (v->own);
        if (pid && kill (pid, signals[i].sig) < 0 && errno != ESRCH)
          { svr_say ("fail", v->word, "unable to signal the service", errno); return -1; }
        return 1;
      }
  if (!later)
    {
      int rc = svr_own_do (v->own, letters);
      bsv_start_once = 0;
      if (rc != EXECUTION_SUCCESS) { svr_failed++; return -1; }
      return 1;
    }
  int told[2];
  fflush (stdout);
  if (pipe2 (told, O_CLOEXEC) < 0)
    { svr_say ("fail", v->word, "unable to create a pipe", errno); return -1; }
  pid_t pid = fork ();
  if (pid < 0)
    {
      int err = errno;
      close (told[0]);
      close (told[1]);
      svr_say ("fail", v->word, "unable to fork", err);
      return -1;
    }
  if (!pid)
    {
      /* Nothing of the caller's is kept open: this may outlive the command. */
      setpgid (0, 0);
      signal (SIGPIPE, SIG_IGN);
      int null = open ("/dev/null", O_RDWR);
      dup2 (told[1], 2);
      if (null >= 0) { dup2 (null, 0); dup2 (null, 1); }
      for (int k = 3; k < 1024; k++) close (k);
      int rc = svr_own_do (v->own, letters);
      fflush (stderr);
      _exit (rc == EXECUTION_SUCCESS ? 0 : 1);
    }
  close (told[1]);
  v->job = pid;
  v->job_err = told[0];
  return 1;
}

/* What the job for V has said so far. */
static void
svr_job_says (struct svr_service *v)
{
  char buf[1024];
  ssize_t n;
  if (v->job_err < 0) return;
  fflush (stdout);
  fcntl (v->job_err, F_SETFL, O_NONBLOCK);
  while ((n = read (v->job_err, buf, sizeof buf)) > 0) fwrite (buf, 1, (size_t) n, stderr);
  fflush (stderr);
}

/* Whether the job for V is done. -1: it went wrong, which is said here. */
static int
svr_job_done (struct svr_service *v)
{
  int st;
  if (!v->job) return 1;
  pid_t w = waitpid (v->job, &st, WNOHANG);
  if (!w || (w < 0 && errno == EINTR)) return 0;
  v->job = 0;
  int bad = w > 0 && !(WIFEXITED (st) && !WEXITSTATUS (st));
  svr_job_says (v);
  close (v->job_err);
  v->job_err = -1;
  if (bad) svr_failed++;
  return bad ? -1 : 1;
}

/* ---- both ---- */

static int
svr_state_of (struct svr_service *v, struct svr_state *s, int gone_ok)
{
  if (!*v->own) return svr_runit_state (v->word, v->dir, s, gone_ok);
  svr_own_state (v->own, s);
  if (!gone_ok || s->pid || bsv_super_running (v->own)) return 1;
  printf ("ok: %s: runsv not running\n", v->word);
  return 0;
}

static void
svr_print (const char *name, const struct svr_state *s)
{
  long long now = (long long) time (NULL);
  printf ("%s: %s: ", s->phase == 0 ? "down" : s->phase == 1 ? "run" : "finish", name);
  if (s->phase) printf ("(pid %ld) ", s->pid);
  printf ("%llds", now > s->since ? now - s->since : 0);
  if (s->pid && !s->normally_up) printf (", normally down");
  if (!s->pid && s->normally_up) printf (", normally up");
  if (s->pid && s->paused) printf (", paused");
  if (!s->pid && s->want == 'u') printf (", want up");
  if (s->pid && s->want == 'd') printf (", want down");
  if (s->pid && s->termed) printf (", got TERM");
  if (*s->more) printf (", %s", s->more);
}

static void
svr_status (struct svr_service *v)
{
  char what[4200];
  struct svr_state s;
  if (svr_state_of (v, &s, 0) <= 0) return;
  svr_print (v->word, &s);
  int log = *v->own ? -1 : openat (v->dir, "log", O_PATH | O_DIRECTORY | O_CLOEXEC);
  int err = errno;
  if (log >= 0)
    {
      printf ("; ");
      if (svr_runit_state ("log", log, &s, 0) > 0) { svr_print ("log", &s); putchar ('\n'); }
      close (log);
      return;
    }
  if (!*v->own && err != ENOENT)
    { printf ("; "); snprintf (what, sizeof what, "%s/log", v->word); svr_say ("warning", what, "unable to change directory", err); return; }
  putchar ('\n');
}

/* Run ./check in DIR, when there is one: whether it is content. One that cannot
   be run is no hindrance; for SERVICE that is said. */
static int
svr_check_script (int dir, const char *service)
{
  struct stat st;
  if (fstatat (dir, "check", &st, 0) < 0) return 1;
  if (!(st.st_mode & 0111))
    {
      fflush (stdout);
      if (service)
        fprintf (stderr, "warning: unable to run %s/check: %s\n", service, svr_why (EACCES));
      return 1;
    }
  fflush (stdout);
  pid_t pid = fork ();
  if (pid < 0) return 0;
  if (!pid)
    {
      char *argv[] = { "./check", NULL };
      sigset_t none;
      int null = open ("/dev/null", O_WRONLY | O_CLOEXEC);
      if (null >= 0) dup2 (null, 1);
      sigemptyset (&none);
      sigprocmask (SIG_SETMASK, &none, NULL);
      restore_original_signals ();
      if (fchdir (dir) == 0) execve (argv[0], argv, export_env);
      _exit (127);
    }
  int got;
  pid_t w;
  while (!(w = waitpid (pid, &got, WNOHANG)) || (w < 0 && errno == EINTR))
    {
      if (interrupt_state || bos_program_is_dead ())
        { kill (pid, SIGKILL); while (waitpid (pid, &got, 0) < 0 && errno == EINTR) ; return 0; }
      usleep (10000);
    }
  return w == pid && WIFEXITED (got) && !WEXITSTATUS (got);
}

/* Whether V has come to where LETTERS leads. 1 and it is said, 0 not yet, -1 it
   cannot be told. The order was given at START. */
static int
svr_reached (struct svr_service *v, const char *letters, const struct timespec *start)
{
  struct svr_state s;
  int own = *v->own != 0;
  int done = svr_job_done (v);
  if (done <= 0) return done;
  int r = svr_state_of (v, &s, *letters == 'x');
  if (r <= 0) return !r && *letters == 'x' ? 1 : -1;
  int up = s.pid && s.phase == 1;
  int before = s.since < start->tv_sec || (s.since == start->tv_sec && s.part < start->tv_nsec);
  int once_done = own && bsv_service_name_is_oneshot (v->own) &&
                  !strcmp (s.more, "oneshot-ok");
#define SVR_READY(now) (own ? svr_own_ready (v->own, now) : (!(svr_looks & 1) && svr_check_script (v->dir, v->word)))
  switch (*letters)
    {
    case 'x': return 0;
    case 'u':
      if (!once_done && (!up || !SVR_READY (0))) return 0;
      break;
    case 'd':
      if (s.pid || (own && bsv_super_running (v->own))) return 0;
      break;
    case 'C':
      if (s.pid && !SVR_READY (1)) return 0;
      break;
    case 'k':
    case 't':
      /* A restart brings up what is down; runsv may not have read it yet. */
      if (once_done || (!s.pid && s.want == 'd' && strcmp (letters, "tcu"))) break;
      if (own && !s.pid && !bsv_super_running (v->own) && strcmp (letters, "tcu")) break;
      if (own ? !up || s.pid == v->pid0 : before || !s.pid || s.termed) return 0;
      /* The process of ./finish will do after `term`, but not after `restart`. */
      if (!strcmp (letters, "tcu") && !up) return 0;
      if (!SVR_READY (0)) return 0;
      break;
    case 'p':
      if (s.pid && !s.paused) return 0;
      break;
    case 'c':
      if (s.pid && s.paused) return 0;
      break;
    case 'o':
      if (own ? !s.pid && s.since < start->tv_sec - 1
              : (!s.pid && before) || (s.pid && s.want != 'd'))
        return 0;
      break;
    }
#undef SVR_READY
  printf ("ok: ");
  svr_print (v->word, &s);
  putchar ('\n');
  return 1;
}

/* The commands, each with its letters for runsv. WAIT: it always waits. KILL: a
   service that is not there in time gets KILL. A letter alone will do for those
   that have one. */
static const struct svr_command {
  const char *name, *letters;
  int wait, kill;
} svr_commands[] = {
  { "status", NULL, 0, 0 },
  { "up", "u", 0, 0 }, { "down", "d", 0, 0 }, { "once", "o", 0, 0 },
  { "pause", "p", 0, 0 }, { "cont", "c", 0, 0 }, { "hup", "h", 0, 0 },
  { "alarm", "a", 0, 0 }, { "interrupt", "i", 0, 0 }, { "quit", "q", 0, 0 },
  { "1", "1", 0, 0 }, { "2", "2", 0, 0 }, { "term", "t", 0, 0 },
  { "kill", "k", 0, 0 }, { "exit", "x", 0, 0 }, { "x", "x", 0, 0 },
  { "check", "C", 1, 0 }, { "start", "u", 1, 0 }, { "stop", "d", 1, 0 },
  { "reload", "h", 1, 0 }, { "restart", "tcu", 1, 0 }, { "shutdown", "x", 1, 0 },
  { "try-restart", "tc", 1, 0 }, { "force-stop", "d", 1, 1 },
  { "force-reload", "tc", 1, 1 }, { "force-restart", "tcu", 1, 1 },
  { "force-shutdown", "x", 1, 1 },
};

static const struct svr_command *
svr_command_of (const char *word)
{
  size_t n = strlen (word);
  if (!n) return NULL;
  for (size_t i = 0; i < sizeof svr_commands / sizeof *svr_commands; i++)
    if (!strcmp (svr_commands[i].name, word)) return &svr_commands[i];
  /* "s" and "stat", "int": the first ones only, they have a letter each. */
  for (size_t i = 0; strcmp (svr_commands[i].name, "check"); i++)
    if (!strncmp (svr_commands[i].name, word, n)) return &svr_commands[i];
  return NULL;
}

static int
svr_usage (int option)
{
  fflush (stdout);
  if (option == 'w') fprintf (stderr, "sv: option requires an argument -- w\n");
  else if (option && option != '-') fprintf (stderr, "sv: illegal option -- %c\n", option);
  fprintf (stderr, "usage: sv [-v] [-w sec] command service ...\n\n");
  return SVR_USAGE;
}

/* Digits at the start of WORD, as seconds. */
static int
svr_seconds (const char *word)
{
  long n = 0;
  for (; isdigit ((unsigned char) *word); word++)
    if ((n = n * 10 + (*word - '0')) > 100000000) n = 100000000;
  return (int) n;
}

/* The name of the service of ours that WORD means, in OUT, or 0. With SVDIR set
   a name is looked for there only. */
static int
svr_is_own (const char *word, int elsewhere, char out[97])
{
  size_t n = strlen (bsv_sv_dir), len;
  char name[512];
  int path = 0;
  while (n > 1 && bsv_sv_dir[n - 1] == '/') n--;
  if (*word == '/' && !strncmp (word, bsv_sv_dir, n) && word[n] == '/')
    { word += n; word += strspn (word, "/"); path = 1; }
  else if (elsewhere) return 0;
  len = strlen (word);
  while (path && len && word[len - 1] == '/') len--;
  if (!len || len >= sizeof name) return 0;
  memcpy (name, word, len);
  name[len] = '\0';
  if (!bsv_valid_name (name) || *name == '.' ||
      (!bsv_service_exists (name, NULL, 0) && !bsv_service_is_bundle_name (name) &&
       !bsv_super_running (name) && !bsv_service_pid (name)))
    return 0;
  strcpy (out, name);
  return 1;
}

static int
svr_open_dir (const char *word, const char *services)
{
  int flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
  if (*word == '/' || *word == '.' || (*word && word[strlen (word) - 1] == '/'))
    return open (word, flags);
  int base = open (services, flags);
  if (base < 0) return -1;
  int dir = openat (base, word, flags);
  int err = errno;
  close (base);
  if (dir >= 0 && faccessat (dir, ".", X_OK, 0) < 0)
    { err = errno; close (dir); dir = -1; }
  errno = err;
  return dir;
}

static void
svr_drop (struct svr_service *v)
{
  if (v->dir >= 0) close (v->dir);
  if (v->job_err >= 0) close (v->job_err);
  v->dir = v->job_err = -1;
  v->word = NULL;
}

/* The members of the bundle V join LIST behind it, N of them being there. */
static size_t
svr_add_members (struct svr_service *v, struct svr_service *list, size_t n, size_t cap,
                 char (*names)[97])
{
  struct bsv_service_meta svcs[BSV_SERVICE_MAX];
  const char *ordered[BSV_SERVICE_MAX];
  unsigned char selected[BSV_SERVICE_MAX];
  int nsvcs = 0, nordered = 0;
  if (bsv_order_selected_target (v->own, svcs, &nsvcs, ordered, &nordered, selected)
      != EXECUTION_SUCCESS)
    { svr_failed++; return n; }
  for (int i = 0; i < nordered && n < cap; i++, n++)
    {
      snprintf (names[n], sizeof names[n], "%s", ordered[i]);
      list[n] = (struct svr_service) { .word = names[n], .dir = -1, .job_err = -1, .member = 1 };
      strcpy (list[n].own, names[n]);
      list[n].pid0 = (long) bsv_service_pid (names[n]);
    }
  return n;
}

/* Whether V is there to be worked on; if not, it is said here. */
static int
svr_there (struct svr_service *v)
{
  if (!v->word || !v->err) return v->word != NULL;
  svr_say ("fail", v->word, "unable to change to service directory", v->err);
  svr_drop (v);
  return 0;
}

static void
svr_run (const struct svr_command *c, int wait, struct svr_service *list, size_t n,
         size_t all)
{
  const char *letters = c->letters;
  struct timespec start;
  clock_gettime (CLOCK_REALTIME, &start);
  if (!letters)
    {
      for (size_t i = 0; i < all; i++)
        if (svr_there (&list[i]) && !(i < n && *list[i].own && bsv_service_is_bundle_name (list[i].own)))
          svr_status (&list[i]);
      return;
    }
  for (size_t i = 0; i < n; i++)
    if (svr_there (&list[i]) && *letters != 'C' &&
        (*list[i].own ? svr_own_order (&list[i], letters, wait)
                      : svr_runit_order (&list[i], letters)) < 0)
      svr_drop (&list[i]);
  if (!wait) return;
  /* runit looks every 0.42 s, and ends with the first look after one that came
     too late. The same end, but what is done is seen earlier. */
  struct timespec begin, now;
  long long limit = ((long long) svr_wait * 1000 / 420 + 2) * 420;
  svr_looks = 0;
  clock_gettime (CLOCK_MONOTONIC, &begin);
  while (!interrupt_state && !bos_program_is_dead ())
    {
      int left = 0;
      for (size_t i = 0; i < all; i++)
        {
          struct svr_service *v = &list[i];
          if (!v->word) continue;
          /* A bundle is done when its job is; its members tell the rest. */
          int r = *v->own && !v->member && bsv_service_is_bundle_name (v->own)
                  ? svr_job_done (v) : svr_reached (v, letters, &start);
          if (r) svr_drop (v);
          else left++;
        }
      fflush (stdout);
      if (!left) return;
      clock_gettime (CLOCK_MONOTONIC, &now);
      if ((now.tv_sec - begin.tv_sec) * 1000LL + (now.tv_nsec - begin.tv_nsec) / 1000000 >= limit)
        break;
      svr_looks++;
      usleep (210000);
    }
  for (size_t i = 0; i < all && !interrupt_state && !bos_program_is_dead (); i++)
    {
      struct svr_service *v = &list[i];
      struct svr_state s;
      if (!v->word) continue;
      svr_job_says (v);
      printf (c->kill ? "kill: " : "timeout: ");
      if (svr_state_of (v, &s, 0) > 0) { svr_print (v->word, &s); putchar ('\n'); svr_failed++; }
      fflush (stdout);
      if (!c->kill) continue;
      if (*v->own) { int member = v->member; v->member = 0; svr_own_order (v, "k", 0); v->member = member; }
      else svr_runit_order (v, "k");
    }
}

/* sv [-v] [-w SECONDS] COMMAND SERVICE... The caller has looked for our own
   commands before. */
static int
svr_main (WORD_LIST *list)
{
  int verbose = 0;
  static char services[4096], held[64];
  const char *v = bsv_env ("SVDIR", services, sizeof services);
  int elsewhere = v != NULL;
  if (!v) strcpy (services, "/etc/service");
  v = bsv_env ("SVWAIT", held, sizeof held);
  /* One that is there but empty is 0, as any other that is no number. */
  svr_wait = v ? svr_seconds (v) : find_variable ("SVWAIT") ? 0 : SVR_WAIT;
  svr_failed = 0;
  for (; list && list->word->word[0] == '-' && list->word->word[1]; list = list->next)
    {
      const char *w = list->word->word;
      if (!strcmp (w, "--")) { list = list->next; break; }
      while (*++w)
        if (*w == 'v') verbose = 1;
        else if (*w == 'w' && (w[1] || list->next))
          {
            if (!w[1]) { list = list->next; w = list->word->word; }
            else w++;
            svr_wait = svr_seconds (w);
            verbose = 1;
            break;
          }
        else return svr_usage (*w);
    }
  const struct svr_command *c = list ? svr_command_of (list->word->word) : NULL;
  if (!c || !list->next) return svr_usage (0);
  list = list->next;

  size_t n = (size_t) list_length ((GENERIC_LIST *) list), all = n;
  size_t cap = n + BSV_SERVICE_MAX;
  struct svr_service *vs = calloc (cap, sizeof *vs);
  char (*names)[97] = calloc (cap, sizeof *names);
  if (!vs || !names)
    { free (vs); free (names); printf ("fatal: out of memory\n"); return SVR_USAGE; }

  /* What bash does at the end of a child would take ours away. */
  struct sigaction plain = { .sa_handler = SIG_DFL }, chld;
  sigset_t block, mask;
  sigemptyset (&block);
  sigaddset (&block, SIGCHLD);
  sigprocmask (SIG_BLOCK, &block, &mask);
  sigaction (SIGCHLD, &plain, &chld);
  bsv_quiet = 1;

  size_t i = 0;
  for (; list; list = list->next, i++)
    {
      vs[i].word = list->word->word;
      vs[i].dir = vs[i].job_err = -1;
      if (svr_is_own (vs[i].word, elsewhere, vs[i].own))
        {
          vs[i].pid0 = (long) bsv_service_pid (vs[i].own);
          if (bsv_service_is_bundle_name (vs[i].own))
            all = svr_add_members (&vs[i], vs, all, cap, names);
        }
      else if ((vs[i].dir = svr_open_dir (vs[i].word, services)) < 0)
        vs[i].err = errno;
    }
  svr_run (c, c->wait || (verbose && c->letters), vs, n, all);
  for (i = 0; i < all; i++) svr_drop (&vs[i]);
  free (vs);
  free (names);
  bsv_quiet = 0;
  sigaction (SIGCHLD, &chld, NULL);
  sigprocmask (SIG_SETMASK, &mask, NULL);
  QUIT;
  if (fflush (stdout) != 0 || ferror (stdout))
    { builtin_error ("write error: %s", strerror (errno)); clearerr (stdout); svr_failed++; }
  return svr_failed > 99 ? 99 : svr_failed;
}

#endif /* BASH_OS_SV_RUNIT_H */
