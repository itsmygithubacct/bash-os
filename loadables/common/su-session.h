/* SPDX-License-Identifier: MIT */
/* su, newgrp and sg for an ordinary user; a part of su.c.

   The new process needs another uid or gid, so `su --serve', a root service,
   starts it.  Three parts, in the order of this file:

   1. ses_serve runs as root in a child of the service.  It reads a request
      that holds only a command, the name of an account or group and a
      password, decides from the account files alone, takes the new
      credentials and cannot get the old ones back.
   2. ses_run is the same process after that.  Only now does it read what the
      user chose: arguments, environment, umask, directory.  It starts the
      program in a session of its own, on a pseudo-terminal if asked to, and
      tells the client how the program ends.  Nothing that a client chooses
      is seen by a process that still has the service's rights.
   3. ses_client runs as the calling user, relays the terminal and stands for
      the program in the caller's shell.

   For root, who needs no service, ses_local joins 2 and 3 directly. */

#define SES_SOCKET "/run/bash-os/su/socket"
#define SES_REQUEST_MAGIC 0x31555342u   /* "BSU1" */
#define SES_SESSIONS 256
#define SES_PER_UID 32
#define SES_STRINGS_MAX (4u << 20)      /* arguments and environment */
#define SES_KILL_MS 2000                /* from the first signal to SIGKILL */
/* Linux values that an older C library may not have. */
#define SES_TIOCGPTPEER _IO ('T', 0x41)
#define SES_SO_PEERGROUPS 59

enum { SES_SU = 1, SES_NEWGRP };
enum { SES_NEED_PASSWORD = ASV_OWN };   /* an answer: the group has one */
enum { SES_CWD, SES_IN, SES_OUT, SES_ERR, SES_FDS };

typedef struct {
  uint32_t magic, kind, has_secret, secret_len;
  char target[64];         /* a user; a group, or empty for the caller's own */
  unsigned char secret[ASV_PASSWORD_MAX];
} ses_request;

/* Who the program will be. */
typedef struct {
  int kind;
  int by_root;             /* root asked: no shell is restricted */
  int runuser;             /* only root can ask, so the environment is trusted */
  const char *program;     /* for messages */
  bashos_auth_user user;
  gid_t gid;
  gid_t *groups;
  int ngroups;
} ses_plan;

enum {
  SES_LOGIN = 1, SES_PRESERVE = 2, SES_FAST = 4, SES_SHELL = 8, SES_COMMAND = 16,
  SES_KEEP = 32,
  SES_PTY = 64,            /* standard input and output are the terminal */
  SES_PTY_ALL = 128,       /* su -P: so is standard error, whatever they were */
  SES_PROGRAM = 256        /* runuser -u: the arguments are a program, no shell */
};

/* Sent after the credentials are set.  The strings that follow are the shell
   and the command, if their flags are set, the names to keep, ARGC arguments
   and the environment. */
typedef struct { uint32_t flags, umask, argc, size; } ses_start;

typedef struct { uint32_t type, value; } ses_message;
enum {
  SES_STARTED = 1,   /* from the session, with the terminal's other end */
  SES_STOPPED, SES_EXITED,
  SES_GO,            /* from the client: the terminal is set up */
  SES_SIGNAL, SES_TERMINATE
};

static const char *
ses_socket_path (void)
{
  const char *path = getenv ("BSU_SOCKET");
  return path && *path ? path : SES_SOCKET;
}

static const char *
ses_etc (const char *variable, const char *path)
{
  const char *named = getenv (variable);
  return named && *named ? named : path;
}

static const char *ses_login_defs (void) { return ses_etc ("LOGIN_DEFS", "/etc/login.defs"); }
static const char *ses_group_path (void) { return ses_etc ("GROUP_FILE", "/etc/group"); }

/* The gid of the group NAME, and with MEMBERS its list, which the caller
   frees.  -1 if there is no such group. */
static int
ses_group (const char *name, gid_t *gid, char **members)
{
  char *line, *field[4];
  unsigned long id;
  if (asv_entry (ses_group_path (), name, &line, field, 4) < 0) return -1;
  int bad = bc_pd_id (field[2], &id) < 0 || (gid_t) id != id || (gid_t) id == (gid_t) -1;
  if (!bad) *gid = (gid_t) id;
  if (!bad && members) *members = strdup (field[3]);
  free (line);
  return bad || (members && !*members) ? -1 : 0;
}

/* ---- The new program, with its credentials already set ---------------- */

/* The variables that the dynamic loader removes from a setuid program's
   environment.  Debian's su, newgrp and sg never see these. */
static int
ses_env_unsafe (const char *kv)
{
  static const char *const names[] = {
    "GCONV_PATH", "GETCONF_DIR", "GLIBC_TUNABLES", "HOSTALIASES", "LOCALDOMAIN", "LOCPATH",
    "NIS_PATH", "NLSPATH", "RESOLV_HOST_CONF", "RES_OPTIONS", "TMPDIR", "TZDIR",
  };
  size_t n = strcspn (kv, "=");
  if (!strncmp (kv, "LD_", 3) || !strncmp (kv, "MALLOC_", 7)) return 1;
  for (size_t i = 0; i < sizeof names / sizeof *names; i++)
    if (strlen (names[i]) == n && !memcmp (names[i], kv, n)) return 1;
  return 0;
}

typedef struct { char **at; size_t used, size; } ses_env;

/* Add KV, which must stay allocated, in place of an older value. */
static void
ses_put (ses_env *e, char *kv)
{
  size_t n = strcspn (kv, "="), i = 0;
  if (!kv[n] || !n) return;
  while (i < e->used && strncmp (e->at[i], kv, n + 1)) i++;
  if (i + 1 >= e->size)
    {
      size_t size = e->size ? e->size * 2 : 64;
      char **at = realloc (e->at, size * sizeof *at);
      if (!at) _exit (1);
      e->at = at;
      e->size = size;
    }
  e->at[i] = kv;
  if (i == e->used) e->at[++e->used] = NULL;
}

static void
ses_set (ses_env *e, const char *name, const char *value)
{
  char *kv;
  if (asprintf (&kv, "%s=%s", name, value) < 0) _exit (1);
  ses_put (e, kv);
}

/* NAME=VALUE lines, as pam_env reads them for Debian's su. */
static void
ses_env_file (ses_env *e, const char *path)
{
  FILE *f = fopen (path, "r");
  char *line = NULL;
  size_t cap = 0;
  while (f && getline (&line, &cap, f) >= 0)
    {
      char *p = line + strspn (line, " \t");
      if (!strncmp (p, "export ", 7)) p += 7 + strspn (p + 7, " \t");
      size_t n = strcspn (p, "#\n"), name = strspn (p, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_");
      while (n && strchr (" \t\r", p[n - 1])) n--;
      p[n] = '\0';
      if (!name || p[name] != '=') continue;
      char *value = p + name + 1;
      p[name] = '\0';
      size_t len = strlen (value);
      if (len > 1 && (*value == '"' || *value == '\'') && value[len - 1] == *value)
        { value[len - 1] = '\0'; value++; }
      ses_set (e, p, value);
    }
  free (line);
  if (f) fclose (f);
}

static void
ses_set_path (ses_env *e, uid_t uid)
{
  char *path = uid ? asv_setting (ses_login_defs (), "ENV_PATH") : asv_setting (ses_login_defs (), "ENV_SUPATH");
  const char *value = path ? path : uid ? "/usr/local/bin:/usr/bin:/bin"
                                        : "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
  ses_set (e, "PATH", strncmp (value, "PATH=", 5) ? value : value + 5);
  free (path);
}

/* The environment as Debian's su builds it; SES_LOGIN with SES_PRESERVE, which
   Debian does not have, is --keep-env.  For root, who runs whatever
   BASH_ENV and its like name, they are also left out. */
static char **
ses_environment (const ses_plan *p, uint32_t flags, const char *shell, const char *keep, char *const *from)
{
  ses_env e = { 0 };
  for (; *from; from++)
    {
      size_t n = strcspn (*from, "=");
      if (!p->runuser && (ses_env_unsafe (*from) || (!p->user.uid && bashos_cred_exec_env_dangerous (*from))))
        continue;
      if (flags & SES_LOGIN && !(flags & SES_PRESERVE))
        {
          int named = n == 4 && !memcmp (*from, "TERM", 4);
          for (const char *k = keep; !named && *k; k += strcspn (k, ","), k += *k == ',')
            named = strcspn (k, ",") == n && !memcmp (k, *from, n);
          if (!named) continue;
        }
      ses_put (&e, *from);
    }
  if (p->kind == SES_NEWGRP) return e.at ? e.at : calloc (1, sizeof *e.at);
  if (flags & SES_LOGIN || !(flags & SES_PRESERVE))
    {
      ses_set (&e, "HOME", p->user.home);
      if (!(p->runuser && flags & SES_PROGRAM)) ses_set (&e, "SHELL", shell);
      if (p->user.uid || flags & SES_LOGIN)
        {
          ses_set (&e, "USER", p->user.name);
          ses_set (&e, "LOGNAME", p->user.name);
        }
      char *always = asv_setting (ses_login_defs (), "ALWAYS_SET_PATH");
      if (flags & SES_LOGIN || (always && !strcmp (always, "yes"))) ses_set_path (&e, p->user.uid);
      free (always);
    }
  if (p->runuser) return e.at;
  ses_env_file (&e, "/etc/environment");
  ses_env_file (&e, "/etc/default/locale");
  char *mail;
  if (asprintf (&mail, "MAIL=/var/mail/%s", p->user.name) < 0) _exit (1);
  ses_put (&e, mail);
  return e.at;
}

/* The soft limits that Debian's su sets anew, through pam_limits. */
static void
ses_limits_reset (void)
{
  static const struct { int which; rlim_t soft; } set[] = {
    { RLIMIT_CORE, 0 }, { RLIMIT_FSIZE, RLIM_INFINITY }, { RLIMIT_NOFILE, 1024 }, { RLIMIT_AS, RLIM_INFINITY },
  };
  for (size_t i = 0; i < sizeof set / sizeof *set; i++)
    {
      struct rlimit limit;
      if (getrlimit (set[i].which, &limit) < 0) continue;
      limit.rlim_cur = set[i].soft < limit.rlim_max ? set[i].soft : limit.rlim_max;
      (void) setrlimit (set[i].which, &limit);
    }
}

/* Replace this process, which already has the new credentials, with the
   shell.  S, what the user asked for, has been checked to be complete.  The
   caller's directory is on CWD, or is the current one if CWD is -1.  Standard
   error is the user's. */
static void __attribute__ ((noreturn))
ses_exec (const ses_plan *p, const ses_start *s, char *strings, int cwd)
{
  const char *const name = p->program;
  char *next = strings, *const end = strings + s->size;
#define NEXT() (next < end ? (p_ = next, next += strlen (next) + 1, p_) : end)
  char *p_;
  const char *shell = s->flags & SES_SHELL ? NEXT () : NULL;
  char *command = s->flags & SES_COMMAND ? NEXT () : NULL;
  const char *keep = s->flags & SES_KEEP ? NEXT () : "";
  char **argv = calloc ((size_t) s->argc + 5, sizeof *argv), **from;
  size_t vars = 0, n = 0;
  if (!argv) _exit (1);
  char **args = argv + 4;
  for (uint32_t i = 0; i < s->argc; i++) args[i] = NEXT ();
#undef NEXT
  for (char *v = next; v < end; v += strlen (v) + 1) vars++;
  if (!(from = calloc (vars + 1, sizeof *from))) _exit (1);
  for (char *v = next; v < end; v += strlen (v) + 1) from[n++] = v;

  /* Only a user whose own shell is a listed one may choose another. */
  const int login = p->kind == SES_SU && s->flags & SES_LOGIN;
  if (p->kind == SES_NEWGRP) shell = NULL;
  else if (!shell && s->flags & SES_PRESERVE && !login)
    for (char **v = from; *v; v++) if (!strncmp (*v, "SHELL=", 6) && (*v)[6]) shell = *v + 6;
  if (shell && !p->by_root && !asv_shell_listed (ses_etc ("SHELLS_FILE", "/etc/shells"), p->user.shell))
    {
      dprintf (2, "%s: using restricted shell %s\n", name, p->user.shell);
      shell = NULL;
    }
  if (!shell) shell = *p->user.shell ? p->user.shell : "/bin/sh";

  /* Debian keeps the caller's umask; a user whose group is their own gets
     the group's bits like their own. */
  mode_t mask = s->umask & 0777;
  gid_t own;
  char *private = asv_setting (ses_login_defs (), "USERGROUPS_ENAB");
  if (p->kind == SES_SU && !p->runuser && p->user.uid && private && !strcmp (private, "yes")
      && !ses_group (p->user.name, &own, NULL) && own == p->user.gid)
    mask = (mask & 0707) | ((mask >> 3) & 070);
  umask (mask);
  if (p->kind == SES_SU) ses_limits_reset ();

  char **env = ses_environment (p, login ? s->flags : s->flags & ~SES_LOGIN, shell, keep, from);
  int home = login && !chdir (p->user.home);
  if (login && !home)
    dprintf (2, "%s: warning: cannot change directory to %s: %s\n", name, p->user.home, strerror (errno));
  /* runuser's child is there already, whether USER may enter it or not. */
  if (!home && cwd >= 0 && fchdir (cwd) < 0 && !p->runuser)
    {
      /* A command of root's must not run in another place than meant. */
      dprintf (2, "%s: %scannot use the current directory: %s\n", name, p->user.uid ? "warning: " : "", strerror (errno));
      if (!p->user.uid || chdir ("/") < 0) _exit (1);
    }

  const char *base = strrchr (shell, '/');
  char *zero;
  if (p->kind == SES_NEWGRP) zero = strdup (shell);
  else if (asprintf (&zero, "%s%s", login ? "-" : "", base ? base + 1 : shell) < 0) zero = NULL;
  if (!zero || bsu_close_fds () < 0) _exit (1);
  char **arg = args;
  if (command) { *--arg = command; *--arg = (char *) "-c"; }
  if (s->flags & SES_FAST) *--arg = (char *) "-f";
  *--arg = zero;
  if (p->runuser) restore_original_signals ();   /* what was ignored stays so */
  else for (int sig = 1; sig < NSIG; sig++) if (sig != SIGKILL && sig != SIGSTOP) signal (sig, SIG_DFL);
  sigset_t none;
  sigemptyset (&none);
  sigprocmask (SIG_SETMASK, &none, NULL);
  /* Never for su, whose flags come from the caller: it would pass by the
     restricted shell of an account. */
  if (p->runuser && s->flags & SES_PROGRAM && s->argc)
    {
      execvpe (args[0], args, env);
      dprintf (2, "%s: failed to execute %s: %s\n", name, args[0], strerror (errno));
      _exit (EXECUTION_FAILURE);
    }
  execve (shell, arg, env);
  int missing = errno == ENOENT;
  dprintf (2, "%s: failed to execute %s: %s\n", name, shell, strerror (errno));
  _exit (missing ? 127 : 126);
}

/* ---- The session, with its credentials already set -------------------- */

static void
ses_tell (int sock, int type, int value, int fd)
{
  ses_message m = { (uint32_t) type, (uint32_t) value };
  (void) asv_send (sock, &m, sizeof m, &fd, fd >= 0);
}

/* Whether a client may send SIG to the program.  On Debian newgrp's program
   is the caller's own process and su's is not. */
static int
ses_signal_allowed (int kind, int sig)
{
  if (sig == SIGCONT) return 1;
  return kind == SES_NEWGRP && (sig == SIGHUP || sig == SIGINT || sig == SIGQUIT || sig == SIGTERM
                                || sig == SIGUSR1 || sig == SIGUSR2 || sig == SIGTSTP);
}

/* Lead the session: start the program and report on it until it ends.  This
   process stays between the client and the program, in the program's session
   but not its process group, because job control does not work in a group
   without such a parent. */
static void __attribute__ ((noreturn))
ses_run (int sock, int fds[SES_FDS], const ses_plan *p)
{
  ses_start s;
  ses_message m;
  sigset_t all, child;
  int master = -1, slave = -1;
  (void) setsid ();
  sigfillset (&all);
  sigdelset (&all, SIGALRM);
  sigprocmask (SIG_SETMASK, &all, NULL);
  signal (SIGCHLD, SIG_DFL);
  sigemptyset (&child);
  sigaddset (&child, SIGCHLD);
  int events = signalfd (-1, &child, SFD_CLOEXEC | SFD_NONBLOCK);

  alarm (ASV_READ_SECONDS);
  if (events < 0 || asv_receive (sock, &s, sizeof s, NULL, 0) < 0 || s.size > SES_STRINGS_MAX
      || s.argc > s.size)
    _exit (1);
  char *strings = malloc (s.size + 1);
  if (!strings || asv_receive (sock, strings, s.size, NULL, 0) < 0 || (s.size && strings[s.size - 1]))
    _exit (1);
  strings[s.size] = '\0';
  if (s.flags & (SES_PTY | SES_PTY_ALL))
    {
      master = posix_openpt (O_RDWR | O_NOCTTY | O_CLOEXEC);
      if (master < 0 || unlockpt (master) < 0
          || (slave = ioctl (master, SES_TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC)) < 0
          || ioctl (slave, TIOCSCTTY, 0) < 0)
        {
          dprintf (fds[SES_ERR], "%s: failed to create pseudo-terminal: %s\n", p->program, strerror (errno));
          _exit (1);
        }
    }
  ses_tell (sock, SES_STARTED, 0, master);
  if (master >= 0) close (master);   /* the terminal ends with the client */
  if (asv_receive (sock, &m, sizeof m, NULL, 0) < 0 || m.type != SES_GO) _exit (1);
  alarm (0);

  pid_t pid = fork ();
  if (pid == 0)
    {
      setpgid (0, 0);
      if (slave >= 0) (void) tcsetpgrp (slave, getpid ());
      for (int i = 0; i < 3; i++)
        {
          int from = fds[SES_IN + i];
          if (s.flags & SES_PTY_ALL || (slave >= 0 && isatty (from))) from = slave;
          if (dup2 (from, i) < 0) _exit (1);
        }
      ses_exec (p, &s, strings, fds[SES_CWD]);
    }
  if (pid < 0)
    {
      dprintf (fds[SES_ERR], "%s: fork failed: %s\n", p->program, strerror (errno));
      _exit (1);
    }
  setpgid (pid, pid);
  for (int i = 0; i < SES_FDS; i++) close (fds[i]);

  struct pollfd ready[2] = { { .fd = sock, .events = POLLIN }, { .fd = events, .events = POLLIN } };
  long long deadline = 0;
  for (;;)
    {
      struct timespec now;
      clock_gettime (CLOCK_MONOTONIC, &now);
      long long ms = now.tv_sec * 1000LL + now.tv_nsec / 1000000;
      if (deadline && ms >= deadline) { kill (-pid, SIGKILL); kill (pid, SIGKILL); deadline = ms + SES_KILL_MS; }
      if (poll (ready, 2, deadline ? (int) (deadline - ms) : -1) < 0) continue;
      struct signalfd_siginfo seen;
      int status;
      if (ready[1].revents) (void) !read (events, &seen, sizeof seen);
      if (waitpid (pid, &status, WNOHANG | WUNTRACED) == pid)
        {
          if (!WIFSTOPPED (status))
            {
              if (slave >= 0) close (slave);   /* the client then reads to the end */
              ses_tell (sock, SES_EXITED, status, -1);
              _exit (0);
            }
          ses_tell (sock, SES_STOPPED, WSTOPSIG (status), -1);
        }
      if (!ready[0].revents) continue;
      if (asv_receive (sock, &m, sizeof m, NULL, 0) < 0)
        {
          /* The client is gone, and so must be what it started. */
          ready[0].fd = -1;
          ready[0].revents = 0;
          kill (-pid, SIGHUP);
          m.type = SES_TERMINATE;
        }
      if (m.type == SES_TERMINATE && !deadline)
        {
          kill (-pid, SIGTERM);
          kill (-pid, SIGCONT);
          deadline = ms + SES_KILL_MS;
        }
      else if (m.type == SES_SIGNAL && ses_signal_allowed (p->kind, (int) m.value)) kill (-pid, (int) m.value);
    }
}

/* ---- The service, as root --------------------------------------------- */

/* Wrong guesses are counted for each caller and target, so that nobody can
   lock an account or a group for others.  Neither login nor passwd reads these
   records: a name of theirs never has a `.'. */
enum { SES_KEY = 40 };

static void
ses_key (char key[SES_KEY], const char *what, uid_t caller, unsigned long target)
{
  snprintf (key, SES_KEY, "%s.%lu.%lu", what, (unsigned long) caller, target);
}

/* Compare SECRET with the hash PHC, whose failures are counted under KEY. */
static int
ses_verify (const ses_request *q, const char *key, const char *phc, unsigned int *value)
{
  asv_failures f;
  if (asv_failures_open (&f, bsu_lock_dir (), key) < 0) return ASV_FAILED;
  if ((*value = (unsigned int) asv_failures_wait (&f))) return ASV_LOCKED;
  int usable = *phc == '$', r = usable ? bashos_verify_phc_secret (q->secret, q->secret_len, phc) : 1;
  if (usable && r == 1) asv_failures_add (&f);
  if (!r) asv_failures_clear (&f);
  asv_failures_close (&f);
  if (r) sleep (1);
  return r ? ASV_DENIED : ASV_OK;
}

/* Check the password of the account that su is to become. */
static int
ses_check_user (const ses_request *q, uid_t caller, const bashos_auth_user *u, unsigned int *value)
{
  char key[SES_KEY], phc[512] = "";
  int days, fd, code;
  ses_key (key, "su", caller, u->uid);
  if (bashos_route_present (BASHOS_ROUTE_IDENTITY_NODE))   /* authority-route.h: the kernel decides */
    {
      struct bashos_auth_v2_identity identity;
      asv_failures f;
      if (asv_failures_open (&f, bsu_lock_dir (), key) < 0) return ASV_FAILED;
      if ((*value = (unsigned int) asv_failures_wait (&f))) return ASV_LOCKED;
      if (bashos_v2_identity (&identity, BASHOS_AUTH_V2_SU, u->uid, u->gid, u->name, BASHOS_AUTH_V2_STANDARD_PHC)
          || (fd = bashos_v2_open (0)) < 0)
        return ASV_FAILED;
      if (bashos_v2_verify_password (fd, q->secret, q->secret_len, &identity))
        {
          code = errno == EACCES ? ASV_DENIED : ASV_FAILED;
          if (code == ASV_DENIED) asv_failures_add (&f);
          asv_failures_close (&f);
          sleep (1);
          return code;
        }
      if (bashos_v2_consume (fd, &identity)) return ASV_FAILED;
      asv_failures_clear (&f);
      return ASV_OK;
    }
  if ((fd = open (bsu_shadow_path (), O_RDONLY | O_CLOEXEC)) < 0) return ASV_FAILED;
  int state = asv_shadow (fd, u->name, phc, sizeof phc, &days);
  if (state == ASV_FAILED || state == ASV_DENIED) *phc = '\0';
  code = ses_verify (q, key, phc, value);
  if (code) return code;
  if (state == ASV_MUST_CHANGE) *value = days == 1;
  else *value = days > 0 ? (unsigned int) days : 0;
  return state == ASV_EARLY ? ASV_OK : state;
}

/* Check the password of the group GID for one who is not a member. */
static int
ses_check_group (const ses_request *q, uid_t caller, gid_t gid, unsigned int *value)
{
  char key[SES_KEY], *line, *field[4];
  ses_key (key, "group", caller, gid);
  if (asv_entry (ses_etc ("GSHADOW_FILE", "/etc/gshadow"), q->target, &line, field, 4) < 0
      && asv_entry (ses_group_path (), q->target, &line, field, 4) < 0)
    return ASV_DENIED;
  if (!*field[1]) return ASV_DENIED;
  return q->has_secret ? ses_verify (q, key, field[1], value) : SES_NEED_PASSWORD;
}

/* The target user's own groups, as at login. */
static int
ses_user_groups (ses_plan *p)
{
  FILE *f = fopen (ses_group_path (), "r");
  p->gid = p->user.gid;
  if (!(p->groups = calloc (BC_PD_GROUPS_MAX + 1, sizeof *p->groups))) { if (f) fclose (f); return -1; }
  bc_pd_groups_from_stream (f, p->user.name, p->groups, &p->ngroups, BC_PD_GROUPS_MAX);
  if (f) fclose (f);
  for (int i = 0; i < p->ngroups; i++) if (p->groups[i] == p->gid) return 0;
  p->groups[p->ngroups++] = p->gid;
  return 0;
}

/* Find who the program will be.  Returns 1 if a password must be checked, 0
   if not, -1 if the target cannot be used. */
static int
ses_resolve (const ses_request *q, int sock, const bashos_auth_user *caller, ses_plan *p)
{
  p->kind = (int) q->kind;
  if (q->kind == SES_SU)
    {
      p->program = "su";
      if (bashos_lookup_user (q->target, &p->user) < 0
          || ses_user_groups (p) < 0)
        return -1;
      return 1;
    }
  p->program = "newgrp";
  p->user = *caller;
  p->gid = caller->gid;
  /* The caller keeps the groups it has, as the kernel knows them.  As on
     Debian the new one is not added: it lasts until the next newgrp. */
  socklen_t size = 0;
  if (getsockopt (sock, SOL_SOCKET, SES_SO_PEERGROUPS, NULL, &size) < 0 && errno != ERANGE) return -1;
  if (!(p->groups = malloc (size + sizeof *p->groups))
      || (size && getsockopt (sock, SOL_SOCKET, SES_SO_PEERGROUPS, p->groups, &size) < 0))
    return -1;
  p->ngroups = (int) (size / sizeof *p->groups);
  if (!*q->target) return 0;
  char *members, *rest;
  if (ses_group (q->target, &p->gid, &members) < 0) return -1;
  int member = p->gid == caller->gid;
  rest = members;
  for (char *name = strsep (&rest, ","); name && !member; name = strsep (&rest, ","))
    member = !strcmp (name, caller->name);
  free (members);
  return !member;
}

/* Have a child of our own read the secrets, so that the process which later
   runs with the user's rights has never held any but the request. */
static asv_reply
ses_check (const ses_request *q, uid_t caller, const ses_plan *p)
{
  asv_reply reply = { ASV_FAILED, 0 };
  int pipes[2];
  if (pipe2 (pipes, O_CLOEXEC) < 0) return reply;
  pid_t pid = fork ();
  if (pid == 0)
    {
      unsigned int value = 0;
      int code = p->kind == SES_SU ? ses_check_user (q, caller, &p->user, &value)
                                     : ses_check_group (q, caller, p->gid, &value);
      reply = (asv_reply) { (uint32_t) code, value };
      _exit (write (pipes[1], &reply, sizeof reply) != sizeof reply);
    }
  close (pipes[1]);
  if (pid > 0)
    {
      if (read (pipes[0], &reply, sizeof reply) != sizeof reply) reply.code = ASV_FAILED;
      waitpid (pid, NULL, 0);
    }
  close (pipes[0]);
  return reply;
}

/* A program that root starts in the caller's place gets the caller's limits
   and priority.  They are read from the kernel: what a client says could
   raise them.  asv_peer_alive shows that the pid was still the caller's. */
static int
ses_limits (int sock, pid_t pid)
{
  struct rlimit limit[RLIM_NLIMITS];
  int known = 1;
  for (int i = 0; i < RLIM_NLIMITS; i++) if (prlimit (pid, i, NULL, &limit[i]) < 0) known = 0;
  errno = 0;
  int nice = getpriority (PRIO_PROCESS, (id_t) pid);
  if (errno || asv_peer_alive (sock) != 1) known = 0;
  for (int i = 0; known && i < RLIM_NLIMITS; i++) if (setrlimit (i, &limit[i]) < 0) known = 0;
  return known && !setpriority (PRIO_PROCESS, 0, nice) ? 0 : -1;
}

static int
ses_request_ok (const ses_request *q)
{
  if (q->magic != SES_REQUEST_MAGIC || (q->kind != SES_SU && q->kind != SES_NEWGRP)
      || q->has_secret > 1 || q->secret_len > sizeof q->secret || (!q->has_secret && q->secret_len)
      || (q->kind == SES_SU && !q->has_secret))
    return 0;
  size_t name = strnlen (q->target, sizeof q->target);
  if (name == sizeof q->target) return 0;
  for (size_t i = name; i < sizeof q->target; i++) if (q->target[i]) return 0;
  for (size_t i = q->secret_len; i < sizeof q->secret; i++) if (q->secret[i]) return 0;
  return 1;
}

static void
ses_serve (int sock, const struct ucred *peer, const bashos_auth_user *caller,
           volatile unsigned char *started)
{
  int fds[SES_FDS];
  ses_plan plan = { 0 };
  asv_reply reply = { ASV_DENIED, 0 };
  ses_request *q = asv_map (sizeof *q);
  if (!q || asv_receive (sock, q, sizeof *q, fds, SES_FDS) < 0) { asv_unmap (q, sizeof *q); return; }
  alarm (0);
  if (fds[0] >= 0 && ses_request_ok (q))
    {
      int check = ses_resolve (q, sock, caller, &plan);
      if (check > 0) reply = ses_check (q, caller->uid, &plan);
      else if (!check) reply.code = ASV_OK;
      if (check >= 0 && reply.code != SES_NEED_PASSWORD)
        {
          openlog (plan.program, LOG_PID, LOG_AUTHPRIV);
          syslog (LOG_NOTICE, "%s %s%s by %s", reply.code ? "refused" : "started", plan.kind == SES_SU ? "" : "group ",
                  q->target, caller->name);
          closelog ();
        }
    }
  asv_unmap (q, sizeof *q);
  if (reply.code == ASV_OK)
    {
      char err[BC_PD_ERR_MAX];
      if (plan.kind == SES_SU && access (BSU_AUTH_DEV, F_OK) == 0 && bsu_kernel_proof (&plan.user) < 0)
        reply.code = ASV_FAILED;
      else
        {
          if (ses_limits (sock, peer->pid) < 0) _exit (1);
          if (bc_privdrop_to_user (plan.user.uid, plan.gid, plan.groups, plan.ngroups, err, sizeof err) < 0
              || chdir ("/") < 0)
            _exit (1);   /* half changed: not even an answer */
          (void) prctl (PR_SET_DUMPABLE, 0);
          *started = 1;
        }
    }
  asv_answer (sock, (int) reply.code, reply.value);
  if (reply.code == ASV_OK) ses_run (sock, fds, &plan);
}

/* su --serve: run the service in the foreground until a signal ends it. */
static int
ses_serve_cmd (void)
{
  if (getuid () || geteuid ()) { fputs ("su: Permission denied.\n", stderr); return EXECUTION_FAILURE; }
  const asv_service service = {
    .name = "su: --serve", .socket = ses_socket_path (), .passwd = bsu_passwd_path (),
    .serve = ses_serve, .sessions = SES_SESSIONS, .per_uid = SES_PER_UID,
  };
  return asv_serve (&service) < 0 ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

/* ---- The client, as the calling user ---------------------------------- */

/* What the user asked for. */
typedef struct {
  const char *program;     /* su, newgrp or sg */
  int kind;
  uint32_t flags;
  const char *shell, *command, *keep;
  char *const *args;
  uint32_t argc;
} ses_wish;

static const int ses_signals[] = {
  SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2, SIGTSTP, SIGCONT, SIGWINCH
};
enum { SES_SIGNALS = sizeof ses_signals / sizeof *ses_signals };
static volatile sig_atomic_t ses_seen[NSIG];

static void ses_handler (int sig) { ses_seen[sig] = 1; }

/* While the client runs its signals arrive only inside ppoll. */
typedef struct {
  struct sigaction old[SES_SIGNALS];
  sigset_t before, waiting;
} ses_hold;

static void
ses_hold_signals (ses_hold *h)
{
  struct sigaction action = { .sa_handler = ses_handler };
  sigset_t block;
  sigemptyset (&block);
  for (int i = 0; i < SES_SIGNALS; i++) sigaddset (&block, ses_signals[i]);
  sigprocmask (SIG_BLOCK, &block, &h->before);
  h->waiting = h->before;
  for (int i = 0; i < SES_SIGNALS; i++)
    {
      ses_seen[ses_signals[i]] = 0;
      sigdelset (&h->waiting, ses_signals[i]);
      sigaction (ses_signals[i], &action, &h->old[i]);
    }
}

static void
ses_release_signals (const ses_hold *h)
{
  for (int i = 0; i < SES_SIGNALS; i++) sigaction (ses_signals[i], &h->old[i], NULL);
  sigprocmask (SIG_SETMASK, &h->before, NULL);
}

/* Read a password from standard input, without echo if that is a terminal.
   Returns 0, -1 at the end of input, or the signal that ended it. */
static int
ses_password (const ses_hold *h, int prompt, unsigned char *out, uint32_t *len)
{
  struct termios saved, quiet;
  const int tty = !tcgetattr (0, &saved);
  int rc = -1;
  if (tty)
    {
      quiet = saved;
      quiet.c_lflag &= ~(tcflag_t) (ECHO | ECHONL);
      (void) tcsetattr (0, TCSAFLUSH, &quiet);   /* stops a background job here */
    }
  (void) !write (prompt, "Password: ", 10);
  for (*len = 0;;)
    {
      struct pollfd in = { .fd = 0, .events = POLLIN };
      unsigned char c;
      if (ppoll (&in, 1, NULL, &h->waiting) < 0)
        {
          rc = ses_seen[SIGINT] ? SIGINT : ses_seen[SIGTERM] ? SIGTERM : ses_seen[SIGHUP] ? SIGHUP
             : ses_seen[SIGQUIT] ? SIGQUIT : 0;
          if (rc) break;
          if (ses_seen[SIGTSTP])
            {
              ses_seen[SIGTSTP] = 0;
              if (tty) (void) tcsetattr (0, TCSANOW, &saved);
              kill (getpid (), SIGSTOP);
              if (tty) (void) tcsetattr (0, TCSANOW, &quiet);
            }
          continue;
        }
      ssize_t n = read (0, &c, 1);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0 && !*len) { rc = -1; break; }
      if (n <= 0 || c == '\n') { rc = 0; break; }
      if (*len == ASV_PASSWORD_MAX) { rc = -1; break; }
      out[(*len)++] = c;
    }
  if (tty)
    {
      (void) tcsetattr (0, TCSANOW, &saved);
      if (rc <= 0) (void) !write (prompt, "\n", 1);
    }
  return rc;
}

static int
ses_write_all (int fd, const char *p, size_t n)
{
  while (n)
    {
      ssize_t done = write (fd, p, n);
      if (done < 0 && errno == EINTR) continue;
      if (done <= 0) return -1;
      p += done;
      n -= (size_t) done;
    }
  return 0;
}

/* The caller's terminal while the program has one of its own. */
typedef struct { int tty, raw; struct termios saved; } ses_terminal;

static void
ses_terminal_leave (ses_terminal *t)
{
  if (t->raw && tcgetpgrp (0) == getpgrp ()) (void) tcsetattr (0, TCSADRAIN, &t->saved);
  t->raw = 0;
}

/* Take the terminal if this job is in the foreground. */
static void
ses_terminal_enter (ses_terminal *t, int master)
{
  struct winsize size;
  if (!t->tty || tcgetpgrp (0) != getpgrp ()) { t->raw = 0; return; }
  if (t->raw || tcgetattr (0, &t->saved) < 0) return;
  struct termios raw = t->saved;
  cfmakeraw (&raw);
  t->raw = !tcsetattr (0, TCSANOW, &raw);
  if (!ioctl (0, TIOCGWINSZ, &size)) (void) ioctl (master, TIOCSWINSZ, &size);
}

/* The exit status for the wait status of the program. */
static int
ses_status (const ses_wish *w, int status)
{
  if (WIFEXITED (status)) return WEXITSTATUS (status);
  if (w->kind == SES_SU)
    fprintf (stderr, "%s%s\n", strsignal (WTERMSIG (status)), WCOREDUMP (status) ? " (core dumped)" : "");
  return 128 + WTERMSIG (status);
}

/* Stand for the program until it ends.  Returns the exit status, or minus
   the signal that this process is to die of. */
static int
ses_attend (int sock, int master, const ses_wish *w, const ses_hold *h)
{
  ses_terminal t = { .tty = master >= 0 && isatty (0) };
  char input[4096], output[4096];
  size_t have = 0, sent = 0;
  int reading = master >= 0, ending = 0, status = -1, over = 0;
  const struct timespec soon = { .tv_nsec = 200000000 };
  for (;;)
    {
      if (master >= 0 && !ending && !over) ses_terminal_enter (&t, master);
      struct pollfd ready[3] = {
        { .fd = over ? -1 : sock, .events = POLLIN },
        { .fd = master, .events = (short) (POLLIN | (have > sent ? POLLOUT : 0)) },
        { .fd = reading && have == sent && (!t.tty || t.raw) ? 0 : -1, .events = POLLIN },
      };
      /* A job is not told when it gets the terminal back, so look. */
      int n = ppoll (ready, 3, over || (t.tty && !t.raw) ? &soon : NULL, &h->waiting);
      for (int i = 0; i < SES_SIGNALS && !over; i++)
        {
          const int sig = ses_signals[i];
          if (!ses_seen[sig]) continue;
          ses_seen[sig] = 0;
          if (sig == SIGCONT) ses_terminal_leave (&t);   /* to look again what its modes are */
          if (sig == SIGWINCH && t.tty)
            {
              struct winsize size;
              if (!ioctl (0, TIOCGWINSZ, &size)) (void) ioctl (master, TIOCSWINSZ, &size);
            }
          else if (w->kind == SES_NEWGRP) ses_tell (sock, SES_SIGNAL, sig, -1);
          else if (!ending && (sig == SIGTERM || (master < 0 && (sig == SIGINT || sig == SIGQUIT))))
            {
              ending = sig;
              ses_terminal_leave (&t);
              fputs ("\nSession terminated, killing shell...", stderr);
              ses_tell (sock, SES_TERMINATE, 0, -1);
            }
          else if (sig == SIGHUP && t.tty) { ending = sig; goto done; }
        }
      if (n <= 0) { if (over && !n) break; continue; }
      if (ready[1].revents & (POLLIN | POLLHUP | POLLERR))
        {
          ssize_t got = read (master, output, sizeof output);
          if (got > 0) (void) ses_write_all (1, output, (size_t) got);
          else if (got == 0 || errno != EAGAIN)
            {
              close (master);
              master = -1;
              reading = 0;
            }
        }
      if (over) { if (master < 0) break; continue; }
      if (ready[1].revents & POLLOUT && master >= 0)
        {
          ssize_t done = write (master, input + sent, have - sent);
          if (done > 0) sent += (size_t) done;
        }
      if (ready[2].revents && reading)
        {
          ssize_t got = read (0, input, sizeof input);
          if (got > 0) { have = (size_t) got; sent = 0; }
          else if (got == 0 && !t.tty) { input[0] = 4; have = 1; sent = 0; reading = 0; }   /* ^D */
          else if (got == 0 || (errno != EINTR && errno != EAGAIN)) { ending = SIGHUP; goto done; }
        }
      if (ready[0].revents)
        {
          ses_message m;
          if (asv_receive (sock, &m, sizeof m, NULL, 0) < 0) goto done;   /* the session was killed */
          if (m.type == SES_STOPPED)
            {
              ses_terminal_leave (&t);
              kill (getpid (), SIGSTOP);
              ses_tell (sock, SES_SIGNAL, SIGCONT, -1);
            }
          else if (m.type == SES_EXITED)
            {
              status = (int) m.value;
              over = 1;   /* only what it wrote is left to copy */
              if (master < 0) break;
            }
        }
    }
done:
  ses_terminal_leave (&t);
  if (master >= 0) close (master);
  if (ending)
    {
      if (ending != SIGHUP) fputs (" ...killed.\n", stderr);
      return -ending;
    }
  return status < 0 ? EXECUTION_FAILURE : ses_status (w, status);
}

/* Put what W asks for and this process's environment into *S and the
   strings that follow it. */
static char *
ses_pack (const ses_wish *w, ses_start *s)
{
  maybe_make_export_env ();
  *s = (ses_start) { .flags = w->flags, .argc = w->argc };
  const mode_t mask = umask (0);
  umask (mask);
  s->umask = mask;
  const char *first[] = { w->shell, w->command, w->keep };
  static const uint32_t flag[] = { SES_SHELL, SES_COMMAND, SES_KEEP };
  size_t size = 0;
  for (int i = 0; i < 3; i++) if (first[i]) { s->flags |= flag[i]; size += strlen (first[i]) + 1; }
  for (uint32_t i = 0; i < w->argc; i++) size += strlen (w->args[i]) + 1;
  for (char **v = export_env; *v; v++) size += strlen (*v) + 1;
  char *strings = size <= SES_STRINGS_MAX ? malloc (size + 1) : NULL, *p = strings;
  if (!strings) { fprintf (stderr, "%s: %s\n", w->program, strerror (E2BIG)); return NULL; }
  for (int i = 0; i < 3; i++) if (first[i]) p = stpcpy (p, first[i]) + 1;
  for (uint32_t i = 0; i < w->argc; i++) p = stpcpy (p, w->args[i]) + 1;
  for (char **v = export_env; *v; v++) p = stpcpy (p, *v) + 1;
  *p = '\0';
  s->size = (uint32_t) size;
  return strings;
}

/* After the credentials are set: say what to run, and attend to it. */
static int
ses_begin (int sock, const ses_wish *w, const ses_hold *h)
{
  ses_start s;
  char *strings = ses_pack (w, &s);
  if (!strings) return EXECUTION_FAILURE;
  ses_message m = { 0, 0 };
  int master = -1;
  const struct timeval forever = { 0 };
  if (!asv_send (sock, &s, sizeof s, NULL, 0) && !asv_send (sock, strings, s.size, NULL, 0))
    if (asv_receive (sock, &m, sizeof m, &master, 1) < 0) m.type = 0;
  free (strings);
  if (m.type != SES_STARTED) return EXECUTION_FAILURE;   /* the session has said why */
  (void) setsockopt (sock, SOL_SOCKET, SO_RCVTIMEO, &forever, sizeof forever);
  if (master >= 0)
    {
      struct termios now;
      struct winsize size;
      if (!tcgetattr (0, &now)) (void) tcsetattr (master, TCSANOW, &now);
      if (!ioctl (0, TIOCGWINSZ, &size)) (void) ioctl (master, TIOCSWINSZ, &size);
      (void) fcntl (master, F_SETFL, fcntl (master, F_GETFL) | O_NONBLOCK);
      /* As Debian: a shell started in the background waits to be resumed. */
      if (!w->command && isatty (0) && tcgetpgrp (0) != getpgrp ()) kill (getpid (), SIGSTOP);
    }
  ses_tell (sock, SES_GO, 0, -1);
  return ses_attend (sock, master, w, h);
}

/* The caller's directory and standard descriptors. */
static int
ses_descriptors (int fds[SES_FDS])
{
  fds[SES_CWD] = open (".", O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (fds[SES_CWD] < 0) fds[SES_CWD] = open ("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
  for (int i = 0; i < 3; i++)
    if (fcntl (i, F_GETFD) < 0) { if (open ("/dev/null", O_RDWR) < 0) return -1; }
  for (int i = 0; i < 3; i++) fds[SES_IN + i] = i;
  return fds[SES_CWD] < 0 ? -1 : 0;
}

/* Whether the program gets a terminal of its own.  It needs one for job
   control, unless the output goes elsewhere: the terminal is then shared
   with what reads that output, and must keep its modes. */
static uint32_t
ses_wants_pty (int kind, int command, int same_session)
{
  return (kind == SES_NEWGRP || !command || same_session) && isatty (0) && isatty (1) ? SES_PTY : 0;
}

static void
ses_warn (int days)
{
  if (days <= 0) return;
  printf ("Warning: your password will expire in %d day%s.\n", days, days == 1 ? "" : "s");
  fflush (stdout);
}

/* Say in Debian's words why su was refused. */
static void
ses_refused (const ses_wish *w, asv_reply r)
{
  const char *const name = w->program;
  if (r.code == ASV_LOCKED) fprintf (stderr, "%s: account locked; try again in %u seconds\n", name, r.value);
  else if (r.code == ASV_BUSY) fprintf (stderr, "%s: the service is busy; try again later\n", name);
  else if (r.code == ASV_FAILED || r.code == ASV_NO_ANSWER)
    fprintf (stderr, "%s: the password could not be checked\n", name);
  else if (w->kind == SES_NEWGRP) fprintf (stderr, "%s: permission denied\n", name);
  else
    {
      if (r.code == ASV_EXPIRED)
        fputs ("Your account has expired; please contact your system administrator.\n", stderr);
      if (r.code == ASV_MUST_CHANGE)
        fprintf (stderr, "You are required to change your password immediately (%s).\n",
                 r.value ? "administrator enforced" : "password expired");
      fputs (r.code == ASV_MUST_CHANGE ? "su: Authentication token manipulation error\n"
                                       : "su: Authentication failure\n", stderr);
    }
}

/* Become TARGET through the service and run what W says. */
static int
ses_client (const char *target, const ses_wish *w)
{
  ses_hold hold;
  int fds[SES_FDS], sock = asv_connect (ses_socket_path ()), rc = EXECUTION_FAILURE;
  /* Never ask for a password that cannot be checked. */
  if (sock < 0)
    {
      fprintf (stderr, "%s: cannot reach the su service: %s\n", w->program, strerror (errno));
      return EXECUTION_FAILURE;
    }
  close (sock);
  sock = -1;
  ses_request *q = asv_map (sizeof *q);
  if (!q || ses_descriptors (fds) < 0)
    { fprintf (stderr, "%s: %s\n", w->program, strerror (errno)); asv_unmap (q, sizeof *q); return rc; }
  q->magic = SES_REQUEST_MAGIC;
  q->kind = (uint32_t) w->kind;
  snprintf (q->target, sizeof q->target, "%s", target);
  fflush (stdout);
  ses_hold_signals (&hold);
  asv_reply reply = { SES_NEED_PASSWORD, 0 };
  if (w->kind == SES_NEWGRP) reply = asv_ask (ses_socket_path (), q, sizeof *q, fds, SES_FDS, &sock);
  if (reply.code == SES_NEED_PASSWORD)
    {
      rc = ses_password (&hold, w->kind == SES_SU ? 2 : 1, q->secret, &q->secret_len);
      q->has_secret = 1;
      reply.code = ASV_DENIED;
      if (!rc) reply = asv_ask (ses_socket_path (), q, sizeof *q, fds, SES_FDS, &sock);
    }
  else rc = 0;
  asv_unmap (q, sizeof *q);
  close (fds[SES_CWD]);
  if (rc > 0) rc = -rc;
  else if (reply.code != ASV_OK) { ses_refused (w, reply); rc = EXECUTION_FAILURE; }
  else
    {
      if (w->kind == SES_SU) ses_warn ((int) reply.value);
      rc = ses_begin (sock, w, &hold);
      close (sock);
    }
  ses_release_signals (&hold);
  if (rc < 0)   /* die as the program would have */
    {
      kill (getpid (), -rc);
      rc = 128 - rc;
    }
  return rc;
}

/* The same for root, who may become anyone: no service, the same session.
   PERMIT is asked first, as root. */
static int
ses_local (const ses_plan *p, const ses_wish *w, int (*permit) (const ses_plan *))
{
  int pair[2], fds[SES_FDS], rc = EXECUTION_FAILURE;
  ses_hold hold;
  bos_child_wait waiting;
  if (ses_descriptors (fds) < 0 || socketpair (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) < 0
      || bos_child_wait_begin (&waiting) < 0)
    { fprintf (stderr, "%s: %s\n", w->program, strerror (errno)); return rc; }
  fflush (stdout);
  ses_hold_signals (&hold);
  pid_t pid = fork ();
  if (pid == 0)
    {
      char err[BC_PD_ERR_MAX];
      close (pair[0]);
      for (int i = 0; i < SES_FDS; i++)
        if ((fds[i] = fcntl (fds[i], F_DUPFD_CLOEXEC, 3)) < 0) _exit (1);
      if (permit (p) < 0) _exit (1);
      if (bc_privdrop_to_user (p->user.uid, p->gid, p->groups, p->ngroups, err, sizeof err) < 0)
        { fprintf (stderr, "%s: %s\n", w->program, err); _exit (1); }
      (void) prctl (PR_SET_DUMPABLE, 0);
      ses_run (pair[1], fds, p);
    }
  close (pair[1]);
  close (fds[SES_CWD]);
  if (pid > 0) rc = ses_begin (pair[0], w, &hold);
  else fprintf (stderr, "%s: fork failed: %s\n", w->program, strerror (errno));
  close (pair[0]);
  if (pid > 0) (void) waitpid (pid, NULL, 0);
  ses_release_signals (&hold);
  bos_child_wait_end (&waiting);
  if (rc < 0)
    {
      kill (getpid (), -rc);
      rc = 128 - rc;
    }
  return rc;
}
